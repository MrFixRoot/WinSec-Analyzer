[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$generator = Join-Path $root 'tools/New-WinSecCollectionPreparation.ps1'
$checks = New-Object 'Collections.Generic.List[string]'
function Check { param([bool]$Condition, [string]$Name)
    if (-not $Condition) { throw ('FAIL: ' + $Name) }
    [void]$checks.Add($Name)
}
function Fails { param([scriptblock]$Action, [string]$Code)
    $failure = $null
    try { $null = & $Action } catch { $failure = $_.Exception.Message }
    Check ($failure -ceq $Code) ($Code + ' actual=' + $failure)
}
function Json { param($Value) ConvertTo-Json -InputObject $Value -Depth 40 -Compress }
function Write-Json { param($Value, [string]$Path) [IO.File]::WriteAllText($Path, (Json $Value)) }
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('winsec-preparation-test-' + [guid]::NewGuid().ToString('N'))
$previousSentinel = [Environment]::GetEnvironmentVariable('WINSEC_PREPARATION_SENTINEL', 'Process')
try {
    # No import of WinSec, native API, elevation, registry or OS-context query.
    $before = @{}
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $root 'src/collectors') -Filter '*.ps1' -Recurse)) {
        $before[$file.FullName] = (Get-FileHash -LiteralPath $file.FullName).Hash
    }
    $plan = & $generator
    Check ($plan.totals.registeredCollectors -eq 32 -and $plan.totals.registeredTopics -eq 99) 'BASELINE_32_99'
    Check ($plan.totals.preparedCollectors -eq 31 -and $plan.totals.preparedTopics -eq 95) 'OTHER_31_AND_95_TOPICS'
    Check ($plan.domains.Count -eq 6) 'ALL_SIX_DOMAINS'
    Check (@($plan.collectors | Where-Object { $_.id -ceq 'WindowsFirewall' }).Count -eq 0) 'FIREWALL_PILOT_EXCLUDED'
    Check (-not $plan.nativeQueriesExecuted -and $plan.runtimeContext -ceq 'NOT_QUERIED') 'NO_NATIVE_OR_OS_QUERIES_REPORTED'
    Check (-not $plan.canonicalWriterEnabled -and $plan.existingWriterSchemaVersion -ceq '1') 'NO_NEW_WRITER'
    Check ($plan.windowsValidatedProperties -eq 0) 'NO_NATIVE_VALIDATION_CLAIMS'
    Check ($plan.commonGates -contains 'AUTHORIZE_HOST_SOURCES_SCOPE_AND_BUDGET_BEFORE_NATIVE_LAB') 'NO_FIREWALL_AUTHORIZATION_REUSE'
    $encoded = Json $plan
    Check ($encoded -ceq (Json (& $generator))) 'DETERMINISTIC_IN_SAME_RUNTIME'
    $decoded = $encoded | ConvertFrom-Json
    Check ($decoded.collectors[0].id -ceq 'WindowsDefender' -and $decoded.collectors.Count -eq 31) 'JSON_ROWS_AND_IDENTITIES_SURVIVE'
    Check (-not $encoded.Contains($root.Replace('\','\\')) -and -not $encoded.Contains(($env:USERNAME + '\Desktop').Replace('\','\\'))) 'NO_ABSOLUTE_WORKSPACE_PATH_IN_PLAN'
    foreach ($row in $plan.collectors) {
        Check ($row.preparationState -ceq 'PREPARED_NOT_RUN' -and $row.nativeValidation -ceq 'NOT_RUN') ('STATE_' + $row.id)
        Check ($row.contract3 -ceq 'NOT_SUPPORTED_BY_CURRENT_FIREWALL_ONLY_READER') ('CONTRACT3_BLOCK_' + $row.id)
        Check ($row.source.sha256 -ceq (Get-FileHash -LiteralPath (Join-Path $root $row.source.path)).Hash.ToLowerInvariant()) ('SOURCE_HASH_' + $row.id)
        Check ($row.gates.Count -gt 0 -and $row.privacy.Count -gt 0 -and $row.measurements.Count -gt 0) ('PLAN_GATES_' + $row.id)
        Check ($row.deep.implementation -ceq 'NO_BODY_REFERENCE') ('DEEP_NOT_IMPLEMENTED_' + $row.id)
        foreach ($selection in @($row.objectSelections) + @($row.registrySelections)) {
            Check ($selection.resolution -ceq 'LITERAL_ALLOWLIST' -and $selection.names.Count -gt 0) ('ALLOWLIST_' + $row.id + '_' + $selection.line)
            Check ($selection.nativeTypes -ceq 'NOT_VERIFIED' -and $selection.sourceBinding -ceq 'NOT_PROVEN_BY_STATIC_ANALYSIS') ('NO_INFERRED_TYPES_OR_BINDINGS_' + $row.id + '_' + $selection.line)
        }
    }
    $defender = @($plan.collectors | Where-Object { $_.id -ceq 'WindowsDefender' })[0]
    Check ($defender.objectSelections[0].names.Count -eq 17 -and $defender.objectSelections[1].names.Count -eq 27) 'DEFENDER_44_EXISTING_SELECTIONS_NOT_NEW_PROPERTY_COVERAGE'
    Check ($defender.gates -contains 'ASR_IDS_ACTIONS_PAIRING_UNPROVEN_BLOCK_AMBIGUOUS_PROJECTION') 'ASR_BLOCK_RETAINED'
    $users = @($plan.collectors | Where-Object { $_.id -ceq 'LocalUsers' })[0]
    Check ($users.objectSelections[0].names.Count -eq 9 -and $users.gates -contains 'HISTORICAL_SID_JSON_PROJECTION_BLOCKED_PENDING_VERIFICATION') 'SID_BLOCK_AND_NINE_FIELDS_RETAINED'
    foreach ($id in @('DNSAndProxy','PowerShellLogging')) {
        $row = @($plan.collectors | Where-Object { $_.id -ceq $id })[0]
        Check ($row.registryHiveLiterals -contains 'HKCU' -and $row.scopeReview -ceq 'CURRENT_USER_POLICY_REQUIRES_EXPLICIT_SCOPE') ('USER_SCOPE_' + $id)
    }
    $logging = @($plan.collectors | Where-Object { $_.id -ceq 'PowerShellLogging' })[0]
    Check ($logging.registrySelections[0].pathResolution -ceq 'UNRESOLVED_EXPRESSION') 'DYNAMIC_REGISTRY_PATH_NOT_INVENTED'
    Check ($null -eq $logging.outputAssignments[0].path -and $logging.outputAssignments[0].resolution -ceq 'UNRESOLVED_EXPRESSION') 'DYNAMIC_OUTPUT_PATH_NOT_INVENTED'
    $network = & $generator -Domain NetworkSecurity
    Check ($network.collectors.Count -eq 6) 'DOMAIN_SELECTION'
    Check ((& $generator -Collector LocalUsers).collectors.Count -eq 1) 'COLLECTOR_SELECTION'
    Fails { & $generator -Collector WindowsFirewall } 'PREPARATION_FIREWALL_SEPARATE_PILOT'
    Fails { & $generator -Collector Unknown } 'PREPARATION_UNKNOWN_COLLECTOR'
    Fails { & $generator -Domain Unknown } 'PREPARATION_UNKNOWN_DOMAIN'
    Fails { & $generator -Collector LocalUsers -Domain NetworkSecurity } 'PREPARATION_EMPTY_SELECTION'
    foreach ($file in $before.Keys) { Check ($before[$file] -ceq (Get-FileHash -LiteralPath $file).Hash) ('NO_COLLECTOR_REWRITE_' + [IO.Path]::GetFileName($file)) }

    $null = New-Item -ItemType Directory -Path (Join-Path $temporary 'catalog') -Force
    $null = New-Item -ItemType Directory -Path (Join-Path $temporary 'src/collectors/SystemSecurity') -Force
    $sentinel = Join-Path $temporary 'must-not-exist.txt'
    $env:WINSEC_PREPARATION_SENTINEL = $sentinel
    $fixture = @'
[IO.File]::WriteAllText($env:WINSEC_PREPARATION_SENTINEL, 'MUST_NOT_RUN')
function Get-WinSecWindowsDefenderEvidence {
    param([switch]$Deep)
    if ($Deep) { throw 'MUST_NOT_RUN' }
    $data = @{}
    $data.named = Select-WinSecProperties -InputObject $_ -Names @('LiteralA','LiteralB')
    $data.unknown = Select-WinSecProperties $_ $(throw 'MUST_NOT_RUN')
    $data[$dynamic] = Get-WinSecRegistryValues ($path + 'X') @('RegistryA')
    & $unknownCommand
}
'@
    $sourcePath = Join-Path $temporary 'src/collectors/SystemSecurity/WindowsDefender.ps1'
    [IO.File]::WriteAllText($sourcePath, $fixture)
    $catalog = [pscustomobject]@{ collectors = @([pscustomobject]@{ id = 'WindowsDefender'; domain = 'SystemSecurity'; function = 'Get-WinSecWindowsDefenderEvidence'; sources = @('SYNTHETIC_SOURCE'); coverage = @('SYNTHETIC_TOPIC') }) }
    $inventory = [pscustomobject]@{ itemCount = 1; items = @([pscustomobject]@{ id = 'SYNTHETIC_TOPIC_1'; collector = 'WindowsDefender'; domain = 'SystemSecurity'; evidenceTopic = 'SYNTHETIC_TOPIC' }) }
    $catalogFile = Join-Path $temporary 'catalog/collectors.json'
    $inventoryFile = Join-Path $temporary 'catalog/evidence-inventory.json'
    Write-Json $catalog $catalogFile; Write-Json $inventory $inventoryFile
    $synthetic = & $generator -SourceRoot $temporary
    Check (-not (Test-Path -LiteralPath $sentinel)) 'MALICIOUS_TOP_LEVEL_AND_FUNCTION_EXPRESSIONS_NEVER_EXECUTED'
    Check ($synthetic.collectors[0].objectSelections[0].names.Count -eq 2) 'NAMED_LITERAL_ARGUMENTS'
    Check ($synthetic.collectors[0].objectSelections[1].resolution -ceq 'UNRESOLVED_EXPRESSION') 'SUBEXPRESSION_NOT_EVALUATED'
    Check ($synthetic.collectors[0].registrySelections[0].pathResolution -ceq 'UNRESOLVED_EXPRESSION') 'CONCATENATION_NOT_EVALUATED'
    Check ($synthetic.collectors[0].unresolvedInvocations.Count -eq 1) 'DYNAMIC_COMMAND_NOT_EXECUTED'
    Check ($synthetic.collectors[0].deep.implementation -ceq 'REVIEW_REQUIRED') 'DEEP_USAGE_IS_NOT_ASSUMED_TO_IMPLEMENT_DIFFERENT_MODE'
    $catalog.collectors[0].coverage = @('WRONG'); Write-Json $catalog $catalogFile
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_TOPIC_COVERAGE'
    $catalog.collectors[0].coverage = @('SYNTHETIC_TOPIC')
    $catalog.collectors += $catalog.collectors[0]; Write-Json $catalog $catalogFile
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_CATALOG_IDS'
    $catalog.collectors = @($catalog.collectors[0]); $catalog.collectors[0].id = '../Escape'; Write-Json $catalog $catalogFile
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_CATALOG_IDENTITY'
    $catalog.collectors[0].id = 'WindowsDefender'; Write-Json $catalog $catalogFile
    $inventory.items[0].collector = 'Unknown'; Write-Json $inventory $inventoryFile
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_TOPIC_COVERAGE'
    $inventory.items[0].collector = 'WindowsDefender'; $inventory.itemCount = 2; Write-Json $inventory $inventoryFile
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_INVENTORY_IDS'
    $inventory.itemCount = 1; Write-Json $inventory $inventoryFile
    [IO.File]::WriteAllText($sourcePath, 'function Wrong {}')
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_FUNCTION_MISMATCH:WindowsDefender'
    [IO.File]::WriteAllText($sourcePath, 'function {')
    Fails { & $generator -SourceRoot $temporary } 'PREPARATION_PARSE_ERROR:WindowsDefender'
    if ($Report) {
        Write-Json ([ordered]@{ kind = 'OFFLINE_SYNTHETIC_TEST_REPORT'; runtime = $PSVersionTable.PSVersion.ToString(); edition = $PSVersionTable.PSEdition; bits = [IntPtr]::Size * 8; checks = $checks.Count; passed = $true; nativeQueriesExecuted = $false; cases = @($checks.ToArray()) }) $Report
    }
    Write-Output ('PASS: ' + $checks.Count + ' offline collection preparation checks; ' + $PSVersionTable.PSVersion)
} finally {
    [Environment]::SetEnvironmentVariable('WINSEC_PREPARATION_SENTINEL', $previousSentinel, 'Process')
    if (Test-Path -LiteralPath $temporary) {
        $actual = (Resolve-Path -LiteralPath $temporary).ProviderPath
        $parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')
        if ([IO.Path]::GetDirectoryName($actual) -ine $parent -or [IO.Path]::GetFileName($actual) -notmatch '^winsec-preparation-test-[a-f0-9]{32}$') { throw 'TEST_CLEANUP_TARGET' }
        Remove-Item -LiteralPath $actual -Recurse -Force
    }
}
