[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/Common.ps1')
. (Join-Path $root 'src/collectors/SystemSecurity/WindowsFirewall.ps1')
. (Join-Path $root 'tools/FirewallValidation.Helpers.ps1')
$cases=New-Object 'System.Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$cases.Add(@{name=$Name;passed=$true})}
$getterRecord=[pscustomobject]@{}
$getterRecord | Add-Member ScriptProperty Service {throw 'PRIVATE_GETTER_DETAIL'}
$getterRejected=$false
try {$null=Get-WinSecFirewallNativeField $getterRecord Service} catch {$getterRejected=$_.Exception.Message -ceq 'LAB_PROPERTY_READ_FAILED'}
Check $getterRejected 'PROBE_GETTER_FAILURE_IS_NOT_PROVIDER_NULL_AND_REDACTS_DETAIL'
$script:Scenario='SUCCESS';$script:Calls=New-Object 'System.Collections.Generic.List[string]'
function Invoke-MockFirewallSource {
    param([string]$Name,[string]$PolicyStore)
    [void]$script:Calls.Add($Name+':'+$PolicyStore)
    if ($script:Scenario -eq 'ALL_FAILED' -or ($script:Scenario -eq 'PARTIAL' -and $Name -eq 'ports')) {throw 'SYNTHETIC_QUERY_FAILURE'}
    if ($script:Scenario -eq 'EMPTY') {return}
    if ($Name -eq 'profiles') {return [pscustomobject]@{Name='Domain';Enabled='True';DefaultInboundAction='Block'}}
    if ($Name -eq 'rules') {return [pscustomobject]@{Name='SYNTHETIC_RULE';Action='FutureAction';PolicyStoreSourceType='Local';PolicyStoreSource='PersistentStore';Unexpected='MUST_NOT_BE_SERIALIZED'}}
    if ($Name -eq 'interfaces') {return [pscustomobject]@{InstanceID='SYNTHETIC_INTERFACE';InterfaceType='Any';Unexpected='MUST_NOT_BE_SERIALIZED'}}
    return [pscustomobject]@{InstanceID='SYNTHETIC_FILTER';Protocol='TCP';LocalPort=@('443');LocalAddress=@('Any');Program='SYNTHETIC_PROGRAM';Service='SYNTHETIC_SERVICE'}
}
function Get-NetFirewallProfile {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'profiles' $PolicyStore}
function Get-NetFirewallRule {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'rules' $PolicyStore}
function Get-NetFirewallPortFilter {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'ports' $PolicyStore}
function Get-NetFirewallAddressFilter {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'addresses' $PolicyStore}
function Get-NetFirewallApplicationFilter {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'application' $PolicyStore}
function Get-NetFirewallServiceFilter {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'service' $PolicyStore}
function Get-NetFirewallInterfaceTypeFilter {param($PolicyStore,$ErrorAction) Invoke-MockFirewallSource 'interfaces' $PolicyStore}

$standard=Get-WinSecWindowsFirewallEvidence
$standardCalls=@($script:Calls.ToArray());$script:Calls.Clear()
$deep=Get-WinSecWindowsFirewallEvidence -Deep
Check ($standard.status -eq 'COMPLETED') 'LEGACY_SUCCESS'
Check (($standardCalls -join '|') -ceq 'profiles:ActiveStore|rules:ActiveStore|ports:ActiveStore|addresses:ActiveStore|application:ActiveStore|service:ActiveStore') 'STANDARD_QUERIES_SIX_ACTIVE_STORE_SOURCES'
Check (($script:Calls.ToArray() -join '|') -ceq (($standardCalls+@('interfaces:ActiveStore')) -join '|')) 'DEEP_ADDS_ONE_ACTIVE_STORE_QUERY'
Check ($standard.data.Count -eq 6 -and -not $standard.data.Contains('interfaceTypeFilters') -and
    $deep.data.Count -eq 7 -and $deep.status -ceq $standard.status -and $deep.warnings.Count -eq $standard.warnings.Count) 'DEEP_PRESERVES_SHARED_SOURCE_STATUS'
Check (($deep.sources -join '|') -ceq (($standard.sources+@('Get-NetFirewallInterfaceTypeFilter')) -join '|')) 'DEEP_DECLARATION_IDENTIFIES_EXTRA_SOURCE'
foreach ($key in $standard.data.Keys) {
    Check ((ConvertTo-Json -InputObject $standard.data[$key] -Depth 12 -Compress) -ceq
        (ConvertTo-Json -InputObject $deep.data[$key] -Depth 12 -Compress)) ('DEEP_PRESERVES_SHARED_PAYLOAD_'+$key)
}
$interfaces=$deep.data.interfaceTypeFilters
Check ($interfaces -is [array] -and $interfaces.Count -eq 1 -and
    ($interfaces[0].Keys -join '|') -ceq 'InstanceID|InterfaceType' -and
    $interfaces[0].InstanceID -ceq 'SYNTHETIC_INTERFACE' -and $interfaces[0].InterfaceType -ceq 'Any') 'DEEP_INTERFACE_TYPE_ALLOWLIST_AND_VALUES'
Check ($standard.data.rules[0].Action -eq 'FutureAction') 'LEGACY_UNKNOWN_ENUM_RETAINED_WITHOUT_INTERPRETATION'
Check (-not $standard.data.rules[0].Contains('Unexpected')) 'LEGACY_ALLOWLIST_EXCLUDES_UNKNOWN_FIELD'
Check ($standard.data.portFilters[0].InstanceID -eq 'SYNTHETIC_FILTER') 'LEGACY_FILTER_ID_PRESERVED'
Check (-not $standard.data.rules[0].Contains('bindings')) 'LEGACY_DOES_NOT_INVENT_BINDINGS'
$script:Scenario='PARTIAL';$partial=Get-WinSecWindowsFirewallEvidence
Check ($partial.status -eq 'PARTIAL') 'FAILED_SUBSOURCE_PRODUCES_PARTIAL'
Check ($partial.warnings.Count -eq 1) 'FAILED_SUBSOURCE_WARNING_RETAINED'
Check ($partial.warnings[0] -like 'Get-NetFirewallPortFilter: *' -and
    $partial.warnings[0] -notmatch 'SYNTHETIC_QUERY_FAILURE') 'FAILED_SUBSOURCE_REPORTS_ORIGIN_WITHOUT_RAW_DETAIL'
Check ($partial.data.rules.Count -eq 1 -and -not $partial.data.Contains('portFilters')) 'SUCCESSFUL_SOURCES_SURVIVE_PARTIAL_FAILURE'
$script:Scenario='ALL_FAILED';$failed=Get-WinSecWindowsFirewallEvidence
Check ($failed.status -eq 'ERROR' -and $failed.warnings.Count -eq 6) 'ALL_FAILED_IS_ERROR'
$script:Scenario='EMPTY';$empty=Get-WinSecWindowsFirewallEvidence
Check ($empty.status -eq 'COMPLETED' -and $empty.warnings.Count -eq 0) 'EMPTY_SUCCESS_IS_NOT_QUERY_FAILURE'
Check ($empty.data.rules.Count -eq 0 -and $empty.data.portFilters.Count -eq 0) 'EMPTY_ARRAYS_PRESERVED'

$rule=[pscustomobject]@{Name='SYNTHETIC_RULE';PolicyStoreSourceType='Local';PolicyStoreSource='PersistentStore'}
$filter=[pscustomobject]@{InstanceID='SYNTHETIC_FILTER'}
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @($rule)) -eq 'API_ASSOCIATION_CONFIRMED') 'FORWARD_AND_REVERSE_ASSOCIATION'
Check ((Get-WinSecFirewallAssociationResult $rule @() @()) -eq 'ASSOCIATION_ABSENT') 'ASSOCIATION_ABSENT'
Check ((Get-WinSecFirewallAssociationResult $rule @($filter,$filter) @($rule)) -eq 'ASSOCIATION_AMBIGUOUS') 'ASSOCIATION_AMBIGUOUS'
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @()) -eq 'REVERSE_ASSOCIATION_ABSENT') 'REVERSE_ASSOCIATION_ABSENT'
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @($rule,$rule)) -eq 'REVERSE_ASSOCIATION_AMBIGUOUS') 'REVERSE_ASSOCIATION_AMBIGUOUS'
$other=[pscustomobject]@{Name='OTHER';PolicyStoreSourceType='Local';PolicyStoreSource='PersistentStore'}
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @($other)) -eq 'REVERSE_IDENTITY_MISMATCH') 'NO_ASSOCIATION_BY_POSITION'
$other.Name=$rule.Name;$other.PolicyStoreSource='OTHER'
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @($other)) -eq 'REVERSE_ORIGIN_MISMATCH') 'ORIGIN_MISMATCH'
$other=[pscustomobject]@{Name=$rule.Name}
Check ((Get-WinSecFirewallAssociationResult $rule @($filter) @($other)) -eq 'API_ASSOCIATION_CONFIRMED_ORIGIN_UNAVAILABLE') 'MISSING_ORIGIN_IS_NOT_INFERRED'
Check ((Get-WinSecFirewallAssociationResult $rule @([pscustomobject]@{}) @($rule)) -eq 'IDENTITY_UNAVAILABLE') 'MISSING_NATIVE_FILTER_ID'
Check ((Get-WinSecFirewallLimitState 11 10 0 60) -eq 'ITEM_LIMIT') 'ITEM_LIMIT'
Check ((Get-WinSecFirewallLimitState 10 10 0 60) -eq 'WITHIN_LIMIT') 'EXACT_ITEM_LIMIT_IS_NOT_TRUNCATION'
Check ((Get-WinSecFirewallLimitState 1 10 60 60) -eq 'TIME_LIMIT') 'COOPERATIVE_TIME_LIMIT'
Check ((Get-WinSecFirewallLimitState 1 10 0 60 101 100) -eq 'BYTE_LIMIT') 'BYTE_LIMIT'

$stats=@{};$record=[pscustomobject]@{Name='PRIVATE_SENTINEL';Enabled=$true;Empty=$null;Ports=@('PRIVATE_SENTINEL');Future=[version]'1.0'}
Add-WinSecFirewallTypeObservation $stats 'test' $record @('Name','Enabled','Empty','Ports','Missing')
Check ($stats.test.fields.Missing.absent -eq 1 -and $stats.test.fields.Empty.null -eq 1) 'NULL_AND_ABSENT_DISTINCT'
Check ($stats.test.fields.Enabled.clrTypes['System.Boolean'] -eq 1) 'NATIVE_CLR_TYPE_OBSERVED'
Check ((ConvertTo-Json $stats -Depth 15 -Compress) -notmatch 'PRIVATE_SENTINEL') 'AGGREGATE_REPORT_CONTAINS_NO_VALUES'
Add-WinSecFirewallTypeObservation $stats 'enum' ([pscustomobject]@{Action='FutureAction'}) @('Action') @{Action=@('Allow','Block')}
Check ($stats.enum.fields.Action.otherRepresentations -eq 1) 'UNKNOWN_TOKEN_COUNTED_WITHOUT_LEAKING_VALUE'
Check ((ConvertTo-Json $stats -Depth 15 -Compress) -notmatch 'FutureAction') 'UNKNOWN_TOKEN_VALUE_NOT_EXPORTED'
Add-WinSecFirewallTypeObservation $stats 'nul' ([pscustomobject]@{Action=('Allow'+[char]0)}) @('Action') @{Action=@('Allow')}
Check ($stats.nul.fields.Action.otherRepresentations -eq 1 -and $stats.nul.fields.Action.admittedTokensObserved.Count -eq 0) 'CONTROL_CHARACTER_IS_NOT_A_WHITELISTED_TOKEN'
Check ($stats.test.fields.Ports.arrayMinLength -eq 1 -and $stats.test.fields.Ports.arrayMaxLength -eq 1 -and $stats.test.fields.Ports.arrayElementTypes['System.String'] -eq 1) 'ARRAY_SHAPE_OBSERVED_WITHOUT_VALUES'
Add-WinSecFirewallTypeObservation $stats 'cim' ([pscustomobject]@{CimInstanceProperties=@([pscustomobject]@{Name='ExtraProperty';CimType='String';Value='PRIVATE_SENTINEL'})}) @()
Check ($stats.cim.declaredCimTypes.ExtraProperty -eq 'String') 'EXTRA_CIM_DECLARED_TYPE_DISCOVERED'
Check ((ConvertTo-Json $stats -Depth 15 -Compress) -notmatch 'PRIVATE_SENTINEL') 'CIM_EXTRA_VALUES_NOT_EXPORTED'
foreach ($case in @(@{authorized=$false;expected='LAB_AUTHORIZATION_REQUIRED';host='SYNTHETIC'},@{authorized=$true;expected='EXPLICIT_AUTHORIZED_HOST_REQUIRED';host=''},@{authorized=$true;expected='AUTHORIZED_HOST_MISMATCH';host='OTHER'})) {
    $rejected=$false;try {Assert-WinSecFirewallLabHost -AuthorizedLab:$case.authorized -AuthorizedHost $case.host -CurrentHost 'SYNTHETIC'} catch {$rejected=$_.Exception.Message -eq $case.expected}
    Check $rejected $case.expected
}
Assert-WinSecFirewallLabHost -AuthorizedLab -AuthorizedHost 'synthetic' -CurrentHost 'SYNTHETIC'
Check $true 'EXPLICIT_HOST_MATCH_CASE_INSENSITIVE'
foreach ($case in @(@{version='7.6.9';bits=64},@{version='5.1';bits=32})) {
    $rejected=$false
    try {Assert-WinSecFirewallLabRuntime -Version $case.version -ProcessBitness $case.bits} catch {$rejected=$_.Exception.Message -like ('LAB_REQUIRES_WINDOWS_POWERSHELL51_X64: detected PowerShell '+$case.version+', '+$case.bits+'-bit*')}
    Check $rejected ('RUNTIME_DIAGNOSTIC_'+$case.version+'_'+$case.bits)
}
Assert-WinSecFirewallLabRuntime -Version '5.1.22621.6133' -ProcessBitness 64
Check $true 'WINDOWS_POWERSHELL51_X64_ACCEPTED'
$size=Get-WinSecFirewallPrimitiveSize $record @('Name','Enabled','Empty','Ports','Future')
Check ($size.bytes -gt 0 -and $size.complexFieldsOmitted -eq 1) 'COMPLEX_OBJECT_IS_NOT_SERIALIZED'
$native=[uri]'https://example.invalid/SYNTHETIC'
Check ((Get-WinSecFirewallNativeField $native 'Scheme') -eq 'https') 'ADAPTED_DOTNET_PROPERTIES_ARE_READABLE'
try {throw [UnauthorizedAccessException]::new('SYNTHETIC')} catch {$code=Get-WinSecFirewallFailureCode $_}
Check ($code -eq 'ACCESS_DENIED') 'ACCESS_DENIED_DISTINCT'
try {throw 'SYNTHETIC'} catch {$code=Get-WinSecFirewallFailureCode $_}
Check ($code -eq 'QUERY_FAILED') 'GENERIC_QUERY_FAILURE'
$watch=[Diagnostics.Stopwatch]::StartNew()
try {Invoke-WinSecFirewallReadOperation -Operation Rules -PolicyStore ActiveStore -Stopwatch $watch -TimeLimitSeconds 0;throw 'Expected cooperative timeout.'} catch {$code=Get-WinSecFirewallFailureCode $_}
Check ($code -eq 'TIME_LIMIT') 'EXPIRED_BUDGET_STOPS_BEFORE_NATIVE_QUERY'

$tokens=$null;$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'tools/Invoke-WinSecFirewallLabProbe.ps1'),[ref]$tokens,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0) 'LAB_PROBE_PARSES'
$helperAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'tools/FirewallValidation.Helpers.ps1'),[ref]$tokens,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0) 'LAB_HELPERS_PARSE'
$commands=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)) + @($helperAst.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true))
$forbidden=@($commands | Where-Object {$_.GetCommandName() -match '(^|\\)(Set|Enable|Disable|Remove|New-Net|Invoke-Command|Enter-PSSession|Start-Process)'})
Check ($forbidden.Count -eq 0) 'NO_CONFIGURATION_REMOTING_OR_ELEVATION_COMMANDS'
Check (@($commands.CommandElements | Where-Object {$_.Extent.Text -match '^-(CimSession|ComputerName|Credential)$'}).Count -eq 0) 'NO_REMOTE_PARAMETERS'
$probe=Get-Content -LiteralPath (Join-Path $root 'tools/Invoke-WinSecFirewallLabProbe.ps1') -Raw
Check ($probe.IndexOf('Initialize-WinSecExecution -NonInteractive') -lt $probe.IndexOf('$os=Assert-WinSecWindows11')) 'CENTRAL_ADMIN_GUARD_BEFORE_OS_QUERY'
Check ($probe.IndexOf('$os=Assert-WinSecWindows11') -lt $probe.IndexOf('Get-Command')) 'WINDOWS11_GUARD_BEFORE_PROVIDER_DISCOVERY'
Check ($probe.IndexOf('Assert-WinSecFirewallLabHost -AuthorizedLab:') -lt $probe.IndexOf('Initialize-WinSecExecution -NonInteractive')) 'EXPLICIT_HOST_GUARD_BEFORE_NATIVE_PREFLIGHT'

# Execute the exact lab orchestration block with fake guards and providers.
# Every source is replaced before the block can reach NetSecurity.
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
$worker=@($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.ScriptBlockAst] -and
    $null -ne $node.ParamBlock -and $node.ParamBlock.Parameters.Count -eq 6 -and
    $node.ParamBlock.Parameters[0].Name.VariablePath.UserPath -eq 'helpers'
},$true))[0].GetScriptBlock()
function Invoke-SimulatedProbe {
    param($Worker,[string]$Helpers,[string]$Scenario,[string]$StoreOrder='ActiveFirst')
    $script:ProbeScenario=$Scenario;$script:ProbeCalls=0;$script:OsGuardCalls=0
    function Initialize-WinSecExecution {
        param([switch]$NonInteractive,$Parameters)
        if (-not $NonInteractive) {throw 'Synthetic guard requires automation.'}
        if ($script:ProbeScenario -eq 'NO_ADMIN') {throw 'SYNTHETIC_ADMIN_REQUIRED'}
        return $true
    }
    function Assert-WinSecWindows11 {
        $script:OsGuardCalls++
        return [pscustomobject]@{Edition='SYNTHETIC';Build=26100;UBR=$null;DisplayVersion='SYNTHETIC';Arch='X64';InstallationType='Client';Status='COMPLETED';Warnings=@()}
    }
    function Get-WinSecTechnicalPackage {
        param($Root)
        $groups=@(foreach ($id in @('fwProfiles','fwRules','fwPorts','fwAddresses','fwApplication','fwService')) {@{sourceId=$id;fields=@{Name=@{};InstanceID=@{};Action=@{}}}})
        return @{Digest=('0'*64);Catalogs=@{WindowsFirewall=@{properties=@()}};Documents=@{'legacy-layouts.json'=@{WindowsFirewall=@{groups=$groups}}}}
    }
    function Get-Command {
        param([string]$Name,$ErrorAction)
        if ($Name -notlike 'NetSecurity\*') {throw 'Unexpected command discovery in simulation.'}
        return @{ModuleName='NetSecurity';Module=@{Version=[version]'1.0'};Parameters=@{TracePolicyStore=@{}};ParameterSets=@()}
    }
    & $Worker $Helpers 'SYNTHETIC_PACKAGE' 'Standard' 1 60 $StoreOrder
}
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-firewall-pilot-'+[guid]::NewGuid().ToString('N')+'.ps1')
$mockSource=@'
function Invoke-WinSecFirewallReadOperation {
    param($Operation,$PolicyStore,$Rule,$Filter,[switch]$Trace,$Stopwatch,$TimeLimitSeconds)
    $script:ProbeCalls++
    if ($Operation -eq 'Profiles') {
        if ($script:ProbeScenario -in @('PROFILE_FAILURE','ALL_FAILURE')) {throw [UnauthorizedAccessException]::new('PRIVATE_SENTINEL')}
        if ($script:ProbeScenario -eq 'EMPTY') {return}
        return [pscustomobject]@{Name='Public'}
    }
    $r=[pscustomobject]@{Name='PRIVATE_SENTINEL';Action='Allow';PolicyStoreSourceType='Local';PolicyStoreSource='PRIVATE_ORIGIN'}
    if ($Operation -eq 'Rules') {
        if ($script:ProbeScenario -eq 'ALL_FAILURE') {throw 'PRIVATE_SENTINEL'}
        if ($script:ProbeScenario -eq 'EMPTY') {return}
        return @($r,$r)
    }
    if ($Operation -like 'Reverse*') {return $r}
    if ($Operation -eq 'Ports' -and $script:ProbeScenario -eq 'FILTER_FAILURE') {throw [UnauthorizedAccessException]::new('PRIVATE_SENTINEL')}
    return [pscustomobject]@{InstanceID='PRIVATE_SENTINEL'}
}
'@
try {
    $helperPath=(Join-Path $root 'tools/FirewallValidation.Helpers.ps1').Replace("'","''")
    [IO.File]::WriteAllText($temporary,(". '"+$helperPath+"'"+[Environment]::NewLine+$mockSource),[Text.UTF8Encoding]::new($false))
    $simulated=Invoke-SimulatedProbe $worker $temporary 'SUCCESS'
    Check ($simulated.measurements.Count -eq 2) 'PROBE_KEEPS_STORES_SEPARATE'
    $reverseOrder=Invoke-SimulatedProbe $worker $temporary 'SUCCESS' 'PersistentFirst'
    Check ($reverseOrder.measurements[0].policyStore -ceq 'PersistentStore' -and $reverseOrder.measurements[1].policyStore -ceq 'ActiveStore') 'PROBE_MEASUREMENT_ORDER_CAN_ALTERNATE_WITHOUT_NEW_SOURCES'
    Check ($simulated.measurements[0].rulesObserved -eq 1 -and $simulated.measurements[0].limitState -eq 'ITEM_LIMIT') 'PROBE_BOUNDED_SAMPLE_DIAGNOSES_TRUNCATION'
    $ruleQuery=@($simulated.measurements[0].stageTimings.nativeQueries | Where-Object {$_.operation -eq 'Rules'})[0]
    Check ($ruleQuery.returned -le $simulated.measurements[0].sampleLimit) 'PROBE_DOES_NOT_CONSUME_AN_EXTRA_LOOKAHEAD_RULE'
    Check ($simulated.measurements[0].status -eq 'PARTIAL') 'PROBE_TRUNCATION_IS_PARTIAL'
    Check ($simulated.measurements[0].associations.API_ASSOCIATION_CONFIRMED -eq 4) 'PROBE_CHECKS_ALL_FOUR_REVERSE_ASSOCIATIONS'
    Check ($simulated.measurements[0].stageTimings.nativeQueries.Count -eq 10) 'PER_QUERY_TIMING_INCLUDES_FORWARD_AND_REVERSE'
    Check ($simulated.measurements[0].associationLedger.Count -eq 4 -and $simulated.measurements[0].associationLedger[0].forwardQueryIndex -eq 2 -and $simulated.measurements[0].associationLedger[0].reverseQueryIndex -eq 3) 'ASSOCIATION_LEDGER_LINKS_API_CALLS_WITHOUT_NATIVE_IDS'
    Check ($null -eq $simulated.measurements[0].stageTimings.canonicalNormalizationMs -and $simulated.measurements[0].stageTimings.canonicalProcessingState -eq 'NOT_IMPLEMENTED_NOT_RUN') 'NO_FABRICATED_NORMALIZATION_TIMING'
    Check ($simulated.measurements[0].tracePolicyStore -and -not $simulated.measurements[1].tracePolicyStore) 'TRACE_ONLY_FOR_ACTIVE_STORE'
    Check ((ConvertTo-Json $simulated -Depth 35 -Compress) -notmatch 'PRIVATE_SENTINEL|PRIVATE_ORIGIN') 'PROBE_REPORT_REDACTS_NATIVE_IDENTIFIERS'
    $simulated=Invoke-SimulatedProbe $worker $temporary 'PROFILE_FAILURE'
    Check ($simulated.measurements[0].profilesQueryStatus -eq 'FAILED' -and $simulated.measurements[0].rulesObserved -eq 1) 'PROBE_PROFILE_FAILURE_DOES_NOT_DROP_RULES'
    Check ($simulated.measurements[0].failures['fwProfiles:ACCESS_DENIED'] -eq 1) 'PROBE_FAILURE_HAS_SOURCE_AND_SAFE_CODE'
    Check ($simulated.measurements[0].stageTimings.nativeQueries[0].status -eq 'FAILED' -and $simulated.measurements[0].stageTimings.nativeQueries[0].failureCode -eq 'ACCESS_DENIED') 'FAILED_QUERY_TIMING_RETAINS_SAFE_DIAGNOSTIC'
    $simulated=Invoke-SimulatedProbe $worker $temporary 'FILTER_FAILURE'
    Check ($simulated.measurements[0].associationLedger[0].outcome -eq 'ASSOCIATION_QUERY_FAILED' -and $simulated.measurements[0].status -eq 'PARTIAL') 'FAILED_FILTER_ASSOCIATION_REMAINS_TRACEABLE'
    $simulated=Invoke-SimulatedProbe $worker $temporary 'EMPTY'
    Check ($simulated.measurements[0].status -eq 'COMPLETED' -and $simulated.measurements[0].rulesObserved -eq 0 -and $simulated.measurements[0].failures.Count -eq 0) 'PROBE_EMPTY_SUCCESS_IS_NOT_FAILED_QUERY'
    $simulated=Invoke-SimulatedProbe $worker $temporary 'ALL_FAILURE'
    Check ($simulated.measurements[0].status -eq 'ERROR') 'PROBE_ALL_SOURCES_FAILED_IS_ERROR'
    $rejected=$false
    try {$null=Invoke-SimulatedProbe $worker $temporary 'NO_ADMIN'} catch {$rejected=$_.Exception.Message -eq 'SYNTHETIC_ADMIN_REQUIRED'}
    Check ($rejected -and $script:ProbeCalls -eq 0 -and $script:OsGuardCalls -eq 0) 'PROBE_ADMIN_REJECTION_PREVENTS_ALL_QUERIES'
} finally {
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-firewall-pilot-*.ps1') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Force}
}
if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),((@{runtime=$PSVersionTable.PSVersion.ToString();processBitness=([IntPtr]::Size*8);cases=@($cases.ToArray());liveQueriesPerformed=$false;canonicalWriterActivated=$false} | ConvertTo-Json -Depth 20)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
Write-Output ('PASS: '+$cases.Count+' simulated Firewall pilot checks; no native queries')
