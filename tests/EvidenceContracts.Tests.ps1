[CmdletBinding()]
param([string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-contract-test-'+[guid]::NewGuid().ToString('N'))
$cases=New-Object 'System.Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$cases.Add(@{name=$Name;passed=$true})}
function Clone {
    param($Value)
    $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'}
    return ((ConvertTo-Json -InputObject $Value -Depth 70) | ConvertFrom-Json @options)
}
try {
    $f=New-TechnicalFixture $temporary
    Check (Test-WinSecEvidenceContract $f.Document $f.Manifest $f.Package).valid 'VALID_SYNTHETIC_CONTRACT'
    $changes=[ordered]@{
        MISSING_VALUE_WITHOUT_STATE={param($d) $d.data.rules.items[0].values.PSObject.Properties.Remove('action')}
        SOURCE_REFERENCE_MISSING={param($d) $d.data.rules.sourceRef='absent'}
        FIELD_SOURCE_REFERENCE_MISSING={param($d) $d.data.rules.fieldSources.'windows.firewall.rule.localPorts'='absent'}
        DUPLICATE_ENTITY_KEY={param($d) $d.data.rules.items=@($d.data.rules.items[0],$d.data.rules.items[0]);$d.data.rules.completeness.returned=2;$d.data.rules.completeness.knownTotal=2}
        INVALID_INTERVAL={param($d) $d.sourceRuns.fwRules.finishedAtUtc='2020-01-01T00:00:00Z'}
        CROSS_RUN_CONTEXT={param($d) $d.runId='ffffffffffffffffffffffffffffffff'}
        CROSS_RUN_QUERY={param($d) $d.sourceRuns.fwRules.runId='ffffffffffffffffffffffffffffffff'}
        UNKNOWN_ENUM_WITHOUT_QUALITY={param($d) $d.data.rules.items[0].values.action='FutureAction'}
        TRUNCATION_REQUIRES_PARTIAL={param($d) $d.data.rules.completeness.truncated=$true}
        INCONSISTENT_COUNTS={param($d) $d.data.rules.completeness.returned=0}
        INCOMPLETE_NOT_DECLARED={param($d) $d.data.rules.completeness.knownTotal=2}
        ASSOCIATION_PROVENANCE_MISSING={param($d) $d.data.rules.items[0].bindings.fwPorts.inputEntityId='bad'}
        ASSOCIATION_METHOD_GUESSED={param($d) $d.data.rules.items[0].bindings.fwPorts.method='NameMatch'}
        SCOPE_MISSING={param($d) $d.sourceRuns.fwRules.scopeRef='unknown'}
        REMOTE_STORE_FORBIDDEN={param($d) $d.sourceRuns.fwRules.parameters.PolicyStore='remote.example\policy'}
        SOURCE_REFERENCE_CYCLE={param($d) $d.sourceRuns.fwRules | Add-Member inputSourceRef fwPorts}
        UNCATALOGED_FIELD={param($d) $d.data.rules.items[0].values | Add-Member unknown 'SYNTHETIC'}
        SENSITIVE_VALUE={param($d) $d.warnings=@(@{code='TEST';message='password=SYNTHETIC_SECRET'})}
        SENSITIVE_FIELD={param($d) $d.data.rules.items[0].values | Add-Member recoveryKey 'SYNTHETIC'}
        VALUE_FROM_FAILED_SOURCE={param($d) $d.sourceRuns.fwRules.status='FAILED'}
        UNAUTHORIZED_LEGACY_FIELD={param($d) $d.data.rules.items[0].legacyRemainder.fwRules | Add-Member Password 'SYNTHETIC'}
        COMPLETE_WITH_PARTIAL_EVIDENCE={param($d) $d.data.rules.state.quality='PARTIAL'}
        CONTRACT_VERSION_MISMATCH={param($d) $d.contractRef.version='99.0.0'}
        PACKAGE_DIGEST_MISMATCH={param($d) $d.catalogRef.sha256='0'*64}
        INVALID_BINDING_INTERVAL={param($d) $d.data.rules.items[0].bindings.fwPorts | Add-Member startedAtUtc '2020-01-01T00:00:00Z';$d.data.rules.items[0].bindings.fwPorts | Add-Member finishedAtUtc '2020-01-01T00:00:01Z'}
        ROW_SOURCE_REFERENCE_MISSING={param($d) $d.data.rules.items[0] | Add-Member fieldSources @{'windows.firewall.rule.localPorts'='absent'}}
        UNAUTHORIZED_EXTENSION={param($d) $d | Add-Member extensions @{'example.unknown'=@{value='SYNTHETIC'}}}
    }
    foreach ($name in $changes.Keys) {
        $d=Clone $f.Document;& $changes[$name] $d
        $result=Test-WinSecEvidenceSemantics $d (Clone $f.Manifest) $f.Package
        Check (-not $result.valid) $name
        Check (@($result.errors | Where-Object {$_.code -eq 'MALFORMED_CONTRACT'}).Count -eq 0) ($name+'_DIAGNOSED')
    }
    $d=Clone $f.Document;$d.data.rules.items[0].values.PSObject.Properties.Remove('action');$d.data.rules.completeness.returned=0
    $first=(Test-WinSecEvidenceSemantics $d $f.Manifest $f.Package).errors | ConvertTo-Json -Depth 10 -Compress
    $second=(Test-WinSecEvidenceSemantics (Clone $d) (Clone $f.Manifest) $f.Package).errors | ConvertTo-Json -Depth 10 -Compress
    Check ($first -ceq $second) 'DETERMINISTIC_SEMANTIC_DIAGNOSTICS'
    $d=Clone $f.Document;$d.data.rules.items[0].values.action='FutureAction'
    $d.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.action' @{availability='COLLECTED';quality='UNINTERPRETED';reason='UNKNOWN_ENUM'}
    $d.data.rules.state.quality='PARTIAL';$d.status='PARTIAL';$d.warnings=@(@{code='UNKNOWN_ENUM';message='Synthetic future enum.'})
    Check (Test-WinSecEvidenceSemantics $d $f.Manifest $f.Package).valid 'UNKNOWN_ENUM_RETAINED_WITH_QUALITY'
    $d=Clone $f.Document;$d.data.rules.items[0].values.action=$false
    Check (-not (Test-WinSecEvidenceStructure $d $f.Package).valid) 'STRUCTURAL_TYPE_REJECTED_SEPARATELY'
    $d=Clone $f.Document;$m=Clone $f.Manifest;$m.execution.PSObject.Properties.Remove('processArchitecture')
    Check (-not (Test-WinSecEvidenceSemantics $d $m $f.Package).valid) 'MISSING_HISTORICAL_EXECUTION_CONTEXT'
    foreach ($reason in @('ASSOCIATION_ABSENT','ASSOCIATION_AMBIGUOUS','ASSOCIATION_QUERY_FAILED')) {
        $d=Clone $f.Document;$d.data.rules.items[0].values.PSObject.Properties.Remove('ports');$d.data.rules.items[0].bindings.PSObject.Properties.Remove('fwPorts')
        $availability=switch ($reason) {'ASSOCIATION_ABSENT' {'ABSENT'} 'ASSOCIATION_AMBIGUOUS' {'INVALID_DATA'} default {'QUERY_FAILED'}}
        $d.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.localPorts' @{availability=$availability;quality='UNKNOWN';reason=$reason;sourceRef='fwPorts'}
        $d.status='PARTIAL';$d.data.rules.state.quality='PARTIAL';$d.warnings=@(@{code=$reason;message='Synthetic association diagnostic.'})
        Check (Test-WinSecEvidenceSemantics $d $f.Manifest $f.Package).valid $reason
    }
    if ($PackageRoot) {
        $package=Get-WinSecTechnicalPackage -Root $PackageRoot -CatalogRef $null
        $manifest=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/manifest.json')
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PackageRoot 'examples') -Filter '*.json' -File) {
            if ($file.Name -eq 'manifest.json') {continue}
            $d=Read-WinSecContractJson $file.FullName
            $result=Test-WinSecEvidenceContract $d $manifest $package
            if (-not $result.valid) {$result | ConvertTo-Json -Depth 12 | Write-Output}
            Check $result.valid ('DESIGN_EXAMPLE_'+$file.Name)
        }
    }
    if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),((@{runtime=$PSVersionTable.PSVersion.ToString();cases=@($cases.ToArray());liveCollection='NOT_RUN'} | ConvertTo-Json -Depth 20)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$cases.Count+' reproducible contract checks')
} finally {
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-contract-test-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
