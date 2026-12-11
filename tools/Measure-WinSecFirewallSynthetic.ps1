# Offline benchmark of the existing contract/reader infrastructure, not a collector.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Report,
    [ValidateRange(0,10000)][int[]]$RuleCounts=@(0,1,10,100),
    [ValidateRange(1,10)][int]$Repetitions=3)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $root 'src/core/EvidenceReader.ps1')
$package=Get-WinSecTechnicalPackage -Root $PackageRoot
$template=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsFirewall.complete.json')
$manifest=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/manifest.json')
$rows=New-Object 'System.Collections.Generic.List[object]'
$jsonOptions=@{}
if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$jsonOptions.DateKind='String'}
foreach ($mode in @('Standard','Deep')) {
    foreach ($count in $RuleCounts) {
        foreach ($repeat in 1..$Repetitions) {
            $process=[Diagnostics.Process]::GetCurrentProcess();$process.Refresh();$before=$process.WorkingSet64;$sampledPeak=$before
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $d=(ConvertTo-Json -InputObject $template -Depth 70 -Compress) | ConvertFrom-Json @jsonOptions
            $items=New-Object 'System.Collections.Generic.List[object]'
            for ($i=0;$i -lt $count;$i++) {
                $row=(ConvertTo-Json -InputObject $template.data.rules.items[0] -Depth 30 -Compress) | ConvertFrom-Json @jsonOptions
                $row.key='SYNTHETIC-RULE-'+$i
                $row.entityId=Get-WinSecEntityId $d 'rules' $row $d.sourceRuns.fwRules
                foreach ($source in @('fwPorts','fwAddresses','fwApplication','fwService')) {
                    $row.bindings.$source.recordKey='SYNTHETIC-FILTER-'+$source+'-'+$i
                    $row.bindings.$source.inputEntityId=$row.entityId
                }
                [void]$items.Add($row)
            }
            $d.data.rules.items=@($items.ToArray())
            $d.data.rules.completeness.returned=$count;$d.data.rules.completeness.knownTotal=$count
            # Only a budget label: the legacy collector does not implement distinct modes.
            $d.data.rules.completeness.limit=if ($mode -eq 'Deep') {50000} else {10000}
            $generationMs=$watch.Elapsed.TotalMilliseconds
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $watch.Restart();$structure=Test-WinSecEvidenceStructure $d $package;$structureMs=$watch.Elapsed.TotalMilliseconds
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $watch.Restart();$semantics=Test-WinSecEvidenceSemantics $d $manifest $package;$semanticMs=$watch.Elapsed.TotalMilliseconds
            if (-not $structure.valid -or -not $semantics.valid) {throw ('Synthetic benchmark failed validation: '+(ConvertTo-Json @($structure.errors,$semantics.errors) -Depth 15 -Compress))}
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $watch.Restart();$legacy=ConvertTo-WinSecLegacyEvidence $d $manifest $package;$projectionMs=$watch.Elapsed.TotalMilliseconds
            if ($legacy.data.rules.Count -ne $count) {throw 'Synthetic projection lost rules.'}
            $watch.Restart();$json=ConvertTo-Json -InputObject $d -Depth 70 -Compress
            $bytes=[Text.Encoding]::UTF8.GetByteCount($json);$serializationMs=$watch.Elapsed.TotalMilliseconds
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            [void]$rows.Add(@{modeBudgetLabel=$mode;repetition=$repeat;rules=$count;filters=($count*4);profiles=1;generationMs=$generationMs;structuralMs=$structureMs;semanticMs=$semanticMs;projectionMs=$projectionMs;serializationMs=$serializationMs;utf8CanonicalJsonBytes=$bytes;workingSetBeforeBytes=$before;workingSetAfterBytes=$process.WorkingSet64;sampledPeakWorkingSetBytes=$sampledPeak;nativeQueryMs=$null;nativeQueryCount=0;valid=$true})
            Write-Output ('Measured synthetic '+$mode+': '+$count+' rules, repetition '+$repeat)
        }
    }
}
$result=@{reportKind='FIREWALL_SYNTHETIC_INFRASTRUCTURE_BENCHMARK';createdAtUtc=[datetime]::UtcNow.ToString('o');powerShell=@{version=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;processBitness=([IntPtr]::Size*8)};packageDigest=$package.Digest;liveQueriesPerformed=$false;windowsValidatedPromotion=$false;canonicalWriterActivated=$false;measurements=@($rows.ToArray());limitations=@('Synthetic contract rows only; no native Firewall, OS or identity queries.','Standard and Deep are proposed budget labels, not distinct implemented collector modes.','Memory is process working set sampled at phase boundaries, not an exclusive allocation or continuous peak.','p50/p95 from few repetitions are descriptive only; cold/warm runs are not separated.','No extrapolation to the proposed 10000/50000-rule or 50/200-MiB budgets.','Only aggregate measurements are written; canonical JSON remains in memory.')}
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),((ConvertTo-Json -InputObject $result -Depth 20)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
Write-Output ('PASS: '+$rows.Count+' synthetic benchmark measurements')
