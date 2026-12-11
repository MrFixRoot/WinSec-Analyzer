# Offline worker. A supervisor must enforce the wall-clock/process-memory budget.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Report,
    [string]$CoreRoot,[string]$Label='current',[ValidateRange(0,1000)][int]$Rules=100,
    [ValidateRange(1,30)][int]$Iterations=3,[ValidateRange(0,3)][int]$Warmup=1,[switch]$CountCalls)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$total=[Diagnostics.Stopwatch]::StartNew();$watch=[Diagnostics.Stopwatch]::StartNew()
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
$moduleMs=$watch.Elapsed.TotalMilliseconds
& (Get-Module WinSecAnalyzer) {
    param($packageRoot,$report,$coreRoot,$label,$rules,$iterations,$warmup,$countCalls,$moduleMs,$total)
    $watch=[Diagnostics.Stopwatch]::StartNew()
    if (-not $coreRoot) {$coreRoot=Join-Path $script:WinSecRoot 'src/core'}
    $script:WinSecPipelineCalls=@{}
    foreach ($name in @('Get-WinSecContractNames','Get-WinSecContractField','Resolve-WinSecContractPointer','Invoke-WinSecSchemaNode','ConvertTo-WinSecLegacyEvidence')) {$script:WinSecPipelineCalls[$name]=0}
    foreach ($file in @('EvidenceContract.ps1','EvidenceSemantics.ps1','EvidenceReader.ps1')) {
        $text=[IO.File]::ReadAllText((Join-Path $coreRoot $file))
        if ($file -eq 'EvidenceSemantics.ps1') {
            # Low-impact substage timing, in both variants. Included in semanticMs.
            $begin='                $identity=[string]$row.key'
            $end='                foreach ($id in @(Get-WinSecContractNames $row.fieldStates))'
            if (-not $text.Contains($begin) -or -not $text.Contains($end)) {throw 'RELATION_TIMING_ANCHORS_CHANGED'}
            $text=$text.Replace($begin,('                $relationStart=[Diagnostics.Stopwatch]::GetTimestamp()'+[Environment]::NewLine+$begin))
            $text=$text.Replace($end,('                $script:WinSecPipelineRelationTicks += [Diagnostics.Stopwatch]::GetTimestamp()-$relationStart'+[Environment]::NewLine+$end))
        }
        if ($countCalls) {
            foreach ($function in @($script:WinSecPipelineCalls.Keys)) {
                $pattern='(?m)^function '+[regex]::Escape($function)+' \{\r?\n\s*param\([^\r\n]*\)\r?\n'
                $insertion='    $script:WinSecPipelineCalls['''+$function+''']++'+[Environment]::NewLine
                $text=[regex]::Replace($text,$pattern,[Text.RegularExpressions.MatchEvaluator]{param($match) $match.Value+$insertion})
            }
        }
        . ([scriptblock]::Create($text))
    }
    $coreLoadMs=$watch.Elapsed.TotalMilliseconds
    $result=[ordered]@{kind='OFFLINE_EVIDENCE_PIPELINE';label=$label;rules=$rules;filters=($rules*4);runtime=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;processBitness=([IntPtr]::Size*8);nativeQueriesPerformed=$false;canonicalWriterActivated=$false;instrumentedCallCounts=[bool]$countCalls;moduleLoadMs=$moduleMs;coreDefinitionLoadMs=$coreLoadMs;measurements=@();status='STARTED';currentStage='package';p95MinimumSamples=20}
    function Save-Checkpoint {
        $result.elapsedMs=$total.Elapsed.TotalMilliseconds
        [IO.File]::WriteAllText([IO.Path]::GetFullPath($report),((ConvertTo-Json -InputObject $result -Depth 25)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
    }
    Save-Checkpoint
    $watch.Restart();$package=Get-WinSecTechnicalPackage -Root $packageRoot;$result.packageLoadMs=$watch.Elapsed.TotalMilliseconds;$result.packageDigest=$package.Digest
    $manifest=Read-WinSecContractJson (Join-Path $packageRoot 'examples/manifest.json')
    $document=Read-WinSecContractJson (Join-Path $packageRoot 'examples/WindowsFirewall.complete.json')
    $jsonOptions=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$jsonOptions.DateKind='String'}
    $watch.Restart();$template=ConvertTo-Json -InputObject $document.data.rules.items[0] -Depth 35 -Compress
    $items=New-Object 'System.Collections.Generic.List[object]'
    for ($i=0;$i -lt $rules;$i++) {
        $row=$template | ConvertFrom-Json @jsonOptions;$row.key='SYNTHETIC-RULE-'+$i
        $row.entityId=Get-WinSecEntityId $document 'rules' $row $document.sourceRuns.fwRules
        foreach ($source in @('fwPorts','fwAddresses','fwApplication','fwService')) {$row.bindings.$source.recordKey='SYNTHETIC-FILTER-'+$source+'-'+$i;$row.bindings.$source.inputEntityId=$row.entityId}
        [void]$items.Add($row)
    }
    $document.data.rules.items=@($items.ToArray());$document.data.rules.completeness.returned=$rules;$document.data.rules.completeness.knownTotal=$rules
    $result.syntheticPreparationMs=$watch.Elapsed.TotalMilliseconds
    $temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-pipeline-'+[guid]::NewGuid().ToString('N')+'.json')
    try {
        foreach ($ordinal in 0..($iterations+$warmup-1)) {
            $kind=if ($ordinal -eq 0) {'COLD'} elseif ($ordinal -le $warmup) {'WARMUP'} else {'WARM'}
            $sample=[ordered]@{kind=$kind;ordinal=$ordinal;rules=$rules}
            $pipeline=[Diagnostics.Stopwatch]::StartNew();$process=[Diagnostics.Process]::GetCurrentProcess();$process.Refresh();$sample.workingSetBeforeBytes=$process.WorkingSet64;$sampledPeak=$process.WorkingSet64
            $script:WinSecPipelineRelationTicks=[long]0
            foreach ($name in @($script:WinSecPipelineCalls.Keys)) {$script:WinSecPipelineCalls[$name]=0}
            $index=$null;$options=@{}
            $result.currentStage='index';Save-Checkpoint;$watch.Restart()
            if ((Get-Command Test-WinSecEvidenceStructure).Parameters.ContainsKey('Index')) {$index=New-WinSecEvidenceIndex $package $document.collector -IncludeSchema;$options.Index=$index}
            $sample.indexBuildMs=$watch.Elapsed.TotalMilliseconds
            $result.currentStage='structure';Save-Checkpoint;$watch.Restart()
            $structure=Test-WinSecEvidenceStructure $document $package @options
            $contextIssues=New-Object 'System.Collections.Generic.List[object]'
            Invoke-WinSecSchemaNode $manifest $package.Documents['schemas/manifest-context.schema.json'] 'schemas/manifest-context.schema.json' $package $contextIssues '$/manifest'
            $sample.structuralMs=$watch.Elapsed.TotalMilliseconds
            if (-not $structure.valid -or $contextIssues.Count -gt 0) {throw 'SYNTHETIC_STRUCTURE_FAILED'}
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $result.currentStage='semantics';Save-Checkpoint;$watch.Restart();$semantics=Test-WinSecEvidenceSemantics $document $manifest $package @options;$sample.semanticMs=$watch.Elapsed.TotalMilliseconds
            $sample.relationshipMs=1000.0*$script:WinSecPipelineRelationTicks/[Diagnostics.Stopwatch]::Frequency
            if (-not $semantics.valid) {throw ('SYNTHETIC_SEMANTICS_FAILED '+(ConvertTo-Json $semantics -Depth 12 -Compress))}
            $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $result.currentStage='projection';Save-Checkpoint;$watch.Restart();$legacy=ConvertTo-WinSecLegacyEvidence $document $manifest $package @options;$sample.projectionMs=$watch.Elapsed.TotalMilliseconds
            if ($legacy.data.rules.Count -ne $rules) {throw 'SYNTHETIC_PROJECTION_LOST_ROWS'}
            $result.currentStage='serialization';Save-Checkpoint;$watch.Restart();$json=ConvertTo-Json -InputObject $document -Depth 70 -Compress;$legacyJson=ConvertTo-Json -InputObject $legacy -Depth 70 -Compress;$sample.serializationMs=$watch.Elapsed.TotalMilliseconds
            $bytes=[Text.Encoding]::UTF8.GetBytes($json);$sample.jsonBytes=$bytes.Length
            $hasher=[Security.Cryptography.SHA256]::Create()
            try {$sample.canonicalSha256=[BitConverter]::ToString($hasher.ComputeHash($bytes)).Replace('-','').ToLowerInvariant();$sample.legacySha256=[BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($legacyJson))).Replace('-','').ToLowerInvariant()} finally {$hasher.Dispose()}
            $result.currentStage='disk-write';Save-Checkpoint;$watch.Restart();[IO.File]::WriteAllBytes($temporary,$bytes);$sample.diskWriteMs=$watch.Elapsed.TotalMilliseconds
            $result.currentStage='disk-read';Save-Checkpoint;$watch.Restart();$read=Read-WinSecContractJson $temporary;$sample.diskReadParseMs=$watch.Elapsed.TotalMilliseconds
            if ($read.data.rules.items.Count -ne $rules) {throw 'SYNTHETIC_DISK_READ_LOST_ROWS'}
            $sample.pipelineMs=$pipeline.Elapsed.TotalMilliseconds
            $process.Refresh();$sample.workingSetAfterBytes=$process.WorkingSet64;$sample.sampledPeakWorkingSetBytes=[Math]::Max($sampledPeak,$process.WorkingSet64)
            $sample.calls=@{};foreach ($name in $script:WinSecPipelineCalls.Keys) {$sample.calls[$name]=$script:WinSecPipelineCalls[$name]}
            $result.measurements+=@($sample);$result.currentStage='iteration-complete';Save-Checkpoint
        }
        $result.status='COMPLETED';$result.currentStage='completed';Save-Checkpoint
        Write-Output ('PASS: '+$label+' '+$rules+' rules '+$result.runtime+' '+$result.measurements.Count+' samples')
    } finally {
        $full=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
        if (-not $full.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -notlike 'winsec-pipeline-*.json') {throw 'UNSAFE_SYNTHETIC_CLEANUP'}
        if (Test-Path -LiteralPath $full) {Remove-Item -LiteralPath $full -Force}
    }
} $PackageRoot $Report $CoreRoot $Label $Rules $Iterations $Warmup ([bool]$CountCalls) $moduleMs $total
