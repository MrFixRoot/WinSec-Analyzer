[CmdletBinding()]
param([string]$Report)
# Synthetic fixtures and owned child processes. No native collectors, OS queries or UAC.
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-derived-activity-'+[guid]::NewGuid().ToString('N'))
$originalHost=$env:COMPUTERNAME;$processes=New-Object 'Collections.Generic.List[Diagnostics.Process]'
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $env:COMPUTERNAME='SYNTHETIC_DERIVED'
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $module=Get-Module WinSecAnalyzer;$output=Join-Path $temporary 'device'
    $checks=New-Object 'Collections.Generic.List[string]'
    function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
    $session=& $module {param($output)
        function script:Test-WinSecElevated {return $true}
        function script:Assert-WinSecWindows11 {[pscustomobject]@{Edition='SYNTHETIC';Build=22631;Arch='SYNTHETIC';Caption='SYNTHETIC'}}
        function script:Get-CimInstance {throw 'Native query forbidden'}
        function script:Get-ItemProperty {throw 'Native query forbidden'}
        function script:Get-WinSecWindowsDefenderEvidence {[CmdletBinding()]param([switch]$Deep) New-WinSecPayload -Data @{computerStatus=@{RealTimeProtectionEnabled=$true}} -Sources @('SYNTHETIC_ONLY')}
        $null=Register-WinSecDevice $output ([pscustomobject]@{id='SYNTHETIC_DERIVED';host='SYNTHETIC_DERIVED';hardware=$null;os=$null;warnings=@()})
        $s=New-WinSecSession $output;$null=Invoke-WinSecCollection -Collector WindowsDefender -Session $s 6>$null
        return $s
    } $output
    $snapshot=$session.Snapshot;$context=$session.Context
    $manifestHash=(Get-FileHash $snapshot).Hash
    $evidence=Join-Path $context.Base $context.Manifest.collectors[0].path;$evidenceHash=(Get-FileHash $evidence).Hash
    $worker=Join-Path $temporary 'worker.ps1'
    [IO.File]::WriteAllText($worker,@'
param($Project,$OutputRoot,$Snapshot,$Gate,$Mode)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Project 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
& (Get-Module WinSecAnalyzer) {
    param($OutputRoot,$Snapshot,$Gate,$Mode)
    function Get-CimInstance {throw 'Native query forbidden'}
    function Get-ItemProperty {throw 'Native query forbidden'}
    function Assert-WinSecWindows11 {throw 'Live OS guard forbidden during analysis'}
    function Wait-Gate {
        [IO.File]::WriteAllText((Join-Path $Gate 'ready'),'SYNTHETIC')
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'release'))) {
            if ($watch.Elapsed.TotalSeconds -gt 25) {throw 'Synthetic gate timeout'}
            Start-Sleep -Milliseconds 10
        }
    }
    if ($Mode -eq 'Delete') {
        $script:originalRemoval=(Get-Command Remove-WinSecDeviceDataUnderLock).ScriptBlock
        function Remove-WinSecDeviceDataUnderLock {param($OutputRoot,$DeviceId,$Confirmation) Wait-Gate; & $script:originalRemoval -OutputRoot $OutputRoot -DeviceId $DeviceId -Confirmation $Confirmation}
        $null=Remove-WinSecDeviceData $OutputRoot SYNTHETIC_DERIVED SYNTHETIC_DERIVED
    } elseif ($Mode -eq 'Nist') {
        $script:originalAnalysis=(Get-Command Invoke-WinSecNISTAnalysis).ScriptBlock
        function Invoke-WinSecNISTAnalysis {param($Context,$CollectorFilter,$DomainFilter)
            $data=& $script:originalAnalysis -Context $Context -CollectorFilter $CollectorFilter -DomainFilter $DomainFilter
            Wait-Gate;return $data
        }
        Invoke-WinSecNamedAnalysis -Framework nist -Snapshot $Snapshot -CollectorFilter WindowsDefender 6>$null
    } elseif ($Mode -eq 'Correlate') {
        $script:originalCorrelation=(Get-Command Invoke-WinSecCorrelation).ScriptBlock
        function Invoke-WinSecCorrelation {param($Context,$Id) $data=& $script:originalCorrelation -Context $Context -Id $Id;Wait-Gate;return $data}
        Invoke-WinSecNamedAnalysis -Correlation 5 -Snapshot $Snapshot 6>$null
    } elseif ($Mode -eq 'Report') {
        $script:originalIndex=(Get-Command Get-WinSecReportAnalyses).ScriptBlock
        function Get-WinSecReportAnalyses {param($Base) $data=@(& $script:originalIndex -Base $Base);Wait-Gate;return $data}
        $null=Invoke-WinSecReport -Context (Get-WinSecSnapshotManifest $Snapshot) -Format All 6>$null
    } else {
        $script:originalDocument=(Get-Command New-WinSecAnalysisDocument).ScriptBlock
        function New-WinSecAnalysisDocument {param($Context,$Scope,$Data) Wait-Gate; & $script:originalDocument -Context $Context -Scope $Scope -Data $Data}
        $context=Get-WinSecSnapshotManifest $Snapshot
        $null=Save-WinSecAnalysis -Context $context -Name winsec -Data @{status='SYNTHETIC';framework='WinSec Baseline'} -CollectorFilter WindowsDefender 6>$null
    }
} $OutputRoot $Snapshot $Gate $Mode
'@)
    $binaries=@(Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe')
    $ps7=Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $ps7) {$binaries+=$ps7.Source}
    function Start-Worker {param([string]$Mode,[string]$Gate,[int]$Runtime)
        [void](New-Item -ItemType Directory -Path $Gate)
        $values=@($worker,$root,$output,$snapshot,$Gate,$Mode) | ForEach-Object {"'"+$_.Replace("'","''")+"'"}
        $command='& '+$values[0]+' -Project '+$values[1]+' -OutputRoot '+$values[2]+' -Snapshot '+$values[3]+' -Gate '+$values[4]+' -Mode '+$values[5]
        $info=New-Object Diagnostics.ProcessStartInfo;$info.FileName=$binaries[$Runtime % $binaries.Count]
        $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        # Let each runtime construct its own module search path.
        $info.EnvironmentVariables.Remove('PSModulePath')
        $process=[Diagnostics.Process]::Start($info);[void]$processes.Add($process)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'ready'))) {
            if ($process.HasExited) {throw ('Owned derived worker failed: '+$process.StandardError.ReadToEnd()+$process.StandardOutput.ReadToEnd())}
            if ($watch.Elapsed.TotalSeconds -gt 20) {throw 'Owned derived worker did not reach its gate'}
            Start-Sleep -Milliseconds 10
        }
        return $process
    }
    function Finish-Worker {param($Process,[string]$Gate,[string]$Name)
        [IO.File]::WriteAllText((Join-Path $Gate 'release'),'SYNTHETIC')
        if (-not $Process.WaitForExit(30000)) {throw 'Owned derived worker timeout'}
        Check ($Process.ExitCode -eq 0) ($Name+' '+$Process.StandardError.ReadToEnd()+$Process.StandardOutput.ReadToEnd())
    }
    $index=0
    foreach ($mode in @('Nist','Correlate','Report','Save')) {
        $gate=Join-Path $temporary ('gate-'+$mode);$process=Start-Worker $mode $gate ($index++ % $binaries.Count)
        $busy=& $module {param($output)
            try {$null=Remove-WinSecDeviceData $output SYNTHETIC_DERIVED SYNTHETIC_DERIVED;return $false} catch {return $_.Exception.GetBaseException().Data['WinSecCode'] -eq 'DEVICE_BUSY'}
        } $output
        Check $busy ('DELETE_REFUSED_DURING_'+$mode)
        Check ((Get-FileHash $snapshot).Hash -ceq $manifestHash -and (Get-FileHash $evidence).Hash -ceq $evidenceHash) ('SOURCE_BYTES_PRESERVED_DURING_'+$mode)
        Finish-Worker $process $gate ('DERIVED_WORKER_FINISHES_'+$mode)
    }
    Check (Test-Path (Join-Path $context.Base 'export/nistcsf/windowsDefender.json')) 'FRAMEWORK_RESULT_CREATED'
    Check (@(Get-ChildItem (Join-Path $context.Base 'correlations') -Filter '*.json').Count -eq 4) 'FOUR_CORRELATION_RESULTS_CREATED'
    Check (@(Get-ChildItem $context.Base -Filter '*.report.*').Count -eq 3) 'THREE_REPORT_FORMATS_CREATED'
    $metadata=& $module {param($context)
        $withoutPath=[pscustomobject]@{Base=$context.Base;Manifest=$context.Manifest;TechnicalPackageRoot='SYNTHETIC_PACKAGE_ROOT'}
        $identity=Get-WinSecSnapshotActivityInfo $withoutPath
        $fresh=Invoke-WinSecSnapshotActivity $withoutPath {param($loaded) @{run=$loaded.Manifest.runId;package=$loaded.TechnicalPackageRoot;path=$loaded.Path}}
        return @{root=$identity.Root;device=$identity.DeviceId;run=$fresh.run;package=$fresh.package;path=$fresh.path}
    } $context
    Check ($metadata.root -ceq $output -and $metadata.device -ceq 'SYNTHETIC_DERIVED') 'CANONICAL_TREE_USES_SAME_OUTPUTROOT_AND_DEVICE_AS_DELETION'
    Check ($metadata.run -ceq $context.Manifest.runId -and $metadata.package -ceq 'SYNTHETIC_PACKAGE_ROOT' -and $metadata.path -ceq $snapshot) 'CONTEXT_WITHOUT_PATH_AND_EXPLICIT_PACKAGE_REMAIN_SUPPORTED'
    $refreshed=& $module {param($context)
        $stale=[pscustomobject]@{Path=$context.Path;Base=$context.Base;Manifest=(ConvertFrom-Json (ConvertTo-Json $context.Manifest -Depth 30))}
        $stale.Manifest.status='SYNTHETIC_STALE'
        Invoke-WinSecSnapshotActivity $stale {param($loaded) $loaded.Manifest.status}
    } $context
    Check ($refreshed -ceq 'COMPLETED') 'MANIFEST_RELOADED_UNDER_DEVICE_EXCLUSION'
    $flat=& $module {param($temporary)
        $base=Join-Path $temporary 'legacy-flat';$path=Join-Path $base 'manifest.json'
        $null=Save-WinSecJson $path @{schemaVersion='1';host='SYNTHETIC_LEGACY';runId='LEGACY';os=@{family='Windows11';build=22631;productType=1};collectors=@();status='COMPLETED'}
        $context=Get-WinSecSnapshotManifest $path
        $identity=Get-WinSecSnapshotActivityInfo $context
        $report=Invoke-WinSecReport $context 6>$null
        return @{flat=$identity.Root -ceq $base;report=(Test-Path $report)}
    } $temporary
    Check ($flat.flat -and $flat.report) 'STANDALONE_LEGACY_SNAPSHOT_STILL_REPORTS'
    $rejections=& $module {param($context,$output)
        $checks=[ordered]@{}
        foreach ($mode in @('wrong-base','wrong-host','changed-run')) {
            $fake=[pscustomobject]@{Path=$context.Path;Base=$context.Base;Manifest=(ConvertFrom-Json (ConvertTo-Json $context.Manifest -Depth 30))}
            switch ($mode) {wrong-base {$fake.Base=$output};wrong-host {$fake.Manifest.host='SYNTHETIC_OTHER'};changed-run {$fake.Manifest.runId='OTHER_RUN'}}
            $failed=$false;try {$null=Invoke-WinSecSnapshotActivity $fake {throw 'ACTION_MUST_NOT_RUN'}} catch {$failed=$_.Exception.Message -cne 'ACTION_MUST_NOT_RUN'}
            $checks[$mode]=$failed
        }
        return $checks
    } $context $output
    foreach ($key in $rejections.Keys) {Check $rejections[$key] ('CONTEXT_REJECTED_'+$key)}
    $gate=Join-Path $temporary 'gate-delete';$process=Start-Worker Delete $gate 1
    $busyChecks=& $module {param($context,$snapshot)
        $checks=[ordered]@{}
        foreach ($mode in @('Named','Correlation','Save','SaveCorrelations','Report')) {
            $blocked=$false
            try {
                switch ($mode) {
                    Named {Invoke-WinSecNamedAnalysis -Framework nist -Snapshot $snapshot -CollectorFilter WindowsDefender 6>$null}
                    Correlation {Invoke-WinSecNamedAnalysis -Correlation 5 -Snapshot $snapshot 6>$null}
                    Save {$null=Save-WinSecAnalysis $context nist @{status='SYNTHETIC'} -CollectorFilter WindowsDefender 6>$null}
                    SaveCorrelations {$null=Save-WinSecCorrelations $context @{correlations=@()} 6>$null}
                    Report {$null=Invoke-WinSecReport $context 6>$null}
                }
            } catch {$blocked=$_.Exception.GetBaseException().Data['WinSecCode'] -eq 'DEVICE_BUSY'}
            $checks[$mode]=$blocked
        }
        return $checks
    } $context $snapshot
    foreach ($key in $busyChecks.Keys) {Check $busyChecks[$key] ('OPERATION_REFUSED_DURING_DELETE_'+$key)}
    Finish-Worker $process $gate 'DELETE_FINISHES_AFTER_REFUSED_DERIVED_OPERATIONS'
    Check (-not (Test-Path $context.Base)) 'ALL_SOURCE_AND_DERIVED_FILES_REMOVED'
    $missingChecks=& $module {param($context)
        $checks=[ordered]@{}
        foreach ($mode in @('Save','Correlation','Report')) {
            $failed=$false
            try {
                switch ($mode) {
                    Save {$null=Save-WinSecAnalysis $context nist @{status='SYNTHETIC'} -CollectorFilter WindowsDefender 6>$null}
                    Correlation {$null=Save-WinSecCorrelations $context @{correlations=@(@{id=1;domains=@('NetworkSecurity','ServicesHardening')})} 6>$null}
                    Report {$null=Invoke-WinSecReport $context 6>$null}
                }
            } catch {$failed=$_.Exception.Message -like '*fue eliminada*'}
            $checks[$mode]=$failed -and -not (Test-Path $context.Base)
        }
        return $checks
    } $context
    foreach ($key in $missingChecks.Keys) {Check $missingChecks[$key] ('STALE_CONTEXT_DOES_NOT_RECREATE_RUN_'+$key)}
    $result=@{date='2026-11-24';checks=$checks.Count;passed=$true;runtime=$PSVersionTable.PSVersion.ToString();bits=[IntPtr]::Size*8;
        nativeQueries=$false;writerEnabled=$false;workerRuntimes=@($binaries | ForEach-Object {[IO.Path]::GetFileName($_)});cases=$checks.ToArray()}
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$checks.Count+' derived activity checks; '+$result.runtime)
} finally {
    foreach ($process in $processes) {try {if (-not $process.HasExited) {$process.Kill();$process.WaitForExit()}} finally {$process.Dispose()}}
    $env:COMPUTERNAME=$originalHost;Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-derived-activity-*') {throw 'Unsafe cleanup path'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
