[CmdletBinding()]
param([string]$Report)
# Only independent synthetic records and collector doubles. No native OS/security queries.
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-device-activity-'+[guid]::NewGuid().ToString('N'))
$processes=New-Object 'Collections.Generic.List[Diagnostics.Process]'
$observer=$null
$previousHost=$env:COMPUTERNAME
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $worker=Join-Path $temporary 'worker.ps1'
    [IO.File]::WriteAllText($worker,@'
param($Project,$OutputRoot,$Gate,$Mode)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$env:COMPUTERNAME='SYNTHETIC_ACTIVE'
Import-Module (Join-Path $Project 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
& (Get-Module WinSecAnalyzer) {
    param($OutputRoot,$Gate,$Mode)
    $script:guards=0;$script:collectors=0
    function Test-WinSecElevated {return $true}
    function Assert-WinSecWindows11 {
        $script:guards++
        [pscustomobject]@{Edition='SYNTHETIC';Build=22631;Arch='SYNTHETIC';Caption='SYNTHETIC'}
    }
    function Get-CimInstance {throw 'Native query forbidden'}
    function Get-ItemProperty {throw 'Native query forbidden'}
    function Wait-Gate {
        [IO.File]::WriteAllText((Join-Path $Gate 'ready'), 'SYNTHETIC')
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'release'))) {
            if ($watch.Elapsed.TotalSeconds -gt 25) {throw 'Synthetic gate timeout'}
            Start-Sleep -Milliseconds 10
        }
    }
    function Get-WinSecWindowsDefenderEvidence {
        [CmdletBinding()]param([switch]$Deep)
        $script:collectors++
        if ($Mode -eq 'Scan') {Wait-Gate}
        New-WinSecPayload -Data @{synthetic=$true} -Sources @('SYNTHETIC_ONLY')
    }
    if ($Mode -eq 'Delete') {
        $script:originalRemoval=(Get-Command Remove-WinSecDeviceDataUnderLock).ScriptBlock
        function Remove-WinSecDeviceDataUnderLock {
            param($OutputRoot,$DeviceId,$Confirmation)
            Wait-Gate
            & $script:originalRemoval -OutputRoot $OutputRoot -DeviceId $DeviceId -Confirmation $Confirmation
        }
        $null=Remove-WinSecDeviceData $OutputRoot SYNTHETIC_ACTIVE SYNTHETIC_ACTIVE
    } elseif ($Mode -eq 'Abandon') {
        Invoke-WinSecDeviceActivity $OutputRoot SYNTHETIC_ACTIVE {Wait-Gate}
    } elseif ($Mode -eq 'Busy') {
        $scanBusy=$false;$contextBusy=$false
        try {$null=Invoke-WinSecCollection -Collector WindowsDefender -OutputRoot $OutputRoot 6>$null} catch {$scanBusy=$_.Exception.Message -like 'Dispositivo ocupado*'}
        try {$null=New-WinSecCollectionContext -OS @{Edition='SYNTHETIC';Build=22631} -OutputRoot $OutputRoot} catch {$contextBusy=$_.Exception.Message -like 'Dispositivo ocupado*'}
        if (-not $scanBusy -or -not $contextBusy -or $script:guards -ne 0 -or $script:collectors -ne 0) {throw 'Busy operation queried or created data'}
    } else {
        $path=Invoke-WinSecCollection -Collector WindowsDefender -OutputRoot $OutputRoot 6>$null
        [IO.File]::WriteAllText((Join-Path $Gate 'snapshot'),$path)
    }
} $OutputRoot $Gate $Mode
'@)
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $env:COMPUTERNAME='SYNTHETIC_ACTIVE'
    $module=Get-Module WinSecAnalyzer
    $output=Join-Path $temporary 'device';$otherRoot=Join-Path $temporary 'other'
    $checks=New-Object 'Collections.Generic.List[string]'
    function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
    $binaries=@(Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe')
    $ps7=Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $ps7) {$binaries+= $ps7.Source}
    function Start-Worker {param([string]$Mode,[string]$Gate,[int]$Runtime=0,[string]$WorkerRoot=$output)
        [void](New-Item -ItemType Directory -Path $Gate -Force)
        $values=@($worker,$root,$WorkerRoot,$Gate,$Mode) | ForEach-Object {"'"+$_.Replace("'","''")+"'"}
        $command='& '+$values[0]+' -Project '+$values[1]+' -OutputRoot '+$values[2]+' -Gate '+$values[3]+' -Mode '+$values[4]
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$binaries[$Runtime % $binaries.Count]
        $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($info);[void]$processes.Add($process);return $process
    }
    function Wait-Ready {param($Process,[string]$Gate)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'ready'))) {
            if ($watch.Elapsed.TotalSeconds -gt 20 -or $Process.HasExited) {throw 'Owned synthetic worker did not acquire activity'}
            Start-Sleep -Milliseconds 10
        }
    }
    function Finish-Worker {param($Process,[string]$Name)
        if (-not $Process.WaitForExit(30000)) {throw 'Owned synthetic worker timeout'}
        $stderr=$Process.StandardError.ReadToEnd();$stdout=$Process.StandardOutput.ReadToEnd()
        Check ($Process.ExitCode -eq 0) ($Name+' '+$stderr+$stdout)
    }
    & $module {
        param($output)
        function script:Test-WinSecElevated {return $true}
        function script:Assert-WinSecWindows11 {[pscustomobject]@{Edition='SYNTHETIC';Build=22631;Arch='SYNTHETIC';Caption='SYNTHETIC'}}
        function script:Get-CimInstance {throw 'Native query forbidden'}
        function script:Get-ItemProperty {throw 'Native query forbidden'}
        function script:Get-WinSecWindowsDefenderEvidence {[CmdletBinding()]param([switch]$Deep) New-WinSecPayload -Data @{synthetic=$true} -Sources @('SYNTHETIC_ONLY')}
        foreach ($name in @('SYNTHETIC_ACTIVE','SYNTHETIC_OTHER')) {
            $null=Register-WinSecDevice $output ([pscustomobject]@{id=$name;host=$name;hardware=$null;os=$null;warnings=@()})
            $null=Save-WinSecJson (Join-Path $output ('Windows11_SYNTHETIC_22631/'+$name+'/SYNTHETIC_HISTORY/manifest.json')) @{schemaVersion='1';host=$name;synthetic=$true}
        }
    } $output
    $scanGate=Join-Path $temporary 'scan-gate';$scan=Start-Worker Scan $scanGate 1
    Wait-Ready $scan $scanGate
    $before=(Get-FileHash -LiteralPath (Join-Path $output 'inventory.json')).Hash
    $busy=& $module {
        param($output)
        try {$null=Remove-WinSecDeviceData $output SYNTHETIC_ACTIVE SYNTHETIC_ACTIVE;return $false} catch {return $_.Exception.Message -like 'Dispositivo ocupado*'}
    } $output
    Check $busy 'DELETION_REFUSED_DURING_REAL_COLLECTION_COORDINATOR'
    Check ((Get-FileHash -LiteralPath (Join-Path $output 'inventory.json')).Hash -ceq $before) 'BUSY_DELETION_DOES_NOT_CHANGE_INVENTORY'
    Check (Test-Path -LiteralPath (Join-Path $output 'Windows11_SYNTHETIC_22631/SYNTHETIC_ACTIVE/SYNTHETIC_HISTORY/manifest.json')) 'BUSY_DELETION_PRESERVES_HISTORY'
    Push-Location -LiteralPath $output
    try { $resolvedRoot=(Get-Location).ProviderPath } finally { Pop-Location }
    $competitor=Start-Worker Busy (Join-Path $temporary 'busy-scan') -WorkerRoot $resolvedRoot
    Finish-Worker $competitor 'OTHER_SCAN_AND_DIRECT_CONTEXT_REFUSED_ACROSS_OUTPUTROOT_SPELLINGS'
    & $module {param($output) $null=Remove-WinSecDeviceData $output SYNTHETIC_OTHER SYNTHETIC_OTHER} $output
    Check (-not (Test-Path -LiteralPath (Join-Path $output 'Windows11_SYNTHETIC_22631/SYNTHETIC_OTHER'))) 'OTHER_DEVICE_DELETION_NOT_BLOCKED_BY_SCAN'
    $otherPath=& $module {param($otherRoot) Invoke-WinSecCollection -Collector WindowsDefender -OutputRoot $otherRoot 6>$null} $otherRoot
    Check (Test-Path -LiteralPath $otherPath) 'SAME_HOST_IN_OTHER_OUTPUTROOT_IS_INDEPENDENT'
    [IO.File]::WriteAllText((Join-Path $scanGate 'release'),'SYNTHETIC');Finish-Worker $scan 'SCANNING_WORKER_FINISHES_AFTER_REFUSED_DELETE'
    $path=[IO.File]::ReadAllText((Join-Path $scanGate 'snapshot'))
    $manifest=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    Check ($manifest.status -ceq 'COMPLETED' -and $manifest.collectors.Count -eq 1) 'SCAN_FINISHES_WITH_COMPLETE_MANIFEST'
    Check ((Get-FileHash -LiteralPath (Join-Path (Split-Path -Parent $path) $manifest.collectors[0].path)).Hash -ceq $manifest.collectors[0].sha256) 'SCAN_EVIDENCE_HASH_VALID'
    $guardResult=& $module {
        param($output,$otherRoot,$path)
        $session=New-WinSecSession $otherRoot;$session.Context=Get-WinSecSnapshotManifest $path;$session.Snapshot=$path;$session.RunId=$session.Context.Manifest.runId
        try {$null=Invoke-WinSecCollection -Collector WindowsDefender -Session $session;return $false} catch {return $_.Exception.Message -like '*fuera del dispositivo o OutputRoot*'}
    } $output $otherRoot $path
    Check $guardResult 'APPEND_REJECTS_SESSION_PATH_OUTSIDE_LOCKED_OUTPUTROOT'
    $deleteGate=Join-Path $temporary 'delete-gate';$delete=Start-Worker Delete $deleteGate
    Wait-Ready $delete $deleteGate
    $competitor=Start-Worker Busy (Join-Path $temporary 'busy-delete') 1
    Finish-Worker $competitor 'SCAN_REFUSED_WHILE_DELETION_OWNS_DEVICE'
    [IO.File]::WriteAllText((Join-Path $deleteGate 'release'),'SYNTHETIC');Finish-Worker $delete 'DELETE_FINISHES_AFTER_REFUSED_SCAN'
    Check (-not (Test-Path -LiteralPath (Split-Path -Parent (Split-Path -Parent $path)))) 'DELETION_REMOVES_ALL_RUNS_OF_DEVICE'
    $newPath=& $module {param($output) Invoke-WinSecCollection -Collector WindowsDefender -OutputRoot $output 6>$null} $output
    Check ((Test-Path -LiteralPath $newPath) -and $newPath -cne $path -and -not (Test-Path -LiteralPath $path)) 'LATER_EXPLICIT_SCAN_CREATES_NEW_RUN_WITHOUT_RESURRECTING_OLD_RUN'
    $properties=& $module {
        param($output,$otherRoot)
        $a=Get-WinSecDeviceActivityMutexName $output SYNTHETIC_ACTIVE
        $same=Get-WinSecDeviceActivityMutexName $output.ToUpperInvariant() synthetic_active
        $other=Get-WinSecDeviceActivityMutexName $otherRoot SYNTHETIC_ACTIVE
        $device=Get-WinSecDeviceActivityMutexName $output SYNTHETIC_OTHER
        $released=$false;try {Invoke-WinSecDeviceActivity $output SYNTHETIC_ACTIVE {throw 'SYNTHETIC_FAILURE'}} catch {$released=$_.Exception.Message -ceq 'SYNTHETIC_FAILURE'}
        $nested=Invoke-WinSecDeviceActivity $output SYNTHETIC_ACTIVE {Invoke-WinSecDeviceActivity $output SYNTHETIC_ACTIVE {42}}
        return @{same=$a -ceq $same;rootDifferent=$a -cne $other;deviceDifferent=$a -cne $device;released=$released;reentrant=$nested -eq 42}
    } $output $otherRoot
    foreach ($key in $properties.Keys) {Check $properties[$key] ('MUTEX_IDENTITY_AND_LIFETIME_'+$key)}
    $abandonGate=Join-Path $temporary 'abandon-gate';$abandon=Start-Worker Abandon $abandonGate 1
    Wait-Ready $abandon $abandonGate
    $observer=& $module {param($output) [Threading.Mutex]::OpenExisting((Get-WinSecDeviceActivityMutexName $output SYNTHETIC_ACTIVE))} $output
    $abandon.Kill();$abandon.WaitForExit()
    Check $abandon.HasExited 'ONLY_OWNED_SYNTHETIC_HOLDER_TERMINATED'
    $recovered=& $module {param($output) Invoke-WinSecDeviceActivity $output SYNTHETIC_ACTIVE {'SYNTHETIC_RECOVERED'}} $output
    Check ($recovered -ceq 'SYNTHETIC_RECOVERED') 'ABANDONED_MUTEX_RECOVERED_WITHOUT_STALE_FILE_LOCK'
    $observer.Dispose();$observer=$null
    Check (@(Get-ChildItem -LiteralPath $output -Force -Filter '.winsec-device-activity.*').Count -eq 0) 'NO_PERSISTENT_DEVICE_LOCK_FILES'
    $result=@{date='2026-11-24';runtime=$PSVersionTable.PSVersion.ToString();bits=[IntPtr]::Size*8;checks=$checks.Count;passed=$true;
        workerRuntimes=@($binaries | ForEach-Object {[IO.Path]::GetFileName($_)});nativeQueries=$false;writerEnabled=$false;cases=$checks.ToArray()}
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$checks.Count+' device activity checks; '+$result.runtime)
} finally {
    foreach ($process in $processes) {try {if (-not $process.HasExited) {$process.Kill();$process.WaitForExit()}} finally {$process.Dispose()}}
    if ($null -ne $observer) {$observer.Dispose()}
    $env:COMPUTERNAME=$previousHost
    Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-device-activity-*') {throw 'Unsafe test cleanup path'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
