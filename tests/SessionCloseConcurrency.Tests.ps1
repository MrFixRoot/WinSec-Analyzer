[CmdletBinding()]
param([string]$Report)
# Owned temporary snapshots and mocked collectors only. No native queries or UAC.
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-session-close-'+[guid]::NewGuid().ToString('N'))
$processes=New-Object 'Collections.Generic.List[Diagnostics.Process]'
$originalHost=$env:COMPUTERNAME
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $env:COMPUTERNAME='SYNTHETIC_CLOSE'
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $module=Get-Module WinSecAnalyzer;$output=Join-Path $temporary 'device'
    $checks=New-Object 'Collections.Generic.List[string]'
    function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
    $null=& $module {
        param($output)
        function script:Test-WinSecElevated {return $true}
        function script:Assert-WinSecWindows11 {[pscustomobject]@{Edition='SYNTHETIC';Build=22631;Arch='SYNTHETIC';Caption='SYNTHETIC'}}
        function script:Get-CimInstance {throw 'Native query forbidden'}
        function script:Get-ItemProperty {throw 'Native query forbidden'}
        function script:Get-WinSecWindowsDefenderEvidence {[CmdletBinding()]param([switch]$Deep) New-WinSecPayload -Data @{synthetic=$true} -Sources @('SYNTHETIC_ONLY')}
        Register-WinSecDevice $output ([pscustomobject]@{id='SYNTHETIC_CLOSE';host='SYNTHETIC_CLOSE';hardware=$null;os=$null;warnings=@()})
    } $output
    function New-Session {
        & $module {param($output)
            $session=New-WinSecSession $output
            $null=Invoke-WinSecCollection -Collector WindowsDefender -Session $session 6>$null
            return $session
        } $output
    }
    $worker=Join-Path $temporary 'worker.ps1'
    [IO.File]::WriteAllText($worker,@'
param($Project,$OutputRoot,$Snapshot,$Gate,$Mode)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Project 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
& (Get-Module WinSecAnalyzer) {
    param($OutputRoot,$Snapshot,$Gate,$Mode)
    function Get-CimInstance {throw 'Native query forbidden'}
    function Get-ItemProperty {throw 'Native query forbidden'}
    function Wait-Gate {
        [IO.File]::WriteAllText((Join-Path $Gate 'ready'),'SYNTHETIC')
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'release'))) {
            if ($watch.Elapsed.TotalSeconds -gt 25) {throw 'Synthetic gate timeout'}
            Start-Sleep -Milliseconds 10
        }
    }
    if ($Mode -eq 'Close') {
        $script:originalSave=(Get-Command Save-WinSecJson).ScriptBlock
        function Save-WinSecJson {
            param($Path,$Value,[switch]$ExistingOnly)
            if ($Value.sessionState -eq 'CLOSED') {Wait-Gate}
            & $script:originalSave -Path $Path -Value $Value -ExistingOnly:$ExistingOnly
        }
        $session=New-WinSecSession $OutputRoot
        $session.Context=Get-WinSecSnapshotManifest $Snapshot;$session.Snapshot=$Snapshot;$session.RunId=$session.Context.Manifest.runId
        Close-WinSecSession $session
        [IO.File]::WriteAllText((Join-Path $Gate 'closed.json'),(ConvertTo-Json @{closed=$session.Closed;savedExists=(Test-Path -LiteralPath $Snapshot)}))
    } else {
        $script:originalRemove=(Get-Command Remove-WinSecDeviceDataUnderLock).ScriptBlock
        function Remove-WinSecDeviceDataUnderLock {
            param($OutputRoot,$DeviceId,$Confirmation)
            Wait-Gate
            & $script:originalRemove -OutputRoot $OutputRoot -DeviceId $DeviceId -Confirmation $Confirmation
        }
        $null=Remove-WinSecDeviceData $OutputRoot SYNTHETIC_CLOSE SYNTHETIC_CLOSE
    }
} $OutputRoot $Snapshot $Gate $Mode
'@)
    $binaries=@(Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe')
    $ps7=Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue
    if ($null -ne $ps7) {$binaries+=$ps7.Source}
    function Start-Worker {param([string]$Mode,[string]$Snapshot,[string]$Gate,[int]$Runtime)
        [void](New-Item -ItemType Directory -Path $Gate)
        $arguments=@($worker,$root,$output,$Snapshot,$Gate,$Mode) | ForEach-Object {"'"+$_.Replace("'","''")+"'"}
        $command='& '+$arguments[0]+' -Project '+$arguments[1]+' -OutputRoot '+$arguments[2]+' -Snapshot '+$arguments[3]+' -Gate '+$arguments[4]+' -Mode '+$arguments[5]
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$binaries[$Runtime % $binaries.Count]
        $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($info);[void]$processes.Add($process)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath (Join-Path $Gate 'ready'))) {
            if ($process.HasExited -or $watch.Elapsed.TotalSeconds -gt 20) {throw ('Owned worker failed: '+$process.StandardError.ReadToEnd())}
            Start-Sleep -Milliseconds 10
        }
        return $process
    }
    function Finish-Worker {param($Process,[string]$Gate,[string]$Name)
        [IO.File]::WriteAllText((Join-Path $Gate 'release'),'SYNTHETIC')
        if (-not $Process.WaitForExit(30000)) {throw 'Owned worker timeout'}
        Check ($Process.ExitCode -eq 0) ($Name+' '+$Process.StandardError.ReadToEnd()+$Process.StandardOutput.ReadToEnd())
    }
    $session=New-Session;$snapshot=$session.Snapshot
    $evidence=Join-Path $session.Context.Base $session.Context.Manifest.collectors[0].path;$evidenceHash=(Get-FileHash $evidence).Hash
    $gate=Join-Path $temporary 'close-gate';$process=Start-Worker Close $snapshot $gate 1
    $blocked=& $module {param($output)
        try {$null=Remove-WinSecDeviceData $output SYNTHETIC_CLOSE SYNTHETIC_CLOSE;return $false} catch {return $_.Exception.GetBaseException().Data['WinSecCode'] -eq 'DEVICE_BUSY'}
    } $output
    Check $blocked 'DELETION_REFUSED_WHILE_SESSION_CLOSE_OWNS_DEVICE'
    Check ((Get-Content $snapshot -Raw | ConvertFrom-Json).sessionState -ceq 'OPEN') 'PAUSED_CLOSE_HAS_NOT_PERSISTED_CLOSED_STATE'
    Finish-Worker $process $gate 'CLOSE_WORKER_COMPLETED'
    $saved=Get-Content $snapshot -Raw | ConvertFrom-Json
    Check ($saved.sessionState -ceq 'CLOSED' -and $null -ne $saved.finishedAtUtc) 'NORMAL_CLOSE_PERSISTS_CLOSED_WITH_TIME'
    Check ((Get-FileHash $evidence).Hash -ceq $evidenceHash) 'CLOSING_PRESERVES_EVIDENCE_BYTES'
    $closedByPeerHash=(Get-FileHash $snapshot).Hash
    & $module {param($session) Close-WinSecSession $session} $session
    Check ($session.Closed -and (Get-FileHash $snapshot).Hash -ceq $closedByPeerHash) 'SAME_RUN_CLOSED_BY_PEER_IS_IDEMPOTENT_WITHOUT_NEW_TIMESTAMP'
    $session=New-Session;$snapshot=$session.Snapshot;$hash=(Get-FileHash $snapshot).Hash
    $gate=Join-Path $temporary 'delete-gate';$process=Start-Worker Delete $snapshot $gate 0
    $blocked=& $module {param($session)
        try {Close-WinSecSession $session;return $false} catch {return $_.Exception.GetBaseException().Data['WinSecCode'] -eq 'DEVICE_BUSY'}
    } $session
    Check ($blocked -and -not $session.Closed) 'STRICT_CLOSE_REFUSES_BUSY_DEVICE_WITHOUT_RESETTING_SESSION'
    & $module {param($session) Close-WinSecSession $session -AllowBusyExit} $session
    Check ($session.Closed -and $session.Context.Manifest.sessionState -ceq 'OPEN') 'BUSY_EXIT_CLOSES_ONLY_LOCAL_UI_WITHOUT_CLAIMING_DISK_CLOSE'
    Check ((Get-FileHash $snapshot).Hash -ceq $hash) 'BUSY_EXIT_DOES_NOT_MODIFY_MANIFEST'
    Finish-Worker $process $gate 'DELETE_WORKER_COMPLETED'
    Check (-not (Test-Path -LiteralPath $snapshot)) 'DELETION_PRESERVED_AFTER_BUSY_EXIT'
    $session.Closed=$false
    & $module {param($session) Close-WinSecSession $session} $session
    Check ($session.Closed -and -not (Test-Path $snapshot)) 'CLOSE_AFTER_DELETION_NEVER_RECREATES_RUN'
    $external=New-Session;$gate=Join-Path $temporary 'external-delete-gate'
    $process=Start-Worker Close $external.Snapshot $gate 1
    $runDirectory=[IO.Path]::GetFullPath($external.Context.Base)
    if (-not $runDirectory.StartsWith([IO.Path]::GetFullPath($temporary)+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Unsafe owned run deletion'}
    [IO.Directory]::Delete($runDirectory,$true)
    Finish-Worker $process $gate 'CLOSE_SURVIVES_OWNED_EXTERNAL_RUN_DELETION_AFTER_READ'
    $closed=Get-Content (Join-Path $gate 'closed.json') -Raw | ConvertFrom-Json
    Check ($closed.closed -and -not $closed.savedExists -and -not (Test-Path $runDirectory)) 'EXTERNAL_DELETION_AFTER_READ_NEVER_RECREATES_PARENT_OR_MANIFEST'
    $storage=& $module {
        param($temporary)
        $checks=[ordered]@{}
        $missing=Join-Path $temporary 'missing-parent/absent.json';$failed=$false
        try {$null=Save-WinSecJson $missing @{synthetic=$true} -ExistingOnly} catch {$failed=$true}
        $checks.missingParentNotCreated=$failed -and -not (Test-Path (Split-Path -Parent $missing))
        $path=Join-Path $temporary 'existing.json'
        $null=Save-WinSecJson $path @{state='ORIGINAL'}
        $null=Save-WinSecJson $path @{state='UPDATED'} -ExistingOnly
        $checks.existingUpdated=(Get-Content $path -Raw | ConvertFrom-Json).state -ceq 'UPDATED'
        $script:existingTarget=$path;$script:eraseTarget=$true
        $script:contentCmdlet=Get-Command Get-Content -CommandType Cmdlet
        function Get-Content {
            param($LiteralPath,[switch]$Raw,$Encoding,$ErrorAction)
            $content=& $script:contentCmdlet @PSBoundParameters
            if ($script:eraseTarget -and $LiteralPath.EndsWith('.tmp')) {$script:eraseTarget=$false;[IO.File]::Delete($script:existingTarget)}
            return $content
        }
        $failed=$false
        try {$null=Save-WinSecJson $path @{state='MUST_NOT_BE_CREATED'} -ExistingOnly} catch {$failed=$true}
        $checks.disappearingTargetNotRecreated=$failed -and -not (Test-Path $path)
        $checks.noTemporaryFiles=@(Get-ChildItem -LiteralPath $temporary -Force -Filter '*.tmp').Count -eq 0
        $parent=Join-Path $temporary 'gap-parent';$script:gapTarget=Join-Path $parent 'existing.json'
        $null=Save-WinSecJson $script:gapTarget @{synthetic=$true}
        $script:removeGapParent=$true
        function Test-Path {
            param($LiteralPath,$PathType)
            if ($script:removeGapParent -and $LiteralPath -ceq $script:gapTarget -and $PathType -ceq 'Leaf') {
                $script:removeGapParent=$false
                $ownedParent=[IO.Path]::GetFullPath((Split-Path -Parent $script:gapTarget))
                if (-not $ownedParent.StartsWith([IO.Path]::GetFullPath($temporary)+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Unsafe gap parent deletion'}
                [IO.Directory]::Delete($ownedParent,$true)
                return $true # Destination existed at the first check, then the parent disappeared.
            }
            Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
        }
        $failed=$false
        try {$null=Save-WinSecJson $script:gapTarget @{synthetic=$true} -ExistingOnly} catch {$failed=$true}
        $checks.parentDisappearingAfterFirstCheckNotRecreated=$failed -and -not (Test-Path $parent)
        return $checks
    } $temporary
    foreach ($key in $storage.Keys) {Check $storage[$key] ('EXISTING_ONLY_'+$key)}
    $session=New-Session
    $invalid=& $module {param($output,$session)
        $other=New-WinSecSession (Join-Path $output 'other-root');$other.Context=$session.Context;$other.Snapshot=$session.Snapshot;$other.RunId=$session.RunId
        try {Close-WinSecSession $other;return $false} catch {return $_.Exception.Message -like '*fuera del dispositivo o OutputRoot*'}
    } $output $session
    Check $invalid 'CLOSE_REFUSES_PATH_OUTSIDE_LOCKED_OUTPUTROOT'
    $failure=& $module {param($session)
        function Invoke-WinSecDeviceActivity {param($OutputRoot,$DeviceId,$Action) throw [IO.IOException]::new('SYNTHETIC_UNRELATED_IO_FAILURE')}
        try {Close-WinSecSession $session -AllowBusyExit;return $false} catch {return $_.Exception.Message -ceq 'SYNTHETIC_UNRELATED_IO_FAILURE' -and -not $session.Closed}
    } $session
    Check $failure 'BUSY_EXIT_DOES_NOT_SWALLOW_UNRELATED_IO_FAILURES'
    $before=(Get-FileHash $session.Snapshot).Hash
    & $module {param($session)
        $view=New-WinSecSession $session.OutputRoot -Snapshot $session.Snapshot;$view.Context=$session.Context
        Close-WinSecSession $view
    } $session
    Check ((Get-FileHash $session.Snapshot).Hash -ceq $before) 'HISTORY_VIEW_CLOSE_NEVER_MODIFIES_CAPTURE'
    $owner=$session.RunId;$session.RunId='SYNTHETIC_WRONG_OWNER'
    $wrongOwner=& $module {param($session)
        try {Close-WinSecSession $session;return $false} catch {return $_.Exception.Message -like '*no pertenece*'}
    } $session
    Check ($wrongOwner -and (Get-FileHash $session.Snapshot).Hash -ceq $before) 'WRONG_SESSION_OWNER_CANNOT_CLOSE_OR_REWRITE_MANIFEST'
    $session.RunId=$owner
    & $module {param($session)
        $context=Get-WinSecSnapshotManifest $session.Snapshot;$context.Manifest.status='RUNNING'
        $null=Save-WinSecJson $context.Path $context.Manifest -ExistingOnly
    } $session
    & $module {param($session) Close-WinSecSession $session} $session
    Check ((Get-Content $session.Snapshot -Raw | ConvertFrom-Json).status -ceq 'PARTIAL') 'CLOSING_RUNNING_CAPTURE_PRESERVES_PARTIAL_STATUS'
    $closedHash=(Get-FileHash $session.Snapshot).Hash
    & $module {param($session) Close-WinSecSession $session} $session
    Check ((Get-FileHash $session.Snapshot).Hash -ceq $closedHash) 'REPEATED_CLOSE_IS_IDEMPOTENT'
    $result=@{date='2026-11-24';checks=$checks.Count;passed=$true;runtime=$PSVersionTable.PSVersion.ToString();bits=[IntPtr]::Size*8;
        nativeQueries=$false;writerEnabled=$false;workerRuntimes=@($binaries | ForEach-Object {[IO.Path]::GetFileName($_)});cases=$checks.ToArray()}
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$checks.Count+' session close concurrency checks; '+$result.runtime)
} finally {
    foreach ($process in $processes) {try {if (-not $process.HasExited) {$process.Kill();$process.WaitForExit()}} finally {$process.Dispose()}}
    $env:COMPUTERNAME=$originalHost;Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-session-close-*') {throw 'Unsafe cleanup path'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
