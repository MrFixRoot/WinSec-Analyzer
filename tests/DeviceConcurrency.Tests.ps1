# Participating inventory operations only, with synthetic devices and owned children.
[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-device-concurrency-'+[guid]::NewGuid().ToString('N'))
$processes=New-Object 'Collections.Generic.List[object]'
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $worker=Join-Path $temporary 'worker.ps1'
    $code=@'
param([string]$Project,[string]$OutputRoot,[string]$Gate,[string]$Mode,[int]$Worker)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Project 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
& (Get-Module WinSecAnalyzer) {
    param($OutputRoot,$Gate,$Mode,$Worker)
    function Get-CimInstance {throw 'Native queries forbidden'}
    function Get-ItemProperty {throw 'Native queries forbidden'}
    function Get-WinSecLocalDevice {throw 'Native detection forbidden'}
    $script:originalInventoryReader=(Get-Command Get-WinSecDeviceInventory).ScriptBlock
    function Get-WinSecDeviceInventory {
        param($OutputRoot)
        $saved=& $script:originalInventoryReader -OutputRoot $OutputRoot
        # Force competing actors to overlap between their read and write.
        Start-Sleep -Milliseconds 35
        return $saved
    }
    function Synthetic {param($Name) [pscustomobject]@{id=$Name;host=$Name;hardware=$null;os=$null;warnings=@()}}
    [IO.File]::WriteAllText((Join-Path $Gate ('ready-'+$Worker)), 'SYNTHETIC')
    $watch=[Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath (Join-Path $Gate 'go'))) {
        if ($watch.Elapsed.TotalSeconds -gt 30) {throw 'Synthetic gate timeout'}
        Start-Sleep -Milliseconds 10
    }
    switch ($Mode) {
        'Distinct' {
            foreach ($index in 1..3) {
                $name='SYNTHETIC_W'+$Worker+'_N'+$index
                [void](Register-WinSecDevice -OutputRoot $OutputRoot -LocalDevice (Synthetic $name))
                [void](Rename-WinSecDevice -OutputRoot $OutputRoot -DeviceId $name -Name ('Saved '+$name))
                [void](Register-WinSecDevice -OutputRoot $OutputRoot -LocalDevice (Synthetic $name))
            }
        }
        'Shared' {
            foreach ($iteration in 1..4) {
                [void](Register-WinSecDevice -OutputRoot $OutputRoot -LocalDevice (Synthetic 'SYNTHETIC_SHARED'))
                if ($Worker -eq 0 -and $iteration -eq 1) {
                    [void](Rename-WinSecDevice -OutputRoot $OutputRoot -DeviceId SYNTHETIC_SHARED -Name 'Saved shared alias')
                }
            }
        }
        'Remove' {
            switch ($Worker) {
                0 {[void](Remove-WinSecDeviceData -OutputRoot $OutputRoot -DeviceId SYNTHETIC_REMOVE -Confirmation SYNTHETIC_REMOVE)}
                1 {[void](Rename-WinSecDevice -OutputRoot $OutputRoot -DeviceId SYNTHETIC_KEEP -Name 'Saved keep alias')}
                default {[void](Register-WinSecDevice -OutputRoot $OutputRoot -LocalDevice (Synthetic 'SYNTHETIC_NEW'))}
            }
        }
    }
} $OutputRoot $Gate $Mode $Worker
'@
    [IO.File]::WriteAllText($worker,$code)
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $checks=New-Object 'Collections.Generic.List[string]'
    function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
    $binaries=@((Get-Process -Id $PID).Path)
    $ps51=Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $ps7=Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $ps51) {$binaries+= $ps51}
    if ($null -ne $ps7) {$binaries+= $ps7.Source}
    $binaries=@($binaries | Select-Object -Unique)
    $rootLiteral=$root.Replace("'","''");$workerLiteral=$worker.Replace("'","''")
    foreach ($mode in @('Distinct','Shared','Remove')) {
        $caseRoot=Join-Path $temporary $mode;$gate=Join-Path $temporary ($mode+'-gate')
        [void](New-Item -ItemType Directory -Path $gate)
        $keepPath=$null;$keepHash=$null
        if ($mode -eq 'Remove') {
            $seed=& (Get-Module WinSecAnalyzer) {
                param($caseRoot)
                foreach ($name in @('SYNTHETIC_REMOVE','SYNTHETIC_KEEP')) {
                    [void](Register-WinSecDevice -OutputRoot $caseRoot -LocalDevice ([pscustomobject]@{id=$name;host=$name;hardware=$null;os=$null;warnings=@()}))
                    $file=Join-Path $caseRoot ('Windows11_SYNTHETIC_22631/'+$name+'/SYNTHETIC_RUN/manifest.json')
                    [void](Save-WinSecJson $file @{schemaVersion='1';host=$name;synthetic=$true})
                    if ($name -eq 'SYNTHETIC_KEEP') {$file}
                }
            } $caseRoot
            $keepPath=$seed;$keepHash=(Get-FileHash -LiteralPath $keepPath).Hash
        }
        $start=$processes.Count
        foreach ($index in 0..2) {
            $command="& '$workerLiteral' -Project '$rootLiteral' -OutputRoot '"+$caseRoot.Replace("'","''")+"' -Gate '"+$gate.Replace("'","''")+"' -Mode '$mode' -Worker $index"
            $info=New-Object Diagnostics.ProcessStartInfo
            $info.FileName=$binaries[$index % $binaries.Count]
            $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
            $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
            [void]$processes.Add([Diagnostics.Process]::Start($info))
        }
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (@(Get-ChildItem -LiteralPath $gate -Filter 'ready-*').Count -lt 3) {
            if ($watch.Elapsed.TotalSeconds -gt 30 -or @($processes | Select-Object -Skip $start | Where-Object {$_.HasExited}).Count -gt 0) {throw 'Synthetic worker failed before gate'}
            Start-Sleep -Milliseconds 10
        }
        [IO.File]::WriteAllText((Join-Path $gate 'go'),'SYNTHETIC')
        foreach ($process in @($processes | Select-Object -Skip $start)) {
            if (-not $process.WaitForExit(30000)) {throw 'Owned inventory worker timeout'}
            $stderr=$process.StandardError.ReadToEnd();$stdout=$process.StandardOutput.ReadToEnd()
            Check ($process.ExitCode -eq 0) ('WORKER_'+$mode+' '+$stderr+$stdout)
        }
        $saved=Get-Content -LiteralPath (Join-Path $caseRoot 'inventory.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($mode -eq 'Distinct') {
            Check ($saved.devices.Count -eq 9) 'ALL_DISTINCT_DEVICES_RETAINED'
            foreach ($device in $saved.devices) {Check ($device.name -ceq ('Saved '+$device.host)) ('ALIAS_RETAINED_'+$device.id)}
        } elseif ($mode -eq 'Shared') {
            Check ($saved.devices.Count -eq 1 -and $saved.devices[0].id -ceq 'SYNTHETIC_SHARED') 'CONCURRENT_REGISTRATION_IS_UNIQUE'
            Check ($saved.devices[0].name -ceq 'Saved shared alias') 'REFRESH_PRESERVES_CONCURRENT_RENAME'
        } else {
            Check ($saved.devices.Count -eq 2 -and @($saved.devices | Where-Object {$_.id -ceq 'SYNTHETIC_REMOVE'}).Count -eq 0) 'REMOVAL_RETAINS_OTHER_UPDATES'
            Check (@($saved.devices | Where-Object {$_.id -ceq 'SYNTHETIC_KEEP'})[0].name -ceq 'Saved keep alias') 'REMOVAL_PRESERVES_CONCURRENT_RENAME'
            Check ((Get-FileHash -LiteralPath $keepPath).Hash -ceq $keepHash) 'OTHER_DEVICE_SNAPSHOT_UNCHANGED'
            Check (-not (Test-Path -LiteralPath (Join-Path $caseRoot 'Windows11_SYNTHETIC_22631/SYNTHETIC_REMOVE'))) 'ONLY_REMOVED_DEVICE_TREE_DELETED'
            & (Get-Module WinSecAnalyzer) {
                param($caseRoot)
                $failed=$false;try {$null=Remove-WinSecDeviceData $caseRoot SYNTHETIC_KEEP wrong} catch {$failed=$true}
                if (-not $failed) {throw 'Exact confirmation must still be required'}
                [void](Rename-WinSecDevice $caseRoot SYNTHETIC_KEEP 'Final alias')
            } $caseRoot
            Check (@((Get-Content -LiteralPath (Join-Path $caseRoot 'inventory.json') -Raw | ConvertFrom-Json).devices | Where-Object {$_.name -ceq 'Final alias'}).Count -eq 1) 'FAILED_OPERATION_RELEASES_INVENTORY_LOCK'
        }
    }
    $result=@{checks=$checks.Count;cases=@($checks.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);
        workerRuntimes=@($binaries | ForEach-Object {[IO.Path]::GetFileName($_)});nativeQueries=$false;writerEnabled=$false}
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6))}
    Write-Output ('PASS: '+$checks.Count+' concurrent inventory checks; '+$result.runtime)
} finally {
    foreach ($process in $processes) {try {if (-not $process.HasExited) {$process.Kill();$process.WaitForExit()}} finally {$process.Dispose()}}
    Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary)
    if (-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-device-concurrency-*') {throw 'Unsafe test cleanup path'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
