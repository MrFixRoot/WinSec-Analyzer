# Local temporary JSON only. No WinSec commands, collectors, UAC or Windows queries.
[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-storage-atomic-'+[guid]::NewGuid().ToString('N'))
$processes=New-Object 'Collections.Generic.List[object]'
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    . (Join-Path $root 'src/core/EvidenceContract.ps1')
    . (Join-Path $root 'src/core/Storage.ps1')
    $script:WinSecRoot=$root
    $checks=New-Object 'Collections.Generic.List[string]'
    function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
    $target=Join-Path $temporary 'atomic.json'
    $script:racePath=$target;$script:injectRace=$true
    function Test-Path {
        param([string]$LiteralPath)
        if ($LiteralPath -ceq $script:racePath -and $script:injectRace) {
            $script:injectRace=$false
            [IO.File]::WriteAllText($LiteralPath,'{"writer":0,"iteration":0,"padding":"SYNTHETIC"}')
            return $false # Another writer won immediately after the existence check.
        }
        Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
    }
    try { [void](Save-WinSecJson $target @{writer=1;iteration=1;padding='SYNTHETIC'}) }
    finally { Remove-Item -LiteralPath Function:\Test-Path }
    Check ((Get-Content $target -Raw | ConvertFrom-Json).writer -eq 1) 'INITIAL_CREATE_RACE_RETRIED_WITH_REPLACE'
    Check (@(Get-ChildItem $temporary -Filter '*.tmp').Count -eq 0) 'CREATE_RACE_TEMP_CLEANED'
    $before=(Get-FileHash $target).Hash
    $lock=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
    try {
        $failure=$null;try {$null=Save-WinSecJson $target @{writer=2}} catch {$failure=$_}
        Check ($null -ne $failure) 'LOCK_FAILURE_IS_REPORTED'
    } finally { $lock.Dispose() }
    Check ((Get-FileHash $target).Hash -ceq $before) 'LOCK_FAILURE_PRESERVES_ORIGINAL'
    Check (@(Get-ChildItem $temporary -Filter '*.tmp').Count -eq 0) 'LOCK_FAILURE_TEMP_CLEANED'
    $parentFile=Join-Path $temporary 'not-a-directory';[IO.File]::WriteAllText($parentFile,'SYNTHETIC_PARENT')
    $failure=$null;try {$null=Save-WinSecJson (Join-Path $parentFile 'invalid.json') @{writer=3}} catch {$failure=$_}
    Check ($null -ne $failure -and [IO.File]::ReadAllText($parentFile) -ceq 'SYNTHETIC_PARENT') 'UNWRITABLE_PARENT_PRESERVED'
    $mutexName=Get-WinSecJsonWriteMutexName $target
    Push-Location -LiteralPath $temporary
    try {
        Check ($mutexName -ceq (Get-WinSecJsonWriteMutexName '.\ATOMIC.JSON')) 'RELATIVE_CASE_ALIASES_SHARE_MUTEX'
        $future=Join-Path $temporary 'future-parent/child/next.json'
        $futureMutex=Get-WinSecJsonWriteMutexName $future
        $relativeFuture='.\future-parent\child\NEXT.JSON'
        Check ($futureMutex -ceq (Get-WinSecJsonWriteMutexName $relativeFuture)) 'UNCREATED_PARENT_ALIASES_SHARE_MUTEX'
        [void](Save-WinSecJson -Path $relativeFuture -Value @{writer=1;iteration=1;padding='SYNTHETIC'})
        Check ($futureMutex -ceq (Get-WinSecJsonWriteMutexName $future)) 'FIRST_WRITE_PRESERVES_MUTEX_IDENTITY'
    } finally {Pop-Location}
    Check ($mutexName -cne (Get-WinSecJsonWriteMutexName (Join-Path $temporary 'other.json'))) 'DISTINCT_PATHS_HAVE_DISTINCT_MUTEXES'
    $oldProcessDirectory=[Environment]::CurrentDirectory
    Push-Location -LiteralPath $temporary
    try {
        $location=(Get-Location).ProviderPath
        [Environment]::CurrentDirectory=$root
        [void](Save-WinSecJson '.\relative [literal].json' @{schemaVersion='1';synthetic=$true})
        Check (Test-Path -LiteralPath (Join-Path $location 'relative [literal].json')) 'RELATIVE_WRITE_USES_POWERSHELL_LOCATION'
        Check ((Get-WinSecOutputRoot '.\relative-evidence') -ceq (Join-Path $location 'relative-evidence')) 'OUTPUT_ROOT_USES_POWERSHELL_LOCATION'
        Check ((Get-WinSecSnapshotManifest '.\relative [literal].json').Path -ceq (Join-Path $location 'relative [literal].json')) 'SNAPSHOT_USES_POWERSHELL_LOCATION'
    } finally {[Environment]::CurrentDirectory=$oldProcessDirectory;Pop-Location}
    $keepAlive=New-Object Threading.Mutex($false,$mutexName)
    $abandoner=$null
    try {
        $code="`$m=New-Object Threading.Mutex(`$false,'$mutexName');[void]`$m.WaitOne();[Environment]::Exit(0)"
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=(Get-Process -Id $PID).Path;$info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true
        $abandoner=[Diagnostics.Process]::Start($info)
        if (-not $abandoner.WaitForExit(10000)) {throw 'Owned abandonment child timed out'}
        Check ($abandoner.ExitCode -eq 0) 'ABANDONED_OWNER_CHILD_EXITED'
        [void](Save-WinSecJson $target @{writer=1;iteration=1;padding='SYNTHETIC'})
        Check ((Get-Content $target -Raw | ConvertFrom-Json).padding -ceq 'SYNTHETIC') 'ABANDONED_MUTEX_RECOVERED'
        $abandoner.Dispose();$abandoner=$null
        $code="`$m=New-Object Threading.Mutex(`$false,'$mutexName');if (-not `$m.WaitOne(1000)) {exit 1};`$m.ReleaseMutex();`$m.Dispose()"
        $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $abandoner=[Diagnostics.Process]::Start($info)
        if (-not $abandoner.WaitForExit(10000)) {throw 'Owned release-check child timed out'}
        Check ($abandoner.ExitCode -eq 0) 'OTHER_PROCESS_CAN_ACQUIRE_RECOVERED_MUTEX'
    } finally {
        if ($null -ne $abandoner) {if (-not $abandoner.HasExited) {$abandoner.Kill();$abandoner.WaitForExit()};$abandoner.Dispose()}
        $keepAlive.Dispose()
    }
    # Four owned children contend on one replaceable JSON. Share-delete readers
    # inspect complete generations without holding a lock against the writers.
    $storage=(Join-Path $root 'src/core/Storage.ps1').Replace("'","''")
    $destination=$target.Replace("'","''")
    $binary=(Get-Process -Id $PID).Path
    for ($writer=1;$writer -le 4;$writer++) {
        $code="`$ErrorActionPreference='Stop';. '$storage';foreach (`$i in 1..8) {[void](Save-WinSecJson -Path '$destination' -Value @{writer=$writer;iteration=`$i;padding=('SYNTHETIC'*256)})}"
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$binary;$info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardError=$true;$info.RedirectStandardOutput=$true
        [void]$processes.Add([Diagnostics.Process]::Start($info))
    }
    $watch=[Diagnostics.Stopwatch]::StartNew();$reads=0;$readRetries=0
    while (@($processes | Where-Object {-not $_.HasExited}).Count -gt 0) {
        if ($watch.Elapsed.TotalSeconds -gt 30) {throw 'Owned storage test children timed out'}
        try {$stream=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))}
        catch {
            $cause=$_.Exception.GetBaseException();$code=$cause.HResult -band 0xffff
            if ($cause -isnot [IO.IOException] -or $code -notin @(2,32,33)) {throw}
            $readRetries++;[Threading.Thread]::Sleep(5);continue
        }
        $reader=New-Object IO.StreamReader($stream)
        try {$value=ConvertFrom-Json -InputObject $reader.ReadToEnd()} finally {$reader.Dispose()}
        if ($value.writer -notin 1..4 -or $value.iteration -notin 1..8 -or -not $value.padding.StartsWith('SYNTHETIC')) {throw 'Torn or invalid JSON generation'}
        $reads++;[Threading.Thread]::Sleep(5)
    }
    foreach ($process in $processes) {
        $stderr=$process.StandardError.ReadToEnd();$stdout=$process.StandardOutput.ReadToEnd()
        Check ($process.ExitCode -eq 0) ('CHILD_EXIT_CLEAN_'+$process.ExitCode+' '+$stderr+$stdout)
    }
    Check ($reads -gt 0) 'CONCURRENT_READERS_ONLY_SAW_COMPLETE_JSON'
    Check (@(Get-ChildItem $temporary -Filter '*.tmp').Count -eq 0) 'CONCURRENT_WRITERS_CLEAN_TEMPORARIES'
    $result=@{checks=$checks.Count;cases=@($checks.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);concurrentReads=$reads;transientReadRetries=$readRetries;nativeQueries=$false}
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 8))}
    Write-Output ('PASS: '+$checks.Count+' storage atomicity checks; '+$result.runtime)
} finally {
    foreach ($process in $processes) {try {if (-not $process.HasExited) {$process.Kill();$process.WaitForExit()}} finally {$process.Dispose()}}
    $resolved=[IO.Path]::GetFullPath($temporary)
    if (-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-storage-atomic-*') {throw 'Unsafe test cleanup path'}
    if (Microsoft.PowerShell.Management\Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
