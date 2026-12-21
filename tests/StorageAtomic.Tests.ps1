# Local temporary JSON only. No WinSec commands, collectors, UAC or Windows queries.
[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-storage-atomic-'+[guid]::NewGuid().ToString('N'))
$processes=New-Object 'Collections.Generic.List[object]'
$canCleanTemporary=$true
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

    # Simulate a permanent storage error after staging, before replacing the destination.
    $diskFullHResult=-2147024784 # HRESULT_FROM_WIN32(ERROR_DISK_FULL), 0x80070070.
    $script:diskFullAttempts=0
    function Test-Path {
        param([string]$LiteralPath)
        if ($LiteralPath -ceq $target) {
            if (@(Get-ChildItem -LiteralPath $temporary -Filter '*.tmp' -File).Count -ne 1) {
                throw 'Expected a staged temporary before simulating disk full.'
            }
            $script:diskFullAttempts++
            throw [IO.IOException]::new('Synthetic disk full at publication.', $diskFullHResult)
        }
        Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
    }
    $failure=$null
    try { [void](Save-WinSecJson $target @{writer=2;iteration=1;padding='SYNTHETIC-DISK-FULL'}) }
    catch { $failure=$_.Exception.GetBaseException() }
    finally { Remove-Item -LiteralPath Function:\Test-Path }
    Check ($failure -is [IO.IOException] -and $failure.HResult -eq $diskFullHResult) 'DISK_FULL_ERROR_PROPAGATES'
    Check ($script:diskFullAttempts -eq 1) 'DISK_FULL_DOES_NOT_RETRY'
    Check ((Get-FileHash -LiteralPath $target).Hash -ceq $before) 'DISK_FULL_PRESERVES_DESTINATION'
    Check (@(Get-ChildItem -LiteralPath $temporary -Filter '*.tmp' -File).Count -eq 0) 'DISK_FULL_CLEANS_TEMPORARY'

    $mutexName=Get-WinSecJsonWriteMutexName $target
    # Keep the named mutex alive so exiting the writer leaves an abandoned mutex.
    $observer=[Threading.Mutex]::new($false,$mutexName)
    $writerProcess=$null
    $readyFile=Join-Path $temporary 'staged.ready'
    $writerScript=@'
$ErrorActionPreference='Stop'
. '__STORAGE__'
$target='__TARGET__'
function Test-Path {
    param([string]$LiteralPath)
    if ($LiteralPath -ceq $target) {
        # The real writer has already written and parsed the temporary JSON.
        [IO.File]::WriteAllText('__READY__','STAGED')
        Start-Sleep -Seconds 60
        throw 'The test writer was not interrupted.'
    }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
[void](Save-WinSecJson $target @{writer=2;iteration=1;padding='SYNTHETIC-UNPUBLISHED'})
'@
    $storagePath=Join-Path $root 'src/core/Storage.ps1'
    $writerScript=$writerScript.Replace('__STORAGE__',$storagePath.Replace("'","''")).Replace('__TARGET__',$target.Replace("'","''")).Replace('__READY__',$readyFile.Replace("'","''"))
    try {
        $info=[Diagnostics.ProcessStartInfo]::new()
        $info.FileName=(Get-Process -Id $PID).Path
        $info.Arguments='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($writerScript))
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $writerProcess=[Diagnostics.Process]::Start($info)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while (-not (Test-Path -LiteralPath $readyFile -PathType Leaf) -and -not $writerProcess.HasExited -and $watch.Elapsed.TotalSeconds -lt 15) {
            Start-Sleep -Milliseconds 25
        }
        Check ((Test-Path -LiteralPath $readyFile -PathType Leaf) -and -not $writerProcess.HasExited) 'WRITER_PAUSED_BEFORE_PUBLICATION'
        $staged=@(Get-ChildItem -LiteralPath $temporary -Filter '*.tmp' -File)
        Check ($staged.Count -eq 1 -and (Read-WinSecContractJson $staged[0].FullName).padding -ceq 'SYNTHETIC-UNPUBLISHED') 'UNPUBLISHED_TEMPORARY_IS_VALID_JSON'
        $stagedHash=(Get-FileHash -LiteralPath $staged[0].FullName).Hash
        Check ((Get-FileHash -LiteralPath $target).Hash -ceq $before) 'STAGED_WRITE_LEAVES_DESTINATION_INTACT'

        $writerProcess.Kill()
        Check ($writerProcess.WaitForExit(10000) -and $writerProcess.ExitCode -ne 0) 'OWNED_WRITER_TERMINATED'
        Check ((Get-FileHash -LiteralPath $target).Hash -ceq $before) 'INTERRUPTION_PRESERVES_DESTINATION'
        Check ((Get-FileHash -LiteralPath $staged[0].FullName).Hash -ceq $stagedHash) 'INTERRUPTION_LEAVES_UNPUBLISHED_TEMPORARY'
        [void](Save-WinSecJson $target @{writer=3;iteration=1;padding='SYNTHETIC-RECOVERED'})
        Check ((Read-WinSecContractJson $target).padding -ceq 'SYNTHETIC-RECOVERED') 'NEXT_SAVE_RECOVERS_AFTER_INTERRUPTION'
        $remaining=@(Get-ChildItem -LiteralPath $temporary -Filter '*.tmp' -File)
        Check ($remaining.Count -eq 1 -and $remaining[0].FullName -ceq $staged[0].FullName -and
            (Get-FileHash -LiteralPath $remaining[0].FullName).Hash -ceq $stagedHash) 'NEXT_SAVE_NEVER_PUBLISHES_OR_REUSES_ORPHAN'
        Remove-Item -LiteralPath $staged[0].FullName
    } finally {
        try {
            if ($null -ne $writerProcess -and -not $writerProcess.HasExited) {
                $canCleanTemporary=$false
                $writerProcess.Kill()
                if (-not $writerProcess.WaitForExit(10000)) { throw 'Owned writer cleanup timed out.' }
                $canCleanTemporary=$true
            }
        } finally {
            if ($null -ne $writerProcess) { $writerProcess.Dispose() }
            $observer.Dispose()
        }
    }

    $parentFile=Join-Path $temporary 'not-a-directory';[IO.File]::WriteAllText($parentFile,'SYNTHETIC_PARENT')
    $failure=$null;try {$null=Save-WinSecJson (Join-Path $parentFile 'invalid.json') @{writer=3}} catch {$failure=$_}
    Check ($null -ne $failure -and [IO.File]::ReadAllText($parentFile) -ceq 'SYNTHETIC_PARENT') 'UNWRITABLE_PARENT_PRESERVED'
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
    $base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notmatch '^winsec-storage-atomic-[a-f0-9]{32}$') {throw 'Unsafe test cleanup path'}
    if ($canCleanTemporary -and (Microsoft.PowerShell.Management\Test-Path -LiteralPath $resolved)) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
