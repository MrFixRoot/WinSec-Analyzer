# Synthetic tokens and mocked UAC only. Never requests elevation or queries collectors.
$ErrorActionPreference='Stop'
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('winsec-elevation-test-'+[guid]::NewGuid().ToString('N'))
$previousComputerName=$env:COMPUTERNAME
try {
    $env:COMPUTERNAME='SYNTHETIC_ELEVATION'
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    & (Get-Module WinSecAnalyzer) {
        param($testRoot)
        $script:assertions=0; $script:admin=$false; $script:interactive=$true; $script:launchMode='accept'
        $script:launches=0; $script:collections=0; $script:menus=0; $script:queries=0
        $script:resizes=0
        function Assert-Test {param([bool]$Condition,[string]$Message) if (-not $Condition) {throw ('FAIL: '+$Message)}; $script:assertions++}
        function Assert-ExitCode {
            param([scriptblock]$Action,[int]$Code)
            $failure=$null
            try { & $Action } catch { $failure=$_ }
            Assert-Test ($null -ne $failure) 'The operation must terminate with an error.'
            Assert-Test ((Get-WinSecExecutionExitCode $failure) -eq $Code -and $global:LASTEXITCODE -eq $Code) 'The public failure must expose the expected nonzero exit code.'
        }
        $interactiveTest=${function:Test-WinSecInteractiveExecution}
        $collection=${function:Invoke-WinSecCollection}
        function Test-WinSecElevated {return $script:admin}
        function Test-WinSecInteractiveExecution {param([switch]$NonInteractive) return ($script:interactive -and -not $NonInteractive)}
        function Start-Process {
            [CmdletBinding()]param($FilePath,$ArgumentList,$WorkingDirectory,$Verb,[switch]$PassThru)
            $script:launches++
            $script:lastLaunch=$PSBoundParameters
            if ($script:launchMode -eq 'cancel') {throw (New-Object ComponentModel.Win32Exception(1223))}
            if ($script:launchMode -eq 'fail') {throw (New-Object ComponentModel.Win32Exception(5))}
            return [pscustomobject]@{Id=12345}
        }
        function Invoke-WinSecCollection {param($Domain,$Collector,$OutputRoot,[switch]$Deep,$Session) $script:collections++;return 'SYNTHETIC'}
        function Set-WinSecDefaultWindowSize { $script:resizes++ }
        function Invoke-WinSecMenu {param($OutputRoot,$Snapshot) $script:menus++; $script:resizesAtMenu=$script:resizes}
        function Assert-WinSecWindows11 {
            $script:queries++
            [pscustomobject]@{Edition='SYNTHETIC';Build=26100;Caption='SYNTHETIC';Arch='SYNTHETIC';Warnings=@()}
        }

        # Already elevated, including automation: no relaunch and one dispatch.
        $script:admin=$true
        winsec -s windowsDefender -NonInteractive -NoBanner 6>$null
        Assert-Test ($script:launches -eq 0 -and $script:collections -eq 1) 'An elevated process must dispatch normally without UAC.'
        winsec -s windowsDefender -ElevationAttempted -NoBanner 6>$null
        Assert-Test ($script:launches -eq 0 -and $script:collections -eq 2) 'A successfully elevated child must continue without a second UAC request.'
        Assert-Test ($script:resizes -eq 0) 'Direct collection must leave the window dimensions alone.'
        winsec -NoBanner 6>$null
        Assert-Test ($script:menus -eq 1 -and $script:resizesAtMenu -eq 1) 'The default window size must be requested before rendering an elevated interactive menu.'
        winsec -NoBanner -NonInteractive 6>$null
        $script:interactive=$false
        winsec -NoBanner 6>$null
        $script:interactive=$true
        Assert-Test ($script:menus -eq 3 -and $script:resizes -eq 1) 'The explicit automation switch and a noninteractive host must skip resizing.'
        $beforeQueries=$script:queries; $beforeMenus=$script:menus; $beforeCollections=$script:collections

        # Accepted elevation ends the original invocation before any dispatch.
        $script:admin=$false
        winsec -s system -NoBanner
        Assert-Test ($script:launches -eq 1 -and $script:lastLaunch.Verb -eq 'RunAs' -and $script:lastLaunch.PassThru) 'Interactive startup must request official RunAs elevation once.'
        Assert-Test ($script:collections -eq $beforeCollections -and $script:menus -eq $beforeMenus -and $script:queries -eq $beforeQueries) 'The original process must not enter the menu, query Windows or run collectors.'
        foreach ($alias in @('win-defender','win-firewall','win-bitlocker','win-update','win-network','win-identity','win-logging','win-services')) {
            & $alias -s -Verbose:$false
            Assert-Test ((Get-Command $alias).Parameters.ContainsKey('NonInteractive')) 'Each public alias must support the automation switch.'
            $match=[regex]::Match($script:lastLaunch.ArgumentList,"FromBase64String\('(?<data>[A-Za-z0-9+/=]+)'\)")
            $forwarded=[System.Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($match.Groups['data'].Value)))
            Assert-Test ($forwarded.Parameters.ContainsKey('Verbose') -and -not $forwarded.Parameters.Verbose) 'Public aliases must preserve explicitly bound common parameters.'
        }
        Assert-Test ($script:launches -eq 9 -and $script:collections -eq $beforeCollections) 'Every direct public command must pass through the same elevation gate.'
        winsec -NoBanner
        Assert-Test ($script:menus -eq $beforeMenus -and $script:resizes -eq 1) 'Opening the menu must end the original invocation after relaunch, before resizing.'

        # Cancellation, failures, retries and automation must fail closed.
        foreach ($case in @(@('cancel',1223),@('fail',1))) {
            $script:launchMode=$case[0];$before=$script:launches
            Assert-ExitCode {winsec -s system -NoBanner} $case[1]
            Assert-Test ($script:launches -eq $before+1) 'A cancelled or failed UAC request must not retry.'
        }
        $script:launchMode='accept';$before=$script:launches
        Assert-ExitCode {winsec -s system -ElevationAttempted -NoBanner} 740
        Assert-ExitCode {winsec -s system -NonInteractive -NoBanner} 740
        Assert-ExitCode {win-firewall -s -NonInteractive} 740
        $script:interactive=$false
        Assert-ExitCode {winsec -s system -NoBanner} 740
        $script:interactive=$true
        Assert-Test ($script:launches -eq $before -and $script:collections -eq $beforeCollections -and $script:menus -eq $beforeMenus -and $script:queries -eq $beforeQueries) 'Automation and unsuccessful elevation must not launch or execute work.'
        Assert-ExitCode {winsec -s system -Session ([pscustomobject]@{}) -NoBanner} 740

        # Actual interaction classifier, isolated from the real console/CI environment.
        $context=[pscustomobject]@{UserInteractive=$true;ConsoleHost=$true;Redirected=$false;Automation=$false;Remote=$false;ProcessArguments=@('powershell.exe','-NoProfile')}
        Assert-Test (& $interactiveTest -Context $context) 'A confirmed interactive console may request UAC.'
        Assert-Test (-not (& $interactiveTest -Context $context -NonInteractive)) 'Explicit automation must never be classified as interactive.'
        foreach ($flag in @('UserInteractive','ConsoleHost','Redirected','Automation','Remote')) {
            $original=$context.$flag;$context.$flag=-not $original
            Assert-Test (-not (& $interactiveTest -Context $context)) ('Noninteractive context must reject UAC: '+$flag)
            $context.$flag=$original
        }
        foreach ($argument in @('-NonInteractive','-NonI','-noniNTERACTIVE')) {
            $context.ProcessArguments=@('powershell.exe',$argument,'-File','run.ps1')
            Assert-Test (-not (& $interactiveTest -Context $context)) 'PowerShell host automation switches must disable UAC.'
        }
        $context.ProcessArguments=@('powershell.exe','-File','run.ps1','-Snapshot','-NonInteractive')
        Assert-Test (& $interactiveTest -Context $context) 'Application argument data must not be interpreted as host switches.'

        # Backstops reject collection/context creation before queries or filesystem writes.
        Assert-ExitCode {& $collection -Domain SystemSecurity -Collector WindowsDefender -OutputRoot $testRoot} 740
        Assert-ExitCode {New-WinSecCollectionContext -OS @{} -OutputRoot $testRoot} 740
        Assert-Test (-not (Test-Path -LiteralPath $testRoot) -and $script:queries -eq $beforeQueries) 'An unelevated collection must not query Windows or create any snapshot directory.'
        $script:admin=$true
        $snapshot=New-WinSecCollectionContext -OS (Assert-WinSecWindows11) -OutputRoot $testRoot -Domain SystemSecurity -Interactive
        $manifest=Get-Content -LiteralPath $snapshot.Path -Raw | ConvertFrom-Json
        Assert-Test ($manifest.elevated -is [bool] -and $manifest.elevated) 'The persisted manifest must record administrative execution as a boolean.'
        Assert-Test (($manifest.PSObject.Properties.Name -join ',') -notmatch 'credential|token|password|identity') 'The administrative marker must contain no credentials or token data.'
        $snapshot.Manifest.elevated=$false
        [void](Save-WinSecJson -Path $snapshot.Path -Value $snapshot.Manifest)
        $hash=Get-WinSecHash $snapshot.Path
        $session=New-WinSecSession -OutputRoot $testRoot -Snapshot $snapshot.Path
        $session.Context=$snapshot;$session.RunId=$snapshot.Manifest.runId
        $failure=$null
        try {& $collection -Domain SystemSecurity -Collector WindowsDefender -Session $session} catch {$failure=$_}
        Assert-Test ($null -ne $failure -and $failure.Exception.Message -match 'no acredita') 'A legacy unelevated snapshot must not accept new evidence.'
        Assert-Test ((Get-WinSecHash $snapshot.Path) -eq $hash -and -not (Get-WinSecSnapshotManifest $snapshot.Path).Manifest.elevated) 'Historical snapshots must remain readable and unchanged.'

        # Exercise the exact serialized relaunch command in a regular child process.
        # This synthetic entry point has no Windows queries and does not use RunAs.
        $probe=Join-Path $testRoot ('synthetic folder with spaces [literal] '+[char]0x00f1)
        [void](New-Item -ItemType Directory -Path $probe)
        $probeScript=@'
[CmdletBinding()]
param([switch]$Scan,[string]$Domain,[string]$Analyze,[string]$Collector,[string]$Snapshot,[string]$OutputRoot,[int]$Correlation,[switch]$Nist,[switch]$WinSecBaseline,[switch]$Deep,[switch]$NoBanner,[string]$ReportFormat,[switch]$ElevationAttempted)
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
$values=@{}
foreach ($key in $PSBoundParameters.Keys) {
    $value=$PSBoundParameters[$key]
    if ($value -is [System.Management.Automation.SwitchParameter]) {$value=$value.IsPresent}
    $values[$key]=$value
}
[pscustomobject]@{parameters=$values;cwd=(Get-Location).ProviderPath;processCwd=[Environment]::CurrentDirectory} | ConvertTo-Json -Depth 8 -Compress
'@
        [IO.File]::WriteAllText((Join-Path $probe 'run.ps1'),$probeScript)
        $realRoot=$script:WinSecRoot
        try {
            $script:WinSecRoot=$probe
            Push-Location -LiteralPath $probe
            try {
                $tricky='SYNTHETIC spaces '' quote " double $variable `tick ; & | < > Unicode '+[char]0x00f1+' \trailing\'
                $parameters=@{Scan=[System.Management.Automation.SwitchParameter]$true;Domain='system';Analyze=$tricky;Collector='windowsDefender';Snapshot=$tricky;OutputRoot='.\relative folder\';Correlation=4;Nist=$true;WinSecBaseline=[System.Management.Automation.SwitchParameter]$false;Deep=$true;NoBanner=$true;ReportFormat='Html'}
                $request=New-WinSecElevationRequest -Parameters $parameters
                Assert-Test ($request.WorkingDirectory -eq $probe -and $request.ArgumentList -notmatch 'ExecutionPolicy|Bypass') 'Relaunch must preserve the working directory without changing execution policies.'
                $info=New-Object Diagnostics.ProcessStartInfo
                $info.FileName=$request.FilePath;$info.Arguments=$request.ArgumentList;$info.WorkingDirectory=$testRoot
                $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
                $info.StandardOutputEncoding=[Text.Encoding]::UTF8
                $process=[Diagnostics.Process]::Start($info)
                try {
                    $stdout=$process.StandardOutput.ReadToEnd();$stderr=$process.StandardError.ReadToEnd()
                    Assert-Test ($process.WaitForExit(30000) -and $process.ExitCode -eq 0) ('Synthetic relaunch failed: '+$stderr)
                    $actual=$stdout | ConvertFrom-Json
                    foreach ($key in $parameters.Keys) {
                        Assert-Test ($actual.parameters.$key -ceq $parameters[$key]) ('Relaunch must preserve parameter exactly: '+$key)
                    }
                    Assert-Test ($actual.parameters.ElevationAttempted -and $actual.cwd -eq $probe -and $actual.processCwd -eq $probe) 'Child startup must restore PowerShell and process cwd explicitly and carry the no-retry marker.'
                } finally { $process.Dispose() }
            } finally { Pop-Location }
        } finally { $script:WinSecRoot=$realRoot }

        # The real script entry point must return an OS error code for automation.
        $entryFolder=Join-Path $testRoot 'entry'
        [void](New-Item -ItemType Directory -Path $entryFolder)
        Copy-Item -LiteralPath (Join-Path $realRoot 'run.ps1') -Destination (Join-Path $entryFolder 'run.ps1')
        $executionFile=(Join-Path $realRoot 'src/core/Execution.ps1').Replace("'","''")
        $stub=". '$executionFile'"+@'

function Test-WinSecElevated {return $false}
function winsec {
    [CmdletBinding()]param([switch]$Scan,[string]$Domain,[switch]$NonInteractive)
    [void](Initialize-WinSecExecution -Parameters $PSBoundParameters -NonInteractive:$NonInteractive)
}
Export-ModuleMember -Function winsec
'@
        [IO.File]::WriteAllText((Join-Path $entryFolder 'WinSecAnalyzer.psm1'),$stub)
        $info=New-Object Diagnostics.ProcessStartInfo
        $info.FileName=$request.FilePath;$info.Arguments=('-NoProfile -NonInteractive -File "'+(Join-Path $entryFolder 'run.ps1')+'" -s system -NonInteractive')
        $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($info)
        try {
            $stdout=$process.StandardOutput.ReadToEnd();$stderr=$process.StandardError.ReadToEnd()
            Assert-Test ($process.WaitForExit(30000) -and $process.ExitCode -eq 740 -and $stderr -match 'no interactiva') 'run.ps1 must emit a clear message and exit 740 without UAC in automation.'
        } finally { $process.Dispose() }
        Write-Output ('PASS: '+$script:assertions+' administrative execution assertions')
    } $testRoot
} finally {
    $env:COMPUTERNAME=$previousComputerName
    $resolved=[IO.Path]::GetFullPath($testRoot)
    $temporary=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($temporary,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-elevation-test-*') {throw 'Unsafe test cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
