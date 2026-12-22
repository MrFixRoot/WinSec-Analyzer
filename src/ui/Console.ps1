function Show-WinSecBanner {
    [CmdletBinding()]
    param(
        [string]$Nickname='mrRoot',
        [string]$Description='Windows Security Auditor',
        [string]$GitHub='https://github.com/MrFixRoot/WinSec-Analyzer',
        [string]$LinkedIn='https://www.linkedin.com/in/normanlp/',
        [int]$Width=0
    )
    $logo=@(
        '██╗    ██╗██╗███╗   ██╗███████╗███████╗ ██████╗'
        '██║    ██║██║████╗  ██║██╔════╝██╔════╝██╔════╝'
        '██║ █╗ ██║██║██╔██╗ ██║███████╗█████╗  ██║     '
        '██║███╗██║██║██║╚██╗██║╚════██║██╔══╝  ██║     '
        '╚███╔███╔╝██║██║ ╚████║███████║███████╗╚██████╗'
        ' ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝ ╚═════╝'
    )
    if ($Width -le 0) { try { $Width=$Host.UI.RawUI.WindowSize.Width } catch { $Width=80 } }
    Write-Host ''
    foreach ($line in $logo) {
        $pad=[math]::Max(0,[int][math]::Floor(($Width-$line.Length)/2))
        Write-Host ((' '*$pad)+$line) -ForegroundColor Cyan
    }
    Write-Host ''
    Write-Host ('  '+$Description+'  |  by '+$Nickname) -ForegroundColor White
    Write-Host ('  GitHub   : '+$GitHub) -ForegroundColor DarkGray
    Write-Host ('  LinkedIn : '+$LinkedIn) -ForegroundColor DarkGray
    Write-Host '  Platform : Windows 11 desktop ONLY  |  Mode: READ-ONLY' -ForegroundColor DarkGray
    Write-Host ''
}

function Show-WinSecNotifications {
    param($Session,[string[]]$Warnings=@(),[string[]]$Messages=@())
    $messages=@(@($Session.Notifications)+$Messages | Where-Object { $_ } | Select-Object -Unique)
    $warnings=@(@($Session.Warning)+$Warnings | Where-Object { $_ } | Select-Object -Unique)
    $Session.Notifications=@()
    $Session.Warning=$null
    $width=80
    try { $width=[math]::Max(8,$Host.UI.RawUI.BufferSize.Width) } catch { }
    $capacity=$width-3
    $lines=New-Object 'System.Collections.Generic.List[object]'
    $items=@($messages | ForEach-Object {[pscustomobject]@{Text=[string]$_;Color='Cyan'}})+
        @($warnings | ForEach-Object {[pscustomobject]@{Text=('Warning: '+$_);Color='Yellow'}})
    foreach ($item in $items) {
        foreach ($part in ($item.Text -split '\r\n|\n|\r')) {
            $line=$part
            while ($line.Length -gt $capacity) {
                $lines.Add([pscustomobject]@{Text=$line.Substring(0,$capacity);Color=$item.Color})
                $line=$line.Substring($capacity)
            }
            $lines.Add([pscustomobject]@{Text=$line;Color=$item.Color})
        }
    }
    # Keep the same reserved height across pages and after dismissing a message.
    $Session.MessageRows=[math]::Max($Session.MessageRows,[math]::Max(1,$lines.Count))
    $origin=Get-WinSecCursor
    Write-Host ''
    foreach ($line in $lines) { Write-Host ('  '+$line.Text) -ForegroundColor $line.Color }
    for ($i=$lines.Count; $i -lt $Session.MessageRows; $i++) { Write-Host '' }
    Write-Host ''
    $Session.MessageArea=[pscustomobject]@{ Origin=$origin; Rows=($Session.MessageRows+2); Active=($lines.Count -gt 0) }
}

function Show-WinSecReportLink {
    param([string]$Path,[switch]$PlainText)
    $localUri=$null
    if (-not [Uri]::TryCreate($Path,[UriKind]::Absolute,[ref]$localUri) -or -not $localUri.IsFile -or $localUri.IsUnc) {
        Write-Host ('Reporte guardado: '+$Path) -ForegroundColor Cyan
        return
    }
    $uri=$localUri.AbsoluteUri
    if (-not $PlainText -and $Host.UI.SupportsVirtualTerminal -and -not [Console]::IsOutputRedirected) {
        $escape=[char]27
        $end=[char]7
        $link="${escape}]8;;${uri}${end}${uri}${escape}]8;;${end}"
        Write-Host ('Reporte guardado: '+$link) -ForegroundColor Cyan
        return
    }
    Write-Host ('Reporte guardado: '+$uri) -ForegroundColor Cyan
}

function Show-WinSecMenuPage {
    param([string]$View,$Session,[string]$Domain,$Agent,$Catalog)
    Clear-Host
    Show-WinSecBanner
    if ($Session.DeviceName) { Write-Host ('  Device: '+$Session.DeviceName) -ForegroundColor Cyan }
    $sections=@(Get-WinSecSections)
    $section=@($sections | Where-Object { $_.Domain -eq $Domain })
    switch ($View) {
        'main' {
            Write-Host '  SYSTEM AUDIT' -ForegroundColor Cyan
            foreach ($item in $sections) {
                $agents=@($Catalog | Where-Object { $_.domain -eq $item.Domain })
                $states=@($agents | ForEach-Object { Get-WinSecCollectorState $Session $_.id })
                $complete=@($states | Where-Object { $_.Status -eq 'COMPLETED' }).Count
                $attempted=@($states | Where-Object { $_.Text -ne 'Not yet' }).Count
                $label=if ($complete -eq $agents.Count) {'Scanned'} elseif ($attempted -eq 0) {'Not yet'} else {'{0}/{1} scanned' -f $attempted,$agents.Count}
                $color=if ($complete -eq $agents.Count) {'Green'} elseif ($attempted -gt 0) {'Yellow'} else {'Gray'}
                Write-Host ('  [{0}] {1,-24} {2}' -f $item.Number,$item.Name,$label) -ForegroundColor $color
            }
            Write-Host ''
            Write-Host '  PLUS' -ForegroundColor Cyan
            Write-Host '  [+] Cross-Domain Correlation' -ForegroundColor DarkCyan
        }
        'section' {
            Write-Host ('  '+$section[0].Name) -ForegroundColor Cyan
            $agents=@($Catalog | Where-Object { $_.domain -eq $Domain })
            for ($i=0; $i -lt $agents.Count; $i++) {
                $state=Get-WinSecCollectorState $Session $agents[$i].id
                $name=ConvertTo-WinSecControlName $agents[$i].id
                Write-Host ('  [{0}] {1,-26} {2}' -f ($i+1),$name,$state.Text) -ForegroundColor $state.Color
            }
        }
        'control' {
            $state=Get-WinSecCollectorState $Session $Agent.id
            Write-Host ('  '+(ConvertTo-WinSecControlName $Agent.id)+' | '+$state.Text) -ForegroundColor $state.Color
            Write-Host ('  '+$Agent.description) -ForegroundColor DarkGray
            Write-Host ''
            Write-Host '  [A] Analyze'
        }
        'framework' {
            Write-Host ('  Analyze / '+(ConvertTo-WinSecControlName $Agent.id)) -ForegroundColor Cyan
            Write-Host '  [N] NIST CSF 2.0'
            Write-Host '  [W] WinSec Baseline'
        }
        'correlations' {
            Write-Host '  PLUS / Cross-Domain Correlation' -ForegroundColor Cyan
            Write-Host '  [1] Network Security + Services & Hardening'
            Write-Host '  [2] Identity & Access + Logging & Auditing'
            Write-Host '  [3] Network Security + Identity & Access'
            Write-Host '  [4] System Security + Logging & Auditing'
            Write-Host '  [5] All Available Correlations (1, 2, 3, 4)'
        }
    }
    Show-WinSecNotifications -Session $Session
}

function Wait-WinSecResult {
    param([string]$Domain='all',[string]$Collector)
    $draft=''
    while ($true) {
        $answer=Read-WinSecInput -Shortcuts 'q' -CompleteCommands -CompletionDomain $Domain -CompletionCollector $Collector -InitialText $draft -KeepDraft
        if ($answer.HelpRequested) {
            $help=Open-WinSecHelp -View result -Domain $Domain -Collector $Collector -Draft $answer.Text
            if ($help.Cancelled -or $help.HelpRequested) {
                $draft=$help.Text
                continue
            }
            return @{ Command=$help.Text; Draft=''; FromHelp=$true }
        }
        if ($answer.Cancelled) { return @{ Command=''; Draft=$answer.Text; FromHelp=$false } }
        return @{ Command=$answer.Text; Draft=''; FromHelp=$false }
    }
}

function Format-WinSecDeviceScanEvent {
    param($Event,[string]$Unavailable)
    if ($null -eq $Event) { return $Unavailable }
    $localTime=$Event.AtUtc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss zzz',[Globalization.CultureInfo]::InvariantCulture)
    return ('{0} (local) | {1}' -f $localTime,$Event.Status)
}

function Get-WinSecDevicePageRows {
    param([string]$OutputRoot,$LocalDevice,$Session)
    $ErrorActionPreference='Stop'
    $history=Get-WinSecDeviceInventory -OutputRoot $OutputRoot -IncludeScanSummary
    foreach ($device in @($history.Inventory.devices | Sort-Object @{Expression={$_.id -ne $LocalDevice.id}},name)) {
        $summary=$history.ScanSummaries[$device.id]
        $displayVersion=Get-WinSecOptionalField (Get-WinSecOptionalField $device 'os') 'displayVersion'
        if ([string]::IsNullOrWhiteSpace([string]$displayVersion) -and $summary.SnapshotCount -gt 0) {
            try {
                $snapshot=Get-WinSecDeviceSnapshots -OutputRoot $OutputRoot -DeviceId $device.id | Select-Object -First 1
                if ($null -ne $snapshot) {
                    $manifest=(Get-WinSecSnapshotManifest -Snapshot $snapshot.FullName).Manifest
                    $sourceHost=Get-WinSecOptionalField $manifest 'host'
                    if ($sourceHost -is [string] -and $sourceHost -ieq $device.host) {
                        $displayVersion=Get-WinSecOptionalField (Get-WinSecOptionalField $manifest 'os') 'displayVersion'
                    }
                }
            } catch { Add-WinSecWarning -Session $Session -Message ('Saved Windows version unavailable for '+$device.name+'.') }
        }
        $release=if ([string]::IsNullOrWhiteSpace([string]$displayVersion)) {'Windows 11 (version unavailable)'} else {'Windows 11 '+$displayVersion}
        $snapshotLabel=if ($null -eq $summary.SnapshotCount) {'snapshot count unavailable'} else {'{0} snapshots' -f $summary.SnapshotCount}
        $historyLabel=switch ($summary.Status) {
            'NEVER_SCANNED' {' | Never scanned'}
            'PARTIAL' {' | Scan history incomplete'}
            'UNKNOWN' {' | Scan history unavailable'}
            default {''}
        }
        $missingAttempt=if ($summary.Status -eq 'NEVER_SCANNED') {'Not yet scanned'} else {'Unavailable'}
        $missingSuccess=if ($summary.Status -eq 'AVAILABLE') {'No successful scan recorded'} else {$missingAttempt}
        [pscustomobject]@{
            Device=$device
            Release=$release
            History=$snapshotLabel+$historyLabel
            LastAttempt=(Format-WinSecDeviceScanEvent $summary.LastAttempt $missingAttempt)
            LastSuccessfulScan=(Format-WinSecDeviceScanEvent $summary.LastSuccessfulScan $missingSuccess)
        }
    }
}

function Show-WinSecDevicePage {
    param($Rows,[int]$Index,$LocalDevice,[string]$Notice,$Session)
    Clear-Host
    Show-WinSecBanner
    Write-Host '  DEVICE INVENTORY' -ForegroundColor Cyan
    for ($i=0; $i -lt $Rows.Count; $i++) {
        $row=$Rows[$i]
        $device=$row.Device
        $marker=if ($i -eq $Index) {'>'} else {' '}
        $kind=if ($device.id -eq $LocalDevice.id) {'Local'} else {'Saved'}
        Write-Host ('  {0} [{1}] {2} | {3} | {4} | {5} | {6}' -f $marker,($i+1),$device.name,$device.host,$row.Release,$kind,$row.History) -ForegroundColor $(if ($i -eq $Index) {'Cyan'} else {'Gray'})
    }
    if ($Rows.Count -eq 0) { Write-Host '  No saved devices.' -ForegroundColor DarkGray }
    if (@($Rows | Where-Object {$_.Device.id -eq $LocalDevice.id}).Count -eq 0) {
        Write-Host ('  [+] Add current device: '+$LocalDevice.host)
    }
    $warnings=@()
    if ($Rows.Count -gt 0) {
        $selected=$Rows[$Index]
        Write-Host ''
        Write-Host ('  Last scan attempt: '+$selected.LastAttempt) -ForegroundColor Gray
        Write-Host ('  Last successful scan: '+$selected.LastSuccessfulScan) -ForegroundColor Gray
        $hardware=$selected.Device.hardware
        if ($null -ne $hardware) {
            $memory=if ($null -eq $hardware.memoryBytes) {'RAM unavailable'} else {'{0:N1} GB RAM' -f ([double]$hardware.memoryBytes/1GB)}
            Write-Host ''
            Write-Host ('  {0} {1} | {2}' -f $hardware.manufacturer,$hardware.model,$memory) -ForegroundColor DarkGray
            Write-Host ('  CPU: '+(@($hardware.processors) -join ', ')) -ForegroundColor DarkGray
        }
        $warnings=@($selected.Device.warnings)
    }
    Show-WinSecNotifications -Session $Session -Warnings $warnings -Messages @($Notice)
}

function Invoke-WinSecMenuCommand {
    param($Session,$Parameters)
    $commandWarnings=@()
    try {
        winsec @Parameters -WarningAction SilentlyContinue -WarningVariable commandWarnings | Out-Host
    } finally {
        foreach ($warning in $commandWarnings) {
            $message=[string]$warning
            # The outer WarningVariable also captures the DISM notice suppressed during collection.
            if ($Parameters['Scan'] -and (Test-WinSecDismCompatibilityNotice -Message $message)) { continue }
            Add-WinSecWarning -Session $Session -Message $message
        }
    }
}

function Get-WinSecMenuScanSelection {
    param($Parameters)
    $target=Resolve-WinSecTarget $(if ($Parameters.ContainsKey('Domain')) {$Parameters.Domain} else {'all'})
    return $target
}

function Confirm-WinSecAnalysisEvidence {
    param($Session,$Parameters,[ref]$ResolvedTarget)
    $nist=($Parameters.ContainsKey('Nist') -and $Parameters.Nist)
    $baseline=($Parameters.ContainsKey('WinSecBaseline') -and $Parameters.WinSecBaseline)
    if ($nist -eq $baseline) { throw 'Usa exactamente una opcion: -n para NIST CSF 2.0 o -w para WinSec Baseline.' }
    if ($Parameters.ContainsKey('Collector') -or ($Parameters.ContainsKey('Domain') -and $Parameters.Domain -ne 'all')) { throw 'El objetivo del analisis se indica solamente despues de -a.' }
    if ($Parameters.ContainsKey('OutputRoot') -and (Get-WinSecOutputRoot $Parameters.OutputRoot) -ne $Session.OutputRoot) { throw 'La sesion utiliza un unico OutputRoot.' }
    $target=Resolve-WinSecTarget $Parameters.Analyze
    if ($null -ne $ResolvedTarget) { $ResolvedTarget.Value=$target }
    $snapshot=if ($Parameters.ContainsKey('Snapshot')) {$Parameters.Snapshot} else {''}
    $ready=Get-WinSecAnalysisReadiness -Session $Session -Target $target -Snapshot $snapshot
    if ($ready.Available) { $Parameters.Snapshot=$ready.Path; return 'Ready' }
    if ($Session.DeviceId -ne (Get-WinSecDeviceId $env:COMPUTERNAME)) { throw 'Saved evidence is missing. Only the local device can be rescanned.' }
    while ($true) {
        Clear-Host
        Show-WinSecBanner
        Write-Host ('  Missing evidence for: '+$Parameters.Analyze) -ForegroundColor Yellow
        Write-Host ('  '+$ready.Reason) -ForegroundColor DarkGray
        Write-Host '  A rescan creates a NEW snapshot; existing captures remain in history.' -ForegroundColor DarkGray
        $answer=Read-WinSecInput -Hints @('Rescan this target now? [Y/S] Yes | [N] No (default)') -Shortcuts 'ysnq'
        if ($answer.Text -eq 'q') { return 'Quit' }
        if ($answer.HelpRequested) {
            $help=Open-WinSecHelp -View missingEvidence -Domain $target.Domain -Collector $target.Collector
            if ($help.Text -eq 'q' -and -not ($help.Cancelled -or $help.HelpRequested)) { return 'Quit' }
            continue
        }
        if ($answer.Cancelled -or -not $answer.Text -or $answer.Text -eq 'n') { return 'Cancelled' }
        if ($answer.Text -notin @('y','s')) { continue }
        Reset-WinSecSessionForRescan $Session
        Clear-Host
        Show-WinSecBanner
        $scan=@{Scan=$true;Domain=$target.Domain;Session=$Session;NoBanner=$true}
        if ($target.Collector) { $scan.Collector=$target.Collector }
        if ($Parameters.ContainsKey('Deep')) { $scan.Deep=$Parameters.Deep }
        Invoke-WinSecMenuCommand -Session $Session -Parameters $scan
        $ready=Get-WinSecAnalysisReadiness -Session $Session -Target $target -Snapshot $Session.Snapshot
        if (-not $ready.Available) { throw ('The scan did not save valid evidence. '+$ready.Reason) }
        $Parameters.Snapshot=$ready.Path
        return 'Ready'
    }
}

function Set-WinSecDefaultWindowSize {
    param($RawUI)

    try {
        if ($null -eq $RawUI) { $RawUI=$Host.UI.RawUI }
        $width=120
        $height=35
        $maximum=$RawUI.MaxPhysicalWindowSize
        if ($maximum.Width -gt 0) { $width=[math]::Min($width,$maximum.Width) }
        if ($maximum.Height -gt 0) { $height=[math]::Min($height,$maximum.Height) }

        $window=$RawUI.WindowSize
        if ($window.Width -eq $width -and $window.Height -eq $height) { return }

        $buffer=$RawUI.BufferSize
        if ($buffer.Width -lt $width -or $buffer.Height -lt $height) {
            $bufferWidth=[math]::Max($buffer.Width,$width)
            $bufferHeight=[math]::Max($buffer.Height,$height)
            $RawUI.BufferSize=[System.Management.Automation.Host.Size]::new($bufferWidth,$bufferHeight)
        }
        $RawUI.WindowSize=[System.Management.Automation.Host.Size]::new($width,$height)
    } catch {
        # The menu remains usable when the host does not support resizing.
    }
}

function Invoke-WinSecMenu {
    param([string]$OutputRoot,[string]$Snapshot)
    $session=New-WinSecSession -OutputRoot $OutputRoot
    $startupContext=$null; $startupDeviceId=$null
    if ($Snapshot) {
        $startupContext=Get-WinSecSnapshotManifest -Snapshot $Snapshot
        $startupDeviceId=Get-WinSecDeviceId $startupContext.Manifest.host
    }
    $localDevice=Get-WinSecLocalDevice
    [void](Register-WinSecDevice -OutputRoot $session.OutputRoot -LocalDevice $localDevice -Session $session)
    $catalog=@(Get-WinSecCatalog)
    $sections=@(Get-WinSecSections)
    $view='devices'; $domain='all'; $agent=$null; $quit=$false
    $draft=''; $pendingCommand=''; $pendingFromHelp=$false; $reopenHelp=$false
    $completionTarget=$null
    $deviceIndex=0; $deviceNotice=''; $deviceRows=@(); $refreshDeviceRows=$true
    $session.DeviceId=$localDevice.id; $session.DeviceName=$localDevice.host
    try {
        while (-not $quit) {
            if ($view -eq 'devices') {
                if ($refreshDeviceRows) {
                    $previousDeviceId=if ($deviceIndex -lt $deviceRows.Count) {$deviceRows[$deviceIndex].Device.id}
                    $deviceRows=@(Get-WinSecDevicePageRows -OutputRoot $session.OutputRoot -LocalDevice $localDevice -Session $session)
                    if ($previousDeviceId) {
                        for ($i=0; $i -lt $deviceRows.Count; $i++) {
                            if ($deviceRows[$i].Device.id -eq $previousDeviceId) { $deviceIndex=$i; break }
                        }
                    }
                    $refreshDeviceRows=$false
                }
                if ($deviceIndex -ge $deviceRows.Count) { $deviceIndex=0 }
                Show-WinSecDevicePage -Rows $deviceRows -Index $deviceIndex -LocalDevice $localDevice -Notice $deviceNotice -Session $session
                $answer=Read-WinSecInput -Hints @('Enter: open highlighted device. Or type its number + Enter.','[Up/Down] Select | [F2] Rename | [Supr] Delete device + snapshots') -Shortcuts '+q' -Actions @('Rename','Delete','Up','Down') -NoLeadingSpace -MessageArea $session.MessageArea
                $deviceNotice=''
                if ($answer.Text -eq 'q') { $quit=$true; continue }
                if ($answer.Cancelled) { continue }
                if ($answer.HelpRequested) {
                    $help=Open-WinSecHelp -View devices
                    $quit=($help.Text -eq 'q' -and -not ($help.Cancelled -or $help.HelpRequested))
                    continue
                }
                $action=if ($answer.PSObject.Properties['Action']) {$answer.Action} else {''}
                if ($action -in @('Up','Down')) {
                    if ($deviceRows.Count -gt 0) { $deviceIndex=($deviceIndex+$(if ($action -eq 'Up') {$deviceRows.Count-1} else {1})) % $deviceRows.Count }
                    continue
                }
                try {
                    if ($answer.Text -eq '+') {
                        [void](Register-WinSecDevice -OutputRoot $session.OutputRoot -LocalDevice $localDevice -Session $session)
                        $deviceRows=@(); $refreshDeviceRows=$true
                        $deviceIndex=0; continue
                    }
                    if ($deviceRows.Count -eq 0) { continue }
                    $selected=$deviceRows[$deviceIndex].Device
                    if ($action -in @('Rename','Delete')) {
                        Clear-Host
                        Show-WinSecBanner
                        Write-Host ('  '+$selected.name+' | Host: '+$selected.host) -ForegroundColor Cyan
                        if ($action -eq 'Rename') {
                            $edit=Read-WinSecInput -Hints @('New display name (1-80 characters):') -Footer '[Esc] Cancel | [Enter] Save'
                            if (-not $edit.Cancelled -and -not $edit.HelpRequested) {
                                [void](Rename-WinSecDevice -OutputRoot $session.OutputRoot -DeviceId $selected.id -Name $edit.Text)
                                $refreshDeviceRows=$true
                                if ($session.DeviceId -eq $selected.id) { $session.DeviceName=$edit.Text.Trim() }
                            }
                        } else {
                            $paths=@(Get-WinSecDeviceRemovalPlan -OutputRoot $session.OutputRoot -DeviceId $selected.id)
                            Write-Host '  Delete this device AND ALL its snapshots, correlations and exports.' -ForegroundColor Yellow
                            foreach ($path in $paths) { Write-Host ('  '+$path) -ForegroundColor DarkGray }
                            $confirmation=Read-WinSecInput -Hints @('Type the exact hostname to confirm:', $selected.host) -Footer '[Esc] Cancel | [Enter] Confirm deletion'
                            if (-not $confirmation.Cancelled -and -not $confirmation.HelpRequested) {
                                if ($confirmation.Text -cne $selected.host) { throw 'Hostname does not match. Nothing deleted.' }
                                if ($session.DeviceId -eq $selected.id) { Close-WinSecSession $session }
                                [void](Remove-WinSecDeviceData -OutputRoot $session.OutputRoot -DeviceId $selected.id -Confirmation $confirmation.Text)
                                $refreshDeviceRows=$true
                                Add-WinSecNotification -Session $session -Message ('Device and snapshots deleted: '+$selected.name)
                            }
                        }
                        continue
                    }
                    $number=0
                    if ([int]::TryParse($answer.Text,[ref]$number)) {
                        if ($number -lt 1 -or $number -gt $deviceRows.Count) {
                            $deviceNotice='Invalid device number. Use 1-'+$deviceRows.Count+'.'; continue
                        }
                        $deviceIndex=$number-1
                        $selected=$deviceRows[$deviceIndex].Device
                    } elseif ($answer.Text) { $deviceNotice='Use Up/Down + Enter, a device number + Enter, F2 or Supr.'; continue }
                    if ($session.Closed -or $session.DeviceId -ne $selected.id) {
                        Close-WinSecSession $session
                        $root=$session.OutputRoot
                        $session=New-WinSecSession -OutputRoot $root
                    }
                    Open-WinSecDeviceHistory -Session $session -DeviceId $selected.id
                    if ($null -ne $startupContext) {
                        if ($selected.id -eq $startupDeviceId) {
                            $session.Snapshot=$startupContext.Path
                            $session.Context=$startupContext
                        } else { $startupContext=$null }
                    }
                    $session.DeviceId=$selected.id; $session.DeviceName=$selected.name
                    $view='main'; $domain='all'; $agent=$null
                } catch { $deviceNotice=$_.Exception.Message }
                continue
            }
            $collectorId=if ($null -ne $agent) {$agent.id} else {''}
            if (-not $pendingCommand) { $completionTarget=@{Domain=$domain;Collector=$collectorId} }
            $fromHelp=$false
            if ($pendingCommand) {
                $text=$pendingCommand
                $pendingCommand=''
                $fromHelp=$pendingFromHelp
            } elseif ($reopenHelp) {
                $reopenHelp=$false
                $answer=Open-WinSecHelp -View $view -Domain $domain -Collector $collectorId -Draft $draft -Session $session
                $draft=''
                if ($answer.Cancelled -or $answer.HelpRequested) {
                    $draft=$answer.Text
                    continue
                }
                $text=$answer.Text
                $fromHelp=$true
            } else {
                Show-WinSecMenuPage -View $view -Session $session -Domain $domain -Agent $agent -Catalog $catalog
                $shortcuts=switch ($view) {
                    'main' {'123456+q'}
                    'section' { ((1..(@($catalog | Where-Object { $_.domain -eq $domain }).Count)) -join '')+'q' }
                    'control' {'aq'}
                    'framework' {'nwq'}
                    'correlations' {'12345q'}
                    default {'q'}
                }
                $answer=Read-WinSecInput -Hints @(Get-WinSecHint -Session $session -Domain $domain -Collector $collectorId -View $view) -Shortcuts $shortcuts -NoLeadingSpace -CompleteCommands -CompletionDomain $domain -CompletionCollector $collectorId -MessageArea $session.MessageArea -InitialText $draft -KeepDraft
                $draft=''
                if ($answer.Cancelled) {
                    switch ($view) {
                        'main' { $refreshDeviceRows=$true; $view='devices' }
                        'section' { $view='main'; $domain='all'; $agent=$null }
                        'control' { $view='section'; $agent=$null }
                        'framework' { $view='control' }
                        'correlations' { $view='main'; $domain='all' }
                    }
                    continue
                }
                if ($answer.HelpRequested) {
                    $draft=$answer.Text
                    $reopenHelp=$true
                    continue
                }
                $text=$answer.Text
            }
            if (-not $text) { continue }
            if ($text -eq 'q') { $quit=$true; continue }
            if ($view -eq 'main' -and $text -match '^[1-6]$') {
                $domain=$sections[[int]$text-1].Domain; $view='section'; continue
            }
            if ($view -eq 'main' -and $text -eq '+') { $view='correlations'; continue }
            $number=0
            if ($view -eq 'section' -and [int]::TryParse($text,[ref]$number)) {
                $agents=@($catalog | Where-Object { $_.domain -eq $domain })
                if ($number -ge 1 -and $number -le $agents.Count) { $agent=$agents[$number-1]; $view='control' }
                continue
            }
            if ($view -eq 'control' -and $text -eq 'a') { $view='framework'; continue }
            $isScan=$false; $scanSelection=$null
            try {
                if ($view -eq 'framework' -and $text -in @('n','w')) {
                    $parameters=@{ Analyze=$agent.id; NoBanner=$true; Session=$session }
                    if ($text -eq 'w') { $parameters.WinSecBaseline=$true } else { $parameters.Nist=$true }
                } elseif ($view -eq 'correlations' -and $text -match '^[1-5]$') {
                    $parameters=@{ Correlation=[int]$text; NoBanner=$true; Session=$session }
                } else {
                    $parameters=ConvertFrom-WinSecInputCommand -Text $text
                    if (-not ($parameters['Scan'] -or $parameters['Analyze'] -or $parameters['Correlate'] -or
                        $parameters.ContainsKey('Correlation') -or $parameters['List'] -or $parameters['Report'] -or $parameters['Domain'] -eq 'man')) {
                        throw 'Indica una operacion. Pulsa F1 para consultar los comandos disponibles.'
                    }
                    $parameters.Session=$session
                    $parameters.NoBanner=$true
                }
                $isScan=($parameters.ContainsKey('Scan') -and $parameters.Scan)
                if ($isScan) {
                    if ($session.DeviceId -ne $localDevice.id) { throw 'Only the local device can be scanned. Select it in the inventory.' }
                    $scanSelection=Get-WinSecMenuScanSelection -Parameters $parameters
                    Clear-Host
                    Show-WinSecBanner
                }
                if (-not $isScan -and $parameters.ContainsKey('Analyze')) {
                    if ($null -ne $startupContext -and -not $parameters.ContainsKey('Snapshot')) {
                        $parameters.Snapshot=$startupContext.Path
                    }
                    $decision=Confirm-WinSecAnalysisEvidence -Session $session -Parameters $parameters -ResolvedTarget ([ref]$completionTarget)
                    if ($decision -eq 'Quit') { $quit=$true; continue }
                    if ($decision -eq 'Cancelled') { continue }
                }
                if ($parameters['Domain'] -eq 'man') {
                    $quit=Open-WinSecManual -Language (Resolve-WinSecManualLanguage $parameters)
                    $reopenHelp=$fromHelp
                    continue
                }
                $noticeCount=$session.Notifications.Count
                Invoke-WinSecMenuCommand -Session $session -Parameters $parameters
                if ($parameters['List'] -and $session.Notifications.Count -gt $noticeCount) {
                    $reopenHelp=$fromHelp
                    continue
                }
            } catch {
                Add-WinSecWarning -Session $session -Message $_.Exception.Message
                continue
            } finally {
                if ($session.RunId) { $startupContext=$null }
            }
            if ($isScan) {
                if ($null -ne $scanSelection) {
                    $domain=$scanSelection.Domain; $agent=$null
                    $view=if ($domain -eq 'all') {'main'} else {'section'}
                }
                continue
            }
            if ($session.Warning) { continue }
            $result=Wait-WinSecResult -Domain $completionTarget.Domain -Collector $completionTarget.Collector
            $pendingCommand=$result.Command
            $pendingFromHelp=$result.FromHelp
            $draft=$result.Draft
            if ($view -eq 'framework') { $view='control' }
        }
    } finally {
        Close-WinSecSession $session -AllowBusyExit
    }
    Clear-Host
    Write-Host 'Exiting Winsec-Analyzer.'
}
