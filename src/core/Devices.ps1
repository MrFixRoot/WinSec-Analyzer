function Get-WinSecDeviceId {
    param([string]$HostName)
    $name=ConvertTo-WinSecSafeName $HostName
    if (-not $name -or $name -in @('.','..')) { throw 'Nombre de dispositivo no valido.' }
    return $name.ToUpperInvariant()
}

function Get-WinSecDeviceActivityMutexName {
    param([string]$OutputRoot,[string]$DeviceId)
    $root=Get-WinSecOutputRoot $OutputRoot
    $id=Get-WinSecDeviceId $DeviceId
    # Identity only: no lock file/directory is created or deleted with the device.
    $identity=Join-Path $root ('.winsec-device-activity.'+$id)
    [void](Assert-WinSecDevicePath $root $identity)
    return (Get-WinSecJsonWriteMutexName $identity).Replace('WinSecAnalyzerJson_','WinSecAnalyzerDevice_')
}

function Invoke-WinSecDeviceActivity {
    param([string]$OutputRoot,[string]$DeviceId,[Parameter(Mandatory)][scriptblock]$Action)
    $mutex=New-Object Threading.Mutex($false,(Get-WinSecDeviceActivityMutexName $OutputRoot $DeviceId))
    $owned=$false
    try {
        try {$owned=$mutex.WaitOne(0)} catch {
            if ($_.Exception.GetBaseException() -isnot [Threading.AbandonedMutexException]) {throw}
            $owned=$true
        }
        if (-not $owned) {
            $exception=[IO.IOException]::new('Dispositivo ocupado por otra instancia de WinSec. Espera a que termine su operacion y vuelve a intentarlo.')
            $exception.Data['WinSecCode']='DEVICE_BUSY'
            throw $exception
        }
        & $Action
    } finally {
        try {if ($owned) {$mutex.ReleaseMutex()}} finally {$mutex.Dispose()}
    }
}

function Get-WinSecSnapshotActivityInfo {
    param($Context)
    $base=Resolve-WinSecJsonFilePath ([string]$Context.Base)
    $snapshot=Get-WinSecOptionalField $Context 'Path'
    if (-not $snapshot) {$snapshot=Join-Path $base 'manifest.json'}
    $snapshot=Resolve-WinSecJsonFilePath $snapshot
    if ((Split-Path -Parent $snapshot).TrimEnd('\','/') -ine $base.TrimEnd('\','/')) {throw 'El manifest no pertenece al directorio de la captura.'}
    $hostName=Get-WinSecOptionalField $Context.Manifest 'host'
    $runId=Get-WinSecOptionalField $Context.Manifest 'runId'
    if ($hostName -isnot [string] -or [string]::IsNullOrWhiteSpace($hostName) -or
        $runId -isnot [string] -or [string]::IsNullOrWhiteSpace($runId)) {throw 'Identidad de captura no valida.'}
    $id=Get-WinSecDeviceId $hostName
    $roots=@();$directory=New-Object IO.DirectoryInfo($base)
    while ($null -ne $directory.Parent) {
        if ($directory.Parent.Name -match '^Windows11_[a-zA-Z0-9._-]+_[0-9]+$' -and $null -ne $directory.Parent.Parent) {
            if ((Get-WinSecDeviceId $directory.Name) -cne $id) {throw 'El hostname del manifest no coincide con la ruta del dispositivo.'}
            $roots+= $directory.Parent.Parent.FullName
        }
        $directory=$directory.Parent
    }
    if ($roots.Count -gt 1) {throw 'La captura tiene una ruta de dispositivos anidada o ambigua.'}
    # Explicit historical snapshots can live outside the managed inventory tree.
    $activityRoot=if ($roots.Count -eq 1) {$roots[0]} else {$base}
    $activityRoot=Get-WinSecOutputRoot $activityRoot
    [void](Assert-WinSecDevicePath $activityRoot $snapshot)
    return [pscustomobject]@{Root=$activityRoot;DeviceId=$id;Path=$snapshot;Base=$base;HostName=$hostName;RunId=$runId}
}

function Invoke-WinSecSnapshotActivity {
    param($Context,[Parameter(Mandatory)][scriptblock]$Action)
    $identity=Get-WinSecSnapshotActivityInfo $Context
    $snapshotAction=$Action
    Invoke-WinSecDeviceActivity -OutputRoot $identity.Root -DeviceId $identity.DeviceId -Action {
        if (-not (Test-Path -LiteralPath $identity.Path -PathType Leaf)) {
            throw 'La captura guardada fue eliminada. No se escribieron resultados.'
        }
        $fresh=Get-WinSecSnapshotManifest -Snapshot $identity.Path
        if ($fresh.Manifest.runId -cne $identity.RunId -or $fresh.Manifest.host -ine $identity.HostName) {
            throw 'La identidad de la captura guardada ha cambiado. Vuelve a seleccionarla.'
        }
        $packageRoot=Get-WinSecOptionalField $Context 'TechnicalPackageRoot'
        if ($packageRoot) {$fresh | Add-Member -NotePropertyName TechnicalPackageRoot -NotePropertyValue $packageRoot}
        & $snapshotAction $fresh
    }
}

function Get-WinSecLocalDevice {
    # The OS guard must precede every hardware query. No serials or UUIDs are saved.
    $os=Assert-WinSecWindows11
    $osMetadata=ConvertTo-WinSecOSMetadata $os
    $hardware=[ordered]@{ manufacturer=$null; model=$null; memoryBytes=$null; logicalProcessors=$null; processors=@() }
    $warnings=@($osMetadata.warnings)
    try {
        $system=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $safe=Select-WinSecProperties $system @('Manufacturer','Model','TotalPhysicalMemory','NumberOfLogicalProcessors')
        $hardware.manufacturer=$safe.Manufacturer
        $hardware.model=$safe.Model
        $hardware.memoryBytes=$safe.TotalPhysicalMemory
        $hardware.logicalProcessors=$safe.NumberOfLogicalProcessors
    } catch { $warnings+=('Win32_ComputerSystem: '+$_.Exception.Message) }
    try {
        $hardware.processors=@(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | ForEach-Object {
            $safe=Select-WinSecProperties $_ @('Name')
            [string]$safe.Name
        })
    } catch { $warnings+=('Win32_Processor: '+$_.Exception.Message) }
    return [pscustomobject]@{
        id=(Get-WinSecDeviceId $env:COMPUTERNAME); host=$env:COMPUTERNAME
        hardware=$hardware; warnings=$warnings
        os=$osMetadata; status=$(if ($warnings.Count -gt 0) {'PARTIAL'} else {'COMPLETED'})
    }
}

function Assert-WinSecDevicePath {
    param([string]$Root,[string]$Path)
    $base=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $full=[IO.Path]::GetFullPath($Path).TrimEnd([IO.Path]::DirectorySeparatorChar)
    if (-not $full.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Ruta de dispositivo fuera del inventario.'
    }
    # Check ancestors too: a junction above OutputRoot can redirect deletion.
    $cursor=$full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'No se admiten enlaces o junctions en rutas de dispositivos.' }
        }
        $cursor=Split-Path -Parent $cursor
    }
    return $full
}

function Get-WinSecDeviceDirectories {
    param([string]$OutputRoot,[string]$DeviceId)
    $root=Get-WinSecOutputRoot $OutputRoot
    if (-not (Test-Path -LiteralPath $root)) { return }
    foreach ($osDir in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop)) {
        if ($osDir.Name -notmatch '^Windows11_[a-zA-Z0-9._-]+_[0-9]+$') { continue }
        [void](Assert-WinSecDevicePath $root $osDir.FullName)
        foreach ($hostDir in @(Get-ChildItem -LiteralPath $osDir.FullName -Directory -Force -ErrorAction Stop)) {
            if ($DeviceId -and (Get-WinSecDeviceId $hostDir.Name) -ne $DeviceId) { continue }
            [void](Assert-WinSecDevicePath $root $hostDir.FullName)
            $hostDir
        }
    }
}

function Get-WinSecDeviceInventory {
    param([string]$OutputRoot,[switch]$IncludeScanSummary)
    $root=Get-WinSecOutputRoot $OutputRoot
    $path=Join-Path $root 'inventory.json'
    $inventory=Invoke-WinSecJsonFileLock -Path $path -Action { Get-WinSecDeviceInventoryUnderLock -OutputRoot $OutputRoot }
    if (-not $IncludeScanSummary) { return $inventory }

    # Read manifests after the inventory lock has been released.
    $summaries=@{}
    foreach ($device in $inventory.devices) {
        $summaries[$device.id]=Get-WinSecDeviceScanSummary -OutputRoot $root -DeviceId $device.id -HostName $device.host
    }
    return [pscustomobject]@{Inventory=$inventory;ScanSummaries=$summaries}
}

function Get-WinSecDeviceInventoryUnderLock {
    param([string]$OutputRoot)
    $root=Get-WinSecOutputRoot $OutputRoot
    $path=Join-Path $root 'inventory.json'
    [void](Assert-WinSecDevicePath $root $path)
    if (Test-Path -LiteralPath $path) {
        $inventory=Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($inventory.schemaVersion -ne '1') { throw 'Esquema de inventario no compatible.' }
        $seen=@{}
        foreach ($device in @($inventory.devices)) {
            if ($device.id -cne (Get-WinSecDeviceId $device.host) -or $seen.ContainsKey($device.id)) { throw 'Identidad de inventario no valida o duplicada.' }
            if ([string]::IsNullOrWhiteSpace($device.name) -or $device.name.Length -gt 80 -or $device.name -match '[\x00-\x1f\x7f]') { throw 'Nombre de inventario no valido.' }
            $seen[$device.id]=$true
        }
    } else { $inventory=[pscustomobject]@{schemaVersion='1';devices=@()} }
    # Discover older captures without changing their manifests or evidence.
    foreach ($directory in @(Get-WinSecDeviceDirectories $root)) {
        $id=Get-WinSecDeviceId $directory.Name
        if (@($inventory.devices | Where-Object {$_.id -eq $id}).Count -eq 0) {
            $inventory.devices+= [pscustomobject]@{
                id=$id;host=$directory.Name;name=$directory.Name;hardware=$null;os=$null
                warnings=@();status=$null;firstSeenAtUtc=$null;lastSeenAtUtc=$null
            }
        }
    }
    return $inventory
}

function Get-WinSecDeviceSnapshots {
    param([string]$OutputRoot,[string]$DeviceId)
    $files=@(foreach ($directory in @(Get-WinSecDeviceDirectories -OutputRoot $OutputRoot -DeviceId $DeviceId)) {
        foreach ($run in @(Get-ChildItem -LiteralPath $directory.FullName -Directory -ErrorAction Stop)) {
            [void](Assert-WinSecDevicePath $OutputRoot $run.FullName)
            $path=Join-Path $run.FullName 'manifest.json'
            [void](Assert-WinSecDevicePath $OutputRoot $path)
            if (Test-Path -LiteralPath $path -PathType Leaf) { Get-Item -LiteralPath $path }
        }
    })
    return @($files | Sort-Object LastWriteTimeUtc -Descending)
}

function ConvertTo-WinSecInventoryUtc {
    param($Value)
    if ($Value -is [DateTimeOffset]) { return $Value.UtcDateTime }
    if ($Value -is [DateTime] -and $Value.Kind -ne [DateTimeKind]::Unspecified) {
        return $Value.ToUniversalTime()
    }
    if ($Value -is [string] -and
        $Value -cmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|[+-][0-9]{2}:[0-9]{2})\z') {
        $parsed=[DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$parsed)) {
            return $parsed.UtcDateTime
        }
    }
    return $null
}

function Get-WinSecDeviceScanSummary {
    param([string]$OutputRoot,[string]$DeviceId,[string]$HostName)
    $ErrorActionPreference='Stop'
    $summary=[pscustomobject]@{
        Status='UNKNOWN';SnapshotCount=$null;LastAttempt=$null;LastSuccessfulScan=$null;Warnings=@()
    }
    try {
        # A stable filesystem order breaks ties between equal manifest times.
        $files=@(Get-WinSecDeviceSnapshots -OutputRoot $OutputRoot -DeviceId $DeviceId | Sort-Object FullName)
    } catch {
        $summary.Warnings=@('SCAN_HISTORY_UNAVAILABLE')
        return $summary
    }
    $summary.SnapshotCount=$files.Count
    if ($files.Count -eq 0) {
        $summary.Status='NEVER_SCANNED'
        return $summary
    }

    $unreadable=$false; $invalidTime=$false; $unknownStatus=$false
    foreach ($file in $files) {
        try {
            $manifest=(Get-WinSecSnapshotManifest -Snapshot $file.FullName).Manifest
            $sourceHost=Get-WinSecOptionalField $manifest 'host'
            if ($sourceHost -isnot [string] -or $sourceHost -ine $HostName) {
                throw 'La captura no pertenece al dispositivo seleccionado.'
            }
        } catch {
            $unreadable=$true
            continue
        }
        $status=Get-WinSecOptionalField $manifest 'status'
        if ($status -isnot [string] -or $status -cnotin @('RUNNING','COMPLETED','PARTIAL','ERROR','NOT_APPLICABLE')) {
            $status='UNKNOWN'
            $unknownStatus=$true
        }
        $atUtc=$null; $completedEvidence=$false
        foreach ($entry in @(Get-WinSecOptionalField $manifest 'collectors')) {
            $stamp=Get-WinSecOptionalField $entry 'collectedAtUtc'
            $parsed=ConvertTo-WinSecInventoryUtc $stamp
            if ($null -ne $parsed -and ($null -eq $atUtc -or $parsed -gt $atUtc)) { $atUtc=$parsed }
            if ($null -eq $parsed -and $null -ne $stamp) { $invalidTime=$true }
            $relative=Get-WinSecOptionalField $entry 'path'
            if ((Get-WinSecOptionalField $entry 'status') -ceq 'COMPLETED' -and
                $relative -is [string] -and -not [string]::IsNullOrWhiteSpace($relative)) { $completedEvidence=$true }
        }
        if ($null -eq $atUtc) {
            $atUtc=ConvertTo-WinSecInventoryUtc (Get-WinSecOptionalField $manifest 'startedAtUtc')
        }
        if ($null -eq $atUtc) {
            $invalidTime=$true
            continue
        }
        $attempt=[pscustomobject]@{AtUtc=$atUtc;Status=$status}
        if ($null -eq $summary.LastAttempt -or $atUtc -gt $summary.LastAttempt.AtUtc) {
            $summary.LastAttempt=$attempt
        }
        # This uses the manifest's recorded outcome. Evidence is verified separately.
        if ($status -ceq 'COMPLETED' -and $completedEvidence -and
            ($null -eq $summary.LastSuccessfulScan -or $atUtc -gt $summary.LastSuccessfulScan.AtUtc)) {
            $summary.LastSuccessfulScan=$attempt
        }
    }
    if ($unreadable) { $summary.Warnings+= 'SCAN_MANIFEST_UNAVAILABLE' }
    if ($invalidTime) { $summary.Warnings+= 'SCAN_TIMESTAMP_UNAVAILABLE' }
    if ($unknownStatus) { $summary.Warnings+= 'SCAN_STATUS_UNKNOWN' }
    if ($null -ne $summary.LastAttempt) {
        $summary.Status=if ($summary.Warnings.Count -gt 0) {'PARTIAL'} else {'AVAILABLE'}
    }
    return $summary
}

function Save-WinSecDeviceInventory {
    param([string]$OutputRoot,$Inventory)
    if ((Get-WinSecOptionalField $Inventory 'schemaVersion') -ne '1') { throw 'Esquema de inventario no compatible.' }
    $root=Get-WinSecOutputRoot $OutputRoot
    $path=Join-Path $root 'inventory.json'
    [void](Assert-WinSecDevicePath $root $path)
    [void](Save-WinSecJson -Path $path -Value $Inventory)
}

function Open-WinSecDeviceHistory {
    param($Session,[string]$DeviceId)
    $contexts=@(foreach ($file in @(Get-WinSecDeviceSnapshots -OutputRoot $Session.OutputRoot -DeviceId $DeviceId)) {
        $context=Get-WinSecSnapshotManifest -Snapshot $file.FullName
        if ((Get-WinSecDeviceId $context.Manifest.host) -ne $DeviceId) { throw 'La captura no pertenece al dispositivo seleccionado.' }
        $context
    })
    $Session.SavedContexts=$contexts
    if (-not $Session.Snapshot -and $contexts.Count -gt 0) {
        $Session.Snapshot=$contexts[0].Path
        $Session.Context=$contexts[0]
    }
}

function Register-WinSecDevice {
    param([string]$OutputRoot,$LocalDevice,$Session)
    $path=Join-Path (Get-WinSecOutputRoot $OutputRoot) 'inventory.json'
    Invoke-WinSecJsonFileLock -Path $path -Action { Register-WinSecDeviceUnderLock -OutputRoot $OutputRoot -LocalDevice $LocalDevice -Session $Session }
}

function Register-WinSecDeviceUnderLock {
    param([string]$OutputRoot,$LocalDevice,$Session)
    $inventory=Get-WinSecDeviceInventory $OutputRoot
    $existing=@($inventory.devices | Where-Object {$_.id -eq $LocalDevice.id})
    $now=(Get-Date).ToUniversalTime().ToString('o')
    $warnings=@($LocalDevice.warnings | Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_)})
    $status=if ($warnings.Count -gt 0) {'PARTIAL'} else {'COMPLETED'}
    if ($existing.Count -eq 0) {
        $entry=[pscustomobject]@{
            id=$LocalDevice.id;host=$LocalDevice.host;name=$LocalDevice.host
            hardware=$LocalDevice.hardware;os=$LocalDevice.os;warnings=$warnings;status=$status
            firstSeenAtUtc=$now;lastSeenAtUtc=$now
        }
        $inventory.devices+= $entry
    } else {
        $entry=$existing[0]
        $entry.host=$LocalDevice.host; $entry.hardware=$LocalDevice.hardware; $entry.os=$LocalDevice.os
        $entry.warnings=$warnings; $entry.lastSeenAtUtc=$now
        $entry | Add-Member -NotePropertyName status -NotePropertyValue $status -Force
        if (-not $entry.firstSeenAtUtc) { $entry.firstSeenAtUtc=$now }
    }
    Save-WinSecDeviceInventory -OutputRoot $OutputRoot -Inventory $inventory
    if ($existing.Count -eq 0) { Add-WinSecNotification -Session $Session -Message ('Device created: '+$entry.name) }
    return $inventory
}

function Rename-WinSecDevice {
    param([string]$OutputRoot,[string]$DeviceId,[string]$Name)
    $path=Join-Path (Get-WinSecOutputRoot $OutputRoot) 'inventory.json'
    Invoke-WinSecJsonFileLock -Path $path -Action { Rename-WinSecDeviceUnderLock -OutputRoot $OutputRoot -DeviceId $DeviceId -Name $Name }
}

function Rename-WinSecDeviceUnderLock {
    param([string]$OutputRoot,[string]$DeviceId,[string]$Name)
    $name=$Name.Trim()
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 80 -or $name -match '[\x00-\x1f\x7f]') { throw 'Usa un nombre de 1 a 80 caracteres, sin caracteres de control.' }
    $inventory=Get-WinSecDeviceInventory $OutputRoot
    $entries=@($inventory.devices | Where-Object {$_.id -eq $DeviceId})
    if ($entries.Count -ne 1) { throw 'Dispositivo no encontrado.' }
    $entries[0].name=$name
    Save-WinSecDeviceInventory -OutputRoot $OutputRoot -Inventory $inventory
    return $inventory
}

function Get-WinSecDeviceRemovalPlan {
    param([string]$OutputRoot,[string]$DeviceId)
    $inventory=Get-WinSecDeviceInventory $OutputRoot
    if (@($inventory.devices | Where-Object {$_.id -eq $DeviceId}).Count -ne 1) { throw 'Dispositivo no encontrado.' }
    $paths=@(Get-WinSecDeviceDirectories -OutputRoot $OutputRoot -DeviceId $DeviceId)
    # Validate every descendant before removing anything; never follow junctions.
    foreach ($directory in $paths) {
        $pending=New-Object System.Collections.Stack
        $pending.Push($directory.FullName)
        while ($pending.Count -gt 0) {
            $next=[string]$pending.Pop()
            foreach ($item in @(Get-ChildItem -LiteralPath $next -Force -ErrorAction Stop)) {
                [void](Assert-WinSecDevicePath $OutputRoot $item.FullName)
                if ($item.PSIsContainer) { $pending.Push($item.FullName) }
            }
        }
    }
    return @($paths | ForEach-Object {$_.FullName})
}

function Remove-WinSecDeviceData {
    param([string]$OutputRoot,[string]$DeviceId,[string]$Confirmation)
    # Lock order: device activity -> inventory -> individual JSON. Do not wait
    # for a device while holding the shared inventory lock.
    Invoke-WinSecDeviceActivity -OutputRoot $OutputRoot -DeviceId $DeviceId -Action {
        $path=Join-Path (Get-WinSecOutputRoot $OutputRoot) 'inventory.json'
        Invoke-WinSecJsonFileLock -Path $path -Action { Remove-WinSecDeviceDataUnderLock -OutputRoot $OutputRoot -DeviceId $DeviceId -Confirmation $Confirmation }
    }
}

function Remove-WinSecDeviceDataUnderLock {
    param([string]$OutputRoot,[string]$DeviceId,[string]$Confirmation)
    $inventory=Get-WinSecDeviceInventory $OutputRoot
    $entry=@($inventory.devices | Where-Object {$_.id -eq $DeviceId})
    if ($entry.Count -ne 1 -or $Confirmation -cne $entry[0].host) { throw 'Confirma escribiendo el hostname exacto del dispositivo.' }
    $paths=@(Get-WinSecDeviceRemovalPlan -OutputRoot $OutputRoot -DeviceId $DeviceId)
    foreach ($path in $paths) {
        $checked=Assert-WinSecDevicePath -Root $OutputRoot -Path $path
        Remove-Item -LiteralPath $checked -Recurse -Force -ErrorAction Stop
    }
    $inventory.devices=@($inventory.devices | Where-Object {$_.id -ne $DeviceId})
    Save-WinSecDeviceInventory -OutputRoot $OutputRoot -Inventory $inventory
    return $inventory
}
