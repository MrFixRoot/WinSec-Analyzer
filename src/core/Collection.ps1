function Invoke-WinSecCollection {
    param([string]$Domain='all',[string]$Collector,[string]$OutputRoot,[switch]$Deep,$Session)
    Assert-WinSecAdministrator
    $root=if ($null -ne $Session) {Get-WinSecOutputRoot $Session.OutputRoot} else {Get-WinSecOutputRoot $OutputRoot}
    Invoke-WinSecDeviceActivity -OutputRoot $root -DeviceId (Get-WinSecDeviceId $env:COMPUTERNAME) -Action {
        Invoke-WinSecCollectionUnderDeviceLock -Domain $Domain -Collector $Collector -OutputRoot $root -Deep:$Deep -Session $Session
    }
}

function Invoke-WinSecCollectionUnderDeviceLock {
    param([string]$Domain='all',[string]$Collector,[string]$OutputRoot,[switch]$Deep,$Session)
    Assert-WinSecAdministrator
    $os=Assert-WinSecWindows11
    $newSnapshot=$false; $createdFiles=0
    $resolved=Resolve-WinSecDomain $Domain
    $entries=@(Get-WinSecCatalog | Where-Object { ($resolved -eq 'all' -or $_.domain -eq $resolved) -and (-not $Collector -or $_.id -eq $Collector) })
    if ($entries.Count -eq 0) { throw 'No hay collectors registrados para la seleccion.' }
    if ($null -ne $Session -and $Session.Closed) { throw 'La sesion esta cerrada. Abre una nueva sesion.' }
    if ($null -ne $Session -and $null -ne $Session.Context -and $Session.RunId) {
        $context=Get-WinSecSnapshotManifest -Snapshot $Session.Snapshot
        $m=$context.Manifest
        $hostRoot=Join-Path (Join-Path $OutputRoot ('Windows11_'+(ConvertTo-WinSecSafeName $os.Edition)+'_'+$os.Build)) (ConvertTo-WinSecSafeName $env:COMPUTERNAME)
        if (-not $context.Path.StartsWith($hostRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'La captura de la sesion esta fuera del dispositivo o OutputRoot protegido. Abre una nueva sesion.'
        }
        [void](Assert-WinSecDevicePath -Root $OutputRoot -Path $context.Path)
        if ((Get-WinSecOptionalField $m 'elevated') -ne $true) { throw 'La captura no acredita ejecucion administrativa. Abre una nueva sesion; no se modificara el historial.' }
        if ($m.runId -ne $Session.RunId -or $m.sessionState -ne 'OPEN' -or
            $m.host -ne $env:COMPUTERNAME -or $m.os.family -ne 'Windows11' -or
            $m.os.build -ne $os.Build -or $m.os.edition -ne $os.Edition) {
            throw 'No se puede agregar evidencia: la captura no pertenece a la sesion local abierta.'
        }
        foreach ($field in @('displayVersion','ubr','installationType')) {
            $saved=Get-WinSecOptionalField $m.os $field
            $current=Get-WinSecOptionalField $os $field
            if ($null -ne $saved -and $null -ne $current -and [string]$saved -cne [string]$current) {
                throw ('El contexto de Windows ha cambiado ('+$field+'). Abre una nueva sesion para crear otro snapshot.')
            }
        }
    } else {
        if ($null -ne $Session) { $OutputRoot=$Session.OutputRoot }
        $context=New-WinSecCollectionContext -OS $os -OutputRoot $OutputRoot -Domain $resolved -Collector $Collector -Deep:$Deep -Interactive:($null -ne $Session)
        $newSnapshot=$true
        if ($null -ne $Session) {
            $Session.Context=$context; $Session.Snapshot=$context.Path; $Session.RunId=$context.Manifest.runId
            Add-WinSecNotification -Session $Session -Message ('Snapshot created: '+(Format-WinSecSnapshotPath $context.Path))
        }
    }
    $manifest=$context.Manifest
    $requestedMode=if ($Deep) {'DEEP'} else {'STANDARD'}
    # Validate the whole selection before changing the manifest or invoking any collector.
    $cachedStates=Get-WinSecCachedCollectionStates -Context $context -Entries $entries -RequestedMode $requestedMode
    $contextWarnings=@(@(Get-WinSecOptionalField $manifest 'warnings')+@(Get-WinSecOptionalField $os 'Warnings') | Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_)} | Select-Object -Unique)
    if ($manifest -is [System.Collections.IDictionary]) { $manifest['warnings']=$contextWarnings }
    else { $manifest | Add-Member -NotePropertyName warnings -NotePropertyValue $contextWarnings -Force }
    Write-Host '  Scanning local Windows 11...' -ForegroundColor Cyan
    $index=0
    try {
        foreach ($agent in $entries) {
            $index++
            if ($null -eq $Session) {
                Write-Progress -Activity 'WinSec: recopilando configuraciones Windows 11' -Status $agent.id -PercentComplete ([int](100*$index/$entries.Count))
            }
            if ($cachedStates.ContainsKey($agent.id)) {
                Write-WinSecCollectionState -Text ('  [{0}/{1}] Cached: {2} | {3}' -f $index,$entries.Count,$agent.id,$cachedStates[$agent.id]) -Color DarkGray -Session $Session
                continue
            }
            $manifest.status='RUNNING'
            $manifest.finishedAtUtc=$null
            # Session creation already saved this manifest. An update cannot recreate it.
            [void](Save-WinSecJson -Path $context.Path -Value $manifest -ExistingOnly)
            Write-WinSecCollectionState -Text ('  [{0}/{1}] Scanning {2}...' -f $index,$entries.Count,(ConvertTo-WinSecControlName $agent.id)) -Session $Session
            $collectorWarnings=@()
            try {
                $fn=Get-Command -Name $agent.function -CommandType Function -ErrorAction Stop
                $payload=& $fn.Name -Deep:$Deep -ErrorAction Stop -WarningAction SilentlyContinue -WarningVariable collectorWarnings
                if ($null -eq $payload -or $payload -is [array] -or $null -eq $payload.status) { throw 'Collector debe devolver un unico payload valido.' }
                $streamWarnings=@(Get-WinSecCollectorStreamWarnings -CollectorId $agent.id -Warnings $collectorWarnings)
                $payload=New-WinSecPayload -Data $payload.data -Sources @($payload.sources) -Warnings @(@($payload.warnings)+$streamWarnings | Select-Object -Unique) -Status $payload.status
            } catch {
                $streamWarnings=@(Get-WinSecCollectorStreamWarnings -CollectorId $agent.id -Warnings $collectorWarnings)
                $payload=New-WinSecPayload -Data ([ordered]@{}) -Sources @() -Warnings @($streamWarnings+@($_.Exception.Message)) -Status 'ERROR'
            }
            $evidence=[ordered]@{
                schemaVersion='1'; runId=$manifest.runId; collector=$agent.id; domain=$agent.domain; description=$agent.description
                collectedAtUtc=(Get-Date).ToUniversalTime().ToString('o'); mode=$requestedMode
                status=$payload.status; sources=@($payload.sources); data=$payload.data
                warnings=@($payload.warnings); redactedFields=@('passwords','tokens','bitlockerRecoveryKeys','privateKeys')
            }
            $relative=$agent.domain+'/'+$agent.id+'.json'
            $file=Join-Path $context.Base ($relative -replace '/', [IO.Path]::DirectorySeparatorChar)
            if (Test-Path -LiteralPath $file) { throw ('Ya existe evidencia para '+$agent.id+'. Abre una nueva sesion.') }
            $sha=$null
            try {
                [void](Save-WinSecJson -Path $file -Value $evidence)
                $createdFiles++
                $sha=Get-WinSecHash -Path $file
                $status=[string]$payload.status
                Write-WinSecCollectionState -Text ('  [{0}/{1}] {2} | {3}' -f $index,$entries.Count,$agent.id,$status) -Color $(if ($status -eq 'COMPLETED') {'Green'} elseif ($status -eq 'PARTIAL') {'Yellow'} else {'DarkYellow'}) -Session $Session
            } catch {
                $status='ERROR'; $relative=$null
                Write-Warning ('No se pudo guardar '+$agent.id+': '+$_.Exception.Message)
            }
            $priorRecords=$manifest.collectors
            $priorMode=Get-WinSecContractField $manifest 'mode'
            $modeChanged=$false
            if ($relative -and $sha -and $priorMode -is [string] -and
                $priorMode -cin @('STANDARD','DEEP','MIXED') -and $priorMode -cne $requestedMode) {
                $priorEvidence=$priorRecords | Where-Object {$_.path -and $_.sha256} | Select-Object -First 1
                $publishedMode=if ($null -ne $priorEvidence) {'MIXED'} else {$requestedMode}
                $modeChanged=$publishedMode -cne $priorMode
                $manifest.mode=$publishedMode
            }
            $manifest.collectors=@($priorRecords | Where-Object { $_.id -ne $agent.id })+
                @([ordered]@{ id=$agent.id; domain=$agent.domain; status=$status; path=$relative; sha256=$sha; collectedAtUtc=$evidence.collectedAtUtc })
            try { [void](Save-WinSecJson -Path $context.Path -Value $manifest -ExistingOnly) }
            catch {
                # The evidence file may already exist, but the session must not claim it was indexed.
                $manifest.collectors=$priorRecords
                if ($modeChanged) { $manifest.mode=$priorMode }
                throw
            }
        }
        $failures=@($manifest.collectors | Where-Object { $_.status -ne 'COMPLETED' })
        $manifest.status=if ($failures.Count -eq 0 -and $contextWarnings.Count -eq 0) { 'COMPLETED' } else { 'PARTIAL' }
        if ($null -eq $Session) { $manifest.finishedAtUtc=(Get-Date).ToUniversalTime().ToString('o') }
        [void](Save-WinSecJson -Path $context.Path -Value $manifest -ExistingOnly)
        if ($null -ne $Session) { Write-Host '' }
        Write-Host ('Finalizado: '+$manifest.status+' | '+@($manifest.collectors).Count+' collectors guardados') -ForegroundColor Cyan
        if ($null -eq $Session) { Write-Host ('Snapshot saved: '+(Format-WinSecSnapshotPath $context.Path)) -ForegroundColor DarkGray }
        return $context.Path
    } finally {
        if ($null -eq $Session) { Write-Progress -Activity 'WinSec: recopilando configuraciones Windows 11' -Completed }
        else { Write-Host '' }
        if ($null -ne $Session) { $Session.Context=$context }
        if (-not $newSnapshot -and $createdFiles -gt 0) {
            Add-WinSecNotification -Session $Session -Message ('Evidence created: '+$createdFiles+' file(s)')
        }
    }
}

function Get-WinSecCollectorStreamWarnings {
    param([string]$CollectorId,$Warnings)
    if ($PSVersionTable.PSEdition -ne 'Core' -or $CollectorId -cnotin @('SMB','WindowsFeatures')) {
        return $Warnings
    }
    # The outer WarningVariable captures the DISM import notice along with provider warnings.
    return ($Warnings | Where-Object { [string]$_ -notmatch '(?s)\bDism\b.*\bWinPSCompatSession\b.*-SkipEditionCheck\b' })
}

function Get-WinSecCachedCollectionStates {
    param($Context,$Entries,[string]$RequestedMode)
    $states=@{}
    $nextScan='Abre una nueva sesion o ejecuta un escaneo independiente; no se sobrescribira.'
    foreach ($agent in $Entries) {
        $previous=$Context.Manifest.collectors | Where-Object {$_.id -eq $agent.id} | Select-Object -First 1
        if ($null -eq $previous -or -not $previous.path) { continue }
        if (-not $previous.sha256) {
            throw ('Evidencia guardada incompleta: '+$agent.id+'. '+$nextScan)
        }
        $saved=Get-WinSecEvidenceFile -Context $Context -CollectorId $agent.id
        if ($null -eq $saved) {
            throw ('Evidencia guardada incompleta: '+$agent.id+'. '+$nextScan)
        }
        $savedMode=Get-WinSecContractField $saved 'mode'
        if ((Get-WinSecContractNames $saved) -contains 'viewOf' -or
            $savedMode -isnot [string] -or $savedMode -cnotin @('STANDARD','DEEP')) {
            throw ('No se puede confirmar el modo individual guardado para '+$agent.id+'. '+$nextScan)
        }
        if ($savedMode -cne $RequestedMode) {
            throw ('Conflicto de modo para {0}: guardado {1}, solicitado {2}. {3}' -f $agent.id,$savedMode,$RequestedMode,$nextScan)
        }
        $states[$agent.id]=$previous.status
    }
    return $states
}

function Write-WinSecCollectionState {
    param([string]$Text,[ConsoleColor]$Color='Cyan',$Session)
    if ($null -eq $Session) { Write-Host $Text -ForegroundColor $Color; return }
    # A single progress line below the banner avoids RawUI's overlay on the logo.
    $width=74
    try { $width=[math]::Max(1,[math]::Min($width,$Host.UI.RawUI.BufferSize.Width-1)) } catch { }
    $line=if ($Text.Length -gt $width) {$Text.Substring(0,$width)} else {$Text.PadRight($width)}
    Write-Host (([string][char]13)+$line) -NoNewline -ForegroundColor $Color
}
