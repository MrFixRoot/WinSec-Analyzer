function Get-WinSecSections {
    @(
        [pscustomobject]@{ Number=1; Domain='SystemSecurity'; Name='System Security'; Command='system' }
        [pscustomobject]@{ Number=2; Domain='NetworkSecurity'; Name='Network Security'; Command='network' }
        [pscustomobject]@{ Number=3; Domain='IdentityAccess'; Name='Identity & Access'; Command='identity' }
        [pscustomobject]@{ Number=4; Domain='ServicesHardening'; Name='Services & Hardening'; Command='servicesHardening' }
        [pscustomobject]@{ Number=5; Domain='LoggingAuditing'; Name='Logging & Auditing'; Command='login' }
        [pscustomobject]@{ Number=6; Domain='PatchManagement'; Name='Patch Management'; Command='patch' }
    )
}

function Get-WinSecHelpCorrelationRules {
    $config=Get-Content -LiteralPath (Join-Path $script:WinSecRoot 'config/correlation-rules/cross-domain.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $config.correlations
}

function Get-WinSecCommandReference {
    ''
    '    -s              Scan'
    '    -a              Analyze'
    '    -r              Correlation'
    ''
    '    -List           Lista los manifiestos de las capturas guardadas.'
    '    -Report         Genera un informe de una captura guardada (JSON por defecto).'
    '    -Snapshot       Selecciona una captura por la ruta de su carpeta o manifiesto.'
    '    -OutputRoot     Indica la carpeta donde se guardan y buscan las capturas.'
    '    -NoBanner       Omite el banner al ejecutar el comando.'
}

function Get-WinSecHelpLines {
    param([string]$Domain='all',[string]$Collector,[string]$View)

    switch ($View) {
        'devices' {
            '# Ayuda / Inventario'
            ''
            '    Flechas + Enter    Abrir el equipo resaltado'
            '    Número + Enter     Abrir el equipo por su número'
            '    F2                 Cambiar el nombre visible'
            '    Supr               Eliminar el equipo y sus capturas tras confirmar'
            ''
            'Puedes escanear el equipo local y consultar capturas de equipos guardados.'
            return
        }
        'correlations' {
            '# Ayuda / PLUS'
            ''
            foreach ($rule in @(Get-WinSecHelpCorrelationRules)) {
                '    {0}   {1}' -f $rule.id,$rule.title
            }
            '    5   Ejecutar las cuatro correlaciones'
            Get-WinSecCommandReference
            return
        }
        'result' {
            '# Ayuda / Resultados'
            ''
            'El resultado de la operación está encima de esta ayuda.'
            Get-WinSecCommandReference
            return
        }
        'missingEvidence' {
            '# Ayuda / Evidencia faltante'
            ''
            'El análisis necesita datos guardados del objetivo seleccionado.'
            'Elige Sí para tomar una captura nueva o No para volver y elegir otra captura.'
            'La captura anterior se conserva.'
            return
        }
    }

    $resolved=Resolve-WinSecDomain $Domain
    $sections=@(Get-WinSecSections)
    $section=$sections | Where-Object Domain -eq $resolved
    $controls=@()
    if ($resolved -ne 'all') {
        $controls=@(Get-WinSecCatalog | Where-Object domain -eq $resolved)
    }
    if ($Collector) {
        $control=@($controls | Where-Object id -eq $Collector)
        if ($control.Count -ne 1) { throw 'Control no registrado en esta sección.' }
        $name=ConvertTo-WinSecControlName $control[0].id
        if ($View -eq 'framework') {
            '# Ayuda / Elegir análisis'
            ''
            '    N   NIST CSF 2.0 muestra qué evidencia está disponible para el marco.'
            '    W   WinSec Baseline evalúa las reglas de WinSec aplicables.'
            ''
            'Ambas opciones usan la captura guardada de ' + $name + '.'
            Get-WinSecCommandReference
            return
        }
        '# Ayuda / ' + $name
        ''
        $control[0].description
        if ($View -eq 'control') { 'Al volver, pulsa A para elegir un tipo de análisis.' }
    } else {
        $file=if ($null -eq $section) {'README.md'} else {$section.Domain+'.md'}
        $path=Join-Path (Join-Path $script:WinSecRoot 'help') $file
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Get-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
        } elseif ($null -eq $section) { '# Ayuda / Primeros pasos' }
        else { '# Ayuda / ' + $section.Name }

        if ($View -eq 'main') {
            ''
            'Al volver, pulsa 1 a 6 para abrir una sección o + para abrir PLUS.'
        }
    }

    Get-WinSecCommandReference
    if ($Collector) { return }

    ''
    if ($null -eq $section) {
        '    winsec man      Abre el manual de comandos.'
        ''
        '## Secciones'
        foreach ($item in $sections) {
            '    {0,-20} {1}' -f $item.Command,$item.Name
        }
        return
    }
    '## Controles'
    if ($View -eq 'section') { 'Al volver, pulsa el número del control que quieres abrir.' }
    foreach ($entry in $controls) {
        '    {0,-24} {1}' -f (ConvertTo-WinSecControlName $entry.id),$entry.description
    }
}

function Show-WinSecHelpText {
    param([string[]]$Lines)
    Write-Host ''
    foreach ($line in $Lines) {
        if ($line -match '^#{1,6}\s+') { Write-Host ('  '+($line -replace '^#{1,6}\s+','')) -ForegroundColor Cyan }
        else { Write-Host ('  '+($line -replace '\x60([^\x60]+)\x60','$1')) }
    }
}

function Show-WinSecHelp {
    param([string]$Domain='all',[string]$Collector,[string]$View)
    Show-WinSecHelpText -Lines @(Get-WinSecHelpLines @PSBoundParameters)
}

function Get-WinSecManualLines {
    param([string]$Language='es')
    $file=if ($Language -eq 'en') {'help/manual.en.md'} else {'help/manual.es.md'}
    $path=Join-Path $script:WinSecRoot $file
    Get-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
}

function Show-WinSecManual {
    param([string]$Language='es')
    Show-WinSecHelpText -Lines @(Get-WinSecManualLines -Language $Language)
}

function Open-WinSecManual {
    param([string]$Language='es')
    $loadedLanguage=''
    $page=0
    while ($true) {
        if ($loadedLanguage -ne $Language) {
            $lines=@(Get-WinSecManualLines -Language $Language)
            $topics=@(for ($i=0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '^##\s+') { $i }
            })
            $menu=@(for ($i=0; $i -lt $topics.Count; $i++) {
                '[{0}] {1}' -f ($i+1),($lines[$topics[$i]] -replace '^##\s+','')
            })
            $shortcuts=if ($topics.Count -gt 0 -and $topics.Count -le 9) { (1..$topics.Count) -join '' } else {''}
            $loadedLanguage=$Language
        }
        Clear-Host
        $keys=$shortcuts+'q'
        if ($page -eq 0) {
            if ($Language -eq 'es') {
                $indexPrompt='Elige un tema.'
                $languageOption='[E] English'
                $languageKey='e'
                $otherLanguage='en'
            } else {
                $indexPrompt='Choose a topic.'
                $languageOption='[S] Español'
                $languageKey='s'
                $otherLanguage='es'
            }
            Show-WinSecHelpText -Lines (@($lines[0],'',$indexPrompt)+$menu+@('',$languageOption))
            $keys+=$languageKey
        } else {
            $last=if ($page -lt $topics.Count) { $topics[$page]-1 } else {$lines.Count-1}
            Show-WinSecHelpText -Lines $lines[$topics[$page-1]..$last]
        }
        $answer=Read-WinSecInput -Shortcuts $keys -Footer '[Esc] Back/Cancel | [Q] Exit'
        if ($answer.Text -eq 'q') { return $true }
        if ($answer.Cancelled) {
            if ($page -eq 0) { return $false }
            $page=0
            continue
        }
        if ($page -eq 0 -and $answer.Text -eq $languageKey) {
            $Language=$otherLanguage
            continue
        }
        $selection=0
        if ([int]::TryParse($answer.Text,[ref]$selection) -and $selection -ge 1 -and $selection -le $topics.Count) {
            $page=$selection
        }
    }
}

function Open-WinSecHelp {
    param([string]$Domain='all',[string]$Collector,[string]$View,[string]$Draft,$Session)
    if ($View -ne 'result') { Clear-Host }
    Show-WinSecHelp -Domain $Domain -Collector $Collector -View $View
    $notice=switch ($View) {
        'devices' {'Abre un equipo para ejecutar el comando.'}
        'missingEvidence' {'Resuelve la confirmación de escaneo antes de ejecutar otro comando.'}
    }
    $area=$null
    if ($null -ne $Session -and ($Session.Warning -or $Session.Notifications.Count -gt 0)) {
        Show-WinSecNotifications -Session $Session
        $area=$Session.MessageArea
    }
    while ($true) {
        $answer=Read-WinSecInput -Shortcuts 'q' -CompleteCommands -CompletionDomain $Domain -CompletionCollector $Collector -InitialText $Draft -KeepDraft -PrefillCommand -MessageArea $area -NoLeadingSpace:($null -ne $area)
        if ($answer.Cancelled -or $answer.HelpRequested -or $answer.Text -eq 'q') { return $answer }
        $Draft=$answer.Text
        if (-not $Draft) { continue }
        if (-not $notice) { return $answer }
        try { $command=ConvertFrom-WinSecInputCommand $Draft } catch { $command=@{} }
        if ($command['Domain'] -eq 'man') {
            try {
                if (Open-WinSecManual -Language (Resolve-WinSecManualLanguage $command)) { $answer.Text='q'; return $answer }
                Clear-Host
                Show-WinSecHelp -Domain $Domain -Collector $Collector -View $View
            } catch { Write-Host ('  '+$_.Exception.Message) -ForegroundColor Yellow }
            $Draft=''
            continue
        }
        Write-Host ('  '+$notice) -ForegroundColor Yellow
    }
}

function Get-WinSecHint {
    param($Session,[string]$Domain='all',[string]$Collector,[string]$View='main')
    $section=@(Get-WinSecSections | Where-Object { $_.Domain -eq $Domain })
    if ($View -eq 'correlations') {
        $hints=@()
        foreach ($rule in @(Get-WinSecHelpCorrelationRules)) {
            $hints+= [pscustomobject]@{ Lines=@(('Correlacion {0}: {1}' -f $rule.id,$rule.title),('winsec -r {0}' -f $rule.id)) }
        }
        $hints+= [pscustomobject]@{ Lines=@('Correlacion 5: Ejecuta las correlaciones 1, 2, 3 y 4','winsec -r') }
    } elseif ($Collector) {
        $name=ConvertTo-WinSecControlName $Collector
        $hints=@(
            [pscustomobject]@{ Lines=@('Escanear este control:',('winsec -s {0}' -f $name)) }
            [pscustomobject]@{ Lines=@('Analizar este control con NIST CSF:',('winsec -a {0} -n' -f $name)) }
            [pscustomobject]@{ Lines=@('Analizar este control con WinSec Baseline:',('winsec -a {0} -w' -f $name)) }
        )
    } elseif ($section.Count -gt 0) {
        $name=$section[0].Command
        $hints=@([pscustomobject]@{ Lines=@('Escanear esta seccion:',('winsec -s {0}' -f $name)) })
        foreach ($agent in @(Get-WinSecCatalog | Where-Object { $_.domain -eq $Domain })) {
            $controlName=ConvertTo-WinSecControlName $agent.id
            $hints+= [pscustomobject]@{ Lines=@(('Analizar {0} con NIST CSF:' -f $controlName),('winsec -a {0} -n' -f $controlName)) }
            $hints+= [pscustomobject]@{ Lines=@(('Analizar {0} con WinSec Baseline:' -f $controlName),('winsec -a {0} -w' -f $controlName)) }
        }
    } else {
        $hints=@([pscustomobject]@{ Lines=@('Escanear todas las secciones:','winsec -s') })
        foreach ($item in @(Get-WinSecSections)) {
            $hints+= [pscustomobject]@{ Lines=@(('Escanear {0}:' -f $item.Name),('winsec -s {0}' -f $item.Command)) }
        }
        $hints+= [pscustomobject]@{ Lines=@('Analizar Network Security con NIST CSF:','winsec -a network -n') }
        $hints+= [pscustomobject]@{ Lines=@('Analizar Network Security con WinSec Baseline:','winsec -a network -w') }
    }
    $hint=$hints[$Session.HintIndex % $hints.Count]
    $Session.HintIndex++
    return $hint.Lines
}

function Get-WinSecCollectorState {
    param($Session,[string]$Collector)
    $entry=@()
    $saved=$false
    foreach ($context in @(Get-WinSecSessionContexts -Session $Session -Collector $Collector)) {
        $entry=@($context.Manifest.collectors | Where-Object { $_.id -eq $Collector })
        if ($entry.Count -gt 0) {
            $saved=(-not $Session.RunId -or $context.Manifest.runId -ne $Session.RunId)
            break
        }
    }
    if ($entry.Count -eq 0) { return [pscustomobject]@{ Text='Not yet'; Color='DarkGray'; Status=$null } }
    $suffix=if ($saved) {' (saved)'} else {''}
    switch ($entry[0].status) {
        'COMPLETED' { return [pscustomobject]@{ Text=('Scanned'+$suffix); Color='Green'; Status='COMPLETED' } }
        'PARTIAL' { return [pscustomobject]@{ Text=('Scanned (partial)'+$suffix); Color='Yellow'; Status='PARTIAL' } }
        'NOT_APPLICABLE' { return [pscustomobject]@{ Text=('Not applicable'+$suffix); Color='DarkYellow'; Status='NOT_APPLICABLE' } }
        default { return [pscustomobject]@{ Text=('Scan error'+$suffix); Color='Red'; Status='ERROR' } }
    }
}
