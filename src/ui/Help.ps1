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
            'Cada correlación cruza datos de una misma captura guardada.'
            ''
            foreach ($rule in @(Get-WinSecHelpCorrelationRules)) {
                '    {0}   {1}   (winsec -r {0})' -f $rule.id,$rule.title
            }
            '    5   Ejecutar las cuatro correlaciones   (winsec -r)'
            return
        }
        'result' {
            '# Ayuda / Resultados'
            ''
            'El resultado de la operación está encima de esta ayuda.'
            'Usa -Snapshot con la ruta del manifiesto para elegir una captura en otro comando.'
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
        $target=ConvertTo-WinSecControlName $control[0].id
        if ($View -eq 'framework') {
            '# Ayuda / Elegir análisis'
            ''
            '    N   NIST CSF 2.0 muestra qué evidencia está disponible para el marco.'
            '    W   WinSec Baseline evalúa las reglas de WinSec aplicables.'
            ''
            'Ambas opciones usan la captura guardada de ' + $target + '.'
            return
        }
        '# Ayuda / ' + $target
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

        if ($null -eq $section) {
            if ($View -eq 'main') {
                ''
                'Al volver, pulsa 1 a 6 para abrir una sección o + para abrir PLUS.'
            }
            ''
            '    winsec -s                Escanear el equipo local'
            '    winsec -a identity -n    Revisar la evidencia de identidad con NIST CSF 2.0'
            '    winsec -a identity -w    Evaluar las reglas de WinSec Baseline'
            '    winsec -r                Ejecutar las cuatro correlaciones de PLUS'
            '    winsec -Report           Guardar un informe JSON'
            ''
            '## Secciones'
            foreach ($item in $sections) {
                '    {0,-20} {1}' -f $item.Command,$item.Name
            }
            return
        }
        $target=$section.Command
    }

    ''
    '    {0,-40} Tomar una captura nueva' -f ('winsec -s '+$target)
    '    {0,-40} Revisar evidencia guardada con NIST CSF 2.0' -f ('winsec -a '+$target+' -n')
    '    {0,-40} Evaluar reglas aplicables de WinSec Baseline' -f ('winsec -a '+$target+' -w')
    if ($Collector) { return }

    ''
    '## Controles'
    if ($View -eq 'section') { 'Al volver, pulsa el número del control que quieres abrir.' }
    foreach ($entry in $controls) {
        '    {0,-24} {1}' -f (ConvertTo-WinSecControlName $entry.id),$entry.description
    }
}

function Show-WinSecHelp {
    param([string]$Domain='all',[string]$Collector,[string]$View)
    Write-Host ''
    foreach ($line in @(Get-WinSecHelpLines @PSBoundParameters)) {
        if ($line -match '^#{1,6}\s+') { Write-Host ('  '+($line -replace '^#{1,6}\s+','')) -ForegroundColor Cyan }
        else { Write-Host ('  '+($line -replace '\x60([^\x60]+)\x60','$1')) }
    }
}

function Open-WinSecHelp {
    param([string]$Domain='all',[string]$Collector,[string]$View)
    if ($View -ne 'result') { Clear-Host }
    Show-WinSecHelp @PSBoundParameters
    Write-Host ''
    Write-Host '  [Esc] Volver | [Q] Salir'
    while ($true) {
        $key=Read-WinSecKey
        if ($key.VirtualKeyCode -eq 27) { return $false }
        if ('q' -eq [string]$key.Character) { return $true }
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
