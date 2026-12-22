function Get-WinSecFrameworkPublication {
    param($Context,[string]$CollectorFilter,[string]$DomainFilter,[hashtable]$EvidenceCache,$Baseline)
    $file=Join-Path $script:WinSecRoot 'config/mappings/analysis-controls.json'
    $catalog=if (Test-Path -LiteralPath $file -PathType Leaf) { Read-WinSecContractJson $file }
    $profiles=@{}
    $outcomes=@{}
    foreach ($profile in (Get-WinSecContractField $catalog 'controls')) { $profiles[$profile.id]=$profile }
    foreach ($outcome in (Get-WinSecContractField $catalog 'outcomes')) { $outcomes[$outcome.id]=$outcome }
    $findings=@{}
    foreach ($group in @($Baseline.findings | Group-Object -Property { $_.collector })) { $findings[$group.Name]=@($group.Group) }

    foreach ($control in @(Get-WinSecCatalog)) {
        if (($CollectorFilter -and $control.id -ne $CollectorFilter) -or
            ($DomainFilter -and $DomainFilter -ne 'all' -and $control.domain -ne $DomainFilter)) { continue }
        if (-not $EvidenceCache.ContainsKey($control.id)) {
            $EvidenceCache[$control.id]=Get-WinSecAnalysisEvidence -Context $Context -CollectorId $control.id
        }
        $saved=$EvidenceCache[$control.id]
        $profile=$profiles[$control.id]
        $observations=@()
        $references=@()
        if ($null -ne $profile) {
            foreach ($observation in $profile.observations) {
                if ($null -eq $saved.Document) { break }
                $field=Resolve-WinSecJsonPath -Root $saved.Document -Path $observation.path
                if (-not $field.found -or $null -eq $field.value) { continue }
                if ((Get-WinSecContractField $observation 'format') -eq 'boolean') {
                    if ($field.value -isnot [bool]) { continue }
                    $value=if ($field.value) { 'Sí' } else { 'No' }
                    $observations+=($observation.label+' ('+$value+')')
                } elseif ($field.value -is [System.Collections.IList]) { $observations+=($observation.label+' ('+$field.value.Count+')') }
                else { $observations+=$observation.label }
            }
            $references=@(foreach ($id in $profile.nist) { if ($outcomes.ContainsKey($id)) { $outcomes[$id] } })
        }
        [ordered]@{
            id=$control.id; domain=$control.domain; description=$control.description
            state=$saved.State; observations=$observations; references=$references; findings=@($findings[$control.id] | Where-Object { $null -ne $_ })
            review=(Get-WinSecContractField $profile 'review'); source=(Get-WinSecContractField $profile 'source')
        }
    }
}

function ConvertTo-WinSecMarkdownText {
    param($Value)
    $safe=[regex]::Replace([string]$Value,'[\p{Cc}\p{Cf}]',' ')
    return [regex]::Replace($safe,'([\\`*_{}\[\]()<>#&!~])','\$1')
}

function Format-WinSecMarkdownLink {
    param([string]$Label,[string]$Url)
    $uri=$null
    if ($Url -match '[\s<>]' -or -not [uri]::TryCreate($Url,[UriKind]::Absolute,[ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.UserInfo) { return $null }
    return ('['+(ConvertTo-WinSecMarkdownText $Label)+'](<'+$uri.AbsoluteUri+'>)')
}

function ConvertTo-WinSecAnalysisMarkdown {
    param($Document,[ValidateSet('nist','winsec')][string]$Name,$Publication)
    $title=if ($Name -eq 'nist') {'NIST CSF 2.0'} else {'WinSec Baseline'}
    $controls=@($Publication | Where-Object { $null -ne $_ })
    $riskLabels=@{HIGH='Alto';MEDIUM='Medio';LOW='Bajo'}
    $states=@{
        COMPLETED='Evidencia completa'; PARTIAL='Evidencia parcial'; ERROR='Error de recolección'
        NOT_APPLICABLE='No aplica'; NOT_COLLECTED='Sin captura'; INTEGRITY_ERROR='Integridad no verificada'; MISSING_FILE='Archivo ausente'
    }
    $lines=@(
        '# '+$title+' / '+(ConvertTo-WinSecMarkdownText $Document.scope.name)
        ''
        '- **Captura** '+(ConvertTo-WinSecMarkdownText $Document.sourceRunId)
        '- **Generado (UTC)** '+(ConvertTo-WinSecMarkdownText $Document.generatedAtUtc)
    )
    $count=@($controls | ForEach-Object { $_.findings } | Where-Object { $_.status -eq 'FAIL' }).Count
    $lines+=@('- **Controles** '+$controls.Count; '- **Desviaciones verificadas** '+$count; '')
    if ($Name -eq 'nist') {
        $lines+=@('Las desviaciones son técnicas y se relacionan con resultados del CSF. El logro de esos resultados se evalúa a nivel organizacional.'; '')
    }
    foreach ($control in $controls) {
        $lines+=@('## '+(ConvertTo-WinSecMarkdownText $control.id)+' / '+(ConvertTo-WinSecMarkdownText $control.domain); '')
        $lines+=('- **Evidencia** '+$states[$control.state])
        if ($control.observations.Count -gt 0) {
            $lines+=('- **Datos disponibles** '+(ConvertTo-WinSecMarkdownText ($control.observations -join ', ')))
        }
        if ($Name -eq 'nist') {
            foreach ($reference in $control.references) {
                $link=Format-WinSecMarkdownLink -Label $reference.id -Url $reference.url
                $lines+=('- **NIST CSF** '+$link+' '+(ConvertTo-WinSecMarkdownText $reference.outcome))
            }
        }
        $lines+=''
        foreach ($finding in $control.findings) {
            $lines+=('### '+(ConvertTo-WinSecMarkdownText $finding.id)+' / '+(ConvertTo-WinSecMarkdownText $finding.title))
            $lines+=''
            switch ($finding.status) {
                'FAIL' {
                    $severity=[string](Get-WinSecContractField $finding 'severity')
                    $label=if ($severity -and $riskLabels.ContainsKey($severity)) { $riskLabels[$severity] } else { 'Sin clasificar' }
                    $lines+=@('**Desviación verificada.**'; '- **Nivel de riesgo** '+$label)
                    $rationale=Get-WinSecContractField $finding 'rationale'
                    if ($rationale) { $lines+=('- **Por qué importa** '+(ConvertTo-WinSecMarkdownText $rationale)) }
                    if ($Name -eq 'nist' -and $control.references.Count -gt 0) {
                        $lines+=('- **Resultado relacionado** '+(($control.references | ForEach-Object {$_.id}) -join ', '))
                    }
                }
                'PASS' { $lines+='**Ajuste conforme al criterio tecnico.**' }
                'NOT_APPLICABLE' { $lines+='**Criterio no aplicable.**' }
                default { $lines+='**Criterio no evaluado.**' }
            }
            if ($finding.status -in @('PASS','FAIL') -and
                ($finding.observed -is [ValueType] -or (Get-WinSecContractField $finding 'itemPath'))) {
                $criterion=if ((Get-WinSecContractField $finding 'operator') -eq 'notequals') { 'Distinto de ' } else { '' }
                $lines+=('- **Valor esperado** '+$criterion+(ConvertTo-WinSecMarkdownText $finding.expected))
                if ($finding.observed -is [ValueType]) {
                    $lines+=('- **Valor observado** '+(ConvertTo-WinSecMarkdownText $finding.observed))
                }
            }
            if ($finding.note) { $lines+=('- **Detalle** '+(ConvertTo-WinSecMarkdownText $finding.note)) }
            $link=Format-WinSecMarkdownLink -Label 'Referencia técnica' -Url (Get-WinSecContractField $finding 'source')
            if ($link) { $lines+=('- '+$link) }
            $lines+=''
        }
        if ($control.review) {
            $lines+=@('### Revisión contextual'; ''; (ConvertTo-WinSecMarkdownText $control.review); '')
        }
        if ($control.findings.Count -eq 0) {
            $lines+=@('No hay una regla automática aplicable a esta evidencia. Riesgo sin determinar.'; '')
        }
        $link=Format-WinSecMarkdownLink -Label 'Referencia técnica del control' -Url $control.source
        if ($link) { $lines+=@($link;'') }
    }
    return ($lines -join [Environment]::NewLine)+[Environment]::NewLine
}
