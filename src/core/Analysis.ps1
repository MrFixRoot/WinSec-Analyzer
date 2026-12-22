function Resolve-WinSecJsonPath {
    param($Root,[Parameter(Mandatory)][string]$Path)
    $current=$Root
    foreach ($part in ($Path -split '\.')) {
        if ($null -eq $current) { return [pscustomobject]@{found=$false;value=$null} }
        $prop=$null
        if ($current -is [System.Collections.IDictionary]) {
            if (-not $current.Contains($part)) { return [pscustomobject]@{found=$false;value=$null} }
            $current=$current[$part]
        } else {
            $prop=$current.PSObject.Properties[$part]
            if ($null -eq $prop) { return [pscustomobject]@{found=$false;value=$null} }
            $current=$prop.Value
        }
    }
    return [pscustomobject]@{found=$true;value=$current}
}

function Test-WinSecRuleValue {
    param($Observed,[string]$Operator,$Expected)
    switch ($Operator.ToLowerInvariant()) {
        'equals' { return ([string]$Observed -ceq [string]$Expected) }
        'notequals' { return ([string]$Observed -cne [string]$Expected) }
        'istrue' { return ($Observed -eq $true) }
        'isfalse' { return ($Observed -eq $false) }
        'contains' { return (@($Observed) -contains $Expected) }
        'gte' { return ([double]$Observed -ge [double]$Expected) }
        'lte' { return ([double]$Observed -le [double]$Expected) }
        default { throw "Operador no permitido: $Operator" }
    }
}

function Test-WinSecAllowedObservation {
    param($Observed,[object[]]$AllowedValues)
    foreach ($allowed in $AllowedValues) {
        if ([object]::Equals($Observed,$allowed)) { return $true }
        if (($allowed -is [int] -or $allowed -is [long]) -and
            ($Observed -is [int] -or $Observed -is [long] -or $Observed -is [uint32]) -and
            $Observed -eq $allowed) { return $true }
    }
    return $false
}

function Measure-WinSecBaselineRule {
    param($Document,$Rule)
    $result=[ordered]@{status='NOT_ASSESSED';observed=$null;note='Propiedad no disponible.'}
    $condition=Get-WinSecContractField $Rule 'when'
    if ($null -ne $condition) {
        $gate=Resolve-WinSecJsonPath -Root $Document -Path $condition.path
        if (-not $gate.found -or -not (Test-WinSecAllowedObservation $gate.value $condition.allowedValues)) {
            $result.note='No se pudo determinar si aplica la regla.'
            return $result
        }
        if (-not (Test-WinSecAllowedObservation $gate.value @($condition.expected))) {
            $result.status='NOT_APPLICABLE'; $result.note='La condicion de aplicabilidad no se cumple.'
            return $result
        }
    }
    $found=Resolve-WinSecJsonPath -Root $Document -Path $Rule.path
    if (-not $found.found -or $null -eq $found.value) { return $result }
    $allowed=Get-WinSecContractField $Rule 'allowedValues'
    $itemPath=Get-WinSecContractField $Rule 'itemPath'
    if ($itemPath) {
        if ($found.value -isnot [System.Collections.IList]) { return $result }
        $where=Get-WinSecContractField $Rule 'where'
        $minimum=Get-WinSecContractField $Rule 'minimumItems'
        $maximum=Get-WinSecContractField $Rule 'maximumItems'
        $matched=0; $checked=0; $failed=0; $unknown=0
        foreach ($row in $found.value) {
            $applies=$true
            foreach ($filter in $where) {
                $whereValues=Get-WinSecContractField $filter 'allowedValues'
                $property=Resolve-WinSecJsonPath -Root $row -Path $filter.path
                if (-not $property.found -or $null -eq $property.value -or
                    ($null -eq $whereValues -and $property.value -isnot [string]) -or
                    ($null -ne $whereValues -and -not (Test-WinSecAllowedObservation $property.value $whereValues))) {
                    $unknown++
                    $applies=$false
                    break
                }
                if (-not (Test-WinSecAllowedObservation $property.value @($filter.expected))) {
                    $applies=$false
                    break
                }
            }
            if (-not $applies) { continue }
            $matched++
            $item=Resolve-WinSecJsonPath -Root $row -Path $itemPath
            if (-not $item.found -or $null -eq $item.value -or
                -not (Test-WinSecAllowedObservation -Observed $item.value -AllowedValues $allowed)) {
                $unknown++
                continue
            }
            $checked++
            if (-not (Test-WinSecRuleValue -Observed $item.value -Operator $Rule.operator -Expected $Rule.expected)) { $failed++ }
        }
        if ($null -ne $maximum -and ($matched -gt $maximum -or $unknown -gt 0)) {
            $result.note='Registros coincidentes ambiguos.'
            return $result
        }
        if ($failed -gt 0) { $result.status='FAIL' }
        elseif ($checked -ge $minimum -and $unknown -eq 0) { $result.status='PASS' }
        $result.note='Coincidencias evaluadas: '+$checked+'; desviaciones: '+$failed+'; entradas indeterminadas: '+$unknown+'.'
        return $result
    }
    if ($null -ne $allowed -and -not (Test-WinSecAllowedObservation $found.value $allowed)) {
        $result.note='Valor de evidencia inesperado para esta regla.'
        return $result
    }
    $result.observed=$found.value
    $result.status=if (Test-WinSecRuleValue -Observed $found.value -Operator $Rule.operator -Expected $Rule.expected) {'PASS'} else {'FAIL'}
    $result.note=$null
    return $result
}

function Get-WinSecAnalysisEvidence {
    param($Context,[string]$CollectorId)
    $registered=Get-WinSecContractField $Context.Manifest 'collectors'
    $entries=@($registered | Where-Object {
        $id=Get-WinSecContractField $_ 'id'
        $id -is [string] -and $id -eq $CollectorId
    })
    if ($entries.Count -eq 0) { return [pscustomobject]@{State='NOT_COLLECTED';Document=$null;Reason='Evidencia no recopilada.'} }

    $invalid=[pscustomobject]@{State='INTEGRITY_ERROR';Document=$null;Reason='No se pudo verificar la evidencia guardada.'}
    $entry=$entries[0]
    $state=Get-WinSecContractField $entry 'status'
    if ($entries.Count -ne 1 -or $state -isnot [string] -or $state -notin @('COMPLETED','PARTIAL','ERROR','NOT_APPLICABLE')) { return $invalid }
    if ($state -in @('ERROR','NOT_APPLICABLE')) { return [pscustomobject]@{State=$state;Document=$null;Reason=('Evidencia no evaluable: '+$state)} }

    $missing=[pscustomobject]@{State='MISSING_FILE';Document=$null;Reason='Archivo de evidencia no disponible.'}
    $path=Get-WinSecContractField $entry 'path'
    if ($null -eq $path -or ($path -is [string] -and [string]::IsNullOrWhiteSpace($path))) { return $missing }
    $sha=Get-WinSecContractField $entry 'sha256'
    if ($path -isnot [string] -or $sha -isnot [string] -or $sha -notmatch '\A[0-9a-f]{64}\z') { return $invalid }

    try {
        $ErrorActionPreference='Stop'
        $document=Get-WinSecEvidenceFile -Context $Context -CollectorId $CollectorId
        if ($null -eq $document) { return $missing }
        $recordedState=Get-WinSecContractField $document 'status'
        $recordedCollector=Get-WinSecContractField $document 'collector'
        $recordedRun=Get-WinSecContractField $document 'runId'
        $data=Get-WinSecContractField $document 'data'
        # Legacy evidence may omit identifiers. Present identifiers must match the selected snapshot.
        if ($recordedState -isnot [string] -or $recordedState -ne $state -or
            ($null -ne $recordedCollector -and ($recordedCollector -isnot [string] -or $recordedCollector -ne $CollectorId)) -or
            ($null -ne $recordedRun -and ($recordedRun -isnot [string] -or $recordedRun -cne $Context.Manifest.runId)) -or
            ($data -isnot [System.Collections.IDictionary] -and $data -isnot [pscustomobject])) { return $invalid }
    } catch { return $invalid }

    $reason=if ($state -eq 'PARTIAL') { 'Evidencia no evaluable: PARTIAL' } else { $null }
    return [pscustomobject]@{State=$state;Document=$document;Reason=$reason}
}

function Invoke-WinSecBaselineAnalysis {
    param($Context,[string]$CollectorFilter,[string]$DomainFilter,[hashtable]$EvidenceCache=@{})
    $eligible=@(Get-WinSecCatalog | Where-Object { (-not $CollectorFilter -or $_.id -eq $CollectorFilter) -and (-not $DomainFilter -or $DomainFilter -eq 'all' -or $_.domain -eq $DomainFilter) } | ForEach-Object { $_.id })
    $packPaths=@(Join-Path $script:WinSecRoot 'config/baselines/WinSec/windows11-pro.json')
    $localDir=Join-Path $script:WinSecRoot 'config/baselines/local'
    if (Test-Path -LiteralPath $localDir) {
        $packPaths+=@(Get-ChildItem -LiteralPath $localDir -Filter '*.json' -File | ForEach-Object { $_.FullName })
    }
    $packs=@()
    foreach ($path in $packPaths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try {
            $pack=Read-WinSecContractJson $path
            if ($pack.framework -ne 'WinSec Baseline' -or $pack.schemaVersion -ne '1' -or $pack.verified -ne $true -or $pack.baseline.targetOS -ne 'Windows11') { continue }
            # Solo usar packs con metadatos completos y edicion exacta.
            if ([string]::IsNullOrWhiteSpace($pack.baseline.name) -or [string]::IsNullOrWhiteSpace($pack.baseline.version) -or [string]::IsNullOrWhiteSpace($pack.baseline.profile) -or [string]::IsNullOrWhiteSpace($pack.baseline.source)) { continue }
            if ($pack.baseline.edition -ne $Context.Manifest.os.edition) { continue }
            $requiredProductType=Get-WinSecContractField $pack 'productType'
            if ($null -ne $requiredProductType -and ($Context.Manifest.os.family -ne $pack.baseline.targetOS -or
                -not [object]::Equals((Get-WinSecContractField $Context.Manifest.os 'productType'),$requiredProductType))) { continue }
            $packs+=,$pack
        } catch { Write-Warning ('Pack WinSec Baseline invalido: '+[IO.Path]::GetFileName($path)) }
    }
    if ($packs.Count -eq 0) {
        return [ordered]@{
            framework='WinSec Baseline'; status='NOT_CONFIGURED'; baseline=$null; findings=@(); score=$null;
            note='No hay reglas de WinSec Baseline aplicables al sistema registrado en la captura.'
        }
    }
    $index=0
    $work=@(foreach ($pack in $packs) {
        foreach ($rule in @($pack.rules)) {
            if ($rule.verified -ne $true -or [string]::IsNullOrWhiteSpace($rule.id) -or [string]::IsNullOrWhiteSpace($rule.collector) -or [string]::IsNullOrWhiteSpace($rule.path)) { continue }
            if ($rule.collector -notin $eligible) { continue }
            [pscustomobject]@{Index=$index;Collector=$rule.collector;Rule=$rule;Baseline=$pack.baseline}
            $index++
        }
    })
    $results=[object[]]::new($work.Count)
    foreach ($group in @($work | Group-Object -Property Collector)) {
        if (-not $EvidenceCache.ContainsKey($group.Name)) {
            $EvidenceCache[$group.Name]=Get-WinSecAnalysisEvidence -Context $Context -CollectorId $group.Name
        }
        $saved=$EvidenceCache[$group.Name]
        foreach ($item in $group.Group) {
            $rule=$item.Rule
            $baseline=$item.Baseline
            $status='NOT_ASSESSED'; $observed=$null; $note=[string]$saved.Reason
            if ($saved.State -eq 'COMPLETED') {
                try {
                    $evaluation=Measure-WinSecBaselineRule -Document $saved.Document -Rule $rule
                    $status=$evaluation.status; $observed=$evaluation.observed; $note=$evaluation.note
                } catch { $note='No se pudo evaluar este valor con el criterio configurado.' }
            }
            $results[$item.Index]=[ordered]@{ id=$rule.id; title=$rule.title; collector=$rule.collector; status=$status; observed=$observed; expected=$rule.expected; evidencePath=$rule.path; note=$note; baseline=$baseline.name; baselineVersion=$baseline.version; profile=$baseline.profile }
            foreach ($field in @('severity','source','rationale','operator','itemPath')) {
                $value=Get-WinSecContractField $rule $field
                if ($null -ne $value) { $results[$item.Index][$field]=$value }
            }
        }
    }
    $passed=@($results | Where-Object { $_.status -eq 'PASS' }).Count
    $failed=@($results | Where-Object { $_.status -eq 'FAIL' }).Count
    return [ordered]@{ framework='WinSec Baseline'; status=if ($results.Count -gt 0) {'EVALUATED'} else {'NOT_CONFIGURED'}; baseline=@($packs | ForEach-Object { $_.baseline }); findings=$results; score=$null; summary=[ordered]@{passed=$passed;failed=$failed;notAssessed=@($results | Where-Object {$_.status -eq 'NOT_ASSESSED'}).Count}; note='Reglas propias de WinSec Baseline; no constituyen certificacion ni puntuacion de cumplimiento normativo.' }
}

function Invoke-WinSecNISTAnalysis {
    param($Context,[string]$CollectorFilter,[string]$DomainFilter,[hashtable]$EvidenceCache=@{})
    $eligible=@(Get-WinSecCatalog | Where-Object { (-not $CollectorFilter -or $_.id -eq $CollectorFilter) -and (-not $DomainFilter -or $DomainFilter -eq 'all' -or $_.domain -eq $DomainFilter) } | ForEach-Object { $_.id })
    $mapping=Get-Content -LiteralPath (Join-Path $script:WinSecRoot 'config/mappings/nist-csf-2.0.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $states=@{}
    $out=@()
    foreach ($category in $mapping.mappings) {
        $mappedIds=@($category.collectors | Where-Object { $_ -in $eligible })
        if ($mappedIds.Count -eq 0) { continue }
        $evidence=@()
        foreach ($collectorId in $mappedIds) {
            if (-not $states.ContainsKey($collectorId)) {
                if (-not $EvidenceCache.ContainsKey($collectorId)) {
                    $EvidenceCache[$collectorId]=Get-WinSecAnalysisEvidence -Context $Context -CollectorId $collectorId
                }
                $states[$collectorId]=$EvidenceCache[$collectorId].State
            }
            $evidence+= [ordered]@{ collector=$collectorId; state=$states[$collectorId] }
        }
        $complete=@($evidence | Where-Object { $_.state -eq 'COMPLETED' }).Count
        $available=@($evidence | Where-Object { $_.state -in @('COMPLETED','PARTIAL') }).Count
        $status=if ($complete -eq $evidence.Count) {'EVIDENCE_AVAILABLE'} elseif ($available -gt 0) {'PARTIAL_EVIDENCE'} else {'NO_EVIDENCE'}
        $out+= [ordered]@{ category=$category.category; name=$category.name; status=$status; collected=$available; complete=$complete; mapped=$evidence.Count; evidence=$evidence; limitation=$category.note }
    }
    return [ordered]@{ framework='NIST CSF 2.0'; status='EVIDENCE_MAPPING_ONLY'; score=$null; categories=$out; note='No es una certificacion ni una puntuacion de cumplimiento NIST; los resultados CSF son organizacionales.' }
}

function Invoke-WinSecCorrelation {
    param($Context,[int]$Id=5)
    $config=Get-Content -LiteralPath (Join-Path $script:WinSecRoot 'config/correlation-rules/cross-domain.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    # La opcion 5 ejecuta las correlaciones 1, 2, 3 y 4 del mismo snapshot;
    # es un selector conjunto, no una quinta regla de correlacion.
    $selected=@($config.correlations | Where-Object { $Id -eq 5 -or $_.id -eq $Id })
    if ($selected.Count -eq 0) { throw "Correlacion no encontrada: $Id" }
    $definitions=@(foreach ($rule in $selected) { $rule.facts })
    $collectorIds=@(foreach ($rule in $selected) { $rule.required })+@($definitions | ForEach-Object { $_.collector })
    $availableByCollector=@{}
    $observations=@{}
    foreach ($collectorId in @($collectorIds | Sort-Object -Unique)) {
        $saved=Get-WinSecAnalysisEvidence -Context $Context -CollectorId $collectorId
        $verified=$saved.State -in @('COMPLETED','PARTIAL')
        $availableByCollector[$collectorId]=$verified
        foreach ($fact in @($definitions | Where-Object { $_.collector -eq $collectorId })) {
            $found=$null
            $reason=$null
            if ($verified) {
                try { $found=Resolve-WinSecJsonPath -Root $saved.Document -Path $fact.path }
                catch { $reason='Propiedad requerida no disponible.' }
            } else { $reason=$saved.Reason }
            $value=$null
            $available=($null -ne $found -and $found.found -and $null -ne $found.value)
            if ($available) {
                $display=$fact.PSObject.Properties['display']
                if ($null -ne $display -and $display.Value -eq 'count') { $value=@($found.value).Count }
                else { $value=$found.value }
            } elseif (-not $reason) { $reason='Propiedad requerida no disponible o evidencia no evaluable.' }
            # The definition is the key so facts can show the same path with different labels or displays.
            $observations[$fact]=[ordered]@{ label=$fact.label; collector=$fact.collector; available=$available; value=$value; reason=$reason }
        }
        $saved=$null
        $found=$null
    }
    $output=@(foreach ($rule in $selected) {
        $missing=@($rule.required | Where-Object { -not $availableByCollector[$_] })
        $facts=@(foreach ($fact in $rule.facts) {
            $observation=$observations[$fact]
            if (-not $observation.available) { $missing+= $fact.collector+':'+$fact.path }
            $observation
        })
        $outStatus=if ($missing.Count -gt 0) {'INSUFFICIENT_EVIDENCE'} else {'REVIEW_REQUIRED'}
        [ordered]@{ id=$rule.id; title=$rule.title; domains=@($rule.domains); status=$outStatus; required=$rule.required; missing=$missing; facts=$facts; note=$rule.interpretation }
    })
    return [ordered]@{ analysis='Cross-Domain Correlations'; status='OBSERVATIONAL'; correlations=$output; note='No se asignan PASS/FAIL sin criterios evaluativos verificados.' }
}

function New-WinSecAnalysisDocument {
    param($Context,$Scope,[System.Collections.IDictionary]$Data)
    $document=[ordered]@{}
    foreach ($key in $Data.Keys) { $document[$key]=$Data[$key] }
    $document.schemaVersion='1'
    $document.sourceRunId=[string]$Context.Manifest.runId
    $document.generatedAtUtc=(Get-Date).ToUniversalTime().ToString('o')
    $document.scope=$Scope
    return $document
}

function Get-WinSecResultName {
    param([string]$Id)
    if ($Id -notmatch '^[a-zA-Z][a-zA-Z0-9]*$') { throw 'Identificador de resultado no seguro.' }
    return (ConvertTo-WinSecControlName $Id)
}

function Save-WinSecAnalysis {
    param($Context,[ValidateSet('nist','winsec')][string]$Name,$Data,[string]$CollectorFilter,[string]$DomainFilter,$Session,$Publication)
    Invoke-WinSecSnapshotActivity -Context $Context -Action {
        param($freshContext)
        Save-WinSecAnalysisUnderDeviceLock -Context $freshContext -Name $Name -Data $Data -CollectorFilter $CollectorFilter -DomainFilter $DomainFilter -Session $Session -Publication $Publication
    }
}

function Save-WinSecAnalysisUnderDeviceLock {
    param($Context,[ValidateSet('nist','winsec')][string]$Name,$Data,[string]$CollectorFilter,[string]$DomainFilter,$Session,$Publication)
    if ($CollectorFilter) {
        $agents=@(Get-WinSecCatalog | Where-Object { $_.id -eq $CollectorFilter })
        if ($agents.Count -ne 1) { throw 'Control de exportacion no registrado.' }
        $scope=[ordered]@{ type='control'; id=$agents[0].id; name=(Get-WinSecResultName $agents[0].id) }
    } elseif ($DomainFilter -and $DomainFilter -ne 'all') {
        $domain=Resolve-WinSecDomain $DomainFilter
        if ($domain -eq 'all') { throw 'Se requiere una seccion concreta para esta exportacion.' }
        $scope=[ordered]@{ type='section'; id=$domain; name=(Get-WinSecResultName $domain) }
    } else {
        $scope=[ordered]@{ type='snapshot'; id='all'; name='all' }
    }
    $folder=if ($Name -eq 'nist') {'nistcsf'} else {'winsecbaseline'}
    $dir=Join-Path $Context.Base ('export/'+$folder)
    $markdownPath=Join-Path $dir ($scope.name+'.md')
    $json=Join-Path $dir ($scope.name+'.json')
    $document=New-WinSecAnalysisDocument -Context $Context -Scope $scope -Data $Data
    $markdown=ConvertTo-WinSecAnalysisMarkdown -Document $document -Name $Name -Publication $Publication
    # Derived exports have stable names; replacing them never changes source evidence.
    $null=Assert-WinSecReportLocalPath $json
    $created=Invoke-WinSecJsonFileLock -Path $json -Action {
        param($lockedJson)
        $null=Assert-WinSecReportLocalPath $markdownPath
        $newMarkdown=-not (Test-Path -LiteralPath $markdownPath)
        [void][IO.Directory]::CreateDirectory($dir)
        Save-WinSecReportText -Path $markdownPath -Text $markdown -Replace
        try { [void](Save-WinSecJson -Path $lockedJson -Value $document) }
        catch { throw [IO.IOException]::new(('Markdown guardado en '+$markdownPath+'. No se pudo actualizar el JSON tecnico.'),$_.Exception) }
        return $newMarkdown
    }
    if ($created) { Add-WinSecNotification -Session $Session -Message ('File created: export/'+$folder+'/'+$scope.name+'.md') }
    Write-Host ('Exportacion guardada: '+$markdownPath) -ForegroundColor Cyan
    return $markdownPath
}

function Save-WinSecCorrelations {
    param($Context,$Data,$Session)
    Invoke-WinSecSnapshotActivity -Context $Context -Action {
        param($freshContext)
        Save-WinSecCorrelationsUnderDeviceLock -Context $freshContext -Data $Data -Session $Session
    }
}

function Save-WinSecCorrelationsUnderDeviceLock {
    param($Context,$Data,$Session)
    foreach ($item in $Data.correlations) {
        if (@($item.domains).Count -ne 2) { throw 'La correlacion debe identificar dos secciones.' }
        $domains=@(foreach ($domain in $item.domains) {
            $resolved=Resolve-WinSecDomain $domain
            if ($resolved -eq 'all') { throw 'Seccion de correlacion no valida.' }
            $resolved
        })
        $name=(@($domains | ForEach-Object { Get-WinSecResultName $_ }) -join '+')
        $scope=[ordered]@{ type='correlation'; id=$item.id; domains=$domains; name=$name }
        $result=[ordered]@{ analysis=$Data.analysis; status=$Data.status; correlations=@($item); note=$Data.note }
        $document=New-WinSecAnalysisDocument -Context $Context -Scope $scope -Data $result
        $path=Join-Path (Join-Path $Context.Base 'correlations') ($name+'.json')
        $created=-not (Test-Path -LiteralPath $path)
        [void](Save-WinSecJson -Path $path -Value $document)
        if ($created) { Add-WinSecNotification -Session $Session -Message ('File created: correlations/'+$name+'.json') }
        Write-Host ('Correlacion guardada: '+$path) -ForegroundColor Cyan
        $path
    }
}

function Invoke-WinSecReport {
    param($Context,$Session,[ValidateSet('Json','Html','Csv','All')][string]$Format='Json')
    # Reject unsupported cached contexts too; refresh under lock must not turn
    # an invalid caller context into a silently accepted report request.
    if ($Context.Manifest.os.family -ne 'Windows11' -or [int]$Context.Manifest.os.build -lt 22000) { throw 'Solo se reportan snapshots de Windows 11.' }
    $productType=Get-WinSecOptionalField $Context.Manifest.os 'productType'
    if ($null -ne $productType -and [int]$productType -ne 1) { throw 'El snapshot no corresponde a Windows 11 cliente.' }
    Invoke-WinSecSnapshotActivity -Context $Context -Action {
        param($freshContext)
        Invoke-WinSecReportUnderDeviceLock -Context $freshContext -Session $Session -Format $Format
    }
}

function Invoke-WinSecReportUnderDeviceLock {
    param($Context,$Session,[ValidateSet('Json','Html','Csv','All')][string]$Format='Json')
    if ($Context.Manifest.os.family -ne 'Windows11' -or [int]$Context.Manifest.os.build -lt 22000) { throw 'Solo se reportan snapshots de Windows 11.' }
    $productType=Get-WinSecOptionalField $Context.Manifest.os 'productType'
    if ($null -ne $productType -and [int]$productType -ne 1) { throw 'El snapshot no corresponde a Windows 11 cliente.' }
    $null=Get-WinSecOutputRoot -OutputRoot $Context.Base
    $analyses=@(Get-WinSecReportAnalyses -Base $Context.Base)
    $report=[ordered]@{
        schemaVersion='1'; scope=[ordered]@{type='snapshot';id=[string]$Context.Manifest.runId};
        reportType='WinSec Evidence Index'; generatedAtUtc=(Get-Date).ToUniversalTime().ToString('o');
        host=$Context.Manifest.host; sourceRunId=$Context.Manifest.runId;
        collectionStatus=$Context.Manifest.status; collectorCount=@($Context.Manifest.collectors).Count;
        collectors=$Context.Manifest.collectors; analyses=$analyses;
        note='Indice de evidencias; ninguna certificacion de cumplimiento es implicita.'
    }
    $stem='report-'+(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $formats=if ($Format -eq 'All') {@('Json','Html','Csv')} else {@($Format)}
    # Build all requested representations before writing any result.
    $content=@{}
    if ($Format -ne 'Json') { $rows=@(Get-WinSecReportRows -Report $report -Base $Context.Base) }
    foreach ($kind in $formats) {
        $content[$kind]=switch ($kind) {
            'Json' {(ConvertTo-Json -InputObject $report -Depth 40)+[Environment]::NewLine}
            'Html' {ConvertTo-WinSecReportHtml -Report $report -Rows $rows}
            'Csv' {ConvertTo-WinSecReportCsv -Report $report -Rows $rows}
        }
    }
    foreach ($kind in $formats) {
        $path=Join-Path $Context.Base ($stem+'.report.'+$kind.ToLowerInvariant())
        Save-WinSecReportText -Path $path -Text $content[$kind]
        Add-WinSecNotification -Session $Session -Message ('File created: '+[IO.Path]::GetFileName($path))
        $path
    }
}
