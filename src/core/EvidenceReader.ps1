function Get-WinSecHistoricalExecutionContext {
    param($Manifest)
    $execution=Get-WinSecContractField $Manifest 'execution'
    return [pscustomobject]@{
        os=(Get-WinSecContractField $Manifest 'os')
        elevated=(Get-WinSecContractField $Manifest 'elevated')
        powerShellVersion=(Get-WinSecContractField $execution 'powerShellVersion')
        powerShellEdition=(Get-WinSecContractField $execution 'powerShellEdition')
        processArchitecture=(Get-WinSecContractField $execution 'processArchitecture')
        processBitness=(Get-WinSecContractField $execution 'processBitness')
        availability=$(if ($null -eq $execution) {'UNKNOWN'} else {'SAVED_CONTEXT'})
    }
}

function ConvertTo-WinSecLegacyEvidence {
    param($Document,$Manifest,$Package,$Index)
    $catalog=$Package.Catalogs[$Document.collector]
    $layouts=$Package.Documents['legacy-layouts.json']
    $layout=Get-WinSecContractField $layouts $Document.collector
    if ($null -eq $layout) {throw 'LEGACY_LAYOUT_MISSING'}
    if (@($layout.projectionBlockers).Count -gt 0) {throw 'LEGACY_PROJECTION_UNVERIFIED'}
    if ($null -eq $Index) {$Index=New-WinSecEvidenceIndex $Package $Document.collector}
    $data=[ordered]@{}
    foreach ($group in $layout.groups) {
        $fields=@(Get-WinSecContractNames $group.fields)
        $dataset=Get-WinSecContractField $Document.data $group.dataset
        $output=New-Object 'System.Collections.Generic.List[object]'
        $sourceSucceeded=$false
        foreach ($qid in @(Get-WinSecContractNames $Document.sourceRuns)) {
            $q=Get-WinSecContractField $Document.sourceRuns $qid
            if ($q.definitionId -eq $group.sourceId -and $q.status -in @('SUCCEEDED','PARTIAL')) {$sourceSucceeded=$true}
        }
        if (-not $sourceSucceeded) {continue}
        $baseStates=@{}
        foreach ($field in $fields) {
            $mapping=Get-WinSecContractField $group.fields $field
            if ($mapping.kind -ne 'PROPERTY') {continue}
            $state=@{availability=$dataset.state.availability;quality=$(if ($dataset.state.quality -eq 'PARTIAL') {'COMPLETE'} else {$dataset.state.quality})}
            $override=Get-WinSecContractField $dataset.fieldStates $mapping.propertyId
            if ($null -ne $override) {foreach ($key in @(Get-WinSecContractNames $override)) {$state[$key]=Get-WinSecContractField $override $key}}
            $baseStates[$mapping.propertyId]=$state
        }
        foreach ($row in @($dataset.items)) {
            $rowStateNames=@(Get-WinSecContractNames $row.fieldStates)
            $primary=Get-WinSecContractField $row 'sourceRef';if (-not $primary) {$primary=$dataset.sourceRef}
            $query=Get-WinSecContractField $Document.sourceRuns $primary
            # Existing consumers received ActiveStore. Local policy remains canonical only.
            if ($Document.collector -eq 'WindowsFirewall' -and $query.parameters.PolicyStore -ne 'ActiveStore') {continue}
            $definition=Get-WinSecContractField $Package.Sources $group.sourceId
            if ($null -ne (Get-WinSecContractField $definition 'association')) {
                $associated=@((Get-WinSecContractNames $row.bindings) | Where-Object {(Get-WinSecContractField $Document.sourceRuns $_).definitionId -ceq $group.sourceId})
                if ($associated.Count -eq 0) {continue}
            }
            $record=[ordered]@{}
            foreach ($field in $fields) {
                $mapping=Get-WinSecContractField $group.fields $field
                switch ($mapping.kind) {
                    'PROPERTY' {
                        $property=$Index.ById[$mapping.propertyId]
                        $state=$baseStates[$property.id]
                        if ($rowStateNames -ccontains $property.id) {
                            $override=Get-WinSecContractField $row.fieldStates $property.id
                            if ($null -ne $override) {$state=$state.Clone();foreach ($key in @(Get-WinSecContractNames $override)) {$state[$key]=Get-WinSecContractField $override $key}}
                        }
                        if ($state.availability -ne 'COLLECTED' -or $state.quality -ne 'COMPLETE') {continue}
                        $value=Resolve-WinSecContractPointer $row $property.valuePointer
                        if ($value.Found) {
                            $native=$value.Value
                            if ($field -eq 'Profile' -and $Document.collector -eq 'WindowsFirewall') {$native=@($native) -join ', '}
                            $record[$field]=$native
                        }
                    }
                    'BINDING_KEY' {
                        foreach ($qid in @(Get-WinSecContractNames $row.bindings)) {
                            $q=Get-WinSecContractField $Document.sourceRuns $qid
                            if ($q.definitionId -ceq $group.sourceId) {$record[$field]=(Get-WinSecContractField $row.bindings $qid).recordKey}
                        }
                    }
                    'REMAINDER' {
                        $source=Get-WinSecContractField (Get-WinSecContractField $row 'legacyRemainder') $group.sourceId
                        if (@(Get-WinSecContractNames $source) -ccontains $field) {$record[$field]=Get-WinSecContractField $source $field}
                    }
                    'ASR_ARRAY' {
                        $asr=Get-WinSecContractField $Document.data $mapping.dataset
                        $values=New-Object 'System.Collections.Generic.List[object]'
                        $property=$Index.ById[$mapping.propertyId]
                        if (@(Get-WinSecContractNames $asr.fieldStates) -ccontains 'windows.defender.asr.action') {throw 'LEGACY_ASR_PAIRING_UNAVAILABLE'}
                        foreach ($entry in @($asr.items)) {
                            $state=Get-WinSecContractField $entry.fieldStates 'windows.defender.asr.action'
                            if ($null -ne $state -and ($state.availability -ne 'COLLECTED' -or $state.quality -ne 'COMPLETE')) {throw 'LEGACY_ASR_PAIRING_UNAVAILABLE'}
                            $value=Resolve-WinSecContractPointer $entry $property.valuePointer
                            if (-not $value.Found) {throw 'LEGACY_ASR_PAIRING_UNAVAILABLE'}
                            [void]$values.Add($value.Value)
                        }
                        $record[$field]=@($values.ToArray())
                    }
                    default {throw 'LEGACY_MAPPING_UNSUPPORTED'}
                }
            }
            [void]$output.Add($record)
        }
        if ($group.shape -eq 'SINGLETON') {
            if ($output.Count -gt 1) {throw 'LEGACY_SINGLETON_AMBIGUOUS'}
            if ($output.Count -eq 1) {$data[$group.target]=$output[0]}
        } else {$data[$group.target]=@($output.ToArray())}
    }
    if ($data.Contains('preferences')) {
        foreach ($name in @(Get-WinSecContractNames $layout.constants)) {$data[$name]=Get-WinSecContractField $layout.constants $name}
    }
    $envelope=Get-WinSecContractField $catalog 'legacyEnvelope'
    $redacted=Get-WinSecContractField $envelope 'redactedFields'
    return [pscustomobject]@{
        schemaVersion='1';runId=$Document.runId;collector=$Document.collector;domain=$Document.domain
        description=(Get-WinSecContractField $envelope 'description');collectedAtUtc=$Document.collectedAtUtc
        mode=(Get-WinSecContractField $Manifest 'mode');status=$Document.status
        sources=@($layout.groups | ForEach-Object {(Get-WinSecContractField $Package.Sources $_.sourceId).command} | Select-Object -Unique)
        data=$data;warnings=@($Document.warnings | ForEach-Object {$_.message})
        redactedFields=@($redacted)
        viewOf=[pscustomobject]@{schemaVersion='2';contractRef=$Document.contractRef;catalogRef=$Document.catalogRef}
    }
}

function Read-WinSecEvidenceDocument {
    param([string]$Path,$Manifest,[string]$PackageRoot,[string]$ExpectedSha256,[ValidateSet('Legacy','Canonical')][string]$View='Legacy')
    if ($ExpectedSha256 -and (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ine $ExpectedSha256) {throw 'EVIDENCE_HASH_MISMATCH'}
    $document=Read-WinSecContractJson $Path
    $version=Get-WinSecContractField $document 'schemaVersion'
    # Unversioned legacy fixtures/exports remain readable, without invented metadata.
    if ($null -eq $version -or $version -eq '1') {
        if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {return ([IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8) | ConvertFrom-Json -ErrorAction Stop)}
        return $document
    }
    if ($version -cne '2' -and $version -cne '3') {throw 'EVIDENCE_VERSION_UNSUPPORTED'}
    if (-not $ExpectedSha256) {throw 'CANONICAL_EVIDENCE_HASH_REQUIRED'}
    if (-not $PackageRoot) {throw 'PACKAGE_MISSING'}
    if ($version -ceq '3' -and (Get-WinSecContractField $document 'collector') -isnot [string]) {throw 'CANONICAL_EVIDENCE_INVALID'}
    $package=Get-WinSecTechnicalPackage -Root $PackageRoot -CatalogRef $document.catalogRef
    $index=$null
    if ($package.Catalogs.ContainsKey($document.collector)) {
        if ($version -ceq '3') {$index=New-WinSecEvidenceV3Index $package $document.collector}
        else {$index=New-WinSecEvidenceIndex $package $document.collector -IncludeSchema}
    }
    $result=Test-WinSecEvidenceContract $document $Manifest $package $index
    if (-not $result.valid) {throw 'CANONICAL_EVIDENCE_INVALID'}
    if ($View -eq 'Canonical') {return $document}
    if ($version -ceq '3') {return (ConvertTo-WinSecV3LegacyEvidence $document $Manifest $package $index)}
    return (ConvertTo-WinSecLegacyEvidence $document $Manifest $package $index)
}
