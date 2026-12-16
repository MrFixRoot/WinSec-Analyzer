# Evidence 3 reader/validator only. No acquisition, snapshot writer or migration.
function Assert-WinSecV3PackageDefinition {
    param($Package,$Catalog)
    if ($Catalog.collectorId -cne 'WindowsFirewall' -or [string]$Catalog.contractVersion -cnotmatch '\A3\.' -or $Catalog.schemaVersion -cne '2.0.0' -or
        $Package.Release.evidenceVersion -cne '3' -or $Package.Release.state -cne 'READERS_ONLY' -or $Package.Metadata.canonicalWriterEnabled -isnot [bool] -or $Package.Metadata.canonicalWriterEnabled -or $Package.Metadata.representationModel -cne 'NATIVE_VALUE_ONCE_SHARED_REPRESENTATIONS_V1') {throw 'V3_PACKAGE_MODEL_UNSUPPORTED'}
    if (-not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Package.Metadata.normalizers) 'lossless-native/v1')) {throw 'V3_PACKAGE_NORMALIZER_MISSING'}
    $issues=New-Object 'Collections.Generic.List[object]'
    Invoke-WinSecSchemaNode $Catalog $Package.Documents['schemas/property-catalog.schema.json'] 'schemas/property-catalog.schema.json' $Package $issues
    if ($issues.Count) {throw 'V3_PACKAGE_CATALOG_INVALID'}
    foreach ($property in $Catalog.properties) {
        if ($property.normalizerRef -cne 'lossless-native/v1' -or $property.representationRefPolicy -cne 'ROW_OVERRIDE_THEN_DATASET_DEFAULT_REQUIRED') {throw 'V3_PACKAGE_PROPERTY_MODEL'}
        $expected=if ($property.valuePointer -ceq '/key') {'BLOCK_ENTITY_IDENTITY'} else {'PRESERVE_NULL'}
        if ($property.nullPolicy.providerNull -cne $expected) {throw 'V3_PACKAGE_NULL_POLICY'}
    }
    $null=New-WinSecEvidenceV3Index $Package $Catalog.collectorId
}
function New-WinSecEvidenceV3Index {
    param($Package,[string]$Collector)
    if ($Collector -cne 'WindowsFirewall') {throw 'V3_COLLECTOR_UNSUPPORTED'}
    $index=New-WinSecEvidenceIndex $Package $Collector -IncludeSchema
    $fields=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $locations=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $ownership=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $datasets=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $layout=Get-WinSecContractField $Package.Documents['legacy-layouts.json'] $Collector
    if ($null -eq $layout -or @($layout.projectionBlockers).Count) {throw 'V3_LAYOUT_INVALID'}
    foreach ($group in $layout.groups) {
        if (-not $datasets.ContainsKey($group.dataset)) {$datasets.Add($group.dataset,(New-Object 'Collections.Generic.List[object]'))}
        foreach ($name in @(Get-WinSecContractNames $group.fields)) {
            if (-not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Package.Sources) $group.sourceId)) {throw 'V3_LAYOUT_SOURCE_MISMATCH'}
            $definition=Get-WinSecContractField $Package.Sources $group.sourceId
            if (-not (Test-WinSecOrdinalMember @($definition.nativeProperties) $name)) {throw 'V3_LAYOUT_NATIVE_PROPERTY_MISMATCH'}
            if (-not $ownership.Add($group.dataset+':'+$group.sourceId+':'+$name)) {throw 'V3_LAYOUT_DUPLICATE_NATIVE_FIELD'}
            $mapping=Get-WinSecContractField $group.fields $name;$property=$null
            switch ($mapping.kind) {
                'PROPERTY' {
                    if (-not $index.ById.ContainsKey($mapping.propertyId)) {throw 'V3_LAYOUT_PROPERTY_MISSING'}
                    $property=$index.ById[$mapping.propertyId];$ref=$property.id;$pointer=$property.valuePointer
                    $memberMatches=@($property.sources | Where-Object {$_.definitionId -ceq $group.sourceId -and (Test-WinSecOrdinalMember @($_.nativeProperties) $name)})
                    if (-not $memberMatches.Count) {throw 'V3_LAYOUT_NATIVE_PROPERTY_MISMATCH'}
                    if (-not $locations.Add($property.datasetPointer+':'+$pointer)) {throw 'V3_LAYOUT_DUPLICATE_LOCATION'}
                    if ($property.datasetPointer -cne ('/data/'+$group.dataset+'/items') -or -not $index.Sources[$ref].Contains($group.sourceId)) {throw 'V3_LAYOUT_SOURCE_MISMATCH'}
                }
                'REMAINDER' {
                    if (-not $index.Remainder.ContainsKey($group.sourceId) -or -not $index.Remainder[$group.sourceId].Contains($name)) {throw 'V3_LAYOUT_REMAINDER_MISMATCH'}
                    $ref='legacy.'+$group.sourceId+'.'+$name;$pointer='/legacyRemainder/'+$group.sourceId+'/'+$name
                }
                'BINDING_KEY' {
                    if ($null -eq (Get-WinSecContractField $definition 'association') -or $name -cne 'InstanceID') {throw 'V3_LAYOUT_BINDING_MISMATCH'}
                    $ref='binding.'+$group.sourceId+'.'+$name;$pointer=$null
                }
                default {throw 'V3_LAYOUT_KIND_UNSUPPORTED'}
            }
            $entry=@{ref=$ref;source=$group.sourceId;name=$name;dataset=$group.dataset;kind=$mapping.kind;pointer=$pointer;property=$property;group=$group}
            $fields.Add($ref,$entry);[void]$datasets[$group.dataset].Add($entry)
        }
    }
    foreach ($id in $index.ById.Keys) {if (-not $fields.ContainsKey($id)) {throw 'V3_LAYOUT_PROPERTY_UNMAPPED'}}
    foreach ($entry in $Package.Catalogs[$Collector].legacyRemainder) {
        $ref='legacy.'+$entry.sourceId+'.'+$entry.nativeProperty
        if (-not $fields.ContainsKey($ref) -or $fields[$ref].dataset -cne $entry.dataset) {throw 'V3_LAYOUT_REMAINDER_UNMAPPED'}
    }
    $index | Add-Member Fields $fields;$index | Add-Member DatasetFields $datasets
    return $index
}

function Get-WinSecV3RootQuery {
    param($Document,[string]$Ref)
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    while ($true) {
        if (-not $seen.Add($Ref) -or -not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Document.sourceRuns) $Ref)) {throw 'SOURCE_REFERENCE_CYCLE_OR_MISSING'}
        $q=Get-WinSecContractField $Document.sourceRuns $Ref;$parent=Get-WinSecContractField $q 'inputSourceRef'
        if (-not $parent) {return $q};$Ref=$parent
    }
}

function Get-WinSecV3Field {
    param($Document,$Dataset,$Row,$Field)
    $state=@{availability=$Dataset.state.availability;quality=$(if ($Dataset.state.quality -ceq 'PARTIAL') {'COMPLETE'} else {$Dataset.state.quality})}
    $primary=Get-WinSecContractField $Row 'sourceRef';if (-not $primary) {$primary=$Dataset.sourceRef}
    $primaryQuery=Get-WinSecContractField $Document.sourceRuns $primary
    $source=$primary
    if ($primaryQuery.definitionId -cne $Field.source) {
        $candidates=@(foreach ($qid in @(Get-WinSecContractNames $Document.sourceRuns)) {
            $q=Get-WinSecContractField $Document.sourceRuns $qid
            if ($q.definitionId -ceq $Field.source -and [string]::Equals((Get-WinSecContractField $q 'inputSourceRef'),$primary,[StringComparison]::Ordinal)) {$qid}
        })
        $source=if ($candidates.Count -eq 1) {$candidates[0]} else {$null}
    }
    foreach ($map in @($Dataset.fieldSources,(Get-WinSecContractField $Row 'fieldSources'))) {
        if (Test-WinSecOrdinalMember @(Get-WinSecContractNames $map) $Field.ref) {$source=Get-WinSecContractField $map $Field.ref}
    }
    foreach ($map in @($Dataset.fieldStates,$Row.fieldStates)) {
        $override=Get-WinSecContractField $map $Field.ref
        foreach ($key in @(Get-WinSecContractNames $override)) {$state[$key]=Get-WinSecContractField $override $key}
    }
    if ($state.ContainsKey('sourceRef')) {$source=$state.sourceRef}
    $rep=Get-WinSecContractField $Dataset.representationDefaults $Field.ref
    if (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Row.fieldRepresentations) $Field.ref) {$rep=Get-WinSecContractField $Row.fieldRepresentations $Field.ref}
    $found=if ($Field.kind -ceq 'BINDING_KEY') {
        $binding=Get-WinSecContractField $Row.bindings $source
        if ($null -eq $binding) {@{Found=$false;Value=$null}} else {Resolve-WinSecContractPointer $binding '/recordKey'}
    } else {Resolve-WinSecContractPointer $Row $Field.pointer}
    return @{state=$state;source=$source;representation=$rep;found=$found;primary=$primary}
}

function Get-WinSecV3EntityId {
    param($Document,[string]$Name,$Dataset,$Row,$Index)
    $primary=Get-WinSecContractField $Row 'sourceRef';if (-not $primary) {$primary=$Dataset.sourceRef}
    $q=Get-WinSecV3RootQuery $Document $primary
    $parts=@('WINSEC_FIREWALL_ENTITY_V2',$Document.runId,$Document.collector,$Name,$q.scopeRef,$q.parameters.PolicyStore,$Row.key)
    foreach ($id in @('windows.firewall.rule.policyStoreSourceType','windows.firewall.rule.policyStoreSource')) {
        $token='ABSENT'
        if ($Name -ceq 'rules' -and $Index.Fields.ContainsKey($id)) {
            $slot=Get-WinSecV3Field $Document $Dataset $Row $Index.Fields[$id]
            if ($slot.found.Found) {$token='VALUE:'+$slot.representation+':'+(ConvertTo-WinSecV3CanonicalJson $slot.found.Value)}
        }
        $parts+=@($token)
    }
    $text=New-Object Text.StringBuilder
    foreach ($part in $parts) {$value=[string]$part;[void]$text.Append(([Text.Encoding]::UTF8.GetByteCount($value).ToString([Globalization.CultureInfo]::InvariantCulture)+':'+$value))}
    $hash=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($text.ToString()))).Replace('-','').ToLowerInvariant()} finally {$hash.Dispose()}
}

function Get-WinSecV3SemanticField {
    param($Document,$Dataset,$Row,[string]$FieldRef,$Index)
    if (-not $Index.Fields.ContainsKey($FieldRef)) {throw 'UNCATALOGED_FIELD'}
    $slot=Get-WinSecV3Field $Document $Dataset $Row $Index.Fields[$FieldRef]
    $result=@{found=$slot.found.Found;state=$slot.state;sourceRef=$slot.source;representationRef=$slot.representation}
    if (-not $slot.found.Found) {return $result}
    $descriptor=Get-WinSecContractField $Document.nativeRepresentations $slot.representation
    Assert-WinSecNativeDescriptor $descriptor;Assert-WinSecNativeValue $slot.found.Value $descriptor
    $result.value=$slot.found.Value;$result.nativeType=$descriptor.nativeType;$result.encoding=$descriptor.encoding
    if ($FieldRef -ceq 'windows.firewall.rule.profiles') {
        $meaning=@{state='UNINTERPRETED';knownProfiles=@();unknownBits=$null}
        if ($descriptor.encoding -ceq 'ENUM' -and $descriptor.underlyingType -ceq 'UInt16' -and $descriptor.flags) {
            $valid=$true
            foreach ($pair in @(@('Any','0'),@('Domain','1'),@('Private','2'),@('Public','4'),@('NotApplicable','65535'))) {
                if (-not [string]::Equals((Get-WinSecContractField $descriptor.members $pair[0]),$pair[1],[StringComparison]::Ordinal)) {$valid=$false}
            }
            if ($valid) {
                $code=[uint16]$slot.found.Value
                if ($code -eq 65535) {$meaning.state='NOT_APPLICABLE'}
                elseif ($code -eq 0) {$meaning.state='INTERPRETED';$meaning.knownProfiles=@('Any');$meaning.unknownBits='0'}
                else {
                    $meaning.knownProfiles=@(foreach ($pair in @(@('Domain',1),@('Private',2),@('Public',4))) {if (($code -band $pair[1]) -ne 0) {$pair[0]}})
                    $meaning.unknownBits=([uint16]($code -band 65528)).ToString([Globalization.CultureInfo]::InvariantCulture)
                    if ($meaning.unknownBits -ceq '0') {$meaning.state='INTERPRETED'}
                }
            }
        }
        $result.interpretation=$meaning
    }
    return $result
}

function Test-WinSecEvidenceV3Semantics {
    param($Document,$Manifest,$Package,$Index)
    $issues=New-Object 'Collections.Generic.List[object]'
    try {
        if ($Document.collector -cne 'WindowsFirewall' -or $Document.schemaVersion -cne '3' -or $Document.identityAlgorithm -cne 'WINSEC_FIREWALL_ENTITY_V2') {throw 'V3_CONTRACT_UNSUPPORTED'}
        if ($null -eq $Index) {$Index=New-WinSecEvidenceV3Index $Package $Document.collector}
        if (-not [string]::Equals($Document.runId,$Manifest.runId,[StringComparison]::Ordinal)) {throw 'CROSS_RUN_CONTEXT'}
        if ($Document.contextRef -cne 'manifest.json#/os' -or $Manifest.os.family -cne 'Windows11' -or $Manifest.os.productType -ne 1 -or $Manifest.os.build -lt 22000) {throw 'UNSUPPORTED_SNAPSHOT_OS'}
        if ($Manifest.elevated -isnot [bool] -or -not $Manifest.elevated) {throw 'ADMINISTRATIVE_CONTEXT_REQUIRED'}
        foreach ($name in @('powerShellVersion','powerShellEdition','processArchitecture','processBitness')) {if (-not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Manifest.execution) $name)) {throw 'EXECUTION_CONTEXT_MISSING'}}
        foreach ($ref in @($Document.catalogRef,$Manifest.catalogRef)) {
            if ($ref.sha256 -cne $Package.Digest -or $ref.id -cne $Package.Release.id -or $ref.version -cne $Package.Release.version) {throw 'PACKAGE_DIGEST_MISMATCH'}
        }
        $catalog=$Package.Catalogs[$Document.collector]
        if ($catalog.schemaVersion -cne '2.0.0' -or [string]$catalog.contractVersion -cnotmatch '\A3\.' -or $Package.Release.evidenceVersion -cne '3') {throw 'V3_PACKAGE_MODEL_UNSUPPORTED'}
        if ($Document.contractRef.id -cne $catalog.collectorId -or $Document.contractRef.version -cne $catalog.contractVersion) {throw 'CONTRACT_VERSION_MISMATCH'}
        $plans=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
        foreach ($ref in @(Get-WinSecContractNames $Document.nativeRepresentations)) {
            $descriptor=Get-WinSecContractField $Document.nativeRepresentations $ref
            Assert-WinSecNativeDescriptor $descriptor
            if (-not [string]::Equals((Get-WinSecRepresentationId $descriptor),$ref,[StringComparison]::Ordinal)) {throw 'REPRESENTATION_DESCRIPTOR_HASH_MISMATCH'}
            $plans.Add($ref,$descriptor)
        }
        $queries=$Document.sourceRuns;$qnames=@(Get-WinSecContractNames $queries);$scopeIds=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($name in @(Get-WinSecContractNames $Manifest.scopes)) {
            $scope=Get-WinSecContractField $Manifest.scopes $name
            if ($scope.kind -cne 'MACHINE' -or $scope.hostRef -cne 'manifest.json#/host' -or -not $scopeIds.Add($scope.hostRef)) {throw 'V3_SCOPE_UNSUPPORTED_OR_DUPLICATE'}
        }
        $partial=$false
        foreach ($qid in $qnames) {
            $q=Get-WinSecContractField $queries $qid
            if (-not [string]::Equals($q.runId,$Document.runId,[StringComparison]::Ordinal)) {throw 'CROSS_RUN_QUERY'}
            if (-not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Package.Sources) $q.definitionId)) {throw 'SOURCE_DEFINITION_MISSING'}
            $definition=Get-WinSecContractField $Package.Sources $q.definitionId
            if ($q.definitionVersion -cne $definition.definitionVersion) {throw 'SOURCE_VERSION_MISMATCH'}
            if (-not (Test-WinSecOrdinalMember @(Get-WinSecContractNames $Manifest.scopes) $q.scopeRef) -or -not (Test-WinSecOrdinalMember @($definition.allowedScopeKinds) 'MACHINE')) {throw 'SOURCE_SCOPE_MISMATCH'}
            foreach ($name in @(Get-WinSecContractNames $q.parameters)) {
                if (-not (Test-WinSecOrdinalMember @($definition.allowedParameters) $name)) {throw 'UNAUTHORIZED_SOURCE_PARAMETER'}
                if ($name -ceq 'PolicyStore' -and -not (Test-WinSecOrdinalMember @('ActiveStore','PersistentStore') $q.parameters.PolicyStore)) {throw 'REMOTE_STORE_FORBIDDEN'}
                if ($name -ceq 'TracePolicyStore' -and $q.parameters.TracePolicyStore -isnot [bool]) {throw 'SOURCE_PARAMETER_TYPE'}
            }
            foreach ($time in @($q.startedAtUtc,$q.finishedAtUtc,$Document.collectedAtUtc,$Manifest.startedAtUtc)) {if (-not (Test-WinSecContractUtc $time)) {throw 'INVALID_INTERVAL'}}
            if ([datetimeoffset]$q.startedAtUtc -gt [datetimeoffset]$q.finishedAtUtc -or [datetimeoffset]$q.startedAtUtc -lt [datetimeoffset]$Manifest.startedAtUtc -or [datetimeoffset]$q.finishedAtUtc -gt [datetimeoffset]$Document.collectedAtUtc) {throw 'INVALID_INTERVAL'}
            $root=Get-WinSecV3RootQuery $Document $qid
            if (-not (Test-WinSecOrdinalMember @('ActiveStore','PersistentStore') $root.parameters.PolicyStore)) {throw 'REMOTE_STORE_FORBIDDEN'}
            $parent=Get-WinSecContractField $q 'inputSourceRef';$association=Get-WinSecContractField $definition 'association'
            if ($null -ne $association -and -not $parent) {throw 'ASSOCIATION_SOURCE_MISSING'}
            if ($parent) {
                $pq=Get-WinSecContractField $queries $parent
                if ($null -eq $association -or $association.inputSource -cne $pq.definitionId -or -not [string]::Equals($q.scopeRef,$pq.scopeRef,[StringComparison]::Ordinal)) {throw 'ASSOCIATION_SOURCE_MISMATCH'}
                $store=Get-WinSecContractField $q.parameters 'PolicyStore'
                if ($null -ne $store -and -not [string]::Equals($store,$root.parameters.PolicyStore,[StringComparison]::Ordinal)) {throw 'CROSS_STORE_SOURCE'}
            }
            foreach ($ref in @(Get-WinSecContractNames $q.representationEvidence)) {
                if (-not $plans.ContainsKey($ref)) {throw 'REPRESENTATION_EVIDENCE_MISSING_TYPE'}
                $evidence=Get-WinSecContractField $q.representationEvidence $ref
                if (-not (Test-WinSecOrdinalMember @('CLR_METADATA','SYNTHETIC_DECLARATION') $evidence.method)) {throw 'REPRESENTATION_EVIDENCE_METHOD'}
                foreach ($name in $evidence.nativeProperties) {if (-not (Test-WinSecOrdinalMember @($definition.nativeProperties) $name)) {throw 'REPRESENTATION_EVIDENCE_PROPERTY'}}
            }
            if ($q.status -cne 'SUCCEEDED') {$partial=$true}
        }
        $used=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($name in @(Get-WinSecContractNames $Document.data)) {
            if (-not $Index.DatasetFields.ContainsKey($name)) {throw 'UNCATALOGED_DATASET'}
            $dataset=Get-WinSecContractField $Document.data $name;$fields=$Index.DatasetFields[$name]
            $allowed=@($fields | ForEach-Object {$_.ref});$count=@($dataset.items).Count;$c=$dataset.completeness
            $omitted=Get-WinSecContractField $c 'omitted';if ($null -eq $omitted) {$omitted=0}
            if ($c.returned -ne $count -or $count -gt $c.limit -or ($null -ne $c.knownTotal -and $c.knownTotal -lt ($count+$omitted))) {throw 'INCONSISTENT_COUNTS'}
            if (($c.truncated -or $omitted -gt 0) -and $dataset.state.quality -cne 'PARTIAL') {throw 'TRUNCATION_REQUIRES_PARTIAL'}
            if ($null -ne $c.knownTotal -and (($c.truncated -and $c.knownTotal -le ($count+$omitted)) -or (-not $c.truncated -and $c.knownTotal -ne ($count+$omitted)))) {throw 'INCOMPLETE_NOT_DECLARED'}
            if ($dataset.state.availability -cne 'COLLECTED' -and $count) {throw 'UNAVAILABLE_WITH_ITEMS'}
            if ($dataset.state.quality -cne 'COMPLETE' -or $dataset.state.availability -cne 'COLLECTED') {$partial=$true}
            if (-not (Test-WinSecOrdinalMember $qnames $dataset.sourceRef)) {throw 'SOURCE_REFERENCE_MISSING'}
            foreach ($id in @(Get-WinSecContractNames $dataset.representationDefaults)) {
                if (-not $plans.ContainsKey((Get-WinSecContractField $dataset.representationDefaults $id))) {throw 'REPRESENTATION_REFERENCE_MISSING'}
            }
            foreach ($field in $fields) {
                if ($null -ne $field.property) {
                    $cardinality=Get-WinSecContractField (Get-WinSecContractField $field.property 'cardinality') 'entities'
                    $maximum=Get-WinSecContractField $cardinality 'max'
                    if ($null -ne $maximum -and $count -gt $maximum) {throw 'CARDINALITY_EXCEEDED'}
                }
            }
            foreach ($map in @($dataset.fieldStates,$dataset.fieldSources,$dataset.representationDefaults)) {
                foreach ($id in @(Get-WinSecContractNames $map)) {if (-not (Test-WinSecOrdinalMember $allowed $id)) {throw 'UNCATALOGED_FIELD_STATE'}}
            }
            foreach ($id in @(Get-WinSecContractNames $dataset.fieldSources)) {if (-not (Test-WinSecOrdinalMember $qnames (Get-WinSecContractField $dataset.fieldSources $id))) {throw 'SOURCE_REFERENCE_MISSING'}}
            $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal);$bindings=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach ($row in @($dataset.items)) {
                foreach ($map in @($row.fieldStates,(Get-WinSecContractField $row 'fieldSources'),$row.fieldRepresentations)) {
                    foreach ($id in @(Get-WinSecContractNames $map)) {if (-not (Test-WinSecOrdinalMember $allowed $id)) {throw 'UNCATALOGED_FIELD_STATE'}}
                }
                foreach ($id in @(Get-WinSecContractNames $row.fieldRepresentations)) {if (-not $plans.ContainsKey((Get-WinSecContractField $row.fieldRepresentations $id))) {throw 'REPRESENTATION_REFERENCE_MISSING'}}
                $primary=Get-WinSecContractField $row 'sourceRef';if (-not $primary) {$primary=$dataset.sourceRef}
                if (-not (Test-WinSecOrdinalMember $qnames $primary)) {throw 'SOURCE_REFERENCE_MISSING'}
                $pq=Get-WinSecContractField $queries $primary;$root=Get-WinSecV3RootQuery $Document $primary
                if (($name -ceq 'rules' -and $pq.definitionId -cne 'fwRules') -or ($name -ceq 'profiles' -and $pq.definitionId -cne 'fwProfiles')) {throw 'PRIMARY_SOURCE_MISMATCH'}
                $identity=Get-WinSecV3EntityId $Document $name $dataset $row $Index
                if (-not [string]::Equals($row.entityId,$identity,[StringComparison]::Ordinal) -or -not $seen.Add($identity)) {throw 'ENTITY_IDENTITY_MISMATCH_OR_DUPLICATE'}
                foreach ($qid in @(Get-WinSecContractNames $row.bindings)) {
                    if (-not (Test-WinSecOrdinalMember $qnames $qid)) {throw 'SOURCE_REFERENCE_MISSING'}
                    $binding=Get-WinSecContractField $row.bindings $qid;$bq=Get-WinSecContractField $queries $qid
                    if (-not [string]::Equals((Get-WinSecContractField $bq 'inputSourceRef'),$primary,[StringComparison]::Ordinal) -or $binding.runId -cne $Document.runId -or $binding.inputEntityId -cne $identity -or $binding.method -cne 'AssociatedNetFirewallRule' -or -not $bindings.Add($qid+':'+$binding.recordKey)) {throw 'ASSOCIATION_PROVENANCE_MISSING_OR_DUPLICATE'}
                    $begin=Get-WinSecContractField $binding 'startedAtUtc';$end=Get-WinSecContractField $binding 'finishedAtUtc'
                    if ($begin -or $end) {
                        if (-not (Test-WinSecContractUtc $begin) -or -not (Test-WinSecContractUtc $end)) {throw 'INVALID_BINDING_INTERVAL'}
                        if ([datetimeoffset]$begin -gt [datetimeoffset]$end -or [datetimeoffset]$begin -lt [datetimeoffset]$bq.startedAtUtc -or [datetimeoffset]$end -gt [datetimeoffset]$bq.finishedAtUtc) {throw 'INVALID_BINDING_INTERVAL'}
                    }
                }
                foreach ($field in $fields) {
                    $slot=Get-WinSecV3Field $Document $dataset $row $field;$state=$slot.state
                    foreach ($map in @($dataset.fieldStates,$row.fieldStates)) {
                        $override=Get-WinSecContractField $map $field.ref
                        foreach ($key in @(Get-WinSecContractNames $override)) {
                            if (-not (Test-WinSecOrdinalMember @('availability','quality','reason','sourceRef') $key)) {throw 'V3_FIELD_STATE_REDUNDANT_OR_UNKNOWN'}
                        }
                    }
                    if (-not (Test-WinSecOrdinalMember $qnames $slot.source)) {throw 'SOURCE_REFERENCE_MISSING'}
                    $q=Get-WinSecContractField $queries $slot.source;$fieldRoot=Get-WinSecV3RootQuery $Document $slot.source
                    if ($q.definitionId -cne $field.source) {throw 'PROPERTY_SOURCE_MISMATCH'}
                    if (-not [string]::Equals($root.parameters.PolicyStore,$fieldRoot.parameters.PolicyStore,[StringComparison]::Ordinal) -or -not [string]::Equals($pq.scopeRef,$q.scopeRef,[StringComparison]::Ordinal)) {throw 'CROSS_STORE_OR_SCOPE_FIELD'}
                    if (-not $slot.found.Found) {
                        if ($state.availability -ceq 'COLLECTED' -or -not $state.ContainsKey('reason') -or $state.quality -cne 'UNKNOWN' -or (Test-WinSecOrdinalMember @(Get-WinSecContractNames $row.fieldRepresentations) $field.ref)) {throw 'MISSING_VALUE_WITHOUT_STATE'}
                        if ($state.availability -ceq 'ABSENT' -and ($state.reason -cne 'NATIVE_PROPERTY_ABSENT' -or $q.status -in @('FAILED','SKIPPED'))) {throw 'ABSENCE_REASON_INVALID'}
                        $partial=$true;continue
                    }
                    if ($state.availability -cne 'COLLECTED' -or $state.quality -ceq 'UNKNOWN' -or $q.status -in @('FAILED','SKIPPED')) {throw 'VALUE_WITH_UNAVAILABLE_STATE_OR_SOURCE'}
                    if (-not $plans.ContainsKey($slot.representation)) {throw 'REPRESENTATION_REFERENCE_MISSING'}
                    [void]$used.Add($slot.representation);$descriptor=$plans[$slot.representation]
                    $evidence=Get-WinSecContractField $q.representationEvidence $slot.representation
                    if ($null -eq $evidence -or -not (Test-WinSecOrdinalMember @($evidence.nativeProperties) $field.name)) {throw 'REPRESENTATION_SOURCE_EVIDENCE_MISMATCH'}
                    Assert-WinSecNativeValue $slot.found.Value $descriptor
                    if ($descriptor.shape -ceq 'NULL') {
                        if ($state.quality -cne 'UNINTERPRETED' -or $state.reason -cne 'PROVIDER_RETURNED_NULL') {throw 'NULL_POLICY_INVALID'}
                        if ($null -ne $field.property -and $field.property.nullPolicy.providerNull -cne 'PRESERVE_NULL') {throw 'NULL_POLICY_INVALID'}
                    }
                    if ($field.pointer -ceq '/key' -or $field.kind -ceq 'BINDING_KEY') {
                        if ($descriptor.encoding -cne 'LITERAL' -or $descriptor.nativeType -cne 'System.String' -or $descriptor.shape -cne 'SCALAR') {throw 'NATIVE_KEY_TYPE_INVALID'}
                    }
                    if ($q.definitionId -cne $pq.definitionId) {
                        $binding=Get-WinSecContractField $row.bindings $slot.source
                        if ($null -eq $binding -or $binding.inputEntityId -cne $identity) {throw 'ASSOCIATION_PROVENANCE_MISSING'}
                    }
                    if ($null -ne $field.property -and $null -ne $field.property.admittedValues.known -and $state.quality -cne 'UNINTERPRETED') {
                        $native=ConvertFrom-WinSecNativeValue $slot.found.Value $descriptor
                        if ($field.ref -ceq 'windows.firewall.rule.profiles' -and $descriptor.encoding -ceq 'ENUM') {
                            $meaning=(Get-WinSecV3SemanticField $Document $dataset $row $field.ref $Index).interpretation
                            if ($meaning.state -cne 'INTERPRETED') {throw 'UNKNOWN_ENUM_WITHOUT_QUALITY'}
                            $native=$meaning.knownProfiles
                        }
                        foreach ($part in @($native)) {
                            if ($part -isnot [string] -or -not (Test-WinSecOrdinalMember @($field.property.admittedValues.known) $part)) {throw 'UNKNOWN_ENUM_WITHOUT_QUALITY'}
                        }
                    }
                    if ($state.quality -cne 'COMPLETE') {$partial=$true}
                }
                $leaves=New-Object 'Collections.Generic.List[string]';Get-WinSecContractLeaves $row.values '/values' $leaves
                foreach ($leaf in $leaves) {if (-not $Index.Pointers['/data/'+$name+'/items'].Contains($leaf)) {throw 'UNCATALOGED_FIELD'}}
                Test-WinSecLegacyRemainder $row $catalog $issues '$/data' $Index
            }
        }
        if ($used.Count -ne $plans.Count) {throw 'REPRESENTATION_UNUSED_DESCRIPTOR'}
        if ($Document.status -ceq 'COMPLETED' -and ($partial -or @($Document.warnings).Count)) {throw 'COMPLETE_WITH_PARTIAL_EVIDENCE'}
        if ($Document.status -in @('PARTIAL','ERROR') -and -not @($Document.warnings).Count) {throw 'FAILURE_WITHOUT_DIAGNOSTIC'}
        Test-WinSecSensitiveContractData $Document $issues
    } catch {
        $code=$_.Exception.Message
        if (-not [regex]::IsMatch($code,'\A[A-Z][A-Z0-9_]+\z')) {$code='V3_MALFORMED_CONTRACT'}
        Add-WinSecContractIssue $issues $code '$'
    }
    return [pscustomobject]@{valid=($issues.Count -eq 0);errors=@($issues.ToArray())}
}

function ConvertTo-WinSecV3LegacyEvidence {
    param($Document,$Manifest,$Package,$Index)
    if ($null -eq $Index) {$Index=New-WinSecEvidenceV3Index $Package $Document.collector}
    $data=[ordered]@{};$catalog=$Package.Catalogs[$Document.collector];$layout=$Package.Documents['legacy-layouts.json'].WindowsFirewall
    foreach ($group in $layout.groups) {
        $dataset=Get-WinSecContractField $Document.data $group.dataset;$records=New-Object 'Collections.Generic.List[object]'
        $succeeded=$false
        foreach ($qid in @(Get-WinSecContractNames $Document.sourceRuns)) {
            $query=Get-WinSecContractField $Document.sourceRuns $qid
            if ($query.definitionId -ceq $group.sourceId -and $query.status -in @('SUCCEEDED','PARTIAL') -and (Get-WinSecV3RootQuery $Document $qid).parameters.PolicyStore -ceq 'ActiveStore') {$succeeded=$true}
        }
        if (-not $succeeded) {continue}
        foreach ($row in @($dataset.items)) {
            $record=[ordered]@{};$primary=Get-WinSecContractField $row 'sourceRef';if (-not $primary) {$primary=$dataset.sourceRef}
            if ((Get-WinSecV3RootQuery $Document $primary).parameters.PolicyStore -cne 'ActiveStore') {continue}
            $matched=$false
            foreach ($field in $Index.DatasetFields[$group.dataset]) {
                if ($field.group.target -cne $group.target) {continue}
                $slot=Get-WinSecV3Field $Document $dataset $row $field
                if ($slot.source) {
                    $q=Get-WinSecContractField $Document.sourceRuns $slot.source
                    if ($q.status -in @('SUCCEEDED','PARTIAL')) {$matched=$true}
                }
                if (-not $slot.found.Found) {continue}
                if ($slot.state.quality -ceq 'PARTIAL') {throw 'V3_LEGACY_PARTIAL_VALUE_UNVERIFIED'}
                $descriptor=Get-WinSecContractField $Document.nativeRepresentations $slot.representation
                $record[$field.name]=ConvertFrom-WinSecNativeValue $slot.found.Value $descriptor
            }
            if ($matched -and $record.Count) {[void]$records.Add($record)}
        }
        if ($group.shape -cne 'ARRAY') {throw 'V3_LEGACY_SHAPE_UNSUPPORTED'}
        $data[$group.target]=@($records.ToArray())
    }
    return [pscustomobject]@{schemaVersion='1';runId=$Document.runId;collector=$Document.collector;domain=$Document.domain;description=$catalog.legacyEnvelope.description;collectedAtUtc=$Document.collectedAtUtc;mode=(Get-WinSecContractField $Manifest 'mode');status=$Document.status;sources=@($layout.groups | ForEach-Object {(Get-WinSecContractField $Package.Sources $_.sourceId).command} | Select-Object -Unique);data=$data;warnings=@($Document.warnings | ForEach-Object {$_.message});redactedFields=@($catalog.legacyEnvelope.redactedFields);viewOf=@{schemaVersion='3';contractRef=$Document.contractRef;catalogRef=$Document.catalogRef}}
}
