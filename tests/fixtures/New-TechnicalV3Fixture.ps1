# Synthetic only, standalone PS5.1 fixture. No private documentation or Python.
function New-TechnicalV3Fixture {
    param([string]$Root)
    $seed=New-TechnicalFixture (Join-Path $Root 'seed')
    $null=New-RepresentationProposalCases
    foreach ($dir in @('catalogs','schemas')) {[void](New-Item -ItemType Directory -Path (Join-Path $Root $dir) -Force)}
    function Write-V3Json {param($Name,$Value) [IO.File]::WriteAllText((Join-Path $Root $Name),(ConvertTo-Json -InputObject $Value -Depth 80),[Text.UTF8Encoding]::new($false))}
    $catalog=$seed.Package.Catalogs.WindowsFirewall
    foreach ($entry in @(@('profiles','/values/profiles','fwRules','Profile',@('Any','Domain','Private','Public')),@('package','/values/application/package','fwApplication','Package',$null))) {
        $catalog.properties+=@([pscustomobject]@{id=('windows.firewall.rule.'+$entry[0]);collectorId='WindowsFirewall';topicRefs=@('EVD-SYNTHETIC');datasetPointer='/data/rules/items';valuePointer=$entry[1];sources=@(@{definitionId=$entry[2];nativeProperties=@($entry[3]);recordBinding=$(if ($entry[2] -eq 'fwRules') {'ENTITY_KEY'} else {'ASSOCIATED_FILTER'})});admittedValues=@{known=$entry[4]};valueSchema=@{type=@('string','null')}})
    }
    $catalog | Add-Member schemaVersion '2.0.0';$catalog | Add-Member legacyEnvelope @{description='SYNTHETIC';redactedFields=@()}
    $catalog.contractVersion='3.0.0-readers.1'
    $physical=@{anyOf=@(@{type=@('string','boolean','null')},@{type='array';items=@{type=@('string','null')}})}
    foreach ($property in $catalog.properties) {
        if ($property.valuePointer -ne '/key') {$property.valueSchema=$physical}
        $property | Add-Member normalizerRef 'lossless-native/v1'
        $property | Add-Member representationRefPolicy 'ROW_OVERRIDE_THEN_DATASET_DEFAULT_REQUIRED'
        $property | Add-Member nullPolicy @{providerNull=$(if ($property.valuePointer -eq '/key') {'BLOCK_ENTITY_IDENTITY'} else {'PRESERVE_NULL'});interpretation='UNINTERPRETED'}
    }
    $layout=$seed.Package.Documents['legacy-layouts.json']
    foreach ($pair in @(@('PolicyStoreSourceType','policyStoreSourceType'),@('PolicyStoreSource','policyStoreSource'),@('Profile','profiles'))) {
        $layout.WindowsFirewall.groups[1].fields | Add-Member $pair[0] @{kind='PROPERTY';propertyId=('windows.firewall.rule.'+$pair[1]);dataset='rules'}
    }
    $layout.WindowsFirewall.groups+=@(
        @{sourceId='fwPorts';dataset='rules';target='portFilters';shape='ARRAY';fields=@{InstanceID=@{kind='BINDING_KEY'};LocalPort=@{kind='PROPERTY';propertyId='windows.firewall.rule.localPorts';dataset='rules'}}},
        @{sourceId='fwApplication';dataset='rules';target='applicationFilters';shape='ARRAY';fields=@{InstanceID=@{kind='BINDING_KEY'};Package=@{kind='PROPERTY';propertyId='windows.firewall.rule.package';dataset='rules'}}}
    )
    $sources=$seed.Package.Sources
    $sources.fwPorts.nativeProperties+=@('InstanceID')
    $sources.fwRules.nativeProperties+=@('Profile')
    $sources | Add-Member fwApplication @{id='fwApplication';command='Get-Synthetic';definitionVersion='1.1.0';allowedScopeKinds=@('MACHINE');allowedParameters=@('PolicyStore');nativeProperties=@('InstanceID','Package');association=@{inputSource='fwRules'}}
    $schema=$seed.Package.Documents['schemas/WindowsFirewall.schema.json']
    $schema.allOf[1].properties.contractRef.properties.version.const='3.0.0-readers.1'
    foreach ($property in $catalog.properties) {
        $name=$property.datasetPointer.Split('/')[2]
        $cursor=(Get-WinSecContractField $schema.allOf[1].properties.data.properties $name).allOf[1].properties.items.items.properties
        $parts=$property.valuePointer.TrimStart('/').Split('/')
        for ($i=0;$i -lt $parts.Count-1;$i++) {
            if ($null -eq (Get-WinSecContractField $cursor $parts[$i])) {$cursor | Add-Member $parts[$i] @{type='object';properties=[pscustomobject]@{}}}
            $cursor=(Get-WinSecContractField $cursor $parts[$i]).properties
        }
        $cursor | Add-Member -NotePropertyName $parts[-1] -NotePropertyValue $property.valueSchema -Force
    }
    Write-V3Json 'catalogs/WindowsFirewall.json' $catalog
    Write-V3Json 'legacy-layouts.json' $layout
    Write-V3Json 'sources.json' @{sources=$sources}
    Write-V3Json 'metadata.json' @{representationModel='NATIVE_VALUE_ONCE_SHARED_REPRESENTATIONS_V1';fixture=$true;canonicalWriterEnabled=$false;normalizers=@{'lossless-native/v1'=@{}}}
    Write-V3Json 'schemas/property-catalog.schema.json' @{type='object';required=@('schemaVersion');properties=@{schemaVersion=@{const='2.0.0'}}}
    $common=$seed.Package.Documents['schemas/common.schema.json'];$common.'$defs'.envelope.properties.schemaVersion.const='3'
    Write-V3Json 'schemas/common.schema.json' $common
    Write-V3Json 'schemas/WindowsFirewall.schema.json' $schema
    $doc=$seed.Document;$manifest=$seed.Manifest;$doc.schemaVersion='3';$doc.contractRef.version='3.0.0-readers.1'
    $doc.identityAlgorithm='WINSEC_FIREWALL_ENTITY_V2';$doc.nativeRepresentations=@{}
    $doc.status='PARTIAL';$doc.warnings=@(@{code='SYNTHETIC';message='Synthetic enum and null.'})
    $doc.sourceRuns.fwApplication=@{definitionId='fwApplication';definitionVersion='1.1.0';moduleVersion=$null;providerVersion=$null;runId=$doc.runId;scopeRef='machine';startedAtUtc=$doc.collectedAtUtc;finishedAtUtc=$doc.collectedAtUtc;status='SUCCEEDED';parameters=@{};error=$null;inputSourceRef='fwRules'}
    foreach ($q in $doc.sourceRuns.Values) {$q.representationEvidence=@{}}
    $row=$doc.data.rules.items[0];$row.values.profiles='9';$row.values.application=@{package=$null}
    $row.bindings.fwApplication=@{recordKey='SYNTHETIC_APP_FILTER';runId=$doc.runId;inputEntityId='PENDING';method='AssociatedNetFirewallRule'}
    $doc.data.rules.fieldSources['windows.firewall.rule.package']='fwApplication'
    foreach ($dataset in $doc.data.Values) {$dataset.representationDefaults=@{};foreach ($r in $dataset.items) {$r.fieldRepresentations=@{}}}
    $hashes=@{}
    foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -File | Where-Object {-not $_.FullName.StartsWith((Join-Path $Root 'seed')+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)}) {
        $hashes[$f.FullName.Substring($Root.Length+1).Replace('\','/')]=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()
    }
    Write-V3Json 'release.json' @{id='winsec.synthetic.v3';version='1.0.0-readers.1';state='READERS_ONLY';evidenceVersion='3';files=$hashes}
    $ref=@{id='winsec.synthetic.v3';version='1.0.0-readers.1';sha256=(Get-FileHash -LiteralPath (Join-Path $Root 'release.json')).Hash.ToLowerInvariant()}
    $doc.catalogRef=$ref;$manifest.catalogRef=$ref
    $package=Get-WinSecTechnicalPackage -Root $Root -CatalogRef $ref;$index=New-WinSecEvidenceV3Index $package WindowsFirewall
    foreach ($name in @('profiles','rules')) {
        $dataset=$doc.data[$name];$r=$dataset.items[0]
        foreach ($field in $index.DatasetFields[$name]) {
            $slot=Get-WinSecV3Field $doc $dataset $r $field
            $native=ConvertTo-WinSecNativeValue -Value $slot.found.Value -Present
            if ($field.name -ceq 'Profile') {$native=ConvertTo-WinSecNativeValue -Value ([Enum]::ToObject([WinSecProposalSynthetic.Profile],[uint16]9)) -Present}
            $doc.nativeRepresentations[$native.representationRef]=$native.representation
            $dataset.representationDefaults[$field.ref]=$native.representationRef
            $q=$doc.sourceRuns[$slot.source]
            if (-not $q.representationEvidence.ContainsKey($native.representationRef)) {$q.representationEvidence[$native.representationRef]=@{method='SYNTHETIC_DECLARATION';nativeProperties=@()}}
            $q.representationEvidence[$native.representationRef].nativeProperties+=@($field.name)
            if ($native.quality -cne 'COMPLETE') {$r.fieldStates[$field.ref]=@{availability=$native.availability;quality=$native.quality;reason=$native.reason};$dataset.state.quality='PARTIAL'}
        }
    }
    foreach ($name in @('profiles','rules')) {
        $dataset=$doc.data[$name];$r=$dataset.items[0];$r.entityId=Get-WinSecV3EntityId $doc $name $dataset $r $index
        foreach ($binding in $r.bindings.Values) {$binding.inputEntityId=$r.entityId}
    }
    return @{Document=$doc;Manifest=$manifest;Package=$package;Index=$index}
}
