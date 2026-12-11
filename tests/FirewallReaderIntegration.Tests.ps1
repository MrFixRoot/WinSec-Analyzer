[CmdletBinding()]
param([string]$Report,[string]$PackageRoot,[string]$ExamplesRoot)
# TEST FIXTURE MUTATIONS ONLY. No collector, acquisition adapter, envelope builder
# for user inputs, writer or Windows source is implemented by this suite.
$ErrorActionPreference='Stop';$root=Split-Path -Parent $PSScriptRoot
foreach ($name in @('EvidenceContract','EvidenceSemantics','NativeRepresentation','EvidenceV3','EvidenceReader','Common')) {. (Join-Path $root ('src/core/'+$name+'.ps1'))}
. (Join-Path $root 'tools/FirewallRecordAdapter.Helpers.ps1')
foreach ($name in @('New-TechnicalFixture','New-RepresentationProposalCases','New-TechnicalV3Fixture')) {. (Join-Path $PSScriptRoot ('fixtures/'+$name+'.ps1'))}
$checks=New-Object 'Collections.Generic.List[string]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 80 -Compress}
function Clone {param($Value) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};ConvertFrom-Json -InputObject (Json $Value) @options}
function Fails {param([scriptblock]$Action,[string]$Code)
    $message=$null;try {$null=& $Action} catch {$message=$_.Exception.Message};Check ($message -ceq $Code) ($Code+' actual='+$message)
}
function Fixture-Property {param($Object,[string]$Name,$Value) $Object | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force}
function Synthetic-Field {
    param($Document,$Field,$Adapter)
    if ($Document.runId -cne ('0'*31+'1')) {throw 'ONLY_FIXED_SYNTHETIC_FIXTURE_ACCEPTED'}
    $dataset=Get-WinSecContractField $Document.data $Field.dataset;$row=$dataset.items[0]
    if ($Field.kind -ceq 'BINDING_KEY') {
        $qid=(Get-WinSecV3Field $Document $dataset $row $Field).source
        $parent=Get-WinSecContractField $row.bindings $qid;$name='recordKey'
    } else {
        $parts=$Field.pointer.Substring(1).Split('/');$parent=$row
        for ($i=0;$i -lt $parts.Count-1;$i++) {$parent=Get-WinSecContractField $parent $parts[$i]}
        $name=$parts[-1]
    }
    if ($null -eq $parent) {throw 'SYNTHETIC_FIXTURE_SLOT_MISSING'}
    $state=Get-WinSecContractField $Adapter.fields $Field.name
    Fixture-Property $row.fieldStates $Field.ref @{availability=$state.availability;quality=$state.quality;reason=$state.reason}
    $row.fieldRepresentations.PSObject.Properties.Remove($Field.ref)
    $dataset.representationDefaults.PSObject.Properties.Remove($Field.ref)
    if ($state.availability -ceq 'COLLECTED') {
        Fixture-Property $parent $name $state.value
        Fixture-Property $Document.nativeRepresentations $state.representationRef (Get-WinSecContractField $Adapter.representations $state.representationRef)
        Fixture-Property $dataset.representationDefaults $Field.ref $state.representationRef
    } else {$parent.PSObject.Properties.Remove($name)}
}
function Refresh-SyntheticMetadata {
    param($Document)
    $used=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($qid in @(Get-WinSecContractNames $Document.sourceRuns)) {(Get-WinSecContractField $Document.sourceRuns $qid).representationEvidence=[pscustomobject]@{}}
    foreach ($name in @('profiles','rules')) {
        $dataset=Get-WinSecContractField $Document.data $name
        foreach ($row in $dataset.items) {
            foreach ($field in $index.DatasetFields[$name]) {
                $slot=Get-WinSecV3Field $Document $dataset $row $field
                if (-not $slot.found.Found) {continue}
                [void]$used.Add($slot.representation)
                $evidence=(Get-WinSecContractField $Document.sourceRuns $slot.source).representationEvidence
                $proof=Get-WinSecContractField $evidence $slot.representation
                if ($null -eq $proof) {$proof=[pscustomobject]@{method='SYNTHETIC_DECLARATION';nativeProperties=@()};Fixture-Property $evidence $slot.representation $proof}
                if (@($proof.nativeProperties) -cnotcontains $field.name) {$proof.nativeProperties+=@($field.name)}
            }
        }
    }
    foreach ($ref in @(Get-WinSecContractNames $Document.nativeRepresentations)) {if (-not $used.Contains($ref)) {$Document.nativeRepresentations.PSObject.Properties.Remove($ref)}}
    foreach ($name in @('profiles','rules')) {
        $dataset=Get-WinSecContractField $Document.data $name
        foreach ($row in $dataset.items) {
            $row.entityId=Get-WinSecV3EntityId $Document $name $dataset $row $index
            foreach ($qid in @(Get-WinSecContractNames $row.bindings)) {(Get-WinSecContractField $row.bindings $qid).inputEntityId=$row.entityId}
        }
    }
}
function Read-Fixture {param($Document,[string]$View='Legacy')
    [IO.File]::WriteAllText($capture,(Json $Document),[Text.UTF8Encoding]::new($false))
    $sha=(Get-FileHash -LiteralPath $capture).Hash
    $result=Read-WinSecEvidenceDocument $capture $manifest $packagePath $sha $View
    Check ((Get-FileHash -LiteralPath $capture).Hash -ceq $sha) ('READER_PRESERVES_FILE_'+$View)
    return $result
}
function Assert-Valid {param($Document,[string]$Name)
    $result=Test-WinSecEvidenceContract $Document $manifest $package $index
    Check $result.valid ($Name+' '+(Json $result))
}
function Reject-Fixture {param($Document,[string]$Code)
    $result=Test-WinSecEvidenceContract $Document $manifest $package $index
    $errors=@($result.structural.errors)+@($result.semantic.errors)
    Check (-not $result.valid -and @($errors | Where-Object {$_.code -ceq $Code}).Count -gt 0) ($Code+' '+(Json $errors))
    Fails {Read-Fixture $Document Canonical} 'CANONICAL_EVIDENCE_INVALID'
}
function Single-Adapter {param($Value,[switch]$Absent,[switch]$QueryFailed,[switch]$GetterFailed)
    $record=[pscustomobject]@{};if (-not $Absent) {$record | Add-Member Package $Value}
    if ($GetterFailed) {$record=[pscustomobject]@{};$record | Add-Member -MemberType ScriptProperty -Name Package -Value {throw 'SYNTHETIC_GETTER_FAILURE'}}
    ConvertTo-WinSecFirewallAdapterRecord -Record $record -Source fwApplication -Fields @('Package') -Context $appContext -QueryFailed:$QueryFailed
}
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-reader-integration-'+[guid]::NewGuid().ToString('N'))
try {
    $fixture=New-TechnicalV3Fixture (Join-Path $temporary 'fixture')
    $packagePath=Join-Path $temporary 'fixture';$package=$fixture.Package;$manifest=Clone $fixture.Manifest;$baseDoc=Clone $fixture.Document
    $packageScope='PUBLIC_SYNTHETIC_SUBSET'
    if ([bool]$PackageRoot -ne [bool]$ExamplesRoot) {throw 'PACKAGE_AND_SYNTHETIC_EXAMPLES_REQUIRED_TOGETHER'}
    if ($PackageRoot) {
        $packagePath=(Resolve-Path -LiteralPath $PackageRoot).ProviderPath
        $package=Get-WinSecTechnicalPackage $packagePath
        $manifest=Read-WinSecContractJson (Join-Path $ExamplesRoot 'manifest.json')
        $baseDoc=Read-WinSecContractJson (Join-Path $ExamplesRoot 'WindowsFirewall.json')
        $packageScope='EXACT_PRIVATE_PACKAGE_ALL_39_DESTINATIONS'
    }
    if ($manifest.runId -cne ('0'*31+'1') -or @('SYNTHETIC','SYNTHETIC_DESIGN_HOST') -cnotcontains $manifest.host -or $baseDoc.runId -cne $manifest.runId) {throw 'ONLY_FIXED_SYNTHETIC_FIXTURE_ACCEPTED'}
    foreach ($qid in @(Get-WinSecContractNames $baseDoc.sourceRuns)) {
        foreach ($ref in @(Get-WinSecContractNames (Get-WinSecContractField $baseDoc.sourceRuns $qid).representationEvidence)) {
            if ((Get-WinSecContractField (Get-WinSecContractField $baseDoc.sourceRuns $qid).representationEvidence $ref).method -cne 'SYNTHETIC_DECLARATION') {throw 'NATIVE_CAPTURES_ARE_NOT_TEST_FIXTURES'}
        }
    }
    $index=New-WinSecEvidenceV3Index $package WindowsFirewall;$capture=Join-Path $temporary 'SYNTHETIC-ONLY.json'
    $savedOS=Json $manifest.os;$baseHash=Json $baseDoc
    $null=New-RepresentationProposalCases
    # Independently authored values; never reconstructed from canonical/legacy fixtures.
    $records=@{
        fwProfiles=[pscustomobject]@{Name='Public';Enabled='False';DefaultInboundAction='Block';DefaultOutboundAction='Allow';AllowInboundRules='True';AllowLocalFirewallRules='True';AllowLocalIPsecRules='False';NotifyOnListen='True';LogAllowed='False';LogBlocked='True';LogMaxSizeKilobytes=[uint64]::MaxValue;LogFileName='SYNTHETIC.log'}
        fwRules=[pscustomobject]@{Name='SYNTHETIC-RULE';DisplayName='SYNTHETIC DISPLAY';Enabled='True';Direction='Inbound';Action=[WinSecProposalSynthetic.Action]::Allow;Profile=[Enum]::ToObject([WinSecProposalSynthetic.Profile],[uint16]9);PolicyStoreSourceType='Local';PolicyStoreSource='PersistentStore';EdgeTraversalPolicy='Block';PrimaryStatus='OK';EnforcementStatus=@('Full');RuleGroup='SYNTHETIC_GROUP';Service=''}
        fwPorts=[pscustomobject]@{InstanceID='SYNTHETIC_PORT';Protocol='TCP';LocalPort=@('49150','49151');RemotePort='Any';IcmpType=@();DynamicTarget='Any'}
        fwAddresses=[pscustomobject]@{InstanceID='SYNTHETIC_ADDRESS';LocalAddress=@('192.0.2.1');RemoteAddress=@('Any')}
        fwApplication=[pscustomobject]@{InstanceID='SYNTHETIC_APP';Program='SYNTHETIC.exe';Package=$null}
        fwService=[pscustomobject]@{InstanceID='SYNTHETIC_SERVICE_FILTER';Service='SYNTHETIC_SERVICE'}
    }
    $doc=Clone $baseDoc;$doc.status='PARTIAL';$doc.warnings=@([pscustomobject]@{code='SYNTHETIC_TEST';message='Independent synthetic integration values.'})
    $total=0;$adapters=@{}
    foreach ($group in $package.Documents['legacy-layouts.json'].WindowsFirewall.groups) {
        $fields=@(Get-WinSecContractNames $group.fields)
        $qid=@(Get-WinSecContractNames $doc.sourceRuns | Where-Object {(Get-WinSecContractField $doc.sourceRuns $_).definitionId -ceq $group.sourceId})
        if ($qid.Count -ne 1) {throw 'SYNTHETIC_FIXTURE_SOURCE_NOT_UNIQUE'}
        $context=@{runId=$doc.runId;sourceRef=$qid[0];scopeRef='machine';scopeKind='MACHINE';policyStore='ActiveStore';recordRef=('SYNTHETIC_'+$group.sourceId)}
        $adapter=Clone (ConvertTo-WinSecFirewallAdapterRecord -Record $records[$group.sourceId] -Source $group.sourceId -Context $context -Fields $fields)
        Assert-WinSecFirewallAdapterRecord $adapter;$adapters[$group.sourceId]=$adapter
        foreach ($field in $index.DatasetFields[$group.dataset]) {
            if ($field.source -cne $group.sourceId) {continue}
            Synthetic-Field $doc $field $adapter;$total++
        }
    }
    Refresh-SyntheticMetadata $doc;Assert-Valid $doc 'ALL_ADAPTER_FIELDS_VALID_THROUGH_EXISTING_CONTRACT'
    $canonical=Read-Fixture $doc Canonical;$legacy=Read-Fixture $doc
    foreach ($group in $package.Documents['legacy-layouts.json'].WindowsFirewall.groups) {
        $expected=Select-WinSecProperties $records[$group.sourceId] @(Get-WinSecContractNames $group.fields)
        $actual=(Get-WinSecContractField $legacy.data $group.target)[0]
        foreach ($name in @(Get-WinSecContractNames $group.fields)) {
            Check ([string]::Equals((Json (Get-WinSecContractField $actual $name)),(Json $expected[$name]),[StringComparison]::Ordinal)) ('NATIVE_ADAPTER_JSON_READER_LEGACY_'+$group.sourceId+'_'+$name)
        }
    }
    Check ($total -eq $index.Fields.Count) 'EVERY_LAYOUT_DESTINATION_EXERCISED'
    if ($PackageRoot) {Check ($total -eq 39) 'ALL_39_PRIVATE_PACKAGE_DESTINATIONS'}
    Check ((Json $baseDoc) -ceq $baseHash -and (Json $manifest.os) -ceq $savedOS) 'SYNTHETIC_INPUT_AND_SAVED_OS_UNCHANGED'
    Check ($canonical.identityAlgorithm -ceq 'WINSEC_FIREWALL_ENTITY_V2' -and @(Get-WinSecContractNames $canonical.nativeRepresentations).Count -gt 0) 'EXISTING_CANONICAL_READER_WITH_SHARED_DESCRIPTORS'
    $baseline=Clone $doc;$appField=$index.Fields['windows.firewall.rule.package'];$appContext=$adapters.fwApplication.context
    # Two independently declared synthetic rows share dataset metadata, while
    # the second row overrides its physical Profile representation explicitly.
    $d=Clone $baseline;$second=Clone $d.data.rules.items[0];$second.key+='-SECOND'
    $literalProfile=ConvertTo-WinSecNativeValue -Value 'Private' -Present
    Fixture-Property $second.fieldRepresentations 'windows.firewall.rule.profiles' $literalProfile.representationRef
    Fixture-Property $second.fieldStates 'windows.firewall.rule.profiles' @{availability='COLLECTED';quality='COMPLETE';reason='VALUE_REPORTED'}
    $second.values.profiles=$literalProfile.value
    Fixture-Property $d.nativeRepresentations $literalProfile.representationRef $literalProfile.representation
    foreach ($qid in @(Get-WinSecContractNames $second.bindings)) {(Get-WinSecContractField $second.bindings $qid).recordKey+='-SECOND'}
    $d.data.rules.items+=@($second);$d.data.rules.completeness.returned=2;$d.data.rules.completeness.knownTotal=2
    Refresh-SyntheticMetadata $d;Assert-Valid $d 'DATASET_DEFAULT_AND_ROW_OVERRIDE_BOTH_VALID'
    $view=Read-Fixture $d
    Check ($view.data.rules.Count -eq 2 -and $view.data.rules[0].Profile -ceq '9' -and $view.data.rules[1].Profile -ceq 'Private') 'ROW_OVERRIDE_DOES_NOT_CHANGE_FIRST_ROW_OR_SHARED_DEFAULT'
    Check ($d.data.rules.items[0].entityId -cne $d.data.rules.items[1].entityId) 'DISTINCT_RULE_IDENTITIES_WITH_SHARED_SOURCE_METADATA'
    $d.data.rules.items[1].bindings.fwApplication.recordKey=$d.data.rules.items[0].bindings.fwApplication.recordKey
    Reject-Fixture $d 'ASSOCIATION_PROVENANCE_MISSING_OR_DUPLICATE'
    foreach ($value in @($null,$false,0,'',@(),@('A'),@('A','B'),@($null,'A'),[uint64]::MaxValue,[int64]::MinValue)) {
        $d=Clone $baseline;$adapter=Clone (Single-Adapter -Value $value)
        Synthetic-Field $d $appField $adapter;Refresh-SyntheticMetadata $d
        Assert-Valid $d ('PACKAGE_VARIANT_'+(Json $value))
        $view=Read-Fixture $d
        Check ([string]::Equals((Json $view.data.applicationFilters[0].Package),(Json $value),[StringComparison]::Ordinal)) ('PACKAGE_VARIANT_ROUNDTRIP_'+(Json $value))
    }
    $d=Clone $baseline;Synthetic-Field $d $appField (Clone (Single-Adapter -Absent));Refresh-SyntheticMetadata $d
    Assert-Valid $d 'ABSENCE_HAS_NO_VALUE_OR_DESCRIPTOR'
    Check (@(Get-WinSecContractNames (Read-Fixture $d).data.applicationFilters[0]) -cnotcontains 'Package') 'ABSENCE_SURVIVES_FULL_READER'
    $d=Clone $baseline;Synthetic-Field $d $appField (Clone (Single-Adapter -GetterFailed));Refresh-SyntheticMetadata $d
    Assert-Valid $d 'GETTER_FAILURE_METADATA_IS_NOT_PROVIDER_NULL'
    Check (@(Get-WinSecContractNames (Read-Fixture $d).data.applicationFilters[0]) -cnotcontains 'Package') 'LEGACY_READER_OMITS_FAILED_FIELD_CURRENT_POLICY'
    # The record adapter rejects this entire view, whereas the current canonical reader
    # omits an unavailable field. This difference is an explicit DESIGN BLOCKER.
    Fails {ConvertFrom-WinSecFirewallAdapterRecord (Single-Adapter -GetterFailed)} 'FIREWALL_ADAPTER_LEGACY_RECORD_BLOCKED'
    $d=Clone $baseline;$aliasRecord=[pscustomobject]@{Profile=[WinSecProposalSynthetic.Alias]2}
    $field=$index.Fields['windows.firewall.rule.profiles']
    $alias=ConvertTo-WinSecFirewallAdapterRecord $aliasRecord fwRules $adapters.fwRules.context @('Profile')
    Synthetic-Field $d $field (Clone $alias);Refresh-SyntheticMetadata $d
    Assert-Valid $d 'ALIAS_CODE_PRESERVED_CANONICALLY'
    Check ((Read-Fixture $d Canonical).data.rules.items[0].values.profiles -ceq '2') 'ALIAS_CODE_READER_CANONICAL'
    Fails {Read-Fixture $d} 'REPRESENTATION_ENUM_ALIASES_UNVERIFIED'
    $d=Clone $baseline;$bool=ConvertTo-WinSecFirewallAdapterRecord ([pscustomobject]@{Enabled=$false}) fwProfiles $adapters.fwProfiles.context @('Enabled')
    Synthetic-Field $d $index.Fields['windows.firewall.profile.enabled'] (Clone $bool);Refresh-SyntheticMetadata $d
    Reject-Fixture $d 'UNKNOWN_ENUM_WITHOUT_QUALITY'
    # Proposed property-level interpretation state, already expressible in v3:
    # retain the exact Boolean without pretending it is a known string token.
    $d.data.profiles.items[0].fieldStates.'windows.firewall.profile.enabled'.quality='UNINTERPRETED'
    $d.data.profiles.items[0].fieldStates.'windows.firewall.profile.enabled'.reason='NATIVE_VALUE_DOMAIN_UNVERIFIED'
    Assert-Valid $d 'PROPERTY_INTERPRETATION_SEPARATE_FROM_PHYSICAL_CODEC'
    Check ((Read-Fixture $d).data.profiles[0].Enabled -is [bool] -and -not (Read-Fixture $d).data.profiles[0].Enabled) 'UNINTERPRETED_BOOLEAN_PROJECTS_WITHOUT_STRING_COERCION'
    foreach ($change in @('missing-evidence','binding-run','binding-entity','borrow-source','descriptor-drift','failed-source-with-values','complete-with-partial')) {
        $d=Clone $baseline
        switch ($change) {
            missing-evidence {(Get-WinSecContractField $d.sourceRuns 'fwApplication').representationEvidence=[pscustomobject]@{};$code='REPRESENTATION_SOURCE_EVIDENCE_MISMATCH'}
            binding-run {$d.data.rules.items[0].bindings.fwApplication.runId=('2'*32);$code='ASSOCIATION_PROVENANCE_MISSING_OR_DUPLICATE'}
            binding-entity {$d.data.rules.items[0].bindings.fwApplication.inputEntityId=('a'*64);$code='ASSOCIATION_PROVENANCE_MISSING_OR_DUPLICATE'}
            borrow-source {Fixture-Property $d.data.rules.items[0].fieldStates $appField.ref @{availability='COLLECTED';quality='UNINTERPRETED';reason='PROVIDER_RETURNED_NULL';sourceRef='fwPorts'};$code='PROPERTY_SOURCE_MISMATCH'}
            descriptor-drift {(Get-WinSecContractField $d.nativeRepresentations (Get-WinSecContractField $d.data.rules.representationDefaults $appField.ref)).nativeType='System.Boolean';$code='REPRESENTATION_DESCRIPTOR_INVALID'}
            failed-source-with-values {$d.sourceRuns.fwApplication.status='FAILED';$d.sourceRuns.fwApplication.error=@{code='SYNTHETIC_FAILURE';message='Synthetic failure.';nativeCode=$null};$code='VALUE_WITH_UNAVAILABLE_STATE_OR_SOURCE'}
            complete-with-partial {$d.status='COMPLETED';$code='COMPLETE_WITH_PARTIAL_EVIDENCE'}
        }
        Reject-Fixture $d $code
    }
    $result=@{date='2026-11-24';kind='SYNTHETIC_FIREWALL_ADAPTER_READER_INTEGRATION';runtime=$PSVersionTable.PSVersion.ToString();
        edition=$PSVersionTable.PSEdition;bits=[IntPtr]::Size*8;packageScope=$packageScope;packageDigest=$package.Digest;
        destinations=$total;checks=$checks.Count;passed=$true;nativeQueries=$false;writerEnabled=$false;windowsValidated=0;
        designDecisionsRequiringReview=@('STRICT_ADAPTER_VIEW_VS_PARTIAL_CANONICAL_LEGACY_VIEW','PROPERTY_QUALITY_OVERRIDE_FOR_UNVERIFIED_NATIVE_DOMAIN');
        nativeBlockers=@('NATIVE_BINDING_AND_CAPTURE_ATTESTATION_PENDING','PRIVACY_AND_PERFORMANCE_NOT_MEASURED');cases=$checks.ToArray()}
    if ($Report) {[IO.File]::WriteAllText($Report,(Json $result),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$checks.Count+' adapter/full-reader integration checks; '+$total+' synthetic destinations; '+$result.runtime)
} finally {
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-reader-integration-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
