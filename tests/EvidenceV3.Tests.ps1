[CmdletBinding()]
param([string]$PackageRoot,[string]$ExamplesRoot,[string]$Report)
$ErrorActionPreference='Stop';$root=Split-Path -Parent $PSScriptRoot
foreach ($name in @('EvidenceContract','EvidenceSemantics','NativeRepresentation','EvidenceV3','EvidenceReader')) {. (Join-Path $root ('src/core/'+$name+'.ps1'))}
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-RepresentationProposalCases.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalV3Fixture.ps1')
$cases=New-Object 'Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$cases.Add(@{name=$Name;passed=$true})}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 90 -Compress}
function Clone {param($Value) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};ConvertFrom-Json -InputObject (Json $Value) @options}
function Fails {param([scriptblock]$Action,[string]$Code) $failure=$null;try {$null=& $Action} catch {$failure=$_};Check ($null -ne $failure -and $failure.Exception.Message -ceq $Code) ($Code+$(if ($null -ne $failure -and $failure.Exception.Message -cne $Code) {' got='+$failure.Exception.Message} else {''}))}
function Reject {param($Doc,[string]$Name,$Manifest=$f.Manifest)
    $result=Test-WinSecEvidenceContract $Doc $Manifest $f.Package
    Check (-not $result.valid) $Name
}
function Refresh-Types {param($Doc)
    $used=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($q in $Doc.sourceRuns.PSObject.Properties) {$q.Value.representationEvidence=[pscustomobject]@{}}
    foreach ($datasetName in @('profiles','rules')) {
        $dataset=Get-WinSecContractField $Doc.data $datasetName
        foreach ($row in @($dataset.items)) {
            foreach ($field in $f.Index.DatasetFields[$datasetName]) {
                $slot=Get-WinSecV3Field $Doc $dataset $row $field
                if (-not $slot.found.Found) {continue}
                [void]$used.Add($slot.representation)
                $q=Get-WinSecContractField $Doc.sourceRuns $slot.source
                $proof=Get-WinSecContractField $q.representationEvidence $slot.representation
                if ($null -eq $proof) {$proof=[pscustomobject]@{method='SYNTHETIC_DECLARATION';nativeProperties=@()};$q.representationEvidence | Add-Member -NotePropertyName $slot.representation -NotePropertyValue $proof}
                $proof.nativeProperties+=@($field.name)
            }
        }
    }
    foreach ($ref in @(Get-WinSecContractNames $Doc.nativeRepresentations)) {if (-not $used.Contains($ref)) {$Doc.nativeRepresentations.PSObject.Properties.Remove($ref)}}
}
function Write-Doc {param($Doc) [IO.File]::WriteAllText($file,(Json $Doc));return (Get-FileHash -LiteralPath $file).Hash}
function Read-Doc {param($Doc,[string]$View='Legacy') $sha=Write-Doc $Doc;Read-WinSecEvidenceDocument $file $f.Manifest $temporary $sha $View}
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-v3-test-'+[guid]::NewGuid().ToString('N'))
try {
    $f=New-TechnicalV3Fixture $temporary;$file=Join-Path $temporary 'capture.json'
    $original=Clone $f.Document
    $validation=Test-WinSecEvidenceContract $original $f.Manifest $f.Package
    Check $validation.valid ('V3_VALID_STRUCTURE_AND_SEMANTICS '+(Json $validation))
    $legacy=Read-Doc $original
    Check ($legacy.schemaVersion -ceq '1' -and $legacy.viewOf.schemaVersion -ceq '3' -and $legacy.data.rules[0].Profile -ceq '9') 'V3_UNINTERPRETED_ENUM_PROJECTED_WITH_UNKNOWN_BITS'
    Check (@(Get-WinSecContractNames $legacy.data.applicationFilters[0]) -ccontains 'Package' -and $null -eq $legacy.data.applicationFilters[0].Package) 'V3_PRESENT_NULL_SURVIVES_PUBLIC_READER'
    Check ((Read-Doc $original Canonical).schemaVersion -ceq '3') 'V3_CANONICAL_READ'
    $meaning=Get-WinSecV3SemanticField $original $original.data.rules $original.data.rules.items[0] 'windows.firewall.rule.profiles' $f.Index
    Check ($meaning.value -ceq '9' -and $meaning.interpretation.unknownBits -ceq '8' -and $meaning.interpretation.knownProfiles[0] -ceq 'Domain' -and $meaning.interpretation.state -ceq 'UNINTERPRETED') 'TYPED_PROFILE_VIEW_RETAINS_KNOWN_AND_UNKNOWN_FLAGS'
    $known=Clone $original;$known.data.rules.items[0].values.profiles='3';$known.data.rules.items[0].fieldStates.'windows.firewall.rule.profiles'.quality='COMPLETE'
    Check (Test-WinSecEvidenceContract $known $f.Manifest $f.Package).valid 'KNOWN_PROFILE_COMBINATION_COMPARED_AS_TOKENS_NOT_JOINED_TEXT'
    Check ((Read-Doc $known).data.rules[0].Profile -ceq 'Domain, Private') 'KNOWN_PROFILE_COMBINATION_LEGACY_EXACT'
    $sha=Write-Doc $original;$null=Read-WinSecEvidenceDocument $file $f.Manifest $temporary $sha
    Check ((Get-FileHash -LiteralPath $file).Hash -ceq $sha) 'V3_READ_NEVER_REWRITES_SOURCE'
    Fails {Read-WinSecEvidenceDocument $file $f.Manifest $temporary ('0'*64)} 'EVIDENCE_HASH_MISMATCH'
    Fails {Read-WinSecEvidenceDocument $file $f.Manifest $temporary} 'CANONICAL_EVIDENCE_HASH_REQUIRED'
    Fails {Read-WinSecEvidenceDocument -Path $file -Manifest $f.Manifest -ExpectedSha256 $sha} 'PACKAGE_MISSING'
    foreach ($value in @($false,0,'',@(),@('SYNTHETIC'),@('A','B'),[uint64]::MaxValue,[int64]::MinValue)) {
        $d=Clone $original;$codec=ConvertTo-WinSecNativeValue $value -Present
        $d.nativeRepresentations | Add-Member -NotePropertyName $codec.representationRef -NotePropertyValue $codec.representation -Force
        $d.data.rules.representationDefaults.'windows.firewall.rule.package'=$codec.representationRef
        $d.data.rules.items[0].values.application.package=$codec.value
        $d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.quality=$codec.quality
        $d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.reason=$codec.reason
        Refresh-Types $d
        Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid ('VALUE_VARIANT_VALID_'+$codec.representation.shape)
        Check ([string]::Equals((Json (Read-Doc $d).data.applicationFilters[0].Package),(Json $value),[StringComparison]::Ordinal)) ('VALUE_VARIANT_ROUNDTRIP_'+$codec.representation.shape)
    }
    $d=Clone $original;$d.data.rules.items[0].values.application.PSObject.Properties.Remove('package')
    $d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.availability='ABSENT';$d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.quality='UNKNOWN';$d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.reason='NATIVE_PROPERTY_ABSENT'
    $d.data.rules.representationDefaults.PSObject.Properties.Remove('windows.firewall.rule.package');Refresh-Types $d
    Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid 'ABSENCE_DISTINCT_FROM_NULL_VALID'
    Check (@(Get-WinSecContractNames (Read-Doc $d).data.applicationFilters[0]) -cnotcontains 'Package') 'ABSENCE_NO_FABRICATED_VALUE'
    $wrong=Clone $d;$wrong.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.reason='PROVIDER_RETURNED_NULL';Reject $wrong 'ABSENCE_CANNOT_USE_NULL_REASON'
    foreach ($property in @('runId','sourceRef','scopeRef','binding','identity','store','parameter','version','time','evidence','count','quality','null','range','unknown-ref','extra-ref','extra-value','unused-type','failed-source','remote-scope','metadata','unknown-enum-quality','literal-enum-shape','cycle','redundant-state','duplicate-filter','override-missing-type')) {
        $d=Clone $original
        switch ($property) {
            'runId' {$d.runId='OTHER'}
            'sourceRef' {$d.data.rules.items[0] | Add-Member sourceRef 'UNKNOWN'}
            'scopeRef' {$d.sourceRuns.fwRules.scopeRef='UNKNOWN'}
            'binding' {$d.data.rules.items[0].bindings.fwPorts.inputEntityId='0'*64}
            'identity' {$d.data.rules.items[0].entityId='0'*64}
            'store' {$d.sourceRuns.fwApplication.parameters | Add-Member PolicyStore PersistentStore}
            'parameter' {$d.sourceRuns.fwRules.parameters | Add-Member ComputerName 'REMOTE'}
            'version' {$d.sourceRuns.fwRules.definitionVersion='99'}
            'time' {$d.sourceRuns.fwRules.finishedAtUtc='1900-01-01T00:00:00Z'}
            'evidence' {$d.sourceRuns.fwApplication.representationEvidence=[pscustomobject]@{}}
            'count' {$d.data.rules.completeness.returned=99}
            'quality' {$d.status='COMPLETED'}
            'null' {$d.data.rules.items[0].fieldStates.'windows.firewall.rule.package'.quality='COMPLETE'}
            'range' {$d.data.rules.items[0].values.profiles='65536'}
            'unknown-ref' {$d.data.rules.representationDefaults.'windows.firewall.rule.package'='r'+('0'*64)}
            'extra-ref' {$d.data.rules.items[0].fieldRepresentations | Add-Member 'windows.fake' ('r'+('0'*64))}
            'extra-value' {$d.data.rules.items[0].values | Add-Member forbidden 'EXTRA'}
            'unused-type' {$codec=ConvertTo-WinSecNativeValue ([byte]2) -Present;$d.nativeRepresentations | Add-Member -NotePropertyName $codec.representationRef -NotePropertyValue $codec.representation}
            'failed-source' {$d.sourceRuns.fwApplication.status='FAILED'}
            'remote-scope' {$d.sourceRuns.fwApplication.scopeRef='OTHER'}
            'metadata' {$ref=$d.data.rules.representationDefaults.'windows.firewall.rule.profiles';(Get-WinSecContractField $d.nativeRepresentations $ref).members.Domain='8'}
            'unknown-enum-quality' {$d.data.rules.items[0].fieldStates.'windows.firewall.rule.profiles'.quality='COMPLETE'}
            'literal-enum-shape' {$d.data.rules.items[0].values.profiles=@('9')}
            'cycle' {$d.sourceRuns.fwRules | Add-Member inputSourceRef fwRules}
            'redundant-state' {$d.data.rules.items[0].fieldStates.'windows.firewall.rule.package' | Add-Member nativeValue $null}
            'duplicate-filter' {$d.data.rules.items+=@((Clone $d.data.rules.items[0]))}
            'override-missing-type' {$d.data.rules.items[0].fieldRepresentations | Add-Member 'windows.firewall.rule.package' ('r'+('0'*64))}
        }
        Reject $d ('REJECT_'+$property)
    }
    $d=Clone $original;$d.data.rules.items[0].values.policyStoreSource='https://user:PRIVATE_SENTINEL@example.invalid'
    Reject $d 'PRIVACY_REJECT_CREDENTIAL_URL'
    $manifest=Clone $f.Manifest;$manifest.elevated=$false;Reject $original 'REJECT_UNELEVATED_SAVED_CONTEXT' $manifest
    $manifest=Clone $f.Manifest;$manifest.os.productType=3;Reject $original 'REJECT_SERVER_CONTEXT' $manifest
    $manifest=Clone $f.Manifest;$manifest.catalogRef.version='OTHER';Reject $original 'REJECT_MANIFEST_PACKAGE_VERSION' $manifest
    # Row descriptor/source overrides take precedence without suppressing source checks.
    $d=Clone $original;$ref=$d.data.rules.representationDefaults.'windows.firewall.rule.package'
    $d.data.rules.items[0].fieldRepresentations | Add-Member 'windows.firewall.rule.package' $ref
    Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid 'VALID_ROW_REPRESENTATION_OVERRIDE'
    $d.data.rules.items[0].fieldStates.'windows.firewall.rule.package' | Add-Member sourceRef fwPorts
    Reject $d 'STATE_SOURCE_OVERRIDE_CANNOT_CROSS_NATIVE_SOURCE'
    $d=Clone $original
    foreach ($qid in @(Get-WinSecContractNames $original.sourceRuns)) {
        $query=Clone (Get-WinSecContractField $original.sourceRuns $qid)
        $parent=Get-WinSecContractField $query 'inputSourceRef'
        if ($parent) {$query.inputSourceRef='saved_'+$parent} else {$query.parameters.PolicyStore='PersistentStore'}
        $d.sourceRuns | Add-Member -NotePropertyName ('saved_'+$qid) -NotePropertyValue $query
    }
    foreach ($name in @('profiles','rules')) {
        $dataset=Get-WinSecContractField $d.data $name;$row=Clone $dataset.items[0]
        $row | Add-Member sourceRef ('saved_'+$dataset.sourceRef)
        $row | Add-Member fieldSources ([pscustomobject]@{})
        foreach ($id in @(Get-WinSecContractNames $dataset.fieldSources)) {$row.fieldSources | Add-Member -NotePropertyName $id -NotePropertyValue ('saved_'+(Get-WinSecContractField $dataset.fieldSources $id))}
        $newBindings=[pscustomobject]@{}
        foreach ($qid in @(Get-WinSecContractNames $row.bindings)) {$newBindings | Add-Member -NotePropertyName ('saved_'+$qid) -NotePropertyValue (Get-WinSecContractField $row.bindings $qid)}
        $row.bindings=$newBindings
        $row.entityId=Get-WinSecV3EntityId $d $name $dataset $row $f.Index
        foreach ($qid in @(Get-WinSecContractNames $row.bindings)) {(Get-WinSecContractField $row.bindings $qid).inputEntityId=$row.entityId}
        $dataset.items+=@($row);$dataset.completeness.returned=2;$dataset.completeness.knownTotal=2
    }
    Refresh-Types $d
    Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid 'MULTISTORE_CANONICAL_VALID_WITH_DISTINCT_IDENTITIES'
    Check ((Read-Doc $d Canonical).data.rules.items.Count -eq 2 -and (Read-Doc $d).data.rules.Count -eq 1) 'CANONICAL_KEEPS_BOTH_STORES_LEGACY_SELECTS_ACTIVE_ONLY'
    $d.data.rules.items[1].fieldSources.'windows.firewall.rule.package'='fwApplication'
    Reject $d 'ROW_SOURCE_CANNOT_BORROW_ACTIVE_DATA_FOR_PERSISTENT_STORE'
    # A duplicate numeric enum name can be preserved canonically, never guessed in legacy.
    $d=Clone $original;$codec=ConvertTo-WinSecNativeValue ([WinSecProposalSynthetic.Alias]2) -Present
    $d.nativeRepresentations | Add-Member -NotePropertyName $codec.representationRef -NotePropertyValue $codec.representation
    $d.data.rules.representationDefaults.'windows.firewall.rule.profiles'=$codec.representationRef;$d.data.rules.items[0].values.profiles=$codec.value
    Refresh-Types $d
    Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid 'ALIASES_RETAIN_NUMERIC_CANONICAL_VALUE'
    Check ((Read-Doc $d Canonical).data.rules.items[0].values.profiles -ceq '2') 'ALIASES_CANONICAL_READER'
    Fails {Read-Doc $d} 'REPRESENTATION_ENUM_ALIASES_UNVERIFIED'
    $d=Clone $original;$d.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.localPorts' @{availability='COLLECTED';quality='PARTIAL';reason='SYNTHETIC_PARTIAL_ARRAY'}
    Check (Test-WinSecEvidenceContract $d $f.Manifest $f.Package).valid 'PARTIAL_VALUE_RETAINED_CANONICALLY'
    Fails {Read-Doc $d} 'V3_LEGACY_PARTIAL_VALUE_UNVERIFIED'
    # The same immutable package is checked on each read, no global trust cache.
    $packageFile=Join-Path $temporary 'metadata.json';$bytes=[IO.File]::ReadAllBytes($packageFile);[IO.File]::WriteAllText($packageFile,'{}')
    $sha=Write-Doc $original;Fails {Read-WinSecEvidenceDocument $file $f.Manifest $temporary $sha} 'PACKAGE_FILE_HASH_MISMATCH';[IO.File]::WriteAllBytes($packageFile,$bytes)
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $sha=Write-Doc $original;$manifest=Clone $f.Manifest;$manifest.collectors=@(@{id='WindowsFirewall';path='capture.json';sha256=$sha})
    $context=[pscustomobject]@{Base=$temporary;Manifest=$manifest;TechnicalPackageRoot=$temporary}
    $view=& (Get-Module WinSecAnalyzer) {param($Context) Get-WinSecEvidenceFile $Context WindowsFirewall} $context
    Check ($view.viewOf.schemaVersion -ceq '3') 'MODULE_STORAGE_V3_DISPATCH_NO_PUBLIC_COMMAND_CHANGE'
    if ($PackageRoot -and $ExamplesRoot) {
        $p=Get-WinSecTechnicalPackage -Root $PackageRoot;$d=Read-WinSecContractJson (Join-Path $ExamplesRoot 'WindowsFirewall.json');$m=Read-WinSecContractJson (Join-Path $ExamplesRoot 'manifest.json')
        if (-not (Test-WinSecOrdinalMember @('SYNTHETIC','SYNTHETIC_DESIGN_HOST') $m.host) -or $m.runId -cne ('0'*31+'1')) {throw 'Tests accept independently synthetic examples only.'}
        foreach ($q in $d.sourceRuns.PSObject.Properties) {foreach ($proof in $q.Value.representationEvidence.PSObject.Properties) {if ($proof.Value.method -cne 'SYNTHETIC_DECLARATION') {throw 'Native reports are not test fixtures.'}}}
        $ref=@{id=$p.Release.id;version=$p.Release.version;sha256=$p.Digest};$d.catalogRef=$ref;$m.catalogRef=$ref;$d.contractRef.version=$p.Catalogs.WindowsFirewall.contractVersion
        $result=Test-WinSecEvidenceContract $d $m $p
        Check $result.valid ('FULL_39_FIELD_PACKAGE_VALID '+(Json $result))
        $view=ConvertTo-WinSecV3LegacyEvidence $d $m $p;$expected=Read-WinSecContractJson (Join-Path $ExamplesRoot 'expected-legacy.json');$total=0
        foreach ($group in $p.Documents['legacy-layouts.json'].WindowsFirewall.groups) {
            $record=(Get-WinSecContractField $view.data $group.target)[0];$total+=@(Get-WinSecContractNames $record).Count
            foreach ($name in @(Get-WinSecContractNames $group.fields)) {
                Check ([string]::Equals((Json (Get-WinSecContractField $record $name)),(Json (Get-WinSecContractField (Get-WinSecContractField $expected $group.target) $name)),[StringComparison]::Ordinal)) ('FULL_EQUIVALENCE_'+$group.sourceId+'_'+$name)
            }
        }
        Check ($total -eq 39) 'ALL_39_DESTINATIONS_PRESERVED'
    }
    if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),(ConvertTo-Json -InputObject @{runtime=$PSVersionTable.PSVersion.ToString();processBitness=([IntPtr]::Size*8);cases=@($cases.ToArray());nativeQueriesPerformed=$false;writerEnabled=$false;windowsValidated=0} -Depth 40),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$cases.Count+' evidence 3 reader/semantic checks; synthetic data only')
} finally {
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-v3-test-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
