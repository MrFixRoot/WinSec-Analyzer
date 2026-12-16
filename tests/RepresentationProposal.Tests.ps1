[CmdletBinding()]
param([string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $root 'src/core/EvidenceReader.ps1')
. (Join-Path $root 'src/core/Common.ps1')
. (Join-Path $root 'tools/FirewallFidelity.Helpers.ps1')
. (Join-Path $root 'tools/RepresentationProposal.Helpers.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-RepresentationProposalCases.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
$checks=New-Object 'Collections.Generic.List[object]';$matrix=New-Object 'Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add(@{name=$Name;passed=$true})}
function Fails {param([scriptblock]$Action,[string]$Code) $failure=$null;try {$null=& $Action} catch {$failure=$_};Check ($null -ne $failure -and $failure.Exception.Message -ceq $Code) $Code}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 70 -Compress}
function Hash {param([string]$Text) $h=[Security.Cryptography.SHA256]::Create();try {[BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','').ToLowerInvariant()} finally {$h.Dispose()}}
function Context {param([string]$Source) @{runId='SYNTHETIC_RUN';sourceRef=('SYNTHETIC_QUERY_'+$Source);definitionId=$Source;policyStore='ActiveStore'}}
function Clone {param($Value) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};ConvertFrom-Json -InputObject (Json $Value) @options}
function Roundtrip {param($Doc,$Context) $json=Json $Doc;Read-WinSecRepresentationProposal $json (Hash $json) $Context}
$comparisonInput=[pscustomobject]@{v=@('AB','CD');empty=@();single=@('AB');flag=$false;zero=0}
$comparison=ConvertTo-WinSecOrderedContractValue $comparisonInput
Check ($comparison.v[0] -is [string] -and $comparison.v[0] -ceq 'AB' -and $comparison.single[0] -ceq 'AB' -and $comparison.empty.Count -eq 0 -and $comparison.flag -eq $false -and $comparison.zero -eq 0) 'COMPARISON_PRESERVES_ARRAY_ELEMENTS_AND_FALSE_ZERO'
$different=ConvertTo-WinSecOrderedContractValue ([pscustomobject]@{v=@('EF','GH');empty=@();single=@('EF');flag=$false;zero=0})
Check (-not [string]::Equals((Json $comparison),(Json $different),[StringComparison]::Ordinal)) 'SAME_LENGTH_ARRAY_STRINGS_ARE_NOT_EQUAL'
foreach ($case in @(New-RepresentationProposalCases)) {
    $context=Context $case.source
    $transport=ConvertTo-WinSecFirewallLabValue $case.record $case.source $case.field
    $doc=ConvertTo-WinSecRepresentationProposal $case.record $case.source @($case.field) $context
    $read=Roundtrip $doc $context
    $view=ConvertFrom-WinSecRepresentationProposal $read $context @($case.field)
    $expected=Select-WinSecProperties $case.record @($case.field)
    Check ([string]::Equals((Json $expected),(Json $view),[StringComparison]::Ordinal)) ('EQUIVALENCE_'+$case.name+' expected='+(Json $expected)+' actual='+(Json $view))
    Check ([string]::Equals((Json $doc),(Json $read),[StringComparison]::Ordinal)) ('STABLE_JSON_'+$case.name)
    $field=Get-WinSecContractField $read.fields $case.field
    $descriptor=if ($field.availability -ceq 'COLLECTED') {Get-WinSecContractField $read.representations $field.representationRef} else {$null}
    [void]$matrix.Add(@{case=$case.name;source=$case.source;field=$case.field;nativeType=$transport.nativeType;transportShape=$transport.shape;transportValue=$(Get-WinSecContractField $transport 'value');proposedValue=$(Get-WinSecContractField $field 'value');descriptor=$descriptor;availability=$field.availability;legacy=$view;equivalent=$true;proof='SYNTHETIC_ONLY'})
    if ($case.name -ceq 'profile-9') {
        $meaning=Get-WinSecProposedProfileMeaning $read $context
        Check ($meaning.knownProfiles.Count -eq 1 -and $meaning.knownProfiles[0] -ceq 'Domain' -and $meaning.unknownBits -ceq '8' -and $meaning.state -ceq 'UNINTERPRETED') 'UNKNOWN_PROFILE_BITS_PRESERVED_WITH_KNOWN_BITS'
    }
    if ($case.name -ceq 'future-profile-declaration') {Check ($view.Profile -ceq 'Domain, Future') 'OBSERVED_FUTURE_MEMBER_TABLE_USED_NOT_CURRENT_HARDCODED_TABLE'}
    if ($case.name -ceq 'profile-65535') {Check ((Get-WinSecProposedProfileMeaning $read $context).state -ceq 'NOT_APPLICABLE') 'NOT_APPLICABLE_NOT_EXPANDED_TO_ANY'}
}

$context=Context fwRules
$record=[pscustomobject]@{Profile=[WinSecProposalSynthetic.Profile]3;Action=[WinSecProposalSynthetic.Profile]4}
$shared=ConvertTo-WinSecRepresentationProposal $record fwRules @('Action','Profile') $context
Check (@(Get-WinSecContractNames $shared.representations).Count -eq 1) 'ENUM_METADATA_SHARED_NOT_COPIED_PER_FIELD'
$ordered=ConvertTo-WinSecRepresentationProposal $record fwRules @('Profile','Action') $context
Check ((Json $ordered) -ceq (Json $shared)) 'FIELD_INPUT_ORDER_DOES_NOT_CHANGE_REPRESENTATION'
$alias=ConvertTo-WinSecRepresentationProposal ([pscustomobject]@{Action=[WinSecProposalSynthetic.Alias]2}) fwRules @('Action') $context
$alias=Roundtrip $alias $context
Fails {ConvertFrom-WinSecRepresentationProposal $alias $context @('Action')} 'PROPOSAL_ENUM_ALIASES_UNVERIFIED'
Fails {ConvertTo-WinSecRepresentationProposal ([pscustomobject]@{Action=[WinSecProposalSynthetic.Wide]::Huge}) fwRules @('Action') $context} 'PROPOSAL_ENUM_WIDTH_PENDING'
Fails {ConvertTo-WinSecRepresentationProposal ([pscustomobject]@{Action=[Enum]::ToObject([WinSecProposalSynthetic.CaseCollision],[uint16]1)}) fwRules @('Action') $context} 'PROPOSAL_ENUM_MEMBER_CASE_COLLISION'
Fails {ConvertTo-WinSecRepresentationProposal ([pscustomobject]@{Profile=@(1,2)}) fwRules @('Profile') $context} 'PROPOSAL_ARRAY_ELEMENTS_PENDING'
$getter=[pscustomobject]@{};$getter | Add-Member ScriptProperty Action {throw 'PRIVATE_SENTINEL'}
$failed=ConvertTo-WinSecRepresentationProposal $getter fwRules @('Action') $context
Check ($failed.fields.Action.availability -ceq 'QUERY_FAILED' -and @($failed.representations.Keys).Count -eq 0) 'GETTER_FAILURE_NOT_NULL_OR_ABSENCE'
Check ((Json $failed) -notmatch 'PRIVATE_SENTINEL') 'ERROR_DETAIL_NOT_SERIALIZED'
Fails {ConvertFrom-WinSecRepresentationProposal $failed $context @('Action')} 'PROPOSAL_SOURCE_UNAVAILABLE'
$failed=ConvertTo-WinSecRepresentationProposal $null fwRules @('Action') $context -QueryFailed
Check ($failed.fields.Action.reason -ceq 'SOURCE_QUERY_FAILED') 'QUERY_FAILURE_RETAINED_WITHOUT_READING_RECORD'
Fails {ConvertFrom-WinSecRepresentationProposal $shared $context @('Profile')} 'PROPOSAL_LEGACY_FIELD_UNMAPPED'
$json=Json $shared
Fails {Read-WinSecRepresentationProposal $json ('0'*64) $context} 'PROPOSAL_DOCUMENT_HASH_MISMATCH'
foreach ($name in @('runId','sourceRef','definitionId','policyStore')) {
    $wrong=Clone $context;$wrong.$name='MISMATCH'
    Fails {Assert-WinSecRepresentationProposal $shared $wrong} 'PROPOSAL_CONTEXT_MISMATCH'
}
$bad=Clone $shared;$bad.source='fwProfiles'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_SOURCE_DEFINITION_MISMATCH'
$bad=Clone $shared;$bad.fields.Action.value=$null
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_NUMERIC_ENCODING_INVALID'
$bad=Clone $shared;$bad.fields.Action.value='65536'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_INTEGER_TYPE_OR_RANGE'
$bad=Clone $shared;$bad.fields.Action.value='03'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_NUMERIC_ENCODING_INVALID'
$bad=Clone $shared;$bad.fields.Action.quality='COMPLETE'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_ENUM_QUALITY_INVALID'
$bad=Clone $shared;$ref=Get-WinSecContractField $bad.fields.Action 'representationRef';(Get-WinSecContractField $bad.representations $ref).members.Domain='8'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_DESCRIPTOR_HASH_MISMATCH'
$bad=Clone $shared;$bad.fields.Action.representationRef=('r'+('0'*64))
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_REPRESENTATION_MISSING'
$bad=Clone $shared;$bad.fields.Action | Add-Member nativeValue 'REDUNDANT_COPY'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_SCHEMA_INVALID'
$nullCase=ConvertTo-WinSecRepresentationProposal ([pscustomobject]@{Action=$null}) fwRules @('Action') $context
$bad=Clone $nullCase;$bad.fields.Action.availability='ABSENT';$bad.fields.Action.reason='NATIVE_PROPERTY_ABSENT';$bad.fields.Action.quality='UNKNOWN'
Fails {Assert-WinSecRepresentationProposal $bad $context} 'PROPOSAL_PRESENCE_INVALID'

# Every old field is reconstructed from independently authored primitive fixtures.
$groups=@{
    fwProfiles=@('Name','Enabled','DefaultInboundAction','DefaultOutboundAction','AllowInboundRules','AllowLocalFirewallRules','AllowLocalIPsecRules','NotifyOnListen','LogAllowed','LogBlocked','LogMaxSizeKilobytes','LogFileName')
    fwRules=@('Name','DisplayName','Enabled','Direction','Action','Profile','PolicyStoreSourceType','PolicyStoreSource','EdgeTraversalPolicy','PrimaryStatus','EnforcementStatus','RuleGroup','Service')
    fwPorts=@('InstanceID','Protocol','LocalPort','RemotePort','IcmpType','DynamicTarget')
    fwAddresses=@('InstanceID','LocalAddress','RemoteAddress')
    fwApplication=@('InstanceID','Program','Package');fwService=@('InstanceID','Service')
}
$total=0
foreach ($source in @($groups.Keys | Sort-Object)) {
    $names=$groups[$source];$row=[ordered]@{};foreach ($name in $names) {$row[$name]='SYNTHETIC_'+$name}
    if ($source -ceq 'fwRules') {$row.Profile=[WinSecProposalSynthetic.Profile]3;$row.Action=[WinSecProposalSynthetic.Action]::Allow}
    if ($source -ceq 'fwApplication') {$row.Package=$null}
    if ($source -ceq 'fwPorts') {$row.LocalPort=@('49150')}
    $raw=[pscustomobject]$row;$context=Context $source
    $frame=Roundtrip (ConvertTo-WinSecRepresentationProposal $raw $source $names $context) $context
    $actual=ConvertFrom-WinSecRepresentationProposal $frame $context $names
    $expected=Select-WinSecProperties $raw @($names | Sort-Object)
    Check ((Json $expected) -ceq (Json $actual)) ('ALL_LEGACY_FIELDS_'+$source)
    $total+=@(Get-WinSecContractNames $actual).Count
}
Check ($total -eq 39) 'ALL_39_LEGACY_DESTINATIONS_NO_LOSS'

$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-proposal-'+[guid]::NewGuid().ToString('N'))
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $file=Join-Path $temporary 'proposal.json';[IO.File]::WriteAllText($file,(Json $shared))
    Fails {Read-WinSecEvidenceDocument -Path $file -Manifest @{}} 'CANONICAL_EVIDENCE_HASH_REQUIRED'
    $fileHash=(Get-FileHash -LiteralPath $file).Hash
    $null=Roundtrip $shared (Context fwRules)
    Check ((Get-FileHash -LiteralPath $file).Hash -ceq $fileHash) 'READ_AND_PROJECTION_DO_NOT_REWRITE_FILES'
    $fixture=New-TechnicalFixture (Join-Path $temporary 'comparison-fixture')
    $property=@($fixture.Package.Catalogs.WindowsFirewall.properties | Where-Object {$_.id -ceq 'windows.firewall.rule.localPorts'})[0]
    $property.valueSchema.items | Add-Member enum @('AB','CD')
    $actualItems=$fixture.Package.Documents['schemas/WindowsFirewall.schema.json'].allOf[1].properties.data.properties.rules.allOf[1].properties.items.items.properties.values.properties.ports.properties.local.items
    $actualItems | Add-Member enum @('EF','GH')
    Fails {Assert-WinSecPackageTypeAgreement $fixture.Package} 'PACKAGE_SCHEMA_DRIFT'
    if ($PackageRoot) {
        $package=Get-WinSecTechnicalPackage -Root $PackageRoot
        $layout=$package.Documents['legacy-layouts.json'].WindowsFirewall
        foreach ($group in $layout.groups) {
            Check ((@((Get-WinSecContractNames $group.fields) | Sort-Object) -join '|') -ceq (@($groups[$group.sourceId] | Sort-Object) -join '|')) ('LEGACY_LAYOUT_AGREEMENT_'+$group.sourceId)
        }
    }
    if ($Report) {
        $result=@{date='2026-11-15';runtime=$PSVersionTable.PSVersion.ToString();processBitness=([IntPtr]::Size*8);cases=@($checks.ToArray());matrix=@($matrix.ToArray());nativeQueriesPerformed=$false;windowsValidated=0;proposalOnly=$true;proposalScope='FIELD_REPRESENTATION_ONLY';productionContractChanged=$false;writerImplemented=$false}
        [IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),(ConvertTo-Json -InputObject $result -Depth 70),[Text.UTF8Encoding]::new($false))
    }
    Write-Output ('PASS: '+$checks.Count+' synthetic representation proposal checks; active readers unchanged')
} finally {
    $full=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $full.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -notlike 'winsec-proposal-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $full) {Remove-Item -LiteralPath $full -Recurse -Force}
}
