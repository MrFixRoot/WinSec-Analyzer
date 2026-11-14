[CmdletBinding()]
param([string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $root 'src/core/EvidenceReader.ps1')
. (Join-Path $root 'src/core/Common.ps1')
. (Join-Path $root 'tools/FirewallFidelity.Helpers.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
# Independently authored values, never copied/redacted from a native capture.
Add-Type -TypeDefinition @'
using System;
namespace WinSecSyntheticFidelity {
 [Flags] public enum Profile : ushort {Any=0,Domain=1,Private=2,Public=4,NotApplicable=65535}
 [Flags] public enum WrongProfile : uint {Any=0,Domain=1,Private=2,Public=4,NotApplicable=65535}
 public enum FutureAction : ushort {Allow=2,Block=4}
}
'@
$cases=New-Object 'Collections.Generic.List[object]'
$matrix=New-Object 'Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$cases.Add(@{name=$Name;passed=$true})}
function Fails {param([scriptblock]$Action,[string]$Code) $failure=$null;try {& $Action} catch {$failure=$_};Check ($null -ne $failure -and $failure.Exception.Message -ceq $Code) $Code}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 50 -Compress}
function Clone {param($Value) Read-WinSecContractJsonText (Json $Value)}
function Read-WinSecContractJsonText {param([string]$Text) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};ConvertFrom-Json -InputObject $Text @options}
$rows=@(
    @{name='present-null';source='fwApplication';field='Package';record=[pscustomobject]@{Package=$null}},
    @{name='absent';source='fwRules';field='Service';record=[pscustomobject]@{}},
    @{name='false';source='fwProfiles';field='Enabled';record=[pscustomobject]@{Enabled=$false}},
    @{name='zero';source='fwProfiles';field='LogMaxSizeKilobytes';record=[pscustomobject]@{LogMaxSizeKilobytes=0}},
    @{name='empty-string';source='fwRules';field='RuleGroup';record=[pscustomobject]@{RuleGroup=''}},
    @{name='empty-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@()}},
    @{name='scalar';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort='49150'}},
    @{name='one-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@('49150')}},
    @{name='many-array';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@('49150','49151')}},
    @{name='unknown-enum';source='fwRules';field='Action';record=[pscustomobject]@{Action=[Enum]::ToObject([WinSecSyntheticFidelity.FutureAction],[uint16]99)}},
    @{name='null-array-member';source='fwPorts';field='LocalPort';record=[pscustomobject]@{LocalPort=@($null,'49150')}},
    @{name='uint64-max';source='fwProfiles';field='LogMaxSizeKilobytes';record=[pscustomobject]@{LogMaxSizeKilobytes=[uint64]::MaxValue}},
    @{name='control-unicode';source='fwRules';field='RuleGroup';record=[pscustomobject]@{RuleGroup=('SYNTHETIC'+[char]0+[char]233)}}
)
foreach ($row in $rows) {
    $dto=ConvertTo-WinSecFirewallLabValue $row.record $row.source $row.field
    $read=Read-WinSecFirewallLabValue (Json $dto)
    $view=ConvertFrom-WinSecFirewallLabValue $read
    $legacy=Select-WinSecProperties $row.record @($row.field)
    Check ((Json $legacy) -ceq (Json $view)) ('LAB_LOSSLESS_'+$row.name)
    Check ((Json $dto) -ceq (Json $read)) ('LAB_DTO_JSON_STABLE_'+$row.name)
    [void]$matrix.Add(@{case=$row.name;presence=$read.presence;shape=$read.shape;nativeType=$read.nativeType;labTransport='PASS';canonicalStandalone='NOT_ASSERTED';evidence='SYNTHETIC'})
}
foreach ($code in @(0,1,2,3,4,5,6,7,8,65535)) {
    $value=[Enum]::ToObject([WinSecSyntheticFidelity.Profile],[uint16]$code)
    $dto=Read-WinSecFirewallLabValue (Json (ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Profile=$value}) fwRules Profile))
    $meaning=Get-WinSecFirewallLabProfileMeaning $dto
    $expected=switch ($code) {0 {'Any'} 1 {'Domain'} 2 {'Private'} 3 {'Domain|Private'} 4 {'Public'} 5 {'Domain|Public'} 6 {'Private|Public'} 7 {'Domain|Private|Public'} default {''}}
    Check (($meaning.profiles -join '|') -ceq $expected) ('PROFILE_MEMBERSHIPS_'+$code)
    Check ((Json (ConvertFrom-WinSecFirewallLabValue $dto)) -ceq (Json (Select-WinSecProperties ([pscustomobject]@{Profile=$value}) @('Profile')))) ('PROFILE_LEGACY_EXACT_'+$code)
    Check (($meaning.state -ceq 'INTERPRETED') -eq ($code -le 7)) ('PROFILE_KNOWN_OR_PENDING_'+$code)
}
foreach ($text in @('Domain, Private','Domain|Private','domain','8','Domain, Future',('Domain'+[char]0))) {
    $dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Profile=$text}) fwRules Profile
    Check ((Get-WinSecFirewallLabProfileMeaning $dto).state -ceq 'PENDING') 'PROFILE_STRINGS_ARE_NOT_SPLIT_OR_COERCED'
    Check ($dto.value -ceq $text) 'PROFILE_UNKNOWN_OR_CONTROL_VALUE_RETAINED'
}
$wrong=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Profile=[WinSecSyntheticFidelity.WrongProfile]3}) fwRules Profile
Check ((Get-WinSecFirewallLabProfileMeaning $wrong).state -ceq 'PENDING') 'PROFILE_WRONG_UNDERLYING_TYPE_NOT_INTERPRETED'
$wrong=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Profile=[WinSecSyntheticFidelity.WrongProfile]0}) fwRules Profile
Check ((Get-WinSecFirewallLabProfileMeaning $wrong).state -ceq 'PENDING') 'PROFILE_WRONG_ENUM_SINGLE_TOKEN_NOT_REINTERPRETED_AS_STRING'
Fails {ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Password='PRIVATE_SENTINEL'}) fwRules Password} 'LAB_FIELD_NOT_ALLOWLISTED'
Fails {ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Service=[pscustomobject]@{secret='PRIVATE_SENTINEL'}}) fwRules Service} 'LAB_VALUE_TYPE_UNSUPPORTED'
Fails {ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{LocalPort=@(@{secret='PRIVATE_SENTINEL'})}) fwPorts LocalPort} 'LAB_VALUE_TYPE_UNSUPPORTED'
Fails {ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{LocalPort=(New-Object 'int[,]' 1,2)}) fwPorts LocalPort} 'LAB_MULTIDIMENSIONAL_ARRAY_UNSUPPORTED'
$dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Package=$null}) fwApplication Package
$dto | Add-Member injected 'PRIVATE_SENTINEL'
Fails {Read-WinSecFirewallLabValue (Json $dto)} 'LAB_DTO_SCHEMA_INVALID'
$dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Package=$null}) fwApplication Package
$dto.presence='ABSENT'
Fails {Read-WinSecFirewallLabValue (Json $dto)} 'LAB_DTO_PRESENCE_INVALID'
$dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{LocalPort=@('49150')}) fwPorts LocalPort
$dto.shape='SCALAR'
Fails {Read-WinSecFirewallLabValue (Json $dto)} 'LAB_DTO_SHAPE_INVALID'
$dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Profile=[WinSecSyntheticFidelity.Profile]3}) fwRules Profile
$dto.value='Any'
Fails {Read-WinSecFirewallLabValue (Json $dto)} 'LAB_DTO_ENUM_TEXT_MISMATCH'
Fails {ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{}) fwRules ('Service'+[char]0)} 'LAB_FIELD_NOT_ALLOWLISTED'
$record=[pscustomobject]@{}
$record | Add-Member -MemberType ScriptProperty -Name Service -Value {throw 'SYNTHETIC_GETTER_FAILED'}
Fails {ConvertTo-WinSecFirewallLabValue $record fwRules Service} 'LAB_PROPERTY_READ_FAILED'
$dto=ConvertTo-WinSecFirewallLabValue ([pscustomobject]@{Service='SYNTHETIC'}) fwRules Service
Check ((Json $dto) -notmatch 'PRIVATE_SENTINEL|CimInstanceProperties|PSComputerName') 'ALLOWLIST_EXCLUDES_PROVIDER_GRAPH'

$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-fidelity-test-'+[guid]::NewGuid().ToString('N'))
try {
    $f=New-TechnicalFixture $temporary
    # Add only a synthetic port projection to the independently generated test
    # package. No published package or historical schema is changed.
    $layout=Read-WinSecContractJson (Join-Path $temporary 'legacy-layouts.json')
    $layout.WindowsFirewall.groups+=@{sourceId='fwPorts';dataset='rules';target='portFilters';shape='ARRAY';fields=@{LocalPort=@{kind='PROPERTY';propertyId='windows.firewall.rule.localPorts';dataset='rules'}}}
    [IO.File]::WriteAllText((Join-Path $temporary 'legacy-layouts.json'),(Json $layout))
    $release=Read-WinSecContractJson (Join-Path $temporary 'release.json')
    $release.files.'legacy-layouts.json'=(Get-FileHash -LiteralPath (Join-Path $temporary 'legacy-layouts.json')).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $temporary 'release.json'),(Json $release))
    $f.Document.catalogRef.sha256=(Get-FileHash -LiteralPath (Join-Path $temporary 'release.json')).Hash.ToLowerInvariant()
    $f.Package=Get-WinSecTechnicalPackage -Root $temporary -CatalogRef $f.Document.catalogRef
    foreach ($ports in @(@(),@('49150'),@('49150','49151'))) {
        $doc=Clone $f.Document;$doc.data.rules.items[0].values.ports.local=$ports
        $path=Join-Path $temporary 'canonical.json';[IO.File]::WriteAllText($path,(Json $doc))
        $sha=(Get-FileHash -LiteralPath $path).Hash
        $canonical=Read-WinSecEvidenceDocument $path $f.Manifest $temporary $sha Canonical
        $view=Read-WinSecEvidenceDocument $path $f.Manifest $temporary $sha Legacy
        Check ((Json $ports) -ceq (Json $view.data.portFilters[0].LocalPort)) ('CANONICAL_ARRAY_ROUNDTRIP_'+$ports.Count)
        Check ((Get-FileHash -LiteralPath $path).Hash -ceq $sha) 'CANONICAL_READER_PRESERVES_FILE_BYTES'
    }
    # Reproduce the loss instead of claiming the laboratory transport repaired
    # the existing standalone canonical representation.
    $doc=Clone $f.Document;$doc.status='PARTIAL';$doc.warnings=@(@{code='SYNTHETIC';message='Synthetic null preservation test.'});$doc.data.rules.items[0].values.PSObject.Properties.Remove('action')
    $doc.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.action' @{availability='ABSENT';quality='UNKNOWN';reason='PROVIDER_RETURNED_NULL';nativeValue=$null}
    $validation=Test-WinSecEvidenceContract $doc $f.Manifest $f.Package
    if (-not $validation.valid) {throw ('NULL_DIAGNOSTIC: '+(Json $validation))}
    Check $validation.valid 'CANONICAL_NULL_POLICY_STATE_CAN_VALIDATE'
    $view=ConvertTo-WinSecLegacyEvidence $doc $f.Manifest $f.Package
    Check (@(Get-WinSecContractNames $view.data.rules[0]) -cnotcontains 'Action') 'CANONICAL_NULL_IS_DROPPED_BY_CURRENT_PROJECTION'
    $doc=Clone $f.Document;$doc.data.rules.items[0].values.ports.local=@('49150')
    $view=ConvertTo-WinSecLegacyEvidence $doc $f.Manifest $f.Package
    Check ((Json $view.data.portFilters[0].LocalPort) -cne (Json '49150')) 'CANONICAL_CANNOT_RECOVER_ORIGINAL_SCALAR_SHAPE'
    $doc=Clone $f.Document;$doc.status='PARTIAL';$doc.warnings=@(@{code='SYNTHETIC';message='Synthetic unknown enum test.'});$doc.data.rules.items[0].values.action='FutureAction'
    $doc.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.action' @{availability='COLLECTED';quality='UNINTERPRETED';reason='UNKNOWN_ENUM'}
    Check (Test-WinSecEvidenceContract $doc $f.Manifest $f.Package).valid 'CANONICAL_UNKNOWN_ENUM_CAN_VALIDATE'
    Check (@(Get-WinSecContractNames (ConvertTo-WinSecLegacyEvidence $doc $f.Manifest $f.Package).data.rules[0]) -cnotcontains 'Action') 'CANONICAL_UNKNOWN_ENUM_NOT_PROJECTED'
    if ($PackageRoot) {
        $package=Get-WinSecTechnicalPackage -Root $PackageRoot
        $manifest=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/manifest.json')
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsFirewall.complete.json')
        $row=$doc.data.rules.items[0]
        $row.values.profiles=@('Any')
        Check (Test-WinSecEvidenceContract $doc $manifest $package).valid 'DESIGN_ANY_PROFILE_SINGLE_TOKEN_VALID'
        $row.values.profiles=@('Domain','Private')
        Check (Test-WinSecEvidenceContract $doc $manifest $package).valid 'DESIGN_PROFILE_COMBINATION_VALID'
        $view=ConvertTo-WinSecLegacyEvidence $doc $manifest $package
        Check ($view.data.rules[0].Profile -ceq ([WinSecSyntheticFidelity.Profile]3).ToString()) 'DESIGN_PROFILE_JOIN_EQUALS_SYNTHETIC_FLAGS_TEXT'
        $doc.status='PARTIAL';$doc.warnings=@(@{code='SYNTHETIC';message='Synthetic unknown profile test.'});$row.values.profiles=@('FutureProfile')
        $row.fieldStates | Add-Member -Force 'windows.firewall.rule.profiles' @{availability='COLLECTED';quality='UNINTERPRETED';reason='UNKNOWN_PROFILE'}
        Check (Test-WinSecEvidenceContract $doc $manifest $package).valid 'DESIGN_FUTURE_PROFILE_UNINTERPRETED_VALID'
        Check (@(Get-WinSecContractNames (ConvertTo-WinSecLegacyEvidence $doc $manifest $package).data.rules[0]) -cnotcontains 'Profile') 'DESIGN_UNKNOWN_PROFILE_NOT_PROJECTED'
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsFirewall.complete.json')
        $doc.status='PARTIAL';$doc.warnings=@(@{code='SYNTHETIC';message='Synthetic provider null test.'})
        $row=$doc.data.rules.items[0];$row.values.application.PSObject.Properties.Remove('package')
        $row.fieldStates | Add-Member 'windows.firewall.rule.package' @{availability='ABSENT';quality='UNKNOWN';reason='PROVIDER_RETURNED_NULL';nativeValue=$null;sourceRef='fwApplication'}
        Check (Test-WinSecEvidenceContract $doc $manifest $package).valid 'DESIGN_PROPERTY_SPECIFIC_NULL_POLICY_VALID'
        $path=Join-Path $temporary 'design-null.json';[IO.File]::WriteAllText($path,(Json $doc))
        $sha=(Get-FileHash -LiteralPath $path).Hash
        $canonical=Read-WinSecEvidenceDocument $path $manifest $PackageRoot $sha Canonical
        Check (@(Get-WinSecContractNames (Get-WinSecContractField $canonical.data.rules.items[0].fieldStates 'windows.firewall.rule.package')) -ccontains 'nativeValue') 'DESIGN_CANONICAL_READER_RETAINS_EXPLICIT_NULL_STATE'
        $legacy=Read-WinSecEvidenceDocument $path $manifest $PackageRoot $sha Legacy
        Check (@(Get-WinSecContractNames $legacy.data.applicationFilters[0]) -cnotcontains 'Package') 'DESIGN_LEGACY_READER_OMITS_PRESENT_PROVIDER_NULL'
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsFirewall.complete.json')
        $doc.data.rules.items[0].values.ports.local='49150'
        Check (-not (Test-WinSecEvidenceContract $doc $manifest $package).valid) 'DESIGN_SCALAR_PORT_CANNOT_BE_STORED_WITHOUT_TRANSFORM'
    }
    if ($Report) {
        $result=@{runtime=$PSVersionTable.PSVersion.ToString();processBitness=([IntPtr]::Size*8);cases=@($cases.ToArray());preservationMatrix=@($matrix.ToArray());nativeQueriesPerformed=$false;fixtures='INDEPENDENT_SYNTHETIC_VALUES';labDtoIsCanonicalEvidence=$false;canonicalWriter='NOT_IMPLEMENTED_NOT_ACTIVATED';windowsValidated=0}
        [IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),(ConvertTo-Json -InputObject $result -Depth 50),[Text.UTF8Encoding]::new($false))
    }
    Write-Output ('PASS: '+$cases.Count+' Firewall fidelity checks (synthetic; canonical blockers reproduced)')
} finally {
    $full=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $full.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -notlike 'winsec-fidelity-test-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $full) {Remove-Item -LiteralPath $full -Recurse -Force}
}
