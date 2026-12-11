[CmdletBinding()]
param([string]$Report,[string]$FixtureDirectory)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
foreach ($file in @('src/core/EvidenceContract.ps1','src/core/NativeRepresentation.ps1','tools/RegistryPilot.Helpers.ps1')) {. (Join-Path $root $file)}
$checks=New-Object 'Collections.Generic.List[string]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 50 -Compress}
function Clone {param($Value) ConvertFrom-Json -InputObject (Json $Value)}
function Save-Fixture {param($Document,[string]$Name)
    if ($FixtureDirectory) {
        $null=New-Item -ItemType Directory -Path $FixtureDirectory -Force
        [IO.File]::WriteAllText((Join-Path $FixtureDirectory ($Name+'.json')),(Json $Document))
    }
}
function Fails {param([scriptblock]$Action,[string]$Code)
    $message=$null;try {$null=& $Action} catch {$message=$_.Exception.Message}
    Check ($message -ceq $Code) ($Code+' actual='+$message)
}
$definition=Get-WinSecRegistryPilotDefinitions
$os=@{family='Windows11';productType=1;build=26100;displayVersion='SYNTHETIC';ubr=0;installationType='Client'}
function Results {param([string]$Collector)
    $records=[ordered]@{}
    foreach ($source in @($definition.model.sources | Where-Object {$_.collector -ceq $Collector})) {
        $records[$source.id]=@{queryState='SUCCESS';keyPresence='PRESENT';values=[ordered]@{}}
    }
    return $records
}
function Document {param([string]$Collector,$Records)
    ConvertTo-WinSecRegistryPilotDocument -Collector $Collector -SourceResults $Records -RunId SYNTHETIC_REVIEW -OS $os
}
$review=Get-Content -LiteralPath (Join-Path $root 'tools/registry-pilot-review.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Check ($review.definitionsSha256 -ceq $definition.sha256) 'REVIEW_BINDS_EXACT_UNMODIFIED_DEFINITIONS'
Check ($review.propertyReviews.Count -eq 30 -and $review.providerProfile.installedProviderVerified -eq $false -and
    $review.providerProfile.windowsPowerShell51Verified -eq $false) 'DOCUMENTARY_REVIEW_NOT_NATIVE_VALIDATION'
Check (@($review.propertyReviews | Where-Object {$null -ne $_.registryKind}).Count -eq 25) 'TWENTY_FIVE_DOCUMENTED_TYPES_ARE_NOT_NATIVE_MATURITY'
Check ($review.documentaryConfiguration.matchedProperties -eq 20 -and -not $review.documentaryConfiguration.policiesImported -and
    -not $review.documentaryConfiguration.configurationValuesExported) 'PUBLISHED_TYPES_DO_NOT_IMPORT_RULES_OR_ASSIGNMENTS'
Check ($review.documentaryTemplates.matchedProperties -eq 4 -and $review.documentaryTemplates.registryKindsPromoted -eq 0 -and
    -not $review.documentaryTemplates.policyLiteralsAreExhaustiveDomains -and -not $review.documentaryTemplates.templatesInstalled -and
    -not $review.documentaryTemplates.policiesApplied -and -not $review.documentaryTemplates.nativeQueriesPerformed) 'ADMX_LITERAL_PROOFS_DO_NOT_PROMOTE_TYPES_OR_APPLY_POLICIES'
$admxRows=@($review.propertyReviews | Where-Object {$null -ne $_.PSObject.Properties['admxBindingAndLiteralProofs']})
Check ($admxRows.Count -eq 4 -and @($review.propertyReviews | Where-Object {$null -eq $_.registryKind}).Count -eq 5) 'ADMX_BINDINGS_KEEP_FIVE_TYPE_GAPS_EXPLICIT'
foreach ($row in $admxRows) {
    $proof=$row.admxBindingAndLiteralProofs[0]
    Check ($proof.registryKind -eq $null -and $proof.policyClass -ceq 'Machine' -and $proof.nativeValidation -ceq 'NOT_RUN' -and
        $proof.declaredPolicyStates.enabledValue.literalType -ceq 'ADMX_UNSIGNED_INT' -and
        $proof.declaredPolicyStates.enabledValue.value -ceq '1' -and $proof.declaredPolicyStates.disabledValue.value -ceq '0') ('TYPED_ADMX_LITERAL_IS_NOT_NATIVE_REGISTRY_KIND_'+$row.propertyId)
}
foreach ($property in $definition.model.properties) {
    $row=@($review.propertyReviews | Where-Object {$_.propertyId -ceq $property.id})
    Check ($row.Count -eq 1 -and $row[0].nativeValidation -ceq 'NOT_RUN') ('REVIEW_ROW_'+$property.id)
}
$candidate=$review.candidateProperties[0]
Check ($candidate.nativeProperty -ceq 'EnableUIADesktopToggle' -and @($definition.model.properties.id) -cnotcontains $candidate.id) 'DISCOVERED_CANDIDATE_NOT_SILENTLY_COLLECTED'
$signedCases=@(
    @{kind='DWord';raw=[int]-1;expected=[uint32]::MaxValue},
    @{kind='DWord';raw=[int]-2;expected=[uint32]4294967294},
    @{kind='DWord';raw=[int]::MinValue;expected=[uint32]2147483648},
    @{kind='QWord';raw=[long]-1;expected=[uint64]::MaxValue},
    @{kind='QWord';raw=[long]-2;expected=[uint64]::Parse('18446744073709551614')},
    @{kind='QWord';raw=[long]::MinValue;expected=[uint64]::Parse('9223372036854775808')}
)
$caseIndex=0
foreach ($case in $signedCases) {
    $records=Results UAC;$records['uac.policies'].values.EnableLUA=@{registryKind=$case.kind;value=$case.raw}
    $doc=Clone (Document UAC $records);$before=Json $doc
    Save-Fixture $doc ('Signed-'+$caseIndex);$caseIndex++
    $plan=Get-WinSecRegistryPilotProjectionPlan $doc
    Check (-not $plan.canProjectFully -and $plan.blockedSources -eq 1 -and $plan.readySources -eq 0) ('SIGNED_BLOCKED_BY_DEFAULT_'+$case.kind+'_'+$case.raw)
    Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} 'REGISTRY_PILOT_LEGACY_INTEGER_PROVIDER_UNVERIFIED'
    $profile=Get-WinSecRegistryPilotProjectionPlan $doc -ProviderProfile PS7_7_5_4_SOURCE_AUDITED
    Check ($profile.canProjectFully -and $profile.profileEvidence -ceq 'DOCUMENTARY_OR_SYNTHETIC_NOT_INSTALLED_PROVIDER_ATTESTATION') ('SOURCE_PROFILE_IS_EXPLICIT_NOT_HOST_DETECTION_'+$case.kind+'_'+$case.raw)
    $legacy=ConvertFrom-WinSecRegistryPilotLegacy $doc -ProviderProfile PS7_7_5_4_SOURCE_AUDITED
    $value=$legacy.policies.values.EnableLUA
    Check ($value -eq $case.expected -and $value.GetType() -eq $case.expected.GetType()) ('PROVIDER_BIT_INTERPRETATION_'+$case.kind+'_'+$case.raw)
    $field=$doc.datasets.'uac.policies'.fieldStates.'windows.uac.policies.enableLUA'
    Check ($doc.datasets.'uac.policies'.values.EnableLUA -ceq $case.raw.ToString([Globalization.CultureInfo]::InvariantCulture) -and
        $field.quality -ceq 'UNINTERPRETED' -and (Json $doc) -ceq $before) ('CANONICAL_SIGN_VALUE_AND_QUALITY_UNCHANGED_'+$case.kind+'_'+$case.raw)
}
foreach ($collector in @('UAC','SystemHardening','SmartScreen')) {
    $records=Results $collector;$doc=Clone (Document $collector $records)
    $plan=Get-WinSecRegistryPilotProjectionPlan $doc
    $sources=@($definition.model.sources | Where-Object {$_.collector -ceq $collector})
    Check ($plan.canProjectFully -and $plan.readySources -eq $sources.Count -and $plan.blockedSources -eq 0) ('ABSENT_PROPERTIES_ARE_NOT_SOURCE_ERRORS_'+$collector)
    for ($i=0;$i -lt $sources.Count;$i++) {
        foreach ($state in @('ERROR','NOT_APPLICABLE')) {
            $records=Results $collector
            $records[$sources[$i].id]=@{queryState=$state;keyPresence='UNKNOWN';values=@{}}
            $doc=Clone (Document $collector $records);$before=Json $doc
            if ($i -eq 0 -and $state -ceq 'ERROR') { Save-Fixture $doc ('Partial-'+$collector) }
            $plan=Get-WinSecRegistryPilotProjectionPlan $doc
            Check (-not $plan.canProjectFully -and $plan.readySources -eq ($sources.Count-1) -and $plan.blockedSources -eq 1) ('PARTIAL_GROUPS_EXPLICIT_'+$collector+'_'+$i+'_'+$state)
            Check ($plan.sources[$i].sourceRef -ceq $sources[$i].id -and $plan.sources[$i].blocks[0].reason -ceq 'REGISTRY_PILOT_LEGACY_SOURCE_UNREPRESENTABLE') ('BLOCK_BINDS_SOURCE_'+$collector+'_'+$i+'_'+$state)
            Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} 'REGISTRY_PILOT_LEGACY_SOURCE_UNREPRESENTABLE'
            Check ((Json $doc) -ceq $before -and -not (Json $plan).Contains('"values"')) ('PLAN_NEVER_DROPS_OR_DUPLICATES_VALUES_'+$collector+'_'+$i+'_'+$state)
        }
    }
}
foreach ($profile in @('UNVERIFIED','PS7_7_5_4_SOURCE_AUDITED')) {
    $records=Results SmartScreen
    $records['smartScreen.explorer'].values.SmartScreenEnabled=@{registryKind='ExpandString';value='%SYNTHETIC_ENVIRONMENT_DO_NOT_READ%'}
    $doc=Clone (Document SmartScreen $records)
    if ($profile -ceq 'UNVERIFIED') { Save-Fixture $doc 'ExpandString' }
    $plan=Get-WinSecRegistryPilotProjectionPlan $doc -ProviderProfile $profile
    Check (-not $plan.canProjectFully -and $plan.readySources -eq 2 -and $plan.sources[0].blocks[0].reason -ceq 'REGISTRY_PILOT_LEGACY_EXPANSION_UNVERIFIED') ('NO_ENVIRONMENT_BASED_EXPANSION_'+$profile)
    Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc -ProviderProfile $profile} 'REGISTRY_PILOT_LEGACY_EXPANSION_UNVERIFIED'
    Check ($doc.datasets.'smartScreen.explorer'.values.SmartScreenEnabled -ceq '%SYNTHETIC_ENVIRONMENT_DO_NOT_READ%') ('RAW_EXPANDSTRING_RETAINED_'+$profile)
}
$records=Results SystemHardening
$bad=[pscustomobject]@{registryKind='DWord'};$bad | Add-Member ScriptProperty value {throw 'SYNTHETIC_PRIVATE_GETTER'}
$records['systemHardening.lsa'].values.RunAsPPL=$bad
$doc=Clone (Document SystemHardening $records)
Save-Fixture $doc 'GetterFailure'
$plan=Get-WinSecRegistryPilotProjectionPlan $doc
Check ($doc.status -ceq 'PARTIAL' -and $plan.readySources -eq 4 -and $plan.sources[0].blocks[0].propertyId -ceq 'windows.systemHardening.lsa.runAsPPL') 'GETTER_FAILURE_BOUND_TO_PROPERTY_NOT_NULL'
Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} 'REGISTRY_PILOT_LEGACY_VALUE_UNREPRESENTABLE'
$records=Results UAC;$records['uac.policies'].warnings=@('SOURCE_WARNING')
$doc=Document UAC $records
Save-Fixture $doc 'Warning'
Check ($doc.status -ceq 'PARTIAL' -and (Get-WinSecRegistryPilotProjectionPlan $doc).canProjectFully) 'DATA_PROJECTABILITY_IS_NOT_COLLECTION_STATUS_OR_COMPLIANCE'
$before=Json $doc
$rejected=$false;try {$null=Get-WinSecRegistryPilotProjectionPlan $doc -ProviderProfile 'PS51_GUESSED'} catch {$rejected=$true}
Check ($rejected -and (Json $doc) -ceq $before) 'UNKNOWN_PROVIDER_PROFILE_NOT_ACCEPTED'
$records=Results UAC;$records['uac.policies'].values.ConsentPromptBehaviorUser=@{registryKind='DWord';value=[int]3}
$doc=Clone (Document UAC $records)
$legacy=ConvertFrom-WinSecRegistryPilotLegacy $doc
Check ($legacy.policies.values.ConsentPromptBehaviorUser -eq 3 -and $doc.datasets.'uac.policies'.fieldStates.'windows.uac.policies.consentPromptBehaviorUser'.quality -ceq 'UNINTERPRETED') 'VERSIONED_DOCUMENT_DOMAIN_CONFLICT_DOES_NOT_REJECT_OR_INTERPRET_VALUE_THREE'
foreach ($caseProfile in @('unverified','ps7_7_5_4_source_audited')) {
    Fails {Get-WinSecRegistryPilotProjectionPlan $doc -ProviderProfile $caseProfile} 'REGISTRY_PILOT_PROVIDER_PROFILE'
    Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc -ProviderProfile $caseProfile} 'REGISTRY_PILOT_PROVIDER_PROFILE'
}
if ($Report) {[IO.File]::WriteAllText($Report,(Json ([ordered]@{kind='OFFLINE_REGISTRY_REVIEW_TESTS';runtime=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;bits=[IntPtr]::Size*8;checks=$checks.Count;passed=$true;nativeQueries=$false;writerEnabled=$false;cases=@($checks.ToArray())})))}
Write-Output ('PASS: '+$checks.Count+' registry review checks; '+$PSVersionTable.PSVersion)
