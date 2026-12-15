[CmdletBinding()]
param([string]$Report,[string]$PackageRoot)
$ErrorActionPreference='Stop';$root=Split-Path -Parent $PSScriptRoot
foreach ($file in @('src/core/EvidenceContract.ps1','src/core/NativeRepresentation.ps1','src/core/Common.ps1','tools/FirewallRecordAdapter.Helpers.ps1')) {. (Join-Path $root $file)}
. (Join-Path $PSScriptRoot 'fixtures/New-RepresentationProposalCases.ps1')
$checks=New-Object 'Collections.Generic.List[string]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
function Json {param($Value) ConvertTo-Json -InputObject $Value -Depth 60 -Compress}
function Clone {param($Value) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};ConvertFrom-Json -InputObject (Json $Value) @options}
function Fails {param([scriptblock]$Action,[string]$Code)
    $message=$null;try {$null=& $Action} catch {$message=$_.Exception.Message}
    Check ($message -ceq $Code) ($Code+' actual='+$message)
}
function Context {param([string]$Source='query',[string]$Record='record',[string]$Store='ActiveStore')
    return @{runId='SYNTHETIC_RUN';scopeRef='machine';scopeKind='MACHINE';policyStore=$Store;sourceRef=$Source;recordRef=$Record}
}
function Adapt {param($Record,[string]$Source='fwRules',$Context=(Context),[string[]]$Fields)
    ConvertTo-WinSecFirewallAdapterRecord -Record $Record -Source $Source -Context $Context -Fields $Fields
}
$variants=@(New-RepresentationProposalCases)
$sources=@('fwProfiles','fwRules','fwPorts','fwAddresses','fwApplication','fwService')
$tokens=$null;$parseErrors=$null
$collectorAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'src/collectors/SystemSecurity/WindowsFirewall.ps1'),[ref]$tokens,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0) 'LEGACY_COLLECTOR_PARSED_NEVER_INVOKED'
$sourceFields=@{}
$directAssignments=@{'$data.profiles'='fwProfiles';'$data.rules'='fwRules';'$data.portFilters'='fwPorts'}
foreach ($assignment in $collectorAst.FindAll({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst]},$true)) {
    $source=$directAssignments[$assignment.Left.Extent.Text]
    if (-not $source) { continue }
    $selections=$assignment.Right.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Select-WinSecProperties'},$true)
    $sourceFields[$source]=@(foreach ($selection in $selections) { $selection.CommandElements[-1].SafeGetValue() })
}
$filterSources=@{addressFilters='fwAddresses';applicationFilters='fwApplication';serviceFilters='fwService'}
foreach ($literal in $collectorAst.FindAll({param($node) $node -is [Management.Automation.Language.HashtableAst]},$true)) {
    $members=@{}
    foreach ($pair in $literal.KeyValuePairs) {try {$members[$pair.Item1.SafeGetValue()]=$pair.Item2.SafeGetValue()} catch {}}
    if ($members.ContainsKey('Fields')) {$sourceFields[$filterSources[$members.Key]]=@($members.Fields)}
}
Check ($sourceFields.Count -eq 6) 'STATIC_LEGACY_SOURCE_ALLOWLISTS_RESOLVED'
foreach ($source in $sources) {
    Check ((Json $sourceFields[$source]) -ceq (Json @(Get-WinSecFirewallAdapterFields $source))) ('ACTIVE_COLLECTOR_ALLOWLIST_UNCHANGED_'+$source)
}
$helperPath=Join-Path $root 'tools/FirewallRecordAdapter.Helpers.ps1'
$helperAst=[Management.Automation.Language.Parser]::ParseFile($helperPath,[ref]$tokens,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0 -and @($helperAst.EndBlock.Statements | Where-Object {$_ -isnot [Management.Automation.Language.FunctionDefinitionAst]}).Count -eq 0) 'ADAPTER_LOADS_DEFINITIONS_ONLY'
$allowedCommands=@('Get-WinSecFirewallAdapterFields','Assert-WinSecFirewallAdapterKeys','Assert-WinSecFirewallAdapterContext',
    'Get-WinSecFirewallAdapterMember','Assert-WinSecFirewallAdapterRecord','Get-WinSecContractNames','Get-WinSecContractField',
    'Test-WinSecContractType','Test-WinSecOrdinalMember','ConvertTo-WinSecNativeValue','Assert-WinSecNativeDescriptor',
    'Assert-WinSecNativeValue','Get-WinSecRepresentationId','ConvertFrom-WinSecNativeValue','ConvertTo-WinSecV3CanonicalJson','New-Object')
$unexpected=@($helperAst.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true) | Where-Object {$allowedCommands -cnotcontains $_.GetCommandName()})
Check ($unexpected.Count -eq 0) 'ADAPTER_COMMANDS_ONLY_PURE_HELPERS_NO_PROVIDERS_WRITERS_OR_UAC'
Check ((Get-Content -LiteralPath (Join-Path $root 'WinSecAnalyzer.psm1') -Raw) -cnotmatch 'FirewallRecordAdapter') 'ADAPTER_NOT_LOADED_BY_PUBLIC_MODULE'
$fieldCount=0
foreach ($source in $sources) {
    $fields=@(Get-WinSecFirewallAdapterFields $source);$fieldCount+=$fields.Count
    $native=[pscustomobject]@{};$i=0
    foreach ($field in $fields) {$native | Add-Member -NotePropertyName $field -NotePropertyValue ('SYNTHETIC_'+$field);$i++}
    $native | Add-Member -MemberType ScriptProperty -Name ExcludedSecret -Value {throw 'PRIVATE_PROVIDER_DETAIL_MUST_NEVER_BE_READ'}
    $dto=Adapt $native $source;$round=Clone $dto;Assert-WinSecFirewallAdapterRecord $round
    $legacy=ConvertFrom-WinSecFirewallAdapterRecord $round
    Check ((Json $legacy) -ceq (Json (Select-WinSecProperties $native $fields))) ('ACTUAL_LEGACY_HELPER_EQUIVALENCE_'+$source)
    foreach ($name in $fields) {
        Check ([string]::Equals((Json $legacy[$name]),(Json $native.PSObject.Properties[$name].get_Value()),[StringComparison]::Ordinal)) ('LEGACY_DESTINATION_'+$source+'_'+$name)
    }
    Check (@(Get-WinSecContractNames $round.fields).Count -eq $fields.Count) ('ALL_ALLOWLIST_FIELDS_'+$source)
    Check ((Json $round) -cnotmatch 'ExcludedSecret|PRIVATE_PROVIDER_DETAIL') ('ONLY_ALLOWLISTED_FIELDS_'+$source)
}
Check ($fieldCount -eq 39) 'THIRTY_NINE_LEGACY_DESTINATIONS_NOT_WINDOWS_COVERAGE'
foreach ($case in $variants) {
    $dto=Adapt $case.record $case.source (Context) @($case.field)
    $before=Json $dto;$round=Clone $dto;Assert-WinSecFirewallAdapterRecord $round
    $legacy=ConvertFrom-WinSecFirewallAdapterRecord $round
    $native=$case.record.PSObject.Properties[$case.field]
    if ($null -eq $native) {Check (-not $legacy.Contains($case.field)) ('ABSENCE_'+$case.name)}
    else {
        $value=$native.get_Value();if ($value -is [Enum]) {$value=[string]$value}
        Check ([string]::Equals((Json $legacy[$case.field]),(Json $value),[StringComparison]::Ordinal)) ('JSON_EQUIVALENCE_'+$case.name)
        if ($case.name -cin @('uint64-max','int64-min')) {Check ($legacy[$case.field].GetType() -eq $value.GetType()) ('EXACT_INTEGER_CLR_'+$case.name)}
    }
    Check ((Json $dto) -ceq $before) ('PROJECTION_DOES_NOT_MUTATE_'+$case.name)
}
$record=[pscustomobject]@{Name='SYNTHETIC';Enabled=$true;Direction=$true;Profile=@('A','B')}
$ctx=Context;$doc=Adapt $record fwRules $ctx @('Name','Enabled','Direction','Profile')
Check (@(Get-WinSecContractNames $doc.representations).Count -eq 3) 'SHARED_DESCRIPTORS_VALUES_STORED_ONCE'
$record.Profile[0]='CHANGED';$ctx.runId='CHANGED'
Check ($doc.fields.Profile.value[0] -ceq 'A' -and $doc.context.runId -ceq 'SYNTHETIC_RUN') 'DETACHED_ARRAY_AND_CONTEXT'
$projected=ConvertFrom-WinSecFirewallAdapterRecord $doc;$projected.Profile[0]='PROJECTED_CHANGE'
Check ($doc.fields.Profile.value[0] -ceq 'A') 'LEGACY_VIEW_ARRAY_NOT_BACKED_BY_DTO'
$caseRecord=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
$caseRecord.Add('profile','WRONG_CASE');$caseRecord.Add('Profile','RIGHT_CASE')
Check ((Adapt $caseRecord fwRules (Context) @('Profile')).fields.Profile.value -ceq 'RIGHT_CASE') 'DICTIONARY_NAMES_ARE_ORDINAL'
$script:changingReads=0;$changing=[pscustomobject]@{}
$changing | Add-Member -MemberType ScriptProperty -Name Profile -Value {$script:changingReads++;return ('VALUE_'+$script:changingReads)}
$once=Adapt $changing fwRules (Context) @('Profile')
Check ($script:changingReads -eq 1 -and $once.fields.Profile.value -ceq 'VALUE_1') 'NATIVE_VALUE_SAMPLED_ONCE'
$script:getterReads=0;$bad=[pscustomobject]@{Name='SYNTHETIC'}
$bad | Add-Member -MemberType ScriptProperty -Name Profile -Value {$script:getterReads++;throw 'PRIVATE_PROVIDER_DETAIL'}
$doc=Adapt $bad fwRules (Context) @('Name','Profile')
Check ($script:getterReads -eq 1 -and $doc.fields.Profile.availability -ceq 'QUERY_FAILED' -and
    $doc.fields.Profile.reason -ceq 'NATIVE_GETTER_FAILED' -and -not $doc.fields.Profile.ContainsKey('value')) 'GETTER_FAILURE_ONCE_IS_NOT_NULL'
Check ((Json $doc) -cnotmatch 'PRIVATE_PROVIDER_DETAIL') 'GETTER_ERROR_DETAILS_NOT_EXPORTED'
Fails {ConvertFrom-WinSecFirewallAdapterRecord (Clone $doc)} 'FIREWALL_ADAPTER_LEGACY_RECORD_BLOCKED'
$doc=ConvertTo-WinSecFirewallAdapterRecord -Record $bad -Source fwRules -Context (Context) -Fields @('Profile') -QueryFailed
Check ($script:getterReads -eq 1 -and $doc.fields.Profile.reason -ceq 'SOURCE_QUERY_FAILED') 'FAILED_QUERY_NEVER_TOUCHES_RECORD_GETTERS'
$doc=ConvertTo-WinSecFirewallAdapterRecord -Source fwRules -Context (Context) -Fields @('Name','Profile') -QueryFailed
Check (@(Get-WinSecContractNames $doc.representations).Count -eq 0 -and $doc.fields.Name.reason -ceq 'SOURCE_QUERY_FAILED') 'FAILED_QUERY_NO_VALUES_OR_DESCRIPTORS'
Fails {ConvertFrom-WinSecFirewallAdapterRecord $doc} 'FIREWALL_ADAPTER_LEGACY_RECORD_BLOCKED'
foreach ($badType in @([datetime]::UtcNow,[pscustomobject]@{Secret='SYNTHETIC'},[int[]]@(1,2),[int[,]]::new(1,1))) {
    $failed=$false;try {$null=Adapt ([pscustomobject]@{Profile=$badType}) fwRules (Context) @('Profile')} catch {$failed=$true}
    Check $failed ('UNSUPPORTED_TYPE_BLOCKED_'+$badType.GetType().FullName)
}
foreach ($type in @([WinSecProposalSynthetic.Alias],[WinSecProposalSynthetic.Wide],[WinSecProposalSynthetic.CaseCollision])) {
    $value=[Enum]::ToObject($type,2);$blocked=$false
    try {$d=Adapt ([pscustomobject]@{Profile=$value}) fwRules (Context) @('Profile');$null=ConvertFrom-WinSecFirewallAdapterRecord (Clone $d)} catch {$blocked=$true}
    Check $blocked ('NONFAITHFUL_ENUM_REJECTED_'+$type.Name)
}
Fails {Adapt ([pscustomobject]@{}) fwRules (Context) @('Profile','Profile')} 'FIREWALL_ADAPTER_FIELD_SELECTION'
Fails {Adapt ([pscustomobject]@{}) fwRules (Context) @('profile')} 'FIREWALL_ADAPTER_FIELD_SELECTION'
Fails {Adapt ([pscustomobject]@{}) fwRules (Context) @('ExcludedSecret')} 'FIREWALL_ADAPTER_FIELD_SELECTION'
Fails {Adapt $null fwRules} 'FIREWALL_ADAPTER_RECORD_REQUIRED'
Fails {Adapt ([pscustomobject]@{}) fwUnknown} 'FIREWALL_ADAPTER_SOURCE'
foreach ($pair in @(@('scopeKind','CURRENT_USER'),@('policyStore','RemoteStore'),@('runId',@('ARRAY')),@('policyStore',@('ActiveStore')))) {
    $c=Context;$c[$pair[0]]=$pair[1];Fails {Adapt ([pscustomobject]@{}) fwRules $c} 'FIREWALL_ADAPTER_CONTEXT'
}
$literal=Adapt ([pscustomobject]@{Profile='Domain, Future'}) fwRules (Context) @('Profile')
foreach ($mutation in @('quality','value','descriptor','extra-descriptor','field','ref','kind','state-array')) {
    $d=Clone $literal
    switch ($mutation) {
        quality {$d.fields.Profile.quality='UNINTERPRETED'}
        value {$d.fields.Profile.value=@('Domain, Future')}
        descriptor { $ref=$d.fields.Profile.representationRef;(Get-WinSecContractField $d.representations $ref).nativeType='System.Boolean'}
        extra-descriptor {$d.representations | Add-Member ('r'+('0'*64)) @{encoding='LITERAL';nativeType='System.String';shape='SCALAR'}}
        field {$d.fields | Add-Member Secret $d.fields.Profile}
        ref {$d.fields.Profile.representationRef='r'+('0'*64)}
        kind {$d.kind='3'}
        state-array {$d.fields.Profile.availability=@('COLLECTED')}
    }
    $rejected=$false;try {Assert-WinSecFirewallAdapterRecord $d} catch {$rejected=$true}
    Check $rejected ('TAMPER_REJECTED_'+$mutation)
}
# Proofs are caller claims. Consistency never attests their execution or grants a canonical binding.
$r=[pscustomobject]@{Name='SYNTHETIC_RULE';PolicyStoreSourceType='Local';PolicyStoreSource='SYNTHETIC_ORIGIN'}
$rule=Adapt $r fwRules (Context qRule input)
$reverse=Adapt $r fwRules (Context qReverse reverse)
foreach ($source in @('fwPorts','fwAddresses','fwApplication','fwService')) {
    $filter=Adapt ([pscustomobject]@{InstanceID='SYNTHETIC_FILTER'}) $source (Context qFilter filter)
    $methods=@{fwPorts='AssociatedNetFirewallPortFilter';fwAddresses='AssociatedNetFirewallAddressFilter';fwApplication='AssociatedNetFirewallApplicationFilter';fwService='AssociatedNetFirewallServiceFilter'}
    $proof=@{runId='SYNTHETIC_RUN';scopeRef='machine';policyStore='ActiveStore';forwardMethod='AssociatedNetFirewallRule';reverseMethod=$methods[$source];ruleSourceRef='qRule';ruleRecordRef='input';filterSourceRef='qFilter';filterRecordRef='filter';reverseSourceRef='qReverse';reverseRecordRef='reverse'}
    $result=Test-WinSecFirewallAdapterAssociation $rule @($filter) @($reverse) $proof
    Check ($result.consistent -and -not $result.eligibleForCanonicalBinding -and $result.reason -ceq 'CALLER_ASSOCIATION_CONSISTENT_NOT_ATTESTED') ('EXPLICIT_ASSOCIATION_CONSISTENT_'+$source)
}
function Association-Reason {param($FilterRecords=@($filter),$ReverseRecords=@($reverse),$Claim=$proof,$InputRule=$rule)
    (Test-WinSecFirewallAdapterAssociation $InputRule $FilterRecords $ReverseRecords $Claim).reason
}
Check ((Association-Reason @()) -ceq 'ASSOCIATION_ABSENT') 'EMPTY_ASSOCIATION_NOT_INVENTED'
Check ((Association-Reason @($filter,$filter)) -ceq 'ASSOCIATION_AMBIGUOUS') 'MULTIPLE_FILTERS_NOT_FIRST_ROW'
Check ((Association-Reason @($filter) @()) -ceq 'REVERSE_ASSOCIATION_ABSENT') 'EMPTY_REVERSE_NOT_INVENTED'
Check ((Association-Reason @($filter) @($reverse,$reverse)) -ceq 'REVERSE_ASSOCIATION_AMBIGUOUS') 'AMBIGUOUS_REVERSE_BLOCKED'
Check ((Association-Reason @($filter) @($reverse) $null) -ceq 'ASSOCIATION_PROOF_REQUIRED') 'MATCHING_NAMES_WITHOUT_PROOF_ARE_NOT_ASSOCIATION'
foreach ($key in @($proof.Keys)) {
    $p=$proof.Clone();$p[$key]='WRONG'
    Check ((Association-Reason @($filter) @($reverse) $p) -ceq 'ASSOCIATION_PROOF_MISMATCH') ('PROOF_BINDS_'+$key)
    $p=$proof.Clone();$p[$key]=@($proof[$key])
    Check ((Association-Reason @($filter) @($reverse) $p) -ceq 'ASSOCIATION_PROOF_MISMATCH') ('PROOF_ARRAY_IS_NOT_STRING_'+$key)
}
foreach ($key in @('runId','scopeRef','policyStore')) {
    $f=Clone $filter;$f.context.$key=$(if ($key -eq 'policyStore') {'PersistentStore'} else {'OTHER'})
    Check ((Association-Reason @($f)) -ceq 'ASSOCIATION_CONTEXT_MISMATCH') ('NO_CROSS_CONTEXT_JOIN_'+$key)
}
foreach ($name in @('Name','PolicyStoreSourceType','PolicyStoreSource')) {
    $badReverse=Adapt ([pscustomobject]@{Name='SYNTHETIC_RULE';PolicyStoreSourceType='Local';PolicyStoreSource='SYNTHETIC_ORIGIN'}) fwRules (Context qReverse reverse)
    $badReverse.fields[$name]=@{availability='ABSENT';quality='UNKNOWN';reason='NATIVE_PROPERTY_ABSENT'}
    $keep=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($v in $badReverse.fields.Values) {if ($v.ContainsKey('representationRef')) {[void]$keep.Add($v.representationRef)}}
    foreach ($ref in @($badReverse.representations.Keys)) {if (-not $keep.Contains($ref)) {$badReverse.representations.Remove($ref)}}
    Check ((Association-Reason @($filter) @($badReverse)) -ceq 'REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN') ('MISSING_IDENTITY_NOT_DEFAULT_'+$name)
}
$same=Adapt $r fwRules (Context qRule reverse);$p=$proof.Clone();$p.reverseSourceRef='qRule'
Check ((Association-Reason @($filter) @($same) $p) -ceq 'REVERSE_QUERY_NOT_DISTINCT') 'INPUT_RECORD_NOT_OWN_REVERSE_PROOF'
$f=Clone $filter;$f.context.sourceRef='qRule';$p=$proof.Clone();$p.filterSourceRef='qRule'
Check ((Association-Reason @($f) @($reverse) $p) -ceq 'ASSOCIATION_QUERIES_NOT_DISTINCT') 'FILTER_QUERY_IS_NOT_RULE_QUERY'
$f.context.sourceRef='qReverse';$p.filterSourceRef='qReverse'
Check ((Association-Reason @($f) @($reverse) $p) -ceq 'ASSOCIATION_QUERIES_NOT_DISTINCT') 'FILTER_QUERY_IS_NOT_REVERSE_QUERY'
$empty=Adapt ([pscustomobject]@{InstanceID=$null}) fwService (Context qFilter filter)
Check ((Association-Reason @($empty)) -ceq 'FILTER_IDENTITY_UNAVAILABLE') 'NULL_FILTER_ID_NOT_BOUND'
$differentOrigin=[pscustomobject]@{Name='SYNTHETIC_RULE';PolicyStoreSourceType='Local';PolicyStoreSource='OTHER_ORIGIN'}
Check ((Association-Reason @($filter) @((Adapt $differentOrigin fwRules (Context qReverse reverse)))) -ceq 'REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN') 'MATCHING_NAME_WITH_OTHER_ORIGIN_IS_NOT_IDENTITY'
$nulOrigin=[pscustomobject]@{Name='SYNTHETIC_RULE';PolicyStoreSourceType='Local';PolicyStoreSource=('SYNTHETIC_ORIGIN'+[char]0)}
Check ((Association-Reason @($filter) @((Adapt $nulOrigin fwRules (Context qReverse reverse)))) -ceq 'REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN') 'ORIGIN_COMPARISON_DOES_NOT_IGNORE_NUL'
$failedIdentity=[pscustomobject]@{PolicyStoreSourceType='Local';PolicyStoreSource='SYNTHETIC_ORIGIN'}
$failedIdentity | Add-Member -MemberType ScriptProperty -Name Name -Value {throw 'PRIVATE_IDENTITY_GETTER'}
Check ((Association-Reason @($filter) @((Adapt $failedIdentity fwRules (Context qReverse reverse)))) -ceq 'REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN') 'FAILED_IDENTITY_GETTER_NOT_A_BINDING'
$numericIdentity=[pscustomobject]@{Name=1;PolicyStoreSourceType='Local';PolicyStoreSource='SYNTHETIC_ORIGIN'}
Check ((Association-Reason @($filter) @((Adapt $numericIdentity fwRules (Context qReverse reverse))) $proof (Adapt $numericIdentity fwRules (Context qRule input))) -ceq 'REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN') 'MATCHING_INTEGER_CODES_ARE_NOT_RULE_NAMES'
$replayedRule=Clone $rule;$replayedFilter=Clone $filter;$replayedReverse=Clone $reverse
foreach ($d in @($replayedRule,$replayedFilter,$replayedReverse)) {$d.context.runId='OTHER_RUN'}
Check ((Association-Reason @($replayedFilter) @($replayedReverse) $proof $replayedRule) -ceq 'ASSOCIATION_PROOF_MISMATCH') 'PROOF_CANNOT_REPLAY_IN_ANOTHER_RUN'
# Optional complete package cross-check, entirely offline and read-only.
if ($PackageRoot) {
    . (Join-Path $root 'src/core/EvidenceV3.ps1')
    $package=Get-WinSecTechnicalPackage $PackageRoot
    $layout=$package.Documents['legacy-layouts.json'].WindowsFirewall
    $count=0
    foreach ($group in $layout.groups) {
        $expected=@(Get-WinSecContractNames $group.fields);$actual=@(Get-WinSecFirewallAdapterFields $group.sourceId)
        Check ($expected.Count -eq $actual.Count -and @($expected | Where-Object {$actual -cnotcontains $_}).Count -eq 0) ('PACKAGE_ALLOWLIST_'+$group.sourceId)
        $count+=$expected.Count
    }
    Check ($count -eq 39) 'PACKAGE_ALL_39_DESTINATIONS_NOT_CANONICAL_ENVELOPE_ROUNDTRIP'
}
$result=@{kind='OFFLINE_FIREWALL_RECORD_ADAPTER_TESTS';runtime=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;
    bits=[IntPtr]::Size*8;checks=$checks.Count;passed=$true;nativeQueries=$false;writerEnabled=$false;windowsValidated=0;cases=$checks.ToArray()}
if ($Report) {[IO.File]::WriteAllText($Report,(Json $result),[Text.UTF8Encoding]::new($false))}
Write-Output ('PASS: '+$checks.Count+' firewall adapter checks; '+$result.runtime)
