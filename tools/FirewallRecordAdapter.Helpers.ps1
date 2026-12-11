# Experimental in-memory record adapter only. Not loaded by WinSec, not a
# collector, canonical envelope builder or writer. No provider/file operations.
# Dependencies: EvidenceContract.ps1 and NativeRepresentation.ps1 definitions.
function Get-WinSecFirewallAdapterFields {
    param([string]$Source)
    $fields=@{
        fwProfiles=@('Name','Enabled','DefaultInboundAction','DefaultOutboundAction','AllowInboundRules','AllowLocalFirewallRules','AllowLocalIPsecRules','NotifyOnListen','LogAllowed','LogBlocked','LogMaxSizeKilobytes','LogFileName')
        fwRules=@('Name','DisplayName','Enabled','Direction','Action','Profile','PolicyStoreSourceType','PolicyStoreSource','EdgeTraversalPolicy','PrimaryStatus','EnforcementStatus','RuleGroup','Service')
        fwPorts=@('InstanceID','Protocol','LocalPort','RemotePort','IcmpType','DynamicTarget')
        fwAddresses=@('InstanceID','LocalAddress','RemoteAddress')
        fwApplication=@('InstanceID','Program','Package')
        fwService=@('InstanceID','Service')
    }
    if (-not (Test-WinSecOrdinalMember @($fields.Keys) $Source)) {throw 'FIREWALL_ADAPTER_SOURCE'}
    return $fields[$Source]
}

function Assert-WinSecFirewallAdapterKeys {
    param($Value,[string[]]$Expected)
    if (-not (Test-WinSecContractType $Value 'object')) {throw 'FIREWALL_ADAPTER_FIELDS'}
    $names=@(Get-WinSecContractNames $Value)
    if ($names.Count -ne $Expected.Count) {throw 'FIREWALL_ADAPTER_FIELDS'}
    foreach ($name in $names) {if (-not (Test-WinSecOrdinalMember $Expected $name)) {throw 'FIREWALL_ADAPTER_FIELDS'}}
}

function Assert-WinSecFirewallAdapterContext {
    param($Context)
    Assert-WinSecFirewallAdapterKeys $Context @('runId','sourceRef','scopeRef','scopeKind','policyStore','recordRef')
    foreach ($name in @('runId','sourceRef','scopeRef','recordRef')) {
        $value=Get-WinSecContractField $Context $name
        if ($value -isnot [string] -or -not [regex]::IsMatch($value,'\A[A-Za-z0-9_.:-]{1,128}\z')) {throw 'FIREWALL_ADAPTER_CONTEXT'}
    }
    if ($Context.scopeKind -isnot [string] -or $Context.policyStore -isnot [string] -or $Context.scopeKind -cne 'MACHINE' -or
        -not (Test-WinSecOrdinalMember @('ActiveStore','PersistentStore') $Context.policyStore)) {throw 'FIREWALL_ADAPTER_CONTEXT'}
}

function Get-WinSecFirewallAdapterMember {
    param($Record,[string]$Name)
    if ($Record -is [Collections.IDictionary]) {
        foreach ($key in $Record.Keys) {
            if ($key -is [string] -and [string]::Equals($key,$Name,[StringComparison]::Ordinal)) {
                try {return @{present=$true;failed=$false;value=$Record[$key]}} catch {return @{present=$true;failed=$true}}
            }
        }
    } elseif ($null -ne $Record) {
        $property=$Record.PSObject.Properties[$Name]
        if ($null -ne $property -and [string]::Equals($property.Name,$Name,[StringComparison]::Ordinal)) {
            try {return @{present=$true;failed=$false;value=$property.get_Value()}} catch {return @{present=$true;failed=$true}}
        }
    }
    return @{present=$false;failed=$false}
}

function ConvertTo-WinSecFirewallAdapterRecord {
    param($Record,[string]$Source,$Context,[string[]]$Fields,[switch]$QueryFailed)
    $allowed=@(Get-WinSecFirewallAdapterFields $Source)
    Assert-WinSecFirewallAdapterContext $Context
    if ($null -eq $Fields) {$Fields=$allowed}
    if ($Fields.Count -lt 1) {throw 'FIREWALL_ADAPTER_FIELD_SELECTION'}
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($name in $Fields) {
        if (-not (Test-WinSecOrdinalMember $allowed $name) -or -not $seen.Add($name)) {throw 'FIREWALL_ADAPTER_FIELD_SELECTION'}
    }
    if (-not $QueryFailed -and $null -eq $Record) {throw 'FIREWALL_ADAPTER_RECORD_REQUIRED'}
    $contextCopy=[ordered]@{}
    foreach ($name in @('runId','sourceRef','scopeRef','scopeKind','policyStore','recordRef')) {$contextCopy[$name]=Get-WinSecContractField $Context $name}
    $out=[ordered]@{kind='WINSEC_FIREWALL_RECORD_ADAPTER_1';state='EXPERIMENTAL_NOT_CANONICAL_EVIDENCE';
        evidenceBasis='CALLER_SUPPLIED_NOT_ATTESTED';source=$Source;context=$contextCopy;representations=[ordered]@{};fields=[ordered]@{}}
    foreach ($name in $Fields) {
        if ($QueryFailed) {$out.fields[$name]=@{availability='QUERY_FAILED';quality='UNKNOWN';reason='SOURCE_QUERY_FAILED'};continue}
        $member=Get-WinSecFirewallAdapterMember $Record $name
        if ($member.failed) {$out.fields[$name]=@{availability='QUERY_FAILED';quality='UNKNOWN';reason='NATIVE_GETTER_FAILED'};continue}
        $value=$null
        if ($member.present) {
            $value=$member.value
            if ($value -is [array]) {$value=$value.Clone()} # Detach the allowed scalar array from its provider record.
        }
        # Never flatten an enum or serialize a provider graph before this codec.
        # Unsupported types fail explicitly; they are not query failures or nulls.
        $field=ConvertTo-WinSecNativeValue -Value $value -Present:$member.present
        if ($field.ContainsKey('representation')) {
            $out.representations[$field.representationRef]=$field.representation
            $field.Remove('representation')
        }
        $out.fields[$name]=$field
    }
    Assert-WinSecFirewallAdapterRecord $out
    return $out
}

function Assert-WinSecFirewallAdapterRecord {
    param($Document)
    Assert-WinSecFirewallAdapterKeys $Document @('kind','state','evidenceBasis','source','context','representations','fields')
    foreach ($key in @('kind','state','evidenceBasis','source')) {
        if ((Get-WinSecContractField $Document $key) -isnot [string]) {throw 'FIREWALL_ADAPTER_CONTRACT'}
    }
    if ($Document.kind -cne 'WINSEC_FIREWALL_RECORD_ADAPTER_1' -or $Document.state -cne 'EXPERIMENTAL_NOT_CANONICAL_EVIDENCE' -or
        $Document.evidenceBasis -cne 'CALLER_SUPPLIED_NOT_ATTESTED') {throw 'FIREWALL_ADAPTER_CONTRACT'}
    $allowed=@(Get-WinSecFirewallAdapterFields $Document.source)
    Assert-WinSecFirewallAdapterContext $Document.context
    foreach ($map in @($Document.representations,$Document.fields)) {
        if (-not (Test-WinSecContractType $map 'object')) {throw 'FIREWALL_ADAPTER_FIELDS'}
    }
    $used=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $names=@(Get-WinSecContractNames $Document.fields)
    if ($names.Count -lt 1 -or $names.Count -gt $allowed.Count) {throw 'FIREWALL_ADAPTER_FIELD_SELECTION'}
    foreach ($name in $names) {
        if (-not (Test-WinSecOrdinalMember $allowed $name)) {throw 'FIREWALL_ADAPTER_FIELD_SELECTION'}
        $field=Get-WinSecContractField $Document.fields $name
        foreach ($key in @('availability','quality','reason')) {
            if ((Get-WinSecContractField $field $key) -isnot [string]) {throw 'FIREWALL_ADAPTER_FIELD_STATE'}
        }
        if ($field.availability -ceq 'COLLECTED') {
            Assert-WinSecFirewallAdapterKeys $field @('availability','quality','reason','representationRef','value')
            if ($field.representationRef -isnot [string]) {throw 'FIREWALL_ADAPTER_REPRESENTATION_MISSING'}
            $descriptor=Get-WinSecContractField $Document.representations $field.representationRef
            if ($null -eq $descriptor) {throw 'FIREWALL_ADAPTER_REPRESENTATION_MISSING'}
            Assert-WinSecNativeDescriptor $descriptor
            if ($field.representationRef -cne (Get-WinSecRepresentationId $descriptor)) {throw 'FIREWALL_ADAPTER_REPRESENTATION_HASH'}
            Assert-WinSecNativeValue $field.value $descriptor
            $quality='COMPLETE';$reason='VALUE_REPORTED'
            if ($descriptor.shape -ceq 'NULL') {$quality='UNINTERPRETED';$reason='PROVIDER_RETURNED_NULL'}
            elseif ($descriptor.encoding -ceq 'ENUM') {$quality='UNINTERPRETED';$reason='INTERPRETATION_NOT_REQUIRED_FOR_PROJECTION'}
            if ($field.quality -cne $quality -or $field.reason -cne $reason) {throw 'FIREWALL_ADAPTER_FIELD_STATE'}
            [void]$used.Add($field.representationRef)
        } else {
            Assert-WinSecFirewallAdapterKeys $field @('availability','quality','reason')
            $valid=($field.availability -ceq 'ABSENT' -and $field.reason -ceq 'NATIVE_PROPERTY_ABSENT') -or
                ($field.availability -ceq 'QUERY_FAILED' -and (Test-WinSecOrdinalMember @('SOURCE_QUERY_FAILED','NATIVE_GETTER_FAILED') $field.reason))
            if (-not $valid -or $field.quality -cne 'UNKNOWN') {throw 'FIREWALL_ADAPTER_FIELD_STATE'}
        }
    }
    $refs=@(Get-WinSecContractNames $Document.representations)
    if ($refs.Count -ne $used.Count) {throw 'FIREWALL_ADAPTER_UNUSED_REPRESENTATION'}
    foreach ($ref in $refs) {if (-not $used.Contains($ref)) {throw 'FIREWALL_ADAPTER_UNUSED_REPRESENTATION'}}
}

function ConvertFrom-WinSecFirewallAdapterRecord {
    param($Document)
    Assert-WinSecFirewallAdapterRecord $Document
    $out=[ordered]@{}
    foreach ($name in @(Get-WinSecContractNames $Document.fields)) {
        $field=Get-WinSecContractField $Document.fields $name
        if ($field.availability -ceq 'ABSENT') {continue}
        if ($field.availability -cne 'COLLECTED') {throw 'FIREWALL_ADAPTER_LEGACY_RECORD_BLOCKED'}
        $descriptor=Get-WinSecContractField $Document.representations $field.representationRef
        $out[$name]=ConvertFrom-WinSecNativeValue $field.value $descriptor
        if ($out[$name] -is [array]) {$out[$name]=$out[$name].Clone()}
    }
    # All-or-nothing return: a getter failure or non-projectable enum never
    # creates an apparently complete legacy record with silently dropped fields.
    return $out
}

function Test-WinSecFirewallAdapterAssociation {
    param($Rule,[object[]]$Filters,[object[]]$ReverseRules,$Proof)
    Assert-WinSecFirewallAdapterRecord $Rule
    $out=@{consistent=$false;reason='ASSOCIATION_ABSENT';evidenceBasis='CALLER_SUPPLIED_NOT_ATTESTED';eligibleForCanonicalBinding=$false}
    if ($Rule.source -cne 'fwRules') {throw 'FIREWALL_ADAPTER_ASSOCIATION_RULE_SOURCE'}
    if ($Filters.Count -eq 0) {return $out}
    if ($Filters.Count -ne 1) {$out.reason='ASSOCIATION_AMBIGUOUS';return $out}
    if ($ReverseRules.Count -eq 0) {$out.reason='REVERSE_ASSOCIATION_ABSENT';return $out}
    if ($ReverseRules.Count -ne 1) {$out.reason='REVERSE_ASSOCIATION_AMBIGUOUS';return $out}
    $filter=$Filters[0];$reverse=$ReverseRules[0]
    Assert-WinSecFirewallAdapterRecord $filter;Assert-WinSecFirewallAdapterRecord $reverse
    $reverseMethods=@{fwPorts='AssociatedNetFirewallPortFilter';fwAddresses='AssociatedNetFirewallAddressFilter';
        fwApplication='AssociatedNetFirewallApplicationFilter';fwService='AssociatedNetFirewallServiceFilter'}
    if (-not (Test-WinSecOrdinalMember @($reverseMethods.Keys) $filter.source) -or $reverse.source -cne 'fwRules') {throw 'FIREWALL_ADAPTER_ASSOCIATION_SOURCE'}
    foreach ($record in @($filter,$reverse)) {
        foreach ($key in @('runId','scopeRef','scopeKind','policyStore')) {
            if ((Get-WinSecContractField $record.context $key) -cne (Get-WinSecContractField $Rule.context $key)) {$out.reason='ASSOCIATION_CONTEXT_MISMATCH';return $out}
        }
    }
    if ($null -eq $Proof) {$out.reason='ASSOCIATION_PROOF_REQUIRED';return $out}
    Assert-WinSecFirewallAdapterKeys $Proof @('runId','scopeRef','policyStore','forwardMethod','reverseMethod','ruleSourceRef','ruleRecordRef','filterSourceRef','filterRecordRef','reverseSourceRef','reverseRecordRef')
    $expected=@{runId=$Rule.context.runId;scopeRef=$Rule.context.scopeRef;policyStore=$Rule.context.policyStore;
        forwardMethod='AssociatedNetFirewallRule';reverseMethod=$reverseMethods[$filter.source];ruleSourceRef=$Rule.context.sourceRef;
        ruleRecordRef=$Rule.context.recordRef;filterSourceRef=$filter.context.sourceRef;filterRecordRef=$filter.context.recordRef;
        reverseSourceRef=$reverse.context.sourceRef;reverseRecordRef=$reverse.context.recordRef}
    foreach ($key in $expected.Keys) {
        $actual=Get-WinSecContractField $Proof $key
        if ($actual -isnot [string] -or $actual -cne $expected[$key]) {$out.reason='ASSOCIATION_PROOF_MISMATCH';return $out}
    }
    # A reverse query cannot reuse the input query/record as its own proof.
    if ($Rule.context.sourceRef -ceq $reverse.context.sourceRef) {$out.reason='REVERSE_QUERY_NOT_DISTINCT';return $out}
    if ($filter.context.sourceRef -ceq $Rule.context.sourceRef -or $filter.context.sourceRef -ceq $reverse.context.sourceRef) {
        $out.reason='ASSOCIATION_QUERIES_NOT_DISTINCT';return $out
    }
    foreach ($name in @('Name','PolicyStoreSourceType','PolicyStoreSource')) {
        $a=Get-WinSecContractField $Rule.fields $name;$b=Get-WinSecContractField $reverse.fields $name
        if ($null -eq $a -or $null -eq $b -or $a.availability -cne 'COLLECTED' -or $b.availability -cne 'COLLECTED' -or
            $null -eq $a.value -or $null -eq $b.value -or $a.value -isnot [string] -or $a.value.Length -eq 0 -or
            $a.representationRef -cne $b.representationRef -or -not [string]::Equals(
                (ConvertTo-WinSecV3CanonicalJson $a.value),(ConvertTo-WinSecV3CanonicalJson $b.value),[StringComparison]::Ordinal)) {
            $out.reason='REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN';return $out
        }
        if ($name -cne 'PolicyStoreSourceType' -and (Get-WinSecContractField $Rule.representations $a.representationRef).nativeType -cne 'System.String') {
            $out.reason='REVERSE_IDENTITY_OR_ORIGIN_UNPROVEN';return $out
        }
    }
    $id=Get-WinSecContractField $filter.fields 'InstanceID'
    if ($null -eq $id -or $id.availability -cne 'COLLECTED' -or $id.value -isnot [string] -or $id.value.Length -eq 0 -or
        (Get-WinSecContractField $filter.representations $id.representationRef).nativeType -cne 'System.String') {
        $out.reason='FILTER_IDENTITY_UNAVAILABLE';return $out
    }
    $out.consistent=$true;$out.reason='CALLER_ASSOCIATION_CONSISTENT_NOT_ATTESTED'
    return $out
}
