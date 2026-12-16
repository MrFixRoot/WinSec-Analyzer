# Inactive FIELD_REPRESENTATION_ONLY proof. Not loaded by WinSec, not a writer,
# not a replacement for envelope/provenance validation of evidence formats 1/2.
function Get-WinSecRepresentationProposalSchema {
    $descriptor=@{type='object';required=@('encoding','nativeType','shape');additionalProperties=$false;properties=@{
        encoding=@{enum=@('LITERAL','INTEGER','ENUM')};nativeType=@{type=@('string','null')}
        shape=@{enum=@('NULL','SCALAR','ARRAY')};underlyingType=@{enum=@('UInt16','UInt32')}
        flags=@{type='boolean'};members=@{type='object';propertyNames=@{pattern='^[A-Za-z_][A-Za-z0-9_]*$'};additionalProperties=@{type='string';pattern='^(0|[1-9][0-9]*)$'}}
    }}
    $field=@{type='object';required=@('availability','quality','reason');additionalProperties=$false;properties=@{
        availability=@{enum=@('COLLECTED','ABSENT','QUERY_FAILED')};quality=@{enum=@('COMPLETE','UNKNOWN','UNINTERPRETED')};reason=@{enum=@('NATIVE_PROPERTY_ABSENT','SOURCE_QUERY_FAILED','NATIVE_GETTER_FAILED','VALUE_REPORTED','PROVIDER_RETURNED_NULL','INTERPRETATION_NOT_REQUIRED_FOR_PROJECTION')}
        representationRef=@{type='string';pattern='^r[0-9a-f]{64}$'}
        value=@{anyOf=@(@{type=@('string','boolean','null')},@{type='array';items=@{type=@('string','null')}})}
    }}
    return @{type='object';required=@('schemaVersion','contractVersion','proposalOnly','proposalScope','context','source','representations','fields');additionalProperties=$false;properties=@{
        schemaVersion=@{const='3'};contractVersion=@{const='3.0.0-proposal.1'};proposalOnly=@{const=$true};proposalScope=@{const='FIELD_REPRESENTATION_ONLY'}
        source=@{enum=@('fwProfiles','fwRules','fwPorts','fwAddresses','fwApplication','fwService')}
        context=@{type='object';required=@('runId','sourceRef','policyStore','definitionId');additionalProperties=$false;properties=@{runId=@{type='string';minLength=1};sourceRef=@{type='string';minLength=1};definitionId=@{type='string';minLength=1};policyStore=@{enum=@('ActiveStore','PersistentStore')}}}
        representations=@{type='object';propertyNames=@{pattern='^r[0-9a-f]{64}$'};additionalProperties=$descriptor}
        fields=@{type='object';additionalProperties=$field}
    }}
}

function Get-WinSecProposedRepresentationRef {
    param($Descriptor)
    function Order-Descriptor {
        param($Node)
        if ($Node -is [Collections.IDictionary] -or $Node -is [pscustomobject]) {
            [string[]]$keys=@(Get-WinSecContractNames $Node);[Array]::Sort($keys,[StringComparer]::Ordinal)
            $orderedNode=[ordered]@{}
            foreach ($key in $keys) {$orderedNode[$key]=Order-Descriptor (Get-WinSecContractField $Node $key)}
            return $orderedNode
        }
        return $Node
    }
    $ordered=Order-Descriptor $Descriptor
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $ordered -Depth 20 -Compress))
    $hash=[Security.Cryptography.SHA256]::Create()
    try {return ('r'+[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant())} finally {$hash.Dispose()}
}

function Get-WinSecProposedInteger {
    param([string]$Value,[string]$NativeType)
    # Fixed built-in conversions only. Never resolve a type named in a document.
    try {
        switch -Exact ($NativeType) {
            'System.Byte' {return [byte]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.SByte' {return [sbyte]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.Int16' {return [int16]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.UInt16' {return [uint16]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.Int32' {return [int32]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.UInt32' {return [uint32]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.Int64' {return [int64]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            'System.UInt64' {return [uint64]::Parse($Value,[Globalization.CultureInfo]::InvariantCulture)}
            default {throw 'Unsupported'}
        }
    } catch {throw 'PROPOSAL_INTEGER_TYPE_OR_RANGE'}
}

function Format-WinSecProposedEnum {
    param([string]$Code,$Descriptor)
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $members=New-Object 'Collections.Generic.List[object]'
    foreach ($name in @(Get-WinSecContractNames $Descriptor.members)) {
        $number=[uint64](Get-WinSecContractField $Descriptor.members $name)
        if (-not $seen.Add($number.ToString([Globalization.CultureInfo]::InvariantCulture))) {throw 'PROPOSAL_ENUM_ALIASES_UNVERIFIED'}
        [void]$members.Add(@{name=$name;number=$number})
    }
    $number=[uint64]$Code
    foreach ($member in $members) {if ($member.number -eq $number) {return $member.name}}
    if (-not $Descriptor.flags) {return $Code}
    $remaining=$number;$names=New-Object 'Collections.Generic.List[string]'
    foreach ($member in @($members.ToArray() | Sort-Object -Property @{Expression={[uint64]$_.number};Descending=$true})) {
        if ($member.number -ne 0 -and ($remaining -band $member.number) -eq $member.number) {
            $remaining=$remaining -bxor $member.number;[void]$names.Add($member.name)
        }
    }
    if ($remaining -ne 0 -or $names.Count -eq 0) {return $Code}
    $names.Reverse();return ($names.ToArray() -join ', ')
}

function ConvertTo-WinSecRepresentationProposal {
    param($Record,[string]$Source,[string[]]$Fields,$Context,[switch]$QueryFailed)
    $representations=[ordered]@{};$fieldsOut=[ordered]@{}
    foreach ($field in @($Fields | Sort-Object)) {
        Assert-WinSecFirewallLabField $Source $field
        if ($fieldsOut.Contains($field)) {throw 'PROPOSAL_DUPLICATE_FIELD'}
        $state=[ordered]@{availability='ABSENT';quality='UNKNOWN';reason='NATIVE_PROPERTY_ABSENT'}
        $fieldsOut[$field]=$state
        if ($QueryFailed) {$state.availability='QUERY_FAILED';$state.reason='SOURCE_QUERY_FAILED';continue}
        if ($null -eq $Record) {throw 'PROPOSAL_RECORD_MISSING'}
        $names=if ($Record -is [Collections.IDictionary]) {@($Record.Keys)} else {@($Record.PSObject.Properties.Name)}
        if (-not (Test-WinSecFirewallLabToken $names $field)) {continue}
        try {
            if ($Record -is [Collections.IDictionary]) {$native=$Record[$field]}
            else {$native=$Record.PSObject.Properties[$field].get_Value()}
        } catch {$state.availability='QUERY_FAILED';$state.reason='NATIVE_GETTER_FAILED';continue}
        if ($native -is [Enum] -and [Enum]::GetUnderlyingType($native.GetType()).Name -cnotin @('UInt16','UInt32')) {throw 'PROPOSAL_ENUM_WIDTH_PENDING'}
        # Read the original getter once; the existing transport sees only this copy.
        $copy=[pscustomobject]@{};$copy | Add-Member -NotePropertyName $field -NotePropertyValue $native
        $transport=ConvertTo-WinSecFirewallLabValue $copy $Source $field
        $descriptor=[ordered]@{encoding='LITERAL';nativeType=$transport.nativeType;shape=$transport.shape}
        $value=$transport.value
        $state.availability='COLLECTED';$state.quality='COMPLETE';$state.reason='VALUE_REPORTED'
        if ($transport.presence -ceq 'NULL') {$state.quality='UNINTERPRETED';$state.reason='PROVIDER_RETURNED_NULL'}
        elseif ($native -is [Enum]) {
            $underlying=[Enum]::GetUnderlyingType($native.GetType()).Name
            if ($underlying -cnotin @('UInt16','UInt32')) {throw 'PROPOSAL_ENUM_WIDTH_PENDING'}
            $descriptor.encoding='ENUM';$descriptor.underlyingType=$underlying
            $descriptor.flags=$native.GetType().IsDefined([FlagsAttribute],$false);$descriptor.members=[ordered]@{}
            foreach ($name in @([Enum]::GetNames($native.GetType()) | Sort-Object)) {
                if ($descriptor.members.Contains($name)) {throw 'PROPOSAL_ENUM_MEMBER_CASE_COLLISION'}
                $descriptor.members[$name]=[Convert]::ToUInt64([Enum]::Parse($native.GetType(),$name)).ToString([Globalization.CultureInfo]::InvariantCulture)
            }
            $value=[Convert]::ToUInt64($native).ToString([Globalization.CultureInfo]::InvariantCulture)
            $state.quality='UNINTERPRETED';$state.reason='INTERPRETATION_NOT_REQUIRED_FOR_PROJECTION'
        } elseif ($null -ne $native -and $native -isnot [array] -and $native -isnot [string] -and $native -isnot [bool]) {
            $descriptor.encoding='INTEGER';$value=$native.ToString([Globalization.CultureInfo]::InvariantCulture)
        } elseif ($native -is [array]) {
            # The pilot supports string/null arrays. Future heterogeneous numeric,
            # enum or nested arrays need a reviewed element-representation model.
            foreach ($item in $native) {if ($null -ne $item -and $item -isnot [string]) {throw 'PROPOSAL_ARRAY_ELEMENTS_PENDING'}}
        }
        if ($Source -ceq 'fwRules' -and $field -ceq 'Profile' -and $null -ne $native -and $native -isnot [Enum]) {
            $state.quality='UNINTERPRETED';$state.reason='INTERPRETATION_NOT_REQUIRED_FOR_PROJECTION'
        }
        $ref=Get-WinSecProposedRepresentationRef $descriptor
        if (-not $representations.Contains($ref)) {$representations[$ref]=$descriptor}
        $state.representationRef=$ref;$state.value=$value
    }
    return [pscustomobject]@{schemaVersion='3';contractVersion='3.0.0-proposal.1';proposalOnly=$true;proposalScope='FIELD_REPRESENTATION_ONLY';context=$Context;source=$Source;representations=$representations;fields=$fieldsOut}
}

function Assert-WinSecRepresentationProposal {
    param($Document,$ExpectedContext)
    $schema=Get-WinSecRepresentationProposalSchema
    $issues=New-Object 'Collections.Generic.List[object]'
    Invoke-WinSecSchemaNode $Document $schema '!representation-proposal' @{Documents=@{}} $issues
    if ($issues.Count) {throw 'PROPOSAL_SCHEMA_INVALID'}
    foreach ($name in @('runId','sourceRef','policyStore','definitionId')) {
        $expected=Get-WinSecContractField $ExpectedContext $name
        if ([string]::IsNullOrEmpty($expected) -or -not [string]::Equals((Get-WinSecContractField $Document.context $name),$expected,[StringComparison]::Ordinal)) {throw 'PROPOSAL_CONTEXT_MISMATCH'}
    }
    if (-not [string]::Equals($Document.source,$Document.context.definitionId,[StringComparison]::Ordinal)) {throw 'PROPOSAL_SOURCE_DEFINITION_MISMATCH'}
    $used=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($ref in @(Get-WinSecContractNames $Document.representations)) {
        $descriptor=Get-WinSecContractField $Document.representations $ref
        if (-not [string]::Equals($ref,(Get-WinSecProposedRepresentationRef $descriptor),[StringComparison]::Ordinal)) {throw 'PROPOSAL_DESCRIPTOR_HASH_MISMATCH'}
        $keys=@(Get-WinSecContractNames $descriptor)
        if ($descriptor.encoding -ceq 'ENUM') {
            if ($descriptor.shape -cne 'SCALAR' -or $keys -cnotcontains 'underlyingType' -or $keys -cnotcontains 'flags' -or $keys -cnotcontains 'members' -or [string]::IsNullOrEmpty($descriptor.nativeType)) {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
            foreach ($name in @(Get-WinSecContractNames $descriptor.members)) {
                if (-not [regex]::IsMatch($name,'\A[A-Za-z_][A-Za-z0-9_]*\z') -or -not [regex]::IsMatch((Get-WinSecContractField $descriptor.members $name),'\A(?:0|[1-9][0-9]*)\z')) {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
                $null=Get-WinSecProposedInteger (Get-WinSecContractField $descriptor.members $name) ('System.'+$descriptor.underlyingType)
            }
        } else {
            if ($keys -ccontains 'members' -or $keys -ccontains 'flags' -or $keys -ccontains 'underlyingType') {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
            if ($descriptor.encoding -ceq 'LITERAL' -and $null -ne $descriptor.nativeType -and -not (Test-WinSecFirewallLabToken @('System.String','System.Boolean','System.String[]','System.Object[]') $descriptor.nativeType)) {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
            if ($descriptor.encoding -ceq 'INTEGER' -and -not (Test-WinSecFirewallLabToken @('System.Byte','System.SByte','System.Int16','System.UInt16','System.Int32','System.UInt32','System.Int64','System.UInt64') $descriptor.nativeType)) {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
        }
    }
    foreach ($name in @(Get-WinSecContractNames $Document.fields)) {
        Assert-WinSecFirewallLabField $Document.source $name
        $field=Get-WinSecContractField $Document.fields $name;$keys=@(Get-WinSecContractNames $field)
        if ($field.availability -cne 'COLLECTED') {
            if ($keys -ccontains 'value' -or $keys -ccontains 'representationRef' -or $field.quality -cne 'UNKNOWN' -or
                ($field.availability -ceq 'ABSENT' -and $field.reason -cne 'NATIVE_PROPERTY_ABSENT') -or
                ($field.availability -ceq 'QUERY_FAILED' -and $field.reason -cnotin @('NATIVE_GETTER_FAILED','SOURCE_QUERY_FAILED'))) {throw 'PROPOSAL_PRESENCE_INVALID'}
            continue
        }
        if ($keys -cnotcontains 'value' -or $keys -cnotcontains 'representationRef' -or $field.quality -ceq 'UNKNOWN') {throw 'PROPOSAL_PRESENCE_INVALID'}
        if (-not (Test-WinSecFirewallLabToken @(Get-WinSecContractNames $Document.representations) $field.representationRef)) {throw 'PROPOSAL_REPRESENTATION_MISSING'}
        [void]$used.Add($field.representationRef)
        $descriptor=Get-WinSecContractField $Document.representations $field.representationRef
        $value=Get-WinSecContractField $field 'value'
        if ($descriptor.encoding -ceq 'ENUM' -or $descriptor.encoding -ceq 'INTEGER') {
            if ($descriptor.shape -cne 'SCALAR' -or $value -isnot [string] -or -not [regex]::IsMatch($value,'\A(?:0|-?[1-9][0-9]*)\z')) {throw 'PROPOSAL_NUMERIC_ENCODING_INVALID'}
            $type=if ($descriptor.encoding -ceq 'ENUM') {'System.'+$descriptor.underlyingType} else {$descriptor.nativeType}
            $null=Get-WinSecProposedInteger $value $type
            if ($descriptor.encoding -ceq 'ENUM' -and $field.quality -cne 'UNINTERPRETED') {throw 'PROPOSAL_ENUM_QUALITY_INVALID'}
        } elseif ($descriptor.shape -ceq 'NULL') {
            if ($null -ne $value -or $null -ne $descriptor.nativeType -or $field.reason -cne 'PROVIDER_RETURNED_NULL' -or $field.quality -cne 'UNINTERPRETED') {throw 'PROPOSAL_NULL_POLICY_INVALID'}
        } elseif ($descriptor.shape -ceq 'ARRAY') {
            if ($value -isnot [array] -or $descriptor.nativeType -cnotin @('System.String[]','System.Object[]')) {throw 'PROPOSAL_SHAPE_INVALID'}
        } elseif ($descriptor.shape -ceq 'SCALAR') {
            if (-not (($descriptor.nativeType -ceq 'System.String' -and $value -is [string]) -or ($descriptor.nativeType -ceq 'System.Boolean' -and $value -is [bool]))) {throw 'PROPOSAL_LITERAL_TYPE_INVALID'}
        } else {throw 'PROPOSAL_DESCRIPTOR_INVALID'}
    }
    if ($used.Count -ne @(Get-WinSecContractNames $Document.representations).Count) {throw 'PROPOSAL_UNUSED_DESCRIPTOR'}
}

function Read-WinSecRepresentationProposal {
    param([string]$Json,[string]$ExpectedSha256,$ExpectedContext)
    $hash=[Security.Cryptography.SHA256]::Create()
    try {$actual=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Json))).Replace('-','').ToLowerInvariant()} finally {$hash.Dispose()}
    if (-not [string]::Equals($actual,$ExpectedSha256,[StringComparison]::Ordinal)) {throw 'PROPOSAL_DOCUMENT_HASH_MISMATCH'}
    $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'}
    $doc=ConvertFrom-Json -InputObject $Json @options -ErrorAction Stop
    Assert-WinSecRepresentationProposal $doc $ExpectedContext
    return $doc
}

function ConvertFrom-WinSecRepresentationProposal {
    param($Document,$ExpectedContext,[string[]]$LegacyFields)
    Assert-WinSecRepresentationProposal $Document $ExpectedContext
    $record=[ordered]@{}
    foreach ($name in @(Get-WinSecContractNames $Document.fields)) {
        if (-not (Test-WinSecFirewallLabToken $LegacyFields $name)) {throw 'PROPOSAL_LEGACY_FIELD_UNMAPPED'}
        $field=Get-WinSecContractField $Document.fields $name
        if ($field.availability -ceq 'QUERY_FAILED') {throw 'PROPOSAL_SOURCE_UNAVAILABLE'}
        if ($field.availability -cne 'COLLECTED') {continue}
        $descriptor=Get-WinSecContractField $Document.representations $field.representationRef
        $value=Get-WinSecContractField $field 'value'
        if ($descriptor.encoding -ceq 'ENUM') {$record[$name]=Format-WinSecProposedEnum $value $descriptor}
        elseif ($descriptor.encoding -ceq 'INTEGER') {$record[$name]=Get-WinSecProposedInteger $value $descriptor.nativeType}
        else {$record[$name]=$value}
    }
    return $record
}

function Get-WinSecProposedProfileMeaning {
    param($Document,$ExpectedContext)
    Assert-WinSecRepresentationProposal $Document $ExpectedContext
    if ($Document.source -cne 'fwRules') {throw 'PROPOSAL_NOT_RULE_PROFILE'}
    $field=Get-WinSecContractField $Document.fields 'Profile'
    $result=@{knownProfiles=@();unknownBits=$null;state='UNINTERPRETED'}
    if ($null -eq $field -or $field.availability -cne 'COLLECTED') {return $result}
    $descriptor=Get-WinSecContractField $Document.representations $field.representationRef
    if ($descriptor.encoding -cne 'ENUM' -or $descriptor.underlyingType -cne 'UInt16' -or -not $descriptor.flags) {return $result}
    foreach ($pair in @(@('Any','0'),@('Domain','1'),@('Private','2'),@('Public','4'),@('NotApplicable','65535'))) {
        if (-not [string]::Equals((Get-WinSecContractField $descriptor.members $pair[0]),$pair[1],[StringComparison]::Ordinal)) {return $result}
    }
    $code=[uint16]$field.value
    if ($code -eq 65535) {$result.state='NOT_APPLICABLE';return $result}
    if ($code -eq 0) {$result.knownProfiles=@('Any');$result.unknownBits='0';$result.state='INTERPRETED';return $result}
    $result.knownProfiles=@(foreach ($pair in @(@('Domain',1),@('Private',2),@('Public',4))) {if (($code -band $pair[1]) -ne 0) {$pair[0]}})
    $result.unknownBits=([uint16]($code -band 65528)).ToString([Globalization.CultureInfo]::InvariantCulture)
    if ($result.unknownBits -ceq '0') {$result.state='INTERPRETED'}
    return $result
}
