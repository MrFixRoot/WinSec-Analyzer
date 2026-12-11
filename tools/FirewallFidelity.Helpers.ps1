# Laboratory-only, in-memory lossless transport. Not evidence format 2, not loaded
# by WinSec, and never a writer. No provider calls or dynamic type activation.
function Test-WinSecFirewallLabToken {
    param([string[]]$Tokens,[string]$Value)
    foreach ($token in $Tokens) {if ([string]::Equals($token,$Value,[StringComparison]::Ordinal)) {return $true}}
    return $false
}

function Assert-WinSecFirewallLabField {
    param([string]$Source,[string]$Field)
    $allowed=@{
        fwProfiles=@('Name','Enabled','DefaultInboundAction','DefaultOutboundAction','AllowInboundRules','AllowLocalFirewallRules','AllowLocalIPsecRules','NotifyOnListen','LogFileName','LogMaxSizeKilobytes','LogAllowed','LogBlocked')
        fwRules=@('Name','DisplayName','Enabled','Direction','Action','Profile','RuleGroup','Service','PolicyStoreSourceType','PolicyStoreSource','EdgeTraversalPolicy','PrimaryStatus','EnforcementStatus')
        fwPorts=@('InstanceID','Protocol','LocalPort','RemotePort','IcmpType','DynamicTarget')
        fwAddresses=@('InstanceID','LocalAddress','RemoteAddress')
        fwApplication=@('InstanceID','Program','Package')
        fwService=@('InstanceID','Service')
    }
    if (-not (Test-WinSecFirewallLabToken @($allowed.Keys) $Source) -or
        -not (Test-WinSecFirewallLabToken $allowed[$Source] $Field)) {throw 'LAB_FIELD_NOT_ALLOWLISTED'}
}

function Test-WinSecFirewallProfileEnum {
    param([type]$Type)
    if (-not $Type.IsEnum -or [Enum]::GetUnderlyingType($Type) -ne [uint16] -or
        -not $Type.IsDefined([FlagsAttribute],$false)) {return $false}
    $expected=@{Any=0;Domain=1;Private=2;Public=4;NotApplicable=65535}
    if ([Enum]::GetNames($Type).Count -ne $expected.Count) {return $false}
    foreach ($name in [Enum]::GetNames($Type)) {
        if (-not (Test-WinSecFirewallLabToken @($expected.Keys) $name) -or [uint16][Enum]::Parse($Type,$name) -ne $expected[$name]) {return $false}
    }
    return $true
}

function ConvertTo-WinSecFirewallLabValue {
    param($Record,[string]$Source,[string]$Field)
    Assert-WinSecFirewallLabField $Source $Field
    $dto=[ordered]@{labFormat='WINSEC_FIREWALL_VALUE_1';source=$Source;field=$Field;presence='ABSENT';shape='ABSENT';nativeType=$null;enumNumber=$null;enumContract=$null}
    if ($Record -is [Collections.IDictionary]) {
        $present=Test-WinSecFirewallLabToken @($Record.Keys) $Field
        $value=$Record[$Field]
    } else {
        $property=$Record.PSObject.Properties[$Field]
        $present=$null -ne $property -and [string]::Equals($property.Name,$Field,[StringComparison]::Ordinal)
        $value=$null
        if ($present) {
            # Explicit accessor exposes a failing adapted/script getter. Property
            # syntax can suppress that exception and turn a failure into null.
            try {$value=$property.get_Value()} catch {throw 'LAB_PROPERTY_READ_FAILED'}
        }
    }
    if (-not $present) {return [pscustomobject]$dto}
    $dto.presence='NULL';$dto.shape='NULL';$dto.value=$null
    if ($null -eq $value) {return [pscustomobject]$dto}
    $dto.presence='VALUE';$dto.shape='SCALAR';$dto.nativeType=$value.GetType().FullName
    if ($value -is [array]) {
        if ($value.Rank -ne 1) {throw 'LAB_MULTIDIMENSIONAL_ARRAY_UNSUPPORTED'}
        $dto.shape='ARRAY'
        $items=New-Object 'Collections.Generic.List[object]'
        foreach ($item in $value) {
            # Nested arrays, enums in arrays and provider graphs require a separate contract.
            if ($null -ne $item -and -not ($item -is [string] -or $item -is [bool] -or
                $item -is [byte] -or $item -is [sbyte] -or $item -is [int16] -or $item -is [uint16] -or
                $item -is [int32] -or $item -is [uint32] -or $item -is [int64] -or $item -is [uint64])) {throw 'LAB_VALUE_TYPE_UNSUPPORTED'}
            [void]$items.Add($item)
        }
        $dto.value=$items.ToArray()
    } elseif ($value -is [Enum]) {
        # Enum text is the legacy value; the integral code is diagnostic, not a default.
        $dto.value=$value.ToString();$dto.enumNumber=[Convert]::ToInt64($value)
        if ($Source -ceq 'fwRules' -and $Field -ceq 'Profile' -and (Test-WinSecFirewallProfileEnum $value.GetType())) {
            $dto.enumContract='NETSECURITY_PROFILE_CDXML_V1'
        }
    } elseif ($value -is [string] -or $value -is [bool] -or
        $value -is [byte] -or $value -is [sbyte] -or $value -is [int16] -or $value -is [uint16] -or
        $value -is [int32] -or $value -is [uint32] -or $value -is [int64] -or $value -is [uint64]) {$dto.value=$value}
    else {throw 'LAB_VALUE_TYPE_UNSUPPORTED'}
    return [pscustomobject]$dto
}

function Read-WinSecFirewallLabValue {
    param([string]$Json)
    # Uses the same fail-closed schema validator as canonical readers, but a
    # distinct laboratory schema. It does not relax or extend the evidence schema.
    $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'}
    $dto=ConvertFrom-Json -InputObject $Json @options -ErrorAction Stop
    $scalar=@{type=@('string','boolean','integer','null')}
    $schema=@{type='object';required=@('labFormat','source','field','presence','shape','nativeType','enumNumber','enumContract');additionalProperties=$false;properties=@{
        labFormat=@{const='WINSEC_FIREWALL_VALUE_1'};source=@{type='string'};field=@{type='string'}
        presence=@{enum=@('ABSENT','NULL','VALUE')};shape=@{enum=@('ABSENT','NULL','SCALAR','ARRAY')}
        nativeType=@{type=@('string','null')};enumNumber=@{type=@('integer','null')}
        enumContract=@{enum=@($null,'NETSECURITY_PROFILE_CDXML_V1')}
        value=@{anyOf=@($scalar,@{type='array';items=$scalar})}
    }}
    $issues=New-Object 'Collections.Generic.List[object]'
    Invoke-WinSecSchemaNode -Value $dto -Schema $schema -SchemaFile '!laboratory' -Package @{Documents=@{}} -Issues $issues
    if ($issues.Count -gt 0) {throw 'LAB_DTO_SCHEMA_INVALID'}
    Assert-WinSecFirewallLabField $dto.source $dto.field
    $hasValue=@($dto.PSObject.Properties.Name) -ccontains 'value'
    if ($dto.presence -ceq 'ABSENT') {
        if ($hasValue -or $dto.shape -cne 'ABSENT' -or $null -ne $dto.nativeType) {throw 'LAB_DTO_PRESENCE_INVALID'}
    } elseif ($dto.presence -ceq 'NULL') {
        if (-not $hasValue -or $null -ne $dto.value -or $dto.shape -cne 'NULL' -or $null -ne $dto.nativeType) {throw 'LAB_DTO_PRESENCE_INVALID'}
    } else {
        if (-not $hasValue -or $null -eq $dto.value -or [string]::IsNullOrEmpty($dto.nativeType) -or
            $dto.shape -cnotin @('SCALAR','ARRAY') -or (($dto.value -is [array]) -ne ($dto.shape -ceq 'ARRAY'))) {throw 'LAB_DTO_SHAPE_INVALID'}
    }
    if ($null -ne $dto.enumNumber -and ($dto.shape -cne 'SCALAR' -or $dto.value -isnot [string])) {throw 'LAB_DTO_ENUM_INVALID'}
    if ($null -ne $dto.enumContract -and ($dto.source -cne 'fwRules' -or $dto.field -cne 'Profile' -or
        $null -eq $dto.enumNumber -or $dto.enumNumber -lt 0 -or $dto.enumNumber -gt 65535)) {throw 'LAB_DTO_ENUM_INVALID'}
    if ($dto.enumContract -ceq 'NETSECURITY_PROFILE_CDXML_V1') {
        $code=[int]$dto.enumNumber
        $expected=if ($code -eq 0) {'Any'} elseif ($code -eq 65535) {'NotApplicable'} elseif ($code -gt 7) {$code.ToString([Globalization.CultureInfo]::InvariantCulture)} else {
            $names=New-Object 'Collections.Generic.List[string]'
            foreach ($pair in @(@('Domain',1),@('Private',2),@('Public',4))) {if (($code -band $pair[1]) -ne 0) {[void]$names.Add($pair[0])}}
            $names.ToArray() -join ', '
        }
        if (-not [string]::Equals($dto.value,$expected,[StringComparison]::Ordinal)) {throw 'LAB_DTO_ENUM_TEXT_MISMATCH'}
    }
    if ($dto.presence -cne 'VALUE' -and ($null -ne $dto.enumNumber -or $null -ne $dto.enumContract)) {throw 'LAB_DTO_ENUM_INVALID'}
    # Type names are diagnostic only: never resolve them or instantiate a type from JSON.
    return $dto
}

function ConvertFrom-WinSecFirewallLabValue {
    param($Dto)
    $record=[ordered]@{}
    if ($Dto.presence -cne 'ABSENT') {$record[$Dto.field]=$Dto.value}
    return $record
}

function Get-WinSecFirewallLabProfileMeaning {
    param($Dto)
    if ($Dto.source -cne 'fwRules' -or $Dto.field -cne 'Profile') {throw 'LAB_NOT_RULE_PROFILE'}
    $result=@{state='PENDING';reason='NATIVE_REPRESENTATION_UNVERIFIED';profiles=@();scope='RULE_PROFILES_NOT_POLICY_STORE'}
    if ($Dto.presence -cne 'VALUE') {$result.reason='NO_PROFILE_VALUE';return $result}
    if ($Dto.enumContract -ceq 'NETSECURITY_PROFILE_CDXML_V1') {
        $code=[int]$Dto.enumNumber
        # Any=0 is a sentinel; never replace it by 7. NotApplicable is separate.
        if ($code -eq 65535) {$result.reason='NOT_APPLICABLE_SENTINEL';return $result}
        if (($code -band 65528) -ne 0) {$result.reason='UNKNOWN_PROFILE_BITS';return $result}
        $tokens=New-Object 'Collections.Generic.List[string]'
        if ($code -eq 0) {[void]$tokens.Add('Any')}
        foreach ($pair in @(@('Domain',1),@('Private',2),@('Public',4))) {if (($code -band $pair[1]) -ne 0) {[void]$tokens.Add($pair[0])}}
        $result.state='INTERPRETED';$result.reason='VERIFIED_ENUM_DECLARATION';$result.profiles=@($tokens.ToArray())
    } elseif ($null -eq $Dto.enumNumber -and $Dto.shape -ceq 'SCALAR' -and $Dto.value -is [string] -and (Test-WinSecFirewallLabToken @('Any','Domain','Private','Public') $Dto.value)) {
        $result.state='INTERPRETED';$result.reason='EXACT_SINGLE_TOKEN';$result.profiles=@($Dto.value)
    }
    # No splitting strings, bit interpretation without a matching enum declaration,
    # invented memberships for future flags, or alteration of the stored value.
    return $result
}
