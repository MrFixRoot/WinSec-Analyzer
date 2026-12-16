# Pure codecs for evidence 3; no provider queries, dynamic type activation or file writes.
function Test-WinSecOrdinalMember {
    param([string[]]$Names,[string]$Name)
    foreach ($entry in $Names) {if ([string]::Equals($entry,$Name,[StringComparison]::Ordinal)) {return $true}}
    return $false
}

function ConvertTo-WinSecV3CanonicalJson {
    param($Value)
    # Values used in entity identities are physical scalars/string arrays only.
    # Escape all non-ASCII and HTML-sensitive code units identically across 5.1/7.
    $json=ConvertTo-Json -InputObject $Value -Depth 20 -Compress
    $out=New-Object Text.StringBuilder
    foreach ($character in $json.ToCharArray()) {
        $code=[int]$character
        if ($code -gt 127 -or $code -in @(38,39,60,62)) {[void]$out.Append(('\u'+$code.ToString('x4')))} else {[void]$out.Append($character)}
    }
    return $out.ToString()
}

function Assert-WinSecNativeDescriptor {
    param($Descriptor)
    $keys=@(Get-WinSecContractNames $Descriptor)
    foreach ($name in @('encoding','nativeType','shape')) {if (-not (Test-WinSecOrdinalMember $keys $name)) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}}
    if (-not (Test-WinSecOrdinalMember @('LITERAL','INTEGER','ENUM') $Descriptor.encoding)) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
    if (-not (Test-WinSecOrdinalMember @('NULL','SCALAR','ARRAY') $Descriptor.shape)) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
    $expected=@('encoding','nativeType','shape')
    if ($Descriptor.encoding -ceq 'ENUM') {
        $expected+=@('underlyingType','flags','members')
        if ($Descriptor.shape -cne 'SCALAR' -or $Descriptor.flags -isnot [bool] -or
            -not (Test-WinSecOrdinalMember @('UInt16','UInt32') $Descriptor.underlyingType) -or
            $Descriptor.nativeType -isnot [string] -or -not [regex]::IsMatch($Descriptor.nativeType,'\A[A-Za-z_][A-Za-z0-9_.+`]*\z') -or
            -not (Test-WinSecContractType $Descriptor.members 'object')) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
        $memberNames=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($name in @(Get-WinSecContractNames $Descriptor.members)) {
            $code=Get-WinSecContractField $Descriptor.members $name
            if (-not [regex]::IsMatch($name,'\A[A-Za-z_][A-Za-z0-9_]*\z') -or -not $memberNames.Add($name) -or
                $code -isnot [string] -or -not [regex]::IsMatch($code,'\A(?:0|[1-9][0-9]*)\z')) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
            $null=ConvertFrom-WinSecNativeInteger $code ('System.'+$Descriptor.underlyingType)
        }
    } elseif ($Descriptor.encoding -ceq 'INTEGER') {
        if ($Descriptor.shape -cne 'SCALAR' -or -not (Test-WinSecOrdinalMember @('System.Byte','System.SByte','System.Int16','System.UInt16','System.Int32','System.UInt32','System.Int64','System.UInt64') $Descriptor.nativeType)) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
    } else {
        $valid=($Descriptor.shape -ceq 'NULL' -and $null -eq $Descriptor.nativeType) -or
            ($Descriptor.shape -ceq 'SCALAR' -and (Test-WinSecOrdinalMember @('System.String','System.Boolean') $Descriptor.nativeType)) -or
            ($Descriptor.shape -ceq 'ARRAY' -and (Test-WinSecOrdinalMember @('System.String[]','System.Object[]') $Descriptor.nativeType))
        if (-not $valid) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
    }
    if ($keys.Count -ne $expected.Count) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}
    foreach ($key in $keys) {if (-not (Test-WinSecOrdinalMember $expected $key)) {throw 'REPRESENTATION_DESCRIPTOR_INVALID'}}
}

function Assert-WinSecNativeValue {
    param($Value,$Descriptor)
    if ($Descriptor.encoding -in @('ENUM','INTEGER')) {
        if ($Value -isnot [string] -or -not [regex]::IsMatch($Value,'\A(?:0|-?[1-9][0-9]*)\z')) {throw 'REPRESENTATION_NUMERIC_ENCODING_INVALID'}
        $type=if ($Descriptor.encoding -ceq 'ENUM') {'System.'+$Descriptor.underlyingType} else {$Descriptor.nativeType}
        $null=ConvertFrom-WinSecNativeInteger $Value $type
    } elseif ($Descriptor.shape -ceq 'NULL') {if ($null -ne $Value) {throw 'REPRESENTATION_NULL_INVALID'}}
    elseif ($Descriptor.shape -ceq 'ARRAY') {
        if ($Value -isnot [array]) {throw 'REPRESENTATION_SHAPE_INVALID'}
        foreach ($item in $Value) {if ($null -ne $item -and $item -isnot [string]) {throw 'REPRESENTATION_ARRAY_ELEMENT_INVALID'}}
    } elseif ($Descriptor.nativeType -ceq 'System.String') {if ($Value -isnot [string]) {throw 'REPRESENTATION_LITERAL_TYPE_INVALID'}}
    elseif ($Value -isnot [bool]) {throw 'REPRESENTATION_LITERAL_TYPE_INVALID'}
}

function ConvertFrom-WinSecNativeValue {
    param($Value,$Descriptor)
    Assert-WinSecNativeValue $Value $Descriptor
    if ($Descriptor.encoding -ceq 'ENUM') {return (Format-WinSecNativeEnum $Value $Descriptor)}
    if ($Descriptor.encoding -ceq 'INTEGER') {return (ConvertFrom-WinSecNativeInteger $Value $Descriptor.nativeType)}
    return ,$Value
}

function ConvertTo-WinSecNativeValue {
    param($Value,[switch]$Present)
    # Input is an already allowlisted member, not a provider object/record.
    if (-not $Present) {return @{availability='ABSENT';quality='UNKNOWN';reason='NATIVE_PROPERTY_ABSENT'}}
    $descriptor=[ordered]@{encoding='LITERAL';nativeType=$null;shape='NULL'}
    $state=@{availability='COLLECTED';quality='COMPLETE';reason='VALUE_REPORTED';value=$Value}
    if ($null -eq $Value) {$state.quality='UNINTERPRETED';$state.reason='PROVIDER_RETURNED_NULL'}
    elseif ($Value -is [Enum]) {
        $type=$Value.GetType();$base=[Enum]::GetUnderlyingType($type).Name
        if (-not (Test-WinSecOrdinalMember @('UInt16','UInt32') $base)) {throw 'REPRESENTATION_ENUM_WIDTH_UNSUPPORTED'}
        $descriptor.nativeType=$type.FullName;$descriptor.shape='SCALAR';$descriptor.encoding='ENUM'
        $descriptor.underlyingType=$base;$descriptor.flags=$type.IsDefined([FlagsAttribute],$false)
        $members=New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
        foreach ($name in [Enum]::GetNames($type)) {$members.Add($name,[Convert]::ToUInt64([Enum]::Parse($type,$name)).ToString([Globalization.CultureInfo]::InvariantCulture))}
        $descriptor.members=$members;$state.value=[Convert]::ToUInt64($Value).ToString([Globalization.CultureInfo]::InvariantCulture)
        $state.quality='UNINTERPRETED';$state.reason='INTERPRETATION_NOT_REQUIRED_FOR_PROJECTION'
    } elseif ($Value -is [array]) {$descriptor.nativeType=$Value.GetType().FullName;$descriptor.shape='ARRAY'}
    elseif ($Value -is [string] -or $Value -is [bool]) {$descriptor.nativeType=$Value.GetType().FullName;$descriptor.shape='SCALAR'}
    else {
        $type=$Value.GetType().FullName
        if (-not (Test-WinSecOrdinalMember @('System.Byte','System.SByte','System.Int16','System.UInt16','System.Int32','System.UInt32','System.Int64','System.UInt64') $type)) {throw 'REPRESENTATION_NATIVE_VALUE_TYPE_UNSUPPORTED'}
        $descriptor.nativeType=$type;$descriptor.shape='SCALAR';$descriptor.encoding='INTEGER';$state.value=$Value.ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    Assert-WinSecNativeDescriptor $descriptor;Assert-WinSecNativeValue $state.value $descriptor
    $state.representation=$descriptor;$state.representationRef=Get-WinSecRepresentationId $descriptor
    return $state
}
function Get-WinSecRepresentationId {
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


function ConvertFrom-WinSecNativeInteger {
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
    } catch {throw 'REPRESENTATION_INTEGER_TYPE_OR_RANGE'}
}


function Format-WinSecNativeEnum {
    param([string]$Code,$Descriptor)
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $members=New-Object 'Collections.Generic.List[object]'
    foreach ($name in @(Get-WinSecContractNames $Descriptor.members)) {
        $number=[uint64](Get-WinSecContractField $Descriptor.members $name)
        if (-not $seen.Add($number.ToString([Globalization.CultureInfo]::InvariantCulture))) {throw 'REPRESENTATION_ENUM_ALIASES_UNVERIFIED'}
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

