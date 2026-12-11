# Validation helpers only: never loaded by WinSec and never writes canonical evidence.
function Assert-WinSecFirewallLabRuntime {
    param([version]$Version,[int]$ProcessBitness)
    if ($Version.Major -ne 5 -or $Version.Minor -ne 1 -or $ProcessBitness -ne 64) {
        throw ('LAB_REQUIRES_WINDOWS_POWERSHELL51_X64: detected PowerShell '+$Version+', '+$ProcessBitness+'-bit process. From an elevated console, invoke Windows PowerShell 5.1 x64 explicitly (System32\WindowsPowerShell\v1.0\powershell.exe; Sysnative from a 32-bit process).')
    }
}

function Assert-WinSecFirewallLabHost {
    param([switch]$AuthorizedLab,[string]$AuthorizedHost,[string]$CurrentHost)
    if (-not $AuthorizedLab) {throw 'LAB_AUTHORIZATION_REQUIRED'}
    if ([string]::IsNullOrWhiteSpace($AuthorizedHost)) {throw 'EXPLICIT_AUTHORIZED_HOST_REQUIRED'}
    if ([string]::IsNullOrWhiteSpace($CurrentHost) -or -not [string]::Equals($AuthorizedHost,$CurrentHost,[StringComparison]::OrdinalIgnoreCase)) {throw 'AUTHORIZED_HOST_MISMATCH'}
}

function Get-WinSecFirewallNativeField {
    param($Record,[string]$Name)
    if ($Record -is [System.Collections.IDictionary]) {return ,$Record[$Name]}
    $property=$Record.PSObject.Properties[$Name]
    if ($null -ne $property) {
        try {$value=$property.get_Value()} catch {throw 'LAB_PROPERTY_READ_FAILED'}
        return ,$value
    }
    return $null
}

function Get-WinSecFirewallNativeNames {
    param($Record)
    if ($Record -is [System.Collections.IDictionary]) {return @($Record.Keys)}
    return @($Record.PSObject.Properties.Name)
}

function Get-WinSecFirewallPrimitiveSize {
    param($Record,[string[]]$Fields)
    # Only primitives are serialized, never an arbitrary CIM/.NET graph.
    $safe=@{};$omitted=0
    foreach ($field in $Fields) {
        if (@(Get-WinSecFirewallNativeNames $Record) -cnotcontains $field) {continue}
        $value=Get-WinSecFirewallNativeField $Record $field
        $items=@($value)
        $converted=New-Object 'System.Collections.Generic.List[object]';$supported=$true
        foreach ($item in $items) {
            if ($null -eq $item -or $item -is [string] -or $item -is [bool] -or ($item -is [ValueType] -and $item.GetType().IsPrimitive)) {[void]$converted.Add($item)}
            elseif ($item -is [Enum]) {[void]$converted.Add($item.ToString())}
            elseif ($item -is [datetime]) {[void]$converted.Add($item.ToUniversalTime().ToString('o'))}
            else {$supported=$false}
        }
        if (-not $supported) {$omitted++;continue}
        if ($value -is [array]) {$safe[$field]=@($converted.ToArray())} else {$safe[$field]=$value}
        if ($value -is [Enum]) {$safe[$field]=$value.ToString()}
        if ($value -is [datetime]) {$safe[$field]=$value.ToUniversalTime().ToString('o')}
    }
    return @{bytes=[Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $safe -Depth 5 -Compress));complexFieldsOmitted=$omitted}
}

function Get-WinSecFirewallAssociationResult {
    param($Rule,[object[]]$Filters,[object[]]$Parents)
    if ($Filters.Count -eq 0) {return 'ASSOCIATION_ABSENT'}
    if ($Filters.Count -ne 1) {return 'ASSOCIATION_AMBIGUOUS'}
    if ($Parents.Count -eq 0) {return 'REVERSE_ASSOCIATION_ABSENT'}
    if ($Parents.Count -ne 1) {return 'REVERSE_ASSOCIATION_AMBIGUOUS'}
    $filterId=Get-WinSecFirewallNativeField $Filters[0] 'InstanceID'
    $name=Get-WinSecFirewallNativeField $Rule 'Name'
    if (-not $filterId -or -not $name) {return 'IDENTITY_UNAVAILABLE'}
    if ([string](Get-WinSecFirewallNativeField $Parents[0] 'Name') -cne [string]$name) {return 'REVERSE_IDENTITY_MISMATCH'}
    $originAvailable=$true
    foreach ($field in @('PolicyStoreSourceType','PolicyStoreSource')) {
        $a=Get-WinSecFirewallNativeField $Rule $field;$b=Get-WinSecFirewallNativeField $Parents[0] $field
        if ([string]::IsNullOrEmpty([string]$a) -or [string]::IsNullOrEmpty([string]$b)) {$originAvailable=$false}
        if ($null -ne $a -and $null -ne $b -and [string]$a -cne [string]$b) {return 'REVERSE_ORIGIN_MISMATCH'}
    }
    if (-not $originAvailable) {return 'API_ASSOCIATION_CONFIRMED_ORIGIN_UNAVAILABLE'}
    return 'API_ASSOCIATION_CONFIRMED'
}

function Get-WinSecFirewallLimitState {
    param([int]$Observed,[int]$Limit,[double]$ElapsedSeconds,[double]$TimeLimitSeconds,
        [long]$ObservedBytes=0,[long]$ByteLimit=[long]::MaxValue)
    if ($ElapsedSeconds -ge $TimeLimitSeconds) {return 'TIME_LIMIT'}
    if ($ObservedBytes -gt $ByteLimit) {return 'BYTE_LIMIT'}
    if ($Observed -gt $Limit) {return 'ITEM_LIMIT'}
    return 'WITHIN_LIMIT'
}

function Add-WinSecFirewallTypeObservation {
    param($Statistics,[string]$Source,$Record,[string[]]$Fields,$KnownValues=@{})
    if (-not $Statistics.ContainsKey($Source)) {$Statistics[$Source]=@{records=0;fields=@{};availablePropertyNames=@();declaredCimTypes=@{}}}
    $stats=$Statistics[$Source];$stats.records++
    $stats.availablePropertyNames=@(@($stats.availablePropertyNames)+@(Get-WinSecFirewallNativeNames $Record) | Sort-Object -Unique)
    $cimProperties=Get-WinSecFirewallNativeField $Record 'CimInstanceProperties'
    # Metadata already attached to returned records, never ServerName or extra values.
    foreach ($property in $cimProperties) {$stats.declaredCimTypes[[string]$property.Name]=[string]$property.CimType}
    foreach ($field in $Fields) {
        if (-not $stats.fields.ContainsKey($field)) {$stats.fields[$field]=@{present=0;absent=0;null=0;clrTypes=@{};arrayItems=0;arrayMinLength=$null;arrayMaxLength=$null;arrayRanks=@{};arrayElementTypes=@{};enumNames=@();undefinedEnumValues=0;admittedTokensObserved=@{};otherRepresentations=0}}
        $info=$stats.fields[$field]
        if (@(Get-WinSecFirewallNativeNames $Record) -cnotcontains $field) {$info.absent++;continue}
        $info.present++;$value=Get-WinSecFirewallNativeField $Record $field
        if ($null -eq $value) {$info.null++;continue}
        $type=$value.GetType().FullName
        if (-not $info.clrTypes.ContainsKey($type)) {$info.clrTypes[$type]=0};$info.clrTypes[$type]++
        if ($value -is [array]) {
            $info.arrayItems+=$value.Count
            if ($null -eq $info.arrayMinLength -or $value.Count -lt $info.arrayMinLength) {$info.arrayMinLength=$value.Count}
            if ($null -eq $info.arrayMaxLength -or $value.Count -gt $info.arrayMaxLength) {$info.arrayMaxLength=$value.Count}
            $rank=[string]$value.Rank;if (-not $info.arrayRanks.ContainsKey($rank)) {$info.arrayRanks[$rank]=0};$info.arrayRanks[$rank]++
            foreach ($item in $value) {
                $elementType=if ($null -eq $item) {'NULL'} else {$item.GetType().FullName}
                if (-not $info.arrayElementTypes.ContainsKey($elementType)) {$info.arrayElementTypes[$elementType]=0};$info.arrayElementTypes[$elementType]++
            }
        }
        if ($value -is [Enum]) {
            $info.enumNames=@([Enum]::GetNames($value.GetType()))
            if (-not [Enum]::IsDefined($value.GetType(),$value)) {$info.undefinedEnumValues++}
        }
        if ($KnownValues.ContainsKey($field)) {
            foreach ($item in @($value)) {
                $matches=@($KnownValues[$field] | Where-Object {[string]::Equals([string]$_,[string]$item,[StringComparison]::Ordinal)})
                if ($matches.Count -gt 0) {
                    $token=[string]$matches[0]
                    if (-not $info.admittedTokensObserved.ContainsKey($token)) {$info.admittedTokensObserved[$token]=0}
                    $info.admittedTokensObserved[$token]++
                } else {$info.otherRepresentations++}
            }
        }
    }
}

function Invoke-WinSecFirewallMeasuredRead {
    param([string]$Operation,[string]$PolicyStore,$Rule,$Filter,[switch]$Trace,
        [Diagnostics.Stopwatch]$Stopwatch,[double]$TimeLimitSeconds,$Measurements,[int]$MaximumResults=0)
    $timer=[Diagnostics.Stopwatch]::StartNew();$status='FAILED';$code=$null;$count=$null
    try {
        $arguments=@{Operation=$Operation;PolicyStore=$PolicyStore;Rule=$Rule;Filter=$Filter;Trace=$Trace;Stopwatch=$Stopwatch;TimeLimitSeconds=$TimeLimitSeconds}
        if ($MaximumResults -gt 0) {$records=@(Invoke-WinSecFirewallReadOperation @arguments | Select-Object -First $MaximumResults)}
        else {$records=@(Invoke-WinSecFirewallReadOperation @arguments)}
        $count=$records.Count;$status='SUCCEEDED';return $records
    } catch {$code=Get-WinSecFirewallFailureCode $_;throw}
    finally {$timer.Stop();[void]$Measurements.Add(@{operation=$Operation;policyStore=$PolicyStore;elapsedMs=$timer.Elapsed.TotalMilliseconds;status=$status;returned=$count;failureCode=$code})}
}

function Invoke-WinSecFirewallReadOperation {
    param([ValidateSet('Profiles','Rules','Ports','Addresses','Application','Service','ReversePorts','ReverseAddresses','ReverseApplication','ReverseService')][string]$Operation,
        [ValidateSet('ActiveStore','PersistentStore')][string]$PolicyStore,$Rule,$Filter,[switch]$Trace,
        [Diagnostics.Stopwatch]$Stopwatch,[double]$TimeLimitSeconds=[double]::PositiveInfinity)
    if ($null -ne $Stopwatch -and $Stopwatch.Elapsed.TotalSeconds -ge $TimeLimitSeconds) {throw [TimeoutException]::new('COOPERATIVE_TIME_LIMIT')}
    $parameters=@{PolicyStore=$PolicyStore;ErrorAction='Stop'}
    if ($Trace -and $Operation -like 'Reverse*') {$parameters.TracePolicyStore=$true}
    switch ($Operation) {
        'Profiles' {NetSecurity\Get-NetFirewallProfile @parameters}
        'Rules' {
            if ($Trace) {$parameters.TracePolicyStore=$true}
            NetSecurity\Get-NetFirewallRule @parameters
        }
        'Ports' {NetSecurity\Get-NetFirewallPortFilter @parameters -AssociatedNetFirewallRule $Rule}
        'Addresses' {NetSecurity\Get-NetFirewallAddressFilter @parameters -AssociatedNetFirewallRule $Rule}
        'Application' {NetSecurity\Get-NetFirewallApplicationFilter @parameters -AssociatedNetFirewallRule $Rule}
        'Service' {NetSecurity\Get-NetFirewallServiceFilter @parameters -AssociatedNetFirewallRule $Rule}
        'ReversePorts' {NetSecurity\Get-NetFirewallRule @parameters -AssociatedNetFirewallPortFilter $Filter}
        'ReverseAddresses' {NetSecurity\Get-NetFirewallRule @parameters -AssociatedNetFirewallAddressFilter $Filter}
        'ReverseApplication' {NetSecurity\Get-NetFirewallRule @parameters -AssociatedNetFirewallApplicationFilter $Filter}
        'ReverseService' {NetSecurity\Get-NetFirewallRule @parameters -AssociatedNetFirewallServiceFilter $Filter}
    }
}

function Get-WinSecFirewallFailureCode {
    param($Failure)
    $exception=$Failure.Exception
    while ($null -ne $exception) {
        if ($exception -is [TimeoutException]) {return 'TIME_LIMIT'}
        if ($exception -is [UnauthorizedAccessException] -or ($exception.HResult -band 0xffff) -eq 5) {return 'ACCESS_DENIED'}
        $exception=$exception.InnerException
    }
    return 'QUERY_FAILED'
}
