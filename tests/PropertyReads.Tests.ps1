# Exercise actual shared helpers and three collector bodies using synthetic provider doubles.
[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $result=& (Get-Module WinSecAnalyzer) {
        $checks=New-Object 'Collections.Generic.List[string]'
        function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
        function Fails {param([scriptblock]$Action,[string]$Expected)
            $message=$null;try {$null=& $Action} catch {$message=$_.Exception.Message}
            Check ($message -ceq $Expected) ('EXPLICIT_FAILURE_'+$Expected+' actual='+$message)
        }
        function Get-CimInstance {throw 'Native CIM forbidden'}
        $script:propertyReadMode='success';$script:propertyReads=0;$script:failurePath=$null
        $script:propertySources=(Get-Content -LiteralPath (Join-Path $script:WinSecRoot 'tools/registry-pilot-definitions.json') -Raw | ConvertFrom-Json).sources
        $script:propertyRecord=[pscustomobject][ordered]@{falseValue=$false;zero=[int]0;nullValue=$null;empty=@();single=@('ONE');multiple=@('A','B');future='SYNTHETIC_FUTURE'}
        $script:propertyRecord | Add-Member ScriptProperty forbidden {throw 'SYNTHETIC_FORBIDDEN_GETTER_VALUE'}
        $script:propertyRecord | Add-Member ScriptProperty providerNull {return $null}
        function Test-Path {
            [CmdletBinding()]param([string]$LiteralPath)
            if (-not $LiteralPath.StartsWith('HKLM:',[StringComparison]::OrdinalIgnoreCase)) {throw 'Unexpected source in registry double'}
            if ($script:propertyReadMode -eq 'path-denied') {throw 'SYNTHETIC_EXISTENCE_DENIED'}
            if ($script:propertyReadMode -eq 'path-nonterminating') {Write-Error 'SYNTHETIC_EXISTENCE_DENIED';return $false}
            return $script:propertyReadMode -ne 'missing'
        }
        function Get-ItemProperty {
            [CmdletBinding()]param([string]$LiteralPath)
            $script:propertyReads++
            if ($script:propertyReadMode -eq 'query-denied') {throw 'SYNTHETIC_QUERY_DENIED'}
            if ($script:propertyReadMode -eq 'collector') {
                $source=@($script:propertySources | Where-Object {$_.path -ceq $LiteralPath})[0]
                $values=[ordered]@{};foreach ($name in $source.valueNames) {$values[$name]=[int]1}
                $record=[pscustomobject]$values
                if ($LiteralPath -ceq $script:failurePath) {
                    $field=$source.valueNames[0];$record.PSObject.Properties.Remove($field)
                    $record | Add-Member -MemberType ScriptProperty -Name $field -Value {throw 'SYNTHETIC_PRIVATE_GETTER_ERROR'}
                }
                return $record
            }
            return $script:propertyRecord
        }
        $selected=@('falseValue','zero','nullValue','empty','single','multiple','future','absentValue')
        $saved=Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' $selected
        Check ($saved.exists -and $saved.values.Count -eq 7 -and -not $saved.values.Contains('absentValue')) 'ALLOWLIST_AND_ABSENCE'
        Check ($saved.values.falseValue -is [bool] -and -not $saved.values.falseValue -and $saved.values.zero -eq 0) 'FALSE_ZERO_UNCHANGED'
        Check ($saved.values.Contains('nullValue') -and $null -eq $saved.values.nullValue) 'PROVIDER_NULL_REMAINS_PRESENT'
        Check ($saved.values.empty -is [array] -and $saved.values.empty.Count -eq 0 -and $saved.values.single -is [array] -and $saved.values.single.Count -eq 1 -and $saved.values.multiple.Count -eq 2) 'REGISTRY_ARRAY_SHAPES'
        Check ($saved.values.future -ceq 'SYNTHETIC_FUTURE') 'UNKNOWN_LITERAL_UNCHANGED'
        Fails {Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' @('forbidden')} 'REGISTRY_PROPERTY_READ_FAILED: forbidden'
        Fails {Select-WinSecProperties $script:propertyRecord @('forbidden')} 'PROPERTY_READ_FAILED: forbidden'
        $nullGetter=Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' @('providerNull')
        Check ($nullGetter.values.Contains('providerNull') -and $null -eq $nullGetter.values.providerNull) 'NULL_FROM_SUCCESSFUL_GETTER_IS_PRESERVED'
        $script:propertyReadMode='missing';$script:propertyReads=0
        $missing=Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' $selected
        Check (-not $missing.exists -and $missing.values.Count -eq 0 -and $script:propertyReads -eq 0) 'MISSING_KEY_IS_NOT_QUERIED_OR_DEFAULTED'
        $script:propertyReadMode='path-denied'
        Fails {Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' $selected} 'SYNTHETIC_EXISTENCE_DENIED'
        $script:propertyReadMode='path-nonterminating';$oldPreference=$ErrorActionPreference
        try {
            $ErrorActionPreference='Continue'
            Fails {Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' $selected} 'SYNTHETIC_EXISTENCE_DENIED'
        } finally {$ErrorActionPreference=$oldPreference}
        $script:propertyReadMode='query-denied'
        Fails {Get-WinSecRegistryValues 'HKLM:\SYNTHETIC_PROPERTY_READ_TEST' $selected} 'SYNTHETIC_QUERY_DENIED'
        $script:propertyReadMode='success'
        $object=Select-WinSecProperties $script:propertyRecord $selected
        Check ($object.Contains('nullValue') -and $null -eq $object.nullValue -and -not $object.Contains('absentValue')) 'SELECTION_NULL_ABSENCE'
        Check ($object.empty -is [array] -and $object.empty.Count -eq 0 -and $object.single -is [array] -and $object.single.Count -eq 1) 'SELECTION_ARRAY_SHAPES'
        $special=[pscustomobject]@{enum=[DayOfWeek]::Monday;date=[datetime]::Parse('2020-01-01T00:00:00Z',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)}
        $legacy=Select-WinSecProperties $special @('enum','date')
        Check ($legacy.enum -ceq 'Monday' -and $legacy.date -ceq '2020-01-01T00:00:00.0000000Z') 'LEGACY_ENUM_DATE_CONVERSION_PRESERVED'
        foreach ($collector in @('UAC','SmartScreen','SystemHardening')) {
            $sources=@($script:propertySources | Where-Object {$_.collector -ceq $collector})
            foreach ($source in $sources) {
                $script:propertyReadMode='collector';$script:failurePath=$source.path;$script:propertyReads=0
                $payload=& ('Get-WinSec'+$collector+'Evidence')
                $expected=if ($sources[0].id -ceq $source.id) {'ERROR'} else {'PARTIAL'}
                Check ($payload.status -ceq $expected -and $payload.warnings.Count -gt 0) ('GETTER_FAILURE_STATUS_'+$source.id)
                Check (($payload.warnings -join ' ').Contains('REGISTRY_PROPERTY_READ_FAILED') -and -not ($payload.warnings -join ' ').Contains('SYNTHETIC_PRIVATE_GETTER_ERROR')) ('SAFE_DIAGNOSTIC_'+$source.id)
                Check (-not $payload.data.Contains($source.dataProperty)) ('FAILED_GETTER_IS_NOT_REPORTED_AS_NULL_'+$source.id)
                # Existing single-try collector layout still skips later sources.
                # This is a limitation to review, not independent subsource isolation.
            }
        }
        @{checks=$checks.Count;cases=@($checks.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);
            nativeQueries=$false;actualCollectorBodiesExecuted=3;syntheticSources=9;writerEnabled=$false}
    }
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6))}
    Write-Output ('PASS: '+$result.checks+' shared property reading checks; '+$result.runtime)
} finally {Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue}
