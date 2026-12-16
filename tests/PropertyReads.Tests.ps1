# Exercise shared helpers and collector bodies using synthetic provider doubles.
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
            if ($script:propertyReadMode -eq 'credential-guard') {
                if ($LiteralPath -eq $script:failurePath) {throw 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL'}
                switch ($LiteralPath) {
                    'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' {return [pscustomobject]@{EnableVirtualizationBasedSecurity=1;Locked=0}}
                    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' {return [pscustomobject]@{LsaCfgFlags=2;RunAsPPL=1}}
                    default {throw 'Unexpected Credential Guard registry source'}
                }
            }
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
                $expected=if ($sources.Count -gt 1) {'PARTIAL'} else {'ERROR'}
                Check ($payload.status -ceq $expected -and $payload.warnings.Count -gt 0) ('GETTER_FAILURE_STATUS_'+$source.id)
                Check (-not ($payload.warnings -join ' ').Contains('SYNTHETIC_PRIVATE_GETTER_ERROR')) ('SAFE_DIAGNOSTIC_'+$source.id)
                Check (-not $payload.data.Contains($source.dataProperty)) ('FAILED_GETTER_IS_NOT_REPORTED_AS_NULL_'+$source.id)
                Check ($payload.data.Count -eq ($sources.Count-1) -and $script:propertyReads -eq $sources.Count) ('INDEPENDENT_SOURCES_'+$source.id)
            }
        }
        $script:propertyReadMode='missing'
        $uac=Get-WinSecUACEvidence
        Check ($uac.status -ceq 'COMPLETED' -and -not $uac.data.policies.exists -and $uac.data.policies.values.Count -eq 0) 'UAC_ABSENT_KEY_DOES_NOT_DEFAULT_POLICY'

        $script:securityRecords=@{
            Status=[pscustomobject]@{AMRunningMode='Passive';RealTimeProtectionEnabled=$false;Unexpected='SYNTHETIC_PRIVATE_VALUE'}
            Preference=[pscustomobject]@{PUAProtection=$null;AttackSurfaceReductionRules_Ids=@('SYNTHETIC_RULE_A','SYNTHETIC_RULE_B');AttackSurfaceReductionRules_Actions=@(1);ExclusionPath=@('SYNTHETIC_PRIVATE_VALUE');ExclusionProcess=@('SYNTHETIC_PRIVATE_VALUE')}
            BitLocker=[pscustomobject]@{MountPoint='SYNTHETIC_DRIVE';EncryptionPercentage=0;KeyProtector=@(@{RecoveryPassword='SYNTHETIC_PRIVATE_VALUE'});RecoveryPassword='SYNTHETIC_PRIVATE_VALUE'}
            SecureBoot=$false
            Firmware=[pscustomobject]@{BiosFirmwareType='SYNTHETIC_UEFI';BiosSerialNumber='SYNTHETIC_PRIVATE_VALUE'}
            TPM=[pscustomobject]@{TpmPresent=$false;TpmReady=$false;OwnerAuth='SYNTHETIC_PRIVATE_VALUE'}
            DeviceGuard=[pscustomobject]@{SecurityServicesConfigured=@(1,2);SecurityServicesRunning=@(2);Unexpected='SYNTHETIC_PRIVATE_VALUE'}
        }
        $script:securityModes=@{}
        function Get-SyntheticSecurityRecord {
            param([string]$Source)
            switch ($script:securityModes[$Source]) {
                'denied' {Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL' -ErrorAction Stop}
                'unavailable' {throw [System.Management.Automation.CommandNotFoundException]::new('SYNTHETIC_PRIVATE_PROVIDER_DETAIL')}
                'empty' {return}
            }
            return $script:securityRecords[$Source]
        }
        function Get-MpComputerStatus {[CmdletBinding()]param() Get-SyntheticSecurityRecord Status}
        function Get-MpPreference {[CmdletBinding()]param() Get-SyntheticSecurityRecord Preference}
        function Get-BitLockerVolume {[CmdletBinding()]param() Get-SyntheticSecurityRecord BitLocker}
        function Confirm-SecureBootUEFI {[CmdletBinding()]param() Get-SyntheticSecurityRecord SecureBoot}
        function Get-ComputerInfo {[CmdletBinding()]param([string[]]$Property) Get-SyntheticSecurityRecord Firmware}
        function Get-Tpm {[CmdletBinding()]param() Get-SyntheticSecurityRecord TPM}
        function Get-CimInstance {
            [CmdletBinding()]param([string]$Namespace,[string]$ClassName)
            if ($Namespace -cne 'root\Microsoft\Windows\DeviceGuard' -or $ClassName -cne 'Win32_DeviceGuard') {throw 'Unexpected CIM source'}
            Get-SyntheticSecurityRecord DeviceGuard
        }
        function Check-Redaction {
            param($Payload,[string]$Name)
            Check ((ConvertTo-Json $Payload -Depth 12 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') $Name
        }

        $defender=Get-WinSecWindowsDefenderEvidence
        Check ($defender.status -ceq 'COMPLETED' -and $defender.data.computerStatus.AMRunningMode -ceq 'Passive' -and -not $defender.data.computerStatus.RealTimeProtectionEnabled) 'DEFENDER_PRESERVES_PASSIVE_MODE_AND_FALSE'
        Check ($defender.data.preferences.Contains('PUAProtection') -and $null -eq $defender.data.preferences.PUAProtection -and
            $defender.data.preferences.AttackSurfaceReductionRules_Ids.Count -eq 2 -and $defender.data.preferences.AttackSurfaceReductionRules_Actions.Count -eq 1) 'DEFENDER_PRESERVES_NULL_AND_SEPARATE_ASR_ARRAYS'
        Check-Redaction $defender 'DEFENDER_DOES_NOT_STORE_EXCLUSIONS_OR_UNLISTED_VALUES'
        $script:securityModes.Status='denied'
        $defender=Get-WinSecWindowsDefenderEvidence
        Check ($defender.status -ceq 'PARTIAL' -and $defender.data.Contains('preferences') -and -not $defender.data.Contains('computerStatus') -and
            $defender.warnings.Count -eq 1 -and $defender.warnings[0] -ceq 'Get-MpComputerStatus: PermissionDenied') 'DEFENDER_DENIED_STATUS_KEEPS_PREFERENCES_AND_SAFE_CATEGORY'
        Check-Redaction $defender 'DEFENDER_DENIED_DETAIL_OMITTED'
        $script:securityModes.Preference='unavailable'
        $defender=Get-WinSecWindowsDefenderEvidence
        Check ($defender.status -ceq 'ERROR' -and $defender.data.Count -eq 0 -and $defender.warnings.Count -eq 2) 'DEFENDER_NO_SUCCESSFUL_SOURCE_IS_ERROR'

        $volumes=Get-WinSecBitLockerEvidence
        Check ($volumes.status -ceq 'COMPLETED' -and $volumes.data.volumes.Count -eq 1 -and $volumes.data.volumes[0].EncryptionPercentage -eq 0) 'BITLOCKER_PRESERVES_ZERO_ENCRYPTION'
        Check-Redaction $volumes 'BITLOCKER_EXCLUDES_PROTECTORS_AND_RECOVERY_PASSWORD'
        $script:securityModes.BitLocker='empty'
        $volumes=Get-WinSecBitLockerEvidence
        Check ($volumes.status -ceq 'COMPLETED' -and $volumes.data.volumes -is [array] -and $volumes.data.volumes.Count -eq 0) 'BITLOCKER_VALID_EMPTY_COLLECTION'
        $script:securityModes.BitLocker='unavailable'
        $volumes=Get-WinSecBitLockerEvidence
        Check ($volumes.status -ceq 'ERROR' -and -not $volumes.data.Contains('volumes') -and $volumes.warnings.Count -eq 1) 'BITLOCKER_UNAVAILABLE_SOURCE_IS_ERROR'
        Check-Redaction $volumes 'BITLOCKER_UNAVAILABLE_DETAIL_OMITTED'

        $secureBoot=Get-WinSecSecureBootEvidence
        Check ($secureBoot.status -ceq 'COMPLETED' -and $secureBoot.data.enabled -is [bool] -and -not $secureBoot.data.enabled) 'SECURE_BOOT_EXPLICIT_FALSE'
        Check-Redaction $secureBoot 'SECURE_BOOT_EXCLUDES_FIRMWARE_SERIAL'
        foreach ($result in @($null,'False')) {
            $script:securityRecords.SecureBoot=$result
            $secureBoot=Get-WinSecSecureBootEvidence
            Check ($secureBoot.status -ceq 'PARTIAL' -and -not $secureBoot.data.Contains('enabled') -and $secureBoot.data.Contains('firmware') -and $secureBoot.warnings.Count -eq 1) ('SECURE_BOOT_NON_BOOLEAN_NOT_CONVERTED_'+[string]$result)
        }
        $script:securityModes.SecureBoot='empty';$script:securityModes.Firmware='empty'
        $secureBoot=Get-WinSecSecureBootEvidence
        Check ($secureBoot.status -ceq 'ERROR' -and $secureBoot.data.Count -eq 0 -and $secureBoot.warnings.Count -eq 2) 'SECURE_BOOT_TWO_EMPTY_SOURCES_ARE_ERROR'
        $script:securityModes.Remove('SecureBoot');$script:securityRecords.SecureBoot=$true
        $secureBoot=Get-WinSecSecureBootEvidence
        Check ($secureBoot.status -ceq 'PARTIAL' -and $secureBoot.data.enabled -eq $true -and -not $secureBoot.data.Contains('firmware') -and $secureBoot.warnings.Count -eq 1) 'SECURE_BOOT_VALID_VALUE_SURVIVES_EMPTY_FIRMWARE'
        $script:securityModes.SecureBoot='denied';$script:securityModes.Firmware='unavailable'
        $secureBoot=Get-WinSecSecureBootEvidence
        Check ($secureBoot.status -ceq 'ERROR' -and $secureBoot.data.Count -eq 0 -and $secureBoot.warnings.Count -eq 2) 'SECURE_BOOT_NO_SUCCESSFUL_SOURCE_IS_ERROR'
        Check-Redaction $secureBoot 'SECURE_BOOT_DENIED_DETAIL_OMITTED'

        $tpm=Get-WinSecTPMEvidence
        Check ($tpm.status -ceq 'COMPLETED' -and $tpm.data.tpm.TpmPresent -is [bool] -and -not $tpm.data.tpm.TpmPresent) 'TPM_RECORDED_ABSENCE_IS_VALID_EVIDENCE'
        Check-Redaction $tpm 'TPM_EXCLUDES_OWNER_AUTHORIZATION'
        $script:securityModes.TPM='unavailable'
        $tpm=Get-WinSecTPMEvidence
        Check ($tpm.status -ceq 'ERROR' -and -not $tpm.data.Contains('tpm') -and $tpm.warnings.Count -eq 1) 'TPM_UNAVAILABLE_SOURCE_IS_ERROR'
        Check-Redaction $tpm 'TPM_UNAVAILABLE_DETAIL_OMITTED'

        $script:propertyReadMode='credential-guard';$script:failurePath=$null
        $guard=Get-WinSecCredentialGuardEvidence
        Check ($guard.status -ceq 'COMPLETED' -and $guard.data.deviceGuard.SecurityServicesConfigured.Count -eq 2 -and
            $guard.data.deviceGuard.SecurityServicesRunning.Count -eq 1 -and $guard.data.policy.values.Locked -eq 0 -and $guard.data.lsaCfg.values.LsaCfgFlags -eq 2) 'CREDENTIAL_GUARD_SEPARATES_RUNTIME_AND_CONFIGURED_VALUES'
        $guardCatalog=Get-WinSecCatalog | Where-Object {$_.id -ceq 'CredentialGuard'}
        Check ('Registry:LSA' -cin $guard.sources -and ($guard.sources -join '|') -ceq ($guardCatalog.sources -join '|')) 'CREDENTIAL_GUARD_SOURCES_INCLUDE_LSA_IN_CATALOG_AND_PAYLOAD'
        Check-Redaction $guard 'CREDENTIAL_GUARD_EXCLUDES_UNLISTED_VALUES'
        $script:failurePath='HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
        $guard=Get-WinSecCredentialGuardEvidence
        Check ($guard.status -ceq 'PARTIAL' -and -not $guard.data.Contains('policy') -and $guard.data.Contains('lsaCfg') -and $guard.data.Contains('deviceGuard')) 'CREDENTIAL_GUARD_LSA_SURVIVES_POLICY_FAILURE'
        Check-Redaction $guard 'CREDENTIAL_GUARD_DENIED_DETAIL_OMITTED'
        $script:failurePath=$null;$script:securityModes.DeviceGuard='unavailable'
        $guard=Get-WinSecCredentialGuardEvidence
        Check ($guard.status -ceq 'PARTIAL' -and -not $guard.data.Contains('deviceGuard') -and $guard.data.Contains('policy') -and $guard.data.Contains('lsaCfg')) 'CREDENTIAL_GUARD_REGISTRY_SURVIVES_CIM_UNAVAILABLE'

        function Get-SyntheticFirewallRecord {
            param([string]$PolicyStore)
            if ($PolicyStore -cne 'ActiveStore') { throw 'Unexpected firewall policy store.' }
            [pscustomobject]@{Name='SYNTHETIC';InstanceID='SYNTHETIC';Unexpected='SYNTHETIC_PRIVATE_FIREWALL_PROPERTY'}
        }
        function Get-NetFirewallProfile {[CmdletBinding()]param([string]$PolicyStore) Get-SyntheticFirewallRecord $PolicyStore}
        function Get-NetFirewallRule {[CmdletBinding()]param([string]$PolicyStore) Get-SyntheticFirewallRecord $PolicyStore}
        function Get-NetFirewallAddressFilter {[CmdletBinding()]param([string]$PolicyStore) Get-SyntheticFirewallRecord $PolicyStore}
        function Get-NetFirewallApplicationFilter {[CmdletBinding()]param([string]$PolicyStore) Get-SyntheticFirewallRecord $PolicyStore}
        function Get-NetFirewallServiceFilter {[CmdletBinding()]param([string]$PolicyStore) Get-SyntheticFirewallRecord $PolicyStore}
        function Get-NetFirewallPortFilter {
            [CmdletBinding()]param([string]$PolicyStore)
            if ($PolicyStore -cne 'ActiveStore') { throw 'Unexpected firewall port policy store.' }
            if ($script:portQueryDenied) { Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_FIREWALL_QUERY'; return }
            if ($script:portFixtureClean) { Get-SyntheticFirewallRecord $PolicyStore; return }
            $unreadable=[pscustomobject]@{InstanceID='SYNTHETIC_A';Protocol='TCP';LocalPort=@('443');RemotePort=@('Any')}
            $unreadable | Add-Member -MemberType ScriptProperty -Name DynamicTarget -Value { throw 'SYNTHETIC_PRIVATE_FIREWALL_GETTER' }
            $unreadable
            [pscustomobject]@{InstanceID='SYNTHETIC_B';Protocol='UDP';DynamicTarget=$null}
            [pscustomobject]@{InstanceID='SYNTHETIC_C';Protocol='TCP';DynamicTarget='SYNTHETIC_TARGET'}
            [pscustomobject]@{InstanceID='SYNTHETIC_D';Protocol='TCP'}
        }
        $script:portQueryDenied=$false
        $script:portFixtureClean=$false
        $firewall=Get-WinSecWindowsFirewallEvidence
        $ports=$firewall.data.portFilters
        Check ($firewall.status -ceq 'PARTIAL' -and $firewall.warnings.Count -eq 1 -and $firewall.warnings[0] -match 'DynamicTarget.*1') 'FIREWALL_DYNAMIC_TARGET_WARNING_AND_PARTIAL'
        Check ($ports.Count -eq 4 -and $ports[0].LocalPort[0] -ceq '443' -and -not $ports[0].Contains('DynamicTarget')) 'FIREWALL_PORT_ROWS_SURVIVE_UNREADABLE_DYNAMIC_TARGET'
        Check ($ports[1].Contains('DynamicTarget') -and $null -eq $ports[1].DynamicTarget -and $ports[2].DynamicTarget -ceq 'SYNTHETIC_TARGET' -and
            -not $ports[3].Contains('DynamicTarget')) 'FIREWALL_PORT_FILTER_PRESERVES_NULL_VALUE_AND_ABSENCE'
        Check-Redaction $firewall 'FIREWALL_PORT_GETTER_AND_UNLISTED_VALUES_OMITTED'
        $script:portQueryDenied=$true
        $firewall=Get-WinSecWindowsFirewallEvidence
        Check ($firewall.status -ceq 'PARTIAL' -and -not $firewall.data.Contains('portFilters') -and
            $firewall.data.Count -eq 5 -and $firewall.warnings[0] -ceq 'Get-NetFirewallPortFilter: PermissionDenied') 'FIREWALL_PORT_QUERY_FAILURE_PRESERVES_OTHER_SOURCES'
        Check-Redaction $firewall 'FIREWALL_PORT_QUERY_DETAIL_OMITTED'
        $script:portQueryDenied=$false
        $script:portFixtureClean=$true
        $script:interfaceMode='Success'
        $script:interfaceProbes=0
        $script:interfaceQueries=0
        $script:interfaceRows=0
        function Test-WinSecCommand {
            param([string]$Name)
            if ($Name -cne 'Get-NetFirewallInterfaceTypeFilter') { throw 'Unexpected provider availability probe.' }
            $script:interfaceProbes++
            return ($script:interfaceMode -ne 'Unavailable')
        }
        function New-Object {
            param([string]$TypeName,[object[]]$ArgumentList)
            if ($TypeName -cne 'System.Diagnostics.Stopwatch') { Microsoft.PowerShell.Utility\New-Object @PSBoundParameters; return }
            $clock=[pscustomobject]@{}
            $clock | Add-Member -MemberType ScriptMethod -Name Start -Value { $script:interfaceElapsed=0 }
            $clock | Add-Member -MemberType ScriptProperty -Name ElapsedMilliseconds -Value { $script:interfaceElapsed }
            return $clock
        }
        function Get-NetFirewallInterfaceTypeFilter {
            [CmdletBinding()]param([string]$PolicyStore)
            if ($PolicyStore -cne 'ActiveStore') { throw 'Unexpected firewall interface policy store.' }
            $script:interfaceQueries++
            if ($script:interfaceMode -eq 'Denied') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_INTERFACE_QUERY'
                return
            }
            if ($script:interfaceMode -eq 'Empty') { return }
            if ($script:interfaceMode -eq 'Incomplete') {
                $record=[pscustomobject]@{InstanceID='SYNTHETIC_UNREADABLE'}
                $record | Add-Member -MemberType ScriptProperty -Name InterfaceType -Value { throw 'SYNTHETIC_PRIVATE_INTERFACE_GETTER' }
                $record
            }
            $limit=switch ($script:interfaceMode) {'AtLimit' {2048};'Truncated' {2050};'Timeout' {3};default {1}}
            for ($i=1; $i -le $limit; $i++) {
                if ($script:interfaceMode -eq 'Timeout' -and $i -eq 2) { $script:interfaceElapsed=5001 }
                $script:interfaceRows++
                [pscustomobject]@{InstanceID=('SYNTHETIC_'+$i);InterfaceType='Any';Program='SYNTHETIC_PRIVATE_INTERFACE_FIELD'}
            }
            if ($script:interfaceMode -eq 'Interrupted') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_INTERFACE_QUERY'
            }
        }
        $standard=Get-WinSecWindowsFirewallEvidence
        Check ($standard.status -ceq 'COMPLETED' -and $standard.data.Count -eq 6 -and $standard.sources.Count -eq 6 -and
            -not $standard.data.Contains('interfaceTypeFilters') -and $script:interfaceProbes -eq 0 -and $script:interfaceQueries -eq 0) 'FIREWALL_STANDARD_DOES_NOT_PROBE_DEEP_SOURCE'
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'COMPLETED' -and $deep.sources -ccontains 'Get-NetFirewallInterfaceTypeFilter' -and
            $script:interfaceProbes -eq 1 -and $script:interfaceQueries -eq 1 -and $deep.data.Count -eq 7 -and
            $deep.data.interfaceTypeFilters -is [array] -and $deep.data.interfaceTypeFilters.Count -eq 1 -and
            ($deep.data.interfaceTypeFilters[0].Keys -join '|') -ceq 'InstanceID|InterfaceType') 'FIREWALL_DEEP_ADDS_ONE_ALLOWLISTED_SOURCE'
        Check-Redaction $deep 'FIREWALL_DEEP_OMITS_UNRELATED_FIELDS'

        $script:interfaceMode='Empty'
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'COMPLETED' -and $deep.data.interfaceTypeFilters -is [array] -and
            $deep.data.interfaceTypeFilters.Count -eq 0) 'FIREWALL_DEEP_VALID_EMPTY_COLLECTION'
        $script:interfaceMode='Unavailable'
        $queries=$script:interfaceQueries
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'PARTIAL' -and $deep.warnings -ccontains 'Get-NetFirewallInterfaceTypeFilter: UNAVAILABLE' -and
            -not $deep.data.Contains('interfaceTypeFilters') -and $deep.data.Count -eq 6 -and
            $script:interfaceQueries -eq $queries) 'FIREWALL_DEEP_UNAVAILABLE_IS_NOT_EMPTY'
        foreach ($case in @(@('Denied','QUERY_FAILED',0),@('Interrupted','QUERY_FAILED',1),@('Incomplete','INCOMPLETE_ROWS',1))) {
            $script:interfaceMode=$case[0]
            $deep=Get-WinSecWindowsFirewallEvidence -Deep
            Check ($deep.status -ceq 'PARTIAL' -and $deep.warnings.Count -eq 1 -and
                $deep.warnings[0] -ceq ('Get-NetFirewallInterfaceTypeFilter: '+$case[1]) -and
                $deep.data.Contains('portFilters') -and $deep.data.Contains('rules') -and
                $(if ($case[2]) { $deep.data.interfaceTypeFilters.Count -eq $case[2] } else { -not $deep.data.Contains('interfaceTypeFilters') })) ('FIREWALL_DEEP_FAILURE_PRESERVES_VALID_ROWS_'+$case[0])
            Check-Redaction $deep ('FIREWALL_DEEP_SAFE_WARNING_'+$case[0])
        }
        $script:interfaceMode='AtLimit'
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'COMPLETED' -and $deep.data.interfaceTypeFilters.Count -eq 2048) 'FIREWALL_DEEP_EXACT_LIMIT_IS_COMPLETE'
        $script:interfaceMode='Truncated'
        $script:interfaceRows=0
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'PARTIAL' -and $deep.data.interfaceTypeFilters.Count -eq 2048 -and
            $deep.warnings -ccontains 'Get-NetFirewallInterfaceTypeFilter: ROW_LIMIT' -and
            $script:interfaceRows -eq 2049) 'FIREWALL_DEEP_BOUNDS_ROWS_AND_STOPS_UPSTREAM'
        $script:interfaceMode='Timeout'
        $script:interfaceRows=0
        $deep=Get-WinSecWindowsFirewallEvidence -Deep
        Check ($deep.status -ceq 'PARTIAL' -and $deep.data.interfaceTypeFilters.Count -eq 1 -and
            $deep.warnings -ccontains 'Get-NetFirewallInterfaceTypeFilter: TIME_LIMIT' -and
            $script:interfaceRows -eq 2) 'FIREWALL_DEEP_COOPERATIVE_TIME_LIMIT_PRESERVES_PREFIX'
        @{checks=$checks.Count;cases=@($checks.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);
            nativeQueries=$false;actualCollectorBodiesExecuted=9;syntheticSources=25;writerEnabled=$false}
    }
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 6))}
    Write-Output ('PASS: '+$result.checks+' shared property reading checks; '+$result.runtime)
} finally {Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue}
