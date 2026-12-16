# Exercise the five collectors outside the registry-pilot fixtures with simulated providers.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        function Assert-HardeningFixture {
            param([bool]$Condition,[string]$Name)
            if (-not $Condition) { throw ('FAIL: '+$Name) }
            $script:hardeningChecks++
        }
        $script:hardeningChecks=0
        $script:hardeningMode='SUCCESS'
        $script:hardeningCalls=New-Object 'Collections.Generic.List[string]'
        $script:hardeningDismImports=0
        $script:uninstallRoots=@{
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'='Native'
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'='Wow'
        }
        function Assert-HardeningDiagnostic {
            param($Payload,[string]$Name)
            Assert-HardeningFixture ($Payload.warnings.Count -gt 0 -and
                ($Payload.warnings -join ' ') -match 'PermissionDenied' -and
                ($Payload.warnings -join ' ') -notmatch 'SYNTHETIC_PRIVATE_') $Name
        }
        function Get-HardeningFixtureSource {
            param([string]$Name)
            $script:hardeningCalls.Add($Name)
            if ($script:hardeningMode -eq 'SOURCE_DENIED') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL' -ErrorAction Stop
            }
            if ($script:hardeningMode -eq 'EMPTY') { return }
            switch ($Name) {
                'Win32_Service' {
                    [pscustomobject]@{Name='SyntheticService';State='Stopped';StartMode='Manual';ProcessId=0;Started=$false;
                        PathName='SYNTHETIC_PRIVATE_SERVICE_ARGUMENT';StartName='SYNTHETIC_PRIVATE_SERVICE_ACCOUNT'}
                }
                'Win32_StartupCommand' {
                    [pscustomobject]@{Name='SyntheticStartup';Location='SYNTHETIC_STARTUP';UserSID=$null;
                        Command='SYNTHETIC_PRIVATE_STARTUP_ARGUMENT';User='SYNTHETIC_PRIVATE_STARTUP_ACCOUNT'}
                }
                'Get-WindowsOptionalFeature' {
                    [pscustomobject]@{FeatureName='SyntheticFeature';State='Disabled';RestartRequired=$false;PSComputerName='SYNTHETIC_PRIVATE_PROVENANCE'}
                }
                'Get-ExecutionPolicy' {
                    [pscustomobject]@{Scope='LocalMachine';ExecutionPolicy='Restricted'}
                    [pscustomobject]@{Scope='CurrentUser';ExecutionPolicy='Undefined'}
                }
            }
        }
        function Get-CimInstance {
            [CmdletBinding()]param([ValidateSet('Win32_Service','Win32_StartupCommand')][string]$ClassName)
            Get-HardeningFixtureSource $ClassName
        }
        function Import-Module {
            [CmdletBinding()]param([string]$Name,[switch]$UseWindowsPowerShell,[string]$Prefix)
            if ($PSVersionTable.PSEdition -ne 'Core' -or $Name -cne 'Dism' -or -not $UseWindowsPowerShell -or
                $Prefix -cne 'WinSecCompat' -or $PSBoundParameters['WarningAction'] -ne 'SilentlyContinue' -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Unexpected DISM compatibility import.' }
            $script:hardeningDismImports++
        }
        function Get-WindowsOptionalFeature {
            [CmdletBinding()]param([switch]$Online,[string]$FeatureName)
            if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not $Online -or $PSBoundParameters.ContainsKey('FeatureName') -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Expected direct enumeration of the local online Windows image.' }
            Get-HardeningFixtureSource 'Get-WindowsOptionalFeature'
        }
        function Get-WinSecCompatWindowsOptionalFeature {
            [CmdletBinding()]param([switch]$Online,[string]$FeatureName)
            if ($PSVersionTable.PSEdition -ne 'Core' -or -not $Online -or $PSBoundParameters.ContainsKey('FeatureName') -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Expected compatibility enumeration of the local online Windows image.' }
            Get-HardeningFixtureSource 'Get-WindowsOptionalFeature'
        }
        function Get-ExecutionPolicy {
            [CmdletBinding()]param([switch]$List)
            if (-not $List) { throw 'Expected execution policies for all scopes.' }
            Get-HardeningFixtureSource 'Get-ExecutionPolicy'
        }
        function Test-Path {
            [CmdletBinding()]param([string]$LiteralPath)
            if (-not $script:uninstallRoots.ContainsKey($LiteralPath)) { throw 'Unexpected Uninstall root probe.' }
            $script:hardeningCalls.Add('PROBE_'+$script:uninstallRoots[$LiteralPath])
            if ($script:hardeningMode -eq 'ROOTS_DENIED') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_ROOT'
            }
            return $script:hardeningMode -ne 'ABSENT'
        }
        function Get-ChildItem {
            [CmdletBinding()]param([string]$LiteralPath)
            if (-not $script:uninstallRoots.ContainsKey($LiteralPath)) { throw 'Unexpected Uninstall enumeration.' }
            $view=$script:uninstallRoots[$LiteralPath]
            $script:hardeningCalls.Add('ENUM_'+$view)
            if (($script:hardeningMode -eq 'NATIVE_ENUM_DENIED' -and $view -eq 'Native') -or
                ($script:hardeningMode -eq 'ENUMS_DENIED_AFTER_ITEM' -and $view -eq 'Wow')) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_ENUMERATION'
            }
            if ($script:hardeningMode -eq 'EMPTY') { return }
            [pscustomobject]@{PSPath=($LiteralPath+'\SyntheticApp')}
            if ($script:hardeningMode -eq 'ENUMS_DENIED_AFTER_ITEM') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_ENUMERATION'
            }
            if ($view -eq 'Native') { [pscustomobject]@{PSPath=($LiteralPath+'\SyntheticUnnamed')} }
        }
        function Get-ItemProperty {
            [CmdletBinding()]param([string]$LiteralPath)
            $parent=$LiteralPath.Substring(0,$LiteralPath.LastIndexOf('\'))
            if (-not $script:uninstallRoots.ContainsKey($parent)) { throw 'Unexpected Uninstall entry.' }
            $view=$script:uninstallRoots[$parent]
            $entry=$LiteralPath.Substring($parent.Length+1)
            $script:hardeningCalls.Add('READ_'+$view+'_'+$entry)
            switch ($entry) {
                'SyntheticUnnamed' { return [pscustomobject]@{UninstallString='SYNTHETIC_PRIVATE_UNNAMED'} }
                'SyntheticApp' {
                    if ($script:hardeningMode -eq 'NATIVE_ENTRY_DENIED' -and $view -eq 'Native') {
                        Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_ENTRY'
                    }
                    return [pscustomobject]@{DisplayName=('Synthetic'+$view);DisplayVersion='1.2.3';Publisher='SyntheticPublisher';
                        WindowsInstaller=0;InstallDate=$null;UninstallString='SYNTHETIC_PRIVATE_UNINSTALL_ARGUMENT';
                        ProductKey='SYNTHETIC_PRIVATE_PRODUCT_KEY'}
                }
                default { throw 'Unexpected Uninstall entry name.' }
            }
        }

        $catalog=@(Get-WinSecCatalog | Where-Object {$_.domain -ceq 'ServicesHardening' -and $_.id -cne 'SystemHardening'})
        $allowedCommands=@('Get-CimInstance','Get-WinSecWindowsOptionalFeature','Get-ExecutionPolicy','Test-Path','Get-ChildItem','Get-ItemProperty',
            'Select-WinSecProperties','ForEach-Object','Where-Object','New-Object','New-WinSecPayload')
        $fieldByCollector=@{Services='services';WindowsFeatures='features';StartupEntries='entries';PowerShellPolicy='executionPolicies';InstalledSoftware='software'}
        $successful=@{}
        foreach ($collector in $catalog) {
            $tokens=$null
            $errors=$null
            $path=Join-Path $script:WinSecRoot ('src/collectors/ServicesHardening/'+$collector.id+'.ps1')
            $ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
            $unexpected=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true) |
                Where-Object {$_.GetCommandName() -notin $allowedCommands})
            Assert-HardeningFixture ($errors.Count -eq 0 -and $unexpected.Count -eq 0) ('READ_ONLY_MOCKED_COMMANDS_'+$collector.id)

            $script:hardeningMode='SUCCESS'
            $script:hardeningCalls.Clear()
            $payload=& $collector.function
            $successful[$collector.id]=$payload
            Assert-HardeningFixture ($payload.status -ceq 'COMPLETED' -and $payload.warnings.Count -eq 0 -and
                ($payload.sources -join '|') -ceq ($collector.sources -join '|') -and
                (ConvertTo-Json $payload -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') ('SOURCE_AND_ALLOWLIST_'+$collector.id)
            $expectedCalls=if ($collector.id -eq 'InstalledSoftware') {
                'PROBE_Native|ENUM_Native|READ_Native_SyntheticApp|READ_Native_SyntheticUnnamed|PROBE_Wow|ENUM_Wow|READ_Wow_SyntheticApp'
            } else { $collector.sources[0] }
            Assert-HardeningFixture (($script:hardeningCalls -join '|') -ceq $expectedCalls) ('LOCAL_PROVIDER_CALLS_'+$collector.id)

            $script:hardeningMode='EMPTY'
            $empty=& $collector.function
            $dataset=$empty.data[$fieldByCollector[$collector.id]]
            Assert-HardeningFixture ($empty.status -ceq 'COMPLETED' -and $empty.warnings.Count -eq 0 -and
                $dataset -is [array] -and $dataset.Count -eq 0) ('VALID_EMPTY_DATASET_'+$collector.id)
            if ($collector.id -ne 'InstalledSoftware') {
                $script:hardeningMode='SOURCE_DENIED'
                $denied=& $collector.function
                Assert-HardeningFixture ($denied.status -ceq 'ERROR' -and $denied.data.Count -eq 0) ('FAILED_PROVIDER_'+$collector.id)
                Assert-HardeningDiagnostic $denied ('SAFE_PROVIDER_WARNING_'+$collector.id)
            }
        }
        Assert-HardeningFixture ($successful.Services.data.services[0].ProcessId -eq 0 -and
            $successful.Services.data.services[0].Started -eq $false) 'SERVICE_ZERO_AND_FALSE'
        Assert-HardeningFixture ($successful.WindowsFeatures.data.features[0].State -ceq 'Disabled' -and
            $successful.WindowsFeatures.data.features[0].RestartRequired -eq $false) 'LOCAL_WINDOWS_FEATURE_STATE'
        Assert-HardeningFixture (($script:hardeningDismImports -gt 0) -eq ($PSVersionTable.PSEdition -eq 'Core')) 'WINDOWS_FEATURES_DISM_ROUTE_MATCHES_RUNTIME'
        Assert-HardeningFixture ($successful.StartupEntries.data.entries[0].Contains('UserSID') -and
            $null -eq $successful.StartupEntries.data.entries[0].UserSID) 'STARTUP_NULL_SID_PRESERVED'
        Assert-HardeningFixture ($successful.PowerShellPolicy.data.executionPolicies.Count -eq 2 -and
            $successful.PowerShellPolicy.data.executionPolicies[1].ExecutionPolicy -ceq 'Undefined') 'POWERSHELL_POLICY_SCOPES'
        $software=$successful.InstalledSoftware.data.software
        Assert-HardeningFixture ($software.Count -eq 2 -and ($software.DisplayName -join '|') -ceq 'SyntheticNative|SyntheticWow' -and
            $software[0].Contains('InstallDate') -and $null -eq $software[0].InstallDate) 'NAMED_SOFTWARE_FROM_BOTH_REGISTRY_VIEWS'
        $script:hardeningMode='ABSENT'
        $script:hardeningCalls.Clear()
        $missing=Get-WinSecInstalledSoftwareEvidence
        Assert-HardeningFixture ($missing.status -ceq 'COMPLETED' -and $missing.data.software -is [array] -and
            $missing.data.software.Count -eq 0 -and $missing.warnings.Count -eq 0 -and
            ($script:hardeningCalls -join '|') -ceq 'PROBE_Native|PROBE_Wow') 'ABSENT_REGISTRY_ROOTS_ARE_A_KNOWN_EMPTY_INVENTORY'
        $script:hardeningMode='ROOTS_DENIED'
        $script:hardeningCalls.Clear()
        $unknown=Get-WinSecInstalledSoftwareEvidence
        Assert-HardeningFixture ($unknown.status -ceq 'ERROR' -and $unknown.data.software -is [array] -and
            $unknown.data.software.Count -eq 0 -and ($script:hardeningCalls -join '|') -ceq 'PROBE_Native|PROBE_Wow') 'DENIED_ROOTS_ARE_NOT_EMPTY_SUCCESS'
        Assert-HardeningDiagnostic $unknown 'SAFE_ROOT_PROBE_WARNINGS'
        foreach ($scenario in @('NATIVE_ENUM_DENIED','NATIVE_ENTRY_DENIED')) {
            $script:hardeningMode=$scenario
            $partial=Get-WinSecInstalledSoftwareEvidence
            Assert-HardeningFixture ($partial.status -ceq 'PARTIAL' -and $partial.data.software.Count -eq 1 -and
                $partial.data.software[0].DisplayName -ceq 'SyntheticWow') ('WOW_SOFTWARE_SURVIVES_'+$scenario)
            Assert-HardeningDiagnostic $partial ('SAFE_WARNING_'+$scenario)
        }
        $script:hardeningMode='ENUMS_DENIED_AFTER_ITEM'
        $partial=Get-WinSecInstalledSoftwareEvidence
        Assert-HardeningFixture ($partial.status -ceq 'PARTIAL' -and $partial.data.software.Count -eq 1 -and
            $partial.data.software[0].DisplayName -ceq 'SyntheticNative') 'OBSERVED_SOFTWARE_SURVIVES_INTERRUPTED_ENUMERATION'
        Assert-HardeningDiagnostic $partial 'SAFE_INTERRUPTED_ENUMERATION_WARNINGS'
        $script:hardeningChecks
    }
    Write-Output ('PASS: '+$count+' Services & Hardening synthetic assertions.')
} finally {
    Remove-Module WinSecAnalyzer -Force
}
