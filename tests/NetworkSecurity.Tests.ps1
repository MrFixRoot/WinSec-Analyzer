# Run Network Security collector bodies with doubles for every provider.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        $script:ws008Checks=0
        $script:ws008Calls=New-Object 'Collections.Generic.List[string]'
        $script:ws008Failure=@()
        $script:ws008Empty=@()
        $script:ws008AbsentKey=$null
        $script:ws023DismImports=0
        $script:ws023DismImportDenied=$false
        $blockedListenerWarning='WinRM listeners: service is not confirmed running'

        function Confirm-NetworkFixture {
            param([bool]$Condition,[string]$Description)
            if (-not $Condition) { throw ('FAIL: '+$Description) }
            $script:ws008Checks++
        }

        $script:ws008Paths=@{
            'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'='Terminal'
            'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'='RdpTcp'
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'='WinRmPolicy'
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'='ProxyUser'
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'='ProxyPolicy'
        }
        $script:ws008Records=@{
            SmbServer=[pscustomobject]@{EnableSMB1Protocol=$false;EncryptData=$true}
            SmbClient=[pscustomobject]@{RequireSecuritySignature=$true;EnableInsecureGuestLogons=$false}
            SmbFeature=[pscustomobject]@{FeatureName='SMB1Protocol';State='Disabled';RestartRequired=$false}
            Terminal=[pscustomobject]@{fDenyTSConnections=[int]1;fSingleSessionPerUser=[int]0}
            RdpTcp=[pscustomobject]@{UserAuthentication=[int]1;SecurityLayer=[int]2}
            TermService=[pscustomobject]@{Name='TermService';Status='Stopped';StartType='Manual'}
            WinRM=[pscustomobject]@{Name='WinRM';Status='Running';StartType='Automatic'}
            WinRmPolicy=[pscustomobject]@{AllowBasic=[int]0;AllowUnencryptedTraffic=[int]0}
            WsMan=[pscustomobject]@{Name='SYNTHETIC_LISTENER';PSPath='WSMan:\localhost\Listener\SYNTHETIC';Keys=@('Transport=HTTPS')}
            Tcp=[pscustomobject]@{LocalAddress='192.0.2.1';LocalPort=[int]1234;State='Listen';OwningProcess=[int]42}
            Udp=[pscustomobject]@{LocalAddress='2001:db8::1';LocalPort=[int]5678;OwningProcess=[int]0}
            Adapter=[pscustomobject]@{Name='SYNTHETIC_ADAPTER';InterfaceIndex=[int]7;Status='Up'}
            Profile=[pscustomobject]@{InterfaceIndex=[int]7;NetworkCategory='Private'}
            Address=[pscustomobject]@{InterfaceIndex=[int]7;IPAddress='192.0.2.1';PrefixLength=[int]24}
            Route=[pscustomobject]@{InterfaceIndex=[int]7;DestinationPrefix='192.0.2.0/24';RouteMetric=[int]0}
            DnsServer=[pscustomobject]@{InterfaceIndex=[int]7;ServerAddresses=@('192.0.2.53')}
            DnsClient=[pscustomobject]@{InterfaceIndex=[int]7;ConnectionSpecificSuffix='example.invalid';RegisterThisConnectionsAddress=$false}
            ProxyUser=[pscustomobject]@{
                ProxyEnable=[int]0;AutoDetect=$null
                ProxyServer='SYNTHETIC_PRIVATE_PROXY';AutoConfigURL='SYNTHETIC_PRIVATE_PAC'
            }
            ProxyPolicy=[pscustomobject]@{ProxySettingsPerUser=[int]1}
        }
        foreach ($record in $script:ws008Records.Values) {
            $record | Add-Member -NotePropertyName UnrequestedField -NotePropertyValue 'SYNTHETIC_PRIVATE_PROPERTY'
        }

        function Get-NetworkFixtureRecord {
            param([string]$Source)
            $script:ws008Calls.Add($Source)
            if ($Source -in $script:ws008Failure) {
                $category=if ($Source -eq 'WsMan') {'ObjectNotFound'} else {'PermissionDenied'}
                Write-Error -Category $category -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL' -ErrorAction Stop
            }
            if ($Source -notin $script:ws008Empty) { return $script:ws008Records[$Source] }
        }
        function Get-SmbServerConfiguration {[CmdletBinding()]param() Get-NetworkFixtureRecord SmbServer}
        function Get-SmbClientConfiguration {[CmdletBinding()]param() Get-NetworkFixtureRecord SmbClient}
        function Import-Module {
            [CmdletBinding()]param([string]$Name,[switch]$UseWindowsPowerShell,[string]$Prefix)
            if ($PSVersionTable.PSEdition -ne 'Core' -or $Name -cne 'Dism' -or -not $UseWindowsPowerShell -or
                $Prefix -cne 'WinSecCompat' -or $PSBoundParameters['WarningAction'] -ne 'SilentlyContinue' -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Unexpected DISM compatibility import' }
            $script:ws023DismImports++
            if ($script:ws023DismImportDenied) { Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_DISM_IMPORT' }
        }
        function Get-WindowsOptionalFeature {
            [CmdletBinding()]param([switch]$Online,[string]$FeatureName)
            if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not $Online -or $FeatureName -cne 'SMB1Protocol' -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Unexpected direct optional feature query' }
            Get-NetworkFixtureRecord SmbFeature
        }
        function Get-WinSecCompatWindowsOptionalFeature {
            [CmdletBinding()]param([switch]$Online,[string]$FeatureName)
            if ($PSVersionTable.PSEdition -ne 'Core' -or -not $Online -or $FeatureName -cne 'SMB1Protocol' -or
                $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Unexpected compatibility optional feature query' }
            Get-NetworkFixtureRecord SmbFeature
        }
        function Get-Service {
            [CmdletBinding()]param([ValidateSet('TermService','WinRM')][string]$Name)
            Get-NetworkFixtureRecord $Name
        }
        function Get-ChildItem {
            [CmdletBinding()]param([string]$LiteralPath)
            if ($LiteralPath -cne 'WSMan:\localhost\Listener') { throw 'Unexpected WSMan scope' }
            Get-NetworkFixtureRecord WsMan
        }
        function Test-Path {
            [CmdletBinding()]param([string]$LiteralPath)
            if (-not $script:ws008Paths.ContainsKey($LiteralPath)) { throw 'Unexpected registry scope' }
            return $LiteralPath -ne $script:ws008AbsentKey
        }
        function Get-ItemProperty {
            [CmdletBinding()]param([string]$LiteralPath)
            if (-not $script:ws008Paths.ContainsKey($LiteralPath)) { throw 'Unexpected registry scope' }
            Get-NetworkFixtureRecord $script:ws008Paths[$LiteralPath]
        }
        function Get-NetTCPConnection {
            [CmdletBinding()]param([string]$State)
            if ($State -cne 'Listen') { throw 'Unexpected TCP state filter' }
            Get-NetworkFixtureRecord Tcp
        }
        function Get-NetUDPEndpoint {[CmdletBinding()]param() Get-NetworkFixtureRecord Udp}
        function Get-NetAdapter {[CmdletBinding()]param() Get-NetworkFixtureRecord Adapter}
        function Get-NetConnectionProfile {[CmdletBinding()]param() Get-NetworkFixtureRecord Profile}
        function Get-NetIPAddress {[CmdletBinding()]param() Get-NetworkFixtureRecord Address}
        function Get-NetRoute {[CmdletBinding()]param() Get-NetworkFixtureRecord Route}
        function Get-DnsClientServerAddress {[CmdletBinding()]param() Get-NetworkFixtureRecord DnsServer}
        function Get-DnsClient {[CmdletBinding()]param() Get-NetworkFixtureRecord DnsClient}

        $catalog=@(Get-WinSecCatalog | Where-Object {$_.domain -eq 'NetworkSecurity'})
        $cases=[ordered]@{
            SMB=@{Data=@('server','client','smb1Feature');Calls=@('SmbServer','SmbClient','SmbFeature')}
            RDP=@{Data=@('terminal','rdpTcp','service');Calls=@('Terminal','RdpTcp','TermService')}
            WinRM=@{Data=@('service','listeners','serviceAuth');Calls=@('WinRM','WsMan','WinRmPolicy')}
            TCPListeners=@{Data=@('tcp','udp');Calls=@('Tcp','Udp')}
            NetworkAdapters=@{Data=@('adapters','networkProfiles','ipAddresses','routes');Calls=@('Adapter','Profile','Address','Route')}
            DNSAndProxy=@{Data=@('dnsServers','dnsClients','proxy','proxyPolicy');Calls=@('DnsServer','DnsClient','ProxyUser','ProxyPolicy')}
        }
        $expectedCommands=@(
            'Get-SmbServerConfiguration','Get-SmbClientConfiguration','Get-WinSecWindowsOptionalFeature','Get-Service',
            'Get-ChildItem','Get-NetTCPConnection','Get-NetUDPEndpoint','Get-NetAdapter','Get-NetConnectionProfile',
            'Get-NetIPAddress','Get-NetRoute','Get-DnsClientServerAddress','Get-DnsClient',
            'Get-WinSecRegistryValues','Select-WinSecProperties','ForEach-Object','New-Object','New-WinSecPayload'
        )
        foreach ($collector in $catalog) {
            $tokens=$null
            $errors=$null
            $path=Join-Path $script:WinSecRoot ('src/collectors/NetworkSecurity/'+$collector.id+'.ps1')
            $ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
            $unexpected=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true) |
                Where-Object {$_.GetCommandName() -notin $expectedCommands})
            Confirm-NetworkFixture ($errors.Count -eq 0 -and $unexpected.Count -eq 0) ('NO_UNMOCKED_COMMANDS_'+$collector.id)
        }
        $successful=@{}
        foreach ($collector in $catalog) {
            $case=$cases[$collector.id]
            $script:ws008Calls.Clear()
            $payload=& $collector.function
            $successful[$collector.id]=$payload
            Confirm-NetworkFixture ($payload.status -ceq 'COMPLETED' -and $payload.warnings.Count -eq 0 -and
                ($payload.data.Keys -join '|') -ceq ($case.Data -join '|')) ('SUCCESS_FIELDS_'+$collector.id)
            Confirm-NetworkFixture (($script:ws008Calls -join '|') -ceq ($case.Calls -join '|')) ('INDEPENDENT_LOCAL_QUERIES_'+$collector.id)
            Confirm-NetworkFixture (($payload.sources -join '|') -ceq ($collector.sources -join '|')) ('CATALOG_SOURCES_'+$collector.id)
            $json=ConvertTo-Json $payload -Depth 10 -Compress
            Confirm-NetworkFixture ($json -notmatch 'SYNTHETIC_PRIVATE_') ('PAYLOAD_ALLOWLIST_'+$collector.id)
            $script:ws008Calls.Clear()
            $deep=& $collector.function -Deep
            Confirm-NetworkFixture ((ConvertTo-Json $deep -Depth 10 -Compress) -ceq $json -and
                ($script:ws008Calls -join '|') -ceq ($case.Calls -join '|')) ('DEEP_REUSES_QUERY_SET_'+$collector.id)

            for ($index=0; $index -lt $case.Calls.Count; $index++) {
                $source=$case.Calls[$index]
                $missing=$case.Data[$index]
                $script:ws008Calls.Clear()
                $script:ws008Failure=@($source)
                $partial=& $collector.function
                $remaining=@($case.Data | Where-Object {$_ -cne $missing})
                $expectedCalls=$case.Calls
                $expectedWarnings=1
                if ($source -ceq 'WinRM') {
                    $remaining=@('serviceAuth')
                    $expectedCalls=@('WinRM','WinRmPolicy')
                    $expectedWarnings=2
                    Confirm-NetworkFixture ($blockedListenerWarning -cin $partial.warnings) 'WINRM_FAILED_SERVICE_EXPLAINS_SKIPPED_LISTENERS'
                }
                Confirm-NetworkFixture ($partial.status -ceq 'PARTIAL' -and
                    ($partial.data.Keys -join '|') -ceq ($remaining -join '|') -and
                    ($script:ws008Calls -join '|') -ceq ($expectedCalls -join '|')) ('FAILURE_ISOLATED_'+$collector.id+'_'+$source)
                Confirm-NetworkFixture ($partial.warnings.Count -eq $expectedWarnings -and
                    $partial.warnings[0] -cmatch ': (PermissionDenied|ObjectNotFound)$' -and
                    (ConvertTo-Json $partial -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') ('SAFE_WARNING_'+$collector.id+'_'+$source)
            }
            $script:ws008Failure=$case.Calls
            $failed=& $collector.function
            Confirm-NetworkFixture ($failed.status -ceq 'ERROR' -and $failed.data.Count -eq 0 -and
                $failed.warnings.Count -eq $case.Calls.Count) ('ALL_SOURCES_FAILED_'+$collector.id)
            $script:ws008Failure=@()
        }

        Confirm-NetworkFixture (-not $successful.SMB.data.server.EnableSMB1Protocol -and
            $successful.SMB.data.client.RequireSecuritySignature -and
            $successful.SMB.data.smb1Feature.FeatureName -ceq 'SMB1Protocol') 'SMB_DISTINCT_SERVER_CLIENT_AND_FEATURE'
        if ($PSVersionTable.PSEdition -eq 'Core') {
            Confirm-NetworkFixture ($script:ws023DismImports -gt 0) 'SMB_CORE_IMPORTS_DISM_COMPATIBILITY'
            $script:ws023DismImportDenied=$true
            $script:ws008Calls.Clear()
            $partialSmb=Get-WinSecSMBEvidence
            $script:ws023DismImportDenied=$false
            Confirm-NetworkFixture ($partialSmb.status -ceq 'PARTIAL' -and ($partialSmb.data.Keys -join '|') -ceq 'server|client' -and
                ($script:ws008Calls -join '|') -ceq 'SmbServer|SmbClient' -and $partialSmb.warnings.Count -eq 1 -and
                $partialSmb.warnings[0] -ceq 'SMB1 feature: PermissionDenied' -and
                (ConvertTo-Json $partialSmb -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'SMB_CORE_DISM_IMPORT_FAILURE_PRESERVES_SERVER_AND_CLIENT'
        } else {
            Confirm-NetworkFixture ($script:ws023DismImports -eq 0) 'SMB_DESKTOP_USES_DIRECT_DISM'
        }
        Confirm-NetworkFixture ($successful.RDP.data.terminal.values.fDenyTSConnections -eq 1 -and
            $successful.RDP.data.rdpTcp.values.UserAuthentication -eq 1 -and
            $successful.RDP.data.service.Status -ceq 'Stopped') 'RDP_DISTINCT_POLICY_NLA_AND_SERVICE'
        Confirm-NetworkFixture ('Registry:WinRM Service' -cin $successful.WinRM.sources -and
            $successful.WinRM.data.serviceAuth.values.AllowBasic -eq 0 -and
            $successful.WinRM.data.listeners[0].Keys[0] -ceq 'Transport=HTTPS') 'WINRM_LISTENER_AND_POLICY_PROVENANCE'
        $script:ws008Empty=@('WsMan','Tcp','Udp')
        $emptyWinRM=Get-WinSecWinRMEvidence
        $emptyPorts=Get-WinSecTCPListenersEvidence
        Confirm-NetworkFixture ($emptyWinRM.status -ceq 'COMPLETED' -and $emptyWinRM.data.listeners -is [array] -and
            $emptyWinRM.data.listeners.Count -eq 0) 'WINRM_SUCCESSFUL_EMPTY_ENUMERATION'
        Confirm-NetworkFixture ($emptyPorts.status -ceq 'COMPLETED' -and
            $emptyPorts.data.tcp -is [array] -and $emptyPorts.data.tcp.Count -eq 0 -and
            $emptyPorts.data.udp -is [array] -and $emptyPorts.data.udp.Count -eq 0) 'PORTS_SUCCESSFUL_EMPTY_ENUMERATION'
        $script:ws008Empty=@()
        $script:ws008Records.WinRM.Status='Stopped'
        $script:ws008Calls.Clear()
        $stoppedWinRM=Get-WinSecWinRMEvidence
        Confirm-NetworkFixture ($stoppedWinRM.status -ceq 'PARTIAL' -and $stoppedWinRM.data.service.Status -ceq 'Stopped' -and
            -not $stoppedWinRM.data.Contains('listeners') -and $stoppedWinRM.data.Contains('serviceAuth') -and
            $blockedListenerWarning -cin $stoppedWinRM.warnings -and
            ($script:ws008Calls -join '|') -ceq 'WinRM|WinRmPolicy') 'WINRM_STOPPED_SERVICE_SKIPS_WS_MAN'
        $script:ws008Records.WinRM.Status=$null
        $script:ws008Calls.Clear()
        $unknownWinRM=Get-WinSecWinRMEvidence
        Confirm-NetworkFixture ($unknownWinRM.status -ceq 'PARTIAL' -and -not $unknownWinRM.data.Contains('listeners') -and
            $unknownWinRM.data.Contains('serviceAuth') -and $blockedListenerWarning -cin $unknownWinRM.warnings -and
            ($script:ws008Calls -join '|') -ceq 'WinRM|WinRmPolicy') 'WINRM_UNKNOWN_SERVICE_STATE_SKIPS_WS_MAN'
        Confirm-NetworkFixture ($successful.TCPListeners.data.tcp[0].LocalAddress -ceq '192.0.2.1' -and
            $successful.TCPListeners.data.udp[0].LocalAddress -ceq '2001:db8::1' -and
            $successful.TCPListeners.data.udp[0].OwningProcess -eq 0) 'TCP_AND_UDP_ARE_DISTINCT'
        $script:ws008Records.Tcp=@(foreach ($port in 1234..1238) {
            $listener=[pscustomobject][ordered]@{LocalAddress='192.0.2.1';LocalPort=$port;State='Listen';OwningProcess=[int]42;
                CreationTime=[datetimeoffset]::Parse('2026-01-01T00:00:00Z').UtcDateTime;UnrequestedField='SYNTHETIC_PRIVATE_PROPERTY'}
            switch ($port) {
                1234 { $listener | Add-Member -NotePropertyName AppliedSetting -NotePropertyValue 'Internet' }
                1235 { $listener | Add-Member -NotePropertyName AppliedSetting -NotePropertyValue $null }
                {$_ -in @(1236,1237)} { $listener | Add-Member -MemberType ScriptProperty -Name AppliedSetting -Value { throw 'SYNTHETIC_PRIVATE_TCP_GETTER' } }
            }
            $listener
        })
        $script:ws008Calls.Clear()
        $ports=Get-WinSecTCPListenersEvidence
        $tcp=$ports.data.tcp
        Confirm-NetworkFixture ($ports.status -ceq 'PARTIAL' -and ($script:ws008Calls -join '|') -ceq 'Tcp|Udp' -and
            $tcp -is [array] -and ($tcp.LocalPort -join ',') -ceq '1234,1235,1236,1237,1238' -and
            $tcp[2].OwningProcess -eq 42 -and $tcp[3].State -ceq 'Listen' -and $ports.data.udp.Count -eq 1 -and
            $ports.data.udp[0].LocalPort -eq 5678) 'TCP_APPLIED_SETTING_FAILURE_PRESERVES_TCP_AND_UDP_ROWS'
        Confirm-NetworkFixture ($tcp[0].AppliedSetting -ceq 'Internet' -and
            $tcp[1].Contains('AppliedSetting') -and $null -eq $tcp[1].AppliedSetting -and
            -not $tcp[2].Contains('AppliedSetting') -and -not $tcp[3].Contains('AppliedSetting') -and
            -not $tcp[4].Contains('AppliedSetting')) 'TCP_APPLIED_SETTING_DISTINGUISHES_VALUE_NULL_AND_OMISSION'
        Confirm-NetworkFixture ($ports.warnings.Count -eq 1 -and $ports.warnings[0] -ceq 'TCP listeners: AppliedSetting unavailable on 2 row(s).' -and
            ($tcp[2].Keys -join '|') -ceq 'LocalAddress|LocalPort|State|OwningProcess|CreationTime' -and
            (ConvertTo-Json $ports -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'TCP_APPLIED_SETTING_REDACTS_GETTER_AND_UNREQUESTED_FIELDS'
        Confirm-NetworkFixture ($successful.NetworkAdapters.data.adapters[0].InterfaceIndex -eq 7 -and
            $successful.NetworkAdapters.data.networkProfiles[0].NetworkCategory -ceq 'Private' -and
            $successful.NetworkAdapters.data.ipAddresses[0].PrefixLength -eq 24 -and
            $successful.NetworkAdapters.data.routes[0].RouteMetric -eq 0) 'NETWORK_ADAPTERS_PRESERVE_INTERFACE_PROFILE_IP_AND_ROUTE'
        $dns=$successful.DNSAndProxy.data
        Confirm-NetworkFixture ($dns.dnsServers[0].ServerAddresses[0] -ceq '192.0.2.53' -and
            $dns.dnsClients[0].ConnectionSpecificSuffix -ceq 'example.invalid' -and
            $dns.proxy.path -like 'HKCU:*' -and $dns.proxy.values.ProxyEnable -eq 0 -and
            $dns.proxy.values.Contains('AutoDetect') -and $null -eq $dns.proxy.values.AutoDetect -and
            $dns.proxyPolicy.path -like 'HKLM:*' -and $dns.proxyPolicy.values.ProxySettingsPerUser -eq 1) 'DNS_AND_PROXY_USER_AND_MACHINE_SCOPES'
        $script:ws008AbsentKey=$dns.proxy.path
        $absentProxy=Get-WinSecDNSAndProxyEvidence
        Confirm-NetworkFixture ($absentProxy.status -ceq 'COMPLETED' -and -not $absentProxy.data.proxy.exists -and
            -not $absentProxy.data.proxy.values.Contains('ProxyEnable') -and
            $absentProxy.data.proxyPolicy.exists) 'ABSENT_USER_PROXY_KEY_DOES_NOT_INVENT_DISABLED_STATE'
        $script:ws008Checks
    }
    Write-Output ('PASS: '+$count+' Network Security synthetic assertions.')
} finally {
    Remove-Module WinSecAnalyzer -Force
}
