function Get-WinSecDNSAndProxyEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $data.dnsServers=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {
            Select-WinSecProperties $_ @('InterfaceIndex','InterfaceAlias','AddressFamily','ServerAddresses')
        })
    } catch { $warnings.Add('DNS server addresses: '+$_.CategoryInfo.Category) }
    try {
        $data.dnsClients=@(Get-DnsClient -ErrorAction Stop | ForEach-Object {
            Select-WinSecProperties $_ @('InterfaceIndex','InterfaceAlias','ConnectionSpecificSuffix','RegisterThisConnectionsAddress','UseSuffixWhenRegistering')
        })
    } catch { $warnings.Add('DNS client: '+$_.CategoryInfo.Category) }
    try {
        # ProxyServer/PAC URL se excluyen porque pueden incluir credenciales o parametros sensibles.
        $data.proxy=Get-WinSecRegistryValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' @('ProxyEnable','AutoDetect')
    } catch { $warnings.Add('Proxy user registry: '+$_.CategoryInfo.Category) }
    try {
        $data.proxyPolicy=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' @('ProxySettingsPerUser')
    } catch { $warnings.Add('Proxy policy registry: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-DnsClientServerAddress','Get-DnsClient','Registry:Internet Settings') -Warnings @($warnings.ToArray()) -Status $state)
}
