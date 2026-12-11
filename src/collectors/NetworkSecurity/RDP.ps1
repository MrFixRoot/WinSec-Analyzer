function Get-WinSecRDPEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $data.terminal=Get-WinSecRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' @('fDenyTSConnections','fSingleSessionPerUser')
    } catch { $warnings.Add('RDP terminal registry: '+$_.CategoryInfo.Category) }
    try {
        $data.rdpTcp=Get-WinSecRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' @('UserAuthentication','SecurityLayer','MinEncryptionLevel','PortNumber')
    } catch { $warnings.Add('RDP-Tcp registry: '+$_.CategoryInfo.Category) }
    try {
        $s=Get-Service -Name TermService -ErrorAction Stop
        $data.service=Select-WinSecProperties $s @('Name','Status','StartType')
    } catch { $warnings.Add('RDP service: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:Terminal Server','Get-Service') -Warnings @($warnings.ToArray()) -Status $state)
}
