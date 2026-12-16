function Get-WinSecWinRMEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $serviceStatus=$null
    try {
        $data.service=Select-WinSecProperties (Get-Service WinRM -ErrorAction Stop) @('Name','Status','StartType')
        $serviceStatus=$data.service['Status']
    } catch { $warnings.Add('WinRM service: '+$_.CategoryInfo.Category) }
    # The WSMan provider can prompt to start the service when it is stopped.
    if ($serviceStatus -is [string] -and $serviceStatus -ceq 'Running') {
        try {
            $data.listeners=@(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop | ForEach-Object {
                Select-WinSecProperties $_ @('Name','PSPath','Keys')
            })
        } catch { $warnings.Add('WinRM listeners: '+$_.CategoryInfo.Category) }
    } else { $warnings.Add('WinRM listeners: service is not confirmed running') }
    try {
        $data.serviceAuth=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' @('AllowAutoConfig','AllowBasic','AllowUnencryptedTraffic','DisableRunAs')
    } catch { $warnings.Add('WinRM policy: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-Service','WSMan:','Registry:WinRM Service') -Warnings @($warnings.ToArray()) -Status $state)
}
