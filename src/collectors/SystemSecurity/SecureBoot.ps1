function Get-WinSecSecureBootEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $enabled=Confirm-SecureBootUEFI -ErrorAction Stop
        if ($enabled -is [bool]) { $data.enabled=$enabled }
        else { $warnings.Add('Confirm-SecureBootUEFI: no se obtuvo un valor booleano.') }
    } catch { $warnings.Add('Confirm-SecureBootUEFI: '+$_.CategoryInfo.Category) }
    try {
        $ci=Get-ComputerInfo -Property 'BiosFirmwareType','BiosMode' -ErrorAction Stop
        $firmware=Select-WinSecProperties $ci @('BiosFirmwareType','BiosMode')
        if ($firmware.Count -gt 0) { $data.firmware=$firmware }
        else { $warnings.Add('Get-ComputerInfo firmware: no se obtuvieron propiedades.') }
    } catch { $warnings.Add('Get-ComputerInfo firmware: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Confirm-SecureBootUEFI','Get-ComputerInfo') -Warnings @($warnings.ToArray()) -Status $state)
}
