function Get-WinSecSmartScreenEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $data.explorer=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' @('SmartScreenEnabled')
    } catch { $warnings.Add('SmartScreen Explorer registry: '+$_.CategoryInfo.Category) }
    try {
        $data.policy=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' @('EnableSmartScreen','ShellSmartScreenLevel')
    } catch { $warnings.Add('SmartScreen Windows policy registry: '+$_.CategoryInfo.Category) }
    try {
        $data.edge=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' @('SmartScreenEnabled','SmartScreenPuaEnabled')
    } catch { $warnings.Add('SmartScreen Edge policy registry: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:Explorer','Registry:SmartScreen') -Warnings @($warnings.ToArray()) -Status $state)
}
