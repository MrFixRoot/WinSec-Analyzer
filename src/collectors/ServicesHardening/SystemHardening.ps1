function Get-WinSecSystemHardeningEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $data.lsa=Get-WinSecRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' @('RunAsPPL','RunAsPPLBoot','LimitBlankPasswordUse','RestrictAnonymous','RestrictAnonymousSAM','NoLMHash','DisableDomainCreds','EveryoneIncludesAnonymous','LmCompatibilityLevel')
    } catch { $warnings.Add('Registry:LSA: '+$_.CategoryInfo.Category) }
    try {
        $data.wdigest=Get-WinSecRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' @('UseLogonCredential')
    } catch { $warnings.Add('Registry:WDigest: '+$_.CategoryInfo.Category) }
    try {
        $data.autorun=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' @('NoDriveTypeAutoRun','NoAutorun')
    } catch { $warnings.Add('Registry:AutoRun: '+$_.CategoryInfo.Category) }
    try {
        $data.removableStorage=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' @('Deny_All')
    } catch { $warnings.Add('Registry:RemovableStorage: '+$_.CategoryInfo.Category) }
    try {
        $data.remoteAssistance=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' @('fAllowToGetHelp','fAllowUnsolicited')
    } catch { $warnings.Add('Registry:RemoteAssistance: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:LSA','Registry:Policies') -Warnings @($warnings.ToArray()) -Status $state)
}
