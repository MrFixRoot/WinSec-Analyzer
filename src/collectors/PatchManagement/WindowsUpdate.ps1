function Get-WinSecWindowsUpdateEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $policy=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' @('WUServer','WUStatusServer','DisableWindowsUpdateAccess','DoNotConnectToWindowsUpdateInternetLocations','SetDisableUXWUAccess','TargetReleaseVersion','TargetReleaseVersionInfo','ProductVersion','DeferFeatureUpdates','DeferQualityUpdates','ManagePreviewBuilds')
        # Los valores pueden contener endpoints internos; solo se conserva su presencia.
        foreach ($name in @('WUServer','WUStatusServer')) {
            if ($policy.values.Contains($name)) { $policy.values[$name]='[REDACTED_ENDPOINT]' }
        }
        $data.policy=$policy
    } catch { $warnings.Add('Windows Update policy unavailable.') }
    try {
        $data.auPolicy=Get-WinSecRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' @('AUOptions','NoAutoUpdate','ScheduledInstallDay','ScheduledInstallTime','UseWUServer','DetectionFrequencyEnabled','DetectionFrequency','NoAutoRebootWithLoggedOnUsers')
    } catch { $warnings.Add('Windows Update AU policy unavailable.') }
    foreach ($name in @('wuauserv','UsoSvc','BITS')) {
        try { $data[$name]=Select-WinSecProperties (Get-Service -Name $name -ErrorAction Stop) @('Name','Status','StartType') }
        catch { $warnings.Add('Update service '+$name+' unavailable.') }
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:WindowsUpdate','Get-Service') -Warnings @($warnings.ToArray()) -Status $state)
}
