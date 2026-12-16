function Get-WinSecTCPListenersEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $unreadableAppliedSettings=0
    try {
        $data.tcp=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | ForEach-Object {
            $listener=Select-WinSecProperties $_ @('LocalAddress','LocalPort','State','OwningProcess','CreationTime')
            try {
                $setting=Select-WinSecProperties $_ @('AppliedSetting')
                if ($setting.Contains('AppliedSetting')) { $listener['AppliedSetting']=$setting['AppliedSetting'] }
            } catch { $unreadableAppliedSettings++ }
            $listener
        })
        if ($unreadableAppliedSettings -gt 0) {
            $warnings.Add(('TCP listeners: AppliedSetting unavailable on {0} row(s).' -f $unreadableAppliedSettings))
        }
    } catch { $warnings.Add('TCP listeners: '+$_.CategoryInfo.Category) }
    try {
        $data.udp=@(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object {
            Select-WinSecProperties $_ @('LocalAddress','LocalPort','OwningProcess')
        })
    } catch { $warnings.Add('UDP endpoints: '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-NetTCPConnection','Get-NetUDPEndpoint') -Warnings @($warnings.ToArray()) -Status $state)
}
