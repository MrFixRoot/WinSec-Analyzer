function Get-WinSecEventLogConfigurationEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $names=@('Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Firewall With Advanced Security/Firewall')
    $logs=@()
    foreach ($name in $names) {
        try {
            $log=Get-WinEvent -ListLog $name -ErrorAction Stop
            $record=Select-WinSecProperties $log @('LogName','IsEnabled','MaximumSizeInBytes','RecordCount','LogMode','LogType','IsClassicLog')
            if ($record['LogName'] -is [string] -and $record['LogName'] -ieq $name) {
                $logs+=,$record
            } else { $warnings.Add('Event log '+$name+': no se obtuvieron metadatos del canal solicitado.') }
        } catch { $warnings.Add('Event log '+$name+': '+$_.CategoryInfo.Category) }
    }
    $data.logs=@($logs)
    $state=if ($logs.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-WinEvent -ListLog') -Warnings @($warnings.ToArray()) -Status $state)
}
