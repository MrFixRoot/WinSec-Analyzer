function Get-WinSecGuestAccountEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $guests=@(Get-LocalUser -ErrorAction Stop | Where-Object { [string]$_.SID -match '\AS-1-5-21-(?:[0-9]+-){3}501\z' })
        $data.guests=@($guests | ForEach-Object { Select-WinSecProperties $_ @('Name','SID','Enabled','PasswordRequired') })
        if ($guests.Count -ne 1) { $warnings.Add('No se identifico una unica cuenta Guest integrada.') }
    } catch { $warnings.Add('Get-LocalUser (Guest): '+$_.CategoryInfo.Category) }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-LocalUser') -Warnings @($warnings.ToArray()) -Status $state)
}
