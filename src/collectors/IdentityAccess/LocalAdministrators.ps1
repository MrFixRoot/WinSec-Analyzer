function Get-WinSecLocalAdministratorsEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $groups=@(Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop)
        if ($groups.Count -eq 1 -and $null -ne $groups[0]) {
            $g=$groups[0]
            $data.administratorGroup=Select-WinSecProperties $g @('Name','SID')
        } else { $warnings.Add('Get-LocalGroup: no se obtuvo un grupo Administradores unico.') }
    } catch { $warnings.Add('Get-LocalGroup: '+$_.CategoryInfo.Category) }
    if ($data.Contains('administratorGroup')) {
        try {
            $data.members=@(Get-LocalGroupMember -Group $g -ErrorAction Stop | ForEach-Object {
                Select-WinSecProperties $_ @('Name','SID','PrincipalSource','ObjectClass')
            })
        } catch { $warnings.Add('Get-LocalGroupMember: '+$_.CategoryInfo.Category) }
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-LocalGroup','Get-LocalGroupMember') -Warnings @($warnings.ToArray()) -Status $state)
}
