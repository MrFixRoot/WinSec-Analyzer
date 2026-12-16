function Get-WinSecInstalledHotfixesEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $hotfixes=New-Object 'System.Collections.Generic.List[object]'
    try {
        Get-HotFix -ErrorAction Stop | ForEach-Object {
            try { $hotfixes.Add((Select-WinSecProperties $_ @('HotFixID','Description','InstalledOn','InstalledBy'))) }
            catch { $warnings.Add('Hotfix properties unavailable.') }
        }
    } catch { $warnings.Add('Get-HotFix query failed.') }
    if ($hotfixes.Count -gt 0 -or $warnings.Count -eq 0) {
        $data.hotfixes=$hotfixes.ToArray()
        $data.notice='Get-HotFix no representa necesariamente todos los tipos de actualizaciones instaladas.'
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-HotFix') -Warnings @($warnings.ToArray()) -Status $state)
}
