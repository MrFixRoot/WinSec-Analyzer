function Get-WinSecInstalledHotfixesEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $hotfixes=New-Object 'System.Collections.Generic.List[object]'
    $installedOnFailures=0
    try {
        Get-HotFix -ErrorAction Stop | ForEach-Object {
            try {
                $hotfix=Select-WinSecProperties $_ @('HotFixID','Description','InstalledBy')
                $date=$null
                try { $date=Select-WinSecProperties $_ @('InstalledOn') }
                catch { $installedOnFailures++ }
                if ($null -ne $date -and $date.Contains('InstalledOn')) {
                    $datePosition=$hotfix.Count
                    if ($hotfix.Contains('InstalledBy')) { $datePosition-- }
                    $hotfix.Insert($datePosition,'InstalledOn',$date['InstalledOn'])
                }
                $hotfixes.Add($hotfix)
            } catch { $warnings.Add('Hotfix properties unavailable.') }
        }
    } catch { $warnings.Add('Get-HotFix query failed.') }
    if ($installedOnFailures -gt 0) {
        $warnings.Add(('Hotfix InstalledOn unavailable on {0} row(s).' -f $installedOnFailures))
    }
    if ($hotfixes.Count -gt 0 -or $warnings.Count -eq 0) {
        $data.hotfixes=$hotfixes.ToArray()
        $data.notice='Get-HotFix no representa necesariamente todos los tipos de actualizaciones instaladas.'
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Get-HotFix') -Warnings @($warnings.ToArray()) -Status $state)
}
