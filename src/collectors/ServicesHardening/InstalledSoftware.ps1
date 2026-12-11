function Get-WinSecInstalledSoftwareEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $records=New-Object 'System.Collections.Generic.List[object]'
    $rootObserved=$false
    foreach ($root in $roots) {
        try {
            if (Test-Path -LiteralPath $root -ErrorAction Stop) {
                Get-ChildItem -LiteralPath $root -ErrorAction Stop | ForEach-Object {
                    try {
                        $item=Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop
                        if ($null -ne $item -and $null -ne $item.PSObject.Properties['DisplayName']) {
                            $record=Select-WinSecProperties $item @('DisplayName','DisplayVersion','Publisher','InstallDate','SystemComponent','WindowsInstaller')
                            if ($record['DisplayName']) { $records.Add($record) }
                        }
                    } catch { $warnings.Add('Uninstall entry: '+$_.CategoryInfo.Category) }
                }
            }
            $rootObserved=$true
        } catch { $warnings.Add('Uninstall registry: '+$_.CategoryInfo.Category) }
    }
    $data.software=$records.ToArray()
    $state=if ($rootObserved -or $records.Count -gt 0) { 'COMPLETED' } else { 'ERROR' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:Uninstall') -Warnings @($warnings.ToArray()) -Status $state)
}
