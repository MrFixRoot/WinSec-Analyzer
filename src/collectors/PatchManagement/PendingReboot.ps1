function Get-WinSecPendingRebootEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $flags=[ordered]@{}
    try {
        $flags.windowsUpdateRebootRequired=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop
    } catch { $warnings.Add('Windows Update reboot indicator unavailable.') }
    try {
        $flags.componentBasedServicingRebootPending=Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop
    } catch { $warnings.Add('Component Based Servicing reboot indicator unavailable.') }
    try {
        $session=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        $properties=Select-WinSecProperties $session @('PendingFileRenameOperations')
        $operations=$properties['PendingFileRenameOperations']
        $hasOperations=$false
        if ($null -ne $operations) {
            if ($operations -isnot [array]) { throw 'Unexpected pending file rename value.' }
            foreach ($operation in $operations) {
                if ($operation -isnot [string]) { throw 'Unexpected pending file rename value.' }
                if ($operation.Length -gt 0) { $hasOperations=$true }
            }
            # Un destino vacio es valido cuando la lista contiene una operacion.
            if ($operations.Count -gt 0 -and -not $hasOperations) { throw 'Pending file rename entries are empty.' }
        }
        $flags.pendingFileRenameOperations=$hasOperations
    } catch { $warnings.Add('Session Manager reboot indicator unavailable.') }
    if ($flags.Count -gt 0) { $data.indicators=$flags }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('Registry:WindowsUpdate RebootRequired','Registry:CBS RebootPending','Registry:Session Manager') -Warnings @($warnings.ToArray()) -Status $state)
}
