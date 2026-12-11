function Get-WinSecAuditPolicyEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $state='ERROR'
    try {
        # PowerShell 5.1 represents redirected native stderr as ErrorRecord objects.
        $ErrorActionPreference='Continue'
        $result=@(& auditpol.exe /get /category:* /r 2>&1)
        $exitCode=$LASTEXITCODE
        $data.csvOutput=@($result | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ })
        $data.exitCode=$exitCode
        if (@($result | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }).Count -gt 0) {
            $warnings.Add('auditpol: stderr omitido del CSV.')
        }
        if ($exitCode -ne 0) { $warnings.Add('auditpol exit code: '+$exitCode) }
        if ([string]::IsNullOrWhiteSpace($data.csvOutput -join '')) {
            $warnings.Add('auditpol: no se obtuvo salida CSV.')
        } else { $state='COMPLETED' }
    } catch { $warnings.Add('auditpol: '+$_.CategoryInfo.Category) }
    return (New-WinSecPayload -Data $data -Sources @('auditpol /get /category:* /r') -Warnings @($warnings.ToArray()) -Status $state)
}
