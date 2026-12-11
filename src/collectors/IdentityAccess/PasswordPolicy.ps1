function Get-WinSecPasswordPolicyEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $state='ERROR'
    try {
        # En PowerShell 5.1, Stop interrumpe comandos nativos aunque stderr este redirigido.
        $ErrorActionPreference='Continue'
        # net accounts depende del idioma: preservamos salida, no fingimos que fue interpretada.
        $result=@(& net.exe accounts 2>$null)
        $exitCode=$LASTEXITCODE
        $data.rawOutput=@($result | ForEach-Object { [string]$_ })
        $data.exitCode=$exitCode
        if ($exitCode -ne 0) { $warnings.Add('net accounts exit code: '+$exitCode) }
        if ([string]::IsNullOrWhiteSpace($data.rawOutput -join '')) {
            $warnings.Add('net accounts: no se obtuvo salida de la consulta.')
        } else { $state='COMPLETED' }
    } catch { $warnings.Add('net accounts: '+$_.CategoryInfo.Category) }
    return (New-WinSecPayload -Data $data -Sources @('net accounts') -Warnings @($warnings.ToArray()) -Status $state)
}
