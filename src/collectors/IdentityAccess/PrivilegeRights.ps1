function Get-WinSecPrivilegeRightsEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    $tmp=Join-Path ([IO.Path]::GetTempPath()) ('winsec-rights-'+[guid]::NewGuid().ToString('N')+'.inf')
    $log=[IO.Path]::ChangeExtension($tmp,'.log')
    try {
        $ErrorActionPreference='Continue'
        $null=& secedit.exe /export /cfg $tmp /areas USER_RIGHTS /log $log /quiet 2>$null
        $exitCode=$LASTEXITCODE
        if ($exitCode -ne 0) {
            $warnings.Add('secedit exit code: '+$exitCode)
        } elseif (-not (Test-Path -LiteralPath $tmp -PathType Leaf -ErrorAction Stop)) {
            $warnings.Add('secedit: no se obtuvo el archivo de exportacion.')
        } else {
            $rights=[ordered]@{}
            $inRights=$false
            $foundRights=$false
            $invalid=$false
            foreach ($line in @(Get-Content -LiteralPath $tmp -ErrorAction Stop)) {
                $entry=$line.Trim()
                if (-not $entry -or $entry.StartsWith(';')) { continue }
                if ($entry.StartsWith('[')) {
                    if ($inRights -and $entry -notmatch '^\[[^\[\]]+\]$') { $invalid=$true }
                    $inRights=$entry -ieq '[Privilege Rights]'
                    if ($inRights) {
                        if ($foundRights) { $invalid=$true }
                        $foundRights=$true
                    }
                    continue
                }
                if (-not $inRights) { continue }
                if ($entry -match '^(Se[A-Za-z0-9]+(?:Right|Privilege))\s*=\s*(.*)$' -and -not $rights.Contains($matches[1])) {
                    $rights[$matches[1]]=$matches[2].Trim()
                } else { $invalid=$true }
            }
            if (-not $foundRights) { $warnings.Add('secedit: falta la seccion Privilege Rights.') }
            elseif ($invalid) { $warnings.Add('secedit: la seccion Privilege Rights contiene entradas invalidas o duplicadas.') }
            if ($foundRights -and (-not $invalid -or $rights.Count -gt 0)) { $data.userRights=$rights }
        }
    } catch { $warnings.Add('secedit: '+$_.CategoryInfo.Category) }
    finally {
        foreach ($path in @($tmp,$log)) {
            try {
                if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) {
                    Remove-Item -LiteralPath $path -Force -ErrorAction Stop
                }
            } catch { $warnings.Add('secedit temporary file cleanup: '+$_.CategoryInfo.Category) }
        }
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources @('secedit /export /areas USER_RIGHTS') -Warnings @($warnings.ToArray()) -Status $state)
}
