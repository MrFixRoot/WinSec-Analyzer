# The public command runs against synthetic snapshots. Live collection is forbidden in this suite.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-analysis-md-'+[guid]::NewGuid().ToString('N'))
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        param($temporary)
        $checks=New-Object 'Collections.Generic.List[string]'
        function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
        function Initialize-WinSecExecution {return $true}
        function Get-CimInstance {throw 'Unexpected CIM query'}
        function Get-ItemProperty {throw 'Unexpected registry query'}
        function Invoke-WinSecCollection {throw 'Unexpected collection'}

        function Set-FixtureProperty {
            param($Row,[string]$Path,$Value)
            $parts=$Path.Split('.')
            for ($i=0;$i -lt $parts.Count-1;$i++) {
                if (-not $Row.Contains($parts[$i])) { $Row[$parts[$i]]=[ordered]@{} }
                $Row=$Row[$parts[$i]]
            }
            $Row[$parts[-1]]=$Value
        }
        $pack=Read-WinSecContractJson (Join-Path $script:WinSecRoot 'config/baselines/WinSec/windows11-pro.json')
        foreach ($rule in $pack.rules) {
            $when=Get-WinSecContractField $rule 'when'
            $where=Get-WinSecContractField $rule 'where'
            $itemPath=Get-WinSecContractField $rule 'itemPath'
            $alternative=@($rule.allowedValues | Where-Object { -not (Test-WinSecAllowedObservation $_ @($rule.expected)) })[0]
            foreach ($case in @('PASS','FAIL','NOT_ASSESSED')) {
                $document=[ordered]@{}
                if ($when) { Set-FixtureProperty $document $when.path $when.expected }
                $value=if ($case -eq 'NOT_ASSESSED') { 'SYNTHETIC_UNKNOWN' }
                    elseif (($case -eq 'PASS') -eq ($rule.operator -ne 'notequals')) { $rule.expected }
                    else { $alternative }
                if ($itemPath) {
                    $row=[ordered]@{}
                    foreach ($filter in $where) { Set-FixtureProperty $row $filter.path $filter.expected }
                    Set-FixtureProperty $row $itemPath $value
                    Set-FixtureProperty $document $rule.path @($row)
                } else { Set-FixtureProperty $document $rule.path $value }
                $actual=Measure-WinSecBaselineRule $document $rule
                Check ($actual.status -ceq $case) ($rule.id+'_'+$case)
            }
            if ($when) {
                Set-FixtureProperty $document $when.path (@($when.allowedValues | Where-Object {$_ -cne $when.expected})[0])
                Check ((Measure-WinSecBaselineRule $document $rule).status -ceq 'NOT_APPLICABLE') ($rule.id+'_APPLICABILITY')
            }
            if ((Get-WinSecContractField $rule 'maximumItems') -eq 1) {
                $known=[ordered]@{}; $unknown=[ordered]@{}
                foreach ($filter in $where) {
                    Set-FixtureProperty $known $filter.path $filter.expected
                    Set-FixtureProperty $unknown $filter.path $filter.expected
                }
                $invalid=if ($rule.operator -eq 'notequals') { $rule.expected } else { $alternative }
                Set-FixtureProperty $known $itemPath $invalid
                Set-FixtureProperty $unknown $itemPath $null
                Set-FixtureProperty $document $rule.path @($known,$unknown)
                Check ((Measure-WinSecBaselineRule $document $rule).status -ceq 'NOT_ASSESSED') ($rule.id+'_DUPLICATE_UNTYPED_ROW')
            }
        }
        $localAccount=@($pack.rules | Where-Object {$_.id -ceq 'WSB-USER-001'})[0]
        $accountEvidence=@{data=@{users=@(@{Enabled=$true;PrincipalSource='MicrosoftAccount';PasswordRequired=$false})}}
        Check ((Measure-WinSecBaselineRule $accountEvidence $localAccount).status -ceq 'NOT_ASSESSED') 'CONNECTED_ACCOUNT_NOT_JUDGED_BY_LOCAL_FLAG'
        $sourcePath=Join-Path $temporary 'manifest.json'
        $catalog=@(Get-WinSecCatalog)
        $records=@(foreach ($control in $catalog) {
            $id=$control.id
            $data=[ordered]@{}
            $state='COMPLETED'
            switch ($id) {
                'UAC' { $data.policies=@{values=@{EnableLUA=0}} }
                'SecureBoot' { $data.enabled=$false; $state='PARTIAL' }
                'WindowsFirewall' { $data.profiles=@(@{Name='Public';Enabled='False'},@{Name='Private';Enabled='True'}) }
                'DNSAndProxy' { $data.dnsServers=@(@{ServerAddresses=@('SYNTHETIC_PRIVATE_RESOLVER')}) }
                'InstalledSoftware' { $data.software=@(@{Name='SYNTHETIC_PRIVATE_SOFTWARE'}) }
                'PendingReboot' { $data.indicators=@{windowsUpdateRebootRequired=$false;pendingFileRenameOperations=$true} }
            }
            $file=$id+'.json'
            $path=Join-Path $temporary $file
            [void](Save-WinSecJson $path @{schemaVersion='1';runId='SYNTHETIC_MARKDOWN';collector=$id;status=$state;data=$data})
            $hash=if ($id -eq 'TPM') { '0'*64 } else { Get-WinSecHash $path }
            @{id=$id;domain=$control.domain;status=$state;path=$file;sha256=$hash}
        })
        [void](Save-WinSecJson $sourcePath @{schemaVersion='1';runId='SYNTHETIC_MARKDOWN';host='SYNTHETIC';status='PARTIAL';
            os=@{family='Windows11';edition='Professional';build=26100;productType=1};collectors=$records})
        $sha=Get-WinSecHash $sourcePath
        $targets=@('all')+@($catalog.domain | Select-Object -Unique)+@($catalog.id)
        foreach ($framework in @('nistcsf','winsecbaseline')) {
            $flag=if ($framework -eq 'nistcsf') {@{Nist=$true}} else {@{WinSecBaseline=$true}}
            foreach ($target in $targets) {
                winsec -a $target @flag -Snapshot $sourcePath -NoBanner -NonInteractive 6>$null
                $name=Get-WinSecResultName $target
                $path=Join-Path $temporary ('export/'+$framework+'/'+$name+'.md')
                $contents=[IO.File]::ReadAllText($path,[Text.Encoding]::UTF8)
                $expected=@($catalog | Where-Object {$target -eq 'all' -or $_.id -eq $target -or $_.domain -eq $target})
                $headingCount=[regex]::Matches($contents,'(?m)^## ').Count
                Check ($headingCount -eq $expected.Count -and $contents -match 'SYNTHETIC\\_MARKDOWN') ($framework+'_'+$target+'_COVERAGE')
                foreach ($selected in $expected) {
                    Check ($contents.Contains('## '+$selected.id+' / '+$selected.domain)) ($framework+'_'+$target+'_'+$selected.id)
                }
                Check ($contents -notmatch 'SYNTHETIC_PRIVATE|SYNTHETIC\\_PRIVATE') ($framework+'_'+$target+'_NO_RAW_INVENTORY')
                if ($framework -eq 'nistcsf') {
                    Check ([regex]::Matches($contents,'(?m)^- \*\*NIST CSF\*\* \[[A-Z]{2}\.[A-Z]{2}-\d{2}\]').Count -ge $expected.Count) ($target+'_NIST_LINKS')
                } else {
                    Check ($contents -notmatch 'NIST CSF|nvlpubs\.nist\.gov') ($target+'_WINSEC_REFERENCES_ONLY')
                }
            }
        }
        $winsec=[IO.File]::ReadAllText((Join-Path $temporary 'export/winsecbaseline/all.md'))
        $nist=[IO.File]::ReadAllText((Join-Path $temporary 'export/nistcsf/all.md'))
        Check ($winsec -match '\*\*Nivel de riesgo\*\* Medio' -and $winsec -match '\*\*Nivel de riesgo\*\* Alto' -and
            $winsec -match '\*\*Valor observado\*\* 0' -and $winsec.Contains('settings-and-configuration')) 'WINSEC_FAILURE_RISK_REASON_AND_REFERENCE'
        Check ($nist -match '(?s)WSB-UAC-001.*?Resultado relacionado.*?PR\.PS-01') 'NIST_FINDING_AND_OUTCOME'
        Check ($nist -match '(?s)## SecureBoot.*?Evidencia parcial.*?Criterio no evaluado' -and
            $nist -match '(?s)## TPM.*?Integridad no verificada.*?Criterio no evaluado') 'PARTIAL_AND_TAMPERED_EVIDENCE_REMAIN_UNASSESSED'
        Check ($winsec -match '(?s)## InstalledSoftware.*?Riesgo sin determinar') 'INVENTORY_REQUIRES_CONTEXT'
        Check ($winsec -match '(?s)## PendingReboot.*?Windows Update \\\(No\\\)') 'FALSE_REBOOT_INDICATOR_REMAINS_FALSE'
        Check ((Get-WinSecHash $sourcePath) -ceq $sha) 'SOURCE_MANIFEST_PRESERVED'
        $lockedPath=Join-Path $temporary 'export/winsecbaseline/uac.md'
        $jsonPath=Join-Path $temporary 'export/winsecbaseline/uac.json'
        $priorHash=Get-WinSecHash $jsonPath
        $reader=[IO.File]::Open($lockedPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $failed=$false
            try { winsec -a uac -w -Snapshot $sourcePath -NoBanner -NonInteractive 6>$null }
            catch { $failed=$true }
            Check ($failed -and (Get-WinSecHash $jsonPath) -ceq $priorHash) 'LOCKED_MARKDOWN_PRESERVES_COMPANION_JSON'
        } finally { $reader.Dispose() }
        Check ($null -eq (Format-WinSecMarkdownLink 'unsafe' 'javascript:alert(1)') -and
            (ConvertTo-WinSecMarkdownText '<img>[link](x)') -notmatch '(?<!\\)<img>') 'MARKDOWN_NEUTRALIZES_UNTRUSTED_LINKS_AND_HTML'
        $checks.Count
    } $temporary
    Write-Output ('PASS: '+$count+' framework Markdown assertions.')
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
    Remove-Module WinSecAnalyzer -Force
}
