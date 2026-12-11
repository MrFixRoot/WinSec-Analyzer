[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-report-test-'+[guid]::NewGuid().ToString('N'))
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    [void](New-Item -ItemType Directory -Path $temporary)
    $result=& (Get-Module WinSecAnalyzer) {
        param($temporary)
        $checks=New-Object 'Collections.Generic.List[string]'
        function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
        function Fails {param([scriptblock]$Action,[string]$Name) $failed=$false;try {$null=& $Action} catch {$failed=$true};Check $failed $Name}
        function Assert-WinSecWindows11 {throw 'Unexpected OS query'}
        function Get-CimInstance {throw 'Unexpected CIM query'}
        function Get-ItemProperty {throw 'Unexpected registry query'}
        function Invoke-WinSecCollection {throw 'Unexpected collection'}
        function Initialize-WinSecExecution {param($Parameters,[switch]$NonInteractive,[switch]$ElevationAttempted) return $true}
        $source=Join-Path $temporary 'evidence.json';$manifestPath=Join-Path $temporary 'manifest.json'
        [void](Save-WinSecJson $source @{schemaVersion='1';data=@{sentinel='SYNTHETIC_PRIVATE_VALUE'}})
        $sha=Get-WinSecHash $source
        $manifest=@{schemaVersion='1';host='=SYNTHETIC<script>alert(1)</script>';runId='SYNTHETIC_RUN';status='PARTIAL';
            os=@{family='Windows11';build=22631;productType=1};collectors=@(
                @{id='Synthetic';domain='SystemSecurity';status='PARTIAL';path='evidence.json';sha256=$sha},
                @{id='Missing';domain='SystemSecurity';status='ERROR';path='missing.json';sha256=('a'*64)})}
        [void](Save-WinSecJson $manifestPath $manifest)
        $context=Get-WinSecSnapshotManifest $manifestPath
        $manifestSha=Get-WinSecHash $manifestPath
        $derived=Join-Path $temporary 'export/nistcsf/systemSecurity.json'
        [void](Save-WinSecJson $derived @{status='OBSERVATIONAL';private='SYNTHETIC_DERIVED_VALUE'})
        $derivedSha=Get-WinSecHash $derived
        $paths=@(Invoke-WinSecReport -Context $context -Format All 6>$null)
        Check ($paths.Count -eq 3) 'ALL_THREE_FORMATS'
        $json=Get-Content ($paths | Where-Object {$_ -like '*.json'}) -Raw -Encoding UTF8 | ConvertFrom-Json
        Check ($json.reportType -ceq 'WinSec Evidence Index' -and $json.sourceRunId -ceq 'SYNTHETIC_RUN') 'DEFAULT_JSON_CONTRACT_PRESERVED'
        Check ($json.analyses.Count -eq 1 -and $json.analyses[0].sha256 -ceq $derivedSha) 'DERIVED_HASH_INDEXED'
        $html=Get-Content ($paths | Where-Object {$_ -like '*.html'}) -Raw -Encoding UTF8
        $csv=Get-Content ($paths | Where-Object {$_ -like '*.csv'}) -Raw -Encoding UTF8
        Check ($html.Contains('&lt;script&gt;') -and -not $html.Contains('<script>')) 'HTML_ESCAPES_UNTRUSTED_METADATA'
        Check ($html.Contains('Content-Security-Policy') -and -not $html.Contains('<script src=')) 'HTML_HAS_NO_ACTIVE_EXTERNAL_DEPENDENCIES'
        Check (-not $html.Contains('SYNTHETIC_PRIVATE_VALUE') -and -not $csv.Contains('SYNTHETIC_DERIVED_VALUE')) 'ONLY_INDEX_METADATA_EXPORTED'
        $rows=@($csv | ConvertFrom-Csv)
        Check ($rows.Count -eq 3 -and @($rows | Where-Object {$_.integrity -eq 'VERIFIED'}).Count -eq 1) 'CSV_VERIFIED_SOURCE'
        Check (@($rows | Where-Object {$_.integrity -eq 'MISSING'}).Count -eq 1) 'MISSING_IS_NOT_VERIFIED'
        Check (@($rows | Where-Object {$_.integrity -eq 'HASHED_DERIVED_OUTPUT'}).Count -eq 1) 'DERIVED_NOT_AUTHENTICATED'
        Check ($rows[0].host.StartsWith("'=")) 'SPREADSHEET_FORMULA_NEUTRALIZED'
        foreach ($text in @('=1+1','+1','-1','@SUM(A1)',"`t=1",'  =1',([string][char]0xFEFF+'=1'))) {
            $malicious=[pscustomobject]@{type='collector';id=$text;domain='Synthetic';status='PARTIAL';path='evidence.json';expectedSha256='';observedSha256='';integrity='UNVERIFIED'}
            $safe=@((ConvertTo-WinSecReportCsv $json @($malicious)) | ConvertFrom-Csv)
            Check ($safe[0].id.StartsWith("'")) 'FORMULA_PREFIX_OR_CONTROL_ESCAPED'
        }
        $normal=[pscustomobject]@{type='collector';id='SYNTHETIC, "quoted"';domain='Synthetic';status='PARTIAL';path='evidence.json';expectedSha256='';observedSha256='';integrity='UNVERIFIED'}
        $roundtrip=@((ConvertTo-WinSecReportCsv $json @($normal)) | ConvertFrom-Csv)
        Check ($roundtrip[0].id -ceq $normal.id) 'CSV_QUOTES_AND_COMMAS_ROUNDTRIP'
        $mismatch=$context.Manifest.collectors[0].sha256;$context.Manifest.collectors[0].sha256='b'*64
        # json was parsed separately; make the mismatching row explicit there.
        $json.collectors[0].sha256='b'*64
        Check (@(Get-WinSecReportRows $json $temporary)[0].integrity -ceq 'MISMATCH') 'HASH_MISMATCH_REPORTED'
        $json.collectors[0].sha256='invalid'
        Check (@(Get-WinSecReportRows $json $temporary)[0].integrity -ceq 'UNVERIFIED') 'INVALID_HISTORICAL_HASH_UNVERIFIED'
        $json.collectors[0].sha256=$sha;$context.Manifest.collectors[0].sha256=$mismatch
        foreach ($relative in @('../outside.json','C:\outside.json','sub/../../outside.json','file.json:stream')) {
            $json.collectors[0].path=$relative
            Fails {Get-WinSecReportRows $json $temporary} 'TRAVERSAL_OR_ALTERNATE_STREAM_REJECTED'
        }
        $json.collectors[0].path='evidence.json'
        $empty=@{sourceRunId='SYNTHETIC';host='SYNTHETIC';generatedAtUtc='SYNTHETIC'}
        Check ((ConvertTo-WinSecReportCsv $empty @()).StartsWith('"sourceRunId","host"')) 'EMPTY_CSV_RETAINS_HEADER'
        $second=Invoke-WinSecReport -Context $context 6>$null
        Check ($second -ne $paths[0] -and $second -like '*.report.json') 'DEFAULT_IS_JSON_AND_REPEAT_CREATES_NEW_REPORT'
        Fails {Save-WinSecReportText $second 'SHOULD_NOT_REPLACE'} 'TEXT_WRITER_CREATE_ONLY'
        Check ((Get-Content $second -Raw) -ne 'SHOULD_NOT_REPLACE') 'EXISTING_REPORT_PRESERVED'
        Check (@(Get-ChildItem $temporary -Filter '*.tmp').Count -eq 0) 'TEMPORARIES_REMOVED_AFTER_WRITE_FAILURE'
        $parsed=ConvertFrom-WinSecInputCommand 'winsec -Report -ReportFormat Csv'
        Check ($parsed.Report -and $parsed.ReportFormat -ceq 'Csv') 'LITERAL_MENU_COMMAND_SUPPORTS_FORMAT'
        Check (((Get-WinSecCommandCompletion 'winsec -Report -ReportFormat ').Matches -join ',') -ceq 'Json,Html,Csv,All') 'FORMAT_TAB_COMPLETION'
        Check ((Get-WinSecCommandCompletion 'winsec -Report -').Matches -contains '-ReportFormat') 'REPORT_FORMAT_SWITCH_COMPLETION'
        Check ((Get-Command (Join-Path $script:WinSecRoot 'run.ps1')).Parameters.ContainsKey('ReportFormat')) 'ENTRYPOINT_FORMAT_PARAMETER'
        winsec -Report -ReportFormat Csv -Snapshot $manifestPath -NoBanner -NonInteractive 6>$null
        Fails {winsec -ReportFormat Csv -NoBanner} 'FORMAT_WITHOUT_REPORT_REJECTED'
        Fails {winsec -Report -ReportFormat Invalid -Snapshot $manifestPath -NoBanner} 'UNKNOWN_FORMAT_REJECTED'
        $context.Manifest.os.productType=3
        Fails {Invoke-WinSecReport $context} 'SERVER_SNAPSHOT_REJECTED'
        $context.Manifest.os.productType=1
        Check ((Get-WinSecHash $source) -ceq $sha -and (Get-WinSecHash $manifestPath) -ceq $manifestSha -and (Get-WinSecHash $derived) -ceq $derivedSha) 'SOURCE_MANIFEST_AND_DERIVED_UNCHANGED'
        # A junction in a derived subtree must never be followed by the indexer.
        $outside=Join-Path $temporary 'outside';[void](New-Item -ItemType Directory -Path $outside)
        $junction=Join-Path $temporary 'correlations'
        [void](New-Item -ItemType Junction -Path $junction -Target $outside)
        try { Fails {Invoke-WinSecReport $context} 'DERIVED_REPARSE_PATH_REJECTED' }
        finally { [IO.Directory]::Delete($junction) }
        @{checks=$checks.Count;cases=@($checks.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);nativeQueries=$false}
    } $temporary
    if ($Report) { [IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 8)) }
    Write-Output ('PASS: '+$result.checks+' reporting checks; '+$result.runtime)
} finally {
    Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary)
    if ($resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()),[StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $resolved)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
