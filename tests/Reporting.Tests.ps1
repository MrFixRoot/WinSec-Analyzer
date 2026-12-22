[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-report test #50%20-'+[guid]::NewGuid().ToString('N'))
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
        $collectedAtUtc='2026-12-10T13:45:00.1200000Z'
        $manifest=@{schemaVersion='1';host='=SYNTHETIC<script>alert(1)</script>';runId='SYNTHETIC_RUN';status='PARTIAL';
            os=@{family='Windows11';build=22631;productType=1};collectors=@(
                @{id='Synthetic';domain='SystemSecurity';status='PARTIAL';path='evidence.json';sha256=$sha;collectedAtUtc=$collectedAtUtc},
                @{id='Missing';domain='SystemSecurity';status='ERROR';path='missing.json';sha256=('a'*64)},
                @{id='StorageError';domain='SystemSecurity';status='ERROR';path=$null;sha256=$null})}
        [void](Save-WinSecJson $manifestPath $manifest)
        $context=Get-WinSecSnapshotManifest $manifestPath
        $manifestSha=Get-WinSecHash $manifestPath
        $derivedRelative='export/nistcsf/systemSecurity.json'
        $correlationRelative='correlations/synthetic.json'
        $derived=Join-Path $temporary $derivedRelative
        $correlation=Join-Path $temporary $correlationRelative
        [void](Save-WinSecJson $derived @{status='OBSERVATIONAL';private='SYNTHETIC_DERIVED_VALUE'})
        [void](Save-WinSecJson $correlation @{status='INSUFFICIENT_EVIDENCE';private='SYNTHETIC_CORRELATION_VALUE'})
        $derivedSha=Get-WinSecHash $derived
        $correlationSha=Get-WinSecHash $correlation
        $paths=@(Invoke-WinSecReport -Context $context -Format All 6>$null)
        Check ($paths.Count -eq 3) 'ALL_THREE_FORMATS'
        $json=Read-WinSecContractJson ($paths | Where-Object {$_ -like '*.json'})
        Check ($json.reportType -ceq 'WinSec Evidence Index' -and $json.sourceRunId -ceq 'SYNTHETIC_RUN') 'DEFAULT_JSON_CONTRACT_PRESERVED'
        Check ($json.collectors[0].collectedAtUtc -is [string] -and
            $json.collectors[0].collectedAtUtc -ceq $collectedAtUtc) 'JSON_PRESERVES_RECORDED_UTC_TEXT'
        $jsonError=@($json.collectors | Where-Object {$_.id -ceq 'StorageError'})
        Check ($jsonError.Count -eq 1 -and $jsonError[0].status -ceq 'ERROR' -and
            $null -ne $jsonError[0].PSObject.Properties['path'] -and $null -eq $jsonError[0].path -and
            $null -ne $jsonError[0].PSObject.Properties['sha256'] -and $null -eq $jsonError[0].sha256) 'JSON_PRESERVES_FAILED_STORAGE_NULLS'
        $indexed=@{}
        foreach ($entry in $json.analyses) { $indexed[$entry.path]=$entry.sha256 }
        Check ($json.analyses.Count -eq 2 -and $indexed[$derivedRelative] -ceq $derivedSha -and
            $indexed[$correlationRelative] -ceq $correlationSha) 'ANALYSIS_AND_CORRELATION_HASHES_INDEXED'
        $html=Get-Content ($paths | Where-Object {$_ -like '*.html'}) -Raw -Encoding UTF8
        $csv=Get-Content ($paths | Where-Object {$_ -like '*.csv'}) -Raw -Encoding UTF8
        Check ($html.Contains('&lt;script&gt;') -and -not $html.Contains('<script>')) 'HTML_ESCAPES_UNTRUSTED_METADATA'
        Check ($html.Contains('Content-Security-Policy') -and -not $html.Contains('<script src=')) 'HTML_HAS_NO_ACTIVE_EXTERNAL_DEPENDENCIES'
        Check ($html.Contains('<tr><td>collector</td><td>StorageError</td><td>SystemSecurity</td><td>ERROR</td><td></td><td></td><td></td><td>MISSING</td></tr>')) 'HTML_INDEX_INCLUDES_FAILED_STORAGE_ROW'
        Check (($html+$csv) -notmatch 'SYNTHETIC_(PRIVATE|DERIVED|CORRELATION)_VALUE') 'ONLY_INDEX_METADATA_EXPORTED'
        $rows=@($csv | ConvertFrom-Csv)
        Check ($rows.Count -eq 5 -and @($rows | Where-Object {$_.integrity -eq 'VERIFIED'}).Count -eq 1) 'CSV_VERIFIED_SOURCE'
        $missing=@($rows | Where-Object {$_.id -ceq 'Missing'})
        Check ($missing.Count -eq 1 -and $missing[0].integrity -ceq 'MISSING' -and $missing[0].path -ceq 'missing.json' -and
            $missing[0].expectedSha256 -ceq ('a'*64) -and [string]::IsNullOrEmpty($missing[0].observedSha256)) 'MISSING_FILE_RETAINS_PATH_AND_EXPECTED_HASH'
        $unsaved=@($rows | Where-Object {$_.id -ceq 'StorageError'})
        Check ($unsaved.Count -eq 1 -and $unsaved[0].type -ceq 'collector' -and $unsaved[0].status -ceq 'ERROR' -and
            $unsaved[0].integrity -ceq 'MISSING' -and [string]::IsNullOrEmpty($unsaved[0].path) -and
            [string]::IsNullOrEmpty($unsaved[0].expectedSha256) -and [string]::IsNullOrEmpty($unsaved[0].observedSha256)) 'FAILED_STORAGE_IS_MISSING_WITHOUT_FILE_METADATA'
        Check (@($rows | Where-Object {$_.integrity -eq 'HASHED_DERIVED_OUTPUT'}).Count -eq 2) 'DERIVED_NOT_AUTHENTICATED'
        $historicalRows=@(Get-WinSecReportRows @{collectors=@(
            @{id='MissingPath';status='ERROR'},@{id='EmptyPath';status='ERROR';path='';sha256=$sha});analyses=@()} $temporary)
        Check ($historicalRows.Count -eq 2 -and $historicalRows[0].integrity -ceq 'MISSING' -and
            $historicalRows[1].integrity -ceq 'MISSING' -and $historicalRows[1].expectedSha256 -ceq $sha -and
            [string]::IsNullOrEmpty($historicalRows[1].observedSha256)) 'HISTORICAL_OMITTED_AND_EMPTY_PATHS_ARE_MISSING'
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
        $reportOutput=@(winsec -Report -ReportFormat All -Snapshot $manifestPath -NoBanner -NonInteractive 6>&1)
        $links=@($reportOutput | ForEach-Object { $_.ToString() } | Where-Object { $_ -like 'Reporte guardado: file:///*' })
        Check ($links.Count -eq 3 -and (@($links | Where-Object { $_ -match '\x1b|\x07' }).Count -eq 0)) 'ALL_REPORTS_PRINT_LOCAL_URLS_WITHOUT_TERMINAL_CONTROL_IN_BATCH'
        foreach ($link in $links) {
            $target=[Uri]::new($link.Substring('Reporte guardado: '.Length),[UriKind]::Absolute)
            Check ($target.IsFile -and -not $target.IsUnc -and (Test-Path -LiteralPath $target.LocalPath -PathType Leaf) -and
                $target.LocalPath.Contains(' #50%20-') -and $target.AbsoluteUri.Contains('%20%2350%2520-')) 'REPORT_URL_ROUNDTRIPS_SPECIAL_PATH_CHARACTERS'
        }
        $extendedPath='\\?\C:\SYNTHETIC\report.html'
        $unlinked=@(Show-WinSecReportLink -Path $extendedPath -PlainText 6>&1) -join "`n"
        Check ($unlinked -ceq ('Reporte guardado: '+$extendedPath)) 'A_PATH_WITHOUT_A_LOCAL_URI_STAYS_VISIBLE'
        Fails {winsec -ReportFormat Csv -NoBanner} 'FORMAT_WITHOUT_REPORT_REJECTED'
        Fails {winsec -Report -ReportFormat Invalid -Snapshot $manifestPath -NoBanner} 'UNKNOWN_FORMAT_REJECTED'
        $context.Manifest.os.productType=3
        Fails {Invoke-WinSecReport $context} 'SERVER_SNAPSHOT_REJECTED'
        $context.Manifest.os.productType=1
        Check ((Get-WinSecHash $source) -ceq $sha -and (Get-WinSecHash $manifestPath) -ceq $manifestSha -and
            (Get-WinSecHash $derived) -ceq $derivedSha -and (Get-WinSecHash $correlation) -ceq $correlationSha) 'SOURCE_MANIFEST_AND_DERIVED_UNCHANGED'
        # A junction in a derived subtree must never be followed by the indexer.
        $outside=Join-Path $temporary 'outside';[void](New-Item -ItemType Directory -Path $outside)
        $junction=Join-Path $temporary 'correlations/linked'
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
