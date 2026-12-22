# Synthetic historical snapshots. Exercise the exported CLI with the admin check mocked.
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
foreach ($name in 'EvidenceContract','EvidenceSemantics','NativeRepresentation','EvidenceV3','EvidenceReader') {
    . (Join-Path $repository "src/core/$name.ps1")
}
foreach ($name in 'New-TechnicalFixture','New-RepresentationProposalCases','New-TechnicalV3Fixture') {
    . (Join-Path $PSScriptRoot "fixtures/$name.ps1")
}

$checks = 0
function Check([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
    $script:checks++
}

function Write-TestJson($Path,$Value) {
    [IO.File]::WriteAllText($Path,(ConvertTo-Json -InputObject $Value -Depth 80),[Text.UTF8Encoding]::new($false))
}

function Invoke-TestAnalysis($Case,[string]$ReaderError,[string]$EvidenceState,[string]$CategoryStatus,[int]$Collected) {
    $outcome = & $module {
        param($Case)
        $script:unexpectedQueries = 0
        function script:Test-WinSecElevated { return $true }
        function script:Assert-WinSecWindows11 { $script:unexpectedQueries++; throw 'Unexpected platform query' }
        function script:Invoke-WinSecCollection { $script:unexpectedQueries++; throw 'Unexpected collection' }
        function script:Get-WinSecWindowsFirewallEvidence { $script:unexpectedQueries++; throw 'Unexpected firewall query' }
        $context = Get-WinSecSnapshotManifest -Snapshot $Case.ManifestPath
        $viewVersion = $null
        $readerError = $null
        try { $viewVersion = (Get-WinSecEvidenceFile -Context $context -CollectorId WindowsFirewall).viewOf.schemaVersion }
        catch { $readerError = $_.Exception.Message }
        # Each scenario must produce its own export, even when two errors give the same result.
        if (Test-Path -LiteralPath $Case.ExportPath -PathType Leaf) { [IO.File]::Delete($Case.ExportPath) }
        winsec -Analyze windowsFirewall -Nist -Snapshot $Case.ManifestPath -NonInteractive -NoBanner 6>$null
        [pscustomobject]@{
            ViewVersion = $viewVersion; ReaderError = $readerError; Queries = $script:unexpectedQueries
            Export = Read-WinSecContractJson $Case.ExportPath
        }
    } $Case
    $label = "v$($Case.Version)/$EvidenceState/$ReaderError"
    if ($ReaderError) { Check ($outcome.ReaderError -ceq $ReaderError) "$label reader rejection" }
    else { Check ($null -eq $outcome.ReaderError -and $outcome.ViewVersion -ceq $Case.Version) "$label automatic package lookup" }
    $report = $outcome.Export
    $category = @($report.categories)
    Check ($report.sourceRunId -ceq $Case.RunId -and $report.scope.type -ceq 'control' -and
        $report.scope.id -ceq 'WindowsFirewall' -and $null -eq $report.score) "$label fresh export and scope"
    Check ($category.Count -eq 1 -and $category[0].status -ceq $CategoryStatus -and $category[0].collected -eq $Collected -and
        @($category[0].evidence).Count -eq 1 -and $category[0].evidence[0].collector -ceq 'WindowsFirewall' -and
        $category[0].evidence[0].state -ceq $EvidenceState) "$label NIST evidence state"
    Check ($outcome.Queries -eq 0) "$label offline only"
    Check ((Get-FileHash -LiteralPath $Case.ManifestPath).Hash -ceq $Case.ManifestHash -and
        (Get-FileHash -LiteralPath $Case.EvidencePath).Hash -ceq $Case.EvidenceHash) "$label immutable snapshot"
}

$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\','/') + [IO.Path]::DirectorySeparatorChar
$temporary = [IO.Path]::GetFullPath((Join-Path $tempBase ('winsec-canonical-' + [guid]::NewGuid().ToString('N'))))
try {
    $module = Import-Module (Join-Path $repository 'WinSecAnalyzer.psm1') -Force -DisableNameChecking -PassThru
    $cases = @(foreach ($version in '2','3') {
        $source = Join-Path $temporary "fixture-$version"
        $fixture = if ($version -eq '2') { New-TechnicalFixture $source } else { New-TechnicalV3Fixture $source }
        $packageRoot = Join-Path $temporary ('contracts/' + $fixture.Document.catalogRef.sha256)
        $snapshot = Join-Path $temporary "Windows11_SYNTHETIC_26100/SYNTHETIC/v$version"
        $relative = 'SystemSecurity/WindowsFirewall.json'
        $evidencePath = Join-Path $snapshot $relative
        $manifestPath = Join-Path $snapshot 'manifest.json'
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $evidencePath))
        Write-TestJson $evidencePath $fixture.Document
        $evidenceHash = (Get-FileHash -LiteralPath $evidencePath).Hash
        $fixture.Manifest.collectors = @(@{
            id = 'WindowsFirewall'; domain = 'SystemSecurity'; status = $fixture.Document.status
            path = $relative; sha256 = $evidenceHash; collectedAtUtc = $fixture.Document.collectedAtUtc
        })
        Write-TestJson $manifestPath $fixture.Manifest
        $hashes = @{}
        foreach ($member in @('release.json') + @(Get-WinSecContractNames $fixture.Package.Release.files)) {
            $original = Join-Path $source $member
            $destination = Join-Path $packageRoot $member
            [void](New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force)
            Copy-Item -LiteralPath $original -Destination $destination
            $hashes[$destination] = (Get-FileHash -LiteralPath $original).Hash
        }
        [pscustomobject]@{
            Version = $version; RunId = $fixture.Manifest.runId; State = $fixture.Document.status
            ManifestPath = $manifestPath; ManifestHash = (Get-FileHash -LiteralPath $manifestPath).Hash
            EvidencePath = $evidencePath; EvidenceHash = $evidenceHash; PackageRoot = $packageRoot; PackageHashes = $hashes
            ReleasePath = Join-Path $packageRoot 'release.json'; ExportPath = Join-Path $snapshot 'export/nistcsf/windowsFirewall.json'
        }
    })
    Check ($cases[0].PackageRoot -cne $cases[1].PackageRoot) 'distinct package digests'
    foreach ($case in $cases) {
        $status = if ($case.State -ceq 'COMPLETED') { 'EVIDENCE_AVAILABLE' } else { 'PARTIAL_EVIDENCE' }
        Invoke-TestAnalysis $case '' $case.State $status 1
        $releaseBytes = [IO.File]::ReadAllBytes($case.ReleasePath)
        $withheld = $case.ReleasePath + '.withheld'
        Move-Item -LiteralPath $case.ReleasePath -Destination $withheld
        try { Invoke-TestAnalysis $case 'PACKAGE_MISSING' 'INTEGRITY_ERROR' 'NO_EVIDENCE' 0 }
        finally { Move-Item -LiteralPath $withheld -Destination $case.ReleasePath }
        $other = $cases | Where-Object Version -cne $case.Version
        try {
            [IO.File]::WriteAllBytes($case.ReleasePath,[IO.File]::ReadAllBytes($other.ReleasePath))
            Invoke-TestAnalysis $case 'PACKAGE_DIGEST_MISMATCH' 'INTEGRITY_ERROR' 'NO_EVIDENCE' 0
        } finally { [IO.File]::WriteAllBytes($case.ReleasePath,$releaseBytes) }
        $metadata = Join-Path $case.PackageRoot 'metadata.json'
        $metadataBytes = [IO.File]::ReadAllBytes($metadata)
        try {
            [IO.File]::AppendAllText($metadata,[Environment]::NewLine)
            Invoke-TestAnalysis $case 'PACKAGE_FILE_HASH_MISMATCH' 'INTEGRITY_ERROR' 'NO_EVIDENCE' 0
        } finally { [IO.File]::WriteAllBytes($metadata,$metadataBytes) }
        Invoke-TestAnalysis $case '' $case.State $status 1
        foreach ($file in $case.PackageHashes.Keys) {
            Check ((Get-FileHash -LiteralPath $file).Hash -ceq $case.PackageHashes[$file]) 'package bytes preserved after controls'
        }
    }
    Check (@(Get-ChildItem -LiteralPath $temporary -Filter manifest.json -File -Recurse).Count -eq 2) 'analysis creates no new snapshots'
    Write-Output "PASS: $checks canonical snapshot CLI checks (synthetic)"
} finally {
    if (-not $temporary.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($temporary) -notmatch '^winsec-canonical-[a-f0-9]{32}$') { throw 'Unsafe cleanup path.' }
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
