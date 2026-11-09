[CmdletBinding()]
param([string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $root 'src/core/EvidenceReader.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-reader-test-'+[guid]::NewGuid().ToString('N'))
$cases=New-Object 'System.Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$cases.Add(@{name=$Name;passed=$true})}
function Fails {param([scriptblock]$Action,[string]$Code) $failure=$null;try {& $Action} catch {$failure=$_};Check ($null -ne $failure -and $failure.Exception.Message -eq $Code) $Code}
function Write-TestJson {param($Path,$Value) [IO.File]::WriteAllText($Path,((ConvertTo-Json -InputObject $Value -Depth 70)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
try {
    $f=New-TechnicalFixture $temporary
    $legacyFile=Join-Path $temporary 'legacy.json'
    $legacy=@{schemaVersion='1';collector='WindowsFirewall';runId='SYNTHETIC';status='PARTIAL';data=@{untouched=@{extra=@('SYNTHETIC',0,$false)};profiles=@(@{Name='Public';Enabled='False'})};warnings=@('SYNTHETIC')}
    Write-TestJson $legacyFile $legacy
    $hash=(Get-FileHash -LiteralPath $legacyFile).Hash
    $read=Read-WinSecEvidenceDocument -Path $legacyFile -Manifest @{} -ExpectedSha256 $hash
    Check ($read.data.untouched.extra.Count -eq 3 -and $read.data.untouched.extra[2] -eq $false) 'V1_PRESERVES_UNKNOWN_FIELDS_AND_FALSE'
    Check ((Get-WinSecHistoricalExecutionContext @{}).availability -eq 'UNKNOWN') 'OLD_CONTEXT_IS_UNKNOWN_NO_LIVE_FALLBACK'
    $canonical=Join-Path $temporary 'canonical.json'
    Write-TestJson $canonical $f.Document
    $canonicalHash=(Get-FileHash -LiteralPath $canonical).Hash
    $read=Read-WinSecEvidenceDocument -Path $canonical -Manifest $f.Manifest -PackageRoot $temporary -ExpectedSha256 $canonicalHash -View Canonical
    Check ($read.schemaVersion -eq '2' -and $read.data.rules.items[0].key -eq 'SYNTHETIC-RULE') 'V2_CANONICAL_OFFLINE'
    $view=Read-WinSecEvidenceDocument -Path $canonical -Manifest $f.Manifest -PackageRoot $temporary -ExpectedSha256 $canonicalHash
    Check ($view.schemaVersion -eq '1' -and $view.viewOf.schemaVersion -eq '2') 'V2_LEGACY_VIEW_EXPLICITLY_MARKED'
    Check ($view.data.profiles[0].Name -eq 'Public' -and $view.data.profiles[0].Enabled -eq 'False') 'NORMALIZED_LEGACY_FIELDS_RECONSTRUCTED'
    Check ($view.data.rules[0].DisplayName -eq 'SYNTHETIC DISPLAY') 'DISJOINT_REMAINDER_RECONSTRUCTED'
    Check ((Get-FileHash -LiteralPath $canonical).Hash -eq $canonicalHash -and (Get-FileHash -LiteralPath $legacyFile).Hash -eq $hash) 'READERS_NEVER_REWRITE_EVIDENCE'
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $f.Manifest.collectors=@(@{id='WindowsFirewall';path='canonical.json';sha256=$canonicalHash})
    $context=[pscustomobject]@{Base=$temporary;Manifest=$f.Manifest;TechnicalPackageRoot=$temporary}
    $integrated=& (Get-Module WinSecAnalyzer) {param($context) Get-WinSecEvidenceFile -Context $context -CollectorId WindowsFirewall} $context
    Check ($integrated.data.rules[0].DisplayName -eq 'SYNTHETIC DISPLAY') 'MODULE_STORAGE_INTEGRATION_WITH_STRICT_MODE'
    Fails {Read-WinSecEvidenceDocument -Path $canonical -Manifest $f.Manifest -PackageRoot $temporary -ExpectedSha256 ('0'*64)} 'EVIDENCE_HASH_MISMATCH'
    Fails {Read-WinSecEvidenceDocument -Path $canonical -Manifest $f.Manifest -ExpectedSha256 $canonicalHash} 'PACKAGE_MISSING'
    Fails {Read-WinSecEvidenceDocument -Path $canonical -Manifest $f.Manifest -PackageRoot $temporary} 'CANONICAL_EVIDENCE_HASH_REQUIRED'
    $future=Join-Path $temporary 'future.json';Write-TestJson $future @{schemaVersion='99'}
    Fails {Read-WinSecEvidenceDocument -Path $future -Manifest $f.Manifest} 'EVIDENCE_VERSION_UNSUPPORTED'
    $metadata=Join-Path $temporary 'metadata.json';$bytes=[IO.File]::ReadAllBytes($metadata)
    [IO.File]::WriteAllText($metadata,'{}')
    Fails {Get-WinSecTechnicalPackage -Root $temporary -CatalogRef $f.Document.catalogRef} 'PACKAGE_FILE_HASH_MISMATCH'
    [IO.File]::WriteAllBytes($metadata,$bytes)
    if ($PackageRoot) {
        $m=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/manifest.json')
        $package=Get-WinSecTechnicalPackage -Root $PackageRoot -CatalogRef $m.catalogRef
        foreach ($cid in @('WindowsFirewall','WindowsDefender')) {
            $path=Join-Path $PackageRoot ('examples/'+$cid+'.complete.json');$sha=(Get-FileHash -LiteralPath $path).Hash
            $view=Read-WinSecEvidenceDocument -Path $path -Manifest $m -PackageRoot $PackageRoot -ExpectedSha256 $sha
            Check ($view.schemaVersion -eq '1') ('DESIGN_PROJECTION_'+$cid)
            $full=Read-WinSecContractJson $path
            foreach ($field in $package.Catalogs[$cid].legacyRemainder) {
                $row=(Get-WinSecContractField $full.data $field.dataset).items[0]
                if ($null -eq (Get-WinSecContractField $row 'legacyRemainder')) {$row | Add-Member legacyRemainder ([pscustomobject]@{})}
                if ($null -eq (Get-WinSecContractField $row.legacyRemainder $field.sourceId)) {$row.legacyRemainder | Add-Member $field.sourceId ([pscustomobject]@{})}
                $source=Get-WinSecContractField $row.legacyRemainder $field.sourceId
                $source | Add-Member $field.nativeProperty $(if ($field.nativeProperty -like 'Disable*') {$false} else {'SYNTHETIC_'+$field.nativeProperty})
            }
            Check (Test-WinSecEvidenceContract $full $m $package).valid ('ALL_LEGACY_DESTINATIONS_VALIDATE_'+$cid)
            $projected=ConvertTo-WinSecLegacyEvidence $full $m $package
            $layout=Get-WinSecContractField $package.Documents['legacy-layouts.json'] $cid
            foreach ($group in $layout.groups) {
                $records=Get-WinSecContractField $projected.data $group.target
                $record=if ($group.shape -eq 'ARRAY') {$records[0]} else {$records}
                Check (@(Get-WinSecContractNames $record).Count -eq @(Get-WinSecContractNames $group.fields).Count) ('ALL_FIELDS_PRESERVED_'+$cid+'_'+$group.target)
            }
        }
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsFirewall.multistore.json')
        $view=ConvertTo-WinSecLegacyEvidence $doc $m $package
        Check (@($view.data.rules).Count -eq 1) 'LEGACY_VIEW_SELECTS_ACTIVE_STORE_WITHOUT_MIXING_LOCAL'
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/LocalUsers.complete.json')
        Fails {ConvertTo-WinSecLegacyEvidence $doc $m $package} 'LEGACY_PROJECTION_UNVERIFIED'
        $doc=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/WindowsDefender.partial.json')
        Fails {ConvertTo-WinSecLegacyEvidence $doc $m $package} 'LEGACY_ASR_PAIRING_UNAVAILABLE'
    }
    if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),((@{runtime=$PSVersionTable.PSVersion.ToString();cases=@($cases.ToArray());liveCollection='NOT_RUN'} | ConvertTo-Json -Depth 20)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$cases.Count+' offline reader checks')
} finally {
    $resolved=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-reader-test-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
