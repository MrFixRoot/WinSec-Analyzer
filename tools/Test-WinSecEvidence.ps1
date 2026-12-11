# Offline package/evidence validation; this tool never queries Windows or starts UAC.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Manifest,
      [Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
try {
    $document=Read-WinSecContractJson $Evidence
    $context=Read-WinSecContractJson $Manifest
    $package=Get-WinSecTechnicalPackage -Root $PackageRoot -CatalogRef $document.catalogRef
    $result=Test-WinSecEvidenceContract -Document $document -Manifest $context -Package $package
    $result | ConvertTo-Json -Depth 20
    if (-not $result.valid) {exit 1}
} catch {
    [pscustomobject]@{valid=$false;packageError=$_.Exception.Message;structural=$null;semantic=$null} | ConvertTo-Json -Depth 5
    exit 1
}
