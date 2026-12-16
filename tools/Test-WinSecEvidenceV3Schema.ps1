# Offline full-schema checks for a readers-only package and synthetic examples.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$ExamplesRoot,[string]$Report)
$ErrorActionPreference='Stop';$root=Split-Path -Parent $PSScriptRoot
foreach ($name in @('EvidenceContract','EvidenceSemantics','NativeRepresentation','EvidenceV3','EvidenceReader')) {. (Join-Path $root ('src/core/'+$name+'.ps1'))}
if (-not (Get-Command Test-Json).Parameters.ContainsKey('FetchExternalReference')) {throw 'Full schema check requires PowerShell with local reference support.'}
$package=Get-WinSecTechnicalPackage -Root $PackageRoot
function Assert-LocalRef {
    param($Node)
    if (Test-WinSecContractType $Node 'object') {
        $ref=Get-WinSecContractField $Node '$ref'
        if ($ref -and ($ref -match '[:\\]' -or $ref.Contains('..'))) {throw 'Nonlocal schema reference forbidden.'}
        foreach ($name in @(Get-WinSecContractNames $Node)) {Assert-LocalRef (Get-WinSecContractField $Node $name)}
    } elseif (Test-WinSecContractType $Node 'array') {foreach ($child in $Node) {Assert-LocalRef $child}}
}
foreach ($name in $package.Documents.Keys) {if ($name -like 'schemas/*') {Assert-LocalRef $package.Documents[$name]}}
$checks=New-Object 'Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add(@{name=$Name;passed=$true})}
$manifest=Read-WinSecContractJson (Join-Path $ExamplesRoot 'manifest.json')
$doc=Read-WinSecContractJson (Join-Path $ExamplesRoot 'WindowsFirewall.json')
if ($manifest.host -cne 'SYNTHETIC_DESIGN_HOST') {throw 'Only independent synthetic examples are allowed in this schema suite.'}
foreach ($file in @('manifest.json','WindowsFirewall.json')) {
    $schema=if ($file -eq 'manifest.json') {'manifest-context'} else {'WindowsFirewall'}
    Check (Test-Json -LiteralPath (Join-Path $ExamplesRoot $file) -SchemaFile (Join-Path $PackageRoot ('schemas/'+$schema+'.schema.json')) -FetchExternalReference -ErrorAction Stop) ('SCHEMA_'+$schema)
}
Check (Test-Json -LiteralPath (Join-Path $PackageRoot 'catalogs/WindowsFirewall.json') -SchemaFile (Join-Path $PackageRoot 'schemas/property-catalog.schema.json') -FetchExternalReference -ErrorAction Stop) 'CATALOG_METASCHEMA_2'
Check (Test-WinSecEvidenceContract $doc $manifest $package).valid 'FULL_RUNTIME_STRUCTURE_AND_SEMANTICS'
foreach ($kind in @('extra-value','wrong-version','redundant-nativeValue','numeric-json-value')) {
    $bad=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $doc -Depth 90) -DateKind String
    switch ($kind) {
        'extra-value' {$bad.data.rules.items[0].values | Add-Member forbidden 'EXTRA'}
        'wrong-version' {$bad.schemaVersion='2'}
        'redundant-nativeValue' {$state=@($bad.data.rules.items[0].fieldStates.PSObject.Properties)[0].Value;$state | Add-Member nativeValue 'REDUNDANT'}
        'numeric-json-value' {$bad.data.rules.items[0].values.profiles=9}
    }
    $valid=Test-Json -Json (ConvertTo-Json -InputObject $bad -Depth 90) -SchemaFile (Join-Path $PackageRoot 'schemas/WindowsFirewall.schema.json') -FetchExternalReference -ErrorAction SilentlyContinue
    Check (-not $valid) ('REJECT_'+$kind)
}
$bad=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $doc -Depth 90) -DateKind String
$bad.data.rules.items[0].values.profiles=@('9')
Check (Test-Json -Json (ConvertTo-Json -InputObject $bad -Depth 90) -SchemaFile (Join-Path $PackageRoot 'schemas/WindowsFirewall.schema.json') -FetchExternalReference -ErrorAction Stop) 'PHYSICAL_SCHEMA_ALONE_DOES_NOT_PROVE_REFERENCED_TYPE'
Check (-not (Test-WinSecEvidenceContract $bad $manifest $package).valid) 'SEMANTICS_REJECTS_ENUM_AS_ARRAY'
if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),(ConvertTo-Json -InputObject @{runtime=$PSVersionTable.PSVersion.ToString();cases=@($checks.ToArray());nativeQueriesPerformed=$false;writerEnabled=$false;windowsValidated=0} -Depth 30),[Text.UTF8Encoding]::new($false))}
Write-Output ('PASS: '+$checks.Count+' full v3 schema/runtime checks; synthetic examples only')
