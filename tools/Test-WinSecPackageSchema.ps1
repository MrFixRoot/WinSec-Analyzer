# Design/CI full JSON Schema check. The application itself supports Windows PS5.1.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
if (-not (Get-Command Test-Json -ErrorAction SilentlyContinue) -or -not (Get-Command Test-Json).Parameters.ContainsKey('FetchExternalReference')) {throw 'This design tool requires a Test-Json host with local external-reference support.'}
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
$package=Get-WinSecTechnicalPackage -Root $PackageRoot
$directory=[IO.Path]::GetFullPath($PackageRoot)
function Assert-LocalReferences {
    param($Node)
    if (Test-WinSecContractType $Node 'object') {
        $ref=Get-WinSecContractField $Node '$ref'
        if ($ref -and ($ref -match '[:\\]' -or $ref.Contains('..'))) {throw 'Nonlocal schema reference rejected.'}
        foreach ($key in @(Get-WinSecContractNames $Node)) {Assert-LocalReferences (Get-WinSecContractField $Node $key)}
    } elseif (Test-WinSecContractType $Node 'array') {foreach ($child in $Node) {Assert-LocalReferences $child}}
}
foreach ($name in $package.Documents.Keys) {if ($name -like 'schemas/*') {Assert-LocalReferences $package.Documents[$name]}}
$checks=New-Object 'System.Collections.Generic.List[object]'
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $directory 'examples') -Filter '*.json' -File) {
    $doc=Read-WinSecContractJson $file.FullName
    $schema=if ($file.Name -eq 'manifest.json') {'manifest-context'} else {$doc.collector}
    if (-not (Test-Json -LiteralPath $file.FullName -SchemaFile (Join-Path $directory ('schemas/'+$schema+'.schema.json')) -FetchExternalReference -ErrorAction Stop)) {throw 'Example schema mismatch.'}
    [void]$checks.Add(@{file=$file.Name;valid=$true})
}
foreach ($file in Get-ChildItem -LiteralPath (Join-Path $directory 'catalogs') -Filter '*.json' -File) {
    if (-not (Test-Json -LiteralPath $file.FullName -SchemaFile (Join-Path $directory 'schemas/property-catalog.schema.json') -FetchExternalReference -ErrorAction Stop)) {throw 'Catalog schema mismatch.'}
    [void]$checks.Add(@{file=('catalogs/'+$file.Name);valid=$true})
}
$negative=New-Object 'System.Collections.Generic.List[string]'
$template=[IO.File]::ReadAllText((Join-Path $directory 'examples/LocalUsers.complete.json'))
foreach ($case in @('WRONG_BOOLEAN_TYPE','INVALID_AVAILABILITY','UNCATALOGED_FIELD')) {
    $bad=$template | ConvertFrom-Json -DateKind String
    switch ($case) {
        'WRONG_BOOLEAN_TYPE' {$bad.data.users.items[0].values.enabled='false'}
        'INVALID_AVAILABILITY' {$bad.data.users.state.availability='MAYBE'}
        'UNCATALOGED_FIELD' {$bad.data.users.items[0].values | Add-Member unknown 'SYNTHETIC'}
    }
    if (Test-Json -Json ($bad | ConvertTo-Json -Depth 60) -SchemaFile (Join-Path $directory 'schemas/LocalUsers.schema.json') -FetchExternalReference -ErrorAction SilentlyContinue) {throw ('Invalid document accepted by full schema validator: '+$case)}
    # Keep ISO values as strings for the runtime profile comparison.
    $normalized=$template | ConvertFrom-Json -DateKind String
    switch ($case) {
        'WRONG_BOOLEAN_TYPE' {$normalized.data.users.items[0].values.enabled='false'}
        'INVALID_AVAILABILITY' {$normalized.data.users.state.availability='MAYBE'}
        'UNCATALOGED_FIELD' {$normalized.data.users.items[0].values | Add-Member unknown 'SYNTHETIC'}
    }
    if ((Test-WinSecEvidenceStructure $normalized $package).valid) {throw ('Invalid document accepted by runtime schema profile: '+$case)}
    [void]$negative.Add($case)
}
$result=@{valid=$true;validator='Test-Json';powerShell=$PSVersionTable.PSVersion.ToString();referenceResolution='LOCAL_FILES_ONLY';checks=@($checks.ToArray());negativeCasesRejected=@($negative.ToArray());runtimeProfileAgreement=$true;semanticValidation='SEPARATE';liveWindowsCollection='NOT_RUN'}
if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),(($result | ConvertTo-Json -Depth 15)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
Write-Output ('PASS: '+$checks.Count+' full JSON Schema checks')
