[CmdletBinding()]
param([Parameter(Mandatory)][string]$ProposalRoot,[Parameter(Mandatory)][string]$ExamplesRoot,[string]$Report)
$ErrorActionPreference='Stop'
if ($PSVersionTable.PSVersion.Major -lt 7 -or -not (Get-Command Test-Json -ErrorAction SilentlyContinue)) { throw 'REGISTRY_SCHEMA_REQUIRES_PS7' }
$checks=New-Object 'Collections.Generic.List[object]'
foreach ($file in @(Get-ChildItem -LiteralPath $ExamplesRoot -Filter '*.json' -File -Recurse)) {
    $raw=[IO.File]::ReadAllText($file.FullName)
    $document=ConvertFrom-Json -InputObject $raw
    if ($document.kind -cne 'WINSEC_REGISTRY_PILOT_1' -or $document.state -cne 'EXPERIMENTAL_NOT_A_SNAPSHOT' -or
        @('UAC','SystemHardening','SmartScreen') -cnotcontains $document.collector) { throw 'REGISTRY_SCHEMA_NOT_A_SYNTHETIC_PILOT' }
    foreach ($source in $document.sourceRuns.PSObject.Properties) {
        if ($source.Value.provenance -cne 'SYNTHETIC_DECLARATION_ONLY') { throw 'REGISTRY_SCHEMA_NOT_A_SYNTHETIC_PILOT' }
    }
    $schema=Join-Path $ProposalRoot ('schemas/'+$document.collector+'.schema.json')
    if (-not (Test-Json -Json $raw -SchemaFile $schema -ErrorAction Stop)) { throw 'REGISTRY_SCHEMA_POSITIVE_FAILED' }
    [void]$checks.Add(@{fixture=$file.Name;case='POSITIVE';passed=$true})
    foreach ($name in @('kind','extra','ubr','scope','missing')) {
        $negative=ConvertFrom-Json -InputObject $raw
        switch ($name) {
            'kind' { $negative.kind='3' }
            'extra' { $negative | Add-Member -NotePropertyName extra -NotePropertyValue 'SYNTHETIC_REJECT' }
            'ubr' { $negative.os.ubr='0' }
            'scope' { @($negative.sourceRuns.PSObject.Properties)[0].Value.scope='CURRENT_USER' }
            'missing' { $negative.PSObject.Properties.Remove('definitionsSha256') }
        }
        $valid=Test-Json -Json (ConvertTo-Json -InputObject $negative -Depth 50 -Compress) -SchemaFile $schema -ErrorAction SilentlyContinue
        if ($valid) { throw ('REGISTRY_SCHEMA_NEGATIVE_ACCEPTED_'+$name) }
        [void]$checks.Add(@{fixture=$file.Name;case=$name;passed=$true})
    }
}
if ($checks.Count -eq 0) { throw 'REGISTRY_SCHEMA_NO_FIXTURES' }
$result=[ordered]@{validator='PowerShell Test-Json full schema';runtime=$PSVersionTable.PSVersion.ToString();checks=$checks.Count;passed=$true;nativeQueries=$false;cases=@($checks.ToArray())}
if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json -InputObject $result -Depth 20))}
Write-Output ('PASS: '+$checks.Count+' registry schema checks in PS7; synthetic fixtures only')
