[CmdletBinding()]
param([string]$ReferenceCoreRoot,[string]$PackageRoot,[string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/core/EvidenceContract.ps1')
. (Join-Path $root 'src/core/EvidenceSemantics.ps1')
. (Join-Path $PSScriptRoot 'fixtures/New-TechnicalFixture.ps1')
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-performance-test-'+[guid]::NewGuid().ToString('N'))
$checks=New-Object 'System.Collections.Generic.List[object]'
function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add(@{name=$Name;passed=$true})}
function Clone-Value {param($Value) $options=@{};if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {$options.DateKind='String'};return ((ConvertTo-Json -InputObject $Value -Depth 90 -Compress) | ConvertFrom-Json @options)}
function Invoke-CoreCorpus {
    param($CoreRoot,$Fixture,$PackageRoot)
    . (Join-Path $CoreRoot 'EvidenceContract.ps1');. (Join-Path $CoreRoot 'EvidenceSemantics.ps1');. (Join-Path $CoreRoot 'EvidenceReader.ps1')
    $results=New-Object 'System.Collections.Generic.List[object]'
    $cases=@(
        @{name='boolean-true';value=@{};schema=$true},
        @{name='boolean-false';value=@{};schema=$false},
        @{name='types';value=$false;schema=@{type=@('string','null')}},
        @{name='null';value=$null;schema=@{type='null';const=$null}},
        @{name='required-exact-case';value=@{Name=$null};schema=@{type='object';required=@('Name','name')}},
        @{name='present-null';value=@{Name=$null};schema=@{properties=@{Name=@{type='null'}};required=@('Name');additionalProperties=$false}},
        @{name='unknown-field';value=@{other=1};schema=@{properties=@{Name=@{}};additionalProperties=$false}},
        @{name='object-bounds';value=@{a=1};schema=@{minProperties=2;maxProperties=0}},
        @{name='property-names';value=@{x=1};schema=@{propertyNames=@{pattern='^y$'}}},
        @{name='array-bounds';value=@(1,2);schema=@{minItems=3;maxItems=1;items=@{type='string'}}},
        @{name='array-unique';value=@('A','a');schema=@{uniqueItems=$true}},
        @{name='enum-case';value='allow';schema=@{enum=@('Allow','Block')}},
        @{name='enum-string-type';value=1;schema=@{enum=@('1')}},
        @{name='enum-mixed';value='1';schema=@{enum=@(1,'1',$true,$null)}},
        @{name='enum-empty';value='x';schema=@{enum=@()}},
        @{name='enum-unicode';value=('e'+[char]769);schema=@{enum=@([string][char]233)}},
        @{name='enum-control';value=('a'+[char]0);schema=@{enum=@('a')}},
        @{name='const-unicode';value=('e'+[char]769);schema=@{const=[string][char]233}},
        @{name='const-control';value=('a'+[char]0);schema=@{const='a'}},
        @{name='const-string';value=1;schema=@{const='1'}},
        @{name='const-number';value=2;schema=@{const=1}},
        @{name='integer';value=1.5;schema=@{type='integer'}},
        @{name='range';value=5;schema=@{minimum=6;maximum=4}},
        @{name='string-rules';value='x';schema=@{minLength=2;maxLength=0;pattern='^y$';format='unknown'}},
        @{name='date-format';value='2026-11-10T00:00:00Z';schema=@{format='date-time'}},
        @{name='all-of';value=1;schema=@{allOf=@(@{type='string'},@{minimum=2})}},
        @{name='any-of';value=$false;schema=@{anyOf=@(@{type='string'},@{type='integer'})}},
        @{name='one-of';value=1;schema=@{oneOf=@(@{type='number'},@{type='integer'})}},
        @{name='not';value=1;schema=@{not=@{type='integer'}}},
        @{name='conditional-then';value=1;schema=@{if=@{type='integer'};then=@{minimum=2};else=$false}},
        @{name='conditional-else';value='a';schema=@{if=@{type='integer'};then=$false;else=@{minLength=2}}},
        @{name='keyword';value='x';schema=@{unsupported=$true}},
        @{name='unvisited-keyword';value=@{};schema=@{properties=@{absent=@{unsupported=$true}}}},
        @{name='unsafe-ref';value=@{};schema=@{'$ref'='https://example.invalid/schema.json'}},
        @{name='missing-ref';value=@{};schema=@{'$ref'='absent.schema.json'}},
        @{name='local-ref-siblings';value=1;schema=@{'$defs'=@{v=@{type='integer'}};'$ref'='#/$defs/v';minimum=2}},
        @{name='escaped-ref';value='x';schema=@{'$defs'=@{'a/b~c'=@{type='integer'}};'$ref'='#/$defs/a~1b~0c'}},
        @{name='recursive-ref';value=@{};schema=@{'$ref'='#'}}
    )
    $deep=@{type='integer'}
    foreach ($i in 1..100) {$deep=@{properties=@{absent=$deep}}}
    $cases+=@{name='deep-unvisited-schema';value=@{};schema=$deep}
    foreach ($case in $cases) {
        $file='schemas/probe.schema.json';$package=@{Documents=@{$file=$case.schema}}
        $issues=New-Object 'System.Collections.Generic.List[object]'
        Invoke-WinSecSchemaNode $case.value $case.schema $file $package $issues
        [void]$results.Add(@{name=$case.name;errors=@($issues.ToArray() | Sort-Object path,code -CaseSensitive -Culture 'en-US')})
    }
    # A direct node can differ from the document used to resolve its local references.
    $issues=New-Object 'System.Collections.Generic.List[object]'
    Invoke-WinSecSchemaNode 'x' @{'$ref'='#'} 'schemas/probe.schema.json' @{Documents=@{'schemas/probe.schema.json'=@{type='integer'}}} $issues
    [void]$results.Add(@{name='reference-root-separation';errors=@($issues.ToArray())})
    $f=$Fixture
    foreach ($mode in @('VALID','UNKNOWN','LATE_BINDING','SENSITIVE','DUPLICATE','ROW_OVERRIDE_ISOLATION','SOURCE_PRECEDENCE')) {
        $d=Clone-Value $f.Document
        if ($mode -eq 'UNKNOWN') {$d.data.rules.items[0].values.action='FutureAction'}
        if ($mode -eq 'SENSITIVE') {$d.warnings=@(@{code='SYNTHETIC';message='password=SYNTHETIC'})}
        if ($mode -eq 'DUPLICATE') {$d.data.rules.items=@($d.data.rules.items[0],$d.data.rules.items[0]);$d.data.rules.completeness.returned=2;$d.data.rules.completeness.knownTotal=2}
        if ($mode -eq 'ROW_OVERRIDE_ISOLATION') {
            $other=Clone-Value $d.data.rules.items[0];$other.key='SYNTHETIC-SECOND';$other.entityId=Get-WinSecEntityId $d 'rules' $other $d.sourceRuns.fwRules
            $other.bindings.fwPorts.recordKey='SYNTHETIC-SECOND';$other.bindings.fwPorts.inputEntityId=$other.entityId
            $d.data.rules.items=@($d.data.rules.items[0],$other);$d.data.rules.completeness.returned=2;$d.data.rules.completeness.knownTotal=2
            $d.data.rules.items[0].values.action='FutureAction'
            $d.data.rules.items[0].fieldStates | Add-Member 'windows.firewall.rule.action' @{availability='COLLECTED';quality='UNINTERPRETED';reason='UNKNOWN_ENUM'}
            $d.data.rules.state.quality='PARTIAL';$d.status='PARTIAL';$d.warnings=@(@{code='SYNTHETIC';message='Synthetic future enum.'})
        }
        if ($mode -eq 'SOURCE_PRECEDENCE') {
            $d.data.rules.fieldStates | Add-Member 'windows.firewall.rule.action' @{sourceRef='fwRules'}
            $d.data.rules.items[0] | Add-Member fieldSources @{'windows.firewall.rule.action'='fwPorts'}
        }
        if ($mode -eq 'LATE_BINDING') {
            $items=New-Object 'System.Collections.Generic.List[object]'
            foreach ($i in 1..64) {
                $row=Clone-Value $d.data.rules.items[0];$row.key='SYNTHETIC-'+$i;$row.entityId=Get-WinSecEntityId $d 'rules' $row $d.sourceRuns.fwRules
                $row.bindings.fwPorts.recordKey='SYNTHETIC-'+$i;$row.bindings.fwPorts.inputEntityId=$row.entityId;[void]$items.Add($row)
            }
            $d.data.rules.items=@($items.ToArray());$d.data.rules.completeness.returned=64;$d.data.rules.completeness.knownTotal=64
            $d.data.rules.items[63].bindings.fwPorts.inputEntityId='bad'
        }
        [void]$results.Add(@{name=('contract-'+$mode);result=(Test-WinSecEvidenceContract $d $f.Manifest $f.Package)})
    }
    if ($PackageRoot) {
        $package=Get-WinSecTechnicalPackage -Root $PackageRoot;$manifest=Read-WinSecContractJson (Join-Path $PackageRoot 'examples/manifest.json')
        foreach ($file in Get-ChildItem (Join-Path $PackageRoot 'examples') -Filter '*.json' -File | Sort-Object Name) {
            if ($file.Name -eq 'manifest.json') {continue}
            $d=Read-WinSecContractJson $file.FullName;$projection=$null;$errorCode=$null
            try {$projection=ConvertTo-WinSecLegacyEvidence $d $manifest $package} catch {$errorCode=$_.Exception.Message}
            [void]$results.Add(@{name=$file.Name;result=(Test-WinSecEvidenceContract $d $manifest $package);projection=$projection;projectionError=$errorCode})
        }
    }
    return ,@($results.ToArray())
}
try {
    $fixture=New-TechnicalFixture $temporary
    $current=Invoke-CoreCorpus (Join-Path $root 'src/core') $fixture $PackageRoot
    Check (@($current | Where-Object {$_.name -eq 'contract-VALID'})[0].result.valid) 'VALID_CONTRACT_PRESERVED'
    foreach ($name in @('UNKNOWN','LATE_BINDING','SENSITIVE','DUPLICATE')) {Check (-not @($current | Where-Object {$_.name -eq ('contract-'+$name)})[0].result.valid) ('REJECT_'+$name)}
    foreach ($name in @('ROW_OVERRIDE_ISOLATION','SOURCE_PRECEDENCE')) {Check (@($current | Where-Object {$_.name -eq ('contract-'+$name)})[0].result.valid) ('PRESERVE_'+$name)}
    foreach ($name in @('unvisited-keyword','deep-unvisited-schema')) {Check (@($current | Where-Object {$_.name -eq $name})[0].errors.Count -eq 0) ('PRESERVE_'+$name)}
    foreach ($name in @('enum-control','const-control')) {Check (@($current | Where-Object {$_.name -eq $name})[0].errors.Count -gt 0) ('REJECT_'+$name)}
    foreach ($name in @('enum-unicode','const-unicode')) {Check (@($current | Where-Object {$_.name -eq $name})[0].errors.Count -eq 0) ('PRESERVE_'+$name)}
    $obj=[pscustomobject]@{Name=$null;Empty=@();Flag=$false;Zero=0}
    Check ($null -eq (Get-WinSecContractField $obj 'name')) 'EXACT_CASE_LOOKUP'
    Check (Resolve-WinSecContractPointer $obj '/Name').Found 'NULL_IS_PRESENT'
    Check (-not (Resolve-WinSecContractPointer $obj '/name').Found) 'DIFFERENT_CASE_IS_ABSENT'
    Check ((Get-WinSecContractField $obj 'Empty') -is [array]) 'EMPTY_ARRAY_TYPE_PRESERVED'
    Check ((Get-WinSecContractField $obj 'Flag') -ceq $false -and (Get-WinSecContractField $obj 'Zero') -ceq 0) 'FALSE_AND_ZERO_PRESERVED'
    $first=Test-WinSecEvidenceStructure $fixture.Document $fixture.Package
    $schema=$fixture.Package.Documents['schemas/WindowsFirewall.schema.json']
    $schema | Add-Member unsupported $true
    $second=Test-WinSecEvidenceStructure $fixture.Document $fixture.Package
    $schema.PSObject.Properties.Remove('unsupported')
    Check ($first.valid -and -not $second.valid) 'NO_STALE_SCHEMA_PLAN_BETWEEN_CALLS'
    $property=@($fixture.Package.Catalogs.WindowsFirewall.properties | Where-Object {$_.id -eq 'windows.firewall.rule.action'})[0]
    $known=$property.admittedValues.known;$property.admittedValues.known=@('Block')
    $changed=Test-WinSecEvidenceSemantics $fixture.Document $fixture.Manifest $fixture.Package
    $property.admittedValues.known=$known
    Check (-not $changed.valid) 'NO_STALE_CATALOG_INDEX_BETWEEN_CALLS'
    if ($ReferenceCoreRoot) {
        $previous=Invoke-CoreCorpus $ReferenceCoreRoot $fixture $PackageRoot
        $before=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $previous) -Depth 100 -Compress
        $after=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $current) -Depth 100 -Compress
        if ($before -cne $after) {
            for ($i=0;$i -lt $current.Count;$i++) {
                $a=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $previous[$i]) -Depth 100 -Compress
                $b=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $current[$i]) -Depth 100 -Compress
                if ($a -cne $b) {throw ('REFERENCE_DIFFERENCE '+$current[$i].name+' BEFORE='+$a+' AFTER='+$b)}
            }
        }
        Check ($before -ceq $after) 'EXACT_REFERENCE_RESULTS_AND_PROJECTIONS'
    }
    if ($Report) {[IO.File]::WriteAllText([IO.Path]::GetFullPath($Report),((@{runtime=$PSVersionTable.PSVersion.ToString();processBitness=([IntPtr]::Size*8);cases=@($checks.ToArray());corpusCases=$current.Count;referenceCompared=[bool]$ReferenceCoreRoot;nativeQueriesPerformed=$false;writerActivated=$false} | ConvertTo-Json -Depth 20)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
    Write-Output ('PASS: '+$checks.Count+' performance safety checks, '+$current.Count+' corpus cases')
} finally {
    $full=[IO.Path]::GetFullPath($temporary);$base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if (-not $full.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -notlike 'winsec-performance-test-*') {throw 'Unsafe cleanup path.'}
    if (Test-Path -LiteralPath $full) {Remove-Item -LiteralPath $full -Recurse -Force}
}
