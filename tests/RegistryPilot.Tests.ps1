[CmdletBinding()]
param([string]$Report,[string]$FixtureDirectory)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($file in @('src/core/Common.ps1','src/core/EvidenceContract.ps1','src/core/NativeRepresentation.ps1','tools/RegistryPilot.Helpers.ps1',
    'src/collectors/SystemSecurity/UAC.ps1','src/collectors/SystemSecurity/SmartScreen.ps1','src/collectors/ServicesHardening/SystemHardening.ps1')) { . (Join-Path $root $file) }
$checks = New-Object 'Collections.Generic.List[string]'
function Check { param([bool]$Condition,[string]$Name)
    if (-not $Condition) { throw ('FAIL: ' + $Name) }; [void]$checks.Add($Name)
}
function Fails { param([scriptblock]$Action,[string]$Code)
    $actual=$null; try { $null=& $Action } catch { $actual=$_.Exception.Message }
    Check ($actual -ceq $Code) ($Code+' actual='+$actual)
}
function Json { param($Value) ConvertTo-Json -InputObject $Value -Depth 50 -Compress }
function Clone { param($Value) ConvertFrom-Json -InputObject (Json $Value) }
$definitions = (Get-WinSecRegistryPilotDefinitions).model
$os = @{ family='Windows11'; productType=1; build=26100; displayVersion='SYNTHETIC'; ubr=$null; installationType='Client' }
function New-Results { param([string]$Collector)
    $records=[ordered]@{}
    foreach ($source in @($definitions.sources | Where-Object { $_.collector -ceq $Collector })) {
        $values=[ordered]@{}
        foreach ($name in $source.valueNames) {
            if ($source.dataProperty -ceq 'explorer' -or $name -ceq 'ShellSmartScreenLevel') { $values[$name]=@{registryKind='String';value='SYNTHETIC_FUTURE_TOKEN'} }
            else { $values[$name]=@{registryKind='DWord';value=[int]1} }
        }
        $records[$source.id]=@{queryState='SUCCESS';keyPresence='PRESENT';values=$values}
    }
    return $records
}
function Document { param([string]$Collector,$Results=(New-Results $Collector))
    ConvertTo-WinSecRegistryPilotDocument -Collector $Collector -SourceResults $Results -RunId SYNTHETIC_RUN -OS $os
}
function Test-Path { param([string]$LiteralPath,[string]$Path,[string]$PathType)
    if (-not $LiteralPath) { $LiteralPath=$Path }
    # PS5.1 Get-FileHash resolves filesystem paths through Test-Path.
    # Only filesystem existence falls through; never the registry provider.
    if ($LiteralPath -notlike 'HKLM:*') {
        if ($PathType -eq 'Container') { return [IO.Directory]::Exists($LiteralPath) }
        if ($PathType -eq 'Leaf') { return [IO.File]::Exists($LiteralPath) }
        return ([IO.File]::Exists($LiteralPath) -or [IO.Directory]::Exists($LiteralPath))
    }
    $source=@($definitions.sources | Where-Object { $_.path -ceq $LiteralPath })
    if ($source.Count -ne 1) { throw 'MOCK_REJECTED_NON_ALLOWLISTED_PATH' }
    [void]$script:Calls.Add($LiteralPath)
    if ($script:Scenario -ceq 'KEY_ABSENT') { return $false }
    return $true
}
function Get-ItemProperty { param([string]$LiteralPath,$ErrorAction)
    $source=@($definitions.sources | Where-Object { $_.path -ceq $LiteralPath })[0]
    if ($script:Scenario -ceq 'ERROR' -or $LiteralPath -ceq $script:FailurePath) { throw 'SYNTHETIC_QUERY_ERROR' }
    $value=[pscustomobject]@{}
    if ($script:Scenario -ceq 'EMPTY') { return $value }
    $result=New-Results $source.collector
    foreach ($name in $source.valueNames) { $value | Add-Member -NotePropertyName $name -NotePropertyValue $result[$source.id].values[$name].value }
    $value | Add-Member -NotePropertyName UnrequestedSecret -NotePropertyValue 'SYNTHETIC_MUST_NOT_ESCAPE'
    return $value
}
$script:Calls=New-Object 'Collections.Generic.List[string]';$script:Scenario='SUCCESS';$script:FailurePath=$null
$baseline=@{}
foreach ($source in $definitions.sources) {
    $file=Join-Path $root ('src/collectors/'+$source.domain+'/'+$source.collector+'.ps1')
    $baseline[$file]=(Get-FileHash -LiteralPath $file).Hash
}
Check ($definitions.sources.Count -eq 9 -and $definitions.properties.Count -eq 30) 'NINE_SOURCES_THIRTY_PROPERTIES'
try { $preparation=& (Join-Path $root 'tools/New-WinSecCollectionPreparation.ps1') -Collector @('UAC','SystemHardening','SmartScreen') }
catch { throw ($_.Exception.Message + ' STACK: ' + $_.ScriptStackTrace) }
foreach ($row in $preparation.collectors) {
    $sources=@($definitions.sources | Where-Object { $_.collector -ceq $row.id })
    Check ($sources.Count -eq $row.registrySelections.Count) ('SOURCE_COUNT_'+$row.id)
    foreach ($selection in $row.registrySelections) {
        $source=@($sources | Where-Object { $_.path -ceq $selection.paths[0] })
        Check ($source.Count -eq 1 -and (Json $source[0].valueNames) -ceq (Json $selection.names)) ('AST_ALLOWLIST_BINDING_'+$row.id+'_'+$selection.line)
    }
}
foreach ($collector in @('UAC','SystemHardening','SmartScreen')) {
    $script:Scenario='SUCCESS';$script:FailurePath=$null;$script:Calls.Clear()
    $fn='Get-WinSec'+$collector+'Evidence'
    $legacy=& $fn
    $standardCalls=@($script:Calls.ToArray());$script:Calls.Clear()
    $deep=& $fn -Deep
    Check ($legacy.status -ceq 'COMPLETED') ('LEGACY_SUCCESS_'+$collector)
    Check ((Json $legacy) -ceq (Json $deep) -and (Json $standardCalls) -ceq (Json @($script:Calls.ToArray()))) ('DEEP_NO_EXTRA_CAPABILITIES_'+$collector)
    Check (-not (Json $legacy).Contains('SYNTHETIC_MUST_NOT_ESCAPE')) ('LEGACY_PRIVACY_'+$collector)
    $doc=Document $collector
    Assert-WinSecRegistryPilotDocument (Clone $doc)
    Check ($doc.status -ceq 'COMPLETED') ('DRAFT_SUCCESS_'+$collector)
    Check ((Json (ConvertFrom-WinSecRegistryPilotLegacy (Clone $doc))) -ceq (Json $legacy.data)) ('ALL_LEGACY_GROUPS_PATH_EXISTS_VALUES_EQUIVALENT_'+$collector)
    if ($FixtureDirectory) {
        $null=New-Item -ItemType Directory -Path $FixtureDirectory -Force
        [IO.File]::WriteAllText((Join-Path $FixtureDirectory ($collector+'.json')),(Json $doc))
    }
    foreach ($scenario in @('EMPTY','KEY_ABSENT','ERROR')) {
        $script:Scenario=$scenario;$script:Calls.Clear()
        $payload=& $fn
        $results=New-Results $collector
        foreach ($id in @($results.Keys)) {
            $results[$id].values=@{}
            if ($scenario -ceq 'KEY_ABSENT') { $results[$id].keyPresence='ABSENT' }
            if ($scenario -ceq 'ERROR') { $results[$id].queryState='ERROR';$results[$id].keyPresence='UNKNOWN' }
        }
        $doc=Document $collector $results
        if ($scenario -ceq 'ERROR') {
            Check ($payload.status -ceq 'ERROR' -and $doc.status -ceq 'ERROR') ('ALL_SOURCES_FAIL_'+$collector)
            Fails { ConvertFrom-WinSecRegistryPilotLegacy $doc } 'REGISTRY_PILOT_LEGACY_SOURCE_UNREPRESENTABLE'
        } else {
            Check ($payload.status -ceq 'COMPLETED' -and $doc.status -ceq 'COMPLETED') ('EMPTY_OR_ABSENT_VALID_QUERY_'+$collector+'_'+$scenario)
            Check ((Json (ConvertFrom-WinSecRegistryPilotLegacy (Clone $doc))) -ceq (Json $payload.data)) ('EMPTY_ABSENT_EQUIVALENT_'+$collector+'_'+$scenario)
        }
    }
    $sources=@($definitions.sources | Where-Object { $_.collector -ceq $collector })
    for ($i=0;$i -lt $sources.Count;$i++) {
        $script:Scenario='SUCCESS';$script:FailurePath=$sources[$i].path;$script:Calls.Clear()
        $payload=& $fn
        if ($collector -eq 'SmartScreen') {
            Check ($payload.status -ceq 'PARTIAL' -and $script:Calls.Count -eq $sources.Count -and
                $payload.data.Count -eq ($sources.Count-1) -and -not $payload.data.Contains($sources[$i].dataProperty)) ('LEGACY_INDEPENDENT_SOURCE_FAILURE_'+$collector+'_'+$i)
        } else {
            $expected=if ($i -eq 0) { 'ERROR' } else { 'PARTIAL' }
            Check ($payload.status -ceq $expected -and $script:Calls.Count -eq ($i+1)) ('LEGACY_SINGLE_TRY_SKIPS_FOLLOWING_SOURCES_'+$collector+'_'+$i)
        }
        $results=New-Results $collector
        $results[$sources[$i].id]=@{queryState='ERROR';keyPresence='UNKNOWN';values=@{}}
        $doc=Document $collector $results
        $expected=if ($sources.Count -eq 1) { 'ERROR' } else { 'PARTIAL' }
        Check ($doc.status -ceq $expected -and $doc.sourceRuns.Count -eq $sources.Count) ('SIMULATOR_INDEPENDENT_SOURCE_FAILURE_'+$collector+'_'+$i)
    }
    $script:FailurePath=$null
    $results=New-Results $collector
    $results[$sources[0].id].warnings=@('SOURCE_WARNING')
    Check ((Document $collector $results).status -ceq 'PARTIAL') ('WARNING_PARTIAL_'+$collector)
    $results=New-Results $collector
    foreach ($id in @($results.Keys)) { $results[$id]=@{queryState='NOT_APPLICABLE';keyPresence='UNKNOWN';values=@{}} }
    Check ((Document $collector $results).status -ceq 'NOT_APPLICABLE') ('NOT_APPLICABLE_NOT_REPLACED_'+$collector)
}

# Exercise every catalogued field through typed transport, JSON and legacy projection.
foreach ($property in $definitions.properties) {
    $results=New-Results $property.collector
    $results[$property.sourceRef].values[$property.nativeProperty]=@{registryKind='DWord';value=[uint32]4294967295}
    $doc=Clone (Document $property.collector $results)
    $state=Get-WinSecContractField (Get-WinSecContractField $doc.datasets $property.sourceRef).fieldStates $property.id
    Check ($state.availability -ceq 'COLLECTED' -and $state.registryKind -ceq 'DWord') ('SOURCE_FIELD_TRACE_'+$property.id)
    $legacy=ConvertFrom-WinSecRegistryPilotLegacy $doc
    $source=@($definitions.sources | Where-Object { $_.id -ceq $property.sourceRef })[0]
    Check ($legacy[$source.dataProperty].values[$property.nativeProperty] -is [uint32] -and $legacy[$source.dataProperty].values[$property.nativeProperty] -eq [uint32]::MaxValue) ('TYPED_ROUNDTRIP_'+$property.id)
}
$variants=@(
    @{kind='DWord';value=[int]0}, @{kind='String';value=''}, @{kind='String';value=$null},
    @{kind='MultiString';value=[string[]]@()}, @{kind='MultiString';value=[string[]]@('ONE')},
    @{kind='MultiString';value=[string[]]@('ONE','TWO')}, @{kind='QWord';value=[uint64]::MaxValue}
)
foreach ($variant in $variants) {
    $results=New-Results UAC;$results['uac.policies'].values.EnableLUA=@{registryKind=$variant.kind;value=$variant.value}
    $doc=Clone (Document UAC $results)
    $projected=ConvertFrom-WinSecRegistryPilotLegacy $doc
    Check ((Json $projected.policies.values.EnableLUA) -ceq (Json $variant.value)) ('NULL_SHAPE_VALUE_'+$variant.kind+'_'+(Json $variant.value))
}
foreach ($variant in @(@{kind='FutureKind';value='FUTURE'},@{kind='DWord';value=$false},@{kind='ExpandString';value='%SYNTHETIC_UNEXPANDED%'})) {
    $results=New-Results UAC;$results['uac.policies'].values.EnableLUA=@{registryKind=$variant.kind;value=$variant.value}
    $doc=Clone (Document UAC $results)
    Check ((Get-WinSecContractField $doc.datasets 'uac.policies').values.EnableLUA -ceq $variant.value) ('UNKNOWN_OR_BOOLEAN_RAW_VALUE_RETAINED_'+$variant.kind)
    $code=if ($variant.kind -ceq 'ExpandString') {'REGISTRY_PILOT_LEGACY_EXPANSION_UNVERIFIED'} else {'REGISTRY_PILOT_LEGACY_KIND_UNVERIFIED'}
    Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} $code
}
$results=New-Results UAC;$results['uac.policies'].values.Remove('EnableLUA')
$doc=Clone (Document UAC $results)
Check (-not (Get-WinSecRegistryPilotMember (Get-WinSecContractField $doc.datasets 'uac.policies').values 'EnableLUA').present) 'ABSENCE_NOT_NULL_OR_FALSE'
$bad=[pscustomobject]@{registryKind='DWord'}
$bad | Add-Member ScriptProperty value {throw 'SYNTHETIC_PRIVATE_DETAIL_MUST_NOT_ESCAPE'}
$results=New-Results UAC;$results['uac.policies'].values.EnableLUA=$bad
$doc=Document UAC $results
Check ($doc.status -ceq 'PARTIAL' -and -not (Json $doc).Contains('SYNTHETIC_PRIVATE_DETAIL')) 'FAILED_GETTER_SAFE_AND_PARTIAL_NOT_NULL'
Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} 'REGISTRY_PILOT_LEGACY_VALUE_UNREPRESENTABLE'
$results=New-Results UAC;$results['uac.policies'].values.EnableLUA=@{registryKind='Binary';value=[byte[]]@(1,2)}
$doc=Document UAC $results
Check ($doc.status -ceq 'PARTIAL') 'UNSUPPORTED_BINARY_EXPLICIT_BLOCK'
Fails {ConvertFrom-WinSecRegistryPilotLegacy $doc} 'REGISTRY_PILOT_LEGACY_VALUE_UNREPRESENTABLE'
$results=New-Results UAC;$results['uac.policies'].values['UNREQUESTED_SECRET']=@{value='MUST_NOT_ESCAPE';registryKind='String'}
Check (-not (Json (Document UAC $results)).Contains('MUST_NOT_ESCAPE')) 'DRAFT_ALLOWLIST_PRIVACY'
Check ((Document UAC @{}).status -ceq 'ERROR') 'MISSING_SOURCE_NOT_ASSUMED_ABSENT'
$results=New-Results UAC;$results['uac.policies'].keyPresence='ABSENT'
Fails {Document UAC $results} 'REGISTRY_PILOT_VALUES_WITHOUT_KEY'
$results=New-Results UAC;$results['uac.policies'].values.EnableLUA=@{registryKind='DWord'}
Fails {Document UAC $results} 'REGISTRY_PILOT_VALUE_MEMBER_REQUIRED'
$results=New-Results UAC;$results['uac.policies'].warnings=@('PRIVATE_DETAIL')
Fails {Document UAC $results} 'REGISTRY_PILOT_WARNING_CODE'
foreach ($ubr in @($null,0,1)) { $os.ubr=$ubr;Check ((Document UAC).os.ubr -eq $ubr) ('CONTEXT_UBR_'+$ubr) };$os.ubr=$null
foreach ($mutation in @('run','scope','view','source','state','unused','descriptor','value','extra','context','status','hash','values-map','type-map','warnings-array')) {
    $doc=Clone (Document UAC)
    switch ($mutation) {
        'run' {$doc.sourceRuns.'uac.policies'.runId='OTHER'}
        'scope' {$doc.sourceRuns.'uac.policies'.scope='CURRENT_USER'}
        'view' {$doc.sourceRuns.'uac.policies'.registryView='Registry32'}
        'source' {$doc.datasets.'uac.policies'.sourceRef='OTHER'}
        'state' {$doc.datasets.'uac.policies'.fieldStates.'windows.uac.policies.enableLUA'.availability='ABSENT'}
        'unused' {$doc.representations | Add-Member -NotePropertyName ('r'+('0'*64)) -NotePropertyValue @{encoding='LITERAL';nativeType=$null;shape='NULL'}}
        'descriptor' {@($doc.representations.PSObject.Properties)[0].Value.nativeType='System.String'}
        'value' {$doc.datasets.'uac.policies'.values.EnableLUA='01'}
        'extra' {$doc | Add-Member -NotePropertyName secret -NotePropertyValue 'BLOCK'}
        'context' {$doc.os.build=19045}
        'status' {$doc.status='ERROR'}
        'hash' {$doc.definitionsSha256='0'*64}
        'values-map' {$doc.datasets.'uac.policies'.values=@()}
        'type-map' {$doc.representations=@()}
        'warnings-array' {$doc.sourceRuns.'uac.policies'.warnings='SOURCE_WARNING';$doc.sourceRuns.'uac.policies'.status='PARTIAL';$doc.status='PARTIAL'}
    }
    $rejected=$false;try {Assert-WinSecRegistryPilotDocument $doc} catch {$rejected=$true}
    Check $rejected ('SEMANTIC_REJECT_'+$mutation)
}
foreach ($file in $baseline.Keys) {Check ((Get-FileHash -LiteralPath $file).Hash -ceq $baseline[$file]) ('COLLECTOR_UNCHANGED_'+[IO.Path]::GetFileName($file))}
if ($Report) {[IO.File]::WriteAllText($Report,(Json ([ordered]@{kind='SYNTHETIC_REGISTRY_PILOT_TESTS';runtime=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;bits=[IntPtr]::Size*8;checks=$checks.Count;passed=$true;nativeQueries=$false;writerEnabled=$false;cases=@($checks.ToArray())})))}
Write-Output ('PASS: '+$checks.Count+' registry contract and simulation checks; '+$PSVersionTable.PSVersion)
