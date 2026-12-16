# Only synthetic data. Public tests do not depend on private docs or AGENTS.
function New-TechnicalFixture {
    param([string]$Root)
    [void](New-Item -ItemType Directory -Path (Join-Path $Root 'catalogs') -Force)
    [void](New-Item -ItemType Directory -Path (Join-Path $Root 'schemas') -Force)
    function Write-FixtureJson {param($Name,$Value) [IO.File]::WriteAllText((Join-Path $Root $Name),((ConvertTo-Json -InputObject $Value -Depth 60)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))}
    $properties=@()
    foreach ($row in @(
        @('profile.name','profiles','/key','fwProfiles','Name',$null),
        @('profile.enabled','profiles','/values/enabled','fwProfiles','Enabled',@('True','False')),
        @('rule.name','rules','/key','fwRules','Name',$null),
        @('rule.action','rules','/values/action','fwRules','Action',@('Allow','Block')),
        @('rule.localPorts','rules','/values/ports/local','fwPorts','LocalPort',$null),
        @('rule.policyStoreSourceType','rules','/values/policyStoreSourceType','fwRules','PolicyStoreSourceType',$null),
        @('rule.policyStoreSource','rules','/values/policyStoreSource','fwRules','PolicyStoreSource',$null))) {
        $properties+=@{id='windows.firewall.'+$row[0];collectorId='WindowsFirewall';topicRefs=@('EVD-SYNTHETIC-01');datasetPointer='/data/'+$row[1]+'/items';valuePointer=$row[2];sources=@(@{definitionId=$row[3];nativeProperties=@($row[4]);recordBinding=$(if ($row[3] -eq 'fwPorts') {'ASSOCIATED_FILTER'} else {'ENTITY_KEY'})});admittedValues=@{known=$row[5]}}
    }
    $catalog=@{collectorId='WindowsFirewall';domain='SystemSecurity';contractVersion='2.0.0-draft.2';properties=$properties;legacyRemainder=@(@{dataset='rules';sourceId='fwRules';nativeProperty='DisplayName';valueSchema=@{type='string'}})}
    foreach ($property in $properties) {$property.valueSchema=$(if ($property.id -like '*.localPorts') {@{type='array';items=@{type='string'}}} else {@{type='string';minLength=1}})}
    Write-FixtureJson 'catalogs/WindowsFirewall.json' $catalog
    $sources=@{}
    foreach ($id in @('fwProfiles','fwRules','fwPorts')) {$sources[$id]=@{id=$id;command='Get-Synthetic';definitionVersion='1.1.0';allowedScopeKinds=@('MACHINE');allowedParameters=@('PolicyStore');nativeProperties=@('Name','Enabled','Action','LocalPort','PolicyStoreSourceType','PolicyStoreSource','DisplayName')}}
    $sources.fwPorts.association=@{inputSource='fwRules'}
    Write-FixtureJson 'sources.json' @{sources=$sources}
    Write-FixtureJson 'metadata.json' @{fixture=$true}
    Write-FixtureJson 'schemas/property-catalog.schema.json' @{type='object'}
    $envelope=@{
        type='object'
        required=@('schemaVersion','runId','collector','contractRef','catalogRef','contextRef','collectedAtUtc','status','sourceRuns','data','warnings')
        properties=@{schemaVersion=@{const='2'};data=@{type='object';properties=@{profiles=@{type='object'};rules=@{type='object'}}}}
    }
    Write-FixtureJson 'schemas/common.schema.json' @{'$defs'=@{envelope=$envelope}}
    $datasetShapes=@{}
    foreach ($dataset in @('profiles','rules')) {
        $itemProperties=@{key=@{type='string';minLength=1};values=@{type='object';properties=@{}}}
        foreach ($property in $properties) {
            if ($property.datasetPointer -ne ('/data/'+$dataset+'/items')) {continue}
            $parts=$property.valuePointer.TrimStart('/').Split('/');$cursor=$itemProperties
            for ($i=0;$i -lt $parts.Count-1;$i++) {
                if (-not $cursor.ContainsKey($parts[$i])) {$cursor[$parts[$i]]=@{type='object';properties=@{}}}
                $cursor=$cursor[$parts[$i]].properties
            }
            $cursor[$parts[-1]]=$property.valueSchema
        }
        $itemShape=@{properties=$itemProperties}
        $datasetShapes[$dataset]=@{allOf=@(@{},@{properties=@{items=@{type='array';items=$itemShape}}})}
    }
    $specific=@{properties=@{collector=@{const='WindowsFirewall'};contractRef=@{properties=@{id=@{const='WindowsFirewall'};version=@{const='2.0.0-draft.2'}}};data=@{properties=$datasetShapes}}}
    Write-FixtureJson 'schemas/WindowsFirewall.schema.json' @{allOf=@(@{'$ref'='common.schema.json#/$defs/envelope'},$specific)}
    $layout=@{WindowsFirewall=@{groups=@(@{sourceId='fwProfiles';dataset='profiles';target='profiles';shape='ARRAY';fields=@{Name=@{kind='PROPERTY';propertyId='windows.firewall.profile.name';dataset='profiles'};Enabled=@{kind='PROPERTY';propertyId='windows.firewall.profile.enabled';dataset='profiles'}}},@{sourceId='fwRules';dataset='rules';target='rules';shape='ARRAY';fields=@{Name=@{kind='PROPERTY';propertyId='windows.firewall.rule.name';dataset='rules'};Action=@{kind='PROPERTY';propertyId='windows.firewall.rule.action';dataset='rules'};DisplayName=@{kind='REMAINDER'}}});constants=@{};projectionBlockers=@()}}
    Write-FixtureJson 'legacy-layouts.json' $layout
    $hashes=@{}
    foreach ($file in Get-ChildItem -LiteralPath $Root -File -Recurse) {$name=$file.FullName.Substring($Root.Length+1).Replace('\','/');$hashes[$name]=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    Write-FixtureJson 'release.json' @{id='winsec.synthetic';version='0.1.0';files=$hashes}
    $ref=@{id='winsec.synthetic';version='0.1.0';sha256=(Get-FileHash -LiteralPath (Join-Path $Root 'release.json')).Hash.ToLowerInvariant()}
    $run='00000000000000000000000000000001';$time='2026-11-09T14:00:00Z'
    $queries=@{}
    foreach ($id in @('fwProfiles','fwRules','fwPorts')) {
        $queries[$id]=@{definitionId=$id;definitionVersion='1.1.0';moduleVersion=$null;providerVersion=$null;runId=$run;scopeRef='machine';startedAtUtc=$time;finishedAtUtc=$time;status='SUCCEEDED';parameters=@{};error=$null}
        if ($id -eq 'fwPorts') {$queries[$id].inputSourceRef='fwRules'} else {$queries[$id].parameters.PolicyStore='ActiveStore'}
    }
    $row=@{key='SYNTHETIC-RULE';values=@{action='Allow';ports=@{local=@('443')};policyStoreSourceType='Local';policyStoreSource='PersistentStore'};bindings=@{};fieldStates=@{};legacyRemainder=@{fwRules=@{DisplayName='SYNTHETIC DISPLAY'}}}
    $profile=@{key='Public';values=@{enabled='False'};bindings=@{};fieldStates=@{}}
    $data=@{}
    foreach ($name in @('profiles','rules')) {$data[$name]=@{sourceRef=$(if ($name -eq 'profiles') {'fwProfiles'} else {'fwRules'});fieldSources=@{};state=@{availability='COLLECTED';quality='COMPLETE'};fieldStates=@{};completeness=@{returned=1;knownTotal=1;limit=100;truncated=$false};items=@($(if ($name -eq 'profiles') {$profile} else {$row}))}}
    $data.rules.fieldSources['windows.firewall.rule.localPorts']='fwPorts'
    $document=@{schemaVersion='2';runId=$run;collector='WindowsFirewall';domain='SystemSecurity';contractRef=@{id='WindowsFirewall';version='2.0.0-draft.2'};catalogRef=$ref;contextRef='manifest.json#/os';collectedAtUtc=$time;status='COMPLETED';sourceRuns=$queries;data=$data;warnings=@()}
    $row.entityId=Get-WinSecEntityId $document 'rules' $row $queries.fwRules
    $profile.entityId=Get-WinSecEntityId $document 'profiles' $profile $queries.fwProfiles
    $row.bindings.fwPorts=@{recordKey='SYNTHETIC-FILTER';runId=$run;inputEntityId=$row.entityId;method='AssociatedNetFirewallRule'}
    $manifest=@{schemaVersion='1';runId=$run;host='SYNTHETIC';startedAtUtc=$time;os=@{family='Windows11';productType=1;build=26100;edition='SYNTHETIC';ubr=0;arch='SYNTHETIC'};elevated=$true;execution=@{powerShellVersion='5.1';powerShellEdition='Desktop';processArchitecture='X64';processBitness=64};scopes=@{machine=@{kind='MACHINE';hostRef='manifest.json#/host';identitySource='SYNTHETIC';privacyLimitations=@()}};catalogRef=$ref;collectors=@()}
    return [pscustomobject]@{Document=$document;Manifest=$manifest;Package=(Get-WinSecTechnicalPackage -Root $Root -CatalogRef $ref)}
}
