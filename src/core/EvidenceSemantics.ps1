# Deterministic semantic validation of saved data. All context comes from the snapshot.
function Get-WinSecEntityId {
    param($Document,[string]$Dataset,$Row,$Query)
    $parts=@($Document.runId,$Document.collector,$Dataset,$Query.scopeRef,$Query.parameters.PolicyStore,$Row.key)
    if ($Dataset -eq 'rules') {
        $parts+=@((Get-WinSecContractField $Row.values 'policyStoreSourceType'),(Get-WinSecContractField $Row.values 'policyStoreSource'))
    }
    $text=New-Object Text.StringBuilder
    foreach ($part in $parts) {
        if ($null -eq $part) {[void]$text.Append('N;')}
        else {$value=[string]$part;[void]$text.Append(('S'+[Text.Encoding]::UTF8.GetByteCount($value)+':'+$value+';'))}
    }
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {return ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($text.ToString())))).Replace('-','').ToLowerInvariant()}
    finally {$hasher.Dispose()}
}

function Test-WinSecSensitiveContractData {
    param($Value,$Issues,[string]$Path='$',[int]$Depth=0)
    if ($Depth -gt 64) {Add-WinSecContractIssue $Issues 'DATA_DEPTH' $Path;return}
    if ($Value -is [string]) {
        $patterns=@('(?i)[a-z][a-z0-9+.-]*://[^/\s]+:[^/@\s]+@','(?i)\b(password|passwd|pwd|token|secret)\s*[=:]\s*\S+','\b(?:\d{6}-){7}\d{6}\b','-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')
        foreach ($pattern in $patterns) {if ([regex]::IsMatch($Value,$pattern)) {Add-WinSecContractIssue $Issues 'SENSITIVE_VALUE' $Path;break}}
    } elseif ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
        $dictionary=$Value -is [System.Collections.IDictionary]
        $entries=if ($dictionary) {$Value.GetEnumerator()} else {$Value.PSObject.Properties}
        foreach ($entry in $entries) {
            $name=if ($dictionary) {$entry.Key} else {$entry.Name};$child=$entry.Value
            if ($name -eq 'extensions' -and @(Get-WinSecContractNames $child).Count -gt 0) {Add-WinSecContractIssue $Issues 'UNAUTHORIZED_EXTENSION' ($Path+'/'+$name)}
            if ($name -match '^(password|passwd|pwd|token|accessToken|refreshToken|privateKey|recoveryKey|credentialHash|ntlmHash)$') {Add-WinSecContractIssue $Issues 'SENSITIVE_FIELD' ($Path+'/'+$name)}
            Test-WinSecSensitiveContractData $child $Issues ($Path+'/'+$name) ($Depth+1)
        }
    } elseif ($Value -is [array] -or $Value -is [System.Collections.IList]) {
        for ($i=0;$i -lt $Value.Count;$i++) {Test-WinSecSensitiveContractData $Value[$i] $Issues ($Path+'/'+$i) ($Depth+1)}
    }
}

function Test-WinSecEvidenceSemantics {
    param($Document,$Manifest,$Package,$Index)
    $issues=New-Object 'System.Collections.Generic.List[object]'
    try {
        if ($Document.runId -cne $Manifest.runId) {Add-WinSecContractIssue $issues 'CROSS_RUN_CONTEXT' '$/runId'}
        if ($Document.contextRef -cne 'manifest.json#/os') {Add-WinSecContractIssue $issues 'CONTEXT_REFERENCE' '$/contextRef'}
        if ($Manifest.os.family -cne 'Windows11' -or $Manifest.os.productType -ne 1 -or $Manifest.os.build -lt 22000) {Add-WinSecContractIssue $issues 'UNSUPPORTED_SNAPSHOT_OS' '$/manifest/os'}
        if ($Manifest.elevated -ne $true) {Add-WinSecContractIssue $issues 'ADMINISTRATIVE_CONTEXT_REQUIRED' '$/manifest/elevated'}
        $execution=Get-WinSecContractField $Manifest 'execution'
        foreach ($field in @('powerShellVersion','powerShellEdition','processArchitecture','processBitness')) {
            if (@(Get-WinSecContractNames $execution) -cnotcontains $field) {Add-WinSecContractIssue $issues 'EXECUTION_CONTEXT_MISSING' ('$/manifest/execution/'+$field)}
        }
        if ($Document.catalogRef.sha256 -cne $Package.Digest -or $Manifest.catalogRef.sha256 -cne $Package.Digest -or
            $Document.catalogRef.id -cne $Package.Release.id -or $Document.catalogRef.version -cne $Package.Release.version) {Add-WinSecContractIssue $issues 'PACKAGE_DIGEST_MISMATCH' '$/catalogRef'}
        if (-not $Package.Catalogs.ContainsKey($Document.collector)) {Add-WinSecContractIssue $issues 'COLLECTOR_NOT_CATALOGED' '$/collector';throw 'STOP'}
        $catalog=$Package.Catalogs[$Document.collector]
        if ($null -eq $Index) {$Index=New-WinSecEvidenceIndex $Package $Document.collector}
        if ($Document.contractRef.id -cne $catalog.collectorId -or $Document.contractRef.version -cne $catalog.contractVersion) {Add-WinSecContractIssue $issues 'CONTRACT_VERSION_MISMATCH' '$/contractRef'}
        $queries=$Document.sourceRuns;$qnames=@(Get-WinSecContractNames $queries);$scopes=Get-WinSecContractField $Manifest 'scopes'
        $scopeIds=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($scopeName in @(Get-WinSecContractNames $scopes)) {
            $scope=Get-WinSecContractField $scopes $scopeName
            $identity=if ($scope.kind -eq 'MACHINE') {[string]$scope.hostRef} else {[string](Get-WinSecContractField $scope 'subjectSid')}
            if (-not $scopeIds.Add($scope.kind+':'+$identity)) {Add-WinSecContractIssue $issues 'DUPLICATE_SCOPE_IDENTITY' '$/manifest/scopes'}
        }
        $partial=$false
        foreach ($qid in $qnames) {
            $q=Get-WinSecContractField $queries $qid;$path='$/sourceRuns/'+$qid
            if ($q.runId -cne $Document.runId) {Add-WinSecContractIssue $issues 'CROSS_RUN_QUERY' $path}
            if (@(Get-WinSecContractNames $Package.Sources) -cnotcontains $q.definitionId) {Add-WinSecContractIssue $issues 'SOURCE_DEFINITION_MISSING' $path;continue}
            $definition=Get-WinSecContractField $Package.Sources $q.definitionId
            if ($q.definitionVersion -cne $definition.definitionVersion) {Add-WinSecContractIssue $issues 'SOURCE_VERSION_MISMATCH' $path}
            if (@(Get-WinSecContractNames $scopes) -cnotcontains $q.scopeRef) {Add-WinSecContractIssue $issues 'SCOPE_MISSING' $path}
            else {
                $scope=Get-WinSecContractField $scopes $q.scopeRef
                if ($scope.kind -cnotin @('MACHINE','CURRENT_USER')) {Add-WinSecContractIssue $issues 'REMOTE_SCOPE_FORBIDDEN' $path}
                if (@($definition.allowedScopeKinds) -cnotcontains $scope.kind) {Add-WinSecContractIssue $issues 'SOURCE_SCOPE_MISMATCH' $path}
                if ($scope.kind -eq 'MACHINE' -and $scope.hostRef -cne 'manifest.json#/host') {Add-WinSecContractIssue $issues 'REMOTE_SCOPE_FORBIDDEN' $path}
                if ($scope.kind -eq 'CURRENT_USER' -and ($scope.subjectSid -notmatch '^S-1-\d+(?:-\d+)+$' -or $scope.currentTokenOnly -ne $true -or $scope.profileEnumeration -ne $false)) {Add-WinSecContractIssue $issues 'USER_SCOPE_PRIVACY' $path}
            }
            foreach ($param in @(Get-WinSecContractNames $q.parameters)) {
                if ($param -in @('CimSession','ComputerName','Credential','Session','PSSession')) {Add-WinSecContractIssue $issues 'REMOTE_PARAMETER_FORBIDDEN' $path}
                if (@($definition.allowedParameters) -cnotcontains $param) {Add-WinSecContractIssue $issues 'UNAUTHORIZED_SOURCE_PARAMETER' ($path+'/parameters/'+$param)}
                if ($param -eq 'PolicyStore' -and $q.parameters.PolicyStore -cnotin @('ActiveStore','PersistentStore')) {Add-WinSecContractIssue $issues 'REMOTE_STORE_FORBIDDEN' $path}
            }
            if (-not (Test-WinSecContractUtc $q.startedAtUtc) -or -not (Test-WinSecContractUtc $q.finishedAtUtc) -or
                -not (Test-WinSecContractUtc $Document.collectedAtUtc) -or -not (Test-WinSecContractUtc $Manifest.startedAtUtc)) {Add-WinSecContractIssue $issues 'INVALID_INTERVAL' $path}
            elseif ([datetimeoffset]$q.startedAtUtc -gt [datetimeoffset]$q.finishedAtUtc -or [datetimeoffset]$q.finishedAtUtc -gt [datetimeoffset]$Document.collectedAtUtc -or [datetimeoffset]$q.startedAtUtc -lt [datetimeoffset]$Manifest.startedAtUtc) {Add-WinSecContractIssue $issues 'INVALID_INTERVAL' $path}
            $parent=Get-WinSecContractField $q 'inputSourceRef'
            if ($parent) {
                if ($qnames -cnotcontains $parent) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $path}
                else {
                    $pq=Get-WinSecContractField $queries $parent
                    if ($pq.scopeRef -cne $q.scopeRef) {Add-WinSecContractIssue $issues 'ASSOCIATION_SCOPE_MISMATCH' $path}
                    $association=Get-WinSecContractField $definition 'association'
                    if ($null -eq $association -or $association.inputSource -cne $pq.definitionId) {Add-WinSecContractIssue $issues 'ASSOCIATION_SOURCE_MISMATCH' $path}
                }
            }
            $visited=@{};$cursor=$qid
            while ($cursor) {
                if ($visited.ContainsKey($cursor)) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_CYCLE' $path;break}
                $visited[$cursor]=$true
                if ($qnames -cnotcontains $cursor) {break}
                $cursor=Get-WinSecContractField (Get-WinSecContractField $queries $cursor) 'inputSourceRef'
            }
            if ($q.status -ne 'SUCCEEDED') {$partial=$true}
        }
        foreach ($name in @(Get-WinSecContractNames $Document.data)) {
            $ds=Get-WinSecContractField $Document.data $name;$path='$/data/'+$name
            $datasetPointer='/data/'+$name+'/items'
            $properties=@();if ($Index.ByDataset.ContainsKey($datasetPointer)) {$properties=@($Index.ByDataset[$datasetPointer].ToArray())}
            if ($properties.Count -eq 0) {Add-WinSecContractIssue $issues 'UNCATALOGED_DATASET' $path;continue}
            $propertyIds=@($properties | ForEach-Object {$_.id})
            $baseStates=@{};$datasetSources=@{};$datasetSourceNames=@(Get-WinSecContractNames $ds.fieldSources)
            foreach ($property in $properties) {
                $state=@{availability=$ds.state.availability;quality=$(if ($ds.state.quality -eq 'PARTIAL') {'COMPLETE'} else {$ds.state.quality})}
                $override=Get-WinSecContractField $ds.fieldStates $property.id
                if ($null -ne $override) {foreach ($field in @(Get-WinSecContractNames $override)) {$state[$field]=Get-WinSecContractField $override $field}}
                $baseStates[$property.id]=$state
                if ($datasetSourceNames -ccontains $property.id) {$datasetSources[$property.id]=Get-WinSecContractField $ds.fieldSources $property.id}
            }
            foreach ($map in @($ds.fieldSources,$ds.fieldStates)) {foreach ($id in @(Get-WinSecContractNames $map)) {if ($propertyIds -cnotcontains $id) {Add-WinSecContractIssue $issues 'UNCATALOGED_FIELD_STATE' $path}}}
            foreach ($qid in @($ds.sourceRef)+@((Get-WinSecContractNames $ds.fieldSources) | ForEach-Object {Get-WinSecContractField $ds.fieldSources $_})) {if ($qnames -cnotcontains $qid) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $path}}
            $count=@($ds.items).Count;$complete=$ds.completeness;$omitted=Get-WinSecContractField $complete 'omitted';if ($null -eq $omitted) {$omitted=0}
            foreach ($property in $properties) {
                $cardinality=Get-WinSecContractField (Get-WinSecContractField $property 'cardinality') 'entities'
                $maximum=Get-WinSecContractField $cardinality 'max'
                if ($null -ne $maximum -and $count -gt $maximum) {Add-WinSecContractIssue $issues 'CARDINALITY_EXCEEDED' $path;break}
            }
            if ($complete.returned -ne $count -or $count -gt $complete.limit -or ($null -ne $complete.knownTotal -and $complete.knownTotal -lt ($count+$omitted))) {Add-WinSecContractIssue $issues 'INCONSISTENT_COUNTS' $path}
            if ($complete.truncated -and $ds.state.quality -ne 'PARTIAL') {Add-WinSecContractIssue $issues 'TRUNCATION_REQUIRES_PARTIAL' $path}
            if (-not $complete.truncated -and $null -ne $complete.knownTotal -and $complete.knownTotal -ne ($count+$omitted)) {Add-WinSecContractIssue $issues 'INCOMPLETE_NOT_DECLARED' $path}
            if ($complete.truncated -and $null -ne $complete.knownTotal -and $complete.knownTotal -le ($count+$omitted)) {Add-WinSecContractIssue $issues 'CONTRADICTORY_TRUNCATION' $path}
            if ($omitted -gt 0 -and $ds.state.quality -ne 'PARTIAL') {Add-WinSecContractIssue $issues 'OMISSION_REQUIRES_PARTIAL' $path}
            if ($ds.state.availability -ne 'COLLECTED' -and $count -gt 0) {Add-WinSecContractIssue $issues 'UNAVAILABLE_WITH_ITEMS' $path}
            if ($name -eq 'asrRules') {
                $diagnostics=Get-WinSecContractField $ds 'diagnostics'
                $ids=Get-WinSecContractField $diagnostics 'idCount';$actions=Get-WinSecContractField $diagnostics 'actionCount'
                if ($null -ne $ids -and $null -ne $actions -and $ids -ne $actions) {
                    foreach ($entry in @($ds.items)) {if (@(Get-WinSecContractNames $entry.values) -ccontains 'action') {Add-WinSecContractIssue $issues 'ASR_PAIRING_INVALID' $path;break}}
                }
            }
            if ($ds.state.quality -in @('PARTIAL','UNINTERPRETED') -or ($ds.state.availability -eq 'COLLECTED' -and $ds.state.quality -eq 'UNKNOWN')) {$partial=$true}
            $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            $bindingKeys=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach ($row in @($ds.items)) {
                $rowPath=$path+'/items/'+$row.key;$primary=Get-WinSecContractField $row 'sourceRef';if (-not $primary) {$primary=$ds.sourceRef}
                if ($qnames -cnotcontains $primary) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $rowPath;continue}
                $query=Get-WinSecContractField $queries $primary
                $identity=[string]$row.key
                if ($Document.collector -eq 'WindowsFirewall') {
                    $identity=Get-WinSecEntityId $Document $name $row $query
                    if ((Get-WinSecContractField $row 'entityId') -cne $identity) {Add-WinSecContractIssue $issues 'ENTITY_IDENTITY_MISMATCH' $rowPath}
                }
                if (-not $seen.Add($identity)) {Add-WinSecContractIssue $issues 'DUPLICATE_ENTITY_KEY' $rowPath}
                foreach ($bindingSource in @(Get-WinSecContractNames $row.bindings)) {
                    $binding=Get-WinSecContractField $row.bindings $bindingSource
                    if ($qnames -cnotcontains $bindingSource) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $rowPath;continue}
                    $bq=Get-WinSecContractField $queries $bindingSource
                    if ((Get-WinSecContractField $bq 'inputSourceRef') -cne $primary -or $binding.runId -cne $Document.runId -or $binding.inputEntityId -cne $identity -or $binding.method -cne 'AssociatedNetFirewallRule') {Add-WinSecContractIssue $issues 'ASSOCIATION_PROVENANCE_MISSING' $rowPath}
                    if (-not $bindingKeys.Add($bindingSource+':'+$binding.recordKey)) {Add-WinSecContractIssue $issues 'DUPLICATE_FILTER_BINDING' $rowPath}
                    $begin=Get-WinSecContractField $binding 'startedAtUtc';$end=Get-WinSecContractField $binding 'finishedAtUtc'
                    if ($begin -or $end) {
                        $bq=Get-WinSecContractField $queries $bindingSource
                        if (-not (Test-WinSecContractUtc $begin) -or -not (Test-WinSecContractUtc $end)) {Add-WinSecContractIssue $issues 'INVALID_BINDING_INTERVAL' $rowPath}
                        elseif ([datetimeoffset]$begin -gt [datetimeoffset]$end -or [datetimeoffset]$begin -lt [datetimeoffset]$bq.startedAtUtc -or [datetimeoffset]$end -gt [datetimeoffset]$bq.finishedAtUtc) {Add-WinSecContractIssue $issues 'INVALID_BINDING_INTERVAL' $rowPath}
                    }
                }
                foreach ($id in @(Get-WinSecContractNames $row.fieldStates)) {if ($propertyIds -cnotcontains $id) {Add-WinSecContractIssue $issues 'UNCATALOGED_FIELD_STATE' $rowPath}}
                $rowSources=Get-WinSecContractField $row 'fieldSources'
                $rowSourceNames=@(Get-WinSecContractNames $rowSources);$rowStateNames=@(Get-WinSecContractNames $row.fieldStates)
                foreach ($id in $rowSourceNames) {
                    if ($propertyIds -cnotcontains $id) {Add-WinSecContractIssue $issues 'UNCATALOGED_FIELD_STATE' $rowPath}
                    if ($qnames -cnotcontains (Get-WinSecContractField $rowSources $id)) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $rowPath}
                }
                foreach ($property in $properties) {
                    $state=$baseStates[$property.id]
                    # Partial collection quality must not turn each valid scalar into a partial scalar.
                    $source=$primary
                    if ($datasetSources.ContainsKey($property.id)) {$source=$datasetSources[$property.id]}
                    if ($rowSourceNames -ccontains $property.id) {$source=Get-WinSecContractField $rowSources $property.id}
                    if ($rowStateNames -ccontains $property.id) {
                        $override=Get-WinSecContractField $row.fieldStates $property.id
                        if ($null -ne $override) {
                            $state=$state.Clone()
                            foreach ($field in @(Get-WinSecContractNames $override)) {$state[$field]=Get-WinSecContractField $override $field}
                        }
                    }
                    if ($state.ContainsKey('sourceRef')) {$source=$state.sourceRef}
                    if ($qnames -cnotcontains $source) {Add-WinSecContractIssue $issues 'SOURCE_REFERENCE_MISSING' $rowPath;continue}
                    $sq=Get-WinSecContractField $queries $source
                    if (-not $Index.Sources[$property.id].Contains([string]$sq.definitionId)) {Add-WinSecContractIssue $issues 'PROPERTY_SOURCE_MISMATCH' $rowPath}
                    $found=Resolve-WinSecContractPointer $row $property.valuePointer
                    if (-not $found.Found) {
                        if ($state.availability -eq 'COLLECTED' -or -not $state.ContainsKey('reason')) {Add-WinSecContractIssue $issues 'MISSING_VALUE_WITHOUT_STATE' ($rowPath+'/'+$property.id)}
                        continue
                    }
                    if ($state.availability -ne 'COLLECTED') {Add-WinSecContractIssue $issues 'VALUE_WITH_UNAVAILABLE_STATE' $rowPath}
                    if ($sq.status -in @('FAILED','SKIPPED')) {Add-WinSecContractIssue $issues 'VALUE_FROM_FAILED_SOURCE' $rowPath}
                    $known=$property.admittedValues.known
                    if ($null -ne $known) {
                        foreach ($value in @($found.Value)) {
                            $tokens=$Index.Known[$property.id]
                            if ($tokens.Strings -and $value -is [string] -and [regex]::IsMatch($value,'\A[A-Za-z0-9]*\z')) {$matches=$tokens.Tokens.Contains($value)}
                            else {$matches=$tokens.Encoded.Contains((ConvertTo-Json -InputObject $value -Compress))}
                            if (-not $matches -and $state.quality -ne 'UNINTERPRETED') {Add-WinSecContractIssue $issues 'UNKNOWN_ENUM_WITHOUT_QUALITY' $rowPath}
                        }
                    }
                    if ($state.quality -in @('PARTIAL','UNINTERPRETED')) {$partial=$true}
                    if ($property.sources[0].recordBinding -eq 'ASSOCIATED_FILTER') {
                        $binding=Get-WinSecContractField $row.bindings $source
                        if ($null -eq $binding -or $binding.method -cne 'AssociatedNetFirewallRule' -or $binding.runId -cne $Document.runId -or $binding.inputEntityId -cne $identity -or $sq.inputSourceRef -cne $primary) {Add-WinSecContractIssue $issues 'ASSOCIATION_PROVENANCE_MISSING' $rowPath}
                    }
                }
                # Reject unknown value leaves even when semantics is called independently of schema.
                $allowed=$Index.Pointers[$datasetPointer]
                $leaves=New-Object 'System.Collections.Generic.List[string]'
                Get-WinSecContractLeaves $row.values '/values' $leaves
                foreach ($leaf in $leaves) {if (-not $allowed.Contains($leaf)) {Add-WinSecContractIssue $issues 'UNCATALOGED_FIELD' ($rowPath+$leaf)}}
                Test-WinSecLegacyRemainder $row $catalog $issues $rowPath $Index
            }
        }
        if ($Document.status -eq 'COMPLETED' -and ($partial -or @($Document.warnings).Count -gt 0)) {Add-WinSecContractIssue $issues 'COMPLETE_WITH_PARTIAL_EVIDENCE' '$/status'}
        if ($Document.status -in @('PARTIAL','ERROR') -and @($Document.warnings).Count -eq 0) {Add-WinSecContractIssue $issues 'FAILURE_WITHOUT_DIAGNOSTIC' '$/warnings'}
        Test-WinSecSensitiveContractData $Document $issues
    } catch {
        if ($_.Exception.Message -ne 'STOP') {Add-WinSecContractIssue $issues 'MALFORMED_CONTRACT' '$'}
    }
    return [pscustomobject]@{valid=($issues.Count -eq 0);errors=@($issues.ToArray() | Sort-Object path,code -CaseSensitive -Culture 'en-US')}
}

function Get-WinSecContractLeaves {
    param($Value,[string]$Prefix,$Leaves)
    if (Test-WinSecContractType $Value 'object') {
        if ($Value -is [System.Collections.IDictionary]) {foreach ($name in $Value.Keys) {Get-WinSecContractLeaves $Value[$name] ($Prefix+'/'+$name) $Leaves}}
        else {foreach ($property in $Value.PSObject.Properties) {Get-WinSecContractLeaves $property.Value ($Prefix+'/'+$property.Name) $Leaves}}
    } else {[void]$Leaves.Add($Prefix)}
}

function Test-WinSecLegacyRemainder {
    param($Row,$Catalog,$Issues,[string]$Path,$Index)
    $remainder=Get-WinSecContractField $Row 'legacyRemainder'
    if ($null -eq $remainder) {return}
    foreach ($source in @(Get-WinSecContractNames $remainder)) {
        if ($null -ne $Index) {$allowed=$Index.Remainder[$source]} else {$allowed=@($Catalog.legacyRemainder | Where-Object {$_.sourceId -ceq $source} | ForEach-Object {$_.nativeProperty})}
        foreach ($field in @(Get-WinSecContractNames (Get-WinSecContractField $remainder $source))) {
            $accepted=if ($null -ne $Index) {$null -ne $allowed -and $allowed.Contains($field)} else {$allowed -ccontains $field}
            if (-not $accepted) {Add-WinSecContractIssue $Issues 'UNAUTHORIZED_LEGACY_FIELD' ($Path+'/legacyRemainder/'+$source+'/'+$field)}
        }
    }
}

function Test-WinSecEvidenceContract {
    param($Document,$Manifest,$Package,$Index)
    if ($null -eq $Index -and $Package.Catalogs.ContainsKey($Document.collector)) {
        if ($Document.schemaVersion -ceq '3') {$Index=New-WinSecEvidenceV3Index $Package $Document.collector}
        else {$Index=New-WinSecEvidenceIndex $Package $Document.collector -IncludeSchema}
    }
    $structure=Test-WinSecEvidenceStructure $Document $Package $Index
    if ($Package.Documents.ContainsKey('schemas/manifest-context.schema.json')) {
        $contextIssues=New-Object 'System.Collections.Generic.List[object]'
        if ($null -ne $Index -and $null -ne $Index.ManifestPlan) {Invoke-WinSecSchemaPlanNode $Manifest $Index.ManifestPlan $contextIssues '$/manifest'}
        else {Invoke-WinSecSchemaNode $Manifest $Package.Documents['schemas/manifest-context.schema.json'] 'schemas/manifest-context.schema.json' $Package $contextIssues '$/manifest'}
        if ($contextIssues.Count -gt 0) {$structure.valid=$false;$structure.errors=@($structure.errors)+@($contextIssues.ToArray())}
    }
    $semantic=if ($structure.valid) {
        if ($Document.schemaVersion -ceq '3') {Test-WinSecEvidenceV3Semantics $Document $Manifest $Package $Index}
        else {Test-WinSecEvidenceSemantics $Document $Manifest $Package $Index}
    } else {[pscustomobject]@{valid=$false;status='NOT_RUN';errors=@()}}
    return [pscustomobject]@{valid=($structure.valid -and $semantic.valid);structural=$structure;semantic=$semantic}
}
