# Offline technical contracts. No Windows queries, elevation or configuration writes.
function Get-WinSecContractNames {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) { return @($Value.Keys) }
    if ($Value -is [pscustomobject]) { foreach ($property in $Value.PSObject.Properties) {$property.Name}; return }
    return @()
}

function Get-WinSecContractField {
    param($Value,[string]$Name)
    if ($Value -is [System.Collections.IDictionary]) {
        # IDictionary comparers vary. Preserve exact-case JSON names, including nulls.
        foreach ($key in $Value.Keys) {if ($key -ceq $Name) {return ,$Value[$key]}}
    } elseif ($Value -is [pscustomobject]) {
        $property=$Value.PSObject.Properties[$Name]
        if ($null -ne $property -and $property.Name -ceq $Name) {return ,$property.Value}
    }
    return $null
}

function Read-WinSecContractJson {
    param([string]$Path)
    $text=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8)
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { return ($text | ConvertFrom-Json -DateKind String -ErrorAction Stop) }
    return ($text | ConvertFrom-Json -ErrorAction Stop)
}

function Resolve-WinSecContractPointer {
    param($Value,[string]$Pointer)
    if ($Pointer -eq '' -or $Pointer -eq '#') { return [pscustomobject]@{Found=$true;Value=$Value} }
    $path=$Pointer.TrimStart('#')
    if (-not $path.StartsWith('/')) { return [pscustomobject]@{Found=$false;Value=$null} }
    foreach ($part in $path.Substring(1).Split('/')) {
        $key=$part.Replace('~1','/').Replace('~0','~')
        if ($Value -is [array] -or $Value -is [System.Collections.IList]) {
            if ($key -notmatch '^(0|[1-9][0-9]*)$' -or [long]$key -ge $Value.Count) {return [pscustomobject]@{Found=$false;Value=$null}}
            $Value=$Value[[int]$key];continue
        }
        if ($Value -is [System.Collections.IDictionary]) {
            $matched=$false
            foreach ($nativeKey in $Value.Keys) {if ($nativeKey -ceq $key) {$Value=$Value[$nativeKey];$matched=$true;break}}
            if (-not $matched) {return [pscustomobject]@{Found=$false;Value=$null}}
        } elseif ($Value -is [pscustomobject]) {
            $property=$Value.PSObject.Properties[$key]
            if ($null -eq $property -or $property.Name -cne $key) {return [pscustomobject]@{Found=$false;Value=$null}}
            $Value=$property.Value
        } else {return [pscustomobject]@{Found=$false;Value=$null}}
    }
    return [pscustomobject]@{Found=$true;Value=$Value}
}

function Resolve-WinSecPackageFile {
    param([string]$Root,[string]$Relative)
    if ([IO.Path]::IsPathRooted($Relative) -or $Relative.Contains(':') -or $Relative.Contains('\') -or
        @($Relative.Split('/') | Where-Object {$_ -in @('..','.','')}).Count -gt 0) { throw 'PACKAGE_UNSAFE_PATH' }
    $base=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')
    $full=[IO.Path]::GetFullPath((Join-Path $base $Relative))
    if (-not $full.StartsWith($base+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) { throw 'PACKAGE_UNSAFE_PATH' }
    $cursor=$full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            if ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'PACKAGE_REPARSE_POINT' }
        }
        if ($cursor -eq $base) { break }
        $cursor=Split-Path -Parent $cursor
    }
    return $full
}

function Get-WinSecTechnicalPackage {
    param([string]$Root,$CatalogRef)
    $releaseFile=Resolve-WinSecPackageFile $Root 'release.json'
    if (-not (Test-Path -LiteralPath $releaseFile -PathType Leaf)) { throw 'PACKAGE_MISSING' }
    $hash=(Get-FileHash -LiteralPath $releaseFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($null -ne $CatalogRef -and ([string]$CatalogRef.sha256 -cne $hash)) { throw 'PACKAGE_DIGEST_MISMATCH' }
    $release=Read-WinSecContractJson $releaseFile
    if ($null -ne $CatalogRef -and ($CatalogRef.id -cne $release.id -or $CatalogRef.version -cne $release.version)) { throw 'PACKAGE_VERSION_MISMATCH' }
    $names=@(Get-WinSecContractNames $release.files)
    if ($names.Count -lt 1 -or $names.Count -gt 256) { throw 'PACKAGE_FILE_COUNT' }
    $documents=@{}; $seen=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $names) {
        if (-not $seen.Add($name)) { throw 'PACKAGE_DUPLICATE_PATH' }
        $file=Resolve-WinSecPackageFile $Root $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'PACKAGE_FILE_MISSING' }
        if ((Get-Item -LiteralPath $file).Length -gt 16MB) { throw 'PACKAGE_FILE_TOO_LARGE' }
        $expected=[string](Get-WinSecContractField $release.files $name)
        if ($expected -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) { throw 'PACKAGE_FILE_HASH_MISMATCH' }
        if ([IO.Path]::GetExtension($name) -eq '.json') { $documents[$name]=Read-WinSecContractJson $file }
    }
    foreach ($required in @('metadata.json','sources.json','schemas/common.schema.json','schemas/property-catalog.schema.json')) {
        if (-not $documents.ContainsKey($required)) { throw 'PACKAGE_REQUIRED_FILE_MISSING' }
    }
    $catalogs=@{}; $ids=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($name in $names) {
        if ($name -notlike 'catalogs/*.json') { continue }
        $catalog=$documents[$name]
        if ($catalogs.ContainsKey($catalog.collectorId)) { throw 'PACKAGE_DUPLICATE_COLLECTOR' }
        foreach ($property in $catalog.properties) {
            if (-not $ids.Add([string]$property.id)) { throw 'PACKAGE_DUPLICATE_PROPERTY' }
            foreach ($source in $property.sources) {
                if (@(Get-WinSecContractNames $documents['sources.json'].sources) -cnotcontains $source.definitionId) { throw 'PACKAGE_SOURCE_MISSING' }
            }
        }
        $catalogs[$catalog.collectorId]=$catalog
    }
    $package=[pscustomobject]@{Root=[IO.Path]::GetFullPath($Root);Release=$release;Digest=$hash;Documents=$documents;Catalogs=$catalogs;Metadata=$documents['metadata.json'];Sources=$documents['sources.json'].sources}
    foreach ($catalog in $catalogs.Values) {
        if ([string]$catalog.contractVersion -cmatch '\A3\.') {Assert-WinSecV3PackageDefinition $package $catalog}
    }
    Assert-WinSecPackageTypeAgreement $package
    return $package
}

function Add-WinSecContractIssue {
    param($Issues,[string]$Code,[string]$Path)
    [void]$Issues.Add([pscustomobject]@{code=$Code;path=$Path})
}

function Test-WinSecContractType {
    param($Value,[string]$Type)
    switch ($Type) {
        'null' { return ($null -eq $Value) }
        'object' { return ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) }
        'array' { return ($Value -is [array] -or $Value -is [System.Collections.IList]) }
        'string' { return ($Value -is [string]) }
        'boolean' { return ($Value -is [bool]) }
        {$_ -in @('integer','number')} {
            if ($Value -is [bool] -or $null -eq $Value -or $Value -is [string]) { return $false }
            if ($Value -isnot [ValueType] -or $Value -is [datetime]) { return $false }
            try { $number=[decimal]$Value; return ($Type -eq 'number' -or [decimal]::Truncate($number) -eq $number) } catch { return $false }
        }
    }
    return $false
}

function Test-WinSecContractUtc {
    param($Value)
    if ($Value -isnot [string] -or $Value -cnotmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z$') { return $false }
    $parsed=[datetimeoffset]::MinValue
    return [datetimeoffset]::TryParse($Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$parsed)
}

function Invoke-WinSecSchemaNode {
    param($Value,$Schema,[string]$SchemaFile,$Package,$Issues,[string]$Path='$',[int]$Depth=0)
    $plan=New-WinSecSchemaPlan $Schema $SchemaFile $Package '!runtime-root'
    Invoke-WinSecSchemaPlanNode $Value $plan $Issues $Path $Depth
}

function Test-WinSecEvidenceStructure {
    param($Document,$Package,$Index)
    $issues=New-Object 'System.Collections.Generic.List[object]'
    $file='schemas/'+[string]$Document.collector+'.schema.json'
    if (-not $Package.Documents.ContainsKey($file)) {Add-WinSecContractIssue $issues 'SCHEMA_MISSING' '$'}
    elseif ($null -ne $Index -and $Index.SchemaFile -ceq $file) {Invoke-WinSecSchemaPlanNode $Document $Index.SchemaPlan $issues}
    else {Invoke-WinSecSchemaNode $Document $Package.Documents[$file] $file $Package $issues}
    return [pscustomobject]@{valid=($issues.Count -eq 0);profile='WINSEC_SCHEMA_SUBSET_1';errors=@($issues.ToArray() | Sort-Object path,code -CaseSensitive -Culture 'en-US')}
}

function New-WinSecEvidenceIndex {
    param($Package,[string]$Collector,[switch]$IncludeSchema)
    $catalog=$Package.Catalogs[$Collector]
    $byId=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $byDataset=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $pointers=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $sources=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $known=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $remainder=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($property in $catalog.properties) {
        $byId.Add($property.id,$property)
        if (-not $byDataset.ContainsKey($property.datasetPointer)) {
            $byDataset.Add($property.datasetPointer,(New-Object 'System.Collections.Generic.List[object]'))
            $pointers.Add($property.datasetPointer,(New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)))
        }
        [void]$byDataset[$property.datasetPointer].Add($property)
        [void]$pointers[$property.datasetPointer].Add($property.valuePointer)
        $ids=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($source in $property.sources) {[void]$ids.Add($source.definitionId)}
        $sources.Add($property.id,$ids)
        if ($null -ne $property.admittedValues.known) {
            $strings=@($property.admittedValues.known | Where-Object {$_ -isnot [string] -or -not [regex]::IsMatch([string]$_,'\A[A-Za-z0-9]*\z')}).Count -eq 0
            $tokens=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            $encoded=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::InvariantCulture)
            foreach ($value in $property.admittedValues.known) {
                if ($strings) {[void]$tokens.Add($value)}
                [void]$encoded.Add((ConvertTo-Json -InputObject $value -Compress))
            }
            $known.Add($property.id,@{Strings=$strings;Tokens=$tokens;Encoded=$encoded})
        }
    }
    $entries=Get-WinSecContractField $catalog 'legacyRemainder'
    foreach ($entry in $entries) {
        if (-not $remainder.ContainsKey($entry.sourceId)) {$remainder.Add($entry.sourceId,(New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)))}
        [void]$remainder[$entry.sourceId].Add($entry.nativeProperty)
    }
    $file='schemas/'+$Collector+'.schema.json';$plan=$null;$manifestPlan=$null
    if ($IncludeSchema) {
        if ($Package.Documents.ContainsKey($file)) {$plan=New-WinSecSchemaPlan $Package.Documents[$file] $file $Package}
        if ($Package.Documents.ContainsKey('schemas/manifest-context.schema.json')) {$manifestPlan=New-WinSecSchemaPlan $Package.Documents['schemas/manifest-context.schema.json'] 'schemas/manifest-context.schema.json' $Package}
    }
    return [pscustomobject]@{ById=$byId;ByDataset=$byDataset;Pointers=$pointers;Sources=$sources;Known=$known;Remainder=$remainder;SchemaFile=$file;SchemaPlan=$plan;ManifestPlan=$manifestPlan}
}

function ConvertTo-WinSecOrderedContractValue {
    param($Value)
    if (Test-WinSecContractType $Value 'object') {
        $result=[ordered]@{}
        foreach ($name in (@(Get-WinSecContractNames $Value) | Sort-Object -CaseSensitive)) {$result[$name]=ConvertTo-WinSecOrderedContractValue (Get-WinSecContractField $Value $name)}
        return $result
    }
    if (Test-WinSecContractType $Value 'array') {
        # Pipeline-wrapped strings can appear as PSCustomObject with a Length
        # property. Preserve each original element before recursive comparison.
        $items=New-Object 'System.Collections.Generic.List[object]'
        foreach ($element in $Value) {[void]$items.Add((ConvertTo-WinSecOrderedContractValue $element))}
        return ,$items.ToArray()
    }
    return ,$Value
}

function Assert-WinSecPackageTypeAgreement {
    param($Package)
    foreach ($catalog in $Package.Catalogs.Values) {
        $file='schemas/'+$catalog.collectorId+'.schema.json'
        if (-not $Package.Documents.ContainsKey($file)) {throw 'PACKAGE_SCHEMA_MISSING'}
        $schema=$Package.Documents[$file]
        if ($schema.allOf[1].properties.contractRef.properties.id.const -cne $catalog.collectorId -or $schema.allOf[1].properties.contractRef.properties.version.const -cne $catalog.contractVersion) {throw 'PACKAGE_SCHEMA_VERSION_DRIFT'}
        foreach ($property in $catalog.properties) {
            $dataset=$property.datasetPointer.Split('/')[2]
            $ds=Get-WinSecContractField $schema.allOf[1].properties.data.properties $dataset
            if ($null -eq $ds) {throw 'PACKAGE_SCHEMA_DRIFT'}
            $node=$ds.allOf[1].properties.items.items.properties
            $found=Resolve-WinSecContractPointer $node $property.valuePointer
            if (-not $found.Found) {
                # Value paths traverse JSON object properties in the generated schema.
                $current=$node;$ok=$true
                $parts=$property.valuePointer.TrimStart('/').Split('/')
                for ($i=0;$i -lt $parts.Count;$i++) {
                    $part=$parts[$i]
                    if (@(Get-WinSecContractNames $current) -cnotcontains $part) {$ok=$false;break}
                    $current=Get-WinSecContractField $current $part
                    if ($i -lt $parts.Count-1) {$current=Get-WinSecContractField $current 'properties'}
                }
                if (-not $ok) {throw 'PACKAGE_SCHEMA_DRIFT'}
                $actual=$current
            } else {$actual=$found.Value}
            $expectedJson=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $property.valueSchema) -Depth 60 -Compress
            $actualJson=ConvertTo-Json -InputObject (ConvertTo-WinSecOrderedContractValue $actual) -Depth 60 -Compress
            if ($expectedJson -cne $actualJson) {throw 'PACKAGE_SCHEMA_DRIFT'}
        }
    }
}

# Plans live for one validation/read operation only. Never cache untrusted values,
# results, or a mutable package globally; the next call rebuilds from its schemas.
function New-WinSecSchemaPlan {
    param($Schema,[string]$SchemaFile,$Package,[string]$Pointer='', $Nodes)
    if ($null -eq $Nodes) {$Nodes=New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)}
    $key=$SchemaFile+'#'+$Pointer
    if ($Nodes.ContainsKey($key)) {return $Nodes[$key]}
    $plan=[pscustomobject]@{Boolean=$null;Unsupported=$null;Reference=$null;ReferenceError=$null;Branches=@{};Condition=$null;Then=$null;Else=$null;Not=$null;Types=$null;HasConst=$false;Const=$null;ConstJson=$null;Enum=$null;EnumStrings=$false;Properties=(New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal));Required=@();HasAdditional=$false;Additional=$null;PropertyNames=$null;Items=$null;Unique=$false;MinProperties=$null;MaxProperties=$null;MinItems=$null;MaxItems=$null;MinLength=$null;MaxLength=$null;Minimum=$null;Maximum=$null;Pattern=$null;Format=$null}
    $plan | Add-Member -NotePropertyMembers @{Ready=$false;Schema=$Schema;SchemaFile=$SchemaFile;Package=$Package;Pointer=$Pointer;Nodes=$Nodes;ConstSimple=$false;EnumEncoded=$null}
    $Nodes.Add($key,$plan)
    return $plan
}

function Initialize-WinSecSchemaPlan {
    param($Plan)
    if ($Plan.Ready) {return}
    $Plan.Ready=$true
    $Schema=$Plan.Schema;$SchemaFile=$Plan.SchemaFile;$Package=$Plan.Package;$Pointer=$Plan.Pointer;$Nodes=$Plan.Nodes
    if ($Schema -is [bool]) {$plan.Boolean=$Schema;return $plan}
    $allowed=@('$schema','$defs','$ref','title','description','type','properties','required','additionalProperties','propertyNames','minProperties','maxProperties','items','minItems','maxItems','uniqueItems','minLength','maxLength','minimum','maximum','pattern','format','enum','const','allOf','anyOf','oneOf','if','then','else','not','default','examples')
    $names=@(Get-WinSecContractNames $Schema)
    foreach ($name in $names) {if ($allowed -cnotcontains $name) {$plan.Unsupported=$name;return $plan}}
    $ref=Get-WinSecContractField $Schema '$ref'
    if ($ref) {
        $parts=$ref.Split('#',2);$file=$SchemaFile
        if ($parts[0]) {
            if ($parts[0] -match '[:\\]' -or $parts[0].Contains('..')) {$plan.ReferenceError='SCHEMA_REFERENCE_UNSAFE';return $plan}
            $file=$SchemaFile.Substring(0,$SchemaFile.LastIndexOf('/')+1)+$parts[0]
        }
        if (-not $Package.Documents.ContainsKey($file)) {$plan.ReferenceError='SCHEMA_REFERENCE_MISSING';return $plan}
        $referencePointer=if ($parts.Count -gt 1) {$parts[1]} else {''}
        $target=Resolve-WinSecContractPointer $Package.Documents[$file] $referencePointer
        if (-not $target.Found) {$plan.ReferenceError='SCHEMA_REFERENCE_MISSING';return $plan}
        $plan.Reference=New-WinSecSchemaPlan $target.Value $file $Package $referencePointer $Nodes
    }
    foreach ($branch in @('allOf','anyOf','oneOf')) {
        $children=Get-WinSecContractField $Schema $branch
        if ($null -eq $children) {continue}
        $compiled=New-Object 'System.Collections.Generic.List[object]';$i=0
        foreach ($child in $children) {[void]$compiled.Add((New-WinSecSchemaPlan $child $SchemaFile $Package ($Pointer+'/'+$branch+'/'+$i) $Nodes));$i++}
        $plan.Branches[$branch]=@($compiled.ToArray())
    }
    foreach ($pair in @(@('if','Condition'),@('then','Then'),@('else','Else'),@('not','Not'),@('additionalProperties','Additional'),@('propertyNames','PropertyNames'),@('items','Items'))) {
        $child=Get-WinSecContractField $Schema $pair[0]
        if ($null -ne $child) {$plan.($pair[1])=New-WinSecSchemaPlan $child $SchemaFile $Package ($Pointer+'/'+$pair[0]) $Nodes}
    }
    $plan.Types=Get-WinSecContractField $Schema 'type';$plan.Required=Get-WinSecContractField $Schema 'required'
    $plan.HasConst=$names -ccontains 'const';$plan.Const=Get-WinSecContractField $Schema 'const'
    if ($plan.HasConst) {$plan.ConstJson=ConvertTo-Json -InputObject $plan.Const -Depth 80 -Compress;$plan.ConstSimple=$plan.Const -is [string] -and [regex]::IsMatch([string]$plan.Const,'\A[A-Za-z0-9]*\z')}
    $enum=Get-WinSecContractField $Schema 'enum'
    if ($null -ne $enum) {
        $plan.EnumStrings=@($enum | Where-Object {$_ -isnot [string] -or -not [regex]::IsMatch([string]$_,'\A[A-Za-z0-9]*\z')}).Count -eq 0
        $plan.Enum=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $plan.EnumEncoded=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::InvariantCulture)
        foreach ($member in $enum) {
            if ($plan.EnumStrings) {[void]$plan.Enum.Add($member)}
            [void]$plan.EnumEncoded.Add((ConvertTo-Json -InputObject $member -Depth 80 -Compress))
        }
    }
    $properties=Get-WinSecContractField $Schema 'properties'
    foreach ($name in @(Get-WinSecContractNames $properties)) {
        $escaped=$name.Replace('~','~0').Replace('/','~1')
        $plan.Properties.Add($name,(New-WinSecSchemaPlan (Get-WinSecContractField $properties $name) $SchemaFile $Package ($Pointer+'/properties/'+$escaped) $Nodes))
    }
    $plan.HasAdditional=$names -ccontains 'additionalProperties';$plan.Unique=(Get-WinSecContractField $Schema 'uniqueItems') -eq $true
    foreach ($name in @('minProperties','maxProperties','minItems','maxItems','minLength','maxLength','minimum','maximum','pattern','format')) {$plan.$name=Get-WinSecContractField $Schema $name}
    return $plan
}

function Invoke-WinSecSchemaPlanNode {
    param($Value,$Plan,$Issues,[string]$Path='$',[int]$Depth=0)
    if ($Depth -gt 80) {Add-WinSecContractIssue $Issues 'SCHEMA_DEPTH' $Path;return}
    if (-not $Plan.Ready) {[void](Initialize-WinSecSchemaPlan $Plan)}
    if ($null -ne $Plan.Boolean) {if (-not $Plan.Boolean) {Add-WinSecContractIssue $Issues 'SCHEMA_FALSE' $Path};return}
    if ($null -ne $Plan.Unsupported) {Add-WinSecContractIssue $Issues 'UNSUPPORTED_SCHEMA_KEYWORD' ($Path+'/'+$Plan.Unsupported);return}
    if ($Plan.ReferenceError) {Add-WinSecContractIssue $Issues $Plan.ReferenceError $Path;return}
    if ($null -ne $Plan.Reference) {Invoke-WinSecSchemaPlanNode $Value $Plan.Reference $Issues $Path ($Depth+1)}
    foreach ($branch in @('allOf','anyOf','oneOf')) {
        if (-not $Plan.Branches.ContainsKey($branch)) {continue}
        $matches=0
        foreach ($node in $Plan.Branches[$branch]) {
            $trial=New-Object 'System.Collections.Generic.List[object]'
            Invoke-WinSecSchemaPlanNode $Value $node $trial $Path ($Depth+1)
            if ($trial.Count -eq 0) {$matches++}
            if ($branch -eq 'allOf') {foreach ($issue in $trial) {[void]$Issues.Add($issue)}}
        }
        if (($branch -eq 'anyOf' -and $matches -eq 0) -or ($branch -eq 'oneOf' -and $matches -ne 1)) {Add-WinSecContractIssue $Issues ('SCHEMA_'+$branch.ToUpperInvariant()) $Path}
    }
    foreach ($test in @('Condition','Not')) {
        $node=$Plan.$test;if ($null -eq $node) {continue}
        $trial=New-Object 'System.Collections.Generic.List[object]';Invoke-WinSecSchemaPlanNode $Value $node $trial $Path ($Depth+1)
        if ($test -eq 'Not') {if ($trial.Count -eq 0) {Add-WinSecContractIssue $Issues 'SCHEMA_NOT' $Path}}
        else {$next=if ($trial.Count -eq 0) {$Plan.Then} else {$Plan.Else};if ($null -ne $next) {Invoke-WinSecSchemaPlanNode $Value $next $Issues $Path ($Depth+1)}}
    }
    if ($null -ne $Plan.Types) {
        $ok=$false;foreach ($type in @($Plan.Types)) {if (Test-WinSecContractType $Value $type) {$ok=$true}}
        if (-not $ok) {Add-WinSecContractIssue $Issues 'SCHEMA_TYPE' $Path;return}
    }
    $encoded=$null
    if ($Plan.HasConst) {
        if ($Plan.ConstSimple -and $Value -is [string] -and [regex]::IsMatch($Value,'\A[A-Za-z0-9]*\z')) {$ok=$Value -ceq $Plan.Const}
        else {$encoded=ConvertTo-Json -InputObject $Value -Depth 80 -Compress;$ok=$encoded -ceq $Plan.ConstJson}
        if (-not $ok) {Add-WinSecContractIssue $Issues 'SCHEMA_CONST' $Path}
    }
    if ($null -ne $Plan.Enum) {
        if ($Plan.EnumStrings -and $Value -is [string] -and [regex]::IsMatch($Value,'\A[A-Za-z0-9]*\z')) {$ok=$Plan.Enum.Contains($Value)}
        else {if ($null -eq $encoded) {$encoded=ConvertTo-Json -InputObject $Value -Depth 80 -Compress};$ok=$Plan.EnumEncoded.Contains($encoded)}
        if (-not $ok) {Add-WinSecContractIssue $Issues 'SCHEMA_ENUM' $Path}
    }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
        $names=@(Get-WinSecContractNames $Value)
        if (($null -ne $Plan.MinProperties -and $names.Count -lt $Plan.MinProperties) -or ($null -ne $Plan.MaxProperties -and $names.Count -gt $Plan.MaxProperties)) {Add-WinSecContractIssue $Issues 'SCHEMA_OBJECT_SIZE' $Path}
        foreach ($required in $Plan.Required) {if ($null -ne $required -and $names -cnotcontains $required) {Add-WinSecContractIssue $Issues 'SCHEMA_REQUIRED' ($Path+'/'+$required)}}
        foreach ($name in $names) {
            if ($null -ne $Plan.PropertyNames) {Invoke-WinSecSchemaPlanNode $name $Plan.PropertyNames $Issues ($Path+'/'+$name) ($Depth+1)}
            if ($Plan.Properties.ContainsKey($name)) {Invoke-WinSecSchemaPlanNode (Get-WinSecContractField $Value $name) $Plan.Properties[$name] $Issues ($Path+'/'+$name) ($Depth+1)}
            elseif ($Plan.HasAdditional -and $null -ne $Plan.Additional) {Invoke-WinSecSchemaPlanNode (Get-WinSecContractField $Value $name) $Plan.Additional $Issues ($Path+'/'+$name) ($Depth+1)}
        }
    }
    if ($Value -is [array] -or $Value -is [System.Collections.IList]) {
        if ($null -ne $Plan.MinItems -and $Value.Count -lt $Plan.MinItems) {Add-WinSecContractIssue $Issues 'SCHEMA_ARRAY_SIZE' $Path}
        if ($null -ne $Plan.MaxItems -and $Value.Count -gt $Plan.MaxItems) {Add-WinSecContractIssue $Issues 'SCHEMA_ARRAY_SIZE' $Path}
        $seen=@{}
        for ($i=0;$i -lt $Value.Count;$i++) {
            if ($null -ne $Plan.Items) {Invoke-WinSecSchemaPlanNode $Value[$i] $Plan.Items $Issues ($Path+'/'+$i) ($Depth+1)}
            if ($Plan.Unique) {$key=ConvertTo-Json -InputObject $Value[$i] -Depth 80 -Compress;if ($seen.ContainsKey($key)) {Add-WinSecContractIssue $Issues 'SCHEMA_UNIQUE_ITEMS' $Path};$seen[$key]=$true}
        }
    }
    if ($Value -is [string]) {
        if (($null -ne $Plan.MinLength -and $Value.Length -lt $Plan.MinLength) -or ($null -ne $Plan.MaxLength -and $Value.Length -gt $Plan.MaxLength)) {Add-WinSecContractIssue $Issues 'SCHEMA_STRING_SIZE' $Path}
        if ($Plan.Pattern -and -not [regex]::IsMatch($Value,$Plan.Pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[timespan]::FromSeconds(1))) {Add-WinSecContractIssue $Issues 'SCHEMA_PATTERN' $Path}
        if ($Plan.Format -and ($Plan.Format -ne 'date-time' -or -not (Test-WinSecContractUtc $Value))) {Add-WinSecContractIssue $Issues 'SCHEMA_FORMAT' $Path}
    }
    if ($Value -is [ValueType] -and (Test-WinSecContractType $Value 'number')) {
        if (($null -ne $Plan.Minimum -and [decimal]$Value -lt [decimal]$Plan.Minimum) -or ($null -ne $Plan.Maximum -and [decimal]$Value -gt [decimal]$Plan.Maximum)) {Add-WinSecContractIssue $Issues 'SCHEMA_NUMBER_RANGE' $Path}
    }
}
