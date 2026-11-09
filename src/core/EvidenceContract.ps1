# Offline technical contracts. No Windows queries, elevation or configuration writes.
function Get-WinSecContractNames {
    param($Value)
    if ($Value -is [System.Collections.IDictionary]) { return @($Value.Keys) }
    if ($Value -is [pscustomobject]) { foreach ($property in $Value.PSObject.Properties) {$property.Name}; return }
    return @()
}

function Get-WinSecContractField {
    param($Value,[string]$Name)
    if (@(Get-WinSecContractNames $Value) -ccontains $Name) {
        if ($Value -is [System.Collections.IDictionary]) { return ,$Value[$Name] }
        return ,$Value.PSObject.Properties[$Name].Value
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
        if (@(Get-WinSecContractNames $Value) -cnotcontains $key) { return [pscustomobject]@{Found=$false;Value=$null} }
        $Value=Get-WinSecContractField $Value $key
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
    if ($Depth -gt 80) { Add-WinSecContractIssue $Issues 'SCHEMA_DEPTH' $Path; return }
    if ($Schema -is [bool]) { if (-not $Schema) {Add-WinSecContractIssue $Issues 'SCHEMA_FALSE' $Path}; return }
    $allowed=@('$schema','$defs','$ref','title','description','type','properties','required','additionalProperties','propertyNames','minProperties','maxProperties','items','minItems','maxItems','uniqueItems','minLength','maxLength','minimum','maximum','pattern','format','enum','const','allOf','anyOf','oneOf','if','then','else','not','default','examples')
    foreach ($keyword in @(Get-WinSecContractNames $Schema)) { if ($allowed -cnotcontains $keyword) { Add-WinSecContractIssue $Issues 'UNSUPPORTED_SCHEMA_KEYWORD' ($Path+'/'+$keyword); return } }
    $ref=Get-WinSecContractField $Schema '$ref'
    if ($ref) {
        $parts=$ref.Split('#',2);$file=$SchemaFile
        if ($parts[0]) {
            if ($parts[0] -match '[:\\]' -or $parts[0].Contains('..')) { Add-WinSecContractIssue $Issues 'SCHEMA_REFERENCE_UNSAFE' $Path; return }
            $dir=$SchemaFile.Substring(0,$SchemaFile.LastIndexOf('/')+1);$file=$dir+$parts[0]
        }
        if (-not $Package.Documents.ContainsKey($file)) { Add-WinSecContractIssue $Issues 'SCHEMA_REFERENCE_MISSING' $Path; return }
        $target=Resolve-WinSecContractPointer $Package.Documents[$file] $(if ($parts.Count -gt 1) {'#'+$parts[1]} else {''})
        if (-not $target.Found) { Add-WinSecContractIssue $Issues 'SCHEMA_REFERENCE_MISSING' $Path; return }
        Invoke-WinSecSchemaNode $Value $target.Value $file $Package $Issues $Path ($Depth+1)
    }
    foreach ($branch in @('allOf','anyOf','oneOf')) {
        $nodes=Get-WinSecContractField $Schema $branch
        if ($null -eq $nodes) { continue }
        $matches=0
        foreach ($node in $nodes) {
            $trial=New-Object 'System.Collections.Generic.List[object]'
            Invoke-WinSecSchemaNode $Value $node $SchemaFile $Package $trial $Path ($Depth+1)
            if ($trial.Count -eq 0) {$matches++}
            if ($branch -eq 'allOf') {foreach ($issue in $trial) {[void]$Issues.Add($issue)}}
        }
        if (($branch -eq 'anyOf' -and $matches -eq 0) -or ($branch -eq 'oneOf' -and $matches -ne 1)) { Add-WinSecContractIssue $Issues ('SCHEMA_'+$branch.ToUpperInvariant()) $Path }
    }
    foreach ($test in @('if','not')) {
        $node=Get-WinSecContractField $Schema $test
        if ($null -eq $node) { continue }
        $trial=New-Object 'System.Collections.Generic.List[object]'
        Invoke-WinSecSchemaNode $Value $node $SchemaFile $Package $trial $Path ($Depth+1)
        if ($test -eq 'not') {if ($trial.Count -eq 0) {Add-WinSecContractIssue $Issues 'SCHEMA_NOT' $Path}}
        else {
            $next=Get-WinSecContractField $Schema $(if ($trial.Count -eq 0) {'then'} else {'else'})
            if ($null -ne $next) {Invoke-WinSecSchemaNode $Value $next $SchemaFile $Package $Issues $Path ($Depth+1)}
        }
    }
    $types=Get-WinSecContractField $Schema 'type'
    if ($null -ne $types) {
        $ok=$false;foreach ($type in @($types)) {if (Test-WinSecContractType $Value $type) {$ok=$true}}
        if (-not $ok) {Add-WinSecContractIssue $Issues 'SCHEMA_TYPE' $Path;return}
    }
    $encoded=$null
    if (@(Get-WinSecContractNames $Schema) -ccontains 'const' -or @(Get-WinSecContractNames $Schema) -ccontains 'enum') {$encoded=ConvertTo-Json -InputObject $Value -Depth 80 -Compress}
    if (@(Get-WinSecContractNames $Schema) -ccontains 'const') {
        if ($encoded -cne (ConvertTo-Json -InputObject (Get-WinSecContractField $Schema 'const') -Depth 80 -Compress)) {Add-WinSecContractIssue $Issues 'SCHEMA_CONST' $Path}
    }
    $enum=Get-WinSecContractField $Schema 'enum'
    if ($null -ne $enum) {
        $ok=$false;foreach ($member in $enum) {if ($encoded -ceq (ConvertTo-Json -InputObject $member -Depth 80 -Compress)) {$ok=$true}}
        if (-not $ok) {Add-WinSecContractIssue $Issues 'SCHEMA_ENUM' $Path}
    }
    if (Test-WinSecContractType $Value 'object') {
        $names=@(Get-WinSecContractNames $Value);$properties=Get-WinSecContractField $Schema 'properties'
        $min=Get-WinSecContractField $Schema 'minProperties';$max=Get-WinSecContractField $Schema 'maxProperties'
        if (($null -ne $min -and $names.Count -lt $min) -or ($null -ne $max -and $names.Count -gt $max)) {Add-WinSecContractIssue $Issues 'SCHEMA_OBJECT_SIZE' $Path}
        foreach ($required in (Get-WinSecContractField $Schema 'required')) {if ($null -ne $required -and $names -cnotcontains $required) {Add-WinSecContractIssue $Issues 'SCHEMA_REQUIRED' ($Path+'/'+$required)}}
        foreach ($name in $names) {
            $propertyNames=Get-WinSecContractField $Schema 'propertyNames'
            if ($null -ne $propertyNames) {Invoke-WinSecSchemaNode $name $propertyNames $SchemaFile $Package $Issues ($Path+'/'+$name) ($Depth+1)}
            if (@(Get-WinSecContractNames $properties) -ccontains $name) {Invoke-WinSecSchemaNode (Get-WinSecContractField $Value $name) (Get-WinSecContractField $properties $name) $SchemaFile $Package $Issues ($Path+'/'+$name) ($Depth+1)}
            elseif (@(Get-WinSecContractNames $Schema) -ccontains 'additionalProperties') {Invoke-WinSecSchemaNode (Get-WinSecContractField $Value $name) (Get-WinSecContractField $Schema 'additionalProperties') $SchemaFile $Package $Issues ($Path+'/'+$name) ($Depth+1)}
        }
    }
    if (Test-WinSecContractType $Value 'array') {
        foreach ($pair in @(@('minItems',-1),@('maxItems',1))) {
            $bound=Get-WinSecContractField $Schema $pair[0]
            if ($null -ne $bound -and (($pair[1] -eq -1 -and $Value.Count -lt $bound) -or ($pair[1] -eq 1 -and $Value.Count -gt $bound))) {Add-WinSecContractIssue $Issues 'SCHEMA_ARRAY_SIZE' $Path}
        }
        $seen=@{};for ($i=0;$i -lt $Value.Count;$i++) {
            $node=Get-WinSecContractField $Schema 'items';if ($null -ne $node) {Invoke-WinSecSchemaNode $Value[$i] $node $SchemaFile $Package $Issues ($Path+'/'+$i) ($Depth+1)}
            if ((Get-WinSecContractField $Schema 'uniqueItems') -eq $true) {$key=ConvertTo-Json -InputObject $Value[$i] -Depth 80 -Compress;if ($seen.ContainsKey($key)) {Add-WinSecContractIssue $Issues 'SCHEMA_UNIQUE_ITEMS' $Path};$seen[$key]=$true}
        }
    }
    if ($Value -is [string]) {
        $min=Get-WinSecContractField $Schema 'minLength';$max=Get-WinSecContractField $Schema 'maxLength';$pattern=Get-WinSecContractField $Schema 'pattern'
        if (($null -ne $min -and $Value.Length -lt $min) -or ($null -ne $max -and $Value.Length -gt $max)) {Add-WinSecContractIssue $Issues 'SCHEMA_STRING_SIZE' $Path}
        if ($pattern -and -not [regex]::IsMatch($Value,$pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[timespan]::FromSeconds(1))) {Add-WinSecContractIssue $Issues 'SCHEMA_PATTERN' $Path}
        $format=Get-WinSecContractField $Schema 'format'
        if ($format -and ($format -ne 'date-time' -or -not (Test-WinSecContractUtc $Value))) {Add-WinSecContractIssue $Issues 'SCHEMA_FORMAT' $Path}
    }
    if (Test-WinSecContractType $Value 'number') {
        $min=Get-WinSecContractField $Schema 'minimum';$max=Get-WinSecContractField $Schema 'maximum'
        if (($null -ne $min -and [decimal]$Value -lt [decimal]$min) -or ($null -ne $max -and [decimal]$Value -gt [decimal]$max)) {Add-WinSecContractIssue $Issues 'SCHEMA_NUMBER_RANGE' $Path}
    }
}

function Test-WinSecEvidenceStructure {
    param($Document,$Package)
    $issues=New-Object 'System.Collections.Generic.List[object]'
    $file='schemas/'+[string]$Document.collector+'.schema.json'
    if (-not $Package.Documents.ContainsKey($file)) {Add-WinSecContractIssue $issues 'SCHEMA_MISSING' '$'}
    else {Invoke-WinSecSchemaNode $Document $Package.Documents[$file] $file $Package $issues}
    return [pscustomobject]@{valid=($issues.Count -eq 0);profile='WINSEC_SCHEMA_SUBSET_1';errors=@($issues.ToArray() | Sort-Object path,code -CaseSensitive -Culture 'en-US')}
}

function ConvertTo-WinSecOrderedContractValue {
    param($Value)
    if (Test-WinSecContractType $Value 'object') {
        $result=[ordered]@{}
        foreach ($name in (@(Get-WinSecContractNames $Value) | Sort-Object -CaseSensitive)) {$result[$name]=ConvertTo-WinSecOrderedContractValue (Get-WinSecContractField $Value $name)}
        return $result
    }
    if (Test-WinSecContractType $Value 'array') {return ,@($Value | ForEach-Object {ConvertTo-WinSecOrderedContractValue $_})}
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
