# Render saved metadata only. No collector invocation or compliance evaluation.
function Assert-WinSecReportLocalPath {
    param([Parameter(Mandatory)][string]$Path)
    $full=[IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\',[StringComparison]::Ordinal)) { throw 'Reportes requieren archivos locales.' }
    $current=$full
    while ($current) {
        if ((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Ruta de reporte no segura: reparse point.'
        }
        $next=Split-Path -Parent $current
        if ($next -eq $current) { break }; $current=$next
    }
    return $full
}

function Get-WinSecReportAnalyses {
    param([string]$Base)
    $basePath=Assert-WinSecReportLocalPath $Base
    $prefix=$basePath.TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    $pending=New-Object 'Collections.Generic.Stack[string]'
    foreach ($relative in @('export','correlations','analysis')) {
        $root=Join-Path $basePath $relative
        if (Test-Path -LiteralPath $root) { $pending.Push($root) }
    }
    $rows=@()
    while ($pending.Count -gt 0) {
        $directory=Assert-WinSecReportLocalPath ($pending.Pop())
        foreach ($item in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | Sort-Object Name)) {
            $null=Assert-WinSecReportLocalPath $item.FullName
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
            elseif ($item.Extension -ieq '.json' -or
                ($item.Extension -ieq '.md' -and $item.Directory.FullName -in @((Join-Path $basePath 'export/nistcsf'),(Join-Path $basePath 'export/winsecbaseline')))) {
                $rows+=[ordered]@{ name=$item.Directory.Name; file=$item.Name;
                    path=$item.FullName.Substring($prefix.Length).Replace('\','/'); sha256=(Get-WinSecHash $item.FullName) }
            }
        }
    }
    return @($rows | Sort-Object { $_.path })
}

function Get-WinSecReportRows {
    param($Report,[string]$Base)
    $basePath=Assert-WinSecReportLocalPath $Base
    $prefix=$basePath.TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    foreach ($entry in @($Report.collectors)) {
        $relative=[string](Get-WinSecOptionalField $entry 'path')
        $expected=[string](Get-WinSecOptionalField $entry 'sha256');$observed='';$integrity='MISSING'
        if ($relative) {
            if ([IO.Path]::IsPathRooted($relative) -or $relative.Contains(':') -or
                @($relative -split '[\\/]' | Where-Object {$_ -in @('','..','.')}).Count -gt 0) { throw 'Ruta de evidencia no segura en reporte.' }
            $path=Assert-WinSecReportLocalPath (Join-Path $basePath $relative)
            if (-not $path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Evidencia fuera del snapshot.' }
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $observed=Get-WinSecHash $path
                $integrity=if ($expected -notmatch '\A[0-9a-fA-F]{64}\z') {'UNVERIFIED'} elseif ($expected -ieq $observed) {'VERIFIED'} else {'MISMATCH'}
            }
        }
        [pscustomobject][ordered]@{type='collector';id=[string]$entry.id;domain=[string](Get-WinSecOptionalField $entry 'domain');status=[string]$entry.status;
            path=$relative.Replace('\','/');expectedSha256=$expected;observedSha256=$observed;integrity=$integrity}
    }
    foreach ($entry in @($Report.analyses)) {
        [pscustomobject][ordered]@{type='analysis';id=[string]$entry.file;domain=[string]$entry.name;status='SAVED';path=[string]$entry.path;
            expectedSha256='';observedSha256=[string]$entry.sha256;integrity='HASHED_DERIVED_OUTPUT'}
    }
}

function ConvertTo-WinSecReportHtml {
    param($Report,[object[]]$Rows)
    $encode={ param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }
    $html=New-Object Text.StringBuilder
    [void]$html.Append('<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;"><title>WinSec Analyzer</title><style>body{font:16px system-ui,sans-serif;margin:2rem;color:#17212b}table{border-collapse:collapse;width:100%}th,td{border:1px solid #b8c2cc;text-align:left;padding:.5rem;overflow-wrap:anywhere}code{overflow-wrap:anywhere}.table{overflow-x:auto}dt{font-weight:bold}dd{margin-bottom:.5rem}</style></head><body><h1>WinSec Analyzer</h1>')
    [void]$html.Append('<p>Resumen de evidencia guardada. No acredita cumplimiento, certificacion ni una captura completa.</p><dl>')
    foreach ($pair in @(@('Equipo',$Report.host),@('Captura',$Report.sourceRunId),@('Generado UTC',$Report.generatedAtUtc),@('Estado de recoleccion',$Report.collectionStatus))) {
        [void]$html.Append(('<dt>{0}</dt><dd>{1}</dd>' -f (& $encode $pair[0]),(& $encode $pair[1])))
    }
    [void]$html.Append('</dl><h2>Resumen ejecutivo</h2><ul>')
    foreach ($group in @($Rows | Group-Object integrity | Sort-Object Name)) {
        [void]$html.Append(('<li>{0}: {1}</li>' -f (& $encode $group.Name),$group.Count))
    }
    [void]$html.Append('</ul><p>VERIFIED compara el archivo con su hash registrado; no autentica al proveedor ni valida el contenido. HASHED_DERIVED_OUTPUT solo registra el hash actual del resultado.</p><h2>Indice tecnico</h2><div class="table"><table><thead><tr>')
    foreach ($column in @('type','id','domain','status','path','expectedSha256','observedSha256','integrity')) { [void]$html.Append('<th scope="col">'+$column+'</th>') }
    [void]$html.Append('</tr></thead><tbody>')
    foreach ($row in $Rows) {
        [void]$html.Append('<tr>')
        foreach ($column in @('type','id','domain','status','path','expectedSha256','observedSha256','integrity')) { [void]$html.Append('<td>'+(& $encode $row.$column)+'</td>') }
        [void]$html.Append('</tr>')
    }
    [void]$html.Append('</tbody></table></div></body></html>')
    return $html.ToString()
}

function ConvertTo-WinSecReportCsv {
    param($Report,[object[]]$Rows)
    $safe=@(foreach ($row in $Rows) {
        $values=[ordered]@{sourceRunId=[string]$Report.sourceRunId;host=[string]$Report.host;generatedAtUtc=[string]$Report.generatedAtUtc}
        foreach ($name in @('type','id','domain','status','path','expectedSha256','observedSha256','integrity')) { $values[$name]=[string]$row.$name }
        foreach ($name in @($values.Keys)) {
            # CSV quoting alone does not neutralize spreadsheet formulas.
            if ($values[$name] -match '\A[\s\p{Cc}\p{Cf}]*[=+@-]' -or $values[$name] -match '\A[\t\r\n]') { $values[$name]="'"+$values[$name] }
        }
        [pscustomobject]$values
    })
    if ($safe.Count -eq 0) { return '"sourceRunId","host","generatedAtUtc","type","id","domain","status","path","expectedSha256","observedSha256","integrity"'+"`r`n" }
    return (($safe | ConvertTo-Csv -NoTypeInformation) -join "`r`n")+"`r`n"
}

function Save-WinSecReportText {
    param([string]$Path,[string]$Text,[switch]$Replace)
    $null=Assert-WinSecReportLocalPath $Path
    $temporary=Join-Path (Split-Path -Parent $Path) ('.'+[guid]::NewGuid().ToString('N')+'.tmp')
    $createdTemporary=$false
    try {
        $stream=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $createdTemporary=$true
        try {
            $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($Text)
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
        if ($Replace -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
            [IO.File]::Replace($temporary,$Path,[NullString]::Value)
        } else {
            [IO.File]::Move($temporary,$Path)
        }
    } finally {
        if ($createdTemporary -and (Test-Path -LiteralPath $temporary)) { [IO.File]::Delete($temporary) }
    }
}
