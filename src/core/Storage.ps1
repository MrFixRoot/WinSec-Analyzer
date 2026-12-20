function Get-WinSecOutputRoot {
    param([string]$OutputRoot)
    if ($OutputRoot) {
        $requested=Resolve-WinSecJsonFilePath $OutputRoot
        $project=[System.IO.Path]::GetFullPath($script:WinSecRoot).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
        if ($requested.TrimEnd([IO.Path]::DirectorySeparatorChar) -eq $project.TrimEnd([IO.Path]::DirectorySeparatorChar)) {
            throw 'OutputRoot no puede ser la raiz del repositorio.'
        }
        if ($requested.StartsWith($project,[StringComparison]::OrdinalIgnoreCase)) {
            $relative=$requested.Substring($project.Length)
            $first=($relative -split '[\\/]')[0].ToLowerInvariant()
            if ($first -notin @('device','devices','scans','snapshots','evidence','output','reports','logs','tmp','temp','artifacts')) {
                throw 'OutputRoot apunta a un directorio del repositorio no excluido por .gitignore. Usa device/ o una ruta fuera del repositorio.'
            }
        }
        return $requested
    }
    return (Join-Path $script:WinSecRoot 'device')
}

function Resolve-WinSecJsonFilePath {
    param([Parameter(Mandatory)][string]$Path)
    $provider=$null;$drive=$null
    $resolved=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
    if ($provider.Name -ne 'FileSystem') {throw 'JSON requiere una ruta del sistema de archivos.'}
    return [IO.Path]::GetFullPath($resolved)
}

function Resolve-WinSecStorageLockPath {
    param([Parameter(Mandatory)][string]$Path)

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return $Path }
    if (-not ('WinSec.StorageLockPath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace WinSec
{
    public static class StorageLockPath
    {
        private const uint OpenDirectory = 0x02000000;
        private const uint OpenReparsePoint = 0x00200000;
        private const uint NormalizedDosPath = 0;
        private const int FileNotFound = 2;
        private const int PathNotFound = 3;
        private const string ExtendedPrefix = @"\\?\";
        private const string ExtendedUncPrefix = @"\\?\UNC\";

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
            IntPtr security, FileMode mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint capacity, uint flags);

        public static string Resolve(string path)
        {
            // A pending JSON or device lock has no file yet. Resolve its nearest
            // existing ancestor, then add the missing names to the same identity.
            var missing = new Stack<string>();
            for (string current = path; !String.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
            {
                string resolved = TryResolveExisting(current, missing.Count == 0);
                if (resolved != null)
                {
                    foreach (string name in missing)
                        resolved = Path.Combine(resolved, name);
                    if (resolved.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
                        return @"\\" + resolved.Substring(ExtendedUncPrefix.Length);
                    if (resolved.StartsWith(ExtendedPrefix, StringComparison.Ordinal) &&
                        resolved.Length >= 7 && resolved[5] == ':' && resolved[6] == '\\')
                        return resolved.Substring(ExtendedPrefix.Length);
                    return resolved;
                }
                missing.Push(Path.GetFileName(current));
            }
            throw new DirectoryNotFoundException("No se pudo resolver una ruta existente para el bloqueo.");
        }

        private static string TryResolveExisting(string path, bool isDestination)
        {
            string nativePath = path;
            if (!path.StartsWith(ExtendedPrefix, StringComparison.Ordinal) && !path.StartsWith(@"\\.\", StringComparison.Ordinal))
                nativePath = path.StartsWith(@"\\", StringComparison.Ordinal)
                    ? ExtendedUncPrefix + path.Substring(2) : ExtendedPrefix + path;

            // A replace acts on the destination entry. Ancestor links are
            // traversed both before and after the destination is created.
            uint flags = OpenDirectory | (isDestination ? OpenReparsePoint : 0);
            using (SafeFileHandle file = CreateFileW(nativePath, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, flags, IntPtr.Zero))
            {
                if (file.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == FileNotFound || error == PathNotFound)
                        return null;
                    throw new Win32Exception(error);
                }

                var buffer = new StringBuilder(512);
                while (true)
                {
                    uint length = GetFinalPathNameByHandleW(file, buffer, (uint)buffer.Capacity, NormalizedDosPath);
                    if (length == 0)
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    if (length < buffer.Capacity)
                        return buffer.ToString();
                    buffer.Capacity = checked((int)length);
                }
            }
        }
    }
}
'@ -ErrorAction Stop
    }
    return [WinSec.StorageLockPath]::Resolve($Path)
}

function Get-WinSecJsonWriteMutexName {
    param([Parameter(Mandatory)][string]$Path)
    $full=(Resolve-WinSecStorageLockPath (Resolve-WinSecJsonFilePath $Path)).ToUpperInvariant()
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try {$digest=$algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($full))} finally {$algorithm.Dispose()}
    return ('Global\WinSecAnalyzerJson_'+([BitConverter]::ToString($digest).Replace('-','')))
}

function Invoke-WinSecJsonFileLock {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][scriptblock]$Action)
    # Callers can hold the same reentrant lock across read/modify/write. This
    # serializes participating operations; it does not provide crash rollback.
    $Path=Resolve-WinSecJsonFilePath $Path
    $mutex=New-Object Threading.Mutex($false,(Get-WinSecJsonWriteMutexName $Path))
    $owned=$false
    try {
        try {$owned=$mutex.WaitOne(10000)} catch {
            if ($_.Exception.GetBaseException() -isnot [Threading.AbandonedMutexException]) {throw}
            $owned=$true # WaitOne grants ownership when reporting abandonment.
        }
        if (-not $owned) {throw [IO.IOException]::new('Tiempo de espera agotado: otro proceso escribe este JSON.')}
        & $Action $Path
    } finally {
        try {if ($owned) {$mutex.ReleaseMutex()}} finally {$mutex.Dispose()}
    }
}

function Save-WinSecJson {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value,[switch]$ExistingOnly)
    Invoke-WinSecJsonFileLock -Path $Path -Action {
        param($lockedPath)
        Save-WinSecJsonUnderLock -Path $lockedPath -Value $Value -ExistingOnly:$ExistingOnly
    }
}

function Save-WinSecJsonUnderLock {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value,[switch]$ExistingOnly)
    $parent=Split-Path -Parent $Path
    if ($ExistingOnly -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw [IO.FileNotFoundException]::new('El JSON fue eliminado; no se volvera a crear.', $Path)
    }
    if (-not (Test-Path -LiteralPath $parent)) {
        if ($ExistingOnly) {throw [IO.DirectoryNotFoundException]::new('El directorio del JSON fue eliminado; no se volvera a crear.')}
        [void](New-Item -ItemType Directory -Path $parent -Force)
    }
    $json=ConvertTo-Json -InputObject $Value -Depth 40
    $temp=Join-Path $parent ('.'+[guid]::NewGuid().ToString('N')+'.tmp')
    $utf8=New-Object System.Text.UTF8Encoding($false)
    try {
        [System.IO.File]::WriteAllText($temp, $json + [Environment]::NewLine, $utf8)
        [void](Get-Content -LiteralPath $temp -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop)
        for ($attempt=0; ; $attempt++) {
            try {
                if ($ExistingOnly -or (Test-Path -LiteralPath $Path)) {
                    [System.IO.File]::Replace($temp, $Path, [NullString]::Value)
                } else {
                    [System.IO.File]::Move($temp, $Path)
                }
                break
            } catch {
                $cause=$_.Exception.GetBaseException()
                $code=$cause.HResult -band 0xffff
                # Windows readers can briefly block replacement. Keep the validated
                # temporary JSON and retry only sharing/locking/replace conflicts.
                # A second creator can win between Test-Path and Move. Retry as
                # Replace only when that destination now exists; never hide a
                # missing parent or an unrelated permanent IO error.
                $createRace=$code -in @(80,183) -and (Test-Path -LiteralPath $Path)
                if ($attempt -ge 3 -or $cause -isnot [IO.IOException] -or
                    ($code -notin @(32,33,1175) -and -not $createRace) -or -not (Test-Path -LiteralPath $temp)) { throw }
                Start-Sleep -Milliseconds (25*[math]::Pow(2,$attempt))
            }
        }
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
    }
    return (Get-Item -LiteralPath $Path)
}

function Get-WinSecHash {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Get-WinSecSnapshotManifest {
    param([string]$Snapshot,[string]$OutputRoot)
    if ($Snapshot) {
        $p=Resolve-WinSecJsonFilePath $Snapshot
        if ((Test-Path -LiteralPath $p -PathType Container)) { $p=Join-Path $p 'manifest.json' }
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Snapshot no encontrado: $p" }
        $m=Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($m.schemaVersion -ne '1') { throw 'Version de esquema de snapshot no compatible.' }
        return [pscustomobject]@{ Path=$p; Base=Split-Path -Parent $p; Manifest=$m }
    }
    $root=Get-WinSecOutputRoot -OutputRoot $OutputRoot
    if (-not (Test-Path -LiteralPath $root)) { throw 'No existen snapshots. Ejecuta primero un escaneo.' }
    # Por seguridad, el snapshot automatico solamente pertenece al host actual.
    $hostDir=ConvertTo-WinSecSafeName $env:COMPUTERNAME
    $candidates=@(Get-ChildItem -LiteralPath $root -Filter manifest.json -File -Recurse -ErrorAction Stop |
        Where-Object { $_.Directory.Parent.Name -eq $hostDir } | Sort-Object LastWriteTimeUtc -Descending)
    if ($candidates.Count -eq 0) { throw 'No se encontraron snapshots del equipo actual.' }
    $p=$candidates[0].FullName
    $m=Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($m.schemaVersion -ne '1') { throw 'Version de esquema de snapshot no compatible.' }
    return [pscustomobject]@{ Path=$p; Base=Split-Path -Parent $p; Manifest=$m }
}

function Get-WinSecEvidenceFile {
    param($Context,[string]$CollectorId)
    $entry=@($Context.Manifest.collectors | Where-Object { $_.id -eq $CollectorId } | Select-Object -First 1)
    if ($entry.Count -eq 0) { return $null }
    $rel=[string]$entry[0].path
    if ([string]::IsNullOrEmpty($rel)) { return $null }
    if ([IO.Path]::IsPathRooted($rel) -or $rel.Contains('..') -or $rel.Contains(':')) { throw 'Ruta de evidencia no segura.' }
    $full=[IO.Path]::GetFullPath((Join-Path $Context.Base ($rel -replace '/', [IO.Path]::DirectorySeparatorChar)))
    $basePrefix=[IO.Path]::GetFullPath($Context.Base).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($basePrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Evidencia fuera del snapshot.' }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return $null }
    $packageRoot=Get-WinSecContractField $Context 'TechnicalPackageRoot'
    if (-not $packageRoot) {
        $catalogRef=Get-WinSecContractField $Context.Manifest 'catalogRef'
        if ($null -ne $catalogRef -and [string]$catalogRef.sha256 -cmatch '^[a-f0-9]{64}$') {
            $directory=New-Object IO.DirectoryInfo($Context.Base)
            for ($i=0;$i -lt 3 -and $null -ne $directory;$i++) {$directory=$directory.Parent}
            if ($null -ne $directory) {$packageRoot=Join-Path (Join-Path $directory.FullName 'contracts') $catalogRef.sha256}
        }
    }
    return (Read-WinSecEvidenceDocument -Path $full -Manifest $Context.Manifest -PackageRoot $packageRoot -ExpectedSha256 $entry[0].sha256)
}
