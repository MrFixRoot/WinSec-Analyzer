# Punto de entrada. Ejemplos: .\run.ps1 ; .\run.ps1 -s ; .\run.ps1 -s system
[CmdletBinding()]
param(
    [Alias('s')][switch]$Scan,
    [Alias('a')][string]$Analyze,
    [Alias('n')][switch]$Nist,
    [Alias('w')][switch]$WinSecBaseline,
    [Alias('r')][switch]$Correlate,
    [ValidateRange(1,5)][int]$Correlation,
    [Parameter(Position=0)][string]$Domain = 'all',
    [string]$Collector,
    [string]$Snapshot,
    [string]$OutputRoot,
    [switch]$Deep,
    [switch]$List,
    [switch]$Report,
    [ValidateSet('Json','Html','Csv','All')][string]$ReportFormat='Json',
    [switch]$NoBanner,
    [Alias('h')][switch]$Help,
    [ValidateSet('es','en')][string]$Language,
    [switch]$NonInteractive,
    [Parameter(DontShow=$true)][switch]$ElevationAttempted
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
$p = @{}
foreach ($key in $PSBoundParameters.Keys) { $p[$key]=$PSBoundParameters[$key] }
try {
    winsec @p
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    $code=& (Get-Module WinSecAnalyzer) { param($failure) Get-WinSecExecutionExitCode $failure } $_
    exit $code
}
