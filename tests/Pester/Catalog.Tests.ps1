# Pruebas de registro con Pester 5. Solo cargan las definiciones del módulo.
Describe 'WinSec-Analyzer module' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '../../WinSecAnalyzer.psm1') -Force -DisableNameChecking -ErrorAction Stop
    }
    It 'Exports primary CLI and aliases' {
        (Get-Command winsec -ErrorAction Stop).CommandType | Should -Be 'Function'
        (Get-Command win-defender -ErrorAction Stop).CommandType | Should -Be 'Function'
    }
    It 'Registers 32 collector functions' {
        InModuleScope WinSecAnalyzer {
            $catalog = @(Get-WinSecCatalog)
            $catalog.Count | Should -Be 32
            foreach ($collector in $catalog) {
                $command = Get-Command $collector.function -CommandType Function -ErrorAction Stop
                $command.ModuleName | Should -Be 'WinSecAnalyzer' -Because $collector.id
            }
        }
    }
}
