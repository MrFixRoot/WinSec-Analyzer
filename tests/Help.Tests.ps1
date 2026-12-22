# Exercise help pages and their catalog fallback without Windows queries.
$ErrorActionPreference='Stop'
Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    & (Get-Module WinSecAnalyzer) {
        $script:assertions=0
        function Assert-Test {
            param([bool]$Condition,[string]$Message)
            if (-not $Condition) {throw ('FAIL: '+$Message)}
            $script:assertions++
        }
        function Assert-WinSecWindows11 {throw 'Help must not query Windows.'}
        function Test-WinSecElevated {return $true}
        function Test-Path {
            param($LiteralPath,$PathType)
            if ($script:missingMaps) { return $false }
            Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
        }
        function Assert-HelpIntroduction {
            param([string]$File,[string]$Text)
            if ($script:missingMaps) { return }
            $path=Join-Path (Join-Path $script:WinSecRoot 'help') $File
            foreach ($line in @(Get-Content -LiteralPath $path -Encoding UTF8)) {
                $plain=$line -replace '^#{1,6}\s+','' -replace '\x60',''
                if ($plain) { Assert-Test ($Text.Contains($plain)) ('Missing introduction from '+$File) }
            }
        }
        function Assert-CommandReference {
            param([string]$Text)
            foreach ($alias in @('-s\s+Scan','-a\s+Analyze','-r\s+Correlation')) {
                Assert-Test ($Text -cmatch ('(?m)^\s+'+$alias+'$')) 'Short flags must list only the operation name.'
            }
            foreach ($option in @('-List\s+Lista los manifiestos','-Report\s+Genera un informe',
                '-Snapshot\s+Selecciona una captura','-OutputRoot\s+Indica la carpeta','-NoBanner\s+Omite el banner')) {
                Assert-Test ($Text -cmatch ('(?m)^\s+'+$option)) 'The reference must describe each requested option.'
            }
        }
        $sections=@(Get-WinSecSections)
        $catalog=@(Get-WinSecCatalog)
        Assert-Test ($sections.Count -eq 6) 'Help must cover all six audit domains.'
        foreach ($script:missingMaps in @($false,$true)) {
            foreach ($section in $sections) {
                $rendered=@(Show-WinSecHelp -Domain $section.Domain 6>&1)
                $text=$rendered -join "`n"
                Assert-HelpIntroduction ($section.Domain+'.md') $text
                $cli=@(winsec $section.Command -Help -NonInteractive 6>&1)
                Assert-Test (($cli -join "`n") -ceq $text) 'Public section help must render the shared section page.'
                Assert-CommandReference $text
                $entries=@($catalog | Where-Object domain -eq $section.Domain)
                foreach ($control in $entries) {
                    $name=ConvertTo-WinSecControlName $control.id
                    Assert-Test ($text -match ('(?m)^\s+'+[regex]::Escape($name)+'\s{2,}'+[regex]::Escape($control.description)+'$')) 'Section help must list each control with its catalog description.'
                    $page=@(Show-WinSecHelp -Domain $section.Domain -Collector $control.id 6>&1)
                    $controlText=$page -join "`n"
                    $cli=@(winsec -Help -Collector $name -NonInteractive 6>&1)
                    Assert-Test (($cli -join "`n") -ceq $controlText) 'Public control help must render the shared control page.'
                    Assert-Test ($controlText.Contains('Ayuda / '+$name) -and $controlText.Contains($control.description) -and
                        $controlText -notmatch '(?m)^\s*Controles$' -and $page.Count -le 15) 'Control help must identify the selected control without copying its section.'
                    Assert-Test ($controlText -notmatch 'winsec -[sar](?:\s|$)') 'Control help must omit repeated scan, analyze and correlation examples.'
                }
            }
            $general=@(Show-WinSecHelp 6>&1)
            $text=$general -join "`n"
            Assert-HelpIntroduction 'README.md' $text
            $cli=@(winsec -Help -NonInteractive 6>&1)
            Assert-Test (($cli -join "`n") -ceq $text) 'Public general help must render the shared general page.'
            Assert-CommandReference $text
            Assert-Test ($general.Count -le 26 -and $text -notmatch '\x60|\[section\|control\]') 'General help must fit on the default screen and omit Markdown and pseudo-syntax.'
            foreach ($section in $sections) {
                Assert-Test ($text -match ([regex]::Escape($section.Command)+'\s{2,}'+[regex]::Escape($section.Name))) 'General help must list every section and its command name.'
            }
        }

        $inventory=(Get-WinSecHelpLines -View devices) -join "`n"
        Assert-Test ($inventory -match 'F2' -and $inventory -match 'Supr.*capturas' -and $inventory -notmatch 'winsec -s') 'Inventory help must explain its shortcuts and what deletion removes.'
        $plus=(Get-WinSecHelpLines -View correlations) -join "`n"
        Assert-CommandReference $plus
        Assert-CommandReference ((Get-WinSecHelpLines -View result) -join "`n")
        foreach ($rule in @(Get-WinSecHelpCorrelationRules)) {
            Assert-Test ($plus -match ('(?m)^\s+'+$rule.id+'\s+'+[regex]::Escape($rule.title)+'$')) 'PLUS help must match the configured correlations.'
        }
        Assert-Test ($plus -match '(?m)^\s+5\s+Ejecutar las cuatro correlaciones$' -and $plus -notmatch 'winsec -r') 'PLUS help must distinguish the action that runs all four correlations without repeating command examples.'
        $framework=(Get-WinSecHelpLines -View framework -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        Assert-Test ($framework -match '(?m)^\s+N\s+NIST' -and $framework -match '(?m)^\s+W\s+WinSec Baseline' -and
            $framework.Contains('passwordPolicy') -and $framework -notmatch 'winsec -s') 'Framework help must explain the choices for the selected control.'
        $mainMenu=(Get-WinSecHelpLines -View main) -join "`n"
        $controlMenu=(Get-WinSecHelpLines -View control -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        $controlCli=(Get-WinSecHelpLines -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        Assert-Test ($mainMenu.Contains('pulsa 1 a 6') -and $controlMenu.Contains('pulsa A') -and $controlCli -notmatch 'pulsa A') 'Menu shortcuts must appear only in menu help.'
        $manual=@(winsec man -NonInteractive 6>&1) -join "`n"
        Assert-Test ($manual.Contains('Manual de WinSec Analyzer') -and -not $manual.Contains('Ayuda / Primeros pasos')) 'The manual must be separate from the quick help.'
        $englishManual=@(winsec man -Language en -NonInteractive 6>&1) -join "`n"
        Assert-Test ($englishManual.Contains('WinSec Analyzer Manual') -and $englishManual.Contains('Getting started')) 'The language option must show the English manual.'
        $entryPoint=Get-Command (Join-Path $script:WinSecRoot 'run.ps1')
        Assert-Test ($entryPoint.Parameters.ContainsKey('Language')) 'The startup script must accept the manual language.'
        foreach ($manualText in @($manual,$englishManual)) {
            $definitions=@($manualText -split "\r?\n" | Where-Object { $_ -match ' \u2192 ' })
            Assert-Test ($definitions.Count -gt 0 -and @($definitions | Where-Object {
                $_ -notmatch '^.{32}\u2192 .+'
            }).Count -eq 0) 'Both manuals must align option arrows in the same column.'
            foreach ($entry in @('-s','-ReportFormat Html','-ReportFormat Csv','-Scan \(-s\)','-Analyze \(-a\)')) {
                Assert-Test ($manualText -match ('(?m)^\s+'+$entry+' +\u2192 ')) 'Grouped options must have their own separate definition rows.'
            }
            $examples=@(foreach ($line in $manualText -split "\r?\n") {
                if ($line -match '^ {6,}(winsec(?:\s.*)?$)' -and $line -notmatch '\s-Help(?:\s|$)') {
                    $Matches[1]
                }
            })
            Assert-Test ($examples -contains 'winsec -s system' -and $examples.Count -gt 1) 'Both manuals must include the System Security scan example.'
            foreach ($example in $examples) {
                $parsed=ConvertFrom-WinSecInputCommand $example
                if ($parsed['Scan'] -and $parsed['Domain']) { $null=Resolve-WinSecTarget $parsed['Domain'] }
                if ($parsed['Analyze']) { $null=Resolve-WinSecTarget $parsed['Analyze'] }
            }
        }
        foreach ($name in @((Get-WinSecInputParameters).Names.Keys)+@('NonInteractive','Help')) {
            $pattern='(?i)-'+[regex]::Escape($name)+'\b'
            Assert-Test ($manual -match $pattern -and $englishManual -match $pattern) ('Both manuals must describe -'+$name)
        }
        foreach ($alias in @('win-defender','win-firewall','win-bitlocker','win-update','win-network','win-identity','win-logging','win-services')) {
            Assert-Test ($manual.Contains($alias) -and $englishManual.Contains($alias)) ('Both manuals must include '+$alias)
        }
        $invalidManual=$false
        try { winsec man -Scan -NonInteractive 6>$null } catch { $invalidManual=$_.Exception.Message -like '*winsec man por separado*' }
        Assert-Test $invalidManual 'The manual must reject a mixed scan or other operation.'
        Write-Output ('PASS: '+$script:assertions+' help assertions')
    }
} finally {Remove-Module WinSecAnalyzer -ErrorAction SilentlyContinue}
