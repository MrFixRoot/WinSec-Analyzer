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
                foreach ($command in @("winsec -s $($section.Command)","winsec -a $($section.Command) -n","winsec -a $($section.Command) -w")) {
                    Assert-Test ($text -match ([regex]::Escape($command)+'\s{2,}')) ('Missing valid section example: '+$command)
                }
                $entries=@($catalog | Where-Object domain -eq $section.Domain)
                foreach ($control in $entries) {
                    $name=ConvertTo-WinSecControlName $control.id
                    Assert-Test ($text -match ('(?m)^\s+'+[regex]::Escape($name)+'\s{2,}'+[regex]::Escape($control.description)+'$')) 'Section help must list each control with its catalog description.'
                    $page=@(Show-WinSecHelp -Domain $section.Domain -Collector $control.id 6>&1)
                    $controlText=$page -join "`n"
                    $cli=@(winsec -Help -Collector $name -NonInteractive 6>&1)
                    Assert-Test (($cli -join "`n") -ceq $controlText) 'Public control help must render the shared control page.'
                    Assert-Test ($controlText.Contains('Ayuda / '+$name) -and $controlText.Contains($control.description) -and
                        $controlText -notmatch '(?m)^\s*Controles$' -and $page.Count -le 10) 'Control help must identify the selected control without copying its section.'
                    $scan="winsec -s $name"
                    $parsed=ConvertFrom-WinSecInputCommand $scan
                    $resolved=Resolve-WinSecTarget $parsed.Domain
                    Assert-Test ($controlText -match ([regex]::Escape($scan)+'\s{2,}') -and $resolved.Collector -ceq $control.id -and
                        (Get-WinSecCommandCompletion -Text $scan -Domain $section.Domain).Matches -ccontains $name) 'The control scan example must match the parser and completion.'
                    foreach ($flag in @('n','w')) {
                        $example="winsec -a $name -$flag"
                        $analysis=ConvertFrom-WinSecInputCommand $example
                        Assert-Test ($controlText -match ([regex]::Escape($example)+'\s{2,}') -and
                            (Resolve-WinSecTarget $analysis.Analyze).Collector -ceq $control.id) 'Control analysis examples must target the selected control.'
                    }
                }
            }
            $general=@(Show-WinSecHelp 6>&1)
            $text=$general -join "`n"
            Assert-HelpIntroduction 'README.md' $text
            $cli=@(winsec -Help -NonInteractive 6>&1)
            Assert-Test (($cli -join "`n") -ceq $text) 'Public general help must render the shared general page.'
            Assert-Test ($general.Count -le 26 -and $text -notmatch '\x60|\[section\|control\]') 'General help must fit on the default screen and omit Markdown and pseudo-syntax.'
            foreach ($section in $sections) {
                Assert-Test ($text -match ([regex]::Escape($section.Command)+'\s{2,}'+[regex]::Escape($section.Name))) 'General help must list every section and its command name.'
            }
        }

        $inventory=(Get-WinSecHelpLines -View devices) -join "`n"
        Assert-Test ($inventory -match 'F2' -and $inventory -match 'Supr.*capturas' -and $inventory -notmatch 'winsec -s') 'Inventory help must explain its shortcuts and what deletion removes.'
        $plus=(Get-WinSecHelpLines -View correlations) -join "`n"
        foreach ($rule in @(Get-WinSecHelpCorrelationRules)) {
            Assert-Test ($plus.Contains($rule.title) -and $plus.Contains('winsec -r '+$rule.id)) 'PLUS help must match the configured correlations.'
        }
        Assert-Test ($plus -match '(?m)^\s+5\s+.*\(winsec -r\)$') 'PLUS help must distinguish the action that runs all four correlations.'
        $framework=(Get-WinSecHelpLines -View framework -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        Assert-Test ($framework -match '(?m)^\s+N\s+NIST' -and $framework -match '(?m)^\s+W\s+WinSec Baseline' -and
            $framework.Contains('passwordPolicy') -and $framework -notmatch 'winsec -s') 'Framework help must explain the choices for the selected control.'
        $mainMenu=(Get-WinSecHelpLines -View main) -join "`n"
        $controlMenu=(Get-WinSecHelpLines -View control -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        $controlCli=(Get-WinSecHelpLines -Domain IdentityAccess -Collector PasswordPolicy) -join "`n"
        Assert-Test ($mainMenu.Contains('pulsa 1 a 6') -and $controlMenu.Contains('pulsa A') -and $controlCli -notmatch 'pulsa A') 'Menu shortcuts must appear only in menu help.'
        Write-Output ('PASS: '+$script:assertions+' help assertions')
    }
} finally {Remove-Module WinSecAnalyzer -ErrorAction SilentlyContinue}
