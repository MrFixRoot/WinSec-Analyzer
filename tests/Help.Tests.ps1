# Validate the published maps and their catalog fallback without Windows queries.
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
        function Assert-PublishedMap {
            param([string]$File,[string[]]$Lines)
            if ($script:missingMaps) { return }
            $path=Join-Path (Join-Path $script:WinSecRoot 'help') $File
            $markdown=@(Get-Content -LiteralPath $path -Encoding UTF8 | ForEach-Object {($_ -replace '^#{1,6}\s+','').Trim()})
            Assert-Test (($Lines -join "`n") -ceq ($markdown -join "`n")) ('The published help must render '+$File+'.')
        }
        $sections=@(Get-WinSecSections)
        $catalog=@(Get-WinSecCatalog)
        Assert-Test ($sections.Count -eq 6) 'Help must cover all six audit domains.'
        foreach ($script:missingMaps in @($false,$true)) {
            foreach ($section in $sections) {
                $rendered=@(Show-WinSecHelp -Domain $section.Domain 6>&1)
                $text=($rendered | ForEach-Object {$_.ToString()}) -join [Environment]::NewLine
                $names=@($rendered | Select-Object -Skip 1 | ForEach-Object {$_.ToString().Trim()})
                Assert-PublishedMap ($section.Domain+'.md') $names
                $cli=@(winsec $section.Command -Help -NonInteractive 6>&1)
                Assert-Test (($cli -join "`n") -ceq ($rendered -join "`n")) 'Public section help and menu context must render the same page.'
                Assert-Test ($text.Contains('winsec -s '+$section.Command)) 'Section help must show the canonical section scan.'
                Assert-Test ($text.Contains('winsec -a [section|control] -n|w') -and $text.Contains($section.Command+' ('+$section.Name+')')) 'Help must show compact analysis syntax and the section name.'
                Assert-Test ($text -notmatch 'winsec -a [a-zA-Z]') 'Section help must omit concrete analysis examples.'
                foreach ($control in @($catalog | Where-Object {$_.domain -eq $section.Domain})) {
                    $name=ConvertTo-WinSecControlName $control.id
                    Assert-Test (@($names | Where-Object {$_ -ceq $name}).Count -eq 1) 'Every control must be listed once by its canonical name.'
                    $renderedControl=@(Show-WinSecHelp -Domain $section.Domain -Collector $control.id 6>&1)
                    $controlText=($renderedControl | ForEach-Object {$_.ToString()}) -join [Environment]::NewLine
                    $command='winsec -s '+$name
                    $parsed=ConvertFrom-WinSecInputCommand $command
                    $resolved=Resolve-WinSecTarget $parsed.Domain
                    Assert-Test ($controlText.Contains($command) -and $resolved.Collector -ceq $control.id -and
                        (Get-WinSecCommandCompletion -Text $command -Domain $section.Domain).Matches -ccontains $name) 'Control help, literal parser and completion must agree on the canonical scan command.'
                    Assert-Test ($controlText.Contains('winsec -a [section|control] -n|w') -and $controlText -notmatch 'winsec -a [a-zA-Z]') 'Every selected control must keep compact help without analysis examples.'
                }
                $cli=@(winsec -Help -Collector $name -NonInteractive 6>&1)
                Assert-Test (($cli -join "`n") -ceq ($renderedControl -join "`n")) 'Public control help and menu context must render the same selected control.'
                Assert-Test ($text -notmatch 'Esc:|Q / q|-a \[A\]nalizar|winsec -a all') 'Help must retain compact contextual examples.'
                Assert-Test ($text.Contains('-w [w]insec baseline') -and $text.Contains('-n [n]ist csf 2.0')) 'Framework descriptions must remain available.'
                Assert-Test ($text.IndexOf('-n [n]ist csf 2.0') -lt $text.IndexOf('-w [w]insec baseline')) 'NIST must precede WinSec Baseline in every section help page.'
            }
            $rendered=@(Show-WinSecHelp 6>&1)
            $lines=@($rendered | Select-Object -Skip 1 | ForEach-Object {$_.ToString().Trim()})
            Assert-PublishedMap 'README.md' $lines
            $cli=@(winsec -Help -NonInteractive 6>&1)
            Assert-Test (($cli -join "`n") -ceq ($rendered -join "`n")) 'Public general help and menu context must render the same page.'
            $text=$lines -join [Environment]::NewLine
            Assert-Test ($text.Contains('winsec -a [section|control] -n|w') -and $text -notmatch 'winsec -a [a-zA-Z]') 'General help must also show syntax instead of concrete analysis examples.'
            foreach ($section in $sections) {Assert-Test ($text.Contains($section.Command+' ('+$section.Name+')')) 'General help must list every section name.'}
            foreach ($id in 1..4) {Assert-Test ($text.Contains('winsec -r '+$id)) 'General help must describe each correlation.'}
            Assert-Test ($text.Contains('Ejecuta las correlaciones 1, 2, 3 y 4')) 'Option 5 must explain its four correlations.'
        }
        Write-Output ('PASS: '+$script:assertions+' help assertions')
    }
} finally {Remove-Module WinSecAnalyzer -ErrorAction SilentlyContinue}
