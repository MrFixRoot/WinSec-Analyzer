# Synthetic regression tests. No Windows queries and no repository snapshots.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='Continue'
$root=Split-Path -Parent $PSScriptRoot
$tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
$testRoot=[IO.Path]::GetFullPath((Join-Path $tempRoot ('winsec-ui-test-'+[guid]::NewGuid().ToString('N'))))
if (-not $testRoot.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test directory.' }
$previousComputerName=$env:COMPUTERNAME
try {
    $env:COMPUTERNAME='SYNTHETIC_TEST_HOST'
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force
    $module=Get-Module WinSecAnalyzer
    & $module {
        param($testRoot)
        $script:assertions=0
        function Assert-Test {
            param([bool]$Condition,[string]$Message)
            if (-not $Condition) { throw ('FAIL: '+$Message) }
            $script:assertions++
        }
        function Assert-Throws {
            param([scriptblock]$Action,[string]$Message)
            $threw=$false
            try { & $Action } catch { $threw=$true }
            Assert-Test $threw $Message
        }
        function New-TestRawUI {
            param([int]$MaxWidth,[int]$MaxHeight,[int]$BufferHeight)
            $ui=[pscustomobject]@{
                MaxPhysicalWindowSize=[System.Management.Automation.Host.Size]::new($MaxWidth,$MaxHeight)
                CurrentWindow=[System.Management.Automation.Host.Size]::new(80,25)
                CurrentBuffer=[System.Management.Automation.Host.Size]::new(80,$BufferHeight)
                ResizeAttempts=0
                RejectResize=$false
            }
            $ui | Add-Member -MemberType ScriptProperty -Name BufferSize -Value { $this.CurrentBuffer } -SecondValue { $this.CurrentBuffer=$args[0] }
            $ui | Add-Member -MemberType ScriptProperty -Name WindowSize -Value { $this.CurrentWindow } -SecondValue {
                $this.ResizeAttempts++
                $size=$args[0]
                if ($this.RejectResize -or $size.Width -gt $this.BufferSize.Width -or $size.Height -gt $this.BufferSize.Height) {
                    throw 'Synthetic window resize rejected.'
                }
                $this.CurrentWindow=$size
            }
            return $ui
        }

        $ui=New-TestRawUI -MaxWidth 150 -MaxHeight 50 -BufferHeight 25
        Set-WinSecDefaultWindowSize -RawUI $ui
        Assert-Test ($ui.WindowSize.Width -eq 120 -and $ui.WindowSize.Height -eq 35) 'Opening the interactive menu must target 120 columns by 35 rows.'
        Assert-Test ($ui.BufferSize.Width -eq 120 -and $ui.BufferSize.Height -eq 35) 'The buffer must grow before the window when both dimensions are too small.'
        Set-WinSecDefaultWindowSize -RawUI $ui
        Assert-Test ($ui.ResizeAttempts -eq 1) 'A window already at the target size must skip the resize.'

        $ui=New-TestRawUI -MaxWidth 104 -MaxHeight 30 -BufferHeight 3000
        Set-WinSecDefaultWindowSize -RawUI $ui
        Assert-Test ($ui.WindowSize.Width -eq 104 -and $ui.WindowSize.Height -eq 30) 'The resize must respect the physical maximum on both axes.'
        Assert-Test ($ui.BufferSize.Height -eq 3000) 'Resizing must preserve existing scrollback capacity.'

        $ui=New-TestRawUI -MaxWidth 150 -MaxHeight 50 -BufferHeight 3000
        $ui.RejectResize=$true
        Set-WinSecDefaultWindowSize -RawUI $ui
        Assert-Test ($ui.ResizeAttempts -eq 1 -and $ui.WindowSize.Width -eq 80) 'A host that rejects resizing must let the menu open with its current dimensions.'

        $script:osQueries=0; $script:collectorCalls=@{WindowsDefender=0;SMB=0}
        $script:nativeProgressCalls=0
        function Write-Progress {param($Activity,$Status,$PercentComplete,[switch]$Completed) $script:nativeProgressCalls++}
        function Assert-WinSecWindows11 {
            $script:osQueries++
            [pscustomobject]@{Edition='SYNTHETIC';Build=22000;Caption='SYNTHETIC';Arch='SYNTHETIC'}
        }
        function Test-WinSecElevated { return $true }
        function Get-WinSecLocalDevice {
            [pscustomobject]@{
                id=(Get-WinSecDeviceId $env:COMPUTERNAME);host=$env:COMPUTERNAME
                hardware=[pscustomobject]@{manufacturer='SYNTHETIC';model='SYNTHETIC';memoryBytes=8GB;processors=@('SYNTHETIC')}
                os=[pscustomobject]@{family='Windows11';edition='SYNTHETIC';build=22000;arch='SYNTHETIC';productType=1}
                warnings=@()
            }
        }
        function Get-WinSecWindowsDefenderEvidence {
            [CmdletBinding()]param([switch]$Deep)
            $script:collectorCalls.WindowsDefender++
            New-WinSecPayload -Data ([ordered]@{computerStatus=[ordered]@{RealTimeProtectionEnabled=$true}}) -Sources @('SYNTHETIC')
        }
        function Get-WinSecSMBEvidence {
            [CmdletBinding()]param([switch]$Deep)
            $script:collectorCalls.SMB++
            New-WinSecPayload -Data ([ordered]@{server=[ordered]@{EnableSMB1Protocol=$false}}) -Sources @('SYNTHETIC')
        }
        $session=New-WinSecSession -OutputRoot $testRoot
        Assert-Test (-not (Test-Path -LiteralPath $testRoot)) 'Opening a session must not create an empty snapshot.'
        winsec -s windowsDefender -Session $session -NoBanner 6>$null
        $first=$session.Snapshot
        $context=Get-WinSecSnapshotManifest -Snapshot $first
        $firstHash=$context.Manifest.collectors[0].sha256
        winsec -s smb -Session $session -NoBanner 6>$null
        winsec -s windowsDefender -Session $session -NoBanner 6>$null
        $context=Get-WinSecSnapshotManifest -Snapshot $session.Snapshot
        Assert-Test ($session.Snapshot -eq $first) 'Sections must share one snapshot.'
        Assert-Test (@($context.Manifest.collectors).Count -eq 2) 'Collectors must not have duplicate manifest entries.'
        Assert-Test (@($session.Notifications).Count -eq 2) 'Only the new snapshot and newly added evidence may enqueue scan notifications; cached scans must not.'
        Assert-Test ($script:collectorCalls.WindowsDefender -eq 1 -and $script:collectorCalls.SMB -eq 1) 'Repeated scans must reuse evidence.'
        Assert-Test (@(Get-ChildItem -LiteralPath $testRoot -Filter manifest.json -File -Recurse).Count -eq 1) 'Only one UTC run is created per interactive session.'
        $entry=@($context.Manifest.collectors | Where-Object {$_.id -eq 'WindowsDefender'})[0]
        Assert-Test ($entry.sha256 -eq $firstHash) 'Adding a section must preserve earlier evidence hashes.'
        $file=Get-WinSecEvidenceFile -Context $context -CollectorId WindowsDefender
        Assert-Test ($file.runId -eq $context.Manifest.runId) 'Evidence must carry the shared run identifier.'
        $queriesBefore=$script:osQueries
        $manifestHash=Get-WinSecHash $first
        $notificationsBefore=@($session.Notifications).Count
        winsec -a windowsDefender -n -Session $session -NoBanner 6>$null
        winsec -a windowsDefender -w -Session $session -NoBanner 6>$null
        Assert-Test (@($session.Notifications).Count -eq $notificationsBefore+2) 'New framework files must enqueue creation notifications.'
        $baseline=Join-Path $context.Base 'export/winsecbaseline/windowsDefender.json'
        $nist=Join-Path $context.Base 'export/nistcsf/windowsDefender.json'
        Assert-Test ((Get-Content $baseline -Raw | ConvertFrom-Json).status -eq 'NOT_CONFIGURED') 'WinSec Baseline without a pack must stay NOT_CONFIGURED.'
        Assert-Test ((Get-Content $nist -Raw | ConvertFrom-Json).status -eq 'EVIDENCE_MAPPING_ONLY') 'NIST must remain evidence mapping.'
        $baselineHash=Get-WinSecHash $baseline
        winsec -a windowsDefender -n -Session $session -NoBanner 6>$null
        Assert-Test (@($session.Notifications).Count -eq $notificationsBefore+2) 'Updating an existing framework export must not repeat its creation notification.'
        Assert-Test ((Get-WinSecHash $baseline) -eq $baselineHash) 'Updating a NIST export must preserve the WinSec Baseline result.'
        foreach ($framework in @('n','w')) {
            $flags=@{$framework=$true}
            winsec -a network @flags -Session $session -NoBanner 6>$null
            winsec -a networkSecurity @flags -Session $session -NoBanner 6>$null
        }
        foreach ($folder in @('nistcsf','winsecbaseline')) {
            $exportRoot=Join-Path $context.Base ('export/'+$folder)
            Assert-Test (@(Get-ChildItem $exportRoot -Filter '*.json').Count -eq 2) 'Repeated analysis and section aliases must reuse the same export names.'
            Assert-Test (@(Get-ChildItem $exportRoot -Filter '*.md').Count -eq 2) 'Markdown must reuse the same control and section names.'
            $controlExport=Get-Content (Join-Path $exportRoot 'windowsDefender.json') -Raw | ConvertFrom-Json
            $sectionExport=Read-WinSecContractJson (Join-Path $exportRoot 'networkSecurity.json')
            Assert-Test ($controlExport.scope.type -eq 'control' -and $controlExport.scope.id -eq 'WindowsDefender') 'Control exports must identify the selected collector.'
            Assert-Test ($sectionExport.scope.type -eq 'section' -and $sectionExport.scope.id -eq 'NetworkSecurity') 'Section exports must use the canonical section name.'
            Assert-Test ($sectionExport.schemaVersion -eq '1' -and $sectionExport.sourceRunId -eq $context.Manifest.runId -and $sectionExport.generatedAtUtc -match 'Z$') 'Exports must identify their schema, source snapshot and generation time in UTC.'
        }
        Assert-Test (-not (Test-Path (Join-Path $context.Base 'analysis'))) 'Framework analysis must not create the old analysis directory.'
        Assert-Test ((Get-WinSecHash $first) -eq $manifestHash -and (Get-WinSecHash (Join-Path $context.Base $entry.path)) -eq $firstHash) 'Exports must preserve the source manifest and evidence.'
        Assert-Test ($script:osQueries -eq $queriesBefore) 'Analysis must never call the live OS guard.'
        Assert-Throws {winsec -a WindowsDefender -n -w -Session $session} 'Combined framework switches must be rejected.'
        Assert-Throws {winsec -a 'winsec,nist' -n -Session $session} 'Combined framework values must be rejected.'
        Assert-Throws {winsec -a 'nistwinsec' -w -Session $session} 'Combined framework names must be rejected.'
        Assert-Throws {winsec -a WindowsDefender -Session $session} 'Analysis requires one explicit framework.'
        Assert-Test ($script:osQueries -eq $queriesBefore) 'Invalid analysis commands must not query Windows.'
        Assert-Throws {ConvertFrom-WinSecInputCommand 'winsec -a windowsDefender -c'} 'The retired analysis shortcut must not be parsed as an active framework.'
        Assert-Throws {winsec -a WindowsDefender -c -Session $session} 'The retired analysis shortcut must not resolve to a supported framework.'
        $entrypoint=Get-Command (Join-Path $script:WinSecRoot 'run.ps1')
        Assert-Test ($entrypoint.Parameters['WinSecBaseline'].Aliases -contains 'w') 'The script entrypoint must expose the same WinSec Baseline shortcut as the module.'

        # An original synthetic rule validates the new pack schema without real evidence.
        $originalRoot=$script:WinSecRoot
        $baselineRoot=Join-Path $testRoot 'SYNTHETIC_BASELINE_ROOT'
        $originalCatalog=Get-Content (Join-Path $originalRoot 'catalog/collectors.json') -Raw | ConvertFrom-Json
        [void](Save-WinSecJson (Join-Path $baselineRoot 'catalog/collectors.json') $originalCatalog)
        $baselinePackPath=Join-Path $baselineRoot 'config/baselines/local/SYNTHETIC.json'
        $baselinePack=@{
            schemaVersion='1';framework='WinSec Baseline';verified=$true
            baseline=@{name='SYNTHETIC';version='TEST';targetOS='Windows11';edition='SYNTHETIC';profile='SYNTHETIC';source='SYNTHETIC_PROJECT_AUTHORED'}
            rules=@(@{id='SYNTHETIC-WSB-001';title='SYNTHETIC';verified=$true;collector='WindowsDefender';path='data.computerStatus.RealTimeProtectionEnabled';operator='istrue';expected=$true})
        }
        try {
            $script:WinSecRoot=$baselineRoot
            [void](Save-WinSecJson $baselinePackPath $baselinePack)
            $baselineResult=Invoke-WinSecBaselineAnalysis -Context $context -CollectorFilter WindowsDefender
            Assert-Test ($baselineResult.framework -eq 'WinSec Baseline' -and $baselineResult.status -eq 'EVALUATED' -and $baselineResult.summary.passed -eq 1 -and $null -eq $baselineResult.score) 'An original verified baseline rule must evaluate existing JSON without a compliance score.'
            $baselinePack.rules[0].path='data.SYNTHETIC_MISSING_PROPERTY'
            [void](Save-WinSecJson $baselinePackPath $baselinePack)
            $baselineResult=Invoke-WinSecBaselineAnalysis -Context $context -CollectorFilter WindowsDefender
            Assert-Test ($baselineResult.findings[0].status -eq 'NOT_ASSESSED' -and $baselineResult.summary.notAssessed -eq 1) 'Missing baseline properties must remain unassessed instead of passing or failing.'
            $baselinePack.framework='SYNTHETIC_OTHER_FAMILY'
            [void](Save-WinSecJson $baselinePackPath $baselinePack)
            Assert-Test ((Invoke-WinSecBaselineAnalysis -Context $context).status -eq 'NOT_CONFIGURED') 'Baseline evaluation must reject packs from other families.'
        } finally { $script:WinSecRoot=$originalRoot }
        Assert-Test ($script:osQueries -eq $queriesBefore) 'Verified baseline rules must not query Windows.'
        $savedPath=Join-Path $context.Base ($entry.path -replace '/', [IO.Path]::DirectorySeparatorChar)
        [IO.File]::AppendAllText($savedPath,' ')
        $tamperedHash=Get-WinSecHash $savedPath
        Assert-Throws {winsec -s system -Collector WindowsDefender -Session $session -NoBanner 6>$null} 'Corrupt cached evidence must be rejected.'
        Assert-Test ((Get-WinSecHash $savedPath) -eq $tamperedHash) 'Corrupt evidence must never be overwritten.'
        Assert-Test ($script:collectorCalls.WindowsDefender -eq 1) 'Corrupt evidence must not silently trigger recollection.'
        Close-WinSecSession $session
        $closed=Get-WinSecSnapshotManifest -Snapshot $first
        Assert-Test ($closed.Manifest.sessionState -eq 'CLOSED' -and $closed.Manifest.finishedAtUtc) 'Quit must close the session with a UTC timestamp.'
        Assert-Throws {winsec -s network -Collector SMB -Session $session -NoBanner 6>$null} 'A closed session cannot be resumed.'
        $historical=New-WinSecSession -OutputRoot $testRoot -Snapshot $first
        $historical.Context=Get-WinSecSnapshotManifest -Snapshot $first
        $closedHash=Get-WinSecHash $first
        Close-WinSecSession $historical
        Assert-Test ((Get-WinSecHash $first) -eq $closedHash) 'Viewing a historical snapshot must not modify it.'
        $fresh=New-WinSecSession -OutputRoot $testRoot -Snapshot $first
        $fresh.Context=Get-WinSecSnapshotManifest -Snapshot $first
        winsec -s network -Collector SMB -Session $fresh -NoBanner 6>$null
        Assert-Test ($fresh.Snapshot -ne $first -and $fresh.RunId -ne $session.RunId) 'A new session must create its own run, never append to history.'
        Close-WinSecSession $fresh

        $atomicPath=Join-Path $testRoot 'atomic.json'
        $null=Save-WinSecJson -Path $atomicPath -Value @{synthetic='original'}
        $atomicHash=Get-WinSecHash $atomicPath
        $lock=[IO.File]::Open($atomicPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
        try { Assert-Throws {Save-WinSecJson -Path $atomicPath -Value @{synthetic='replacement'}} 'A locked destination must reject replacement.' }
        finally { $lock.Dispose() }
        Assert-Test ((Get-WinSecHash $atomicPath) -eq $atomicHash) 'Failed replacement must preserve the previous JSON.'
        Assert-Test (@(Get-ChildItem -LiteralPath $testRoot -Filter '*.tmp' -File -Force).Count -eq 0) 'Failed replacement must clean up its temporary JSON.'

        $correlationData=[ordered]@{
            service=@{Status='SYNTHETIC'};server=@{EnableSMB1Protocol=$false};tcp=@();services=@()
            members=@();users=@();exitCode=0
            'HKLM:_ScriptBlockLogging'=@{values=@{EnableScriptBlockLogging=1}}
            terminal=@{values=@{fDenyTSConnections=1}};rdpTcp=@{values=@{UserAuthentication=1}}
            rules=@();computerStatus=@{RealTimeProtectionEnabled=$true};logs=@()
        }
        $correlationRoot=Join-Path $testRoot 'SYNTHETIC_CORRELATION'
        $correlationContext=[pscustomobject]@{
            Base=$correlationRoot
            Manifest=[pscustomobject]@{
                schemaVersion='1';runId='SYNTHETIC_CORRELATION';host='SYNTHETIC';status='COMPLETED'
                startedAtUtc='2026-01-01T00:00:00.0000000Z'
                os=[pscustomobject]@{family='Windows11';edition='SYNTHETIC';build=22000;productType=1}
                collectors=@()
            }
        }
        $rules=Get-Content (Join-Path $script:WinSecRoot 'config/correlation-rules/cross-domain.json') -Raw | ConvertFrom-Json
        $correlationIds=@($rules.correlations.required+$rules.correlations.facts.collector | Sort-Object -Unique)
        $correlationCatalog=@(Get-WinSecCatalog)
        $observedAt=[datetime]::Parse($correlationContext.Manifest.startedAtUtc).ToUniversalTime()
        foreach ($id in $correlationIds) {
            $path=Join-Path $correlationRoot ($id+'.json')
            $domain=($correlationCatalog | Where-Object {$_.id -ceq $id}).domain
            $observedAt=$observedAt.AddSeconds(1)
            $stamp=$observedAt.ToString('o')
            $document=@{schemaVersion='1';runId=$correlationContext.Manifest.runId;collector=$id;domain=$domain;
                collectedAtUtc=$stamp;status='COMPLETED';data=$correlationData}
            if ($id -ceq 'SystemHardening') {
                # A required legacy document can omit its run and collector identifiers.
                $document.Remove('runId')
                $document.Remove('collector')
            }
            $null=Save-WinSecJson -Path $path -Value $document
            $correlationContext.Manifest.collectors+= [pscustomobject]@{id=$id;domain=$domain;status='COMPLETED';path=($id+'.json');
                sha256=(Get-WinSecHash $path);collectedAtUtc=$stamp}
        }
        $queriesBefore=$script:osQueries
        $originalEvidenceRead=${function:Get-WinSecEvidenceFile}
        $script:correlationReads=New-Object 'System.Collections.Generic.List[object]'
        function Get-WinSecEvidenceFile {
            param($Context,[string]$CollectorId)
            $script:correlationReads.Add([pscustomobject]@{Id=$CollectorId;Run=$Context.Manifest.runId;Base=$Context.Base})
            & $originalEvidenceRead -Context $Context -CollectorId $CollectorId
        }
        try { $correlated=Invoke-WinSecCorrelation -Context $correlationContext -Id 5 }
        finally { ${function:Get-WinSecEvidenceFile}=$originalEvidenceRead }
        Assert-Test ($script:correlationReads.Count -eq $correlationIds.Count -and
            (($script:correlationReads.Id | Sort-Object -Unique) -join ',') -ceq ($correlationIds -join ',') -and
            @($script:correlationReads | Where-Object {$_.Run -cne $correlationContext.Manifest.runId -or $_.Base -cne $correlationRoot}).Count -eq 0) 'All four rules must share at most one evidence read per collector within the selected run.'
        Assert-Test (@($correlated.correlations).Count -eq 4) 'PLUS must execute all four correlations.'
        Assert-Test (@($correlated.correlations | Where-Object {$_.status -ne 'REVIEW_REQUIRED'}).Count -eq 0) 'Distinct timestamps within one run and legacy metadata must preserve complete correlations.'
        $counts=@($correlated.correlations[0].facts | Where-Object {$_.label -eq 'TCP listening endpoints'})
        Assert-Test ($counts[0].available -and $counts[0].value -eq 0) 'Successfully collected empty arrays must remain available with count zero.'
        $smbFact=($correlated.correlations[0].facts | Where-Object {$_.collector -ceq 'SMB'})
        $auditFact=($correlated.correlations[1].facts | Where-Object {$_.collector -ceq 'AuditPolicy'})
        Assert-Test ($smbFact.available -and $smbFact.value -is [bool] -and $smbFact.value -eq $false -and
            $auditFact.available -and $auditFact.value -eq 0) 'Boolean false and numeric zero must remain available observations.'
        $correlationManifest=Join-Path $correlationRoot 'manifest.json'
        $null=Save-WinSecJson -Path $correlationManifest -Value $correlationContext.Manifest
        $manifestHash=Get-WinSecHash $correlationManifest
        $correlationEvents=New-WinSecSession -OutputRoot $testRoot
        winsec -r -Snapshot $correlationManifest -Session $correlationEvents -NoBanner 6>$null
        Assert-Test (@($correlationEvents.Notifications).Count -eq 4) 'Creating four correlation files must enqueue four creation events.'
        $correlationDirectory=Join-Path $correlationRoot 'correlations'
        $correlationNames=@{
            1='networkSecurity+servicesHardening.json'
            2='identityAccess+loggingAuditing.json'
            3='networkSecurity+identityAccess.json'
            4='systemSecurity+loggingAuditing.json'
        }
        Assert-Test (@(Get-ChildItem $correlationDirectory -Filter '*.json').Count -eq 4) 'Bare -r must save four separate section-pair files, without an aggregate copy.'
        foreach ($id in 1..4) {
            $pair=Get-Content (Join-Path $correlationDirectory $correlationNames[$id]) -Raw | ConvertFrom-Json
            Assert-Test (@($pair.correlations).Count -eq 1 -and $pair.correlations[0].id -eq $id) 'Each correlation file must contain only its own section pair.'
            Assert-Test ($pair.scope.type -eq 'correlation' -and $pair.scope.id -eq $id -and @($pair.scope.domains).Count -eq 2 -and $pair.sourceRunId -eq $correlationContext.Manifest.runId) 'Correlation exports must identify the pair and source snapshot.'
        }
        foreach ($id in 1..4) { winsec -r $id -Snapshot $correlationManifest -Session $correlationEvents -NoBanner 6>$null }
        Assert-Test (@($correlationEvents.Notifications).Count -eq 4) 'Rewriting existing correlations must not create new notification events.'
        Assert-Test (@(Get-ChildItem $correlationDirectory -Filter '*.json').Count -eq 4) 'Repeating individual correlations must update the existing pair files.'
        Assert-Test (-not (Test-Path (Join-Path $correlationRoot 'analysis'))) 'Correlations must not create the old analysis directory.'
        Assert-Test ((Get-WinSecHash $correlationManifest) -eq $manifestHash) 'Correlation exports must preserve the source manifest.'
        $pairHashes=@{}
        foreach ($id in 2..4) { $pairHashes[$id]=Get-WinSecHash (Join-Path $correlationDirectory $correlationNames[$id]) }
        winsec -a network -n -Snapshot $correlationManifest -NoBanner 6>$null
        $reportPath=Invoke-WinSecReport -Context $correlationContext -Session $correlationEvents 6>$null
        Assert-Test (@($correlationEvents.Notifications).Count -eq 5) 'A newly created report must enqueue a creation event.'
        $report=Get-Content $reportPath -Raw | ConvertFrom-Json
        Assert-Test (@($report.analyses).Count -eq 6) 'The report must index both framework formats and all four correlation files.'
        Assert-Test (@($report.analyses | Where-Object {$_.path -eq 'export/nistcsf/networkSecurity.json'}).Count -eq 1) 'The report must retain an unambiguous relative export path.'
        Assert-Test (@($report.analyses | Where-Object {$_.path -eq 'export/nistcsf/networkSecurity.md'}).Count -eq 1) 'The report must also index the readable analysis.'
        foreach ($result in $report.analyses) {
            Assert-Test ($result.sha256 -eq (Get-WinSecHash (Join-Path $correlationRoot $result.path))) 'Report entries must include the current result hashes.'
        }
        foreach ($invalid in @('0','5','network')) {
            Assert-Throws {winsec -r $invalid -Snapshot $correlationManifest -NoBanner} '-r only accepts 1 through 4, or no number for all.'
        }
        Assert-Throws {winsec -r -s -Snapshot $correlationManifest -NoBanner} 'Correlation cannot trigger collection.'
        Assert-Test ($script:osQueries -eq $queriesBefore) 'Correlation shortcuts must use saved JSON without querying Windows.'
        $missingPath=Join-Path $correlationRoot 'WinRM.json'
        $winrmEntry=($correlationContext.Manifest.collectors | Where-Object {$_.id -ceq 'WinRM'})
        $winrmDocument=Get-Content -LiteralPath $missingPath -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($badHash in @($null,('a'*64))) {
            $winrmEntry.sha256=$badHash
            $bad=Invoke-WinSecCorrelation -Context $correlationContext -Id 1
            $fact=($bad.correlations[0].facts | Where-Object {$_.collector -ceq 'WinRM'})
            Assert-Test ($bad.correlations[0].status -ceq 'INSUFFICIENT_EVIDENCE' -and $bad.correlations[0].missing -ccontains 'WinRM' -and
                -not $fact.available -and $null -eq $fact.value -and $fact.reason) 'Evidence with a missing or incorrect hash must not contribute facts.'
        }
        foreach ($case in @(@('runId','SYNTHETIC_OTHER_RUN'),@('collector','TCPListeners'),@('status','PARTIAL'))) {
            $property=$winrmDocument.PSObject.Properties[$case[0]]
            $previous=$property.Value
            $property.Value=$case[1]
            $null=Save-WinSecJson -Path $missingPath -Value $winrmDocument
            $winrmEntry.sha256=Get-WinSecHash $missingPath
            $bad=Invoke-WinSecCorrelation -Context $correlationContext -Id 1
            $fact=($bad.correlations[0].facts | Where-Object {$_.collector -ceq 'WinRM'})
            Assert-Test ($bad.correlations[0].status -ceq 'INSUFFICIENT_EVIDENCE' -and $bad.correlations[0].missing -ccontains 'WinRM:data.service.Status' -and
                -not $fact.available -and $null -eq $fact.value -and $fact.reason) ('Matching bytes must not override mismatching '+$case[0]+' metadata.')
            $property.Value=$previous
        }
        $winrmDocument.status='PARTIAL'
        $winrmEntry.status='PARTIAL'
        $null=Save-WinSecJson -Path $missingPath -Value $winrmDocument
        $winrmEntry.sha256=Get-WinSecHash $missingPath
        $part=Invoke-WinSecCorrelation -Context $correlationContext -Id 1
        $fact=($part.correlations[0].facts | Where-Object {$_.collector -ceq 'WinRM'})
        Assert-Test ($part.correlations[0].status -ceq 'REVIEW_REQUIRED' -and $fact.available -and $fact.value -ceq 'SYNTHETIC') 'A verified PARTIAL document can still contribute an available fact.'
        $winrmDocument.data.service=$null
        $null=Save-WinSecJson -Path $missingPath -Value $winrmDocument
        $winrmEntry.sha256=Get-WinSecHash $missingPath
        $correlated=Invoke-WinSecCorrelation -Context $correlationContext -Id 1
        Assert-Test ($correlated.correlations[0].status -eq 'INSUFFICIENT_EVIDENCE') 'Missing required fact values must mean insufficient evidence.'
        Assert-Test (@($correlated.correlations[0].missing | Where-Object {$_ -eq 'WinRM:data.service.Status'}).Count -eq 1) 'Missing facts must identify the collector and property.'
        $null=Save-WinSecJson -Path $correlationManifest -Value $correlationContext.Manifest
        winsec -r 1 -Snapshot $correlationManifest -NoBanner 6>$null
        $updated=Get-Content (Join-Path $correlationDirectory $correlationNames[1]) -Raw | ConvertFrom-Json
        Assert-Test ($updated.correlations[0].status -eq 'INSUFFICIENT_EVIDENCE') 'A repeated correlation must replace its previous result at the same path.'
        foreach ($id in 2..4) {
            Assert-Test ((Get-WinSecHash (Join-Path $correlationDirectory $correlationNames[$id])) -eq $pairHashes[$id]) 'An individual correlation must preserve other pair files.'
        }
        Assert-Test ($script:osQueries -eq $queriesBefore) 'Correlating incomplete or invalid saved evidence must never query Windows.'

        $parsed=ConvertFrom-WinSecInputCommand "winsec -a WindowsDefender -n -Snapshot 'C:\Synthetic path\manifest.json'"
        Assert-Test ($parsed.Analyze -eq 'WindowsDefender' -and $parsed.Nist -and $parsed.Snapshot -eq 'C:\Synthetic path\manifest.json') 'Literal commands and quoted paths must parse.'
        Assert-Test ((ConvertFrom-WinSecInputCommand 'winsec -Correlation 2').Correlation -eq 2) 'The correlation command must parse numeric arguments.'
        $parsed=ConvertFrom-WinSecInputCommand 'winsec -r 2'
        Assert-Test ($parsed.Correlate -and $parsed.Domain -eq 2) 'The interactive parser must support the optional -r number.'
        Assert-Test ((ConvertFrom-WinSecInputCommand 'winsec -r').Correlate) 'The interactive parser must support bare -r.'
        Assert-Test ((Resolve-WinSecTarget 'login').Domain -eq 'LoggingAuditing') 'login must select Logging & Auditing.'
        $serviceControl=Resolve-WinSecTarget 'services'
        $serviceSection=Resolve-WinSecTarget 'servicesHardening'
        Assert-Test ($serviceControl.Collector -eq 'Services' -and -not $serviceSection.Collector -and $serviceSection.Domain -eq 'ServicesHardening') 'The services control and Services & Hardening section must have distinct example targets.'
        foreach ($pair in @(@('WindowsDefender','windowsDefender'),@('TPM','tpm'),@('UAC','uac'),@('TCPListeners','tcpListeners'),@('DNSAndProxy','dnsAndProxy'))) {
            Assert-Test ((ConvertTo-WinSecControlName $pair[0]) -ceq $pair[1]) 'User-facing control names must use camelCase and lowercase initialisms.'
        }
        $hintSession=New-WinSecSession -OutputRoot $testRoot
        foreach ($scope in @('section','control','correlations')) {
            $hintSession.HintIndex=0
            for ($i=0; $i -lt 3; $i++) {
                $control=if ($scope -eq 'control') {'WindowsFirewall'} else {''}
                $hint=@(Get-WinSecHint -Session $hintSession -Domain NetworkSecurity -Collector $control -View $scope)
                $command=$hint[-1]
                $pattern=switch ($scope) {
                    'control' {'^winsec -(s|a) windowsFirewall( -[nw])?$'}
                    'correlations' {'^winsec -r( [1-4])?$'}
                    default {''}
                }
                if ($scope -eq 'section') {
                    $parsedHint=ConvertFrom-WinSecInputCommand $command
                    $hintTarget=if ($parsedHint.ContainsKey('Analyze')) {$parsedHint.Analyze} else {$parsedHint.Domain}
                    $selection=Resolve-WinSecTarget $hintTarget
                    Assert-Test ($selection.Domain -eq 'NetworkSecurity' -and ($parsedHint.ContainsKey('Scan') -or $selection.Collector)) 'A control-list hint must scan its section or analyze one of its controls.'
                } else {
                    Assert-Test ($command -cmatch $pattern) 'Examples must be specific to the current control or correlation view.'
                }
            }
        }
        foreach ($section in @(Get-WinSecSections)) {
            $sectionTarget=Resolve-WinSecTarget $section.Command
            Assert-Test (-not $sectionTarget.Collector -and $sectionTarget.Domain -eq $section.Domain) 'Every section command must select the whole section rather than a same-named control.'
            $agents=@(Get-WinSecCatalog | Where-Object {$_.domain -eq $section.Domain})
            $hintSession.HintIndex=0
            $examples=@(for ($i=0; $i -lt (1+2*$agents.Count); $i++) {
                $lines=@(Get-WinSecHint -Session $hintSession -Domain $section.Domain -View section)
                $lines[-1]
            })
            foreach ($agent in $agents) {
                $name=ConvertTo-WinSecControlName $agent.id
                foreach ($flag in @('n','w')) {
                    $example='winsec -a '+$name+' -'+$flag
                    Assert-Test ($examples -ccontains $example) 'Control-list hints must cover every control in the section.'
                }
            }
        }
        foreach ($unsafe in @('winsec -s; Get-Service','winsec -s | Out-Host','winsec -s > output.txt','winsec -a $(Get-Service) -n','& winsec -s','winsec -a $env:USERNAME -w','winsec -s -s','help','?','winsec -Help','winsec -a passwordPolicy -n -Language en')) {
            Assert-Throws {ConvertFrom-WinSecInputCommand $unsafe} ('Reject unsafe or ambiguous input: '+$unsafe)
        }
        function Get-WinSecCursor { return $null }
        function Move-WinSecCursor { param($Position) }
        function Read-WinSecKey {
            if ($script:testKeys.Count -eq 0) { throw 'Unexpected extra key read.' }
            return $script:testKeys.Dequeue()
        }
        $script:testKeys=New-Object System.Collections.Queue
        foreach ($ch in 'winsec -s syX'.ToCharArray()) {$script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch})}
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=8;Character=[char]8})
        foreach ($ch in 'stem'.ToCharArray()) {$script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch})}
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]13})
        $answer=Read-WinSecInput 6>$null
        Assert-Test ($answer.Text -eq 'winsec -s system' -and -not $answer.Cancelled) 'Typed commands must support Backspace and Enter.'
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=[char]'w'})
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=27;Character=[char]27})
        $answer=Read-WinSecInput 6>$null
        Assert-Test ($answer.Cancelled -and $answer.Text -eq '') 'Esc must discard unfinished commands.'
        function Clear-Host {}
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]0})
        foreach ($ch in 'ma'.ToCharArray()) { $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch}) }
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=9;Character=[char]0})
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]0})
        $prefilled=@(Open-WinSecHelp -View main 6>&1)
        Assert-Test (($prefilled -join "`n").Contains('> winsec ') -and $prefilled[-1].Text -ceq 'winsec man') 'Help must prefill winsec and ignore Enter until it has a command.'
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=81;Character=[char]'Q'})
        $answer=Open-WinSecHelp -View main 6>$null
        Assert-Test ($answer.Text -eq 'q' -and $script:testKeys.Count -eq 0) 'Q must still exit directly when only the prefill is present.'
        foreach ($ch in 'winsec -s '.ToCharArray()) {$script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch})}
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=112;Character=[char]0})
        $answer=Read-WinSecInput 6>$null
        Assert-Test ($answer.HelpRequested -and -not $answer.Cancelled -and $answer.Text -eq '' -and $script:testKeys.Count -eq 0) 'F1 must request help immediately without submitting a partially typed command.'
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=112;Character=[char]0})
        $draft=Read-WinSecInput -InitialText 'winsec -a pass' -KeepDraft 6>$null
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=9;Character=[char]0})
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=27;Character=[char]0})
        $opened=@(Open-WinSecHelp -Domain IdentityAccess -Collector PasswordPolicy -Draft $draft.Text 6>&1)
        $answer=$opened[-1]
        $helpScreen=$opened -join "`n"
        Assert-Test ($draft.HelpRequested -and $answer.Cancelled -and $answer.Text -ceq 'winsec -a passwordPolicy ') 'Opening help and pressing Esc must preserve the draft and its completion.'
        Assert-Test ($helpScreen.Contains('[Esc] Back/Cancel') -and $helpScreen.Contains(' | [F1] Help | ') -and $helpScreen.Contains('[Tab] Complete') -and
            $helpScreen -notmatch 'Escanear esta seccion:') 'The help editor must show the standard footer and completion without rotating hints.'
        $escapeLabel=@($opened | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and $_.MessageData.Message.Contains('[Esc] Back/Cancel') })
        $rgbLabel=([char]27).ToString()+'[38;2;215;149;77m[Esc] Back/Cancel'+[char]27+'[39m'
        Assert-Test ($escapeLabel.Count -gt 0) 'The help footer must render the escape shortcut.'
        foreach ($record in $escapeLabel) {
            $message=$record.MessageData
            Assert-Test ($(if ($Host.UI.SupportsVirtualTerminal) {$message.Message -ceq $rgbLabel}
                else {$message.Message -ceq '[Esc] Back/Cancel' -and $message.ForegroundColor -eq 'DarkYellow'})) 'The escape shortcut must use RGB on a compatible host and a palette color otherwise.'
        }
        $exitLabel=@($opened | Where-Object { $_ -is [System.Management.Automation.InformationRecord] -and $_.MessageData.Message -ceq '[Q] Exit' })
        Assert-Test ($exitLabel.Count -gt 0 -and @($exitLabel | Where-Object {$_.MessageData.ForegroundColor -ne 'Red'}).Count -eq 0) 'The exit shortcut in the footer must stay red when the input redraws.'
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=9;Character=[char]0;ControlKeyState=16})
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=112;Character=[char]0})
        $reverseChoices=(Get-WinSecCommandCompletion -Text 'winsec -a windows' -Domain SystemSecurity).Matches
        $answer=Open-WinSecHelp -Domain SystemSecurity -Draft 'winsec -a windows' 6>$null
        Assert-Test ($reverseChoices.Count -gt 1 -and $answer.HelpRequested -and $answer.Text -ceq ('winsec -a '+$reverseChoices[-1]+' ')) 'Shift+Tab must complete in help and F1 must return with the draft.'
        foreach ($ch in 'winsec -a '.ToCharArray()) { $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch}) }
        foreach ($modifiers in @(0,0,16,0)) { $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=9;Character=[char]0;ControlKeyState=$modifiers}) }
        foreach ($ch in '-n'.ToCharArray()) { $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=$ch}) }
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]0})
        $nextCommand=Wait-WinSecResult -Domain IdentityAccess -Collector PasswordPolicy 6>$null
        Assert-Test ($nextCommand.Command -ceq 'winsec -a passwordPolicy -n' -and -not $nextCommand.FromHelp -and
            $script:testKeys.Count -eq 0) 'The result editor must prioritize its control, support both completion directions and submit without F1.'
        foreach ($ch in @('q','Q','w','N')) {
            $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=0;Character=[char]$ch})
            $answer=Read-WinSecInput -Shortcuts 'qnw' 6>$null
            Assert-Test ($answer.Text -eq $ch -and $script:testKeys.Count -eq 0) 'Keyboard shortcuts must work without Enter in either case.'
        }
        foreach ($key in @(@(113,'Rename'),@(46,'Delete'),@(38,'Up'),@(40,'Down'))) {
            $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=$key[0];Character=[char]0})
            $answer=Read-WinSecInput -Actions @('Rename','Delete','Up','Down') 6>$null
            Assert-Test ($answer.Action -eq $key[1] -and $answer.Text -eq '' -and $script:testKeys.Count -eq 0) 'Inventory keys must return explicit actions without Enter.'
        }
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=46;Character=[char]0})
        $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]13})
        $answer=Read-WinSecInput 6>$null
        Assert-Test ($answer.Action -eq '') 'Delete must have no inventory action outside the inventory view.'

        $empty=New-WinSecSession -OutputRoot $testRoot
        Assert-Test ((Get-WinSecCollectorState $empty WindowsDefender).Text -eq 'Not yet') 'Uncollected controls must show Not yet.'
        $empty.Context=[pscustomobject]@{Manifest=[pscustomobject]@{collectors=@([pscustomobject]@{id='WindowsDefender';status='COMPLETED'})}}
        Assert-Test ((Get-WinSecCollectorState $empty WindowsDefender).Color -eq 'Green') 'Completed collection must show green.'
        $empty.Context.Manifest.collectors[0].status='PARTIAL'
        Assert-Test ((Get-WinSecCollectorState $empty WindowsDefender).Color -eq 'Yellow') 'Partial collection must not show green.'
        function Show-WinSecBanner {}
        $catalog=@(Get-WinSecCatalog)
        $frameworkScreen=@(Show-WinSecMenuPage -View framework -Session $empty -Domain SystemSecurity -Agent $catalog[0] -Catalog $catalog 6>&1)
        $frameworkText=($frameworkScreen | ForEach-Object {$_.ToString()}) -join [Environment]::NewLine
        Assert-Test ($frameworkText.Contains('[N] NIST CSF 2.0') -and $frameworkText.Contains('[W] WinSec Baseline') -and $frameworkText.IndexOf('[N]') -lt $frameworkText.IndexOf('[W]')) 'The framework menu must show NIST then WinSec Baseline with their correct shortcuts.'
        $screen=@(Show-WinSecMenuPage -View main -Session (New-WinSecSession -OutputRoot $testRoot) -Domain all -Catalog $catalog 6>&1)
        $screenText=($screen | ForEach-Object {$_.ToString()}) -join [Environment]::NewLine
        foreach($number in 1..6) {Assert-Test ($screenText.Contains('['+$number+']')) 'Every domain must appear in the main menu.'}
        Assert-Test ($screenText -match 'PLUS' -and $screenText -match '\[\+\]' -and $screenText -notmatch '\[7\]|\[8\]|\[9\]|\[0\]|Select an option') 'Main menu must keep extras outside the six sections.'
        $displaySession=New-WinSecSession -OutputRoot $testRoot -Snapshot $first
        $displaySession.Context=$context
        $displaySession.RunId=$context.Manifest.runId
        $shortPath='../SYNTHETIC_TEST_HOST\'+(Split-Path -Leaf $context.Base)+'\manifest.json'
        $snapshotScreen=@(Show-WinSecMenuPage -View section -Session $displaySession -Domain SystemSecurity -Catalog $catalog 6>&1)
        $snapshotText=($snapshotScreen | ForEach-Object {$_.ToString()}) -join [Environment]::NewLine
        Assert-Test ($snapshotText -notmatch 'Snapshot:' -and $snapshotText -notmatch 'Snapshot saved:' -and -not $snapshotText.Contains($context.Base)) 'An existing snapshot must not leave a permanent status or path in the notification area.'
        Add-WinSecNotification -Session $displaySession -Message ('Snapshot created: '+$shortPath)
        $notificationScreen=@(Show-WinSecMenuPage -View main -Session $displaySession -Domain all -Catalog $catalog 6>&1)
        $noticeLines=@($notificationScreen | ForEach-Object {$_.ToString()})
        $noticeIndex=-1
        for ($i=0; $i -lt $noticeLines.Count; $i++) {if ($noticeLines[$i].StartsWith('  Snapshot created: ')) {$noticeIndex=$i;break}}
        $noticeText=($noticeLines | ForEach-Object {$_.TrimStart()}) -join ''
        Assert-Test ($noticeIndex -gt 0 -and $noticeLines[$noticeIndex-1] -eq '' -and $noticeLines[-1] -eq '' -and $noticeText.Contains('Snapshot created: '+$shortPath)) 'A creation notification must retain its complete path across wrapped lines with blank delimiters.'
        Assert-Test (@($displaySession.Notifications).Count -eq 0) 'Displaying a notification must consume it.'
        $nextScreen=@(Show-WinSecMenuPage -View section -Session $displaySession -Domain SystemSecurity -Catalog $catalog 6>&1)
        Assert-Test ((($nextScreen | ForEach-Object {$_.ToString()}) -join ' ') -notmatch 'Snapshot created:|Snapshot saved:|Snapshot:') 'Navigating after a creation must leave the notification area empty.'
        Assert-Test ((Format-WinSecSnapshotPath $context.Base) -eq $shortPath) 'Snapshot directory inputs must use the same compact manifest path.'

        $warning='Solo se admiten comandos winsec sin pipelines.'
        $displaySession.DeviceName='SYNTHETIC'
        Add-WinSecWarning -Session $displaySession -Message $warning
        Add-WinSecWarning -Session $displaySession -Message $warning
        $warningScreen=@(Show-WinSecMenuPage -View main -Session $displaySession -Domain all -Catalog $catalog 3>&1 6>&1)
        $warningLines=@($warningScreen | ForEach-Object {$_.ToString()})
        $warningIndex=[array]::IndexOf($warningLines,('  Warning: '+$warning))
        $plusIndex=[array]::IndexOf($warningLines,'  [+] Cross-Domain Correlation')
        Assert-Test ($warningIndex -gt $plusIndex -and $warningLines[$warningIndex-1] -eq '' -and $warningLines[$warningIndex+1] -eq '') 'A warning must appear below PLUS, separated by blank lines, instead of above the sections.'
        Assert-Test (@($warningLines | Where-Object {$_.Contains($warning)}).Count -eq 1 -and @($warningScreen | Where-Object {$_ -is [System.Management.Automation.WarningRecord]}).Count -eq 0) 'An interactive warning must render once without a second warning stream record.'
        Assert-Test (-not $displaySession.Warning -and $displaySession.MessageArea.Active) 'Rendering must consume pending warnings and retain their area for dismissal.'

        $layoutSession=New-WinSecSession -OutputRoot $testRoot
        foreach ($view in @('main','section','control')) {
            $emptyPage=@(Show-WinSecMenuPage -View $view -Session $layoutSession -Domain SystemSecurity -Agent $catalog[0] -Catalog $catalog 6>&1)
            Add-WinSecWarning -Session $layoutSession -Message 'SYNTHETIC'
            $alertPage=@(Show-WinSecMenuPage -View $view -Session $layoutSession -Domain SystemSecurity -Agent $catalog[0] -Catalog $catalog 6>&1)
            Clear-WinSecMessageArea -Area $layoutSession.MessageArea
            $clearedPage=@(Show-WinSecMenuPage -View $view -Session $layoutSession -Domain SystemSecurity -Agent $catalog[0] -Catalog $catalog 6>&1)
            Assert-Test ($emptyPage.Count -eq $alertPage.Count -and $alertPage.Count -eq $clearedPage.Count) 'Empty, visible and dismissed warnings must keep the same prompt position in sections and controls.'
            Assert-Test ($layoutSession.MessageArea.Rows -eq 3 -and -not $layoutSession.MessageArea.Active) 'Every view must reserve one message row with a blank line above and below.'
        }
        $longWarning='SYNTHETIC_LONG_WARNING_'*20
        Add-WinSecWarning -Session $layoutSession -Message $longWarning
        $longFrame=@(Show-WinSecNotifications -Session $layoutSession 6>&1)
        $reservedRows=$layoutSession.MessageArea.Rows
        $longText=($longFrame | ForEach-Object {$_.ToString().TrimStart()}) -join ''
        Clear-WinSecMessageArea -Area $layoutSession.MessageArea
        $emptyFrame=@(Show-WinSecNotifications -Session $layoutSession 6>&1)
        Assert-Test ($longText.Contains($longWarning) -and $reservedRows -gt 3) 'Long warnings must wrap inside the message region without truncation.'
        Assert-Test ($longFrame.Count -eq $emptyFrame.Count -and $layoutSession.MessageArea.Rows -eq $reservedRows) 'Dismissing a wrapped warning must keep its allocated space across redraws.'
        Add-WinSecNotification -Session $layoutSession -Message 'SYNTHETIC_FILE_CREATED'
        Add-WinSecWarning -Session $layoutSession -Message 'SYNTHETIC_WARNING'
        $combinedFrame=@(Show-WinSecNotifications -Session $layoutSession 6>&1)
        $combinedText=($combinedFrame | ForEach-Object {$_.ToString().TrimStart()}) -join ''
        Assert-Test ($combinedFrame.Count -eq $emptyFrame.Count -and $combinedText.Contains('SYNTHETIC_FILE_CREATED') -and $combinedText.Contains('SYNTHETIC_WARNING')) 'Mixed notifications and warnings must share the reserved region without changing its height.'

        $command=${function:winsec}
        function winsec {
            [CmdletBinding()]param([switch]$Fail,[switch]$Scan,[switch]$CompatNotice)
            Write-Warning 'SYNTHETIC subsource warning'
            Write-Warning 'SYNTHETIC subsource warning'
            if ($CompatNotice) { Write-Warning 'El modulo Dism usa WinPSCompatSession. Consulte Import-Module -SkipEditionCheck.' }
            if ($Fail) { throw 'SYNTHETIC command failure' }
        }
        $commandSession=New-WinSecSession -OutputRoot $testRoot
        $commandOutput=@(Invoke-WinSecMenuCommand -Session $commandSession -Parameters @{} 3>&1 6>&1)
        Assert-Test ($commandOutput.Count -eq 0 -and @($commandSession.Warning).Count -eq 1) 'Warnings from nested commands must be queued once without leaking to the live output.'
        Assert-Throws {Invoke-WinSecMenuCommand -Session $commandSession -Parameters @{Fail=$true}} 'A failing command must still propagate its error after queuing subsource warnings.'
        Assert-Test (@($commandSession.Warning).Count -eq 1) 'Subsource warnings must also be retained without duplicates when a command throws.'
        foreach ($scan in @($true,$false)) {
            $commandSession=New-WinSecSession -OutputRoot $testRoot
            Invoke-WinSecMenuCommand -Session $commandSession -Parameters @{Scan=$scan;CompatNotice=$true}
            $noticeExpected=-not $scan -or $PSVersionTable.PSEdition -ne 'Core'
            Assert-Test (([bool](@($commandSession.Warning) -match 'WinPSCompatSession')) -eq $noticeExpected -and
                @($commandSession.Warning) -contains 'SYNTHETIC subsource warning') 'Only a Core scan may omit the DISM compatibility notice while keeping provider warnings.'
        }
        ${function:winsec}=$command

        $readKey=${function:Read-WinSecKey}
        function Read-WinSecKey {
            if ($script:messageReads -gt 0) { Assert-Test (-not $script:messageProbe.Active) 'The first edit must clear the message before reading another key.' }
            $script:messageReads++
            return $script:testKeys.Dequeue()
        }
        foreach ($dismiss in @(0,8,9,13)) {
            $script:messageProbe=[pscustomobject]@{Origin=$null;Rows=3;Active=$true}
            $script:messageReads=0
            $character=if ($dismiss -eq 0) {[char]'w'} else {[char]0}
            $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=$dismiss;Character=$character})
            if ($dismiss -ne 13) { $script:testKeys.Enqueue([pscustomobject]@{VirtualKeyCode=13;Character=[char]13}) }
            $answer=Read-WinSecInput -MessageArea $script:messageProbe 6>$null
            Assert-Test (-not $script:messageProbe.Active -and $script:messageProbe.Rows -eq 3 -and $answer.Text -eq $(if ($dismiss -eq 0) {'w'} else {''}) -and $script:testKeys.Count -eq 0) 'Typing, Backspace, Tab or Enter must dismiss message text while preserving its space and the new command.'
        }
        ${function:Read-WinSecKey}=$readKey

        $script:views=New-Object 'System.Collections.Generic.List[string]'
        function Show-WinSecMenuPage {param($View,$Session,$Domain,$Agent,$Catalog) $script:views.Add($View)}
        $script:answers=New-Object System.Collections.Queue
        foreach ($text in @('','1','F1','ESC','1','F1','ESC','a','F1','ESC','ESC','ESC','ESC','+','F1','ESC','ESC','Q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=($text -eq 'ESC');HelpRequested=($text -eq 'F1');Text=if ($text -in @('ESC','F1')) {''} else {$text}})
        }
        function Read-WinSecInput {
            param($Hints,$Shortcuts)
            Assert-Test ($Hints -notcontains 'Press Enter to return.') 'No interactive prompt should display a return instruction.'
            if ($script:answers.Count -eq 0) {throw 'Unexpected extra menu read.'}
            return $script:answers.Dequeue()
        }
        $script:resultWaits=0
        $resultReader=${function:Wait-WinSecResult}
        function Wait-WinSecResult {
            param($Domain,$Collector)
            $script:resultWaits++
            $script:resultCompletionContext=@{Domain=$Domain;Collector=$Collector}
            & $resultReader @PSBoundParameters
        }
        $helpOutput=@(Invoke-WinSecMenu -OutputRoot $testRoot 6>&1) -join "`n"
        Assert-Test (($script:views -join ',') -eq 'main,section,section,control,control,framework,framework,control,section,main,correlations,correlations,main') 'Esc from help must return to the originating menu view.'
        foreach ($title in @('System Security','windowsDefender','Elegir','PLUS')) {
            Assert-Test ($helpOutput.Contains('Ayuda / '+$title)) 'F1 must open the help for the current selection.'
        }
        Assert-Test ($script:answers.Count -eq 0) 'F1 and Esc must leave menu navigation and Q working.'
        $missingOperation="winsec -Snapshot '"+$fresh.Snapshot.Replace("'","''")+"'"
        foreach ($text in @('','F1','winsec -s | Out-Host','',$missingOperation,'F1','winsec -s windowsDefender','q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=($text -eq 'F1');Text=if ($text -eq 'F1') {''} else {$text}})
        }
        $waitsBefore=$script:resultWaits
        $callsBefore=$script:collectorCalls.WindowsDefender
        $warningOutput=@(Invoke-WinSecMenu -OutputRoot $testRoot 3>&1 6>&1)
        Assert-Test ($script:resultWaits -eq $waitsBefore -and $script:answers.Count -eq 0) 'Invalid commands must return directly to the normal prompt, accepting Enter or a new command without a result pause.'
        Assert-Test ($script:collectorCalls.WindowsDefender -eq $callsBefore+1) 'The command submitted from help must use the same dispatch after invalid input.'
        Assert-Test (@($warningOutput | Where-Object {$_ -is [System.Management.Automation.WarningRecord]}).Count -eq 0) 'Catching an invalid command must queue its warning instead of printing it outside the message area.'
        $queriesBefore=$script:osQueries
        $script:clears=0
        function Clear-Host { $script:clears++ }
        $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=$true;Text=''})
        $script:answers.Enqueue([pscustomobject]@{Cancelled=$true;HelpRequested=$false;Text='winsec -a '})
        $script:answers.Enqueue([pscustomobject]@{Cancelled=$true;HelpRequested=$false;Text='winsec -a '})
        $result=Wait-WinSecResult 6>$null
        Assert-Test (-not $result.Command -and $result.Draft -ceq 'winsec -a ' -and $script:answers.Count -eq 0 -and
            $script:osQueries -eq $queriesBefore -and $script:clears -eq 0) 'Esc from result help must keep the result and draft.'
        $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=$true;Text=''})
        $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=$false;Text='Q'})
        $result=Wait-WinSecResult 6>$null
        Assert-Test ($result.Command -eq 'q' -and $script:answers.Count -eq 0) 'Q must exit directly from result help.'

        $emptyRoot=Join-Path $testRoot 'empty-list'
        $emptyCli=@(winsec -List -NoBanner -OutputRoot $emptyRoot 6>&1) -join "`n"
        Assert-Test ($emptyCli.Contains('No hay capturas guardadas.')) 'List must report an empty or absent output directory.'
        foreach ($text in @('','1','1','F1','winsec -List','q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=($text -eq 'F1');Text=if ($text -eq 'F1') {''} else {$text}})
        }
        $waitsBefore=$script:resultWaits
        $emptyHelp=@(Invoke-WinSecMenu -OutputRoot $emptyRoot 6>&1) -join "`n"
        Assert-Test ($script:answers.Count -eq 0 -and $script:resultWaits -eq $waitsBefore -and
            $emptyHelp.Contains('No hay capturas guardadas.') -and [regex]::Matches($emptyHelp,'Ayuda / windowsDefender').Count -eq 2) 'An empty List from help must go straight back to the same help without an extra result prompt.'
        $nonEmptyList=@(winsec -List -NoBanner -OutputRoot $testRoot 6>$null)
        Assert-Test ($nonEmptyList.Count -gt 0 -and $nonEmptyList[0].FullName -like '*manifest.json') 'A nonempty List must still return the manifest objects.'
        foreach ($text in @('','F1','winsec man','1','ESC','ESC','q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=($text -eq 'ESC');HelpRequested=($text -eq 'F1');Text=if ($text -in @('ESC','F1')) {''} else {$text}})
        }
        $shownManual=@(Invoke-WinSecMenu -OutputRoot $emptyRoot 6>&1) -join "`n"
        Assert-Test ($script:answers.Count -eq 0 -and $script:resultWaits -eq $waitsBefore -and
            $shownManual.Contains('Manual de WinSec Analyzer') -and $shownManual.Contains('[1] Primeros pasos') -and
            $shownManual.Contains('winsec -Report -ReportFormat Html') -and -not $shownManual.Contains('win-bitlocker  BitLocker')) 'The manual must open an index and show only the chosen topic before Esc returns to help origin.'
        foreach ($text in @('F1','winsec man','e','4','ESC','s','4','q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=$false;HelpRequested=($text -eq 'F1');Text=if ($text -eq 'F1') {''} else {$text}})
        }
        $inventoryManual=@(Invoke-WinSecMenu -OutputRoot $emptyRoot 6>&1) -join "`n"
        Assert-Test ($script:answers.Count -eq 0 -and $script:resultWaits -eq $waitsBefore -and
            $inventoryManual.Contains('Manual de WinSec Analyzer') -and $inventoryManual.Contains('Ctrl + clic') -and
            $inventoryManual.Contains('WinSec Analyzer Manual') -and $inventoryManual.Contains('Find snapshots and open reports') -and
            $inventoryManual.Contains('Ctrl + click')) 'The manual index must switch languages and display topics without opening a device.'

        function Show-WinSecMenuPage {
            param($View,$Session,$Domain,$Agent,$Catalog)
            $script:observedSession=$Session
            $script:views.Add($View+':'+$Domain)
        }
        $waitsBefore=$script:resultWaits
        $viewsBefore=$script:views.Count
        foreach ($text in @('','winsec -s system -Collector WindowsDefender','winsec -s windowsDefender','winsec -s network -Collector SMB','ESC','1','1','a','w','ESC','q')) {
            $script:answers.Enqueue([pscustomobject]@{Cancelled=($text -eq 'ESC');HelpRequested=$false;Text=$text})
        }
        Invoke-WinSecMenu -OutputRoot $testRoot 6>$null
        $uiContext=Get-WinSecSnapshotManifest -Snapshot $script:observedSession.Snapshot
        Assert-Test (@($uiContext.Manifest.collectors).Count -eq 2 -and $uiContext.Manifest.sessionState -eq 'CLOSED') 'Typed section scans and control analysis must share one closed UI session.'
        Assert-Test ($uiContext.Manifest.runId -ne $session.RunId) 'Opening the UI again must not reuse a previous run.'
        Assert-Test ((Get-WinSecCollectorState $script:observedSession WindowsDefender).Text -eq 'Scanned') 'UI scans must update the displayed collector state.'
        Assert-Test ($script:resultWaits -eq $waitsBefore+1) 'New and cached scans must return automatically; only the framework result may pause.'
        Assert-Test ($script:nativeProgressCalls -eq 0) 'Interactive scans must keep progress below the logo instead of using the native progress overlay.'
        Assert-Test ($script:views[$viewsBefore+1] -eq 'section:SystemSecurity' -and $script:views[$viewsBefore+3] -eq 'section:NetworkSecurity') 'Scan commands must reopen the selected section controls automatically.'

        function Invoke-WinSecNamedAnalysis {
            param($Framework,$Correlation,$Snapshot,$OutputRoot,$CollectorFilter,$DomainFilter)
            $script:aliasAnalysis=[pscustomobject]@{Framework=$Framework;Collector=$CollectorFilter;Domain=$DomainFilter;Snapshot=$Snapshot}
            $script:analysisCalls.Add($script:aliasAnalysis)
        }
        function Push-WinSecMenuFixture {
            param([string[]]$Text)
            foreach ($item in $Text) {
                $script:answers.Enqueue([pscustomobject]@{Cancelled=($item -eq 'ESC');HelpRequested=$false;Text=$item})
            }
        }
        $script:analysisCalls=New-Object 'System.Collections.Generic.List[object]'
        $earlierPath=$uiContext.Path
        $uiContext.Manifest.collectors | ForEach-Object { $_.collectedAtUtc='2026-01-01T00:00:00Z' }
        [void](Save-WinSecJson -Path $earlierPath -Value $uiContext.Manifest)
        $newer=New-WinSecSession -OutputRoot $testRoot
        winsec -s windowsDefender -Session $newer -NoBanner 6>$null
        Close-WinSecSession $newer
        $localComputerName=$env:COMPUTERNAME
        try {
            $env:COMPUTERNAME='SYNTHETIC_OTHER_DEVICE'
            [void](Register-WinSecDevice -OutputRoot $testRoot -LocalDevice (Get-WinSecLocalDevice))
            $other=New-WinSecSession -OutputRoot $testRoot
            winsec -s windowsDefender -Session $other -NoBanner 6>$null
            Close-WinSecSession $other
        } finally { $env:COMPUTERNAME=$localComputerName }
        $earlierHash=Get-WinSecHash $earlierPath
        $newerHash=Get-WinSecHash $newer.Snapshot
        $callsBefore=$script:collectorCalls.WindowsDefender
        $analyze='winsec -a windowsDefender -n'

        Push-WinSecMenuFixture @('',$analyze,$analyze,'ESC','q')
        Invoke-WinSecMenu -OutputRoot $testRoot 6>$null
        Assert-Test ($script:analysisCalls.Count -eq 2 -and
            @($script:analysisCalls | Where-Object {$_.Snapshot -ne $newer.Snapshot}).Count -eq 0) 'The result prompt must dispatch a second analysis with the same automatic snapshot selection.'
        Assert-Test ($script:resultCompletionContext.Domain -ceq 'SystemSecurity' -and
            $script:resultCompletionContext.Collector -ceq 'WindowsDefender') 'A typed analysis from the main menu must supply its resolved target to result completion.'

        $script:analysisCalls.Clear()
        Push-WinSecMenuFixture @('','ESC','2',$analyze,'ESC','ESC','1',$analyze,'ESC','q')
        Invoke-WinSecMenu -OutputRoot $testRoot -Snapshot $earlierPath 6>$null
        Assert-Test ($script:analysisCalls.Count -eq 2 -and $script:analysisCalls[0].Snapshot -eq $other.Snapshot -and
            $script:analysisCalls[1].Snapshot -eq $newer.Snapshot) 'Switching devices must discard the startup preference and use each device''s history.'
        Assert-Test ($script:collectorCalls.WindowsDefender -eq $callsBefore -and $script:answers.Count -eq 0) 'Selecting saved evidence across devices must neither collect nor consume extra input.'

        $script:analysisCalls.Clear()
        $override=$analyze+" -Snapshot '"+$newer.Snapshot.Replace("'","''")+"'"
        Push-WinSecMenuFixture @('',$analyze,'ESC',$override,'ESC','1','1','a','n','ESC','winsec -s windowsDefender',$analyze,'ESC','q')
        Invoke-WinSecMenu -OutputRoot $testRoot -Snapshot $uiContext.Base 6>$null
        $newRun=$script:observedSession.Snapshot
        Assert-Test ($script:analysisCalls.Count -eq 4 -and $script:analysisCalls[0].Snapshot -eq $earlierPath -and
            $script:analysisCalls[1].Snapshot -eq $newer.Snapshot -and $script:analysisCalls[2].Snapshot -eq $earlierPath) 'Startup evidence must apply to typed and shortcut analysis, with a per-command explicit override.'
        Assert-Test ($newRun -notin @($earlierPath,$newer.Snapshot) -and $script:analysisCalls[3].Snapshot -eq $newRun -and
            $script:collectorCalls.WindowsDefender -eq $callsBefore+1 -and $script:answers.Count -eq 0) 'A manual scan must create a new run and restore automatic analysis selection.'
        Assert-Test ((Get-WinSecHash $earlierPath) -eq $earlierHash -and (Get-WinSecHash $newer.Snapshot) -eq $newerHash) 'Changing the analysis snapshot must preserve earlier manifests.'

        function Invoke-WinSecCollection {
            param($Domain,$Collector,$OutputRoot,$Deep,$Session)
            $script:aliasRoute=[pscustomobject]@{Domain=$Domain;Collector=$Collector}
            return 'SYNTHETIC_PATH'
        }
        foreach ($pair in @(
            @('win-defender','WindowsDefender'),@('win-firewall','WindowsFirewall'),
            @('win-bitlocker','BitLocker'),@('win-update','WindowsUpdate'),
            @('win-network','NetworkSecurity'),@('win-identity','IdentityAccess'),
            @('win-logging','LoggingAuditing'),@('win-services','ServicesHardening')
        )) {
            & $pair[0] -s -OutputRoot $testRoot
            Assert-Test ($script:aliasRoute.Collector -eq $pair[1] -or $script:aliasRoute.Domain -eq $pair[1]) 'Short scan commands must retain their intended target.'
            if ($pair[0] -eq 'win-services') {
                Assert-Test (-not $script:aliasRoute.Collector) 'win-services must scan the whole Services & Hardening section.'
            }
            & $pair[0] -a -n -Snapshot 'SYNTHETIC_PATH'
            Assert-Test ($script:aliasAnalysis.Framework -eq 'nist' -and ($script:aliasAnalysis.Collector -eq $pair[1] -or $script:aliasAnalysis.Domain -eq $pair[1])) 'Short analysis commands must use exactly the selected framework and target.'
            & $pair[0] -a -w -Snapshot 'SYNTHETIC_PATH'
            Assert-Test ($script:aliasAnalysis.Framework -eq 'winsec' -and ($script:aliasAnalysis.Collector -eq $pair[1] -or $script:aliasAnalysis.Domain -eq $pair[1])) 'Every short command must route -w to WinSec Baseline for the same target.'
            if ($pair[0] -eq 'win-services') {
                Assert-Test (-not $script:aliasAnalysis.Collector) 'win-services analysis must cover the whole Services & Hardening section.'
            }
        }
        Write-Output ('PASS: '+$script:assertions+' UI/session assertions')
    } $testRoot
} finally {
    $env:COMPUTERNAME=$previousComputerName
    $resolved=[IO.Path]::GetFullPath($testRoot)
    if (-not $resolved.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-ui-test-*') { throw 'Unsafe test cleanup path.' }
    if (Test-Path -LiteralPath $resolved) { Remove-Item -LiteralPath $resolved -Recurse -Force }
    Remove-Module WinSecAnalyzer -ErrorAction SilentlyContinue
}
