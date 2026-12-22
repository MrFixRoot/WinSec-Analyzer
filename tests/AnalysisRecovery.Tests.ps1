# Synthetic recovery scenarios. No live Windows sources or repository evidence.
$ErrorActionPreference='Stop'
$tempBase=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
$testRoot=[IO.Path]::GetFullPath((Join-Path $tempBase ('winsec-recovery-test-'+[guid]::NewGuid().ToString('N'))))
$previousName=$env:COMPUTERNAME
try {
    $env:COMPUTERNAME='SYNTHETIC_RECOVERY'
    Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    & (Get-Module WinSecAnalyzer) {
        param($testRoot)
        $script:assertions=0; $script:queries=0; $script:calls=@{}
        function Assert-Test {
            param([bool]$Condition,[string]$Message)
            if (-not $Condition) {throw ('FAIL: '+$Message)}
            $script:assertions++
        }
        function Assert-Throws {
            param([scriptblock]$Action,[string]$Message)
            $failed=$false
            try {& $Action} catch {$failed=$true}
            Assert-Test $failed $Message
        }
        function Assert-WinSecWindows11 {
            $script:queries++
            [pscustomobject]@{Edition='SYNTHETIC';Build=22000;Caption='SYNTHETIC';Arch='SYNTHETIC'}
        }
        function Test-WinSecElevated {return $true}
        function Get-WinSecLocalDevice {
            [pscustomobject]@{id=(Get-WinSecDeviceId $env:COMPUTERNAME);host=$env:COMPUTERNAME;hardware=$null;warnings=@();os=@{family='Windows11';build=22000;productType=1}}
        }
        function New-SyntheticEvidence {
            param([string]$Id)
            $script:calls[$Id]=1+$(if ($script:calls.ContainsKey($Id)) {$script:calls[$Id]} else {0})
            New-WinSecPayload -Data @{synthetic=$true;attempt=$script:calls[$Id]} -Sources @('SYNTHETIC')
        }
        function Get-WinSecWindowsDefenderEvidence {param([switch]$Deep) New-SyntheticEvidence WindowsDefender}
        function Get-WinSecSMBEvidence {param([switch]$Deep) New-SyntheticEvidence SMB}
        function Get-WinSecRDPEvidence {param([switch]$Deep) New-SyntheticEvidence RDP}
        function Get-WinSecWinRMEvidence {param([switch]$Deep) New-SyntheticEvidence WinRM}
        function Get-WinSecTCPListenersEvidence {param([switch]$Deep) New-SyntheticEvidence TCPListeners}
        function Get-WinSecNetworkAdaptersEvidence {param([switch]$Deep) New-SyntheticEvidence NetworkAdapters}
        function Get-WinSecDNSAndProxyEvidence {param([switch]$Deep) New-SyntheticEvidence DNSAndProxy}
        function Clear-Host {}
        $script:helpKeys=New-Object System.Collections.Queue
        function Read-WinSecKey {
            if ($script:helpKeys.Count -eq 0) { throw 'Unexpected help key read.' }
            return $script:helpKeys.Dequeue()
        }
        function Show-WinSecBanner {}
        $script:answers=New-Object System.Collections.Queue
        function Add-Answer {
            param([string]$Text)
            $script:answers.Enqueue([pscustomobject]@{Text=$Text;Cancelled=($Text -eq 'ESC');HelpRequested=($Text -eq 'F1');Action=''})
        }
        function Read-WinSecInput {
            param($Hints,$Shortcuts)
            if ($script:answers.Count -eq 0) {throw 'Unexpected recovery input read.'}
            return $script:answers.Dequeue()
        }
        function New-TestSession {
            param([string]$Root)
            $value=New-WinSecSession -OutputRoot $Root
            $value.DeviceId=Get-WinSecDeviceId $env:COMPUTERNAME
            $value.DeviceName=$env:COMPUTERNAME
            return $value
        }
        function New-AnalysisCommand {
            param($Session,[string]$Target='windowsDefender',[switch]$WinSecBaseline)
            $p=@{Analyze=$Target;Session=$Session;NoBanner=$true}
            if ($WinSecBaseline) {$p.WinSecBaseline=$true} else {$p.Nist=$true}
            return $p
        }

        $root=Join-Path $testRoot 'device'
        $session=New-TestSession $root
        foreach ($answer in @('n','','ESC')) {
            Add-Answer $answer
            $p=New-AnalysisCommand $session
            Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Cancelled') 'No, Enter and Esc must cancel recovery.'
        }
        Assert-Test ($script:queries -eq 0 -and -not (Test-Path $root)) 'Declining recovery must not query Windows or write files.'
        $invalid=@{Analyze='windowsDefender';Nist=$true;WinSecBaseline=$true}
        Assert-Throws {Confirm-WinSecAnalysisEvidence $session $invalid} 'Invalid framework combinations must be rejected before recovery.'
        $invalid=@{Analyze='windowsDefender';Nist=$true;Collector='SMB'}
        Assert-Throws {Confirm-WinSecAnalysisEvidence $session $invalid} 'Conflicting analysis targets must be rejected before recovery.'
        $invalid=@{Analyze='windowsDefender';Nist=$true;OutputRoot=(Join-Path $testRoot 'different-output')}
        Assert-Throws {Confirm-WinSecAnalysisEvidence $session $invalid} 'An incompatible OutputRoot must not trigger recovery in a different directory.'
        Assert-Test ($script:answers.Count -eq 0 -and $script:queries -eq 0) 'Invalid analysis must not prompt or scan.'
        Add-Answer 'F1'
        $script:helpKeys.Enqueue([pscustomobject]@{VirtualKeyCode=81;Character=[char]'Q'})
        $before=$script:queries
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session (New-AnalysisCommand $session) 6>$null) -eq 'Quit' -and
            $script:queries -eq $before) 'Q from missing-evidence help must exit without scanning.'
        Add-Answer 'F1';Add-Answer 'y'
        $script:helpKeys.Enqueue([pscustomobject]@{VirtualKeyCode=27;Character=[char]0})
        $p=New-AnalysisCommand $session
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Ready') 'Help followed by Yes must scan the requested target and make analysis ready.'
        $first=Get-WinSecSnapshotManifest $session.Snapshot
        $firstEvidence=Join-Path $first.Base 'SystemSecurity/WindowsDefender.json'
        Assert-Test (@($first.Manifest.collectors).Count -eq 1 -and $script:calls.WindowsDefender -eq 1) 'Control recovery must scan only the requested collector.'
        $before=$script:queries
        winsec @p 6>$null
        $nist=Get-Content (Join-Path $first.Base 'export/nistcsf/windowsDefender.json') -Raw | ConvertFrom-Json
        Assert-Test ($nist.sourceRunId -eq $first.Manifest.runId -and $script:queries -eq $before) 'Analysis must use the recovered run without another Windows query.'
        $baselineParams=New-AnalysisCommand $session -WinSecBaseline
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $baselineParams 6>$null) -eq 'Ready' -and $script:answers.Count -eq 0) 'Existing valid evidence must not request a rescan.'
        winsec @baselineParams 6>$null
        Assert-Test ((Get-Content (Join-Path $first.Base 'export/winsecbaseline/windowsDefender.json') -Raw | ConvertFrom-Json).status -eq 'NOT_CONFIGURED') 'WinSec Baseline must remain NOT_CONFIGURED without its own verified rules.'

        # An older valid run must not hide a missing file in the latest attempt.
        $olderRun=Join-Path (Split-Path -Parent $first.Base) '20260101T000000Z_SYNTHETIC_HISTORY'
        $olderEvidence=Join-Path $olderRun 'SystemSecurity/WindowsDefender.json'
        $olderTime=[DateTime]::UtcNow.AddDays(-2).ToString('o')
        [void](Save-WinSecJson $olderEvidence @{schemaVersion='1';runId='SYNTHETIC_HISTORY';collector='WindowsDefender';status='COMPLETED';data=@{synthetic=$true}})
        $olderManifest=Join-Path $olderRun 'manifest.json'
        [void](Save-WinSecJson $olderManifest @{schemaVersion='1';runId='SYNTHETIC_HISTORY';host=$env:COMPUTERNAME;startedAtUtc=$olderTime;status='COMPLETED';collectors=@(@{id='WindowsDefender';domain='SystemSecurity';status='COMPLETED';path='SystemSecurity/WindowsDefender.json';sha256=(Get-WinSecHash $olderEvidence);collectedAtUtc=$olderTime});os=@{family='Windows11';build=22000;productType=1}})
        $olderHash=Get-WinSecHash $olderManifest
        Remove-Item -LiteralPath $firstEvidence
        $before=$script:queries
        Add-Answer 'n'
        $p=New-AnalysisCommand $session
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Cancelled') 'A missing latest evidence file must prompt instead of falling back to history.'
        Assert-Test ($script:queries -eq $before -and $script:calls.WindowsDefender -eq 1) 'Rejecting a rescan must preserve existing captures without recollection.'
        Add-Answer 's'
        $p=New-AnalysisCommand $session
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Ready') 'Spanish S must also confirm a fresh rescan.'
        $fresh=Get-WinSecSnapshotManifest $session.Snapshot
        Assert-Test ($fresh.Manifest.runId -ne $first.Manifest.runId -and $script:calls.WindowsDefender -eq 2) 'Confirmed recovery must create a new run even when other snapshots still exist.'
        Assert-Test ((Get-WinSecHash $olderManifest) -eq $olderHash -and (Test-Path $first.Path)) 'Older history must remain intact after recovery.'
        winsec @p 6>$null
        Assert-Test ((Get-Content (Join-Path $fresh.Base 'export/nistcsf/windowsDefender.json') -Raw | ConvertFrom-Json).sourceRunId -eq $fresh.Manifest.runId) 'NIST must export under the new run after recovery.'

        # A stale UI context and a newer filesystem mtime must not override collection UTC.
        [IO.File]::SetLastWriteTimeUtc($olderManifest,[DateTime]::UtcNow.AddDays(1))
        $stale=New-TestSession $root
        $stale.Snapshot=$olderManifest; $stale.Context=Get-WinSecSnapshotManifest $olderManifest
        Assert-Test ((Get-WinSecSessionSnapshot -Session $stale -Collector WindowsDefender -Domain SystemSecurity) -eq $fresh.Path) 'Automatic analysis must select the latest collected control, regardless of the displayed context or manifest mtime.'
        $before=$script:queries
        winsec -a windowsDefender -w -OutputRoot $root -NoBanner 6>$null
        $baseline=Get-Content (Join-Path $fresh.Base 'export/winsecbaseline/windowsDefender.json') -Raw | ConvertFrom-Json
        Assert-Test ($baseline.sourceRunId -eq $fresh.Manifest.runId -and $script:queries -eq $before) 'CLI analysis must also use the latest collected target without querying Windows.'

        # Removing the active manifest must not break recovery or quitting.
        Remove-Item -LiteralPath $fresh.Path
        Add-Answer 'n'
        $p=New-AnalysisCommand $session
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Cancelled') 'A deleted active snapshot must be detected even when older snapshots remain.'
        $deletedView=New-TestSession $root
        $deletedView.Snapshot=$fresh.Path; $deletedView.Context=$fresh; $deletedView.RunId=$fresh.Manifest.runId
        Close-WinSecSession $deletedView
        Assert-Test ($deletedView.Closed -and -not (Test-Path $fresh.Path)) 'Quitting after a snapshot was deleted must not fail or recreate it.'
        Add-Answer 'y'
        $p=New-AnalysisCommand $session
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Ready') 'A deleted active manifest must allow a new run after confirmation.'
        Assert-Test ($session.Snapshot -ne $fresh.Path -and -not (Test-Path $fresh.Path)) 'Recovery must not recreate or reuse the deleted historical manifest.'
        Close-WinSecSession $session

        # A recorded failed attempt is still the newest attempt, not a reason to use older success.
        $failureRun=Join-Path (Split-Path -Parent $first.Base) '20261107T000000Z_SYNTHETIC_FAILURE'
        $failureFile=Join-Path $failureRun 'SystemSecurity/WindowsDefender.json'
        $failureTime=[DateTime]::UtcNow.AddMinutes(1).ToString('o')
        [void](Save-WinSecJson $failureFile @{schemaVersion='1';runId='SYNTHETIC_FAILURE';collector='WindowsDefender';status='ERROR';data=@{}})
        $failureManifest=Join-Path $failureRun 'manifest.json'
        [void](Save-WinSecJson $failureManifest @{schemaVersion='1';runId='SYNTHETIC_FAILURE';host=$env:COMPUTERNAME;startedAtUtc=$failureTime;status='PARTIAL';collectors=@(@{id='WindowsDefender';domain='SystemSecurity';status='ERROR';path='SystemSecurity/WindowsDefender.json';sha256=(Get-WinSecHash $failureFile);collectedAtUtc=$failureTime});os=@{family='Windows11';build=22000;productType=1}})
        $p=New-AnalysisCommand $session
        $before=$script:queries
        Assert-Test ((Confirm-WinSecAnalysisEvidence $session $p 6>$null) -eq 'Ready' -and $p.Snapshot -eq $failureManifest -and $script:queries -eq $before) 'The latest saved failed attempt must remain selected without silently substituting older success.'

        $networkRoot=Join-Path $testRoot 'network'
        $network=New-TestSession $networkRoot
        Add-Answer 'y'
        $p=New-AnalysisCommand $network -Target network
        $p.Deep=$true
        Assert-Test ((Confirm-WinSecAnalysisEvidence $network $p 6>$null) -eq 'Ready') 'Section recovery must be supported.'
        $networkContext=Get-WinSecSnapshotManifest $network.Snapshot
        Assert-Test (@($networkContext.Manifest.collectors).Count -eq 6) 'Section recovery must scan all six Network Security collectors.'
        Assert-Test ($networkContext.Manifest.mode -eq 'DEEP') 'Recovery must retain an explicitly requested scan mode.'
        winsec @p 6>$null
        Assert-Test ((Get-Content (Join-Path $networkContext.Base 'export/nistcsf/networkSecurity.json') -Raw | ConvertFrom-Json).sourceRunId -eq $networkContext.Manifest.runId) 'Section analysis must use one recovered snapshot.'
        Close-WinSecSession $network

        $foreign=New-TestSession (Join-Path $testRoot 'foreign')
        $foreign.DeviceId='SYNTHETIC_OTHER'
        $before=$script:queries
        Assert-Throws {Confirm-WinSecAnalysisEvidence $foreign (New-AnalysisCommand $foreign)} 'A saved foreign device must never be rescanned remotely.'
        Assert-Test ($script:queries -eq $before -and $script:answers.Count -eq 0) 'A foreign-device recovery failure must not prompt or query Windows.'

        # Verify the actual menu cancels directly, without a result-wait Enter.
        $menuRoot=Join-Path $testRoot 'menu'
        foreach ($text in @('','winsec -a windowsDefender -n','n','q')) {Add-Answer $text}
        $before=$script:queries
        Invoke-WinSecMenu -OutputRoot $menuRoot 6>$null
        Assert-Test ($script:queries -eq $before -and $script:answers.Count -eq 0) 'Menu cancellation must not scan or request another Enter.'
        foreach ($text in @('','winsec -a windowsDefender -n','y','','q')) {Add-Answer $text}
        Invoke-WinSecMenu -OutputRoot $menuRoot 6>$null
        Assert-Test (@(Get-ChildItem $menuRoot -Filter manifest.json -File -Recurse).Count -eq 1 -and $script:answers.Count -eq 0) 'The menu must rescan, analyze and return through only the analysis result wait.'

        # Two saved attempts share a device. Only the explicitly selected one can supply evidence.
        $offlineRoot=Join-Path $testRoot 'offline'
        $offlineHost=Join-Path $offlineRoot ('Windows11_SYNTHETIC_22000/'+$env:COMPUTERNAME)
        $selectedRun=Join-Path $offlineHost '20260101T000000Z_SYNTHETIC_SELECTED'
        $otherRun=Join-Path $offlineHost '20260102T000000Z_SYNTHETIC_OTHER'
        $selectedManifest=Join-Path $selectedRun 'manifest.json'
        $otherManifest=Join-Path $otherRun 'manifest.json'
        $offlineOS=@{family='Windows11';edition='SYNTHETIC';build=22000;productType=1}
        $selectedEntries=@(foreach ($item in @(
            @{id='WindowsDefender';status='COMPLETED';problem='Legacy'},
            @{id='WindowsFirewall';status='PARTIAL';problem=''},
            @{id='SecureBoot';status='COMPLETED';problem='NoHash'},
            @{id='UAC';status='COMPLETED';problem='HashMismatch'},
            @{id='BitLocker';status='COMPLETED';problem='Malformed'},
            @{id='TPM';status='COMPLETED';problem='Missing'},
            @{id='SmartScreen';status='COMPLETED';problem='DifferentStatus'},
            @{id='SMB';status='COMPLETED';problem='DifferentRun'}
        )) {
            $domain=if ($item.id -eq 'SMB') {'NetworkSecurity'} else {'SystemSecurity'}
            $relative=$domain+'/'+$item.id+'.json'
            $path=Join-Path $selectedRun $relative
            $payload=@{schemaVersion='1';collector=$item.id;status=$item.status;data=@{enabled=$true;disabled=$false}}
            if ($item.problem -ne 'Legacy') {$payload.runId='SYNTHETIC_SELECTED'}
            if ($item.problem -eq 'DifferentStatus') {$payload.status='PARTIAL'}
            if ($item.problem -eq 'DifferentRun') {$payload.runId='SYNTHETIC_OTHER'}
            $digest='0'*64
            if ($item.problem -ne 'Missing') {
                [void](Save-WinSecJson $path $payload)
                if ($item.problem -eq 'Malformed') {[IO.File]::WriteAllText($path,'{synthetic malformed JSON')}
                $digest=Get-WinSecHash $path
                if ($item.problem -eq 'HashMismatch') {[IO.File]::AppendAllText($path,' ')}
                if ($item.problem -eq 'NoHash') {$digest=$null}
            }
            @{id=$item.id;domain=$domain;status=$item.status;path=$relative;sha256=$digest}
        })
        [void](Save-WinSecJson $selectedManifest @{
            schemaVersion='1';runId='SYNTHETIC_SELECTED';host=$env:COMPUTERNAME;os=$offlineOS
            startedAtUtc='2026-01-01T00:00:00Z';status='PARTIAL';collectors=$selectedEntries
        })
        $otherEvidence=Join-Path $otherRun 'SystemSecurity/WindowsDefender.json'
        [void](Save-WinSecJson $otherEvidence @{
            schemaVersion='1';runId='SYNTHETIC_OTHER';collector='WindowsDefender';status='COMPLETED';data=@{enabled=$false}
        })
        [void](Save-WinSecJson $otherManifest @{
            schemaVersion='1';runId='SYNTHETIC_OTHER';host=$env:COMPUTERNAME;os=$offlineOS
            startedAtUtc='2026-01-02T00:00:00Z';status='COMPLETED';collectors=@(@{
                id='WindowsDefender';domain='SystemSecurity';status='COMPLETED';path='SystemSecurity/WindowsDefender.json';sha256=(Get-WinSecHash $otherEvidence)
            })
        })
        $offlineHashes=@{}
        foreach ($file in Get-ChildItem -LiteralPath $offlineRoot -Filter '*.json' -File -Recurse) {
            $offlineHashes[$file.FullName]=Get-WinSecHash $file.FullName
        }

        $script:liveRequests=0
        $rejectLive={
            $script:liveRequests++
            throw 'A live evidence source was called during offline analysis.'
        }
        $liveCommands=@(Get-WinSecCatalog | ForEach-Object {$_.function})+@(
            'Invoke-WinSecCollection','Assert-WinSecWindows11','Get-WinSecLocalDevice','Get-WinSecRegistryValues',
            'Get-CimInstance','Get-ComputerInfo','Get-ItemProperty','Get-MpComputerStatus','Get-MpPreference',
            'Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallPortFilter','Get-NetFirewallAddressFilter',
            'Get-NetFirewallApplicationFilter','Get-NetFirewallServiceFilter','Get-BitLockerVolume','Confirm-SecureBootUEFI','Get-Tpm',
            'Get-SmbServerConfiguration','Get-SmbClientConfiguration','Get-WindowsOptionalFeature','Get-Service',
            'Get-NetTCPConnection','Get-NetUDPEndpoint','Get-NetAdapter','Get-NetConnectionProfile','Get-NetIPAddress','Get-NetRoute',
            'Get-DnsClient','Get-DnsClientServerAddress','Get-LocalUser','Get-LocalGroup','Get-LocalGroupMember',
            'Get-ExecutionPolicy','Get-WinEvent','Get-HotFix','net.exe','secedit.exe','auditpol.exe'
        )
        foreach ($command in $liveCommands) {Set-Item -LiteralPath ('Function:local:'+$command) -Value $rejectLive}

        $script:offlineReads=New-Object 'System.Collections.Generic.List[object]'
        $script:readEvidence=(Get-Command Get-WinSecEvidenceFile -CommandType Function).ScriptBlock
        function Get-WinSecEvidenceFile {
            param($Context,[string]$CollectorId)
            $script:offlineReads.Add([pscustomobject]@{Path=$Context.Path;Collector=$CollectorId})
            & $script:readEvidence @PSBoundParameters
        }
        $selectedSession=New-TestSession $offlineRoot
        $selectedSession.Snapshot=$otherManifest
        $selectedSession.Context=Get-WinSecSnapshotManifest $otherManifest
        $explicit=New-AnalysisCommand $selectedSession
        $explicit.Snapshot=$selectedManifest
        Assert-Test ((Confirm-WinSecAnalysisEvidence $selectedSession $explicit 6>$null) -eq 'Ready' -and
            $explicit.Snapshot -eq $selectedManifest -and $script:answers.Count -eq 0) 'Menu readiness must keep a valid explicit historical snapshot without prompting.'
        $script:offlineReads.Clear()
        winsec -a system -n -Session $selectedSession -Snapshot $selectedManifest -NoBanner 6>$null
        $systemAnalysis=Get-Content (Join-Path $selectedRun 'export/nistcsf/systemSecurity.json') -Raw | ConvertFrom-Json
        Assert-Test ($systemAnalysis.sourceRunId -eq 'SYNTHETIC_SELECTED') 'An explicit historical snapshot must override the newer session context.'
        $expectedStates=@{
            WindowsDefender='COMPLETED';WindowsFirewall='PARTIAL';SecureBoot='INTEGRITY_ERROR';UAC='INTEGRITY_ERROR'
            BitLocker='INTEGRITY_ERROR';TPM='MISSING_FILE';CredentialGuard='NOT_COLLECTED';SmartScreen='INTEGRITY_ERROR'
        }
        foreach ($collector in $expectedStates.Keys) {
            $states=@($systemAnalysis.categories | ForEach-Object {$_.evidence} | Where-Object {$_.collector -eq $collector})
            Assert-Test ($states.Count -gt 0 -and @($states | Where-Object {$_.state -ne $expectedStates[$collector]}).Count -eq 0) ('NIST must preserve the offline state for '+$collector+'.')
        }
        $mapping=Get-Content -LiteralPath (Join-Path $script:WinSecRoot 'config/mappings/nist-csf-2.0.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $availability=@{'PR.PS'='PARTIAL_EVIDENCE';'PR.DS'='NO_EVIDENCE';'DE.CM'='EVIDENCE_AVAILABLE'}
        Assert-Test ($systemAnalysis.status -ceq 'EVIDENCE_MAPPING_ONLY' -and $null -ne $systemAnalysis.PSObject.Properties['score'] -and
            $null -eq $systemAnalysis.score) 'NIST must identify the export as an evidence map with a null score.'
        Assert-Test ($systemAnalysis.categories.Count -eq $availability.Count) 'The system analysis must return the mapped system evidence categories.'
        foreach ($category in $systemAnalysis.categories) {
            $definition=($mapping.mappings | Where-Object {$_.category -ceq $category.category})
            Assert-Test ($category.status -ceq $availability[$category.category] -and $category.limitation -ceq $definition.note -and
                -not [string]::IsNullOrWhiteSpace($category.limitation)) 'Each category must retain its evidence availability and the limitations of its mapping.'
        }
        Assert-Test (@($script:offlineReads | Where-Object {$_.Path -ne $selectedManifest -or $_.Collector -eq 'SMB'}).Count -eq 0 -and
            @($script:offlineReads | Group-Object Collector | Where-Object {$_.Count -ne 1}).Count -eq 0 -and
            @($script:offlineReads | Where-Object {$_.Collector -eq 'WindowsDefender'}).Count -eq 1) 'NIST must verify only selected evidence and reuse the result across categories.'

        $script:offlineReads.Clear()
        winsec -a smb -n -Snapshot $selectedManifest -OutputRoot $offlineRoot -NoBanner 6>$null
        $smbAnalysis=Get-Content (Join-Path $selectedRun 'export/nistcsf/smb.json') -Raw | ConvertFrom-Json
        $smbStates=@($smbAnalysis.categories | ForEach-Object {$_.evidence})
        Assert-Test ($smbStates.Count -gt 0 -and @($smbStates | Where-Object {$_.collector -ne 'SMB' -or $_.state -ne 'INTEGRITY_ERROR'}).Count -eq 0 -and
            $script:offlineReads.Count -eq 1 -and $script:offlineReads[0].Collector -eq 'SMB') 'Control analysis must reject evidence copied from a different run, even when the hash matches.'

        $originalRoot=$script:WinSecRoot
        $baselineRoot=Join-Path $testRoot 'offline-baseline'
        $catalog=Get-Content (Join-Path $originalRoot 'catalog/collectors.json') -Raw | ConvertFrom-Json
        [void](Save-WinSecJson (Join-Path $baselineRoot 'catalog/collectors.json') $catalog)
        $rules=@(foreach ($collector in $expectedStates.Keys) {
            @{id=('SYNTHETIC-'+$collector);title=$collector;verified=$true;collector=$collector;path='data.enabled';operator='istrue';expected=$true}
        })+@(@{id='SYNTHETIC-NEGATIVE';title='Negative complete check';verified=$true;collector='WindowsDefender';path='data.disabled';operator='istrue';expected=$true})
        [void](Save-WinSecJson (Join-Path $baselineRoot 'config/baselines/local/SYNTHETIC.json') @{
            schemaVersion='1';framework='WinSec Baseline';verified=$true;rules=$rules
            baseline=@{name='SYNTHETIC';version='TEST';targetOS='Windows11';edition='SYNTHETIC';profile='SYNTHETIC';source='SYNTHETIC_PROJECT_AUTHORED'}
        })
        $script:offlineReads.Clear()
        try {
            $script:WinSecRoot=$baselineRoot
            winsec -a system -w -Snapshot $selectedManifest -OutputRoot $offlineRoot -NoBanner 6>$null
        } finally { $script:WinSecRoot=$originalRoot }
        $offlineBaseline=Get-Content (Join-Path $selectedRun 'export/winsecbaseline/systemSecurity.json') -Raw | ConvertFrom-Json
        Assert-Test ($offlineBaseline.sourceRunId -eq 'SYNTHETIC_SELECTED' -and $offlineBaseline.summary.passed -eq 1 -and
            $offlineBaseline.summary.failed -eq 1 -and $offlineBaseline.summary.notAssessed -eq ($expectedStates.Count-1)) 'Only complete, verified evidence may yield PASS or FAIL.'
        Assert-Test (@($offlineBaseline.findings | Where-Object {$_.collector -ne 'WindowsDefender' -and $_.status -ne 'NOT_ASSESSED'}).Count -eq 0) 'Partial, missing and corrupt evidence must remain unassessed.'
        Assert-Test (@($script:offlineReads | Where-Object {$_.Path -ne $selectedManifest -or $_.Collector -eq 'SMB'}).Count -eq 0 -and
            @($script:offlineReads | Group-Object Collector | Where-Object {$_.Count -ne 1}).Count -eq 0 -and
            @($script:offlineReads | Where-Object {$_.Collector -eq 'WindowsDefender'}).Count -eq 1) 'Rules for the same collector must reuse one verified offline read.'

        $packRelative='config/baselines/WinSec/windows11-pro.json'
        $packPath=Join-Path $baselineRoot $packRelative
        [void](New-Item -ItemType Directory -Path (Split-Path -Parent $packPath))
        Copy-Item -LiteralPath (Join-Path $originalRoot $packRelative) -Destination $packPath
        $baselineCases=@(
            @{Name='PASS';Uac=1;Smb=$false;State='COMPLETED'},
            @{Name='FAIL';Uac=0;Smb=$true;State='COMPLETED'},
            @{Name='NOT_ASSESSED';Uac='1';Smb=0;State='COMPLETED'},
            @{Name='NOT_ASSESSED';Uac=2;Smb=$null;State='COMPLETED'},
            @{Name='NOT_ASSESSED';Uac=1;Smb=$false;State='PARTIAL'},
            @{Name='NOT_ASSESSED';Uac=1;Smb=$false;State='COMPLETED';BadHash=$true}
        )
        $builtInBase=Join-Path $testRoot 'BUILT_IN_BASELINE'
        [void](New-Item -ItemType Directory -Path $builtInBase)
        $builtInManifest=Join-Path $builtInBase 'manifest.json'
        $builtInOs=@{family='Windows11';edition='Professional';build=26100;productType=1}
        $builtInRun='SYNTHETIC_PRO_BASELINE'
        $script:WinSecRoot=$baselineRoot
        try {
            foreach ($case in $baselineCases) {
                $entries=@(foreach ($id in @('UAC','SMB')) {
                    $payload=if ($id -eq 'UAC') { @{policies=@{values=@{EnableLUA=$case.Uac}}} }
                    else { @{server=@{EnableSMB1Protocol=$case.Smb}} }
                    $filename=$id+'.json'
                    $evidencePath=Join-Path $builtInBase $filename
                    [void](Save-WinSecJson $evidencePath @{schemaVersion='1';collector=$id;runId=$builtInRun;status=$case.State;data=$payload})
                    $hash=if ($case['BadHash']) { '0'*64 } else { Get-WinSecHash $evidencePath }
                    @{id=$id;status=$case.State;path=$filename;sha256=$hash}
                })
                [void](Save-WinSecJson $builtInManifest @{schemaVersion='1';runId=$builtInRun;host='SYNTHETIC';os=$builtInOs;collectors=$entries})
                foreach ($filter in @('uac','smb')) {
                    winsec -a $filter -w -Snapshot $builtInManifest -NoBanner 6>$null
                    $result=Get-Content -LiteralPath (Join-Path $builtInBase ('export/winsecbaseline/'+$filter+'.json')) -Raw -Encoding UTF8 | ConvertFrom-Json
                    $id=if ($filter -eq 'uac') { 'WSB-UAC-001' } else { 'WSB-SMB-001' }
                    Assert-Test ($result.status -ceq 'EVALUATED' -and $result.sourceRunId -ceq $builtInRun -and
                        $result.findings.Count -eq 1 -and $result.findings[0].id -ceq $id -and
                        $result.findings[0].status -ceq $case.Name -and $null -eq $result.score) ('Built-in baseline must preserve the expected result for '+$id+'.')
                    if ($case.Name -eq 'NOT_ASSESSED') {
                        Assert-Test ($null -eq $result.findings[0].observed) 'Unassessed observations must not retain invalid values.'
                    }
                }
            }
            $context=Get-WinSecSnapshotManifest -Snapshot $builtInManifest
            $context.Manifest.os.edition='Enterprise'
            Assert-Test ((Invoke-WinSecBaselineAnalysis $context -CollectorFilter UAC).status -ceq 'NOT_CONFIGURED') 'The shipped pack requires the Professional edition.'
            $context.Manifest.os.edition='Professional'
            $context.Manifest.os.PSObject.Properties.Remove('productType')
            Assert-Test ((Invoke-WinSecBaselineAnalysis $context -CollectorFilter SMB).status -ceq 'NOT_CONFIGURED') 'The shipped profile requires confirmed client metadata.'
        } finally { $script:WinSecRoot=$originalRoot }

        Add-Answer 'n'
        $decline=New-AnalysisCommand $selectedSession -Target UAC
        $decline.Snapshot=$selectedManifest
        Assert-Test ((Confirm-WinSecAnalysisEvidence $selectedSession $decline 6>$null) -eq 'Cancelled') 'Declining recovery of corrupt evidence must cancel without scanning.'
        Assert-Test ($script:liveRequests -eq 0 -and $script:answers.Count -eq 0 -and
            @(Get-ChildItem -LiteralPath $offlineRoot -Filter manifest.json -File -Recurse).Count -eq 2) 'Offline analysis and declined recovery must never call live sources or create a snapshot.'
        foreach ($path in $offlineHashes.Keys) {
            Assert-Test ((Get-WinSecHash $path) -eq $offlineHashes[$path]) 'Offline analysis must leave every original manifest and evidence file unchanged.'
        }
        Write-Output ('PASS: '+$script:assertions+' analysis recovery assertions')
    } $testRoot
} finally {
    $env:COMPUTERNAME=$previousName
    $full=[IO.Path]::GetFullPath($testRoot)
    if (-not $full.StartsWith($tempBase,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($full) -notlike 'winsec-recovery-test-*') {throw 'Unsafe recovery cleanup path.'}
    if (Test-Path -LiteralPath $full) {Remove-Item -LiteralPath $full -Recurse -Force}
    Remove-Module WinSecAnalyzer -ErrorAction SilentlyContinue
}
