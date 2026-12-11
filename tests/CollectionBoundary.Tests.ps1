# Synthetic collector doubles only; this tests dispatch/storage, never native subsource queries.
[CmdletBinding()]
param([string]$Report)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$root=Split-Path -Parent $PSScriptRoot
$temporary=Join-Path ([IO.Path]::GetTempPath()) ('winsec-collection-boundary-'+[guid]::NewGuid().ToString('N'))
$previousName=$env:COMPUTERNAME
try {
    $env:COMPUTERNAME='SYNTHETIC_BOUNDARY_HOST'
    Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
    $result=& (Get-Module WinSecAnalyzer) {
        param($temporary)
        $checks=New-Object 'Collections.Generic.List[string]'
        function Check {param([bool]$Condition,[string]$Name) if (-not $Condition) {throw ('FAIL: '+$Name)};[void]$checks.Add($Name)}
        $script:boundaryElevated=$true
        function Test-WinSecElevated {return $script:boundaryElevated}
        function Assert-WinSecWindows11 {
            [pscustomobject]@{Caption='SYNTHETIC';Build=22631;Version='SYNTHETIC';Edition='SYNTHETIC';Arch='64-bit';
                DisplayVersion='SYNTHETIC';UBR=0;InstallationType='Client';Warnings=@();Status='COMPLETED'}
        }
        function Get-CimInstance {throw 'Native query forbidden in this suite'}
        function Get-ItemProperty {throw 'Registry query forbidden in this suite'}
        $script:boundaryCase='complete';$script:boundaryCalls=0
        $fake={
            [CmdletBinding()]param([switch]$Deep)
            $script:boundaryCalls++
            $data=[ordered]@{falseValue=$false;zero=0;nullValue=$null;empty=@();single=@('ONE');multiple=@('A','B');
                unknown='SYNTHETIC_FUTURE_VALUE';deep=$Deep.IsPresent}
            $status='COMPLETED';$warnings=@()
            switch ($script:boundaryCase) {
                'payload-warning' {$warnings=@('SYNTHETIC_SOURCE_WARNING')}
                'stream-warning' {Write-Warning 'SYNTHETIC_STREAM_WARNING'}
                'warning-then-throw' {Write-Warning 'SYNTHETIC_BEFORE_FAILURE';throw 'SYNTHETIC_ACCESS_DENIED'}
                'not-applicable' {$status='NOT_APPLICABLE';$warnings=@('SYNTHETIC_SOURCE_UNAVAILABLE')}
                'terminal-error' {$status='ERROR';$warnings=@('SYNTHETIC_SOURCE_ERROR')}
                'empty-result' {return}
                'multiple-output' {Write-Output 'SYNTHETIC_UNEXPECTED_OUTPUT'}
            }
            # Deliberately bypass New-WinSecPayload: collection must normalize warnings too.
            [pscustomobject]@{status=$status;sources=@('SYNTHETIC_ONLY');data=$data;warnings=$warnings}
        }
        $catalog=@(Get-WinSecCatalog)
        foreach ($entry in $catalog) {
            Set-Item -LiteralPath ('Function:\'+$entry.function) -Value $fake
            Check ((Get-Command $entry.function -CommandType Function).ScriptBlock.ToString() -ceq $fake.ToString()) ('DOUBLE_INSTALLED_'+$entry.id)
        }
        $rows=New-Object 'Collections.Generic.List[object]'
        foreach ($case in @('complete','standard','payload-warning','stream-warning','warning-then-throw','not-applicable','terminal-error','empty-result','multiple-output')) {
            $script:boundaryCase=$case;$script:boundaryCalls=0
            $deep=$case -ne 'standard'
            $path=Invoke-WinSecCollection -OutputRoot $temporary -Deep:$deep 3>$null 6>$null
            $context=Get-WinSecSnapshotManifest $path
            Check ($script:boundaryCalls -eq 32 -and @($context.Manifest.collectors).Count -eq 32) ('ALL_32_DISPATCHED_'+$case)
            Check ($context.Manifest.elevated -is [bool] -and $context.Manifest.elevated) ('ELEVATED_METADATA_'+$case)
            $expected=switch ($case) { {$_ -in @('complete','standard')} {'COMPLETED'}; 'not-applicable' {'NOT_APPLICABLE'}; {$_ -in @('warning-then-throw','terminal-error','empty-result','multiple-output')} {'ERROR'};default {'PARTIAL'}}
            $expectedRun=if ($case -in @('complete','standard')) {'COMPLETED'} else {'PARTIAL'}
            Check ($context.Manifest.status -ceq $expectedRun) ('SNAPSHOT_STATUS_'+$case)
            foreach ($entry in $catalog) {
                $evidence=Get-WinSecEvidenceFile $context $entry.id
                $record=@($context.Manifest.collectors | Where-Object {$_.id -ceq $entry.id})[0]
                Check ($evidence.status -ceq $expected -and $record.status -ceq $expected) ('STATUS_'+$case+'_'+$entry.id)
                Check ((Get-WinSecHash (Join-Path $context.Base $record.path)) -ceq $record.sha256) ('HASH_'+$case+'_'+$entry.id)
                if ($case -notin @('complete','standard')) {Check (@($evidence.warnings).Count -gt 0) ('WARNINGS_'+$case+'_'+$entry.id)}
                if ($case -eq 'warning-then-throw') {
                    Check (($evidence.warnings -join ' ').Contains('SYNTHETIC_BEFORE_FAILURE') -and ($evidence.warnings -join ' ').Contains('SYNTHETIC_ACCESS_DENIED')) ('WARNING_AND_ERROR_RETAINED_'+$entry.id)
                }
                if ($case -in @('complete','standard','payload-warning','stream-warning','not-applicable','terminal-error')) {
                    Check ($evidence.data.falseValue -is [bool] -and -not $evidence.data.falseValue -and $evidence.data.zero -eq 0) ('FALSE_ZERO_'+$case+'_'+$entry.id)
                    Check ($null -eq $evidence.data.nullValue -and @($evidence.data.PSObject.Properties.Name) -contains 'nullValue' -and @($evidence.data.PSObject.Properties.Name) -notcontains 'absentValue') ('NULL_ABSENCE_'+$case+'_'+$entry.id)
                    Check ($evidence.data.empty -is [array] -and $evidence.data.empty.Count -eq 0 -and $evidence.data.single -is [array] -and $evidence.data.single.Count -eq 1 -and $evidence.data.multiple.Count -eq 2) ('ARRAY_SHAPES_'+$case+'_'+$entry.id)
                    Check ($evidence.data.deep -eq $deep -and $evidence.data.unknown -ceq 'SYNTHETIC_FUTURE_VALUE') ('MODE_ARGUMENT_AND_UNKNOWN_'+$case+'_'+$entry.id)
                }
                [void]$rows.Add(@{collector=$entry.id;case=$case;expectedStatus=$expected;passed=$true})
            }
        }
        # Interleave benign failures with all three updates of an existing manifest.
        $script:boundaryCase='complete'
        $script:boundaryInterruptedSave=$null
        $script:boundaryOriginalSave=(Get-Command Save-WinSecJson -CommandType Function).ScriptBlock
        function Save-WinSecJson {
            param($Path,$Value,[switch]$ExistingOnly)
            $test=$script:boundaryInterruptedSave
            if ($null -ne $test -and $Path -ceq $test.Path) {
                $test.Writes++
                if ($test.Writes -eq $test.InterruptWrite) {
                    $test.ManifestHash=Get-WinSecHash $Path
                    if ($test.IoFailure) { throw [IO.IOException]::new('SYNTHETIC_MANIFEST_WRITE_FAILED') }
                    [IO.File]::Move($Path,$test.DisplacedPath)
                }
            }
            & $script:boundaryOriginalSave @PSBoundParameters
        }
        foreach ($scenario in @(
            @{Name='START';Write=1;IoFailure=$false}
            @{Name='PUBLISH';Write=2;IoFailure=$false}
            @{Name='FINALIZE';Write=3;IoFailure=$false}
            @{Name='IO_FAILURE';Write=2;IoFailure=$true}
        )) {
            $session=New-WinSecSession -OutputRoot $temporary
            $path=Invoke-WinSecCollection -Collector WindowsDefender -Session $session 6>$null
            $context=Get-WinSecSnapshotManifest $path
            $prior=Join-Path $context.Base 'SystemSecurity/WindowsDefender.json'
            $priorHash=Get-WinSecHash $prior
            $newFile=Join-Path $context.Base 'SystemSecurity/WindowsFirewall.json'
            $test=[pscustomobject]@{
                Path=$path;DisplacedPath=(Join-Path $context.Base 'manifest.displaced')
                Writes=0;InterruptWrite=$scenario.Write;IoFailure=$scenario.IoFailure;ManifestHash=$null
            }
            $failure=$null
            $script:boundaryCalls=0
            $script:boundaryInterruptedSave=$test
            try { $null=Invoke-WinSecCollection -Collector WindowsFirewall -Session $session 6>$null }
            catch { $failure=$_.Exception.GetBaseException() }
            finally { $script:boundaryInterruptedSave=$null }
            if ($scenario.IoFailure) {
                Check ($null -ne $failure -and $failure.Message -ceq 'SYNTHETIC_MANIFEST_WRITE_FAILED') 'MANIFEST_IO_ERROR_REACHES_CALLER'
                $savedManifestPath=$path
            } else {
                Check ($failure -is [IO.FileNotFoundException] -and -not (Test-Path -LiteralPath $path)) ('MANIFEST_NOT_RECREATED_'+$scenario.Name)
                $savedManifestPath=$test.DisplacedPath
            }
            Check ((Get-WinSecHash $savedManifestPath) -ceq $test.ManifestHash) ('LAST_COMMITTED_MANIFEST_PRESERVED_'+$scenario.Name)
            Check ((Get-WinSecHash $prior) -ceq $priorHash) ('PRIOR_EVIDENCE_PRESERVED_'+$scenario.Name)
            $savedContext=Get-WinSecSnapshotManifest $savedManifestPath
            $record=@($savedContext.Manifest.collectors | Where-Object {$_.id -ceq 'WindowsFirewall'})
            if ($scenario.Write -eq 1) {
                Check ($script:boundaryCalls -eq 0 -and -not (Test-Path -LiteralPath $newFile) -and $record.Count -eq 0) 'START_FAILURE_PRECEDES_COLLECTOR_AND_EVIDENCE_WRITES'
            } else {
                $newHash=Get-WinSecHash $newFile
                Check ($script:boundaryCalls -eq 1 -and (Test-Path -LiteralPath $newFile)) ('NEW_EVIDENCE_PRESERVED_'+$scenario.Name)
                if ($scenario.Write -eq 2) {
                    $cachedRecord=@($session.Context.Manifest.collectors | Where-Object {$_.id -ceq 'WindowsFirewall'})
                    Check ($record.Count -eq 0 -and $cachedRecord.Count -eq 0) ('FAILED_PUBLICATION_DOES_NOT_ATTRIBUTE_EVIDENCE_'+$scenario.Name)
                } else {
                    Check ($record.Count -eq 1 -and $record[0].sha256 -ceq $newHash) 'FINALIZE_FAILURE_PRESERVES_PUBLISHED_REFERENCE'
                }
                $retryFailure=$null
                try { $null=Invoke-WinSecCollection -Collector WindowsFirewall -Session $session 6>$null }
                catch { $retryFailure=$_.Exception.Message }
                $expectedFailure=if ($scenario.IoFailure) {'Ya existe evidencia*'} else {'Snapshot no encontrado*'}
                Check ($retryFailure -like $expectedFailure -and (Get-WinSecHash $newFile) -ceq $newHash) ('RETRY_REFUSES_TO_OVERWRITE_EVIDENCE_'+$scenario.Name)
            }
        }
        $script:boundaryElevated=$false;$script:boundaryCalls=0
        $before=@(Get-ChildItem $temporary -Filter '*.json' -File -Recurse).Count
        $failure=$null;try {$null=Invoke-WinSecCollection -OutputRoot $temporary 6>$null} catch {$failure=$_}
        Check ($null -ne $failure -and $script:boundaryCalls -eq 0 -and @(Get-ChildItem $temporary -Filter '*.json' -File -Recurse).Count -eq $before) 'ADMIN_GUARD_BEFORE_DISPATCH_AND_WRITES'
        @{checks=$checks.Count;collectorCases=$rows.Count;cases=@($rows.ToArray());runtime=$PSVersionTable.PSVersion.ToString();bits=([IntPtr]::Size*8);
            nativeQueries=$false;actualCollectorBodiesExecuted=$false;testedLayer='COLLECTION_DISPATCH_PAYLOAD_STORAGE_NOT_NATIVE_SUBSOURCES'}
    } $temporary
    if ($Report) {[IO.File]::WriteAllText($Report,(ConvertTo-Json $result -Depth 8))}
    Write-Output ('PASS: '+$result.checks+' collection-boundary checks; '+$result.collectorCases+' synthetic cases; '+$result.runtime)
} finally {
    $env:COMPUTERNAME=$previousName
    Remove-Module WinSecAnalyzer -Force -ErrorAction SilentlyContinue
    $resolved=[IO.Path]::GetFullPath($temporary);$tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $resolved.StartsWith($tempRoot,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notlike 'winsec-collection-boundary-*') {throw 'Unsafe test cleanup path'}
    if (Test-Path -LiteralPath $resolved) {Remove-Item -LiteralPath $resolved -Recurse -Force}
}
