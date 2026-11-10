# Aggregate local read-only lab probe. No snapshot writer or raw-record export.
[CmdletBinding()]
param([switch]$AuthorizedLab,[ValidateSet('Standard','Deep')][string]$Mode='Standard',
    [ValidateRange(1,50000)][int]$RuleLimit=25,[ValidateRange(1,300)][int]$TimeLimitSeconds=60,
    [Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$Report)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    if (-not $AuthorizedLab) {throw 'LAB_AUTHORIZATION_REQUIRED'}
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or [IntPtr]::Size -ne 8) {throw 'LAB_REQUIRES_WINDOWS_POWERSHELL51_X64'}
    $target=[IO.Path]::GetFullPath($Report)
    $repository=[IO.Path]::GetFullPath($root).TrimEnd('\')+'\'
    if ($target.StartsWith($repository,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetExtension($target) -ne '.json') {throw 'LIVE_REPORT_MUST_BE_JSON_OUTSIDE_REPOSITORY'}
    if (Test-Path -LiteralPath $target) {throw 'REPORT_ALREADY_EXISTS'}
    $ancestor=Split-Path -Parent $target
    while ($ancestor) {
        if ((Test-Path -LiteralPath $ancestor) -and ((Get-Item -LiteralPath $ancestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'LIVE_REPORT_REPARSE_PATH_FORBIDDEN'}
        $next=Split-Path -Parent $ancestor
        if ($next -eq $ancestor) {break};$ancestor=$next
    }
    $result=& (Get-Module WinSecAnalyzer) {
        param($helpers,$packageRoot,$mode,$ruleLimit,$timeLimit)
        # Reuse the central administrative check. Automation never opens UAC.
        [void](Initialize-WinSecExecution -NonInteractive -Parameters @{})
        $os=Assert-WinSecWindows11
        . $helpers
        $package=Get-WinSecTechnicalPackage -Root $packageRoot
        $layout=$package.Documents['legacy-layouts.json'].WindowsFirewall
        $capabilities=@{}
        foreach ($name in @('Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallPortFilter','Get-NetFirewallAddressFilter','Get-NetFirewallApplicationFilter','Get-NetFirewallServiceFilter')) {
            $cmd=Get-Command ('NetSecurity\'+$name) -ErrorAction Stop
            $capabilities[$name]=@{module=$cmd.ModuleName;moduleVersion=$cmd.Module.Version.ToString();parameters=@($cmd.Parameters.Keys | Sort-Object);parameterSets=@($cmd.ParameterSets | ForEach-Object {@{name=$_.Name;parameters=@($_.Parameters.Name)}})}
        }
        $trace=$capabilities['Get-NetFirewallRule'].parameters -contains 'TracePolicyStore'
        $knownBySource=@{}
        foreach ($group in $layout.groups) {
            $knownBySource[$group.sourceId]=@{}
            foreach ($property in $package.Catalogs.WindowsFirewall.properties) {
                if ($null -eq $property.admittedValues.known) {continue}
                foreach ($source in $property.sources) {
                    if ($source.definitionId -eq $group.sourceId) {
                        foreach ($field in $source.nativeProperties) {$knownBySource[$group.sourceId][$field]=@($property.admittedValues.known)}
                    }
                }
            }
        }
        $stores=New-Object 'System.Collections.Generic.List[object]'
        $operations=@{fwPorts='Ports';fwAddresses='Addresses';fwApplication='Application';fwService='Service'}
        foreach ($store in @('ActiveStore','PersistentStore')) {
            $statistics=@{};$queryAttempts=0;$useTrace=$trace -and $store -eq 'ActiveStore'
            $filterKeys=@{};$filterKeyCollisions=0;$filterIdentityMissing=0
            foreach ($source in @('fwPorts','fwAddresses','fwApplication','fwService')) {$filterKeys[$source]=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)}
            $process=[Diagnostics.Process]::GetCurrentProcess();$process.Refresh();$memoryBefore=$process.WorkingSet64;$sampledPeak=$memoryBefore
            $watch=[Diagnostics.Stopwatch]::StartNew();$failures=@{};$associations=@{};$profilesObserved=0;$profilesQueryStatus='NOT_RUN';$rulesQueryStatus='NOT_RUN';$rulesObserved=0;$filtersObserved=0;$identityCollisions=0;$identityUnavailable=0;$originsKnown=0;$limitState='WITHIN_LIMIT';$safeBytes=0;$omittedComplex=0
            $ids=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            try {
                try {
                $queryAttempts++
                $profiles=@(Invoke-WinSecFirewallReadOperation -Operation Profiles -PolicyStore $store -Stopwatch $watch -TimeLimitSeconds $timeLimit)
                $profilesQueryStatus='SUCCEEDED';$profilesObserved=$profiles.Count
                $group=@($layout.groups | Where-Object {$_.sourceId -eq 'fwProfiles'})[0]
                $fields=@(Get-WinSecContractNames $group.fields)
                foreach ($profile in $profiles) {
                    Add-WinSecFirewallTypeObservation $statistics 'fwProfiles' $profile $fields $knownBySource.fwProfiles
                    $size=Get-WinSecFirewallPrimitiveSize $profile $fields
                    $safeBytes+=$size.bytes;$omittedComplex+=$size.complexFieldsOmitted
                }
                } catch {$profilesQueryStatus='FAILED';$code='fwProfiles:'+(Get-WinSecFirewallFailureCode $_);if (-not $failures.ContainsKey($code)) {$failures[$code]=0};$failures[$code]++}
                $queryAttempts++
                $rules=@(Invoke-WinSecFirewallReadOperation -Operation Rules -PolicyStore $store -Trace:$useTrace -Stopwatch $watch -TimeLimitSeconds $timeLimit | Select-Object -First ($ruleLimit+1))
                $rulesQueryStatus='SUCCEEDED'
                if ($rules.Count -gt $ruleLimit) {$limitState='ITEM_LIMIT'}
                foreach ($rule in @($rules | Select-Object -First $ruleLimit)) {
                    if ($watch.Elapsed.TotalSeconds -ge $timeLimit) {$limitState='TIME_LIMIT';break}
                    $rulesObserved++
                    $group=@($layout.groups | Where-Object {$_.sourceId -eq 'fwRules'})[0]
                    $fields=@(Get-WinSecContractNames $group.fields)
                    Add-WinSecFirewallTypeObservation $statistics 'fwRules' $rule $fields $knownBySource.fwRules
                    $size=Get-WinSecFirewallPrimitiveSize $rule $fields
                    $safeBytes+=$size.bytes;$omittedComplex+=$size.complexFieldsOmitted
                    $row=@{key=(Get-WinSecFirewallNativeField $rule 'Name');values=@{policyStoreSourceType=(Get-WinSecFirewallNativeField $rule 'PolicyStoreSourceType');policyStoreSource=(Get-WinSecFirewallNativeField $rule 'PolicyStoreSource')}}
                    if ($row.values.policyStoreSourceType -and $row.values.policyStoreSource) {$originsKnown++}
                    if ($row.key) {
                        $id=Get-WinSecEntityId @{runId='LAB_EPHEMERAL';collector='WindowsFirewall'} 'rules' $row @{scopeRef='machine';parameters=@{PolicyStore=$store}}
                        if (-not $ids.Add($id)) {$identityCollisions++}
                    } else {$identityUnavailable++}
                    foreach ($source in @('fwPorts','fwAddresses','fwApplication','fwService')) {
                        $operation=$operations[$source]
                        try {
                            $queryAttempts++
                            $filters=@(Invoke-WinSecFirewallReadOperation -Operation $operation -PolicyStore $store -Rule $rule -Stopwatch $watch -TimeLimitSeconds $timeLimit)
                            $filtersObserved+=$filters.Count
                            $parents=@()
                            if ($filters.Count -eq 1) {$queryAttempts++;$parents=@(Invoke-WinSecFirewallReadOperation -Operation ('Reverse'+$operation) -PolicyStore $store -Filter $filters[0] -Trace:$useTrace -Stopwatch $watch -TimeLimitSeconds $timeLimit)}
                            $outcome=Get-WinSecFirewallAssociationResult -Rule $rule -Filters $filters -Parents $parents
                            if (-not $associations.ContainsKey($outcome)) {$associations[$outcome]=0};$associations[$outcome]++
                            $group=@($layout.groups | Where-Object {$_.sourceId -eq $source})[0]
                            $fields=@(Get-WinSecContractNames $group.fields)
                            foreach ($filter in $filters) {
                                $nativeId=Get-WinSecFirewallNativeField $filter 'InstanceID'
                                if (-not $nativeId) {$filterIdentityMissing++}
                                elseif (-not $filterKeys[$source].Add([string]$nativeId)) {$filterKeyCollisions++}
                                Add-WinSecFirewallTypeObservation $statistics $source $filter $fields $knownBySource[$source]
                                $size=Get-WinSecFirewallPrimitiveSize $filter $fields
                                $safeBytes+=$size.bytes;$omittedComplex+=$size.complexFieldsOmitted
                            }
                        } catch {$code=$source+':'+(Get-WinSecFirewallFailureCode $_);if (-not $failures.ContainsKey($code)) {$failures[$code]=0};$failures[$code]++}
                    }
                    $process.Refresh();$sampledPeak=[Math]::Max($sampledPeak,$process.WorkingSet64)
                }
            } catch {$rulesQueryStatus='FAILED';$code='fwRules:'+(Get-WinSecFirewallFailureCode $_);if (-not $failures.ContainsKey($code)) {$failures[$code]=0};$failures[$code]++}
            if ($watch.Elapsed.TotalSeconds -ge $timeLimit) {$limitState='TIME_LIMIT'}
            $watch.Stop();$process.Refresh()
            $uniqueFilters=@{};foreach ($source in $filterKeys.Keys) {$uniqueFilters[$source]=$filterKeys[$source].Count}
            $status='COMPLETED'
            if ($limitState -ne 'WITHIN_LIMIT' -or $failures.Count -gt 0 -or $identityCollisions -gt 0 -or $identityUnavailable -gt 0 -or $filterKeyCollisions -gt 0 -or $filterIdentityMissing -gt 0 -or $omittedComplex -gt 0 -or @($associations.Keys | Where-Object {$_ -ne 'API_ASSOCIATION_CONFIRMED'}).Count -gt 0) {$status='PARTIAL'}
            if ($profilesQueryStatus -eq 'FAILED' -and $rulesQueryStatus -eq 'FAILED') {$status='ERROR'}
            [void]$stores.Add(@{policyStore=$store;mode=$mode;status=$status;sampleLimit=$ruleLimit;tracePolicyStore=$useTrace;nativeQueryAttempts=$queryAttempts;nativeTypeObservations=$statistics;profilesQueryStatus=$profilesQueryStatus;rulesQueryStatus=$rulesQueryStatus;profilesObserved=$profilesObserved;rulesObserved=$rulesObserved;filtersObserved=$filtersObserved;uniqueFiltersObserved=$uniqueFilters;filterKeyCollisions=$filterKeyCollisions;filterIdentityMissing=$filterIdentityMissing;totalRulesKnown=$null;originsReported=$originsKnown;identityCollisions=$identityCollisions;identityUnavailable=$identityUnavailable;associations=$associations;failures=$failures;limitState=$limitState;elapsedMs=$watch.Elapsed.TotalMilliseconds;workingSetBeforeBytes=$memoryBefore;workingSetAfterBytes=$process.WorkingSet64;sampledPeakWorkingSetBytes=$sampledPeak;estimatedAllowlistedLegacyJsonBytes=$safeBytes;complexFieldsOmittedFromEstimate=$omittedComplex;canonicalCaptureBytes=$null})
        }
        return @{reportKind='FIREWALL_LAB_AGGREGATE';liveQueriesPerformed=$true;windowsValidatedPromotion=$false;writerActivated=$false;packageDigest=$package.Digest;powerShell=@{version=$PSVersionTable.PSVersion.ToString();edition=$PSVersionTable.PSEdition;processBitness=([IntPtr]::Size*8)};os=@{edition=$os.Edition;build=$os.Build;ubr=$os.UBR;displayVersion=$os.DisplayVersion;architecture=$os.Arch;installationType=$os.InstallationType;status=$os.Status;warningCount=@($os.Warnings).Count};elevated=$true;capabilities=$capabilities;measurements=@($stores.ToArray());limitations=@('Rule counts are observed bounded samples, not whole-host totals.','Timeout is cooperative between provider calls, not a hard cancellation.','Byte estimate sums primitive allowlisted legacy records in memory; it is not a measured canonical capture.','Process memory is sampled, not a continuously observed peak.','No rule names, addresses, program paths, IDs or policy-source values are exported.','Known enum tokens are counted; other representations are counted without exporting their values. Flag combinations require interpretation.')}
    } (Join-Path $PSScriptRoot 'FirewallValidation.Helpers.ps1') $PackageRoot $Mode $RuleLimit $TimeLimitSeconds
    $parent=Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $parent)) {[void](New-Item -ItemType Directory -Path $parent)}
    $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $result -Depth 35)+[Environment]::NewLine)
    $stream=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
    Write-Output 'Aggregate lab report created; no snapshot or canonical evidence written.'
} catch {
    $code=& (Get-Module WinSecAnalyzer) {param($failure) Get-WinSecExecutionExitCode $failure} $_
    [Console]::Error.WriteLine($_.Exception.Message)
    exit $code
}
