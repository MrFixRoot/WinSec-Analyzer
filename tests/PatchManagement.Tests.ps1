# Patch Management fixtures use only synthetic local providers.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        function Assert-Patch {
            param([bool]$Condition,[string]$Case)
            if (-not $Condition) { throw ('FAIL: '+$Case) }
            $script:patchChecks++
        }
        function Assert-PatchStatus {
            param($Payload,[string]$State,[int]$Warnings,[string]$Case)
            Assert-Patch ($Payload.status -ceq $State -and $Payload.warnings.Count -eq $Warnings -and
                (ConvertTo-Json $Payload -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') $Case
        }
        $script:patchChecks=0
        $script:patchFailures=@()
        $script:patchAbsent=@('cbsReboot')
        $script:patchKeys=@{
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'='wuPolicy'
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'='auPolicy'
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'='wuReboot'
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'='cbsReboot'
            'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'='fileRename'
        }
        $script:patchRegistry=@{
            wuPolicy=[pscustomobject]@{
                WUServer='https://SYNTHETIC_PRIVATE_WSUS.invalid'; WUStatusServer='https://SYNTHETIC_PRIVATE_STATUS.invalid'
                TargetReleaseVersion=1; TargetReleaseVersionInfo='25H2'; Unlisted='SYNTHETIC_PRIVATE_POLICY_VALUE'
            }
            auPolicy=[pscustomobject]@{AUOptions=4; UseWUServer=0; Unlisted='SYNTHETIC_PRIVATE_AU_VALUE'}
            fileRename=[pscustomobject]@{PendingFileRenameOperations=[string[]]@('C:\SYNTHETIC_PRIVATE_SOURCE','')}
        }
        function Test-Path {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$LiteralPath)
            $key=$script:patchKeys[$LiteralPath]
            if ($key -notin @('wuPolicy','auPolicy','wuReboot','cbsReboot')) { throw 'Unexpected registry existence probe.' }
            if ($key -in $script:patchFailures) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_REGISTRY_PROBE'
                return
            }
            return ($key -notin $script:patchAbsent)
        }
        function Get-ItemProperty {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$LiteralPath)
            $key=$script:patchKeys[$LiteralPath]
            if (-not $key -or -not $script:patchRegistry.ContainsKey($key) -or $key -in $script:patchAbsent) { throw 'Unexpected registry read.' }
            if ($key -in $script:patchFailures) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_REGISTRY_READ'
                return
            }
            return $script:patchRegistry[$key]
        }
        function Get-Service {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$Name)
            if ($Name -cnotin @('wuauserv','UsoSvc','BITS')) { throw 'Unexpected update service.' }
            if ($Name -in $script:patchFailures) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_SERVICE_ERROR'
                return
            }
            [pscustomobject]@{Name=$Name;Status='Stopped';StartType='Manual';BinaryPathName='SYNTHETIC_PRIVATE_SERVICE_PATH'}
        }
        $script:patchHotfixMode='PRESENT'
        function Get-HotFix {
            [CmdletBinding()]param()
            if ($script:patchHotfixMode -in @('BAD_ROW','BAD_ROW_ONLY')) {
                $broken=[pscustomobject]@{Description='Synthetic bad row'}
                $broken | Add-Member -MemberType ScriptProperty -Name HotFixID -Value { throw 'SYNTHETIC_PRIVATE_QFE_PROPERTY' }
                $broken
            }
            if ($script:patchHotfixMode -in @('PRESENT','PARTIAL','BAD_ROW','DATE_VARIANTS')) {
                [pscustomobject]@{
                    HotFixID='KB0000001';Description='Security Update';InstalledOn=[datetime]'2026-01-01T12:00:00Z'
                    InstalledBy='SYNTHETIC_QFE_ACCOUNT';Caption='SYNTHETIC_PRIVATE_QFE_EXTRA'
                }
            }
            if ($script:patchHotfixMode -eq 'DATE_VARIANTS') {
                foreach ($number in 2..5) {
                    $record=[pscustomobject]@{HotFixID=('KB000000'+$number);Description='Update';
                        InstalledBy='SYNTHETIC_QFE_ACCOUNT';Caption='SYNTHETIC_PRIVATE_QFE_EXTRA'}
                    if ($number -eq 3) {
                        $record | Add-Member -NotePropertyName InstalledOn -NotePropertyValue $null
                    } elseif ($number -ge 4) {
                        $record | Add-Member -MemberType ScriptProperty -Name InstalledOn -Value { throw 'SYNTHETIC_PRIVATE_QFE_INSTALLED_ON' }
                    }
                    $record
                }
            }
            if ($script:patchHotfixMode -in @('PARTIAL','DENIED')) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_QFE_ERROR'
            }
        }

        $catalog=@(Get-WinSecCatalog | Where-Object {$_.domain -ceq 'PatchManagement'})
        Assert-Patch (($catalog.id -join '|') -ceq 'WindowsUpdate|InstalledHotfixes|PendingReboot') 'PATCH_CATALOG'
        $allowed=@('Test-Path','Get-ItemProperty','Get-WinSecRegistryValues','Get-Service','Get-HotFix',
            'Select-WinSecProperties','New-Object','Where-Object','Select-Object','ForEach-Object','New-WinSecPayload')
        foreach ($collector in $catalog) {
            $tokens=$null
            $errors=$null
            $path=Join-Path $script:WinSecRoot ('src/collectors/PatchManagement/'+$collector.id+'.ps1')
            $ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
            $unexpected=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true) |
                Where-Object {$_.GetCommandName() -notin $allowed})
            Assert-Patch ($errors.Count -eq 0 -and $unexpected.Count -eq 0) ('LOCAL_READ_ONLY_COMMANDS_'+$collector.id)
            $payload=& $collector.function -ErrorAction Stop
            Assert-PatchStatus $payload 'COMPLETED' 0 ('HEALTHY_COLLECTOR_'+$collector.id)
            Assert-Patch (($payload.sources -join '|') -ceq ($collector.sources -join '|')) ('SOURCE_METADATA_'+$collector.id)
        }

        $pending=Get-WinSecPendingRebootEvidence
        Assert-Patch ($pending.data.indicators.windowsUpdateRebootRequired -ceq $true -and
            $pending.data.indicators.componentBasedServicingRebootPending -ceq $false -and
            $pending.data.indicators.pendingFileRenameOperations -ceq $true -and
            @($pending.data.indicators.Values | Where-Object {$_ -isnot [bool]}).Count -eq 0) 'REBOOT_BOOLEAN_ONLY_SIGNALS'
        foreach ($record in @([pscustomobject]@{},[pscustomobject]@{PendingFileRenameOperations=$null},[pscustomobject]@{PendingFileRenameOperations=@()})) {
            $script:patchRegistry.fileRename=$record
            $pending=Get-WinSecPendingRebootEvidence
            Assert-Patch ($pending.status -ceq 'COMPLETED' -and $pending.data.indicators.pendingFileRenameOperations -ceq $false) 'ABSENT_NULL_OR_EMPTY_RENAME_QUEUE'
        }
        foreach ($record in @([pscustomobject]@{PendingFileRenameOperations='SYNTHETIC_PRIVATE_UNEXPECTED_SCALAR'},
                [pscustomobject]@{PendingFileRenameOperations=[string[]]@('','')})) {
            $script:patchRegistry.fileRename=$record
            $pending=Get-WinSecPendingRebootEvidence
            Assert-PatchStatus $pending 'PARTIAL' 1 'MALFORMED_FILE_RENAME_QUEUE'
            Assert-Patch (-not $pending.data.indicators.Contains('pendingFileRenameOperations')) 'MALFORMED_QUEUE_IS_UNKNOWN'
        }
        $script:patchRegistry.fileRename=[pscustomobject]@{}
        $script:patchFailures=@('fileRename')
        $pending=Get-WinSecPendingRebootEvidence
        Assert-PatchStatus $pending 'PARTIAL' 1 'SESSION_MANAGER_DENIED'
        Assert-Patch ($pending.data.indicators.Count -eq 2 -and $pending.data.indicators.windowsUpdateRebootRequired -ceq $true -and
            $pending.data.indicators.componentBasedServicingRebootPending -ceq $false) 'SESSION_FAILURE_PRESERVES_OBSERVED_FLAGS'
        $script:patchFailures=@('wuReboot')
        $pending=Get-WinSecPendingRebootEvidence
        Assert-PatchStatus $pending 'PARTIAL' 1 'UPDATE_REBOOT_PROBE_DENIED'
        Assert-Patch (-not $pending.data.indicators.Contains('windowsUpdateRebootRequired') -and
            $pending.data.indicators.componentBasedServicingRebootPending -ceq $false -and
            $pending.data.indicators.pendingFileRenameOperations -ceq $false) 'PROBE_ERROR_DISTINCT_FROM_ABSENCE'
        $script:patchFailures=@('wuReboot','cbsReboot','fileRename')
        $pending=Get-WinSecPendingRebootEvidence
        Assert-PatchStatus $pending 'ERROR' 3 'REBOOT_ALL_DENIED'
        Assert-Patch (-not $pending.data.Contains('indicators')) 'ALL_UNKNOWN_DOES_NOT_PUBLISH_INDICATORS'

        $script:patchFailures=@()
        $update=Get-WinSecWindowsUpdateEvidence
        Assert-Patch ($update.data.policy.values.WUServer -ceq '[REDACTED_ENDPOINT]' -and
            $update.data.policy.values.WUStatusServer -ceq '[REDACTED_ENDPOINT]' -and $update.data.policy.values.TargetReleaseVersionInfo -ceq '25H2' -and
            $update.data.auPolicy.values.UseWUServer -eq 0 -and $update.data.wuauserv.Status -ceq 'Stopped') 'WU_PROJECTION_REDACTION_AND_SERVICE_STATE'
        foreach ($case in @(@('wuPolicy','policy','auPolicy'),@('auPolicy','auPolicy','policy'))) {
            $script:patchFailures=@($case[0],'BITS')
            $update=Get-WinSecWindowsUpdateEvidence
            Assert-PatchStatus $update 'PARTIAL' 2 ('WU_SCOPE_AND_BITS_DENIED_'+$case[0])
            Assert-Patch (-not $update.data.Contains($case[1]) -and $update.data.Contains($case[2]) -and
                -not $update.data.Contains('BITS') -and $update.data.wuauserv.Name -ceq 'wuauserv' -and $update.data.UsoSvc.Name -ceq 'UsoSvc') ('WU_OTHER_SCOPES_PRESERVED_'+$case[0])
        }
        $script:patchFailures=@('wuauserv','UsoSvc','BITS')
        $script:patchAbsent=@('wuPolicy','auPolicy')
        $update=Get-WinSecWindowsUpdateEvidence
        Assert-PatchStatus $update 'PARTIAL' 3 'WU_ABSENT_POLICIES_ARE_VALID_OBSERVATIONS'
        Assert-Patch ($update.data.policy.exists -ceq $false -and $update.data.auPolicy.values.Count -eq 0) 'WU_ABSENT_POLICY_SHAPE'
        $script:patchAbsent=@()
        $script:patchFailures+=@('wuPolicy','auPolicy')
        Assert-PatchStatus (Get-WinSecWindowsUpdateEvidence) 'ERROR' 5 'WU_ALL_DENIED'

        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-Patch ($hotfixes.data.hotfixes -is [array] -and $hotfixes.data.hotfixes.Count -eq 1 -and
            ($hotfixes.data.hotfixes[0].Keys -join '|') -ceq 'HotFixID|Description|InstalledOn|InstalledBy' -and
            $hotfixes.data.hotfixes[0].HotFixID -ceq 'KB0000001' -and $hotfixes.data.notice -match 'Get-HotFix') 'QFE_ALLOWLIST_ARRAY_AND_SCOPE'
        $script:patchHotfixMode='DATE_VARIANTS'
        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-PatchStatus $hotfixes 'PARTIAL' 1 'QFE_DATE_GETTER_FAILURE_IS_PARTIAL'
        $hotfixRows=$hotfixes.data.hotfixes
        Assert-Patch ($hotfixRows -is [array] -and
            ($hotfixRows.HotFixID -join '|') -ceq 'KB0000001|KB0000002|KB0000003|KB0000004|KB0000005' -and
            $hotfixRows[3].Description -ceq 'Update' -and $hotfixRows[3].InstalledBy -ceq 'SYNTHETIC_QFE_ACCOUNT' -and
            $hotfixRows[4].Description -ceq 'Update' -and $hotfixRows[4].InstalledBy -ceq 'SYNTHETIC_QFE_ACCOUNT') 'QFE_DATE_GETTER_FAILURE_PRESERVES_ROWS_AND_METADATA'
        Assert-Patch ($hotfixRows[0].InstalledOn -ceq '2026-01-01T12:00:00.0000000Z' -and
            -not $hotfixRows[1].Contains('InstalledOn') -and $hotfixRows[2].Contains('InstalledOn') -and
            $null -eq $hotfixRows[2].InstalledOn -and -not $hotfixRows[3].Contains('InstalledOn') -and
            -not $hotfixRows[4].Contains('InstalledOn')) 'QFE_DATE_VALUE_NULL_AND_MISSING'
        Assert-Patch ($hotfixes.warnings[0] -ceq 'Hotfix InstalledOn unavailable on 2 row(s).') 'QFE_DATE_GETTER_FAILURE_USES_ONE_AGGREGATE_WARNING'
        $script:patchHotfixMode='EMPTY'
        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-PatchStatus $hotfixes 'COMPLETED' 0 'QFE_EMPTY_SUCCESS'
        Assert-Patch ($hotfixes.data.hotfixes -is [array] -and $hotfixes.data.hotfixes.Count -eq 0) 'QFE_EMPTY_ARRAY'
        $script:patchHotfixMode='DENIED'
        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-PatchStatus $hotfixes 'ERROR' 1 'QFE_DENIED'
        Assert-Patch (-not $hotfixes.data.Contains('hotfixes')) 'QFE_FAILURE_DISTINCT_FROM_EMPTY_SUCCESS'
        $script:patchHotfixMode='PARTIAL'
        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-PatchStatus $hotfixes 'PARTIAL' 1 'QFE_INTERRUPTED'
        Assert-Patch ($hotfixes.data.hotfixes -is [array] -and $hotfixes.data.hotfixes.Count -eq 1 -and
            $hotfixes.data.hotfixes[0].HotFixID -ceq 'KB0000001') 'QFE_ROWS_SURVIVE_INTERRUPTED_ENUMERATION'
        $script:patchHotfixMode='BAD_ROW'
        $hotfixes=Get-WinSecInstalledHotfixesEvidence
        Assert-PatchStatus $hotfixes 'PARTIAL' 1 'QFE_PROPERTY_ACCESS_FAILED'
        Assert-Patch ($hotfixes.data.hotfixes.Count -eq 1 -and $hotfixes.data.hotfixes[0].HotFixID -ceq 'KB0000001') 'QFE_GOOD_ROW_AFTER_BAD_ROW'
        $script:patchHotfixMode='BAD_ROW_ONLY'
        Assert-PatchStatus (Get-WinSecInstalledHotfixesEvidence) 'ERROR' 1 'QFE_NO_READABLE_ROWS'
        $script:patchChecks
    }
    Write-Output ('PASS: '+$count+' Patch Management synthetic assertions.')
} finally {
    Remove-Module WinSecAnalyzer -Force
}
