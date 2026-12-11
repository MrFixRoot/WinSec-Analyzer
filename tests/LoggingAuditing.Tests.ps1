# Exercise the logging and auditing collectors with synthetic local providers.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$previousExitCode=Get-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
$hadExitCode=$null -ne $previousExitCode
$savedExitCode=if ($hadExitCode) { $previousExitCode.Value }
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        function Assert-LoggingFixture {
            param([bool]$Condition,[string]$Name)
            if (-not $Condition) { throw ('FAIL: '+$Name) }
            $script:loggingChecks++
        }
        $script:loggingChecks=0
        $script:loggingCalls=New-Object 'Collections.Generic.List[string]'
        $script:loggingMode='SUCCESS'
        $script:auditCsv=@(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting',
            'SYNTHETIC,System,Logon,{00000000-0000-0000-0000-000000000001},Success,'
        )
        function auditpol.exe {
            if (($args -join '|') -cne '/get|/category:*|/r') { throw 'Unexpected auditpol invocation.' }
            $script:loggingCalls.Add('AUDITPOL')
            if ($script:loggingMode -eq 'AUDIT_MISSING_EXE') {
                throw [System.Management.Automation.CommandNotFoundException]::new('SYNTHETIC_PRIVATE_AUDIT_PATH')
            }
            if ($script:loggingMode -in @('AUDIT_PARTIAL','AUDIT_STDERR_ONLY','AUDIT_NONZERO')) { $global:LASTEXITCODE=5 }
            else { $global:LASTEXITCODE=0 }
            if ($script:loggingMode -in @('AUDIT_PARTIAL','AUDIT_STDERR_ONLY','AUDIT_STDERR_SUCCESS')) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_STDERR'
            }
            if ($script:loggingMode -eq 'AUDIT_BLANK') { return '   ' }
            if ($script:loggingMode -ne 'AUDIT_STDERR_ONLY') { $script:auditCsv }
        }

        $script:logChannels=@(
            'Security','System','Application','Windows PowerShell','Microsoft-Windows-PowerShell/Operational',
            'Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Sysmon/Operational',
            'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
        )
        function Get-WinEvent {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$ListLog)
            if ($ListLog -cnotin $script:logChannels) { throw 'Unexpected event channel.' }
            $script:loggingCalls.Add($ListLog)
            if ($script:loggingMode -eq 'LOG_DENIED' -or ($script:loggingMode -eq 'LOG_OPTIONAL_ABSENT' -and $ListLog -like '*Sysmon*')) {
                $category=if ($script:loggingMode -eq 'LOG_DENIED') { 'PermissionDenied' } else { 'ObjectNotFound' }
                Write-Error -Category $category -Message 'SYNTHETIC_PRIVATE_CHANNEL_ERROR'
                return
            }
            if ($script:loggingMode -eq 'LOG_NULL' -and $ListLog -eq 'System') { return $null }
            $recordCount=if ($ListLog -eq 'Security') { [long]0 } else { $null }
            $returnedName=if ($script:loggingMode -eq 'LOG_MISMATCH' -and $ListLog -eq 'System') { 'SYNTHETIC_PRIVATE_CHANNEL_NAME' } else { $ListLog }
            [pscustomobject]@{
                LogName=$returnedName;IsEnabled=$ListLog -eq 'Security';MaximumSizeInBytes=[long]34359738368
                RecordCount=$recordCount;LogMode='Circular';LogType='Administrative';IsClassicLog=$false
                Message='SYNTHETIC_PRIVATE_EVENT';UserId='SYNTHETIC_PRIVATE_USER';LogFilePath='SYNTHETIC_PRIVATE_LOG_PATH'
            }
        }

        $script:policyPaths=@{}
        foreach ($hive in @('HKLM:','HKCU:')) {
            foreach ($policy in @('ScriptBlockLogging','ModuleLogging','Transcription')) {
                $script:policyPaths[$hive+'\SOFTWARE\Policies\Microsoft\Windows\PowerShell\'+$policy]=$hive+'_'+$policy
            }
        }
        $script:expectedPolicyKeys=@(
            'HKLM:_ScriptBlockLogging','HKLM:_ModuleLogging','HKLM:_Transcription',
            'HKCU:_ScriptBlockLogging','HKCU:_ModuleLogging','HKCU:_Transcription'
        )
        function Test-Path {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$LiteralPath)
            if (-not $script:policyPaths.ContainsKey($LiteralPath)) { throw 'Unexpected logging policy key.' }
            $key=$script:policyPaths[$LiteralPath]
            $script:loggingCalls.Add('PROBE_'+$key)
            if ($script:loggingMode -eq 'REG_DENIED') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_KEY_PROBE'
            }
            return $key -cne 'HKCU:_ModuleLogging'
        }
        function Get-ItemProperty {
            [CmdletBinding()]param([Parameter(Mandatory)][string]$LiteralPath)
            if (-not $script:policyPaths.ContainsKey($LiteralPath)) { throw 'Unexpected logging policy query.' }
            $key=$script:policyPaths[$LiteralPath]
            $script:loggingCalls.Add('READ_'+$key)
            if ($script:loggingMode -eq 'REG_READ_DENIED' -and $key -eq 'HKLM:_Transcription') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_KEY_READ'
            }
            $record=@{OutputDirectory='SYNTHETIC_PRIVATE_DIRECTORY';ScriptBlockText='SYNTHETIC_PRIVATE_SCRIPT'}
            switch -CaseSensitive ($key) {
                'HKLM:_ScriptBlockLogging' { $record.EnableScriptBlockLogging=[int]0 }
                'HKCU:_ScriptBlockLogging' { $record.EnableScriptBlockLogging=[int]1 }
                'HKLM:_ModuleLogging' { $record.EnableModuleLogging=$null }
                'HKLM:_Transcription' { $record.EnableTranscripting=$false }
                'HKCU:_Transcription' { $record.EnableInvocationHeader=$true }
                default { throw 'The absent logging key must not be read.' }
            }
            [pscustomobject]$record
        }

        $catalog=@(Get-WinSecCatalog | Where-Object {$_.domain -ceq 'LoggingAuditing'})
        $allowedCommands=@('auditpol.exe','Get-WinEvent','Get-WinSecRegistryValues','Select-WinSecProperties',
            'New-Object','Where-Object','ForEach-Object','New-WinSecPayload')
        Assert-LoggingFixture ($catalog.Count -eq 3) 'THREE_LOGGING_COLLECTORS'
        foreach ($collector in $catalog) {
            $tokens=$null
            $errors=$null
            $path=Join-Path $script:WinSecRoot ('src/collectors/LoggingAuditing/'+$collector.id+'.ps1')
            $ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
            $unexpected=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true) |
                Where-Object {$_.GetCommandName() -notin $allowedCommands})
            Assert-LoggingFixture ($errors.Count -eq 0 -and $unexpected.Count -eq 0) ('MOCKED_READ_ONLY_SOURCES_'+$collector.id)
            $payload=& $collector.function -ErrorAction Stop
            Assert-LoggingFixture ($payload.status -ceq 'COMPLETED' -and $payload.warnings.Count -eq 0 -and
                ($payload.sources -join '|') -ceq ($collector.sources -join '|') -and
                (ConvertTo-Json $payload -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') ('SUCCESS_AND_ALLOWLIST_'+$collector.id)
        }

        $script:loggingCalls.Clear()
        $english=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
        Assert-LoggingFixture ($english.data.exitCode -eq 0 -and ($english.data.csvOutput -join "`n") -ceq ($script:auditCsv -join "`n") -and
            ($script:loggingCalls -join '|') -ceq 'AUDITPOL') 'AUDIT_CSV_AND_EXIT_CODE'
        $script:auditCsv=@(
            ('Nombre de equipo,Destino de directiva,Subcategor'+[char]0x00ED+'a,GUID,Configuraci'+[char]0x00F3+'n de inclusi'+[char]0x00F3+'n'),
            ('SYNTHETIC,Sistema,"Inicio de sesi'+[char]0x00F3+'n, prueba",{00000000-0000-0000-0000-000000000001},Correcto')
        )
        $script:loggingMode='AUDIT_PARTIAL'
        $partial=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
        Assert-LoggingFixture ($partial.status -ceq 'PARTIAL' -and $partial.data.exitCode -eq 5 -and
            $partial.data.csvOutput -is [array] -and ($partial.data.csvOutput -join "`n") -ceq ($script:auditCsv -join "`n") -and
            $partial.warnings.Count -ge 2 -and (ConvertTo-Json $partial -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'LOCALIZED_CSV_SURVIVES_NONZERO_EXIT_AND_STDERR'
        $script:loggingMode='AUDIT_STDERR_SUCCESS'
        $warned=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
        Assert-LoggingFixture ($warned.status -ceq 'PARTIAL' -and $warned.data.exitCode -eq 0 -and
            $warned.warnings.Count -gt 0 -and (ConvertTo-Json $warned -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'STDERR_WARNING_WITH_ZERO_EXIT'
        $script:loggingMode='AUDIT_NONZERO'
        $nonzero=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
        Assert-LoggingFixture ($nonzero.status -ceq 'PARTIAL' -and $nonzero.data.exitCode -eq 5 -and
            $nonzero.warnings.Count -eq 1 -and ($nonzero.data.csvOutput -join "`n") -ceq ($script:auditCsv -join "`n")) 'NONZERO_EXIT_WITHOUT_STDERR'
        foreach ($mode in @('AUDIT_STDERR_ONLY','AUDIT_BLANK')) {
            $script:loggingMode=$mode
            $unknown=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
            Assert-LoggingFixture ($unknown.status -ceq 'ERROR' -and $unknown.data.Contains('exitCode') -and
                $unknown.warnings.Count -gt 0 -and (ConvertTo-Json $unknown -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') ('AUDIT_NO_USEFUL_STDOUT_'+$mode)
        }
        $script:loggingMode='AUDIT_MISSING_EXE'
        $global:LASTEXITCODE=73
        $missing=Get-WinSecAuditPolicyEvidence -ErrorAction Stop
        Assert-LoggingFixture ($missing.status -ceq 'ERROR' -and -not $missing.data.Contains('exitCode') -and
            $missing.warnings.Count -gt 0 -and (ConvertTo-Json $missing -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'AUDIT_MISSING_EXE_DOES_NOT_REUSE_STALE_EXIT_CODE'

        $script:loggingMode='SUCCESS'
        $script:loggingCalls.Clear()
        $logs=Get-WinSecEventLogConfigurationEvidence -ErrorAction Stop
        Assert-LoggingFixture (($script:loggingCalls -join '|') -ceq ($script:logChannels -join '|') -and
            $logs.data.logs.Count -eq $script:logChannels.Count -and $logs.data.logs[0].RecordCount -is [long] -and
            $logs.data.logs[0].RecordCount -eq 0 -and $null -eq $logs.data.logs[1].RecordCount -and
            $logs.data.logs[0].MaximumSizeInBytes -eq 34359738368 -and $logs.data.logs[0].LogMode -ceq 'Circular' -and
            $logs.data.logs[1].IsEnabled -eq $false) 'LOG_CHANNELS_AND_RETENTION_METADATA'
        $script:loggingMode='LOG_OPTIONAL_ABSENT'
        $optional=Get-WinSecEventLogConfigurationEvidence -ErrorAction Stop
        Assert-LoggingFixture ($optional.status -ceq 'PARTIAL' -and $optional.data.logs.Count -eq 7 -and
            ($optional.warnings -join '|') -match 'Sysmon.*ObjectNotFound' -and
            (ConvertTo-Json $optional -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'OPTIONAL_CHANNEL_ABSENT_WITH_SAFE_DIAGNOSTIC'
        $script:loggingMode='LOG_NULL'
        $missingLog=Get-WinSecEventLogConfigurationEvidence -ErrorAction Stop
        Assert-LoggingFixture ($missingLog.status -ceq 'PARTIAL' -and $missingLog.data.logs.Count -eq 7 -and
            $missingLog.warnings.Count -eq 1) 'NO_CHANNEL_RECORD_IS_NOT_USABLE_METADATA'
        $script:loggingMode='LOG_MISMATCH'
        $wrongLog=Get-WinSecEventLogConfigurationEvidence -ErrorAction Stop
        Assert-LoggingFixture ($wrongLog.status -ceq 'PARTIAL' -and $wrongLog.data.logs.Count -eq 7 -and
            ($wrongLog.warnings -join '|') -match 'Event log System:' -and
            (ConvertTo-Json $wrongLog -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'MISMATCHED_CHANNEL_RECORD_IS_NOT_PERSISTED'
        $script:loggingMode='LOG_DENIED'
        $deniedLogs=Get-WinSecEventLogConfigurationEvidence -ErrorAction Stop
        Assert-LoggingFixture ($deniedLogs.status -ceq 'ERROR' -and $deniedLogs.data.logs -is [array] -and
            $deniedLogs.data.logs.Count -eq 0 -and $deniedLogs.warnings.Count -eq $script:logChannels.Count -and
            (ConvertTo-Json $deniedLogs -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'ALL_CHANNELS_DENIED_IS_ERROR'

        $script:loggingMode='SUCCESS'
        $script:loggingCalls.Clear()
        $policy=Get-WinSecPowerShellLoggingEvidence -ErrorAction Stop
        $expectedCalls=@(foreach ($key in $script:expectedPolicyKeys) {
            'PROBE_'+$key
            if ($key -cne 'HKCU:_ModuleLogging') { 'READ_'+$key }
        })
        $machineFlag=$policy.data['HKLM:_ScriptBlockLogging']
        $userFlag=$policy.data['HKCU:_ScriptBlockLogging']
        $machineModule=$policy.data['HKLM:_ModuleLogging']
        $absentModule=$policy.data['HKCU:_ModuleLogging']
        Assert-LoggingFixture (($script:loggingCalls -join '|') -ceq ($expectedCalls -join '|') -and
            ($policy.data.Keys -join '|') -ceq ($script:expectedPolicyKeys -join '|') -and
            $machineFlag.values.EnableScriptBlockLogging -is [int] -and $machineFlag.values.EnableScriptBlockLogging -eq 0 -and
            $userFlag.values.EnableScriptBlockLogging -eq 1 -and
            $machineModule.values.Contains('EnableModuleLogging') -and $null -eq $machineModule.values.EnableModuleLogging -and
            -not $absentModule.exists -and $absentModule.values.Count -eq 0 -and
            $policy.data['HKLM:_Transcription'].values.EnableTranscripting -eq $false) 'SEPARATE_HIVES_AND_DISTINCT_ABSENCE_NULL_ZERO_FALSE'
        $script:loggingMode='REG_READ_DENIED'
        $partialPolicy=Get-WinSecPowerShellLoggingEvidence -ErrorAction Stop
        Assert-LoggingFixture ($partialPolicy.status -ceq 'PARTIAL' -and $partialPolicy.data.Count -eq 5 -and
            -not $partialPolicy.data.Contains('HKLM:_Transcription') -and $partialPolicy.data.Contains('HKCU:_Transcription') -and
            ($partialPolicy.warnings -join '|') -match 'HKLM:.*Transcription.*PermissionDenied' -and
            (ConvertTo-Json $partialPolicy -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'HIVE_FAILURE_PRESERVES_OTHER_SOURCES'
        $script:loggingMode='REG_DENIED'
        $deniedPolicy=Get-WinSecPowerShellLoggingEvidence -ErrorAction Stop
        Assert-LoggingFixture ($deniedPolicy.status -ceq 'ERROR' -and $deniedPolicy.data.Count -eq 0 -and
            $deniedPolicy.warnings.Count -eq $script:expectedPolicyKeys.Count -and
            (ConvertTo-Json $deniedPolicy -Depth 10 -Compress) -notmatch 'SYNTHETIC_PRIVATE_') 'ALL_REGISTRY_PROBES_DENIED_IS_ERROR'
        $script:loggingChecks
    }
    Write-Output ('PASS: '+$count+' Logging & Auditing synthetic assertions.')
} finally {
    Remove-Module WinSecAnalyzer -Force
    if ($hadExitCode) { $global:LASTEXITCODE=$savedExitCode }
    else { Remove-Variable -Name LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
}
