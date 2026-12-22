# Exercise the Identity & Access collectors with simulated local providers.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'WinSecAnalyzer.psm1') -Force -DisableNameChecking
try {
    $count=& (Get-Module WinSecAnalyzer) {
        function Assert-IdentityFixture {
            param([bool]$Condition,[string]$Name)
            if (-not $Condition) { throw ('FAIL: '+$Name) }
            $script:identityChecks++
        }
        $script:identityChecks=0
        $guestSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1000-1001-1002-501')
        $userSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-21-1000-1001-1002-1100')
        $adminSid=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $script:identityUsers=@(
            [pscustomobject]@{Name='VisitanteRenombrada';SID=$guestSid;Enabled=$false;PasswordRequired=$false;LastLogon=$null;PasswordExpires=$null},
            [pscustomobject]@{Name='Guest';SID=$userSid;Enabled=$true;PasswordHash='SYNTHETIC_PRIVATE_HASH'},
            [pscustomobject]@{Name='SyntheticWrongAuthority';SID='S-1-5-32-501';Enabled=$true}
        )
        $script:identityGroups=@(
            [pscustomobject]@{Name='AdministradoresRenombrados';SID=$adminSid},
            [pscustomobject]@{Name='SYNTHETIC_PRIVATE_FAILED_GROUP';SID='S-1-5-32-545'}
        )
        $script:identityMode='SUCCESS'
        $script:identityMemberCalls=New-Object 'Collections.Generic.List[string]'
        $script:identityTempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
        $script:identityArtifactPaths=New-Object 'Collections.Generic.List[string]'
        $localizedLine='Longueur minimale du mot de passe : 12'

        function Get-LocalUser {
            [CmdletBinding()]param()
            if ($script:identityMode -eq 'DENIED') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL'
            }
            if ($script:identityMode -ne 'EMPTY') { return $script:identityUsers }
        }
        function Get-LocalGroup {
            [CmdletBinding()]param([string]$SID)
            if ($script:identityMode -eq 'DENIED') {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL'
            }
            if ($SID) {
                if ($SID -cne 'S-1-5-32-544') { throw 'Unexpected built-in group identifier.' }
                if ($script:identityMode -eq 'ADMIN_EMPTY') { return }
                if ($script:identityMode -eq 'ADMIN_AMBIGUOUS') { return $script:identityGroups }
                return $script:identityGroups[0]
            }
            return $script:identityGroups
        }
        function Get-LocalGroupMember {
            [CmdletBinding()]param($Group)
            $script:identityMemberCalls.Add([string]$Group.SID)
            if ($script:identityMode -eq 'ADMIN_DENIED' -or
                ($script:identityMode -eq 'GROUP_PARTIAL' -and [string]$Group.SID -ceq 'S-1-5-32-545')) {
                Write-Error -Category PermissionDenied -Message 'SYNTHETIC_PRIVATE_PROVIDER_DETAIL'
            }
            if ([string]$Group.SID -ceq 'S-1-5-32-544') {
                return [pscustomobject]@{Name='Operadora';SID=$userSid;PrincipalSource='Local';ObjectClass='User';Credential='SYNTHETIC_PRIVATE_CREDENTIAL'}
            }
        }
        function net.exe {
            if ($args.Count -ne 1 -or $args[0] -cne 'accounts') { throw 'Unexpected net invocation.' }
            if ($script:identityMode -eq 'MISSING_EXE') {
                throw [System.Management.Automation.CommandNotFoundException]::new('SYNTHETIC_PRIVATE_PROVIDER_DETAIL')
            }
            $global:LASTEXITCODE=if ($script:identityMode -like 'NET_FAIL*') {5} else {0}
            Write-Error -Message 'SYNTHETIC_PRIVATE_STDERR'
            if ($script:identityMode -like 'NET_*_EMPTY') { return '   ' }
            return $localizedLine
        }
        function secedit.exe {
            if ($args.Count -ne 8 -or $args[0] -cne '/export' -or $args[1] -cne '/cfg' -or
                $args[3] -cne '/areas' -or $args[4] -cne 'USER_RIGHTS' -or $args[5] -cne '/log' -or $args[7] -cne '/quiet') {
                throw 'Unexpected security policy invocation.'
            }
            $export=[IO.Path]::GetFullPath($args[2])
            $log=[IO.Path]::GetFullPath($args[6])
            if ([IO.Path]::GetDirectoryName($export) -ine $script:identityTempRoot -or
                [IO.Path]::GetFileName($export) -cnotmatch '^winsec-rights-[0-9a-f]{32}\.inf$' -or
                $log -ine [IO.Path]::ChangeExtension($export,'.log') -or [IO.File]::Exists($export) -or [IO.File]::Exists($log)) {
                throw 'Unexpected fixture output paths.'
            }
            $script:identityArtifactPaths.Add($export)
            $script:identityArtifactPaths.Add($log)
            [IO.File]::WriteAllText($log,'SYNTHETIC_PRIVATE_LOG')
            $global:LASTEXITCODE=if ($script:identityMode -eq 'EXPORT_FAILED') {5} else {0}
            if ($script:identityMode -eq 'EXPORT_MISSING') { return }

            $outside=@('[Version]','SeSyntheticOutsidePrivilege = SYNTHETIC_PRIVATE_OUTSIDE_SECTION')
            $valid=@('SeInteractiveLogonRight = *S-1-5-32-544','SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-545','SeDenyRemoteInteractiveLogonRight =')
            $after=@('[Registry Values]','SeSyntheticAfterRight = SYNTHETIC_PRIVATE_OUTSIDE_SECTION')
            $lines=switch ($script:identityMode) {
                'EXPORT_ABSENT_SECTION' { $outside + $valid }
                'EXPORT_EMPTY_SECTION' { @('[Privilege Rights]') + $after }
                'EXPORT_BAD_ONLY' { @('[Privilege Rights]','SeBackupPrivilege BAD SYNTHETIC_PRIVATE_MALFORMED') }
                'EXPORT_MIXED' {
                    @('[Privilege Rights]') + $valid + @('SeBackupPrivilege = SYNTHETIC_PRIVATE_DUPLICATE','SeSyntheticPrivilege BAD SYNTHETIC_PRIVATE_MALFORMED') + $after
                }
                default { $outside + @('[Privilege Rights]') + $valid + $after }
            }
            [IO.File]::WriteAllLines($export,[string[]]$lines,[Text.Encoding]::Unicode)
            Write-Error -Message 'SYNTHETIC_PRIVATE_STDERR'
            return 'SYNTHETIC_PRIVATE_STDOUT'
        }

        $catalog=@(Get-WinSecCatalog | Where-Object {$_.domain -eq 'IdentityAccess'})
        $allowedCommands=@(
            'Get-LocalUser','Get-LocalGroup','Get-LocalGroupMember','net.exe','secedit.exe','Join-Path','Test-Path','Get-Content',
            'Remove-Item','Select-WinSecProperties','ForEach-Object','Where-Object','New-Object','New-WinSecPayload'
        )
        foreach ($collector in $catalog) {
            $tokens=$null
            $errors=$null
            $path=Join-Path $script:WinSecRoot ('src/collectors/IdentityAccess/'+$collector.id+'.ps1')
            $ast=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
            $unexpected=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true) |
                Where-Object {$_.GetCommandName() -notin $allowedCommands})
            Assert-IdentityFixture ($errors.Count -eq 0 -and $unexpected.Count -eq 0) ('NO_UNMOCKED_PROVIDERS_'+$collector.id)
        }

        try {
            $successful=@{}
            foreach ($collector in $catalog) {
                $payload=& $collector.function
                $successful[$collector.id]=$payload
                Assert-IdentityFixture ($payload.status -ceq 'COMPLETED' -and $payload.warnings.Count -eq 0 -and
                    ($payload.sources -join '|') -ceq ($collector.sources -join '|')) ('SUCCESS_AND_PROVENANCE_'+$collector.id)
            }
            $saved=@{}
            foreach ($id in @('LocalUsers','LocalGroups','LocalAdministrators','GuestAccount')) {
                $saved[$id]=ConvertTo-Json -InputObject $successful[$id].data -Depth 40 -WarningAction Stop | ConvertFrom-Json
            }
            $domainSid=$userSid.AccountDomainSid
            $savedSids=@($saved.LocalUsers.users[1].SID,$saved.LocalGroups.memberships[0].member.SID,
                $saved.LocalAdministrators.members[0].SID,$saved.GuestAccount.guests[0].SID)
            Assert-IdentityFixture (@($savedSids | Where-Object {
                $_.BinaryLength -ne $userSid.BinaryLength -or
                $_.AccountDomainSid.BinaryLength -ne $domainSid.BinaryLength -or
                $_.AccountDomainSid.Value -cne $domainSid.Value -or
                $_.AccountDomainSid.AccountDomainSid -isnot [string] -or $_.AccountDomainSid.AccountDomainSid -cne $domainSid.Value
            }).Count -eq 0) 'SID_JSON_DOMAIN_REFERENCE_IS_BOUNDED'
            Assert-IdentityFixture ($saved.LocalUsers.users[1].SID.Value -ceq $userSid.Value -and
                $saved.GuestAccount.guests[0].SID.Value -ceq $guestSid.Value -and
                $saved.LocalAdministrators.administratorGroup.SID.Value -ceq $adminSid.Value -and
                $saved.LocalAdministrators.administratorGroup.SID.BinaryLength -eq $adminSid.BinaryLength -and
                $null -eq $saved.LocalAdministrators.administratorGroup.SID.AccountDomainSid -and
                $saved.LocalUsers.users[2].SID -ceq 'S-1-5-32-501') 'SID_JSON_PRESERVES_ACCOUNT_BUILTIN_AND_TEXT_VALUES'
            $users=$successful.LocalUsers.data.users
            Assert-IdentityFixture ($users.Count -eq 3 -and $users[0].SID -is [System.Collections.IDictionary] -and
                $users[0].SID.Value -ceq $guestSid.Value -and $users[0].Enabled -is [bool] -and -not $users[0].Enabled -and
                $users[0].Contains('LastLogon') -and $null -eq $users[0].LastLogon -and
                $users[0].Contains('PasswordExpires') -and $null -eq $users[0].PasswordExpires -and
                -not $users[1].Contains('LastLogon') -and -not $users[1].Contains('PasswordHash')) 'LOCAL_USERS_KEEP_LEGACY_SID_FALSE_NULL_AND_OMIT_SECRETS'
            $guest=$successful.GuestAccount.data.guests
            Assert-IdentityFixture ($guest.Count -eq 1 -and $guest[0].Name -ceq 'VisitanteRenombrada' -and
                $guest[0].SID.Value -ceq $guestSid.Value -and $guest[0].PasswordRequired -is [bool] -and -not $guest[0].PasswordRequired) 'GUEST_USES_LOCAL_BUILT_IN_SID'
            $admin=$successful.LocalAdministrators.data
            Assert-IdentityFixture ($admin.administratorGroup.Name -ceq 'AdministradoresRenombrados' -and
                $admin.administratorGroup.SID.Value -ceq $adminSid.Value -and $admin.members.Count -eq 1 -and
                $admin.members[0].SID.Value -ceq $userSid.Value -and -not $admin.members[0].Contains('Credential')) 'ADMIN_GROUP_USES_BUILT_IN_SID'
            $groups=$successful.LocalGroups.data
            Assert-IdentityFixture ($groups.groups.Count -eq 2 -and $groups.memberships.Count -eq 1 -and
                $groups.memberships[0].group -ceq $groups.groups[0].Name -and
                $groups.memberships[0].member.SID.Value -ceq $userSid.Value) 'LOCAL_GROUPS_KEEP_LEGACY_MEMBERSHIP_SHAPE'

            $script:identityMode='GROUP_PARTIAL'
            $script:identityMemberCalls.Clear()
            $partial=Get-WinSecLocalGroupsEvidence
            Assert-IdentityFixture ($partial.status -ceq 'PARTIAL' -and $partial.data.groups.Count -eq 2 -and
                $partial.data.memberships.Count -eq 1 -and $script:identityMemberCalls.Count -eq 2 -and
                ($partial.warnings -join '|') -match 'PermissionDenied' -and ($partial.warnings -join '|') -notmatch 'SYNTHETIC_PRIVATE') 'GROUP_FAILURE_PRESERVES_OTHER_MEMBERS_WITH_SAFE_WARNING'
            $script:identityMode='ADMIN_DENIED'
            $partial=Get-WinSecLocalAdministratorsEvidence
            Assert-IdentityFixture ($partial.status -ceq 'PARTIAL' -and $partial.data.Contains('administratorGroup') -and
                -not $partial.data.Contains('members') -and ($partial.warnings -join '|') -match 'PermissionDenied' -and
                ($partial.warnings -join '|') -notmatch 'SYNTHETIC_PRIVATE') 'ADMIN_MEMBER_FAILURE_PRESERVES_GROUP_WITH_SAFE_WARNING'
            foreach ($mode in @('ADMIN_EMPTY','ADMIN_AMBIGUOUS')) {
                $script:identityMode=$mode
                $script:identityMemberCalls.Clear()
                $unresolved=Get-WinSecLocalAdministratorsEvidence
                Assert-IdentityFixture ($unresolved.status -ceq 'ERROR' -and $unresolved.data.Count -eq 0 -and
                    $unresolved.warnings.Count -gt 0 -and $script:identityMemberCalls.Count -eq 0) ('ADMINS_ONLY_ENUMERATES_UNIQUE_GROUP_'+$mode)
            }
            $script:identityMode='DENIED'
            foreach ($collector in @($catalog | Where-Object {$_.id -notin @('PasswordPolicy','PrivilegeRights')})) {
                $denied=& $collector.function
                Assert-IdentityFixture ($denied.status -ceq 'ERROR' -and $denied.data.Count -eq 0 -and
                    ($denied.warnings -join '|') -match 'PermissionDenied' -and ($denied.warnings -join '|') -notmatch 'SYNTHETIC_PRIVATE') ('SAFE_PROVIDER_ERROR_'+$collector.id)
            }
            $script:identityMode='EMPTY'
            $emptyGuest=Get-WinSecGuestAccountEvidence
            $emptyUsers=Get-WinSecLocalUsersEvidence
            Assert-IdentityFixture ($emptyGuest.status -ceq 'PARTIAL' -and $emptyGuest.data.guests.Count -eq 0 -and
                $emptyUsers.status -ceq 'COMPLETED' -and $emptyUsers.data.users -is [array] -and $emptyUsers.data.users.Count -eq 0) 'MISSING_GUEST_DISTINCT_FROM_EMPTY_USER_ENUMERATION'

            $policy=$successful.PasswordPolicy.data
            Assert-IdentityFixture ($policy.exitCode -eq 0 -and $policy.rawOutput -is [array] -and
                $policy.rawOutput.Count -eq 1 -and $policy.rawOutput[0] -ceq $localizedLine) 'PASSWORD_POLICY_KEEPS_ONLY_LOCALIZED_STDOUT'
            foreach ($case in @(
                @{Mode='NET_FAIL_STDOUT';Status='PARTIAL';Exit=5},
                @{Mode='NET_FAIL_EMPTY';Status='ERROR';Exit=5},
                @{Mode='NET_SUCCESS_EMPTY';Status='ERROR';Exit=0}
            )) {
                $script:identityMode=$case.Mode
                $policy=Get-WinSecPasswordPolicyEvidence
                Assert-IdentityFixture ($policy.status -ceq $case.Status -and $policy.data.exitCode -eq $case.Exit -and
                    (ConvertTo-Json $policy -Depth 5 -Compress) -notmatch 'SYNTHETIC_PRIVATE') ('PASSWORD_POLICY_EXIT_CODE_'+$case.Mode)
            }
            $script:identityMode='MISSING_EXE'
            $missingCommand=Get-WinSecPasswordPolicyEvidence
            Assert-IdentityFixture ($missingCommand.status -ceq 'ERROR' -and $missingCommand.data.Count -eq 0 -and
                ($missingCommand.warnings -join '|') -notmatch 'SYNTHETIC_PRIVATE') 'PASSWORD_POLICY_MISSING_COMMAND_DOES_NOT_REUSE_EXIT_STATUS'

            $rights=$successful.PrivilegeRights.data.userRights
            Assert-IdentityFixture ($rights.Count -eq 3 -and $rights.SeInteractiveLogonRight -ceq '*S-1-5-32-544' -and
                $rights.SeBackupPrivilege -ceq '*S-1-5-32-544,*S-1-5-32-545' -and
                $rights.SeDenyRemoteInteractiveLogonRight -is [string] -and $rights.SeDenyRemoteInteractiveLogonRight -ceq '') 'EXPORT_PRESERVES_RIGHTS_PRIVILEGES_AND_EXPLICIT_EMPTY'
            $script:identityMode='EXPORT_EMPTY_SECTION'
            $empty=Get-WinSecPrivilegeRightsEvidence
            Assert-IdentityFixture ($empty.status -ceq 'COMPLETED' -and $empty.data.Contains('userRights') -and
                $empty.data.userRights -is [System.Collections.IDictionary] -and $empty.data.userRights.Count -eq 0) 'EXPORT_EXPLICIT_EMPTY_SECTION_IS_KNOWN'
            $script:identityMode='EXPORT_MIXED'
            $mixed=Get-WinSecPrivilegeRightsEvidence
            Assert-IdentityFixture ($mixed.status -ceq 'PARTIAL' -and $mixed.data.userRights.Count -eq 3 -and
                $mixed.data.userRights.SeBackupPrivilege -ceq $rights.SeBackupPrivilege -and
                (ConvertTo-Json $mixed -Depth 5 -Compress) -notmatch 'SYNTHETIC_PRIVATE') 'EXPORT_MALFORMED_AND_DUPLICATE_PRESERVE_KNOWN_VALUES'
            foreach ($mode in @('EXPORT_ABSENT_SECTION','EXPORT_BAD_ONLY','EXPORT_MISSING','EXPORT_FAILED')) {
                $script:identityMode=$mode
                $unknown=Get-WinSecPrivilegeRightsEvidence
                Assert-IdentityFixture ($unknown.status -ceq 'ERROR' -and -not $unknown.data.Contains('userRights') -and
                    $unknown.warnings.Count -gt 0 -and ($unknown.warnings -join '|') -notmatch 'SYNTHETIC_PRIVATE') ('EXPORT_UNKNOWN_STATE_'+$mode)
            }
            foreach ($path in $script:identityArtifactPaths) {
                Assert-IdentityFixture (-not [IO.File]::Exists($path)) 'EXPORT_FRAGMENT_CLEANED'
            }
        } finally {
            # Only remove the unique fixture files validated by the secedit double above.
            foreach ($path in $script:identityArtifactPaths) { [IO.File]::Delete($path) }
        }
        $script:identityChecks
    }
    Write-Output ('PASS: '+$count+' Identity & Access synthetic assertions.')
} finally {
    Remove-Module WinSecAnalyzer -Force
}
