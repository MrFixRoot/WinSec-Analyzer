function Get-WinSecWindowsFirewallEvidence {
    [CmdletBinding()]
    param([switch]$Deep)
    $data=[ordered]@{}
    $warnings=New-Object 'System.Collections.Generic.List[string]'
    try {
        $data.profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
            Select-WinSecProperties $_ @('Name','Enabled','DefaultInboundAction','DefaultOutboundAction','AllowInboundRules','AllowLocalFirewallRules','AllowLocalIPsecRules','NotifyOnListen','LogAllowed','LogBlocked','LogMaxSizeKilobytes','LogFileName')
        })
    } catch { $warnings.Add('Firewall profiles: '+$_.CategoryInfo.Category) }
    try {
        $data.rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
            Select-WinSecProperties $_ @('Name','DisplayName','Enabled','Direction','Action','Profile','PolicyStoreSourceType','PolicyStoreSource','EdgeTraversalPolicy','PrimaryStatus','EnforcementStatus','RuleGroup','Service')
        })
    } catch { $warnings.Add('Firewall rules: '+$_.CategoryInfo.Category) }
    $unreadableDynamicTargets=0
    try {
        $data.portFilters=@(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
            $filter=Select-WinSecProperties $_ @('InstanceID','Protocol','LocalPort','RemotePort','IcmpType')
            try {
                $target=Select-WinSecProperties $_ @('DynamicTarget')
                if ($target.Contains('DynamicTarget')) { $filter['DynamicTarget']=$target['DynamicTarget'] }
            } catch { $unreadableDynamicTargets++ }
            $filter
        })
    } catch { $warnings.Add('Get-NetFirewallPortFilter: '+$_.CategoryInfo.Category) }
    if ($unreadableDynamicTargets -gt 0) {
        $warnings.Add(('Get-NetFirewallPortFilter: DynamicTarget unavailable on {0} filter(s).' -f $unreadableDynamicTargets))
    }
    $filters=@(
        [pscustomobject]@{ Key='addressFilters'; Cmd='Get-NetFirewallAddressFilter'; Fields=@('InstanceID','LocalAddress','RemoteAddress') },
        [pscustomobject]@{ Key='applicationFilters'; Cmd='Get-NetFirewallApplicationFilter'; Fields=@('InstanceID','Program','Package') },
        [pscustomobject]@{ Key='serviceFilters'; Cmd='Get-NetFirewallServiceFilter'; Fields=@('InstanceID','Service') }
    )
    foreach ($source in $filters) {
        $key=[string]$source.Key; $cmd=[string]$source.Cmd; $fields=[string[]]$source.Fields
        try { $data[$key]=@(& $cmd -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { Select-WinSecProperties $_ $fields }) }
        catch { $warnings.Add($cmd+': '+$_.CategoryInfo.Category) }
    }
    $sources=@('Get-NetFirewallProfile','Get-NetFirewallRule','Get-NetFirewallPortFilter','Get-NetFirewallAddressFilter','Get-NetFirewallApplicationFilter','Get-NetFirewallServiceFilter')
    if ($Deep) {
        $interfaceSource='Get-NetFirewallInterfaceTypeFilter'
        if (Test-WinSecCommand $interfaceSource) {
            $interfaceFilters=New-Object 'System.Collections.Generic.List[object]'
            $rowsSeen=0
            $outcome='COMPLETED'
            $incompleteRows=$false
            $timeLimitMs=5000
            $rowLimit=2048
            $clock=New-Object 'System.Diagnostics.Stopwatch'
            $sources+=$interfaceSource
            $clock.Start()
            try {
                Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
                    if ($clock.ElapsedMilliseconds -ge $timeLimitMs) { $outcome='TIME_LIMIT' }
                    elseif ($rowsSeen -ge $rowLimit) { $outcome='ROW_LIMIT' }
                    if ($outcome -ne 'COMPLETED') { throw 'Interface-type filter limit reached.' }
                    $rowsSeen++
                    try {
                        $row=Select-WinSecProperties $_ @('InstanceID','InterfaceType')
                        if ($row.Count -eq 2) { $interfaceFilters.Add($row) }
                        else { $incompleteRows=$true }
                    } catch { $incompleteRows=$true }
                }
                if ($clock.ElapsedMilliseconds -ge $timeLimitMs) { $outcome='TIME_LIMIT' }
            } catch {
                if ($outcome -eq 'COMPLETED') { $outcome='QUERY_FAILED' }
            }
            if ($outcome -ne 'COMPLETED') { $warnings.Add($interfaceSource+': '+$outcome) }
            if ($incompleteRows) { $warnings.Add($interfaceSource+': INCOMPLETE_ROWS') }
            if ($interfaceFilters.Count -gt 0 -or ($rowsSeen -eq 0 -and $outcome -eq 'COMPLETED')) {
                $data.interfaceTypeFilters=$interfaceFilters.ToArray()
            }
        } else { $warnings.Add($interfaceSource+': UNAVAILABLE') }
    }
    $state=if ($data.Count -eq 0) { 'ERROR' } else { 'COMPLETED' }
    return (New-WinSecPayload -Data $data -Sources $sources -Warnings @($warnings.ToArray()) -Status $state)
}
