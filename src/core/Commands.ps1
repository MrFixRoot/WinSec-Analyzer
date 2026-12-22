function Invoke-WinSecNamedAnalysis {
    param([ValidateSet('nist','winsec')][string]$Framework,[int]$Correlation,[string]$Snapshot,[string]$OutputRoot,[string]$CollectorFilter,[string]$DomainFilter,$Session)
    $context=Get-WinSecSnapshotManifest -Snapshot $Snapshot -OutputRoot $OutputRoot
    Invoke-WinSecSnapshotActivity -Context $context -Action {
        param($freshContext)
        $analysisParameters=@{Context=$freshContext;Correlation=$Correlation;CollectorFilter=$CollectorFilter;DomainFilter=$DomainFilter;Session=$Session}
        if ($Framework) {$analysisParameters.Framework=$Framework}
        Invoke-WinSecNamedAnalysisUnderDeviceLock @analysisParameters
    }
}

function Invoke-WinSecNamedAnalysisUnderDeviceLock {
    param($Context,[ValidateSet('nist','winsec')][string]$Framework,[int]$Correlation,[string]$CollectorFilter,[string]$DomainFilter,$Session)
    if ($context.Manifest.os.family -ne 'Windows11' -or [int]$context.Manifest.os.build -lt 22000) {
        throw 'Solo se analizan snapshots de Windows 11.'
    }
    $productType=$context.Manifest.os.PSObject.Properties['productType']
    if ($null -ne $productType -and [int]$productType.Value -ne 1) { throw 'El snapshot no corresponde a Windows 11 cliente.' }
    if ($Framework) {
        $filters=@{Context=$context;CollectorFilter=$CollectorFilter;DomainFilter=$DomainFilter;EvidenceCache=@{}}
        $baseline=Invoke-WinSecBaselineAnalysis @filters
        $data=if ($Framework -eq 'nist') { Invoke-WinSecNISTAnalysis @filters } else { $baseline }
        $publication=Get-WinSecFrameworkPublication @filters -Baseline $baseline
        [void](Save-WinSecAnalysis -Context $context -Name $Framework -Data $data -CollectorFilter $CollectorFilter -DomainFilter $DomainFilter -Session $Session -Publication $publication)
        Write-Host ('  [{0}] {1}' -f $data.status,$data.framework) -ForegroundColor Yellow
        if ($Framework -eq 'winsec') {
            foreach ($finding in @($data.findings)) {
                Write-Host ('  [{0}] {1} | {2}' -f $finding.status,$finding.id,$finding.title)
            }
            Write-Host ('  '+$data.note) -ForegroundColor DarkYellow
        } else {
            foreach ($category in @($data.categories)) {
                Write-Host ('  [{0}] {1} | {2}/{3} collectors' -f $category.status,$category.category,$category.collected,$category.mapped)
            }
            Write-Host '  NIST = evidencia disponible; no cumplimiento CSF confirmado.' -ForegroundColor DarkYellow
        }
    }
    if ($Correlation -gt 0) {
        $data=Invoke-WinSecCorrelation -Context $context -Id $Correlation
        [void](Save-WinSecCorrelations -Context $context -Data $data -Session $Session)
        foreach ($item in $data.correlations) {
            Write-Host ('  [{0}] {1}' -f $item.status,$item.title) -ForegroundColor Cyan
            if (@($item.missing).Count -gt 0) { Write-Host ('    Missing: '+(@($item.missing) -join ', ')) -ForegroundColor Yellow }
            foreach ($fact in @($item.facts)) {
                $value=if ($fact.available) { [string]$fact.value } else { '(unavailable)' }
                Write-Host ('    {0}: {1}' -f $fact.label,$value)
            }
        }
    }
}

function Resolve-WinSecTarget {
    param([string]$Target)
    $agents=@(Get-WinSecCatalog | Where-Object { $_.id -eq $Target })
    if ($agents.Count -eq 1) {
        return [pscustomobject]@{ Collector=$agents[0].id; Domain=$agents[0].domain }
    }
    try { $domain=Resolve-WinSecDomain $Target }
    catch { throw "Control o seccion no reconocido: $Target. Consulta la ayuda de comandos." }
    return [pscustomobject]@{ Collector=$null; Domain=$domain }
}

function Resolve-WinSecManualLanguage {
    param([System.Collections.IDictionary]$Parameters)
    $allowed=@('Domain','Language','Session','NoBanner','NonInteractive','ElevationAttempted')+@([System.Management.Automation.PSCmdlet]::CommonParameters)
    if (@($Parameters.Keys | Where-Object { $_ -notin $allowed }).Count) {
        throw 'Usa winsec man por separado para abrir el manual.'
    }
    if (-not $Parameters.ContainsKey('Language')) { return 'es' }
    if ($Parameters['Language'] -notin @('es','en')) { throw 'Usa -Language es o -Language en para elegir el idioma.' }
    return ([string]$Parameters['Language']).ToLowerInvariant()
}

function winsec {
    [CmdletBinding()]
    param(
        [Alias('s')][switch]$Scan,
        [Alias('a')][string]$Analyze,
        [Alias('n')][switch]$Nist,
        [Alias('w')][switch]$WinSecBaseline,
        [Alias('r')][switch]$Correlate,
        [ValidateRange(1,5)][int]$Correlation,
        [Parameter(Position=0)][string]$Domain='all',
        [string]$Collector,
        [string]$Snapshot,
        [string]$OutputRoot,
        [switch]$Deep,
        [switch]$List,
        [switch]$Report,
        [ValidateSet('Json','Html','Csv','All')][string]$ReportFormat='Json',
        [switch]$NoBanner,
        [Alias('h')][switch]$Help,
        [ValidateSet('es','en')][string]$Language,
        [Parameter(DontShow=$true)]$Session,
        [switch]$NonInteractive,
        [Parameter(DontShow=$true)][switch]$ElevationAttempted
    )
    if (-not (Initialize-WinSecExecution -Parameters $PSBoundParameters -NonInteractive:$NonInteractive -ElevationAttempted:$ElevationAttempted)) { return }
    if ($Domain -eq 'man') {
        Show-WinSecManual -Language (Resolve-WinSecManualLanguage $PSBoundParameters)
        return
    }
    if ($PSBoundParameters.ContainsKey('Language')) { throw 'La opcion -Language solo se usa con winsec man.' }
    if ($PSBoundParameters.ContainsKey('ReportFormat') -and -not $Report) { throw 'ReportFormat requiere -Report.' }
    if ($Nist -and $WinSecBaseline) { throw 'Selecciona un solo framework: -n para NIST CSF o -w para WinSec Baseline.' }
    if ($Analyze -and -not ($Nist -or $WinSecBaseline)) { throw 'Usa winsec -a <control|seccion> -n o -w; un solo framework por comando.' }
    if (($Nist -or $WinSecBaseline) -and -not $Analyze) { throw 'Indica el objetivo con -a <control|seccion>.' }
    if ($Correlate) {
        if ($PSBoundParameters.ContainsKey('Correlation')) { throw 'Usa -r o -Correlation, sin combinarlos.' }
        if ($Scan -or $Analyze -or $Collector) { throw 'Ejecuta la correlacion en un comando separado: winsec -r [1-4].' }
        if ($Domain -eq 'all') { $Correlation=5 }
        elseif ($Domain -match '^[1-4]$') { $Correlation=[int]$Domain }
        else { throw 'Usa winsec -r para todas las correlaciones, o winsec -r 1, 2, 3 o 4.' }
        $Domain='all'
    }
    $target=$null
    if ($Analyze) {
        $target=Resolve-WinSecTarget -Target $Analyze
        if ($Collector -or $Domain -ne 'all') { throw 'El objetivo del analisis se indica solamente despues de -a.' }
    }
    if ($Scan) {
        $scanTarget=Resolve-WinSecTarget -Target $Domain
        if ($scanTarget.Collector) {
            if ($Collector) { throw 'Indica un solo control: winsec -s <control>.' }
            $Collector=$scanTarget.Collector
        }
        $Domain=$scanTarget.Domain
    }
    if ($null -ne $Session) {
        if ($OutputRoot -and (Get-WinSecOutputRoot $OutputRoot) -ne $Session.OutputRoot) {
            throw 'La sesion utiliza un unico OutputRoot. Abre otra sesion para cambiarlo.'
        }
        $OutputRoot=$Session.OutputRoot
    }
    if ($Help) {
        $helpTarget=Resolve-WinSecTarget -Target $(if ($Collector) {$Collector} else {$Domain})
        Show-WinSecHelp -Domain $helpTarget.Domain -Collector $helpTarget.Collector
        return
    }
    if (-not $NoBanner -and ($Scan -or $Analyze -or $Correlation -or $List -or $Report)) { Show-WinSecBanner }
    if ($List) {
        $base=Get-WinSecOutputRoot -OutputRoot $OutputRoot
        $manifests=@(if (Test-Path -LiteralPath $base -PathType Container) {
            Get-ChildItem -LiteralPath $base -Filter manifest.json -File -Recurse | Sort-Object LastWriteTimeUtc -Descending
        })
        if ($manifests.Count -gt 0) { $manifests | Select-Object LastWriteTimeUtc,FullName }
        elseif ($null -ne $Session) { Add-WinSecNotification -Session $Session -Message 'No hay capturas guardadas.' }
        else { Write-Host 'No hay capturas guardadas.' }
        return
    }
    if ($Scan) {
        $Snapshot=Invoke-WinSecCollection -Domain $Domain -Collector $Collector -OutputRoot $OutputRoot -Deep:$Deep -Session $Session
    }
    if ($Analyze -or $Correlation -gt 0 -or $Report) {
        if (-not $Snapshot) {
            if ($Analyze) {
                $analysisSession=if ($null -ne $Session) {$Session} else {New-WinSecSession -OutputRoot $OutputRoot}
                $Snapshot=Get-WinSecSessionSnapshot -Session $analysisSession -Collector $target.Collector -Domain $target.Domain
            } elseif ($null -ne $Session) { $Snapshot=Get-WinSecSessionSnapshot $Session }
        }
    }
    if ($Analyze) {
        $framework=if ($WinSecBaseline) {'winsec'} else {'nist'}
        Invoke-WinSecNamedAnalysis -Framework $framework -Snapshot $Snapshot -OutputRoot $OutputRoot -CollectorFilter $target.Collector -DomainFilter $target.Domain -Session $Session
    }
    if ($Correlation -gt 0) { Invoke-WinSecNamedAnalysis -Correlation $Correlation -Snapshot $Snapshot -OutputRoot $OutputRoot -Session $Session }
    if ($Report) {
        $context=Get-WinSecSnapshotManifest -Snapshot $Snapshot -OutputRoot $OutputRoot
        Invoke-WinSecReport -Context $context -Session $Session -Format $ReportFormat | ForEach-Object {
            Show-WinSecReportLink -Path $_ -PlainText:$NonInteractive
        }
    }
    if (-not $Scan -and -not $Analyze -and -not $Correlation -and -not $Report) {
        $null=Assert-WinSecWindows11
        if (Test-WinSecInteractiveExecution -NonInteractive:$NonInteractive) { Set-WinSecDefaultWindowSize }
        Invoke-WinSecMenu -OutputRoot $OutputRoot -Snapshot $Snapshot
    }
}

function Invoke-WinSecAgentAlias {
    [CmdletBinding()]
    param([string]$Target,[switch]$Scan,[switch]$Analyze,[switch]$Nist,[switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[switch]$Help,[switch]$NonInteractive)
    $parameters=@{ Scan=$Scan; Nist=$Nist; WinSecBaseline=$WinSecBaseline; NoBanner=$true; Deep=$Deep; Help=$Help; NonInteractive=$NonInteractive }
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -notin @('Target','Analyze')) { $parameters[$key]=$PSBoundParameters[$key] }
    }
    if ($Analyze) { $parameters.Analyze=$Target }
    else {
        $selection=Resolve-WinSecTarget $Target
        $parameters.Domain=$selection.Domain
        if ($selection.Collector) { $parameters.Collector=$selection.Collector }
    }
    if ($Snapshot) { $parameters.Snapshot=$Snapshot }
    if ($OutputRoot) { $parameters.OutputRoot=$OutputRoot }
    winsec @parameters
}

function win-defender {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'WindowsDefender' @PSBoundParameters
}

function win-firewall {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'WindowsFirewall' @PSBoundParameters
}

function win-bitlocker {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'BitLocker' @PSBoundParameters
}

function win-update {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'WindowsUpdate' @PSBoundParameters
}

function win-network {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'network' @PSBoundParameters
}

function win-identity {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'identity' @PSBoundParameters
}

function win-logging {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'logging' @PSBoundParameters
}

function win-services {
    [CmdletBinding()]
    param([Alias('s')][switch]$Scan,[Alias('a')][switch]$Analyze,[Alias('n')][switch]$Nist,[Alias('w')][switch]$WinSecBaseline,[string]$Snapshot,[string]$OutputRoot,[switch]$Deep,[Alias('h')][switch]$Help,[switch]$NonInteractive)
    Invoke-WinSecAgentAlias -Target 'ServicesHardening' @PSBoundParameters
}
