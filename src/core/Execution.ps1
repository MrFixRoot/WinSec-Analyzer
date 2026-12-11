# Administrative execution is enforced here, never inside individual collectors.
function Stop-WinSecExecution {
    param([string]$Message,[int]$ExitCode=1)
    $exception=New-Object System.UnauthorizedAccessException($Message)
    $exception.Data['WinSecExitCode']=$ExitCode
    $global:LASTEXITCODE=$ExitCode
    throw (New-Object System.Management.Automation.ErrorRecord($exception,'WinSec.AdministrativeExecution',[System.Management.Automation.ErrorCategory]::PermissionDenied,$null))
}

function Get-WinSecExecutionExitCode {
    param($ErrorRecord)
    $exception=$ErrorRecord.Exception
    while ($null -ne $exception) {
        if ($exception.Data.Contains('WinSecExitCode')) { return [int]$exception.Data['WinSecExitCode'] }
        $exception=$exception.InnerException
    }
    return 1
}

function Assert-WinSecAdministrator {
    if (-not (Test-WinSecElevated)) {
        Stop-WinSecExecution -ExitCode 740 -Message 'WinSec Analyzer requiere un proceso elevado como administrador. No se ejecutaron collectors. Abre una consola como administrador y vuelve a intentarlo.'
    }
}

function Get-WinSecInteractionContext {
    $redirected=$true
    try { $redirected=[Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or [Console]::IsErrorRedirected } catch { }
    $automation=$false
    foreach ($name in @('CI','GITHUB_ACTIONS','TF_BUILD','TEAMCITY_VERSION','JENKINS_URL')) {
        $value=[Environment]::GetEnvironmentVariable($name)
        if ($value -and $value -notmatch '^(false|0)$') { $automation=$true }
    }
    return [pscustomobject]@{
        UserInteractive=[Environment]::UserInteractive; ConsoleHost=($Host.Name -eq 'ConsoleHost')
        Redirected=$redirected; Automation=$automation
        Remote=($null -ne (Get-Variable -Name PSSenderInfo -ValueOnly -ErrorAction SilentlyContinue))
        ProcessArguments=@([Environment]::GetCommandLineArgs())
    }
}

function Test-WinSecInteractiveExecution {
    param([switch]$NonInteractive,$Context=(Get-WinSecInteractionContext))
    if ($NonInteractive -or -not $Context.UserInteractive -or -not $Context.ConsoleHost -or
        $Context.Redirected -or $Context.Automation -or $Context.Remote) { return $false }
    foreach ($argument in $Context.ProcessArguments) {
        if ($argument -match '^[-/]noni') { return $false }
        # These host switches consume the remaining arguments as application data.
        if ($argument -match '^[-/](file|f|command|c|encodedcommand|enc|ec)$') { break }
    }
    return $true
}

function New-WinSecElevationRequest {
    param([System.Collections.IDictionary]$Parameters=@{})
    $location=Get-Location
    if ($location.Provider.Name -ne 'FileSystem') {
        Stop-WinSecExecution -Message 'No se puede conservar este directorio de trabajo. Inicia WinSec desde una ruta del sistema de archivos.'
    }
    $entryPoint=Join-Path $script:WinSecRoot 'run.ps1'
    $accepted=(Get-Command -Name $entryPoint -CommandType ExternalScript -ErrorAction Stop).Parameters
    $forward=@{}
    foreach ($key in $Parameters.Keys) {
        if ($key -in @('Session','ElevationAttempted')) { continue }
        if (-not $accepted.ContainsKey($key)) { Stop-WinSecExecution -Message ('No se puede preservar el parametro: '+$key) }
        $value=$Parameters[$key]
        if ($value -is [System.Management.Automation.SwitchParameter]) { $value=$value.IsPresent }
        $forward[$key]=$value
    }
    $forward['ElevationAttempted']=$true
    $request=@{ EntryPoint=$entryPoint; WorkingDirectory=$location.ProviderPath; Parameters=$forward }
    # Serialize data instead of interpolating user arguments into executable code.
    $serialized=[System.Management.Automation.PSSerializer]::Serialize($request)
    $payload=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($serialized))
    $command=@'
$ErrorActionPreference='Stop'
try {
    $request=[System.Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__')))
    Set-Location -LiteralPath $request.WorkingDirectory -ErrorAction Stop
    [Environment]::CurrentDirectory=$request.WorkingDirectory
    $parameters=$request.Parameters
    & $request.EntryPoint @parameters
} catch {
    [Console]::Error.WriteLine(('No se pudo iniciar WinSec Analyzer: '+$_.Exception.Message))
    exit 1
}
'@
    $command=$command.Replace('__PAYLOAD__',$payload)
    if ($command.Length -gt 30000) { Stop-WinSecExecution -Message 'Los argumentos exceden el limite de relanzamiento. Ejecuta el comando desde una consola ya elevada.' }
    $executable=if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} else {'pwsh.exe'}
    return [pscustomobject]@{
        FilePath=(Join-Path $PSHOME $executable)
        ArgumentList=('-NoLogo -NoProfile -Command "'+$command+'"')
        WorkingDirectory=$location.ProviderPath
    }
}

function Initialize-WinSecExecution {
    param([System.Collections.IDictionary]$Parameters=@{},[switch]$NonInteractive,[switch]$ElevationAttempted)
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        Stop-WinSecExecution -Message 'Solo se admite Windows 11 cliente.'
    }
    if (Test-WinSecElevated) { return $true }
    if ($ElevationAttempted) {
        Stop-WinSecExecution -ExitCode 740 -Message 'El proceso relanzado no tiene privilegios administrativos. No se repetira la solicitud UAC ni se ejecutaran collectors.'
    }
    if (-not (Test-WinSecInteractiveExecution -NonInteractive:$NonInteractive)) {
        Stop-WinSecExecution -ExitCode 740 -Message 'La ejecucion no interactiva requiere un proceso ya elevado como administrador. No se mostrara UAC ni se ejecutaran collectors.'
    }
    if ($Parameters.ContainsKey('Session') -and $null -ne $Parameters['Session']) {
        Stop-WinSecExecution -ExitCode 740 -Message 'La sesion requiere privilegios administrativos. Reinicia WinSec desde una consola elevada.'
    }
    try {
        $request=New-WinSecElevationRequest -Parameters $Parameters
        # A visible window is necessary for the relaunched interactive application.
        $null=Start-Process -FilePath $request.FilePath -ArgumentList $request.ArgumentList -WorkingDirectory $request.WorkingDirectory -Verb RunAs -PassThru -ErrorAction Stop
    } catch {
        $exception=$_.Exception
        $cancelled=$false
        while ($null -ne $exception) {
            if ($exception -is [ComponentModel.Win32Exception] -and $exception.NativeErrorCode -eq 1223) { $cancelled=$true }
            $exception=$exception.InnerException
        }
        if ($cancelled) { Stop-WinSecExecution -ExitCode 1223 -Message 'Elevacion cancelada por el usuario. WinSec Analyzer finalizo sin ejecutar collectors.' }
        Stop-WinSecExecution -Message 'No se pudo elevar WinSec Analyzer. No se ejecutaron collectors. Inicia la aplicacion desde una consola elevada.'
    }
    # The original invocation ends; only the elevated child may dispatch work.
    return $false
}
