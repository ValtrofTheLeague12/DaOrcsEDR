[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Install", "Uninstall")]
    [string]$Action,
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot
)

$ErrorActionPreference = "Stop"
$logDirectory = Join-Path $env:ProgramData "EDR\logs"
$logPath = Join-Path $logDirectory "setup.log"
$transcribing = $false
$exitCode = 0

try {
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
    Start-Transcript -Path $logPath -Append | Out-Null
    $transcribing = $true
    Write-Host "EDR setup action: $Action"
    Write-Host "Install root: $InstallRoot"

    $serviceName = "EdrAgent"
    $serviceScript = Join-Path $InstallRoot "edr\guest\edr_agent_service.py"

    if ($Action -eq "Uninstall") {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($service) {
            if ($service.Status -ne "Stopped") {
                Stop-Service -Name $serviceName -Force
            }
            & "$env:SystemRoot\System32\sc.exe" delete $serviceName
            if ($LASTEXITCODE -ne 0) {
                throw "sc.exe delete failed with exit code $LASTEXITCODE"
            }
            Write-Host "Removed Windows service $serviceName."
        } else {
            Write-Host "Windows service $serviceName is not installed."
        }
    } else {
        $pythonCommand = Get-Command python.exe -ErrorAction Stop
        $python = $pythonCommand.Source
        $versionText = & $python -c "import sys; print('%d.%d' % sys.version_info[:2])"
        if ($LASTEXITCODE -ne 0) {
            throw "Could not query the Python version."
        }
        $version = [Version]$versionText
        if ($version -lt [Version]"3.10") {
            throw "Python 3.10 or newer is required; found $versionText."
        }
        Write-Host "Using Python $versionText at $python"

        $requirements = Join-Path $InstallRoot "edr\requirements-guest.txt"
        & $python -m pip install -r $requirements
        if ($LASTEXITCODE -ne 0) {
            throw "Installing guest dependencies failed with exit code $LASTEXITCODE."
        }

        $prefix = & $python -c "import sys; print(sys.prefix)"
        if ($LASTEXITCODE -ne 0) {
            throw "Could not resolve the Python installation directory."
        }
        $postInstallCandidates = @(
            (Join-Path $prefix "Scripts\pywin32_postinstall.py"),
            (Join-Path $prefix "Lib\site-packages\win32\lib\pywin32_postinstall.py"),
            (Join-Path $prefix "Lib\site-packages\pywin32_postinstall.py")
        )
        $postInstall = $postInstallCandidates |
            Where-Object { Test-Path -LiteralPath $_ } |
            Select-Object -First 1
        if (-not $postInstall) {
            throw "pywin32_postinstall.py was not found under $prefix."
        }
        & $python $postInstall -install
        if ($LASTEXITCODE -ne 0) {
            throw "pywin32 post-install failed with exit code $LASTEXITCODE."
        }

        $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        $verb = if ($existingService) { "update" } else { "install" }
        if ($existingService -and $existingService.Status -ne "Stopped") {
            Stop-Service -Name $serviceName -Force
        }
        & $python $serviceScript --startup auto $verb
        if ($LASTEXITCODE -ne 0) {
            throw "Registering the EDR service failed with exit code $LASTEXITCODE."
        }
        Start-Service -Name $serviceName
        Write-Host "Installed and started Windows service $serviceName."
    }
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    $exitCode = 1
} finally {
    if ($transcribing) {
        Stop-Transcript | Out-Null
    }
}

exit $exitCode
