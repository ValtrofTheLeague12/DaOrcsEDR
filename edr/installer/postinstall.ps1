[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallRoot
)

$logoPath = Join-Path $InstallRoot "edr\logos\daorcs.logo"
if (Test-Path -LiteralPath $logoPath) {
    try {
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        Get-Content -LiteralPath $logoPath -Raw -Encoding UTF8
    } catch {
        Write-Warning "Could not display the logo: $_"
    }
}

Write-Host ""
Write-Host "DaOrcs EDR Sandbox Agent is installed." -ForegroundColor Cyan
Write-Host "Windows service: EdrAgent (Automatic)"
Write-Host "Manage it with services.msc or the Start Menu shortcut."
Write-Host "Before collecting telemetry, set gateway.connect_host in:"
Write-Host "  $InstallRoot\edr\config.yaml"
Write-Host "Setup log: $env:ProgramData\EDR\logs\setup.log"
Write-Host "Agent log: $env:ProgramData\EDR\work\agent.log"
Write-Host "Install AutoHotkey v2 separately to use the process demo."
Write-Host ""
Write-Host "Press Enter to close this window."
Read-Host | Out-Null
