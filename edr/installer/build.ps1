[CmdletBinding()]
param(
    [string]$CompilerPath
)

$ErrorActionPreference = 'Stop'

$scriptPath = Join-Path $PSScriptRoot 'EDR-Setup.iss'
$outputPath = Join-Path $PSScriptRoot 'output\DaOrcs-EDR-Sandbox-Setup.exe'

if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "Installer definition not found: $scriptPath"
}

if ($CompilerPath) {
    if (-not (Test-Path -LiteralPath $CompilerPath -PathType Leaf)) {
        throw "Inno Setup compiler not found: $CompilerPath"
    }
    $CompilerPath = (Resolve-Path -LiteralPath $CompilerPath).Path
} else {
    $compiler = Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($compiler) {
        $CompilerPath = $compiler.Source
    } else {
        $candidates = @(
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
        )
        $CompilerPath = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    }
}

if (-not $CompilerPath) {
    throw 'ISCC.exe was not found. Install Inno Setup 6 or pass its path with -CompilerPath.'
}

Push-Location $PSScriptRoot
try {
    & $CompilerPath $scriptPath
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compiler failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) {
    throw "Compiler finished but the expected installer was not created: $outputPath"
}

Write-Host "Installer created: $outputPath"
