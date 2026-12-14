$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Python = (Get-Command python -ErrorAction Stop).Source
$VenvPython = Join-Path $PSScriptRoot ".build\Scripts\python.exe"
$IsccCandidates = @(
    (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
)

if (-not (Test-Path $VenvPython)) {
    & $Python -m venv .build
}
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) {
    throw "Failed to install the endpoint-agent build dependencies."
}

# magic is excluded: python-magic-bin ships a libmagic.dll from 2017 that crashes
# the interpreter (access violation) on current Python, which stops the build and
# could stop the service. The agent treats it as optional; LIEF does the detection.
& $VenvPython -m PyInstaller --noconfirm --clean --onedir `
    --name DaOrcsAgent --collect-all confluent_kafka --exclude-module magic `
    --icon daorcs.ico --add-data "window.html;." `
    --hidden-import cryptography.hazmat.primitives.asymmetric.ed25519 `
    --hidden-import win32timezone --hidden-import win32service `
    --hidden-import win32serviceutil --hidden-import servicemanager `
    endpoint_agent.py
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed to package the endpoint agent."
}

$Iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($Iscc) {
    $Compiler = $Iscc.Source
} else {
    $Compiler = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Compiler) {
    throw "Inno Setup 6 was not found. Install it, then rerun agent\build.ps1."
}

& $Compiler (Join-Path $PSScriptRoot "DaOrcsAgent.iss")
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup compilation failed."
}
