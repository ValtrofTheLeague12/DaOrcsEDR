"""Bring the sandbox's sensors up to date, and put bait files in it.

The clean snapshot holds the sensors as they were when it was taken. Without
this, every change to ``edr/guest`` needed a new snapshot, and until somebody
made one the run silently used the old code.

The bait is a handful of ordinary-looking documents. Nothing in the sandbox has
a reason to change them, so a program that does is encrypting or wiping files.
"""
import io
import os
import tempfile
import zipfile
from pathlib import Path

import yaml

from ..decoys import DECOYS

PACKAGE = Path(__file__).resolve().parents[1]
GUEST_DIR = "C:\\ProgramData\\EDR\\update"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
SHARED = ("__init__.py", "config.py", "events.py", "protocol.py", "shipper.py")

SCRIPT = r"""
param([string]$Archive, [string]$User)
$ErrorActionPreference = 'Stop'
# There is no console behind SSH, and drawing a progress bar then fails the script.
$ProgressPreference = 'SilentlyContinue'
$work = Split-Path -Parent $Archive
try {
    $class = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\EdrAgent\PythonClass').'(default)'
    $root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $class))
    if (-not (Test-Path (Join-Path $root 'edr\guest\agent.py'))) { throw "no sensors found at $root" }
    $new = Join-Path $work 'new'
    Expand-Archive -LiteralPath $Archive -DestinationPath $new -Force
    Stop-Service EdrAgent -Force
    # Ended with the service, so it could not close its trace session itself.
    $ErrorActionPreference = 'Continue'
    & logman.exe stop EDRSession -ets 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
    Copy-Item -Path (Join-Path $new 'app\*') -Destination $root -Recurse -Force
    $profileDir = Join-Path $env:SystemDrive "Users\$User"
    if (Test-Path $profileDir) {
        Copy-Item -Path (Join-Path $new 'bait\*') -Destination $profileDir -Recurse -Force
    }
} finally {
    # Restarted even when nothing was replaced: the host waits for a new connection.
    Restart-Service EdrAgent -Force
    Get-ChildItem -LiteralPath $work | Where-Object { $_.Extension -ne '.ps1' } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}
"""


def _bait(name):
    """Real enough to be picked by extension and by size."""
    text = ("Quarterly summary. " + name + "\r\n") * 400
    if not name.endswith((".docx", ".xlsx", ".pptx", ".zip")):
        return text.encode("ascii")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("content.txt", text)
        archive.writestr("data.bin", os.urandom(8192))
    return data.getvalue()


def build_archive(cfg) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in [*(PACKAGE / name for name in SHARED), *(PACKAGE / "guest").glob("*.py")]:
            archive.write(path, "app/edr/" + path.relative_to(PACKAGE).as_posix())
        # Only what the sensors need: the sample can read this file.
        archive.writestr("app/edr/config.yaml", yaml.safe_dump(
            {"gateway": {k: v for k, v in cfg["gateway"].items() if k != "kafka"},
             "agent": cfg["agent"]}, sort_keys=False))
        for name in DECOYS:
            archive.writestr("bait/" + name.replace("\\", "/"), _bait(name))
    return data.getvalue()


def prepare(vm, cfg, guest_user):
    """Raises when the guest could not be updated; it then still has its old sensors."""
    with tempfile.TemporaryDirectory(prefix="edr-guest-") as temp:
        archive, script = Path(temp) / "sensors.zip", Path(temp) / "prepare.ps1"
        archive.write_bytes(build_archive(cfg))
        script.write_text(SCRIPT, encoding="utf-8")
        remote = vm.copy_to_guest(archive, GUEST_DIR, archive.name)
        command = vm.copy_to_guest(script, GUEST_DIR, script.name)
    vm.guest_run(POWERSHELL, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                              "-File", command, "-Archive", remote, "-User", guest_user], timeout=120)
