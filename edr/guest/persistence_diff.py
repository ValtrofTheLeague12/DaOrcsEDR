"""Before/after diff of persistence locations and dropped files (Windows only: winreg)."""
import logging
import os
from pathlib import Path

from ..shipper import sha256_file

log = logging.getLogger("edr.persist")

REG_VALUE_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"),   # AppInit_DLLs, Load
]
# (hive, parent key, value name read from every subkey)
REG_SUBKEY_VALUES = [
    ("HKLM", r"SYSTEM\CurrentControlSet\Services", "ImagePath"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", "Debugger"),
]
TASKS_DIR = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"


def _hive(name):
    import winreg
    return {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[name]


def _read_values(hive, path):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(_hive(hive), path) as k:
            i = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[f"{hive}\\{path}::{name}"] = str(val)
                i += 1
    except OSError:
        pass
    return out


def _read_subkey_values(hive, parent, value_name):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(_hive(hive), parent) as k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        val, _ = winreg.QueryValueEx(sk, value_name)
                        out[f"{hive}\\{parent}\\{sub}::{value_name}"] = str(val)
                except OSError:
                    pass
    except OSError:
        pass
    return out


def _walk_files(roots, exclude, limit=300000):
    files, n = {}, 0
    for root in roots:
        for dirpath, _dirs, names in os.walk(root, onerror=lambda e: None):
            if any(x.lower() in dirpath.lower() for x in exclude):
                continue
            for fn in names:
                p = os.path.join(dirpath, fn)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                files[p] = (st.st_size, st.st_mtime_ns)
                n += 1
                if n >= limit:
                    return files
    return files


class PersistenceSensor:
    name = "persistence_diff"

    def __init__(self, cfg: dict, emit, shipper):
        self.cfg, self.emit, self.shipper = cfg, emit, shipper
        self.base_reg, self.base_files = {}, {}
        self.state = "idle"

    def _registry_snapshot(self):
        snap = {}
        for hive, path in REG_VALUE_KEYS:
            snap.update(_read_values(hive, path))
        for hive, parent, value in REG_SUBKEY_VALUES:
            snap.update(_read_subkey_values(hive, parent, value))
        for p in TASKS_DIR.rglob("*"):
            try:
                if p.is_file():
                    st = p.stat()
                    snap[f"task::{p.relative_to(TASKS_DIR)}"] = f"{st.st_size}:{st.st_mtime_ns}"
            except OSError:
                pass
        return snap

    def _files_snapshot(self):
        return _walk_files(self.cfg.get("watch_dirs", []), self.cfg.get("exclude", []))

    def start(self):
        self.state = "baselining"
        self.base_reg = self._registry_snapshot()
        self.base_files = self._files_snapshot()
        self.state = "baseline_ready"
        self.emit("persistence", "baseline_taken", {"registry_items": len(self.base_reg), "files": len(self.base_files)})

    def status(self):
        return {"state": self.state}

    def stop(self):
        """Final snapshot, then emit the differences and upload new/modified files."""
        if self.state != "baseline_ready":
            return
        limit = int(self.cfg.get("max_events", 2000))
        sent = 0
        new_reg = self._registry_snapshot()
        for key in sorted(set(self.base_reg) | set(new_reg)):
            old, new = self.base_reg.get(key), new_reg.get(key)
            if old != new and sent < limit:
                change = "added" if old is None else "removed" if new is None else "modified"
                self.emit("persistence", "persistence_change", {"key": key, "change": change, "old": old, "new": new})
                sent += 1
        max_bytes = int(self.cfg.get("max_upload_mb", 20)) * 1024 * 1024
        for path, (size, mtime) in self._files_snapshot().items():
            old = self.base_files.get(path)
            if old == (size, mtime) or sent >= limit:
                continue
            change = "created" if old is None else "modified"
            try:
                sha, _ = sha256_file(path)
            except OSError:
                continue
            self.emit("persistence", "file_dropped", {"path": path, "change": change, "size": size, "sha256": sha})
            sent += 1
            if size <= max_bytes:
                self.shipper.send_file(path, "dropped_file", name=f"{sha[:12]}_{os.path.basename(path)}")
        if sent >= limit:
            self.emit("persistence", "diff_truncated", {"limit": limit})
        self.state = "done"
