"""Windows service that keeps the EDR agent alive inside the interactive user session.

Why: a service runs in Session 0 and cannot see the desktop (screenshots would be black).
So the service only launches/watches `python -m edr.guest.agent` as SYSTEM in the active
console session (needs an auto-login user in the image), and restarts it if it dies.

Install (elevated prompt, from the project root):
    python edr\\guest\\edr_agent_service.py --startup auto install
    python edr\\guest\\edr_agent_service.py start
Requires: pip install pywin32  (+ python Scripts\\pywin32_postinstall.py -install)
No package imports on purpose: pywin32 loads this file as a top-level module.
"""
import os
import sys
import time
from pathlib import Path

import servicemanager
import win32api
import win32con
import win32event
import win32process
import win32security
import win32service
import win32serviceutil
import win32ts

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
ROOT = PACKAGE_ROOT.parent
CONFIG = os.environ.get("EDR_CONFIG") or str(PACKAGE_ROOT / "config.yaml")
NO_SESSION = 0xFFFFFFFF
CREATE_NO_WINDOW = 0x08000000


def _python_exe():
    for cand in (Path(sys.exec_prefix) / "python.exe", Path(sys.exec_prefix) / "Scripts" / "python.exe"):
        if cand.is_file():
            return str(cand)
    return "python.exe"


def launch_in_active_session(cmdline: str, cwd: str):
    """Start `cmdline` as SYSTEM inside the active console session; returns a process handle."""
    session_id = win32ts.WTSGetActiveConsoleSessionId()
    if session_id == NO_SESSION:
        return None
    me = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_ALL_ACCESS)
    token = win32security.DuplicateTokenEx(me, win32security.SecurityImpersonation,
                                           win32security.TOKEN_ALL_ACCESS, win32security.TokenPrimary, None)
    win32security.SetTokenInformation(token, win32security.TokenSessionId, session_id)
    si = win32process.STARTUPINFO()
    si.lpDesktop = r"winsta0\default"
    h_proc, h_thread, _pid, _tid = win32process.CreateProcessAsUser(
        token, None, cmdline, None, None, False, CREATE_NO_WINDOW, None, cwd, si)
    win32api.CloseHandle(h_thread)
    return h_proc


class EdrAgentService(win32serviceutil.ServiceFramework):
    _svc_name_ = "EdrAgent"
    _svc_display_name_ = "EDR Agent (detonation VM)"
    _svc_description_ = "Launches and watches the EDR evidence-collection agent in the user session."

    def __init__(self, args):
        super().__init__(args)
        self.stop_evt = win32event.CreateEvent(None, 0, 0, None)
        self.handle = None

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_evt)

    def _launch(self):
        cmd = f'"{_python_exe()}" -m edr.guest.agent --config "{CONFIG}"'
        return launch_in_active_session(cmd, str(ROOT))

    def SvcDoRun(self):
        servicemanager.LogInfoMsg("EdrAgent service starting")
        while True:
            if self.handle is None:
                try:
                    self.handle = self._launch()
                except Exception as e:
                    servicemanager.LogErrorMsg(f"agent launch failed: {e}")
                if self.handle is None:           # no interactive session yet (still booting)
                    if win32event.WaitForSingleObject(self.stop_evt, 2000) == win32event.WAIT_OBJECT_0:
                        break
                    continue
            rc = win32event.WaitForMultipleObjects([self.stop_evt, self.handle], False, win32event.INFINITE)
            if rc == win32event.WAIT_OBJECT_0:    # service is stopping
                try:
                    win32process.TerminateProcess(self.handle, 1)
                except Exception:
                    pass
                break
            code = win32process.GetExitCodeProcess(self.handle)
            win32api.CloseHandle(self.handle)
            self.handle = None
            if code == 0:                         # clean stop: run finished, stay idle until shutdown
                win32event.WaitForSingleObject(self.stop_evt, win32event.INFINITE)
                break
            servicemanager.LogWarningMsg(f"agent exited with {code}; restarting")
            time.sleep(2)


if __name__ == "__main__":
    win32serviceutil.HandleCommandLine(EdrAgentService)
