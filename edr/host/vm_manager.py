"""VM control backends (VirtualBox via VBoxManage, VMware via vmrun).

The VM in use is chosen in config.yaml (`active_vm` / `vms:` profiles), never in code.
"""
import html
import logging
import os
import re
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath

log = logging.getLogger("edr.vm")
CMD = r"C:\Windows\System32\cmd.exe"
SCHTASKS = r"C:\Windows\System32\schtasks.exe"
TASK_NAME = "EDR_SAMPLE"


class VmError(Exception):
    pass


def _run(cmd, timeout=120, check=True):
    log.debug("exec: %s", " ".join(map(str, cmd[:4])))      # never log the full line (may hold creds)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise VmError(f"{Path(str(cmd[0])).name} failed ({p.returncode}): {(p.stderr or p.stdout).strip()[:500]}")
    return p


def free_memory_mb():
    """Physical memory this PC can still give away, or None if it cannot be read."""
    if os.name != "nt":
        return None
    import ctypes

    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                    *[(name, ctypes.c_ulonglong) for name in (
                        "total", "available", "page_total", "page_available",
                        "virtual_total", "virtual_available", "extended")]]

    status = Status(length=ctypes.sizeof(Status))
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return status.available // (1 << 20)


def _arp_lookup(mac: str) -> str:
    """Resolve a MAC address to an IPv4 address using the local ARP table.

    Used to find the guest's address on the host-only network without
    hard-coding it, so a re-leased DHCP address does not silently break the
    transport. Returns "" when the neighbour is not known yet.
    """
    wanted = mac.replace(":", "").replace("-", "").lower()
    if not wanted:
        return ""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=30, errors="replace").stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].replace("-", "").lower() == wanted:
            if parts[0].count(".") == 3:
                return parts[0]
    return ""


class SshTransport:
    """Guest-side transport over OpenSSH (paramiko).

    VirtualBox ``guestcontrol`` needs Guest Additions running *inside* the
    guest. This image has none - ``GuestAdditionsRunLevel=0`` - so every
    guestcontrol call dies with VBOX_E_GSTCTL_GUEST_ERROR before it can do
    anything, and the additions cannot be installed without already having a
    channel into the guest. The guest does run sshd (OpenSSH_for_Windows_7.7)
    and its account is an administrator, so run/put/get go over SSH instead.

    Hypervisor-side operations (start, stop, snapshot, screenshot, memory
    dump) are untouched: they never needed Guest Additions.

    A fresh connection is opened per operation on purpose. The guest reboots
    and is restored from a clean snapshot between runs, which invalidates any
    long-lived session, and a stale session would fail at the least
    convenient moment.
    """

    def __init__(self, host, user, password, port=22, connect_timeout=20):
        self.host = host
        self.port = int(port)
        self.user = user
        self.password = password
        self.connect_timeout = connect_timeout

    def _connect(self):
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover - dependency declaration
            raise VmError(
                "paramiko is required for SSH guest control "
                "(pip install paramiko)") from exc
        client = paramiko.SSHClient()
        # The lab guest's host key is not pre-distributed; trusting it on
        # first use is the only workable option, and the channel carries a
        # one-time detonation of an already-quarantined sample.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(self.host, self.port, username=self.user,
                           password=self.password,
                           timeout=self.connect_timeout,
                           allow_agent=False, look_for_keys=False)
        except Exception as exc:
            client.close()
            raise VmError(
                f"ssh connect to {self.host}:{self.port} as {self.user} "
                f"failed: {exc}") from exc
        return client

    def run(self, exe, args, timeout=60):
        """Run ``exe`` in the guest; raise VmError on a non-zero exit.

        Returns a CompletedProcess so callers can read .stdout/.returncode
        exactly as they did with VBoxManage's guestcontrol output.
        """
        cmdline = subprocess.list2cmdline([str(exe), *[str(a) for a in args]])
        client = self._connect()
        try:
            _, stdout_f, stderr_f = client.exec_command(cmdline, timeout=timeout)
            channel = stdout_f.channel
            channel.settimeout(timeout)
            stdout = stdout_f.read().decode("utf-8", "replace")
            stderr = stderr_f.read().decode("utf-8", "replace")
            rc = channel.recv_exit_status()
        except VmError:
            raise
        except Exception as exc:
            raise VmError(f"ssh run of {Path(str(exe)).name} failed: {exc}") from exc
        finally:
            client.close()

        result = subprocess.CompletedProcess([str(exe), *[str(a) for a in args]],
                                             rc, stdout, stderr)
        if rc != 0:
            detail = (stderr or stdout).strip()[:500]
            raise VmError(f"{Path(str(exe)).name} failed ({rc}): {detail}")
        return result

    @staticmethod
    def _sftp_path(path: str) -> str:
        """Windows guest path -> the form OpenSSH's sftp-server accepts."""
        return str(path).replace("\\", "/")

    def put(self, host_file, guest_dir, name=None) -> str:
        """Copy a host file into the guest, creating guest_dir if needed."""
        name = name or Path(host_file).name
        remote_dir = self._sftp_path(guest_dir)
        remote = remote_dir.rstrip("/") + "/" + name
        client = self._connect()
        try:
            sftp = client.open_sftp()
            try:
                self._mkdirs(sftp, remote_dir)
                sftp.put(str(host_file), remote)
            finally:
                sftp.close()
        except VmError:
            raise
        except Exception as exc:
            raise VmError(f"ssh upload of {Path(str(host_file)).name} failed: {exc}") from exc
        finally:
            client.close()
        return guest_dir.rstrip("\\") + "\\" + name

    @staticmethod
    def _mkdirs(sftp, remote_dir: str) -> None:
        """Create remote_dir and any missing parent, ignoring 'already exists'."""
        normalized = str(remote_dir).replace("\\", "/")
        drive, _, rest = normalized.partition("/")
        # "C:/Samples" -> drive "C:" needs its separator kept; a leading "/"
        # (POSIX-style) must be preserved by the first join below.
        current = drive + "/" if drive.endswith(":") else drive
        for part in [p for p in rest.split("/") if p]:
            current = current.rstrip("/") + "/" + part
            try:
                sftp.stat(current)
            except IOError:
                try:
                    sftp.mkdir(current)
                except IOError:
                    pass          # raced with another writer, or exists

    def get(self, guest_file, host_dir) -> str:
        """Copy a guest file to the host directory, returning the local path."""
        local = Path(host_dir) / Path(str(guest_file).replace("\\", "/")).name
        Path(host_dir).mkdir(parents=True, exist_ok=True)
        client = self._connect()
        try:
            sftp = client.open_sftp()
            try:
                sftp.get(self._sftp_path(guest_file), str(local))
            finally:
                sftp.close()
        except VmError:
            raise
        except Exception as exc:
            raise VmError(f"ssh download of {guest_file} failed: {exc}") from exc
        finally:
            client.close()
        return str(local)


class VmBackend(ABC):
    def __init__(self, profile: dict):
        self.p = profile
        self.user = profile.get("guest_user", "")
        self.password = profile.get("guest_password", "")
        self.headless = bool(profile.get("headless", False))

    # -- hypervisor side --
    @abstractmethod
    def is_running(self) -> bool: ...
    @abstractmethod
    def start(self): ...
    @abstractmethod
    def stop(self): ...
    @abstractmethod
    def restore(self, snapshot: str): ...
    @abstractmethod
    def take_snapshot(self, name: str): ...
    @abstractmethod
    def delete_snapshot(self, name: str): ...
    @abstractmethod
    def list_snapshots(self) -> str: ...
    @abstractmethod
    def screenshot(self, host_path): ...
    @abstractmethod
    def dump_memory(self, host_path): ...
    # -- guest side --
    @abstractmethod
    def guest_run(self, exe: str, args: list, timeout: int = 60): ...
    @abstractmethod
    def copy_to_guest(self, host_file, guest_dir: str, name: str = None) -> str:
        """Copy a file into the guest, as ``name`` when given. Returns its guest path."""
    @abstractmethod
    def copy_from_guest(self, guest_file: str, host_dir): ...

    def start_capture(self, host_dir) -> list:
        """Record the guest's packets from outside the guest. Call while it is off.

        Returns the capture files that will be written.
        """
        raise VmError("packet capture is not supported by this VM backend")

    def stop_capture(self):
        """Stop recording, if the VM is still running. Safe to call at any time."""

    def prepare_video(self, path):
        """Say where a video of the screen will go. Call after reset, while it is off.
        VirtualBox adds "-screen0" to the name."""
        raise VmError("video is not supported by this VM backend")

    def video(self, on: bool):
        """Start or stop filming the screen, from outside the guest."""

    def press_keys(self, scancodes):
        """Type on the guest's keyboard, from outside the guest."""
        raise VmError("pressing keys is not supported by this VM backend")

    def check(self):
        """Raise VmError when the VM cannot be used at all."""

    def set_internet(self, allowed: bool):
        """Connect or cut the guest's way out. Call after reset, while it is off."""
        if not allowed:
            raise VmError("this VM backend cannot cut the guest's internet access; isolate the "
                          "VM's network yourself, then run with internet allowed")

    def fit_memory(self, minimum_mb: int, reserve_mb: int) -> dict:
        """Make sure the VM fits in free memory. Call after reset, while it is off."""
        return {}

    def reset(self):
        """Power off (if needed) and go back to the clean snapshot."""
        self.stop()
        self.restore(self.p["clean_snapshot"])

    def wait_for_guest(self, timeout=240):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            try:
                self.guest_run(CMD, ["/c", "echo", "ready"], timeout=20)
                return
            except (VmError, subprocess.TimeoutExpired) as e:
                last = e
                time.sleep(5)
        raise VmError(f"guest not ready after {timeout}s: {last}")

    def launch_sample(self, guest_path: str, mode="interactive_task", elevated=False):
        if " " in guest_path:
            raise VmError("guest sample path must not contain spaces (rename the sample)")
        if mode == "interactive_task":
            # one-shot scheduled task in the logged-on user's interactive session.
            # A task can only start programs; "start" opens a script or shortcut like a double click.
            opens = guest_path if guest_path.lower().endswith((".exe", ".com", ".scr", ".bat", ".cmd")) \
                else f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File {guest_path}" \
                if guest_path.lower().endswith(".ps1") else f"cmd.exe /c start {guest_path}"
            args = ["/Create", "/TN", TASK_NAME, "/TR", opens, "/SC", "ONCE", "/ST", "00:00",
                    "/RU", self.user, "/IT", "/F"]
            if elevated:
                args += ["/RL", "HIGHEST"]
            self.guest_run(SCHTASKS, args)
            self.guest_run(SCHTASKS, ["/Run", "/TN", TASK_NAME])
        elif mode == "cmd_start":
            self.guest_run(CMD, ["/c", "start", guest_path])   # non-interactive session
        else:
            raise VmError(f"unknown launch_mode {mode!r}")


def missing_vm(listing, name, registry=None):
    """Why VirtualBox cannot open the VM ``name``, or None when it can.

    ``listing`` is the output of ``VBoxManage list vms``. A VM on a drive that is
    not connected is listed as "<inaccessible>", without its name; VirtualBox's
    own register still knows the path.
    """
    if name in re.findall(r'^"(.*)" \{', listing, re.M):
        return None
    if '"<inaccessible>"' in listing:
        home = os.environ.get("VBOX_USER_HOME") or Path.home() / ".VirtualBox"
        try:
            text = (registry or Path(home) / "VirtualBox.xml").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            text = ""
        for source in re.findall(r'<MachineEntry [^>]*src="([^"]+)"', text):
            path = PureWindowsPath(html.unescape(source))
            if path.stem == name and not Path(path.anchor).exists():
                return f"it is on drive {path.drive}, which is not connected"
            if path.stem == name and not Path(path).exists():
                return f"its file is gone: {path}"
        return "VirtualBox cannot open its files; is the drive connected?"
    return f"VirtualBox has no VM called {name}"


class VirtualBoxBackend(VmBackend):
    def __init__(self, profile):
        super().__init__(profile)
        self.vbm = profile.get("vboxmanage_path", "VBoxManage")
        self.name = profile["name"]
        # "ssh" is the default because this image has no Guest Additions, so
        # guestcontrol cannot work at all. Set `transport: guestcontrol` in the
        # profile to go back to it once the additions are installed.
        self.transport = str(profile.get("transport", "ssh")).lower()

    def _vbm(self, *args, timeout=120, check=True):
        return _run([self.vbm, *map(str, args)], timeout, check)

    def check(self):
        problem = missing_vm(self._vbm("list", "vms").stdout, self.name)
        if problem:
            raise VmError(f"the sandbox VM {self.name} cannot be used: {problem}")

    def _nics(self) -> list:
        """Numbers of the network adapters that can carry traffic."""
        out = self._vbm("showvminfo", self.name, "--machinereadable").stdout
        return [m.group(1) for m in re.finditer(r'^nic(\d+)="([^"]*)"', out, re.M)
                if m.group(2) not in ("none", "null")]

    def _info(self) -> dict:
        out = self._vbm("showvminfo", self.name, "--machinereadable").stdout
        return dict(re.findall(r'^"?([^"=\n]+)"?="?([^"\n]*)"?$', out, re.M))

    def set_internet(self, allowed):
        # Unplugging the cable keeps the adapter, so the guest looks the same.
        # The host-only adapter stays connected: the sensors report through it.
        info = self._info()
        outside = [key[3:] for key, kind in info.items() if re.fullmatch(r"nic\d+", key)
                   and kind not in ("none", "null", "hostonly", "hostonlynetwork", "intnet")]
        wanted = "on" if allowed else "off"
        for nic in outside:
            self._vbm("modifyvm", self.name, f"--cable-connected{nic}={wanted}")
        info = self._info()
        wrong = [nic for nic in outside if info.get(f"cableconnected{nic}") != wanted]
        if wrong:
            raise VmError(f"could not switch internet access {wanted} on adapter {', '.join(wrong)}")

    def fit_memory(self, minimum_mb, reserve_mb):
        wanted, free = int(self._info()["memory"]), free_memory_mb()
        if free is None or free - reserve_mb >= wanted:
            return {"memory_mb": wanted}
        fits = (free - reserve_mb) // 256 * 256
        if fits < minimum_mb:
            others = [n for n in re.findall(r'^"(.+)" \{', self._vbm("list", "runningvms").stdout, re.M)
                      if n != self.name]
            hint = (f" Pause {' and '.join(others)} first (VBoxManage controlvm {others[0]} savestate)"
                    " or close other programs." if others else " Close other programs first.")
            raise VmError(f"not enough free memory for the sandbox: {free} MB free, and it needs "
                          f"{minimum_mb + reserve_mb} MB.{hint}")
        self._vbm("modifyvm", self.name, f"--memory={fits}")
        return {"memory_mb": fits, "normal_memory_mb": wanted}

    def start_capture(self, host_dir):
        # Set while the VM is off, so the first packet of the boot is included.
        # The setting belongs to the machine's configuration, which restoring
        # the clean snapshot puts back as it was.
        files = []
        for nic in self._nics():
            path = Path(host_dir).resolve() / f"network_nic{nic}.pcap"
            self._vbm("modifyvm", self.name, f"--nic-trace{nic}=on",
                      f"--nic-trace-file{nic}={path}")
            files.append(path)
        if not files:
            raise VmError(f"VM {self.name!r} has no connected network adapter")
        return files

    def stop_capture(self):
        if self.is_running():
            for nic in self._nics():
                self._vbm("controlvm", self.name, f"nictrace{nic}", "off", check=False)

    def prepare_video(self, path):
        # Like the packet capture, this setting is undone by the next reset.
        self._vbm("modifyvm", self.name, "--recording=off", "--recording-screens=0",
                  f"--recording-file={Path(path).resolve()}", "--recording-video-fps=5",
                  "--recording-video-rate=400", "--recording-video-res=1024x768",
                  "--recording-max-size=200")

    def video(self, on):
        # Since VirtualBox 7.1 "on" only prepares it; before, there was no "start".
        if on:
            self._vbm("controlvm", self.name, "recording", "on")
            self._vbm("controlvm", self.name, "recording", "start", check=False)
        elif self.is_running():
            self._vbm("controlvm", self.name, "recording", "stop", check=False)
            self._vbm("controlvm", self.name, "recording", "off")

    def _hostonly_mac(self) -> str:
        """MAC of the NIC attached to a host-only interface (for ARP lookup).

        VirtualBox writes ``nic2="hostonly"`` and ``macaddress2="..."`` - the
        index is a suffix and the MAC lives under its own key, so the two have
        to be paired up by index rather than read off one line.
        """
        try:
            out = self._vbm("showvminfo", self.name, "--machinereadable").stdout
        except VmError:
            return ""
        hostonly, macs = set(), {}
        for line in out.splitlines():
            m = re.match(r'nic(\d+)="([^"]*)"$', line)
            if m:
                if m.group(2) == "hostonly":
                    hostonly.add(m.group(1))
                continue
            m = re.match(r'macaddress(\d+)="([^"]*)"$', line)
            if m:
                macs[m.group(1)] = m.group(2)
        for idx in sorted(hostonly):
            if macs.get(idx):
                return macs[idx]
        return ""

    def _ssh(self) -> SshTransport:
        """Resolve the guest address and build a transport for one operation."""
        host = str(self.p.get("ssh_host", "") or "")
        if not host:
            mac = self._hostonly_mac()
            host = _arp_lookup(mac) if mac else ""
        if not host:
            raise VmError(
                f"cannot locate guest {self.name!r}: set ssh_host in its VM "
                "profile, or let it appear in the ARP table first")
        return SshTransport(host, self.user, self.password,
                            port=int(self.p.get("ssh_port", 22)))

    @contextmanager
    def _creds(self):
        fd, path = tempfile.mkstemp()
        try:
            os.write(fd, self.password.encode())
            os.close(fd)
            yield [f"--username={self.user}", f"--passwordfile={path}"]
        finally:
            os.remove(path)

    def is_running(self):
        out = self._vbm("showvminfo", self.name, "--machinereadable").stdout
        return 'VMState="running"' in out

    def start(self):
        self._vbm("startvm", self.name, "--type", "headless" if self.headless else "gui")

    def stop(self):
        if self.is_running():
            self._vbm("controlvm", self.name, "poweroff")
            time.sleep(3)

    def restore(self, snapshot):
        for attempt in range(5):               # the session lock can linger right after poweroff
            try:
                self._vbm("snapshot", self.name, "restore", snapshot)
                return
            except VmError:
                if attempt == 4:
                    raise
                time.sleep(3)

    def take_snapshot(self, name):
        live = ["--live"] if self.is_running() else []
        self._vbm("snapshot", self.name, "take", name, *live, timeout=600)

    def delete_snapshot(self, name):
        self._vbm("snapshot", self.name, "delete", name, timeout=600)

    def list_snapshots(self):
        return self._vbm("snapshot", self.name, "list", check=False).stdout

    def screenshot(self, host_path):
        self._vbm("controlvm", self.name, "screenshotpng", str(host_path))

    def press_keys(self, scancodes):
        self._vbm("controlvm", self.name, "keyboardputscancode", *scancodes.split(), timeout=15)

    def dump_memory(self, host_path):
        # whole-guest core dump (ELF) for Volatility
        self._vbm("debugvm", self.name, "dumpvmcore", f"--filename={host_path}", timeout=900)

    def guest_run(self, exe, args, timeout=60):
        if self.transport == "ssh":
            return self._ssh().run(exe, args, timeout)
        with self._creds() as creds:
            return self._vbm("guestcontrol", self.name, "run", *creds, "--exe", exe,
                             "--timeout", timeout * 1000, "--", exe, *args, timeout=timeout + 30)

    def copy_to_guest(self, host_file, guest_dir, name=None):
        if self.transport == "ssh":
            return self._ssh().put(host_file, guest_dir, name)
        dest = guest_dir.rstrip("\\") + "\\" + (name or Path(host_file).name)
        with self._creds() as creds:
            self._vbm("guestcontrol", self.name, "copyto", *creds, str(host_file), dest,
                      timeout=300)
        return dest

    def copy_from_guest(self, guest_file, host_dir):
        if self.transport == "ssh":
            self._ssh().get(guest_file, host_dir)
            return
        with self._creds() as creds:
            self._vbm("guestcontrol", self.name, "copyfrom", *creds, f"--target-directory={host_dir}",
                      guest_file, timeout=300)


class VmwareBackend(VmBackend):
    def __init__(self, profile):
        super().__init__(profile)
        self.vmrun = profile.get("vmrun_path", "vmrun")
        self.vmx = profile["vmx_path"]
        self.host_type = profile.get("host_type", "ws")

    def _vmrun(self, *args, auth=False, timeout=120, check=True):
        cmd = [self.vmrun, "-T", self.host_type]
        if auth:
            cmd += ["-gu", self.user, "-gp", self.password]
        return _run(cmd + [str(a) for a in args], timeout, check)

    def is_running(self):
        return self.vmx.lower() in self._vmrun("list").stdout.lower()

    def start(self):
        self._vmrun("start", self.vmx, "nogui" if self.headless else "gui", timeout=300)

    def stop(self):
        if self.is_running():
            self._vmrun("stop", self.vmx, "hard")

    def restore(self, snapshot):
        self._vmrun("revertToSnapshot", self.vmx, snapshot, timeout=300)

    def take_snapshot(self, name):
        self._vmrun("snapshot", self.vmx, name, timeout=600)

    def delete_snapshot(self, name):
        self._vmrun("deleteSnapshot", self.vmx, name, timeout=600)

    def list_snapshots(self):
        return self._vmrun("listSnapshots", self.vmx, check=False).stdout

    def screenshot(self, host_path):
        self._vmrun("captureScreen", self.vmx, str(host_path), auth=True)

    def dump_memory(self, host_path):
        raise VmError("memory dump not supported on VMware: set collect.post_run_snapshot "
                      "and analyse the .vmem file of the snapshot")

    def guest_run(self, exe, args, timeout=60):
        return self._vmrun("runProgramInGuest", self.vmx, exe, *args, auth=True, timeout=timeout + 30)

    def copy_to_guest(self, host_file, guest_dir, name=None):
        dest = guest_dir.rstrip("\\") + "\\" + (name or Path(host_file).name)
        self._vmrun("copyFileFromHostToGuest", self.vmx, str(host_file), dest, auth=True, timeout=300)
        return dest

    def copy_from_guest(self, guest_file, host_dir):
        dest = Path(host_dir) / Path(guest_file.replace("\\", "/")).name
        self._vmrun("copyFileFromGuestToHost", self.vmx, guest_file, str(dest), auth=True, timeout=300)


def get_backend(profile: dict) -> VmBackend:
    backend = profile.get("backend")
    if backend == "virtualbox":
        return VirtualBoxBackend(profile)
    if backend == "vmware":
        return VmwareBackend(profile)
    raise VmError(f"unknown backend {backend!r}")
