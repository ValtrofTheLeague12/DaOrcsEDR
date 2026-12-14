"""Live test of the SSH guest transport used by the VirtualBox backend.

    python edr/tests/test_ssh_transport.py [--require-vm]

The VirtualBox backend cannot use ``VBoxManage guestcontrol`` on this image:
Guest Additions are not installed (``GuestAdditionsRunLevel=0``), so every
guestcontrol call fails before it can do anything. Guest-side operations run
over the guest's sshd instead.

These tests drive the real VM. Without ``--require-vm`` an unreachable guest
skips the run (exit 0) so the suite stays green on machines with no lab.
Nothing here launches a sample: only ``cmd`` and ``schtasks /Query`` run.
"""
from __future__ import annotations

import argparse
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from edr.config import ConfigError, get_vm_profile, load_config   # noqa: E402
from edr.host.vm_manager import (                                 # noqa: E402
    CMD, SCHTASKS, SshTransport, VmError, _arp_lookup, get_backend,
)

ok = True


def check(label, cond, detail=""):
    global ok
    if cond:
        print(f"OK    {label}")
    else:
        ok = False
        print(f"FAIL  {label}  <- {detail}")


def _reachable(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-vm", action="store_true",
                        help="fail instead of skip when the guest is unreachable")
    args = parser.parse_args()

    try:
        profile = get_vm_profile(load_config(need_vm=True))
    except ConfigError as exc:
        print(f"SKIP  no usable VM profile: {exc}")
        return 0 if not args.require_vm else 1

    host = str(profile.get("ssh_host", "") or "")
    port = int(profile.get("ssh_port", 22))
    if not host:
        print("SKIP  profile has no ssh_host (and ARP discovery needs a boot)")
        return 0 if not args.require_vm else 1
    if not _reachable(host, port):
        msg = f"guest sshd {host}:{port} is not reachable"
        if args.require_vm:
            print(f"FAIL  {msg}")
            return 1
        print(f"SKIP  {msg} (boot the VM, or pass --require-vm)")
        return 0

    print(f"guest {host}:{port} user={profile['guest_user']} "
          f"transport={profile.get('transport')}")
    vm = get_backend(profile)

    # -- transport selection ------------------------------------------------
    check("backend is VirtualBoxBackend", type(vm).__name__ == "VirtualBoxBackend")
    check("transport defaults to ssh", vm.transport == "ssh")

    # -- run ---------------------------------------------------------------
    try:
        vm.wait_for_guest(timeout=90)
        check("wait_for_guest() completes", True)
    except Exception as exc:
        check("wait_for_guest() completes", False, exc)

    try:
        p = vm.guest_run(CMD, ["/c", "echo", "hello-from-guest"], timeout=30)
        check("stdout is captured", "hello-from-guest" in (p.stdout or ""),
              repr(getattr(p, "stdout", None)))
    except Exception as exc:
        check("stdout is captured", False, exc)

    try:
        vm.guest_run(CMD, ["/c", "exit", "3"], timeout=30)
        check("non-zero exit raises VmError", False, "returned instead of raising")
    except VmError:
        check("non-zero exit raises VmError", True)
    except Exception as exc:
        check("non-zero exit raises VmError", False,
              f"{type(exc).__name__}: {exc}")

    # schtasks is the quoting-sensitive call launch_sample() depends on.
    try:
        vm.guest_run(SCHTASKS, ["/Query", "/TN", "EDR_SAMPLE"], timeout=30)
        check("schtasks runs", True)
    except VmError:
        check("schtasks runs (missing task reports non-zero)", True)
    except Exception as exc:
        check("schtasks runs", False, exc)

    # -- transfer ----------------------------------------------------------
    # Use the configured sample directory, not a hard-coded one: it lives on
    # its own volume (E:) in this image, off the system disk.
    sample_dir = load_config()["run"]["guest_sample_dir"]
    guest_file = sample_dir.rstrip("\\") + "\\probe.bin"
    tmp = Path(tempfile.mkdtemp(prefix="daorcs-ssh-"))
    payload = None
    try:
        payload = tmp / "probe.bin"
        payload.write_bytes(b"MZ-probe-" + b"\x00" * 512)
        dest = vm.copy_to_guest(payload, sample_dir)
        check("copy_to_guest returns a Windows guest path",
              dest == guest_file, dest)

        p = vm.guest_run(CMD, ["/c", "dir", "/b", guest_file], timeout=30)
        check("uploaded file is visible in the guest",
              "probe.bin" in (p.stdout or ""), p.stdout)

        back = tmp / "back"
        back.mkdir()
        vm.copy_from_guest(guest_file, str(back))
        got = back / "probe.bin"
        check("copy_from_guest round-trips the bytes",
              got.is_file() and got.read_bytes() == payload.read_bytes())
    except Exception as exc:
        check("file transfer", False, f"{type(exc).__name__}: {exc}")
    finally:
        # Leave the sample directory as the snapshot has it: empty.
        try:
            vm.guest_run(CMD, ["/c", "del", "/f", "/q", guest_file], timeout=30)
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

    # -- address discovery -------------------------------------------------
    try:
        mac = vm._hostonly_mac()
        check("host-only MAC is found from showvminfo", bool(mac), "empty")
        ip = _arp_lookup(mac)
        check("ARP fallback resolves the configured address",
              ip == host, f"mac={mac} arp={ip} expected={host}")
    except Exception as exc:
        check("address discovery", False, f"{type(exc).__name__}: {exc}")

    # -- failure surfaces as VmError, never as a bare traceback ------------
    bad = SshTransport(host, profile["guest_user"], "definitely-wrong-password",
                       port=port, connect_timeout=8)
    try:
        bad.run(CMD, ["/c", "echo", "x"], timeout=20)
        check("bad credentials raise VmError", False, "login succeeded?!")
    except VmError:
        check("bad credentials raise VmError", True)
    except Exception as exc:
        check("bad credentials raise VmError", False,
              f"{type(exc).__name__}: {exc}")

    print("ALL OK" if ok else "FAILURES PRESENT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
