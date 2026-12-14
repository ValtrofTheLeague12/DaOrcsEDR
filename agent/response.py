"""Acting on programs that are already running: watch, end, and cut the network.

Three parts, used by endpoint_agent.py:

  * ProcessWatcher looks at every program that starts. One whose file the EDR
    called malicious is ended. One with a telling command line only raises an
    alert: such commands also have honest uses, and a person decides.
  * Commands from the EDR (end a process, isolate, release) arrive on a Kafka
    topic. Kafka is normally open to the whole network, so each is signed with
    the EDR's verdict key, names one agent, expires, and is carried out once.
  * Isolation is a set of Windows Firewall block rules for every address except
    the broker's, so the order to lift it can still arrive. The rules survive a
    restart; ``DaOrcsAgent.exe --release-isolation`` removes them on the spot.

The watcher polls. A program that lives for less than about a second can be
missed, which is why the block itself is the quarantine and not this.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import subprocess
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

import behaviour
import verdicts

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

LOG = logging.getLogger("ia_endpoint_agent")

DEFAULT_TOPIC = "agent-commands"
# Must match edr/host/commands.py. Not the verdicts' context, so neither kind of
# message can ever be passed off as the other.
CONTEXT = b"daorcs-command-v1\n"
KILL, ISOLATE, RELEASE = "kill", "isolate", "release"
RULE_GROUP = "DaOrcs isolation"
POLL_SECONDS = 0.7
MAX_HASH_BYTES = 512 * 1024 * 1024
ALERT_REPEAT_SECONDS = 600
MAX_ALERTS_PER_MINUTE = 20
# Windows stops, or shows a blue screen, without these.
CRITICAL = frozenset({
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "memory compression",
    "secure system", "fontdrvhost.exe",
})
_ID = re.compile(r"[0-9a-f]{32}")


class ResponseError(Exception):
    """An order that was not carried out, with a reason for the operator."""


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def verify_command(raw: bytes, public_key: Any) -> dict[str, Any]:
    """Return the command in ``raw``, or raise VerdictError."""
    from cryptography.exceptions import InvalidSignature
    if not raw or len(raw) > verdicts.MAX_MESSAGE:
        raise verdicts.VerdictError("empty or oversized message")
    try:
        envelope = json.loads(raw.decode("utf-8"))
        payload = envelope["payload"].encode("utf-8")
        signature = base64.b64decode(envelope["signature"], validate=True)
        public_key.verify(signature, CONTEXT + payload)
        command = json.loads(payload)
    except InvalidSignature as exc:
        raise verdicts.VerdictError("signature does not match the configured key") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise verdicts.VerdictError("not a command message") from exc

    def number(name: str) -> float:
        value = command.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise verdicts.VerdictError(f"signed command has no valid {name}")
        return float(value)

    if (not isinstance(command, dict) or not _ID.fullmatch(str(command.get("id")))
            or not isinstance(command.get("agent_id"), str)
            or command.get("action") not in (KILL, ISOLATE, RELEASE)):
        raise verdicts.VerdictError("signed command is incomplete")
    result = {"id": command["id"], "agent_id": command["agent_id"], "action": command["action"],
              "issued_at": number("issued_at"), "expires_at": number("expires_at")}
    if command["action"] == KILL:
        result.update(pid=int(number("pid")), started=number("started"))
    return result


class CommandListener(verdicts.VerdictListener):
    """The verdict listener, reading the command topic instead."""

    def handle(self, raw: bytes) -> None:
        try:
            command = verify_command(raw, self._key)
        except verdicts.VerdictError as exc:
            LOG.warning("Rejected a command: %s", exc)
            self._on_rejected(str(exc))
            return
        self._store(command)


# ---------------------------------------------------------------------------
# Processes
# ---------------------------------------------------------------------------

def _windows_folder() -> str:
    return os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")).rstrip("\\") + "\\"


def may_end(process: Any) -> str | None:
    """Why a process must not be ended, or None."""
    if process.pid <= 4 or process.pid in (os.getpid(), os.getppid()):
        return "it is Windows itself or this agent"
    if str(process.name()).lower() in CRITICAL:
        try:                                    # malware likes to call itself svchost.exe
            path = os.path.normcase(process.exe() or "")
        except (psutil.Error, OSError):
            path = ""
        if path and not path.startswith(_windows_folder()):
            return None
        return f"{process.name()} is a part of Windows that must keep running"
    return None


def end_process(process: Any) -> int:
    """End a process and everything it started. Returns how many were ended."""
    reason = may_end(process)
    if reason:
        raise ResponseError(f"not ended: {reason}")
    try:
        family = [process, *process.children(recursive=True)]
    except psutil.Error:
        family = [process]
    ended = []
    for member in family:                       # the parent first, so it cannot start a new child
        try:
            if may_end(member) is None:
                member.kill()
                ended.append(member)
        except psutil.NoSuchProcess:
            continue
        except psutil.Error as exc:
            LOG.warning("Could not end process %s: %s", member.pid, exc)
    _, alive = psutil.wait_procs(ended, timeout=5)
    if process in alive or (process not in ended and process.is_running()):
        raise ResponseError("Windows refused to end the process")
    return len(ended) - len(alive)


def end_by_id(pid: int, started: float) -> str:
    if psutil is None:
        raise ResponseError("psutil is missing from this agent")
    try:
        process = psutil.Process(pid)
        # Windows uses a process id again after its process has ended.
        if abs(process.create_time() - started) > 1.0:
            return "it had already ended"
        name = process.name()
        count = end_process(process)
    except psutil.NoSuchProcess:
        return "it had already ended"
    except psutil.Error as exc:
        raise ResponseError(f"Windows refused: {exc}") from exc
    return f"ended {name}" + (f" and {count - 1} started by it" if count > 1 else "")


def end_by_path(path: Path) -> int:
    """End every process that runs this file, so that it can be moved away."""
    if psutil is None:
        return 0
    wanted, count = os.path.normcase(str(path)), 0
    for process in psutil.process_iter():
        try:
            if os.path.normcase(process.exe() or "") == wanted:
                count += end_process(process)
        except (psutil.Error, ResponseError, OSError) as exc:
            LOG.debug("Skipping process %s: %s", process.pid, exc)
    return count


# ---------------------------------------------------------------------------
# Watching
# ---------------------------------------------------------------------------

class ProcessWatcher:
    """Looks at each process once, shortly after it starts."""

    def __init__(
        self, verdict_of: Callable[[str], str | None], any_malicious: Callable[[], bool],
        alert: Callable[..., None], on_malicious: Callable[[Path, str], None] = lambda *_: None,
        end_malicious: bool = True,
    ):
        self._verdict_of, self._any_malicious = verdict_of, any_malicious
        self._alert, self._on_malicious = alert, on_malicious
        self._end = end_malicious
        self._seen: dict[int, float] = {}
        self._hashes: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self._told: dict[tuple[str, str], float] = {}
        self._minute: list[float] = []
        self._recheck = threading.Event()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="daorcs-watch", daemon=True)

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def start(self) -> None:
        if psutil is None:
            LOG.warning("Running programs are not watched: psutil is missing")
            return
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

    def verdicts_changed(self) -> None:
        """A new verdict may be about something that has been running for hours."""
        self._recheck.set()

    def _run(self) -> None:
        first = True
        while not self._stop.is_set():
            try:
                # Everything already running is checked against the verdicts,
                # but its command line is old news after a restart of the agent.
                self.poll(commands=not first)
                if self._recheck.is_set():
                    self._recheck.clear()
                    self.check_running()
                first = False
            except Exception:  # noqa: BLE001 - watching must never stop the agent
                LOG.exception("Watching programs failed; going on")
            self._stop.wait(POLL_SECONDS)

    def poll(self, commands: bool = True) -> None:
        present = set(psutil.pids())
        for pid in [p for p in self._seen if p not in present]:
            del self._seen[pid]
        for pid in present - self._seen.keys():
            try:
                process = psutil.Process(pid)
                self._seen[pid] = process.create_time()
                self._inspect(process, commands)
            except psutil.NoSuchProcess:
                continue
            except (psutil.Error, OSError):
                self._seen.setdefault(pid, 0.0)

    def check_running(self) -> None:
        for process in psutil.process_iter():
            try:
                self._inspect(process, commands=False)
            except (psutil.Error, OSError):
                continue

    def _sha256(self, path: str) -> str | None:
        stat = os.stat(path)
        key = (os.path.normcase(path), stat.st_size, stat.st_mtime_ns)
        if key in self._hashes:
            self._hashes.move_to_end(key)
            return self._hashes[key]
        if stat.st_size > MAX_HASH_BYTES:
            return None
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        self._hashes[key] = digest.hexdigest()
        while len(self._hashes) > 2000:
            self._hashes.popitem(last=False)
        return self._hashes[key]

    def _inspect(self, process: Any, commands: bool) -> None:
        if process.pid in (0, 4, os.getpid()):
            return
        path = process.exe() or ""
        sha256 = None
        if path and self._any_malicious():
            try:
                sha256 = self._sha256(path)
            except OSError:
                sha256 = None
            if sha256 and self._verdict_of(sha256) == verdicts.MALICIOUS:
                self._malicious(process, path, sha256)
                return
        if not commands:
            return
        command = subprocess.list2cmdline(process.cmdline())
        for rule in behaviour.matches(command):
            if rule.severity:
                self._report(process, path, sha256, command, rule.name, rule.description,
                             rule.severity, "none")
                break                           # one alert per program is enough

    def _malicious(self, process: Any, path: str, sha256: str) -> None:
        details = self._details(process, path, sha256, None)
        action = "none"
        # Somebody can block the hash of a copy of cmd.exe. Ending every real
        # cmd.exe from then on would break the PC.
        if self._end and not os.path.normcase(path).startswith(_windows_folder()):
            try:
                end_process(process)
                action = "ended"
                LOG.warning("Ended %s (%s): the EDR found it malicious", path, process.pid)
            except (ResponseError, psutil.Error) as exc:
                LOG.error("Could not end the malicious program %s: %s", path, exc)
                action = "failed"
            self._on_malicious(Path(path), sha256)
        self._send(("malicious", sha256), details, "malicious_program",
                   "A program the EDR found malicious was running", "high", action)

    def _details(self, process: Any, path: str, sha256: str | None,
                 command: str | None) -> dict[str, Any]:
        def ask(question: Callable[[], Any]) -> Any:
            try:
                return question()
            except (psutil.Error, OSError):
                return None

        def parent() -> str | None:
            found = process.parent()
            return f"{found.name()} ({found.pid})" if found else None
        if command is None:
            command = ask(lambda: subprocess.list2cmdline(process.cmdline()))
        return {"pid": process.pid, "started": ask(process.create_time), "name": ask(process.name),
                "path": path, "command": (command or "")[:1000], "user": ask(process.username),
                "parent": ask(parent), "sha256": sha256}

    def _report(self, process: Any, path: str, sha256: str | None, command: str, rule: str,
                description: str, severity: str, action: str) -> None:
        if sha256 is None and path:
            try:
                sha256 = self._sha256(path)
            except OSError:
                pass
        self._send((rule, command), self._details(process, path, sha256, command), rule,
                   description, severity, action)

    def _send(self, key: tuple[str, str], details: dict[str, Any], rule: str, description: str,
              severity: str, action: str) -> None:
        now = time.monotonic()
        self._told = {k: at for k, at in self._told.items() if now - at < ALERT_REPEAT_SECONDS}
        self._minute = [at for at in self._minute if now - at < 60]
        if key in self._told or len(self._minute) >= MAX_ALERTS_PER_MINUTE:
            return
        self._told[key] = now
        self._minute.append(now)
        self._alert({"id": uuid.uuid4().hex, "rule": rule, "description": description,
                     "severity": severity, "action": action, "process": details})


# ---------------------------------------------------------------------------
# Isolation
# ---------------------------------------------------------------------------

def blocked_ranges(allowed: list[str]) -> list[str]:
    """Every address except ``allowed``, as networks Windows Firewall accepts."""
    v4 = [ipaddress.ip_network("0.0.0.0/0")]
    # 255.255.255.255 is how a PC asks for its address; without it, it would
    # lose the address, and with it the way to be released.
    for text in [*allowed, "255.255.255.255"]:
        address = ipaddress.ip_address(text)
        if address.version != 4:
            raise ResponseError("the broker has an IPv6 address, which isolation cannot keep open")
        hole, rest = ipaddress.ip_network(f"{address}/32"), []
        for network in v4:
            rest += network.address_exclude(hole) if hole.subnet_of(network) else [network]
        v4 = rest
    return [str(n) for n in sorted(v4)] + ["::/1", "8000::/1"]


def broker_addresses(servers: list[str]) -> list[str]:
    """``servers`` as host:port. Names are refused: DNS does not work while isolated."""
    found = []
    for server in servers:
        host = server.strip().rpartition(":")[0].strip("[]")
        try:
            address = str(ipaddress.ip_address(host))
        except ValueError:
            raise ResponseError(
                f"the broker is reached by name ({host}); isolation needs its IP address, "
                "or this PC could never be released") from None
        if not ipaddress.ip_address(address).is_loopback and address not in found:
            found.append(address)
    if not found:
        raise ResponseError("no broker address is known")
    return found


def _dhcp_servers() -> list[str]:
    try:
        import winreg
    except ImportError:
        return []
    found = []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as interfaces:
            for index in range(winreg.QueryInfoKey(interfaces)[0]):
                try:
                    with winreg.OpenKey(interfaces, winreg.EnumKey(interfaces, index)) as key:
                        address = ipaddress.ip_address(winreg.QueryValueEx(key, "DhcpServer")[0])
                except (OSError, ValueError):
                    continue
                if address.version == 4 and not address.is_unspecified \
                        and str(address) not in (*found, "255.255.255.255"):
                    found.append(str(address))
    except OSError:
        LOG.debug("No DHCP information", exc_info=True)
    return found


def _powershell(script: str) -> str:
    done = subprocess.run(
        [os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                      r"System32\WindowsPowerShell\v1.0\powershell.exe"),
         "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';" + script],
        capture_output=True, text=True, timeout=60,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if done.returncode:
        raise ResponseError("Windows Firewall refused: " + (done.stderr.strip()[:200] or "no reason"))
    return done.stdout.strip()


def isolate(servers: list[str], run: Callable[[str], str] = _powershell) -> str:
    """Block every address except the broker's. Raises unless the block is in place."""
    allowed = broker_addresses(servers)
    addresses = ",".join(f"'{n}'" for n in blocked_ranges([*allowed, *_dhcp_servers()]))
    if run("@(Get-NetFirewallProfile -PolicyStore ActiveStore | "
           "Where-Object { $_.Enabled -ne 'True' }).Count") != "0":
        raise ResponseError("Windows Firewall is switched off on this PC, so it cannot be isolated")
    release(run)
    try:
        run(f"$r=@({addresses}); foreach ($d in 'Outbound','Inbound') {{ New-NetFirewallRule "
            f"-DisplayName \"{RULE_GROUP} ($d)\" -Group '{RULE_GROUP}' -Direction $d -Action Block "
            "-Profile Any -RemoteAddress $r | Out-Null }")
        if not is_isolated(run):
            raise ResponseError("Windows Firewall did not keep the rules")
    except ResponseError:
        release(run)
        raise
    return "only the EDR can be reached: " + ", ".join(allowed)


def release(run: Callable[[str], str] = _powershell) -> str:
    run(f"Get-NetFirewallRule -Group '{RULE_GROUP}' -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule")
    if is_isolated(run):
        raise ResponseError("the firewall rules could not be removed")
    return "the network is open again"


def is_isolated(run: Callable[[str], str] = _powershell) -> bool:
    return run(f"@(Get-NetFirewallRule -Group '{RULE_GROUP}' -ErrorAction SilentlyContinue | "
               "Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }).Count") == "2"
