"""Verdicts from the EDR: verify them, receive them, and restore released files.

Kafka is normally unauthenticated here, so anybody who can reach the broker can
write to the verdict topic. A forged "benign" would hand malware back to the
user, so every verdict is signed with Ed25519 by the EDR. The agent holds only
the public key: it can check a verdict, and a stolen agent.json cannot make one.

Receiving and acting are separate on purpose. The listener thread only stores
verdicts; the scan loop applies them, so files are moved by one thread only.
"""
from __future__ import annotations

import base64
import json
import logging
import math
import os
import re
import shutil
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

LOG = logging.getLogger("ia_endpoint_agent")

DEFAULT_TOPIC = "analysis-verdicts"
MALICIOUS, BENIGN = "malicious", "benign"
# Signed together with the payload, so a signature made for anything else with
# the same key can never pass as a verdict. Must match edr/host/verdicts.py.
CONTEXT = b"daorcs-verdict-v1\n"
MAX_MESSAGE = 64 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


class VerdictError(ValueError):
    pass


def load_public_key(text: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        return Ed25519PublicKey.from_public_bytes(
            base64.b64decode(str(text).strip(), validate=True))
    except ValueError as exc:
        raise VerdictError(
            "verdicts.public_key is not a valid key; copy it from "
            "'python -m edr.host.bridge keygen'") from exc


def verify(raw: bytes, public_key: Any) -> dict[str, Any]:
    """Return the verdict in ``raw``, or raise VerdictError."""
    from cryptography.exceptions import InvalidSignature
    if not raw or len(raw) > MAX_MESSAGE:
        raise VerdictError("empty or oversized message")
    try:
        envelope = json.loads(raw.decode("utf-8"))
        payload = envelope["payload"].encode("utf-8")
        signature = base64.b64decode(envelope["signature"], validate=True)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise VerdictError("not a verdict message") from exc
    try:
        public_key.verify(signature, CONTEXT + payload)
    except InvalidSignature as exc:
        raise VerdictError("signature does not match the configured key") from exc
    try:
        verdict = json.loads(payload)
    except ValueError as exc:
        raise VerdictError("signed payload is not JSON") from exc
    decided = verdict.get("decided_at") if isinstance(verdict, dict) else None
    if (not isinstance(verdict, dict)
            or not isinstance(verdict.get("sha256"), str)
            or not _SHA256.fullmatch(verdict["sha256"])
            or verdict.get("verdict") not in (MALICIOUS, BENIGN)
            or not isinstance(decided, (int, float)) or isinstance(decided, bool)
            or not math.isfinite(decided)):
        raise VerdictError("signed payload is incomplete")
    return {
        "sha256": verdict["sha256"],
        "verdict": verdict["verdict"],
        "decided_at": float(decided),
        "reason": str(verdict.get("reason") or "")[:500],
        "run_id": str(verdict.get("run_id") or "")[:100],
    }


class VerdictListener:
    """Background thread that hands every valid verdict to ``store``."""

    def __init__(
        self, consumer_factory: Callable[[dict[str, Any]], Any],
        settings: dict[str, Any], topic: str, public_key: Any,
        store: Callable[[dict[str, Any]], bool],
        on_rejected: Callable[[str], None] = lambda _reason: None,
    ):
        self._factory = consumer_factory
        self._settings = {
            "allow.auto.create.topics": False,
            # Notice within half a minute when the topic is created later on.
            "topic.metadata.refresh.interval.ms": 30000,
            **settings,
            # A new group each start, read from the beginning. A shared group
            # would split verdicts between agents (cloned VMs share a host
            # name), and each of them needs every verdict. Older and
            # repeated ones are ignored when they are stored.
            "group.id": f"daorcs-verdicts-{uuid.uuid4().hex}",
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
        self._topic = topic
        self._key = public_key
        self._store = store
        self._on_rejected = on_rejected
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="daorcs-verdicts", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

    def handle(self, raw: bytes) -> None:
        try:
            verdict = verify(raw, self._key)
        except VerdictError as exc:
            LOG.warning("Rejected a verdict message: %s", exc)
            self._on_rejected(str(exc))
            return
        if self._store(verdict):
            LOG.info("Verdict received: %s is %s", verdict["sha256"], verdict["verdict"])

    def _run(self) -> None:
        while not self._stop.is_set():
            consumer = None
            try:
                consumer = self._factory(self._settings)
                consumer.subscribe([self._topic])
                LOG.info("Listening on %s", self._topic)
                while not self._stop.is_set():
                    message = consumer.poll(1.0)
                    if message is None:
                        continue
                    if message.error():
                        # Broker down or topic not created yet: the client
                        # library keeps retrying by itself.
                        LOG.debug("Verdict consumer: %s", message.error())
                        self._stop.wait(1.0)
                        continue
                    self.handle(message.value())
            except Exception:  # noqa: BLE001 - verdicts must never stop the agent
                LOG.exception("Listener failed; restarting in 30 seconds")
                self._stop.wait(30)
            finally:
                if consumer is not None:
                    try:
                        consumer.close()
                    except Exception:  # noqa: BLE001
                        LOG.debug("Closing the verdict consumer raised", exc_info=True)


def _real_path(stream: Any, fallback: Path) -> str:
    """Where an open file really is, after any junction or link."""
    if os.name != "nt":
        return os.path.realpath(fallback)
    import ctypes
    import msvcrt
    from ctypes import wintypes
    function = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    function.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    function.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    if not function(msvcrt.get_osfhandle(stream.fileno()), buffer, len(buffer), 0):
        raise OSError(ctypes.get_last_error(), "cannot resolve the restored file's path")
    text = buffer.value
    if text.startswith("\\\\?\\UNC\\"):
        return "\\\\" + text[8:]
    return text[4:] if text.startswith("\\\\?\\") else text


def _long_path(path: Path) -> str:
    """Expand short names such as ``THE4TH~1``, without following links."""
    if os.name != "nt":
        return str(path)
    import ctypes
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.windll.kernel32.GetLongPathNameW(str(path), buffer, len(buffer))
    return buffer.value if 0 < length < len(buffer) else str(path)


def _free_name(wanted: Path) -> Path:
    if not os.path.lexists(wanted):
        return wanted
    for number in range(1, 1000):
        suffix = " (restored)" if number == 1 else f" (restored {number})"
        candidate = wanted.with_name(wanted.stem + suffix + wanted.suffix)
        if not os.path.lexists(candidate):
            return candidate
    raise FileExistsError(f"no free name next to {wanted}")


def restore_file(stored: Path, original: Path, sha256_of: Callable[[Path], str],
                 sha256: str) -> Path:
    """Put a quarantined file back, and return where it went.

    The agent is SYSTEM and the destination belongs to a user, who could swap
    the folder for a junction into System32 and have SYSTEM write there. So the
    file is created empty, the place it *really* ended up is checked through the
    open handle, and only then is anything written. The folder cannot be swapped
    afterwards while that handle is open.

    The content is copied rather than moved: a moved file would keep the
    SYSTEM-only permissions of the quarantine, a new one gets the folder's.
    """
    if sha256_of(stored) != sha256:
        raise ValueError(f"quarantined copy of {original.name} was changed; not restoring it")
    target = _free_name(original)
    complete = False
    with target.open("xb") as output:
        try:
            real = _real_path(output, target)
            if os.path.normcase(real) != os.path.normcase(_long_path(target)):
                raise PermissionError(f"{target} leads to {real}; not restoring through a link")
            with stored.open("rb") as source:
                shutil.copyfileobj(source, output, 1024 * 1024)
            output.flush()
            # Keep the mark of the web, or Windows would stop warning about it.
            try:
                with open(f"{stored}:Zone.Identifier", "rb") as source:
                    mark = source.read(64 * 1024)
                with open(f"{target}:Zone.Identifier", "wb") as copy:
                    copy.write(mark)
            except OSError:
                pass
            complete = True
        finally:
            if not complete:
                output.close()
                target.unlink(missing_ok=True)
    if sha256_of(target) != sha256:
        target.unlink(missing_ok=True)
        raise OSError(f"restored copy of {original.name} does not match")
    stored.unlink()
    return target
