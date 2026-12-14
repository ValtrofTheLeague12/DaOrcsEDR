"""ETW sensor (user-mode) built on the `pywintrace` package (import name: etw).

Providers, optional event-id allowlists and per-provider rate limits come from config.yaml.
Verify GUIDs on your build with:  logman query providers "Microsoft-Windows-Kernel-Process"
"""
import ctypes
import logging
import os
import threading
import time

log = logging.getLogger("edr.etw")


class _Limiter:
    """Token bucket: rate events/second, 0 = unlimited."""

    def __init__(self, rate):
        self.rate = float(rate)
        self.tokens = self.rate
        self.t = time.monotonic()

    def allow(self):
        if self.rate <= 0:
            return True
        now = time.monotonic()
        self.tokens = min(self.rate, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


# After a stop request, time allowed to finish events already in the buffers.
DRAIN_SECONDS = 10
_FILETIME_EPOCH = 11644473600       # seconds from 1601 to 1970


def _prefiltered(consumer_class, collector):
    """pywintrace's consumer, but asking first whether an event is wanted.

    Decoding costs milliseconds per event, and pywintrace decodes before it
    calls back. Dropping unwanted events afterwards therefore saved nothing: on
    a busy guest the sensor fell minutes behind and never reached the sample.
    """
    class Consumer(consumer_class):
        def _processEvent(self, record):
            try:
                header = record.contents.EventHeader
                if not collector._wanted(bytes(header.ProviderId), header.EventDescriptor.Id,
                                         header.TimeStamp):
                    return
                if collector._own_thread(bytes(header.ProviderId), header.EventDescriptor.Id,
                                         header.ProcessId, record.contents):
                    return
            except Exception:
                log.exception("ETW filter error")
            super()._processEvent(record)
    return Consumer


def _norm_guid(g) -> str:
    return str(g).strip("{}").lower()


class EtwCollector:
    name = "etw"

    def __init__(self, etw_cfg: dict, emit):
        self.cfg = etw_cfg
        self.emit = emit
        self.job = None
        self.my_pid = os.getpid()
        self._lock = threading.Lock()
        self.counts = {}
        self.drops = {}
        self.lag = 0.0                  # how far behind real time we are reading
        self._drain_until = None
        self._by_raw = {}               # the same providers, keyed by binary GUID
        self._by_guid = {}
        for p in etw_cfg.get("providers", []):
            if p.get("enabled", True):
                self._by_guid[_norm_guid(p["guid"])] = {
                    "name": p["name"],
                    # Applied by Windows itself, so these cost us nothing.
                    "keywords": int(p.get("keywords") or 0),
                    "ids": set(p.get("event_ids") or []),
                    # Never rate-limited: one per connection, and worth more
                    # than the per-packet events that use up the allowance.
                    "always": set(p.get("always_ids") or []),
                    # Kept only when one process does it to another.
                    "remote": set(p.get("remote_only_ids") or []),
                    "limiter": _Limiter(p.get("rate_limit", 0)),
                }

    def start(self):
        from etw import ETW, ProviderInfo          # pip install pywintrace
        from etw import etw as etw_module
        from etw.GUID import GUID
        providers = []
        for g, v in self._by_guid.items():
            guid = GUID("{%s}" % g.upper())
            self._by_raw[bytes(guid)] = v
            providers.append(ProviderInfo(v["name"], guid, any_keywords=v["keywords"] or None))
        if not providers:
            raise RuntimeError("no ETW providers enabled in config")
        self.job = ETW(session_name=self.cfg.get("session_name", "EDRSession"),
                       providers=providers, event_callback=self._on_event)
        # ETW.start() builds its consumer from this module-level name.
        original = etw_module.EventConsumer
        etw_module.EventConsumer = _prefiltered(original, self)
        try:
            self.job.start()
        finally:
            etw_module.EventConsumer = original
        log.info("ETW session started with %d providers", len(providers))

    def stop(self):
        if self.job:
            self._drain_until = time.monotonic() + DRAIN_SECONDS
            try:
                self.job.stop()
            except Exception as e:
                log.warning("ETW stop failed: %s", e)
            self.job = None

    def status(self):
        with self._lock:
            return {"running": self.job is not None, "events": dict(self.counts), "rate_limited": dict(self.drops),
                    "lag_seconds": round(self.lag, 1)}

    def _wanted(self, raw_guid, eid, timestamp) -> bool:
        """Decide from the header alone. Called for every event: keep it cheap."""
        if self._drain_until is not None and time.monotonic() > self._drain_until:
            return False
        self.lag = max(0.0, time.time() - (timestamp / 1e7 - _FILETIME_EPOCH))
        prov = self._by_raw.get(raw_guid)
        if prov is None:
            return True
        if prov["ids"] and eid not in prov["ids"]:
            return False
        if eid in prov["always"] or eid in prov["remote"] or prov["limiter"].allow():
            return True
        with self._lock:
            self.drops[prov["name"]] = self.drops.get(prov["name"], 0) + 1
        return False

    def _own_thread(self, raw_guid, eid, pid, record) -> bool:
        """A process starting a thread in itself: thousands a minute, and no news.

        The first field of the event is the process the thread belongs to, and
        reading it here saves decoding the rest.
        """
        prov = self._by_raw.get(raw_guid)
        if prov is None or eid not in prov["remote"] or record.UserDataLength < 4:
            return False
        return ctypes.cast(record.UserData, ctypes.POINTER(ctypes.c_uint32))[0] == pid

    def _on_event(self, x):
        try:
            event = x[1] if isinstance(x, tuple) and len(x) == 2 else x
            if not isinstance(event, dict):
                return
            hdr = event.get("EventHeader", {}) or {}
            eid = (hdr.get("EventDescriptor", {}) or {}).get("Id")
            pid = hdr.get("ProcessId")
            if event.get("PID") is not None:
                # Kernel-Network: the header names whichever process was running
                # when the packet was handled (often 0); this is the owner.
                try:
                    pid = int(str(event["PID"]), 0)
                except ValueError:
                    pass
            if pid == self.my_pid:
                return                                  # ignore our own noise
            prov = self._by_guid.get(_norm_guid(hdr.get("ProviderId", "")))
            pname = prov["name"] if prov else "unknown"
            with self._lock:
                self.counts[pname] = self.counts.get(pname, 0) + 1
            data = {k: v for k, v in event.items() if k != "EventHeader"}
            data.update({"provider": pname, "event_id": eid, "tid": hdr.get("ThreadId")})
            self.emit("etw", "etw_event", data, pid=pid)
        except Exception:
            log.exception("ETW callback error")
