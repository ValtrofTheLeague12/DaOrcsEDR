"""Periodic process inventory and resource sampling for sandbox evidence."""
import logging
import threading
import time

log = logging.getLogger("edr.process")


class ProcessSensor:
    name = "process"

    def __init__(self, cfg: dict, emit):
        self.interval = max(0.5, float(cfg.get("interval_seconds", 3)))
        self.command_line_limit = max(0, int(cfg.get("command_line_max_chars", 2048)))
        self.emit = emit
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="process", daemon=True)
        self._psutil = None
        self._active = {}
        self._last_sample = None
        self._lock = threading.Lock()
        self.samples = 0
        self.tracked = 0
        self.error = None

    def start(self):
        import psutil

        self._psutil = psutil
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(15)
        if self._thread.is_alive():
            log.warning("process sensor did not stop within 15 seconds")
        elif self._last_sample is not None and self.error is None:
            self._sample()

    def status(self):
        with self._lock:
            return {
                "running": self._thread.is_alive(),
                "samples": self.samples,
                "tracked": self.tracked,
                "error": self.error,
            }

    def _read_processes(self):
        psutil = self._psutil
        records, unavailable = {}, set()
        ignored = (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, NotImplementedError)

        for proc in psutil.process_iter():
            pid = proc.pid
            try:
                with proc.oneshot():
                    create_time = proc.create_time()
                    cpu_times = proc.cpu_times()
                    memory = proc.memory_info()
                    io = self._safe(proc.io_counters, ignored)
                    handles = self._safe(proc.num_handles, ignored)
                    cmdline = self._safe(proc.cmdline, ignored) or []
                    records[pid] = {
                        "pid": pid,
                        "ppid": self._safe(proc.ppid, ignored),
                        "name": self._safe(proc.name, ignored) or "unknown",
                        "exe": self._safe(proc.exe, ignored),
                        "cmdline": " ".join(cmdline)[:self.command_line_limit],
                        "create_time": create_time,
                        "instance_id": f"{pid}:{int(create_time * 1000000)}",
                        "cpu_seconds": cpu_times.user + cpu_times.system,
                        "rss_bytes": memory.rss,
                        "vms_bytes": memory.vms,
                        "threads": self._safe(proc.num_threads, ignored),
                        "handles": handles,
                        "read_bytes": getattr(io, "read_bytes", None),
                        "write_bytes": getattr(io, "write_bytes", None),
                    }
            except psutil.AccessDenied:
                unavailable.add(pid)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
        return records, unavailable

    @staticmethod
    def _safe(call, ignored):
        try:
            return call()
        except ignored:
            return None

    def _sample(self):
        records, unavailable = self._read_processes()
        now = time.monotonic()
        elapsed = max(now - self._last_sample, 0.001) if self._last_sample is not None else None
        previous = self._active
        current_ids = {pid: rec["instance_id"] for pid, rec in records.items()}

        for pid, old in previous.items():
            new = records.get(pid)
            if new is not None and new["instance_id"] != old["instance_id"]:
                self.emit("process", "process_exit", {
                    "instance_id": old["instance_id"], "pid": pid, "reason": "pid_reused",
                }, pid=pid)
            elif new is None and pid not in unavailable:
                self.emit("process", "process_exit", {
                    "instance_id": old["instance_id"], "pid": pid, "reason": "not_in_snapshot",
                }, pid=pid)

        baseline = self._last_sample is None
        for pid, rec in records.items():
            old = previous.get(pid)
            if old and old["instance_id"] != rec["instance_id"]:
                old = None
            parent_id = current_ids.get(rec["ppid"])
            if old is None:
                self.emit("process", "process_observed" if baseline else "process_start", {
                    "instance_id": rec["instance_id"],
                    "pid": pid,
                    "ppid": rec["ppid"],
                    "parent_instance_id": parent_id,
                    "name": rec["name"],
                    "exe": rec["exe"],
                    "cmdline": rec["cmdline"],
                    "create_time": rec["create_time"],
                }, pid=pid)

            old_cpu = old.get("cpu_seconds") if old else None
            cpu_pct = (max(0.0, rec["cpu_seconds"] - old_cpu) / elapsed * 100.0
                       if old_cpu is not None and elapsed else 0.0)
            metrics = {
                "instance_id": rec["instance_id"],
                "pid": pid,
                "cpu_pct": round(cpu_pct, 2),
                "cpu_seconds": round(rec["cpu_seconds"], 3),
                "rss_bytes": rec["rss_bytes"],
                "vms_bytes": rec["vms_bytes"],
                "threads": rec["threads"],
                "handles": rec["handles"],
                "read_bytes_total": rec["read_bytes"],
                "write_bytes_total": rec["write_bytes"],
            }
            if old and elapsed:
                for field, event_field in (("read_bytes", "read_bytes_per_sec"),
                                           ("write_bytes", "write_bytes_per_sec")):
                    before, after = old.get(field), rec.get(field)
                    if before is not None and after is not None:
                        metrics[event_field] = round(max(0, after - before) / elapsed, 2)
            self.emit("process", "process_metrics", metrics, pid=pid)

        next_active = {pid: rec for pid, rec in records.items()}
        for pid in unavailable:
            if pid in previous and pid not in next_active:
                next_active[pid] = previous[pid]
        self._active = next_active
        self._last_sample = now
        with self._lock:
            self.samples += 1
            self.tracked = len(self._active)

    def _run(self):
        try:
            while not self._stop.is_set():
                self._sample()
                if self._stop.wait(self.interval):
                    break
        except Exception as exc:
            self.error = str(exc)
            log.exception("process sensor failed")
            self.emit("process", "sensor_error", {"error": str(exc)})
