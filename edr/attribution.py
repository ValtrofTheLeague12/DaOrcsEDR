"""Work out which guest processes belong to the sample.

A sandbox guest is never quiet: updaters, search indexing and telemetry run
during every observation window. Only activity of the sample's own process tree
says anything about the sample, so scoring and the network report both start
from here.
"""
import json
import re
from pathlib import Path

# Windows opens these *instead of* a file it cannot run, with the file name on
# the command line. Seeing one means the sample was not executed.
NOT_EXECUTION = {"openwith.exe", "explorer.exe", "notepad.exe", "schtasks.exe",
                 "smartscreen.exe", "sshd.exe", "sftp-server.exe", "werfault.exe"}


def iter_events(path):
    path = Path(path)
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                if not isinstance(event.get("data"), dict):
                    event["data"] = {}
                yield event


def to_int(value):
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def base_name(value):
    return str(value or "").replace("\\", "/").rsplit("/", 1)[-1]


def _device_free(path):
    """``\\Device\\HarddiskVolume1\\x`` and ``C:\\x`` both become ``\\x``, in lower case."""
    text = re.sub(r"^\\\\\?\\|^\\\?\?\\", "", str(path or "").replace("/", "\\"))
    return re.sub(r"^(?:\\Device\\[^\\]+|[A-Za-z]:)", "", text, flags=re.I).lower()


class FileMap:
    """Which processes created, renamed or deleted which files, as Windows reported it.

    Windows does not report who *changed* an existing file here, and the sensor
    drops events on a busy guest, so "unknown" is a normal answer.
    """
    CREATED, RENAMED, DELETED = 30, 27, 26

    def __init__(self, events):
        self.writers, self.by_pid = {}, {}
        for event in events:
            data = event["data"]
            if event.get("sensor") != "etw" or "Kernel-File" not in str(data.get("provider")):
                continue
            kind, pid = data.get("event_id"), to_int(event.get("pid"))
            if kind not in (self.CREATED, self.RENAMED, self.DELETED) or pid is None:
                continue
            path = _device_free(data.get("FileName") or data.get("FilePath"))
            self.by_pid.setdefault(pid, []).append((kind, path))
            if kind != self.DELETED:
                self.writers.setdefault(path, set()).add(pid)
        self.available = bool(self.by_pid)

    def owner(self, path, sample_pids):
        """"sample", "other", "unknown", or None when the run cannot tell at all."""
        if not self.available or not sample_pids:
            return None
        pids = self.writers.get(_device_free(path), set())
        if pids & sample_pids:
            return "sample"
        return "other" if pids - {4} else "unknown"


class ProcessMap:
    """Process names and the sample's descendants, from polling and ETW together.

    Polling sees a process only if it is alive at a sampling moment; ETW sees
    every start. A PID is treated as one process for the whole run: Windows does
    reuse PIDs, but rarely within a window of minutes.
    """

    def __init__(self, events, sample_name=None):
        self.names, self.parents = {}, {}
        self.sample_pids = set()
        sample = str(sample_name or "").lower()
        # Whole file name only: "a.exe" must not match inside "java.exe".
        mentioned = re.compile(r"(?<![\w.\-])" + re.escape(sample) + r"(?![\w.\-])")
        roots, etw_starts, threads = set(), 0, []
        for event in events:
            data, kind = event["data"], event.get("type")
            if event.get("sensor") == "process" and kind in ("process_start", "process_observed"):
                pid, parent = to_int(data.get("pid")), to_int(data.get("ppid"))
                name, command = base_name(data.get("exe") or data.get("name")), data.get("cmdline")
                started = kind == "process_start"
            elif (event.get("sensor") == "etw" and data.get("event_id") == 1
                  and "Kernel-Process" in str(data.get("provider"))):
                pid, parent = to_int(data.get("ProcessID")), to_int(data.get("ParentProcessID"))
                name, command, started = base_name(data.get("ImageName")), None, True
                etw_starts += 1
            elif (event.get("sensor") == "etw" and data.get("event_id") == 3
                  and "Kernel-Process" in str(data.get("provider"))):
                threads.append((to_int(event.get("pid")), to_int(data.get("ProcessID"))))
                continue
            else:
                continue
            if pid is None:
                continue
            self.names.setdefault(pid, name or "unknown")
            if parent is not None and parent != pid:
                self.parents.setdefault(pid, parent)
            if sample and started and (name.lower() == sample or (
                    name.lower() not in NOT_EXECUTION
                    and mentioned.search(str(command or "").lower()))):
                roots.add(pid)
        self.sample_pids = set(roots)
        # target -> source. A program that starts a thread in another program
        # makes it run its own code, so from then on that one is the sample too.
        self.injected = {}
        grew = bool(roots)
        while grew:
            grew = False
            for pid, parent in self.parents.items():
                if parent in self.sample_pids and pid not in self.sample_pids:
                    self.sample_pids.add(pid)
                    grew = True
            for source, target in threads:
                if (source in self.sample_pids and target not in self.sample_pids
                        and target not in (None, 0, 4)
                        # Windows itself starts the first thread of a new child this way.
                        and self.parents.get(target) != source):
                    self.injected[target] = source
                    self.sample_pids.add(target)
                    grew = True
        # False needs ETW: polling alone misses a process that lives for less
        # than one sampling interval, so without ETW the answer is "unknown".
        self.sample_executed = True if roots else False if sample and etw_starts else None

    def name(self, pid):
        if pid is None:
            return None
        return "System" if pid == 4 else self.names.get(pid, "unknown")
