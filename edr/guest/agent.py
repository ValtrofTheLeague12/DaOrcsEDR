"""EDR guest agent: connects to the gateway, runs the sensors, ships evidence.

Run it directly for debugging:   python -m edr.guest.agent --config config.yaml
In the lab image it is started (and restarted) by the Windows service in edr_agent_service.py.
Exit code 0 = clean stop (run finished); anything else makes the service restart it.
"""
import argparse
import logging
import os
import platform
import signal
import sys
import threading
from pathlib import Path

from ..config import load_config
from ..events import EventChain
from ..shipper import Shipper

log = logging.getLogger("edr.agent")


class Agent:
    def __init__(self, cfg):
        self.cfg = cfg
        self.acfg = cfg["agent"]
        self.stop_event = threading.Event()
        self.work_dir = Path(self.acfg["work_dir"])
        self.work_dir.mkdir(parents=True, exist_ok=True)
        agent_id = self.acfg.get("agent_id") or platform.node()
        self.shipper = Shipper(cfg["gateway"], self.acfg, agent_id)
        self.chain = None
        self.sensors = []

    def emit(self, sensor, etype, data=None, pid=None):
        return self.chain.emit(sensor, etype, data, pid)

    def _build_sensors(self):
        enabled = self.acfg["sensors"]
        if enabled.get("etw"):
            from .etw_collector import EtwCollector
            self.sensors.append(EtwCollector(self.acfg["etw"], self.emit))
        if enabled.get("screen"):
            from .screen_capture import ScreenSensor
            self.sensors.append(ScreenSensor(self.acfg["screen"], self.emit, self.shipper, self.work_dir))
        if enabled.get("process"):
            from .process_sensor import ProcessSensor
            self.sensors.append(ProcessSensor(self.acfg["process"], self.emit))
        if enabled.get("persistence_diff"):
            from .persistence_diff import PersistenceSensor
            self.sensors.append(PersistenceSensor(self.acfg["persistence"], self.emit, self.shipper))

    def run(self) -> int:
        run_id = self.shipper.start()            # blocks until the gateway answers
        self.chain = EventChain(run_id, self.shipper.send_event)
        self.emit("agent", "agent_started", {
            "hostname": platform.node(), "os": platform.platform(), "python": sys.version.split()[0],
            "pid": os.getpid(), "sensors": self.acfg["sensors"]})
        self._build_sensors()
        for s in list(self.sensors):
            try:
                s.start()
            except Exception as e:
                log.exception("sensor %s failed to start", s.name)
                self.emit("agent", "sensor_error", {"sensor": s.name, "error": str(e)})
                self.sensors.remove(s)
        self._heartbeat_loop()
        return self._shutdown()

    def _heartbeat_loop(self):
        period = float(self.acfg.get("heartbeat_seconds", 2))
        while not self.stop_event.is_set() and not self.shipper.stop_requested.is_set():
            self.emit("agent", "heartbeat", {
                "sensors": {s.name: s.status() for s in self.sensors}, "dropped": self.shipper.dropped})
            self.stop_event.wait(period)

    def _shutdown(self) -> int:
        for s in reversed(self.sensors):     # persistence diff + final screenshot happen in stop()
            try:
                s.stop()
            except Exception as e:
                log.exception("sensor %s failed to stop", s.name)
                self.emit("agent", "sensor_error", {"sensor": s.name, "error": str(e)})
        self.emit("agent", "agent_stopped", {"dropped": self.shipper.dropped})
        self.shipper.close(timeout=60)
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    cfg = load_config(args.config)
    work = Path(cfg["agent"]["work_dir"])
    work.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=[logging.FileHandler(work / "agent.log", encoding="utf-8"), logging.StreamHandler()])
    agent = Agent(cfg)
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: agent.stop_event.set())
        except (ValueError, OSError):
            pass
    try:
        sys.exit(agent.run())
    except Exception:
        log.exception("agent crashed")
        sys.exit(1)


if __name__ == "__main__":
    main()
