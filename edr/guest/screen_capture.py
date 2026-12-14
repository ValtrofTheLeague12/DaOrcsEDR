"""Screen evidence: periodic screenshots + optional recording (dxcam + OpenCV).

Must run in the interactive user session (the Windows service launches the agent there).
dxcam objects are created and used inside the sensor thread only.
"""
import datetime
import hashlib
import logging
import threading
import time
from pathlib import Path

log = logging.getLogger("edr.screen")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ScreenCapture:
    def __init__(self, base_dir):
        import dxcam
        self.shots_dir = Path(base_dir) / "screenshots"
        self.video_dir = Path(base_dir) / "recordings"
        for d in (self.shots_dir, self.video_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.cam = None
        for kwargs in ({"backend": "winrt"}, {"backend": "dxgi"}, {}):
            try:
                self.cam = dxcam.create(output_color="BGR", **kwargs)   # BGR so cv2 colors are right
                log.info("capture backend: %s", kwargs or "default")
                break
            except Exception as e:
                log.warning("capture backend %s failed: %s", kwargs, e)
        if self.cam is None:
            raise RuntimeError("no working capture backend (try mss/GDI as a fallback)")

    def screenshot(self):
        import cv2
        frame = self.cam.grab()          # None when the screen has not changed
        if frame is None:
            # The desktop is idle. grab() only produces a frame when the screen
            # actually changes, so on a static guest it would return None
            # indefinitely and the sensor would record nothing at all. Fall
            # back to the last duplicated frame so every interval still yields
            # an image (the initial "start" shot in particular).
            frame = self.cam.get_latest_frame()
        if frame is None:
            return None
        path = self.shots_dir / f"shot_{time.time_ns()}.png"
        if not cv2.imwrite(str(path), frame):
            log.error("failed to write %s", path)
            return None
        return {"name": path.name, "path": str(path), "sha256": _sha256(path), "size": path.stat().st_size}

    def record(self, seconds=30, fps=5, stop_event=None):
        import cv2
        seconds = min(max(int(abs(seconds or 10)), 1), 120)
        stop_event = stop_event or threading.Event()
        path = self.video_dir / f"rec_{time.time_ns()}.mp4"
        writer = None
        self.cam.start(target_fps=fps, video_mode=True)
        try:
            end = time.monotonic() + seconds
            while time.monotonic() < end and not stop_event.is_set():
                frame = self.cam.get_latest_frame()
                if writer is None:
                    h, w = frame.shape[:2]
                    writer = cv2.VideoWriter(str(path), cv2.VideoWriter_fourcc(*"mp4v"), fps, (w, h))
                writer.write(frame)
                time.sleep(1 / fps)
        finally:
            self.cam.stop()
            if writer:
                writer.release()
        if not path.exists() or path.stat().st_size == 0:
            return None
        return {"name": path.name, "path": str(path), "sha256": _sha256(path), "size": path.stat().st_size}

    def close(self):
        try:
            self.cam.release()
        except Exception:
            pass


class ScreenSensor:
    name = "screen"

    def __init__(self, cfg: dict, emit, shipper, work_dir):
        self.interval = float(cfg.get("interval_seconds", 10))
        self.upload = bool(cfg.get("upload", True))
        self.emit, self.shipper = emit, shipper
        self.base_dir = Path(work_dir) / "screen"
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="screen", daemon=True)
        self.shots = 0
        self.error = None

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(30)

    def status(self):
        return {"running": self._thread.is_alive(), "shots": self.shots, "error": self.error}

    def _shoot(self, reason):
        info = self.cap.screenshot()
        if not info:
            return
        self.shots += 1
        self.emit("screen", "screenshot", {**{k: info[k] for k in ("name", "sha256", "size")}, "reason": reason})
        if self.upload:
            self.shipper.send_file(info["path"], "screenshot")

    def _loop(self):
        try:
            self.cap = ScreenCapture(self.base_dir)
        except Exception as e:
            self.error = str(e)
            self.emit("screen", "sensor_error", {"error": str(e)})
            return
        try:
            self._shoot("start")
            while not self._stop.wait(self.interval):
                self._shoot("periodic")
            self._shoot("final")
        except Exception as e:
            self.error = str(e)
            log.exception("screen sensor failed")
            self.emit("screen", "sensor_error", {"error": str(e)})
        finally:
            self.cap.close()
