"""The screenshots of a run as a short picture story for the report.

The sensors take one about every ten seconds and store it as evidence. Most look
the same, so only those where something changed are shown, as small JPEG copies in
the results folder; the originals stay where they are.
"""
import datetime
import shutil
from pathlib import Path

from ..attribution import iter_events

MOST = 12


def _time(text):
    try:
        return datetime.datetime.fromisoformat(str(text))
    except ValueError:
        return None


def _small(path):
    from PIL import Image
    with Image.open(path) as picture:
        return picture.convert("L").resize((64, 48)).tobytes()


def _changed(one, two):
    return one is None or two is None or sum(
        1 for a, b in zip(one, two) if abs(a - b) > 16) > 0.01 * len(one)


def collect(run_dir, results, launched_at) -> list:
    """[{file, seconds}] with the time since the program was started."""
    run_dir, results = Path(run_dir), Path(results)
    start, shots = _time(launched_at), []
    for event in iter_events(run_dir / "events.jsonl"):
        if event.get("type") != "screenshot":
            continue
        when, name = _time(event.get("ts_utc")), Path(str(event["data"].get("name"))).name
        path = run_dir / "artifacts" / name
        if when and path.is_file():
            shots.append((round((when - start).total_seconds()) if start else None, path))
    if (results / "host_after.png").is_file():
        shots.append((None, results / "host_after.png"))
    kept, last = [], None
    for seconds, path in shots:
        try:
            look = _small(path)
        except Exception:                   # noqa: BLE001 - show it rather than lose it
            look = None
        if not kept or _changed(last, look):
            kept.append((seconds, path))
            last = look
    if len(kept) > MOST:                    # keep the first and last, and an even choice between
        kept = [kept[round(i * (len(kept) - 1) / (MOST - 1))] for i in range(MOST)]
    story = []
    for number, (seconds, path) in enumerate(kept, 1):
        target = results / f"screen_{number:02d}.jpg"
        try:
            from PIL import Image
            with Image.open(path) as picture:
                picture.convert("RGB").save(target, "JPEG", quality=82)
        except Exception:                   # noqa: BLE001
            target = target.with_suffix(".png")
            shutil.copyfile(path, target)
        story.append({"file": target.name, "seconds": seconds})
    return story
