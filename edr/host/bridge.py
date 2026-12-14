"""Kafka intake bridge from the endpoint agent to static and dynamic analysis."""
import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import tempfile
import time
from functools import partial
from pathlib import Path

from ..config import ConfigError, get_vm_profile, load_config
from . import blocklist
from . import commands
from . import orchestrator
from . import records
from . import status
from . import verdicts
from .autopilot import Autopilot
from .results import REPORT, RESULTS
from .static_analyzer import StaticAnalysisError, analyze
from .vm_manager import VmError

log = logging.getLogger("edr.bridge")
MAX_CHUNK_BYTES = 256 * 1024
MAX_CHUNKS = 65536
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _safe_filename(value) -> str:
    name = str(value or "sample.bin").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(" .")
    return (name or "sample.bin")[:180]


class SampleAssembler:
    """Durably assembles the endpoint agent's start/chunk/complete messages."""

    def __init__(self, inbox_dir, max_sample_bytes=100 * 1024 * 1024):
        self.inbox_dir = Path(inbox_dir)
        self.parts_dir = self.inbox_dir / ".parts"
        self.parts_dir.mkdir(parents=True, exist_ok=True)
        self.max_sample_bytes = int(max_sample_bytes)

    def _sample_sha(self, message):
        sha256 = message.get("sha256")
        if not isinstance(sha256, str) or not SHA256_RE.fullmatch(sha256):
            raise ValueError("invalid sample sha256")
        return sha256

    def _complete_path(self, sha256):
        return self.inbox_dir / (sha256 + ".bin")

    def handle(self, message):
        if not isinstance(message, dict):
            raise ValueError("Kafka sample message must be a JSON object")
        event = message.get("event")
        if event not in {"sample_start", "sample_chunk", "sample_complete"}:
            raise ValueError(f"unsupported Kafka sample event: {event!r}")

        sha256 = self._sample_sha(message)
        complete_path = self._complete_path(sha256)
        metadata_path = self.inbox_dir / (sha256 + ".json")
        if complete_path.is_file() and metadata_path.is_file():
            if event == "sample_start":     # known already, but this PC has it too
                records.add_sighting(self.inbox_dir, sha256, message)
            return None

        part_dir = self.parts_dir / sha256
        if event == "sample_start":
            size = message.get("file_size")
            total = message.get("chunk_total")
            if (not isinstance(size, int) or isinstance(size, bool)
                    or size < 1 or size > self.max_sample_bytes):
                raise ValueError(f"invalid or oversized sample size: {size!r}")
            if (not isinstance(total, int) or isinstance(total, bool)
                    or total < 1 or total > min(size, MAX_CHUNKS)):
                raise ValueError(f"invalid chunk count: {total!r}")
            start = {
                "sha256": sha256,
                "file_name": _safe_filename(message.get("file_name")),
                "file_size": size,
                "chunk_total": total,
                "host": str(message.get("host", ""))[:255],
                "username": str(message.get("username", ""))[:255],
                "detected_at": str(message.get("detected_at", ""))[:128],
                "agent_version": str(message.get("agent_version", ""))[:64],
            }
            agent_id = message.get("agent_id")
            if isinstance(agent_id, str) and records.AGENT_ID.fullmatch(agent_id):
                start["agent_id"] = agent_id
            assessment = message.get("assessment")
            if isinstance(assessment, dict) and len(json.dumps(assessment)) <= 16384:
                start["assessment"] = assessment
            part_dir.mkdir(parents=True, exist_ok=True)
            part_metadata = part_dir / "sample.json"
            if part_metadata.exists():
                existing = json.loads(part_metadata.read_text(encoding="utf-8"))
                # The agent sends a sample again when delivery was not
                # confirmed, with a new timestamp. Only the content must match.
                if any(existing[key] != start[key] for key in ("file_size", "chunk_total")):
                    raise ValueError(f"conflicting sample_start for {sha256}")
                others = existing.setdefault("sightings", [])
                if start["host"] not in [existing["host"], *(o["host"] for o in others)] \
                        and len(others) < records.MAX_SIGHTINGS:
                    others.append({key: start.get(key) for key in
                                   ("host", "username", "file_name", "agent_id")}
                                  | {"first_seen": time.time()})
                    records.atomic_json(part_metadata, existing)
            else:
                records.atomic_json(part_metadata, start)
            return None

        part_metadata = part_dir / "sample.json"
        if not part_metadata.is_file():
            raise ValueError(f"{event} received before sample_start for {sha256}")
        metadata = json.loads(part_metadata.read_text(encoding="utf-8"))
        total = message.get("chunk_total")
        if (not isinstance(total, int) or isinstance(total, bool)
                or total != metadata["chunk_total"]):
            raise ValueError(f"chunk_total mismatch for {sha256}")

        if event == "sample_chunk":
            number = message.get("chunk_num")
            encoded = message.get("chunk_data")
            if (not isinstance(number, int) or isinstance(number, bool)
                    or not 0 <= number < metadata["chunk_total"]):
                raise ValueError(f"invalid chunk number: {number!r}")
            if not isinstance(encoded, str) or len(encoded) > MAX_CHUNK_BYTES * 2:
                raise ValueError("invalid or oversized chunk data")
            try:
                data = bytes.fromhex(encoded)
            except ValueError as exc:
                raise ValueError("chunk_data is not valid hexadecimal") from exc
            if not data or len(data) > MAX_CHUNK_BYTES:
                raise ValueError("chunk size is outside the supported range")
            chunk_path = part_dir / f"{number:08d}.chunk"
            if chunk_path.exists():
                if chunk_path.read_bytes() != data:
                    raise ValueError(f"conflicting duplicate chunk {number} for {sha256}")
            else:
                chunk_path.write_bytes(data)
            return None

        chunks = [part_dir / f"{number:08d}.chunk"
                  for number in range(metadata["chunk_total"])]
        if any(not path.is_file() for path in chunks):
            raise ValueError(f"sample_complete received with missing chunks for {sha256}")
        temp_path = self.inbox_dir / (sha256 + ".tmp")
        digest = hashlib.sha256()
        written = 0
        with temp_path.open("wb") as target:
            for chunk_path in chunks:
                data = chunk_path.read_bytes()
                written += len(data)
                if written > metadata["file_size"]:
                    raise ValueError(f"assembled sample exceeds declared size for {sha256}")
                digest.update(data)
                target.write(data)
        if written != metadata["file_size"]:
            temp_path.unlink(missing_ok=True)
            raise ValueError(f"assembled size mismatch for {sha256}")
        if digest.hexdigest() != sha256:
            temp_path.unlink(missing_ok=True)
            raise ValueError(f"assembled sha256 mismatch for {sha256}")

        temp_path.replace(complete_path)
        record = {
            **metadata,
            "status": "pending",
            "received_at": time.time(),
        }
        with records.locked(self.inbox_dir):
            records.atomic_json(metadata_path, record)
        shutil.rmtree(part_dir)
        log.info("Queued endpoint sample %s (%d bytes, %s)",
                 metadata["file_name"], written, sha256)
        return complete_path


def _read_queue_record(inbox_dir, sha256, again=False):
    if not SHA256_RE.fullmatch(sha256):
        raise ValueError("sample identifier must be a SHA-256 hex digest")
    inbox = Path(inbox_dir)
    sample = inbox / (sha256 + ".bin")
    record_path = inbox / (sha256 + ".json")
    if not sample.is_file() or not record_path.is_file():
        raise FileNotFoundError(f"sample {sha256} is not in the intake queue")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("sha256") != sha256:
        raise ValueError(f"queue record of {sha256} is damaged")
    if record.get("status") != "pending" and not again:
        raise ValueError(f"sample {sha256} was already analysed; add --again to repeat it")
    digest = hashlib.sha256()
    with sample.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != sha256:
        raise ValueError(f"queued sample integrity check failed for {sha256}")
    return sample, record, record_path


def _earlier_static(record):
    """The finished static result of this exact file, to use again in a sandbox run.

    It can take two minutes and the file cannot have changed: its name is its hash.
    """
    for key in ("last_review_run", "edr_run_dir"):
        folder = Path(record.get(key) or "-")
        result = records.load(folder / "static_analysis.json", {})
        if result.get("status") == "complete" and (folder / "static").is_dir():
            staging = Path(tempfile.mkdtemp(prefix="edr-static-artifacts-"))
            shutil.copytree(folder / "static", staging, dirs_exist_ok=True)
            return {**result, "artifacts_dir": str(staging), "reused_from": folder.name}
    return None


def process_sample(cfg, profile, inbox_dir, sha256, approved=False, duration=None,
                   again=False, internet=None, ask=True):
    sample, record, _ = _read_queue_record(inbox_dir, sha256, again)
    static_cfg = cfg.get("static_analysis", {})
    earlier = _earlier_static(record) if approved and static_cfg.get("enabled") else None
    if earlier:
        static_result = earlier
        print(f"static analysis: using the result of {earlier['reused_from']}")
    elif static_cfg.get("enabled"):
        try:
            static_result = analyze(sample, static_cfg, record.get("file_name"))
        except StaticAnalysisError as exc:
            log.error("static analysis failed: %s", exc)
            static_result = {
                "status": "error",
                "score": None,
                "api_url": static_cfg.get("api_url"),
                "error": str(exc),
            }
    else:
        static_result = {
            "status": "disabled",
            "score": None,
            "reason": "static analysis is disabled",
        }

    if static_result.get("score") is not None:
        print("static score: {}/100 ({})".format(
            static_result["score"], static_result.get("verdict") or "model probability"))
    else:
        print("static score unavailable: {}".format(
            static_result.get("error") or static_result.get("reason")))

    signature = static_result.get("signature") or {}
    if signature.get("valid"):
        print(f"signed by: {signature.get('signer')} (signature checked by Windows)")

    if not approved and ask and sys.stdin.isatty():
        try:
            approved = input(
                f"Approve dynamic detonation of {record['file_name']} ({sha256})? [y/N] "
            ).strip().lower() in ("y", "yes")
        except EOFError:
            approved = False
    elif not approved:
        print("detonation not approved; sample remains pending")

    evidence_dir = orchestrator.run_detonation(
        cfg, profile, sample, duration=duration,
        static_result=static_result, approved=approved, intake=record, internet=internet)
    run = json.loads((evidence_dir / "run.json").read_text(encoding="utf-8"))
    # A run that failed says nothing about the sample, so it stays in the queue.
    def change(current):
        if approved and run.get("status") == "complete":
            current["status"] = "processed"
            current["edr_run_dir"] = str(evidence_dir)
            current["edr_status"] = run.get("status")
            current["edr_error"] = run.get("error")
        else:
            current["last_review_run"] = str(evidence_dir)
    records.update(inbox_dir, sha256, change)
    return evidence_dir


def _analyse_alone(cfg, profile, inbox_dir, sha256):
    evidence = process_sample(cfg, profile, inbox_dir, sha256, approved=False, ask=False)
    run = json.loads((evidence / "run.json").read_text(encoding="utf-8"))
    return (run.get("scores") or {}).get("static") or {}


def _detonate_alone(cfg, profile, inbox_dir, sha256):
    process_sample(cfg, profile, inbox_dir, sha256, approved=True, internet=False, ask=False)


def handle_message(assembler, key, value):
    """Process one Kafka message; a bad one is logged and skipped.

    Raising here ended the intake, and because the offset was not committed the
    same message ended it again after every restart. A connection test from the
    agent (``agent_selftest``) was enough to do that. Disk errors still raise:
    the sample is fine and must be read again.
    """
    try:
        payload = json.loads((value or b"").decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("message is not a JSON object")
        handler = records.HANDLERS.get(payload.get("event"))
        if handler:
            handler(assembler.inbox_dir, payload)
            return None
        if payload.get("event") not in {"sample_start", "sample_chunk", "sample_complete"}:
            log.info("Ignoring non-sample message (event=%r)", payload.get("event"))
            return None
        if key and payload.get("sha256") != key.decode("ascii"):
            raise ValueError("Kafka message key does not match payload sha256")
        return assembler.handle(payload)
    except (ValueError, KeyError) as exc:
        log.error("Rejected Kafka message: %s", exc)
        return None


def consume(cfg):
    intake = cfg.get("intake", {})
    kafka = intake.get("kafka", {})
    bootstrap = kafka.get("bootstrap_servers")
    topic = kafka.get("topic")
    if not bootstrap or not topic:
        raise ConfigError("intake.kafka.bootstrap_servers and topic must be configured")
    try:
        from confluent_kafka import Consumer
    except ImportError as exc:
        raise ConfigError(
            "Kafka intake requires confluent-kafka; install edr\\requirements-host.txt"
        ) from exc

    consumer_cfg = {
        "bootstrap.servers": bootstrap,
        "group.id": kafka.get("group_id", "daorcs-edr-intake"),
        "enable.auto.commit": False,
        "auto.offset.reset": "earliest",
    }
    consumer_cfg.update(kafka.get("consumer_config", {}) or {})
    consumer = Consumer(consumer_cfg)
    assembler = SampleAssembler(
        intake.get("inbox_dir", "./inbox"),
        intake.get("max_sample_bytes", 100 * 1024 * 1024),
    )
    consumer.subscribe([topic])
    log.info("Kafka intake listening on %s (%s)", bootstrap, topic)
    autopilot = Autopilot(cfg, _analyse_alone, partial(send_verdict, by="automatic"),
                          _detonate_alone)
    autopilot.start()
    try:
        while True:
            message = consumer.poll(1.0)
            if message is None:
                continue
            if message.error():
                # Broker restarting, or no agent has created the topic yet: the
                # client recovers by itself. Only a fatal error ends the intake.
                if message.error().fatal():
                    raise RuntimeError(f"Kafka consumer error: {message.error()}")
                log.warning("Kafka: %s", message.error())
                continue
            if handle_message(assembler, message.key(), message.value()):
                autopilot.wake()
            consumer.commit(message=message, asynchronous=False)
    finally:
        autopilot.stop()
        consumer.close()


def send_verdict(cfg, inbox_dir, sha256, verdict, reason="", by="operator"):
    """Send a decision, then note it, and who made it, in the intake record."""
    sha256 = str(sha256).strip().lower()
    record_path = Path(inbox_dir) / (sha256 + ".json")
    record = run = None
    if SHA256_RE.fullmatch(sha256) and record_path.is_file():
        record = json.loads(record_path.read_text(encoding="utf-8"))
        run_dir = record.get("edr_run_dir") or record.get("last_review_run")
        if run_dir and (Path(run_dir) / "run.json").is_file():
            run = json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))
    scores = {kind: ((run or {}).get("scores") or {}).get(kind, {}).get("score")
              for kind in ("static", "dynamic")}
    sent = verdicts.publish(cfg, sha256, verdict, reason,
                            run_id=(run or {}).get("run_id", ""), scores=scores)
    if record is not None:
        records.update(inbox_dir, sha256, lambda current: current.update(verdict={**sent, "by": by}))
    return sent


def _print_outcome(sha256, evidence):
    """What the run found, and how to answer the endpoint."""
    run = json.loads((Path(evidence) / "run.json").read_text(encoding="utf-8"))
    dynamic = (run.get("scores") or {}).get("dynamic") or {}
    if run.get("detonation_approved"):
        score = dynamic.get("score")
        print("dynamic score: {} ({})".format(
            "none" if score is None else f"{score}/100", dynamic.get("label")))
        if dynamic.get("warning"):
            print("WARNING: " + dynamic["warning"])
    print("decide for the endpoints with one of:")
    for verdict in verdicts.VERDICTS:
        print(f'  python -m edr.host.bridge --config edr\\config.yaml verdict {sha256} '
              f'{verdict} --reason "..."')


def _blocklist(cfg, inbox_dir, args):
    if args.action == "list":
        for sha256, entry in blocklist.entries(inbox_dir).items():
            print(sha256, entry.get("note") or "")
        return 0
    if not args.sha256:
        raise ValueError("which hash?")
    if args.action == "remove":
        blocklist.remove(cfg, inbox_dir, args.sha256.strip().lower())
        print("allowed again")
        return 0
    text = sys.stdin.read() if args.sha256 == "-" else f"{args.sha256} {args.note}"
    wanted, bad = blocklist.parse(text)
    if not wanted:
        raise ValueError("no SHA-256 hash in there (MD5 and SHA-1 cannot be used)")
    print(json.dumps({**blocklist.add(cfg, inbox_dir, wanted), "unreadable": bad[:20]}))
    return 0


def main():
    parser = argparse.ArgumentParser(prog="edr-bridge")
    parser.add_argument("--config")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("consume", help="receive and verify endpoint samples from Kafka")
    sub.add_parser("list", help="list samples awaiting review")
    process = sub.add_parser("process", help="static-analyze and review an intake sample")
    process.add_argument("sha256")
    process.add_argument("--duration", type=int)
    process.add_argument("--approve-dynamic", action="store_true",
                         help="explicitly approve VM execution without a prompt")
    process.add_argument("--static-only", action="store_true",
                         help="do not ask about, or start, the sandbox")
    process.add_argument("--internet", action=argparse.BooleanOptionalAction, default=None,
                         help="let the sample reach the internet (default: run.internet)")
    process.add_argument("--again", action="store_true", help="repeat a finished analysis")
    decide = sub.add_parser(
        "verdict", help="tell every endpoint agent to block or release a sample")
    decide.add_argument("sha256")
    decide.add_argument("verdict", choices=verdicts.VERDICTS,
                        help="malicious: block everywhere; benign: release from quarantine")
    decide.add_argument("--reason", default="")
    order = sub.add_parser("command", help="stop a program on one endpoint, or cut its network")
    order.add_argument("agent_id")
    order.add_argument("action", choices=commands.ACTIONS,
                       help="kill: end one process; isolate: only Kafka stays reachable; "
                            "release: undo isolate")
    order.add_argument("--pid", type=int, help="kill only: the process id")
    order.add_argument("--started", type=float, help="kill only: when that process started")
    block = sub.add_parser("blocklist", help="block files by hash on every PC")
    block.add_argument("action", choices=("add", "remove", "list"))
    block.add_argument("sha256", nargs="?", help="add: '-' reads one hash per line, each with an "
                                                 "optional note, from standard input")
    block.add_argument("--note", default="")
    sub.add_parser("keygen", help="create the signing key (once) and print the public key")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if hasattr(signal, "SIGBREAK"):             # how the console asks a run to stop
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    try:
        cfg = load_config(args.config)
        intake = cfg.get("intake", {})
        inbox_dir = intake.get("inbox_dir", "./inbox")
        if args.command == "consume":
            consume(cfg)
            return 0
        if args.command == "list":
            for record in status.queue(inbox_dir):
                if record.get("status") == "pending":
                    risk = (record.get("assessment") or {}).get("risk_score")
                    print("{}  {}  {} bytes  endpoint risk {}".format(
                        record["sha256"], record["file_name"], record["file_size"],
                        "n/a" if risk is None else f"{risk}/100"))
            return 0
        if args.command == "keygen":
            print(verdicts.ensure_key(cfg["verdicts"]["private_key"]))
            return 0
        if args.command == "blocklist":
            return _blocklist(cfg, inbox_dir, args)
        if args.command == "command":
            sent = commands.send(cfg, inbox_dir, args.agent_id, args.action,
                                 pid=args.pid, started=args.started)
            print(f"sent: {args.action} to {sent['host'] or args.agent_id}")
            return 0
        if args.command == "verdict":
            send_verdict(cfg, inbox_dir, args.sha256, args.verdict, args.reason)
            print(f"sent: {args.sha256.strip().lower()} is {args.verdict}")
            return 0
        profile = get_vm_profile(cfg)
        evidence = process_sample(
            cfg, profile, inbox_dir, args.sha256,
            approved=args.approve_dynamic and not args.static_only, duration=args.duration,
            again=args.again, internet=args.internet, ask=not args.static_only)
        outcome = json.loads((Path(evidence) / "run.json").read_text(encoding="utf-8"))
        print(f"evidence: {evidence}")
        report = Path(evidence).resolve() / RESULTS / REPORT
        print(f"report:   {report}")
        if sys.stdin.isatty() and report.is_file() and hasattr(os, "startfile"):
            os.startfile(report)                # someone is at the keyboard: show it
        if (cfg.get("verdicts") or {}).get("enabled"):
            _print_outcome(args.sha256, evidence)
        if outcome.get("error"):
            print(f"the analysis did not finish: {outcome['error']}")
            return 130 if outcome.get("status") == "interrupted" else 1
        return 0
    except (ConfigError, OSError, ValueError, StaticAnalysisError, VmError) as exc:
        log.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        print("stopped")
        return 130


if __name__ == "__main__":
    sys.exit(main())
