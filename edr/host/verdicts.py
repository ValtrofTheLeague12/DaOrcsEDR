"""Signed verdicts from the EDR to the endpoint agents.

The private key stays on this host (``verdicts.private_key``); agents get the
public half. See agent/verdicts.py for the receiving side.
"""
import base64
import json
import logging
import os
import re
import time
from pathlib import Path

from ..config import ConfigError

log = logging.getLogger("edr.verdicts")
VERDICTS = ("malicious", "benign")
CONTEXT = b"daorcs-verdict-v1\n"          # must match agent/verdicts.py
_SHA256 = re.compile(r"[0-9a-f]{64}")


def public_text(key) -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def load_key(path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(Path(path).read_bytes(), password=None)
    except OSError as exc:
        raise ConfigError(
            f"cannot read the verdict signing key {path}; create it once with "
            "'python -m edr.host.bridge keygen'") from exc
    except ValueError as exc:
        raise ConfigError(f"{path} is not a valid signing key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError(f"{path} is not an Ed25519 key")
    return key


def ensure_key(path) -> str:
    """Create the signing key if there is none. Returns the public key.

    An existing key is never replaced: every agent would stop accepting verdicts.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, NoEncryption, PrivateFormat)
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = Ed25519PrivateKey.generate().private_bytes(
            Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(pem)
    return public_text(load_key(path))


def seal(key, context, payload) -> bytes:
    # The exact text is signed and sent, so both sides never have to agree on
    # how JSON is formatted.
    text = json.dumps(payload, separators=(",", ":"))
    signature = key.sign(context + text.encode("utf-8"))
    return json.dumps({"payload": text,
                       "signature": base64.b64encode(signature).decode("ascii")}).encode("utf-8")


def sign(key, sha256, verdict, reason="", run_id="", scores=None, decided_at=None) -> bytes:
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise ValueError("a verdict needs the sample's full SHA-256 in lower case")
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
    return seal(key, CONTEXT, {
        "sha256": sha256, "verdict": verdict, "reason": str(reason)[:500],
        "run_id": str(run_id)[:100], "scores": scores or {},
        "decided_at": time.time() if decided_at is None else decided_at,
    })


def _ensure_topic(settings, topic):
    """Create the topic so that verdicts are kept for good: an agent that was off
    for weeks, or is new, still gets all of them.

    Not compacted, although only the newest verdict per hash matters. Compaction
    renames files that are in use, which Windows refuses, and a Kafka broker on
    Windows shuts down when that happens. A verdict is under 1 KB anyway.
    """
    from confluent_kafka import KafkaError, KafkaException
    from confluent_kafka.admin import AdminClient, NewTopic
    admin = AdminClient(settings)      # must outlive the request, or it is cancelled
    future = admin.create_topics(
        [NewTopic(topic, num_partitions=1, replication_factor=1,
                  config={"cleanup.policy": "delete", "retention.ms": "-1",
                          "retention.bytes": "-1"})], request_timeout=10)[topic]
    try:
        future.result(15)
        log.info("created Kafka topic %s", topic)
    except KafkaException as exc:
        if exc.args[0].code() != KafkaError.TOPIC_ALREADY_EXISTS:
            raise


def publish(cfg, sha256, verdict, reason="", run_id="", scores=None) -> dict:
    """Sign and send one verdict; returns only once Kafka has confirmed it."""
    vcfg = cfg.get("verdicts") or {}
    if not vcfg.get("enabled"):
        raise ConfigError("verdicts are switched off (verdicts.enabled in config.yaml)")
    decided_at = time.time()
    raw = sign(load_key(vcfg["private_key"]), sha256, verdict, reason, run_id, scores, decided_at)
    send(cfg, vcfg["topic"], sha256, raw)
    return {"verdict": verdict, "reason": str(reason)[:500], "decided_at": decided_at,
            "run_id": run_id}


def publish_many(cfg, decisions) -> dict:
    """Sign and send ``[(sha256, verdict, reason)]`` together: all confirmed, or an error."""
    vcfg = cfg.get("verdicts") or {}
    if not vcfg.get("enabled"):
        raise ConfigError("verdicts are switched off (verdicts.enabled in config.yaml)")
    key, sent, raw = load_key(vcfg["private_key"]), {}, []
    for sha256, verdict, reason in decisions:
        decided_at = time.time()
        raw.append((sha256, sign(key, sha256, verdict, reason, decided_at=decided_at)))
        sent[sha256] = {"verdict": verdict, "reason": str(reason)[:500],
                        "decided_at": decided_at, "run_id": ""}
    send_many(cfg, vcfg["topic"], raw)
    return sent


def send(cfg, topic, key, raw):
    """Write one signed message; returns only once Kafka has confirmed it."""
    send_many(cfg, topic, [(key, raw)])


def send_many(cfg, topic, messages):
    vcfg = cfg.get("verdicts") or {}
    try:
        from confluent_kafka import KafkaException, Producer
    except ImportError as exc:
        raise ConfigError("answers to the endpoints need confluent-kafka; install edr\\requirements-host.txt") from exc
    settings = {"bootstrap.servers": cfg["intake"]["kafka"]["bootstrap_servers"],
                **(vcfg.get("kafka_config") or {})}
    failures = []
    try:
        _ensure_topic(settings, topic)
        producer = Producer({**settings, "enable.idempotence": True, "message.timeout.ms": 15000})
        for key, raw in messages:
            producer.produce(topic, key=key.encode("ascii"), value=raw,
                             callback=lambda error, _message: failures.append(str(error)) if error else None)
            producer.poll(0)
        waiting = producer.flush(20)
    except (KafkaException, TimeoutError) as exc:
        raise OSError(f"NOT sent, Kafka refused or did not answer: {exc}") from exc
    if waiting or failures:
        raise OSError("NOT sent: " + ("; ".join(failures) or "Kafka did not confirm it"))
