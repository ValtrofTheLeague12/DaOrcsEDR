"""Config loading and validation, shared by the host orchestrator and the guest agent."""
import copy
import os
from pathlib import Path

import yaml


class ConfigError(Exception):
    pass


def _dotenv_value(key: str) -> str:
    """Read ``key`` from the repository ``.env``, or ``""`` when it is absent.

    Every other service in this repo resolves configuration as process
    environment, then the repository ``.env``, then a default (see
    ``server.py`` and ``admin-terminal/core.py``). The EDR consulted only the
    process environment, so a credential written to ``.env`` - where an
    operator would naturally put it - was silently ignored and came back
    empty. Same precedence, same file.
    """
    try:
        text = (Path(__file__).resolve().parents[1] / ".env").read_text(
            encoding="utf-8-sig"
        )
    except OSError:
        return ""
    prefix = key + "="
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or not line.startswith(prefix):
            continue
        value = line[len(prefix):].strip()
        # Tolerate a quoted value the way a shell would.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        return value
    return ""


DEFAULTS = {
    "active_vm": None,
    "vms": {},
    "gateway": {
        "connect_host": "192.168.56.1",   # address of the host as seen from the guest
        "listen_host": "0.0.0.0",
        "port": 9444,
        "heartbeat_timeout": 15,
        "tls": {"enabled": False, "ca_file": "", "cert_file": "", "key_file": "", "server_name": ""},
        "kafka": {
            "enabled": False,
            "bootstrap_servers": "127.0.0.1:9092",
            "events_topic": "edr-events",
            "artifacts_topic": "analysis-artifacts",
        },
    },
    "run": {
        "evidence_dir": "./evidence",
        "duration_seconds": 120,
        "agent_timeout": 120,
        "sensors_timeout": 300,
        "agent_stop_timeout": 240,
        "guest_sample_dir": "E:\\Samples",
        "launch_mode": "interactive_task",   # interactive_task | cmd_start
        "run_elevated": False,
        "update_guest": False,
        "auto_click": False,
        "internet": False,
    },
    "collect": {"host_screenshots": True, "network_capture": False, "video": False,
                "vm_memory_dump": False, "post_run_snapshot": False},
    "static_analysis": {
        "enabled": False,
        "mode": "api",                 # api: POST to api_url | cli: spawn the analyzer
        "api_url": "http://127.0.0.1:60025",
        "pipeline": "default",
        "timeout_seconds": 1800,
        "threat_intel": False,
        "emulation": False,
        "emulation_seconds": 60,
        "emulation_start_vm": True,
    },
    "intake": {
        "inbox_dir": "./inbox",
        "max_sample_bytes": 104857600,
        "kafka": {
            "bootstrap_servers": "127.0.0.1:9092",
            "topic": "analysis-artifacts",
            "group_id": "daorcs-edr-intake",
            "consumer_config": {},
        },
    },
    "auto": {
        "static_analysis": False,
        "release_trusted": False,
        "trusted_publishers": [],
        "block_malicious": False,
        "release_known": False,
        "sandbox": False,
    },
    "commands": {"enabled": True, "topic": "agent-commands"},
    "verdicts": {
        "enabled": False,
        "topic": "analysis-verdicts",
        "private_key": "./edr/keys/verdict_signing.pem",
        "kafka_config": {},
    },
    "agent": {
        "agent_id": "",
        "work_dir": "C:\\ProgramData\\EDR\\work",
        "python_exe": "",
        "heartbeat_seconds": 2,
        "batch_size": 200,
        "flush_interval": 0.5,
        "max_buffered_events": 200000,
        "sensors": {"etw": True, "screen": True, "persistence_diff": True, "process": True},
        "screen": {"interval_seconds": 10, "upload": True},
        "process": {"interval_seconds": 3, "command_line_max_chars": 2048},
        "persistence": {"watch_dirs": [], "exclude": [], "max_upload_mb": 20, "max_events": 2000},
        "etw": {"session_name": "EDRSession", "providers": []},
    },
}


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def find_config(path=None) -> Path:
    candidates = [path, os.environ.get("EDR_CONFIG"), Path.cwd() / "config.yaml",
                  Path(__file__).resolve().parent / "config.yaml",
                  Path(__file__).resolve().parents[1] / "config.yaml"]
    for c in candidates:
        if c and Path(c).is_file():
            return Path(c)
    raise ConfigError("config.yaml not found (use --config or EDR_CONFIG)")


def load_config(path=None, need_vm=False) -> dict:
    p = find_config(path)
    with open(p, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    cfg = _merge(DEFAULTS, raw)
    cfg["_path"] = str(p)
    if need_vm:
        get_vm_profile(cfg)  # validates
    return cfg


def get_vm_profile(cfg: dict, name: str = None) -> dict:
    """Return the selected VM profile (with the guest password resolved from its env var)."""
    name = name or cfg.get("active_vm")
    vms = cfg.get("vms") or {}
    if not name or name not in vms:
        raise ConfigError(f"VM profile {name!r} not found; available: {', '.join(vms) or 'none'}")
    prof = dict(vms[name])
    prof["profile_name"] = name
    backend = prof.get("backend")
    required = {"virtualbox": ["name"], "vmware": ["vmx_path"]}.get(backend)
    if required is None:
        raise ConfigError(f"vm {name}: backend must be 'virtualbox' or 'vmware' (got {backend!r})")
    for key in required + ["clean_snapshot", "guest_user"]:
        if not prof.get(key):
            raise ConfigError(f"vm {name}: missing '{key}'")
    env = prof.get("guest_password_env")
    if env:
        # Process environment wins, then .env - the precedence the rest of
        # the repo uses, so a shell export can still override the file.
        prof["guest_password"] = os.environ.get(env) or _dotenv_value(env)
    else:
        prof["guest_password"] = prof.get("guest_password", "")
    return prof
