"""Orders from the operator to one endpoint agent: end a process, or cut its network.

Signed with the verdict key under a context of their own, so a verdict can never
be replayed as a command or the other way round. See agent/response.py for the
receiving side, which refuses anything old, repeated or meant for another PC.
"""
import time
import uuid

from ..config import ConfigError
from . import records, verdicts

CONTEXT = b"daorcs-command-v1\n"            # must match agent/response.py
ACTIONS = ("kill", "isolate", "release")
# A process id means something else after a while. Isolation must still reach a
# PC that was switched off when it was ordered.
KILL_SECONDS, NETWORK_SECONDS = 10 * 60, 7 * 24 * 3600


def sign(key, agent_id, action, pid=None, started=None, now=None, command_id=None):
    if not records.AGENT_ID.fullmatch(str(agent_id)):
        raise ValueError("that is not an agent id")
    if action not in ACTIONS:
        raise ValueError(f"action must be one of {', '.join(ACTIONS)}")
    if action == "kill" and (not isinstance(pid, int) or pid <= 4 or not started):
        raise ValueError("kill needs the process id and its start time")
    now = time.time() if now is None else now
    command = {"id": command_id or uuid.uuid4().hex, "agent_id": agent_id, "action": action,
               "issued_at": now,
               "expires_at": now + (KILL_SECONDS if action == "kill" else NETWORK_SECONDS)}
    if action == "kill":
        command.update(pid=pid, started=started)
    return command, verdicts.seal(key, CONTEXT, command)


def send(cfg, inbox_dir, agent_id, action, pid=None, started=None):
    settings = cfg.get("commands") or {}
    if not settings.get("enabled") or not (cfg.get("verdicts") or {}).get("enabled"):
        raise ConfigError("commands are switched off (commands.enabled and verdicts.enabled)")
    known = records.agents(inbox_dir).get(agent_id)
    if known is None:
        raise ValueError("no agent with that id has reported to this EDR")
    command, raw = sign(verdicts.load_key(cfg["verdicts"]["private_key"]), agent_id, action,
                        pid, started)
    command["host"] = known.get("host")
    records.add_command(inbox_dir, command)     # first: the answer can arrive within milliseconds
    try:
        verdicts.send(cfg, settings["topic"], agent_id, raw)
    except (ConfigError, OSError):
        records.drop_command(inbox_dir, command["id"])
        raise
    return command
