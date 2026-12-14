"""Command lines that say what a program is up to.

Used twice: to score a sandbox run, and by the endpoint agent to raise alerts
about programs that are really running. The agent is packaged on its own, so it
carries a copy: edr/behaviour.py and agent/behaviour.py must stay identical
(unit/python/test_edr_behaviour.py checks that).
"""
import re
from typing import NamedTuple


class Rule(NamedTuple):
    name: str
    points: int             # in a sandbox run
    severity: str           # on an endpoint: high, medium, or "" for too common to alert on
    description: str
    pattern: "re.Pattern[str]"


def _rule(name, points, severity, description, pattern):
    return Rule(name, points, severity, description, re.compile(pattern, re.I | re.S))


_PS = r"\b(?:powershell|pwsh)(?:\.exe)?\b"
_SCRIPT = r"\b(?:powershell|pwsh|wscript|cscript|mshta)(?:\.exe)?\b"
_WRITABLE = r"\\(?:temp|tmp|appdata|downloads|public|programdata)\\"

RULES = (
    _rule("backup_deletion", 50, "high", "Deletes the copies Windows keeps to restore files",
          r"\bvssadmin(?:\.exe)?\b.*\b(?:delete|resize)\b.*\bshadow|\bwmic\b.*\bshadowcopy\b.*\bdelete|"
          r"win32_shadowcopy.*(?:delete|remove)|\bwbadmin(?:\.exe)?\b.*\bdelete\b|"
          r"\bbcdedit(?:\.exe)?\b.*(?:recoveryenabled\W+no|ignoreallfailures)"),
    _rule("security_disabled", 40, "high", "Switches off Windows protection",
          r"set-mppreference.*-disable\w+\W+(?:\$?true|1)|add-mppreference.*-exclusion|"
          r"\bnetsh(?:\.exe)?\b.*firewall\b.*\b(?:state\s+off|mode\s+disable)|"
          r"\b(?:sc|net)(?:1)?(?:\.exe)?\W+(?:stop|delete|config)\W+(?:windefend|wdnissvc|wscsvc|mpssvc)\b|"
          r"disableantispyware"),
    _rule("password_theft", 50, "high", "Copies the memory or files that hold Windows passwords",
          r"comsvcs(?:\.dll)?\W.*\bminidump\b|\bprocdump(?:64)?(?:\.exe)?\b.*\blsass|"
          r"\breg(?:\.exe)?\W+save\W+\"?(?:hklm|hkey_local_machine)\\(?:sam|security|system)\b|"
          r"\bntdsutil\b.*\bifm\b|sekurlsa::|lsadump::"),
    _rule("log_clearing", 30, "high", "Deletes the Windows event logs",
          r"\bwevtutil(?:\.exe)?\W+(?:cl|clear-log)\b|\b(?:clear|remove)-eventlog\b"),
    _rule("powershell_encoded", 35, "high", "Encoded or Base64-decoding PowerShell command",
          _PS + r".*(?:\s-e(?:nc|c|ncodedcommand)?\s+[a-z0-9+/=]{4}|frombase64string)"),
    _rule("script_download", 25, "high",
          "Script or utility command contains a remote-download indicator",
          r"\b(?:downloadstring|downloadfile|invoke-webrequest|iwr\s|start-bitstransfer|"
          r"bitsadmin(?:\.exe)?\s.*/transfer|certutil(?:\.exe)?\s.*-urlcache)"),
    _rule("remote_script_host", 35, "high", "A Windows tool runs code straight from the internet",
          r"\b(?:mshta|regsvr32|rundll32|msiexec|installutil)(?:\.exe)?\b.*\bhttps?://|"
          r"\brundll32(?:\.exe)?\b.*\bjavascript:"),
    _rule("library_from_user_folder", 20, "medium",
          "Loads a library from a folder any program can write to",
          r"\b(?:rundll32|regsvr32)(?:\.exe)?\b.*" + _WRITABLE + r"[^\"]*\.(?!cpl\b)\w{1,5}\b"),
    _rule("account_added", 25, "high", "Adds a Windows account or an administrator",
          r"\bnet1?(?:\.exe)?\W+(?:user|localgroup)\b.*\s/add\b|\bnew-localuser\b|"
          r"\badd-localgroupmember\b"),
    _rule("autostart_command", 20, "medium", "Makes a program start with Windows",
          r"\breg(?:\.exe)?\W+add\b.*\\currentversion\\(?:run|runonce)\b|"
          r"\bschtasks(?:\.exe)?\b.*\s/create\b.*" + _WRITABLE),
    _rule("hidden_script", 15, "",
          "Script interpreter requested hidden or non-interactive execution",
          _SCRIPT + r".*(?:-w(?:indowstyle)?\s+h(?:idden)?\b|//b\b)"),
)


def matches(command):
    """The rules a command line fits. Long input is cut: patterns are not free."""
    text = str(command or "")[:8192]
    return [rule for rule in RULES if rule.pattern.search(text)] if text else []
