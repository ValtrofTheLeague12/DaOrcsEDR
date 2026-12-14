"""The static analysis in a few lines: what the rules matched, what the code can do.

The analyzer writes hundreds of kilobytes per file. This picks out what helps a
person decide. Everything here is evidence and none of it changes a score: most
rules are community rules that also match honest programs.
"""
import ipaddress
import json
import re
from pathlib import Path

LIMIT = 25
# Rules that describe the file format, the compiler or the packer's name. They
# match nearly every program and would bury the few that say something.
_PLAIN_TAGS = {"pecheck", "peid"}
_PLAIN = re.compile(
    r"^(?:Is|Has)[A-Z]|^(?:CRC32|RijnDael|BASE64|MD5|SHA\d|XOR_hunt|SEH_|Str_Win32|Microsoft_Visual|"
    r"Borland|Delphi|MinGW|NET_|maldoc_|FGint|BobSoft|Dev_Cpp|Armadillo)|"
    r"^(?:contains_base64|domain|url|IP|ip|win_files_operation|win_registry|win_private_profile|"
    r"win_mutex|Big_Numbers\d|possible_includes_base64_packed_functions)$", re.I)


# Every compiler's start-up code calls these, whatever MalAPI files them under.
_ORDINARY = re.compile(
    r"^(?:GetProcAddress|LoadLibrary|LoadResource|LockResource|GetModuleHandle|Heap|Global|Local|"
    r"GetProcessHeap|Virtual(?:Alloc|Protect|Free|Query)(?:Ex)?$|Sleep|Wait|GetTick|QueryPerformance|"
    r"GetSystemTime|GetCurrent|GetThread|CreateThread|ResumeThread|CreateWindow|SetTimer|SetProp|"
    r"GetDC|GetWindowDC|BitBlt|PeekMessage|MapVirtualKey|GetForegroundWindow|FindWindow|WSACleanup|"
    r"GetDriveType|GetLogicalDrives|DeleteFile|TerminateProcess|GetComputerName|GetUserName|"
    r"GetKeyState|GetKeyboardState|GetClipboardData|CreateProcess[AW]?$)")
_BOILERPLATE = re.compile(r"(?:^|[/.])(?:schemas\.microsoft\.com|www\.w3\.org|schemas\.xmlsoap\.org)\b", re.I)


def _read(folder, kind):
    for path in sorted((Path(folder) / kind).glob("*.json")):
        try:
            return json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            return None
    return None


def _yara(extraction):
    yara = (extraction or {}).get("yara") or {}
    if not yara.get("scan_ok"):
        return {"checked": False, "matches": [], "other": 0,
                "rules": yara.get("rule_files_loaded") or 0}
    best, plain = {}, set()
    for match in yara.get("matches") or []:
        name, tags = str(match.get("identifier")), str(match.get("tags") or "")
        if name.lower().startswith("upx"):
            name, tags = "UPX", "packer"    # a dozen rules, one per UPX version
        if _PLAIN.search(name) or _PLAIN_TAGS & set(tags.lower().split()):
            plain.add(name)
        elif name not in best or match.get("quality") == "curated":
            best[name] = {"name": name, "tags": tags, "set": match.get("rule_set"),
                          "curated": match.get("quality") == "curated"}
    found = sorted(best.values(), key=lambda m: (not m["curated"], m["name"].lower()))
    return {"checked": True, "matches": found[:LIMIT],
            "other": len(plain) + max(0, len(found) - LIMIT),
            "rules": yara.get("rule_files_loaded") or 0}


def _capa(report):
    if not isinstance(report, dict) or report.get("status") != "ok":
        return {"checked": False, "capabilities": [], "attack": [],
                "error": (report or {}).get("error") or None}
    found, attack, packed = [], {}, False
    for item in report.get("capabilities") or []:
        space = str(item.get("namespace") or "")
        packed = packed or space.startswith("internal/limitation")
        if item.get("library") or space.startswith("internal/"):
            continue
        found.append({"name": item.get("name"), "area": space.split("/")[0],
                      "attack": [t.get("id") for t in item.get("attack") or [] if t.get("id")]})
        for technique in item.get("attack") or []:
            attack[technique.get("id")] = " ".join(filter(None, (
                technique.get("id"), technique.get("subtechnique") or technique.get("technique"))))
    return {"checked": True, "capabilities": found[:60], "attack": sorted(attack.values())[:LIMIT],
            "packed": packed, "error": None}


def _public(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    # "1.0.0.0" and "6.0.0.0" are version numbers far more often than addresses.
    return ip.is_global and not str(ip).endswith(".0.0") and not str(ip).endswith(".0")


def _apis(items):
    groups = {}
    for item in items if isinstance(items, list) else ():
        for attack in (item.get("data") or {}).get("attacks") or []:
            if attack not in ("Helper", "Enumeration"):
                name = str(item.get("function"))
                if not _ORDINARY.match(name):
                    groups.setdefault(str(attack), set()).add(name)
    return [{"kind": kind, "functions": sorted(names)[:12], "count": len(names)}
            for kind, names in sorted(groups.items())]


def summarise(static_dir) -> dict:
    """``static_dir`` is the folder the analyzer filled for this one file."""
    ioc = _read(static_dir, "ioc") or {}
    known = _read(static_dir, "known_pe") or {}
    return {
        "yara": _yara(_read(static_dir, "extraction")),
        "capa": _capa(_read(static_dir, "capa")),
        "apis": _apis(_read(static_dir, "malapi")),
        "network": {
            "urls": [str(u)[:300] for u in ioc.get("urls") or []
                     if not _BOILERPLATE.search(str(u))][:LIMIT],
            "domains": [str(d)[:253] for d in ioc.get("domains") or []
                        if not _BOILERPLATE.search(str(d))][:LIMIT],
            "ips": [i for i in ioc.get("ips") or [] if _public(i)][:LIMIT],
        },
        # A list of programs that ship with Windows and common software.
        "known_program": known.get("matched") if known.get("roster_entries") else None,
    }
