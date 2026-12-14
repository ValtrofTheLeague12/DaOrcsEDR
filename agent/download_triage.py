"""Finding Downloads folders, and scoring what lands in them.

Two problems live here, apart from the scan loop in ``endpoint_agent.py``:

* **Where are the Downloads folders?** The agent is a LocalSystem service, so
  ``%USERPROFILE%`` is ``C:\\Windows\\System32\\config\\systemprofile`` and
  ``%USERPROFILE%\\Downloads`` is a folder no browser ever writes to. The real
  ones come from the registry: every interactive profile in ``ProfileList``,
  with the relocated path from ``User Shell Folders`` when the user moved it.

* **How suspicious is a file?** :func:`assess` returns an explainable score:
  a list of named reasons, each with its points. It is a heuristic used to rank
  detections, not a verdict. Nothing here executes or extracts the file.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

LOG = logging.getLogger("ia_endpoint_agent")

PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
SHELL_FOLDERS = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
DOWNLOADS_GUID = "{374DE290-123F-4565-9164-39C4925E467B}"

# Names browsers use while a download is still being written. The browser
# renames the file when it finishes, and the final name is what gets scanned.
PARTIAL_SUFFIXES = frozenset({
    ".crdownload", ".part", ".partial", ".download", ".opdownload",
})

EXECUTABLE_SUFFIXES = frozenset({
    ".exe", ".scr", ".com", ".pif", ".cpl", ".dll", ".sys", ".msi", ".msix",
    ".appx", ".xll", ".ocx",
})
SCRIPT_SUFFIXES = frozenset({
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".wsh", ".hta", ".jar", ".reg",
})
SHORTCUT_SUFFIXES = frozenset({
    ".lnk", ".url", ".settingcontent-ms", ".library-ms", ".search-ms",
})
MACRO_SUFFIXES = frozenset({
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".ppam", ".one",
    ".chm",
})
IMAGE_SUFFIXES = frozenset({".iso", ".img", ".vhd", ".vhdx"})
ARCHIVE_SUFFIXES = frozenset({".zip", ".jar", ".rar", ".7z", ".cab", ".gz", ".tar"})
PICTURE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"})
# What a user believes they are opening.
DECOY_SUFFIXES = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".mp3", ".mp4",
    ".avi", ".mkv", ".zip", ".html", ".htm",
})
RUNNABLE_SUFFIXES = EXECUTABLE_SUFFIXES | SCRIPT_SUFFIXES | SHORTCUT_SUFFIXES
NON_PE_INTEREST = (
    SCRIPT_SUFFIXES | SHORTCUT_SUFFIXES | MACRO_SUFFIXES | IMAGE_SUFFIXES
    | ARCHIVE_SUFFIXES | PICTURE_SUFFIXES | {".msi", ".pdf"}
)
# What the background search for blocked files reads before everything else.
SEARCH_FIRST = (RUNNABLE_SUFFIXES | MACRO_SUFFIXES | IMAGE_SUFFIXES | ARCHIVE_SUFFIXES
                | {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf"})

# Bidirectional overrides make "invoice_<RLO>fdp.exe" render as "invoice_exe.pdf".
BIDI_CHARS = frozenset("\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u200f")
PACKER_SECTIONS = ("UPX", ".aspack", ".adata", ".themida", ".vmp", ".mpress", ".petite")

CONTENT_RULES: tuple[tuple[str, int, re.Pattern[str], str], ...] = (
    ("encoded_command", 35,
     re.compile(r"-e(?:nc|ncodedcommand)\s+[A-Za-z0-9+/=]{16,}|frombase64string", re.I),
     "contains an encoded PowerShell command or Base64 decoding"),
    ("remote_download", 30,
     re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|start-bitstransfer"
                r"|bitsadmin[^\n]{0,40}/transfer|certutil[^\n]{0,40}-urlcache"
                r"|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|urldownloadtofile", re.I),
     "downloads further content"),
    ("hidden_execution", 20,
     re.compile(r"-w(?:indowstyle)?\s+hidden|executionpolicy\s+bypass|-ep\s+bypass"
                r"|wscript\.shell|shell\.application|invoke-expression|\biex\b", re.I),
     "runs commands hidden or around the execution policy"),
    ("defence_tampering", 40,
     re.compile(r"set-mppreference|add-mppreference|vssadmin[^\n]{0,30}delete"
                r"|wevtutil[^\n]{0,10}\bcl\b|amsiutils", re.I),
     "tampers with Defender, shadow copies or event logs"),
)
SHORTCUT_TARGET = re.compile(
    r"powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin"
    r"|\\\\[0-9a-z.\-]+(?:@\d+)?\\", re.I)
CONTENT_LIMIT = 256 * 1024
ZIP_MEMBER_LIMIT = 10_000


@dataclass
class Assessment:
    score: int = 0
    reasons: list[dict[str, Any]] = field(default_factory=list)
    origin: dict[str, Any] = field(default_factory=dict)

    def add(self, rule: str, points: int, detail: str) -> None:
        if any(item["rule"] == rule for item in self.reasons):
            return
        self.reasons.append({"rule": rule, "points": points, "detail": detail})
        self.score = min(100, self.score + points)

    @property
    def level(self) -> str:
        return "high" if self.score >= 60 else "medium" if self.score >= 30 else "low"

    def as_record(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "risk_level": self.level,
            "reasons": list(self.reasons),
            "origin": dict(self.origin),
        }


# ---------------------------------------------------------------------------
# Profiles and Downloads folders
# ---------------------------------------------------------------------------


def running_as_service_account() -> bool:
    """True when this process' own profile is not a person's profile."""
    profile = os.environ.get("USERPROFILE", "").lower().replace("/", "\\")
    return profile.endswith(r"\config\systemprofile") or "\\serviceprofiles\\" in profile


def user_profiles() -> list[tuple[str, Path]]:
    """(SID, profile folder) of every real user account on this machine."""
    try:
        import winreg
    except ImportError:  # not Windows
        return []
    found: list[tuple[str, Path]] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST) as root:
            index = 0
            while True:
                try:
                    sid = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                # S-1-5-21-*: local and domain users. S-1-12-1-*: Entra ID.
                if not sid.startswith(("S-1-5-21-", "S-1-12-1-")):
                    continue
                try:
                    with winreg.OpenKey(root, sid) as key:
                        raw, _ = winreg.QueryValueEx(key, "ProfileImagePath")
                except OSError:
                    continue
                found.append((sid, Path(os.path.expandvars(str(raw)))))
    except OSError:
        LOG.debug("Could not enumerate user profiles", exc_info=True)
    return found


def _relocated_downloads(sid: str, profile: Path) -> Path | None:
    """The Downloads path from the user's own hive, when it is loaded."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, f"{sid}\\{SHELL_FOLDERS}") as key:
            raw, _ = winreg.QueryValueEx(key, DOWNLOADS_GUID)
    except OSError:
        return None  # user not logged on, or the folder was never moved
    # %USERPROFILE% must be *that user's* profile, not this process'.
    text = re.sub(r"%userprofile%", lambda _m: str(profile), str(raw), flags=re.I)
    text = os.path.expandvars(text)
    return Path(text) if text and "%" not in text else None


def downloads_dirs() -> list[Path]:
    """Existing Downloads folders of every user on this machine."""
    result: dict[str, Path] = {}
    for sid, profile in user_profiles():
        # Both are kept: a relocated folder does not stop an application from
        # writing to the old default one.
        for candidate in (_relocated_downloads(sid, profile), profile / "Downloads"):
            if candidate is None:
                continue
            try:
                if candidate.is_dir() and not candidate.is_symlink():
                    result[str(candidate).lower()] = candidate
            except OSError:
                continue
    if not result and not running_as_service_account():
        own = Path.home() / "Downloads"
        if own.is_dir():
            result[str(own).lower()] = own
    return [result[key] for key in sorted(result)]


# ---------------------------------------------------------------------------
# Origin (mark of the web)
# ---------------------------------------------------------------------------


def _clean_url(url: str) -> str:
    """Scheme, host and path only.

    Query strings and userinfo of download links routinely carry session
    tokens, and detections are served by an unauthenticated API.
    """
    try:
        parts = urlsplit(url.strip())
        if not parts.scheme or not parts.hostname:
            return ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.hostname}{port}{parts.path}"[:300]


def read_origin(path: Path) -> dict[str, Any]:
    """Parse the Zone.Identifier stream browsers attach to a download."""
    try:
        with open(f"{path}:Zone.Identifier", "rb") as stream:
            raw = stream.read(16 * 1024)
    except (OSError, ValueError):
        return {}
    origin: dict[str, Any] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        key, separator, value = line.partition("=")
        if not separator:
            continue
        key = key.strip().lower()
        if key == "zoneid":
            try:
                origin["zone"] = int(value.strip())
            except ValueError:
                continue
        elif key in ("hosturl", "referrerurl"):
            cleaned = _clean_url(value)
            if cleaned:
                origin["url" if key == "hosturl" else "referrer"] = cleaned
    return origin


def _score_origin(result: Assessment) -> None:
    zone = result.origin.get("zone")
    if zone == 4:
        result.add("restricted_zone", 30, "Windows marked the source as a restricted site")
    elif zone == 3:
        result.add("from_internet", 10, "downloaded from the internet")
    url = result.origin.get("url")
    if not url:
        return
    parts = urlsplit(url)
    if parts.scheme == "http":
        result.add("cleartext_origin", 10, "downloaded over unencrypted HTTP")
    try:
        ipaddress.ip_address(parts.hostname or "")
        result.add("ip_origin", 25, f"downloaded from a bare IP address ({parts.hostname})")
    except ValueError:
        pass


# ---------------------------------------------------------------------------
# Name, content and PE traits
# ---------------------------------------------------------------------------


def disguised_name(name: str) -> tuple[str, str] | None:
    """(rule, detail) when a file name is built to mislead, else None."""
    if any(char in BIDI_CHARS for char in name):
        return "bidi_name", "name contains text-direction characters that hide the extension"
    suffixes = [part.lower() for part in Path(name).suffixes]
    if not suffixes or suffixes[-1] not in RUNNABLE_SUFFIXES:
        return None
    if re.search(r"\s{5,}\.[^.]+$", name):
        return "padded_name", "name is padded with spaces to push the extension out of view"
    if len(suffixes) >= 2 and suffixes[-2].strip() in DECOY_SUFFIXES:
        return "double_extension", f"double extension {suffixes[-2].strip()}{suffixes[-1]}"
    return None


def is_partial(path: Path) -> bool:
    return path.suffix.lower() in PARTIAL_SUFFIXES


def _score_name(result: Assessment, name: str) -> None:
    disguise = disguised_name(name)
    if disguise:
        result.add(disguise[0], 45, disguise[1])


def _score_pe(result: Assessment, path: Path, lief: Any) -> None:
    suffix = path.suffix.lower()
    if suffix in DECOY_SUFFIXES:
        result.add("disguised_executable", 50, f"Windows executable named as {suffix}")
    if lief is None:
        return
    try:
        binary = lief.PE.parse(str(path))
        if binary is None:
            return
        if not binary.has_signatures:
            result.add("unsigned", 20, "executable has no digital signature")
        else:
            flags = binary.verify_signature()
            bad = lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST
            if int(flags) & int(bad):
                result.add("broken_signature", 45,
                           "content was changed after it was signed")
        for section in binary.sections:
            name = str(section.name)
            if name.lower().startswith(tuple(p.lower() for p in PACKER_SECTIONS)):
                result.add("packed", 15, f"packer section {name!r}")
            elif section.size > 4096 and section.entropy > 7.2 and (
                    int(section.characteristics) & 0x20000000):
                result.add("packed", 15, f"executable section {name!r} looks compressed "
                                         f"or encrypted (entropy {section.entropy:.2f})")
    except Exception:  # noqa: BLE001 - LIEF raises on malformed input; scoring is best-effort
        LOG.debug("PE triage failed on %s", path, exc_info=True)


def _read_text(path: Path) -> str:
    with path.open("rb") as stream:
        raw = stream.read(CONTENT_LIMIT)
    # Scripts saved as UTF-16 and shortcut arguments both carry NULs between
    # ASCII characters; dropping them makes one pattern set fit both.
    return raw.replace(b"\0", b"").decode("latin-1")


def _score_content(result: Assessment, path: Path, suffix: str) -> None:
    try:
        text = _read_text(path)
    except OSError:
        return
    if suffix in SHORTCUT_SUFFIXES and SHORTCUT_TARGET.search(text):
        result.add("shortcut_to_interpreter", 40,
                   "shortcut points at a script interpreter or a remote share")
    for rule, points, pattern, detail in CONTENT_RULES:
        if pattern.search(text):
            result.add(rule, points, detail)


def _score_zip(result: Assessment, path: Path) -> None:
    """Read the archive's file list only. Nothing is extracted."""
    try:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()[:ZIP_MEMBER_LIMIT]
    except (OSError, zipfile.BadZipFile, ValueError, NotImplementedError):
        return
    runnable = [item for item in members
                if Path(item.filename).suffix.lower() in RUNNABLE_SUFFIXES | MACRO_SUFFIXES]
    if not runnable:
        return
    result.add("archive_with_program", 15,
               f"archive contains {Path(runnable[0].filename).name!r}")
    for item in runnable:
        disguise = disguised_name(Path(item.filename).name)
        if disguise:
            result.add("archive_disguised_program", 45, f"inside the archive: {disguise[1]}")
            break
    if any(item.flag_bits & 0x1 for item in runnable):
        result.add("encrypted_program", 25,
                   "program is password-protected, which hides it from scanners")


PICTURE_MAGIC = {
    ".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF8",), ".bmp": (b"BM",), ".webp": (b"RIFF",),
}
PICTURE_NAMES = {b"\x89PNG": "PNG", b"\xff\xd8\xff": "JPEG", b"GIF8": "GIF", b"RIFF": "WebP", b"BM": "BMP"}


def _score_picture(result: Assessment, path: Path, suffix: str) -> None:
    """A picture that is not one, or that carries something behind its end."""
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            head = stream.read(16)
            stream.seek(max(0, size - 8 * 1024 * 1024))
            tail = stream.read()
    except OSError:
        return
    if not head.startswith(PICTURE_MAGIC[suffix]):
        # Saving a WebP as .jpg is careless, not dangerous.
        if not any(head.startswith(magic) for magic in PICTURE_NAMES):
            result.add("not_a_picture", 45, f"named {suffix} but the content is not a picture")
        return
    end = {".png": b"IEND\xaeB`\x82", ".jpg": b"\xff\xd9", ".jpeg": b"\xff\xd9"}.get(suffix)
    if end is None:
        return
    start = 0
    while (position := tail.find(end, start)) >= 0:
        start = position + len(end)
        what = _payload(tail[start:start + 4096].lstrip(b"\0\r\n "))
        if what:
            result.add("picture_with_payload", 60, f"{what} is hidden behind the picture")
            return


def _payload(data: bytes) -> str | None:
    """What starts here, if it is something that has no place in a picture."""
    if data.startswith(b"MZ") and len(data) > 0x40:
        header = int.from_bytes(data[0x3C:0x40], "little")
        return "a program" if data[header:header + 4] == b"PE\0\0" else None
    if data.startswith((b"PK\x03\x04", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c")):
        return "an archive"
    return "a script" if re.match(rb"<(?:script|\?php|hta:)|powershell\b", data, re.I) else None


def worth_sending(path: Path, assessment: Assessment) -> bool:
    """Whether a file that is not a program can do something, or hides something.

    Pictures and documents are private far more often than they are dangerous, so
    they leave the PC only when something about them is wrong.
    """
    suffix = path.suffix.lower()
    found = {reason["rule"] for reason in assessment.reasons}
    if found & {"not_a_picture", "picture_with_payload", "bidi_name", "padded_name",
                "double_extension", "archive_with_program", "active_pdf"}:
        return True
    if suffix in (".zip", ".jar"):
        return not zipfile.is_zipfile(path)
    return suffix in (SCRIPT_SUFFIXES | SHORTCUT_SUFFIXES | MACRO_SUFFIXES | IMAGE_SUFFIXES
                      | ARCHIVE_SUFFIXES | {".msi"})


def assess(path: Path, is_pe: bool, lief: Any = None) -> Assessment:
    """Score one file. Never raises on unreadable or malformed content."""
    result = Assessment(origin=read_origin(path))
    _score_origin(result)
    _score_name(result, path.name)
    if is_pe:
        _score_pe(result, path, lief)
        return result
    suffix = path.suffix.lower()
    if suffix in SCRIPT_SUFFIXES:
        result.add("script", 15, f"script file ({suffix})")
    elif suffix in SHORTCUT_SUFFIXES:
        result.add("shortcut", 15, f"shortcut file ({suffix})")
    elif suffix in MACRO_SUFFIXES:
        result.add("active_document", 20, f"document type that can run code ({suffix})")
    elif suffix in IMAGE_SUFFIXES:
        result.add("disk_image", 20,
                   f"disk image ({suffix}); files inside may lose the internet warning")
    if suffix in SCRIPT_SUFFIXES | SHORTCUT_SUFFIXES:
        _score_content(result, path, suffix)
    if suffix in (".zip", ".jar"):
        _score_zip(result, path)
    elif suffix in PICTURE_SUFFIXES:
        _score_picture(result, path, suffix)
    elif suffix == ".pdf":
        try:
            active = re.search(r"/(?:JavaScript|JS|Launch|EmbeddedFile)\b", _read_text(path))
        except OSError:
            active = None
        if active:
            result.add("active_pdf", 20, "PDF contains a script, a program start or a hidden file")
    return result


def worth_triage(path: Path) -> bool:
    """Cheap name-only filter for non-PE files, so documents are never opened."""
    return path.suffix.lower() in NON_PE_INTEREST or disguised_name(path.name) is not None
