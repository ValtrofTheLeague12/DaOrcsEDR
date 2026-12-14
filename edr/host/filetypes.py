"""Static checks for files that are not Windows programs.

The analyzer and its model read programs only. Pictures, archives, shortcuts,
scripts, PDFs and Office documents are read here. Nothing is run, and nothing is
opened by the program it belongs to: each format is parsed by hand or by Pillow.

The score is a sum of named findings, like the sandbox score. It is evidence for
a person, not a verdict: the word for a high score is "suspicious".
"""
import base64
import hashlib
import importlib.util
import os
import re
import struct
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath

_spec = importlib.util.spec_from_file_location(
    "edr_download_triage", Path(__file__).resolve().parents[2] / "agent" / "download_triage.py")
triage = importlib.util.module_from_spec(_spec)
# dataclasses look their module up by name while the class is being made.
__import__("sys").modules[_spec.name] = triage
_spec.loader.exec_module(triage)            # one set of rules for the agents and this PC

TEXT_LIMIT, MEMBER_LIMIT = 2 * 1024 * 1024, 64 * 1024 * 1024
MAX_MEMBERS, MAX_PROGRAMS = 5000, 5
SUSPICIOUS = 40
OFFICE = {".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltm", ".xlam", ".pptx", ".pptm", ".ppam"}
NEEDS_ARCHIVER = {".rar", ".7z", ".cab", ".iso", ".img"}
RUNS = (triage.SCRIPT_SUFFIXES | triage.SHORTCUT_SUFFIXES | {".msi", ".exe", ".com", ".scr", ".pif", ".cpl"}) \
    - {".reg", ".psm1", ".library-ms", ".search-ms", ".settingcontent-ms"}
_URL = re.compile(r"(?:https?|ftp)://[^\s\"'<>()\\\x00-\x1f]{4,300}", re.I)
_PLAIN_URL = re.compile(r"^https?://(?:schemas\.|www\.w3\.org|ns\.adobe\.com|purl\.org|cipa\.jp|iptc\.org)", re.I)
_NAMES = {"program": "Windows program", "shortcut": "Shortcut", "script": "Script", "archive": "Archive",
          "disk_image": "Disk image", "document": "Office document", "pdf": "PDF", "installer": "Windows installer",
          "picture": "Picture", "other": "Other file"}


def identify(path, name=None) -> str:
    """What the content is; the name decides only where the content cannot."""
    suffix = Path(str(name or path)).suffix.lower()
    with open(path, "rb") as stream:
        head = stream.read(64)
    if head[:2] == b"MZ":
        return "program"
    if head[:4] == b"L\0\0\0" and head[4:8] == b"\x01\x14\x02\0":
        return "shortcut"
    if any(head.startswith(magic) for magic in triage.PICTURE_NAMES) and head[:2] != b"BM" \
            or (head[:2] == b"BM" and suffix == ".bmp"):
        return "picture"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "installer" if suffix == ".msi" else "document"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "document" if suffix in OFFICE or _is_ooxml(path) else "archive"
    if head.startswith((b"Rar!", b"7z\xbc\xaf", b"MSCF", b"\x1f\x8b")):
        return "archive"
    if suffix in triage.IMAGE_SUFFIXES:
        return "disk_image"
    if suffix in triage.SHORTCUT_SUFFIXES:
        return "shortcut"
    if suffix in triage.SCRIPT_SUFFIXES or re.match(rb"\s*(?:<script|<\?php|<hta:|#!|@echo)", head, re.I):
        return "script"
    if suffix == ".tar":
        return "archive"
    return "other"


def can_run(path, name=None) -> bool:
    """Whether opening this file in the sandbox makes Windows execute something."""
    try:
        kind = identify(path, name)
    except OSError:
        return False
    suffix = Path(str(name or path)).suffix.lower()
    if kind == "program":
        return suffix not in (".dll", ".sys", ".ocx")
    return suffix in RUNS


class _Report:
    def __init__(self, kind):
        self.kind, self.findings, self.details, self.contents = kind, [], [], []
        self.addresses, self.excerpt, self.programs = [], None, []

    def found(self, rule, points, description, evidence=None):
        if not any(f["rule"] == rule for f in self.findings):
            self.findings.append({"rule": rule, "points": points, "description": description,
                                  "evidence": _shown(evidence) if evidence else None})

    def detail(self, name, value):
        if value not in (None, "", []):
            self.details.append([name, _shown(value)])

    def look_for_addresses(self, text):
        for url in _URL.findall(text):
            url = url.rstrip(".,;)")
            if not _PLAIN_URL.match(url) and url not in self.addresses and len(self.addresses) < 25:
                self.addresses.append(url)


def _shown(value, limit=500):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f‪-‮⁦-⁩]", " ", str(value))[:limit]


def inspect(path, name=None, preview_dir=None) -> dict:
    """Read one file. ``programs`` are temporary copies of programs inside an archive."""
    path, name = Path(path), str(name or Path(path).name)
    kind = identify(path, name)
    report = _Report(kind)
    disguise = triage.disguised_name(name)
    if disguise:
        report.found(disguise[0], 45, "The name is built to mislead: " + disguise[1], name)
    suffix = Path(name).suffix.lower()
    if kind != "picture" and suffix in triage.PICTURE_SUFFIXES:
        report.found("not_a_picture", 45, f"Named {suffix}, but it is a {_NAMES[kind].lower()}")
    reader = {"picture": _picture, "archive": _archive, "disk_image": _archive, "shortcut": _shortcut,
              "script": _script, "pdf": _pdf, "document": _document, "installer": _document}.get(kind)
    if reader:
        try:
            reader(report, path, name, preview_dir)
        except Exception as exc:            # noqa: BLE001 - broken on purpose is a finding, not a crash
            report.found("damaged", 15, "The file is damaged, or built to confuse the programs that read it",
                         f"{type(exc).__name__}: {exc}")
    score = min(100, sum(f["points"] for f in report.findings))
    return {"kind": kind, "label": _NAMES[kind], "score": score,
            "verdict": "suspicious" if score >= SUSPICIOUS else "nothing_found",
            "findings": sorted(report.findings, key=lambda f: -f["points"]), "details": report.details,
            "contents": report.contents, "addresses": report.addresses, "excerpt": report.excerpt,
            "programs": report.programs}


def _rules(report, text):
    for rule, points, pattern, description in triage.CONTENT_RULES:
        match = pattern.search(text)
        if match:
            report.found(rule, points, description[0].upper() + description[1:],
                         text[max(0, match.start() - 40):match.end() + 80])
    for encoded in re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text)[:20]:
        try:
            raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
        except ValueError:
            continue
        if raw[:2] == b"MZ" and b"This program" in raw[:512]:
            report.found("embedded_program", 60, "A program is hidden in it as text")
        clear = raw.replace(b"\0", b"").decode("latin-1")
        if len(clear) > 10 and sum(c.isprintable() or c.isspace() for c in clear) > 0.95 * len(clear):
            report.look_for_addresses(clear)
            if any(p.search(clear) for _r, _n, p, _d in triage.CONTENT_RULES):
                report.found("hidden_command", 35, "A hidden text in it decodes to a suspicious command", clear)


# --- pictures ---------------------------------------------------------------

def _png_end(data):
    position, notes = 8, []
    while position + 12 <= len(data):
        size, kind = struct.unpack(">I4s", data[position:position + 8])
        if kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
            notes.append(data[position + 8:position + 8 + min(size, 65536)])
        position += 12 + size
        if kind == b"IEND":
            return position, notes
    return None, notes


def _jpeg_end(data):
    position, notes = 2, []
    while position + 2 <= len(data):
        if data[position] != 0xFF:
            return None, notes
        marker = data[position + 1]
        if marker == 0xD9:
            return position + 2, notes
        if marker == 0xFF or 0xD0 <= marker <= 0xD8 or marker == 1:
            position += 1 if marker == 0xFF else 2
            continue
        size = int.from_bytes(data[position + 2:position + 4], "big")
        if marker == 0xFE or 0xE0 <= marker <= 0xEF:
            notes.append(data[position + 4:position + 2 + size])
        position += 2 + size
        if marker == 0xDA:                  # picture data: 0xFF is followed by 0 or a restart mark
            while (position := data.find(b"\xff", position)) >= 0:
                if position + 1 >= len(data):
                    return None, notes
                if data[position + 1] != 0 and not 0xD0 <= data[position + 1] <= 0xD7:
                    break
                position += 2
            if position < 0:
                return None, notes
    return None, notes


def _picture(report, path, name, preview_dir):
    from PIL import Image
    data = path.read_bytes()[:MEMBER_LIMIT]
    is_png, is_jpeg = data.startswith(b"\x89PNG"), data.startswith(b"\xff\xd8")
    end, notes = _png_end(data) if is_png else _jpeg_end(data) if is_jpeg else (len(data), [])
    if end is None:
        report.found("picture_not_closed", 10, "The picture has no proper end")
    elif len(data) - end > 0 and data[end:].strip(b"\0\r\n "):
        extra = data[end:].lstrip(b"\0\r\n ")
        what = triage._payload(extra[:4096])
        # Phones put a video or a second picture behind some photos.
        harmless = b"ftyp" in extra[:16] or extra.startswith((b"\xff\xd8\xff", b"SEFH", b"MotionPhoto"))
        if what:
            report.found("picture_with_payload", 70, f"{what[0].upper()}{what[1:]} is hidden behind the picture",
                         f"{len(extra)} bytes")
        else:
            report.found("data_after_picture", 0 if harmless else 20,
                         "A video or second picture is attached, as phones do" if harmless
                         else "Unknown data is attached behind the picture", f"{len(extra)} bytes")
    text = b"\n".join(notes).replace(b"\0", b"").decode("latin-1")
    if re.search(r"<\?php|<script\b|\beval\s*\(|powershell", text, re.I):
        report.found("script_in_notes", 50, "The picture's notes contain a script", text)
    report.look_for_addresses(text)
    Image.MAX_IMAGE_PIXELS = 120_000_000    # more than that is a decompression bomb
    try:
        with Image.open(path) as picture:
            report.detail("Format", f"{picture.format}, {picture.width} x {picture.height}, {picture.mode}")
            if getattr(picture, "n_frames", 1) > 1:
                report.detail("Frames", picture.n_frames)
            exif = picture.getexif()
            for tag, label in ((271, "Camera maker"), (272, "Camera"), (305, "Saved with"), (306, "Taken"),
                               (270, "Description"), (315, "Author")):
                report.detail(label, exif.get(tag))
            if exif.get_ifd(0x8825):
                report.detail("Location", "The picture contains where it was taken")
            if preview_dir:
                # Drawn again from the pixels, so the copy in the report carries nothing else.
                small = picture.convert("RGB")
                small.thumbnail((640, 640))
                small.save(Path(preview_dir) / "sample_preview.png")
    except Image.DecompressionBombError:
        report.found("bomb", 40, "The picture would fill the memory of the PC that opens it")
    except (OSError, ValueError, SyntaxError) as exc:
        report.found("damaged", 15, "The picture cannot be drawn", exc)


# --- archives ---------------------------------------------------------------

def _is_ooxml(path):
    try:
        with zipfile.ZipFile(path) as archive:
            return "[Content_Types].xml" in archive.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def _archiver(path):
    """Names inside a RAR, 7z, CAB or ISO, from the tar that Windows brings along."""
    tar = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "tar.exe"
    if not tar.is_file():
        return None
    done = subprocess.run([str(tar), "-tf", str(Path(path).resolve())], capture_output=True, timeout=60,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
    names = [n for n in done.stdout.decode("utf-8", "replace").splitlines() if n and not n.endswith("/")]
    return names[:MAX_MEMBERS] if done.returncode == 0 or names else None


def _keep_program(report, name, data):
    report.programs.append({"name": name, "data": data})


def _member(report, name, size, read=None, locked=False):
    suffix = PurePosixPath(name.replace("\\", "/")).suffix.lower()
    entry = {"name": _shown(name, 200), "size": size, "sha256": None, "type": None}
    report.contents.append(entry)
    risky = suffix in triage.RUNNABLE_SUFFIXES | triage.MACRO_SUFFIXES
    disguise = triage.disguised_name(PurePosixPath(name.replace("\\", "/")).name)
    if disguise:
        report.found("disguised_member", 45, "A file inside has a misleading name: " + disguise[1], name)
    if re.search(r"(?:^|[/\\])\.\.(?:[/\\]|$)|^[/\\]|^[A-Za-z]:", name):
        report.found("path_escape", 45, "A file inside would be written outside the chosen folder", name)
    if locked:
        entry["type"] = "encrypted"
        if risky:
            report.found("encrypted_program", 30, "A program inside is protected by a password, "
                                                  "which hides it from virus scanners", name)
        return
    if read and size is not None and size <= MEMBER_LIMIT and sum(
            1 for e in report.contents if e["sha256"]) < 200:
        data = read()
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        if data[:2] == b"MZ":
            entry["type"] = "program"
            if suffix not in triage.EXECUTABLE_SUFFIXES:
                report.found("disguised_member", 45, "A program inside has the name of something else", name)
            if len(report.programs) < MAX_PROGRAMS:
                _keep_program(report, entry["name"], data)
        elif suffix in triage.SCRIPT_SUFFIXES | triage.SHORTCUT_SUFFIXES:
            entry["type"] = "script" if suffix in triage.SCRIPT_SUFFIXES else "shortcut"
            _rules(report, data[:TEXT_LIMIT].replace(b"\0", b"").decode("latin-1"))
    if risky and entry["type"] is None:
        entry["type"] = "program"
    if entry["type"] == "shortcut" or suffix in triage.SHORTCUT_SUFFIXES:
        report.found("shortcut_inside", 30, "A shortcut inside an archive is a common way to start malware", name)
    elif entry["type"] in ("program", "script"):
        report.found("program_inside", 15, "It contains something that can run", name)


def _archive(report, path, name, _preview):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = [m for m in archive.infolist() if not m.is_dir()]
            total = sum(m.file_size for m in members)
            report.detail("Format", "ZIP")
            report.detail("Files inside", len(members))
            report.detail("Size unpacked", f"{total:,} bytes")
            packed = sum(m.compress_size for m in members) or 1
            if total > 1024 ** 3 and total / packed > 200:
                report.found("bomb", 40, "It unpacks to far more than its size, to fill a disk or stop a scanner",
                             f"{total / packed:.0f} times larger")
                return
            for item in members[:MAX_MEMBERS]:
                _member(report, item.filename, item.file_size, lambda i=item: archive.read(i),
                        locked=bool(item.flag_bits & 1))
            if any(m.flag_bits & 1 for m in members):
                report.detail("Password", "needed")
        return
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            report.detail("Format", "TAR")
            for number, item in enumerate(archive):
                if number >= MAX_MEMBERS or archive.offset > 2 * 1024 ** 3:
                    break
                if item.isfile():
                    _member(report, item.name, item.size, lambda i=item: archive.extractfile(i).read())
        return
    names = _archiver(path)
    if names is None:
        report.found("unreadable_archive", 20, "Its content list cannot be read; it may need a password")
        return
    report.detail("Files inside", len(names))
    for item in names:
        _member(report, item, None)


# --- shortcuts --------------------------------------------------------------

def _shortcut(report, path, name, _preview):
    data = path.read_bytes()[:TEXT_LIMIT]
    if data[:4] != b"L\0\0\0":              # .url and friends are text
        text = data.replace(b"\0", b"").decode("latin-1")
        report.look_for_addresses(text)
        target = re.search(r"^\s*URL\s*=\s*(.+)$", text, re.I | re.M)
        report.detail("Opens", target and target.group(1).strip())
        if target and re.match(r"file:|\\\\|.*\.(?:lnk|hta|js|vbs|exe|cpl)\b", target.group(1).strip(), re.I):
            report.found("remote_target", 45, "It opens a file from another computer, or a program", target.group(1))
        _rules(report, text)
        return
    flags = struct.unpack_from("<I", data, 20)[0]
    position, local = 76, None
    if flags & 1:
        position += 2 + struct.unpack_from("<H", data, position)[0]
    if flags & 2:
        size, _header, info, _volume, base, _network = struct.unpack_from("<6I", data, position)
        if info & 1 and base:
            start = position + base
            local = data[start:data.index(b"\0", start)].decode("mbcs" if os.name == "nt" else "latin-1", "replace")
        position += size
    values = {}
    for bit, key in ((4, "Description"), (8, "Relative path"), (16, "Starts in"), (32, "Arguments"), (64, "Icon")):
        if flags & bit:
            count = struct.unpack_from("<H", data, position)[0]
            raw = data[position + 2:position + 2 + count * (2 if flags & 128 else 1)]
            values[key] = raw.decode("utf-16-le" if flags & 128 else "latin-1", "replace")
            position += 2 + len(raw)
    while position + 8 <= len(data):
        size, signature = struct.unpack_from("<2I", data, position)
        if size < 4:
            position += 4
            break
        if signature == 0xA0000001 and not local:   # the path with %variables%
            raw = data[position + 268:position + 788].decode("utf-16-le", "replace")
            local = raw.split("\0")[0] or None
        position += size
    target = local or values.get("Relative path") or ""
    arguments = values.get("Arguments", "")
    report.detail("Opens", target)
    for key, value in values.items():
        report.detail(key, re.sub(r"\s{5,}", " [many spaces] ", value))
    command = f"{target} {arguments}"
    if triage.SHORTCUT_TARGET.search(command):
        report.found("shortcut_to_interpreter", 40, "It starts a script program or a file from another computer",
                     command)
        if re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\b|shell32|imageres|acro|winword|excel",
                     values.get("Icon", ""), re.I):
            report.found("borrowed_icon", 20, "It shows the icon of a document", values["Icon"])
    if re.search(r"\s{20,}", arguments) or len(arguments) > 260:
        report.found("hidden_arguments", 30, "Its command is longer than Windows shows in Properties",
                     f"{len(arguments)} characters")
    extra = len(data) - position
    if extra > 1024:
        report.found("data_after_shortcut", 35, "Data is attached behind the shortcut", f"{extra} bytes")
    _rules(report, command + "\n" + data[position:].replace(b"\0", b"").decode("latin-1"))
    report.look_for_addresses(command)


# --- scripts, PDFs and documents --------------------------------------------

def _script(report, path, name, _preview):
    raw = path.read_bytes()[:TEXT_LIMIT]
    text = raw.replace(b"\0", b"").decode("latin-1")
    report.detail("Lines", text.count("\n") + 1)
    longest = max((len(line) for line in text.splitlines()), default=0)
    if longest > 5000 or len(re.findall(r"(?:chr\w?\(|\[char\]|\\x[0-9a-f]{2}|fromcharcode)", text, re.I)) > 40:
        report.found("obfuscated", 30, "The script is written so that nobody can read it",
                     f"longest line: {longest} characters")
    _rules(report, text)
    report.look_for_addresses(text)
    report.excerpt = _shown(text.strip(), 3000)


def _pdf(report, path, name, _preview):
    data = path.read_bytes()[:MEMBER_LIMIT]
    parts, budget = [data], 32 * 1024 * 1024
    for match in re.finditer(rb"stream\r?\n", data):
        if budget <= 0:
            break
        try:
            clear = zlib.decompressobj().decompress(data[match.end():], min(budget, 4 * 1024 * 1024))
        except zlib.error:
            continue
        budget -= len(clear)
        parts.append(clear)
    text = b"\n".join(parts).decode("latin-1")
    report.detail("Pages", len(re.findall(r"/Type\s*/Page\b", text)) or None)
    script = re.search(r"/(?:JavaScript|JS)\b", text)
    if re.search(r"/Launch\b", text):
        report.found("pdf_launch", 50, "The PDF can start a program")
    if script:
        automatic = re.search(r"/(?:OpenAction|AA)\b", text)
        report.found("pdf_script", 35 if automatic else 20, "The PDF contains a script"
                     + (" that runs when it is opened" if automatic else ""), text[script.start():script.start() + 200])
    if re.search(r"/EmbeddedFile\b", text):
        report.found("pdf_attachment", 20, "Another file is hidden in the PDF")
    if "/Encrypt" in text:
        report.detail("Password", "The PDF is encrypted, so its text could not be read")
    for url in re.findall(r"/URI\s*\(([^)]{5,300})\)", text):
        report.look_for_addresses(url)


def _document(report, path, name, _preview):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = {m.filename: m for m in archive.infolist() if m.file_size <= MEMBER_LIMIT}
            macro = next((n for n in members if n.lower().endswith("vbaproject.bin")), None)
            if macro:
                report.found("macros", 30, "The document contains macros", macro)
                code = archive.read(macro).replace(b"\0", b"").decode("latin-1")
                if re.search(r"Auto_?Open|Document_Open|Workbook_Open|AutoExec", code, re.I):
                    report.found("macro_autostart", 25, "A macro starts when the document is opened")
                if re.search(r"Shell|CreateObject|WScript|powershell|URLDownload", code, re.I):
                    report.found("macro_runs_programs", 25, "A macro can start other programs")
                report.look_for_addresses(code)
            for item in members:
                low = item.lower()
                if low.endswith(".rels"):
                    text = archive.read(item).decode("utf-8", "replace")
                    for link in re.findall(r"<Relationship\b[^>]*>", text):
                        if 'TargetMode="External"' not in link:
                            continue
                        where = re.search(r'Target="([^"]+)"', link)
                        where = where.group(1) if where else ""
                        if re.search(r"attachedTemplate|oleObject|/frame", link):
                            report.found("remote_template", 50, "It loads a part of itself from another computer "
                                                                "when it is opened", where)
                        report.look_for_addresses(where)
                elif "/embeddings/" in low:
                    report.found("embedded_object", 15, "Another file is embedded in the document", item)
                elif low.endswith("document.xml") or "/worksheets/" in low:
                    if re.search(rb"\bDDE(?:AUTO)?\b", archive.read(item)[:MEMBER_LIMIT]):
                        report.found("dde", 45, "It can start a program through an old Office function (DDE)")
            report.detail("Parts", len(members))
        return
    text = path.read_bytes()[:MEMBER_LIMIT].replace(b"\0", b"").decode("latin-1")
    if "_VBA_PROJECT" in text:
        report.found("macros", 30, "The document contains macros")
        if re.search(r"Auto_?Open|Document_Open|Workbook_Open", text, re.I):
            report.found("macro_autostart", 25, "A macro starts when the document is opened")
    if report.kind != "installer" and "Equation.3" in text:
        report.found("equation", 50, "It uses the old equation editor, which attackers exploit to run code")
    _rules(report, text)
    report.look_for_addresses(text)
