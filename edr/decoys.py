"""The bait files, relative to the sandbox user's profile folder."""
DECOYS = tuple(
    f"{folder}\\{name}" for folder, names in (
        ("Documents", ("Budget 2025.xlsx", "Contract draft.docx", "Meeting notes.txt",
                       "Holiday plan.txt")),
        ("Documents\\Invoices", ("Invoice 1042.docx", "Invoice 1043.docx", "Overview.xlsx")),
        ("Desktop", ("To do.txt", "Customer list.csv", "Presentation.pptx")),
        ("Pictures", ("Holiday.zip", "Scans.zip")),
    ) for name in names)


def decoy_of(path):
    """The bait file a path is, or was: ransomware appends its own extension."""
    text = str(path or "").replace("/", "\\").lower()
    for name in DECOYS:
        position = text.find("\\" + name.lower())
        if position >= 0:
            rest = text[position + 1 + len(name):]
            if not rest or (rest[0] in "._- [" and "\\" not in rest):
                return name
    return None
