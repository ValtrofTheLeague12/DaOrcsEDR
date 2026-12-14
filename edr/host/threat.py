"""One threat level for a file, from everything that looked at it.

Each check answers on its own scale. Here each answer becomes points on one scale
of 0 to 100, the strongest counts, and a second independent one that agrees adds
a little. The reasons are kept, so nobody has to take the number on trust.
"""
LEVELS = (                                  # from, id, words
    (75, "malicious", "Malicious"),
    (40, "suspicious", "Suspicious"),
    (0, "quiet", "No threat found"),
)
AGREES, BONUS = 40, 10
NEVER_RUN = {"picture", "pdf", "document", "archive", "disk_image", "other"}


def _static(static):
    if static.get("file_checks"):
        score = static.get("score") or 0
        top = (static["file_checks"].get("findings") or [{}])[0].get("description")
        return score, top or "The file checks found nothing"
    score = static.get("score")
    if score is None:
        return None, None
    if static.get("verdict") == "malicious":
        # It calls some honest installers malicious, so alone it is only a suspicion.
        return 60, f"The model gives its code {score}/100 and calls it malicious"
    return min(35, round(score * 0.35)), f"The model gives its code {score}/100 and does not call it malicious"


def assess(scores) -> dict:
    """``scores`` is the content of scores.json."""
    static, dynamic = scores.get("static") or {}, scores.get("dynamic") or {}
    intel, signature = static.get("threat_intel") or {}, static.get("signature") or {}
    parts, against = [], []

    def add(source, points, text):
        parts.append({"source": source, "points": int(points), "text": text})

    if intel.get("status") == "complete":
        who = [a["service"] for a in intel.get("answers") or [] if a.get("verdict") == intel.get("verdict")]
        if intel.get("verdict") == "malicious":
            family = f" ({', '.join(intel['families'])})" if intel.get("families") else ""
            add("Threat intelligence", 95, f"Known malware{family} to {', '.join(who)}")
        elif intel.get("verdict") == "suspicious":
            add("Threat intelligence", 55, f"Called suspicious by {', '.join(who)}")
        else:
            add("Threat intelligence", 0, "No service calls this file malicious"
                if intel.get("verdict") == "benign" else "No service has an opinion on this file")
            if any(a.get("id") == "circl_hashlookup" and a.get("verdict") == "benign"
                   for a in intel.get("answers") or []):
                against.append("It is on the CIRCL list of known programs")
    if dynamic.get("score") is not None:
        signals = sorted(dynamic.get("signals") or [], key=lambda s: -(s.get("points") or 0))
        add("Sandbox", dynamic["score"], (signals[0].get("description") if signals else None)
            or "It did nothing notable while it was watched")
    points, text = _static(static)
    if points is not None:
        add("Static analysis", points, text)
    if signature.get("valid"):
        against.append(f"Windows confirms that {signature.get('signer')} signed it")

    parts.sort(key=lambda p: -p["points"])
    # "No service knows it" alone is not a result.
    judged = [p for p in parts if p["points"] or p["source"] != "Threat intelligence"] or against
    if not judged:
        return {"score": None, "level": "unknown", "label": "Not enough evidence",
                "parts": parts, "against": against, "missing": _missing(static, dynamic)}
    score = parts[0]["points"] if parts else 0
    score = min(100, score + BONUS * sum(1 for p in parts[1:] if p["points"] >= AGREES))
    level, label = next((name, words) for low, name, words in LEVELS if score >= low)
    if level == "quiet" and dynamic.get("score") is None and not static.get("file_checks") \
            and not any("CIRCL" in a for a in against):
        level, label = "unchecked", "Nothing found yet"
    return {"score": score, "level": level, "label": label, "parts": parts, "against": against,
            "missing": _missing(static, dynamic)}


def _missing(static, dynamic):
    """What was not checked, because silence must not read as a good result."""
    found = []
    if (static.get("file_checks") or {}).get("kind") in NEVER_RUN:
        pass                                # there is nothing to run
    elif dynamic.get("score") is None:
        found.append("It was not run in the sandbox" if dynamic.get("label") in (None, "not_run", "not_finished")
                     else f"The sandbox run gave no result: {dynamic.get('reason') or dynamic.get('warning') or dynamic.get('error') or 'unknown reason'}")
    elif dynamic.get("warning"):
        found.append("The sandbox sensors missed a part of the run")
    if static.get("status") != "complete":
        found.append("The static analysis did not finish")
    elif static.get("score") is None:
        found.append("The model does not know this kind of program")
    if (static.get("threat_intel") or {}).get("status") != "complete":
        found.append("Threat intelligence did not answer")
    if (static.get("emulation") or {}).get("status") == "skipped":
        found.append(f"No emulation: {static['emulation'].get('error')}")
    return found
