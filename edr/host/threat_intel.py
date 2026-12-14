"""What the threat-intelligence services already know about a file.

Runs the analyzer's own CTI phase, alone (pipelines/edr_cti.yaml), so the same
services, keys and scoring apply here and on the console's Threat Intelligence
page. Only the file's SHA-256 is sent: never the file, its name, or the
addresses found inside it.
"""
import json
import os
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

NAMES = {
    "virustotal": "VirusTotal", "malwarebazaar": "MalwareBazaar", "threatfox": "ThreatFox",
    "urlhaus": "URLhaus", "otx": "AlienVault OTX", "circl_hashlookup": "CIRCL known files",
}
VERDICTS = ("malicious", "suspicious", "benign", "unknown")


@contextmanager
def _keys():
    """The API keys saved in the console, as the environment for one child process."""
    env, overlay, settings = {}, None, None
    try:
        root = str(Path(__file__).resolve().parents[2] / "python")
        if root not in sys.path:
            sys.path.append(root)
        from panel.analysis import cti_settings as settings
        child = dict(os.environ)
        settings.export_environment(child)
        env = {k: v for k, v in child.items() if os.environ.get(k) != v}
        overlay = settings.analyzer_config_path()
        if overlay:
            env["CTI_CONFIG"] = str(overlay)
    except Exception:                       # noqa: BLE001 - some services answer without a key
        pass
    try:
        # config/analysis.yaml may switch the phase off for ordinary scans.
        yield {**env, "CTI_SKIP": "0"}
    finally:
        if overlay:
            settings.cleanup_analyzer_config(overlay)


def summarise(report: dict, sha256: str) -> dict:
    """The answer about this one file, and who gave it."""
    item = next((a for a in report.get("artifacts") or []
                 if a.get("type") == "sha256" and str(a.get("value")).lower() == sha256), None)
    asked = [p for p in report.get("providers") or [] if p.get("queries")]
    failed = [p for p in asked if p.get("errors")]
    if item is None or not asked or len(failed) == len(asked):
        warnings = "; ".join(str(w) for w in report.get("warnings") or [])[:200]
        return {"status": "failed", "error": warnings or "no service answered"}
    verdict = item.get("verdict")
    answers = []
    for finding in item.get("findings") or []:
        provider = str(finding.get("provider"))
        links = [u for u in finding.get("references") or [] if str(u).startswith("https://")]
        answers.append({
            "service": NAMES.get(provider, provider), "id": provider,
            "verdict": finding.get("verdict") if finding.get("verdict") in VERDICTS else "unknown",
            "summary": str(finding.get("summary") or "")[:200],
            "link": links[0][:500] if links else None})
    heard = {a["id"] for a in answers}
    return {
        "status": "complete", "error": None,
        "verdict": verdict if verdict in VERDICTS else "unknown",
        "score": item.get("score"),
        "families": [str(f)[:80] for f in item.get("families") or []][:5],
        "answers": sorted(answers, key=lambda a: VERDICTS.index(a["verdict"])),
        "no_record": [NAMES.get(p["provider"], p["provider"]) for p in asked
                      if p["provider"] not in heard and p not in failed],
        "no_answer": [NAMES.get(p["provider"], p["provider"]) for p in failed],
        "checked_at": report.get("generated_at"),
    }


def lookup(sample_path, sha256, cfg, analyze) -> dict:
    """``analyze`` is ``static_analyzer.analyze_sample_cli``. Never raises."""
    folder = None
    try:
        with _keys() as env:
            result = analyze(sample_path, {
                **cfg, "pipeline_file": None, "pipeline": "edr_cti",
                "timeout_seconds": float(cfg.get("threat_intel_timeout_seconds", 90))}, env)
        folder = Path(result["artifacts_dir"])
        report = next((folder / "cti").glob("*_cti.json"), None)
        if report is None:
            return {"status": "failed", "error": "the lookup is switched off, or this PC has no internet"}
        return summarise(json.loads(report.read_text(encoding="utf-8")), sha256)
    except Exception as exc:                # noqa: BLE001 - the analysis matters more than the lookup
        return {"status": "failed", "error": str(exc)[:300]}
    finally:
        if folder:
            shutil.rmtree(folder, ignore_errors=True)
