"""Static analysis, over either of the two doors the analyzer offers.

``mode: api`` (the default) POSTs the sample to the static-analyzer REST
service and reads the manifest back out of the response.

``mode: cli`` spawns ``static_analyzer.exe -p <pipeline> <sample>`` directly
and reads the manifest it writes to ``exports/<stem>_analysis/run_summary.json``.

Both return the same shape and share :func:`static_score`, so the orchestrator
does not care which one is configured. The CLI path needs no server, no port
and no bind-address agreement - which matters because the REST service binds
whatever ``SA_API_HOST`` says while the EDR dials ``127.0.0.1``.
"""
import hashlib
import json
import logging
import math
import os
import shutil
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from ..shipper import sha256_file
from . import emulation, filetypes, threat_intel
from .findings import summarise

log = logging.getLogger("edr.static")

MAX_UPLOAD_BYTES = 10 * 1024 * 1024          # REST: the API rejects anything larger
DEFAULT_MAX_SAMPLE_BYTES = 256 * 1024 * 1024  # CLI: no upload, but the sample is copied
DEFAULT_CLI_PIPELINE = "edr_static"

# The analyzer resolves ``ml/``, ``pipelines/`` and ``config/artifacts.yaml``
# relative to the working directory, so CLI runs are rooted here.
REPO_ROOT = Path(__file__).resolve().parents[2]


class StaticAnalysisError(RuntimeError):
    pass


def _run(command, env, timeout):
    """Run the analyzer. On a time-out its children end too: capa kept a core busy for hours."""
    process = subprocess.Popen(command, cwd=str(REPO_ROOT), env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        output, _ = process.communicate(timeout=timeout)
        return process.returncode, output or b""
    except BaseException:                   # a time-out, or the operator pressing Stop
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)],
                           capture_output=True, check=False)
        process.kill()
        process.communicate()
        raise


OUT_OF_SCOPE = ("the model was not trained on this kind of program (it knows 64-bit Windows "
                "programs only), so it gives no score; rely on the signature and the sandbox")


def check_signature(sample_path):
    """Who signed the file, checked by Windows on this host. None if unavailable.

    Evidence for the analyst, never part of a score: stolen certificates exist.
    """
    if os.name != "nt":
        return None
    script = ("$s = Get-AuthenticodeSignature -LiteralPath $env:EDR_SIGNATURE_FILE; "
              "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
              "@{status = [string]$s.Status; signer = [string]$(if ($s.SignerCertificate) "
              "{$s.SignerCertificate.GetNameInfo('SimpleName', $false)})} | ConvertTo-Json -Compress")
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            env={**os.environ, "EDR_SIGNATURE_FILE": str(Path(sample_path).resolve())},
            capture_output=True, timeout=60, check=True)
        found = json.loads(done.stdout.decode("utf-8", "replace"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return {"status": found.get("status"), "valid": found.get("status") == "Valid",
            "signer": found.get("signer") or None}


def static_score(manifest):
    ml = (manifest or {}).get("ml") or {}
    probability = ml.get("malicious_probability")
    score = None
    if isinstance(probability, (int, float)) and not isinstance(probability, bool):
        probability = float(probability)
        if math.isfinite(probability) and 0 <= probability <= 1:
            score = round(probability * 100)
        else:
            probability = None
    else:
        probability = None
    if ml.get("verdict") == "not_applicable":
        score = None                    # a number here would read as a judgement
        return {
            "score": None, "scale": "0-100 (static model probability × 100)",
            "probability": probability, "verdict": "not_applicable",
            "threshold": ml.get("threshold"), "low_confidence": True, "reason": OUT_OF_SCOPE,
        }

    return {
        "score": score,
        "scale": "0-100 (static model probability × 100)",
        "probability": probability,
        "verdict": ml.get("verdict"),
        "threshold": ml.get("threshold"),
        "low_confidence": ml.get("low_confidence"),
        "reason": (
            manifest.get("ml_skip_reason") if manifest else None
        ) or (
            manifest.get("ml_error") if manifest else None
        ) or (None if score is not None else "static model score unavailable"),
    }


def analyze_sample(sample_path, cfg):
    sample = Path(sample_path)
    if not sample.is_file():
        raise StaticAnalysisError(f"sample file not found: {sample}")
    size = sample.stat().st_size
    if size == 0:
        raise StaticAnalysisError("static analysis cannot upload an empty sample")
    if size > MAX_UPLOAD_BYTES:
        raise StaticAnalysisError(
            f"sample exceeds static API limit ({MAX_UPLOAD_BYTES} bytes)"
        )

    api_url = str(cfg.get("api_url", "http://127.0.0.1:60025")).rstrip("/")
    pipeline = str(cfg.get("pipeline", "default"))
    timeout = max(1, float(cfg.get("timeout_seconds", 1800)))
    query = urlencode({"pipeline": pipeline, "wait": "true", "filename": sample.name})
    request = Request(
        f"{api_url}/analyze?{query}",
        data=sample.read_bytes(),
        headers={
            "Content-Type": "application/octet-stream",
            "X-Filename": sample.name,
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise StaticAnalysisError(
            f"static analyzer returned HTTP {exc.code}: {detail[:1000]}"
        ) from exc
    except URLError as exc:
        raise StaticAnalysisError(f"static analyzer is unreachable: {exc.reason}") from exc
    except (TimeoutError, OSError, json.JSONDecodeError) as exc:
        raise StaticAnalysisError(f"static analysis request failed: {exc}") from exc

    task = payload.get("task") if isinstance(payload, dict) else None
    task = task if isinstance(task, dict) else payload
    if not isinstance(task, dict):
        raise StaticAnalysisError("static analyzer returned an invalid response")
    if task.get("state") != "done":
        raise StaticAnalysisError(
            f"static analysis did not complete successfully: "
            f"{task.get('error') or task.get('state') or payload}"
        )

    manifest = task.get("manifest")
    if not isinstance(manifest, dict):
        manifest = {}
    result = static_score(manifest)
    return {
        "status": "complete",
        "api_url": api_url,
        "pipeline": pipeline,
        "task_id": task.get("id"),
        "filename": sample.name,
        **result,
        "manifest": manifest,
    }


# ---------------------------------------------------------------------------
# CLI mode
# ---------------------------------------------------------------------------


def _find_executable(cfg):
    configured = cfg.get("executable")
    if configured:
        path = Path(str(configured)).expanduser()
        if not path.is_file():
            raise StaticAnalysisError(f"static analyzer executable not found: {path}")
        return path
    for relative in ("build-ucrt/static_analyzer.exe", "build/static_analyzer.exe"):
        candidate = REPO_ROOT / relative
        if candidate.is_file():
            return candidate
    found = shutil.which("static_analyzer.exe") or shutil.which("static_analyzer")
    if found:
        return Path(found)
    raise StaticAnalysisError(
        "static analyzer executable not found; set static_analysis.executable "
        f"(looked in {REPO_ROOT / 'build-ucrt'} and on PATH)"
    )


def _pipeline_spec(cfg):
    """The ``-p`` argument: an explicit file, else a name resolved from ./pipelines."""
    for key in ("pipeline_file", "pipeline"):
        configured = cfg.get(key)
        if not configured:
            continue
        value = str(configured)
        looks_like_path = value.lower().endswith((".yaml", ".yml", ".json")) or any(
            sep in value for sep in ("/", "\\")
        )
        if not looks_like_path:
            if key == "pipeline_file":
                raise StaticAnalysisError(
                    f"static_analysis.pipeline_file must be a file path, got {value!r}"
                )
            return value  # bare name: the analyzer resolves ./pipelines/<name>.yaml
        path = Path(value).expanduser()
        if not path.is_file():
            raise StaticAnalysisError(f"pipeline file not found: {path}")
        return str(path)
    return DEFAULT_CLI_PIPELINE


def _find_run_root(export_root: Path, uid: str):
    """The ``exports/<stem>_analysis`` directory this run created.

    The stem is derived from the staged file name, which starts with a unique
    id, so matching on that id is safer than rebuilding the name: it does not
    depend on how the analyzer sanitised the rest of it.
    """
    try:
        candidates = sorted(export_root.glob("*_analysis"))
    except OSError:
        return None
    matches = [p for p in candidates if uid in p.name]
    return matches[0] if len(matches) == 1 else None


def analyze_sample_cli(sample_path, cfg, extra_env=None):
    """Run the analyzer as a subprocess and harvest its artifacts.

    The sample is copied into a private temp directory first. That buys two
    things: a unique stem (the analyzer keys output on the file name and never
    cleans ``exports/<stem>_analysis``, so reusing a name silently inherits the
    previous run's artifacts), and immunity to the sample being edited or
    deleted while a long analysis is in flight.

    Returns the same shape as :func:`analyze_sample` plus ``artifacts_dir``,
    a directory the caller is expected to move into the run's evidence.
    """
    sample = Path(sample_path)
    if not sample.is_file():
        raise StaticAnalysisError(f"sample file not found: {sample}")
    size = sample.stat().st_size
    if size == 0:
        raise StaticAnalysisError("cannot statically analyze an empty sample")
    limit = int(cfg.get("max_bytes", DEFAULT_MAX_SAMPLE_BYTES))
    if size > limit:
        raise StaticAnalysisError(f"sample exceeds static analysis limit ({limit} bytes)")

    executable = _find_executable(cfg)
    pipeline = _pipeline_spec(cfg)
    timeout = max(1.0, float(cfg.get("timeout_seconds", 1800)))

    uid = uuid.uuid4().hex[:8]
    export_root = REPO_ROOT / "exports"
    stage = Path(tempfile.mkdtemp(prefix="edr-static-"))
    staging = Path(tempfile.mkdtemp(prefix="edr-static-artifacts-"))
    run_root = None
    delivered = False
    try:
        staged = stage / f"{uid}_{sample.name}"
        shutil.copy2(sample, staged)

        # Never push the evidence bundle to the configured remote account.
        env = dict(os.environ)
        env["IA_ARTIFACT_UPLOAD"] = "0"
        env.update(extra_env or {})

        command = [str(executable), "--no-curses", "-p", pipeline, str(staged)]
        try:
            returncode, output = _run(command, env, timeout)
        except subprocess.TimeoutExpired as exc:
            raise StaticAnalysisError(f"static analysis timed out after {timeout:g}s") from exc
        except OSError as exc:
            raise StaticAnalysisError(f"could not run {executable}: {exc}") from exc

        run_root = _find_run_root(export_root, uid)
        summary = run_root / "run_summary.json" if run_root else None
        if summary is None or not summary.is_file():
            tail = output[-2000:].decode("utf-8", "replace").strip()
            raise StaticAnalysisError(
                f"static analyzer produced no manifest (exit {returncode})"
                + (f": {tail}" if tail else "")
            )

        manifest = json.loads(summary.read_text(encoding="utf-8"))
        # Everything the run produced, before anything is deleted: the caller
        # owns these files from here on.
        shutil.copytree(run_root, staging, dirs_exist_ok=True)
        result = static_score(manifest)
        status = "error" if manifest.get("failed") else "complete"
        payload = {
            "status": status,
            "mode": "cli",
            "executable": str(executable),
            "pipeline": pipeline,
            "filename": sample.name,
            "artifacts_dir": str(staging),
            **result,
            "manifest": manifest,
        }
        if status != "complete":
            payload["error"] = str(manifest.get("result") or "analyzer reported a failed run")
        delivered = True
        return payload
    finally:
        # The export directories belong to this run alone - the stem carries
        # uid - so removing them cannot touch an analyst's earlier manual run.
        if run_root is not None:
            shutil.rmtree(run_root, ignore_errors=True)
            shutil.rmtree(run_root.with_name(run_root.name.replace("_analysis", "_artifact")),
                          ignore_errors=True)
        shutil.rmtree(stage, ignore_errors=True)
        if not delivered:
            # Nothing handed the artifacts to a caller; do not strand them.
            shutil.rmtree(staging, ignore_errors=True)


def _capa(sample_path, cfg, found):
    """Run capa beside the main analysis. Its failure never fails the analysis."""
    limit = float(cfg.get("capa_timeout_seconds", 180))
    try:
        extra = analyze_sample_cli(sample_path, {**cfg, "pipeline_file": None,
                                                 "pipeline": "edr_capa", "timeout_seconds": limit})
        found["dir"] = extra["artifacts_dir"]
    except StaticAnalysisError as exc:
        found["error"] = ("capa needs longer than the time limit for this file"
                          if "timed out" in str(exc) else str(exc))


def _inside(program, cfg, stage, threat):
    """Model, signature and threat intelligence for one program found in an archive."""
    path = Path(stage) / (hashlib.sha256(program["data"]).hexdigest() + ".bin")
    path.write_bytes(program["data"])
    entry = {"name": program["name"], "sha256": path.stem, "size": len(program["data"])}
    try:
        result = analyze_sample_cli(path, {**cfg, "pipeline_file": None, "pipeline": "edr_dropped",
                                           "timeout_seconds": 300})
        shutil.rmtree(result.get("artifacts_dir", ""), ignore_errors=True)
        entry.update({key: result.get(key) for key in ("status", "score", "verdict", "reason")})
        entry["signature"] = check_signature(path)
    except StaticAnalysisError as exc:
        entry.update(status="error", score=None, reason=str(exc))
    if threat:
        entry["threat_intel"] = threat_intel.lookup(path, path.stem, cfg, analyze_sample_cli)
    return entry


def analyze_other(sample_path, cfg, name, cli):
    """Everything that is not a Windows program: see filetypes.py."""
    artifacts = Path(tempfile.mkdtemp(prefix="edr-static-artifacts-"))
    stage = Path(tempfile.mkdtemp(prefix="edr-static-"))
    try:
        found = filetypes.inspect(sample_path, name, preview_dir=artifacts)
        intel = threat_intel.lookup(sample_path, sha256_file(sample_path)[0], cfg, analyze_sample_cli) \
            if cli and cfg.get("threat_intel") else None
        programs = [_inside(p, cfg, stage, bool(cfg.get("threat_intel")))
                    for p in found.pop("programs")] if cli else []
        for item in programs:
            heard = item.get("threat_intel") or {}
            if heard.get("verdict") == "malicious":
                found["findings"].insert(0, {
                    "rule": "known_malware_inside", "points": 90,
                    "description": "A program inside is known malware", "evidence": item["name"]})
                # The archive itself is new to everyone each time it is packed again.
                intel = {**heard, "answers": [{**a, "summary": f"{a['summary']} (inside: {item['name']})"}
                                              for a in heard["answers"]]}
            elif item.get("verdict") == "malicious":
                found["findings"].insert(0, {
                    "rule": "model_dislikes_program", "points": 40,
                    "description": "The model calls a program inside malicious", "evidence": item["name"]})
        score = min(100, sum(f["points"] for f in found["findings"]))
        found.update(score=score, programs=programs)
        (artifacts / "file_checks.json").write_text(json.dumps(found, indent=2), encoding="utf-8")
        return {
            "status": "complete", "mode": "file checks", "pipeline": found["kind"], "score": score,
            "scale": "0-100 explainable rules; not a calibrated probability", "probability": None,
            "verdict": "suspicious" if score >= filetypes.SUSPICIOUS else "nothing_found",
            "threshold": None, "low_confidence": True, "reason": None, "artifacts_dir": str(artifacts),
            "signature": check_signature(sample_path) if found["kind"] in ("script", "installer") else None,
            "file_checks": found, **({"threat_intel": intel} if intel else {}),
        }
    except BaseException:
        shutil.rmtree(artifacts, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def analyze(sample_path, cfg, name=None):
    """Dispatch on the kind of file, then on ``static_analysis.mode``: ``cli`` or ``api`` (REST).

    ``name`` is what the file was called on the endpoint; received samples are ``<hash>.bin``.
    """
    cli = str(cfg.get("mode", "api")).lower() == "cli"
    path = Path(sample_path)
    if path.is_file() and path.stat().st_size and filetypes.identify(path, name) != "program":
        if path.stat().st_size > int(cfg.get("max_bytes", DEFAULT_MAX_SAMPLE_BYTES)):
            raise StaticAnalysisError("sample exceeds the static analysis limit")
        return analyze_other(path, cfg, name or path.name, cli)
    found, side, intel = {}, None, None
    if cli and cfg.get("threat_intel"):
        def ask():
            found["intel"] = threat_intel.lookup(
                sample_path, sha256_file(sample_path)[0], cfg, analyze_sample_cli)
        intel = threading.Thread(target=ask, daemon=True)
        intel.start()
    if cli and cfg.get("capa"):
        side = threading.Thread(target=_capa, args=(sample_path, cfg, found), daemon=True)
        side.start()
    try:
        result = (analyze_sample_cli if cli else analyze_sample)(sample_path, cfg)
        if side:
            side.join()
    except BaseException:
        for helper in (side, intel):
            if helper:
                helper.join()               # each deletes its own files; nobody else would
        shutil.rmtree(found.get("dir", ""), ignore_errors=True)
        raise
    if found.get("dir"):
        report = Path(found["dir"]) / "capa"
        if report.is_dir():
            shutil.copytree(report, Path(result["artifacts_dir"]) / "capa", dirs_exist_ok=True)
        shutil.rmtree(found["dir"], ignore_errors=True)
    result["signature"] = check_signature(sample_path)
    if intel:
        intel.join()
        result["threat_intel"] = found.get("intel") or {"status": "failed", "error": "the lookup stopped"}
    if cli and cfg.get("emulation"):
        # After the rest: the VM and capa together would not fit in memory.
        result["emulation"] = emulation.run(sample_path, sha256_file(sample_path)[0],
                                            result.get("artifacts_dir"), cfg)
    if result.get("artifacts_dir"):
        try:
            result["findings"] = summarise(result["artifacts_dir"])
            if found.get("error"):
                result["findings"]["capa"]["error"] = found["error"]
        except Exception:                   # noqa: BLE001 - the score matters more than its summary
            log.exception("could not summarise the static findings")
    return result
