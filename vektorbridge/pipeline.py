"""End-to-end pipeline and activation gates.

Required order (S-06):

    Target authorization -> FANGS preflight -> Capture -> Antivirus
    -> Analysis -> Generation -> Antivirus -> Verification -> Approval
    -> Activation

Generation is transactional (S-05); artifacts advance through explicit states
and cannot skip a stage (S-04). Activation preserves the previous known-good
directory and can be rolled back.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import time
from pathlib import Path

from . import security
from .artifacts import (ArtifactState, current_state, mark_failed,
                        read_manifest, set_state, utc_now, write_manifest)
from .capture import capture as _capture
from .codegen import generate_all
from .security import SecurityError, TargetPolicy

__all__ = ["PipelineError", "VerificationError", "ApprovalError",
           "preflight", "run_capture", "generate", "verify_live",
           "approve_client", "activate_client", "rollback_client",
           "pipeline_stages"]


class PipelineError(Exception):
    """A pipeline stage failed and progression stopped."""


class VerificationError(PipelineError):
    """Live verification did not produce acceptable evidence."""


class ApprovalError(PipelineError):
    """A human approval gate was not satisfied."""


def preflight(url, policy=None):
    """Target authorization + FANGS preflight. Raises PipelineError."""
    policy = policy or TargetPolicy.from_env()
    try:
        return policy.check(url)
    except SecurityError as exc:
        raise PipelineError(f"FANGS preflight failed: {exc}") from None


def _scan_required(path, quarantine_dir):
    result = security.scan_file(path)
    if result.blocked:
        moved = security.quarantine(path, quarantine_dir)
        raise PipelineError(
            f"Antivirus blocked {Path(path).name}: {result.status} "
            f"({result.scanner}); quarantined at {moved}")
    return result


def run_capture(goal, start_url, har_path, policy=None, quarantine_dir=None,
                **kwargs):
    """Authorize, capture, and Antivirus-inspect the resulting HAR."""
    preflight(start_url, policy)
    har = _capture(goal, start_url, har_path, policy=policy, **kwargs)
    _scan_required(har, quarantine_dir or Path(har_path).parent / "quarantine")
    return har


def analyze_capture(har_path, name=None):
    """Analysis stage. The spec is redacted by construction."""
    from .har import analyze
    return analyze(har_path, name=name)


def generate(spec, out_dir, read_only=True):
    """Transactional generation; artifacts end in STATIC_CHECKED."""
    return generate_all(spec, out_dir, read_only=read_only)


def _load_client(out_dir):
    client_path = Path(out_dir) / "api_client.py"
    if not client_path.is_file():
        raise VerificationError(f"no api_client.py in {out_dir}")
    spec = importlib.util.spec_from_file_location(
        f"vbr_client_{int(time.time() * 1000)}", client_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _contract_ok(actual, expected):
    if expected is None:
        return True
    if isinstance(expected, dict) and isinstance(actual, dict):
        return all(actual.get(key) == value for key, value in expected.items())
    return actual == expected


def verify_live(out_dir, runner, expected=None, report_dir=None):
    """Run the generated client live and record expected/actual evidence.

    ``runner`` is a callable receiving the imported client module and
    returning ``{"ok": bool, "expected": ..., "actual": ..., "evidence": ...}``.
    This keeps the verification step honest: it must be executed, and a
    failure leaves the artifact STATIC_CHECKED/FAILED rather than trusted.
    """
    if current_state(out_dir) != ArtifactState.STATIC_CHECKED:
        raise VerificationError(
            "live verification requires an artifact in STATIC_CHECKED state")
    module = _load_client(out_dir)
    try:
        result = runner(module)
    except Exception as exc:
        mark_failed(out_dir, f"live verification raised: {exc}")
        raise VerificationError(f"live verification raised: {exc}") from None
    if not isinstance(result, dict) or not result.get("ok"):
        mark_failed(out_dir, "live verification returned no success evidence")
        raise VerificationError("live verification failed: no success evidence")
    actual = result.get("actual")
    declared_expected = result.get("expected", expected)
    if not _contract_ok(actual, declared_expected):
        mark_failed(out_dir, "live verification output did not match contract")
        raise VerificationError("live verification output did not match contract")
    report = {
        "verified_at": utc_now(),
        "expected": declared_expected,
        "actual": actual,
        "evidence": result.get("evidence", {}),
    }
    reports = Path(report_dir) if report_dir else Path(out_dir) / "reports"
    security.secure_mkdir(reports)
    report_path = reports / f"verification-{int(time.time())}.json"
    security.secure_write_text(report_path, json.dumps(report, indent=2))
    set_state(out_dir, ArtifactState.LIVE_VERIFIED,
              verified_at=report["verified_at"],
              verification_report=str(report_path))
    return report


def approve_client(out_dir, approver, note=""):
    """Record a human approval. Approval of capture is not approval of calls."""
    if not approver or not str(approver).strip():
        raise ApprovalError("approval requires a named approver")
    if current_state(out_dir) != ArtifactState.LIVE_VERIFIED:
        raise ApprovalError(
            "approval requires a LIVE_VERIFIED artifact")
    return set_state(out_dir, ArtifactState.APPROVED,
                     approved_by=str(approver).strip(),
                     approval_note=note, approved_at=utc_now())


def activate_client(out_dir, registry=None, site_id=None, version_id=None):
    """Activate only an APPROVED artifact; keep the previous version."""
    if current_state(out_dir) != ArtifactState.APPROVED:
        raise ApprovalError("activation requires an APPROVED artifact")
    manifest = set_state(out_dir, ArtifactState.ACTIVE, activated_at=utc_now())
    security.secure_write_text(Path(out_dir) / "ACTIVE", json.dumps({
        "activated_at": manifest["activated_at"],
        "version": manifest.get("version", ""),
    }, indent=2))
    if registry is not None and site_id is not None and version_id is not None:
        registry.set_active(site_id, version_id)
    return manifest


def rollback_client(out_dir, previous_dir):
    """Restore a previous known-good directory transactionally."""
    previous_dir = Path(previous_dir)
    manifest = read_manifest(previous_dir)
    if not manifest:
        raise PipelineError(f"{previous_dir} has no artifact manifest")
    out = Path(out_dir)
    parent = out.parent
    staging = parent / f".{out.name}.rollback-{int(time.time())}"
    shutil.copytree(previous_dir, staging)
    backup = None
    if out.exists():
        backup = parent / f".{out.name}.rollback-backup-{int(time.time())}"
        shutil.copytree(out, backup)
        shutil.rmtree(out)
    try:
        shutil.copytree(staging, out)
    except BaseException:
        if backup is not None and backup.exists() and not out.exists():
            shutil.copytree(backup, out)
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    manifest["state"] = ArtifactState.ACTIVE.value
    manifest.setdefault("history", []).append(
        {"state": "ROLLED_BACK", "at": utc_now(),
         "from": str(previous_dir)})
    manifest["rolled_back_at"] = utc_now()
    write_manifest(out, manifest)
    return out


def pipeline_stages():
    """The required, ordered security pipeline (for docs and tests)."""
    return [
        "target_authorization", "fangs_preflight", "capture", "antivirus",
        "analysis", "generation", "antivirus", "verification", "approval",
        "activation",
    ]
