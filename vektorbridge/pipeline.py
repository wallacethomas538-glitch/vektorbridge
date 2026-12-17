"""End-to-end pipeline and activation gates.

Required order (S-06):

    Target authorization -> FANGS preflight -> Capture -> Antivirus
    -> Analysis -> Generation -> Antivirus -> Verification -> Approval
    -> Activation

Generation is transactional (S-05); artifacts advance through explicit states
and cannot skip a stage (S-04). Activation and rollback are transactional too
(VB-05/VB-06): the manifest, the registry pointer, and the ``ACTIVE`` marker
are only left in agreement with each other, or the attempted change is undone.

Live verification is only trusted when real work happened (VB-04): the runner
must call at least one generated client function and return a non-empty
evidence payload plus an actual value that satisfies a declared contract.

Approval is bound to a token value, a scope, and an expiry recorded in the
manifest (VB-08); the generated client refuses to act on a bare env var.
"""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import os
import shutil
import time
from pathlib import Path

from . import security
from .artifacts import (ArtifactState, current_state, mark_failed,
                        read_manifest, set_state, utc_now, write_manifest)
from .capture import capture as _capture
from .codegen import generate_all
from .models import RISK_DESTRUCTIVE, RISK_WRITE
from .security import SecurityError, TargetPolicy

__all__ = ["PipelineError", "VerificationError", "ApprovalError",
           "preflight", "run_capture", "generate", "verify_live",
           "approve_client", "approval_env", "activate_client",
           "rollback_client", "maintenance", "retention_window",
           "pipeline_stages"]

# VB-09: captures, verification reports, and quarantine evidence are retired
# after this window unless VEKTORBRIDGE_RETENTION_SECONDS overrides it.
DEFAULT_RETENTION_S = 7 * 24 * 60 * 60

_TRUSTED_ROLLBACK_STATES = {ArtifactState.ACTIVE, ArtifactState.APPROVED}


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
    """Real antivirus clearance or stop (Big Chat P1).

    ``limited``/``unavailable`` block progression exactly like a positive
    finding; only infected/suspicious artifacts are quarantined.
    """
    result = security.scan_file(path)
    if result.blocked:
        if result.status in ("infected", "suspicious"):
            moved = security.quarantine(path, quarantine_dir)
            raise PipelineError(
                f"Antivirus blocked {Path(path).name}: {result.status} "
                f"({result.scanner}); quarantined at {moved}")
        raise PipelineError(
            f"Antivirus clearance required for {Path(path).name}: "
            f"{result.status} ({result.scanner}) is not a real antivirus "
            f"verdict; install/update ClamAV. {result.detail}")
    return result


def retention_window(default=DEFAULT_RETENTION_S):
    """The configured retention window in seconds (VB-09)."""
    raw = os.environ.get("VEKTORBRIDGE_RETENTION_SECONDS", "")
    if not raw.strip():
        return int(default)
    try:
        return max(0, int(raw))
    except ValueError:
        return int(default)


def maintenance(directory, max_age_seconds=None, extra=()):
    """Retire expired capture/report artifacts; returns removed paths.

    This is the maintenance entry point the lifecycle calls (VB-09); the
    window is ``max_age_seconds`` or ``VEKTORBRIDGE_RETENTION_SECONDS``.
    """
    window = (retention_window() if max_age_seconds is None
              else int(max_age_seconds))
    removed = list(security.purge_expired(directory, window))
    for other in extra:
        removed.extend(security.purge_expired(other, window))
    return removed


def run_capture(goal, start_url, har_path, policy=None, quarantine_dir=None,
                **kwargs):
    """Authorize, capture, and Antivirus-inspect the resulting HAR."""
    preflight(start_url, policy)
    har = _capture(goal, start_url, har_path, policy=policy, **kwargs)
    _scan_required(har, quarantine_dir or Path(har_path).parent / "quarantine")
    maintenance(Path(har_path).parent)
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


def _instrument_client(module):
    """Count calls to the module's own public functions (VB-04).

    A verification runner that never touches the generated client cannot be
    treated as proof that the client works, so every generated endpoint
    function is wrapped with a counter before the runner is invoked. Only
    real functions are wrapped: constructing an exception or a helper class
    is not a client call.
    """
    calls = {"count": 0}
    module_name = getattr(module, "__name__", "")
    for name, value in list(vars(module).items()):
        if name.startswith("_") or not inspect.isfunction(value):
            continue
        if getattr(value, "__module__", None) != module_name:
            continue

        def wrapper(*args, __target=value, **kwargs):
            calls["count"] += 1
            return __target(*args, **kwargs)

        wrapper.__name__ = name
        wrapper.__doc__ = getattr(value, "__doc__", None)
        setattr(module, name, wrapper)
    return calls


def _has_evidence(evidence):
    """Non-empty evidence: a value was actually observed and reported."""
    if evidence is None:
        return False
    if isinstance(evidence, (dict, list, tuple, set)):
        return len(evidence) > 0
    if isinstance(evidence, str):
        return bool(evidence.strip())
    return True


def _contract_ok(actual, expected):
    if expected is None:
        return True
    if isinstance(expected, dict) and isinstance(actual, dict):
        return all(actual.get(key) == value for key, value in expected.items())
    return actual == expected


def _unique_path(directory, stem, suffix):
    """A collision-free path inside ``directory`` (VB-20).

    Second- and millisecond-resolution stamps are not unique when two runs
    land in the same tick; overwriting would silently destroy the earlier
    evidence, so a counter disambiguates instead.
    """
    directory = Path(directory)
    base = f"{stem}-{int(time.time())}"
    candidate = directory / f"{base}{suffix}"
    counter = 2
    while candidate.exists():
        candidate = directory / f"{base}-{counter}{suffix}"
        counter += 1
    return candidate


def verify_live(out_dir, runner, expected=None, report_dir=None):
    """Run the generated client live and record expected/actual evidence.

    ``runner`` is a callable receiving the imported client module and
    returning ``{"ok": bool, "expected": ..., "actual": ..., "evidence": ...}``.
    The artifact only becomes LIVE_VERIFIED when the runner actually invoked a
    client function, returned non-empty evidence, and produced an actual value
    that matches a declared contract (VB-04).
    """
    if current_state(out_dir) != ArtifactState.STATIC_CHECKED:
        raise VerificationError(
            "live verification requires an artifact in STATIC_CHECKED state")
    module = _load_client(out_dir)
    calls = _instrument_client(module)
    try:
        result = runner(module)
    except Exception as exc:
        mark_failed(out_dir, f"live verification raised: {exc}")
        raise VerificationError(f"live verification raised: {exc}") from None
    if calls["count"] < 1:
        mark_failed(
            out_dir, "live verification never invoked a client function")
        raise VerificationError(
            "live verification never invoked a client function; a runner "
            "that does not call the client proves nothing")
    if not isinstance(result, dict) or not result.get("ok"):
        mark_failed(out_dir, "live verification returned no success evidence")
        raise VerificationError("live verification failed: no success evidence")
    evidence = result.get("evidence")
    if not _has_evidence(evidence):
        mark_failed(out_dir, "live verification supplied no evidence")
        raise VerificationError("live verification supplied no evidence")
    actual = result.get("actual")
    if actual is None:
        mark_failed(out_dir, "live verification supplied no actual value")
        raise VerificationError("live verification supplied no actual value")
    declared_expected = result.get("expected", expected)
    if declared_expected is None:
        mark_failed(out_dir, "live verification supplied no expected contract")
        raise VerificationError(
            "live verification supplied no expected contract")
    if not _contract_ok(actual, declared_expected):
        mark_failed(out_dir, "live verification output did not match contract")
        raise VerificationError("live verification output did not match contract")
    report = {
        "verified_at": utc_now(),
        "client_calls": calls["count"],
        "expected": declared_expected,
        "actual": actual,
        "evidence": evidence,
    }
    reports = Path(report_dir) if report_dir else Path(out_dir) / "reports"
    security.secure_mkdir(reports)
    # A report per verification, never overwritten by a same-second run
    # (VB-20: timestamp collisions must not destroy evidence).
    report_path = _unique_path(reports, "verification", ".json")
    security.secure_write_text(report_path, json.dumps(report, indent=2))
    set_state(out_dir, ArtifactState.LIVE_VERIFIED,
              verified_at=report["verified_at"],
              client_calls=calls["count"],
              verification_report=str(report_path))
    return report


def approve_client(out_dir, approver, note="", token=None, scope=None,
                   expires_in_s=24 * 60 * 60):
    """Record a human approval bound to a token value, scope, and expiry.

    Approval of a capture is not approval of calls. The token value itself is
    never written: only its SHA-256 digest, the scope, and the expiry are
    recorded, so the generated client can verify a runtime token against the
    recorded one (VB-08).
    """
    if not approver or not str(approver).strip():
        raise ApprovalError("approval requires a named approver")
    if token is None or not str(token).strip():
        raise ApprovalError(
            "approval requires a token value so the runtime can bind to it; "
            "a presence-only check is not an approval")
    if current_state(out_dir) != ArtifactState.LIVE_VERIFIED:
        raise ApprovalError(
            "approval requires a LIVE_VERIFIED artifact")
    scopes = sorted({str(item) for item in (
        scope if scope is not None else (RISK_WRITE, RISK_DESTRUCTIVE))})
    if not scopes:
        raise ApprovalError("approval scope cannot be empty")
    try:
        expires_in_s = int(expires_in_s)
    except (TypeError, ValueError):
        raise ApprovalError("expires_in_s must be a number of seconds") from None
    if expires_in_s <= 0:
        raise ApprovalError("approval must expire in the future")
    approved_at = time.time()
    approval = {
        "approver": str(approver).strip(),
        "approved_at": utc_now(),
        "expires_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(approved_at + expires_in_s)),
        "expires_at_epoch": int(approved_at + expires_in_s),
        "scope": scopes,
        "token_sha256": hashlib.sha256(
            str(token).encode("utf-8")).hexdigest(),
    }
    return set_state(out_dir, ArtifactState.APPROVED,
                     approved_by=approval["approver"],
                     approval_note=note,
                     approved_at=approval["approved_at"],
                     approval=approval)


def approval_env(out_dir):
    """The approval record as the JSON the generated client expects.

    Exported as ``VEKTORBRIDGE_APPROVAL_RECORD`` by the runner; the generated
    client never reads the filesystem itself.
    """
    manifest = read_manifest(out_dir)
    approval = manifest.get("approval")
    if not isinstance(approval, dict) or not approval:
        raise ApprovalError("no recorded approval in the artifact manifest")
    return json.dumps(approval, sort_keys=True)


def _restore_state(out_dir, state, reason):
    """Force a manifest state after a failed transition, keeping history."""
    manifest = read_manifest(out_dir)
    manifest["state"] = ArtifactState(state).value
    manifest.setdefault("history", []).append(
        {"state": ArtifactState(state).value, "at": utc_now(),
         "reason": reason})
    write_manifest(out_dir, manifest)
    return manifest


def activate_client(out_dir, registry=None, site_id=None, version_id=None):
    """Activate only an APPROVED artifact; keep the previous version.

    The registry pointer, the ``ACTIVE`` marker, and the manifest are changed
    together. If the registry update raises, the manifest is rolled back to
    APPROVED and no marker is left behind (VB-05).
    """
    if current_state(out_dir) != ArtifactState.APPROVED:
        raise ApprovalError("activation requires an APPROVED artifact")
    out = Path(out_dir)
    active_path = out / "ACTIVE"
    registry_used = registry is not None and site_id is not None \
        and version_id is not None
    previous_active = registry.get_active(site_id) if registry_used else None

    manifest = set_state(out_dir, ArtifactState.ACTIVE, activated_at=utc_now())
    registry_updated = False
    try:
        if registry_used:
            registry.set_active(site_id, version_id)
            registry_updated = True
        security.secure_write_text(active_path, json.dumps({
            "activated_at": manifest["activated_at"],
            "version": manifest.get("version", ""),
        }, indent=2))
    except BaseException:
        active_path.unlink(missing_ok=True)
        if registry_updated:
            try:
                if previous_active is not None:
                    registry.set_active(site_id, previous_active["id"])
                else:
                    registry.clear_active(site_id)
            except BaseException:
                pass
        _restore_state(out_dir, ArtifactState.APPROVED,
                       "activation failed; rolled back to APPROVED")
        raise
    return manifest


def _verify_artifact_hashes(out_dir, manifest):
    """Refuse to restore artifacts whose files no longer match the manifest."""
    files = manifest.get("files")
    if not isinstance(files, dict):
        return
    for name, expected in files.items():
        path = Path(out_dir) / name
        if not path.is_file():
            raise PipelineError(f"rollback source is missing {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise PipelineError(
                f"rollback source {name} does not match its recorded hash")


def rollback_client(out_dir, previous_dir, registry=None, site_id=None,
                    version_id=None):
    """Restore a previously trusted version transactionally.

    Only an artifact that was previously APPROVED or ACTIVE may be restored
    (A-3), and its files must still match the hashes in its manifest. The
    manifest, ``ACTIVE`` marker, and registry pointer are moved together; a
    failure part-way restores the previous directory (VB-06).
    """
    previous_dir = Path(previous_dir)
    manifest = read_manifest(previous_dir)
    if not manifest:
        raise PipelineError(f"{previous_dir} has no artifact manifest")
    try:
        previous_state = ArtifactState(manifest.get("state"))
    except ValueError:
        raise PipelineError(
            f"{previous_dir} has an invalid manifest state") from None
    if previous_state not in _TRUSTED_ROLLBACK_STATES:
        raise PipelineError(
            f"refusing to roll back to a {previous_state.value} artifact; "
            "only a previously APPROVED or ACTIVE version may be restored")
    _verify_artifact_hashes(previous_dir, manifest)

    out = Path(out_dir)
    parent = out.parent
    stamp = int(time.time() * 1000)
    staging = parent / f".{out.name}.rollback-{stamp}"
    counter = 2
    while staging.exists():
        staging = parent / f".{out.name}.rollback-{stamp}-{counter}"
        counter += 1
    backup = None
    shutil.copytree(previous_dir, staging)
    try:
        if out.exists():
            backup = parent / f".{out.name}.rollback-backup-{stamp}"
            counter = 2
            while backup.exists():
                backup = parent / f".{out.name}.rollback-backup-{stamp}-{counter}"
                counter += 1
            shutil.copytree(out, backup)
            shutil.rmtree(out)
        try:
            shutil.copytree(staging, out)
        except BaseException:
            # A partially written destination must not block the backup.
            if out.exists():
                shutil.rmtree(out, ignore_errors=True)
            if backup is not None and backup.exists():
                shutil.copytree(backup, out)
            raise
        restored = read_manifest(out) or dict(manifest)
        restored["state"] = ArtifactState.ACTIVE.value
        restored.setdefault("history", []).append(
            {"state": "ROLLED_BACK", "at": utc_now(),
             "from": str(previous_dir)})
        restored["rolled_back_at"] = utc_now()
        write_manifest(out, restored)
        security.secure_write_text(out / "ACTIVE", json.dumps({
            "activated_at": restored["rolled_back_at"],
            "version": restored.get("version", ""),
            "rolled_back_from": str(previous_dir),
        }, indent=2))
        if registry is not None and site_id is not None and version_id is not None:
            try:
                registry.set_active(site_id, version_id)
            except BaseException:
                shutil.rmtree(out, ignore_errors=True)
                if backup is not None and backup.exists():
                    shutil.copytree(backup, out)
                raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return out


def pipeline_stages():
    """The required, ordered security pipeline (for docs and tests)."""
    return [
        "target_authorization", "fangs_preflight", "capture", "antivirus",
        "analysis", "generation", "antivirus", "verification", "approval",
        "activation",
    ]
