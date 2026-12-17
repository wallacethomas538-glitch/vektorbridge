"""Explicit artifact lifecycle for generated clients (S-04).

A generated client is never trusted because a file exists. It moves through
``GENERATED -> STATIC_CHECKED -> LIVE_VERIFIED -> APPROVED -> ACTIVE`` and a
failed stage cannot be skipped. The manifest is a small JSON document kept
inside the artifact directory; the pipeline and code generator both use it.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

MANIFEST_NAME = "vbr_manifest.json"


class ArtifactState(str, Enum):
    GENERATED = "GENERATED"
    STATIC_CHECKED = "STATIC_CHECKED"
    LIVE_VERIFIED = "LIVE_VERIFIED"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    FAILED = "FAILED"
    QUARANTINED = "QUARANTINED"


ORDER = {
    ArtifactState.GENERATED: 0,
    ArtifactState.STATIC_CHECKED: 1,
    ArtifactState.LIVE_VERIFIED: 2,
    ArtifactState.APPROVED: 3,
    ArtifactState.ACTIVE: 4,
}

# A failed or quarantined state can be reached from anywhere; it always stops
# progression. Generation may only advance one verified stage at a time.
_ALLOWED = {
    ArtifactState.GENERATED: {ArtifactState.STATIC_CHECKED},
    ArtifactState.STATIC_CHECKED: {ArtifactState.LIVE_VERIFIED},
    ArtifactState.LIVE_VERIFIED: {ArtifactState.APPROVED},
    ArtifactState.APPROVED: {ArtifactState.ACTIVE},
    ArtifactState.ACTIVE: set(),
    ArtifactState.FAILED: set(),
    ArtifactState.QUARANTINED: set(),
}


class ArtifactStateError(Exception):
    """An illegal lifecycle transition was attempted."""


class ManifestError(ArtifactStateError):
    """The artifact manifest exists but cannot be trusted (VB-23).

    A manifest that is present but unreadable, not JSON, or not an object is
    *not* treated as "no manifest yet": silently resetting the state to
    ``GENERATED`` would let a corrupted artifact walk back into the approval
    pipeline as if it had never been through it.
    """


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _atomic_write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".manifest.",
                               suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
    return path


def read_manifest(out_dir):
    """Read the manifest. Absent -> ``{}``; corrupt -> :class:`ManifestError`."""
    path = Path(out_dir) / MANIFEST_NAME
    if not path.is_file():
        return {}
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"artifact manifest is unreadable: {exc}") from None
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ManifestError(f"artifact manifest is corrupt: {exc}") from None
    if not isinstance(data, dict):
        raise ManifestError("artifact manifest must be a JSON object")
    state = data.get("state", ArtifactState.GENERATED.value)
    if not isinstance(state, str) or not state.strip():
        raise ManifestError("artifact manifest has no usable state")
    return data


def write_manifest(out_dir, data):
    data.setdefault("updated_at", utc_now())
    return _atomic_write_json(Path(out_dir) / MANIFEST_NAME, data)


def set_state(out_dir, new_state, **metadata):
    """Advance the manifest state, enforcing a legal transition."""
    new_state = ArtifactState(new_state)
    manifest = read_manifest(out_dir)
    current = ArtifactState(manifest.get("state", ArtifactState.GENERATED))
    if new_state not in _ALLOWED.get(current, set()):
        raise ArtifactStateError(
            f"illegal artifact transition {current.value} -> {new_state.value}")
    manifest["state"] = new_state.value
    manifest.setdefault("history", []).append(
        {"state": new_state.value, "at": utc_now()})
    manifest.update(metadata)
    write_manifest(out_dir, manifest)
    return manifest


def mark_failed(out_dir, reason, **metadata):
    manifest = read_manifest(out_dir)
    manifest["state"] = ArtifactState.FAILED.value
    manifest.setdefault("history", []).append(
        {"state": ArtifactState.FAILED.value, "at": utc_now(),
         "reason": reason})
    manifest["failure_reason"] = reason
    manifest.update(metadata)
    write_manifest(out_dir, manifest)
    return manifest


def mark_quarantined(out_dir, reason, quarantine_path=None):
    manifest = read_manifest(out_dir)
    manifest["state"] = ArtifactState.QUARANTINED.value
    manifest["quarantine_path"] = str(quarantine_path or "")
    manifest.setdefault("history", []).append(
        {"state": ArtifactState.QUARANTINED.value, "at": utc_now(),
         "reason": reason})
    write_manifest(out_dir, manifest)
    return manifest


def current_state(out_dir):
    manifest = read_manifest(out_dir)
    try:
        return ArtifactState(manifest.get("state", ArtifactState.GENERATED))
    except ValueError:
        return ArtifactState.FAILED
