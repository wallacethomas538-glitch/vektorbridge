"""Registry transactions, artifact states, and transactional generation."""

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from vektorbridge import analyze
from vektorbridge.artifacts import (ArtifactState, ArtifactStateError,
                                    current_state, read_manifest, set_state)
from vektorbridge.codegen import GenerationError, generate_all
from vektorbridge.pipeline import (ApprovalError, VerificationError,
                                   activate_client, approval_env,
                                   approve_client, pipeline_stages,
                                   rollback_client, verify_live)
from vektorbridge.registry import LeaseError, Registry, RegistryError
from vektorbridge.security import ScanResult

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"


class _FakeHeaders:
    def get_content_type(self):
        return "application/json"


class _FakeResponse:
    def __init__(self, body):
        self.body = body
        self.headers = _FakeHeaders()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeOpener:
    """Stand-in transport so verification exercises a real client function."""

    def __init__(self, body=b'{"jobs": [1]}'):
        self.body = body
        self.calls = []

    def open(self, request, timeout=None):
        self.calls.append(request)
        return _FakeResponse(self.body)

    __call__ = open


def _runner(module, expected=None):
    """A runner that really calls the generated client and reports evidence."""
    module._validate_destination = lambda url: url
    opener = _FakeOpener()
    module._TRANSPORT = opener
    actual = module.list_jobs()
    return {
        "ok": True,
        "expected": expected if expected is not None else actual,
        "actual": actual,
        "evidence": {"requests": len(opener.calls),
                     "url": opener.calls[0].full_url if opener.calls else ""},
    }


def test_registry_version_and_active_pointer(tmp_path):
    with Registry(tmp_path / "registry.db") as registry:
        site = registry.upsert_site("https://api.example.com", "api")
        v1 = registry.add_version(site, "v1", "clients/v1", "ACTIVE",
                                  spec={"endpoints": 1},
                                  auth=[{"kind": "bearer",
                                         "env_var": "TOKEN"}])
        registry.set_active(site, v1)
        active = registry.get_active(site)
        assert active["version"] == "v1"
        v2 = registry.add_version(site, "v2", "clients/v2", "CANDIDATE")
        registry.set_candidate(site, v2)
        assert registry.get_candidate(site)["version"] == "v2"
        assert registry.get_active(site)["version"] == "v1"
        assert "TOKEN" in active["auth_json"]
        assert "tok_" not in active["auth_json"]
        with pytest.raises(RegistryError):
            registry.set_active(site, 9999)


def test_registry_lease_excludes_second_owner(tmp_path):
    path = tmp_path / "registry.db"
    first = Registry(path)
    second = Registry(path)
    try:
        first.acquire_lease("site:1", "worker-a")
        with pytest.raises(LeaseError):
            second.acquire_lease("site:1", "worker-b")
        first.release_lease("site:1", "worker-a")
        second.acquire_lease("site:1", "worker-b")
        assert second.lease_held("site:1")
    finally:
        first.close()
        second.close()


def test_registry_lease_thread_race(tmp_path):
    path = tmp_path / "registry.db"
    Registry(path).close()
    barrier = threading.Barrier(2)
    results = []

    def worker(owner):
        registry = Registry(path)
        try:
            barrier.wait()
            try:
                registry.acquire_lease("site:1", owner)
                results.append((owner, True))
            except LeaseError:
                results.append((owner, False))
        finally:
            registry.close()

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 2
    assert sum(1 for _owner, ok in results if ok) == 1


def test_registry_recovers_expired_lease_and_running_job(tmp_path):
    path = tmp_path / "registry.db"
    registry = Registry(path)
    site = registry.upsert_site("https://api.example.com", "api")
    rebuild_id = registry.start_rebuild(site, from_version="v1")
    registry.conn.execute(
        "INSERT INTO rebuild_leases (client_id, owner, acquired_at, expires_at) "
        "VALUES (?, ?, ?, ?)", ("site:1", "dead-worker", 0, 1))
    registry.conn.commit()
    registry.close()

    recovered = Registry(path)
    try:
        assert not recovered.lease_held("site:1")
        history = recovered.rebuild_history(site)
        row = next(item for item in history if item["id"] == rebuild_id)
        assert row["result"] == "abandoned"
    finally:
        recovered.close()


# --- Artifact states --------------------------------------------------------

def _generated(tmp_path):
    spec = analyze(BEARER_HAR)
    out = tmp_path / "client"
    generate_all(spec, out)
    return out


def test_generation_ends_static_checked_and_keeps_known_good(tmp_path):
    out = _generated(tmp_path)
    assert current_state(out) == ArtifactState.STATIC_CHECKED
    first = (out / "api_client.py").read_text(encoding="utf-8")
    generate_all(analyze(BEARER_HAR), out)
    versions = out.parent / f"{out.name}.versions"
    assert versions.is_dir() and any(versions.iterdir())
    assert (out / "api_client.py").read_text(encoding="utf-8") == first


def test_states_cannot_skip_forward(tmp_path):
    out = _generated(tmp_path)
    with pytest.raises(ArtifactStateError):
        set_state(out, ArtifactState.APPROVED)
    with pytest.raises(ApprovalError):
        approve_client(out, "Wallace")


def test_verify_approve_activate_and_rollback(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    out = _generated(tmp_path)
    report = verify_live(out, lambda module: _runner(
        module, expected={"jobs": [1]}))
    assert report["expected"] == {"jobs": [1]}
    assert report["client_calls"] >= 1
    assert current_state(out) == ArtifactState.LIVE_VERIFIED
    approve_client(out, "Wallace", "reviewed", token="synthetic-approval")
    assert current_state(out) == ArtifactState.APPROVED
    activate_client(out)
    assert current_state(out) == ArtifactState.ACTIVE
    assert (out / "ACTIVE").is_file()

    previous = tmp_path / "previous"
    previous.mkdir()
    for child in out.iterdir():
        if child.is_file():
            (previous / child.name).write_bytes(child.read_bytes())
    original = (out / "api_client.py").read_text(encoding="utf-8")
    (out / "api_client.py").write_text("BROKEN", encoding="utf-8")
    rollback_client(out, previous)
    assert (out / "api_client.py").read_text(encoding="utf-8") == original
    assert current_state(out) == ArtifactState.ACTIVE


def test_failed_verification_blocks_approval(tmp_path):
    out = _generated(tmp_path)
    with pytest.raises(VerificationError):
        verify_live(out, lambda module: {"ok": False})
    assert current_state(out) == ArtifactState.FAILED
    with pytest.raises(ApprovalError):
        approve_client(out, "Wallace")


def test_verification_requires_contract_match(tmp_path):
    out = _generated(tmp_path)
    with pytest.raises(VerificationError):
        verify_live(out, lambda module: {
            "ok": True, "expected": {"jobs": 2}, "actual": {"jobs": 0}})


def test_transactional_generation_preserves_previous_on_failure(
        tmp_path, monkeypatch):
    out = _generated(tmp_path)
    original = (out / "api_client.py").read_text(encoding="utf-8")

    def blocked(path):
        return ScanResult("test", "suspicious", ["blocked"])

    monkeypatch.setattr("vektorbridge.codegen.security.scan_file", blocked)
    with pytest.raises(GenerationError):
        generate_all(analyze(BEARER_HAR), out)
    assert (out / "api_client.py").read_text(encoding="utf-8") == original
    assert current_state(out) == ArtifactState.STATIC_CHECKED


def test_pipeline_stage_order():
    assert pipeline_stages() == [
        "target_authorization", "fangs_preflight", "capture", "antivirus",
        "analysis", "generation", "antivirus", "verification", "approval",
        "activation",
    ]
