"""Round 2 regression tests: one test per confirmed defect.

Coverage map
------------
GATE 1 / VB-01, VB-02  credential leakage in every HAR shape + false
                       certification by a leak check that missed them
GATE 2 / VB-03         SSRF: CGNAT and every non-public range, resolved
                       addresses, redirects, DNS rebinding, downgrades
GATE 3 / VB-04         vacuous live verification
GATE 4 / VB-05, VB-06  transactional activation and rollback
VB-07                  Registry.recover() abandoning live rebuilds
VB-08                  presence-only approval tokens
VB-09                  retention purge never called
VB-10                  single-observation numerics generalised
A-1                    scan=False faking an antivirus verdict
A-2                    HTTPS-to-HTTP redirect downgrade
A-3                    rollback restoring untrusted artifacts
A-4                    duplicate example arguments
A-5                    navigation timeout ignored
Review findings        evidence sidecar leak, quarantine collision,
                       scraping target binding, nested text, lease renewal
"""

import hashlib
import json
import os
import stat
import time
from pathlib import Path

import pytest

from vektorbridge import analyze, generate_all, generate_example, \
    generate_client_code, pipeline, security
from vektorbridge.artifacts import (ArtifactState, current_state, mark_failed,
                                    read_manifest)
from vektorbridge.capture import (CaptureError, _redact_evidence_urls,
                                  execute_goal, finalize_capture, plan_goal)
from vektorbridge.codegen import GenerationError, static_check_client_code
from vektorbridge.models import ApiSpec, Endpoint
from vektorbridge.pipeline import (ApprovalError, PipelineError,
                                   VerificationError, activate_client,
                                   approval_env, approve_client, maintenance,
                                   retention_window, rollback_client,
                                   verify_live)
from vektorbridge.registry import LeaseError, Registry
from vektorbridge.self_healing import RebuildManager, RetryPolicy
from vektorbridge.scraping import (ExtractionRule, RobotsRules,
                                   ScrapingError, ScrapingPolicy, scrape)

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

class FakeHeaders:
    def get_content_type(self):
        return "application/json"


class FakeResponse:
    def __init__(self, body):
        self.body = body
        self.headers = FakeHeaders()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, body=b'{"jobs": [1]}'):
        self.body = body
        self.calls = []

    def open(self, request, timeout=None):
        self.calls.append(request)
        return FakeResponse(self.body)

    __call__ = open


def _run_generated(module):
    """Drive one real generated client function with a stub transport."""
    module._validate_destination = lambda url: url
    opener = FakeOpener()
    module._TRANSPORT = opener
    actual = module.list_jobs()
    return {
        "ok": True,
        "expected": actual,
        "actual": actual,
        "evidence": {"requests": len(opener.calls),
                     "url": opener.calls[0].full_url},
    }


def _generated(tmp_path):
    out = tmp_path / "client"
    generate_all(analyze(BEARER_HAR), out)
    return out


def _live_verified(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    out = _generated(tmp_path)
    verify_live(out, _run_generated)
    return out


def _load_module(out_dir):
    import importlib.util
    path = Path(out_dir) / "api_client.py"
    spec = importlib.util.spec_from_file_location(
        f"regress_{abs(hash(str(path)))}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecordingRegistry:
    """Registry stand-in that records pointer moves and can fail on demand."""

    def __init__(self, previous=None, fail_on_call=None):
        self.previous = previous
        self.fail_on_call = fail_on_call
        self.calls = []

    def get_active(self, site_id):
        return self.previous

    def set_active(self, site_id, version_id):
        self.calls.append((site_id, version_id))
        if self.fail_on_call is not None and len(self.calls) == self.fail_on_call:
            raise RuntimeError("registry unavailable")

    def clear_active(self, site_id):
        self.calls.append((site_id, None))


# --------------------------------------------------------------------------
# GATE 1 / VB-01, VB-02 — credential leakage and false certification
# --------------------------------------------------------------------------

def _shape_har():
    """One HAR covering the five leak shapes the review found."""
    return {"log": {"entries": [
        {   # (a) form-encoded postData
            "request": {
                "method": "POST",
                "url": "https://api.example.com/login",
                "headers": [{"name": "Content-Type",
                             "value": "application/x-www-form-urlencoded"}],
                "queryString": [],
                "postData": {
                    "mimeType": "application/x-www-form-urlencoded",
                    "text": "user=wallace&password=FORM_SECRET_1",
                    "params": [{"name": "password", "value": "FORM_SECRET_1"}],
                },
            },
            "response": {"status": 200, "content": {
                "mimeType": "text/plain",
                "text": "issued token=NONJSON_SECRET_1 ok"}},
        },
        {   # (b) HAR cookies arrays + (c) top-level JSON list + (d) camelCase
            "request": {
                "method": "GET",
                "url": "https://api.example.com/me",
                "headers": [],
                "queryString": [],
                "cookies": [{"name": "session", "value": "COOKIE_SECRET_1",
                             "domain": "api.example.com", "path": "/"}],
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Set-Cookie",
                             "value": "sid=RESP_COOKIE_SECRET_1; Path=/"}],
                "cookies": [{"name": "sid", "value": "RESP_COOKIE_SECRET_1"}],
                "content": {"mimeType": "application/json", "text": json.dumps([
                    {"accessToken": "CAMEL_ACCESS_1",
                     "refreshToken": "CAMEL_REFRESH_1",
                     "sessionToken": "CAMEL_SESSION_1",
                     "apiKey": "CAMEL_APIKEY_1",
                     "authToken": "CAMEL_AUTH_1",
                     "jwt": "CAMEL_JWT_1",
                     "bearer": "CAMEL_BEARER_1",
                     "id": 1}]),
                },
            },
        },
    ]}}

SECRETS = ["FORM_SECRET_1", "NONJSON_SECRET_1", "COOKIE_SECRET_1",
           "RESP_COOKIE_SECRET_1", "CAMEL_ACCESS_1", "CAMEL_REFRESH_1",
           "CAMEL_SESSION_1", "CAMEL_APIKEY_1", "CAMEL_AUTH_1",
           "CAMEL_JWT_1", "CAMEL_BEARER_1"]


def test_vb01_form_encoded_postdata_is_redacted():
    har = _shape_har()
    redacted = security.redact_har(har)
    text = json.dumps(redacted)
    assert "FORM_SECRET_1" not in text
    assert "password=" in text          # shape survives
    assert "FORM_SECRET_1" in security.collect_secret_values(har)


def test_vb01_har_cookies_arrays_are_redacted():
    har = _shape_har()
    redacted = security.redact_har(har)
    text = json.dumps(redacted)
    assert "COOKIE_SECRET_1" not in text
    assert "RESP_COOKIE_SECRET_1" not in text
    cookies = redacted["log"]["entries"][1]["request"]["cookies"]
    assert cookies[0]["name"] == "session"
    assert cookies[0]["value"] == security.REDACTED


def test_vb01_top_level_json_list_and_camelcase_keys_redacted():
    har = _shape_har()
    redacted = security.redact_har(har)
    body = json.loads(redacted["log"]["entries"][1]["response"]["content"]["text"])
    assert isinstance(body, list) and body[0]["id"] == 1
    for key in ("accessToken", "refreshToken", "sessionToken", "apiKey",
                "authToken", "jwt", "bearer"):
        assert body[0][key] == security.REDACTED
    text = json.dumps(redacted)
    for secret in SECRETS:
        assert secret not in text


def test_vb01_non_json_response_text_is_redacted():
    har = _shape_har()
    redacted = security.redact_har(har)
    body = redacted["log"]["entries"][0]["response"]["content"]["text"]
    assert "NONJSON_SECRET_1" not in body
    assert "token=" in body


def test_vb01_collect_secret_values_finds_all_five_shapes():
    collected = security.collect_secret_values(_shape_har())
    for secret in SECRETS:
        assert secret in collected, f"collector missed {secret}"


def test_vb02_broken_redaction_for_one_shape_is_caught(tmp_path, monkeypatch):
    """Deliberately break form redaction and prove the leak check notices."""
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(_shape_har()), encoding="utf-8")

    monkeypatch.setattr(security, "_redact_form_text", lambda text: text)
    with pytest.raises(CaptureError, match="redaction failed"):
        finalize_capture(raw, tmp_path / "final.har")
    assert not raw.exists(), "contaminated capture must be discarded"


def test_vb02_contaminated_cookie_capture_is_rejected(tmp_path, monkeypatch):
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(_shape_har()), encoding="utf-8")

    monkeypatch.setattr(security, "_redact_cookie_objects",
                        lambda cookies: list(cookies))
    with pytest.raises(CaptureError, match="redaction failed"):
        finalize_capture(raw, tmp_path / "final.har")


def test_vb02_clean_capture_passes_with_no_secret_in_output(tmp_path):
    raw = tmp_path / "raw.har"
    raw.write_text(json.dumps(_shape_har()), encoding="utf-8")
    out = tmp_path / "final.har"
    finalize_capture(raw, out)
    text = out.read_text(encoding="utf-8")
    for secret in SECRETS:
        assert secret not in text
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_vb02_endpoint_response_example_is_redacted():
    har = {"log": {"entries": [{
        "request": {"method": "GET", "url": "https://api.example.com/v1/me",
                    "headers": [], "queryString": []},
        "response": {"status": 200, "content": {
            "mimeType": "application/json",
            "text": json.dumps([{"accessToken": "EXAMPLE_SECRET_1",
                                 "id": 3}])}},
    }]}}
    spec = analyze(har)
    endpoint = spec.endpoints[0]
    assert endpoint.response_example[0]["accessToken"] == security.REDACTED
    assert "EXAMPLE_SECRET_1" not in json.dumps(endpoint.response_example)


def test_vb02_evidence_sidecar_urls_are_redacted():
    doc = _redact_evidence_urls({
        "start_url": "https://api.example.com/x?api_key=EVIDENCE_SECRET_1",
        "final_url": "https://api.example.com/y?token=EVIDENCE_SECRET_1",
        "network_events": [{"action": "request",
                            "url": "https://api.example.com/z?token=EVIDENCE_SECRET_1"}],
    })
    assert "EVIDENCE_SECRET_1" not in json.dumps(doc)


# --------------------------------------------------------------------------
# GATE 2 / VB-03 — SSRF and the CGNAT hole
# --------------------------------------------------------------------------

@pytest.mark.parametrize("address", [
    "100.64.0.1",        # CGNAT — is_private is False on Python 3.12
    "100.127.255.254",
    "192.0.0.1",         # IETF protocol assignments
    "192.0.2.5",         # TEST-NET-1
    "198.51.100.7",      # TEST-NET-2
    "203.0.113.9",       # TEST-NET-3
    "198.18.0.1",        # benchmarking
    "240.0.0.1",         # reserved
    "10.1.2.3",
    "172.16.0.1",
    "192.168.0.1",
    "127.0.0.1",
    "169.254.169.254",
    "0.0.0.0",
])
def test_vb03_non_public_addresses_are_forbidden(address):
    assert security.ip_is_forbidden(address) is True


@pytest.mark.parametrize("address", ["::ffff:100.64.0.1", "::ffff:10.0.0.9",
                                     "::1", "fd00::1", "fe80::1"])
def test_vb03_ipv4_mapped_and_ipv6_are_forbidden(address):
    assert security.ip_is_forbidden(address) is True


@pytest.mark.parametrize("address", ["8.8.8.8", "93.184.216.34", "1.1.1.1"])
def test_vb03_public_addresses_are_allowed(address):
    assert security.ip_is_forbidden(address) is False


def test_vb03_cgnat_literal_url_rejected():
    with pytest.raises(security.ForbiddenAddress):
        security.validate_public_url("http://100.64.0.1/", resolve=False)


def test_vb03_resolved_cgnat_rejected(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["100.64.0.7"])
    with pytest.raises(security.ForbiddenAddress):
        security.validate_public_url("https://cgnat.example.com/")


def test_vb03_dns_rebinding_to_cgnat_rejected(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34", "100.64.0.9"])
    with pytest.raises(security.ForbiddenAddress):
        security.validate_public_url("https://rebind.example.com/")


def test_vb03_redirect_to_cgnat_is_blocked(monkeypatch):
    from vektorbridge.capture import make_route_handler
    # The literal is allowlisted on purpose: the only thing that can stop this
    # redirect is the forbidden-address check itself.
    handler = make_route_handler(pipeline.TargetPolicy(
        allowed_hosts={"100.64.0.1"}))

    class Request:
        def __init__(self, url):
            self.url = url

    class Route:
        def __init__(self, url):
            self.request = Request(url)
            self.aborted = False
            self.continued = False

        def abort(self):
            self.aborted = True

        def continue_(self):
            self.continued = True

    route = Route("http://100.64.0.1/latest/meta-data/")
    handler(route)
    assert route.aborted and not route.continued


def test_vb03_generated_client_shares_the_same_denylist(tmp_path):
    module = _load_module(_generated(tmp_path))
    assert tuple(module.FORBIDDEN_NETWORKS) == tuple(security.FORBIDDEN_NETWORKS)
    for address in ("100.64.0.1", "192.0.2.5", "198.18.0.1", "240.0.0.1",
                    "10.0.0.1", "::ffff:100.64.0.1"):
        assert module._is_forbidden_ip(address) is True
    for address in ("8.8.8.8", "93.184.216.34"):
        assert module._is_forbidden_ip(address) is False


def test_a2_https_to_http_downgrade_is_blocked(tmp_path):
    module = _load_module(_generated(tmp_path))
    with pytest.raises(module.ForbiddenDestination, match="downgrade"):
        module._validate_destination("http://api.example.com/v1/jobs")


def test_a2_redirect_handler_rejects_downgrade(tmp_path):
    """A redirect hop is revalidated before it is followed (A-2, VB-15)."""
    module = _load_module(_generated(tmp_path))
    module.socket.getaddrinfo = lambda host, port, **kwargs: [
        (module.socket.AF_INET, module.socket.SOCK_STREAM, 6, "",
         ("93.184.216.34", port))]
    module._send_pinned = lambda address, host, port, parsed, method, data, \
        headers, timeout: (302, "Found",
                           {"Location": "http://api.example.com/v1/jobs"}, b"")
    request = module.urllib.request.Request(
        "https://api.example.com/v1/jobs")
    with pytest.raises(module.ForbiddenDestination, match="downgrade"):
        module._transport(request)


# --------------------------------------------------------------------------
# GATE 3 / VB-04 — vacuous live verification
# --------------------------------------------------------------------------

def test_vb04_runner_without_evidence_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    out = _generated(tmp_path)

    def runner(module):
        result = _run_generated(module)
        result["evidence"] = {}
        return result

    with pytest.raises(VerificationError, match="no evidence"):
        verify_live(out, runner)
    assert current_state(out) == ArtifactState.FAILED


def test_vb04_runner_that_never_calls_the_client_is_rejected(tmp_path):
    out = _generated(tmp_path)
    with pytest.raises(VerificationError, match="never invoked"):
        verify_live(out, lambda module: {
            "ok": True, "expected": [1], "actual": [1],
            "evidence": {"source": "fabricated"}})
    assert current_state(out) == ArtifactState.FAILED


def test_vb04_missing_actual_value_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    out = _generated(tmp_path)

    def runner(module):
        result = _run_generated(module)
        result["actual"] = None
        return result

    with pytest.raises(VerificationError, match="no actual value"):
        verify_live(out, runner)


def test_vb04_missing_contract_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    out = _generated(tmp_path)

    def runner(module):
        result = _run_generated(module)
        result.pop("expected")
        return result

    with pytest.raises(VerificationError, match="no expected contract"):
        verify_live(out, runner)


def test_vb04_evidence_present_is_accepted(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    assert current_state(out) == ArtifactState.LIVE_VERIFIED
    report = json.loads((out / "reports").glob("verification-*.json").__next__()
                        .read_text(encoding="utf-8"))
    assert report["client_calls"] >= 1
    assert report["evidence"]


def test_vb04_constructing_an_error_is_not_a_client_call(tmp_path):
    """Only generated endpoint functions count as proof of work."""
    out = _generated(tmp_path)

    def runner(module):
        module.ApiError("not a client call")      # a class, not a function
        module.TIMEOUT                            # a constant
        return {"ok": True, "expected": [1], "actual": [1],
                "evidence": {"source": "fabricated"}}

    with pytest.raises(VerificationError, match="never invoked"):
        verify_live(out, runner)


# --------------------------------------------------------------------------
# GATE 4 / VB-05, VB-06 — transactional activation and rollback
# --------------------------------------------------------------------------

def _approved(tmp_path, monkeypatch, token="synthetic-token"):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", "reviewed", token=token)
    assert current_state(out) == ArtifactState.APPROVED
    return out


def test_vb05_registry_failure_rolls_manifest_back_to_approved(tmp_path,
                                                               monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    registry = RecordingRegistry(previous=None, fail_on_call=1)
    with pytest.raises(RuntimeError):
        activate_client(out, registry=registry, site_id=1, version_id=1)
    assert current_state(out) == ArtifactState.APPROVED
    assert not (out / "ACTIVE").exists()


def test_vb05_filesystem_failure_restores_previous_pointer(tmp_path,
                                                            monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    registry = RecordingRegistry(previous={"id": 7})

    def boom(path, text, mode=0o600):
        raise OSError("disk full")

    monkeypatch.setattr(pipeline.security, "secure_write_text", boom)
    with pytest.raises(OSError):
        activate_client(out, registry=registry, site_id=1, version_id=1)
    assert current_state(out) == ArtifactState.APPROVED
    assert not (out / "ACTIVE").exists()
    # pointer moved forward, then was restored to the previous version
    assert registry.calls == [(1, 1), (1, 7)]


def test_vb05_activation_updates_pointer_and_marker(tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    registry = RecordingRegistry(previous=None)
    activate_client(out, registry=registry, site_id=1, version_id=42)
    assert registry.calls == [(1, 42)]
    assert current_state(out) == ArtifactState.ACTIVE
    marker = json.loads((out / "ACTIVE").read_text(encoding="utf-8"))
    assert marker["version"] == read_manifest(out)["version"]


def test_vb06_rollback_refuses_failed_manifest(tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    activate_client(out)
    failed = tmp_path / "failed"
    failed.mkdir()
    for child in out.iterdir():
        if child.is_file():
            (failed / child.name).write_bytes(child.read_bytes())
    mark_failed(failed, "verification failed")
    with pytest.raises(PipelineError, match="refusing to roll back"):
        rollback_client(out, failed)


def test_a3_rollback_refuses_generated_artifact(tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    activate_client(out)
    untrusted = tmp_path / "untrusted"
    generate_all(analyze(BEARER_HAR), untrusted)   # ends STATIC_CHECKED
    assert current_state(untrusted) == ArtifactState.STATIC_CHECKED
    with pytest.raises(PipelineError, match="refusing to roll back"):
        rollback_client(out, untrusted)


def test_a3_rollback_refuses_tampered_artifact(tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    activate_client(out)
    previous = tmp_path / "previous"
    previous.mkdir()
    for child in out.iterdir():
        if child.is_file():
            (previous / child.name).write_bytes(child.read_bytes())
    (previous / "api_client.py").write_text("TAMPERED", encoding="utf-8")
    with pytest.raises(PipelineError, match="does not match its recorded hash"):
        rollback_client(out, previous)


def test_vb06_rollback_moves_pointer_and_rewrites_active_marker(
        tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    activate_client(out)
    previous = tmp_path / "previous"
    previous.mkdir()
    for child in out.iterdir():
        if child.is_file():
            (previous / child.name).write_bytes(child.read_bytes())
    original = (out / "api_client.py").read_text(encoding="utf-8")
    (out / "api_client.py").write_text("BROKEN", encoding="utf-8")
    registry = RecordingRegistry()
    rollback_client(out, previous, registry=registry, site_id=1, version_id=9)
    assert (out / "api_client.py").read_text(encoding="utf-8") == original
    assert current_state(out) == ArtifactState.ACTIVE
    assert registry.calls == [(1, 9)]
    marker = json.loads((out / "ACTIVE").read_text(encoding="utf-8"))
    assert marker["rolled_back_from"] == str(previous)


def test_vb06_rollback_restores_directory_when_registry_fails(
        tmp_path, monkeypatch):
    out = _approved(tmp_path, monkeypatch)
    activate_client(out)
    previous = tmp_path / "previous"
    previous.mkdir()
    for child in out.iterdir():
        if child.is_file():
            (previous / child.name).write_bytes(child.read_bytes())
    (out / "api_client.py").write_text("BROKEN", encoding="utf-8")
    registry = RecordingRegistry(fail_on_call=1)
    with pytest.raises(RuntimeError):
        rollback_client(out, previous, registry=registry,
                        site_id=1, version_id=9)
    # the failed rollback left the pre-rollback directory untouched
    assert (out / "api_client.py").read_text(encoding="utf-8") == "BROKEN"


# --------------------------------------------------------------------------
# VB-07 — recover() must not abandon a live concurrent rebuild
# --------------------------------------------------------------------------

def test_vb07_recover_keeps_live_concurrent_rebuild(tmp_path):
    path = tmp_path / "registry.db"
    first = Registry(path)
    site = first.upsert_site("https://api.example.com", "api")
    rebuild_id = first.start_rebuild(site, lease_client="site:1")
    first.acquire_lease("site:1", "worker-a", ttl_s=300)
    first.close()

    second = Registry(path)   # construction runs recover()
    try:
        row = next(item for item in second.rebuild_history(site)
                   if item["id"] == rebuild_id)
        assert row["result"] == "running"
        assert second.lease_held("site:1")
    finally:
        second.close()


def test_vb07_recover_abandons_rebuild_whose_lease_expired(tmp_path):
    path = tmp_path / "registry.db"
    first = Registry(path)
    site = first.upsert_site("https://api.example.com", "api")
    rebuild_id = first.start_rebuild(site, lease_client="site:1")
    first.acquire_lease("site:1", "worker-a", ttl_s=300)
    first.conn.execute(
        "UPDATE rebuild_leases SET expires_at = 1 WHERE client_id = ?",
        ("site:1",))
    first.conn.commit()
    first.close()

    second = Registry(path)
    try:
        row = next(item for item in second.rebuild_history(site)
                   if item["id"] == rebuild_id)
        assert row["result"] == "abandoned"
        assert not second.lease_held("site:1")
    finally:
        second.close()

    second = Registry(path)
    try:
        row = next(item for item in second.rebuild_history(site)
                   if item["id"] == rebuild_id)
        assert row["result"] == "abandoned"
    finally:
        second.close()


def test_lease_is_renewed_for_each_rebuild_attempt(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    manager = RebuildManager(registry, site, cooldown_s=0,
                             retry=RetryPolicy(attempts=2, base_delay=0))
    renewals = []
    original_renew = registry.renew_lease

    def spy(client_id, owner, ttl_s=300):
        renewals.append((client_id, owner, ttl_s))
        return original_renew(client_id, owner, ttl_s)

    registry.renew_lease = spy
    attempts = {"n": 0}

    def flaky():
        attempts["n"] += 1
        assert registry.lease_held(manager.client_id)
        if attempts["n"] == 1:
            raise RuntimeError("transient")
        return "v2"

    try:
        assert manager.rebuild(flaky) == "v2"
        assert len(renewals) == 2
    finally:
        registry.close()


def test_renew_lease_rejects_non_owner(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    registry.acquire_lease("site:1", "worker-a")
    with pytest.raises(LeaseError):
        registry.renew_lease("site:1", "worker-b")
    registry.close()


# --------------------------------------------------------------------------
# VB-08 — approval tokens must be bound, scoped, and expiring
# --------------------------------------------------------------------------

def test_vb08_approval_records_hash_scope_and_expiry(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", token="secret-approval-value",
                   scope=["write"], expires_in_s=600)
    approval = read_manifest(out)["approval"]
    assert "secret-approval-value" not in json.dumps(approval)
    assert approval["token_sha256"] == hashlib.sha256(
        b"secret-approval-value").hexdigest()
    assert approval["scope"] == ["write"]
    assert approval["expires_at_epoch"] > time.time()
    assert json.loads(approval_env(out))["scope"] == ["write"]


def test_vb08_approval_without_token_is_refused(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    with pytest.raises(ApprovalError, match="token"):
        approve_client(out, "Wallace")
    assert current_state(out) == ArtifactState.LIVE_VERIFIED


def test_vb08_matching_token_is_accepted(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    activate = "approval-token-1"
    approve_client(out, "Wallace", token=activate)
    module = _load_module(out)
    module._validate_destination = lambda url: url
    module._TRANSPORT = FakeOpener()
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", activate)
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD", approval_env(out))
    module.create_job(title="x")
    assert len(module._TRANSPORT.calls) == 1


def test_vb08_wrong_token_is_refused(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", token="the-real-token")
    module = _load_module(out)
    module._validate_destination = lambda url: url
    module._TRANSPORT = FakeOpener()
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "a-different-token")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD", approval_env(out))
    with pytest.raises(module.PermissionDenied, match="does not match"):
        module.create_job(title="x")
    assert module._TRANSPORT.calls == []


def test_vb08_missing_record_is_refused(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", token="tok-value")
    module = _load_module(out)
    module._validate_destination = lambda url: url
    module._TRANSPORT = FakeOpener()
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "tok-value")
    monkeypatch.delenv("VEKTORBRIDGE_APPROVAL_RECORD", raising=False)
    with pytest.raises(module.PermissionDenied, match="no approval record"):
        module.create_job(title="x")


def test_vb08_expired_approval_is_refused(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", token="tok-value", expires_in_s=1)
    record = json.loads(approval_env(out))
    record["expires_at_epoch"] = int(time.time()) - 10
    module = _load_module(out)
    module._validate_destination = lambda url: url
    module._TRANSPORT = FakeOpener()
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "tok-value")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD", json.dumps(record))
    with pytest.raises(module.PermissionDenied, match="expired"):
        module.create_job(title="x")


def test_vb08_scope_mismatch_is_refused(tmp_path, monkeypatch):
    out = _live_verified(tmp_path, monkeypatch)
    approve_client(out, "Wallace", token="tok-value", scope=["write"])
    module = _load_module(out)
    module._validate_destination = lambda url: url
    module._TRANSPORT = FakeOpener()
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_DESTRUCTIVE", "1")
    monkeypatch.setenv("VEKTORBRIDGE_DESTRUCTIVE_TOKEN", "tok-value")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD", approval_env(out))
    assert "destructive" not in json.loads(approval_env(out))["scope"]
    with pytest.raises(module.PermissionDenied, match="does not cover"):
        module._require_approval("VEKTORBRIDGE_DESTRUCTIVE_TOKEN",
                                 "destructive")


# --------------------------------------------------------------------------
# VB-09 — retention purge must exist and be wired into the lifecycle
# --------------------------------------------------------------------------

def test_vb09_maintenance_removes_expired_files(tmp_path):
    old = tmp_path / "old.har"
    old.write_text("x", encoding="utf-8")
    os.utime(old, (0, 0))
    new = tmp_path / "new.har"
    new.write_text("x", encoding="utf-8")
    removed = maintenance(tmp_path, max_age_seconds=60)
    assert old in removed and not old.exists()
    assert new.exists()


def test_vb09_retention_window_is_configurable(monkeypatch):
    monkeypatch.delenv("VEKTORBRIDGE_RETENTION_SECONDS", raising=False)
    assert retention_window() == pipeline.DEFAULT_RETENTION_S
    monkeypatch.setenv("VEKTORBRIDGE_RETENTION_SECONDS", "120")
    assert retention_window() == 120
    monkeypatch.setenv("VEKTORBRIDGE_RETENTION_SECONDS", "not-a-number")
    assert retention_window() == pipeline.DEFAULT_RETENTION_S


def test_vb09_run_capture_calls_maintenance(tmp_path, monkeypatch):
    har = tmp_path / "capture.har"
    har.write_text("{}", encoding="utf-8")
    calls = []
    monkeypatch.setattr(pipeline, "preflight", lambda url, policy=None: url)
    monkeypatch.setattr(pipeline, "_capture", lambda *a, **k: har)
    monkeypatch.setattr(pipeline, "_scan_required", lambda path, q: None)
    monkeypatch.setattr(pipeline, "maintenance",
                        lambda directory, **kwargs: calls.append(directory))
    assert pipeline.run_capture("goal", "https://api.example.com", har) == har
    assert calls == [tmp_path]


# --------------------------------------------------------------------------
# VB-10 — single-observation numerics must not become {id}
# --------------------------------------------------------------------------

def test_vb10_single_observation_numeric_stays_literal():
    spec = analyze({"log": {"entries": [{
        "request": {"method": "GET",
                    "url": "https://api.example.com/v1/jobs/42",
                    "headers": [], "queryString": []},
        "response": {"status": 200, "content": {
            "mimeType": "application/json", "text": "{}"}}}]}})
    paths = {endpoint.path for endpoint in spec.endpoints}
    assert paths == {"/v1/jobs/42"}


def test_vb10_two_observations_still_generalise():
    entries = []
    for job_id in (41, 42):
        entries.append({
            "request": {"method": "GET",
                        "url": f"https://api.example.com/v1/jobs/{job_id}",
                        "headers": [], "queryString": []},
            "response": {"status": 200, "content": {
                "mimeType": "application/json", "text": "{}"}}})
    spec = analyze({"log": {"entries": entries}})
    assert {endpoint.path for endpoint in spec.endpoints} == {"/v1/jobs/{id}"}


def test_vb10_single_uuid_is_still_an_id():
    spec = analyze({"log": {"entries": [{
        "request": {"method": "GET",
                    "url": ("https://api.example.com/v1/jobs/"
                            "550e8400-e29b-41d4-a716-446655440000"),
                    "headers": [], "queryString": []},
        "response": {"status": 200, "content": {
            "mimeType": "application/json", "text": "{}"}}}]}})
    assert {endpoint.path for endpoint in spec.endpoints} == {"/v1/jobs/{id}"}


# --------------------------------------------------------------------------
# A-1 — no antivirus verdict without a real scan
# --------------------------------------------------------------------------

def test_a1_scan_cannot_be_skipped(tmp_path):
    with pytest.raises(GenerationError, match="cannot be skipped"):
        generate_all(analyze(BEARER_HAR), tmp_path / "client", scan=False)
    assert not (tmp_path / "client").exists()


def test_a1_scanner_name_is_recorded_in_the_manifest(tmp_path):
    out = _generated(tmp_path)
    manifest = read_manifest(out)
    assert manifest["static_check"].startswith("compiled+ast-inspected")
    assert manifest["scanner"], "scanner evidence must be recorded"
    for entry in manifest["scanner"]:
        assert entry["scanner"] and entry["status"]


# --------------------------------------------------------------------------
# A-4 — duplicate example arguments
# --------------------------------------------------------------------------

def test_a4_duplicate_identifiers_get_distinct_example_arguments():
    spec = ApiSpec(name="dup", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path="/items/{id}", origin="https://api.example.com",
                 query_params=["id"], body_fields=["id"],
                 body_types={"id": "int"}),
    ])
    example = generate_example(spec)
    compile(example, "example_usage.py", "exec")
    assert "id_2" in example and "id_3" in example

    import ast
    tree = ast.parse(example)
    calls = [node for node in ast.walk(tree)
             if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute)
             and node.func.attr.startswith("get_")]
    assert calls, "expected a read call in the example"
    keywords = [keyword.arg for keyword in calls[0].keywords]
    assert len(keywords) == len(set(keywords)), keywords


def test_a4_generated_client_compiles_with_the_same_plan():
    spec = ApiSpec(name="dup", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path="/items/{id}", origin="https://api.example.com",
                 query_params=["id"], body_fields=["id"],
                 body_types={"id": "int"}),
    ])
    assert static_check_client_code(generate_client_code(spec))


# --------------------------------------------------------------------------
# A-5 — navigation timeout must be honoured
# --------------------------------------------------------------------------

def test_a5_navigation_timeout_is_passed_through():
    class Page:
        def __init__(self):
            self.url = "about:blank"
            self.calls = []

        def goto(self, url, timeout=None):
            self.calls.append(("goto", timeout))
            self.url = url

        def wait_for_timeout(self, ms):
            self.calls.append(("wait", ms))

    plan = plan_goal("fetch the order list", "https://shop.example.com")
    page = Page()
    execute_goal(page, plan, timeout_ms=1500)
    goto_calls = [call for call in page.calls if call[0] == "goto"]
    assert goto_calls == [("goto", 1500)]


def test_a5_default_timeout_when_unset():
    class Page:
        def __init__(self):
            self.url = "about:blank"
            self.calls = []

        def goto(self, url, timeout=None):
            self.calls.append(("goto", timeout))
            self.url = url

        def wait_for_timeout(self, ms):
            self.calls.append(("wait", ms))

    plan = plan_goal("fetch the order list", "https://shop.example.com")
    page = Page()
    execute_goal(page, plan)
    assert [call for call in page.calls if call[0] == "goto"] == [("goto", 30000)]


# --------------------------------------------------------------------------
# Review findings that are not part of VB-01..VB-10
# --------------------------------------------------------------------------

def test_review_quarantine_names_never_collide(tmp_path):
    first_dir = tmp_path / "a"
    second_dir = tmp_path / "b"
    first_dir.mkdir()
    second_dir.mkdir()
    first = first_dir / "bad.txt"
    second = second_dir / "bad.txt"
    first.write_text("exec('x')")
    second.write_text("exec('y')")
    quarantine_dir = tmp_path / "quarantine"
    moved_first = security.quarantine(first, quarantine_dir)
    moved_second = security.quarantine(second, quarantine_dir)
    assert moved_first.exists() and moved_second.exists()
    assert moved_first != moved_second


def test_review_scraping_refuses_a_different_target():
    policy = ScrapingPolicy(target_url="https://example.com/",
                            authorized=True, terms_acknowledged=True)
    with pytest.raises(ScrapingError, match="policy authorizes"):
        scrape("https://evil.example.net/", policy, "<h1>x</h1>",
               [ExtractionRule(field="title", tag="h1")],
               render_fallback=lambda url: "<h1>x</h1>", approved_render=True)


def test_review_scraping_checks_the_requested_path():
    policy = ScrapingPolicy(
        target_url="https://example.com/public", authorized=True,
        terms_acknowledged=True,
        robots=RobotsRules.parse("User-agent: *\nDisallow: /private\n"))
    with pytest.raises(ScrapingError, match="robots"):
        scrape("https://example.com/private", policy, "<h1>x</h1>",
               [ExtractionRule(field="title", tag="h1")])


def test_review_nested_markup_text_is_kept():
    from vektorbridge.scraping import extract
    html = "<html><body><h1>Price: <b>$10</b></h1></body></html>"
    fields = extract(html, [ExtractionRule(field="title", tag="h1")])
    assert fields["title"] == "Price: $10"
