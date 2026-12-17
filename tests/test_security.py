"""Network, credential, and Antivirus security tests (B-03, B-05, S-06)."""

import json
import os
import stat
from pathlib import Path

import pytest

from vektorbridge import security
from vektorbridge.capture import CaptureError, finalize_capture, make_route_handler
from vektorbridge.security import (ForbiddenAddress, SecurityError,
                                   TargetNotAllowed, TargetPolicy)

FIXTURES = Path(__file__).parent / "fixtures"
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
         "$H+H*")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/",
    "http://10.0.0.5/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://0.0.0.0/",
    "http://[::1]/",
])
def test_private_and_metadata_addresses_rejected(url):
    with pytest.raises(ForbiddenAddress):
        security.validate_public_url(url, resolve=False)


def test_invalid_url_shapes_rejected():
    with pytest.raises(SecurityError):
        security.validate_public_url("ftp://example.com/", resolve=False)
    with pytest.raises(SecurityError):
        security.validate_public_url("https://user:pass@example.com/",
                                     resolve=False)
    with pytest.raises(SecurityError):
        security.validate_public_url("https://example.com/\nHost: evil",
                                     resolve=False)


def test_allowlist_rejects_unlisted_host(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34"])
    with pytest.raises(TargetNotAllowed):
        security.validate_public_url("https://evil.example.net/",
                                     allowlist={"api.example.com"})
    assert security.validate_public_url(
        "https://api.example.com/v1", allowlist={"api.example.com"})


def test_empty_allowlist_denies(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34"])
    with pytest.raises(TargetNotAllowed):
        TargetPolicy(allowed_hosts=set()).check("https://example.com/")


def test_localhost_resolution_rejected(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["127.0.0.1"])
    with pytest.raises(ForbiddenAddress):
        security.validate_public_url("https://localhost/")


def test_dns_rebinding_multiple_answers_rejected(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34", "10.0.0.9"])
    with pytest.raises(ForbiddenAddress):
        security.validate_public_url("https://rebind.example.com/")


def test_route_handler_aborts_forbidden_and_continues_allowed(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34"])
    policy = TargetPolicy(allowed_hosts={"api.example.com"}, require_allowlist=True)
    handler = make_route_handler(policy)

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

    blocked = Route("https://evil.example.net/")
    allowed = Route("https://api.example.com/v1")
    handler(blocked)
    handler(allowed)
    assert blocked.aborted and not blocked.continued
    assert allowed.continued and not allowed.aborted


# --- Redaction --------------------------------------------------------------

def test_redact_har_removes_values_but_keeps_shape():
    raw = json.loads((FIXTURES / "combined_auth.har").read_text(encoding="utf-8"))
    secrets = security.collect_secret_values(raw)
    assert {"keyquery123", "sess_777", "csrf_888"} <= secrets
    redacted = security.redact_har(raw)
    text = json.dumps(redacted)
    for secret in secrets:
        assert secret not in text
    assert "Bearer" not in text  # no bearer in this fixture, but no leak either
    post_headers = redacted["log"]["entries"][2]["request"]["headers"]
    cookie = next(h for h in post_headers if h["name"] == "Cookie")
    assert "session=" in cookie["value"]
    assert "sess_777" not in cookie["value"]
    query = redacted["log"]["entries"][0]["request"]["queryString"][0]
    assert query["name"] == "api_key"
    assert query["value"] != "keyquery123"


def test_redact_har_keeps_bearer_kind():
    raw = json.loads((FIXTURES / "bearer_api.har").read_text(encoding="utf-8"))
    redacted = security.redact_har(raw)
    header = redacted["log"]["entries"][0]["request"]["headers"][0]
    assert header["name"] == "Authorization"
    assert header["value"].startswith("Bearer ")
    assert "tok_abc123" not in header["value"]


def test_redact_body_sensitive_keys():
    har = {"log": {"entries": [{"request": {
        "headers": [], "queryString": [],
        "postData": {"text": json.dumps({"password": "hunter2",
                                         "name": "Wallace"})},
    }, "response": {}}]}}
    redacted = security.redact_har(har)
    text = json.dumps(redacted)
    assert "hunter2" not in text
    assert "Wallace" in text


def test_find_secret_leaks():
    leaks = security.find_secret_leaks(
        {"a": "prefix secret-value"}, ["secret-value"])
    assert leaks and leaks[0]["path"] == "a"


# --- Secure storage ---------------------------------------------------------

def test_secure_write_permissions(tmp_path):
    target = tmp_path / "private" / "file.json"
    security.secure_write_text(target, "{}")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_purge_expired(tmp_path):
    old = tmp_path / "old.txt"
    old.write_text("x")
    os.utime(old, (0, 0))
    new = tmp_path / "new.txt"
    new.write_text("x")
    removed = security.purge_expired(tmp_path, max_age_seconds=60)
    assert old in removed and not old.exists() and new.exists()


# --- Antivirus --------------------------------------------------------------

@pytest.mark.real_av
def test_antivirus_fallback_detects_eicar(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    sample = tmp_path / "eicar.txt"
    sample.write_text(EICAR)
    result = security.scan_file(sample)
    assert result.status == "infected"
    assert result.scanner


@pytest.mark.real_av
def test_antivirus_behaviour_fallback_blocks_exec(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    sample = tmp_path / "suspicious.py"
    sample.write_text("exec('import os')\n")
    result = security.scan_file(sample)
    assert result.status in ("suspicious", "infected")
    assert result.blocked


@pytest.mark.real_av
def test_antivirus_missing_file_is_unavailable(tmp_path):
    result = security.scan_file(tmp_path / "missing.bin")
    assert result.status == "unavailable"
    assert result.blocked


def test_quarantine_moves_not_deletes(tmp_path):
    sample = tmp_path / "bad.txt"
    sample.write_text("exec('x')")
    moved = security.quarantine(sample, tmp_path / "q")
    assert not sample.exists()
    assert moved.exists()
    assert stat.S_IMODE(moved.stat().st_mode) == 0o600


# --- Capture finalisation ---------------------------------------------------

def test_finalize_capture_redacts_and_deletes_raw(tmp_path):
    raw = tmp_path / "raw.har"
    raw.write_text((FIXTURES / "combined_auth.har").read_text(encoding="utf-8"))
    out = tmp_path / "final.har"
    finalize_capture(raw, out)
    assert not raw.exists()
    text = out.read_text(encoding="utf-8")
    for secret in ("keyquery123", "sess_777", "csrf_888"):
        assert secret not in text
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_finalize_capture_refuses_unsafe_raw_retention(tmp_path):
    raw = tmp_path / "raw.har"
    raw.write_text((FIXTURES / "combined_auth.har").read_text(encoding="utf-8"))
    with pytest.raises(CaptureError):
        finalize_capture(raw, tmp_path / "final.har", retain_raw=True)
    assert not raw.exists()
