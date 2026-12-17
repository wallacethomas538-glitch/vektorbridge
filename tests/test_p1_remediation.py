"""Big Chat P1 remediation regressions (Dec 17 2026 HOLD / FIX-FIRST).

1. Browser DNS rebinding: capture traffic must be dialed by the pinned
   proxy to an address validated from a single resolution — Chromium
   never re-resolves. Adversarial fixtures are local only.
2. Real antivirus mandatory: limited/unavailable block; evidence recorded.
3. Security-bot CI configuration exists and gates on failure.
"""

import hashlib
import socket
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vektorbridge import security
from vektorbridge.capture import PinnedProxy
from vektorbridge.codegen import GenerationError, generate_all
from vektorbridge.har import analyze
from vektorbridge.pipeline import PipelineError, _scan_required
from vektorbridge.security import ForbiddenAddress, TargetPolicy

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"
ROOT = Path(__file__).parent.parent


# --- P1-1: DNS rebinding / pinned proxy -----------------------------------

def test_validated_addresses_single_resolution(monkeypatch):
    calls = []

    def resolver(host, port=None):
        calls.append(host)
        # First answer public; a second lookup would flip private.
        return ["93.184.216.34"] if len(calls) == 1 else ["10.0.0.9"]

    monkeypatch.setattr(security, "resolve_addresses", resolver)
    policy = TargetPolicy(allowed_hosts={"rebind.example.com"})
    assert policy.validated_addresses("https://rebind.example.com/") == [
        "93.184.216.34"]
    assert calls == ["rebind.example.com"]  # exactly one resolution


def test_validated_addresses_mixed_answer_rejected(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34", "10.0.0.9"])
    policy = TargetPolicy(allowed_hosts={"rebind.example.com"})
    with pytest.raises(ForbiddenAddress):
        policy.validated_addresses("https://rebind.example.com/")


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"jobs": [1]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def _proxy_get(proxy_port, absolute_url):
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as s:
        s.sendall(f"GET {absolute_url} HTTP/1.1\r\nHost: fixture\r\n"
                  f"Connection: close\r\n\r\n".encode())
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return data


def test_pinned_proxy_dials_validated_address(local_server, monkeypatch):
    """Rebinding fixture: resolver flips private on any second lookup.

    The proxy must resolve once, dial the validated (fixture) address, and
    never touch the flipped private answer. allow_private is the explicit
    local-fixture escape hatch; production policy forbids private targets.
    """
    resolutions = []

    def resolver(host, port=None):
        resolutions.append(host)
        return ["127.0.0.1"] if len(resolutions) == 1 else ["10.0.0.9"]

    monkeypatch.setattr(security, "resolve_addresses", resolver)
    policy = TargetPolicy(allowed_hosts={"fixture.example.com"},
                          allowed_ports={local_server}, allow_private=True)
    with PinnedProxy(policy) as proxy:
        response = _proxy_get(
            proxy.port, f"http://fixture.example.com:{local_server}/jobs")
    assert b'"jobs": [1]' in response
    assert resolutions == ["fixture.example.com"]  # one resolution only
    assert proxy.connections and proxy.connections[0][1] == "127.0.0.1"
    assert all(addr != "10.0.0.9" for _url, addr in proxy.connections)


def test_pinned_proxy_blocks_non_allowlisted_and_private(local_server):
    policy = TargetPolicy(allowed_hosts={"fixture.example.com"},
                          allowed_ports={80, 443, local_server})
    with PinnedProxy(policy) as proxy:
        # Not on allowlist.
        response = _proxy_get(proxy.port, "http://evil.example.net/")
        assert b"403" in response.split(b"\r\n", 1)[0]
        # Allowlisted name resolving (conftest) public, but IP-literal
        # private target is forbidden even if asked directly.
        response = _proxy_get(
            proxy.port, f"http://169.254.169.254:{local_server}/latest/")
        assert b"403" in response.split(b"\r\n", 1)[0]
    assert proxy.connections == []


def test_pinned_proxy_connect_tunnel_validated(local_server):
    policy = TargetPolicy(allowed_hosts={"127.0.0.1"},
                          allowed_ports={local_server}, allow_private=True)
    with PinnedProxy(policy) as proxy:
        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=10) as s:
            s.sendall(f"CONNECT 127.0.0.1:{local_server} HTTP/1.1\r\n"
                      f"Host: 127.0.0.1:{local_server}\r\n\r\n".encode())
            head = s.recv(4096)
            assert b"200" in head.split(b"\r\n", 1)[0]
            s.sendall(b"GET /jobs HTTP/1.1\r\nHost: x\r\n"
                      b"Connection: close\r\n\r\n")
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    assert b'"jobs": [1]' in data
    assert proxy.connections[0][1] == "127.0.0.1"


# --- P1-2: real antivirus mandatory ----------------------------------------

@pytest.mark.real_av
def test_limited_blocks_and_records_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    target = tmp_path / "api_client.py"
    target.write_text("print('benign')\n", encoding="utf-8")
    result = security.scan_file(target)
    assert result.status == "limited"
    assert result.blocked is True
    assert result.ok is False
    evidence = result.evidence()
    assert evidence["scanner"].startswith("fallback")
    assert evidence["artifact_sha256"] == hashlib.sha256(
        target.read_bytes()).hexdigest()
    assert evidence["scanned_at"]


@pytest.mark.real_av
def test_generation_blocked_without_real_av(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    with pytest.raises(GenerationError, match="Antivirus clearance required"):
        generate_all(analyze(BEARER_HAR), tmp_path / "client")
    assert not (tmp_path / "client").exists()


@pytest.mark.real_av
def test_pipeline_scan_required_blocks_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    har = tmp_path / "capture.har"
    har.write_text('{"log": {"entries": []}}', encoding="utf-8")
    with pytest.raises(PipelineError, match="Antivirus clearance required"):
        _scan_required(har, tmp_path / "quarantine")
    # Blocked, not quarantined: no positive finding.
    assert har.exists()


def test_manifest_records_full_scan_evidence(tmp_path):
    out = tmp_path / "client"
    generate_all(analyze(BEARER_HAR), out)
    import json
    manifest = json.loads((out / "vbr_manifest.json").read_text())
    assert manifest["scanner"], "scanner evidence required"
    for entry in manifest["scanner"]:
        assert entry["status"] == "clean"
        assert entry["scanner"] == "clamav"
        assert entry["scanner_version"] and entry["signature_version"]
        assert entry["scanned_at"]
        assert entry["artifact_sha256"] == hashlib.sha256(
            (out / entry["file"]).read_bytes()).hexdigest()


@pytest.mark.real_av
def test_clamav_unknown_signatures_block(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", True)
    monkeypatch.setattr(security, "clamav_version_info",
                        lambda refresh=False: {"scanner_version": "1.0",
                                               "signature_version": "",
                                               "signature_date": ""})
    monkeypatch.delenv("VEKTORBRIDGE_CLAMAV_UPDATE", raising=False)
    target = tmp_path / "x.py"
    target.write_text("print(1)\n")
    result = security.scan_file(target)
    assert result.status == "unavailable"
    assert result.blocked is True


def test_quarantine_is_not_executable_or_importable(tmp_path):
    sample = tmp_path / "evil.py"
    sample.write_text("exec('x')")
    sample.chmod(0o755)
    moved = security.quarantine(sample, tmp_path / "q")
    assert moved.name.endswith(".quarantined")
    mode = stat.S_IMODE(moved.stat().st_mode)
    assert mode == 0o600
    assert not mode & 0o111  # no execute bit for anyone
    assert stat.S_IMODE(moved.parent.stat().st_mode) == 0o700


# --- P1-3: security-bot CI --------------------------------------------------

def test_security_workflow_covers_family_bots():
    workflow = ROOT / ".github" / "workflows" / "security.yml"
    assert workflow.is_file(), "family security-bot workflow missing"
    text = workflow.read_text(encoding="utf-8")
    for bot in ("fangs", "antivirus", "sast", "dependency", "secret"):
        assert bot in text.lower(), f"{bot} bot job missing"
    # Gates must be able to fail the run — no continue-on-error masking.
    assert "continue-on-error: true" not in text


# --- Final remediation (Big Chat re-review, Dec 17 2026) -------------------

def test_route_handler_does_not_resolve_dns(monkeypatch):
    """P2: route handler is shape/allowlist only; proxy owns resolution."""
    from vektorbridge.capture import make_route_handler

    resolutions = []
    monkeypatch.setattr(
        security, "resolve_addresses",
        lambda host, port=None: resolutions.append(host) or ["93.184.216.34"])

    class _Req:
        url = "https://fixture.example.com/jobs"

    class _Route:
        request = _Req()
        continued = aborted = False

        def continue_(self):
            self.continued = True

        def abort(self):
            self.aborted = True

    policy = TargetPolicy(allowed_hosts={"fixture.example.com"})
    route = _Route()
    make_route_handler(policy)(route)
    assert route.continued and not route.aborted
    assert resolutions == []  # handler performed no DNS lookup

    class _BadReq:
        url = "https://evil.example.net/"

    bad = _Route()
    bad.request = _BadReq()
    make_route_handler(policy)(bad)
    assert bad.aborted and not bad.continued
    assert resolutions == []


@pytest.mark.real_av
def test_freshclam_failure_blocks_despite_existing_fresh_db(monkeypatch):
    """P1: nonzero freshclam fails closed even with a fresh signature DB."""
    import subprocess as sp
    import time as _time

    fresh_date = _time.strftime("%a %b %d %H:%M:%S %Y", _time.localtime())
    monkeypatch.setattr(security.shutil, "which", lambda name: "/usr/bin/freshclam")
    monkeypatch.setattr(
        security, "clamav_version_info",
        lambda refresh=False: {"scanner_version": "1.5.5",
                               "signature_version": "99999",
                               "signature_date": fresh_date})
    monkeypatch.setattr(
        security.subprocess, "run",
        lambda *a, **k: sp.CompletedProcess(a, 1, stdout="", stderr="update failed"))
    ok, detail = security.update_clamav_signatures()
    assert ok is False
    assert "freshclam exit 1" in detail


@pytest.mark.real_av
def test_freshclam_failure_blocks_scan_clearance(tmp_path, monkeypatch):
    """Update failure propagates: scan is unavailable/blocked, never clean."""
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", True)
    monkeypatch.setenv("VEKTORBRIDGE_CLAMAV_UPDATE", "1")
    monkeypatch.setattr(security, "update_clamav_signatures",
                        lambda timeout=600: (False, "freshclam exit 1"))
    target = tmp_path / "x.py"
    target.write_text("print(1)\n")
    result = security.scan_file(target)
    assert result.status == "unavailable"
    assert result.blocked is True


@pytest.mark.real_av
@pytest.mark.parametrize("info", [
    # stale signatures
    {"scanner_version": "1.0", "signature_version": "1",
     "signature_date": "Mon Jan 01 00:00:00 2020"},
    # missing signature DB
    {"scanner_version": "1.0", "signature_version": "", "signature_date": ""},
    # unknown/unparseable signature date
    {"scanner_version": "1.0", "signature_version": "99999",
     "signature_date": "not-a-date"},
    # version present, date missing (unknown age)
    {"scanner_version": "1.0", "signature_version": "99999",
     "signature_date": ""},
])
def test_stale_missing_unknown_signatures_block(tmp_path, monkeypatch, info):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", True)
    monkeypatch.setattr(security, "clamav_version_info",
                        lambda refresh=False: dict(info))
    monkeypatch.delenv("VEKTORBRIDGE_CLAMAV_UPDATE", raising=False)
    target = tmp_path / "x.py"
    target.write_text("print(1)\n")
    result = security.scan_file(target)
    assert result.status == "unavailable"
    assert result.blocked is True
