"""Round 3 regression tests: one test per confirmed defect (VB-11…VB-24).

Each test targets the specific failure the reviewer described, so it fails on
the pre-fix code and passes only when that defect is actually closed.
"""

import importlib.util
import json
import os
import sqlite3
import stat
from pathlib import Path

import pytest

from vektorbridge import codegen, security
from vektorbridge.artifacts import ManifestError, current_state
from vektorbridge.capture import _redact_evidence_urls
from vektorbridge.codegen import GenerationError, generate_all
from vektorbridge.har import analyze
from vektorbridge.models import ApiSpec, Endpoint
from vektorbridge.pipeline import verify_live
from vektorbridge.registry import Registry, RegistryError
from vektorbridge.scraping import (ExtractionRule, ScrapingError,
                                   ScrapingPolicy, extract, scrape)
from vektorbridge.self_healing import RebuildManager

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"


# --- helpers ---------------------------------------------------------------

class FakeHeaders:
    def get_content_type(self):
        return "application/json"


class FakeResponse:
    def __init__(self, body=b'{"jobs": [1]}'):
        self.body = body
        self.headers = FakeHeaders()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _load_module(out_dir):
    path = Path(out_dir) / "api_client.py"
    spec = importlib.util.spec_from_file_location(
        f"round3_{abs(hash(str(path)))}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _generated(tmp_path, name="client"):
    out = tmp_path / name
    generate_all(analyze(BEARER_HAR), out)
    return out


def _runner(module):
    module._validate_destination = lambda url: url
    module._TRANSPORT = lambda request, timeout=None: FakeResponse()
    actual = module.list_jobs()
    return {"ok": True, "expected": actual, "actual": actual,
            "evidence": {"url": "https://api.example.com/v1/jobs"}}


# --- VB-11: lease leak on start_rebuild failure ----------------------------

def test_vb11_lease_is_released_when_start_rebuild_fails(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    manager = RebuildManager(registry, site, cooldown_s=0)

    def boom(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    registry.start_rebuild = boom
    try:
        with pytest.raises(sqlite3.OperationalError):
            manager.rebuild(lambda: "v2")
        # The lease must be free again: a stranded lease would block every
        # future rebuild of this site permanently.
        assert registry.lease_held(manager.client_id) is False
        registry.acquire_lease(manager.client_id, "another-worker")
    finally:
        registry.close()


def test_vb11_lease_is_renewed_and_released_on_success(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    manager = RebuildManager(registry, site, cooldown_s=0)
    renewals = []
    registry.renew_lease = lambda client_id, owner, ttl_s=300: renewals.append(
        (client_id, owner))
    try:
        assert manager.rebuild(lambda: "v2") == "v2"
        assert renewals == [(manager.client_id, "self-healing")]
        assert registry.lease_held(manager.client_id) is False
    finally:
        registry.close()


# --- VB-12: set_active has no state gate -----------------------------------

def test_vb12_failed_version_cannot_be_activated(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    failed = registry.add_version(site, "v1", "clients/v1", "FAILED")
    try:
        with pytest.raises(RegistryError, match="refusing to activate"):
            registry.set_active(site, failed)
        assert registry.get_active(site) is None
        approved = registry.add_version(site, "v2", "clients/v2", "approved")
        registry.set_active(site, approved)
        assert registry.get_active(site)["version"] == "v2"
    finally:
        registry.close()


# --- VB-13: fallback scanner must not claim clean --------------------------

@pytest.mark.real_av
def test_vb13_fallback_never_reports_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    target = tmp_path / "api_client.py"
    target.write_text("print('nothing suspicious here')\n", encoding="utf-8")

    result = security.scan_file(target)
    assert result.scanner.startswith("fallback")
    assert result.status == "limited"
    assert result.status != "clean"
    assert result.ok is False        # not an antivirus verdict
    # Big Chat P1: limited BLOCKS progression — heuristic is not clearance.
    assert result.blocked is True


@pytest.mark.real_av
def test_vb13_binary_content_is_unverifiable_not_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x7fELF\x00\x01\x02binary")

    result = security.scan_file(target)
    assert result.status == "unavailable"
    assert result.blocked is True


@pytest.mark.real_av
def test_vb13_manifest_does_not_claim_an_antivirus_scan(tmp_path, monkeypatch):
    # Big Chat P1: without a real engine, generation cannot advance at
    # all — no STATIC_CHECKED, no manifest claiming any scan verdict.
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", False)
    with pytest.raises(GenerationError, match="Antivirus clearance required"):
        _generated(tmp_path)
    assert not (tmp_path / "client").exists()


# --- VB-14: evidence sidecar must not carry credential URLs ----------------

def test_vb14_evidence_redacts_urls_outside_url_keys():
    evidence = {
        "goal": "log in",
        "steps": [{
            "action": "click",
            "selector": "a[href='https://api.example.com/x?token=EVIDENCE_LEAK']",
        }],
        "note": "redirected to https://api.example.com/y?api_key=EVIDENCE_LEAK2",
    }
    cleaned = _redact_evidence_urls(evidence)
    text = json.dumps(cleaned)
    assert "EVIDENCE_LEAK" not in text
    assert "EVIDENCE_LEAK2" not in text
    # The URL shape is preserved, only the values are gone.
    assert "api.example.com" in text


# --- VB-15: DNS-rebinding TOCTOU ------------------------------------------

def test_vb15_connection_is_pinned_to_a_validated_address(tmp_path):
    module = _load_module(_generated(tmp_path))

    answers = ["93.184.216.34", "100.64.0.1"]

    def rebinding(host, port, **kwargs):
        address = answers.pop(0) if answers else "100.64.0.1"
        return [(module.socket.AF_INET, module.socket.SOCK_STREAM, 6, "",
                 (address, port))]

    module.socket.getaddrinfo = rebinding
    pinned = module._pin("api.example.com", 443)
    assert pinned == "93.184.216.34"   # a literal, not the hostname

    module.socket.getaddrinfo = lambda host, port, **kwargs: [
        (module.socket.AF_INET, module.socket.SOCK_STREAM, 6, "",
         ("100.64.0.1", port))]
    with pytest.raises(module.ForbiddenDestination):
        module._pin("api.example.com", 443)


def test_vb15_generated_client_connects_to_the_pinned_literal(tmp_path):
    source = (Path(_generated(tmp_path)) / "api_client.py").read_text()
    assert "socket.create_connection((address, port)" in source
    # No second, unpinned resolution at connect time.
    assert "_OPENER" not in source
    assert "build_opener" not in source


# --- VB-16: raw SyntaxError from the example compile ----------------------

def test_vb16_broken_example_raises_generation_error(tmp_path, monkeypatch):
    monkeypatch.setattr(codegen, "generate_example",
                        lambda spec: "def broken(:\n")
    with pytest.raises(GenerationError, match="example does not compile"):
        generate_all(analyze(BEARER_HAR), tmp_path / "client")
    assert not (tmp_path / "client").exists()


def test_vb16_static_check_wraps_compile_errors():
    with pytest.raises(codegen.CodegenError):
        codegen.static_check_client_code("x = 1\x00")


# --- VB-17: spec.name injected into the generated docstring ---------------

def test_vb17_hostile_spec_name_cannot_break_out_of_the_docstring(tmp_path):
    payload = 'Evil\n"""\nraise SystemExit("pwned")\n"""'
    spec = ApiSpec(name=payload, base_url="https://api.example.com",
                   endpoints=[Endpoint(method="GET", path="/items",
                                       origin="https://api.example.com")])
    code = codegen.generate_client_code(spec)
    compile(code, "api_client.py", "exec")     # must stay valid Python
    import ast
    doc = ast.get_docstring(ast.parse(code)) or ""
    first_line = doc.splitlines()[0]
    # The title is single-line and cannot contain a quote or parenthesis, so
    # it can neither close the string nor look like a call/statement.
    assert '"' not in first_line and "'" not in first_line
    assert "(" not in first_line and ")" not in first_line
    assert "evil" in first_line.lower()
    assert "pwned" in first_line.lower()      # kept inline, not as a new line
    readme = codegen.generate_readme(spec)
    assert "SystemExit(" not in readme


# --- VB-18: {id-name} placeholder sent literally --------------------------

def test_vb18_dashed_placeholder_is_substituted(tmp_path):
    endpoint = Endpoint(method="GET", path="/items/{id-name}",
                        origin="https://api.example.com")
    spec = ApiSpec(name="dash", base_url="https://api.example.com",
                   endpoints=[endpoint])
    out = tmp_path / "client"
    generate_all(spec, out)
    module = _load_module(out)
    module._validate_destination = lambda url: url
    captured = []
    module._TRANSPORT = lambda request, timeout=None: (
        captured.append(request) or FakeResponse(b"{}"))
    getattr(module, codegen.function_name(endpoint))(id_name="acme")
    assert captured[0].full_url.endswith("/items/acme")
    assert "{id-name}" not in captured[0].full_url


# --- VB-19: registry database and WAL sidecars are 0644 -------------------

def test_vb19_registry_files_are_owner_only(tmp_path):
    path = tmp_path / "registry.db"
    # Force the common 022 umask so the default creation mode really is
    # group/world-readable; otherwise the test would pass by accident.
    previous = os.umask(0o022)
    try:
        registry = Registry(path)
        site = registry.upsert_site("https://api.example.com", "api")
        registry.add_version(site, "v1", "clients/v1", "approved")
        registry.close()
    finally:
        os.umask(previous)

    present = [p for p in (path, Path(str(path) + "-wal"),
                           Path(str(path) + "-shm")) if p.exists()]
    assert present, "expected the database file to exist"
    for item in present:
        assert stat.S_IMODE(item.stat().st_mode) == 0o600, item


# --- VB-20: crash windows and timestamp collisions ------------------------

def test_vb20_interrupted_swap_is_recovered_not_lost(tmp_path):
    out = tmp_path / "clients" / "site"
    generate_all(analyze(BEARER_HAR), out)
    live = (out / "api_client.py").read_text()

    # Simulate a crash exactly between the two renames of the swap.
    stale = out.parent / f".{out.name}.old"
    os.replace(out, stale)
    assert not out.exists()

    generate_all(analyze(BEARER_HAR), out)
    assert out.exists()
    # The version that was live at crash time is preserved as known-good.
    preserved = sorted((out.parent / "site.versions").iterdir())
    assert preserved, "the interrupted live version must be kept"
    assert any((item / "api_client.py").read_text() == live
               for item in preserved)


def test_vb20_verification_reports_never_overwrite(tmp_path, monkeypatch):
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    reports = tmp_path / "reports"
    first = _generated(tmp_path, "one")
    second = _generated(tmp_path, "two")
    verify_live(first, _runner, report_dir=reports)
    verify_live(second, _runner, report_dir=reports)
    files = sorted(reports.iterdir())
    assert len(files) == 2, [item.name for item in files]


# --- VB-21: scrape() has no SSRF validation ------------------------------

def test_vb21_scrape_rejects_private_and_rebinding_targets(monkeypatch):
    rules = [ExtractionRule(field="title", tag="h1")]

    literal = ScrapingPolicy(target_url="http://169.254.169.254/",
                             authorized=True, terms_acknowledged=True)
    with pytest.raises(ScrapingError, match="forbidden"):
        scrape("http://169.254.169.254/latest/meta-data/", literal,
               "<h1>x</h1>", rules)

    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["100.64.0.1"])
    rebinding = ScrapingPolicy(target_url="https://rebind.example.com/",
                               authorized=True, terms_acknowledged=True)
    with pytest.raises(ScrapingError, match="forbidden"):
        scrape("https://rebind.example.com/", rebinding, "<h1>x</h1>", rules)


def test_vb21_public_target_still_scrapes(monkeypatch):
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34"])
    policy = ScrapingPolicy(target_url="https://example.com/",
                            authorized=True, terms_acknowledged=True)
    result = scrape("https://example.com/", policy, "<h1>Fine</h1>",
                    [ExtractionRule(field="title", tag="h1")])
    assert result["fields"]["title"] == "Fine"


# --- VB-22: .versions/ grows without bound --------------------------------

def test_vb22_known_good_versions_are_bounded(tmp_path, monkeypatch):
    monkeypatch.setenv("VEKTORBRIDGE_KEEP_VERSIONS", "3")
    out = tmp_path / "clients" / "site"
    for _ in range(6):
        generate_all(analyze(BEARER_HAR), out)
    versions = [p for p in (out.parent / "site.versions").iterdir()
                if p.is_dir()]
    assert 0 < len(versions) <= 3, [item.name for item in versions]


# --- VB-23: corrupt manifest silently resets to GENERATED -----------------

def test_vb23_corrupt_manifest_raises_instead_of_resetting(tmp_path):
    out = _generated(tmp_path)
    (out / "vbr_manifest.json").write_text("{ this is not json", encoding="utf-8")
    with pytest.raises(ManifestError):
        current_state(out)


def test_vb23_missing_manifest_is_still_a_fresh_artifact(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert current_state(empty).value == "GENERATED"


# --- VB-24: text of an unclosed child is never matched --------------------

def test_vb24_text_from_an_unclosed_child_is_extracted():
    html = '<div class="wrap"><span class="price">$10'
    fields = extract(html, [ExtractionRule(field="price", tag="span",
                                           match_attrs={"class": "price"})])
    assert fields["price"] == "$10"


def test_vb24_parent_still_sees_nested_child_text():
    html = '<div class="price">$<b>10</b>.<i>99</i></div>'
    fields = extract(html, [ExtractionRule(field="price", tag="div",
                                           match_attrs={"class": "price"})])
    assert fields["price"] == "$10.99"
