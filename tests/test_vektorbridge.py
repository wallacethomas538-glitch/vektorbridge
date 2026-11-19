"""VektorBridge tests — 20 tests, offline and deterministic.

Two fixture HAR files under tests/fixtures/:
- bearer_api.har: Bearer-auth JSON API (jobs list/create/get-by-id).
- cookie_api.har: cookie-auth products, CSRF cart, API-key search, no-auth page.
"""

import json
from pathlib import Path

import pytest

import vektorbridge
from vektorbridge import (CaptureError, analyze, build_capture_command,
                          capture, detect_auth, extract_requests,
                          generate_all, generate_client_code, generate_example,
                          generate_readme, load_har)
from vektorbridge.codegen import function_name
from vektorbridge.har import template_path

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"
COOKIE_HAR = FIXTURES / "cookie_api.har"
SKILL_MD = Path(__file__).parent.parent / "skills" / "vektorbridge" / "SKILL.md"

# Secret values that appear in the fixtures. Generated output must never
# contain any of them: secrets go to environment variables, not into code.
SECRET_TOKENS = ["tok_abc123", "cookie_sess_789", "csrf_xyz_456",
                 "key_live_321"]


def _endpoint(spec, method, path):
    for endpoint in spec.endpoints:
        if endpoint.method == method and endpoint.path == path:
            return endpoint
    raise AssertionError(f"no endpoint {method} {path}")


# --- HAR loading and extraction -------------------------------------------

def test_har_load_from_path():
    har = load_har(BEARER_HAR)
    assert isinstance(har, dict)
    assert len(har["log"]["entries"]) == 4


def test_har_load_from_dict_and_extract_requests():
    data = json.loads(BEARER_HAR.read_text(encoding="utf-8"))
    requests = extract_requests(load_har(data))
    assert len(requests) == 4
    first = requests[0]
    assert first.method == "GET"
    assert first.url == "https://api.example.com/v1/jobs?page=1&limit=10"
    assert first.headers["authorization"] == "Bearer tok_abc123"
    assert first.query == {"page": "1", "limit": "10"}
    assert first.response_status == 200
    assert first.response_content_type == "application/json"
    post = requests[2]
    assert post.method == "POST"
    assert post.body_json == {"title": "Engineer", "location": "Remote",
                              "salary": 90000}


def test_endpoint_dedup():
    spec = analyze(BEARER_HAR)
    keys = {(e.method, e.path) for e in spec.endpoints}
    assert keys == {("GET", "/v1/jobs"), ("POST", "/v1/jobs"),
                    ("GET", "/v1/jobs/{id}")}
    jobs = _endpoint(spec, "GET", "/v1/jobs")
    assert jobs.query_params == ["page", "limit"]
    assert template_path("/v1/jobs/550e8400-e29b-41d4-a716-446655440000") == \
        "/v1/jobs/{id}"


# --- Auth detection ---------------------------------------------------------

def test_auth_bearer():
    spec = analyze(BEARER_HAR)
    for endpoint in spec.endpoints:
        assert endpoint.auth.kind == "bearer"
        assert endpoint.auth.detail == "Authorization"
        assert endpoint.auth.env_var == "API_EXAMPLE_COM_BEARER_TOKEN"


def test_auth_cookie():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/products")
    assert endpoint.auth.kind == "cookie"
    assert "session" in endpoint.auth.detail
    assert endpoint.auth.env_var == "SHOP_EXAMPLE_COM_COOKIE"


def test_auth_api_key():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/search")
    assert endpoint.auth.kind == "api_key"
    assert endpoint.auth.detail == "x-api-key"


def test_auth_csrf():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "POST", "/cart")
    assert endpoint.auth.kind == "csrf"
    assert endpoint.auth.detail == "x-csrf-token"


def test_auth_none():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/about")
    assert endpoint.auth.kind == "none"
    assert endpoint.auth.env_var == ""


# --- Params and spec ----------------------------------------------------------

def test_query_vs_body_params():
    spec = analyze(BEARER_HAR)
    get_jobs = _endpoint(spec, "GET", "/v1/jobs")
    assert get_jobs.query_params == ["page", "limit"]
    assert get_jobs.body_fields == []
    create = _endpoint(spec, "POST", "/v1/jobs")
    assert create.body_fields == ["title", "location", "salary"]
    assert create.body_types == {"title": "str", "location": "str",
                                 "salary": "int"}
    assert create.query_params == []


def test_malformed_har_rejected():
    with pytest.raises(ValueError):
        load_har("not a dict")
    with pytest.raises(ValueError):
        load_har({})
    with pytest.raises(ValueError):
        load_har({"log": {}})
    with pytest.raises(ValueError):
        load_har({"log": {"entries": "not a list"}})
    with pytest.raises(ValueError):
        extract_requests(load_har({"log": {"entries": [{"response": {}}]}}))


def test_analyze_builds_spec():
    spec = analyze(BEARER_HAR)
    assert spec.name == "api_example_com"
    assert spec.base_url == "https://api.example.com"
    assert spec.auth_summary == {"bearer": 3}
    assert len(spec.endpoints) == 3


# --- Code generation -----------------------------------------------------------

def test_codegen_valid_python():
    spec = analyze(BEARER_HAR)
    compile(generate_client_code(spec), "api_client.py", "exec")
    compile(generate_example(spec), "example_usage.py", "exec")


def test_codegen_one_function_per_endpoint():
    spec = analyze(BEARER_HAR)
    code = generate_client_code(spec)
    for endpoint in spec.endpoints:
        name = function_name(endpoint)
        assert f"def {name}(" in code
    defined = [line for line in code.splitlines()
               if line.startswith("def ") and not line.startswith("def _")]
    assert len(defined) == len(spec.endpoints)


def test_codegen_no_hardcoded_secrets():
    for har_path in (BEARER_HAR, COOKIE_HAR):
        spec = analyze(har_path)
        outputs = [generate_client_code(spec), generate_readme(spec),
                   generate_example(spec)]
        for output in outputs:
            for token in SECRET_TOKENS:
                assert token not in output, f"secret leaked: {token}"
        env_vars = {e.auth.env_var for e in spec.endpoints if e.auth.env_var}
        assert env_vars, "generated code must name env vars for auth"


def test_codegen_readme_and_example(tmp_path):
    spec = analyze(BEARER_HAR)
    written = generate_all(spec, tmp_path)
    names = {p.name for p in written}
    assert names == {"api_client.py", "README.md", "example_usage.py"}
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert "API_EXAMPLE_COM_BEARER_TOKEN" in readme
    assert "GET" in readme and "/v1/jobs" in readme
    example = (tmp_path / "example_usage.py").read_text(encoding="utf-8")
    assert "import api_client" in example
    assert "list_jobs" in example


# --- Capture ---------------------------------------------------------------------

def test_capture_rejects_bad_url():
    with pytest.raises(ValueError):
        build_capture_command("fetch jobs", "not-a-url")
    with pytest.raises(ValueError):
        capture("fetch jobs", "ftp://example.com/jobs", "out.har")
    command = build_capture_command("fetch jobs",
                                    "https://api.example.com/v1/jobs")
    assert "https://api.example.com/v1/jobs" in command
    assert "fetch jobs" in command


def test_capture_rejects_empty_goal():
    with pytest.raises(ValueError):
        build_capture_command("", "https://api.example.com/v1/jobs")
    with pytest.raises(ValueError):
        build_capture_command("   ", "https://api.example.com/v1/jobs")
    with pytest.raises(ValueError):
        capture("", "https://api.example.com/v1/jobs", "out.har")


def test_capture_fails_cleanly_without_browser(tmp_path):
    # No Playwright package in this environment: capture must fail with a
    # clear CaptureError, never a bare ImportError traceback.
    with pytest.raises(CaptureError, match="Playwright is not installed"):
        capture("fetch jobs", "https://api.example.com/v1/jobs",
                tmp_path / "capture.har")


# --- Skill file and package -------------------------------------------------------

def test_skill_md_frontmatter():
    assert SKILL_MD.is_file()
    lines = SKILL_MD.read_text(encoding="utf-8").splitlines()
    assert len(lines) < 120, f"SKILL.md is {len(lines)} lines, cap is 120"
    assert lines[0].strip() == "---"
    frontmatter = "\n".join(lines[1:lines.index("---", 1)])
    assert "name: vektorbridge" in frontmatter
    assert "description:" in frontmatter


def test_package_imports():
    assert vektorbridge.__version__ == "0.1.0"
    for name in ("analyze", "load_har", "generate_client_code", "capture",
                 "build_capture_command", "ApiSpec", "Endpoint"):
        assert hasattr(vektorbridge, name), f"missing export: {name}"
    assert detect_auth.__module__ == "vektorbridge.har"
    assert template_path("/a/1") == "/a/{id}"
