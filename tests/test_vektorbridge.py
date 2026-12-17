"""VektorBridge core tests: HAR analysis, models, codegen basics, capture."""

import json
from pathlib import Path

import pytest

import vektorbridge
from vektorbridge import (CaptureError, analyze, build_capture_command,
                          capture, detect_auth, execute_goal,
                          extract_requests, generate_all, generate_client_code,
                          generate_example, generate_readme, load_har,
                          plan_goal, template_path)
from vektorbridge.codegen import function_name
from vektorbridge.models import RISK_READ, RISK_WRITE

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"
COOKIE_HAR = FIXTURES / "cookie_api.har"
COMBINED_HAR = FIXTURES / "combined_auth.har"
SKILL_MD = Path(__file__).parent.parent / "skills" / "vektorbridge" / "SKILL.md"

SECRET_TOKENS = ["tok_abc123", "cookie_sess_789", "csrf_xyz_456",
                 "key_live_321", "keyquery123", "sess_777", "csrf_888"]


def _endpoint(spec, method, path, origin=None):
    for endpoint in spec.endpoints:
        if endpoint.method == method and endpoint.path == path:
            if origin is None or endpoint.origin == origin:
                return endpoint
    raise AssertionError(f"no endpoint {method} {path} origin={origin}")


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
    assert first.origin == "https://api.example.com"
    assert first.headers["authorization"] == "Bearer tok_abc123"
    assert first.query == {"page": "1", "limit": "10"}
    post = requests[2]
    assert post.body_json == {"title": "Engineer", "location": "Remote",
                              "salary": 90000}


def test_endpoint_dedup():
    spec = analyze(BEARER_HAR)
    keys = {(e.origin, e.method, e.path) for e in spec.endpoints}
    # /v1/jobs/42 was observed exactly once, so it stays literal (VB-10):
    # a single observation is not proof that a numeric segment varies.
    assert keys == {("https://api.example.com", "GET", "/v1/jobs"),
                    ("https://api.example.com", "POST", "/v1/jobs"),
                    ("https://api.example.com", "GET", "/v1/jobs/42")}
    jobs = _endpoint(spec, "GET", "/v1/jobs")
    assert jobs.query_params == ["page", "limit"]


def test_multi_origin_not_collapsed():
    spec = analyze(COMBINED_HAR)
    assert spec.origins == ["https://api.example.com",
                            "https://cdn.example.com"]
    api = _endpoint(spec, "GET", "/v1/items",
                    origin="https://api.example.com")
    cdn = _endpoint(spec, "GET", "/v1/items",
                    origin="https://cdn.example.com")
    assert api is not cdn
    assert api.auth.kind == "api_key"
    assert cdn.auth.kind == "none"


def test_static_assets_filtered():
    spec = analyze(COMBINED_HAR)
    assert all("app.js" not in e.path for e in spec.endpoints)
    assert len(spec.endpoints) == 4


def test_auth_bearer():
    spec = analyze(BEARER_HAR)
    for endpoint in spec.endpoints:
        assert endpoint.auth.kind == "bearer"
        assert endpoint.auth.env_var == "API_EXAMPLE_COM_BEARER_TOKEN"


def test_auth_cookie():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/products")
    assert endpoint.auth.kind == "cookie"
    assert "session" in endpoint.auth.detail
    assert endpoint.auth.env_var == "SHOP_EXAMPLE_COM_COOKIE"


def test_auth_api_key_header():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/search")
    assert endpoint.auth.kind == "api_key"
    assert endpoint.auth.detail == "x-api-key"
    assert endpoint.auth.location == "header"


def test_auth_query_api_key_location_preserved():
    spec = analyze(COMBINED_HAR)
    endpoint = _endpoint(spec, "GET", "/v1/items",
                         origin="https://api.example.com")
    requirement = endpoint.auth_requirements[0]
    assert requirement.kind == "api_key"
    assert requirement.location == "query"
    assert requirement.env_var == "API_EXAMPLE_COM_API_KEY"


def test_auth_combined_cookie_and_csrf():
    spec = analyze(COMBINED_HAR)
    endpoint = _endpoint(spec, "POST", "/v1/items")
    kinds = {r.kind for r in endpoint.auth_requirements}
    assert kinds == {"cookie", "csrf"}
    csrf = next(r for r in endpoint.auth_requirements if r.kind == "csrf")
    cookie = next(r for r in endpoint.auth_requirements if r.kind == "cookie")
    assert csrf.relates_to == cookie.detail
    assert endpoint.risk == RISK_WRITE


def test_auth_none():
    spec = analyze(COOKIE_HAR)
    endpoint = _endpoint(spec, "GET", "/about")
    assert endpoint.auth.kind == "none"
    assert endpoint.auth.env_var == ""


def test_query_vs_body_params():
    spec = analyze(BEARER_HAR)
    get_jobs = _endpoint(spec, "GET", "/v1/jobs")
    assert get_jobs.query_params == ["page", "limit"]
    assert get_jobs.body_fields == []
    create = _endpoint(spec, "POST", "/v1/jobs")
    assert create.body_fields == ["title", "location", "salary"]
    assert create.body_types == {"title": "str", "location": "str",
                                 "salary": "int"}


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


def test_template_path_is_conservative():
    assert template_path("/v1/jobs/42") == "/v1/jobs/{id}"
    assert template_path("/v1/jobs/550e8400-e29b-41d4-a716-446655440000") == \
        "/v1/jobs/{id}"
    assert template_path("/archive/2024/report") == "/archive/2024/report"
    assert template_path("/api/v2/items") == "/api/v2/items"
    assert template_path("/release/1.2.3") == "/release/1.2.3"
    assert template_path("/archive/2024", confirm_ids={2}) == \
        "/archive/{id}"


def test_detect_auth_returns_primary():
    data = extract_requests(load_har(COOKIE_HAR))
    assert detect_auth(data[0]).kind == "cookie"
    assert detect_auth(data[1]).kind == "api_key"


def test_codegen_valid_python():
    for path in (BEARER_HAR, COOKIE_HAR, COMBINED_HAR):
        spec = analyze(path)
        compile(generate_client_code(spec), "api_client.py", "exec")
        compile(generate_example(spec), "example_usage.py", "exec")


def test_codegen_one_function_per_endpoint():
    spec = analyze(BEARER_HAR)
    code = generate_client_code(spec)
    for endpoint in spec.endpoints:
        assert f"def {function_name(endpoint)}(" in code
    defined = [line for line in code.splitlines()
               if line.startswith("def ") and not line.startswith("def _")]
    assert len(defined) == len(spec.endpoints)


def test_codegen_no_hardcoded_secrets():
    for har_path in (BEARER_HAR, COOKIE_HAR, COMBINED_HAR):
        spec = analyze(har_path)
        outputs = [generate_client_code(spec), generate_readme(spec),
                   generate_example(spec)]
        for output in outputs:
            for token in SECRET_TOKENS:
                assert token not in output, f"secret leaked: {token}"


def test_codegen_readme_and_example(tmp_path):
    spec = analyze(BEARER_HAR)
    written = generate_all(spec, tmp_path / "client")
    names = {p.name for p in written}
    assert names == {"api_client.py", "README.md", "example_usage.py"}
    readme = (tmp_path / "client" / "README.md").read_text(encoding="utf-8")
    assert "API_EXAMPLE_COM_BEARER_TOKEN" in readme
    assert "GET" in readme and "/v1/jobs" in readme
    assert "list_jobs(" in readme
    example = (tmp_path / "client" / "example_usage.py").read_text(
        encoding="utf-8")
    assert "import api_client" in example
    assert "list_jobs(" in example


# --- Capture contract -------------------------------------------------------

def test_capture_rejects_bad_url():
    with pytest.raises(ValueError):
        build_capture_command("fetch jobs", "not-a-url")
    with pytest.raises(ValueError):
        capture("fetch jobs", "ftp://example.com/jobs", "out.har")
    with pytest.raises(ValueError):
        capture("fetch jobs", "http://127.0.0.1/jobs", "out.har")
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


def test_capture_fails_cleanly_without_browser(tmp_path, monkeypatch):
    import sys

    import vektorbridge.security as security
    monkeypatch.setattr(security, "resolve_addresses",
                        lambda host, port=None: ["93.184.216.34"])
    # Deterministic regardless of a locally installed Playwright.
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    with pytest.raises(CaptureError, match="Playwright is not installed"):
        capture("fetch jobs", "https://api.example.com/v1/jobs",
                tmp_path / "capture.har",
                allowed_hosts={"api.example.com"})


def test_capture_authenticated_requires_approval(tmp_path):
    with pytest.raises(CaptureError, match="explicit approval"):
        capture("fetch jobs", "https://api.example.com/v1/jobs",
                tmp_path / "capture.har", authenticated=True,
                allowed_hosts={"api.example.com"})


def test_plan_goal_and_execute_multi_step():
    plan = plan_goal("search for boots and then read every next page",
                     "https://shop.example.com")
    actions = [step.action for step in plan]
    assert actions[0] == "goto"
    assert "fill" in actions and "press" in actions and "paginate" in actions

    class FakePage:
        def __init__(self):
            self.url = "about:blank"
            self.calls = []

        def goto(self, url, timeout=None):
            self.url = url
            self.calls.append(("goto", url))

        def fill(self, selector, value):
            self.url = self.url + "?q=" + value
            self.calls.append(("fill", selector, value))

        def press(self, selector, key):
            self.calls.append(("press", selector, key))

        def wait_for_load_state(self, state, timeout=None):
            self.calls.append(("load", state))

        def wait_for_timeout(self, ms):
            self.calls.append(("wait", ms))

        def click(self, selector, timeout=None):
            self.calls.append(("click", selector))

        def evaluate(self, script):
            self.calls.append(("eval", script))

    page = FakePage()
    evidence = []
    executed = execute_goal(page, plan, evidence)
    assert executed[0]["action"] == "goto"
    assert any(item["action"] == "fill" for item in executed)
    assert any(item["action"] == "paginate" and item.get("pages", 0) >= 1
               for item in executed)
    assert any("q=boots" in item["url"] for item in evidence)


# --- Skill file and package -------------------------------------------------

def test_skill_md_frontmatter():
    assert SKILL_MD.is_file()
    lines = SKILL_MD.read_text(encoding="utf-8").splitlines()
    assert len(lines) < 160, f"SKILL.md is {len(lines)} lines, cap is 160"
    assert lines[0].strip() == "---"
    frontmatter = "\n".join(lines[1:lines.index("---", 1)])
    assert "name: vektorbridge" in frontmatter
    assert "description:" in frontmatter


def test_package_imports():
    assert vektorbridge.__version__ == "0.2.0"
    for name in ("analyze", "load_har", "generate_client_code", "capture",
                 "build_capture_command", "ApiSpec", "Endpoint", "Registry",
                 "TargetPolicy", "verify_live", "rollback_client"):
        assert hasattr(vektorbridge, name), f"missing export: {name}"
    assert template_path("/a/1") == "/a/{id}"
