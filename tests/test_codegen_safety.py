"""Generated-code safety and runtime authorization tests (B-01, B-04, S-03)."""

import hashlib
import importlib.util
import json
import time
import urllib.error
from pathlib import Path

import pytest

from vektorbridge import analyze, generate_all, generate_client_code, \
    generate_example, generate_readme, static_check_client_code
from vektorbridge.codegen import CodegenError, GenerationError
from vektorbridge.models import ApiSpec, AuthInfo, Endpoint

FIXTURES = Path(__file__).parent / "fixtures"
BEARER_HAR = FIXTURES / "bearer_api.har"
COMBINED_HAR = FIXTURES / "combined_auth.har"


def approval_record(token, scope=("write", "destructive"), expires_in=3600):
    """Synthetic approval record shaped like the one the pipeline records."""
    return json.dumps({
        "approver": "Wallace",
        "scope": list(scope),
        "expires_at_epoch": int(time.time()) + expires_in,
        "token_sha256": hashlib.sha256(
            token.encode("utf-8")).hexdigest(),
    })


def _load_client(tmp_path, spec, name="api_client.py"):
    generate_all(spec, tmp_path / "client")
    path = tmp_path / "client" / name
    module_spec = importlib.util.spec_from_file_location(
        f"gen_client_{abs(hash(str(path)))}", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module


class FakeHeaders:
    def get_content_type(self):
        return "application/json"


class FakeResponse:
    def __init__(self, body=b"{}"):
        self.body = body
        self.headers = FakeHeaders()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    def __init__(self, responses=None, errors=None):
        self.calls = []
        self.responses = list(responses or [b"{}"])
        self.errors = list(errors or [])

    def open(self, request, timeout=None):
        self.calls.append(request)
        if self.errors:
            raise self.errors.pop(0)
        return FakeResponse(self.responses.pop(0))

    # The generated client's transport seam takes (request, timeout).
    __call__ = open


def _headers(request):
    return {key.lower(): value for key, value in request.header_items()}


# --- Hostile input ----------------------------------------------------------

def test_hostile_field_names_stay_inert():
    spec = ApiSpec(name="hostile", base_url="https://api.example.com", endpoints=[
        Endpoint(method="POST", path="/items", origin="https://api.example.com",
                 query_params=['q"\nheaders["X-Evil"]="1'],
                 body_fields=['x"; import os; os.system("id"); #',
                              "__import__("],
                 body_types={}),
    ])
    code = generate_client_code(spec)
    assert static_check_client_code(code)
    compile(code, "api_client.py", "exec")
    import ast
    tree = ast.parse(code)
    system_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "system"
    ]
    assert system_calls == []


def test_unsafe_header_name_rejected():
    spec = ApiSpec(name="hostile", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path="/items", origin="https://api.example.com",
                 auth_requirements=[AuthInfo(
                     kind="api_key", detail='x-api-key"\nX-Evil',
                     location="header", env_var="KEY")]),
    ])
    with pytest.raises(CodegenError):
        generate_client_code(spec)


def test_unsupported_method_rejected():
    spec = ApiSpec(name="x", base_url="https://api.example.com", endpoints=[
        Endpoint(method="TRACE", path="/items"),
    ])
    with pytest.raises(CodegenError):
        generate_client_code(spec)


@pytest.mark.parametrize("path", [
    '/items"; import os; #',
    '/items/{__import__}',
    '/items/\x00evil',
    'no-leading-slash',
])
def test_unsafe_path_rejected(path):
    spec = ApiSpec(name="x", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path=path),
    ])
    with pytest.raises(CodegenError):
        generate_client_code(spec)


def test_unsafe_base_url_rejected():
    spec = ApiSpec(name="x", base_url='https://api.example.com"', endpoints=[
        Endpoint(method="GET", path="/items"),
    ])
    with pytest.raises(CodegenError):
        generate_client_code(spec)


def test_static_checker_rejects_dangerous_code():
    with pytest.raises(CodegenError):
        static_check_client_code("import subprocess\n", "x.py")
    with pytest.raises(CodegenError):
        static_check_client_code("eval('1')\n", "x.py")
    with pytest.raises(CodegenError):
        static_check_client_code(
            "class X:\n    def f(self):\n        return self.__dict__\n",
            "x.py")


def test_hostile_har_still_generates_valid_python(tmp_path):
    har = {"log": {"entries": [{
        "request": {
            "method": "GET",
            "url": "https://api.example.com/items",
            "headers": [{"name": 'X-API-Key"\nX-Evil', "value": "k"}],
            "queryString": [{"name": 'q"\nheaders["X"]="1', "value": "v"}],
        },
        "response": {"status": 200, "content": {
            "mimeType": "application/json", "text": "{}"}},
    }]}}
    spec = analyze(har)
    code = generate_client_code(spec)
    assert static_check_client_code(code)
    import ast
    tree = ast.parse(code)
    assert not [n for n in ast.walk(tree)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "system"]


# --- Read-only default and approval gate ------------------------------------

def test_mutations_blocked_by_default(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    opener = FakeOpener()
    client._TRANSPORT = opener
    with pytest.raises(client.PermissionDenied):
        client.create_job(title="x")
    assert opener.calls == []


def test_mutation_allowed_after_explicit_activation(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "approval")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD",
                       approval_record("approval"))
    opener = FakeOpener([json.dumps({"id": 1}).encode()])
    client._TRANSPORT = opener
    result = client.create_job(title="Engineer", salary=90000)
    assert result == {"id": 1}
    assert len(opener.calls) == 1
    assert opener.calls[0].get_method() == "POST"
    assert b"Engineer" in opener.calls[0].data


def test_destructive_requires_separate_authorization(tmp_path, monkeypatch):
    spec = ApiSpec(name="del", base_url="https://api.example.com", endpoints=[
        Endpoint(method="DELETE", path="/items/{id}",
                 origin="https://api.example.com"),
    ])
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "approval")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD",
                       approval_record("approval"))
    opener = FakeOpener()
    client._TRANSPORT = opener
    with pytest.raises(client.PermissionDenied):
        client.delete_item_by_id(id="7")
    assert opener.calls == []
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_DESTRUCTIVE", "1")
    monkeypatch.setenv("VEKTORBRIDGE_DESTRUCTIVE_TOKEN", "approval")
    client.delete_item_by_id(id="7")
    assert len(opener.calls) == 1


# --- Credentials ------------------------------------------------------------

def test_missing_credentials_fail_before_network(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    monkeypatch.delenv("API_EXAMPLE_COM_BEARER_TOKEN", raising=False)
    opener = FakeOpener()
    client._TRANSPORT = opener
    with pytest.raises(client.MissingCredentialError):
        client.list_jobs()
    assert opener.calls == []


def test_query_api_key_sent_in_query_not_header(tmp_path, monkeypatch):
    spec = analyze(COMBINED_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    monkeypatch.setenv("API_EXAMPLE_COM_API_KEY", "ENVKEY")
    opener = FakeOpener([json.dumps([{"id": 1}]).encode()])
    client._TRANSPORT = opener
    client.list_items()
    request = opener.calls[0]
    assert "api_key=ENVKEY" in request.full_url
    assert "api_key" not in _headers(request)
    assert "x-api-key" not in _headers(request)


def test_combined_cookie_and_csrf_sent(tmp_path, monkeypatch):
    spec = analyze(COMBINED_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    monkeypatch.setenv("API_EXAMPLE_COM_COOKIE", "session=abc")
    monkeypatch.setenv("API_EXAMPLE_COM_CSRF_TOKEN", "csrf-abc")
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "approval")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD",
                       approval_record("approval"))
    opener = FakeOpener([json.dumps({"id": 2}).encode()])
    client._TRANSPORT = opener
    client.create_item(name="Widget", qty=3)
    headers = _headers(opener.calls[0])
    assert headers["cookie"] == "session=abc"
    assert headers["x-csrf-token"] == "csrf-abc"


def test_auth_failure_is_distinct(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    error = urllib.error.HTTPError("https://api.example.com", 401, "no",
                                   None, None)
    opener = FakeOpener(errors=[error])
    client._TRANSPORT = opener
    with pytest.raises(client.AuthenticationError):
        client.list_jobs()


# --- Retries (M-01) ---------------------------------------------------------

def test_idempotent_retry_then_success(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    client.RETRY_BACKOFF = 0
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    errors = [urllib.error.HTTPError("u", 500, "e", None, None),
              urllib.error.HTTPError("u", 500, "e", None, None)]
    opener = FakeOpener(responses=[json.dumps([]).encode()], errors=errors)
    client._TRANSPORT = opener
    assert client.list_jobs() == []
    assert len(opener.calls) == 3


def test_non_idempotent_not_retried(tmp_path, monkeypatch):
    spec = analyze(BEARER_HAR)
    client = _load_client(tmp_path, spec)
    client._validate_destination = lambda url: url
    client.RETRY_BACKOFF = 0
    monkeypatch.setenv("API_EXAMPLE_COM_BEARER_TOKEN", "tok")
    monkeypatch.setenv("VEKTORBRIDGE_ENABLE_WRITES", "1")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_TOKEN", "approval")
    monkeypatch.setenv("VEKTORBRIDGE_APPROVAL_RECORD",
                       approval_record("approval"))
    error = urllib.error.HTTPError("u", 500, "e", None, None)
    opener = FakeOpener(errors=[error])
    client._TRANSPORT = opener
    with pytest.raises(client.ApiError):
        client.create_job(title="x")
    assert len(opener.calls) == 1


# --- Examples (M-02) --------------------------------------------------------

def test_example_uses_typed_values(tmp_path):
    spec = ApiSpec(name="t", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path="/items", body_fields=["qty"],
                 body_types={"qty": "int"}),
    ])
    example = generate_example(spec)
    assert "qty=0" in example
    assert 'qty="example"' not in example
    compile(example, "example_usage.py", "exec")


def test_readme_supplies_required_path_arguments():
    spec = ApiSpec(name="t", base_url="https://api.example.com", endpoints=[
        Endpoint(method="GET", path="/v1/jobs/{id}"),
    ])
    readme = generate_readme(spec)
    assert "get_job_by_id(id=" in readme
    assert "example-id" in readme
