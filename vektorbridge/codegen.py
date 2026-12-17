"""Code generation: ApiSpec -> a typed, stdlib-only Python client.

The generator treats every captured field name as untrusted input:

* identifiers are mapped through a strict Python identifier policy;
* literal strings are serialised with ``repr`` and every header name is
  validated as an RFC 7230 token;
* methods and path templates are validated before generation;
* the finished module is compiled and AST-inspected, and Antivirus-scanned,
  before the artifacts become eligible for verification.

Generated clients are read-only by default. Mutating operations require an
explicit runtime activation plus an approval token, and destructive methods
need their own token (B-04). Credentials are read from environment variables
and a missing variable fails before any network call (S-03).
"""

from __future__ import annotations

import ast
import hashlib
import json
import keyword
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

from . import security
from .artifacts import ArtifactState, set_state, utc_now, write_manifest
from .models import RISK_READ, risk_for_method

__all__ = ["CodegenError", "GenerationError", "function_name",
           "generate_client_code", "generate_readme", "generate_example",
           "generate_all", "static_check_client_code"]

_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Any brace-delimited segment is a placeholder, including names like
# ``{id-name}`` that are not Python identifiers. Left un-matched, such a
# segment was emitted into the request path verbatim (VB-18).
_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
_PLACEHOLDER_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~%/\-{}$]*$")
_ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
_ALLOWED_IMPORT_ROOTS = {
    "__future__", "json", "os", "urllib", "socket", "ipaddress", "time",
    "logging", "hashlib", "http", "io", "ssl",
}
_BANNED_CALLS = {"exec", "eval", "compile", "__import__", "open", "input"}
_PY_KEYWORDS = set(keyword.kwlist) | set(getattr(keyword, "softkwlist", []))


class CodegenError(Exception):
    """The spec cannot be turned into safe, valid Python."""


class GenerationError(CodegenError):
    """Generation failed at a gate (static check or Antivirus)."""


def _safe_identifier(raw, fallback="value"):
    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", str(raw))
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    if not cleaned:
        cleaned = fallback
    if cleaned[0].isdigit():
        cleaned = "_" + cleaned
    if cleaned in _PY_KEYWORDS:
        cleaned += "_"
    return cleaned


def _py_str(value):
    return repr(str(value))


def _safe_title(name, fallback="api"):
    """A single-line, quote-free title for docstrings and README (VB-17).

    ``spec.name`` comes from analysis of captured traffic, so it is untrusted
    text. Embedded in a ``\"\"\"`` docstring it could terminate the string and
    inject code, so every quote, newline, and control character is removed
    before the title is emitted.
    """
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(name or ""))
    # Keep only characters that can never open/close a string, call, or
    # statement; anything else is display noise for a title anyway.
    text = re.sub(r"[^A-Za-z0-9 ._:/-]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip(" .;:'\"-")
    return (text[:120] or fallback)


def _validate_header_name(name):
    if not _HEADER_TOKEN_RE.match(str(name)):
        raise CodegenError(f"unsafe header name rejected: {name!r}")
    return str(name)


def _validate_base_url(url):
    parsed = urlparse(str(url))
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise CodegenError(f"base URL must be http(s) with a host: {url!r}")
    if any(token in str(url) for token in ('"', "'", "\\", "\n", "\r",
                                           "\x00")):
        raise CodegenError(f"base URL contains unsafe characters: {url!r}")
    return str(url)


def _validate_endpoint(endpoint):
    method = str(endpoint.method).upper()
    if method not in _ALLOWED_METHODS:
        raise CodegenError(f"unsupported method rejected: {endpoint.method!r}")
    path = str(endpoint.path)
    if not path.startswith("/") or not _SAFE_PATH_RE.match(path):
        raise CodegenError(f"unsafe path template rejected: {path!r}")
    for name in _PLACEHOLDER_RE.findall(path):
        if not _PLACEHOLDER_NAME_RE.match(name):
            raise CodegenError(f"unsafe path placeholder rejected: {name!r}")
        ident = _safe_identifier(name, fallback="")
        if (not ident or not ident.isidentifier() or ident in _PY_KEYWORDS
                or ident.startswith("_") or ident.endswith("_")):
            raise CodegenError(f"unsafe path placeholder rejected: {name!r}")
    return method, path


def _singular(word):
    if len(word) > 1 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def function_name(endpoint):
    """Deterministic, valid function name from method + path template."""
    segments = [s for s in endpoint.path.split("/") if s and s != "{id}"]
    resource = segments[-1] if segments else "root"
    resource = _safe_identifier(resource.lower(), fallback="root")
    has_id = endpoint.path.rstrip("/").endswith("{id}")
    method = endpoint.method.upper()
    if method == "GET":
        return f"get_{_singular(resource)}_by_id" if has_id else f"list_{resource}"
    if method == "HEAD":
        return f"head_{_singular(resource)}_by_id" if has_id else f"head_{resource}"
    if method == "OPTIONS":
        return (f"options_{_singular(resource)}_by_id" if has_id
                else f"options_{resource}")
    if method == "POST":
        return f"create_{_singular(resource)}"
    if method in ("PUT", "PATCH"):
        return (f"update_{_singular(resource)}_by_id" if has_id
                else f"update_{_singular(resource)}")
    if method == "DELETE":
        return (f"delete_{_singular(resource)}_by_id" if has_id
                else f"delete_{_singular(resource)}")
    verb = _safe_identifier(method.lower(), fallback="call")
    return f"{verb}_{_singular(resource)}_by_id" if has_id else f"{verb}_{resource}"


def _unique_names(endpoints):
    seen = {}
    names = []
    for endpoint in endpoints:
        base = function_name(endpoint)
        count = seen.get(base, 0)
        seen[base] = count + 1
        names.append(base if count == 0 else f"{base}_{count + 1}")
    return names


def _param_plan(endpoint):
    """Map every captured parameter to a unique, safe Python identifier."""
    used = set()

    def claim(raw, fallback):
        base = _safe_identifier(raw, fallback)
        name = base
        counter = 2
        while name in used:
            name = f"{base}_{counter}"
            counter += 1
        used.add(name)
        return name

    path_raw = _PLACEHOLDER_RE.findall(endpoint.path)
    path = [(raw, claim(raw, "id"), "str") for raw in path_raw]
    query = [(raw, claim(raw, "query"), "str") for raw in endpoint.query_params]
    body = [(raw, claim(raw, "field"),
             endpoint.body_types.get(raw, "str") if endpoint.body_types else "str")
            for raw in endpoint.body_fields]
    return path, query, body


def _signature(path, query, body):
    parts = [f"{name}: {type_name}" for _raw, name, type_name in path]
    parts += [f"{name}: {type_name} | None = None"
              for _raw, name, type_name in query]
    parts += [f"{name}: {type_name} | None = None"
              for _raw, name, type_name in body]
    return ", ".join(parts)


def _auth_header_lines(endpoint, indent="    "):
    lines = []
    for requirement in endpoint.auth_requirements or ():
        if requirement.kind == "none" or not requirement.env_var:
            continue
        env = _py_str(requirement.env_var)
        if requirement.location == "query":
            continue
        if requirement.kind == "bearer":
            header = _validate_header_name(requirement.detail or "Authorization")
            lines.append(f'{indent}headers[{_py_str(header)}] = '
                         f'"Bearer " + _require_env({env})')
        elif requirement.kind == "basic":
            header = _validate_header_name(requirement.detail or "Authorization")
            lines.append(f'{indent}headers[{_py_str(header)}] = '
                         f'"Basic " + _require_env({env})')
        elif requirement.kind == "api_key":
            header = _validate_header_name(requirement.detail or "X-API-Key")
            lines.append(f'{indent}headers[{_py_str(header)}] = '
                         f"_require_env({env})")
        elif requirement.kind == "csrf":
            header = _validate_header_name(requirement.detail or "X-CSRF-Token")
            lines.append(f'{indent}headers[{_py_str(header)}] = '
                         f"_require_env({env})")
        elif requirement.kind == "cookie":
            lines.append(f'{indent}headers["Cookie"] = _require_env({env})')
    return lines


def _query_auth_lines(endpoint, indent="    "):
    lines = []
    for requirement in endpoint.auth_requirements or ():
        if requirement.location != "query" or requirement.kind == "none" \
                or not requirement.env_var:
            continue
        name = _py_str(requirement.detail)
        lines.append(f"{indent}query[{name}] = _require_env("
                     f"{_py_str(requirement.env_var)})")
    return lines


def _function_code(endpoint, name):
    method, path = _validate_endpoint(endpoint)
    risk = risk_for_method(method)
    path_params, query_params, body_params = _param_plan(endpoint)
    lines = []
    lines.append(f"def {name}({_signature(path_params, query_params, body_params)}) "
                 "-> dict | list | str:")
    lines.append(f'    """{method} {path}."""')
    lines.append(f"    path = {_py_str(path)}")
    for raw, ident, _type_name in path_params:
        lines.append(f"    path = path.replace({_py_str('{' + raw + '}')}, "
                     f"urllib.parse.quote(str({ident}), safe=''))")
    lines.append('    if "{" in path or "}" in path:')
    lines.append('        raise ValueError('
                 'f"unsubstituted path placeholder: {path!r}")')
    lines.append('    headers = {"Accept": "application/json"}')
    lines.extend(_auth_header_lines(endpoint))
    if query_params or _query_auth_lines(endpoint):
        lines.append("    query = {")
        for raw, ident, _type_name in query_params:
            lines.append(f"        {_py_str(raw)}: {ident},")
        lines.append("    }")
        lines.extend(_query_auth_lines(endpoint))
        lines.append("    query = {k: v for k, v in query.items() "
                     "if v is not None}")
    else:
        lines.append("    query = None")
    if body_params:
        lines.append("    body = {")
        for raw, ident, _type_name in body_params:
            lines.append(f"        {_py_str(raw)}: {ident},")
        lines.append("    }")
        lines.append("    body = {k: v for k, v in body.items() "
                     "if v is not None}")
    else:
        lines.append("    body = None")
    lines.append(f'    return _request({_py_str(method)}, path, query=query, '
                 "json_body=body, headers=headers, "
                 f"origin={_py_str(endpoint.origin or '')}, risk={_py_str(risk)})")
    lines.append("")
    lines.append("")
    return "\n".join(lines)


def _preamble(spec, read_only):
    all_origins = list(spec.origins or [])
    if spec.base_url and spec.base_url not in all_origins:
        all_origins.insert(0, spec.base_url)
    all_origins = [_validate_base_url(o) for o in all_origins]
    base_url = _validate_base_url(spec.base_url) if spec.base_url else (
        all_origins[0] if all_origins else "https://invalid.example")
    hosts = sorted({urlparse(o).hostname for o in all_origins
                    if urlparse(o).hostname})
    secure_hosts = sorted({urlparse(o).hostname for o in all_origins
                           if urlparse(o).hostname
                           and urlparse(o).scheme.lower() == "https"})
    origins_literal = ",\n".join(
        f"    {_py_str(origin)}: {_py_str(origin)}" for origin in all_origins)
    hosts_literal = ", ".join(_py_str(h) for h in hosts)
    secure_hosts_literal = ", ".join(_py_str(h) for h in secure_hosts)
    forbidden_literal = "\n".join(
        f"    {_py_str(network)}," for network in security.FORBIDDEN_NETWORKS)
    lines = [
        f'"""Generated API client for {_safe_title(spec.name)}.',
        "",
        f"Base URL: {base_url}",
        "",
        "Generated by VektorBridge from captured traffic. Secrets are read",
        "from environment variables at call time; nothing secret is",
        "hardcoded. Read-only unless explicitly activated.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "import hashlib",
        "import http.client",
        "import io",
        "import ipaddress",
        "import json",
        "import logging",
        "import os",
        "import socket",
        "import ssl",
        "import time",
        "import urllib.error",
        "import urllib.parse",
        "import urllib.request",
        "",
        "",
        f"READ_ONLY = {'True' if read_only else 'False'}",
        f"BASE_URL = {_py_str(base_url)}",
        "BASE_URLS = {",
        origins_literal,
        "}",
        f"ALLOWED_HOSTS = {{{hosts_literal}}}",
        f"SECURE_HOSTS = {{{secure_hosts_literal}}}",
        "MAX_RETRIES = 2",
        "RETRY_BACKOFF = 1.0",
        "TIMEOUT = 30",
        "",
        "",
        "FORBIDDEN_NETWORKS = (",
        forbidden_literal,
        ")",
        "_FORBIDDEN = tuple(ipaddress.ip_network(n) for n in FORBIDDEN_NETWORKS)",
        "",
        "",
        "class ApiError(RuntimeError):",
        '    """The target returned an error or the request failed."""',
        "",
        "",
        "class AuthenticationError(ApiError):",
        '    """Authentication was rejected; the credential may have expired."""',
        "",
        "",
        "class MissingCredentialError(ApiError):",
        '    """A required credential is not set; no request was sent."""',
        "",
        "",
        "class PermissionDenied(ApiError):",
        '    """A mutating operation was not approved."""',
        "",
        "",
        "class ForbiddenDestination(ApiError):",
        '    """The request would leave the approved public destinations."""',
        "",
        "",
        "def _require_env(name):",
        '    """Return a required credential or fail before any network call."""',
        "    value = os.environ.get(name)",
        "    if not value:",
        "        raise MissingCredentialError(",
        '            f"required credential {name} is not set; refusing to send a request")',
        "    return value",
        "",
        "",
        "def _is_forbidden_ip(address):",
        "    try:",
        '        ip = ipaddress.ip_address(str(address).split("%", 1)[0])',
        "    except ValueError:",
        "        return True",
        "    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:",
        "        ip = ip.ipv4_mapped",
        "    for network in _FORBIDDEN:",
        "        if ip in network:",
        "            return True",
        "    return bool(ip.is_private or ip.is_loopback or ip.is_link_local",
        "                or ip.is_reserved or ip.is_multicast",
        "                or ip.is_unspecified or not ip.is_global)",
        "",
        "",
        "def _validate_destination(url):",
        '    """Revalidate every navigation, including redirects (B-03, A-2)."""',
        "    parsed = urllib.parse.urlparse(url)",
        "    if parsed.scheme not in ('http', 'https'):",
        "        raise ForbiddenDestination(",
        '            f"unsupported scheme: {parsed.scheme!r}")',
        "    if parsed.username or parsed.password:",
        '        raise ForbiddenDestination("URL must not contain credentials")',
        "    host = (parsed.hostname or '').lower()",
        "    if not host or host not in ALLOWED_HOSTS:",
        "        raise ForbiddenDestination(",
        '            f"host {host!r} is not in the approved allowlist")',
        "    if host in SECURE_HOSTS and parsed.scheme != 'https':",
        "        raise ForbiddenDestination(",
        '            f"refusing to downgrade {host!r} to {parsed.scheme!r}")',
        "    port = parsed.port or (443 if parsed.scheme == 'https' else 80)",
        "    try:",
        "        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)",
        "    except OSError as exc:",
        '        raise ForbiddenDestination(f"cannot resolve {host!r}: {exc}") from exc',
        "    for info in infos:",
        "        if _is_forbidden_ip(info[4][0]):",
        "            raise ForbiddenDestination(",
        '                f"host {host!r} resolves to a forbidden address")',
        "    return url",
        "",
        "",
        "def _pin(host, port):",
        '    """Resolve once and return an address that passed the IP checks (VB-15).',
        "",
        "    The returned value is a literal address. The socket is opened to",
        "    that address, so a second DNS answer cannot move the connection to",
        "    a different host after validation.",
        '    """',
        "    try:",
        "        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)",
        "    except OSError as exc:",
        '        raise ForbiddenDestination(f"cannot resolve {host!r}: {exc}") from exc',
        "    for info in infos:",
        "        address = str(info[4][0])",
        "        if not _is_forbidden_ip(address):",
        "            return address",
        '    raise ForbiddenDestination(f"host {host!r} has no permitted address")',
        "",
        "",
        "def _send_pinned(address, host, port, parsed, method, data, headers,",
        "                 timeout):",
        '    """Send to a pinned address, keeping SNI/Host as the real hostname."""',
        "    sock = socket.create_connection((address, port), timeout=timeout)",
        "    try:",
        "        if parsed.scheme == 'https':",
        "            sock = ssl.create_default_context().wrap_socket(",
        "                sock, server_hostname=host)",
        "        connection = http.client.HTTPConnection(host, port,",
        "                                                timeout=timeout)",
        "        connection.sock = sock",
        "        request_headers = dict(headers or {})",
        "        request_headers.setdefault('Host', host)",
        "        target = parsed.path or '/'",
        "        if parsed.query:",
        "            target += '?' + parsed.query",
        "        connection.request(method, target, body=data,",
        "                           headers=request_headers)",
        "        response = connection.getresponse()",
        "        return (response.status, response.reason, response.headers,",
        "                response.read())",
        "    finally:",
        "        try:",
        "            sock.close()",
        "        except OSError:",
        "            pass",
        "",
        "",
        "class _Response:",
        '    """Minimal response object for the pinned transport."""',
        "",
        "    def __init__(self, status, headers, body, url):",
        "        self.status = status",
        "        self.headers = headers",
        "        self.url = url",
        "        self._body = body",
        "",
        "    def read(self):",
        "        return self._body",
        "",
        "    def getcode(self):",
        "        return self.status",
        "",
        "    def __enter__(self):",
        "        return self",
        "",
        "    def __exit__(self, *exc):",
        "        return False",
        "",
        "",
        "def _transport(request, timeout=TIMEOUT):",
        '    """Send one request over a connection pinned to a validated address.',
        "",
        "    Every hop is validated, then the address the socket actually",
        "    connects to is the address that was validated (VB-15, A-2),",
        "    so a DNS change between check and connect cannot redirect it.",
        '    """',
        "    url = request.full_url",
        "    method = request.get_method()",
        "    data = request.data",
        "    headers = dict(request.header_items())",
        "    status, reason, response_headers, body = 0, '', {}, b''",
        "    for _hop in range(5):",
        "        _validate_destination(url)",
        "        parsed = urllib.parse.urlparse(url)",
        "        host = (parsed.hostname or '').lower()",
        "        port = parsed.port or (443 if parsed.scheme == 'https' else 80)",
        "        address = _pin(host, port)",
        "        status, reason, response_headers, body = _send_pinned(",
        "            address, host, port, parsed, method, data, headers, timeout)",
        "        location = response_headers.get('Location') if status in (",
        "            301, 302, 303, 307, 308) else None",
        "        if not location:",
        "            break",
        "        url = urllib.parse.urljoin(url, location)",
        "        if status == 303 or (status in (301, 302) and method == 'POST'):",
        "            method, data = 'GET', None",
        "    if status >= 400:",
        "        raise urllib.error.HTTPError(url, status, reason or 'error',",
        "                                     response_headers, io.BytesIO(body))",
        "    return _Response(status, response_headers, body, url)",
        "",
        "",
        "_TRANSPORT = _transport",
        "",
        "",
        "def _approval_record():",
        '    """The approval record produced by the approval stage (VB-08)."""',
        "    raw = os.environ.get('VEKTORBRIDGE_APPROVAL_RECORD')",
        "    if not raw:",
        "        return {}",
        "    try:",
        "        data = json.loads(raw)",
        "    except ValueError:",
        "        return {}",
        "    return data if isinstance(data, dict) else {}",
        "",
        "",
        "def _require_approval(token_var, risk):",
        '    """Bind the token to the recorded value, scope, and expiry."""',
        "    token = os.environ.get(token_var)",
        "    if not token:",
        "        raise PermissionDenied(",
        '            f"missing {token_var}; mutating operation not approved")',
        "    record = _approval_record()",
        "    if not record:",
        "        raise PermissionDenied(",
        '            "no approval record is present; run the approval stage")',
        "    scope = record.get('scope') or []",
        "    if not isinstance(scope, list) or risk not in scope:",
        "        raise PermissionDenied(",
        '            f"approval does not cover {risk} operations")',
        "    try:",
        "        expires = float(record.get('expires_at_epoch') or 0)",
        "    except (TypeError, ValueError):",
        "        expires = 0.0",
        "    if expires <= time.time():",
        '        raise PermissionDenied("approval has expired; approve again")',
        "    digest = hashlib.sha256(token.encode('utf-8')).hexdigest()",
        "    if digest != record.get('token_sha256'):",
        "        raise PermissionDenied(",
        '            "token does not match the recorded approval")',
        "",
        "",
        "def _authorize(method, path, risk):",
        '    """Enforce read-only default and approval gates (B-04, VB-08)."""',
        "    if risk == 'read':",
        "        return",
        "    if READ_ONLY and os.environ.get('VEKTORBRIDGE_ENABLE_WRITES') != '1':",
        "        raise PermissionDenied(",
        '            "generated client is read-only; set "',
        '            "VEKTORBRIDGE_ENABLE_WRITES=1 only after approval")',
        "    if risk == 'destructive' and os.environ.get(",
        "            'VEKTORBRIDGE_ENABLE_DESTRUCTIVE') != '1':",
        "        raise PermissionDenied(",
        '            "destructive operations need separate authorization")',
        "    token_var = ('VEKTORBRIDGE_DESTRUCTIVE_TOKEN'",
        "                 if risk == 'destructive'",
        "                 else 'VEKTORBRIDGE_APPROVAL_TOKEN')",
        "    _require_approval(token_var, risk)",
        "    logging.getLogger('vektorbridge.client').info(",
        '        "approved operation method=%s path=%s risk=%s", method, path, risk)',
        "",
        "",
        "def _request(method, path, query=None, json_body=None, headers=None,",
        "             origin=None, risk='read', timeout=TIMEOUT):",
        '    """Send one request; retries only idempotent methods (M-01)."""',
        "    _authorize(method, path, risk)",
        "    base = origin or BASE_URL",
        "    url = base.rstrip('/') + path",
        "    if query:",
        "        url += '?' + urllib.parse.urlencode(query)",
        "    _validate_destination(url)",
        "    data = None",
        "    request_headers = dict(headers or {})",
        "    if json_body is not None:",
        "        data = json.dumps(json_body).encode('utf-8')",
        "        request_headers['Content-Type'] = 'application/json'",
        "    attempts = MAX_RETRIES if method.upper() in (",
        "        'GET', 'HEAD', 'OPTIONS') else 0",
        "    last_error = None",
        "    for attempt in range(attempts + 1):",
        "        req = urllib.request.Request(url, data=data,",
        "                                     headers=request_headers,",
        "                                     method=method)",
        "        try:",
        "            with _TRANSPORT(req, timeout) as resp:",
        "                raw = resp.read().decode('utf-8', errors='replace')",
        "                content_type = resp.headers.get_content_type()",
        "            break",
        "        except urllib.error.HTTPError as exc:",
        "            if exc.code in (401, 403):",
        "                raise AuthenticationError(",
        '                    f"authentication failed for {method} {path}: HTTP {exc.code}") from exc',
        "            transient = exc.code == 429 or 500 <= exc.code < 600",
        "            last_error = exc",
        "            if attempt < attempts and transient:",
        "                time.sleep(RETRY_BACKOFF * (2 ** attempt))",
        "                _validate_destination(url)",
        "                continue",
        "            raise ApiError(",
        '                f"request failed: {method} {path} -> HTTP {exc.code}") from exc',
        "        except urllib.error.URLError as exc:",
        "            last_error = exc",
        "            if attempt < attempts:",
        "                time.sleep(RETRY_BACKOFF * (2 ** attempt))",
        "                _validate_destination(url)",
        "                continue",
        "            raise ApiError(",
        '                f"request failed: {method} {path} -> {exc}") from exc',
        "        except OSError as exc:",
        "            # socket/ssl errors are not URLError subclasses; folding them",
        "            # in keeps one predictable failure type for callers.",
        "            last_error = exc",
        "            if attempt < attempts:",
        "                time.sleep(RETRY_BACKOFF * (2 ** attempt))",
        "                _validate_destination(url)",
        "                continue",
        "            raise ApiError(",
        '                f"request failed: {method} {path} -> {exc}") from exc',
        "    else:",
        "        raise ApiError(f'request failed: {method} {path} -> {last_error}')",
        "    if content_type == 'application/json' and raw.strip():",
        "        return json.loads(raw)",
        "    return raw",
        "",
        "",
    ]
    return "\n".join(lines)


def generate_client_code(spec, read_only=True):
    """Generate the full client module source for an ApiSpec."""
    if not spec.endpoints:
        raise CodegenError("spec has no endpoints to generate")
    lines = [_preamble(spec, read_only)]
    names = _unique_names(spec.endpoints)
    for endpoint, name in zip(spec.endpoints, names):
        lines.append(_function_code(endpoint, name))
    return "".join(lines)


def static_check_client_code(code, filename="api_client.py"):
    """Compile and AST-inspect generated source. Returns True or raises."""
    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as exc:
        raise CodegenError(f"generated code does not compile: {exc}") from None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in _ALLOWED_IMPORT_ROOTS:
                    raise CodegenError(f"unexpected import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in _ALLOWED_IMPORT_ROOTS:
                raise CodegenError(f"unexpected import from: {node.module}")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BANNED_CALLS:
                raise CodegenError(f"banned call in generated code: {node.func.id}")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                raise CodegenError(f"dunder attribute in generated code: {node.attr}")
    # Compile to bytecode as a second, independent check. ``compile`` can
    # raise on source ``ast.parse`` accepts (and vice versa), so both errors
    # are converted rather than escaping as raw SyntaxError (VB-16).
    try:
        compile(code, filename, "exec")
    except (SyntaxError, ValueError) as exc:
        raise CodegenError(f"generated code does not compile: {exc}") from None
    return True


def _env_vars(spec):
    vars_ = []
    for endpoint in spec.endpoints:
        for requirement in endpoint.auth_requirements or ():
            if requirement.env_var and requirement.env_var not in vars_:
                vars_.append(requirement.env_var)
    return sorted(vars_)


def _first_read_endpoint(spec):
    for endpoint in spec.endpoints:
        if risk_for_method(endpoint.method) == RISK_READ:
            return endpoint
    return None


def _example_args(endpoint):
    """Example arguments built from the same unique plan as the client (A-4).

    Reusing ``_param_plan`` guarantees the example never emits duplicate
    keyword arguments when a path parameter and a query/body field sanitise to
    the same identifier.
    """
    path_params, query_params, body_params = _param_plan(endpoint)
    args = []
    for _raw, ident, _type_name in path_params:
        args.append(f"{ident}={_py_str('example-id')}")
    for _raw, ident, _type_name in query_params:
        args.append(f"{ident}={_py_str('example')}")
    for _raw, ident, type_name in body_params:
        value = {"int": "0", "float": "0.0", "bool": "False",
                 "list": "[]", "dict": "{}"}.get(type_name, _py_str("example"))
        args.append(f"{ident}={value}")
    return args


def generate_readme(spec):
    """Generate a README with a valid, signature-correct usage example."""
    first = _first_read_endpoint(spec)
    names = _unique_names(spec.endpoints)
    lines = [
        f"# {_safe_title(spec.name)} — API client",
        "",
        f"Base URL: `{spec.base_url}`",
        "",
        "Generated by VektorBridge from captured traffic. Stdlib only — no "
        "dependencies.",
        "",
        "## Read-only by default",
        "",
        "Read operations run normally. Mutating operations are blocked unless "
        "the client is explicitly activated with `VEKTORBRIDGE_ENABLE_WRITES=1` "
        "and an approval token is present. Destructive operations also need "
        "`VEKTORBRIDGE_ENABLE_DESTRUCTIVE=1` and "
        "`VEKTORBRIDGE_DESTRUCTIVE_TOKEN`. Approval must come from Aegis.",
        "",
        "## Authentication",
        "",
        "Secrets are read from environment variables at call time. Set every "
        "required variable before calling the client; a missing value raises "
        "before any request is sent.",
        "",
    ]
    env_vars = _env_vars(spec)
    if env_vars:
        lines.extend(f"- `{var}`" for var in env_vars)
    else:
        lines.append("No authentication observed — no variables needed.")
    lines.extend([
        "",
        "## Endpoints",
        "",
        "| Method | Origin | Path | Risk | Function |",
        "| --- | --- | --- | --- | --- |",
    ])
    for endpoint, name in zip(spec.endpoints, names):
        lines.append(
            f"| {endpoint.method} | `{endpoint.origin or spec.base_url}` | "
            f"`{endpoint.path}` | {risk_for_method(endpoint.method)} | `{name}` |")
    lines.extend(["", "## Usage", "", "```python", "import api_client", ""])
    if first is not None:
        index = spec.endpoints.index(first)
        call = f"api_client.{names[index]}({', '.join(_example_args(first))})"
        lines.append(f"result = {call}")
        lines.append("print(result)")
    else:
        lines.append("# No read-only endpoint was captured; mutating calls")
        lines.append("# require explicit Aegis approval.")
    lines.extend([
        "```",
        "",
        "## Verification",
        "",
        "This client is untrusted until it is verified live: run it against "
        "the real site and confirm it returns real data. A 200 status alone "
        "proves nothing.",
        "",
    ])
    return "\n".join(lines)


def generate_example(spec):
    """Generate an example script using the real signatures and types."""
    lines = [
        '"""Example usage of the generated api_client.',
        "",
        "Set the authentication environment variables listed in",
        "README.md first. Mutating calls are skipped: the client is read-only",
        "until an approved activation turns them on.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "import api_client",
        "",
        "",
        "def main():",
    ]
    names = _unique_names(spec.endpoints)
    wrote = False
    for endpoint, name in zip(spec.endpoints, names):
        if risk_for_method(endpoint.method) != RISK_READ:
            lines.append(f"    # skipped (requires approval): {name}")
            continue
        args = ", ".join(_example_args(endpoint))
        lines.append(f"    print(api_client.{name}({args}))")
        wrote = True
    if not wrote:
        lines.append("    # No read-only endpoints were captured.")
        lines.append("    pass")
    lines.extend(["", "", 'if __name__ == "__main__":', "    main()", ""])
    return "\n".join(lines)


def _hash_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _known_good_copy(out, parent):
    versions = parent / f"{out.name}.versions"
    versions.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    target = versions / stamp
    counter = 2
    while target.exists():
        target = versions / f"{stamp}-{counter}"
        counter += 1
    shutil.copytree(out, target)
    _prune_versions(versions)
    return target


def _keep_versions():
    """How many known-good copies to retain (VB-22)."""
    try:
        keep = int(os.environ.get("VEKTORBRIDGE_KEEP_VERSIONS", "5"))
    except ValueError:
        keep = 5
    return max(1, keep)


def _prune_versions(versions):
    """Delete the oldest known-good copies beyond the retention count (VB-22).

    Without this, every regeneration adds a full copy of the client and the
    directory grows without limit.
    """
    keep = _keep_versions()
    entries = sorted((path for path in Path(versions).iterdir()
                      if path.is_dir()), key=lambda path: path.name)
    for stale in entries[:-keep]:
        shutil.rmtree(stale, ignore_errors=True)


def recover_interrupted_generation(out_dir):
    """Restore a live directory left behind by a crash mid-swap (VB-20).

    The swap is two renames: live -> ``.<name>.old``, then staging -> live. A
    crash between them leaves the live path missing and the previous version
    under the backup name. This puts it back before anything else runs, so the
    artifact is never silently lost.
    """
    out = Path(out_dir)
    stale = out.parent / f".{out.name}.old"
    if not stale.exists():
        return None
    if out.exists():
        shutil.rmtree(stale, ignore_errors=True)
        return None
    os.replace(stale, out)
    return out


def generate_all(spec, out_dir, read_only=True, scan=True):
    """Generate artifacts transactionally with staging, rollback, and gates.

    Returns the list of written paths. The previous known-good directory is
    always preserved under ``<name>.versions/``; a failure restores it (S-05).
    Artifacts move GENERATED -> STATIC_CHECKED here; live verification and
    approval remain explicit later stages (S-04).

    Antivirus scanning may not be skipped (A-1): an unscanned artifact could
    otherwise reach ``STATIC_CHECKED`` and be approved and activated with a
    false "clean" claim.
    """
    if not scan:
        raise GenerationError(
            "antivirus scanning cannot be skipped: an unscanned artifact may "
            "never advance to STATIC_CHECKED")
    out = Path(out_dir)
    parent = out.parent
    parent.mkdir(parents=True, exist_ok=True)
    recover_interrupted_generation(out)
    content = {
        "api_client.py": generate_client_code(spec, read_only=read_only),
        "README.md": generate_readme(spec),
        "example_usage.py": generate_example(spec),
    }
    static_check_client_code(content["api_client.py"], filename="api_client.py")
    try:
        compile(content["example_usage.py"], "example_usage.py", "exec")
    except (SyntaxError, ValueError) as exc:
        raise GenerationError(
            f"generated example does not compile: {exc}") from None

    staging = Path(tempfile.mkdtemp(prefix=f".{out.name}.staging-",
                                    dir=str(parent)))
    backup = None
    try:
        for name, text in content.items():
            security.secure_write_text(staging / name, text, mode=0o644)
        scanner_evidence = []
        if scan:
            # Scan every generated artifact itself (not just the spec).
            # Only a real-engine "clean" advances (Big Chat P1): limited /
            # unavailable block here and the artifact never reaches
            # STATIC_CHECKED. Positive findings are quarantined.
            for name in content:
                result = security.scan_file(staging / name)
                evidence = result.evidence()
                evidence["file"] = name
                scanner_evidence.append(evidence)
                if result.blocked:
                    if result.status in ("infected", "suspicious"):
                        target = security.quarantine(
                            staging / name, parent / "quarantine")
                        raise GenerationError(
                            f"Antivirus blocked {name}: {result.status} "
                            f"({result.scanner}); moved to {target}")
                    raise GenerationError(
                        f"Antivirus clearance required for {name}: "
                        f"{result.status} ({result.scanner}) is not a real "
                        f"antivirus verdict; install/update ClamAV. "
                        f"{result.detail}")
        manifest = {
            "state": ArtifactState.GENERATED.value,
            "version": utc_now(),
            "files": {name: _hash_text(text) for name, text in content.items()},
            "origins": list(spec.origins or [spec.base_url]),
            "scanner": scanner_evidence,
            "history": [{"state": ArtifactState.GENERATED.value,
                         "at": utc_now()}],
        }
        write_manifest(staging, manifest)
        scanners = sorted({item["scanner"] for item in scanner_evidence})
        statuses = sorted({item["status"] for item in scanner_evidence})
        # Reaching here means every artifact got a real-engine "clean"
        # (anything else raised above), so the scanned claim is earned.
        assert statuses == ["clean"], statuses
        verdict = "av-scanned(" + ",".join(scanners) + ")"
        set_state(staging, ArtifactState.STATIC_CHECKED,
                  static_checked_at=utc_now(),
                  static_check="compiled+ast-inspected+" + verdict)

        if out.exists():
            backup = _known_good_copy(out, parent)
            old = parent / f".{out.name}.old"
        else:
            old = None
        if old is not None:
            os.replace(out, old)
        try:
            os.replace(staging, out)
        except BaseException:
            if old is not None and old.exists() and not out.exists():
                os.replace(old, out)
            raise
        if old is not None and old.exists():
            shutil.rmtree(old, ignore_errors=True)
        return [out / name for name in content]
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
