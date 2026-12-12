"""HAR parsing and analysis.

Reads an HTTP Archive (HAR) file — the recording a browser makes of a site's
network traffic — and turns it into a deduplicated list of API endpoints with
their auth patterns. Only shapes are kept: parameter names, auth kinds, and
redacted response examples. Captured secret *values* are never stored on the
spec; auth is recorded as a kind plus the environment variable that will hold
it.

The analyzer keeps the full origin for every endpoint (S-01), records every
auth requirement instead of collapsing to the strongest one (S-02), and only
turns a numeric path segment into ``{id}`` under a conservative policy (M-03).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .models import ApiSpec, AuthInfo, Endpoint, risk_for_method
from .security import _redact_mapping

__all__ = ["HarRequest", "load_har", "extract_requests", "dedupe_endpoints",
           "detect_auth", "detect_auth_requirements", "template_path",
           "infer_id_positions", "analyze"]

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$")
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+)+$", re.IGNORECASE)
_BARE_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~%\-]+$")

_AUTH_PRIORITY = {"bearer": 0, "basic": 1, "api_key": 2, "csrf": 3,
                  "cookie": 4, "none": 5}

_API_KEY_HEADERS = {"x-api-key", "apikey", "api-key", "x-apikey"}
_API_KEY_PARAMS = {"api_key", "apikey", "api-key", "key"}
_CSRF_HEADERS = {"x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken"}

_ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

_STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4",
    ".webm", ".mp3", ".wav", ".pdf", ".zip", ".gz", ".br",
}
_IRRELEVANT_MIME_PREFIXES = ("image/", "font/", "audio/", "video/")
_IRRELEVANT_MIME = {
    "text/css", "text/javascript", "application/javascript",
    "application/x-javascript", "application/font-woff",
    "application/octet-stream",
}


def _is_static_response(content_type, path):
    """True for responses that are page assets, not API endpoints."""
    lowered = (content_type or "").lower()
    if lowered.startswith(_IRRELEVANT_MIME_PREFIXES):
        return True
    if lowered.split(";")[0].strip() in _IRRELEVANT_MIME:
        return True
    suffix = Path(path).suffix.lower()
    return suffix in _STATIC_EXTENSIONS


def _validate_method(method):
    method = str(method).upper()
    if method not in _ALLOWED_METHODS:
        raise ValueError(
            f"unsupported HTTP method {method!r}; refusing to generate code "
            f"for it (allowed: {', '.join(sorted(_ALLOWED_METHODS))})")
    return method


def _validate_path(path):
    """Reject malformed or source-injection-shaped paths."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"path must start with '/', got {path!r}")
    if any(token in path for token in ('"', "'", "\\", "{", "}", "\n", "\r",
                                       "\x00")):
        raise ValueError(f"path contains unsafe characters: {path!r}")
    for segment in path.split("/"):
        if segment and not _SAFE_SEGMENT_RE.match(segment):
            raise ValueError(f"path segment is unsafe: {segment!r}")
    return path


class HarRequest:
    """One HTTP request/response pair pulled out of a HAR file."""

    def __init__(self, method, url, headers, query, body_text, body_json,
                 response_status, response_content_type, response_body):
        self.method = method
        self.url = url
        self.headers = headers  # dict, keys lower-cased
        self.query = query  # dict of query param name -> value
        self.body_text = body_text
        self.body_json = body_json
        self.response_status = response_status
        self.response_content_type = response_content_type
        self.response_body = response_body

    @property
    def path(self):
        return urlparse(self.url).path or "/"

    @property
    def origin(self):
        parsed = urlparse(self.url)
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"

    # Backward-compatible alias for the single-origin era.
    @property
    def base_url(self):
        return self.origin


def load_har(source):
    """Load a HAR document from a dict or a file path.

    Returns the parsed dict. Raises ValueError with a clear message for
    anything that is not a well-formed HAR document.
    """
    if isinstance(source, dict):
        data = source
    elif isinstance(source, (str, Path)):
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise ValueError(f"HAR file not found: {path}") from None
        except OSError as exc:
            raise ValueError(f"Cannot read HAR file {path}: {exc}") from None
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"HAR file {path} is not valid JSON: {exc}") from None
    else:
        raise ValueError(
            "HAR source must be a dict or a file path, got "
            f"{type(source).__name__}")

    if not isinstance(data, dict):
        raise ValueError("HAR document must be a JSON object")
    log = data.get("log")
    if not isinstance(log, dict):
        raise ValueError("HAR document is missing the 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR document is missing 'log.entries' (a list)")
    return data


def extract_requests(har, include_static=False):
    """Extract the request/response pairs from a loaded HAR document.

    Static assets (images, CSS, JS, fonts, media, downloads) are skipped by
    default: they are not API traffic and would otherwise create endpoints.
    """
    entries = har["log"]["entries"]
    requests = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"HAR entry {index} is not an object")
        req = entry.get("request")
        if not isinstance(req, dict):
            raise ValueError(f"HAR entry {index} is missing 'request'")
        method = req.get("method")
        url = req.get("url")
        if not isinstance(method, str) or not method:
            raise ValueError(f"HAR entry {index} has no request method")
        if not isinstance(url, str) or not url:
            raise ValueError(f"HAR entry {index} has no request URL")
        method = _validate_method(method)

        parsed = urlparse(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            if include_static:
                pass
            else:
                continue

        headers = {}
        for header in req.get("headers", []) or []:
            if isinstance(header, dict) and "name" in header:
                headers[str(header["name"]).lower()] = str(
                    header.get("value", ""))

        query = {}
        for param in req.get("queryString", []) or []:
            if isinstance(param, dict) and "name" in param:
                query[str(param["name"])] = str(param.get("value", ""))

        body_text = None
        body_json = None
        post = req.get("postData")
        if isinstance(post, dict):
            body_text = post.get("text")
            if isinstance(body_text, str):
                try:
                    parsed_body = json.loads(body_text)
                except (json.JSONDecodeError, TypeError):
                    parsed_body = None
                if isinstance(parsed_body, dict):
                    body_json = parsed_body

        resp = entry.get("response") or {}
        status = resp.get("status") if isinstance(resp, dict) else None
        content = resp.get("content") if isinstance(resp, dict) else None
        content_type = None
        response_body = None
        if isinstance(content, dict):
            mime = content.get("mimeType")
            if isinstance(mime, str):
                content_type = mime.split(";")[0].strip()
            response_body = content.get("text")

        if not include_static and _is_static_response(content_type,
                                                      parsed.path or "/"):
            continue

        requests.append(HarRequest(
            method=method, url=url, headers=headers, query=query,
            body_text=body_text, body_json=body_json,
            response_status=status if isinstance(status, int) else None,
            response_content_type=content_type,
            response_body=response_body))
    return requests


def _looks_like_year(segment):
    return bool(re.fullmatch(r"\d{4}", segment)) and 1900 <= int(segment) <= 2100


def _looks_like_version(segment):
    return bool(_VERSION_RE.match(segment) or _BARE_VERSION_RE.match(segment))


def _is_opaque_id(segment):
    return bool(_UUID_RE.match(segment) or _LONG_HEX_RE.match(segment))


def _is_id_segment(segment, allow_static_numeric=True, confirmed=False):
    if _is_opaque_id(segment):
        return True
    if _looks_like_version(segment):
        return False
    if not segment.isdigit():
        return False
    if confirmed:
        return True
    if _looks_like_year(segment):
        return False
    return allow_static_numeric


def infer_id_positions(requests):
    """Positions where a numeric/opaque path segment demonstrably varies.

    A segment is only confidently an ID when at least two distinct values are
    observed at the same position for the same origin+method; a lone year or
    version segment therefore stays literal.
    """
    observations = {}
    for req in requests:
        segments = req.path.split("/")
        key = (req.origin, req.method, len(segments))
        bucket = observations.setdefault(key, {})
        for position, segment in enumerate(segments):
            if segment and (_UUID_RE.match(segment) or _LONG_HEX_RE.match(segment)
                            or segment.isdigit()):
                bucket.setdefault(position, set()).add(segment)
    return {key: {pos for pos, values in bucket.items() if len(values) >= 2}
            for key, bucket in observations.items()}


def template_path(path, id_positions=None, allow_static_numeric=True,
                  confirm_ids=None):
    """Turn a concrete path into a template.

    Only obviously variable segments become ``{id}``. By default a numeric
    segment becomes ``{id}`` unless it looks like a year or version; callers
    can pass the positions proven to vary (``id_positions``) and can force a
    confirmed position with ``confirm_ids`` (M-03).
    """
    _validate_path(path)
    segments = path.split("/")
    confirmed = set(confirm_ids or ())
    varying = set(id_positions or ())
    rendered = []
    for position, segment in enumerate(segments):
        origin_confirmed = position in confirmed or position in varying
        if segment and _is_id_segment(
                segment, allow_static_numeric=allow_static_numeric,
                confirmed=origin_confirmed):
            if (_is_opaque_id(segment) or position in varying
                    or position in confirmed or allow_static_numeric):
                rendered.append("{id}")
                continue
        rendered.append(segment)
    return "/".join(rendered)


def _auth_requirement(kind, name, location, relates_to=""):
    return AuthInfo(kind=kind, detail=name, location=location,
                    relates_to=relates_to)


def detect_auth_requirements(request):
    """Every authentication requirement observed on one request.

    Bearer/basic, API keys (header *or* query), CSRF, and cookies are all
    returned; a cookie plus CSRF pair is preserved instead of collapsing to
    one kind (S-02). Values are never read into the result.
    """
    requirements = []
    auth_header = request.headers.get("authorization", "")
    lowered = auth_header.lower()
    if lowered.startswith("bearer "):
        requirements.append(_auth_requirement("bearer", "Authorization",
                                              "header"))
    elif lowered.startswith("basic "):
        requirements.append(_auth_requirement("basic", "Authorization",
                                              "header"))

    for name in request.headers:
        if name in _API_KEY_HEADERS:
            requirements.append(_auth_requirement("api_key", name, "header"))
    for name in request.query:
        lowered_name = name.lower()
        if lowered_name in _API_KEY_PARAMS:
            requirements.append(_auth_requirement("api_key", name, "query"))

    for name in request.headers:
        if name in _CSRF_HEADERS:
            requirements.append(_auth_requirement("csrf", name, "header"))

    cookie = request.headers.get("cookie", "")
    cookie_names = []
    if cookie.strip():
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                cookie_names.append(part.split("=", 1)[0].strip())
    if cookie_names:
        requirements.append(
            _auth_requirement("cookie", ", ".join(cookie_names), "cookie"))

    csrf = [r for r in requirements if r.kind == "csrf"]
    cookie_req = next((r for r in requirements if r.kind == "cookie"), None)
    if csrf and cookie_req:
        for requirement in csrf:
            requirement.relates_to = cookie_req.detail

    # Deduplicate identical requirements while preserving order.
    seen = set()
    unique = []
    for requirement in requirements:
        key = (requirement.kind, requirement.detail, requirement.location)
        if key not in seen:
            seen.add(key)
            unique.append(requirement)
    return unique


def detect_auth(request):
    """Backward-compatible single classification (highest priority)."""
    requirements = detect_auth_requirements(request)
    if not requirements:
        return AuthInfo(kind="none")
    return min(requirements, key=lambda r: _AUTH_PRIORITY.get(r.kind, 99))


def _env_var_for(spec_name, requirement, used=None):
    base = re.sub(r"[^A-Z0-9]", "_", spec_name.upper())
    suffix = {"bearer": "BEARER_TOKEN", "basic": "BASIC_AUTH",
              "api_key": "API_KEY", "csrf": "CSRF_TOKEN",
              "cookie": "COOKIE"}.get(requirement.kind)
    if suffix is None:
        return ""
    name = f"{base}_{suffix}"
    if used is not None:
        candidate = name
        counter = 2
        while candidate in used:
            candidate = f"{name}_{counter}"
            counter += 1
        used.add(candidate)
        name = candidate
    return name


def _type_name(value):
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return "object"


def dedupe_endpoints(requests):
    """Collapse requests into one Endpoint per origin + method + path.

    A numeric segment only becomes ``{id}`` when two distinct values were
    observed at that position (VB-10 / M-03), so a single observation such as
    ``/archive/2024`` or ``/v1/jobs/42`` stays literal instead of being
    generalised into an endpoint that was never seen.
    """
    varying = infer_id_positions(requests)
    grouped = {}
    for req in requests:
        segments = req.path.split("/")
        positions = varying.get((req.origin, req.method, len(segments)), set())
        template = template_path(req.path, id_positions=positions,
                                 allow_static_numeric=False)
        key = (req.origin, req.method, template)
        endpoint = grouped.get(key)
        if endpoint is None:
            endpoint = Endpoint(method=req.method, path=template,
                                origin=req.origin,
                                risk=risk_for_method(req.method))
            grouped[key] = endpoint
        for name in req.query:
            if name not in endpoint.query_params:
                endpoint.query_params.append(name)
        if isinstance(req.body_json, dict):
            for name, value in req.body_json.items():
                if name not in endpoint.body_fields:
                    endpoint.body_fields.append(name)
                    endpoint.body_types[name] = _type_name(value)
        requirements = detect_auth_requirements(req)
        for requirement in requirements:
            if requirement not in endpoint.auth_requirements:
                endpoint.auth_requirements.append(requirement)
        if endpoint.auth.kind == "none" and requirements:
            endpoint.auth = min(
                requirements, key=lambda r: _AUTH_PRIORITY.get(r.kind, 99))
        if endpoint.response_status is None and req.response_status:
            endpoint.response_status = req.response_status
        if endpoint.response_content_type is None:
            endpoint.response_content_type = req.response_content_type
        if endpoint.response_example is None and req.response_body:
            try:
                parsed = json.loads(req.response_body)
            except (json.JSONDecodeError, TypeError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                endpoint.response_example = _redact_mapping(parsed)
    ordered = [grouped[key] for key in sorted(grouped)]
    for endpoint in ordered:
        if endpoint.auth.kind == "none" and endpoint.auth_requirements:
            endpoint.auth = min(
                endpoint.auth_requirements,
                key=lambda r: _AUTH_PRIORITY.get(r.kind, 99))
    return ordered


def analyze(source, name=None, id_positions=None):
    """Full pipeline: HAR in, ApiSpec out."""
    har = load_har(source)
    requests = extract_requests(har)
    if not requests:
        raise ValueError("HAR file contains no API requests to analyze")
    origin_counts = {}
    for request in requests:
        origin_counts[request.origin] = origin_counts.get(request.origin, 0) + 1
    origins = sorted(origin_counts, key=lambda o: (-origin_counts[o], o))
    base_url = origins[0]
    if name is None:
        host = urlparse(base_url).netloc or "api"
        name = re.sub(r"[^a-zA-Z0-9]+", "_", host).strip("_").lower()
        if not name:
            name = "api"
    endpoints = dedupe_endpoints(requests)
    used_env_vars = set()
    env_map = {}
    for endpoint in endpoints:
        for requirement in endpoint.auth_requirements:
            key = (requirement.kind, requirement.detail, requirement.location)
            if key not in env_map:
                env_map[key] = _env_var_for(name, requirement, used_env_vars)
            requirement.env_var = env_map[key]
    summary = {}
    for endpoint in endpoints:
        for requirement in (endpoint.auth_requirements or [endpoint.auth]):
            if requirement.kind == "none":
                continue
            summary[requirement.kind] = summary.get(requirement.kind, 0) + 1
    return ApiSpec(name=name, base_url=base_url, endpoints=endpoints,
                   auth_summary=summary, origins=origins)
