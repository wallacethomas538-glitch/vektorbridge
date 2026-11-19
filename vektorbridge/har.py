"""HAR parsing and analysis.

Reads an HTTP Archive (HAR) file — the recording a browser makes of a site's
network traffic — and turns it into a deduplicated list of API endpoints with
their auth patterns. Only shapes are kept: parameter names, auth kinds, and
response examples. Captured secret *values* are never stored on the spec;
auth is recorded as a kind plus the environment variable that will hold it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .models import ApiSpec, AuthInfo, Endpoint

__all__ = ["HarRequest", "load_har", "extract_requests", "dedupe_endpoints",
           "detect_auth", "analyze"]

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$")
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,}$")

_AUTH_PRIORITY = {"bearer": 0, "api_key": 1, "csrf": 2, "cookie": 3, "none": 4}

_API_KEY_HEADERS = {"x-api-key", "apikey", "api-key", "x-apikey"}
_API_KEY_PARAMS = {"api_key", "apikey", "api-key", "key"}
_CSRF_HEADERS = {"x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken"}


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
    def base_url(self):
        parsed = urlparse(self.url)
        return f"{parsed.scheme}://{parsed.netloc}"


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


def extract_requests(har):
    """Extract the request/response pairs from a loaded HAR document."""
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
                    parsed = json.loads(body_text)
                except (json.JSONDecodeError, TypeError):
                    parsed = None
                if isinstance(parsed, dict):
                    body_json = parsed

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

        requests.append(HarRequest(
            method=method.upper(), url=url, headers=headers, query=query,
            body_text=body_text, body_json=body_json,
            response_status=status if isinstance(status, int) else None,
            response_content_type=content_type,
            response_body=response_body))
    return requests


def template_path(path):
    """Turn a concrete path into a template: IDs become {id}."""
    segments = []
    for segment in path.split("/"):
        if segment.isdigit():
            segments.append("{id}")
        elif _UUID_RE.match(segment) or _LONG_HEX_RE.match(segment):
            segments.append("{id}")
        else:
            segments.append(segment)
    return "/".join(segments)


def detect_auth(request):
    """Detect how one request authenticates. Returns an AuthInfo.

    Priority: bearer > api key > CSRF > cookie > none. Only the *kind* and
    the header/query/cookie *name* are recorded — never the secret value.
    """
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return AuthInfo(kind="bearer", detail="Authorization")

    for name in request.headers:
        if name in _API_KEY_HEADERS:
            return AuthInfo(kind="api_key", detail=name)
    for name in request.query:
        if name.lower() in _API_KEY_PARAMS:
            return AuthInfo(kind="api_key", detail=name)

    for name in request.headers:
        if name in _CSRF_HEADERS:
            return AuthInfo(kind="csrf", detail=name)

    cookie = request.headers.get("cookie", "")
    if cookie.strip():
        names = []
        for part in cookie.split(";"):
            part = part.strip()
            if "=" in part:
                names.append(part.split("=", 1)[0].strip())
        return AuthInfo(kind="cookie",
                        detail=", ".join(names) if names else "Cookie")

    return AuthInfo(kind="none")


def _env_var_for(spec_name, auth):
    base = re.sub(r"[^A-Z0-9]", "_", spec_name.upper())
    suffix = {"bearer": "BEARER_TOKEN", "api_key": "API_KEY",
              "csrf": "CSRF_TOKEN", "cookie": "COOKIE"}.get(auth.kind)
    if suffix is None:
        return ""
    return f"{base}_{suffix}"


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
    """Collapse requests into one Endpoint per (method, path template)."""
    grouped = {}
    for req in requests:
        key = (req.method, template_path(req.path))
        endpoint = grouped.get(key)
        if endpoint is None:
            endpoint = Endpoint(method=req.method, path=key[1])
            grouped[key] = endpoint
        for name in req.query:
            if name not in endpoint.query_params:
                endpoint.query_params.append(name)
        if isinstance(req.body_json, dict):
            for name, value in req.body_json.items():
                if name not in endpoint.body_fields:
                    endpoint.body_fields.append(name)
                    endpoint.body_types[name] = _type_name(value)
        auth = detect_auth(req)
        if _AUTH_PRIORITY[auth.kind] < _AUTH_PRIORITY[endpoint.auth.kind]:
            endpoint.auth = auth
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
                endpoint.response_example = parsed
    return [grouped[key] for key in sorted(grouped)]


def analyze(source, name=None):
    """Full pipeline: HAR in, ApiSpec out."""
    har = load_har(source)
    requests = extract_requests(har)
    if not requests:
        raise ValueError("HAR file contains no requests to analyze")
    base_url = requests[0].base_url
    if name is None:
        host = urlparse(base_url).netloc or "api"
        name = re.sub(r"[^a-zA-Z0-9]+", "_", host).strip("_").lower()
        if not name:
            name = "api"
    endpoints = dedupe_endpoints(requests)
    for endpoint in endpoints:
        endpoint.auth.env_var = _env_var_for(name, endpoint.auth)
    summary = {}
    for endpoint in endpoints:
        summary[endpoint.auth.kind] = summary.get(endpoint.auth.kind, 0) + 1
    return ApiSpec(name=name, base_url=base_url, endpoints=endpoints,
                   auth_summary=summary)
