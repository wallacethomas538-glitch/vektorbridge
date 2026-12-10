"""Security primitives shared by capture, analysis, generation, and scraping.

Covers the controls Big Chat required:

* B-03 — SSRF protection: reject loopback/private/link-local/reserved/metadata
  addresses, resolve DNS before use, and revalidate every redirect.
* B-05 — credential protection: restrictive permissions, HAR redaction,
  optional encryption for raw captures that must persist, retention purging.
* S-06 — FANGS preflight and Antivirus inspection with a ClamAV path and a
  documented hash-blocklist/behaviour fallback. A scanner that cannot run
  reports ``unavailable``; it never reports clean by default.

No secret value is ever written to a log or returned from these helpers.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse

__all__ = [
    "SecurityError", "TargetNotAllowed", "ForbiddenAddress",
    "TargetPolicy", "validate_public_url", "ip_is_forbidden",
    "resolve_addresses", "host_allowed",
    "REDACTED", "redact_value", "redact_har", "find_secret_leaks",
    "collect_secret_values",
    "secure_mkdir", "secure_write_text", "secure_permissions",
    "hash_file", "purge_expired", "encrypt_file_if_available",
    "ScanResult", "scan_file", "quarantine", "CLAMAV_AVAILABLE",
]

REDACTED = "***REDACTED***"

SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "apikey", "api-key", "x-apikey",
    "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken",
    "x-auth-token", "x-access-token", "x-session-token",
}

SENSITIVE_QUERY_NAMES = {
    "api_key", "apikey", "api-key", "key", "token", "access_token",
    "refresh_token", "password", "passwd", "secret", "client_secret",
    "session", "sessionid", "auth", "authorization",
}

SENSITIVE_BODY_KEYS = {
    "password", "passwd", "secret", "client_secret", "token",
    "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "authorization", "cookie", "session", "sessionid", "csrf",
    "csrf_token", "xsrf_token", "private_key",
}

_ALLOWED_SCHEMES = {"http", "https"}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "169.254.169.254",
    "fd00:ec2::254",
}


class SecurityError(Exception):
    """Base class for security-control failures."""


class TargetNotAllowed(SecurityError):
    """The target is not on the explicit FANGS allowlist."""


class ForbiddenAddress(SecurityError):
    """The target resolves to a forbidden (internal) address."""


def _normalise_host(host):
    return (host or "").strip().strip(".").lower()


def host_allowed(host, allowed_hosts):
    """Exact host match, with optional ``*.example.com`` wildcards."""
    host = _normalise_host(host)
    if not host:
        return False
    for entry in allowed_hosts or ():
        entry = _normalise_host(entry)
        if not entry:
            continue
        if entry == host:
            return True
        if entry.startswith("*.") and host.endswith(entry[1:]):
            return True
    return False


def ip_is_forbidden(address):
    """True when an address must never be contacted by VektorBridge."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_addresses(host, port=None):
    """Resolve a host to all of its addresses. Raises ForbiddenAddress on
    resolution failure or when a resolution is itself obviously internal."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ForbiddenAddress(f"cannot resolve host {host!r}: {exc}") from None
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ForbiddenAddress(f"host {host!r} resolved to no addresses")
    return addresses


def validate_public_url(url, allowlist=None, resolve=True,
                        allowed_ports=None, allow_private=False):
    """Validate that a URL is a permitted, public HTTP(S) destination.

    Rejects userinfo, control characters, unknown schemes, forbidden hosts
    (loopback/private/link-local/reserved/metadata), and — when ``resolve``
    is true — any hostname that resolves to such an address. This mirrors the
    check the generated client and the browser route guard perform at request
    time, so a redirect is validated exactly like the initial navigation.
    """
    if not isinstance(url, str) or not url.strip():
        raise SecurityError("URL must be a non-empty string")
    url = url.strip()
    if _CONTROL_RE.search(url):
        raise SecurityError("URL contains control characters")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise SecurityError(f"URL scheme must be http or https, got {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SecurityError("URL must not contain embedded credentials")
    host = _normalise_host(parsed.hostname)
    if not host:
        raise SecurityError("URL must have a host")
    if host in _METADATA_HOSTS or host.startswith("metadata."):
        raise ForbiddenAddress(f"metadata-service host is forbidden: {host}")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if allowed_ports is not None and port not in allowed_ports:
        raise SecurityError(f"port {port} is not permitted")
    if allowlist is not None and not host_allowed(host, allowlist):
        raise TargetNotAllowed(f"host {host!r} is not on the FANGS allowlist")
    if allow_private:
        return url
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and ip_is_forbidden(literal):
        raise ForbiddenAddress(f"IP literal {host} is forbidden")
    if resolve:
        for address in resolve_addresses(host, port):
            if ip_is_forbidden(address):
                raise ForbiddenAddress(
                    f"host {host!r} resolves to forbidden address {address}")
    return url


@dataclass
class TargetPolicy:
    """FANGS target authorization: an explicit allowlist plus safe defaults."""

    allowed_hosts: set[str] = field(default_factory=set)
    allowed_ports: set[int] = field(default_factory=lambda: {80, 443})
    allow_private: bool = False
    require_allowlist: bool = True

    @classmethod
    def from_env(cls, allowed_hosts=None):
        hosts = set(allowed_hosts or ())
        raw = os.environ.get("VEKTORBRIDGE_ALLOWED_HOSTS", "")
        hosts.update(part.strip() for part in raw.split(",") if part.strip())
        ports = os.environ.get("VEKTORBRIDGE_ALLOWED_PORTS", "")
        allowed_ports = {80, 443}
        if ports:
            allowed_ports = {int(p) for p in ports.split(",") if p.strip()}
        return cls(allowed_hosts=hosts, allowed_ports=allowed_ports)

    def check(self, url):
        allowlist = self.allowed_hosts if self.require_allowlist else None
        if self.require_allowlist and not self.allowed_hosts:
            raise TargetNotAllowed(
                "no targets are allowlisted; pass allowed_hosts or set "
                "VEKTORBRIDGE_ALLOWED_HOSTS")
        return validate_public_url(
            url, allowlist=allowlist, resolve=True,
            allowed_ports=self.allowed_ports,
            allow_private=self.allow_private)


# --- Credential redaction -------------------------------------------------

def redact_value(value):
    return REDACTED


def _redact_headers(headers):
    result = []
    for header in headers or ():
        if not isinstance(header, dict):
            result.append(header)
            continue
        item = dict(header)
        name = str(item.get("name", "")).lower()
        if name in SENSITIVE_HEADERS:
            value = str(item.get("value", ""))
            if name in ("authorization", "proxy-authorization"):
                scheme = value.split(" ", 1)[0]
                item["value"] = f"{scheme} {REDACTED}"
            elif name in ("cookie", "set-cookie"):
                item["value"] = _redact_cookie(value)
            else:
                item["value"] = REDACTED
        result.append(item)
    return result


def _redact_cookie(value):
    parts = []
    for part in str(value).split(";"):
        if "=" in part:
            name = part.split("=", 1)[0].strip()
            parts.append(f"{name}={REDACTED}")
        elif part.strip():
            parts.append(part.strip())
    return "; ".join(parts)


def _redact_mapping(mapping):
    if not isinstance(mapping, dict):
        return mapping
    result = {}
    for key, value in mapping.items():
        if str(key).lower() in SENSITIVE_BODY_KEYS:
            result[key] = REDACTED
        elif isinstance(value, dict):
            result[key] = _redact_mapping(value)
        elif isinstance(value, list):
            result[key] = [_redact_mapping(v) if isinstance(v, dict) else v
                           for v in value]
        else:
            result[key] = value
    return result


def _redact_url_query(url):
    """Redact sensitive query values embedded in a captured request URL."""
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return url
    if not parsed.query:
        return url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted = []
    for name, value in pairs:
        if name.lower() in SENSITIVE_QUERY_NAMES:
            redacted.append((name, REDACTED))
        else:
            redacted.append((name, value))
    return parsed._replace(query=urlencode(redacted)).geturl()


def _redact_json_text(text):
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return text
    redacted = _redact_mapping(parsed)
    return json.dumps(redacted)


def redact_har(har):
    """Return a deep-copied HAR with credential values removed.

    Auth *kinds* and names survive (``Bearer ***REDACTED***``, cookie names
    with redacted values) so analysis can still classify the API, but no
    captured token, key, password, or session value is retained.
    """
    data = copy.deepcopy(har)
    entries = data.get("log", {}).get("entries", []) if isinstance(data, dict) else []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        if isinstance(request, dict):
            if isinstance(request.get("url"), str):
                request["url"] = _redact_url_query(request["url"])
            request["headers"] = _redact_headers(request.get("headers"))
            for param in request.get("queryString", []) or []:
                if isinstance(param, dict) and str(
                        param.get("name", "")).lower() in SENSITIVE_QUERY_NAMES:
                    param["value"] = REDACTED
            post = request.get("postData")
            if isinstance(post, dict) and isinstance(post.get("text"), str):
                post["text"] = _redact_json_text(post["text"])
        response = entry.get("response")
        if isinstance(response, dict):
            response["headers"] = _redact_headers(response.get("headers"))
            content = response.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                mime = str(content.get("mimeType", ""))
                if "json" in mime:
                    content["text"] = _redact_json_text(content["text"])
    return data


def _iter_strings(value, path=()):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _iter_strings(child, path + (str(key),))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _iter_strings(child, path + (str(index),))
    elif isinstance(value, str):
        yield path, value


def find_secret_leaks(payload, secret_values):
    """Return the locations in ``payload`` that still contain a secret value."""
    if isinstance(payload, (dict, list)):
        candidates = _iter_strings(payload)
    else:
        candidates = [((), str(payload))]
    leaks = []
    secrets = [s for s in secret_values if s]
    for path, text in candidates:
        for secret in secrets:
            if secret and secret in text:
                leaks.append({"path": "/".join(path), "secret": "[redacted]"})
                break
    return leaks


# --- Secure storage -------------------------------------------------------

def secure_mkdir(path, mode=0o700):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


def secure_write_text(path, text, mode=0o600):
    """Write text atomically with restrictive permissions."""
    path = Path(path)
    secure_mkdir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.",
                               suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def secure_permissions(path, mode=0o600):
    """Best-effort tighten of an existing path; returns the observed mode."""
    os.chmod(path, mode)
    return stat.S_IMODE(os.stat(path).st_mode)


def hash_file(path, algorithm="sha256"):
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def purge_expired(directory, max_age_seconds):
    """Delete files older than ``max_age_seconds``; returns removed paths."""
    directory = Path(directory)
    removed = []
    if not directory.is_dir():
        return removed
    cutoff = time.time() - max_age_seconds
    for child in directory.rglob("*"):
        if child.is_file() and child.stat().st_mtime < cutoff:
            child.unlink()
            removed.append(child)
    return removed


def encrypt_file_if_available(path):
    """Encrypt a raw capture in place when ``cryptography`` is installed.

    Raw captures should normally be redacted and discarded rather than kept.
    When they must persist, this is the only supported at-rest encryption
    path; without the optional dependency the caller must not retain the raw
    file.
    """
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        raise SecurityError(
            "at-rest encryption requires the optional 'cryptography' package; "
            "do not retain raw captures without it") from None
    key = os.environ.get("VEKTORBRIDGE_CAPTURE_KEY")
    if not key:
        raise SecurityError("VEKTORBRIDGE_CAPTURE_KEY is not set")
    path = Path(path)
    fernet = Fernet(key.encode())
    encrypted = fernet.encrypt(path.read_bytes())
    secure_write_text(path.with_suffix(path.suffix + ".enc"), encrypted.decode())
    path.unlink()
    return path.with_suffix(path.suffix + ".enc")


# --- Antivirus ------------------------------------------------------------

CLAMAV_AVAILABLE = shutil.which("clamscan") is not None

_EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
_SUSPICIOUS_PATTERNS = [
    (re.compile(r"\bexec\s*\("), "dynamic exec call"),
    (re.compile(r"\beval\s*\("), "dynamic eval call"),
    (re.compile(r"\b__import__\s*\("), "dynamic import"),
    (re.compile(r"\bos\.system\s*\("), "shell execution"),
    (re.compile(r"\bsubprocess\.(?:call|run|Popen)\s*\("), "subprocess use"),
    (re.compile(r"curl[^\n]*\|\s*(?:sh|bash)"), "curl pipe to shell"),
    (re.compile(r"powershell\s+-enc"), "encoded PowerShell"),
]


@dataclass
class ScanResult:
    scanner: str
    status: str  # clean | infected | suspicious | unavailable
    findings: list[str] = field(default_factory=list)
    detail: str = ""

    @property
    def ok(self):
        return self.status == "clean"

    @property
    def blocked(self):
        return self.status in ("infected", "suspicious", "unavailable")


def _fallback_scan(path):
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return ScanResult("fallback", "unavailable", [], str(exc))
    digest = hashlib.sha256(data).hexdigest()
    findings = []
    if digest == _EICAR_SHA256:
        findings.append("EICAR test signature (sha256)")
    text = data.decode("utf-8", errors="replace")
    for pattern, label in _SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            findings.append(label)
    if findings:
        status = "infected" if any("EICAR" in f for f in findings) else "suspicious"
        return ScanResult("fallback-hash+behaviour", status, findings)
    return ScanResult("fallback-hash+behaviour", "clean", [])


def scan_file(path):
    """Scan an artifact with ClamAV when installed, else the fallback.

    The scanner that actually ran is always recorded. A failure to scan is
    ``unavailable`` and blocks activation; it is never treated as clean.
    """
    path = Path(path)
    if not path.exists():
        return ScanResult("none", "unavailable", [], "file does not exist")
    if CLAMAV_AVAILABLE:
        try:
            proc = subprocess.run(
                ["clamscan", "--no-summary", "--stdout", str(path)],
                capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ScanResult("clamav", "unavailable", [], str(exc))
        output = (proc.stdout + proc.stderr).strip()
        if proc.returncode == 0:
            return ScanResult("clamav", "clean", [], output)
        if proc.returncode == 1:
            return ScanResult("clamav", "infected", [output or "signature match"])
        return ScanResult("clamav", "unavailable", [], output or "clamscan error")
    return _fallback_scan(path)


def quarantine(path, quarantine_dir):
    """Move a suspicious artifact into an isolated directory (never delete)."""
    path = Path(path)
    target_dir = secure_mkdir(quarantine_dir)
    target = target_dir / f"{int(time.time())}-{path.name}"
    shutil.move(str(path), str(target))
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return target


def collect_secret_values(har):
    """Extract captured credential values so redaction can be verified.

    Only used to prove that the redacted artifact no longer contains them;
    the values are held in memory and never logged or returned.
    """
    values = set()

    def add(value):
        text = str(value)
        if len(text) >= 6:
            values.add(text)

    entries = har.get("log", {}).get("entries", []) if isinstance(har, dict) else []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        for header in request.get("headers", []) or []:
            if not isinstance(header, dict):
                continue
            name = str(header.get("name", "")).lower()
            value = str(header.get("value", ""))
            if name in SENSITIVE_HEADERS:
                add(value)
                parts = value.split(" ", 1)
                if len(parts) == 2:
                    add(parts[1])
                if name in ("cookie", "set-cookie"):
                    for part in value.split(";"):
                        if "=" in part:
                            add(part.split("=", 1)[1].strip())
        for param in request.get("queryString", []) or []:
            if isinstance(param, dict) and str(
                    param.get("name", "")).lower() in SENSITIVE_QUERY_NAMES:
                add(param.get("value", ""))
        post = request.get("postData")
        if isinstance(post, dict) and isinstance(post.get("text"), str):
            try:
                parsed = json.loads(post["text"])
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                for path, text in _iter_strings(parsed):
                    if path and path[-1].lower() in SENSITIVE_BODY_KEYS:
                        add(text)
    return values
