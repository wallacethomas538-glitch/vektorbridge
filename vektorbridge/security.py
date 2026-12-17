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
    "FORBIDDEN_NETWORKS", "resolve_addresses", "host_allowed",
    "REDACTED", "redact_value", "redact_url", "redact_har",
    "find_secret_leaks", "is_sensitive_key", "collect_secret_values",
    "secure_mkdir", "secure_write_text", "secure_permissions",
    "hash_file", "purge_expired", "encrypt_file_if_available",
    "ScanResult", "scan_file", "quarantine", "CLAMAV_AVAILABLE",
    "clamav_version_info", "update_clamav_signatures",
]

REDACTED = "***REDACTED***"

# Credential *key names* are classified in exactly one place —
# ``is_sensitive_key`` below — so redaction and leak detection can never
# disagree about which field holds a secret. The old per-context sets
# (query names, body keys) were removed when that engine landed: they were a
# second source of truth, and GATE 1 exists because they drifted.
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "apikey", "api-key", "x-apikey",
    "x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken",
    "x-auth-token", "x-access-token", "x-session-token",
}

_ALLOWED_SCHEMES = {"http", "https"}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "169.254.169.254",
    "fd00:ec2::254",
}

# VB-03: ranges that must never be reachable, listed explicitly because
# ``ipaddress.is_private`` does not cover all of them (100.64.0.0/10 reports
# False on Python 3.12). ``codegen`` embeds this same tuple into every
# generated client, so the runtime guard cannot drift from this one.
FORBIDDEN_NETWORKS = (
    "100.64.0.0/10",     # CGNAT / shared address space (RFC 6598)
    "192.0.0.0/29",      # IETF protocol assignments
    "192.0.2.0/24",      # TEST-NET-1
    "198.51.100.0/24",   # TEST-NET-2
    "203.0.113.0/24",    # TEST-NET-3
    "198.18.0.0/15",     # benchmarking
    "240.0.0.0/4",       # reserved, including limited broadcast
)
_FORBIDDEN_NETWORKS = tuple(
    ipaddress.ip_network(network) for network in FORBIDDEN_NETWORKS)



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
    """True when an address must never be contacted by VektorBridge.

    Rejects every non-public address: the explicit ``FORBIDDEN_NETWORKS``
    denylist (CGNAT, TEST-NETs, benchmarking, reserved), plus private,
    loopback, link-local, multicast, unspecified, and — as a catch-all —
    anything that is not globally routable. IPv4-mapped IPv6 addresses are
    unwrapped first so ``::ffff:100.64.0.1`` cannot slip through.
    """
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if any(ip in network for network in _FORBIDDEN_NETWORKS):
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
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

    def check_url_shape(self, url):
        """Non-resolving URL/allowlist/port validation. No DNS lookup.

        Browser-capture path (Big Chat P2, Dec 17 2026): the route handler
        and capture preflight use this shape check only. The pinned proxy
        is the sole connection-time resolver/dialer via
        ``validated_addresses()``; a second resolution in the handler made
        "exactly one resolution" claims inaccurate and added no boundary.
        IP-literal and metadata hosts are still rejected here.
        """
        allowlist = self.allowed_hosts if self.require_allowlist else None
        if self.require_allowlist and not self.allowed_hosts:
            raise TargetNotAllowed(
                "no targets are allowlisted; pass allowed_hosts or set "
                "VEKTORBRIDGE_ALLOWED_HOSTS")
        return validate_public_url(
            url, allowlist=allowlist, resolve=False,
            allowed_ports=self.allowed_ports,
            allow_private=self.allow_private)

    def validated_addresses(self, url):
        """Resolve *once* and return the exact addresses a connector may use.

        This is the anti-rebinding primitive (Big Chat P1, Dec 17 2026):
        validation and connection must share one resolution. A caller that
        checks a hostname and then lets another component (Chromium, a second
        ``getaddrinfo``) resolve it again has a check-then-connect gap an
        attacker-controlled DNS answer can flip inside. Connectors must dial
        one of the returned addresses and never re-resolve the name.

        Every returned address is validated: if DNS returns a mix of public
        and forbidden addresses the whole answer is rejected, so a connector
        can never be steered onto the forbidden one by ordering.
        """
        allowlist = self.allowed_hosts if self.require_allowlist else None
        if self.require_allowlist and not self.allowed_hosts:
            raise TargetNotAllowed(
                "no targets are allowlisted; pass allowed_hosts or set "
                "VEKTORBRIDGE_ALLOWED_HOSTS")
        # Shape/allowlist/port validation without resolving.
        validate_public_url(
            url, allowlist=allowlist, resolve=False,
            allowed_ports=self.allowed_ports,
            allow_private=self.allow_private)
        parsed = urlparse(url.strip())
        host = _normalise_host(parsed.hostname)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = [str(literal)]
        else:
            addresses = resolve_addresses(host, port)
        if not self.allow_private:
            for address in addresses:
                if ip_is_forbidden(address):
                    raise ForbiddenAddress(
                        f"host {host!r} resolves to forbidden address "
                        f"{address}")
        return addresses


# --- Credential redaction -------------------------------------------------
#
# One recursive engine handles every shape a capture can take, so redaction
# and detection can never disagree about where a credential lives:
#
# * request/response headers and HAR ``cookies`` arrays;
# * form-encoded and JSON ``postData``, including ``postData.params``;
# * top-level JSON-list bodies as well as objects;
# * camelCase keys (``accessToken``, ``refreshToken``, ``sessionToken``,
#   ``apiKey``, ``authToken``, ``jwt``, ``bearer``);
# * non-JSON response text such as ``token=...``.

_SECRET_KEY_CORES = {
    "authorization", "proxyauthorization", "cookie", "cookies", "setcookie",
    "token", "accesstoken", "refreshtoken", "sessiontoken", "idtoken",
    "authtoken", "bearertoken", "bearer", "jwt", "apikey", "apisecret",
    "secret", "clientsecret", "password", "passwd", "passphrase",
    "privatekey", "credential", "credentials", "session", "sessionid",
    "auth", "csrf", "xsrf",
}
_SECRET_KEY_SUFFIXES = ("token", "secret", "password", "apikey")

# ``name=value`` / ``name: value`` assignments in form bodies and free text.
_ASSIGNMENT_RE = re.compile(
    r"(?P<name>[A-Za-z0-9_.\-]*"
    r"(?:token|secret|password|passwd|api[_-]?key|session|csrf|xsrf|auth|"
    r"bearer|jwt)"
    r"[A-Za-z0-9_.\-]*)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<value>[^\s&,;'\"]+)",
    re.IGNORECASE)

_PAIR_KEYS = {"headers", "cookies", "setcookies", "querystring", "params"}

# Matched without the surrounding asterisks: URL query redaction runs the
# sentinel through percent-encoding, so ``***REDACTED***`` appears as
# ``%2A%2A%2AREDACTED%2A%2A%2A`` in a redacted URL.
_REDACTED_MARKER = "REDACTED"


def _looks_redacted(value):
    return _REDACTED_MARKER in str(value)


def _normalised_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def is_sensitive_key(key):
    """True for a key name that carries a credential, in any spelling."""
    normalised = _normalised_key(key)
    if not normalised:
        return False
    if normalised in _SECRET_KEY_CORES:
        return True
    return any(normalised.endswith(suffix) and len(normalised) > len(suffix)
               for suffix in _SECRET_KEY_SUFFIXES)


def _is_sensitive_query_name(name):
    return _normalised_key(name) in ("key", "k") or is_sensitive_key(name)


def redact_value(value):
    return REDACTED


def _try_json(text):
    if not isinstance(text, str):
        return None
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except (TypeError, ValueError):
        return None


def _iter_assignments(text):
    for match in _ASSIGNMENT_RE.finditer(text or ""):
        yield match.group("name"), match.group("value")


def _redact_text_assignments(text):
    if not isinstance(text, str) or not text:
        return text
    return _ASSIGNMENT_RE.sub(
        lambda match: (f"{match.group('name')}{match.group('sep')}{REDACTED}"),
        text)


def _redact_form_text(text):
    parts = []
    for pair in str(text).split("&"):
        if "=" in pair:
            name, _value = pair.split("=", 1)
            if _is_sensitive_query_name(name):
                parts.append(f"{name}={REDACTED}")
            else:
                parts.append(pair)
        elif pair:
            parts.append(pair)
    return "&".join(parts)


def _redact_text(text, form=False):
    """Redact a captured body: JSON, form-encoded, or free text."""
    if not isinstance(text, str) or not text.strip():
        return text
    parsed = _try_json(text)
    if isinstance(parsed, (dict, list)):
        return json.dumps(_redact_mapping(parsed))
    if form:
        return _redact_form_text(text)
    return _redact_text_assignments(text)


def _redact_mapping(mapping):
    """Recursively redact credential keys in a decoded JSON value."""
    if isinstance(mapping, dict):
        result = {}
        for key, value in mapping.items():
            if is_sensitive_key(key):
                result[key] = REDACTED
            else:
                result[key] = _redact_mapping(value)
        return result
    if isinstance(mapping, list):
        return [_redact_mapping(item) for item in mapping]
    return mapping


def _redact_cookie(value):
    parts = []
    for part in str(value).split(";"):
        if "=" in part:
            name = part.split("=", 1)[0].strip()
            parts.append(f"{name}={REDACTED}")
        elif part.strip():
            parts.append(part.strip())
    return "; ".join(parts)


def _redact_headers(headers):
    result = []
    for header in headers or ():
        if not isinstance(header, dict):
            result.append(header)
            continue
        item = dict(header)
        name = str(item.get("name", "")).lower()
        value = str(item.get("value", ""))
        if name in ("authorization", "proxy-authorization"):
            scheme = value.split(" ", 1)[0]
            item["value"] = f"{scheme} {REDACTED}"
        elif name in ("cookie", "set-cookie"):
            item["value"] = _redact_cookie(value)
        elif name in SENSITIVE_HEADERS or is_sensitive_key(name):
            item["value"] = REDACTED
        elif name in ("referer", "referrer"):
            item["value"] = _redact_url_query(value)
        result.append(item)
    return result


def _redact_cookie_objects(cookies):
    """Redact every value in a HAR ``cookies`` array, keeping names."""
    result = []
    for cookie in cookies or ():
        if not isinstance(cookie, dict):
            result.append(cookie)
            continue
        item = dict(cookie)
        if "value" in item:
            item["value"] = REDACTED
        result.append(item)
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
        if _is_sensitive_query_name(name):
            redacted.append((name, REDACTED))
        else:
            redacted.append((name, value))
    return parsed._replace(query=urlencode(redacted)).geturl()


def redact_url(url):
    """Redact credential query values from a URL before recording it."""
    return _redact_url_query(url)


def _redact_post_data(post):
    if not isinstance(post, dict):
        return post
    mime = str(post.get("mimeType", "")).lower()
    if isinstance(post.get("text"), str):
        post["text"] = _redact_text(
            post["text"], form="x-www-form-urlencoded" in mime)
    params = post.get("params")
    if isinstance(params, list):
        for param in params:
            if isinstance(param, dict) and _is_sensitive_query_name(
                    param.get("name", "")):
                param["value"] = REDACTED
    return post


def redact_har(har):
    """Return a deep-copied HAR with credential values removed.

    Auth *kinds* and names survive (``Bearer ***REDACTED***``, cookie names
    with redacted values) so analysis can still classify the API, but no
    captured token, key, password, or session value is retained in any of the
    shapes a browser records.
    """
    data = copy.deepcopy(har)
    if not isinstance(data, dict):
        return data
    log = data.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    for entry in entries or ():
        if not isinstance(entry, dict):
            continue
        request = entry.get("request")
        if isinstance(request, dict):
            if isinstance(request.get("url"), str):
                request["url"] = _redact_url_query(request["url"])
            request["headers"] = _redact_headers(request.get("headers"))
            if isinstance(request.get("cookies"), list):
                request["cookies"] = _redact_cookie_objects(
                    request["cookies"])
            for param in request.get("queryString", []) or ():
                if isinstance(param, dict) and _is_sensitive_query_name(
                        param.get("name", "")):
                    param["value"] = REDACTED
            if isinstance(request.get("postData"), dict):
                request["postData"] = _redact_post_data(request["postData"])
        response = entry.get("response")
        if isinstance(response, dict):
            response["headers"] = _redact_headers(response.get("headers"))
            if isinstance(response.get("cookies"), list):
                response["cookies"] = _redact_cookie_objects(
                    response["cookies"])
            content = response.get("content")
            if isinstance(content, dict) and isinstance(
                    content.get("text"), str):
                mime = str(content.get("mimeType", "")).lower()
                content["text"] = _redact_text(
                    content["text"], form="x-www-form-urlencoded" in mime)
        if isinstance(entry.get("cookies"), list):
            entry["cookies"] = _redact_cookie_objects(entry["cookies"])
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


def _iter_credential_slots(node, path=(), pair_kind=None):
    """Yield every place in a HAR-shaped tree that can hold a credential.

    ``kind`` is ``pair:<context>`` for ``{name, value}`` records (headers,
    cookies, queryString, postData params), ``key`` for a sensitive object
    key, and ``text`` for free text that may embed an assignment.
    """
    if isinstance(node, dict):
        name = node.get("name")
        if pair_kind and isinstance(name, str) and "value" in node:
            yield path + (name,), name, node.get("value"), f"pair:{pair_kind}"
        for key, value in node.items():
            lowered = str(key).lower()
            if lowered in ("cookies", "setcookies"):
                child_pair = "cookies"
            elif lowered in _PAIR_KEYS:
                child_pair = lowered
            else:
                child_pair = None
            child_path = path + (str(key),)
            if is_sensitive_key(key) and not isinstance(value, (dict, list)):
                yield child_path, str(key), value, "key"
            elif isinstance(value, str) and value.strip():
                parsed = _try_json(value)
                if isinstance(parsed, (dict, list)):
                    yield from _iter_credential_slots(
                        parsed, child_path, child_pair)
                else:
                    yield child_path, str(key), value, "text"
            elif isinstance(value, (dict, list)):
                yield from _iter_credential_slots(value, child_path, child_pair)
        return
    if isinstance(node, list):
        for index, item in enumerate(node):
            yield from _iter_credential_slots(
                item, path + (str(index),), pair_kind)


def _slot_is_sensitive(name, kind):
    lowered = str(name).lower()
    if kind == "pair:cookies":
        return True
    if kind == "pair:headers":
        return lowered in SENSITIVE_HEADERS or is_sensitive_key(name)
    if kind in ("pair:querystring", "pair:params"):
        return _is_sensitive_query_name(name)
    return True


def find_secret_leaks(payload, secret_values):
    """Return every location in ``payload`` that still holds a credential.

    Two independent passes run: a value scan for the exact collected secrets,
    and a structural audit for credential slots that were not redacted. A
    shape whose redaction was broken is therefore caught even if the value
    collector missed it.
    """
    leaks = []
    secrets = [s for s in secret_values if s]
    if isinstance(payload, (dict, list)):
        candidates = _iter_strings(payload)
    else:
        candidates = [((), str(payload))]
    for path, text in candidates:
        for secret in secrets:
            if secret and secret in text:
                leaks.append({"path": "/".join(path), "secret": "[redacted]",
                              "kind": "value"})
                break
    for path, name, value, kind in _iter_credential_slots(payload):
        location = "/".join(path)
        if kind == "text":
            for match_name, match_value in _iter_assignments(str(value)):
                if (_is_sensitive_query_name(match_name)
                        and not _looks_redacted(match_value)):
                    leaks.append({"path": location, "secret": "[redacted]",
                                  "kind": "structure"})
                    break
            continue
        if not _slot_is_sensitive(name, kind):
            continue
        if not _looks_redacted(value):
            leaks.append({"path": location, "secret": "[redacted]",
                          "kind": "structure"})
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
    # clean      — a real antivirus engine examined the file and found nothing
    # limited    — only heuristics ran; nothing was found, but absence of a
    #              malicious payload was NOT proven (VB-13)
    # infected   — signature match
    # suspicious — behavioural pattern match
    # unavailable— could not inspect at all
    status: str  # clean | limited | infected | suspicious | unavailable
    findings: list[str] = field(default_factory=list)
    detail: str = ""
    # Auditable evidence (Big Chat P1, Dec 17 2026): who scanned, with what
    # engine/signature database, when, and exactly which bytes (sha256).
    scanner_version: str = ""
    signature_version: str = ""
    scanned_at: str = ""
    artifact_sha256: str = ""

    @property
    def ok(self):
        """True only for a real antivirus verdict — never for a heuristic."""
        return self.status == "clean"

    @property
    def blocked(self):
        """Anything but a real-engine ``clean`` blocks progression.

        Big Chat P1: ``limited`` (heuristic-only) previously did not block,
        so generation could reach STATIC_CHECKED without a real antivirus
        verdict. A heuristic result must never be represented as clearance,
        and an unavailable scanner must block — fail closed.
        """
        return self.status != "clean"

    def evidence(self):
        """JSON-safe scan evidence for manifests and reports."""
        return {
            "scanner": self.scanner,
            "scanner_version": self.scanner_version,
            "signature_version": self.signature_version,
            "status": self.status,
            "findings": list(self.findings),
            "scanned_at": self.scanned_at,
            "artifact_sha256": self.artifact_sha256,
        }


def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _stamp(result, digest):
    result.scanned_at = result.scanned_at or _utc_now()
    result.artifact_sha256 = result.artifact_sha256 or digest
    return result


_CLAMAV_VERSION_RE = re.compile(
    r"ClamAV\s+(?P<engine>[0-9][^/\s]*)/(?P<sigs>[0-9]+)/"
    r"(?P<date>[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+[\d:]+\s+\d{4})")
_clamav_version_cache = None


def clamav_version_info(refresh=False):
    """Engine + signature-DB identity from ``clamscan --version``.

    Returns ``{"scanner_version", "signature_version", "signature_date"}``
    with empty strings when ClamAV is absent or its output is unparseable —
    callers must treat an unknown signature database as no clearance.
    """
    global _clamav_version_cache
    if _clamav_version_cache is not None and not refresh:
        return dict(_clamav_version_cache)
    info = {"scanner_version": "", "signature_version": "",
            "signature_date": ""}
    if shutil.which("clamscan") is not None:
        try:
            proc = subprocess.run(["clamscan", "--version"],
                                  capture_output=True, text=True, timeout=30)
            output = proc.stdout + proc.stderr
            engine = re.search(r"ClamAV\s+([0-9][^/\s]*)", output)
            if engine:
                info["scanner_version"] = engine.group(1)
            match = _CLAMAV_VERSION_RE.search(output)
            if match:
                info = {"scanner_version": match.group("engine"),
                        "signature_version": match.group("sigs"),
                        "signature_date": match.group("date")}
        except (OSError, subprocess.TimeoutExpired):
            pass
    _clamav_version_cache = info
    return dict(info)


def update_clamav_signatures(timeout=600):
    """Run ``freshclam``; returns (ok, detail). Failure is never silent-ok.

    Signature freshness is part of the antivirus requirement: a scanner
    with no/stale signatures is not clearance. Callers that require
    clearance must block when this returns ``ok=False``.
    """
    if shutil.which("freshclam") is None:
        return False, "freshclam is not installed"
    try:
        proc = subprocess.run(["freshclam", "--quiet"],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"freshclam failed to run: {exc}"
    clamav_version_info(refresh=True)
    if proc.returncode == 0:
        return True, "signatures updated"
    # Big Chat P1 (Dec 17 2026): any unsuccessful freshclam execution
    # fails closed. An existing signature database -- however fresh --
    # must never override a failed update; that turned an update failure
    # into silent clearance.
    detail = (proc.stdout + proc.stderr).strip()
    return False, (f"freshclam exit {proc.returncode}"
                   + (f": {detail}" if detail else ""))


def _signature_age_days(info):
    raw = info.get("signature_date", "")
    if not raw:
        return None
    try:
        parsed = time.strptime(raw, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return max(0.0, (time.time() - time.mktime(parsed)) / 86400.0)


def _fallback_scan(path, digest):
    """Heuristic screen used when no antivirus engine is installed.

    It can *find* known-bad content but cannot certify safety, so a
    no-findings result is ``limited`` — which now BLOCKS progression
    (Big Chat P1). It is evidence of screening, never clearance.
    """
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return _stamp(ScanResult("fallback", "unavailable", [], str(exc)),
                      digest)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _stamp(ScanResult(
            "fallback-hash+behaviour", "unavailable", [],
            "heuristic scanner cannot inspect non-text content"), digest)
    if "\x00" in text:
        return _stamp(ScanResult(
            "fallback-hash+behaviour", "unavailable", [],
            "heuristic scanner cannot inspect binary content"), digest)
    findings = []
    if digest == _EICAR_SHA256:
        findings.append("EICAR test signature (sha256)")
    for pattern, label in _SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            findings.append(label)
    if findings:
        status = "infected" if any("EICAR" in f for f in findings) else "suspicious"
        return _stamp(ScanResult("fallback-hash+behaviour", status, findings),
                      digest)
    return _stamp(ScanResult(
        "fallback-hash+behaviour", "limited", [],
        "heuristics found nothing; this is not an antivirus verdict and "
        "does not clear the artifact"), digest)


def _clamav_scan(path, digest):
    """Real-engine scan. Unknown/stale signatures block (fail closed)."""
    if os.environ.get("VEKTORBRIDGE_CLAMAV_UPDATE") == "1":
        ok, detail = update_clamav_signatures()
        if not ok:
            return _stamp(ScanResult(
                "clamav", "unavailable", [],
                f"signature update failed: {detail}"), digest)
    info = clamav_version_info()
    if not info["signature_version"]:
        return _stamp(ScanResult(
            "clamav", "unavailable", [],
            "ClamAV signature database version unknown; refusing clearance",
            scanner_version=info["scanner_version"]), digest)
    max_age_raw = os.environ.get("VEKTORBRIDGE_CLAMAV_MAX_SIG_AGE_DAYS", "30")
    try:
        max_age = float(max_age_raw)
    except ValueError:
        max_age = 30.0
    age = _signature_age_days(info)
    if age is None:
        return _stamp(ScanResult(
            "clamav", "unavailable", [],
            "ClamAV signature database date unknown; refusing clearance",
            scanner_version=info["scanner_version"],
            signature_version=info["signature_version"]), digest)
    if max_age >= 0 and age > max_age:
        return _stamp(ScanResult(
            "clamav", "unavailable", [],
            f"ClamAV signatures are {age:.0f} days old "
            f"(limit {max_age:.0f}); run freshclam",
            scanner_version=info["scanner_version"],
            signature_version=info["signature_version"]), digest)
    try:
        proc = subprocess.run(
            ["clamscan", "--no-summary", "--stdout", str(path)],
            capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _stamp(ScanResult(
            "clamav", "unavailable", [], str(exc),
            scanner_version=info["scanner_version"],
            signature_version=info["signature_version"]), digest)
    output = (proc.stdout + proc.stderr).strip()
    common = {"scanner_version": info["scanner_version"],
              "signature_version": info["signature_version"]}
    if proc.returncode == 0:
        return _stamp(ScanResult("clamav", "clean", [], output, **common),
                      digest)
    if proc.returncode == 1:
        return _stamp(ScanResult(
            "clamav", "infected", [output or "signature match"], **common),
            digest)
    return _stamp(ScanResult(
        "clamav", "unavailable", [], output or "clamscan error", **common),
        digest)


def scan_file(path):
    """Scan an artifact; only a real engine may return ``clean``.

    Every result records scanner identity, engine/signature versions,
    timestamp, and the artifact sha256. Anything but ``clean`` blocks.
    """
    path = Path(path)
    if not path.exists():
        return _stamp(ScanResult("none", "unavailable", [],
                                 "file does not exist"), "")
    try:
        digest = hash_file(path)
    except OSError as exc:
        return _stamp(ScanResult("none", "unavailable", [], str(exc)), "")
    if CLAMAV_AVAILABLE:
        return _clamav_scan(path, digest)
    return _fallback_scan(path, digest)


def quarantine(path, quarantine_dir):
    """Move a suspicious artifact into isolation (never delete, never run).

    Quarantine must not become an execution location: the directory is
    0700, the file is 0600 (no execute bit for anyone), and the name gains
    a ``.quarantined`` suffix so it cannot be imported or executed by its
    original module/script name.
    """
    path = Path(path)
    target_dir = secure_mkdir(quarantine_dir)
    stamp = int(time.time())
    target = target_dir / f"{stamp}-{path.name}.quarantined"
    counter = 2
    while target.exists():
        target = target_dir / f"{stamp}-{counter}-{path.name}.quarantined"
        counter += 1
    shutil.move(str(path), str(target))
    os.chmod(target, 0o600)
    return target


def collect_secret_values(har):
    """Extract captured credential values so redaction can be verified.

    Finds secrets in every shape a capture records: headers, HAR ``cookies``
    arrays, query strings, JSON and form-encoded bodies (including
    ``postData.params``), top-level JSON-list responses, camelCase keys, and
    credential assignments embedded in non-JSON text. The values are held in
    memory only and are never logged or returned from the capture path.
    """
    values = set()

    def add(value):
        if value is None or isinstance(value, (dict, list)):
            return
        text = str(value)
        if not text.strip():
            return
        if len(text) >= 6:
            values.add(text)

    for _path, name, value, kind in _iter_credential_slots(har):
        if kind == "text":
            for match_name, match_value in _iter_assignments(str(value)):
                if _is_sensitive_query_name(match_name):
                    add(match_value)
            continue
        if not _slot_is_sensitive(name, kind):
            continue
        add(value)
        if _normalised_key(name) in ("cookie", "setcookie"):
            for part in str(value).split(";"):
                if "=" in part:
                    add(part.split("=", 1)[1].strip())
    return values
