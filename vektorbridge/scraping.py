"""Scraping permission rules and a dependency-light extraction model (S-07).

A robots.txt ``Allow`` is necessary but not sufficient: callers must also
record explicit target authorization and acknowledge the site's access/terms
policy. Extraction is standard-library-first — tag/attribute/text rules via
``html.parser``. CSS selectors are *not* supported by ``html.parser``; a rule
that needs a selector is rejected unless BeautifulSoup is installed and the
caller explicitly opts in. Playwright is only a separate, approval-gated
fallback for content that genuinely depends on rendered JavaScript.

Every extracted field carries provenance (source URL, rule, capture time, and
last verification time).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlparse

from .models import FieldProvenance
from . import security

__all__ = ["ScrapingError", "RobotsRules", "RateLimiter", "ResponseCache",
           "ExtractionRule", "ScrapingPolicy", "extract", "scrape",
           "beautifulsoup_available", "provenance_for"]


class ScrapingError(Exception):
    """Scraping was not permitted or the extraction model cannot comply."""


@dataclass
class RobotsRules:
    """A parsed robots.txt decided for one user agent."""

    rules: list[tuple[str, bool]] = field(default_factory=list)
    crawl_delay: float | None = None

    @classmethod
    def parse(cls, text, user_agent="vektorbridge"):
        selected_groups = []
        current_agents = []
        current_rules = []
        delay = None
        collecting = False
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if key == "user-agent":
                if current_rules or current_agents:
                    selected_groups.append((current_agents, current_rules,
                                            delay))
                current_agents, current_rules, delay = [value.lower()], [], None
                collecting = True
            elif key in ("allow", "disallow") and collecting:
                current_rules.append((value, key == "allow"))
            elif key == "crawl-delay" and collecting:
                try:
                    delay = float(value)
                except ValueError:
                    delay = None
        if current_rules or current_agents:
            selected_groups.append((current_agents, current_rules, delay))

        agent = user_agent.lower()
        chosen = []
        chosen_delay = None
        for agents, rules, group_delay in selected_groups:
            if agent in agents or "*" in agents:
                chosen.extend(rules)
                if group_delay is not None:
                    chosen_delay = group_delay
        return cls(rules=chosen, crawl_delay=chosen_delay)

    def can_fetch(self, path):
        """Longest-match Allow/Disallow wins; default allow."""
        best = None
        best_length = -1
        for pattern, allowed in self.rules:
            if not pattern:
                continue
            if path.startswith(pattern) and len(pattern) >= best_length:
                best = allowed
                best_length = len(pattern)
        return True if best is None else best


@dataclass
class ScrapingPolicy:
    """Explicit authorization plus parsed robots rules for one target."""

    target_url: str
    authorized: bool = False
    terms_acknowledged: bool = False
    robots: RobotsRules = field(default_factory=RobotsRules)
    min_interval_s: float = 1.0
    cache_ttl_s: float = 900.0

    def check(self, path=None):
        if not self.authorized:
            raise ScrapingError(
                "target is not explicitly authorized for scraping")
        if not self.terms_acknowledged:
            raise ScrapingError(
                "target terms/access policy has not been acknowledged")
        path = path or urlparse(self.target_url).path or "/"
        if not self.robots.can_fetch(path):
            raise ScrapingError(
                f"robots.txt disallows scraping {path!r} for this agent")
        return True


class RateLimiter:
    """Per-origin minimum interval, monotonic-clock based."""

    def __init__(self, min_interval_s=1.0, clock=time.monotonic):
        self.min_interval_s = min_interval_s
        self.clock = clock
        self._last = {}
        self._sleeps = []

    def wait(self, origin, sleep=None):
        sleep = sleep or time.sleep
        now = self.clock()
        previous = self._last.get(origin)
        delay = 0.0
        if previous is not None:
            delay = max(0.0, self.min_interval_s - (now - previous))
        self._last[origin] = now + delay
        if delay:
            self._sleeps.append((origin, delay))
            sleep(delay)
        return delay


class ResponseCache:
    """Small TTL cache with explicit invalidation."""

    def __init__(self, ttl_s=900.0, clock=time.monotonic):
        self.ttl_s = ttl_s
        self.clock = clock
        self._store = {}

    def get(self, key):
        entry = self._store.get(key)
        if entry is None:
            return None
        value, expires = entry
        if expires < self.clock():
            self._store.pop(key, None)
            return None
        return value

    def set(self, key, value):
        self._store[key] = (value, self.clock() + self.ttl_s)

    def invalidate(self, key=None):
        if key is None:
            self._store.clear()
        else:
            self._store.pop(key, None)


@dataclass
class ExtractionRule:
    """One field extraction rule using HTML tags and attributes.

    ``selector`` is optional and only honoured when BeautifulSoup is
    available and the caller opted in; stdlib ``html.parser`` cannot evaluate
    CSS selectors.
    """

    field: str
    tag: str = ""
    attr: str = ""
    match_attrs: dict[str, str] = field(default_factory=dict)
    text: bool = True
    multiple: bool = False
    selector: str = ""


class _StdlibExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.matches = []
        self._stack = []

    def handle_starttag(self, tag, attrs):
        self._stack.append({"tag": tag, "attrs": dict(attrs), "text": ""})

    def handle_data(self, data):
        # Accumulate for every open ancestor so nested markup keeps its text
        # (``<h1>Price: <b>$10</b></h1>`` must not lose ``$10``).
        for node in self._stack:
            node["text"] += data

    def handle_endtag(self, tag):
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index]["tag"] == tag:
                node = self._stack.pop(index)
                self.matches.append(node)
                break

    def finish(self):
        """Flush nodes that never received an end tag (VB-24).

        ``html.parser`` reports what the server sent, so a truncated page can
        leave a matched element open forever. Its accumulated text would then
        never reach ``matches`` and the field would read as missing.
        """
        while self._stack:
            self.matches.append(self._stack.pop())


def beautifulsoup_available():
    try:
        import bs4  # noqa: F401
    except ImportError:
        return False
    return True


def _match(node, rule):
    if rule.tag and node["tag"].lower() != rule.tag.lower():
        return False
    for key, value in rule.match_attrs.items():
        if node["attrs"].get(key) != value:
            return False
    return True


def _extract_stdlib(html, rules):
    parser = _StdlibExtractor()
    parser.feed(html)
    parser.close()
    parser.finish()
    results = {}
    for rule in rules:
        if rule.selector:
            raise ScrapingError(
                "CSS selectors are not supported by html.parser; install "
                "BeautifulSoup and opt in, or use tag/attribute rules")
        values = []
        for node in parser.matches:
            if not _match(node, rule):
                continue
            if rule.attr:
                value = node["attrs"].get(rule.attr, "")
            elif rule.text:
                value = node["text"].strip()
            else:
                value = ""
            if value:
                values.append(value)
                if not rule.multiple:
                    break
        results[rule.field] = values if rule.multiple else (
            values[0] if values else None)
    return results


def _extract_bs4(html, rules):
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html, "html.parser")
    results = {}
    for rule in rules:
        selector = rule.selector or rule.tag
        nodes = soup.select(selector)
        values = []
        for node in nodes:
            if rule.attr:
                value = node.get(rule.attr, "")
            elif rule.text:
                value = node.get_text(strip=True)
            else:
                value = ""
            if value:
                values.append(value)
                if not rule.multiple:
                    break
        results[rule.field] = values if rule.multiple else (
            values[0] if values else None)
    return results


def extract(html, rules, allow_beautifulsoup=False):
    """Extract fields using stdlib first; BeautifulSoup only when opted in."""
    if any(rule.selector for rule in rules):
        if not allow_beautifulsoup or not beautifulsoup_available():
            raise ScrapingError(
                "CSS selector rules require the optional BeautifulSoup "
                "dependency and explicit opt-in")
        return _extract_bs4(html, rules)
    return _extract_stdlib(html, rules)


def provenance_for(fields, source_url, rules, verified_at=""):
    """Attach provenance to every extracted field."""
    rule_by_field = {rule.field: rule for rule in rules}
    captured = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    provenance = []
    for name in fields:
        rule = rule_by_field.get(name)
        descriptor = rule.selector or (
            f"{rule.tag or '*'}"
            f"{'[' + ','.join(f'{k}={v}' for k, v in rule.match_attrs.items()) + ']' if rule.match_attrs else ''}"
            if rule else "")
        provenance.append(FieldProvenance(
            field=name, source_url=source_url, rule=descriptor,
            captured_at=captured, verified_at=verified_at))
    return provenance


def _origin_of(url):
    parsed = urlparse(str(url))
    scheme = (parsed.scheme or "").lower()
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, (parsed.hostname or "").lower(), parsed.port or default_port


def scrape(target_url, policy, html, rules, render_fallback=None,
           approved_render=False, allow_beautifulsoup=False):
    """Policy-check then extract. Rendered content needs a separate approval.

    Both checks matter (VB-21): the origin must be the one the policy
    authorizes, and the URL is then validated like any other network target —
    literal private/metadata addresses and hostnames that resolve to them are
    refused before any fetch or render fallback can happen.
    """
    if _origin_of(target_url) != _origin_of(policy.target_url):
        raise ScrapingError(
            f"refusing to scrape {target_url!r}: the policy authorizes "
            f"{policy.target_url!r}")
    try:
        security.validate_public_url(str(target_url))
    except security.SecurityError as exc:
        raise ScrapingError(
            f"refusing to scrape {target_url!r}: {exc}") from None
    policy.check(urlparse(str(target_url)).path or "/")
    if not html and render_fallback is not None:
        if not approved_render:
            raise ScrapingError(
                "rendered-content fallback requires separate approval")
        html = render_fallback(target_url)
        if not html:
            raise ScrapingError("rendered-content fallback returned no HTML")
    if not html:
        raise ScrapingError(
            "no HTML available; a JavaScript-rendered page cannot be scraped "
            "from its initial response — use the approved render fallback")
    fields = extract(html, rules, allow_beautifulsoup=allow_beautifulsoup)
    return {
        "fields": fields,
        "provenance": provenance_for(fields, target_url, rules),
    }
