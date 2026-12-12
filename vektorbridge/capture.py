"""Playwright HAR capture with an explicit goal-execution contract (B-02).

Phase 1 previously validated a goal and then only opened the start page. That
did not execute anything. This module now turns a goal into a bounded,
inspectable list of :class:`CaptureStep` objects and drives those steps:

* ``goto`` — navigate to the start URL;
* ``fill`` / ``press`` — type a search term and submit it;
* ``paginate`` — click a next-page control a bounded number of times;
* ``scroll`` — bounded scrolling for lazy content;
* ``wait`` — a short settle period.

The contract is deliberately small: it is controlled browser-task execution,
not an open-ended agent. A goal without an actionable keyword records the
initial navigation traffic and the documentation says so.

Security:
* FANGS target authorization (explicit allowlist) runs before the browser.
* Every browser request — including redirects and subresources — is validated
  and aborted if it leaves the approved public destinations (B-03).
* The HAR is written to a private temp file (0600), redacted, verified free of
  the captured secret values, then stored with restrictive permissions (B-05).
* Capturing an authenticated session requires explicit approval.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import security
from .security import SecurityError, TargetPolicy

__all__ = ["CaptureError", "CaptureStep", "validate_goal", "validate_url",
           "plan_goal", "execute_goal", "make_route_handler",
           "finalize_capture", "build_capture_command", "capture", "main"]


class CaptureError(Exception):
    """A capture could not run: bad input, policy, missing browser, or leak."""


def validate_goal(goal):
    """A goal must be a non-empty string naming the data wanted."""
    if not isinstance(goal, str) or not goal.strip():
        raise ValueError("goal must be a non-empty string")
    return goal.strip()


def validate_url(url):
    """A start URL must be a public http(s) URL with a host."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("start URL must be a non-empty string")
    try:
        return security.validate_public_url(url.strip(), resolve=False)
    except SecurityError as exc:
        raise ValueError(f"unsafe start URL: {exc}") from None


@dataclass
class CaptureStep:
    """One controlled browser action."""

    action: str
    url: str = ""
    selectors: list[str] = field(default_factory=list)
    value: str = ""
    key: str = ""
    ms: int = 0
    max_pages: int = 0
    max_rounds: int = 0


_SEARCH_RE = re.compile(
    r"\bsearch(?:\s+for)?\s+[\"']?([^\"']+?)[\"']?"
    r"(?=\s+(?:and|then|on|in|across|with)\b|$)",
    re.IGNORECASE)
_SEARCH_SELECTORS = [
    "input[type=search]", "input[name=q]", "input[name=query]",
    "input[name=search]", "input[type=text]",
]
_NEXT_SELECTORS = [
    "a[rel=next]", ".next:not(.disabled)", "button.next:not(.disabled)",
    "a.pagination-next", "[aria-label='Next page']",
]


def plan_goal(goal, start_url):
    """Turn a natural-language goal into a bounded, explicit execution plan."""
    goal = validate_goal(goal)
    start_url = validate_url(start_url)
    lowered = goal.lower()
    steps = [CaptureStep("goto", url=start_url)]

    match = _SEARCH_RE.search(goal)
    actionable = False
    if match:
        term = match.group(1).strip()
        if term:
            steps.append(CaptureStep("fill", selectors=list(_SEARCH_SELECTORS),
                                     value=term))
            steps.append(CaptureStep("press",
                                     selectors=list(_SEARCH_SELECTORS),
                                     key="Enter"))
            steps.append(CaptureStep("wait_for_load"))
            actionable = True

    if any(word in lowered for word in (
            "next page", "all pages", "paginate", "pagination", "every page",
            "page through")):
        steps.append(CaptureStep("paginate", selectors=list(_NEXT_SELECTORS),
                                 max_pages=5))
        actionable = True

    if any(word in lowered for word in ("scroll", "infinite", "load more")):
        steps.append(CaptureStep("scroll", max_rounds=5))
        actionable = True

    steps.append(CaptureStep("wait", ms=1000 if actionable else 2000))
    return steps


def _first_action(page, method_name, selectors, *args):
    method = getattr(page, method_name)
    last_error = None
    for selector in selectors:
        try:
            method(selector, *args)
            return selector
        except Exception as exc:  # the next selector may exist
            last_error = exc
    raise CaptureError(
        f"no matching element for {method_name} ({', '.join(selectors)}): "
        f"{last_error}")


def execute_goal(page, plan, evidence=None, timeout_ms=None):
    """Drive the plan on a page-like object; returns executed step records.

    ``timeout_ms`` is the caller's navigation deadline (A-5); it is honoured
    for page loads instead of a hard-coded value.
    """
    evidence = evidence if evidence is not None else []
    timeout = timeout_ms if timeout_ms else 30000
    executed = []
    for step in plan:
        record = {"action": step.action}
        if step.action == "goto":
            page.goto(step.url, timeout=timeout)
            record["url"] = page.url
        elif step.action == "fill":
            record["selector"] = _first_action(page, "fill", step.selectors,
                                               step.value)
            record["value_chars"] = len(step.value)
        elif step.action == "press":
            record["selector"] = _first_action(page, "press", step.selectors,
                                               step.key)
            record["key"] = step.key
        elif step.action == "click":
            record["selector"] = _first_action(page, "click", step.selectors)
        elif step.action == "wait_for_load":
            page.wait_for_load_state("networkidle", timeout=timeout)
        elif step.action == "wait":
            page.wait_for_timeout(step.ms)
        elif step.action == "scroll":
            for _ in range(max(1, step.max_rounds)):
                page.evaluate("window.scrollBy(0, window.innerHeight)")
                page.wait_for_timeout(500)
            record["rounds"] = max(1, step.max_rounds)
        elif step.action == "paginate":
            pages = 0
            for _ in range(max(1, step.max_pages)):
                try:
                    selector = _first_action(page, "click", step.selectors)
                except CaptureError:
                    break
                pages += 1
                record.setdefault("selectors", []).append(selector)
                page.wait_for_load_state("networkidle", timeout=timeout)
            record["pages"] = pages
        else:
            raise CaptureError(f"unknown capture step: {step.action!r}")
        record["url"] = getattr(page, "url", "")
        executed.append(record)
        evidence.append({"action": step.action, "url": record["url"]})
    return executed


_URL_KEYS = {"url", "start_url", "final_url", "referer", "referrer"}
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>\\]+", re.IGNORECASE)


def _redact_evidence_urls(node):
    """Strip credential query values from every URL before evidence is stored.

    The HAR is redacted, but the ``.evidence.json`` sidecar is written
    separately and must not become a bypass around that check (VB-14). Known
    URL keys and absolute URLs embedded in any other string are both handled,
    so a selector or message that happens to quote a URL cannot leak either.
    """
    if isinstance(node, dict):
        result = {}
        for key, value in node.items():
            if key in _URL_KEYS and isinstance(value, str):
                result[key] = security.redact_url(value)
            else:
                result[key] = _redact_evidence_urls(value)
        return result
    if isinstance(node, list):
        return [_redact_evidence_urls(item) for item in node]
    if isinstance(node, str):
        return _URL_IN_TEXT_RE.sub(
            lambda match: security.redact_url(match.group(0)), node)
    return node


def make_route_handler(policy):
    """Playwright route handler that blocks every forbidden request."""
    def handler(route):
        try:
            policy.check(route.request.url)
        except SecurityError:
            route.abort()
        else:
            route.continue_()
    return handler


def finalize_capture(raw_har_path, har_path, retain_raw=False):
    """Redact a raw HAR, prove no captured secret remains, store it privately."""
    raw = Path(raw_har_path)
    try:
        data = json.loads(raw.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CaptureError(f"raw HAR is unreadable: {exc}") from None
    secret_values = security.collect_secret_values(data)
    redacted = security.redact_har(data)
    leaks = security.find_secret_leaks(redacted, secret_values)
    if leaks:
        raw.unlink(missing_ok=True)
        raise CaptureError(
            "redaction failed: captured secret values remain; capture "
            "discarded and not stored")
    security.secure_mkdir(Path(har_path).parent)
    security.secure_write_text(
        har_path, json.dumps(redacted, separators=(",", ":")), mode=0o600)
    if retain_raw:
        try:
            security.encrypt_file_if_available(raw)
        except SecurityError as exc:
            raw.unlink(missing_ok=True)
            raise CaptureError(
                f"raw HAR could not be retained safely: {exc}") from None
    else:
        raw.unlink(missing_ok=True)
    return Path(har_path)


def build_capture_command(goal, start_url, har_path=None, headless=True,
                          browser="chromium", allowed_hosts=None,
                          authenticated=False, approved=False):
    """Build the argv for running a capture as a subprocess."""
    goal = validate_goal(goal)
    start_url = validate_url(start_url)
    har = Path(har_path) if har_path else Path("runs") / "capture.har"
    command = [sys.executable, "-m", "vektorbridge.capture",
               "--goal", goal, "--url", start_url,
               "--har", str(har), "--browser", browser]
    for host in sorted(allowed_hosts or ()):
        command.extend(["--allow-host", host])
    if headless:
        command.append("--headless")
    if authenticated:
        command.append("--authenticated")
    if approved:
        command.append("--approve")
    return command


def capture(goal, start_url, har_path, headless=True, browser="chromium",
            timeout_s=30, allowed_hosts=None, policy=None, steps=None,
            authenticated=False, approved=False, retain_raw=False):
    """Execute the goal in a browser and store a redacted HAR.

    Returns the HAR path. Raises CaptureError on policy failure, a missing
    browser, or a suspected secret leak — never a bare traceback.
    """
    goal = validate_goal(goal)
    start_url = validate_url(start_url)
    if authenticated and not approved:
        raise CaptureError(
            "capture of an authenticated session requires explicit approval")
    policy = policy or TargetPolicy.from_env(allowed_hosts)
    try:
        policy.check(start_url)
    except SecurityError as exc:
        raise CaptureError(f"FANGS preflight rejected the target: {exc}") from None

    plan = steps if steps is not None else plan_goal(goal, start_url)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise CaptureError(
            "Playwright is not installed. Install it with "
            "'pip install playwright' and then 'playwright install "
            f"{browser}' before capturing.") from None

    har = Path(har_path)
    security.secure_mkdir(har.parent)
    fd, raw_name = tempfile.mkstemp(dir=str(har.parent), prefix=".raw-capture-",
                                    suffix=".har")
    os.close(fd)
    os.chmod(raw_name, 0o600)
    raw = Path(raw_name)
    evidence = []
    try:
        with sync_playwright() as playwright:
            launcher = getattr(playwright, browser, None)
            if launcher is None:
                raise CaptureError(
                    f"Playwright has no browser named {browser!r}. "
                    "Use 'chromium', 'firefox', or 'webkit'.")
            try:
                browser_obj = launcher.launch(headless=headless)
            except Exception as exc:
                raise CaptureError(
                    f"Could not launch the {browser} browser: {exc}. Capture "
                    "needs a working browser; on a headless machine run with "
                    "headless=True.") from None
            try:
                context = browser_obj.new_context(record_har_path=str(raw))
                context.route("**/*", make_route_handler(policy))
                page = context.new_page()
                page.on("request", lambda request: evidence.append(
                    {"action": "request", "url": request.url}))
                try:
                    executed = execute_goal(
                        page, plan, evidence, timeout_ms=int(timeout_s * 1000))
                    page.wait_for_timeout(500)
                    final_url = getattr(page, "url", start_url)
                    policy.check(final_url)
                finally:
                    context.close()
            finally:
                browser_obj.close()
    except CaptureError:
        raw.unlink(missing_ok=True)
        raise
    except SecurityError as exc:
        raw.unlink(missing_ok=True)
        raise CaptureError(f"capture blocked by network policy: {exc}") from None
    except Exception as exc:
        raw.unlink(missing_ok=True)
        raise CaptureError(f"Capture failed: {exc}") from None

    try:
        finalize_capture(raw, har, retain_raw=retain_raw)
    except CaptureError:
        raw.unlink(missing_ok=True)
        raise
    capture_evidence = har.with_suffix(har.suffix + ".evidence.json")
    evidence_doc = _redact_evidence_urls({
        "goal": goal,
        "start_url": start_url,
        "final_url": final_url,
        "steps": executed,
        "network_events": evidence,
    })
    security.secure_write_text(capture_evidence, json.dumps(
        evidence_doc, indent=2), mode=0o600)
    return har


def main(argv=None):
    """CLI: python -m vektorbridge.capture --goal ... --url ... --har ..."""
    parser = argparse.ArgumentParser(
        description="Capture a HAR of a site being driven to a goal.")
    parser.add_argument("--goal", required=True,
                        help="the data wanted, in plain words")
    parser.add_argument("--url", required=True,
                        help="the start URL (http/https)")
    parser.add_argument("--har", required=True,
                        help="where to write the HAR file")
    parser.add_argument("--browser", default="chromium")
    parser.add_argument("--allow-host", action="append", default=[],
                        help="FANGS allowlist entry (repeatable)")
    parser.add_argument("--authenticated", action="store_true")
    parser.add_argument("--approve", action="store_true")
    parser.add_argument("--retain-raw", action="store_true")
    parser.add_argument("--headless", action="store_true")
    args = parser.parse_args(argv)
    try:
        har = capture(args.goal, args.url, args.har,
                      headless=args.headless, browser=args.browser,
                      allowed_hosts=args.allow_host,
                      authenticated=args.authenticated,
                      approved=args.approve,
                      retain_raw=args.retain_raw)
    except (ValueError, CaptureError) as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    print(f"HAR written to {har}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
