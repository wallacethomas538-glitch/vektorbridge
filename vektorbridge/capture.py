"""Playwright HAR capture.

Phase 1 provides the command builder and a clean failure path: validating
the goal and URL, and running a real capture only when Playwright and a
browser are actually available. In this environment there is no live browser,
so capture() fails cleanly with a clear error instead of pretending.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from urllib.parse import urlparse

__all__ = ["CaptureError", "validate_goal", "validate_url",
           "build_capture_command", "capture", "main"]


class CaptureError(Exception):
    """A capture could not run: bad input, missing Playwright, or no browser."""


def validate_goal(goal):
    """A goal must be a non-empty string naming the data wanted."""
    if not isinstance(goal, str) or not goal.strip():
        raise ValueError("goal must be a non-empty string")
    return goal.strip()


def validate_url(url):
    """A start URL must be an http(s) URL with a host."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("start URL must be a non-empty string")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"start URL must be an http(s) URL with a host, got: {url!r}")
    return url.strip()


def build_capture_command(goal, start_url, har_path=None, headless=True,
                          browser="chromium"):
    """Build the argv for running a capture as a subprocess.

    The command runs this module (`python -m vektorbridge.capture`), which
    drives Playwright and records the traffic to a HAR file.
    """
    goal = validate_goal(goal)
    start_url = validate_url(start_url)
    har = Path(har_path) if har_path else Path("runs") / "capture.har"
    command = [sys.executable, "-m", "vektorbridge.capture",
               "--goal", goal, "--url", start_url,
               "--har", str(har), "--browser", browser]
    if headless:
        command.append("--headless")
    return command


def capture(goal, start_url, har_path, headless=True, browser="chromium",
            timeout_s=30):
    """Record a HAR of the browser performing the goal at the start URL.

    Returns the HAR path. Raises CaptureError when Playwright is not
    installed or no browser can be launched — never a bare traceback.
    """
    goal = validate_goal(goal)
    start_url = validate_url(start_url)
    har = Path(har_path)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise CaptureError(
            "Playwright is not installed. Install it with "
            "'pip install playwright' and then 'playwright install "
            f"{browser}' before capturing.") from None

    har.parent.mkdir(parents=True, exist_ok=True)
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
                    f"Could not launch the {browser} browser: {exc}. "
                    "Capture needs a working browser; on a headless "
                    "machine run with headless=True.") from None
            try:
                context = browser_obj.new_context(record_har_path=str(har))
                page = context.new_page()
                page.goto(start_url, timeout=timeout_s * 1000)
                page.wait_for_timeout(2000)
                context.close()
            finally:
                browser_obj.close()
    except CaptureError:
        raise
    except Exception as exc:
        raise CaptureError(f"Capture failed: {exc}") from None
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
    parser.add_argument("--headless", action="store_true")
    args = parser.parse_args(argv)
    try:
        har = capture(args.goal, args.url, args.har,
                      headless=args.headless, browser=args.browser)
    except (ValueError, CaptureError) as exc:
        print(f"capture failed: {exc}", file=sys.stderr)
        return 1
    print(f"HAR written to {har}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
