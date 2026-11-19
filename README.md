# VektorBridge

Turn any website into a typed Python API client. A browser does the task
once, the traffic is recorded to a HAR file, and a client is generated from
that recording — no public API needed.

## How it works

1. **Capture** — Playwright records the site's network traffic to a HAR file
   while the browser performs the goal. Runs local (Termux) or in Daytona,
   never on Render free tier (Chromium does not fit in 512 MB).
2. **Analyze** — `vektorbridge.analyze()` reads the HAR into an `ApiSpec`:
   deduplicated endpoints, query and body params, and detected auth
   (bearer, API key, CSRF, cookie, or none).
3. **Generate** — `vektorbridge.generate_all()` writes a typed, stdlib-only
   Python client (`urllib`, no dependencies), a README, and an example
   script. One function per endpoint.
4. **Verify** — the generated client is untrusted until it runs against the
   live site and returns real data. A 200 status alone proves nothing.

## Secrets

Secrets are read from environment variables at call time. Generated code
never contains a captured token, cookie, or key. That is deliberate — the
tool this concept was studied from hardcodes captured credentials, and
VektorBridge does not.

## Usage

```python
from vektorbridge import analyze, build_capture_command, generate_all

argv = build_capture_command(
    "fetch all open roles with title, location and team",
    "https://example.com/careers",
    har_path="runs/site.har",
)
# run argv where a browser exists; it writes runs/site.har

spec = analyze("runs/site.har")
generate_all(spec, "clients/site")
```

Then set the auth environment variables listed in the generated README and
run the client.

## Skill

`skills/vektorbridge/SKILL.md` is the VektorCode skill file: it tells an
agent how to drive capture, analyze, generate, and verify.

## Development

```bash
python3 -m pytest tests/ -q
```

Python >= 3.11, stdlib only. No runtime dependencies.
