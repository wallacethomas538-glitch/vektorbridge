---
name: vektorbridge
description: Turn an approved public website into a typed Python API client: capture traffic to a redacted HAR, analyze per-origin endpoints and all auth requirements, generate a read-only stdlib client, verify live, then require approval to activate.
---

# VektorBridge

Turn an approved website into a typed API client VektorCode can call. The
site needs no public API: a browser performs a bounded task once, the traffic
is recorded, and the client is generated from that recording.

## Rules

- Only capture sites the user is allowed to access, and only with the site
  explicitly allowlisted for FANGS. Respect terms and rate limits. Never
  bypass a login wall, CAPTCHA, or other access restriction.
- Capturing a logged-in/authenticated session requires explicit approval.
- HAR files hold credentials until redacted. Never paste HAR contents into
  chat, issues, or commits. Never commit a `.har` file.
- Generated clients read secrets from environment variables only. Never
  hardcode a token, cookie, or key.
- Generated clients are read-only by default. Mutations need explicit
  activation plus an approval token; destruction needs a separate token.
- A generated client is untrusted until verified live and approved. A 200
  status alone proves nothing.

## Required pipeline

```
authorize target -> FANGS preflight -> capture -> antivirus -> analyze
-> generate -> antivirus -> verify live -> approve -> activate
```

A failed or unavailable security check stops the run.

## 1. Capture

Get the goal and start URL. Build and run the command where a browser exists
(local Termux by default; Daytona only if proven $0):

```python
from vektorbridge import build_capture_command
argv = build_capture_command(
    "search for boots and read every next page",
    "https://shop.example.com",
    har_path="runs/site.har",
    allowed_hosts=["shop.example.com"],
)
```

- The goal becomes a bounded plan: `goto`, `fill`, `press`, `paginate`,
  `scroll`, `wait`. A goal with no actionable keyword records only initial
  navigation — say so, do not imply a multi-step task ran.
- Every request, redirect, and subresource is validated; forbidden
  destinations are aborted.
- If Playwright or a browser is missing, `capture()` raises a clear
  `CaptureError`. Report it; do not retry blindly.
- Reuse an existing redacted HAR when one is available.

## 2. Analyze

```python
from vektorbridge import analyze
spec = analyze("runs/site.har")  # or analyze(har_dict)
```

`ApiSpec` contains `origins`, `base_url`, and deduplicated `endpoints`
(origin, method, conservative path template, query params, body fields with
types, risk, and `auth_requirements`). Multi-origin traffic is preserved.
Auth keeps every requirement — bearer/basic, API key header or query, CSRF,
cookie — and never the captured value.

## 3. Generate

```python
from vektorbridge import generate_all
generate_all(spec, "clients/site")
```

Writes `api_client.py`, `README.md`, `example_usage.py` transactionally.
Generated code is compiled, AST-inspected, and Antivirus-scanned; the
artifact ends in `STATIC_CHECKED`. The previous known-good directory is kept
under `clients/site.versions/`.

## 4. Verify live

Provide a runner that calls a read-only function against the real approved
target and returns expected/actual evidence:

```python
from vektorbridge import verify_live
verify_live("clients/site", runner=my_runner)
```

Success moves the artifact to `LIVE_VERIFIED`; failure marks it `FAILED` and
blocks approval. Reports are stored separately under `reports/`.

## 5. Approve and activate

```python
from vektorbridge import approve_client, activate_client
approve_client("clients/site", approver="Wallace", note="reviewed",
               token=my_approval_token)
activate_client("clients/site")
```

Only an approved artifact can become active. The registry records the active
pointer and rebuild history; rollback restores the previous known-good
client, and refuses a source that is not still APPROVED/ACTIVE or whose files
no longer match the recorded hashes.

## 6. Runtime authorization

Set the env vars from the generated README. Missing credentials fail before
any request. Mutating calls also require:

```
VEKTORBRIDGE_ENABLE_WRITES=1
VEKTORBRIDGE_APPROVAL_TOKEN=<Aegis approval>
VEKTORBRIDGE_APPROVAL_RECORD='<json from pipeline.approval_env()>'
```

The token must match the digest, scope, and expiry recorded at approval time.
Destructive calls additionally require `VEKTORBRIDGE_ENABLE_DESTRUCTIVE=1`
and `VEKTORBRIDGE_DESTRUCTIVE_TOKEN`. Approval of capture is not approval of
future calls.

## 7. Scraping (Phase 2, design only)

Use stdlib HTML extraction first; BeautifulSoup only when demonstrated
necessary and explicitly enabled; Playwright only for rendered content behind
a separate approval. Every scraped field must carry provenance. Do not treat
browser automation as permission to ignore a site's rules.

## 8. Hand over

Tell the user which endpoints the client wraps, which environment variables
it needs, what was verified live, and that activation required approval. Keep
the generated README as usage notes.
