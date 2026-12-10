# VektorBridge

Turn an approved, public website into a typed Python API client. A browser
performs a bounded task once, the traffic is recorded to a HAR file, and a
stdlib-only client is generated from that recording — no public API needed.

## Pipeline

Every run follows the same ordered gates:

```
Target authorization -> FANGS preflight -> Capture -> Antivirus
-> Analysis -> Generation -> Antivirus -> Verification -> Approval
-> Activation
```

A failure at any gate stops progression. Security failures mean no
activation.

## What is implemented

1. **Capture** — Playwright records traffic while executing an explicit,
   bounded goal plan (`goto`, `fill`, `press`, `paginate`, `scroll`, `wait`).
   A natural-language goal with no actionable keyword records the initial
   navigation; the limitation is stated rather than implied.
   * Capture requires a FANGS allowlist (`allowed_hosts` or
     `VEKTORBRIDGE_ALLOWED_HOSTS`).
   * Every browser request, including redirects and subresources, is checked
     and aborted if it leaves an approved public destination.
   * Capturing an authenticated session requires explicit approval.
2. **Analyze** — `vektorbridge.analyze()` reads the HAR into an `ApiSpec`:
   per-origin endpoints, query/body params, and *every* auth requirement
   (bearer, basic, API key in a header **or query**, CSRF, cookie). Combined
   cookie+CSRF survives; query API keys stay in the query.
3. **Generate** — `generate_all()` writes a typed client, README, and example
   with staging, static compilation, AST inspection, Antivirus scanning, and
   atomic replacement. The previous known-good version is preserved.
4. **Verify** — artifacts advance only through
   `GENERATED -> STATIC_CHECKED -> LIVE_VERIFIED -> APPROVED -> ACTIVE`.
   Live verification must produce expected/actual evidence; a 200 alone
   proves nothing.
5. **Registry** — stdlib SQLite with versioned records, append-only rebuild
   history, active/candidate pointers, leases, and crash recovery.

## Security model

- **No SSRF**: loopback, private, link-local, reserved, multicast, and
  metadata addresses are rejected; DNS is resolved and every answer checked;
  redirects are revalidated (DNS-rebinding resistant by re-resolution).
- **Credentials at rest**: raw HARs go to a private temp file (0600),
  credential values are redacted, and the redacted artifact is stored 0600.
  Raw captures are deleted unless encrypted retention is explicitly enabled.
- **Code generation is hostile-input safe**: identifiers are sanitised,
  literals serialised with `repr`, header names validated as tokens, methods
  and paths validated, and the generated module compiled and AST-inspected.
- **Read-only by default**: generated mutating calls raise unless
  `VEKTORBRIDGE_ENABLE_WRITES=1` *and* `VEKTORBRIDGE_APPROVAL_TOKEN` are set.
  Destructive calls additionally need
  `VEKTORBRIDGE_ENABLE_DESTRUCTIVE=1` and
  `VEKTORBRIDGE_DESTRUCTIVE_TOKEN`.
- **Fail closed**: a missing credential raises before any network call;
  401/403 raises `AuthenticationError`; retries are bounded and only for
  idempotent methods.
- **Antivirus**: uses real `clamscan` when installed, otherwise a documented
  hash-blocklist/behaviour fallback; the scanner that ran is recorded.
  Unavailable scanning blocks progression; suspicious files are quarantined,
  never silently deleted.

## Usage

```python
from vektorbridge import build_capture_command, analyze, generate_all

argv = build_capture_command(
    "search for boots and read every next page",
    "https://shop.example.com",
    har_path="runs/site.har",
    allowed_hosts=["shop.example.com"],
)
# run argv where a browser exists; it writes a redacted runs/site.har

spec = analyze("runs/site.har")
generate_all(spec, "clients/site")   # ends in STATIC_CHECKED
```

Then verify live against the approved target and, only after approval,
activate:

```python
from vektorbridge import verify_live, approve_client, activate_client

verify_live("clients/site", runner=my_live_runner)
approve_client("clients/site", approver="Wallace")
activate_client("clients/site")
```

## Development

```bash
python3 -m pytest tests/ -q
```

Python >= 3.11. Runtime is stdlib only. Playwright is optional (capture);
BeautifulSoup is optional (CSS-selector scraping only); `clamscan` is used
when present.

See `DESIGN.md` and `PHASE2-DESIGN.md` for the architecture and the Phase 2
decisions. The VektorCode skill lives at `skills/vektorbridge/SKILL.md`.
