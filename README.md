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

- **No SSRF**: loopback, private, link-local, reserved, multicast, CGNAT
  (`100.64.0.0/10`), TEST-NET, benchmarking, and metadata addresses are
  rejected; DNS is resolved and every answer checked; redirects are
  revalidated and an HTTPS target may not be downgraded to HTTP. Browser
  capture traffic goes through a local pinned proxy that resolves each host
  exactly once, validates every returned address, and dials a validated
  address itself — Chromium never re-resolves a target hostname, so there
  is no check-then-connect DNS-rebinding gap (QUIC/WebRTC UDP bypass paths
  are disabled at launch).
- **Credentials at rest**: raw HARs go to a private temp file (0600),
  credential values are redacted, and the redacted artifact is stored 0600.
  Raw captures are deleted unless encrypted retention is explicitly enabled.
- **Code generation is hostile-input safe**: identifiers are sanitised,
  literals serialised with `repr`, header names validated as tokens, methods
  and paths validated, and the generated module compiled and AST-inspected.
- **Read-only by default**: generated mutating calls raise unless
  `VEKTORBRIDGE_ENABLE_WRITES=1`, `VEKTORBRIDGE_APPROVAL_TOKEN`, and
  `VEKTORBRIDGE_APPROVAL_RECORD` (the JSON record from `approval_env()`) are
  all set. The token is checked against the SHA-256 digest, scope, and expiry
  recorded at approval time — a presence-only check is not an approval.
  Destructive calls additionally need
  `VEKTORBRIDGE_ENABLE_DESTRUCTIVE=1` and
  `VEKTORBRIDGE_DESTRUCTIVE_TOKEN`.
- **Antivirus cannot be skipped**: `generate_all(..., scan=False)` raises
  rather than recording a clean verdict from a scan that never ran.
- **Antivirus is mandatory and real**: only a real engine (`clamscan`)
  returning `clean` clears an artifact. The hash-blocklist/behaviour
  fallback never reports `clean`; its `limited` result — like
  `unavailable` (no engine, unknown/stale signatures, scanner failure) —
  BLOCKS progression: generation cannot reach `STATIC_CHECKED` and capture
  cannot advance without real clearance. Every generated artifact file is
  scanned, and the manifest records scanner identity, engine and signature
  database versions, timestamp, result, and artifact SHA-256. Set
  `VEKTORBRIDGE_CLAMAV_UPDATE=1` to run `freshclam` before scanning
  (any freshclam failure blocks, even with an existing signature database); unknown-age signatures block, as do signatures older than
  `VEKTORBRIDGE_CLAMAV_MAX_SIG_AGE_DAYS` (default 30). Suspicious
  files are quarantined (0700 dir, 0600 non-executable `.quarantined`
  name), never silently deleted and never runnable from quarantine.
- **Security bots CI**: `.github/workflows/security.yml` runs FANGS,
  Antivirus (real ClamAV + EICAR), SAST (Bandit), dependency (pip-audit),
  and secret-scanning (detect-secrets, entire repository against the audited baseline) jobs on push/PR; any failure fails
  the run.
- **Known-good retention**: each generation keeps a copy under
  `<name>.versions/`; the newest `VEKTORBRIDGE_KEEP_VERSIONS` (default 5)
  are retained and older ones pruned. An interrupted replace is recovered
  from `.<name>.old` on the next run instead of leaving the live path missing.
- **Retention**: captures, verification reports, and quarantine evidence are
  purged by `maintenance()` after `VEKTORBRIDGE_RETENTION_SECONDS`
  (default 7 days); the capture path calls it on every run.
- **Fail closed**: a missing credential raises before any network call;
  401/403 raises `AuthenticationError`; retries are bounded and only for
  idempotent methods.
- **Pinned connections**: the generated client resolves a host once,
  validates *that address*, and opens the socket to that literal address
  (SNI still uses the hostname), so a DNS answer that changes after
  validation cannot redirect the connection. The registry database and its
  WAL sidecars are `0600`.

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
approve_client("clients/site", approver="Wallace", token=my_approval_token)
activate_client("clients/site")
```

`verify_live` only records success when the runner actually invoked a
generated client function and returned non-empty evidence plus an actual
value matching a declared contract. The approval token is stored only as a
digest; export the recorded approval to the generated client's runtime with
`pipeline.approval_env("clients/site")` as
`VEKTORBRIDGE_APPROVAL_RECORD`.

## Development

```bash
python3 -m pytest tests/ -q
```

Python >= 3.11. Runtime is stdlib only. Playwright is optional (capture);
BeautifulSoup is optional (CSS-selector scraping only); `clamscan` is used
when present.

See `DESIGN.md` and `PHASE2-DESIGN.md` for the architecture and the Phase 2
decisions. The VektorCode skill lives at `skills/vektorbridge/SKILL.md`.
