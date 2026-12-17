# VektorBridge — Phase 2 Design (revised for Big Chat re-review)

**Status:** design revision only. No Phase 2 build is authorized by this
document. Decisions follow Big Chat's recommendations unless Wallace says
otherwise: SQLite registry, local Termux capture, on-use health checks with
cooldown, scheduled rebuilding disabled until explicitly authorized,
read-only generated clients, Aegis approval for mutations, and security
failure means no activation.

## A. Scraping fallback

Direction: keep the dependency-light approach.

- **Standard library first.** `html.parser` with a small extraction model:
  tag + optional attribute filters + text, multiple-value support.
- **CSS selectors are not part of the stdlib model.** A selector rule is
  rejected unless BeautifulSoup is installed *and* the caller explicitly opts
  in. Any added dependency must pass dependency/security review.
- **Playwright only for rendered content**, behind a separate approval gate,
  when requested information depends on JavaScript-rendered output.
- **No bypasses.** No login-wall bypass, CAPTCHA bypass, or circumvention of
  a site's access restrictions. Browser automation is not a permission
  loophole.
- **Permission model.** Explicit target authorization, acknowledgement of
  the site's terms/access policy, robots.txt interpretation with longest-match
  Allow/Disallow, per-origin rate limits, cache TTL/invalidation.
- **Provenance.** Every extracted field records source URL, extraction rule,
  capture time, and last verification time. Scraping produces a normalized
  `ApiSpec` like the endpoint-based client.

## B. Registry (SQLite recommended)

Use Python's stdlib `sqlite3`. No paid infrastructure, real transactions,
and durable rebuild history.

Records:

- **Site** — canonical source identity.
- **Client version** — immutable versioned record with artifact directory,
  state, and redacted spec/auth metadata.
- **Specification** — endpoint/scraping definitions.
- **Authentication** — kind, location, header/query/cookie name, env-var
  reference. Never credential values.
- **Verification** — last successful verification and evidence.
- **Active version** — currently trusted client pointer.
- **Candidate version** — rebuild awaiting verification.
- **Rebuild history** — append-only: timestamp, result, failure reason.
- **Security evidence** — FANGS and Antivirus results, including which
  scanner actually ran.

Requirements: every mutation is transactional and recoverable after
interruption. Dangling active/candidate pointers are repaired on open;
running jobs from a dead process are marked abandoned; expired leases are
released. Credential values and sensitive query strings are never stored.

## C. Self-healing (redesign required)

Lifecycle:

1. **Detect** — health check using a site-specific response contract, not
   HTTP status alone. An HTML error page with HTTP 200 fails.
2. **Isolate** — mark degraded/broken, preserve the previous version,
   acquire a per-client rebuild lease.
3. **Rebuild** — capture/re-scrape into an isolated candidate directory.
4. **Security inspection** — FANGS and Antivirus; failed or unavailable
   required checks prevent progression.
5. **Verify** — test against the real source with defined data and
   behavioural invariants; no write operations during verification.
6. **Activate** — require human approval, atomically switch the active
   pointer, preserve rollback.
7. **Record** — save result, evidence, timestamp, previous/current versions.

Additional controls:

- Do not rebuild on every ordinary call: use cached health results with a
  configurable freshness interval, per-site cooldown, and bounded retries.
- A successful response must satisfy the site contract (expected fields,
  valid types, nonempty results where appropriate).
- A site returning HTML with HTTP 200 fails verification.
- A successful rebuild does not automatically authorize new writes or
  expanded permissions.
- A failed rebuild never replaces the previous known-good artifact.

## D. Free-tier infrastructure

- Local Termux remains the default capture environment.
- Daytona is conditional on demonstrated $0 operation with no unexpected
  billing exposure.
- BeautifulSoup remains optional; any added dependency requires review.
- No Render free-tier browser execution.

## E. Operational defaults

- Generated clients are read-only by default.
- Mutating operations require Aegis approval at execution time.
- Destructive operations require separate authorization.
- Scheduled rebuilding is disabled until explicitly authorized.
- Health checks are configurable on-use with cooldown.
- Scraping is limited to public, approved sources.
- Activation requires a verified candidate plus required approval.
- Previous known-good clients are always preserved.
- Antivirus/FANGS failure means no activation.

## F. Open items for Wallace

- Confirm SQLite as the permanent registry backend.
- Confirm the first approved live target.
- Confirm whether/when scheduled rebuilding is authorized.
- Confirm Daytona's $0 status before it is used.
- Confirm the retention window for redacted captures and reports.
