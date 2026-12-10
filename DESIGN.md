# VektorBridge — Design (working name; Wallace decides the final name)

**Status:** Phase 1 corrective round under review (Dec 10, 2026). Built on
branch `fix/bigchat-hold-round1`; no merge, deploy, release, or sale.
Governance: Gemini builds, Mewsa verifies, Big Chat reviews, Wallace decides.

## Where the concept comes from

Studied, not copied: `kalil0321/reverse-api-engineer` v0.16.0 (MIT), read-only
inspection at `~/workspace/reverse-api-inspect`, commit `e3aae749`.
Per Wallace's IP rule (Oct 31): learn from concepts only, build it our way.
No code from that repo goes into VektorFlow.

## The concept, in one line

An approved public website becomes a typed API client VektorCode can call:
give it a bounded goal and a URL, a browser executes the task while the
traffic is recorded, the recording is analyzed, and a client is generated —
then verified live and approved before use.

## Required pipeline order

```
Target authorization -> FANGS preflight -> Capture -> Antivirus
-> Analysis -> Generation -> Antivirus -> Verification -> Approval
-> Activation
```

Each stage is a gate. A failed or unavailable security check prevents
progression; a failed verification cannot replace the active client.

## Phase 1 — what exists now

1. **Capture (Playwright).**
   - Goal is converted to an explicit, bounded plan: `goto`, `fill`, `press`,
     `paginate`, `scroll`, `wait`. A goal without an actionable keyword
     records initial navigation only, and the limitation is documented.
   - FANGS allowlist required; every request/redirect/subresource validated
     and blocked if it leaves an approved public destination.
   - Authenticated capture requires explicit approval.
   - Raw HAR is written 0600 to a private temp file, redacted, checked for
     leaked secret values, then stored 0600; raw is deleted unless encrypted
     retention is explicitly enabled.
2. **Analysis.** HAR -> `ApiSpec`: per-origin endpoints (multi-origin is
   preserved, not collapsed), static assets filtered, every auth requirement
   kept (bearer/basic/API key header or query/CSRF/cookie, with CSRF-cookie
   relationship), and conservative path templating (year/version segments do
   not become `{id}`; `confirm_ids` allows human confirmation).
3. **Generation.** Typed stdlib-only client, README, example.
   - Hostile-input safe: strict identifiers, `repr` literals, token-validated
     header names, validated methods/paths, AST inspection, compilation.
   - Read-only by default; mutations need explicit activation plus an
     approval token; destructive calls need a separate token.
   - Missing credentials fail before any network call; 401/403 is an
     `AuthenticationError`; retries are bounded and idempotent-only.
   - Transactional staging and atomic replacement; previous known-good kept.
4. **Lifecycle.** `GENERATED -> STATIC_CHECKED -> LIVE_VERIFIED -> APPROVED
   -> ACTIVE`; a failed stage prevents progression.
5. **Registry.** SQLite (stdlib) with versioned records, append-only rebuild
   history, active/candidate pointers, leases, and crash recovery.
6. **Scraping and self-healing.** Permission model (authorization, terms,
   robots, rate limits, cache), stdlib-first extraction with provenance, and
   rebuild controls (lease, retry/backoff, breaker, cooldown, health
   contracts).

## Deliberate differences from the studied tool

1. **Secrets via env vars, never hardcoded.** Captured credentials are
   redacted; generated code never embeds them.
2. **Approval-gated capture and mutation.** Aegis approval is required for
   authenticated capture and for generated writes; capture approval is not
   approval of every future call.
3. **Free-tier-first + $0 ledger.** Local Termux capture is the default;
   no paid services are introduced.
4. **Python-first, VektorCode-native.** One language done well in our style.

## Phases

- **Phase 1:** capture, analysis, generation, verification states.
- **Phase 2:** scraping fallback, registry-backed self-healing, operational
  hardening — design in `PHASE2-DESIGN.md`; no build without authorization.
- **Phase 3:** verification harness and first approved target.
- **Phase 4:** skill wiring and production use.

## Open decisions (Wallace)

- Final name — **VektorBridge** is the working name.
- First target site to prove it on — nosignups.net was proposed; its hidden
  endpoint was flaky on a Nov 19 check.
- Permanent registry backend — SQLite is the recommended decision.
- Daytona — only if demonstrably $0 with no billing exposure.

## Limits, stated up front

- Needs a browser for capture; Playwright may be unavailable on a device.
- Logged-in sites need the user's session and approval; CAPTCHA/2FA require
  manual capture. VektorBridge does not bypass access restrictions.
- HARs hold secrets until redacted; they are never committed or shared.
- Only approved public sites; respect terms and rate limits.
- A generated client is untrusted until verified live and approved.
