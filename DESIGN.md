# VektorBridge — Design (working name; Wallace decides the final name)

**Status:** build ORDERED by Wallace Nov 19 ~02:47 EST (voice call) — write
it up, test it on VektorCode, 20 tests (he corrected from 200), start the
GitHub repo. Big Chat design review still owed (governance: Gemini builds,
Mewsa verifies, Big Chat reviews, Wallace decides).

## Where the concept comes from

Studied, not copied: `kalil0321/reverse-api-engineer` v0.16.0 (MIT), read-only
inspection at `~/workspace/reverse-api-inspect`, commit `e3aae749`.
Per Wallace's IP rule (Oct 31): learn from concepts only, build it our way.
No code from that repo goes into VektorFlow.

## The concept, in one line

Any website becomes a typed API client VektorCode can call: give it a goal in
plain words and a URL, a browser does the task while the network traffic is
recorded, a model reads that recording, and out comes a working client.

## Why it fits VektorFlow

It is the universal-clone vision in miniature: "able to run ANYTHING,
integrate with any kind of business." A supplier's site, a store admin, any
service a customer needs talking to — if a browser can use it, VektorCode can
get a client for it. First uses: supplier sites for Rook, store admin for
Sentinel, any integration a buyer asks for.

## How ours works (our own parts, our own code)

1. **Capture — Playwright.** Already decided Nov 18 (Big Chat report
   delivered). Playwright records a HAR file natively. Capture runs local
   (Termux) or in Daytona — never on Render free tier, where Chromium cannot
   fit in 512 MB.
2. **Analysis — free-tier-first cascade.** VektorCode's existing routing
   (Gemini Hydrogen / Groq Qwen / local Ollama) plus the $0 cost ledger. The
   model reads the HAR and identifies endpoints, parameters, and auth.
3. **Generation — typed Python client, VektorCode's own style.** Typed
   functions, retries, timeouts, plus a README and an example script. Python
   first; other languages later.
4. **Verification — TEST-FIRST.** The generated client must run against the
   live site and return real data before it is trusted. A 200 alone proves
   nothing.
5. **Skill — a VektorCode skill** (same pattern as Hypit and VektorGraph),
   so VektorCode knows how to drive it.

## Deliberate differences from the studied tool (ours, better for us)

1. **Secrets via env vars, never hardcoded.** The studied tool hardcodes the
   cookies and tokens it captures into the client. Ours does not — secrets
   live in env vars, and the client re-authenticates when they expire.
2. **Approval-gated capture.** Capturing a site Wallace is logged into needs
   his tap (Aegis gate). HAR files never go into chat and never get committed
   — they hold live credentials.
3. **Free-tier-first + $0 ledger.** The studied tool reports cost after the
   run; ours routes free first and proves $0.
4. **Python-first, VektorCode-native.** The studied tool supports ten
   languages; we do one well first, in our own codebase style.

## Phases

- **Phase 0:** Big Chat reviews this design. (This document is the review
  packet's core.)
- **Phase 1:** Capture — Playwright HAR recording as a VektorCode skill
  command.
- **Phase 2:** Analysis + generation — model reads the HAR, writes the typed
  client.
- **Phase 3:** Verification harness — run the client live, check real data.
- **Phase 4:** Skill wiring + first real target site.

## Open decisions (Wallace)

- Final name — **VektorBridge** is the working name.
- First target site to prove it on — **nosignups.net proposed by Wallace
  Nov 19**: a directory of no-signup open-source tools that loads its tool
  list from a hidden prod endpoint (public data, no login — the easiest
  possible first live test). Note: the prod endpoint failed to load on a
  Nov 19 check and the site fell back to an embedded dataset, so the
  endpoint may be flaky — the client can only be as good as the endpoint.
- Where capture runs — Termux local or Daytona.
- Python-only first, or add a second language early.

## Limits, stated up front

- Needs a model: free tiers cap the work (Hydrogen 20 requests/day).
- Logged-in sites need his session; captchas and 2FA need him to capture
  manually.
- HARs hold secrets — handled as credentials, never shared.
- Only sites he is allowed to access; respect their terms and rate limits.
- A generated client is untrusted until it is verified live.
