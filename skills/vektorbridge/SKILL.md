---
name: vektorbridge
description: Turn any website into a typed Python API client: capture its traffic to a HAR file, analyze the endpoints and auth, generate a stdlib-only client, and verify it live.
---

# VektorBridge

Turn a website into a typed API client VektorCode can call. The site needs no
public API: a browser does the task once, the traffic is recorded, and the
client is generated from that recording.

## Rules

- Only capture sites the user is allowed to access. Respect their terms and
  rate limits. Never capture a site the user is logged into without their
  explicit tap — approval-gated capture.
- HAR files hold live credentials (cookies, tokens, keys). Never paste HAR
  contents into chat, issues, or commits. Never commit a `.har` file.
- Generated clients read secrets from environment variables only. Never
  hardcode a captured token, cookie, or key into generated code.
- A generated client is untrusted until it is verified live: run it against
  the real site and confirm it returns real data. A 200 status alone proves
  nothing.

## 1. Capture

Get the goal in the user's words ("fetch all open roles with title, location
and team") and a start URL. Then build the capture command:

```python
from vektorbridge import build_capture_command
argv = build_capture_command(goal, start_url, har_path="runs/site.har")
```

Run it where a browser exists — local Termux or Daytona, never Render free
tier (Chromium does not fit in 512 MB). The run writes a HAR file. If
Playwright or a browser is missing, `capture()` fails with a clear
`CaptureError` — report that, do not retry blindly.

Reuse an earlier capture when one exists: a saved HAR can be re-analyzed
without browsing again.

## 2. Analyze

```python
from vektorbridge import analyze
spec = analyze("runs/site.har")  # or analyze(har_dict)
```

`analyze` returns an `ApiSpec`: `name`, `base_url`, and deduplicated
`endpoints` (method, path template with `{id}` for numeric segments, query
params, body fields with types, auth kind). Auth is detected as bearer,
api_key, csrf, cookie, or none — recorded as a kind plus the environment
variable that will hold it, never the captured value.

## 3. Generate

```python
from vektorbridge import generate_all
generate_all(spec, "clients/site")
```

This writes `api_client.py` (typed functions, stdlib `urllib` only, no
dependencies), `README.md`, and `example_usage.py`. One function per
endpoint: `list_<resource>` for collections, `get_<resource>_by_id`,
`create_<resource>`, `update_<resource>_by_id`, `delete_<resource>_by_id`.

## 4. Verify

Read the generated client and its README before running anything: it is
generated code. Then run it with the auth environment variables set and
check the output holds real data from the site, not just a 200 status. If
an endpoint is missing, capture again with a more specific goal — do not
hand-edit the generated client to guess at it.

## 5. Hand it over

The client lives in the output directory from step 3. Tell the user which
endpoints it wraps, which environment variables it needs, and what you
verified live. Keep the generated README as usage notes.
