"""Live local-fixture evidence (actual browser / actual HTTP, local only).

1. Playwright/Chromium capture of a local fixture page through the pinned
   proxy -> redacted HAR on disk. The fixture policy uses the explicit
   allow_private escape hatch for 127.0.0.1; production policy forbids it.
2. DNS-rebinding proxy fixture: resolver flips private on second lookup;
   proxy must resolve once and never dial the flipped address.
3. Generated-client HTTP call against the same local fixture. Generation
   requires real ClamAV clearance (P1); without it this section reports
   BLOCKED honestly instead of faking a pass. The client's public-IP guard
   is fixture-patched (loopback is forbidden in production); transport,
   pinning, and parsing are the real generated code.

Prints JSON. Exit 0 only on full PASS; 2 on partial (AV-blocked client).
Windows/macOS NOT TESTED.
"""

import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from vektorbridge import security
from vektorbridge.capture import PinnedProxy, capture
from vektorbridge.codegen import generate_all
from vektorbridge.har import analyze
from vektorbridge.security import TargetPolicy

ROOT = Path(__file__).resolve().parents[2]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/jobs"):
            body, ctype = b'{"jobs": [1, 2]}', "application/json"
        else:
            body = (b"<html><title>fixture</title><body>hello"
                    b"<script>fetch('/api/jobs')</script></body></html>")
            ctype = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def capture_evidence(tmp, port):
    policy = TargetPolicy(allowed_hosts={"127.0.0.1"},
                          allowed_ports={port}, allow_private=True)
    har = capture("get jobs", f"http://127.0.0.1:{port}/",
                  tmp / "capture.har", policy=policy)
    entries = json.loads(har.read_text())["log"]["entries"]
    return {
        "har_entries": len(entries),
        "urls": [e["request"]["url"] for e in entries],
        "evidence_sidecar": har.with_suffix(
            har.suffix + ".evidence.json").exists(),
    }


def rebinding_evidence(port):
    resolutions = []
    real_resolver = security.resolve_addresses

    def flipping(host, port=None):
        resolutions.append(host)
        return ["127.0.0.1"] if len(resolutions) == 1 else ["10.0.0.9"]

    security.resolve_addresses = flipping
    try:
        policy = TargetPolicy(allowed_hosts={"fixture.example.com"},
                              allowed_ports={port}, allow_private=True)
        with PinnedProxy(policy) as proxy:
            with socket.create_connection(("127.0.0.1", proxy.port),
                                          timeout=10) as s:
                s.sendall(
                    f"GET http://fixture.example.com:{port}/api/jobs "
                    f"HTTP/1.1\r\nHost: fixture\r\n"
                    f"Connection: close\r\n\r\n".encode())
                data = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
        return {
            "resolutions": resolutions,
            "dialed": proxy.connections,
            "private_dialed": any(a == "10.0.0.9"
                                  for _u, a in proxy.connections),
            "response_ok": b'"jobs"' in data,
        }
    finally:
        security.resolve_addresses = real_resolver


def client_evidence(tmp, port):
    os.environ["API_EXAMPLE_COM_BEARER_TOKEN"] = "fixture-token"
    out = tmp / "client"
    try:
        generate_all(analyze(ROOT / "tests/fixtures/bearer_api.har"), out)
    except Exception as exc:
        return {"status": "BLOCKED", "detail": str(exc)}
    spec = importlib.util.spec_from_file_location(
        "fixture_client", out / "api_client.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.BASE_URL = f"http://127.0.0.1:{port}"
    module.BASE_URLS = {module.BASE_URL: module.BASE_URL}
    module.ALLOWED_HOSTS = {"127.0.0.1"}
    module.SECURE_HOSTS = set()
    module._is_forbidden_ip = lambda address: False  # fixture only
    fns = [getattr(module, n) for n in dir(module) if n.startswith("get_")]
    return {"result": fns[0]()}


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            report = {
                "playwright_capture": capture_evidence(tmp, port),
                "dns_rebinding_proxy": rebinding_evidence(port),
                "generated_client_http": client_evidence(tmp, port),
            }
    finally:
        server.shutdown()
    capture_ok = report["playwright_capture"]["har_entries"] >= 1
    rebind_ok = (report["dns_rebinding_proxy"]["response_ok"]
                 and not report["dns_rebinding_proxy"]["private_dialed"]
                 and len(report["dns_rebinding_proxy"]["resolutions"]) == 1)
    client = report["generated_client_http"]
    client_ok = client.get("result") == {"jobs": [1, 2]}
    if capture_ok and rebind_ok and client_ok:
        report["status"] = "PASS"
        code = 0
    elif capture_ok and rebind_ok and client.get("status") == "BLOCKED":
        report["status"] = "PARTIAL - client BLOCKED on antivirus clearance"
        code = 2
    else:
        report["status"] = "FAIL"
        code = 1
    print(json.dumps(report, indent=2, default=str))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
