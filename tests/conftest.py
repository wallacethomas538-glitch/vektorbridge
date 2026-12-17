"""Shared pytest fixtures.

DNS is resolved in exactly one place (``security.resolve_addresses``), and a
security check that silently depends on a live resolver is not a reliable
test. The autouse fixture pins every hostname to a public documentation
address so the suite behaves identically online and offline; individual tests
that care about the resolution result override it locally.

Antivirus: generation now requires a real-engine ``clean`` verdict (Big Chat
P1 — heuristic ``limited`` blocks). Unit tests must not depend on a locally
installed ClamAV, so the autouse fixture substitutes a *simulated* clean
ClamAV verdict at the ``_clamav_scan`` seam. This is a test double, not
antivirus evidence: real ClamAV behaviour is proven by the CI antivirus job
and verification/ evidence, and tests marked ``real_av`` opt out of the
double and exercise the actual scanner path.
"""

import hashlib
from pathlib import Path

import pytest

from vektorbridge import security

PUBLIC_TEST_ADDRESS = "93.184.216.34"


@pytest.fixture(autouse=True)
def deterministic_dns(monkeypatch):
    monkeypatch.setattr(
        security, "resolve_addresses",
        lambda host, port=None: [PUBLIC_TEST_ADDRESS])
    return PUBLIC_TEST_ADDRESS


@pytest.fixture(autouse=True)
def simulated_clean_av(request, monkeypatch):
    if request.node.get_closest_marker("real_av"):
        return
    monkeypatch.setattr(security, "CLAMAV_AVAILABLE", True)

    def fake_clamav_scan(path, digest):
        return security.ScanResult(
            "clamav", "clean", [], "simulated test double",
            scanner_version="test-double", signature_version="test-double",
            scanned_at=security._utc_now(),
            artifact_sha256=digest or hashlib.sha256(
                Path(path).read_bytes()).hexdigest())

    monkeypatch.setattr(security, "_clamav_scan", fake_clamav_scan)
