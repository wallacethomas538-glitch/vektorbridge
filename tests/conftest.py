"""Shared pytest fixtures.

DNS is resolved in exactly one place (``security.resolve_addresses``), and a
security check that silently depends on a live resolver is not a reliable
test. The autouse fixture pins every hostname to a public documentation
address so the suite behaves identically online and offline; individual tests
that care about the resolution result override it locally.
"""

import pytest

from vektorbridge import security

PUBLIC_TEST_ADDRESS = "93.184.216.34"


@pytest.fixture(autouse=True)
def deterministic_dns(monkeypatch):
    monkeypatch.setattr(
        security, "resolve_addresses",
        lambda host, port=None: [PUBLIC_TEST_ADDRESS])
    return PUBLIC_TEST_ADDRESS
