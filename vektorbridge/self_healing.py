"""Self-healing controls: health contracts, circuit breaker, rebuild leases.

A rebuild is expensive, so it runs only from cached health checks with a
freshness interval, a per-client lease, a bounded retry policy with
exponential backoff, a circuit breaker, and a cooldown. Rebuild state is
durable in the registry, and a failed rebuild never touches the active
version (S-08). A response is healthy only when it satisfies a site-specific
contract; an HTML error page returned with HTTP 200 fails.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .registry import LeaseError

__all__ = ["HealthError", "ContractError", "HealthContract", "HealthResult",
           "HealthCache", "CircuitBreaker", "RetryPolicy", "RebuildManager",
           "check_health"]

_TYPE_CHECKS = {
    "str": lambda v: isinstance(v, str),
    "int": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "float": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "bool": lambda v: isinstance(v, bool),
    "list": lambda v: isinstance(v, list),
    "dict": lambda v: isinstance(v, dict),
}
_HTML_RE = re.compile(r"<\s*(?:!doctype|html|head|body)\b", re.IGNORECASE)


class HealthError(Exception):
    """A health check did not satisfy the producer/consumer contract."""


class ContractError(HealthError):
    """The response shape did not match the expected contract."""


@dataclass
class HealthContract:
    required_fields: list[str] = field(default_factory=list)
    expected_types: dict[str, str] = field(default_factory=dict)
    allow_empty: bool = False
    reject_html: bool = True

    def validate(self, payload):
        if self.reject_html and isinstance(payload, str) and _HTML_RE.search(payload):
            raise ContractError(
                "response is an HTML page even though it may have status 200")
        if isinstance(payload, str):
            if not payload.strip() and not self.allow_empty:
                raise ContractError("response body is empty")
            return True
        if isinstance(payload, list):
            if not payload and not self.allow_empty:
                raise ContractError("result list is empty")
            return True
        if isinstance(payload, dict):
            for name in self.required_fields:
                if name not in payload:
                    raise ContractError(f"missing required field {name!r}")
            for name, type_name in self.expected_types.items():
                if name in payload:
                    check = _TYPE_CHECKS.get(type_name)
                    if check is not None and not check(payload[name]):
                        raise ContractError(
                            f"field {name!r} is not {type_name}")
            return True
        if not self.allow_empty and payload is None:
            raise ContractError("response is null")
        return True


@dataclass
class HealthResult:
    ok: bool
    reason: str = ""
    checked_at: float = field(default_factory=time.monotonic)


def check_health(fetch, contract, clock=time.monotonic):
    try:
        payload = fetch()
        contract.validate(payload)
    except Exception as exc:
        return HealthResult(False, str(exc), clock())
    return HealthResult(True, "", clock())


class HealthCache:
    """On-use health results with configurable freshness."""

    def __init__(self, ttl_s=60.0, clock=time.monotonic):
        self.ttl_s = ttl_s
        self.clock = clock
        self._results = {}

    def get(self, key):
        entry = self._results.get(key)
        if entry is None:
            return None
        if self.clock() - entry.checked_at > self.ttl_s:
            self._results.pop(key, None)
            return None
        return entry

    def put(self, key, result):
        self._results[key] = result

    def invalidate(self, key):
        self._results.pop(key, None)


class CircuitBreaker:
    """Classic closed/open/half-open breaker with a cooldown."""

    def __init__(self, failure_threshold=3, cooldown_s=120.0,
                 clock=time.monotonic):
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self.clock = clock
        self.failures = 0
        self.opened_at = None
        self.half_open = False

    @property
    def state(self):
        if self.opened_at is None:
            return "half_open" if self.half_open else "closed"
        if self.clock() - self.opened_at >= self.cooldown_s:
            return "half_open"
        return "open"

    def allow(self):
        return self.state != "open"

    def record_success(self):
        self.failures = 0
        self.opened_at = None
        self.half_open = False

    def record_failure(self):
        self.failures += 1
        self.half_open = False
        if self.failures >= self.failure_threshold:
            self.opened_at = self.clock()


class RetryPolicy:
    """Bounded retries with exponential backoff and a delay cap."""

    def __init__(self, attempts=3, base_delay=0.5, max_delay=8.0):
        if attempts < 1:
            raise ValueError("attempts must be >= 1")
        self.attempts = attempts
        self.base_delay = base_delay
        self.max_delay = max_delay

    def delay_for(self, attempt):
        return min(self.max_delay, self.base_delay * (2 ** attempt))

    def run(self, fn, sleep=time.sleep):
        last = None
        for attempt in range(self.attempts):
            try:
                return fn()
            except Exception as exc:
                last = exc
                if attempt + 1 < self.attempts:
                    sleep(self.delay_for(attempt))
        raise last


class RebuildManager:
    """Coordinates a rebuild without ever replacing the active version.

    The registry owns durable job state and the previous known-good pointer;
    this class enforces the lease, cooldown, retry policy, and breaker.
    """

    def __init__(self, registry, site_id, client_id=None, cooldown_s=300.0,
                 retry=None, breaker=None, clock=time.monotonic,
                 lease_ttl_s=300):
        self.registry = registry
        self.site_id = site_id
        self.client_id = client_id or f"site:{site_id}"
        self.cooldown_s = cooldown_s
        self.retry = retry or RetryPolicy()
        self.breaker = breaker or CircuitBreaker()
        self.clock = clock
        self.lease_ttl_s = lease_ttl_s
        self._last_attempt = None
        self._last_outcome = None

    def cooldown_remaining(self):
        if self._last_attempt is None:
            return 0.0
        elapsed = self.clock() - self._last_attempt
        return max(0.0, self.cooldown_s - elapsed)

    def rebuild(self, rebuild_fn, owner="self-healing"):
        if not self.breaker.allow():
            raise HealthError("circuit breaker is open; rebuild suppressed")
        if self.cooldown_remaining() > 0:
            raise HealthError(
                f"rebuild cooldown active for {self.cooldown_remaining():.0f}s")
        try:
            self.registry.acquire_lease(
                self.client_id, owner, ttl_s=self.lease_ttl_s)
        except LeaseError:
            raise HealthError("another rebuild already holds the lease") from None
        try:
            active = self.registry.get_active(self.site_id)
            rebuild_id = self.registry.start_rebuild(
                self.site_id,
                from_version=active["version"] if active else None,
                lease_client=self.client_id)
        except BaseException:
            # VB-11: a failure between acquire and insert must not strand the
            # lease, or the site can never be rebuilt again.
            self._release_lease(owner)
            raise
        self._last_attempt = self.clock()

        def run_attempt():
            # Renew before every attempt so retries cannot outlive the lease.
            self.registry.renew_lease(
                self.client_id, owner, ttl_s=self.lease_ttl_s)
            return rebuild_fn()

        try:
            result = self.retry.run(run_attempt)
        except Exception as exc:
            self.registry.finish_rebuild(rebuild_id, "failed", str(exc))
            self.breaker.record_failure()
            self._last_outcome = "failed"
            raise
        else:
            self.registry.finish_rebuild(rebuild_id, "success",
                                         to_version=str(result or ""))
            self.breaker.record_success()
            self._last_outcome = "success"
            return result
        finally:
            self._release_lease(owner)

    def _release_lease(self, owner):
        """Release our lease without masking the failure that caused it."""
        try:
            self.registry.release_lease(self.client_id, owner)
        except Exception:
            pass
