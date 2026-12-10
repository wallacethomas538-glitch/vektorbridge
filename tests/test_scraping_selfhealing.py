"""Scraping permission/extraction and self-healing control tests."""

import pytest

from vektorbridge.registry import Registry
from vektorbridge.scraping import (ExtractionRule, RateLimiter, ResponseCache,
                                   RobotsRules, ScrapingError, ScrapingPolicy,
                                   extract, scrape)
from vektorbridge.self_healing import (CircuitBreaker, ContractError,
                                       HealthCache, HealthContract,
                                       HealthError, HealthResult,
                                       RebuildManager, RetryPolicy,
                                       check_health)


HTML = ("<html><body><h1>Title</h1>"
        '<a href="/x" class="link">One</a>'
        '<a href="/y" class="link">Two</a></body></html>')


def test_robots_longest_match_and_delay():
    rules = RobotsRules.parse(
        "User-agent: *\nDisallow: /private\nAllow: /private/public\n"
        "Crawl-delay: 2\n")
    assert rules.can_fetch("/private") is False
    assert rules.can_fetch("/private/public") is True
    assert rules.can_fetch("/public") is True
    assert rules.crawl_delay == 2.0


def test_scraping_policy_requires_authorization_and_terms():
    policy = ScrapingPolicy(target_url="https://example.com/")
    with pytest.raises(ScrapingError):
        policy.check()
    policy = ScrapingPolicy(target_url="https://example.com/", authorized=True)
    with pytest.raises(ScrapingError):
        policy.check()
    policy = ScrapingPolicy(target_url="https://example.com/", authorized=True,
                            terms_acknowledged=True)
    assert policy.check()


def test_scraping_policy_respects_robots():
    policy = ScrapingPolicy(
        target_url="https://example.com/private", authorized=True,
        terms_acknowledged=True,
        robots=RobotsRules.parse("User-agent: *\nDisallow: /private\n"))
    with pytest.raises(ScrapingError, match="robots"):
        policy.check()


def test_rate_limiter_uses_per_origin_interval():
    now = [0.0]
    limiter = RateLimiter(1.0, clock=lambda: now[0])
    sleeps = []
    assert limiter.wait("a", sleep=sleeps.append) == 0.0
    now[0] = 0.2
    assert limiter.wait("a", sleep=sleeps.append) == pytest.approx(0.8)
    now[0] = 1.9
    assert limiter.wait("a", sleep=sleeps.append) == pytest.approx(0.1)
    assert limiter.wait("b", sleep=sleeps.append) == 0.0


def test_response_cache_ttl_and_invalidation():
    now = [0.0]
    cache = ResponseCache(ttl_s=10, clock=lambda: now[0])
    cache.set("k", "v")
    assert cache.get("k") == "v"
    now[0] = 11
    assert cache.get("k") is None
    cache.set("k", "v2")
    cache.invalidate("k")
    assert cache.get("k") is None


def test_stdlib_extraction_and_provenance():
    rules = [
        ExtractionRule(field="title", tag="h1"),
        ExtractionRule(field="links", tag="a", attr="href", multiple=True,
                       match_attrs={"class": "link"}),
    ]
    fields = extract(HTML, rules)
    assert fields == {"title": "Title", "links": ["/x", "/y"]}
    result = scrape("https://example.com/", ScrapingPolicy(
        target_url="https://example.com/", authorized=True,
        terms_acknowledged=True), HTML, rules)
    assert len(result["provenance"]) == 2
    assert result["provenance"][0].source_url == "https://example.com/"


def test_css_selector_requires_explicit_opt_in():
    rules = [ExtractionRule(field="title", selector="h1")]
    with pytest.raises(ScrapingError, match="BeautifulSoup"):
        extract(HTML, rules, allow_beautifulsoup=False)


def test_empty_html_needs_approved_render_fallback():
    policy = ScrapingPolicy(target_url="https://example.com/", authorized=True,
                            terms_acknowledged=True)
    with pytest.raises(ScrapingError, match="JavaScript"):
        scrape("https://example.com/", policy, "", [
            ExtractionRule(field="title", tag="h1")])
    with pytest.raises(ScrapingError, match="approval"):
        scrape("https://example.com/", policy, "", [
            ExtractionRule(field="title", tag="h1")],
            render_fallback=lambda url: HTML)
    result = scrape("https://example.com/", policy, "", [
        ExtractionRule(field="title", tag="h1")],
        render_fallback=lambda url: HTML, approved_render=True)
    assert result["fields"]["title"] == "Title"


# --- Self-healing -----------------------------------------------------------

def test_health_contract_rejects_html_200():
    contract = HealthContract(required_fields=["jobs"])
    with pytest.raises(ContractError, match="HTML"):
        contract.validate("<html><body>error</body></html>")


def test_health_contract_checks_fields_types_and_empty():
    contract = HealthContract(required_fields=["jobs"],
                              expected_types={"jobs": "list"})
    contract.validate({"jobs": [1]})
    with pytest.raises(ContractError):
        contract.validate({})
    with pytest.raises(ContractError):
        contract.validate({"jobs": "nope"})
    with pytest.raises(ContractError):
        HealthContract().validate([])


def test_check_health_reports_failure():
    result = check_health(lambda: "<html>oops</html>", HealthContract())
    assert not result.ok
    ok = check_health(lambda: {"jobs": [1]}, HealthContract(["jobs"]))
    assert ok.ok


def test_health_cache_freshness():
    now = [0.0]
    cache = HealthCache(ttl_s=30, clock=lambda: now[0])
    cache.put("site", HealthResult(True, checked_at=now[0]))
    assert cache.get("site").ok is True
    now[0] = 31
    assert cache.get("site") is None


def test_circuit_breaker_opens_and_half_opens():
    now = [0.0]
    breaker = CircuitBreaker(failure_threshold=2, cooldown_s=10,
                             clock=lambda: now[0])
    assert breaker.allow()
    breaker.record_failure()
    assert breaker.allow()
    breaker.record_failure()
    assert breaker.state == "open" and not breaker.allow()
    now[0] = 11
    assert breaker.state == "half_open" and breaker.allow()
    breaker.record_success()
    assert breaker.state == "closed"


def test_retry_policy_backoff_is_bounded():
    policy = RetryPolicy(attempts=3, base_delay=0.5, max_delay=8)
    assert policy.delay_for(0) == 0.5
    assert policy.delay_for(1) == 1.0
    assert policy.delay_for(10) == 8
    sleeps = []
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("boom")
        return "ok"

    assert policy.run(flaky, sleep=sleeps.append) == "ok"
    assert sleeps == [0.5, 1.0]


def test_failed_rebuild_keeps_active_version(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    v1 = registry.add_version(site, "v1", "clients/v1", "ACTIVE")
    registry.set_active(site, v1)
    now = [0.0]
    manager = RebuildManager(registry, site, cooldown_s=100,
                             retry=RetryPolicy(attempts=1),
                             clock=lambda: now[0])

    def failing_rebuild():
        raise RuntimeError("capture failed")

    with pytest.raises(RuntimeError):
        manager.rebuild(failing_rebuild)
    assert registry.get_active(site)["version"] == "v1"
    history = registry.rebuild_history(site)
    assert history[-1]["result"] == "failed"
    with pytest.raises(HealthError, match="cooldown"):
        manager.rebuild(failing_rebuild)
    registry.close()


def test_successful_rebuild_records_history_without_switching_active(
        tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    v1 = registry.add_version(site, "v1", "clients/v1", "ACTIVE")
    registry.set_active(site, v1)
    manager = RebuildManager(registry, site, cooldown_s=0,
                             retry=RetryPolicy(attempts=1))
    result = manager.rebuild(lambda: "v2")
    assert result == "v2"
    assert registry.get_active(site)["version"] == "v1"
    assert registry.rebuild_history(site)[-1]["result"] == "success"
    registry.close()


def test_rebuild_lease_blocks_concurrent_work(tmp_path):
    registry = Registry(tmp_path / "registry.db")
    site = registry.upsert_site("https://api.example.com", "api")
    manager = RebuildManager(registry, site, cooldown_s=0,
                             retry=RetryPolicy(attempts=1))
    registry.acquire_lease(manager.client_id, "other-worker")
    with pytest.raises(HealthError, match="lease"):
        manager.rebuild(lambda: "v2")
    registry.close()
