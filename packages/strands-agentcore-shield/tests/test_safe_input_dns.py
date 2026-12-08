"""Resolve-and-check: names that point at blocked addresses are blocked (CVE-2026-103958, finding F10).

All tests are offline. Resolvers are injected, or ``socket.getaddrinfo`` is patched.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import threading
import time
from collections.abc import Sequence

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from strands_agentcore_shield import safe_input
from strands_agentcore_shield.safe_input import (
    DNS_MAX_CONCURRENT_LOOKUPS,
    DnsCache,
    HostCheck,
    is_blocked_hostname,
    resolve_and_check,
    system_resolver,
)


def run(coro):
    return asyncio.run(coro)


class Fake:
    """A resolver with a fixed answer table that counts calls."""

    def __init__(self, table: dict[str, Sequence[str]] | None = None, *, delay: float = 0.0, error: BaseException | None = None) -> None:
        self.table, self.delay, self.error, self.calls = table or {}, delay, error, []

    async def __call__(self, host: str) -> Sequence[str]:
        self.calls.append(host)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.table[host]


def check(url_or_host: str, fake: Fake, **kw) -> HostCheck:
    kw.setdefault("cache", DnsCache())
    return run(resolve_and_check(url_or_host, resolver=fake, **kw))


# ---- rebinding names -------------------------------------------------------------------------------

def test_blocks_a_name_that_resolves_to_the_metadata_address():
    """nip.io style: ``169.254.169.254.nip.io`` answers 169.254.169.254."""
    fake = Fake({"169.254.169.254.nip.io": ["169.254.169.254"]})
    result = check("https://169.254.169.254.nip.io/latest/meta-data/", fake)
    assert result.allowed is False and result.reason == "resolves_to_blocked_address"
    assert run(is_blocked_hostname("https://169.254.169.254.nip.io/", resolver=fake, cache=DnsCache())) is True


@pytest.mark.parametrize("answer", [["127.0.0.1"], ["10.1.2.3"], ["192.168.0.10"], ["172.16.5.5"], ["100.64.0.9"], ["169.254.170.2"],
                                    ["::1"], ["fd00:ec2::254"], ["fe80::1"], ["::ffff:a9fe:a9fe"], ["::ffff:127.0.0.1"], ["0.0.0.0"], ["224.0.0.1"]])
def test_blocks_each_blocked_address_family(answer: list[str]):
    assert check("https://evil.example.com/", Fake({"evil.example.com": answer})).allowed is False


def test_blocks_when_any_record_is_blocked():
    """A name with one public and one private record is blocked: a client may pick either."""
    fake = Fake({"mixed.example.com": ["93.184.216.34", "2606:2800:220:1::1", "10.0.0.5"]})
    assert check("https://mixed.example.com/", fake).allowed is False


def test_blocks_an_aaaa_record_that_embeds_a_blocked_ipv4():
    assert check("https://v6.example.com/", Fake({"v6.example.com": ["93.184.216.34", "64:ff9b::a9fe:a9fe"]})).allowed is False


# ---- legitimate names ------------------------------------------------------------------------------

def test_allows_a_name_that_resolves_to_public_addresses_and_returns_them_for_pinning():
    fake = Fake({"www.example.com": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]})
    result = check("https://www.example.com:8443/path?q=1", fake)
    assert result.allowed is True and result.reason == "ok"
    assert result.addresses == ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")
    assert fake.calls == ["www.example.com"]


def test_host_case_and_trailing_dot_do_not_change_the_lookup():
    fake = Fake({"www.example.com": ["93.184.216.34"]})
    assert check("https://WWW.Example.COM./", fake).allowed is True
    assert fake.calls == ["www.example.com"]


def test_a_bare_host_is_accepted_as_well_as_a_url():
    assert check("www.example.com", Fake({"www.example.com": ["93.184.216.34"]})).allowed is True


# ---- fail closed -----------------------------------------------------------------------------------

def test_a_slow_resolver_times_out_and_is_blocked_quickly():
    fake = Fake({"slow.example.com": ["93.184.216.34"]}, delay=5.0)
    started = time.perf_counter()
    result = check("https://slow.example.com/", fake, timeout=0.05)
    assert result.allowed is False and result.reason == "dns_timeout"
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize("error", [socket.gaierror(socket.EAI_NONAME, "no such host"), OSError("network down"), RuntimeError("resolver bug"), KeyError("x")])
def test_dns_errors_and_resolver_bugs_are_blocked_not_raised(error: BaseException):
    result = check("https://nx.example.com/", Fake(error=error))
    assert result.allowed is False and result.reason == "dns_error"


def test_a_timeout_raised_by_the_resolver_is_reported_as_a_timeout():
    result = check("https://nx.example.com/", Fake(error=TimeoutError("timed out")))  # socket.timeout is TimeoutError on Python 3.12
    assert result.allowed is False and result.reason == "dns_timeout"

def test_no_records_and_garbage_records_are_blocked():
    assert check("https://empty.example.com/", Fake({"empty.example.com": []})).reason == "dns_no_records"
    assert check("https://junk.example.com/", Fake({"junk.example.com": ["not-an-ip"]})).reason == "dns_bad_record"
    assert check("https://junk2.example.com/", Fake({"junk2.example.com": ["93.184.216.34", ""]})).allowed is False


def test_cancellation_is_not_swallowed():
    async def go():
        task = asyncio.ensure_future(resolve_and_check("https://slow.example.com/", resolver=Fake({"slow.example.com": ["93.184.216.34"]}, delay=5.0), cache=DnsCache()))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run(go())


# ---- no lookup is needed (or allowed) for literals and local names --------------------------------

def test_ip_literals_and_local_names_are_decided_without_dns():
    never = Fake(error=AssertionError("DNS must not be used"))
    for target, allowed in [("http://2852039166/", False), ("http://0xa9fea9fe/", False), ("http://127.1/", False), ("http://[::1]/", False),
                            ("https://localhost/", False), ("https://instance-data/", False), ("https://metadata.google.internal/", False), ("https://printer.local/", False),
                            ("http://8.8.8.8/", True), ("http://[2001:4860:4860::8888]/", True)]:
        assert check(target, never).allowed is allowed, target
    assert never.calls == []


def test_a_public_ip_in_an_odd_spelling_is_returned_in_canonical_form():
    result = check("http://0x08080808/", Fake())
    assert result.allowed is True and result.addresses == ("8.8.8.8",)


def test_malformed_bare_hosts_never_reach_the_resolver():
    never = Fake(error=AssertionError("DNS must not be used"))
    for host in ("example.com/path", "user@example.com", "exa mple.com", "a.com?x=1", "", "\u00e9xample.com"):
        assert check(host, never).allowed is False, host
    assert never.calls == []


def test_a_malformed_url_raises_value_error():
    for url in ("not-a-url", "", "http://", "http://host:99999/", "http://a b/"):
        with pytest.raises(ValueError):
            run(is_blocked_hostname(url, resolver=Fake(), cache=DnsCache()))


# ---- cache -----------------------------------------------------------------------------------------

def test_a_second_check_is_served_from_the_cache():
    fake, cache = Fake({"www.example.com": ["93.184.216.34"]}), DnsCache()
    for _ in range(3):
        assert check("https://www.example.com/", fake, cache=cache).allowed is True
    assert fake.calls == ["www.example.com"]


def test_cache_entries_expire_after_the_ttl():
    now = [1000.0]
    cache = DnsCache(ttl=300, failure_ttl=10, clock=lambda: now[0])
    fake = Fake({"www.example.com": ["93.184.216.34"]})
    check("https://www.example.com/", fake, cache=cache)
    now[0] += 299
    check("https://www.example.com/", fake, cache=cache)
    assert len(fake.calls) == 1
    now[0] += 2
    check("https://www.example.com/", fake, cache=cache)
    assert len(fake.calls) == 2


def test_failures_are_cached_briefly_and_blocked_names_for_the_full_ttl():
    now = [0.0]
    cache = DnsCache(ttl=300, failure_ttl=10, clock=lambda: now[0])
    flaky = Fake(error=socket.gaierror("temporary"))
    assert check("https://flaky.example.com/", flaky, cache=cache).allowed is False
    check("https://flaky.example.com/", flaky, cache=cache)
    assert len(flaky.calls) == 1
    now[0] += 11
    check("https://flaky.example.com/", flaky, cache=cache)
    assert len(flaky.calls) == 2  # a transient fault does not block the host for minutes
    evil = Fake({"evil.example.com": ["10.0.0.1"]})
    check("https://evil.example.com/", evil, cache=cache)
    now[0] += 200
    assert check("https://evil.example.com/", evil, cache=cache).allowed is False
    assert len(evil.calls) == 1


def test_cache_is_bounded():
    cache = DnsCache(max_entries=3)
    fake = Fake({f"h{i}.example.com": ["93.184.216.34"] for i in range(10)})
    for i in range(10):
        check(f"https://h{i}.example.com/", fake, cache=cache)
    assert len(cache) == 3


# ---- the system resolver (getaddrinfo patched, still offline) --------------------------------------

def test_system_resolver_returns_every_address_family(monkeypatch: pytest.MonkeyPatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)), (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1::1", 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert run(system_resolver("www.example.com")) == ["93.184.216.34", "2606:2800:220:1::1"]
    assert run(resolve_and_check("https://www.example.com/", cache=DnsCache())).allowed is True


def test_system_resolver_rebinding_answer_is_blocked(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))])
    assert run(is_blocked_hostname("https://169.254.169.254.nip.io/", cache=DnsCache())) is True


def test_system_resolver_failure_is_blocked(monkeypatch: pytest.MonkeyPatch):
    def boom(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert run(resolve_and_check("https://nx.example.com/", cache=DnsCache())).reason == "dns_error"


def test_concurrent_system_lookups_are_limited(monkeypatch: pytest.MonkeyPatch):
    lock, state = threading.Lock(), {"now": 0, "peak": 0}

    def slow_getaddrinfo(*a, **k):
        with lock:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.05)
        with lock:
            state["now"] -= 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)

    async def go():
        return await asyncio.gather(*(resolve_and_check(f"https://h{i}.example.com/", cache=DnsCache()) for i in range(30)))

    results = run(go())
    assert all(r.allowed for r in results)
    assert 1 < state["peak"] <= DNS_MAX_CONCURRENT_LOOKUPS


def test_default_timeout_is_two_seconds_and_the_global_socket_timeout_is_untouched():
    assert safe_input.DNS_TIMEOUT_SECONDS == 2.0 and safe_input.DNS_CACHE_TTL_SECONDS == 300.0
    before = socket.getdefaulttimeout()
    check("https://www.example.com/", Fake({"www.example.com": ["93.184.216.34"]}))
    assert socket.getdefaulttimeout() == before


# ---- logging ---------------------------------------------------------------------------------------

def test_blocked_lookups_are_logged_without_the_url(caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.WARNING, logger="strands_agentcore_shield.safe_input")
    check("https://user:PASSWORD9@169.254.169.254.nip.io/latest?token=SECRET123", Fake({"169.254.169.254.nip.io": ["169.254.169.254"]}))
    text = " ".join(f"{r.getMessage()} {r.__dict__}" for r in caplog.records)
    assert "url_blocked" in text and "resolves_to_blocked_address" in text and "host_sha256" in text
    for leak in ("SECRET123", "PASSWORD9", "latest", "169.254.169.254"):
        assert leak not in text, leak


# ---- property-based --------------------------------------------------------------------------------

def blocked_v4(n: int) -> bool:
    """An independent definition. ``is_global`` alone is not enough: Python reports 224.0.0.0 (multicast) as global."""
    ip = ipaddress.IPv4Address(n)
    return not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local


@example(answers=[3_758_096_384])  # 224.0.0.0, multicast: found by Hypothesis
@settings(max_examples=200, deadline=None)
@given(answers=st.lists(st.integers(min_value=0, max_value=2**32 - 1), min_size=1, max_size=5))
def test_a_name_is_allowed_only_if_every_record_is_public(answers: list[int]):
    records = [str(ipaddress.IPv4Address(n)) for n in answers]
    result = check("https://prop.example.com/", Fake({"prop.example.com": records}))
    assert result.allowed is (not any(blocked_v4(n) for n in answers))
    if result.allowed:
        assert result.addresses == tuple(records)


# ---- performance -----------------------------------------------------------------------------------

def test_cached_checks_are_fast_and_an_uncached_check_is_bounded_by_the_timeout():
    cache, fake = DnsCache(), Fake({"www.example.com": ["93.184.216.34"]})

    async def go():
        await resolve_and_check("https://www.example.com/", resolver=fake, cache=cache)
        samples = []
        for _ in range(2000):
            s = time.perf_counter()
            await resolve_and_check("https://www.example.com/", resolver=fake, cache=cache)
            samples.append(time.perf_counter() - s)
        return sorted(samples)

    samples = run(go())
    assert samples[int(len(samples) * 0.95)] < 0.001
    assert len(fake.calls) == 1
    started = time.perf_counter()
    check("https://hang.example.com/", Fake({"hang.example.com": ["1.1.1.1"]}, delay=10), timeout=0.2)
    assert time.perf_counter() - started < 0.5  # the check never waits longer than the timeout (plus scheduling)
