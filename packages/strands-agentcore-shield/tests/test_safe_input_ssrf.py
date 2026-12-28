"""SSRF validator: every spelling of a blocked address is blocked (CVE-2026-103958, finding F8)."""
from __future__ import annotations

import ipaddress
import logging
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from strands_agentcore_shield.a2a_sigv4 import BLOCKED_NETWORKS, is_blocked_address
from strands_agentcore_shield.safe_input import UnsafeInputError, is_blocked_ip, validate_safe_url


def oracle_blocked(ip: ipaddress.IPv4Address) -> bool:
    """An independent definition of 'blocked' for IPv4, used to check the parser against."""
    return (not ip.is_global) or any(ip in n for n in BLOCKED_NETWORKS if n.version == 4)


# ---- the ten F8 cases and their neighbors -----------------------------------------------------

F8_URLS = [
    "http://2852039166/",  # decimal 169.254.169.254
    "http://0xa9fea9fe/",  # hex
    "http://0251.0376.0251.0376/",  # octal octets
    "http://169.254.169.254./",  # trailing dot
    "http://127.1/",  # shorthand loopback
    "http://2130706433/",  # loopback as a decimal integer
    "http://017700000001/",  # loopback as octal integer
    "http://0/",  # 0.0.0.0
]


@pytest.mark.parametrize("url", F8_URLS)
def test_blocks_non_canonical_ipv4_spellings(url: str):
    assert is_blocked_ip(url) is True


@pytest.mark.parametrize("url", F8_URLS)
def test_validate_safe_url_rejects_non_canonical_ipv4_over_https(url: str):
    with pytest.raises(UnsafeInputError):
        validate_safe_url(url.replace("http://", "https://"))


def test_mixed_notation_within_one_address():
    assert is_blocked_ip("http://0xa9.0376.43518/") is True  # 0xa9 . 0376 . (169<<8 | 254)
    assert is_blocked_ip("http://0xa9.254.0xa9fe/") is True


def test_validate_safe_url_rejects_single_label_hosts():
    for host in ("instance-data", "metadata", "intranet", "consul"):
        with pytest.raises(UnsafeInputError, match="local name"):
            validate_safe_url(f"https://{host}/latest/")


@pytest.mark.parametrize("url", ["http://[::1]/", "http://[0:0:0:0:0:0:0:1]/", "http://[::]/", "http://[fe80::1]/", "http://[fd00:ec2::254]/", "http://[ff02::1]/"])
def test_blocks_ipv6_special_addresses(url: str):
    assert is_blocked_ip(url) is True


@pytest.mark.parametrize("url", [
    "http://[::ffff:169.254.169.254]/",
    "http://[::ffff:a9fe:a9fe]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[2002:a9fe:a9fe::]/",  # 6to4 around 169.254.169.254
    "http://[64:ff9b::a9fe:a9fe]/",  # NAT64 around 169.254.169.254
])
def test_blocks_ipv6_that_embeds_a_blocked_ipv4(url: str):
    assert is_blocked_ip(url) is True


@pytest.mark.parametrize("url", ["http://10.0.0.1/", "http://172.16.0.1/", "http://172.31.255.255/", "http://192.168.1.1/", "http://169.254.1.1/",
                                 "http://169.254.169.254/latest/meta-data", "http://169.254.170.2/", "http://100.64.0.1/", "http://224.0.0.1/", "http://240.0.0.1/", "http://255.255.255.255/"])
def test_blocks_private_link_local_shared_multicast_and_reserved(url: str):
    assert is_blocked_ip(url) is True


def test_scheme_port_path_query_and_userinfo_do_not_matter():
    assert is_blocked_ip("https://169.254.169.254/") is True
    assert is_blocked_ip("http://127.0.0.1:8080/admin?x=1#f") is True
    assert is_blocked_ip("http://example.com@169.254.169.254/") is True  # the host is what follows the @
    assert is_blocked_ip("ftp://2852039166/") is True


# ---- benign input must not be blocked -----------------------------------------------------------

@pytest.mark.parametrize("url", ["http://8.8.8.8/", "http://1.1.1.1/", "http://172.15.255.255/", "http://172.32.0.1/", "http://169.253.1.1/",
                                 "http://[2001:4860:4860::8888]/", "http://example.com/", "http://api.openai.com/v1", "https://idp.example.com/.well-known/openid-configuration",
                                 "http://123.example.com/", "http://a1.b2.example.org:8443/x"])
def test_does_not_block_public_addresses_and_names(url: str):
    assert is_blocked_ip(url) is False


def test_validate_safe_url_still_accepts_normal_https_endpoints():
    for url in ("https://idp.example.com/.well-known/openid-configuration", "https://api.example.org:8443/v1/items?x=1"):
        assert validate_safe_url(url) == url


# ---- fail closed ---------------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["256.1.1.1", "1.2.3.4.5", "09.1", "0x", "1.2.3.99999999999", "example.123", "%31%32%37.0.0.1", "127.0.0.1%2e", "\uff11\uff12\uff17.0.0.1", "[::1"])
def test_unparseable_or_disguised_numeric_hosts_are_blocked(host: str):
    assert is_blocked_address(host) is True


@pytest.mark.parametrize("url", ["not-a-url", "", "http://", "//example.com/", "http://host:99999/", "http://a b/", "http://evil.com\\@169.254.169.254/", "http://ex\tample.com/"])
def test_malformed_urls_raise_value_error(url: str):
    with pytest.raises(ValueError):
        is_blocked_ip(url)


def test_non_string_input_is_rejected():
    with pytest.raises(ValueError):
        is_blocked_ip(None)  # type: ignore[arg-type]
    assert is_blocked_address("") is True


def test_dns_names_are_allowed_here_and_the_limit_is_documented():
    """A name that resolves to a blocked address is not caught without DNS resolution (finding F10)."""
    assert is_blocked_ip("http://169.254.169.254.nip.io/") is False
    assert "F10" in is_blocked_ip.__doc__


# ---- logging -------------------------------------------------------------------------------------

def test_blocked_urls_are_logged_without_the_url_query_or_userinfo(caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.WARNING, logger="strands_agentcore_shield.safe_input")
    with pytest.raises(UnsafeInputError):
        validate_safe_url("https://169.254.169.254/latest/meta-data?token=SECRET123")
    assert is_blocked_ip("http://user:PASSWORD9@127.1/path") is True
    # Only the message and the extra fields: a record's timing fields (msecs, relativeCreated) can read "127.1...".
    standard = set(logging.makeLogRecord({}).__dict__)
    text = " ".join(f"{r.getMessage()} {({k: v for k, v in r.__dict__.items() if k not in standard})}" for r in caplog.records)
    assert "url_blocked" in text and "host_sha256" in text
    for leak in ("SECRET123", "PASSWORD9", "meta-data", "169.254.169.254", "127.1"):
        assert leak not in text, leak


# ---- property-based: any address, any spelling ---------------------------------------------------

def spellings(n: int, draw) -> list[str]:
    octets = [(n >> s) & 0xFF for s in (24, 16, 8, 0)]
    forms = [str(n), f"0x{n:x}", f"0X{n:X}", f"0{n:o}" if n else "0", ".".join(map(str, octets)), ".".join(map(str, octets)) + "."]
    forms.append(".".join(draw(st.sampled_from([lambda o: str(o), lambda o: f"0x{o:x}", lambda o: f"0{o:o}" if o else "0"]))(o) for o in octets))
    forms.append(f"{octets[0]}.{n & 0xFFFFFF}")  # two-part shorthand
    forms.append(f"{octets[0]}.{octets[1]}.{n & 0xFFFF}")  # three-part shorthand
    return forms


@settings(max_examples=300, deadline=None)
@given(n=st.integers(min_value=0, max_value=2**32 - 1), data=st.data())
def test_every_spelling_of_an_ipv4_address_gets_the_same_verdict(n: int, data):
    expected = oracle_blocked(ipaddress.IPv4Address(n))
    for spelling in spellings(n, data.draw):
        assert is_blocked_address(spelling) is expected, (n, spelling)


@settings(max_examples=200, deadline=None)
@given(n=st.integers(min_value=0, max_value=2**32 - 1))
def test_ipv4_mapped_ipv6_matches_the_embedded_ipv4(n: int):
    mapped = ipaddress.IPv6Address(f"::ffff:{ipaddress.IPv4Address(n)}")
    assert is_blocked_address(f"[{mapped}]") is oracle_blocked(ipaddress.IPv4Address(n))


@settings(max_examples=200, deadline=None)
@given(labels=st.lists(st.from_regex(r"[a-z][a-z0-9-]{0,10}[a-z0-9]", fullmatch=True), min_size=2, max_size=4), tld=st.sampled_from(["com", "org", "io", "net"]))
def test_names_that_end_in_a_letter_label_are_not_blocked_as_addresses(labels: list[str], tld: str):
    assert is_blocked_address(".".join([*labels, tld])) is False


# ---- performance ---------------------------------------------------------------------------------

def test_validation_is_fast():
    urls = F8_URLS + ["http://8.8.8.8/", "http://example.com/", "http://[::ffff:a9fe:a9fe]/"]
    timings = []
    for _ in range(300):
        for url in urls:
            started = time.perf_counter()
            is_blocked_address(url.split("//", 1)[1].split("/", 1)[0])
            timings.append(time.perf_counter() - started)
    timings.sort()
    assert timings[int(len(timings) * 0.95)] < 0.001, "p95 above 1 ms"
