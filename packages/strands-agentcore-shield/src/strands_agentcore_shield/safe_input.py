"""Strict validation of URLs and strings that could reach a shell, an opener, or a network call.

Aimed at the bug class of CVE-2025-6514 in ``mcp-remote`` (command injection through
server-supplied OAuth metadata URLs)
and at SSRF through URL arguments. The rules are deliberately stricter than RFC 3986:
sub-delimiters that shells treat as syntax (``;``, ``$``, ``(``, ``)``, ``'``) are rejected
even though a URL may contain them. A legitimate URL that needs them must percent-encode
them, and percent-encoded forms of the dangerous characters are rejected as well.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import socket
import time
import weakref
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes, urlsplit

from .a2a_sigv4 import _ip_literal, is_blocked_address
from .errors import ShieldError

MAX_URL_LENGTH = 2048
_LOG = logging.getLogger(__name__)

# Allowed raw characters in a URL: unreserved, plus the delimiters a normal https URL needs.
_URL_CHARS = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!&+,=%*]+")
_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
# Characters a shell, PowerShell, or cmd.exe treats as syntax, plus controls.
_SHELL_META = re.compile(r"[;|`$()<>\\'\"\x00-\x1f\x7f\u2028\u2029]")
_DANGEROUS_ENCODED = set(b";|`$()<>\\'\"")


class UnsafeInputError(ShieldError, ValueError):
    """Raised when an input contains characters or structure that must not be passed on."""


def has_shell_metacharacters(value: str) -> bool:
    """Return True if ``value`` contains a shell metacharacter, a quote, or a control character.

    Covers ``;``, ``|``, backtick, ``$`` (so ``$(``), parentheses, ``<``, ``>``, backslash,
    single and double quotes, and ASCII control characters. ``&`` is not included because it
    is a legal query separator; ``validate_safe_url`` limits it to the query string.
    """
    return bool(_SHELL_META.search(value))


def _log_blocked(reason: str, host: str) -> None:
    """Record a blocked destination. Logs the reason and a hash of the host, never the URL, query, or userinfo."""
    _LOG.warning(
        "url_blocked",
        extra={"event": "url_blocked", "reason": reason, "host_sha256": hashlib.sha256(host.encode("utf-8", "replace")).hexdigest()[:16]},
    )


def is_blocked_ip(url: str) -> bool:
    """Return True if the host of ``url`` is an IP address that must never be a destination.

    The host is read the way URL parsers read it, so every spelling of an address is caught:
    ``http://2852039166/``, ``http://0xa9fea9fe/``, ``http://0251.0376.0251.0376/``,
    ``http://169.254.169.254./``, ``http://127.1/``, ``http://0/``, ``http://[::1]/``,
    ``http://[::ffff:a9fe:a9fe]/``. Blocked ranges: loopback, private (RFC 1918, RFC 4193),
    shared (100.64.0.0/10), link-local, multicast, reserved, unspecified, and IPv6 forms that
    embed one of those IPv4 addresses (IPv4-mapped, 6to4, Teredo, NAT64). The scheme does not matter.

    A host name returns False: this function does not resolve DNS, so a name that points at a
    blocked address (``169.254.169.254.nip.io``) is not caught here. ``resolve_and_check`` does
    that (finding F10).
    Fail closed: a host that ends in a number but is not a valid address, or that holds a percent
    escape or non-ASCII characters, returns True.

    Raises:
        ValueError: ``url`` has no scheme and host, contains whitespace, control characters, or a
            backslash, or its authority cannot be parsed.
    """
    host = _host_of(url)
    blocked = is_blocked_address(host)
    if blocked:
        _log_blocked("blocked_address", host)
    return blocked


def validate_safe_url(value: str, *, require_https: bool = True) -> str:
    """Return ``value`` if it is a safe, absolute https URL, else raise ``UnsafeInputError``.

    Rejected: other schemes (``file:``, ``javascript:``, ``data:``), userinfo, IP literals in
    loopback, private, link-local, reserved, or multicast ranges in any notation (decimal,
    hex, octal, shorthand, trailing dot, IPv6 and IPv4-mapped; see ``is_blocked_ip``),
    ``localhost``, single-label names, and similar local names, characters outside a conservative URL set, percent-encoded shell
    metacharacters or control characters, and ``&`` outside the query string.
    """
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise UnsafeInputError("url is empty or too long")
    if not _URL_CHARS.fullmatch(value):
        raise UnsafeInputError("url contains characters that are not allowed")
    if _PERCENT.search(value):
        raise UnsafeInputError("url contains a malformed percent escape")
    for byte in unquote_to_bytes(value):
        if byte < 0x20 or byte == 0x7F or byte in _DANGEROUS_ENCODED:
            raise UnsafeInputError("url contains an encoded control or shell character")
    parts = urlsplit(value)
    if require_https and parts.scheme != "https":
        raise UnsafeInputError("only https urls are allowed")
    if not parts.scheme or not parts.netloc:
        raise UnsafeInputError("url must be absolute")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeInputError("userinfo in url is not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise UnsafeInputError("url has no host")
    if is_blocked_address(host):
        _log_blocked("blocked_address", host)
        raise UnsafeInputError("url points at a blocked address")
    ip_like = host.replace(".", "").isdigit() or ":" in host
    if not ip_like and not _HOST.fullmatch(host):
        raise UnsafeInputError("url host is not valid")
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        _log_blocked("local_name", host)
        raise UnsafeInputError("url points at a local name")
    if not ip_like and "." not in host:
        # A single-label name (instance-data, metadata, intranet) resolves through a search domain
        # to an internal host. A public endpoint always has a dot.
        _log_blocked("single_label_host", host)
        raise UnsafeInputError("url points at a local name")
    try:
        _ = parts.port
    except ValueError:
        raise UnsafeInputError("url port is not valid") from None
    before_query = value.split("?", 1)[0].split("#", 1)[0]
    if "&" in before_query:
        raise UnsafeInputError("'&' is only allowed in the query string")
    return value


# ---------------------------------------------------------------------------------------------
# Resolve-and-check: DNS names that point at blocked addresses (finding F10)
# ---------------------------------------------------------------------------------------------

DNS_TIMEOUT_SECONDS = 2.0
DNS_CACHE_TTL_SECONDS = 300.0
DNS_FAILURE_TTL_SECONDS = 10.0
DNS_CACHE_MAX_ENTRIES = 1024
DNS_MAX_CONCURRENT_LOOKUPS = 8

Resolver = Callable[[str], Awaitable[Sequence[str]]]


@dataclass(frozen=True)
class HostCheck:
    """Outcome of ``resolve_and_check``.

    ``addresses`` holds the checked IP addresses when ``allowed`` is True. Connect to one of them
    (keeping the host name for TLS server name and the Host header), so a second DNS answer cannot
    redirect the request after the check.
    """

    host: str
    allowed: bool
    reason: str
    addresses: tuple[str, ...] = ()


class DnsCache:
    """A small TTL cache of ``HostCheck`` results, bounded in size. Not thread-safe; use it from one event loop.

    Allowed and blocked results live for ``ttl`` seconds. Failures (timeout, NXDOMAIN, no records) live
    for ``failure_ttl`` seconds, so a transient DNS fault does not block a host for minutes.
    """

    def __init__(self, ttl: float = DNS_CACHE_TTL_SECONDS, failure_ttl: float = DNS_FAILURE_TTL_SECONDS,
                 max_entries: int = DNS_CACHE_MAX_ENTRIES, clock: Callable[[], float] = time.monotonic) -> None:
        self.ttl, self.failure_ttl, self.max_entries, self._clock = ttl, failure_ttl, max_entries, clock
        self._items: dict[str, tuple[float, HostCheck]] = {}

    def get(self, host: str) -> HostCheck | None:
        entry = self._items.get(host)
        if entry is None:
            return None
        if self._clock() >= entry[0]:
            del self._items[host]
            return None
        return entry[1]

    def put(self, host: str, check: HostCheck, *, failure: bool = False) -> None:
        if len(self._items) >= self.max_entries and host not in self._items:
            self._items.pop(next(iter(self._items)))  # drop the oldest entry
        self._items[host] = (self._clock() + (self.failure_ttl if failure else self.ttl), check)

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)


DEFAULT_DNS_CACHE = DnsCache()
_BARE_HOST = re.compile(r"[A-Za-z0-9._:\[\]%-]+")
_FAILURE_REASONS = frozenset({"dns_timeout", "dns_error", "dns_no_records"})
_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = weakref.WeakKeyDictionary()


async def system_resolver(host: str) -> list[str]:
    """Resolve ``host`` to all its A and AAAA addresses with the operating system's resolver.

    ``getaddrinfo`` runs in the loop's thread pool and cannot be cancelled, so a lookup that times
    out keeps its thread until the resolver gives up. At most ``DNS_MAX_CONCURRENT_LOOKUPS`` run at
    once per event loop, which keeps hanging lookups from using up the pool.
    """
    loop = asyncio.get_running_loop()
    semaphore = _SEMAPHORES.get(loop)
    if semaphore is None:
        semaphore = _SEMAPHORES[loop] = asyncio.Semaphore(DNS_MAX_CONCURRENT_LOOKUPS)
    async with semaphore:
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _host_of(url: str) -> str:
    """Return the host of ``url`` as URL parsers read it, or raise ``ValueError`` if the URL is malformed."""
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in url):
        raise ValueError("url is malformed")
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        raise ValueError("url must be absolute")
    host = parts.hostname
    if not host:
        raise ValueError("url has no host")
    _ = parts.port  # raises ValueError for a malformed port
    return host


def _check_addresses(host: str, addresses: Sequence[str]) -> HostCheck:
    if not addresses:
        return HostCheck(host, False, "dns_no_records")
    for raw in addresses:
        try:
            ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            return HostCheck(host, False, "dns_bad_record")
        if is_blocked_address(raw):
            return HostCheck(host, False, "resolves_to_blocked_address")
    return HostCheck(host, True, "ok", tuple(addresses))


async def resolve_and_check(
    target: str,
    *,
    resolver: Resolver | None = None,
    timeout: float = DNS_TIMEOUT_SECONDS,
    cache: DnsCache | None = None,
) -> HostCheck:
    """Resolve the host of ``target`` and allow it only if every address it resolves to is public.

    ``target`` is a URL or a bare host. IP literals are judged without DNS (``is_blocked_address``,
    so ``2852039166`` and ``0xa9fea9fe`` are caught); local and single-label names are refused
    without DNS; any other name is resolved to all its A and AAAA records. The host is blocked if
    **any** record is loopback, private, link-local, shared, multicast, reserved, or an IPv6 form that
    embeds such an IPv4 address.

    Fail closed: a timeout (``timeout`` seconds, default 2), a DNS error (NXDOMAIN, SERVFAIL), an
    empty answer, an unparsable record, or any other error from the resolver returns
    ``allowed=False``. It never raises, except ``asyncio.CancelledError``, and except ``ValueError`` for
    a malformed URL. Non-ASCII names are blocked: pass the punycode form.

    Limits. The check and the later connection are two lookups. A name whose DNS answer changes in
    between (rebinding) defeats a check that is followed by a connection by name. Connect to
    ``HostCheck.addresses`` instead, or filter egress at the network layer. DNSSEC is not validated.

    Args:
        target: URL or host name.
        resolver: Coroutine returning address strings for a name. Defaults to ``system_resolver``.
        timeout: Seconds to wait for the resolver.
        cache: Result cache. Defaults to a process-wide cache with a 5-minute TTL (10 seconds for failures).
    """
    host = _host_of(target) if "://" in target else target.strip()
    host = host.lower()
    if host.endswith(".") and len(host) > 1:
        host = host[:-1]
    if not host:
        return _log_check(HostCheck(host, False, "no_host"))
    if not _BARE_HOST.fullmatch(host):
        return _log_check(HostCheck(host, False, "malformed_host"))
    if is_blocked_address(host):
        return _log_check(HostCheck(host, False, "blocked_address"))
    literal = _ip_literal(host)
    if literal is not None:
        return HostCheck(host, True, "ip_literal", (str(literal),))  # a public IP literal needs no lookup
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES) or "." not in host:
        return _log_check(HostCheck(host, False, "local_name"))
    store = DEFAULT_DNS_CACHE if cache is None else cache
    hit = store.get(host)
    if hit is not None:
        return hit
    lookup = resolver or system_resolver
    try:
        addresses = await asyncio.wait_for(lookup(host), timeout)
    except TimeoutError:
        result = HostCheck(host, False, "dns_timeout")
    except Exception:  # noqa: BLE001 - socket.gaierror, OSError, or a faulty resolver: all fail closed
        result = HostCheck(host, False, "dns_error")
    else:
        result = _check_addresses(host, list(addresses))
    store.put(host, result, failure=result.reason in _FAILURE_REASONS)
    return _log_check(result)


def _log_check(check: HostCheck) -> HostCheck:
    if not check.allowed:
        _log_blocked(check.reason, check.host)
    return check


async def is_blocked_hostname(url: str, *, resolver: Resolver | None = None, timeout: float = DNS_TIMEOUT_SECONDS, cache: DnsCache | None = None) -> bool:
    """Return True if the host of ``url`` is, or resolves to, a blocked address, or cannot be resolved.

    See ``resolve_and_check`` for the rules and the limits. Raises ``ValueError`` for a malformed URL.
    """
    check = await resolve_and_check(_host_of(url), resolver=resolver, timeout=timeout, cache=cache)
    return not check.allowed