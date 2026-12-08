"""Strict validation of URLs and strings that could reach a shell, an opener, or a network call.

Aimed at CVE-2025-6514 (command injection through server-supplied OAuth metadata URLs)
and at SSRF through URL arguments. The rules are deliberately stricter than RFC 3986:
sub-delimiters that shells treat as syntax (``;``, ``$``, ``(``, ``)``, ``'``) are rejected
even though a URL may contain them. A legitimate URL that needs them must percent-encode
them, and percent-encoded forms of the dangerous characters are rejected as well.
"""

from __future__ import annotations

import hashlib
import logging
import re
from urllib.parse import unquote_to_bytes, urlsplit

from .a2a_sigv4 import is_blocked_address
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
    blocked address (``169.254.169.254.nip.io``) is not caught here (finding F10).
    Fail closed: a host that ends in a number but is not a valid address, or that holds a percent
    escape or non-ASCII characters, returns True.

    Raises:
        ValueError: ``url`` has no scheme and host, contains whitespace, control characters, or a
            backslash, or its authority cannot be parsed.
    """
    if not isinstance(url, str) or not url or any(c.isspace() or ord(c) < 0x20 or c == "\\" for c in url):
        raise ValueError("url is malformed")
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        raise ValueError("url must be absolute")
    host = parts.hostname
    if not host:
        raise ValueError("url has no host")
    _ = parts.port  # raises ValueError for a malformed port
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
