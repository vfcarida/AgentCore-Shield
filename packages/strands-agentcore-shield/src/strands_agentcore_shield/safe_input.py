"""Strict validation of URLs and strings that could reach a shell, an opener, or a network call.

Aimed at CVE-2025-6514 (command injection through server-supplied OAuth metadata URLs)
and at SSRF through URL arguments. The rules are deliberately stricter than RFC 3986:
sub-delimiters that shells treat as syntax (``;``, ``$``, ``(``, ``)``, ``'``) are rejected
even though a URL may contain them. A legitimate URL that needs them must percent-encode
them, and percent-encoded forms of the dangerous characters are rejected as well.
"""

from __future__ import annotations

import re
from urllib.parse import unquote_to_bytes, urlsplit

from .a2a_sigv4 import is_blocked_address
from .errors import ShieldError

MAX_URL_LENGTH = 2048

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


def validate_safe_url(value: str, *, require_https: bool = True) -> str:
    """Return ``value`` if it is a safe, absolute https URL, else raise ``UnsafeInputError``.

    Rejected: other schemes (``file:``, ``javascript:``, ``data:``), userinfo, IP literals in
    loopback, private, link-local, reserved, or multicast ranges, ``localhost`` and similar
    local names, characters outside a conservative URL set, percent-encoded shell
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
        raise UnsafeInputError("url points at a blocked address")
    ip_like = host.replace(".", "").isdigit() or ":" in host
    if not ip_like and not _HOST.fullmatch(host):
        raise UnsafeInputError("url host is not valid")
    if host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise UnsafeInputError("url points at a local name")
    try:
        _ = parts.port
    except ValueError:
        raise UnsafeInputError("url port is not valid") from None
    before_query = value.split("?", 1)[0].split("#", 1)[0]
    if "&" in before_query:
        raise UnsafeInputError("'&' is only allowed in the query string")
    return value
