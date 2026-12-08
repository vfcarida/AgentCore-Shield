"""Detectors for secrets and personal data in tool responses.

Each detector has a name that appears in the replacement (``[REDACTED:NAME]``) and in the
redaction counts. Values are never logged. Credit cards need a valid issuer prefix, length,
and Luhn checksum, which keeps ordinary long numbers (timestamps, IDs) from being redacted.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass


def luhn_valid(digits: str) -> bool:
    """Return True if ``digits`` passes the Luhn checksum."""
    total, double = 0, False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if double:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
        double = not double
    return total % 10 == 0


def card_number_valid(digits: str) -> bool:
    """Return True for a Luhn-valid number with a major-issuer prefix and a matching length."""
    n = len(digits)
    if not digits.isdigit() or not 13 <= n <= 19 or not luhn_valid(digits):
        return False
    p2, p3, p4 = int(digits[:2]), int(digits[:3]), int(digits[:4])
    if digits[0] == "4":  # Visa
        return n in (13, 16, 19)
    if n == 16 and (51 <= p2 <= 55 or 2221 <= p4 <= 2720):  # Mastercard
        return True
    if n == 15 and p2 in (34, 37):  # American Express
        return True
    if n in (16, 19) and (p4 == 6011 or p2 == 65 or 644 <= p3 <= 649):  # Discover
        return True
    if n in (16, 19) and 3528 <= p4 <= 3589:  # JCB
        return True
    return n == 14 and (300 <= p3 <= 305 or p2 in (36, 38, 39))  # Diners Club


_PLACEHOLDER_VALUES = frozenset({
    "null", "none", "nil", "true", "false", "undefined", "required", "optional", "string", "example", "redacted",
    "changeme", "password", "secret", "hidden", "masked", "empty", "unknown", "todo",
})


def assigned_secret_valid(text: str) -> bool:
    """Accept the value of ``key=value`` / ``"key": "value"`` only if it looks like a real credential.

    Rejects short values, placeholders, templates (``${X}``, ``{{x}}``, ``<x>``), values the scrubber has
    already replaced, and, for unquoted values, plain lowercase words under 12 characters, so prose such as
    ``password: required`` and ``secret: mountains`` is left alone.
    """
    value = re.split(r"""[:=]\s*["']?""", text, maxsplit=1)[-1].rstrip("\"'")
    quoted = text[: len(text) - len(value)].rstrip().endswith(("\"", "'")) or text.rstrip().endswith(("\"", "'"))
    low = value.lower()
    if len(value) < 6 or low in _PLACEHOLDER_VALUES or low.startswith("[redacted"):
        return False
    if value.startswith(("${", "{{", "<", "%", "$(", "$")):
        return False
    if quoted or len(value) >= 12:
        return True
    return any(not ch.isalpha() for ch in value)


def openai_key_valid(text: str) -> bool:
    """An ``sk-`` key has digits in it. This keeps long hyphenated slugs that start with ``sk-`` from matching."""
    return any(ch.isdigit() for ch in text)


# Field names whose string value is a credential, compared after lowercasing and dropping ``-``, ``_`` and spaces.
# A bare ``token`` is not here: it also names pagination cursors and counters, so it is handled separately.
SECRET_FIELD_NAMES = frozenset({
    "password", "passwd", "secret", "clientsecret", "apikey", "xapikey", "accesstoken", "refreshtoken", "idtoken",
    "authtoken", "sessiontoken", "bearertoken", "tasktoken", "privatekey", "secretaccesskey", "authorization",
    "proxyauthorization",
})
SECRET_FIELD = "SECRET_FIELD"
# Values that are not a credential even under a credential-named field. A default password such as
# ``password`` or ``changeme`` is not in this set on purpose: leaking it is still a leak.
NON_SECRET_FIELD_VALUES = frozenset({"null", "none", "nil", "true", "false", "undefined", "required", "optional", "string", "redacted", "hidden", "masked", "empty", "unknown", "n/a"})
_NON_ALNUM = re.compile(r"[^a-z0-9]")


def is_secret_field(key: str, value: object) -> bool:
    """True if ``value`` is a string stored under a credential-named ``key`` and is not a placeholder.

    ``{"password": "hunter2"}`` and ``{"refresh_token": "..."}`` match. ``{"password": {"type": "string"}}``
    (a schema), ``{"password": ""}``, ``{"password": "[REDACTED:...]"}``, ``{"tokens_used": 12}`` and
    ``{"nextToken": "..."}`` do not. A bare ``token`` field matches only for a long value without spaces.
    """
    if not isinstance(key, str) or not isinstance(value, str):
        return False
    text = value.strip()
    if not text or text.lower().startswith("[redacted") or text.lower() in NON_SECRET_FIELD_VALUES or text.startswith(("${", "{{", "<")):
        return False
    name = _NON_ALNUM.sub("", key.lower())
    if name == "token":
        return len(text) >= 20 and not any(ch.isspace() for ch in text)
    return name in SECRET_FIELD_NAMES


@dataclass(frozen=True)
class Detector:
    """One kind of sensitive value.

    ``group`` names the regex group to replace. If it is None, the whole match is replaced.
    ``validate`` receives the matched text and may reject false positives.
    ``hints`` are substrings of which at least one must appear for the pattern to match at all. The scrubber
    checks them first (a C-speed ``in``) and skips the regex when none is present, which keeps scrubbing a
    large clean response fast. With ``ignore_case`` the hints are lowercase and checked against lowercased
    text. A detector with no hints always runs. A hint that is wrong hides a secret, so the tests compare
    scrubbing with and without hints.
    """

    name: str
    pattern: re.Pattern[str]
    group: str | None = None
    validate: Callable[[str], bool] | None = None
    hints: tuple[str, ...] = ()
    ignore_case: bool = False


def _digits_only(text: str) -> str:
    return re.sub(r"[ -]", "", text)


# Order matters: larger structures first, so a private key is not split by a later pattern.
DETECTORS: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), hints=("-----BEGIN",)),
    Detector("AWS_ACCESS_KEY_ID", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}\b"), hints=("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA", "ABIA", "ACCA")),
    Detector(
        "AWS_SECRET_ACCESS_KEY",
        re.compile(r"(?i)(?:aws_?secret_?(?:access_?)?key|secret_?access_?key)[\"'\s:=]{1,8}(?P<v>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
        group="v",
        hints=("secret",), ignore_case=True,
    ),
    Detector("AWS_SESSION_TOKEN", re.compile(r"\b(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)[A-Za-z0-9/+=]{100,}"), hints=("IQoJb3JpZ2lu", "FwoGZXIvYXdz")),
    Detector("STEP_FUNCTIONS_TASK_TOKEN", re.compile(r"\bAQ[A-Za-z0-9+/=_-]{90,}"), hints=("AQ",)),
    # Vendor tokens come before the generic Bearer and key=value detectors so the name says what leaked.
    Detector("GOOGLE_OAUTH_ACCESS_TOKEN", re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}"), hints=("ya29.",)),
    Detector("GOOGLE_OAUTH_REFRESH_TOKEN", re.compile(r"(?<![A-Za-z0-9/])1//0[A-Za-z0-9_-]{30,}"), hints=("1//0",)),
    Detector("GOOGLE_API_KEY", re.compile(r"\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"), hints=("AIza",)),
    Detector("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), hints=("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    Detector("GITHUB_FINE_GRAINED_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}"), hints=("github_pat_",)),
    Detector("GITLAB_TOKEN", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), hints=("glpat-",)),
    Detector("SLACK_TOKEN", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}|\bxapp-\d-[A-Za-z0-9-]{10,}"), hints=("xox", "xapp-")),
    Detector("SLACK_WEBHOOK_URL", re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{8,}"), hints=("hooks.slack.com",)),
    Detector("STRIPE_KEY", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{20,}"), hints=("sk_live_", "sk_test_", "rk_live_", "rk_test_")),
    Detector("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), hints=("npm_",)),
    Detector("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"), hints=("SG.",)),
    Detector("ANTHROPIC_API_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), hints=("sk-ant-",)),
    Detector("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"), validate=openai_key_valid, hints=("sk-",)),
    Detector("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})"), group="v", hints=("bearer",), ignore_case=True),
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), hints=("eyJ",)),
    Detector("BASIC_AUTH", re.compile(r"(?i)\bBasic\s+(?P<v>[A-Za-z0-9+/]{16,}={0,2})"), group="v", hints=("basic",), ignore_case=True),
    Detector("URL_CREDENTIALS", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?P<v>[^\s/@]{3,})@"), group="v", hints=("://",)),
    Detector(
        "SECRET_ASSIGNMENT",
        re.compile(
            r"""(?i)(?<![A-Za-z0-9])["']?(?:api[_-]?key|x-api-key|password|passwd|secret|client[_-]?secret|private[_-]?key"""
            r"""|(?:access|refresh|id|auth|session|bearer)[_-]?token)["']?[ \t]*[:=][ \t]*["']?"""
            r"""(?P<v>(?<=")[^"\r\n]{4,}(?=")|(?<=')[^'\r\n]{4,}(?=')|[^\s"'<>,;}\])]{4,})"""
        ),
        group="v",
        validate=assigned_secret_valid,
        hints=("api", "password", "passwd", "secret", "token", "private"),
        ignore_case=True,
    ),
    Detector("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    Detector(
        "CREDIT_CARD",
        re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"),
        validate=lambda text: card_number_valid(_digits_only(text)),
    ),
)
