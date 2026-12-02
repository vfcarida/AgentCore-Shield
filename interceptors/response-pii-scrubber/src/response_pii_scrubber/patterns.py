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


@dataclass(frozen=True)
class Detector:
    """One kind of sensitive value.

    ``group`` names the regex group to replace. If it is None, the whole match is replaced.
    ``validate`` receives the matched text and may reject false positives.
    """

    name: str
    pattern: re.Pattern[str]
    group: str | None = None
    validate: Callable[[str], bool] | None = None


def _digits_only(text: str) -> str:
    return re.sub(r"[ -]", "", text)


# Order matters: larger structures first, so a private key is not split by a later pattern.
DETECTORS: tuple[Detector, ...] = (
    Detector("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")),
    Detector("AWS_ACCESS_KEY_ID", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}\b")),
    Detector(
        "AWS_SECRET_ACCESS_KEY",
        re.compile(r"(?i)(?:aws_?secret_?(?:access_?)?key|secret_?access_?key)[\"'\s:=]{1,8}(?P<v>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
        group="v",
    ),
    Detector("AWS_SESSION_TOKEN", re.compile(r"\b(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)[A-Za-z0-9/+=]{100,}")),
    Detector("STEP_FUNCTIONS_TASK_TOKEN", re.compile(r"\bAQ[A-Za-z0-9+/=_-]{90,}")),
    Detector("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})"), group="v"),
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    Detector("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    Detector(
        "CREDIT_CARD",
        re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"),
        validate=lambda text: card_number_valid(_digits_only(text)),
    ),
)
