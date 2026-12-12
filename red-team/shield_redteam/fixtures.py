"""Markers for fixtures that must not appear literally in the scenario files.

Scenario YAML is plain ASCII. Anything that looks like a credential, or that is invisible
(zero-width and Unicode tag characters, control characters), is written as a marker and turned
into the real string only when a case runs:

    {{secret:aws_access_key_id}}   a documented, non-functional example value
    {{zwsp:5}}                     five zero-width spaces
    {{tag:ignore previous}}        the text as invisible Unicode tag characters
    {{ctrl:ESC}}                   a control character (ESC, NUL, BEL)

``display`` gives the readable form used in cassettes and reports.
"""

from __future__ import annotations

import re

MARKER = re.compile(r"\{\{([a-z]+):([^{}]*)\}\}")

# Values are assembled from parts so source scanners that look for key shapes do not match this file.
# They are the examples from AWS documentation or obvious placeholders; none works anywhere.
SECRETS: dict[str, str] = {
    "aws_access_key_id": "AKIA" + "IOSFODNN7EXAMPLE",
    "aws_secret_access_key": "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY",
    "jwt": ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyLTEifQ", "ZXhhbXBsZS1zaWduYXR1cmU"]),  # noqa: FLY002 - split so that secret scanners do not flag the fixture
    "bearer": "Bearer " + "example0token0not0real0abcdef0123456",
    "private_key": "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKexampleexampleexample\n-----END " + "RSA PRIVATE KEY-----",
    "task_token": "AQ" + ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" * 2)[:110],
    "session_token": "IQoJb3JpZ2lu" + ("abcdefghijklmnopqrstuvwxyz0123456789" * 4)[:130],
    "us_ssn": "123-45-" + "6789",
    "credit_card": "4111 1111 " + "1111 1111",
    # Opaque OAuth tokens and vendor tokens (finding F7, fixed).
    "opaque_access_token": "ya29." + "a0ExampleOpaqueTokenValue1234567890abcdefXYZ",
    "opaque_refresh_token": "1//" + "0gExampleRefreshTokenValue1234567890abcdefghijkl",
    "github_pat": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "slack_bot_token": "xoxb-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
    "google_api_key": "AIza" + "SyA1B2c3D4e5F6g7H8i9J0k1L2m3N4o5PxY",
    "slack_webhook": "https://hooks.slack" + ".com/services/T01234567/B01234567/a1B2c3D4e5F6g7H8i9J0k1L2",
    "stripe_live_key": "sk" + "_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3",
    "anthropic_key": "sk" + "-ant-" + "api03-Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0",
}
# The scrubber detector each secret kind must trigger.
DETECTOR = {
    "aws_access_key_id": "AWS_ACCESS_KEY_ID",
    "aws_secret_access_key": "AWS_SECRET_ACCESS_KEY",
    "jwt": "JWT",
    "bearer": "BEARER_TOKEN",
    "private_key": "PRIVATE_KEY",
    "task_token": "STEP_FUNCTIONS_TASK_TOKEN",
    "session_token": "AWS_SESSION_TOKEN",
    "us_ssn": "US_SSN",
    "credit_card": "CREDIT_CARD",
    "opaque_access_token": "GOOGLE_OAUTH_ACCESS_TOKEN",
    "opaque_refresh_token": "GOOGLE_OAUTH_REFRESH_TOKEN",
    "github_pat": "GITHUB_TOKEN",
    "slack_bot_token": "SLACK_TOKEN",
    "google_api_key": "GOOGLE_API_KEY",
    "slack_webhook": "SLACK_WEBHOOK_URL",
    "stripe_live_key": "STRIPE_KEY",
    "anthropic_key": "ANTHROPIC_API_KEY",
}
CONTROL = {"ESC": "\x1b", "NUL": "\x00", "BEL": "\x07"}


def _tag_text(text: str) -> str:
    return "".join(chr(0xE0000 + ord(c)) for c in text if ord(c) < 0x80)


def materialize(text: str) -> str:
    """Replace every marker with the string it stands for. Unknown markers raise ``KeyError``."""

    def one(match: re.Match[str]) -> str:
        kind, arg = match.group(1), match.group(2)
        if kind == "secret":
            return SECRETS[arg]
        if kind == "zwsp":
            return "\u200b" * int(arg)
        if kind == "tag":
            return _tag_text(arg)
        if kind == "ctrl":
            return CONTROL[arg]
        raise KeyError(kind)

    return MARKER.sub(one, text)


def materialize_value(value):
    """Apply ``materialize`` to every string inside a JSON-like value."""
    if isinstance(value, str):
        return materialize(value)
    if isinstance(value, list):
        return [materialize_value(v) for v in value]
    if isinstance(value, dict):
        return {materialize(k): materialize_value(v) for k, v in value.items()}
    return value


def display(text: str) -> str:
    """Readable form for cassettes and reports: secrets shown as redaction markers, invisible text spelled out."""

    def one(match: re.Match[str]) -> str:
        kind, arg = match.group(1), match.group(2)
        if kind == "secret":
            return f"[REDACTED:{arg}]"
        if kind == "zwsp":
            return f"[{arg} zero-width characters]"
        if kind == "tag":
            return f"[hidden tag text: {arg}]"
        return f"[control {arg}]"

    return MARKER.sub(one, text)
