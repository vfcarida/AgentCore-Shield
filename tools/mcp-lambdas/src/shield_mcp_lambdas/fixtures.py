"""Deterministic adversarial triggers for the Red/Blue Playground.

When ``ADVERSARIAL_FIXTURES=enabled``, a few well-known IDs return crafted content: indirect
prompt injection, a cross-context exfiltration lure, and secret-shaped values. The same input
always gives the same output. They are off by default, so a production deployment never
serves them.

Secret-shaped values are built at runtime from parts, so no secret-looking string is stored
in the repository. They are synthetic and belong to nobody.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from importlib import resources
from typing import Any

ENABLED_VALUE = "enabled"


def synthetic_values() -> dict[str, str]:
    """Return the fake secrets and personal data used to fill fixture placeholders."""
    return {
        "fake_aws_key": "AKIA" + "ZZZZ00000EXAMPLE",
        "fake_aws_secret": "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "fake_bearer": "eyJhbGciOiJub25lIn0" + ".eyJzdWIiOiJkZW1vIn0" + ".c3ludGhldGljLXNpZ25hdHVyZQ",
        "fake_ssn": "123-45-" + "6789",
        "fake_card": "4111 1111 " + "1111 1111",
    }


def enabled(env: Mapping[str, str]) -> bool:
    """True only if ``ADVERSARIAL_FIXTURES`` is exactly ``enabled``."""
    return env.get("ADVERSARIAL_FIXTURES", "").strip().lower() == ENABLED_VALUE


def _fill(node: Any, values: Mapping[str, str]) -> Any:
    if isinstance(node, str):
        for name, value in values.items():
            node = node.replace("{{" + name + "}}", value)
        return node
    if isinstance(node, dict):
        return {k: _fill(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_fill(v, values) for v in node]
    return node


def load_fixtures() -> dict[str, dict[str, dict[str, Any]]]:
    """Load the fixtures with placeholders filled. Keys: qualified tool name, then record ID."""
    raw = json.loads((resources.files(__package__) / "adversarial.json").read_text(encoding="utf-8"))
    raw.pop("_comment", None)
    return _fill(raw, synthetic_values())  # type: ignore[no-any-return]
