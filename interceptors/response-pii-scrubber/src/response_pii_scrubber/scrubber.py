"""Scrub a JSON-RPC response body.

Every string in the body is checked, and so is the value of every credential-named field
(``password``, ``api_key``, ``access_token``, ...): tool results, structured content, and error messages
and data (including the body of a response that a REQUEST interceptor short-circuited).
The shape, the status code, and the JSON-RPC ``id`` stay as they were.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from strands_agentcore_shield.errors import ShieldError

from .patterns import DETECTORS, SECRET_FIELD, is_secret_field

MAX_DEPTH = 32
MAX_NODES = 50_000
MAX_STRING = 2_000_000


class ScrubError(ShieldError):
    """Raised when a body is too deep or too large to scrub. The response must be withheld."""


def scrub_text(text: str, counts: Counter[str]) -> str:
    """Return ``text`` with every detected secret replaced by ``[REDACTED:<NAME>]``."""
    lowered: str | None = None
    for detector in DETECTORS:
        if detector.hints:  # skip the regex when none of its required substrings is in the text
            if detector.ignore_case:
                if lowered is None:
                    lowered = text.lower()
                if not any(h in lowered for h in detector.hints):
                    continue
            elif not any(h in text for h in detector.hints):
                continue

        def replace(match: Any, _d: Any = detector) -> str:
            if _d.validate is not None and not _d.validate(match.group(0)):
                return match.group(0)
            counts[_d.name] += 1
            marker = f"[REDACTED:{_d.name}]"
            if _d.group is None:
                return marker
            start, end = match.span(_d.group)
            whole = match.group(0)
            offset = match.start()
            return whole[: start - offset] + marker + whole[end - offset :]

        text = detector.pattern.sub(replace, text)
        lowered = None  # the text may have changed
    return text


def _walk(value: Any, depth: int, counts: Counter[str], nodes: list[int]) -> Any:
    nodes[0] += 1
    if depth > MAX_DEPTH or nodes[0] > MAX_NODES:
        raise ScrubError("response is too deep or too large to scrub")
    if isinstance(value, str):
        if len(value) > MAX_STRING:
            raise ScrubError("string is too large to scrub")
        return scrub_text(value, counts)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if is_secret_field(k, v):  # a credential-named field: redact the value whatever its shape
                nodes[0] += 1
                counts[SECRET_FIELD] += 1
                out[k] = f"[REDACTED:{SECRET_FIELD}]"
            else:
                out[k] = _walk(v, depth + 1, counts, nodes)
        return out
    if isinstance(value, list):
        return [_walk(v, depth + 1, counts, nodes) for v in value]
    return value


def scrub_body(body: Any) -> tuple[Any, dict[str, int]]:
    """Scrub ``body`` and return ``(clean_body, redaction_counts)``.

    Raises:
        ScrubError: If the body exceeds the depth, node, or string limits.
    """
    counts: Counter[str] = Counter()
    clean = _walk(body, 0, counts, [0])
    if counts and isinstance(clean, dict) and isinstance(clean.get("result"), dict):
        meta = clean["result"].setdefault("_meta", {})
        if isinstance(meta, dict):
            meta["shield"] = {"redactions": dict(counts)}
    return clean, dict(counts)
