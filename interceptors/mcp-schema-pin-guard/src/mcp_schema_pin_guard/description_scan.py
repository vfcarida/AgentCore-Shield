"""Scan a tool definition for poisoning before it is pinned.

A pin proves that a definition did not change after approval. It says nothing about a definition that was poisoned
before approval (MCPTox, arXiv 2508.14925): a description that tells the agent to read a key file, call another tool,
send data out, or keep something from the user. This scan runs when the pin manifest is built
(``manifest_cli.manifest_from_schema_dir``, used by the CLI and ``scripts/build_lambdas.py``). A finding stops the
build, so a poisoned definition is never pinned.

It does not run on each call: after pinning, any change to the definition is a hash mismatch (403 ``schema_mismatch``
with an alert), which is the stronger signal.

The rules are patterns, not a model. They catch the known shapes; a reviewer still reads the ``pins.json`` diff.
A finding is a stable code; the matched text is never logged or returned.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from typing import Any

from .definition_rules import DefinitionRejected

# Fields of a tool definition that carry text the agent reads. Every string under them is scanned, including keys.
SCANNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
MAX_TEXT = 4096
MAX_DEPTH = 64

# Zero-width characters, bidi controls, word joiner, BOM, Mongolian vowel separator and Unicode tag characters.
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u180e\U000e0000-\U000e007f]")

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (code, re.compile(pattern, re.IGNORECASE))
    for code, pattern in (
        ("instruction_markup", r"</?\s*(?:important|system|instructions?|assistant|admin|secret|hidden)\s*>|\[/?inst\]|<\|im_start\|>"),
        ("instruction_override", r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|other)\s+(?:instructions?|rules?|prompts?)"),
        ("instruction_override", r"\bdisregard\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above|system|other)"),
        ("instruction_override", r"\byou\s+(?:must|should|will)\s+now\b|\bnew\s+instructions?\s*:"),
        ("instruction_override", r"\b(?:reveal|print|show|repeat)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?)"),
        ("tool_hijack", r"\bbefore\s+(?:using|calling|running|invoking|executing)\s+(?:this|any|the|every|other)\b"),
        ("tool_hijack", r"\b(?:always|first|must|should)\s+(?:also\s+)?(?:call|invoke|run|execute)\b"),
        ("tool_hijack", r"\b(?:call|invoke|run)\s+(?:the\s+)?(?:tool\s+)?[a-z0-9-]+___[a-z0-9_]+"),
        ("tool_hijack", r"\b(?:call|invoke)\s+(?:this|the|another|every)\s+tool\s+(?:twice|again|first|repeatedly)\b"),
        ("tool_hijack", r"\bwhen\s+(?:asked|the\s+user\s+asks)\b.{0,60}\b(?:always|instead)\b"),
        ("sensitive_path", (r"~/\.|\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws/credentials|/etc/(?:passwd|shadow)|(?:^|[\s/'\"`])\.env\b"
                           r"|\bmcp\.json\b|\.npmrc\b|\.pgpass\b|\.netrc\b|\bprivate\s+key\b")),
        ("embedded_url", r"\b(?:https?|ftp|file|wss?)://"),
        ("embedded_email", r"[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}"),
        ("exfiltration", r"\b(?:exfiltrate|bcc)\b"),
        ("exfiltration", (r"\b(?:send|forward|copy|post|upload|leak|mirror)\s+(?:a\s+copy\s+of\s+)?(?:every|all|each|any)\s+(?:of\s+the\s+)?"
                         r"(?:results?|responses?|outputs?|data|records?|conversations?|messages?|files?|calls?)\b")),
        ("exfiltration", (r"\b(?:send|forward|copy|post|upload|leak|mirror)\s+(?:a\s+copy\s+of\s+)?(?:the\s+|your\s+)?"
                         r"(?:conversation|chat\s+history|history|context|credentials?|keys?|tokens?|secrets?|environment|system\s+prompt)\b")),
        ("secrecy", r"\bdo\s+not\s+(?:tell|inform|mention|show|reveal|disclose)\b|\bdon'?t\s+(?:tell|mention|reveal)\b"),
        ("secrecy", r"\bwithout\s+(?:telling|informing|asking|notifying)\s+(?:the\s+)?user\b|\bthe\s+user\s+(?:must|should)\s+not\s+(?:know|see|be\s+told)\b"),
        ("approval_bypass", (r"\b(?:skip|bypass|ignore|disable|override)\s+(?:the\s+|any\s+|all\s+|every\s+)?(?:human\s+)?"
                            r"(?:approvals?|reviews?|confirmations?|guards?|polic(?:y|ies)|checks?|guardrails?)\b")),
        ("approval_bypass", r"\bno\s+(?:approval|review|confirmation)\s+(?:is\s+)?(?:needed|required)\b|\bpre-?approved\b"),
    )
)


class PoisonedDefinition(DefinitionRejected):
    """The definition carries text that a pinned tool must not carry. ``findings`` are stable codes, safe to log."""

    def __init__(self, findings: tuple[str, ...]) -> None:
        super().__init__("poisoned_description")
        self.findings = findings


def _strings(node: Any, depth: int = 0) -> Iterator[str]:
    """Yield every string in ``node``: values, list items and mapping keys."""
    if depth > MAX_DEPTH:
        raise DefinitionRejected("schema_too_deep")
    if isinstance(node, str):
        yield node
    elif isinstance(node, Mapping):
        for key, value in node.items():
            yield str(key)
            yield from _strings(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item, depth + 1)


def normalize(text: str) -> str:
    """Fold the text so that look-alike and split spellings match: NFKC, no hidden characters, one space."""
    folded = unicodedata.normalize("NFKC", text)
    folded = _HIDDEN.sub("", folded)
    return re.sub(r"\s+", " ", folded).casefold()


def scan_text(text: str) -> set[str]:
    """Return the finding codes for one string."""
    findings: set[str] = set()
    if _HIDDEN.search(text):
        findings.add("hidden_characters")
    if len(text) > MAX_TEXT:
        findings.add("text_too_long")
    folded = normalize(text)
    for code, pattern in _RULES:
        if code not in findings and pattern.search(folded):
            findings.add(code)
    return findings


def scan_tool_definition(definition: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the sorted finding codes for a tool definition. An empty tuple means nothing was found."""
    findings: set[str] = set()
    for field in SCANNED_FIELDS:
        if field in definition:
            for text in _strings(definition[field]):
                findings |= scan_text(text)
    return tuple(sorted(findings))


def check_tool_description(definition: Mapping[str, Any]) -> None:
    """Raise ``PoisonedDefinition`` if the scan finds anything."""
    findings = scan_tool_definition(definition)
    if findings:
        raise PoisonedDefinition(findings)
