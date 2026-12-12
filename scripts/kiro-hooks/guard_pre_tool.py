#!/usr/bin/env python3
"""PreToolUse guard: block secrets, unpinned ':latest' image tags, and .env writes.

Reads the hook payload (JSON) from STDIN. Exit code 2 with a reason on STDERR
blocks the tool call. Exit code 0 allows it. Malformed input fails closed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import PurePath

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "hardcoded credential assignment",
        re.compile(
            r"""(?ix)\b(?:aws_secret_access_key|secret[_-]?key|api[_-]?key|password|passwd|token)
            ["']?\s*[:=]\s*["'][A-Za-z0-9/+_\-]{16,}["']"""
        ),
    ),
]

# An image reference such as "nginx:latest" or "public.ecr.aws/x/y:latest".
LATEST_TAG = re.compile(r"[A-Za-z0-9_./-]+:latest\b")

TEXT_KEYS = ("content", "file_text", "new_str", "newStr", "text", "command", "cmd")
PATH_KEYS = ("path", "file_path", "filePath", "target_file")


def is_env_file(path: str) -> bool:
    name = PurePath(path.replace("\\", "/")).name.lower()
    if name in (".env.example", ".env.sample", ".env.template"):
        return False
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def collect(tool_input: dict) -> tuple[list[str], list[str]]:
    texts = [str(tool_input[k]) for k in TEXT_KEYS if tool_input.get(k)]
    paths = [str(tool_input[k]) for k in PATH_KEYS if tool_input.get(k)]
    return texts, paths


def check(tool_input: dict) -> list[str]:
    texts, paths = collect(tool_input)
    reasons: list[str] = []
    for p in paths:
        if is_env_file(p):
            reasons.append(f"write to .env file is not allowed: {p}")
    for t in texts:
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(t):
                reasons.append(f"possible secret detected ({label})")
        if LATEST_TAG.search(t):
            reasons.append("unpinned ':latest' image tag detected; pin a version or digest")
        # Shell redirection into a .env file.
        if re.search(r"(?:>|>>|tee\s+(?:-a\s+)?)\s*\S*\.env(?:\.\w+)?\b(?!\.example)", t):
            reasons.append("shell write to .env file is not allowed")
    return list(dict.fromkeys(reasons))


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        tool_input = payload.get("tool_input", payload)
        if not isinstance(tool_input, dict):
            raise ValueError("tool_input is not an object")  # noqa: TRY004 - caught below, which fails closed
    except Exception as exc:  # noqa: BLE001 - fail closed
        print(f"guard_pre_tool: cannot parse payload ({exc}); blocking.", file=sys.stderr)
        return 2

    reasons = check(tool_input)
    if reasons:
        print("Blocked by guard_pre_tool: " + "; ".join(reasons), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
