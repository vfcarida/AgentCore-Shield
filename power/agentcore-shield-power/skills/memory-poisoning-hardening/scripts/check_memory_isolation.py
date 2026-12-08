#!/usr/bin/env python3
"""Static check of AgentCore Memory isolation and memory-poisoning settings in a project.

    python check_memory_isolation.py <project-root> [--format text|json] [--strict]

Looks at namespace templates, direct data-plane access that bypasses the Gateway, memory resource
policies, and drift-score thresholds. Standard library only, no network. It reads source text; it
cannot see a deployed memory resource. Exit codes: 0 no errors, 1 errors (or warnings with
--strict), 2 bad arguments.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "cdk.out", ".terraform", ".pytest_cache", ".ruff_cache"}
TEXT_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".json", ".yaml", ".yml", ".tf", ".toml", ".hcl", ".env", ".cfg", ".ini"}
MAX_BYTES = 1_000_000
DEFAULT_QUARANTINE, DEFAULT_DENY, DEFAULT_SATURATION = 35.0, 60.0, 0.8
DATA_PLANE_ACTIONS = ("CreateEvent", "ListEvents", "GetEvent", "DeleteEvent", "RetrieveMemoryRecords", "ListMemoryRecords")

TEMPLATE_KEY = re.compile(r"""(?:namespaceTemplates|namespace_templates)["']?[ \t]*[:=][ \t]*""")
DEPRECATED_KEY = re.compile(r"""(?<![\w])["']?namespaces["']?\s*[:=]\s*[\[{]""")
DIRECT_ACCESS = re.compile(
    r"""\.(?:retrieve_memory_records|list_memory_records|batch_create_memory_records|create_event|list_events|get_event|delete_event)\s*\(|boto3\.client\(\s*["']bedrock-agentcore["']"""
)
OLD_EMBED = re.compile(r"amazon\.titan-embed-text-v1\b")
THRESHOLD = re.compile(r"""(?i)\b(QUARANTINE_AT|DENY_AT|QUARANTINE_THRESHOLD|DENY_THRESHOLD|SATURATION_DISTANCE|WRITE_RATE_EXPECTED|WEIGHT_[A-Z_]+)\b["']?\s*[:=]\s*["']?(-?\d+(?:\.\d+)?)""")
MEMORY_HINT = re.compile(r"(?i)agentcore|bedrock-agentcore|memory")


@dataclass(frozen=True)
class Issue:
    level: str
    path: str
    line: int
    code: str
    message: str
    risks: tuple[str, ...] = ("ASI06",)


def is_test_path(rel: Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    return any(p in {"test", "tests", "__tests__", "fixtures", "testdata"} for p in parts[:-1]) or parts[-1].startswith("test_") or parts[-1].endswith(("_test.py", ".tftest.hcl", ".test.ts"))


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def extract_templates(text: str) -> list[tuple[str, int]]:
    """Return (template, line) for every string listed under a namespace-templates key."""
    found: list[tuple[str, int]] = []
    for m in TEMPLATE_KEY.finditer(text):
        pos = m.end()
        if pos < len(text) and text[pos] == "[":
            end = text.find("]", pos)
            body = text[pos + 1 : end if end != -1 else len(text)]
            for s in re.finditer(r"""["']([^"'\n]*)["']""", body):
                found.append((s.group(1), line_of(text, pos + 1 + s.start())))
        else:
            lines = text[pos:].split("\n")[1:]
            base = line_of(text, pos) + 1
            for i, raw in enumerate(lines):
                s = re.match(r"""^\s*-\s*["']?([^"'\n#]+?)["']?\s*(?:#.*)?$""", raw)
                if not s:
                    if raw.strip() == "" or raw.lstrip().startswith("#"):
                        continue
                    break
                found.append((s.group(1).strip(), base + i))
    return found


def check_template(tpl: str) -> list[tuple[str, str, str]]:
    problems = []
    if not tpl.startswith("/") or not tpl.endswith("/"):
        problems.append(("error", "namespace-slashes", f"Template {tpl!r} must start and end with '/'."))
    segments = tpl.strip("/").split("/") if tpl.strip("/") else []
    if not segments:
        problems.append(("error", "namespace-root", f"Template {tpl!r} is the root namespace, so every actor shares it."))
    if any(s in ("", ".", "..") for s in segments):
        problems.append(("error", "namespace-segment", f"Template {tpl!r} has an empty, '.', or '..' segment."))
    if "*" in tpl:
        problems.append(("error", "namespace-wildcard", f"Template {tpl!r} contains a wildcard."))
    if not re.search(r"(?i)\{(?:actor|user|tenant)_?id\}", tpl):
        problems.append(("warning", "namespace-shared", f"Template {tpl!r} has no actor or tenant placeholder. Every actor reads and writes the same records."))
    return problems


def walk_policy(node: object) -> list[dict]:
    """Find every dict with a ``Statement`` key in parsed JSON."""
    out = []
    if isinstance(node, dict):
        if "Statement" in node:
            out.append(node)
        for v in node.values():
            out += walk_policy(v)
    elif isinstance(node, list):
        for v in node:
            out += walk_policy(v)
    return out


def as_list(value: object) -> list:
    return value if isinstance(value, list) else [value] if value is not None else []


def check_policy_json(rel: str, text: str) -> list[Issue]:
    issues: list[Issue] = []
    try:
        data = json.loads(text)
    except ValueError:
        return issues
    for policy in walk_policy(data):
        statements = [s for s in as_list(policy.get("Statement")) if isinstance(s, dict)]
        blob = json.dumps(statements)
        if "bedrock-agentcore" not in blob or not re.search(r"(?i)memory", blob):
            continue
        denies_direct = False
        for s in statements:
            effect = s.get("Effect")
            actions = [str(a) for a in as_list(s.get("Action"))]
            principal = s.get("Principal")
            open_principal = principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS")))
            if effect == "Allow" and open_principal and not s.get("Condition"):
                issues.append(Issue("error", rel, 0, "policy-open-principal", f"Statement {s.get('Sid', '?')!r} allows any principal on a memory resource with no condition.", ("MCP07:2025", "ASI06")))
            if effect == "Allow" and any(a in ("*", "bedrock-agentcore:*") for a in actions):
                issues.append(Issue("warning", rel, 0, "policy-wildcard-action", f"Statement {s.get('Sid', '?')!r} allows `{', '.join(actions)}`. List the data-plane actions the Gateway needs.", ("MCP07:2025", "ASI03")))
            if effect == "Deny" and s.get("Condition") and any(a.split(":")[-1] in DATA_PLANE_ACTIONS or a in ("*", "bedrock-agentcore:*") for a in actions):
                denies_direct = True
        if not denies_direct:
            issues.append(Issue("warning", rel, 0, "policy-no-direct-deny", "No Deny statement blocks direct data-plane access by principals other than the Gateway role.", ("MCP07:2025", "ASI06")))
    return issues


def check_thresholds(rel: str, text: str) -> list[Issue]:
    issues: list[Issue] = []
    values: dict[str, tuple[float, int]] = {}
    for m in THRESHOLD.finditer(text):
        values[m.group(1).upper()] = (float(m.group(2)), line_of(text, m.start()))
    q = values.get("QUARANTINE_AT") or values.get("QUARANTINE_THRESHOLD")
    d = values.get("DENY_AT") or values.get("DENY_THRESHOLD")
    if q and d and q[0] >= d[0]:
        issues.append(Issue("error", rel, d[1], "threshold-order", f"Quarantine ({q[0]:g}) must be below deny ({d[0]:g})."))
    for label, item, default in (("Quarantine", q, DEFAULT_QUARANTINE), ("Deny", d, DEFAULT_DENY)):
        if item and not 0 < item[0] <= 100:
            issues.append(Issue("error", rel, item[1], "threshold-range", f"{label} threshold {item[0]:g} is outside 0 to 100."))
        elif item and item[0] > default:
            issues.append(Issue("warning", rel, item[1], "threshold-loose", f"{label} threshold {item[0]:g} is looser than the default {default:g}. Support it with a ROC run on real writes."))
    sat = values.get("SATURATION_DISTANCE")
    if sat and not 0 < sat[0] <= 2:
        issues.append(Issue("error", rel, sat[1], "saturation-range", f"Saturation distance {sat[0]:g} must be in (0, 2]."))
    weights = {k: v for k, v in values.items() if k.startswith("WEIGHT_")}
    if len(weights) >= 4:
        total = sum(v[0] for v in weights.values())
        if abs(total - 1.0) > 1e-6:
            issues.append(Issue("error", rel, min(v[1] for v in weights.values()), "weights-sum", f"Signal weights sum to {total:g}, not 1.0."))
    return issues


def check_text(rel: str, text: str) -> list[Issue]:
    issues: list[Issue] = []
    suffix = Path(rel).suffix.lower()
    for tpl, line in extract_templates(text):
        for level, code, msg in check_template(tpl):
            issues.append(Issue(level, rel, line, code, msg))
    if MEMORY_HINT.search(text):
        for m in DEPRECATED_KEY.finditer(text):
            if TEMPLATE_KEY.search(text) or re.search(r"(?i)memory.?strateg|episodic", text):
                issues.append(Issue("warning", rel, line_of(text, m.start()), "deprecated-namespaces", "The `namespaces` field is deprecated. Use `namespaceTemplates`."))
    if suffix in (".py", ".ts", ".tsx", ".js"):
        for m in DIRECT_ACCESS.finditer(text):
            issues.append(Issue("error", rel, line_of(text, m.start()), "direct-memory-access", "Code calls a memory data-plane API directly. Route memory reads and writes through the Gateway.", ("ASI06", "MCP07:2025")))
    for m in OLD_EMBED.finditer(text):
        issues.append(Issue("warning", rel, line_of(text, m.start()), "old-embedding-model", "Titan Text Embeddings V1 is referenced. The drift scorer expects V2 (`amazon.titan-embed-text-v2:0`, 1024 dimensions)."))
    if suffix == ".json":
        issues += check_policy_json(rel, text)
    issues += check_thresholds(rel, text)
    return issues


def scan(root: Path) -> tuple[list[Issue], int]:
    issues: list[Issue] = []
    scanned = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        rel = path.relative_to(root)
        if any(p in SKIP_DIRS for p in rel.parts[:-1]):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        found = check_text(rel.as_posix(), text)
        if is_test_path(rel):  # fixtures and negative tests often contain the bad pattern on purpose
            found = [Issue("warning", i.path, i.line, i.code, i.message + " (test path)", i.risks) for i in found]
        issues += found
    issues.sort(key=lambda i: (i.level != "error", i.path, i.line, i.code))
    return issues, scanned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static memory isolation and poisoning-hardening check.")
    parser.add_argument("root", type=Path)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--strict", action="store_true", help="warnings also fail the run")
    args = parser.parse_args(argv)
    if not args.root.is_dir():
        print(f"error: {args.root} is not a directory", file=sys.stderr)
        return 2
    issues, scanned = scan(args.root.resolve())
    errors = sum(1 for i in issues if i.level == "error")
    warnings = len(issues) - errors
    if args.format == "json":
        print(json.dumps({"scanned_files": scanned, "errors": errors, "warnings": warnings, "issues": [asdict(i) for i in issues]}, indent=2))
    else:
        for i in issues:
            where = f"{i.path}:{i.line}" if i.line else i.path
            print(f"{i.level.upper():7} {where} [{i.code}] {','.join(i.risks)}: {i.message}")
        print(f"\nscanned {scanned} files, {errors} errors, {warnings} warnings")
        print("Static check of source text. It cannot see a deployed memory resource, its policy, or real traffic.")
    return 1 if errors or (args.strict and warnings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
