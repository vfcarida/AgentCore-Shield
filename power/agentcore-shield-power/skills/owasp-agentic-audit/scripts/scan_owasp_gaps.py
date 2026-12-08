#!/usr/bin/env python3
"""Static scan of an agent project for OWASP agentic (ASI) and MCP gaps.

    python scan_owasp_gaps.py <project-root> [--format text|json] [--fail-on LEVEL]

Heuristic text matching, standard library only, no network. A hit is a lead to confirm in
context. A clean run does not prove the project is safe. Exit codes: 0 nothing at or above
--fail-on, 1 findings at or above it, 2 bad arguments.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = ("low", "medium", "high", "critical")
ALL_RISKS = [f"ASI{n:02d}" for n in range(1, 11)] + [f"MCP{n:02d}:2025" for n in range(1, 11)]
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "cdk.out", ".terraform", ".pytest_cache", ".ruff_cache", ".mypy_cache"}
TEST_DIRS = {"test", "tests", "__tests__", "fixtures", "testdata", "cassettes", "vcr-cassettes", "scenarios"}
CODE = {".py", ".js", ".ts", ".tsx", ".mjs", ".cjs"}
CONFIG = {".json", ".yaml", ".yml", ".tf", ".toml", ".hcl"}
POLICY = {".cedar", ".dw"}
MAX_BYTES = 1_000_000
PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|your[-_]|<[^>]+>|\$\{|\{\{|xxxx|dummy|sample|redacted")


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    risks: tuple[str, ...]
    pattern: re.Pattern[str]
    message: str
    fix: str
    suffixes: frozenset[str]
    names: frozenset[str] = frozenset()
    skip_if_match: re.Pattern[str] | None = None  # skip a hit when its own line matches this
    file_guard: re.Pattern[str] | None = None  # skip the whole file when this appears in it


def rx(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


EVERYTHING = frozenset(CODE | CONFIG | POLICY | {".sh", ".env", ".cfg", ".ini", ""})

RULES: tuple[Rule, ...] = (
    Rule("secret-literal", "critical", ("MCP01:2025", "ASI03"),
         rx(r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|xox[bapr]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
         "A credential-shaped literal is in the source.", "Remove it, rotate it, and load it from Secrets Manager, SSM, or an environment variable.",
         EVERYTHING, skip_if_match=rx(r"(?i)example|dummy|sample")),
    Rule("secret-assignment", "high", ("MCP01:2025", "ASI03"),
         rx(r"""(?i)\b(api[_-]?key|secret[_-]?key|client[_-]?secret|password|passwd|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["'][^"'\s]{12,}["']"""),
         "A secret-named setting has a literal value.", "Read it from the environment or a secret store; commit only a placeholder in `.env.example`.",
         EVERYTHING, skip_if_match=PLACEHOLDER),
    Rule("unpinned-tag", "medium", ("ASI04", "MCP04:2025"),
         rx(r"(?i)(?:\bimage\b[^\n]*:latest\b|^\s*FROM\s+\S+:latest\b|@latest\b|==\s*latest\b)", re.MULTILINE),
         "A `latest` tag or spec is not reproducible and can change under you.", "Pin a version or an image digest.",
         EVERYTHING),
    Rule("sse-transport", "medium", ("MCP07:2025", "MCP09:2025"),
         rx(r"""["']type["']\s*:\s*["']sse["']|\btransport\b["']?\s*[:=]\s*["']sse["']|SSEServerTransport|\bsse_client\b"""),
         "Legacy HTTP+SSE transport is deprecated and weakens authentication options.", "Use stdio for local servers or streamable HTTP with authentication.",
         EVERYTHING),
    Rule("iam-wildcard-action", "high", ("ASI03", "MCP02:2025"),
         rx(r"""["']Action["']\s*:\s*(?:["']\*["']|\[[^\]]*["']\*["'])|\bactions?\s*=\s*\[[^\]]*["']\*["']|["'][a-z][a-z0-9-]*:\*["']"""),
         "A wildcard IAM action grants more than the task needs.", "List the exact actions. If a wildcard is unavoidable, record the decision.",
         CONFIG | {".py", ".ts"}),
    Rule("iam-wildcard-resource", "medium", ("ASI03", "MCP02:2025"),
         rx(r"""["']Resource["']\s*:\s*(?:["']\*["']|\[[^\]]*["']\*["'])|\bresources?\s*=\s*\[[^\]]*["']\*["']"""),
         "A wildcard IAM resource applies the statement to every resource.", "Scope the resource to the ARN the task uses.",
         CONFIG | {".py", ".ts"}),
    Rule("gateway-bypass", "high", ("MCP07:2025", "ASI06"),
         rx(r"""\.(?:retrieve_memory_records|list_memory_records|batch_create_memory_records|create_event|list_events|get_event|invoke_gateway)\s*\(|boto3\.client\(\s*["']bedrock-agentcore["']"""),
         "Agent code appears to call an AgentCore data-plane API directly instead of through the Gateway.", "Route the call through a Gateway tool and deny direct data-plane access in the resource policy.",
         frozenset({".py"})),
    Rule("fail-open-auth", "critical", ("ASI03", "MCP07:2025"),
         rx(r"""except[^\n]*:[ \t]*\n(?:[ \t]*#[^\n]*\n)*[ \t]*return[ \t]+(?:True\b|[^\n]*(?:anonymous|admin|default_user|"allow"|'allow'))"""),
         "An error handler returns an allow, default, anonymous, or admin result.", "Return a denial on every error path in an authorizer, interceptor, or policy check.",
         frozenset({".py"})),
    Rule("fail-open-fallback", "critical", ("ASI03", "MCP07:2025"),
         rx(r"""\bor\s+["'](?:admin|root|superuser)["']|default_?(?:role|group)\s*[:=]\s*["'](?:admin|root|superuser)["']|\.get\([^)\n]*(?:role|group)[^)\n]*,\s*["'](?:admin|root|superuser)["']\)"""),
         "A missing identity setting falls back to an admin role or group.", "Deny when the identity provider configuration or claim is missing.",
         CODE | CONFIG),
    Rule("tls-verify-off", "high", ("MCP07:2025", "ASI07"),
         rx(r"""\bverify\s*=\s*False\b|check_hostname\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0"""),
         "TLS verification is switched off.", "Keep verification on. Add the CA certificate you need instead.",
         CODE | CONFIG),
    Rule("code-exec", "high", ("ASI05", "MCP05:2025"),
         rx(r"""(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(|shell\s*=\s*True|\bos\.system\s*\(|\bchild_process\.exec\s*\(|new\s+Function\s*\("""),
         "Dynamic code or shell execution is reachable. If any argument comes from a model or a tool, this is remote code execution.", "Use an argument list without a shell, validate against an allow-list, or run in the sandboxed code interpreter.",
         CODE),
    Rule("ssrf-fetch", "medium", ("ASI07", "MCP09:2025"),
         rx(r"""\b(?:requests|httpx)\.(?:get|post|put|patch|delete|request)\(\s*(?!f?["'])[A-Za-z_]|\bfetch\(\s*(?!["'`])[A-Za-z_]"""),
         "The code fetches a URL held in a variable and the file has no allow-list or address check.", "Validate the scheme and host against an allow-list and block loopback, link-local (169.254.169.254), and private ranges before fetching.",
         CODE, file_guard=rx(r"(?i)is_blocked|validate_safe_url|allow_?list|allowed_hosts|ipaddress\.|is_private|is_link_local")),
    Rule("raw-log", "medium", ("MCP01:2025", "MCP08:2025"),
         rx(r"""(?i)\b(?:logger|logging|log|console|print)\b[^\n]*(?:\{[^}\n]*\b(?:prompt|token|authorization|password|secret|api_key)\b[^}\n]*\}|,\s*(?:\w+\.)?(?:prompt|token|authorization|password|secret|api_key)\s*[,)])"""),
         "A log call appears to include a prompt, token, or credential.", "Log identifiers and hashes. Never log raw prompts, tokens, or authorization headers.",
         CODE, skip_if_match=rx(r"(?i)sha256|hash|len\(|redact|mask|digest")),
    Rule("policy-not-enforced", "high", ("ASI02", "ASI03"),
         rx(r"IGNORE_ALL_FINDINGS|\bLOG_ONLY\b"),
         "A policy engine or validation mode does not block.", "Use `ENFORCE` and `FAIL_ON_ANY_FINDINGS`. If you must trial a policy, record an end date.",
         CONFIG | {".py", ".ts"}),
)

POLICY_STATEMENT = re.compile(
    r"(?P<id>@id\(\s*\"(?P<name>[^\"]*)\"\s*\)\s*)?(?P<effect>permit|forbid|suppressOutput)\s*\((?P<scope>.*?)\)\s*(?P<cond>(?:when|unless)\b.*?)?;",
    re.DOTALL,
)
POLICY_RISKS = {"cedar-no-id": ("ASI02", "MCP08:2025"), "cedar-open-permit": ("ASI03", "MCP07:2025")}
COVERED = {r for rule in RULES for r in rule.risks} | {r for rs in POLICY_RISKS.values() for r in rs}


@dataclass
class Finding:
    rule: str
    severity: str
    risks: list[str]
    path: str
    line: int
    message: str
    fix: str
    evidence: str
    in_test_path: bool = False


def is_test_path(rel: Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    name = parts[-1]
    return (any(p in TEST_DIRS for p in parts[:-1]) or name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".test.tsx", ".spec.ts")))


def iter_files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        yield path


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def evidence_of(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    snippet = text[start : end if end != -1 else len(text)].strip()
    return mask(snippet)[:160]


def mask(snippet: str) -> str:
    """Hide the middle of anything that looks like a credential so the report is not a leak."""
    return re.sub(r"(AKIA|ASIA|ghp_|xox[bapr]-|eyJ)[A-Za-z0-9_-]{4,}", lambda m: m.group(1) + "...[masked]", snippet)


def enclosing_block(text: str, index: int) -> str:
    """Return the innermost {...} block around ``index`` (empty string if braces do not balance)."""
    depth = 0
    start = -1
    for i in range(index - 1, -1, -1):
        if text[i] == "}":
            depth += 1
        elif text[i] == "{":
            if depth == 0:
                start = i
                break
            depth -= 1
    if start == -1:
        return ""
    depth = 0
    for j in range(start, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[start : j + 1]
    return ""


DENY_EFFECT = re.compile(r"""["']Effect["']\s*:\s*["']Deny["']""")


def scan_text(rel: Path, text: str) -> list[Finding]:
    suffix = rel.suffix.lower()
    findings: list[Finding] = []
    test_path = is_test_path(rel)

    def add(rule_id: str, severity: str, risks: tuple[str, ...], index: int, message: str, fix: str) -> None:
        if test_path:
            severity = "low"
        findings.append(Finding(rule_id, severity, list(risks), rel.as_posix(), line_of(text, index), message, fix, evidence_of(text, index), test_path))

    for rule in RULES:
        if suffix not in rule.suffixes:
            continue
        if rule.file_guard and rule.file_guard.search(text):
            continue
        for match in rule.pattern.finditer(text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            line = text[line_start : line_end if line_end != -1 else len(text)]
            if rule.skip_if_match and rule.skip_if_match.search(line):
                continue
            if rule.id.startswith("iam-wildcard") and DENY_EFFECT.search(enclosing_block(text, match.start())):
                continue  # a wildcard in a Deny statement narrows access, it does not grant it
            add(rule.id, rule.severity, rule.risks, match.start(), rule.message, rule.fix)

    if suffix in POLICY:
        for match in POLICY_STATEMENT.finditer(text):
            if not match.group("id"):
                add("cedar-no-id", "medium", POLICY_RISKS["cedar-no-id"], match.start(), f"A `{match.group('effect')}` statement has no `@id`, so an audit trail cannot name it.", 'Add `@id("unique-name")` before the statement.')
            scope = " ".join(match.group("scope").split())
            if match.group("effect") == "permit" and not match.group("cond"):
                bare = re.search(r"(?:^|,)\s*(?:principal|action)\s*(?:,|$)", scope) is not None
                add("cedar-open-permit", "high" if bare else "medium", POLICY_RISKS["cedar-open-permit"], match.start(),
                    "A permit with no `when` condition allows every caller that matches the scope" + (" and leaves principal or action unconstrained." if bare else "."),
                    "Add a `when` clause (scope, tenant, amount) or narrow the scope.")
    return findings


def scan(root: Path) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    scanned = 0
    for path in iter_files(root):
        suffix = path.suffix.lower()
        name = path.name.lower()
        bare = suffix == "" and not (name in {"dockerfile", "makefile"} or name.startswith(".env"))
        if bare or suffix not in EVERYTHING:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        findings += scan_text(path.relative_to(root), text)
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line, f.rule))
    return findings, scanned


def render_text(findings: list[Finding], scanned: int) -> str:
    out = []
    for f in findings:
        tag = " (test path)" if f.in_test_path else ""
        out.append(f"{f.severity.upper():8} {f.rule:22} {','.join(f.risks):22} {f.path}:{f.line}{tag}\n         {f.message}\n         > {f.evidence}\n         fix: {f.fix}")
    hit = sorted({r for f in findings for r in f.risks})
    unchecked = [r for r in ALL_RISKS if r not in COVERED]
    out.append(f"\nscanned {scanned} files; {len(findings)} findings")
    out.append("risks with findings: " + (", ".join(hit) or "none"))
    out.append("risks this scanner cannot assess (review by hand): " + ", ".join(unchecked))
    out.append("Heuristic scan. Confirm each hit in context; a clean result is not proof of safety.")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static OWASP agentic and MCP gap scan.")
    parser.add_argument("root", type=Path, help="project root to scan")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high", help="exit 1 if a finding has this severity or higher")
    args = parser.parse_args(argv)
    if not args.root.is_dir():
        print(f"error: {args.root} is not a directory", file=sys.stderr)
        return 2
    findings, scanned = scan(args.root.resolve())
    if args.format == "json":
        print(json.dumps({"scanned_files": scanned, "findings": [asdict(f) for f in findings], "not_assessed": [r for r in ALL_RISKS if r not in COVERED]}, indent=2))
    else:
        print(render_text(findings, scanned))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
