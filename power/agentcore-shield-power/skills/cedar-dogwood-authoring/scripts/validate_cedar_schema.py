#!/usr/bin/env python3
"""Offline lint for AgentCore Gateway policy files (Cedar and Dogwood/Guardrails).

    python validate_cedar_schema.py <file-or-dir> [...] [--schema schema.json] [--catalog catalog.yaml] [--strict]

Checks structure, not meaning. It cannot run the Cedar analyzer or the AgentCore policy
validator, so a pass here does not replace `FAIL_ON_ANY_FINDINGS` validation in the service.
Standard library only. Exit codes: 0 no errors, 1 errors (or warnings with --strict), 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

POLICY_SUFFIXES = {".cedar", ".dw"}
EFFECTS = ("permit", "forbid", "suppressOutput")
TARGETS = ("definition.cedar", "definition.policy")
STATEMENT = re.compile(
    r"(?P<id>@id\(\s*\"(?P<name>[^\"]*)\"\s*\)\s*)?(?P<effect>[A-Za-z]+)\s*\((?P<scope>[^;]*?)\)\s*(?P<cond>(?:(?:when|unless)\b[^;]*?)?);",
    re.DOTALL,
)
CLAUSE = re.compile(r"\b(when|unless)\b(\s+(guardrails|temporal))?\s*\{")
ACTION_REF = re.compile(r"(?P<ns>[A-Za-z_][\w]*)::Action::\"(?P<name>[^\"]*)\"")
ENTITY_IS = re.compile(r"\bis\s+(?P<type>[A-Za-z_][\w]*(?:::[A-Za-z_][\w]*)+)")
TOOL_NAME = re.compile(r"^[A-Za-z0-9_-]+___[A-Za-z0-9_-]+$")
PARAM = re.compile(r"<<([A-Za-z0-9_]+)>>")
DECIMAL = re.compile(r"decimal\(\s*\"([^\"]*)\"\s*\)")
WINDOW = re.compile(r"formerly\s+within\s+(\d+)\s*([smhd])\b")
HEADER = re.compile(r"^\s*//\s*(definition\.(?:cedar|policy))\b", re.MULTILINE)


@dataclass(frozen=True)
class Issue:
    level: str  # error | warning
    path: str
    line: int
    code: str
    message: str


def strip_comments(text: str) -> str:
    """Blank out ``//`` comments (outside strings) but keep line numbers."""
    out = []
    for line in text.split("\n"):
        in_str = False
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == "\\" and in_str:
                i += 2
                continue
            if ch == '"':
                in_str = not in_str
            elif ch == "/" and not in_str and line[i : i + 2] == "//":
                cut = i
                break
            i += 1
        out.append(line[:cut])
    return "\n".join(out)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def balanced(text: str) -> str | None:
    """Return a problem description if brackets or quotes do not balance, else None."""
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    in_str = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "([{":
            stack.append(ch)
        elif ch in pairs and (not stack or stack.pop() != pairs[ch]):
            return f"unmatched '{ch}' near line {line_of(text, i)}"
        i += 1
    if in_str:
        return "unterminated string"
    if stack:
        return f"unclosed '{stack[-1]}'"
    return None


def load_schema(path: Path) -> tuple[set[str], set[tuple[str, str]], set[str]]:
    """Return (namespaces, {(namespace, action)}, {qualified entity types}) from a Cedar JSON schema."""
    data = json.loads(path.read_text(encoding="utf-8"))
    namespaces, actions, entities = set(), set(), set()
    for ns, body in data.items():
        if not isinstance(body, dict):
            continue
        namespaces.add(ns)
        for name in body.get("actions", {}):
            actions.add((ns, name))
        for name in body.get("entityTypes", {}):
            entities.add(f"{ns}::{name}" if ns else name)
    return namespaces, actions, entities


def declared_parameters(catalog: Path) -> set[str]:
    """Read the keys under a top-level ``parameters:`` mapping without a YAML parser."""
    names: set[str] = set()
    inside = False
    for raw in catalog.read_text(encoding="utf-8").splitlines():
        if re.match(r"^parameters\s*:", raw):
            inside = True
            continue
        if inside:
            if raw and not raw.startswith((" ", "\t", "#")):
                break
            m = re.match(r"^  ([A-Za-z0-9_]+)\s*:", raw)
            if m:
                names.add(m.group(1))
    return names


def lint_file(path: Path, rel: str, schema: tuple[set[str], set[tuple[str, str]], set[str]] | None, params: set[str] | None) -> list[Issue]:
    issues: list[Issue] = []
    raw = path.read_text(encoding="utf-8")
    text = strip_comments(raw)

    def add(level: str, index: int, code: str, message: str) -> None:
        issues.append(Issue(level, rel, line_of(text, index), code, message))

    problem = balanced(text)
    if problem:
        add("error", 0, "unbalanced", problem)
        return issues

    header = HEADER.search(raw)
    target = header.group(1) if header else None
    if target is None:
        add("warning", 0, "no-target", "No `// definition.cedar` or `// definition.policy` header. Say which API field this file is for.")

    matches = list(STATEMENT.finditer(text))
    leftover = STATEMENT.sub("", text)
    if leftover.strip():
        first = leftover.strip().split("\n")[0][:80]
        add("error", text.find(first[:20]) if first[:20] in text else 0, "unparsed", f"Text outside any policy statement: {first!r}")
    if not matches:
        add("error", 0, "empty", "No policy statements found.")

    ids: Counter[str] = Counter()
    for m in matches:
        effect, scope, cond = m.group("effect"), " ".join(m.group("scope").split()), m.group("cond") or ""
        at = m.start()
        if effect not in EFFECTS:
            add("error", at, "bad-effect", f"Unknown effect `{effect}`. Expected one of {', '.join(EFFECTS)}.")
            continue
        if not m.group("id"):
            add("error", at, "no-id", f"`{effect}` statement has no @id. Add @id(\"unique-name\").")
        else:
            ids[m.group("name")] += 1
            if not m.group("name").strip():
                add("error", at, "empty-id", "@id is empty.")

        clauses = CLAUSE.findall(cond)
        kinds = {kind or "standard" for _, _, kind in clauses}
        if len(kinds) > 1:
            add("error", at, "mixed-conditions", f"One statement mixes condition kinds ({', '.join(sorted(kinds))}). Use a single kind per statement.")
        policy_only = "guardrails" in kinds or "temporal" in kinds or effect == "suppressOutput"
        if policy_only and target == "definition.cedar":
            add("error", at, "wrong-target", "Guardrails, temporal, or suppressOutput statements belong in `definition.policy`, but this file declares `definition.cedar`.")

        if effect == "permit" and not clauses:
            bare = re.search(r"(?:^|,)\s*(?:principal|action)\s*(?:,|$)", scope) is not None
            add("warning", at, "open-permit", "permit has no condition" + (" and leaves principal or action unconstrained" if bare else "") + ". Any caller matching the scope is allowed.")
        if effect == "permit" and not re.search(r"\bresource\s*(?:==|\bin\b)", scope):
            add("warning", at, "open-resource", "permit does not constrain `resource`. Pin it to the Gateway.")
        if re.search(r"like\s+\"\*\"", cond):
            add("warning", at, "match-all", 'A `like "*"` pattern matches everything.')

        for d in DECIMAL.finditer(cond):
            try:
                value = float(d.group(1))
            except ValueError:
                add("error", at, "bad-decimal", f"decimal(\"{d.group(1)}\") is not a number.")
                continue
            if not 0.0 <= value <= 1.0:
                add("warning", at, "decimal-range", f"decimal(\"{d.group(1)}\") is outside 0 to 1; confidence scores are in that range.")
        for w in WINDOW.finditer(cond):
            seconds = int(w.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[w.group(2)]
            if seconds > 28800:
                add("warning", at, "window-over-session", f"Window {w.group(0)!r} is longer than the 8-hour session limit (28800 s).")

        for a in ACTION_REF.finditer(scope):
            name = a.group("name")
            if not TOOL_NAME.match(name):
                add("warning", at, "action-name", f"Action `{name}` is not in the Gateway tool form `target___tool`.")
            if schema and (a.group("ns"), name) not in schema[1]:
                add("error", at, "unknown-action", f"Action `{a.group('ns')}::Action::\"{name}\"` is not in the schema.")
        if schema:
            for e in ENTITY_IS.finditer(scope):
                if e.group("type") not in schema[2]:
                    add("error", at, "unknown-entity", f"Entity type `{e.group('type')}` is not in the schema.")

    for name, count in ids.items():
        if count > 1:
            add("error", 0, "duplicate-id", f"@id \"{name}\" is used {count} times.")

    if params is not None:
        for token in sorted(set(PARAM.findall(raw)) - params):
            add("error", raw.find(f"<<{token}>>"), "undeclared-param", f"<<{token}>> is not declared in the catalog.")
    return issues


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.suffix.lower() in POLICY_SUFFIXES and f.is_file())
        elif p.is_file():
            files.append(p)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline lint for AgentCore policy files.")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--schema", type=Path, help="Cedar JSON schema; enables action and entity-type checks")
    parser.add_argument("--catalog", type=Path, help="catalog.yaml with a `parameters:` map; checks <<param>> tokens")
    parser.add_argument("--strict", action="store_true", help="warnings also fail the run")
    args = parser.parse_args(argv)

    missing = [p for p in args.paths if not p.exists()]
    if missing:
        print(f"error: not found: {', '.join(map(str, missing))}", file=sys.stderr)
        return 2
    schema = None
    if args.schema:
        try:
            schema = load_schema(args.schema)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read schema {args.schema}: {exc}", file=sys.stderr)
            return 2
    params = None
    if args.catalog:
        try:
            params = declared_parameters(args.catalog)
        except OSError as exc:
            print(f"error: cannot read catalog {args.catalog}: {exc}", file=sys.stderr)
            return 2

    files = collect(args.paths)
    if not files:
        print("error: no .cedar or .dw files found", file=sys.stderr)
        return 2
    issues: list[Issue] = []
    for f in files:
        try:
            issues += lint_file(f, f.as_posix(), schema, params)
        except (OSError, UnicodeDecodeError) as exc:
            issues.append(Issue("error", f.as_posix(), 0, "unreadable", str(exc)))
    for i in sorted(issues, key=lambda x: (x.path, x.line, x.code)):
        print(f"{i.level.upper():7} {i.path}:{i.line} [{i.code}] {i.message}")
    errors = sum(1 for i in issues if i.level == "error")
    warnings = len(issues) - errors
    print(f"\n{len(files)} files, {errors} errors, {warnings} warnings")
    if schema is None:
        print("note: no --schema given, so action names and entity types were not checked against a schema.")
    print("note: this is a structural lint. Run the AgentCore policy validator (FAIL_ON_ANY_FINDINGS) before you enforce.")
    return 1 if errors or (args.strict and warnings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
