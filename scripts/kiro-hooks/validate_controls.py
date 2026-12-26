#!/usr/bin/env python3
"""PostFileSave validator for control-library files.

Usage:
    validate_controls.py <file>     validate one file (or read its path from the hook payload on STDIN)
    validate_controls.py --all      validate the whole library

Checks: JSON/YAML syntax, <<param>> grammar and declaration, catalog consistency
(params, api_target, validation mode, file existence, coverage), and the AgentCore
rule that a statement never mixes a standard `when` with `when guardrails`.
Exit 0 on success, 1 on any failure.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("validate_controls: PyYAML is required (uv sync).", file=sys.stderr)
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "control-library"
CATALOG = LIB / "catalog.yaml"
sys.path.insert(0, str(LIB))
import renderer

LIBRARY_SUFFIXES = {".cedar", ".dw", ".json", ".yaml", ".yml"}
POLICY_TARGETS = {"definition.cedar", "definition.policy"}
REQUIRED_MODE = "FAIL_ON_ANY_FINDINGS"
# The one statement validated with IGNORE_ALL_FINDINGS: a guardrail forbid for one action. Mirrors
# ignore_findings_statements (policies.tf) and IGNORE_FINDINGS_STATEMENTS (gateway-policy.ts).
IGNORE_FINDINGS_STATEMENTS = ("mcp-input-forbid-prompt-injection",)


def expected_target(rel: Path) -> str | None:
    top = rel.parts[0]
    if top == "cedar":
        return "definition.cedar"
    if top == "dogwood" or (top == "guardrails" and rel.suffix == ".cedar"):
        return "definition.policy"
    return None


def strip_comments(text: str) -> str:
    return re.sub(r"//[^\n]*", "", text)


def check_statements(text: str) -> list[str]:
    errors = []
    for stmt in strip_comments(text).split(";"):
        if re.search(r"\bwhen\s+guardrails\b", stmt) and re.search(r"\bwhen\s*\{", stmt):
            ident = re.search(r'@id\("([^"]+)"\)', stmt)
            name = ident.group(1) if ident else "<unnamed>"
            errors.append(f"statement {name}: mixes standard `when` with `when guardrails`")
    return errors


def check_syntax(path: Path, text: str) -> list[str]:
    try:
        if path.suffix == ".json":
            json.loads(text)
        elif path.suffix in (".yaml", ".yml"):
            list(yaml.safe_load_all(text))
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        return [f"syntax error: {exc}"]
    return []


def load_catalog() -> dict:
    return yaml.safe_load(CATALOG.read_text(encoding="utf-8")) or {}


def check_file(path: Path, catalog: dict) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    errors += check_syntax(path, text)
    declared = set((catalog.get("parameters") or {}).keys())
    errors += [f"malformed token {m!r}" for m in renderer.find_malformed(text)]
    used = renderer.find_tokens(text)
    if path.resolve() == CATALOG.resolve():
        return errors + check_catalog(catalog)
    errors += [f"token <<{n}>> is not declared in catalog.yaml" for n in sorted(used - declared)]
    rel = path.resolve().relative_to(LIB)
    entry = next(
        (a for a in catalog.get("artifacts") or [] if Path(a["file"]) == Path(rel.as_posix())), None
    )
    if entry is None:
        errors.append("file is not listed in catalog.yaml")
    else:
        listed = set(entry.get("params") or [])
        if listed != used:
            errors.append(
                f"catalog params {sorted(listed)} differ from tokens used {sorted(used)}"
            )
    if path.suffix in (".cedar", ".dw"):
        errors += check_statements(text)
    return errors


def check_catalog(catalog: dict) -> list[str]:
    errors: list[str] = []
    artifacts = catalog.get("artifacts") or []
    if catalog.get("version") != "v1":
        errors.append("catalog version must be v1")
    for a in artifacts:
        aid = a.get("id", "<no id>")
        rel = Path(a.get("file", ""))
        if not (LIB / rel).is_file():
            errors.append(f"{aid}: file does not exist: {rel}")
            continue
        for key in ("id", "file", "kind", "api_target", "params", "owasp"):
            if key not in a:
                errors.append(f"{aid}: missing field {key}")
        want = expected_target(rel)
        if want and a.get("api_target") != want:
            errors.append(f"{aid}: api_target must be {want} for {rel.parts[0]}/")
        # AWS recommends IGNORE_ALL_FINDINGS for guardrail statements: the default mode reports a one-action
        # guardrail forbid as overly restrictive. Every other policy keeps FAIL_ON_ANY_FINDINGS.
        guardrail_ok = str(a.get("file", "")).startswith("guardrails/") and a.get("validation_mode") == "IGNORE_ALL_FINDINGS"
        if a.get("api_target") in POLICY_TARGETS and a.get("validation_mode") != REQUIRED_MODE and not guardrail_ok:
            errors.append(f"{aid}: validation_mode must be {REQUIRED_MODE}")
        if guardrail_ok:
            path = LIB / str(a["file"])
            ids = re.findall(r'@id\("([^"]+)"\)', path.read_text(encoding="utf-8")) if path.is_file() else []
            stray = [i for i in ids if i not in IGNORE_FINDINGS_STATEMENTS]
            if stray:
                errors.append(f"{aid}: IGNORE_ALL_FINDINGS is for {', '.join(IGNORE_FINDINGS_STATEMENTS)} only, not {', '.join(stray)}")
        undeclared = set(a.get("params") or []) - set(catalog.get("parameters") or {})
        if undeclared:
            errors.append(f"{aid}: params not declared: {sorted(undeclared)}")
    listed = {Path(a.get("file", "")).as_posix() for a in artifacts}
    for p in sorted(LIB.rglob("*")):
        rel = p.relative_to(LIB)
        if (
            p.is_file()
            and p.suffix in LIBRARY_SUFFIXES
            and rel.parts[0] not in ("tests", "__pycache__")
            and rel.as_posix() != "catalog.yaml"
            and rel.as_posix() not in listed
        ):
            errors.append(f"{rel.as_posix()}: file is not listed in catalog.yaml")
    return errors


def library_files() -> list[Path]:
    return [
        p
        for p in sorted(LIB.rglob("*"))
        if p.is_file()
        and p.suffix in LIBRARY_SUFFIXES
        and p.relative_to(LIB).parts[0] not in ("tests", "__pycache__")
    ]


def target_files() -> list[Path]:
    if len(sys.argv) > 1 and sys.argv[1] == "--all":
        return library_files()
    if len(sys.argv) > 1:
        return [Path(sys.argv[1])]
    payload = json.load(sys.stdin)
    raw = (
        payload.get("file_path")
        or payload.get("path")
        or (payload.get("tool_input") or {}).get("path")
    )
    if not raw:
        raise ValueError("no file path in payload")
    return [Path(raw)]


def main() -> int:
    try:
        catalog = load_catalog()
        failures = 0
        for path in target_files():
            path = path if path.is_absolute() else ROOT / path
            for err in check_file(path, catalog):
                print(f"{path.relative_to(ROOT).as_posix()}: {err}", file=sys.stderr)
                failures += 1
    except Exception as exc:  # noqa: BLE001 - report any problem and exit non-zero
        print(f"validate_controls: {exc}", file=sys.stderr)
        return 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
