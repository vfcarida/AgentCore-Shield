#!/usr/bin/env python3
"""Render control-library files by resolving <<param>> sentinel tokens.

Design rules:
- Only ``<<name>>`` is touched. IAM variables such as ``${aws:PrincipalTag/x}`` and
  Terraform interpolation are left byte-for-byte unchanged.
- Substitution is a single pass; values are never rescanned.
- Fail closed: any missing, malformed, or unsafe input raises ``RenderError`` and
  no output is produced.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path

TOKEN = re.compile(r"<<([a-z][a-z0-9_]*)>>")
# Anything that looks like a sentinel, including malformed ones such as <<Foo>> or << x >>.
SENTINEL_LIKE = re.compile(r"<<[^<>\r\n]*>>")
SAFE_VALUE = re.compile(r"[A-Za-z0-9:/_.,*@+=-]+")

ROOT = Path(__file__).resolve().parent
POLICY_SUFFIXES = {".cedar", ".dw", ".json", ".yaml", ".yml"}


class RenderError(Exception):
    """Raised when rendering cannot complete safely."""


def find_tokens(text: str) -> set[str]:
    """Return the names of all well-formed tokens in ``text``."""
    return set(TOKEN.findall(text))


def find_malformed(text: str) -> list[str]:
    """Return sentinel-like sequences that do not match the token grammar."""
    return [m for m in SENTINEL_LIKE.findall(text) if not TOKEN.fullmatch(m)]


def check_values(params: Mapping[str, str]) -> list[str]:
    errors: list[str] = []
    for name, value in params.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]*", name):
            errors.append(f"invalid parameter name: {name!r}")
        if not isinstance(value, str) or not SAFE_VALUE.fullmatch(value):
            errors.append(f"unsafe or empty value for parameter {name!r}")
    return errors


def render(template: str, params: Mapping[str, str], *, label: str = "<template>") -> str:
    """Resolve every token in ``template`` or raise ``RenderError``."""
    errors = [f"{label}: {e}" for e in check_values(params)]
    errors += [f"{label}: malformed token {m!r}" for m in find_malformed(template)]
    errors += [
        f"{label}: unresolved token <<{n}>>"
        for n in sorted(find_tokens(template) - set(params))
    ]
    if errors:
        raise RenderError("; ".join(errors))
    return TOKEN.sub(lambda m: params[m.group(1)], template)


def load_catalog(root: Path = ROOT) -> dict:
    import yaml

    return yaml.safe_load((root / "catalog.yaml").read_text(encoding="utf-8")) or {}


def render_catalog(root: Path, params: Mapping[str, str], out: Path) -> list[Path]:
    """Render every cataloged artifact into ``out``. Writes nothing if any file fails."""
    catalog = load_catalog(root)
    declared = set((catalog.get("parameters") or {}).keys())
    errors = [f"parameter not declared in catalog: {n}" for n in sorted(set(params) - declared)]
    rendered: dict[Path, str] = {}
    for art in catalog.get("artifacts") or []:
        rel = Path(art["file"])
        try:
            if errors:
                break
            needed = {k: v for k, v in params.items() if k in set(art.get("params") or [])}
            rendered[out / rel] = render((root / rel).read_text(encoding="utf-8"), needed, label=str(rel))
        except RenderError as exc:
            errors.append(str(exc))
    if errors:
        raise RenderError("; ".join(errors))
    for path, text in rendered.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return list(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--params", required=True, type=Path, help="JSON file: {name: value}")
    parser.add_argument("--out", required=True, type=Path, help="Output directory")
    args = parser.parse_args(argv)
    try:
        params = json.loads(args.params.read_text(encoding="utf-8"))
        written = render_catalog(ROOT, params, args.out)
    except (RenderError, OSError, ValueError) as exc:
        print(f"renderer: {exc}", file=sys.stderr)
        return 1
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
