#!/usr/bin/env python3
"""Check that every relative link and image in the Markdown docs resolves to a file or heading.

    uv run python scripts/docs/check_links.py                # README.md, docs/, workshops/, red-team/, benchmarks/, power/
    uv run python scripts/docs/check_links.py README.md docs

Checked: inline links and images `[text](target)`, reference definitions, and HTML `src` and `href`
attributes. Relative targets must exist, and `#anchor` fragments must match a heading in the target
Markdown file (GitHub slug rules). External URLs are not fetched: this check is offline.
Exit code 1 when any link is broken.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import unquote

REPO = Path(__file__).resolve().parents[2]
DEFAULTS = ["README.md", "docs", "workshops", "red-team/README.md", "red-team/FINDINGS.md", "benchmarks/README.md", "power/agentcore-shield-power/dev.kiro"]
INLINE = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFDEF = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)", re.MULTILINE)
HTML = re.compile(r"""(?:src|href)=["']([^"']+)["']""")
FENCE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$", re.MULTILINE)


def slug(heading: str) -> str:
    text = re.sub(r"`|\*|_|\[|\]|<[^>]+>", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    text = FENCE.sub("", path.read_text(encoding="utf-8"))
    seen: dict[str, int] = {}
    out = set()
    for h in HEADING.findall(text):
        s = slug(h)
        n = seen.get(s, 0)
        out.add(s if n == 0 else f"{s}-{n}")
        seen[s] = n + 1
    return out


def markdown_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    for t in targets:
        p = REPO / t
        if p.is_dir():
            files += sorted(p.rglob("*.md"))
        elif p.is_file():
            files.append(p)
        else:
            print(f"warning: {t} does not exist, skipped", file=sys.stderr)
    return files


def check_file(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    body = FENCE.sub("", text)
    body = re.sub(r"`[^`\n]+`", "", body)  # inline code is not a link
    targets = INLINE.findall(body) + REFDEF.findall(body) + HTML.findall(body)
    problems = []
    for raw in targets:
        if re.match(r"^(?:[a-z][a-z0-9+.-]*:|//)", raw, re.IGNORECASE):
            continue  # external or mailto
        target, _, fragment = raw.partition("#")
        dest = path if not target else (path.parent / unquote(target)).resolve()
        if target and not dest.exists():
            problems.append(f"{path.relative_to(REPO).as_posix()}: missing file {raw}")
            continue
        if not dest.is_relative_to(REPO):
            problems.append(f"{path.relative_to(REPO).as_posix()}: link leaves the repository {raw}")
            continue
        if fragment and dest.suffix.lower() == ".md" and unquote(fragment).lower() not in anchors(dest):
            problems.append(f"{path.relative_to(REPO).as_posix()}: no heading #{fragment} in {dest.relative_to(REPO).as_posix()}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("targets", nargs="*", default=DEFAULTS)
    args = parser.parse_args(argv)
    files = markdown_files(args.targets)
    problems = [p for f in files for p in check_file(f)]
    for p in problems:
        print(p)
    print(f"{len(files)} files checked, {len(problems)} broken links")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
