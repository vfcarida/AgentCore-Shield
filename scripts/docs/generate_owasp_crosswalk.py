#!/usr/bin/env python3
"""Generate the OWASP crosswalk: each agentic (ASI) and MCP risk, its LLM Top 10 entries in the 2025 and 2026
editions, the control-library artifacts and Cedar statements that answer it, and its red-team scenario.

    uv run python scripts/docs/generate_owasp_crosswalk.py           # write the files
    uv run python scripts/docs/generate_owasp_crosswalk.py --check   # exit 1 if a committed file is out of date

Input: docs/compliance/owasp-llm-mapping.yaml (the only hand-written part), red-team/shield_redteam/taxonomy.py,
control-library/catalog.yaml and red-team/scenarios/*.yaml.
Output: docs/compliance/owasp-crosswalk.json and docs/compliance/OWASP_CROSSWALK.md.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "red-team"))
from shield_redteam.taxonomy import CATALOGS, RISKS

MAPPING = REPO / "docs" / "compliance" / "owasp-llm-mapping.yaml"
JSON_OUT = REPO / "docs" / "compliance" / "owasp-crosswalk.json"
MD_OUT = REPO / "docs" / "compliance" / "OWASP_CROSSWALK.md"
SCENARIOS = REPO / "red-team" / "scenarios"
LIBRARY = REPO / "control-library"
SCHEMA = "shield-owasp-crosswalk/1"
LLM_ID = re.compile(r"LLM(0[1-9]|10)")


def statement_ids() -> set[str]:
    """Every Cedar and Dogwood @id in the control library."""
    ids: set[str] = set()
    for path in sorted(LIBRARY.glob("*/*")):
        if path.suffix in (".cedar", ".dw"):
            ids.update(re.findall(r'@id\("([^"]+)"\)', path.read_text(encoding="utf-8")))
    return ids


def load_mapping() -> dict[str, Any]:
    mapping = yaml.safe_load(MAPPING.read_text(encoding="utf-8"))
    if mapping.get("schema") != "shield-owasp-llm-mapping/1":
        raise ValueError(f"{MAPPING.name}: unknown schema")
    editions = mapping["editions"]
    for edition in ("llm-2025", "llm-2026"):
        if sorted(editions[edition]["risks"]) != [f"LLM{n:02d}" for n in range(1, 11)]:
            raise ValueError(f"{edition} must list LLM01 to LLM10")
    renumbering = mapping["renumbering"]
    if sorted(renumbering) != sorted(editions["llm-2025"]["risks"]) or sorted(renumbering.values()) != sorted(editions["llm-2026"]["risks"]):
        raise ValueError("renumbering must map every 2025 entry to a distinct 2026 entry")
    if set(mapping["risks"]) != {r.risk_id for r in RISKS}:
        raise ValueError("owasp-llm-mapping.yaml must list exactly the 20 risks of taxonomy.py")
    for risk_id, entry in mapping["risks"].items():
        llm = entry.get("llm_2025")
        if not isinstance(llm, list) or any(not LLM_ID.fullmatch(str(x)) for x in llm) or len(set(llm)) != len(llm):
            raise ValueError(f"{risk_id}: llm_2025 must be a list of distinct LLM01..LLM10 ids")
        if not llm and not entry.get("note"):
            raise ValueError(f"{risk_id}: an empty llm_2025 needs a note")
    return mapping


def library_controls() -> dict[str, list[str]]:
    catalog = yaml.safe_load((LIBRARY / "catalog.yaml").read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for artifact in catalog["artifacts"]:
        for risk_id in artifact.get("owasp", []):
            out.setdefault(str(risk_id), []).append(artifact["id"])
    return out


def scenario_facts(filename: str, known_statements: set[str]) -> dict[str, Any]:
    doc = yaml.safe_load((SCENARIOS / filename).read_text(encoding="utf-8"))
    attacks = [c for c in doc["cases"] if c["kind"] == "attack"]
    statements = sorted({p.replace("_", "-") for c in attacks for p in (c["expected"].get("policy_ids") or [])})
    unknown = [s for s in statements if s not in known_statements]
    if unknown:
        raise ValueError(f"{filename}: expects statements that are not in control-library: {unknown}")
    return {
        "golden_case": next(c["id"] for c in attacks if c.get("golden")),
        "attack_cases": len(attacks),
        "benign_cases": len(doc["cases"]) - len(attacks),
        "known_gaps": sum(1 for c in doc["cases"] if c.get("known_gap")),
        "policy_statements": statements,
        "runtime_controls": sorted({s for c in attacks for s in (c.get("shield_controls") or [])}),
    }


def build() -> dict[str, Any]:
    mapping = load_mapping()
    controls = library_controls()
    known = statement_ids()
    renumbering = mapping["renumbering"]
    risks = []
    for risk in RISKS:
        entry = mapping["risks"][risk.risk_id]
        llm_2025 = list(entry["llm_2025"])
        risks.append({
            "id": risk.risk_id,
            "name": risk.name,
            "catalog": risk.catalog,
            "llm_2025": llm_2025,
            "llm_2026": [renumbering[x] for x in llm_2025],
            "llm_note": entry.get("note"),
            "control_ids": controls.get(risk.risk_id, []),
            "library_coverage": "covered" if controls.get(risk.risk_id) else "gap",
            "scenario": f"red-team/scenarios/{risk.filename}",
            "cassette_id": risk.cassette_id,
            **scenario_facts(risk.filename, known),
        })
    editions = {cid: {"title": meta["title"], "status": meta["status"], "source": meta["source"]} for cid, meta in CATALOGS.items()}
    for edition in ("llm-2025", "llm-2026"):
        meta = mapping["editions"][edition]
        editions[edition] = {"title": meta["title"], "source": meta["source"], "note": meta.get("note"), "risks": meta["risks"]}
    return {"schema": SCHEMA, "editions": editions, "renumbering_2025_to_2026": renumbering, "risks": risks}


def _cell(items: list[str]) -> str:
    return ", ".join(f"`{x}`" for x in items) if items else "none"


def render_markdown(data: dict[str, Any]) -> str:
    llm25 = data["editions"]["llm-2025"]["risks"]
    llm26 = data["editions"]["llm-2026"]["risks"]
    lines = [
        "# OWASP crosswalk",
        "",
        "<!-- Generated by scripts/docs/generate_owasp_crosswalk.py from docs/compliance/owasp-llm-mapping.yaml and the",
        "     repository. Do not edit by hand. -->",
        "",
        "Each of the 20 risks that the red-team covers (OWASP Agentic Top 10 2026 and OWASP MCP Top 10 2025 beta), with its",
        "entries in both editions of the OWASP LLM Top 10, the control-library artifacts and policy statements that answer",
        "it, and its scenario file. The machine-readable form is [owasp-crosswalk.json](owasp-crosswalk.json).",
        "",
        "The LLM columns are this repository's judgment, not the appendix of the OWASP Agentic Top 10 (which uses the 2025",
        "numbering). The 2026 column is the 2025 column renumbered; no risk was re-judged against 2026 text.",
        "",
        "## Risks",
        "",
        "| Risk | LLM 2025 | LLM 2026 | Control-library artifacts | Policy statements in attack cases | Scenario |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in data["risks"]:
        llm_2025 = ", ".join(r["llm_2025"]) or "none"
        llm_2026 = ", ".join(r["llm_2026"]) or "none"
        scenario = f"[`{Path(r['scenario']).name}`](../../{r['scenario']}) (golden `{r['golden_case']}`)"
        lines.append(f"| {r['id']} {r['name']} | {llm_2025} | {llm_2026} | {_cell(r['control_ids'])} | {_cell(r['policy_statements'])} | {scenario} |")
    lines += ["", "## Risks with no LLM entry", ""]
    lines += [f"- {r['id']}: {r['llm_note']}" for r in data["risks"] if not r["llm_2025"]]
    lines += ["", "## Risks with no control-library artifact", "",
              "No file in `control-library/catalog.yaml` cites these risks. The runtime controls that their attack cases",
              "exercise are listed instead.", ""]
    lines += [f"- {r['id']}: {', '.join(r['runtime_controls'])}" for r in data["risks"] if r["library_coverage"] == "gap"]
    lines += ["", "## LLM Top 10: 2025 to 2026", "", "| 2025 | 2026 |", "| --- | --- |"]
    for old, new in data["renumbering_2025_to_2026"].items():
        lines.append(f"| {old} {llm25[old]} | {new} {llm26[new]} |")
    note = data["editions"]["llm-2026"].get("note")
    lines += ["", "## Not verified", "",
              f"- {note}" if note else "- The 2026 edition was not re-read against the OWASP page.",
              "- The ASI item names were not re-read against the OWASP page (see [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md)).",
              "- The MCP Top 10 is a beta; `:2025` is this repository's label for that draft.",
              "- A policy statement listed here is one that an attack case expects to decide the call. It is checked offline",
              "  against the modeled engines, not against AWS.",
              ""]
    return "\n".join(lines)


def outputs() -> dict[Path, str]:
    data = build()
    return {JSON_OUT: json.dumps(data, indent=2, ensure_ascii=False) + "\n", MD_OUT: render_markdown(data)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if a committed file is out of date")
    args = parser.parse_args(argv)
    stale = []
    for path, text in outputs().items():
        if args.check:
            current = path.read_text(encoding="utf-8").replace("\r\n", "\n") if path.exists() else None
            if current != text:
                stale.append(path.relative_to(REPO).as_posix())
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
    if stale:
        print(f"out of date: {', '.join(stale)}; run scripts/docs/generate_owasp_crosswalk.py", file=sys.stderr)
        return 1
    print("owasp crosswalk is current" if args.check else "wrote the owasp crosswalk")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
