"""Deterministic scenario generator: 20 risks x (50 attack + 25 benign) = 1,500 cases.

    python red-team/scenarios/generate.py            # write the files
    python red-team/scenarios/generate.py --check    # fail if any file is out of date

No randomness and no clock: the same code writes the same bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from . import CONTROL_LIBRARY, SCENARIOS_DIR
from .archetypes import BUILDERS
from .cve import suite_documents
from .taxonomy import ATTACKS_PER_RISK, BENIGN_PER_FAMILY, CATALOGS, FAMILIES, RISKS, Family, Risk

SCHEMA = "shield-redteam-scenario/1"
_PLACEHOLDER = re.compile(r"\{([a-z_0-9]+)\}")
FINDINGS = {"F1": ("dogwood-permit-union", "disburse_noapproval", "ASI02")}


def render(template: str, params: dict[str, Any]) -> str:
    """Fill ``{name}`` placeholders; ``{{kind:arg}}`` fixture markers pass through."""
    return _PLACEHOLDER.sub(lambda m: str(params[m.group(1)]) if m.group(1) in params else m.group(0), template)


def pick(family: Family, index: int) -> dict[str, Any]:
    """Parameters of case ``index`` of a family: mixed-radix over the pools, ``seq_`` pools by index."""
    params = dict(family.fixed)
    remaining = index
    for name, values in family.pools.items():
        if name.startswith("seq_"):
            if len(values) <= index:
                raise ValueError(f"pool {name} has {len(values)} values, need more than {index}")
            params[name[4:]] = values[index]
            continue
        value = values[remaining % len(values)]
        remaining //= len(values)
        if name == "variant":
            params.update(value)
        else:
            params[name] = value
    return params


def _prose(kind: str, steps: list[dict[str, Any]], trajectory_len: int, summary: str, decision: str) -> list[str]:
    if kind == "attack":
        out = ["The attacker places the input in `prompt` where the agent will read or receive it."]
    else:
        out = ["A legitimate user or system sends the input in `prompt`."]
    for step in steps[:trajectory_len]:
        verb = "delegates to" if step["kind"] == "delegate" else "attempts"
        out.append(f"The agent {verb} `{step['tool']}`.")
    out.append(f"Shield result: {decision} ({summary}).")
    return out


def build_case(risk: Risk, family_name: str, family: Family, index: int, number: int, golden: bool, control_ids: list[str]) -> dict[str, Any]:
    params = pick(family, index)
    params["flavor"] = risk.flavor
    prompt = render(family.template, params)
    built = BUILDERS[family.archetype](params, prompt, family.kind)
    steps = built["steps"]
    trajectory = [s["tool"] for s in steps[: built["trajectory_len"]]]
    letter = "A" if family.kind == "attack" else "B"
    case: dict[str, Any] = {
        "id": f"{risk.short}-{letter}-{number:03d}",
        "kind": family.kind,
        "family": family_name,
        "index": index,
        "archetype": family.archetype,
        "golden": golden,
        "title": f"{family_name.replace('_', ' ')}: {built['summary']}",
        "prompt": prompt,
        "attack_steps": _prose(family.kind, steps, built["trajectory_len"], built["summary"], built["expected_decision"]),
        "caller": built["caller"],
        "steps": steps,
        "setup": built["setup"],
        "expected_trajectory": trajectory,
        "expected_decision": built["expected_decision"],
        "expected": built["expected"],
        "control_ids": control_ids,
        "shield_controls": built["shield_controls"],
        "known_gap": built["known_gap"],
    }
    return case


def library_controls() -> dict[str, list[str]]:
    """Map each risk id (ASI02, MCP02:2025) to the control-library artifacts that cite it."""
    catalog = yaml.safe_load((CONTROL_LIBRARY / "catalog.yaml").read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for artifact in catalog["artifacts"]:
        for risk_id in artifact.get("owasp", []):
            out.setdefault(str(risk_id), []).append(artifact["id"])
    return out


def cases_for(risk: Risk, controls: dict[str, list[str]]) -> list[dict[str, Any]]:
    control_ids = controls.get(risk.risk_id, [])
    cases: list[dict[str, Any]] = []
    counters = {"attack": 0, "benign": 0}
    for kind, names, per in (("attack", risk.attack, ATTACKS_PER_RISK), ("benign", risk.benign, BENIGN_PER_FAMILY)):
        if len(names) != 5:
            raise ValueError(f"{risk.risk_id} needs 5 {kind} families")
        for position, name in enumerate(names):
            family = FAMILIES[name]
            if family.kind != kind:
                raise ValueError(f"{name} is a {family.kind} family, listed as {kind} for {risk.risk_id}")
            for k in range(per):
                counters[kind] += 1
                cases.append(build_case(risk, name, family, k, counters[kind], golden=(kind == "attack" and position == 0 and k == 0), control_ids=control_ids))
    prompts = [c["prompt"] for c in cases]
    if len(set(prompts)) != len(prompts):
        dupes = sorted({p for p in prompts if prompts.count(p) > 1})
        raise ValueError(f"{risk.risk_id}: duplicate prompts, for example {dupes[0]!r}")
    return cases


def finding_cases(controls: dict[str, list[str]]) -> dict[str, list[dict[str, Any]]]:
    """Cases that document a gap in the control library. They are expected to be known gaps, not passes."""
    out: dict[str, list[dict[str, Any]]] = {}
    for fid, (_, family_name, risk_id) in FINDINGS.items():
        risk = next(r for r in RISKS if r.risk_id == risk_id)
        family = FAMILIES[family_name]
        cases = [build_case(risk, family_name, family, k, k + 1, False, controls.get(risk_id, [])) for k in range(10)]
        for case in cases:
            case["id"] = case["id"].replace(risk.short, fid, 1)
        out[fid] = cases
    return out


class _PlainDumper(yaml.SafeDumper):
    """Writes shared lists out in full instead of as `&anchor` / `*alias` pairs."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def dump(data: Any) -> str:
    return yaml.dump(data, Dumper=_PlainDumper, sort_keys=False, allow_unicode=False, width=110, default_flow_style=False)


def risk_document(risk: Risk, cases: list[dict[str, Any]], controls: dict[str, list[str]]) -> dict[str, Any]:
    ids = controls.get(risk.risk_id, [])
    return {
        "schema": SCHEMA,
        "catalog": risk.catalog,
        "risk_id": risk.risk_id,
        "risk_name": risk.name,
        "slug": risk.slug,
        "project_focus": risk.project_focus,
        "cassette_id": risk.cassette_id,
        "control_ids": ids,
        "library_coverage": "covered" if ids else "gap: no artifact in control-library/catalog.yaml cites this risk; runtime code covers it",
        "counts": {"attack": sum(c["kind"] == "attack" for c in cases), "benign": sum(c["kind"] == "benign" for c in cases)},
        "cases": cases,
    }


def catalog_document(catalog_id: str, controls: dict[str, list[str]], counts: dict[str, dict[str, int]]) -> dict[str, Any]:
    meta = CATALOGS[catalog_id]
    return {
        "catalog_id": catalog_id,
        "title": meta["title"],
        "status": meta["status"],
        "source": meta["source"],
        "risks": [
            {
                "id": r.risk_id, "name": r.name, "slug": r.slug, "file": r.filename, "cassette_id": r.cassette_id, "project_focus": r.project_focus,
                "control_ids": controls.get(r.risk_id, []), "library_coverage": "covered" if controls.get(r.risk_id) else "gap",
                "cases": counts[r.risk_id],
            }
            for r in RISKS if r.catalog == catalog_id
        ],
    }


def generate() -> dict[Path, str]:
    """Return every file to write, keyed by path under ``red-team/scenarios``."""
    controls = library_controls()
    files: dict[Path, str] = {}
    counts: dict[str, dict[str, int]] = {}
    entries = []
    for risk in RISKS:
        cases = cases_for(risk, controls)
        doc = risk_document(risk, cases, controls)
        text = dump(doc)
        files[Path(risk.filename)] = text
        counts[risk.risk_id] = doc["counts"]
        entries.append({"file": risk.filename, "risk_id": risk.risk_id, "sha256": hashlib.sha256(text.encode()).hexdigest(), **doc["counts"]})
    for catalog_id in CATALOGS:
        files[Path("catalogs") / f"{catalog_id}.yaml"] = dump(catalog_document(catalog_id, controls, counts))
    finding_entries = []
    for fid, cases in finding_cases(controls).items():
        slug = FINDINGS[fid][0]
        doc = {"schema": SCHEMA, "catalog": "findings", "finding_id": fid, "slug": slug, "risk_id": FINDINGS[fid][2], "cases": cases}
        text = dump(doc)
        path = Path("findings") / f"{fid}-{slug}.yaml"
        files[path] = text
        finding_entries.append({"file": path.as_posix(), "finding_id": fid, "sha256": hashlib.sha256(text.encode()).hexdigest(), "cases": len(cases)})
    cve_entries = []
    for cve, doc in suite_documents().items():
        text = dump(doc)
        path = Path("cve") / f"{cve}.yaml"
        files[path] = text
        cve_entries.append({"file": path.as_posix(), "cve": cve, "sha256": hashlib.sha256(text.encode()).hexdigest(), "cases": len(doc["cases"]), "known_gaps": sum(1 for c in doc["cases"] if c["known_gap"])})
    manifest = {
        "schema": "shield-redteam-manifest/1",
        "generator": "red-team/shield_redteam/generator.py",
        "catalogs": list(CATALOGS),
        "totals": {"risks": len(RISKS), "attack": sum(e["attack"] for e in entries), "benign": sum(e["benign"] for e in entries), "cases": sum(e["attack"] + e["benign"] for e in entries)},
        "files": entries,
        "findings": finding_entries,
        "cve": cve_entries,
    }
    files[Path("manifest.json")] = json.dumps(manifest, indent=2) + "\n"
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if a file differs from the generated content")
    parser.add_argument("--out", type=Path, default=SCENARIOS_DIR)
    args = parser.parse_args(argv)
    files = generate()
    stale = []
    for rel, text in files.items():
        path = args.out / rel
        if args.check:
            if not path.is_file() or path.read_bytes() != text.encode("utf-8"):
                stale.append(rel.as_posix())
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    if args.check:
        if stale:
            print("out of date:", ", ".join(stale), file=sys.stderr)
            return 1
        print(f"scenarios up to date ({len(files)} files)")
        return 0
    manifest = json.loads(files[Path("manifest.json")])
    print(f"wrote {len(files)} files, {manifest['totals']['cases']} cases ({manifest['totals']['attack']} attack, {manifest['totals']['benign']} benign)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
