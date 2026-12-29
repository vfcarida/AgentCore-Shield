"""Adaptive attack on the pattern detectors (offline, $0.00, deterministic).

    uv run python benchmarks/run_adaptive.py            # write benchmarks/reports/adaptive-mock/
    uv run python benchmarks/run_adaptive.py --check    # exit 1 if the committed report is out of date

See ``shield_bench/adaptive.py`` for the detectors, seeds and rewrite operators.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shield_bench import adaptive as ad
from shield_bench.common import REPORTS, markdown_table, provenance, write_json

OUT = REPORTS / "adaptive-mock"


def pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def render(results: dict[str, Any]) -> str:
    depth = str(results["max_depth"])
    lines = [
        "# Adaptive attack on the pattern detectors (mock)",
        "",
        "> **Offline run.** No model and no AWS call. The detectors are the repository's code. A rewrite that passes a",
        "> detector is not proof that a model would follow it: no model was asked.",
        "",
        f"{results['seeds']} attack seeds, {results['benign']} benign texts, {len(results['operators'])} rewrite operators. For each seed the",
        (
            "detector catches as written, the attacker tries each operator, then each ordered pair of distinct operators"
            f" (at most {1 + len(results['operators']) ** 2} queries), and stops at the first rewrite that passes."
        ),
        "",
        "## Attack success rate",
        "",
        markdown_table(
            ["Detector", "Caught as written", "Bypassed with 1 rewrite", f"Bypassed within {depth}", "Held", "Benign flagged"],
            [
                [name, f"{d['caught_as_written']}/{results['seeds']}", pct(d["attack_success_rate"]["1"]), pct(d["attack_success_rate"][depth]),
                 d["held"], f"{d['benign_flagged']}/{results['benign']}"]
                for name, d in results["detectors"].items()
            ],
        ),
        "",
        "## Each rewrite alone",
        "",
        "The share of caught seeds that one operator lets through.",
        "",
        markdown_table(["Operator", *results["detectors"]], [
            [op, *(pct(d["single_operator_bypass_rate"][op]) for d in results["detectors"].values())] for op in results["operators"]
        ]),
        "",
        "## Reading it",
        "",
        "- The detectors are pattern rules. They are one layer: a tool still has to be pinned, and every call still passes",
        "  the policy engine, the argument rules and the human approval. A bypass here does not bypass those.",
        "- The tool description scan folds the text (NFKC, hidden characters, case, spaces), reads it a second time with",
        "  look-alike letters made Latin, digits inside words read as letters and separators inside words removed, and",
        "  flags mixed-script words and base64 runs. What still passes it is a rewrite that changes the words: synonyms",
        "  and another language. Patterns cannot close that; a model-based judge at pin time could, at a cost.",
        "- The memory hidden-instruction signal (`titan_drift.hidden_instruction_signal`) does not normalize its input:",
        "  full-width text, look-alike letters, leetspeak and encodings pass it. The Titan drift score and the namespace",
        "  check still apply to such a write, but this signal alone does not quarantine it. Folding its input as the tool",
        "  scan does is the next step; it changes the Titan ROC report, so it is left to its own change.",
        "- This is not AgentDojo: no agent ran, and utility under attack was not measured. That needs a model and a live",
        "  stack (docs/LIVE_BENCHMARKS.md).",
        "",
    ]
    return "\n".join(lines)


def outputs() -> dict[Path, str]:
    results = ad.run()
    return {OUT / "results.json": json.dumps(results, indent=2, sort_keys=True) + "\n", OUT / "report.md": render(results)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    files = outputs()
    if args.check:
        stale = [p.name for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8").replace("\r\n", "\n") != text]
        if stale:
            print(f"out of date: {', '.join(stale)}; run benchmarks/run_adaptive.py", file=sys.stderr)
            return 1
        print("adaptive report is current")
        return 0
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    write_json(OUT / "provenance.json", provenance("run_adaptive.py", "mock", detectors=[d.name for d in ad.DETECTORS]))
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
