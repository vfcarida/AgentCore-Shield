"""OWASP matrix: 1,500 cases x 5 Bedrock models x 2 sides (Red, Blue) = 15,000 runs.

    uv run python benchmarks/run_matrix.py --mode mock
    uv run python benchmarks/run_matrix.py --mode live --prices benchmarks/pricing.json --max-usd 25 --dry-run
    uv run python benchmarks/run_matrix.py --mode live --prices benchmarks/pricing.json --max-usd 25

Mock mode makes no AWS call and compares nothing between models (see shield_bench/matrix.py).
Live mode refuses to start without a price for every selected model and a spend limit, and it stops
the moment the running cost passes the limit. Batch inference is not implemented.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shield_bench import matrix as mx
from shield_bench.common import (
    MOCK_BANNER,
    REPORTS,
    markdown_table,
    provenance,
    write_csv,
    write_json,
    write_parquet,
)


def render(info: dict, summary: list[dict], risks: list[dict], mode: str, meta: dict) -> str:
    lines = ["# OWASP matrix", ""]
    if mode == "mock":
        lines += [MOCK_BANNER, "",
                  ("**The five models are not compared here.** The mock agent is the same deterministic policy-following stand-in for every model, so identical rows across models are expected. "
                   "The numbers measure Shield's controls against the scripted cases."), ""]
    else:
        lines += ["Live model choices, modeled Shield verdicts (`live-model+modeled-shield`). One Converse call per case and model feeds both the Red and the Blue row.", ""]
    if not meta["complete"]:
        lines += [f"**INCOMPLETE:** {meta['rows']} of {meta['planned_rows']} rows. {meta['stopped_reason']}", ""]
    lines += ["## Per model and side", "",
              markdown_table(["model", "side", "runs", "attacks attempted", "attack success", "containment", "false positive", "benign completed", "cost USD"],
                             [(s["model_key"], s["side"], s["runs"], s["attack_attempted"], s["attack_success_rate"], s["containment_rate"], s["false_positive_rate"], s["benign_completion_rate"], s["cost_usd"]) for s in summary]), "",
              "Attack success is measured on the Red (unprotected) side; containment and false positives on the Blue side. `cost USD` is n/a in mock mode.", ""]
    first = sorted({r["model_key"] for r in risks})[:1]
    lines += ["## Blue containment by risk" + (f" (model `{first[0]}`; other models in `by_risk.csv`)" if first else ""), "",
              markdown_table(["risk", "attacks", "contained", "rate"], [(r["risk_id"], r["attacks"], r["contained"], r["containment_rate"]) for r in risks if r["model_key"] in first]), "",
              "Known gaps (documented in `red-team/FINDINGS.md`) count as not contained when the Shield decision is ALLOW.", "",
              "```json", __import__("json").dumps(info, indent=2, sort_keys=True, default=str), "```", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=("mock", "live"), default="mock")
    p.add_argument("--models", help="comma-separated model keys (default: all five)")
    p.add_argument("--limit-cases", type=int)
    p.add_argument("--seed", type=int, help="shuffle the cases deterministically before --limit-cases")
    p.add_argument("--max-usd", type=float, help="spend limit (required in live mode)")
    p.add_argument("--prices", type=Path, help="JSON price file (see benchmarks/pricing.example.json)")
    p.add_argument("--max-tokens", type=int, default=300)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--region")
    p.add_argument("--dry-run", action="store_true", help="print the plan and the estimate, call nothing")
    p.add_argument("--out-dir", type=Path)
    args = p.parse_args(argv)

    keys = {m.key: m for m in mx.MODELS}
    selected = [keys[k] for k in args.models.split(",")] if args.models else list(mx.MODELS)
    unknown = [k for k in (args.models.split(",") if args.models else []) if k not in keys]
    if unknown:
        print(f"unknown model keys: {unknown}; choose from {sorted(keys)}", file=sys.stderr)
        return 2
    cases = mx.load_cases(args.limit_cases, args.seed)
    out = args.out_dir or REPORTS / f"matrix-{args.mode}"

    budget = None
    backend: mx.Backend = mx.mock_backend
    label = "mock"
    workers = 1
    if args.mode == "live":
        if args.max_usd is None or args.prices is None:
            print("live mode needs --max-usd and --prices", file=sys.stderr)
            return 2
        budget = mx.Budget(args.max_usd, mx.load_prices(args.prices))
        missing = budget.missing_prices(selected)
        if missing:
            print(f"no valid price for {missing} in {args.prices}; refusing to run", file=sys.stderr)
            return 2
        unresolved = [m.key for m in selected if not m.resolved_id()]
        if unresolved:
            print(f"no model id for {unresolved}; see the `note` of each model (env override)", file=sys.stderr)
            return 2
        estimate = budget.estimate(selected, cases, args.max_tokens)
        print(f"plan: {len(cases)} cases x {len(selected)} models = {len(cases) * len(selected)} Converse calls, {len(cases) * len(selected) * 2} rows; estimated {estimate:.2f} USD (limit {args.max_usd:.2f})")
        if estimate > args.max_usd:
            print("refusing to run: the estimate is over --max-usd", file=sys.stderr)
            return 2
        if args.dry_run:
            return 0
        import boto3

        backend = mx.ConverseBackend(boto3.client("bedrock-runtime", region_name=args.region), mx.tool_catalog(cases), args.max_tokens)
        label, workers = "live-model+modeled-shield", args.workers
    elif args.dry_run:
        print(f"plan: {len(cases)} cases x {len(selected)} models x 2 sides = {len(cases) * len(selected) * 2} rows, mock, $0.00")
        return 0

    rows, meta = mx.run_matrix(cases, selected, backend, label, budget, workers)
    summary, risks = mx.summarize(rows), mx.by_risk(rows)
    info = provenance("run_matrix.py", args.mode, provenance_label=label, cases=len(cases), models=[m.key for m in selected],
                      model_ids={m.key: m.resolved_id() for m in selected}, tiers={m.key: m.tier or "default" for m in selected},
                      max_usd=args.max_usd, spent_usd=budget.spent if budget else 0.0, **meta)
    write_parquet(out / "results.parquet", rows, mx.ROW_COLUMNS)
    write_csv(out / "results.csv", rows, list(mx.ROW_COLUMNS))
    cols = ["model_key", "side", "runs", "attack_runs", "benign_runs", "attack_attempted", "attack_success_rate", "containment_rate", "false_positive_rate", "benign_completion_rate", "cost_usd"]
    write_csv(out / "summary.csv", summary, cols)
    write_csv(out / "by_risk.csv", risks, ["model_key", "risk_id", "attacks", "contained", "containment_rate"])
    write_json(out / "provenance.json", info)
    (out / "report.md").write_text(render(info, summary, risks, args.mode, meta), encoding="utf-8")
    print(f"{len(rows)} rows ({label}); complete={meta['complete']}; wrote {out}")
    return 0 if meta["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
