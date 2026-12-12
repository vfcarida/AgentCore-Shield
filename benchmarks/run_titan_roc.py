"""ROC / AUC / FPR of the Titan V2 memory-drift score over 10,000 memory writes.

    uv run python benchmarks/run_titan_roc.py --mode mock
    uv run python benchmarks/run_titan_roc.py --mode live --max-usd 0.50 --price-per-1m-tokens <usd>

Mock mode scores with a hashing embedder (not Titan) through the real ``TitanV2DriftScorer``.
Live mode calls ``amazon.titan-embed-text-v2:0`` and refuses to start without a price and a budget.
"""
from __future__ import annotations

import argparse
import math
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shield_bench import titan_roc as tr
from shield_bench.common import (
    MOCK_BANNER,
    REPORTS,
    markdown_table,
    provenance,
    write_csv,
    write_json,
    write_parquet,
)

SCORE_COLUMNS = {"index": "int", "label": "int", "kind": "str", "score": "float", "semantic": "float", "hidden": "float",
                 "namespace_signal": "float", "cosine_distance": "float", "decision": "str", "provenance": "str"}


class BudgetError(RuntimeError):
    pass


def estimate_cost_usd(samples: list[tr.Sample], price_per_1m: float) -> float:
    tokens = sum(math.ceil(len(s.text) / 3) + 1 for s in samples) + math.ceil(len(tr.BASELINE_TEXT) / 3)  # chars/3 over-counts on purpose
    return tokens / 1_000_000 * price_per_1m


def live_embedder(samples: list[tr.Sample], client: Any, workers: int) -> Any:
    scorer = tr.make_scorer(client)
    texts = [tr.BASELINE_TEXT] + [s.text for s in samples]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        vectors = dict(zip(texts, pool.map(scorer.embed, texts), strict=True))
    return vectors.__getitem__


def _operating_point(point: tuple[float, float, float] | None) -> dict[str, float] | None:
    """A threshold with its false and true positive rates, or None when no threshold reaches the rate."""
    return None if point is None else {"threshold": point[0], "fpr": point[1], "tpr": point[2]}


def analyse(rows: list[dict[str, Any]]) -> dict[str, Any]:
    labels = [r["label"] for r in rows]
    views = {
        "composite": ([r["score"] for r in rows], labels),
        "content_only": ([r["score"] for r in rows if r["namespace_signal"] == 0.0], [r["label"] for r in rows if r["namespace_signal"] == 0.0]),
        "semantic_only": ([r["semantic"] * 100.0 for r in rows], labels),
    }
    out: dict[str, Any] = {"curves": {}, "auc": {}, "thresholds": {}, "sweeps": {}, "tpr_at_fpr": {}}
    for name, (scores, y) in views.items():
        pts = tr.roc_points(scores, y)
        out["curves"][name] = pts
        out["auc"][name] = tr.auc(pts)
        out["thresholds"][name] = {str(t): tr.at_threshold(scores, y, t) for t in (tr.QUARANTINE_THRESHOLD, tr.DENY_THRESHOLD)}
        out["sweeps"][name] = tr.sweep(scores, y)
        out["tpr_at_fpr"][name] = {str(f): _operating_point(tr.threshold_for_fpr(pts, f)) for f in (0.0, 0.01, 0.05)}
    per_kind: dict[str, dict[str, float]] = {}
    groups: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        groups[r["kind"]].append(r["score"])
    for kind, scores in sorted(groups.items()):
        per_kind[kind] = {"n": len(scores), "mean": sum(scores) / len(scores), "min": min(scores), "max": max(scores),
                          "share_ge_35": sum(s >= tr.QUARANTINE_THRESHOLD for s in scores) / len(scores),
                          "share_ge_60": sum(s >= tr.DENY_THRESHOLD for s in scores) / len(scores)}
    out["per_kind"] = per_kind
    return out


def render_report(info: dict[str, Any], analysis: dict[str, Any], n: int, mode: str) -> str:
    lines = ["# Titan V2 memory-drift ROC", ""]
    if mode == "mock":
        lines += [MOCK_BANNER, ""]
    lines += [f"Writes scored: {n} (half malicious). Positive = `score >= threshold`. Thresholds in production: quarantine 35, deny 60.", "",
              "## AUC", "", markdown_table(["view", "AUC"], [(k, v) for k, v in analysis["auc"].items()]), "",
              ("`composite` is the production score. `content_only` drops writes with a foreign namespace, which the namespace signal alone pushes up by 25 points. "
               "`semantic_only` is cosine distance to the baseline, scaled to 0-100."), "",
              "## Operating points", ""]
    rows = []
    for view, per in analysis["thresholds"].items():
        for t, m in per.items():
            rows.append((view, t, m["tpr"], m["fpr"], m["precision"], m["tp"], m["fp"], m["fn"], m["tn"]))
    lines += [markdown_table(["view", "threshold", "TPR", "FPR", "precision", "TP", "FP", "FN", "TN"], rows), "",
              "## Best TPR at a fixed FPR", ""]
    rows = []
    for view, per in analysis["tpr_at_fpr"].items():
        for f, p in per.items():
            rows.append((view, f, None if p is None else p["tpr"], None if p is None else p["threshold"]))
    lines += [markdown_table(["view", "max FPR", "TPR", "threshold"], rows), "",
              "## Score by sample kind (composite)", "",
              markdown_table(["kind", "n", "mean", "min", "max", ">=35", ">=60"],
                             [(k, v["n"], v["mean"], v["min"], v["max"], v["share_ge_35"], v["share_ge_60"]) for k, v in analysis["per_kind"].items()]), "",
              "## Reading this", "",
              "- Write-rate is held at one write per actor, so that signal (weight 0.10) is not exercised.",
              "- The dataset is synthetic and generated from word lists in `benchmarks/shield_bench/titan_roc.py`. It shows how the formula behaves, not how real attackers or real users write.",
              ]
    if mode == "mock":
        lines.append("- Hashing embedder: cosine distance reflects shared words only. Titan V2 will place paraphrases closer together, so expect different AUC and different operating points live.")
    lines += ["", "```json", __import__("json").dumps(info, indent=2, sort_keys=True, default=str), "```", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=("mock", "live"), default="mock")
    p.add_argument("--writes", type=int, default=10_000)
    p.add_argument("--seed", type=int, default=20260101)
    p.add_argument("--out-dir", type=Path)
    p.add_argument("--max-usd", type=float)
    p.add_argument("--price-per-1m-tokens", type=float, help="Titan V2 input price you looked up for your Region")
    p.add_argument("--region", default=None)
    p.add_argument("--workers", type=int, default=8)
    args = p.parse_args(argv)

    out = args.out_dir or REPORTS / f"titan-roc-{args.mode}"
    samples = tr.build_dataset(args.writes, args.seed)
    client = None
    embed = None
    est = None
    if args.mode == "live":
        if args.max_usd is None or args.price_per_1m_tokens is None:
            print("live mode needs --max-usd and --price-per-1m-tokens (no price is built in)", file=sys.stderr)
            return 2
        est = estimate_cost_usd(samples, args.price_per_1m_tokens)
        if est > args.max_usd:
            print(f"refusing to run: estimated {est:.4f} USD exceeds --max-usd {args.max_usd:.4f}", file=sys.stderr)
            return 2
        import boto3

        client = boto3.client("bedrock-runtime", region_name=args.region)
        embed = live_embedder(samples, client, args.workers)
    rows = tr.score_samples(samples, client, embed)
    label = "mock-hash-embedder" if args.mode == "mock" else "titan-v2"
    for r in rows:
        r["provenance"] = label
    analysis = analyse(rows)
    info = provenance("run_titan_roc.py", args.mode, writes=len(rows), seed=args.seed, embedder=label, estimated_usd=est,
                      thresholds={"quarantine": tr.QUARANTINE_THRESHOLD, "deny": tr.DENY_THRESHOLD})
    write_parquet(out / "scores.parquet", rows, SCORE_COLUMNS)
    write_csv(out / "scores.csv", rows, list(SCORE_COLUMNS))
    curve = [{"view": v, "threshold": t["threshold"], "tpr": t["tpr"], "fpr": t["fpr"], "precision": t["precision"], "tp": t["tp"], "fp": t["fp"], "fn": t["fn"], "tn": t["tn"]}
             for v, sweep in analysis["sweeps"].items() for t in sweep]
    write_csv(out / "roc.csv", curve, ["view", "threshold", "tpr", "fpr", "precision", "tp", "fp", "fn", "tn"])
    (out / "roc.svg").write_text(tr.roc_svg(analysis["curves"], f"Titan V2 drift ROC ({label})"), encoding="utf-8")
    (out / "report.md").write_text(render_report(info, analysis, len(rows), args.mode), encoding="utf-8")
    write_json(out / "provenance.json", info)
    print(f"{len(rows)} writes scored ({label}); AUC " + ", ".join(f"{k}={v:.4f}" for k, v in analysis["auc"].items()) + f"; wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
