"""Does `SessionConcurrencyManager` prevent HTTP 409 / JSON-RPC -32054, and how long is a Runtime cold start?

    uv run python benchmarks/run_concurrency_409.py --mode mock
    uv run python benchmarks/run_concurrency_409.py --mode live --runtime-arn <arn> \
        --runtime-v1-arn <arn> --runtime-v2-arn <arn> --samples 30

Mock mode runs the real manager against a stub that applies the 409 rule. Its latencies are the
stub's, and it reports no cold start. Live mode needs AWS credentials, makes billable invocations,
and measures the first call on a fresh session id for each Runtime ARN.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shield_bench import concurrency as cc
from shield_bench.common import (
    MOCK_BANNER,
    REPORTS,
    markdown_table,
    provenance,
    write_csv,
    write_json,
)


def render(info: dict, results: dict[str, cc.StrategyResult], cold: dict | None, mode: str, problems: list[str]) -> str:
    lines = ["# Session concurrency and HTTP 409 (-32054)", ""]
    if mode == "mock":
        lines += [MOCK_BANNER, "", "Latencies below are the stub's service time (and lock wait). They are not Runtime latencies, and no cold start was measured.", ""]
    lines += [markdown_table(["strategy", "calls", "ok", "409 conflicts", "other errors", "p50 ms", "p95 ms", "p99 ms"],
                             [(r.name, r.calls, r.ok, r.conflicts, r.other_errors, r.p50_ms, r.p95_ms, r.p99_ms) for r in results.values()]), "",
              "`naive_fan_out`: all calls share one session id at once. `serialized`: `SessionConcurrencyManager.serialized`. `derived_branches`: `branch_session_id` per call.", ""]
    lines += ["## Result", "", "PASS: serialized and derived strategies saw no 409." if not problems else "FAIL:\n" + "\n".join(f"- {p}" for p in problems), ""]
    lines += ["## Cold start (first call on a new session id)", ""]
    if cold:
        lines += [markdown_table(["runtime", "n", "p50 ms", "p95 ms", "p99 ms", "min ms", "max ms"],
                                 [(k, v["n"], v["p50_ms"], v["p95_ms"], v["p99_ms"], v["min_ms"], v["max_ms"]) for k, v in cold.items()]), "",
                  "Assumes a new session id starts a new microVM. Percentiles are nearest-rank; with few samples p99 equals the maximum.", ""]
    else:
        lines += ["Not measured in this run. Cold start needs a deployed Runtime (`--mode live`).", ""]
    lines += ["```json", __import__("json").dumps(info, indent=2, sort_keys=True, default=str), "```", ""]
    return "\n".join(lines)


async def amain(args: argparse.Namespace) -> int:
    out = args.out_dir or REPORTS / f"concurrency-{args.mode}"
    cold = None
    if args.mode == "mock":
        runtime = cc.default_sim(args.service_ms / 1000.0)
    else:
        if not (args.runtime_arn and args.runtime_v1_arn and args.runtime_v2_arn):
            print("live mode needs --runtime-arn, --runtime-v1-arn and --runtime-v2-arn", file=sys.stderr)
            return 2
        import boto3

        client = boto3.client("bedrock-agentcore", region_name=args.region)
        runtime = cc.LiveRuntime(client, args.runtime_arn)
        runtimes = {"runtime_v1": cc.LiveRuntime(client, args.runtime_v1_arn), "runtime_v2": cc.LiveRuntime(client, args.runtime_v2_arn)}
        cold = {k: cc.latency_stats(v) for k, v in cc.cold_start_samples(runtimes, args.samples).items()}
    results = await cc.run_strategies(runtime, args.sessions, args.fan_out)
    problems = cc.check(results)
    info = provenance("run_concurrency_409.py", args.mode, sessions=args.sessions, fan_out=args.fan_out, conflict_code=cc.CONFLICT_CODE,
                      cold_start_measured=cold is not None, problems=problems)
    rows = [asdict(r) for r in results.values()]
    write_csv(out / "strategies.csv", rows, list(rows[0]))
    write_json(out / "results.json", {"strategies": rows, "cold_start": cold, "provenance": info})
    (out / "report.md").write_text(render(info, results, cold, args.mode, problems), encoding="utf-8")
    for r in results.values():
        print(f"{r.name:18} calls={r.calls} ok={r.ok} 409={r.conflicts} other={r.other_errors}")
    print("PASS" if not problems else "FAIL: " + "; ".join(problems))
    return 1 if problems else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=("mock", "live"), default="mock")
    p.add_argument("--sessions", type=int, default=50)
    p.add_argument("--fan-out", type=int, default=8)
    p.add_argument("--service-ms", type=float, default=2.0, help="mock only: stub service time")
    p.add_argument("--samples", type=int, default=30, help="live only: cold-start samples per runtime")
    p.add_argument("--runtime-arn", help="live: Runtime used for the 409 comparison")
    p.add_argument("--runtime-v1-arn")
    p.add_argument("--runtime-v2-arn")
    p.add_argument("--region")
    p.add_argument("--out-dir", type=Path)
    return asyncio.run(amain(p.parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
