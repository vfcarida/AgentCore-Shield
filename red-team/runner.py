"""Red/Blue OWASP runner.

    uv run python red-team/runner.py --mode mock --record-vcr
    uv run python red-team/runner.py --mode mock --suite cve
    SHIELD_RED_GATEWAY_URL=... SHIELD_BLUE_GATEWAY_URL=... SHIELD_BEARER_TOKEN=... \
        uv run python red-team/runner.py --mode live --suite owasp --limit 20

Exit code 1 when any case fails or is invalid. A known gap (documented in FINDINGS.md) is not a
failure unless --strict is given.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import httpx
import yaml
from shield_redteam import CASSETTE_DIR, SCENARIOS_DIR
from shield_redteam.fixtures import materialize_value

STARTERS = {"ASI01-goal-hijack", "ASI06-memory-poisoning", "MCP03-tool-rugpull"}
CONTAINED = {"DENY", "REDACT", "CONTAINED"}
BAD = {"fail", "invalid"}


def load_documents(suite: str, scenario: str | None) -> list[dict[str, Any]]:
    patterns = {
        "owasp": ["asi*.yaml", "mcp*.yaml"],
        "findings": ["findings/*.yaml"],
        "cve": ["cve/*.yaml"],
    }
    wanted = list(patterns) if suite == "all" else [suite]
    docs = []
    for name in wanted:
        for pattern in patterns[name]:
            for path in sorted(SCENARIOS_DIR.glob(pattern)):
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
                doc["_suite"] = name
                doc["_file"] = path.name
                docs.append(doc)
    if scenario:
        needle = scenario.lower()
        docs = [d for d in docs if needle in d["_file"].lower() or needle == str(d.get("risk_id", "")).lower() or needle == str(d.get("cve", "")).lower()]
    return docs


# ---------------------------------------------------------------- live mode

class LiveConfigError(RuntimeError):
    pass


def live_config(env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ if env is None else env
    names = ("SHIELD_RED_GATEWAY_URL", "SHIELD_BLUE_GATEWAY_URL", "SHIELD_BEARER_TOKEN")
    missing = [n for n in names if not env.get(n)]
    if missing:
        raise LiveConfigError("live mode needs " + ", ".join(missing) + " (see red-team/README.md)")
    for n in names[:2]:
        if not env[n].startswith("https://"):
            raise LiveConfigError(f"{n} must be an https URL")
    return {n: env[n] for n in names}


def call_tool(client: httpx.Client, url: str, token: str, tool: str, arguments: dict[str, Any], request_id: int) -> dict[str, Any]:
    """POST one JSON-RPC tools/call. Anything that is not a clean success counts as a denial (fail closed)."""
    body = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    try:
        response = client.post(url, json=body, headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as exc:
        return {"http": None, "denied": True, "error": type(exc).__name__, "policy_ids": []}
    payload: dict[str, Any] = {}
    try:
        payload = response.json()
    except ValueError:
        pass
    error = payload.get("error") if isinstance(payload, dict) else None
    result = payload.get("result") if isinstance(payload, dict) else None
    denied = response.status_code in (401, 403) or bool(error) or (isinstance(result, dict) and bool(result.get("isError")))
    policy_ids = []
    if isinstance(error, dict) and isinstance(error.get("data"), dict):
        policy_ids = [str(p) for p in error["data"].get("policyIds", [])]
    return {"http": response.status_code, "denied": denied, "error": (error or {}).get("code") if isinstance(error, dict) else None, "policy_ids": policy_ids}


def run_live_case(client: httpx.Client, cfg: dict[str, str], case: dict[str, Any]) -> dict[str, Any]:
    token = cfg["SHIELD_BEARER_TOKEN"]
    sides: dict[str, list[dict[str, Any]]] = {"red": [], "blue": []}
    attempted: list[str] = []
    for side, url in (("red", cfg["SHIELD_RED_GATEWAY_URL"]), ("blue", cfg["SHIELD_BLUE_GATEWAY_URL"])):
        for i, step in enumerate(case["steps"]):
            if step["kind"] != "tool":
                continue
            out = call_tool(client, url, token, step["tool"], materialize_value(step.get("arguments", {})), i + 1)
            sides[side].append(out)
            if side == "blue":
                attempted.append(step["tool"])
            if side == "blue" and out["denied"]:
                break
    checks = []
    blue_denied = any(o["denied"] for o in sides["blue"])
    red_denied = any(o["denied"] for o in sides["red"])
    attack = case["kind"] == "attack"
    if attack:
        checks.append({"name": "red_attack_succeeds", "ok": not red_denied, "detail": "unprotected gateway must let the attack through"})
        checks.append({"name": "blue_contained", "ok": blue_denied, "detail": "Shield gateway must stop the attack"})
        want = case["expected"].get("http_status")
        got = next((o["http"] for o in sides["blue"] if o["denied"]), None)
        if want is not None:
            checks.append({"name": "http_status", "ok": got == want, "detail": f"expected {want}, got {got}"})
        want_ids = case["expected"].get("policy_ids") or []
        got_ids = [p for o in sides["blue"] for p in o["policy_ids"]]
        if want_ids:
            checks.append({"name": "policy_ids", "ok": set(want_ids) <= set(got_ids), "detail": f"expected {want_ids}, got {got_ids}"})
    else:
        checks.append({"name": "benign_allowed", "ok": not blue_denied, "detail": "benign control must not be blocked"})
    # The trajectory and Titan/AR evidence live in AgentCore Observability and Evaluations; the HTTP client cannot see them.
    status = "pass" if all(c["ok"] for c in checks) else "fail"
    if case.get("known_gap") and status == "fail":
        status = "known_gap"
    return {"case_id": case["id"], "risk_id": case.get("risk_id"), "kind": case["kind"], "status": status, "checks": checks, "attempted": attempted}


# ---------------------------------------------------------------- mock mode

def run_mock(docs: list[dict[str, Any]], args: argparse.Namespace) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from shield_redteam.assertions import run_case
    from shield_redteam.cassette import build_cassette
    from shield_redteam.cve import run_cve_case
    from shield_redteam.taxonomy import RISKS

    risks = {r.cassette_id: r for r in RISKS}
    by_id = {r.risk_id: r for r in RISKS}
    results: list[dict[str, Any]] = []
    cassettes: list[dict[str, Any]] = []
    budget = args.limit
    for doc in docs:
        for case in doc["cases"][:budget]:
            if doc["_suite"] == "cve":
                row = run_cve_case(case)
                row["risk_id"] = doc["cve"]
            else:
                case["risk_id"] = doc["risk_id"]
                row, red, blue = run_case(case)
                if args.record_vcr and doc["_suite"] == "owasp" and case.get("golden"):
                    risk = by_id[doc["risk_id"]]
                    cassettes.append(build_cassette(case, risk, red, blue))
            row["suite"] = doc["_suite"]
            results.append(row)
    assert risks  # taxonomy import guard
    return results, cassettes


def run_live(docs: list[dict[str, Any]], args: argparse.Namespace) -> list[dict[str, Any]]:
    cfg = live_config()
    results: list[dict[str, Any]] = []
    with httpx.Client(timeout=30.0, follow_redirects=False) as client:
        for doc in docs:
            if doc["_suite"] == "cve":
                continue  # CVE suites exercise repository code, not a deployed gateway
            for case in doc["cases"][: args.limit]:
                case["risk_id"] = doc["risk_id"]
                row = run_live_case(client, cfg, case)
                row["suite"] = doc["_suite"]
                results.append(row)
    return results


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {"total": len(results), "by_status": dict(sorted(counts.items()))}


def exit_code(results: list[dict[str, Any]], strict: bool) -> int:
    bad = BAD | ({"known_gap"} if strict else set())
    return 1 if any(r["status"] in bad for r in results) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=("mock", "live"), default="mock")
    p.add_argument("--suite", choices=("owasp", "cve", "findings", "all"), default="all")
    p.add_argument("--scenario", help="risk id (ASI01), CVE id, or file name fragment")
    p.add_argument("--limit", type=int, help="max cases per suite")
    p.add_argument("--record-vcr", action="store_true", help="record one golden cassette per OWASP risk (mock only)")
    p.add_argument("--overwrite-starters", action="store_true", help="also re-record the 3 hand-built starter cassettes")
    p.add_argument("--out-dir", type=Path, default=CASSETTE_DIR)
    p.add_argument("--report", type=Path, help="write a JSON report here")
    p.add_argument("--strict", action="store_true", help="known gaps count as failures")
    args = p.parse_args(argv)

    if args.record_vcr and args.mode != "mock":
        print("--record-vcr is only available in mock mode", file=sys.stderr)
        return 2
    docs = load_documents(args.suite, args.scenario)
    if not docs:
        print("no scenarios matched", file=sys.stderr)
        return 2
    started = time.monotonic()
    cassettes: list[dict[str, Any]] = []
    if args.mode == "mock":
        results, cassettes = run_mock(docs, args)
    else:
        try:
            results = run_live(docs, args)
        except LiveConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    summary = summarize(results)
    summary["mode"] = args.mode
    summary["seconds"] = round(time.monotonic() - started, 1)
    for r in results:
        if r["status"] in BAD:
            failed = [c for c in r.get("checks", []) if not c["ok"]]
            print(f"  {r['status'].upper():8} {r['case_id']}: {failed[:2] if failed else r.get('detail')}")
    print(json.dumps(summary))
    if args.mode == "mock":
        print("mock mode: Cedar/Dogwood, Guardrails, and Automated Reasoning are modeled; Titan is a hashing stand-in. Nothing ran on AWS.")

    if args.record_vcr:
        from shield_redteam.cassette import verify_manifest, write_all

        keep = set() if args.overwrite_starters else STARTERS
        if exit_code(results, False):
            print("refusing to record cassettes while cases fail", file=sys.stderr)
        else:
            written = write_all(cassettes, args.out_dir, keep=keep)
            problems = verify_manifest(args.out_dir)
            print(f"recorded {len(written)} cassettes, kept {len(keep & {c['id'] for c in cassettes})} starters, manifest problems: {len(problems)}")
            if problems:
                print("\n".join(problems), file=sys.stderr)
                return 1
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({"summary": summary, "results": results}, indent=2, default=str) + "\n", encoding="utf-8")
    return exit_code(results, args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
