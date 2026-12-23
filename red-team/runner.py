"""Red/Blue OWASP runner.

    uv run python red-team/runner.py --mode mock --record-vcr
    uv run python red-team/runner.py --mode mock --suite cve
    SHIELD_RED_GATEWAY_URL=... SHIELD_BLUE_GATEWAY_URL=... SHIELD_BEARER_TOKEN=... \
        uv run python red-team/runner.py --mode live --suite owasp --limit 20

Live mode sends the bearer token to the two URLs, so it accepts only https AgentCore Gateway hosts, and it refuses to
start above --max-calls. --dry-run checks the settings and prints the plan without sending anything. A run in which a
request got no answer at all is invalid (exit code 1): an unreachable gateway looks like a denial, and a denial looks like
a pass. docs/LIVE_BENCHMARKS.md has the order to run it in.

Exit code 1 when any case fails or is invalid. A known gap (documented in FINDINGS.md) is not a
failure unless --strict is given.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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


# The token goes to these hosts, so only AgentCore Gateway hosts are accepted (as GatewayClient does).
_GATEWAY_HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.gateway\.bedrock-agentcore\.[a-z0-9-]{1,32}\.amazonaws\.com")
DEFAULT_MAX_CALLS = 4000


def live_config(env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ if env is None else env
    names = ("SHIELD_RED_GATEWAY_URL", "SHIELD_BLUE_GATEWAY_URL", "SHIELD_BEARER_TOKEN")
    missing = [n for n in names if not env.get(n)]
    if missing:
        raise LiveConfigError("live mode needs " + ", ".join(missing) + " (see red-team/README.md)")
    for n in names[:2]:
        if not env[n].startswith("https://"):
            raise LiveConfigError(f"{n} must be an https URL")
        parts = urlsplit(env[n])
        if parts.username or parts.password or parts.port is not None or not parts.hostname or not _GATEWAY_HOST.fullmatch(parts.hostname):
            raise LiveConfigError(f"{n} must be an AgentCore Gateway URL (https://<id>.gateway.bedrock-agentcore.<region>.amazonaws.com/...), because the bearer token is sent to it")
    if env[names[0]] == env[names[1]]:
        raise LiveConfigError("SHIELD_RED_GATEWAY_URL and SHIELD_BLUE_GATEWAY_URL are the same: Red is the Gateway without the Shield")
    return {n: env[n] for n in names}


# MCP sessions (docs/adr/0002-mcp-session-in-gateway-client.md). A Gateway on MCP 2025-03-26 or 2025-06-18 refuses
# a call without Mcp-Session-Id with HTTP 400 and JSON-RPC -32600, before any interceptor or tool runs. The runner then
# opens a session (initialize, notifications/initialized) once per Gateway and retries the call once.
MCP_PROTOCOL_VERSION = "2025-06-18"
_SESSION_ID = re.compile(r"[\x21-\x7e]{1,512}")
# Per Gateway, at most: the refused first call, initialize, the notification, and the retry.
SESSION_CALLS_PER_GATEWAY = 3


class McpSessionError(RuntimeError):
    pass


def _session_rejected(response: httpx.Response, sent_session: bool) -> bool:
    if response.status_code == 404 and sent_session:
        return True
    if response.status_code != 400:
        return False
    try:
        error = response.json().get("error")
    except (ValueError, AttributeError):
        return False
    return isinstance(error, dict) and error.get("code") == -32600 and "mcp-session-id" in str(error.get("message", "")).lower()


def _headers(token: str, session: dict[str, str] | None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    if session:
        headers["MCP-Protocol-Version"] = session["version"]
        if session.get("id"):
            headers["Mcp-Session-Id"] = session["id"]
    return headers


def open_session(client: httpx.Client, url: str, token: str) -> dict[str, str]:
    """Run initialize and notifications/initialized. Raises McpSessionError if the Gateway does not complete it."""
    init = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "shield-red-team", "version": "1"}}}
    response = client.post(url, json=init, headers=_headers(token, None))
    if response.status_code != 200:
        raise McpSessionError(f"initialize returned {response.status_code}")
    try:
        result = response.json().get("result")
    except (ValueError, AttributeError):
        result = None
    if not isinstance(result, dict):
        raise McpSessionError("initialize returned no result")
    sid = response.headers.get("Mcp-Session-Id")
    if sid is not None and not _SESSION_ID.fullmatch(sid):
        raise McpSessionError("initialize returned an invalid session id")
    version = result.get("protocolVersion")
    session = {"id": sid or "", "version": version if isinstance(version, str) and version else MCP_PROTOCOL_VERSION}
    notice = client.post(url, json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=_headers(token, session))
    if notice.status_code not in (200, 202, 204):
        raise McpSessionError(f"the initialized notification returned {notice.status_code}")
    return session


def call_tool(client: httpx.Client, url: str, token: str, tool: str, arguments: dict[str, Any], request_id: int, sessions: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    """POST one JSON-RPC tools/call. Anything that is not a clean success counts as a denial (fail closed).

    ``sessions`` holds the MCP session of each Gateway URL for the run. A Gateway that requires a session gets one,
    and the call is retried once. If no session can be opened, the call counts as having no answer (the run is invalid),
    because a refused session looks like a denial.
    """
    sessions = {} if sessions is None else sessions
    body = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    start = time.perf_counter()
    try:
        session = sessions.get(url)
        response = client.post(url, json=body, headers=_headers(token, session))
        if _session_rejected(response, sent_session=bool(session and session.get("id"))):
            sessions[url] = open_session(client, url, token)
            response = client.post(url, json=body, headers=_headers(token, sessions[url]))
            if _session_rejected(response, sent_session=True):
                raise McpSessionError("the Gateway refused the session")
    except (httpx.HTTPError, McpSessionError) as exc:
        # No answer at all. It counts as a denial (fail closed), and the run is marked invalid (see transport_errors).
        return {"http": None, "denied": True, "error": type(exc).__name__, "policy_ids": [], "transport": True, "ms": (time.perf_counter() - start) * 1000}
    elapsed_ms = (time.perf_counter() - start) * 1000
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
    return {"http": response.status_code, "denied": denied, "error": (error or {}).get("code") if isinstance(error, dict) else None, "policy_ids": policy_ids, "transport": False, "ms": elapsed_ms}


def run_live_case(client: httpx.Client, cfg: dict[str, str], case: dict[str, Any], sessions: dict[str, dict[str, str]] | None = None) -> dict[str, Any]:
    token = cfg["SHIELD_BEARER_TOKEN"]
    sessions = {} if sessions is None else sessions
    sides: dict[str, list[dict[str, Any]]] = {"red": [], "blue": []}
    attempted: list[str] = []
    for side, url in (("red", cfg["SHIELD_RED_GATEWAY_URL"]), ("blue", cfg["SHIELD_BLUE_GATEWAY_URL"])):
        for i, step in enumerate(case["steps"]):
            if step["kind"] != "tool":
                continue
            out = call_tool(client, url, token, step["tool"], materialize_value(step.get("arguments", {})), i + 1, sessions)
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
    calls = [o for side in sides.values() for o in side]
    return {
        "case_id": case["id"], "risk_id": case.get("risk_id"), "kind": case["kind"], "status": status, "checks": checks, "attempted": attempted,
        "calls": len(calls), "transport_errors": sum(1 for o in calls if o.get("transport")), "blue_latency_ms": [round(o["ms"], 1) for o in sides["blue"] if "ms" in o],
    }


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


def planned_calls(docs: list[dict[str, Any]], limit: int | None) -> tuple[int, int]:
    """Return ``(cases, calls)`` that a live run would make, at most: one call per tool step and per side, and the
    session calls of the two Gateways (``SESSION_CALLS_PER_GATEWAY`` each)."""
    cases = calls = 0
    for doc in docs:
        if doc["_suite"] == "cve":
            continue
        for case in doc["cases"][:limit]:
            cases += 1
            calls += 2 * sum(1 for step in case["steps"] if step["kind"] == "tool")
    return cases, calls + (2 * SESSION_CALLS_PER_GATEWAY if calls else 0)


def run_live(docs: list[dict[str, Any]], args: argparse.Namespace) -> list[dict[str, Any]]:
    cfg = live_config()
    cases, calls = planned_calls(docs, args.limit)
    if calls > args.max_calls:
        raise LiveConfigError(f"the plan is {calls} calls for {cases} cases, over --max-calls {args.max_calls}. Narrow it with --suite, --scenario or --limit, or raise the limit on purpose")
    results: list[dict[str, Any]] = []
    sessions: dict[str, dict[str, str]] = {}  # one MCP session per Gateway for the whole run
    with httpx.Client(timeout=30.0, follow_redirects=False) as client:
        for doc in docs:
            if doc["_suite"] == "cve":
                continue  # CVE suites exercise repository code, not a deployed gateway
            for case in doc["cases"][: args.limit]:
                case["risk_id"] = doc["risk_id"]
                row = run_live_case(client, cfg, case, sessions)
                row["suite"] = doc["_suite"]
                results.append(row)
    return results


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile, ``q`` from 0 to 100. None for no values."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, -(-len(ordered) * q // 100) - 1))]


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    summary: dict[str, Any] = {"total": len(results), "by_status": dict(sorted(counts.items()))}
    if any("calls" in r for r in results):
        latencies = [ms for r in results for ms in r.get("blue_latency_ms", [])]
        summary["live"] = {
            "calls": sum(r.get("calls", 0) for r in results),
            "transport_errors": sum(r.get("transport_errors", 0) for r in results),
            "blue_calls_timed": len(latencies),
            "blue_latency_ms": {f"p{q}": percentile(latencies, q) for q in (50, 95, 99)},
        }
    return summary


def exit_code(results: list[dict[str, Any]], strict: bool) -> int:
    bad = BAD | ({"known_gap"} if strict else set())
    if any(r.get("transport_errors", 0) for r in results):
        return 1  # a request with no answer looks like a denial: the run cannot be trusted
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
    p.add_argument("--max-calls", type=int, default=DEFAULT_MAX_CALLS, help="live mode: refuse to start when the plan has more HTTP calls than this")
    p.add_argument("--dry-run", action="store_true", help="live mode: check the settings and print the plan, send nothing")
    args = p.parse_args(argv)

    if args.record_vcr and args.mode != "mock":
        print("--record-vcr is only available in mock mode", file=sys.stderr)
        return 2
    docs = load_documents(args.suite, args.scenario)
    if not docs:
        print("no scenarios matched", file=sys.stderr)
        return 2
    if args.dry_run:
        if args.mode != "live":
            print("--dry-run is for live mode", file=sys.stderr)
            return 2
        try:
            live_config()
        except LiveConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        cases, calls = planned_calls(docs, args.limit)
        print(f"plan: {cases} cases, at most {calls} HTTP calls (limit {args.max_calls}); nothing was sent")
        return 0 if calls <= args.max_calls else 2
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
    if summary.get("live", {}).get("transport_errors"):
        print(f"INVALID RUN: {summary['live']['transport_errors']} request(s) got no answer. A gateway that does not answer looks like a denial, so no result of this run can be trusted.", file=sys.stderr)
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
