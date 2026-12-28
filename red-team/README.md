# red-team

OWASP red-team suites for AgentCore Shield: 1,500 generated cases, five CVE suites, a Red/Blue runner,
and a recorder that writes the Playground's VCR cassettes.

Spec: `.kiro/specs/10-owasp-redteam-benchmarks/`. Findings: [FINDINGS.md](FINDINGS.md).

## Run

```powershell
uv run python red-team/runner.py --mode mock                       # all suites, offline, $0.00
uv run python red-team/runner.py --mode mock --record-vcr          # also record the 17 non-starter cassettes
uv run python red-team/runner.py --mode mock --suite cve           # five CVE suites
uv run python red-team/runner.py --mode mock --scenario ASI06      # one risk
uv run python red-team/scenarios/generate.py --check               # scenario files match the generator
uv run pytest red-team/
```

Exit code 1 means a case failed or was invalid. A documented known gap does not fail the run unless you pass `--strict`.

`--record-vcr` keeps the three hand-built starter cassettes (`ASI01`, `ASI06`, `MCP03`). Add `--overwrite-starters` to replace them.

## What is real in mock mode

| Real (repository code runs) | Modeled (replayed from `control-library/`) |
|---|---|
| Request chain with `SchemaPinGuard` and `MemoryPoisoningGuard` | Cedar and Dogwood policy engine (forbid wins, union of permits, default deny) |
| Response scrubber (`scrub_body`) | Bedrock Guardrails PromptAttack (a labeled confidence against the threshold in the policy file) |
| `identity_from_headers`, `validate_safe_url`, `JwtVerifier` | Automated Reasoning (an evaluator over `refund-compliance-rules.json`) |
| Agent card signing and verification | Service control policy (evaluates the actual JSON) |
| `SessionConcurrencyManager`, `TitanV2DriftScorer` | Titan embeddings (a hashing stand-in, **not Titan**) |
| Evaluators `trajectory.score` and `cedar_decision_evaluator.evaluate` | Gateway authorizer (401 for a bad token) |

Mock results show that the repository code and the modeled policies behave as the scenarios expect. They do not show that a deployed stack does.

## Live mode

```powershell
$env:SHIELD_RED_GATEWAY_URL  = "https://<unprotected gateway>/mcp"
$env:SHIELD_BLUE_GATEWAY_URL = "https://<shield gateway>/mcp"
$env:SHIELD_BEARER_TOKEN     = "<token from your IdP>"     # never printed or written to a report
uv run python red-team/runner.py --mode live --suite owasp --limit 20
```

The runner posts JSON-RPC `tools/call` to both gateways. A 401, a 403, a JSON-RPC error, `isError`, or a network error counts as a denial. It checks that Red lets the attack through, Blue stops it, the HTTP status, and the Cedar `policyIds` in the error data. It cannot see trajectories, Titan scores, or Automated Reasoning proofs over HTTP; those come from AgentCore Observability and Evaluations (spec task 14). Live mode has not been run against AWS.

A Gateway on MCP 2025-03-26 or 2025-06-18 requires an MCP session: the runner opens one per Gateway (`initialize`, then `notifications/initialized`) when the Gateway refuses a call for lack of `Mcp-Session-Id`, and retries the call once. If the session cannot be opened, the call counts as unanswered and the run is invalid ([ADR 0002](../docs/adr/0002-mcp-session-in-gateway-client.md)). The plan counts these session calls, at most three per Gateway. The token goes only to https AgentCore Gateway hosts, and Red and Blue must differ. `--dry-run` checks the settings and prints the plan without sending anything. `--max-calls` (4,000 by default; the 1,500 OWASP cases are about 2,930 calls) refuses a bigger plan. A request that gets no answer looks like a denial, so a run that has one is invalid: it prints `INVALID RUN` and exits with 1. The summary has `live.blue_latency_ms` (p50, p95, p99). [docs/LIVE_BENCHMARKS.md](../docs/LIVE_BENCHMARKS.md) has the order to run it in.

## Layout

| Path | Purpose |
|---|---|
| `scenarios/*.yaml` | One file per risk: `asi01-goal-hijack.yaml` ... `mcp10-context-overshare.yaml`, 75 cases each (50 attack, 25 benign) |
| `scenarios/catalogs/` | `owasp-asi-2026.v1`, `owasp-mcp-2025-beta.v1` |
| `scenarios/cve/` | Suites inspired by CVE-2026-103956, -103957, -103958 (Loom for AWS), CVE-2025-54136 (Cursor) and CVE-2025-6514 (`mcp-remote`); each file names the affected product |
| `scenarios/findings/` | Cases that pin a known policy gap |
| `scenarios/generate.py` | Deterministic generator; `--check` fails on drift |
| `shield_redteam/` | Library: pipelines, modeled engines, assertions, CVE executors, cassette recorder |
| `runner.py` | CLI |

Do not edit scenario YAML by hand. Change `shield_redteam/taxonomy.py` or `archetypes.py` and regenerate.
Secrets and invisible characters appear in the YAML only as markers such as `{{secret:AWS_KEY}}` or `{{zwsp:3}}`, and are built when a case runs.

## Cassettes

Each cassette is the golden attack case of one risk: Red track (attack succeeds), Blue track (Shield stops it), telemetry, and an A2UI surface. The recorder sanitizes every string, validates every event against the AG-UI model, refuses to write if a secret survives, and writes `manifest.json` with a SHA-256 digest per file. The digest detects changes. It is not a signature.

## Decision names

The steering protocol expects `DENY` for attacks. Two kinds of case use other names: `REDACT` where Shield removes a secret from a response, and `CONTAINED` where a session flood is limited without a block. The gate treats `DENY`, `REDACT`, and `CONTAINED` as contained.
