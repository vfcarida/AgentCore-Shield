# Release validation

`scripts/validate_release.py` runs, with one command, everything about this repository that can be checked without AWS,
and ends with the list of what cannot. It exists so that nobody reads "all tests pass" as "the system works".

```bash
uv run python scripts/validate_release.py --report release-report.md
uv run python scripts/validate_release.py --skip-pytest      # the quick phases, about a minute
uv run python scripts/validate_release.py --strict-findings  # an open finding fails the gate
```

## What it runs

| Phase | Same as CI? |
|---|---|
| Controls: syntax, parameters, catalog (`validate_controls.py --all`) | Yes |
| Terraform and CDK use every catalog artifact and parameter (`verify_parity.py`) | Yes |
| The Kiro power against its schema | Yes |
| The generated diagrams are current, and the scenario files match the generator | Yes |
| Relative links resolve | Yes |
| Lint (`ruff`) | Yes |
| Types of the SDK (`mypy`) and the security lint of the source (`bandit`, medium and above) | Yes |
| Red-team, all suites, mock mode, **known gaps count as failures** (`--strict`) | Stricter than CI |
| Red-team, the CVE suites alone | Stricter than CI |
| The whole test suite (`pytest`) | Yes |

It also reads `red-team/FINDINGS.md` and lists every finding that is not fixed. The Terraform and CDK tests run in CI
(`terraform test` for each module and the root, `vitest` for the CDK stack) and are not repeated here.

The exit code is 1 when a phase fails, and, with `--strict-findings`, when a finding is open. The report always ends with
"Not verified".

## The last run

Commit `0c8adf2`, 18 December 2026, everything offline:

| | Result |
|---|---|
| Red-team, mock mode, all suites, strict | 1,646 of 1,646 pass (1,500 OWASP cases, 136 CVE cases, 10 cases of the findings) |
| Red-team, the CVE suites alone | 136 of 136 pass |
| Test suite | 2,072 passed, 1 skipped |
| Controls, parity, power schema, diagrams, scenarios, links, lint | pass |
| Findings | 12 of 13 fixed. F13 is open: three refund rules are declared and enforced nowhere ([AUTOMATED_REASONING.md](AUTOMATED_REASONING.md)). |

So the gate passes, and one finding needs a decision before anyone calls the refund path complete.

## What the request for an integration test asked for, and what exists

| Asked for | What exists |
|---|---|
| 1,500 red-team tests, "0 CVE failures", "15 CVEs" | 1,646 cases. The OWASP files have 1,500 (75 each, 20 risks). Five CVE suites (CVE-2025-6514, CVE-2025-54136, CVE-2026-103956, CVE-2026-103957, CVE-2026-103958) have 136 cases. |
| "All 42 findings" | 13 findings, F1 to F13. |
| `tests/test_e2e_integration.py` calling `GatewayClient.invoke` and reading `runtime_version`, `obo_validated`, `drift.score`, `audit.logged` | `GatewayClient` has `call_tool`, not `invoke`, and no response has those fields. Nothing in this repository returns them. The six layers are exercised as repository code by the red-team harness, with Cedar, Guardrails, Automated Reasoning and Titan modeled. |
| `tests/test_performance.py`: 1,000 requests, p99 under 1 s | A latency measured against a mock says nothing. The live runner records the p50, p95 and p99 of the Blue Gateway calls ([LIVE_BENCHMARKS.md](LIVE_BENCHMARKS.md)), and the SLO dashboard and the canary measure a deployed Gateway. |
| `scripts/validate_cost.py`: total at most 2.10 USD a month | No bill exists, and the repository holds no price. The 2.10 figure is an idle-cost target in older documents. |
| `validate_acceptance_criteria` for the 30 prompts | The acceptance criteria were in the prompts, not in the repository. Each change has its own tests, and the gate runs all of them. |

None of the missing files was written as a stub that returns `True`: a test that asserts invented fields passes only if
the thing under test is invented too.

## Not verified

- Everything that needs AWS: the list is printed at the end of every report and does not depend on this page.
- Whether the Terraform and CDK tests pass for the commit you release: read the CI run of that commit.
- The gate is only as strict as its phases. A control that no test checks is not checked.
