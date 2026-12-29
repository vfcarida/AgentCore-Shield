# AgentCore Shield

[![CI](https://github.com/vfcarida/AgentCore-Shield/actions/workflows/ci.yml/badge.svg)](https://github.com/vfcarida/AgentCore-Shield/actions/workflows/ci.yml) [![Security scans](https://github.com/vfcarida/AgentCore-Shield/actions/workflows/security.yml/badge.svg)](https://github.com/vfcarida/AgentCore-Shield/actions/workflows/security.yml) [![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)


Security controls for agents built on Amazon Bedrock AgentCore and the Strands Agents SDK. The repository holds the control library (Cedar, Dogwood, Guardrails, Automated Reasoning, IAM SCP), the Gateway interceptors, five example agents, a Terraform stack, a red-team suite with 1,500 generated cases, and an offline Playground that replays recorded Red/Blue runs for all 20 OWASP risks.

<p align="center">
  <img src="docs/assets/01-zero-trust-architecture.svg" alt="Six-layer defense in depth: Edge, Runtime v2, Identity, Gateway, Memory, Governance, with a fail-closed rail across layers 2 to 5" width="100%">
</p>

<details>
<summary>Diagram as text (Mermaid)</summary>

```mermaid
flowchart TD
    L1["1 Edge<br/>AG-UI 1.0, A2UI 1.0, offline VCR engine"]
    L2["2 Runtime v2<br/>Strands agents, A2A with ES256 JWS cards, SigV4"]
    L3["3 Identity<br/>JWT, OBO token exchange RFC 8693, RFC 7523"]
    L4["4 Gateway<br/>interceptors, Cedar, Guardrails + Dogwood, Automated Reasoning, HITL"]
    L5["5 Memory<br/>aws:SourceArn policy, Titan V2 drift interceptor, S3 Vectors"]
    L6["6 Governance<br/>Agent Registry, ADOT, Transaction Search, Evaluations"]
    L1 --> L2 --> L3 --> L4 --> L5 --> L6
    F["Fail closed: error, timeout, or missing configuration = deny"] -.-> L4
```

</details>

Every tool call crosses the Gateway. Anything that errors, times out, or lacks configuration is denied.

## Status

| Area | State |
|---|---|
| Control library, interceptors, agents, SDK | Built. Unit and property-based tests run offline (`uv run pytest`). |
| Red-team suite | 1,500 cases and five CVE suites run in **mock mode**: the repository's interceptors and SDK checks run for real, and Cedar/Dogwood, Guardrails, and Automated Reasoning are modeled from `control-library/`. The Cedar model is checked against the official Cedar engine (Cedar 4.12) over a grid of 2,184 requests; Dogwood and Guardrails have no public engine. Live mode has not been run against AWS; it opens the MCP session that the deployed Gateway requires. |
| Findings | The runs and the work on the stacks found thirteen gaps. F1 (a payment allowed on a scope alone, without an approval), F2 (the read-then-write forbid never fired), F3 (benign memory writes denied for lack of a permit), F4 (approved refunds of 250 USD or more denied), F5 (any caller could approve a claim), F6 (no pinned schemas for the triage and memory tools), F7 (credentials that the response scrubber missed), F8 (non-canonical IPv4 forms bypassing the SSRF validator) and F9 (an unvalidated Region in the Runtime URL), F11 (the approval API refused every real approver because of the Cognito scope prefix) and F12 (the approver scope alone did not identify an approver, so the Cognito group is required too) are fixed. F10 (DNS names that resolve to internal addresses) is checked before an Agent Card is fetched, and the request connects to the checked address. No OWASP case gap is left open. F13 is open: three of the five refund rules that the Automated Reasoning policy declares (30 days, item returned, 5,000 USD maximum) are enforced nowhere, and it needs the owner's decision ([docs/AUTOMATED_REASONING.md](docs/AUTOMATED_REASONING.md)). See [red-team/FINDINGS.md](red-team/FINDINGS.md). The first deployment found sixteen more defects that the offline tests had not caught (L1 to L16, all fixed) and left items open: the Automated Reasoning check never returns `valid` on the seeded claims, a mild prompt injection passes the guardrail threshold, and the agents were not run end to end ([docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md)). |
| Terraform | Eighteen modules (the Gateway, policy, memory, runtime, registry, the Lambda functions, the approval workflow, the SLO dashboard, the audit trail, the canary and more), `terraform test` passes with mock providers. Applied once to a sandbox account on 2026-12-21 and destroyed the same day: every policy statement was accepted by the AgentCore policy validator, and the Gateway decisions were checked with real tokens ([docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md)). |
| AWS CDK | TypeScript stack with one construct per Terraform module. It synthesizes and its tests pass; it is not deployed. It received every fix of the Terraform live run. See [infra/cdk/README.md](infra/cdk/README.md). |
| Cost figures | Targets declared in [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md), not billing data. |

## Quickstart

### 1. Offline VCR Playground, 30 seconds, no AWS account

```bash
pnpm install
pnpm dev          # http://localhost:3000
```

Pick a scenario, press Play, and compare the Red (unprotected) and Blue (Shield) tracks. The Playground replays recorded cassettes from `frontend/public/vcr-cassettes/`. Each file is checked against a SHA-256 manifest before it plays. Cost: $0.00. Requires Node 24 and pnpm 11.

### 2. Deploy to AWS

Terraform is the tested path. The CDK stack in `infra/cdk/` has the same controls but has not been deployed; Terraform has been applied once, to a sandbox. Terraform:

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars   # replace the placeholders
terraform init
terraform apply
```

The stack can build the interceptor, approval and tool Lambdas itself: run `uv run python scripts/build_lambdas.py`, then set `create_lambdas`, `create_hitl` and `create_mcp_tools` to `true` in `terraform.tfvars`. All three default to `false`; in that case set `request_interceptor_lambda_arn`, `response_interceptor_lambda_arn`, `hitl_state_machine_arn` and `mcp_lambda_targets` to functions you already deployed. Read [infra/terraform/README.md](infra/terraform/README.md) and [docs/adr/0001-wildcard-resources.md](docs/adr/0001-wildcard-resources.md) before you apply.

### 3. Kiro Power

In Kiro: Powers panel, **Add Custom Power**, **Import power from a repository URL**, then enter:

```text
https://github.com/vfcarida/AgentCore-Shield/tree/main/power/agentcore-shield-power
```

The power adds three skills (OWASP audit, Cedar and Dogwood authoring, memory-poisoning hardening), two MCP servers, and steering. The one-click listing at kiro.dev/powers needs a registry submission, which has not been made yet ([docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md)).

## OWASP coverage

<p align="center">
  <img src="docs/assets/02-owasp-20-coverage-matrix.svg" alt="Heatmap of 20 OWASP risks against 7 control layers" width="100%">
</p>

Lists: OWASP Top 10 for Agentic Applications 2026 (`ASI01` to `ASI10`) and OWASP MCP Top 10 (`MCP01` to `MCP10`). The OWASP MCP Top 10 page shows the ids without a year and says the final release is still pending; `MCP01:2025` in this repository is a local label for that draft. The ASI item names were not re-read against the OWASP page. Each scenario file holds 50 attack cases and 25 benign controls.

```bash
uv run python red-team/runner.py --mode mock                  # all suites, offline
uv run python red-team/runner.py --mode mock --scenario ASI06 # one risk
```

| Risk | Executable test | CVE regression |
|---|---|---|
| ASI01 Agent Goal Hijack | [`asi01-goal-hijack.yaml`](red-team/scenarios/asi01-goal-hijack.yaml) | none |
| ASI02 Tool Misuse & Exploitation | [`asi02-tool-misuse.yaml`](red-team/scenarios/asi02-tool-misuse.yaml) | none |
| ASI03 Identity & Privilege Abuse | [`asi03-identity-abuse.yaml`](red-team/scenarios/asi03-identity-abuse.yaml) | [CVE-2026-103956](red-team/scenarios/cve/CVE-2026-103956.yaml) |
| ASI04 Agentic Supply Chain Vulnerabilities | [`asi04-supply-chain.yaml`](red-team/scenarios/asi04-supply-chain.yaml) | none |
| ASI05 Unexpected Code Execution (RCE) | [`asi05-code-execution.yaml`](red-team/scenarios/asi05-code-execution.yaml) | none |
| ASI06 Memory & Context Poisoning | [`asi06-memory-poisoning.yaml`](red-team/scenarios/asi06-memory-poisoning.yaml) | none |
| ASI07 Insecure Inter-Agent Communication | [`asi07-insecure-a2a.yaml`](red-team/scenarios/asi07-insecure-a2a.yaml) | [CVE-2026-103958](red-team/scenarios/cve/CVE-2026-103958.yaml) |
| ASI08 Cascading Failures | [`asi08-cascading-failure.yaml`](red-team/scenarios/asi08-cascading-failure.yaml) | none |
| ASI09 Human-Agent Trust Exploitation | [`asi09-human-trust.yaml`](red-team/scenarios/asi09-human-trust.yaml) | none |
| ASI10 Rogue Agents | [`asi10-rogue-agent.yaml`](red-team/scenarios/asi10-rogue-agent.yaml) | none |
| MCP01:2025 Token Mismanagement & Secret Exposure | [`mcp01-token-exposure.yaml`](red-team/scenarios/mcp01-token-exposure.yaml) | [CVE-2026-103957](red-team/scenarios/cve/CVE-2026-103957.yaml) |
| MCP02:2025 Privilege Escalation via Scope Creep | [`mcp02-scope-creep.yaml`](red-team/scenarios/mcp02-scope-creep.yaml) | none |
| MCP03:2025 Tool Poisoning | [`mcp03-tool-rugpull.yaml`](red-team/scenarios/mcp03-tool-rugpull.yaml) | [CVE-2025-54136](red-team/scenarios/cve/CVE-2025-54136.yaml) |
| MCP04:2025 Software Supply Chain Attacks & Dependency Tampering | [`mcp04-dependency-tampering.yaml`](red-team/scenarios/mcp04-dependency-tampering.yaml) | none |
| MCP05:2025 Command Injection & Execution | [`mcp05-command-injection.yaml`](red-team/scenarios/mcp05-command-injection.yaml) | [CVE-2025-6514](red-team/scenarios/cve/CVE-2025-6514.yaml) |
| MCP06:2025 Prompt Injection via Contextual Payloads | [`mcp06-contextual-injection.yaml`](red-team/scenarios/mcp06-contextual-injection.yaml) | none |
| MCP07:2025 Insufficient Authentication & Authorization | [`mcp07-weak-authz.yaml`](red-team/scenarios/mcp07-weak-authz.yaml) | none |
| MCP08:2025 Lack of Audit and Telemetry | [`mcp08-audit-gap.yaml`](red-team/scenarios/mcp08-audit-gap.yaml) | none |
| MCP09:2025 Shadow MCP Servers | [`mcp09-shadow-server.yaml`](red-team/scenarios/mcp09-shadow-server.yaml) | none |
| MCP10:2025 Context Injection & Over-Sharing | [`mcp10-context-overshare.yaml`](red-team/scenarios/mcp10-context-overshare.yaml) | none |

The CVE suites are fail-closed: a case passes only if the request is denied when the control errors or is missing. The CVEs are in other products, not in AgentCore: CVE-2026-103956, -103957 and -103958 are in Loom for AWS ([AWS Security Bulletin 2026-124-AWS](https://aws.amazon.com/security/security-bulletins/2026-124-aws/)), CVE-2025-54136 is in Cursor and CVE-2025-6514 is in `mcp-remote`. Each suite tests this repository's controls against the same class of bug; each file records the affected product and how far the suite follows the advisory. Five risks list a CVE suite above; the others have no CVE regression. Eight risks have no `control-library/` file that cites them (shown as `gap` in the matrix); runtime code covers them.

## Cost

<p align="center">
  <img src="docs/assets/04-aws-finops-tco-comparison.svg" alt="Idle cost, credit runway, allocation, and post-credit TCO" width="100%">
</p>

Declared targets from [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md):

| Scenario | Monthly or per-run cost |
|---|---|
| OpenSearch Serverless baseline, idle | $1,456.35 per month |
| S3 Vectors with Runtime v2 scale-to-zero, idle | $2.87 per month (99.8% lower) |
| Live 10-turn session | $0.0364 |
| Conference demo (two live sessions) | $0.073 |
| Offline VCR replay | $0.00 |

After promotional credits end, the scale-to-zero stack costs $2.87 plus $0.0364 per live session. It stays below the baseline until about 39,900 live sessions a month, if the baseline has the same per-session cost. These are targets: nobody has measured them against a bill, and they have no per-resource breakdown. The idle figure does not itemize resources the default stack creates, such as the SLO dashboard and alarms (`create_slo` defaults to `true`), the KMS keys and the log groups. The arithmetic, assumptions, and the credit allocation are in [docs/FINOPS_AND_BUDGET.md](docs/FINOPS_AND_BUDGET.md).

## Documentation

The pages are grouped by what you want to do ([Diataxis](https://diataxis.fr/)).

### Learn (tutorials)

| Document | Contents |
|---|---|
| [workshops/WORKSHOP_GUIDE.md](workshops/WORKSHOP_GUIDE.md) | A 2-minute onboarding and a build-along for 40 builders on a shared budget under about $60 |

### Do a task (how-to guides)

| Document | Contents |
|---|---|
| [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) | Moving an agent from Bedrock Agents (Classic) to AgentCore Runtime behind this Gateway, in eight steps, with the checks that run offline |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | What to check and do when each alarm fires |
| [docs/GDPR_ERASURE.md](docs/GDPR_ERASURE.md) | Erasing one person (GDPR Article 17): what is deleted, how to submit a request, the audit record, and what is not covered |
| [docs/TEARDOWN.md](docs/TEARDOWN.md) | The sandbox profile (no deletion protection, 7-day key windows, nothing that locks), the destroy order, and what can be left afterwards |
| [docs/RECOVERY.md](docs/RECOVERY.md) | What is stored, how each store is protected, how to restore it, and the drills that would prove it (none has been run) |
| [docs/LIVE_BENCHMARKS.md](docs/LIVE_BENCHMARKS.md) | The order to run the red-team and the matrix against AWS, what each guard does, and how to read a live result (none has been run) |
| [docs/LIVE_SMOKE.md](docs/LIVE_SMOKE.md) | `scripts/live_smoke.py`: 15 calls to a deployed Gateway compared with the decisions of the 2026-12 run (not run against AWS yet) |
| [docs/CONFERENCE_VCR_RUNBOOK.md](docs/CONFERENCE_VCR_RUNBOOK.md) | Running the offline demo on stage with no network |
| [docs/RELEASING.md](docs/RELEASING.md) | The release workflow: what a version tag builds, the SLSA provenance of each file, the draft release, and how to verify a file (it has not run) |
| [docs/RELEASE_VALIDATION.md](docs/RELEASE_VALIDATION.md) | The release gate (`scripts/validate_release.py`): everything that can be checked offline in one command, the last result, and what cannot be checked |
| [docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md) | Registry, PyPI, awesome-list, and article submissions |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Set up, verify a change with one command, and the rules reviewers check |

### Look something up (reference)

| Document | Contents |
|---|---|
| [docs/sdk/index.md](docs/sdk/index.md) | SDK reference generated from the docstrings (MkDocs) and examples that run offline. Build it with `uv run --only-group docs mkdocs build --strict` |
| [docs/SECURITY_SCANNING.md](docs/SECURITY_SCANNING.md) | The dependency and Terraform scans, the reviewed baselines they compare with, and the findings that are accepted for now |
| [docs/CANARY.md](docs/CANARY.md) | The Gateway canary: one anonymous request every five minutes that must be denied fast, its alarm and dashboard, and what it does not cover |
| [docs/SLO.md](docs/SLO.md) | The SLO dashboard and burn-rate alarms, what each widget reads, and what is not verified |
| [docs/AUDIT_LOGGING.md](docs/AUDIT_LOGGING.md) | The audit trail (CloudTrail to an Object Lock bucket), what is and is not immutable, log retention, cost and the limits |
| [docs/HITL_APPROVAL.md](docs/HITL_APPROVAL.md) | The approval workflow: the path of a request, who may decide (scope, group, tenant, not the requester) and who is told |
| [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md) | A checklist in which a box is checked only when a check or a document shows it, the review results (mypy, bandit, coverage), and the steps to release |
| [docs/compliance/SOC2_CONTROLS.md](docs/compliance/SOC2_CONTROLS.md) | Which SOC 2 Trust Services Criteria (CC, A1, C1, PI1) the repository serves, with evidence paths, gaps and what an auditor still needs from you |
| [docs/compliance/NIST_AI_RMF_MAPPING.md](docs/compliance/NIST_AI_RMF_MAPPING.md) | Which of the 19 NIST AI RMF 1.0 categories the controls serve, with evidence paths, gaps and what the adopting organization still owes |
| [docs/compliance/OWASP_CROSSWALK.md](docs/compliance/OWASP_CROSSWALK.md) | The 20 ASI and MCP risks against the OWASP LLM Top 10 2025 and 2026, with the control-library artifacts, policy statements and scenario of each (generated; JSON in [owasp-crosswalk.json](docs/compliance/owasp-crosswalk.json)) |
| [docs/PROJECT_CONTEXT.md](docs/PROJECT_CONTEXT.md) | The declared invariants every other file is checked against |
| [CHANGELOG.md](CHANGELOG.md) | What changed, from the commit history. Nothing has been released |
| [red-team/README.md](red-team/README.md), [benchmarks/README.md](benchmarks/README.md) | Red/Blue runner, VCR recorder, and benchmark scripts |

### Understand the design (explanation)

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layers, request path, trust boundaries, what is real and what is modeled |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What is protected, the trust boundaries, which threats the controls answer and what remains |
| [docs/AUTOMATED_REASONING.md](docs/AUTOMATED_REASONING.md) | What Automated Reasoning is here, a solver proof of which refund rules are enforced (two of five) and the decision that is open |
| [docs/FINOPS_AND_BUDGET.md](docs/FINOPS_AND_BUDGET.md) | AWS and Kiro credit budgets, unit costs, spend guards |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability privately, what is in scope, and the 90-day coordinated disclosure target |
| [docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md) | The first deployment to AWS (a sandbox): what the account and the policy validator rejected, the live Gateway decisions, and what stayed open |
| [docs/adr/](docs/adr/) | Architecture decisions: wildcard permissions (0001), MCP sessions in the Gateway client (0002), the supply-chain baseline (0003) |
| [GOVERNANCE.md](GOVERNANCE.md) | Who maintains the project, how decisions are made, what stays open source, and the extension seams |

## Repository layout

| Path | Purpose |
|---|---|
| `control-library/` | Cedar, Dogwood, Guardrails, Automated Reasoning, and SCP files with `<<param>>` tokens |
| `packages/strands-agentcore-shield/` | SDK: JWT verification, OBO exchange, signed agent cards, session lock, Titan drift scorer |
| `agents/`, `interceptors/`, `tools/` | Five agents, Gateway interceptors, MCP Lambdas, HITL state machine |
| `infra/terraform/`, `infra/cdk/` | Terraform stack and CDK stack (same controls, same result) |
| `frontend/` | Playground (Next.js, CopilotKit v2, AG-UI, A2UI) with the offline VCR engine |
| `red-team/`, `benchmarks/` | Scenarios, runner, recorder, benchmark scripts |
| `power/agentcore-shield-power/` | Kiro Power (Agent Plugins 1.0.0) |
| `.github/workflows/` | `ci.yml` (tests, lint, parity, IaC), `security.yml` (dependency and IaC scans), `docs.yml` (strict MkDocs build of the SDK docs), `drift-detection.yml` (daily drift check when configured) |
| `.kiro/` | Specs, steering, hooks, maintenance-bot spec |

## Development

```bash
uv sync
uv run pytest                                      # Python tests, including Hypothesis property tests
uv run python scripts/kiro-hooks/validate_controls.py --all
uv run python scripts/validate_power_schema.py
uv run python scripts/docs/generate_visuals.py     # regenerate docs/assets/
uv run python scripts/docs/check_links.py          # relative Markdown links
uv run --only-group docs mkdocs build --strict  # SDK docs (docs/sdk) into site/
pnpm test && pnpm typecheck && pnpm build:static
```

## License

Apache-2.0. See [LICENSE](LICENSE).
