# AgentCore Shield: Project Context

Single source of architectural truth. If code, specs, or steering disagree with this file, this file wins until it is amended through an ADR in `docs/adr/`.

License: Apache-2.0. All code, comments, specs, and docs are in English.

> Note: version numbers, CVE identifiers, and product behaviors below are the project's declared invariants. Re-verify them against primary sources before each release (see `.kiro/steering/90-release-hero-checklist.md`).

## 1. Stack

| Area | Invariant |
|---|---|
| Agent framework | Strands Agents SDK |
| Runtime | Amazon Bedrock AgentCore Runtime v2, `platformVersion: V2`, `linux/arm64`, MMDSv2. The 4KB environment variable limit is handled by an SSM Parameter Store warmup: large config lives in SSM and is loaded at startup. |
| Gateway | REQUEST and RESPONSE interceptors, v1.0. No client path may bypass the Gateway. |
| Memory | Episodic strategy. `namespaceTemplates` use leading and trailing slashes (for example `/actors/{actorId}/`). |
| Identity | On-behalf-of token exchange per RFC 8693, with JWT bearer assertions per RFC 7523. |
| Policy | Cedar in `definition.cedar`. Guardrails/Dogwood in `definition.policy`. Both run in `ENFORCE` mode with `FAIL_ON_ANY_FINDINGS`, except the statement `mcp-input-forbid-prompt-injection` in `control-library/guardrails/`, which uses `IGNORE_ALL_FINDINGS` (the service refuses a guardrail forbid under `FAIL_ON_ANY_FINDINGS`; see `docs/LIVE_RUN_2026-12.md`). |
| Registry | AWS Agent Registry |
| Content safety | Amazon Bedrock Guardrails plus Automated Reasoning |
| Human in the loop | Step Functions task with `connectorId: "states"` and a pinned `stateMachineArn` |
| Vector store | Amazon S3 Vectors, `ENHANCED`, 1024 dimensions, cosine distance, `float32` |
| Observability | ADOT `aws-opentelemetry-distro~=0.24.0`, CloudWatch Transaction Search with 1% free indexing, AgentCore Evaluations |

## 2. Security baseline

All 20 risks have a scenario file in `red-team/scenarios/` and a VCR cassette. Twelve have a `control-library/` file that cites them; the other eight are covered by runtime code (interceptors, SDK, tools) and show as `gap` in the README coverage matrix.

- OWASP Top 10 for Agentic Applications 2026: `ASI01` to `ASI10`. The item names were not re-read against the OWASP page.
- OWASP MCP Top 10: `MCP01` to `MCP10`. The OWASP page shows no year suffix and says the final release is pending; `MCP01:2025` is this repository's label for that draft.

Mandatory fail-closed regression tests, one per CVE. Each test must prove the request is denied when the control fails or is unreachable.

None of these CVEs is in AgentCore or in this repository. Each suite tests this repository's controls against the class of bug the CVE describes. The three 2026 CVEs are in Loom for AWS ([AWS Security Bulletin 2026-124-AWS](https://aws.amazon.com/security/security-bulletins/2026-124-aws/)).

| CVE | Affects | Behavior the suite tests |
|---|---|---|
| `CVE-2026-103956` | Loom for AWS | Fail closed without an identity provider |
| `CVE-2026-103957` | Loom for AWS | No token or secret leaves the system (partial: the upstream bug is OAuth2 discovery sending secrets to a third party; this repository has no discovery client) |
| `CVE-2026-103958` | Loom for AWS | SSRF to internal and metadata addresses |
| `CVE-2025-54136` | Cursor | Tool definition changed after approval (MCPoison) |
| `CVE-2025-6514` | mcp-remote | Shell syntax in server-supplied OAuth URLs |

## 3. Playground

- Next.js, CopilotKit v2, AG-UI 1.0, A2UI 1.0.
- A2UI uses server-side data binding. The `themeprimaryColor` key is never used.
- Offline VCR Engine replays recorded cassettes for all 20 OWASP scenarios at $0.00. Cassettes live in `frontend/public/vcr-cassettes/`.

## 4. Dual IaC parity

`control-library/` is IaC-agnostic. Parameters appear as `<<param>>` sentinel tokens and are declared in `control-library/catalog.yaml`. CDK and Terraform substitute them identically.

| | AWS CDK (TypeScript) | Terraform (HCL) |
|---|---|---|
| Version | `aws-cdk-lib >= 2.278.0` | `hashicorp/aws >= 6.68.0` |
| Delivery policy | `manageDeliveryResourcePolicy: false` | n/a |
| `definition.policy` | native construct | `hashicorp/awscc`, because of hashicorp/aws#48648 |
| Session limit | n/a | `max_lifetime = 28800` |

## 5. Kiro Power

Located in `power/agentcore-shield-power/`.

- Agent Plugins v1.0.0 `plugin.json` with strict schema and no unknown keys.
- `mcp.json` uses stdio transport only.
- 3 skills.
- Steering under `dev.kiro/steering/`.

## 6. FinOps targets

| Scenario | Target |
|---|---|
| Idle, scale-to-zero | $2.87/month |
| Baseline with OpenSearch Serverless | $1,456.35/month |
| Live 10-turn session | $0.0364 |
| Offline VCR session | $0.00 |

These are declared targets, not measurements, and they have no per-resource breakdown. Resources the default stack creates (for example the SLO dashboard and alarms) are not itemized in the idle figure.

## Repository map

| Path | Purpose |
|---|---|
| `.kiro/` | Specs, steering, hooks, agents |
| `control-library/` | Cedar, Dogwood, Guardrails, Automated Reasoning, IAM SCP controls |
| `agents/` | Supervisor (AG-UI) and A2A agents |
| `interceptors/` | Gateway interceptors |
| `tools/` | MCP Lambdas, Step Functions, registry publisher |
| `packages/` | Python packages (uv workspace) |
| `frontend/` | Playground |
| `infra/` | CDK and Terraform |
| `red-team/` | Scenarios, evaluators, property-based tests |
| `benchmarks/` | Datasets and reports |
| `power/` | Kiro Power |
| `docs/`, `workshops/`, `scripts/` | Documentation and tooling |
