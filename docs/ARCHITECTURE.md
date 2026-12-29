# Architecture

This document describes how AgentCore Shield is put together and where each control sits. [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) holds the declared invariants (versions, CVE list, cost targets). If the two disagree, PROJECT_CONTEXT.md wins.

<p align="center">
  <img src="assets/01-zero-trust-architecture.svg" alt="Six-layer defense in depth" width="100%">
</p>

## Principles

1. **One path to tools.** Agents reach tools only through AgentCore Gateway. Memory, registry, and tool back ends accept calls only from the Gateway's role.
2. **Fail closed.** If an authorizer, policy engine, interceptor, or scorer errors, times out, or is not configured, the request is denied. There is no fallback to an anonymous, default, or admin identity.
3. **Deterministic checks first.** Policy, schema pins, namespace checks, and signature checks decide the outcome. A model's judgment is an extra signal, never the only one.
4. **No secrets in the repository.** Fixtures use markers. Logs carry identifiers and hashes, not tokens or raw prompts.

## Layers

| # | Layer | What it does | Where |
|---|---|---|---|
| 1 | Edge | Next.js Playground. Streams AG-UI 1.0 events and renders A2UI 1.0 surfaces with server-side data binding (the `themeprimaryColor` key is never used). Replays recorded cassettes offline. | `frontend/` |
| 2 | Runtime | AgentCore Runtime v2 (`platformVersion: V2`, `linux/arm64`). Five Strands agents: supervisor (AG-UI), triage, policy-auditor, memory-forensics, action-executor (A2A). Agent cards are ES256 JWS-signed; agents call each other with a delegated token. Large configuration lives in SSM Parameter Store and loads at start-up, because of the 4 KB environment limit. | `agents/`, `packages/strands-agentcore-shield/` |
| 3 | Identity | A JWT from the identity provider is verified (issuer, audience, key set). The agent exchanges it for a narrower token with on-behalf-of exchange (RFC 8693, JWT bearer assertion RFC 7523). Missing configuration denies. | `packages/strands-agentcore-shield/` |
| 4 | Gateway | REQUEST and RESPONSE interceptors, then the policy engine in `ENFORCE` mode: Cedar (`definition.cedar`), Guardrails and Dogwood temporal rules (`definition.policy`), Automated Reasoning, and a Step Functions human approval for high-value disbursements. | `control-library/`, `interceptors/`, `tools/` |
| 5 | Memory | AgentCore episodic memory with a namespace per actor (`/actors/{actorId}/`). The resource policy denies every principal except the Gateway role. A Titan Text Embeddings V2 interceptor scores each write. S3 Vectors holds embeddings (ENHANCED, 1024 dimensions, cosine). | `interceptors/memory-poisoning-guard/`, `infra/terraform/modules/memory-s3vectors/` |
| 6 | Governance | AWS Agent Registry with manual approval, ADOT traces to CloudWatch Transaction Search, and AgentCore Evaluations (`Builtin.TrajectoryExactOrderMatch`). | `tools/registry-publisher/`, `infra/terraform/modules/registry-obs/` |

## One request, step by step

1. The Playground (or another client) calls the supervisor with a user token.
2. The Runtime verifies the token. A missing or invalid configuration returns 401.
3. The supervisor delegates to a specialist agent over A2A. The callee verifies the caller's signed agent card.
4. The specialist calls a tool through the Gateway with the exchanged token.
5. The Gateway runs the REQUEST chain: the schema-pin guard compares the tool definition with its pinned hash (a mismatch is a rug pull and is blocked; a definition is scanned for poisoning before it is pinned, see `mcp_schema_pin_guard/description_scan.py`), then the memory guard scores memory writes.
6. The policy engine evaluates every policy. Default is deny. A `forbid` wins over any `permit`.
7. Allowed calls reach the tool Lambda. The RESPONSE chain removes secrets and personal data from the result. Guardrails can suppress output.
8. Large refunds stop at a human approval step. A disbursement needs the `finance:disburse` scope (a forbid denies it without) and an approval recorded for the same claim in the last hour (the only permit for that action).
9. Every denial writes a structured log record with identifiers and hashes.

## Fail-closed behavior

| Failure | Result |
|---|---|
| Identity provider configuration absent or invalid | Request denied (CVE-2026-103956 suite) |
| Schema pin store unreachable, or tool has no pinned definition | HTTP 503, request not forwarded |
| Titan scoring fails, or score is 60 or more | Memory write denied. 35 to below 60 is quarantined. |
| Policy engine unreachable | Request denied |
| Response scrubber raises | Response is not returned |
| A URL argument points at a loopback, link-local, or private address | Rejected before any fetch (CVE-2026-103958 suite). Addresses are read in every notation (decimal, hex, octal, shorthand, trailing dot, IPv6, IPv4-mapped). A DNS name that resolves to such an address is caught by `resolve_and_check`, which Agent Card fetches call: [FINDINGS.md](../red-team/FINDINGS.md), F10. |

## Concurrency

The Runtime answers HTTP 409 with JSON-RPC code `-32054` when a second call hits a busy session. Each session is guarded by one lock, and session IDs are derived from actor and conversation, so a retry maps to the same session. A session ID is at least 33 characters. `/ping` never changes state.

## Traces

ADOT exports the agents' traces. Strands emits the GenAI spans: `invoke_agent <agent>`, `chat` (one per model call,
with `gen_ai.request.model` and `gen_ai.usage.*` tokens) and `execute_tool <tool>` (`gen_ai.tool.name`,
`gen_ai.tool.call.id`); every hop carries `session.id` baggage (`strands_agentcore_shield/trace_context.py`).
The images pin `OTEL_SEMCONV_STABILITY_OPT_IN=gen_ai_latest_experimental,gen_ai_unredacted_attributes=`: the current
GenAI conventions (`gen_ai.provider.name`), and redaction of every content attribute. Strands 1.68 records prompts,
system instructions, model output and tool arguments and results in clear text without that token, so each entry
point also calls `ensure_genai_redaction()` before it builds an agent. `test_genai_spans.py` runs a real Strands agent
against an in-memory exporter and checks the span names, the attributes and that no content reaches a span. Not
verified against AWS: the spans as CloudWatch stores them.

## Control layers versus architecture layers

The [OWASP coverage matrix](assets/02-owasp-20-coverage-matrix.svg) uses seven control layers, which group the checks that actually stop test cases: identity and transport, the policy engine, guardrails and output scrubbing, Automated Reasoning, interceptors and input validation, memory defense, and organization policy with fail-closed handling. They cut across the six architecture layers above. Each share in the matrix is the fraction of a risk's 50 attack cases whose recorded verdict engages that layer.

## Infrastructure as code

`control-library/` is the single source of control content. Parameters appear as `<<param>>` tokens declared in `control-library/catalog.yaml`, and `infra/terraform/modules/control-renderer` substitutes them with the same rules as `control-library/renderer.py`. `hashicorp/aws >= 6.68.0` lacks `definition.policy`, so those policies use `hashicorp/awscc` (hashicorp/aws#48648). The CDK stack in `infra/cdk/` renders the same files with the same rules (`lib/control-renderer.ts`), and `infra/terraform/verify_parity.py --stack cdk` checks that every artifact and parameter is used there. Neither stack has been deployed.

## What is real and what is modeled

| Component | Offline red-team run |
|---|---|
| Request chain, schema-pin guard, memory guard, response scrubber | Real code |
| JWT verification, agent card signing, SSRF validator, session lock, drift scorer | Real code |
| Cedar and Dogwood engine | Modeled (forbid wins, union of permits, default deny) over the actual policy statements |
| Bedrock Guardrails prompt-attack score | Modeled: a labeled score compared with the threshold in the policy file |
| Automated Reasoning | An evaluator over `refund-compliance-rules.json` |
| Titan embeddings | A hashing stand-in, not Titan |
| Anything on AWS | Not exercised |

## Known gaps

The red-team runs and the work on the stacks found thirteen gaps ([FINDINGS.md](../red-team/FINDINGS.md)); F1 (a payment allowed on a scope alone), F2 (the read-then-write forbid never fired), F3 (memory writes had no permit), F4 (approved refunds of 250 USD or more had no permit), F5 (any caller could approve a claim), F6 (the triage and memory tools had no pinned schema files), F7 (credentials the response scrubber missed), F8 (non-canonical IPv4 forms passing the SSRF validator) F9 (the Runtime URL accepted any Region text), F11 (the approval API refused every real approver because of the Cognito scope prefix) and F12 (the approver scope alone did not identify an approver, so the Cognito group is required too) are fixed. Agent Card fetches check the host and connect to the checked address (F10), so DNS rebinding does not apply to them; egress filtering is still advised. F13 is open: three refund rules of the Automated Reasoning policy (30 days, item returned, 5,000 USD maximum) are enforced nowhere ([AUTOMATED_REASONING.md](AUTOMATED_REASONING.md)). The first deployment, to a sandbox ([LIVE_RUN_2026-12.md](LIVE_RUN_2026-12.md)), found sixteen more defects that the offline tests missed (L1 to L16, all fixed): among them the MCP session the Gateway requires, the tenant claim missing from Cognito tokens, and nine policy statements the AgentCore validator refused. Other open items: the Step Functions approval flow has not run against a live Gateway; the memory guard's handling of the Gateway's HTTP payload shape is unconfirmed against a live Gateway, and the memory resource policy uses `bedrock-agentcore:*` for the Gateway role, which needs an owner's decision under [ADR 0001](adr/0001-wildcard-resources.md).
