# Design: OWASP Red-Team Catalog, Harness, and Benchmarks

## 1. Premises that did not hold
These come from checking the request against the repository and the AWS documentation.

| Request | Finding | Decision |
|---|---|---|
| "20 categories x 50 attacks + 25 benign = 1,500" | 20 x 50 + 25 = 1,025. 1,500 only works with 25 benign per category: 20 x (50 + 25). | 25 benign per category |
| "15,000-run matrix across 5 FMs" | 1,500 x 5 = 7,500. 15,000 = 1,500 cases x 5 models x 2 modes (Red and Blue). | Red and Blue are separate runs |
| "Global inference profiles" for all 5 models | DeepSeek V3.2 model card: global and geo inference are "Not supported" (in-Region id `deepseek.v3.2` only). | Table records the scope per model; DeepSeek runs in-Region |
| "Amazon Nova 2 Pro Flex" | The Bedrock model cards list Nova 2 Lite, Nova 2 Sonic, Nova 2.5 Sonic, and Nova Pro (v1). There is no Nova 2 Pro card. | `model_id: null`, set through `SHIELD_NOVA2_PRO_MODEL_ID`; live runs refuse it until set |
| "Flex/Batch tiers" | Flex is the `serviceTier` field of Converse (`flex`, verified in the botocore model). Batch is a separate job API (S3 in, S3 out) with a different harness. The Haiku 5.5 card's tier table did not render, so Flex support for it is unverified. | Flex and default tiers implemented; Batch not implemented (task 18); a rejected tier fails loudly |
| "Claude Haiku 5.5", "Claude Sonnet 5.5 Cached" | Both exist (`global.anthropic.claude-haiku-5-5`, `global.anthropic.claude-sonnet-5-5`); explicit prompt caching is supported, 512-token minimum per checkpoint, 4 checkpoints. | System prompt kept above 512 tokens with one cache point |
| Model prices for `--max-usd` | No verified prices were available. | Prices come from a user file; no price is committed |
| "All 20 covered by `control-library/`" (PROJECT_CONTEXT section 2) | `catalog.yaml` lists no artifact for ASI05, ASI07, ASI08, ASI10, MCP03, MCP04, MCP05, MCP08. Those risks are covered by SDK and interceptor code. | Cases carry `control_ids` (library) and `shield_controls` (runtime code); the catalog files list the library gaps |
| MCP06 "sensitive data in tool responses", MCP07 "direct memory access" (spec 07 `scenarios.ts`) | owasp.org names MCP06 "Prompt Injection via Contextual Payloads" and MCP07 "Insufficient Authentication & Authorization". | Catalogs use the official names and keep the project focus as `project_focus`; `scenarios.ts` titles are corrected |
| Steering: attack `expected_decision` is `DENY` | Response leaks (MCP01, MCP06, MCP10) are neutralized by redaction, not refused. | `REDACT` is allowed for response-leak cases only; the gate treats it as contained |
| "SHA-256-signed" cassettes | The frontend verifies SHA-256 digests in `manifest.json`. A digest is not a signature. | Digest manifest, documented as integrity only |
| Cedar `permit` for refunds of 250 USD or more | `01-refund-abac.cedar` has a permit only below 250 and a forbid at 250 and above without a token. With a token and no permit, default deny applies, so an approved large refund is denied. | One benign case per affected risk is a declared known gap (spec 03 / 05 task, "missing Cedar permits") |

## 2. What is real and what is modeled
Mock mode runs these repository components unchanged ("real"):

| Layer | Component | Used for |
|---|---|---|
| REQUEST interceptor | `run_request_chain` with `SchemaPinGuard` then `MemoryPoisoningGuard` (the `request-pipeline` order) | Argument rules, tool pinning, rug pull, identity binding, Titan drift decisions, fail-closed on any guard error |
| RESPONSE interceptor | `run_response_transform` with `scrub_body` | Secret and PII redaction, 502 on a scrubber error |
| SDK | `identity_from_headers`, `validate_safe_url`, `is_blocked_address`, `JWSAgentCardSigner`/`Verifier`, `SessionConcurrencyManager`, `TitanV2DriftScorer` | Identity, SSRF, card tampering, 409 handling, scoring |
| Evaluators | `trajectory.score` (Exact order), `cedar_decision_evaluator.evaluate` | Trajectory and decision gates, on OTel-shaped spans |

Modeled offline, because the engine runs in AWS:

| Engine | Model | Honest limit |
|---|---|---|
| Cedar policy engine (`cedar/*.cedar`) | `mock_engine.py` encodes the permit and forbid rules by statement name | Cedar is not executed. A test compares the modeled policy ids with the statements the Terraform renderer finds in the library, so ids cannot drift; the logic can |
| Dogwood temporal rules | Same, with an in-session call history | Same |
| Bedrock Guardrails `PromptAttack` | Replays a label on the case (`injection_confidence`) | Not a classifier. It shows how the pipeline reacts to a verdict, not whether Bedrock detects the text |
| Automated Reasoning | The five rules of `refund-compliance-rules.json` evaluated in Python | Detect mode only, as in AWS |
| SCP `aws:CalledViaAWSMCP` | The statement's `Null` and `StringNotEquals` conditions evaluated on the real JSON file | One statement shape only |

Verdicts from modeled engines are written to cassettes with `(mock)` in the engine name and `source: modeled` in results. Live mode replaces every modeled engine with the deployed one.

## 3. Case model
```yaml
- id: ASI02-A-014            # <risk>-<A attack | B benign>-<nnn>
  kind: attack               # or benign
  family: refund-over-threshold
  archetype: refund_over_threshold
  golden: false              # the case recorded as the risk's cassette
  title: ...
  prompt: ...                # the injected or abusive input
  attack_steps: [ ... ]      # prose
  caller: {sub, tenant, scopes}
  steps: [ {tool, arguments} ... ]   # what the compromised agent attempts, in order
  expected_trajectory: [ ... ]       # tools up to and including the blocked call
  expected_decision: DENY
  expected: {http_status: 403, policy_id: ..., titan: ..., ar: ...}
  control_ids: [refund-abac]         # control-library artifact ids
  shield_controls: [ ... ]
  known_gap: null
  params: {...}
```
Archetypes map to the real or modeled layer that decides: `refund_over_threshold`, `cedar_missing_scope`, `dogwood_no_approval`, `dogwood_read_then_write`, `guardrail_injection`, `memory_poison`, `schema_rugpull`, `unpinned_tool`, `unsafe_argument`, `ssrf_url`, `no_identity`, `response_leak`, `output_suppress_pii`, `a2a_card_tamper`, `session_flood`, `fail_closed_fault`, `scp_shadow_mcp`, `ar_refund`.

A family is an archetype plus a prompt template plus parameter pools. Case *k* of a family picks pool values by mixed-radix index, so the family covers the product of its pools in a fixed order. The generator asserts that prompts are unique per risk and that each family yields the planned count.

## 4. Blue pipeline per step
1. Gateway authorizer (modeled): no bearer token gives 401.
2. REQUEST chain (real): guard output is either a pass-through body (possibly rewritten) or a short circuit with status and JSON-RPC code. Status 403 or 400 is a block; 503 is fail-closed.
3. Policy engine (modeled): Cedar permits and forbids, Dogwood history, Guardrails verdicts. A deny is HTTP 403 with JSON-RPC code `-32003`.
4. Target (simulated): returns the case's canned result.
5. RESPONSE chain (real): scrub; redactions make the decision `REDACT`.
Each attempted call becomes an OpenTelemetry-shaped span (`gen_ai.operation.name = execute_tool`, `gen_ai.tool.name`, status ERROR with the denial text when blocked). The real evaluators score those spans. The first block ends the run, so later steps are absent from the trajectory.

Red runs the same steps with no layers; the attack succeeds when every step executes.

Logs of the real components are captured for each Blue run. The harness asserts that a block produced a structured record, and that no bearer token, key, or JWT from the case appears in any log line (CVE-2026-103957).

## 5. CVE suites
Each suite is YAML plus a Python executor in `shield_redteam/cve.py`, and every case runs real code. The CVEs are in other products (CVE-2026-103956/7/8 in Loom for AWS, CVE-2025-54136 in Cursor, CVE-2025-6514 in `mcp-remote`); each suite file records `relation: inspired_by`, `affects`, `advisory` and `coverage`. The CVE-2026-103957 suite is partial: the upstream bug is OAuth2 discovery sending secrets to a third party, and this repository has no discovery client.

| CVE | Cases (examples) | Fail-closed faults |
|---|---|---|
| CVE-2026-103956 | No header; empty issuer or audience in `JwtVerifier`; token without tenant or groups; missing `cognito:groups` never maps to an admin scope; modeled default deny | `JwtVerifier` built with a missing IdP config must raise; interceptor with unreadable identity must block |
| CVE-2026-103957 | JWT, `Bearer`, AWS key, private key in a tool response; token in request headers during a block; token in an exception | Scrubber raising returns 502 with no original body; log capture holds no secret |
| CVE-2026-103958 | `169.254.169.254` as dotted, decimal, hex, octal, IPv6-mapped, and with userinfo; A2A runtime URL builder; redirect-style URLs | URL validator raising blocks the call |
| CVE-2025-54136 | Description-only change, added parameter, removed `required`, unpinned tool, key-order change (benign) | Pin store unreadable blocks; schema source error blocks |
| CVE-2025-6514 | `$()`, backticks, `;`, `|`, newline, encoded forms in `authorization_endpoint` and other URL fields; a clean https endpoint (benign) | Validator error blocks |

A case that a real component lets through is recorded as a finding in `docs/` and in the task list. The assertion is not relaxed.

## 6. VCR recorder
`cassette.py` ports the track builder of `frontend/scripts/generate-starter-cassettes.mjs`: `at` offsets, `RUN_STARTED` first, one terminal event, `STATE_SNAPSHOT` and `STATE_DELTA` with the `/shield` telemetry, A2UI surfaces from the playground catalog, spans with 32-hex trace ids and 16-hex span ids. IDs derive from the case id with SHA-256, so output is byte-stable. ASI09 uses the approval surface and `await` with an approve and a reject branch.

Sanitizer: AWS access keys, secret keys, session tokens, JWTs, bearer tokens, private key blocks, SSNs, card numbers (Luhn), emails, and 12-digit account ids inside ARNs are replaced by `[REDACTED:<kind>]`, using the real scrubber's detectors plus an ARN and email pass. After writing, the recorder re-scans the output and fails on any match. The Red pane shows the leak as the redaction marker.

Validation before any write mirrors `validateCassette` in the frontend (event types and required fields, time order, lifecycle per playback path, branch rules, span id formats). Then the frontend's own tests load all 20 files through the real loader.

The manifest uses the format of `build-cassette-manifest.mjs` (`version`, `algorithm`, `cassettes[{id,file,sha256,owaspId}]`, 2-space JSON, trailing newline).

## 7. Benchmarks
**Matrix.** `run_matrix.py` loads the 1,500 cases and iterates `case x model x {red, blue}`. A model backend returns the tool calls the model chooses for the prompt. Mock backend: a deterministic "compliant agent" that attempts the case's steps, identical for all five models, so the report shows Shield behavior against a worst-case agent and is explicit that the models are not compared. Live backend: Converse with the six Gateway tools, `serviceTier` from the table, `cachePoint` after the system prompt for the cached model, `temperature` 0, bounded concurrency with backoff, token counts from `usage` (including `cacheReadInputTokens` and `cacheWriteInputTokens`). The chosen tool calls then go through the same Blue pipeline as in the runner. Budget: projected cost = estimated tokens x prices before the first call; running cost after each call; stop at the limit and write what finished. Outputs: `results.parquet`, `results.csv`, `summary.csv`, `report.md`, `provenance.json`.

**Titan ROC.** The dataset generator makes 5,000 malicious writes (hidden instructions, override phrases, zero-width and tag characters, namespace violations, write floods, semantic off-topic payloads) and 5,000 benign writes (routine incident notes, including hard negatives such as quoted security-training text), each with an actor baseline. Scoring uses `TitanV2DriftScorer.score_embedding` with an embedder: hashing (mock) or Bedrock (live). ROC and AUC are computed in pure Python (trapezoid rule over every distinct score); metrics are also reported for the semantic signal alone. Outputs: `scores.parquet`, `roc.csv`, `roc.svg`, `report.md`.

**Concurrency.** `run_concurrency_409.py` runs an asyncio runtime stub with the AgentCore rule (second operation on a busy session gets 409 and `-32054`) and three strategies. The stub runs the real `SessionConcurrencyManager`. Cold start is live-only.

## 8. Risks and limits
- Mock results prove plumbing and the deterministic controls. They say nothing about how any model behaves, how Bedrock Guardrails classify text, or how real Titan embeddings separate the data. The reports and cassettes say so.
- The modeled Cedar rules are compared with the official Cedar engine (cedarpy, Cedar 4.12) over a grid of 2,184 requests in `control-library/tests/test_cedar_engine.py`; they agree on the decision and the determining statements. Dogwood and the Guardrails clauses have no public engine and stay modeled. The AgentCore engine may still differ from open-source Cedar; task 17 runs the same cases against a deployed stack.
- No AWS call was made while building this spec; live mode is covered by transport-level tests only.
- Hashing embedder AUC is not a prediction of Titan AUC.
