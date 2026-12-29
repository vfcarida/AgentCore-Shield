# Changelog

All notable changes to this repository. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Nothing has been released. The packages are at version `0.1.0` and there are no git tags. The Terraform stack was
applied once to a sandbox account and destroyed ([docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md)). The first release needs a version number that the owner chooses (see
[docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md)). Every entry below is a commit in the history.

## [Unreleased]

### Security

- Keep prompts, system instructions, model output and tool arguments and results out of the agents' traces. Strands
  1.68 records them in clear text by default; the images now pin `OTEL_SEMCONV_STABILITY_OPT_IN` with the current GenAI
  conventions and redaction on, and each entry point enforces the redaction token before it builds an agent.
- Block SSRF through non-canonical IP addresses: decimal, hex, octal, shorthand and trailing-dot forms (F8, CVE-2026-103958).
- Resolve DNS names and block those that point at internal addresses, and connect to the address that was checked, so DNS
  rebinding does not apply to Agent Card fetches (F10).
- Redact vendor tokens and credential fields in tool responses (F7, CVE-2026-103957).
- Reject a Region that is not shaped like an AWS Region name before it reaches the Runtime URL (F9).
- Policy: require an approval for every disbursement, not only a scope (F1); permit the reads and writes that had no permit so
  the read-then-write forbid can fire (F2); give memory writes their own scope (F3); permit refunds of 250 USD or more that
  carry an approval token (F4); restrict `approve_claim` to `policy-audit:review` and forbid one token that can both review and
  pay (F5); add the missing pinned schemas of the triage and memory tools (F6).
- The approval API accepts the Cognito scope with its resource-server prefix (F11) and requires the `approvers` group as well as the
  scope (F12).
- Cognito requires MFA of every user by default (`ON`); `OPTIONAL` is a setting, `OFF` is not.
- Upgrade the ADOT distro to 0.24, which moves `opentelemetry-api` to 1.45.2 and fixes CVE-2026-114603 and CVE-2026-126360.
- Fix the packaging of every Lambda function: the SDK was installed as an editable `.pth` and its code was not in the zips.

### Added

- An adaptive attack benchmark (`benchmarks/run_adaptive.py`, offline): ten rewrite operators against the pattern
  detectors. Every seed passed both detectors within two rewrites. The tool description scan now also reads text with
  look-alike letters, leetspeak and split words undone, and flags mixed-script words and base64 runs; synonyms and
  another language still pass it. The memory hidden-instruction signal does not normalize its input: full-width text,
  look-alike letters, leetspeak, base64 and translation each pass it for every seed it catches
  ([report](benchmarks/reports/adaptive-mock/report.md)).
- A release workflow (`.github/workflows/release.yml`): a version tag is checked against the package versions and the
  changelog, the SDK, Lambda and canary packages and an SBOM are built, every file gets SLSA build provenance through
  Sigstore, and a draft release holds them ([docs/RELEASING.md](docs/RELEASING.md)). It has not run.
- `scripts/terraform_test.py`: the Terraform tests of CI, run locally with one shared provider cache and each module's
  `.terraform` deleted after its test, so a full run no longer fills the disk.
- Scan each tool definition for poisoning before it is pinned (MCPTox shapes: hidden characters, injected instructions,
  key-file paths, URLs, secrecy, approval bypass). A finding stops the pin build, so a poisoned tool is never pinned
  (`interceptors/mcp-schema-pin-guard/src/mcp_schema_pin_guard/description_scan.py`).
- `scripts/live_smoke.py`: 15 calls to a deployed Gateway compared with the decisions of the 2026-12 run
  ([docs/LIVE_SMOKE.md](docs/LIVE_SMOKE.md)). Not run against AWS yet.
- An OWASP crosswalk generated from the repository: the 20 ASI and MCP risks against the LLM Top 10 2025 and 2026,
  with control-library artifacts, policy statements and scenarios ([docs/compliance/OWASP_CROSSWALK.md](docs/compliance/OWASP_CROSSWALK.md)).
- Terraform stack and CDK stack with the same result, tested for parity from the same control library.
- Modules and constructs: interceptor functions with an optional ADOT layer, MCP tools, the human approval workflow, the registry
  publisher, the Gateway SLO dashboard and burn-rate alarms, a composite security alarm, the erasure function (GDPR Article 17), the
  audit trail (CloudTrail to an Object Lock bucket), the Gateway canary (CloudWatch Synthetics), and a log retention setting.
- Offline red-team suite: 1,500 OWASP cases, 136 CVE cases and the cases of the findings, in mock mode. Live mode with guards: the token goes
  only to AgentCore Gateway hosts, a plan is capped (`--max-calls`), `--dry-run`, and a run in which a request got no answer is invalid.
- Release gate (`scripts/validate_release.py`) that runs every offline check and ends with what no offline run can show.
- SMT proof (z3) of which refund rules are enforced: two of five (F13, open).
- Scans: `pip-audit`, `pnpm audit` and `checkov` with reviewed baselines, weekly; Dependabot; `mypy` on the SDK and `bandit` in CI.
- Documentation: SDK reference (MkDocs), the migration guide from Agents Classic, runbook, threat model, recovery plan, SLO, human
  approval, drift detection, audit logging, canary, erasure, security scanning, release validation, live benchmarks, and
  `SECURITY.md`.
- Compliance mappings: NIST AI RMF 1.0 (19 categories) and SOC 2 Trust Services Criteria (43 criteria). They are mappings of
  evidence and gaps, not assessments, and they give no score.

- CI scans for committed secrets (gitleaks), writes a CycloneDX SBOM, runs CodeQL and the OpenSSF Scorecard
  ([ADR 0003](docs/adr/0003-supply-chain-baseline.md)), and reports branch coverage of the shipped code.
- `CONTRIBUTING.md`, `GOVERNANCE.md` (with the open-core seams), `CODE_OF_CONDUCT.md`, `CITATION.cff`, issue forms and a pull
  request template.
### Fixed
- What the first live apply rejected, in both stacks: the Automated Reasoning variable type, the header allowlist of IAM runtimes,
  the runtime start before its SSM configuration exists (`DeferredApp`), memory strategies with namespace keys, the Gateway roles'
  policy-engine, workload-token and guardrail-check permissions, the guardrail's cross-Region profile, and the KMS conditions.
- Nine control-library statements the AgentCore policy validator refused (decimals, `context has input`, temporal field blocks,
  guardrail forbids that name their actions and use `IGNORE_ALL_FINDINGS`). Statements for tools without a Gateway target are
  not created.
- Cognito access tokens carry no tenant: a pre token generation trigger now adds `tenant_id` from `custom:tenant_id`.
- The request interceptor refused the live Gateway's events (`gatewayResponse: null`), and `JwtVerifier` refused Cognito access tokens.
- `GatewayClient` and the red-team live runner open the MCP session that the Gateway requires ([ADR 0002](docs/adr/0002-mcp-session-in-gateway-client.md)).
- The claim compliance check gets every permission `ApplyGuardrail` checks; both stacks warn when the policy-change alert has no trail.
- The scrubber timing test measures the fastest run, so suite load cannot fail it.
### Changed

- The repository's CI runs on Linux and found failures that Windows did not (a byte-order mark, line endings in generated SVGs, executable
  bits). They are fixed and tests keep them from coming back.

### Known open items

- F13: three refund rules that the Automated Reasoning policy declares (30 days, item returned, 5,000 USD maximum) are enforced
  nowhere. It needs a decision from the owner ([docs/AUTOMATED_REASONING.md](docs/AUTOMATED_REASONING.md)).
- Eight high JavaScript advisories, transitive dependencies of CopilotKit, are accepted in `security/js-audit-baseline.json` without an
  assessment of exploitability, until their review date.
- The Terraform stack ran once in a sandbox, and the CDK stack has not been deployed. The red-team live mode and the agents end to
  end have not run against AWS. The Automated Reasoning check never returned `valid` on the seeded claims. See
  [docs/LIVE_RUN_2026-12.md](docs/LIVE_RUN_2026-12.md), the "Not verified" sections of each page, and the end of every release report.
