# Changelog

All notable changes to this repository. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Nothing has been released. The packages are at version `0.1.0`, there are no git tags, and no version of this repository
has been deployed to an AWS account. The first release needs a version number that the owner chooses (see
[docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md)). Every entry below is a commit in the history.

## [Unreleased]

### Security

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

### Changed

- The repository's CI runs on Linux and found failures that Windows did not (a byte-order mark, line endings in generated SVGs, executable
  bits). They are fixed and tests keep them from coming back.

### Known open items

- F13: three refund rules that the Automated Reasoning policy declares (30 days, item returned, 5,000 USD maximum) are enforced
  nowhere. It needs a decision from the owner ([docs/AUTOMATED_REASONING.md](docs/AUTOMATED_REASONING.md)).
- Eight high JavaScript advisories, transitive dependencies of CopilotKit, are accepted in `security/js-audit-baseline.json` without an
  assessment of exploitability, until their review date.
- Nothing has run against AWS. See the "Not verified" sections of each page and the end of every release report.
