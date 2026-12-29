# Production readiness

A checklist in which a box is checked only when a repository check or a document shows it, and each unchecked box says what
is missing. Nothing here is a statement that the system is "production ready": that needs a deployed stack, and there is none.

Run `uv run python scripts/validate_release.py --report release-report.md` for the offline part. See
[RELEASE_VALIDATION.md](RELEASE_VALIDATION.md).

**Status of the last review:** commit `349121b` plus the changes of the commit that added this page. The numbers below are those of that day.

## Code review

| Check | Result |
|---|---|
| Lint (`ruff`) | Pass, no finding |
| Types of the SDK (`mypy`, 23 source files) | Pass. It found three real operator errors in the canonical IPv4 parser (`a2a_sigv4.py`), which are fixed without a change of behavior. `boto3` and `botocore` have no type information and are excluded. |
| Security lint (`bandit`, medium and above, source of all packages) | Pass. Seven findings, all B104 (bind to all interfaces): three are the servers of the agents, which the AgentCore Runtime reaches on all interfaces, and four are test data. Each is marked with its reason. |
| Dependencies (`pip-audit`, `pnpm audit`) | Python: no known vulnerability. JavaScript: eight high advisories accepted in `security/js-audit-baseline.json`, not assessed. |
| Terraform (`checkov`) | 64 findings in 21 checks, accepted in `security/checkov-baseline.json` with a reason and a review date. Six are gaps worth closing ([SECURITY_SCANNING.md](SECURITY_SCANNING.md)). |
| Coverage of the SDK | **96 percent** of 2,253 statements (98 not covered), measured over the whole test suite. It is not 100, and the page does not round it. |
| Test suite | 2,078 passed, 1 skipped. Red-team, mock mode: 1,644 of 1,644 cases, with known gaps counted as failures. |

## Checklist

### Security

- [x] The red-team suite passes in mock mode, strict.
- [x] The five CVE suites pass (134 cases).
- [x] Property-based tests run in CI (`red-team/pbt`).
- [x] `SECURITY.md` is published.
- [x] Twelve of thirteen findings are fixed.
- [ ] F13 (three refund rules enforced nowhere) needs the owner's decision.
- [ ] The JavaScript advisories need an assessment of exploitability.
- [ ] The red-team has not run against a deployed stack ([LIVE_BENCHMARKS.md](LIVE_BENCHMARKS.md)).
- [ ] No Security Hub integration exists in this repository.

### Infrastructure

- [x] Terraform and CDK stacks, tested for parity and with mock providers and template assertions.
- [x] A daily drift workflow exists.
- [ ] Nothing has been applied to an account. The drift workflow has never found a state to compare.
- [ ] Multi-zone behavior is what each AWS service gives. It was not checked in a deployment.

### Observability

- [x] ADOT tracing is an option of the function stacks and the agents.
- [x] SLO dashboard, burn-rate alarms, a composite security alarm and a runbook section for each alarm are defined.
- [x] A canary and its alarm are defined.
- [ ] None of them has shown data. The dimension sets of the Gateway metrics are the first thing to check ([SLO.md](SLO.md)).

### Compliance

- [x] NIST AI RMF and SOC 2 mappings exist, with evidence paths, gaps and what the organization still owes.
- [x] Erasure of one person (GDPR Article 17) is implemented with an audit that holds no personal data.
- [x] An audit trail with Object Lock is available.
- [ ] No auditor has reviewed any of it, and the repository gives no readiness score.
- [ ] CloudWatch Logs are not immutable. The audit bucket is locked only when the trail is created.

### Performance and cost

- [ ] No latency, availability or error rate has been measured: no request has reached a Gateway.
- [ ] No cost has been measured: no bill exists. The idle-cost figure in older documents is a target.

### Documentation

- [x] SDK reference with examples that run, migration guide, runbook, recovery plan, threat model, and a page for each feature.
- [x] README badges for the CI and the security scans, which read the real workflow runs.
- [ ] The migration guide was not validated by someone outside the project.

### Recovery

- [x] A recovery plan lists every stateful resource, and a test keeps it current.
- [ ] No drill has been run.

## Known limitations

- Everything above that is unchecked and needs AWS.
- Cross-region replication does not exist.
- AgentCore Memory and the Cognito users have no backup in this repository.
- The red-team in mock mode models Cedar, Guardrails, Automated Reasoning and Titan.
- Refund rules R2, R3 and R5 are not enforced (F13).
- The approval of a payment depends on whoever holds the approver group.

## Releasing

Nobody has released this repository, and these steps need the owner: a version, credentials and a decision to publish.

1. **Choose the version.** The packages say `0.1.0`, and there is no tag. A first release does not have to be 2.1.0.
2. **Check the commit.** The CI and the security scans of that commit must be green, and the release report
   (`validate_release.py`) must pass. Decide what to do with F13 before you call the refund path complete.
3. **Write the version into the changelog** (`CHANGELOG.md`: rename Unreleased) and into the `pyproject.toml` of what you publish.
4. **Build and check the package**, without uploading:
   `uv build --package strands-agentcore-shield --out-dir dist-check` and `uvx twine check dist-check/*`. This was done for
   `0.1.0` and both files pass.
5. **Tag and publish.** Push `git tag -a vX.Y.Z`: `.github/workflows/release.yml` checks the tag against the versions and the
   changelog, builds the files, attests their provenance and opens a draft release ([RELEASING.md](RELEASING.md)). Review and publish the draft. PyPI goes
   through trusted publishing or a token that you keep out of the repository. Try TestPyPI first. Confirm that the name `strands-agentcore-shield` is yours before you upload.

## Not verified

- Anything that needs AWS: see the end of every release report.
- Whether the package installs and imports from an index, and whether the name is free on PyPI.
- The badge links read the repository's workflows, which have run for the commits on `main` and nothing else.
