---
status: accepted
date: 2026-12-22
decision-makers: [repository owner]
---

# ADR 0003: Supply-chain baseline in CI

## Context and problem statement

CI ran dependency audits (pip-audit, pnpm audit) and checkov. It did not scan for committed secrets, ran no static
analysis beyond bandit, produced no SBOM, and was not measured by the OpenSSF Scorecard. The repository is public.

## Considered options

1. gitleaks, a CycloneDX SBOM, CodeQL and Scorecard, each SHA-pinned, with write permissions only in the jobs that
   upload results.
2. Scorecard alone, which reports what is missing but adds no scanner.
3. Semgrep instead of CodeQL.

## Decision outcome

Option 1.

- gitleaks runs in `security.yml` from a release binary whose sha256 is checked. It uses no token or license secret,
  so `security.yml` keeps its read-only token and its offline tests.
- The SBOM comes from `anchore/sbom-action` as a workflow artifact.
- CodeQL (`codeql.yml`, Python and TypeScript, `security-extended`) and Scorecard (`scorecard.yml`) are separate
  workflows. The workflow default stays read-only, and the job gets `security-events: write`. Scorecard also gets
  `id-token: write`, which the Scorecard API needs to verify the workflow.
- CodeQL was chosen over Semgrep because it is free for public repositories and needs no account. Its results land in
  the same code-scanning view as Scorecard.

### Consequences

- Alerts from CodeQL and Scorecard do not fail a pull request. They are triaged in code scanning. Making them blocking
  is a later decision, after the first results are known.
- The gitleaks job scans the files of a commit, not the history. The history was scanned once by hand, with no finding.
- `scripts/tests/test_security_scanning.py` checks the pins, the permissions and the gitleaks configuration.
- SLSA build provenance for release files: `.github/workflows/release.yml` attests every file of a tag through Sigstore (`docs/RELEASING.md`). It has not run. Not covered yet: signed container images (the registry is not chosen).
