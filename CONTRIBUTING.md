# Contributing

Thank you for helping. AgentCore Shield is a security project, so a change has to prove what it claims: show the test
or the command output, and say what you could not check.

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) explains, never in an issue or a pull request.

## Set up

You need Python 3.12 with [uv](https://docs.astral.sh/uv/), Node 24 with pnpm 11, and Terraform 1.17 for the
infrastructure tests. AWS credentials are not needed: every test runs offline.

```bash
uv sync --frozen
pnpm install --frozen-lockfile
```

## Verify a change

One command runs everything that can be checked without AWS and lists what cannot
([docs/RELEASE_VALIDATION.md](docs/RELEASE_VALIDATION.md)):

```bash
uv run python scripts/validate_release.py --skip-pytest   # the quick phases, about a minute
uv run python scripts/validate_release.py                 # everything, including the whole test suite
```

For the parts you touched:

| Area | Command |
|---|---|
| Python | `uv run pytest -q <path>`, `uv run ruff check .`, `uv run mypy packages/strands-agentcore-shield/src` |
| Control library | `uv run python scripts/kiro-hooks/validate_controls.py --all` |
| Terraform | `uv run python scripts/terraform_test.py` (fmt, validate, the root and every module, as CI does) or `... terraform_test.py <module>`; it shares one provider cache and deletes each module's `.terraform` so the disk does not fill |
| CDK | `pnpm --dir infra/cdk typecheck` and `pnpm --dir infra/cdk test` |
| Frontend | `pnpm typecheck` and `pnpm test` |
| Docs | `uv run python scripts/docs/check_links.py` |

Each Terraform module downloads its own providers (about 0.8 GB). Delete `infra/terraform/modules/*/.terraform` when
you are done, or the disk fills up.

## Tests

- Write the failing test first, from the behavior you expect, not from the code you wrote.
- Mock only at the edge: AWS (moto or a stub client), HTTP (`httpx.MockTransport`), the clock.
- A test that depends on time asserts the fastest of several runs, not a median: machine load can only add time.
- Coverage of the shipped code is reported in CI:

  ```bash
  uv run pytest red-team/pbt -q --cov --cov-report=
  uv run pytest -q --ignore=red-team/pbt --cov --cov-append --cov-report=
  uv run coverage report
  ```

  CI fails under 93% (`fail_under` in `pyproject.toml`), the number it measured on Linux, rounded down. A change that
  lowers coverage adds the tests that restore it. Do not lower the minimum to pass.

## Rules the reviewers check

- **Both stacks, same result.** A change to `infra/terraform` needs the matching change in `infra/cdk` in the same pull
  request, and the reverse (`.kiro/steering/10-iac-parity-cdk-tf.md`). `infra/terraform/verify_parity.py` runs in CI.
- **Controls come from `control-library/` only**, with `<<param>>` tokens declared in `catalog.yaml`.
- **Fail closed.** An authorizer, policy engine, interceptor or verifier that errors denies the request.
- **No secrets anywhere.** That covers code, configuration, fixtures, cassettes and logs. Never commit a `.env` file;
  `.env.example` holds placeholders only. Logs carry identifiers and hashes, never tokens, prompts or personal data.
- **No `*` in IAM** without a row in [docs/adr/0001-wildcard-resources.md](docs/adr/0001-wildcard-resources.md).
- **Pin everything.** Images by digest, GitHub Actions by commit SHA, tools by version.
- **Docs say only what was verified.** If something was not run, say so.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), one logical change per commit:
  `fix(sdk): ...`, `feat(iac): ...`, `docs: ...`, `ci: ...`, `test: ...`.
- Write commits, code, comments and docs in English.
- A decision that is hard to reverse gets an ADR in `docs/adr/`. Add a new ADR to supersede an old one; do not
  rewrite it.
- Fill in the pull request template. CI must be green: tests, security scans and parity.
