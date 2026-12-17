# Security scanning

Three scans run on every push to `main`, on every pull request, and every Monday (new advisories appear without a
change to the repository). A fourth tool, Dependabot, opens pull requests for outdated dependencies.

**Status.** The comparison logic and the workflow rules are tested offline, and each scan was run once by hand against
the repository to write the baselines. The workflow itself has not run on GitHub yet. See "Not verified".

## What runs

| Scan | Tool | Covers | Fails on |
|---|---|---|---|
| Python dependencies | `pip-audit` 2.10.1 | The versions in `uv.lock`, groups and extras included (the agent images install the extras). | Any known vulnerability. There is no Python baseline: the lock is clean. |
| JavaScript dependencies | `pnpm audit --prod` | The production dependencies of the frontend and the CDK stack (`pnpm-lock.yaml`). | A finding of severity high or critical that is not in `security/js-audit-baseline.json`. |
| Terraform | `checkov` 3.4.15 | `infra/terraform` and its modules, tests and `.terraform` directories excluded. | A failed check on a resource that is not in `security/checkov-baseline.json`. |

The tools are pinned by version and every action is pinned by commit, as in the other workflows. The token is read-only
and no job uses AWS credentials.

Dependabot (`.github/dependabot.yml`) updates the GitHub Actions (the pinned SHA and its comment), the Python workspace,
the pnpm workspace and the base images of the agents, once a week, grouped so that a week of patch releases is one pull
request. Terraform providers are not covered: the repository commits no provider lock file.

## The baselines

A scanner that fails on every old finding gets turned off, and one that never fails is not a control. The files in
`security/` are the middle: findings that someone has read, explained and dated.

- A finding that is **not in the baseline** fails the scan.
- An entry whose **`reviewBy` date has passed** fails the scan, even though the finding is still there. The explanation
  has to be read again, and the date moved by a person who did.
- An entry that **no longer matches a finding** is a warning. Remove it.

Each entry has a `reason`. For checkov the entry is a check ID with the resources it applies to, so a new resource that
fails the same check is a new finding. To add or change an entry, run the scan on your machine, read the finding, write
the reason, and set `reviewBy` no more than three months ahead.

```bash
pnpm audit --prod --json > audit.json
python3 scripts/security_baseline.py js --report audit.json --baseline security/js-audit-baseline.json
```

## Known findings

**Fixed by the first scan.** `pip-audit` found two vulnerabilities in `opentelemetry-api` 1.44.0 (CVE-2026-114603 and
CVE-2026-126360, denial of service by regular-expression backtracking in the tracestate and traceparent parsers). The
agents get the package through `aws-opentelemetry-distro`, which pins it exactly, so the distro moved from 0.21 to 0.24.
The ADOT Lambda layer of the function stacks is a separate artifact and was not part of this.

**Accepted for now, in the JavaScript baseline.** Eight high findings, all transitive dependencies of CopilotKit:
`undici` (five advisories, installed 5.29.0), `@fastify/busboy`, `graphql-scalars`, and `zod`. They have **not been
assessed for exploitability**. Their fixes need a CopilotKit release that moves the dependency, or an override that has
been tested against the frontend: for `zod` and `graphql-scalars` the fix is a new major version. CopilotKit 1.93.0 is
newer than the 1.91.0 in use and still depends on the same ranges of `graphql-scalars` and `zod`. The first thing to do
is read each advisory against how the frontend uses the package.

**Accepted for now, in the checkov baseline.** 64 findings in 21 checks. Most are choices with a reason written down
(no VPC for the functions, key policies with `kms:*` for the account root, a Region by design). The ones that are
**gaps worth closing**:

| Check | Resource | Gap |
|---|---|---|
| `CKV_AWS_76` | The approval API stage | No access log. Add one that leaves out the `Authorization` header and personal identifiers. |
| `CKV_AWS_116` | `registry-publisher` | A scheduled, asynchronous function with no dead-letter queue. |
| `CKV_AWS_115` | The seven functions | No reserved concurrency. |
| `CKV_AWS_272` | The seven functions | No code signing. |
| `CKV2_AWS_61` | The tool schema and manifest buckets | Versioned, with no expiry for old versions. |
| `CKV2_AWS_64` | The Agent Card signing key | The default key policy. |

## Not verified

- The workflow has not run on GitHub. The first run may fail for a reason that only shows there, such as a tool
  version or the runner's network.
- The checkov baseline was written on Windows. The resource names (`module.<name>.<type>.<name>`) do not contain paths,
  so they should be the same on Linux. If the first run on GitHub lists many "new" findings with the same names, the
  checkov version or the module expansion differs, and the baseline has to be written again from that run.
- `.github/dependabot.yml` was not validated by GitHub. A mistake shows up in the repository's Dependabot tab.
- The number of advisories changes every day. The counts above are those of the day the baselines were written.
- A scanner only finds what is in its database. These scans do not replace a review of the code or of the design.
