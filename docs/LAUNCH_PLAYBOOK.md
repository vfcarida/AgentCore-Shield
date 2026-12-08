# Launch playbook

What to submit, where, and in what order. **Nothing here has been submitted yet.** Each row says what the channel requires, based on its own page on the date this file was written. Re-read the page before you submit; these processes change.

## Before any submission

Run the release checklist in `.kiro/steering/90-release-hero-checklist.md`, then:

- [ ] `uv run pytest`, `pnpm test`, `pnpm typecheck`, `pnpm build:static` pass.
- [ ] `uv run python scripts/validate_power_schema.py` reports 0 errors.
- [ ] `uv run python scripts/docs/check_links.py` and `generate_visuals.py --check` pass.
- [ ] The repository is public, `main` has the power at `power/agentcore-shield-power/`, and the README states what is not done (CDK, live runs, open findings).
- [ ] Decide about the open findings in [FINDINGS.md](../red-team/FINDINGS.md) (F7 and F8 are fixed, F10 is half done). A security project that ships known gaps, such as the Cedar permit gaps and an unwired DNS check, should say so on the first screen, or fix them first.
- [ ] Tag a signed release (`git tag -s v1.0.0`) and verify it (`git tag -v v1.0.0`).

## Channels

| # | Channel | What to do | Requirement or note |
|---|---|---|---|
| 1 | Kiro registry | Submit the repository link at [kiro.dev/registry/submit](https://kiro.dev/registry/submit/). The page says to publish the power in a public GitHub repository and submit the link; the Kiro team replies if it is a good fit. | Read the [publisher terms](https://kiro.dev/registry/terms/) first. The power's `plugin.json` is already valid for the Agent Plugins 1.0.0 format. Acceptance is not guaranteed. A `kiro.dev/powers/submit` address also answers, but the form documented in search results lives under `/registry/submit/`. |
| 2 | PyPI `strands-agentcore-shield` | Build and publish `packages/strands-agentcore-shield/`. | The name was unclaimed when checked (the PyPI JSON API returned 404). Claim it by publishing. Version is `0.1.0` in `pyproject.toml`; set the release version first. Use Trusted Publishing from a GitHub Actions workflow instead of a long-lived token. The package's `keywords` already include `strands-agents`. |
| 3 | GitHub topics | Add `strands-agents`, `kiro`, `agentcore`, `owasp`, `mcp-security` to the repository (Settings, Topics). | [github.com/topics/strands-agents](https://github.com/topics/strands-agents) lists repositories that carry the topic. |
| 4 | awesome-kiro | Open one pull request against [kirodotdev-labs/awesome-kiro](https://github.com/kirodotdev-labs/awesome-kiro). | Follow [CONTRIBUTING.md](https://github.com/kirodotdev-labs/awesome-kiro/blob/main/CONTRIBUTING.md): one project per PR, add to the end of the section, format `- [Name](url) - Sentence-case description. License as of YYYY-MM-DD`. Quality bar: Kiro-specific, runnable, a commit in the last six months, open source with a license. Suggested section: Skills, Steering and Hooks. |
| 5 | awesome-strands-agents | Open a pull request against [cagataycali/awesome-strands-agents](https://github.com/cagataycali/awesome-strands-agents), which asks for a PR after you add your entry. | A community list, not an AWS-run one. Suggested category: Security. Entry: name, one-line description, repository, category. |
| 6 | Strands integrations | Publish as a standalone package (row 2). | Search results show that `strands-agents/tools` no longer accepts new tools and points contributors to standalone packages listed in the official integrations catalog. Check the Strands documentation for the current listing process. |
| 7 | AWS Builder Center | Publish the five-part series at [builder.aws.com](https://builder.aws.com). | See the outline below. Confirm the current content guidelines on the site before writing. |

## Five-part article series (outline)

Each part ends with a runnable step and states what was and was not verified.

| Part | Working title | Core content |
|---|---|---|
| 1 | Why agents need a Gateway you cannot bypass | The six layers, the fail-closed rule, a 30-second offline replay of `ASI01` |
| 2 | Writing policies that fail closed | Cedar and Dogwood, default deny, the permit-union trap (finding F1), the Kiro Power skill |
| 3 | Memory poisoning and Titan V2 drift scoring | Namespaces, Gateway-only access, thresholds, why the thresholds need calibration |
| 4 | 1,500 attacks and five CVEs | The red-team harness, what mock mode proves and does not, and the gaps it found |
| 5 | What it costs | Scale-to-zero against a baseline, the credit math in [FINOPS_AND_BUDGET.md](FINOPS_AND_BUDGET.md), and the measured numbers if you have run it by then |

## Order

1. Fix or document the findings. 2. Tag the release. 3. Publish to PyPI. 4. Submit to the Kiro registry. 5. Add GitHub topics. 6. Open the two awesome-list PRs. 7. Publish article 1 with links to the above, then one part per fortnight.

## After launch

- Two weekly maintenance bots (dependency and CVE audit, docs drift) are specified in [.kiro/crew/maintenance-bots.yaml](../.kiro/crew/maintenance-bots.yaml). Heartbeat stays off so credits are not spent hourly.
- Track issues from workshops ([WORKSHOP_GUIDE.md](../workshops/WORKSHOP_GUIDE.md)) and from the findings list.
