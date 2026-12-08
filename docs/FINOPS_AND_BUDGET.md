# FinOps and budget

Two budgets: Kiro credits for building the project, and AWS credits for running it. Both pages below separate **declared** figures (from [PROJECT_CONTEXT.md](PROJECT_CONTEXT.md) or a vendor page), **derived** figures (arithmetic on declared ones), and **assumptions** (planning choices you can change). Nothing here is billing data.

The numbers behind every chart are in `scripts/docs/visual_inputs.json`. Edit a value and run `uv run python scripts/docs/generate_visuals.py`. The script stops if the inputs no longer give an effective multiplier of 1.16x, a buffer of 17.1%, and an idle-cost drop of at least 96%.

## 1. Kiro credits: 8,000 credits over 60 days

<p align="center">
  <img src="assets/03-kiro-credit-arbitrage.svg" alt="Planned Kiro credits by model and cumulative burn against an all-Sol counterfactual" width="100%">
</p>

### Multipliers (declared)

Source: [kiro.dev/docs/models/available-models](https://kiro.dev/docs/models/available-models/). Multipliers change; re-read the page before you plan a sprint.

| Model | Multiplier |
|---|---|
| Claude Haiku 5.5 | 0.06x up to 100K tokens, 0.3x above |
| GPT-5.6 Luna | 0.6x up to 272K tokens, 1.2x above |
| Claude Sonnet 5.5 | 1.3x |
| Claude Opus 5.5 | 2.0x |
| GPT-5.6 Sol | 4.4x up to 272K tokens, **8.8x above** |

GPT-5.6 requests over 272K tokens cost double the short-context rate.

### The plan (assumptions)

The 8,000-credit grant, the 60 days, and the work volume are plan inputs. The work volume is 5,725 work units, where one unit is what a task costs at a 1.0x multiplier.

| Model | Share of work | Credits |
|---|---|---|
| Claude Haiku 5.5 | 24% | 82 |
| GPT-5.6 Luna | 7% | 240 |
| Claude Sonnet 5.5 | 50% | 3,721 |
| Claude Opus 5.5 | 16% | 1,832 |
| GPT-5.6 Sol | 3% | 756 |
| **Total** | 100% | **6,632** |

- Effective multiplier: 6,632 / 5,725 = **1.16x** (derived).
- Buffer: 8,000 - 6,632 = 1,368 credits, **17.1%** of the grant (derived). About 110 credits a day are planned.
- Routing rule: Haiku and Luna for bulk and loop work, Sonnet as the default, Opus for design and security review, Sol only for the hardest multi-step tasks.

### Counterfactual: every request to Sol

| Case | Credits needed | Against 8,000 | Budget gone |
|---|---|---|---|
| All Sol, every request up to 272K tokens (4.4x) | 25,190 | 3.1x | day 19 |
| All Sol, 10% of requests over 272K tokens (8.8x) | 27,709 | 3.5x | day 17 |

The 10% long-context share is an assumption. An agent that keeps whole repositories in context can pass 272K tokens more often. Watch for it: the cost per request doubles at the threshold.

This is a routing argument, not a claim that Sol is bad. The mix above still spends 756 credits on Sol where it matters.

## 2. AWS: $4,000 credit over 12 months

<p align="center">
  <img src="assets/04-aws-finops-tco-comparison.svg" alt="Idle cost, credit runway, allocation, and post-credit TCO" width="100%">
</p>

### Unit costs (declared targets)

| Item | Cost | Source |
|---|---|---|
| OpenSearch Serverless baseline, idle | $1,456.35 per month | PROJECT_CONTEXT section 6 |
| S3 Vectors with Runtime v2 scale-to-zero, idle | $2.87 per month | PROJECT_CONTEXT section 6 |
| Live 10-turn session | $0.0364 | PROJECT_CONTEXT section 6 |
| Offline VCR session | $0.00 | PROJECT_CONTEXT section 6 |
| Conference demo | $0.073 | Derived: two live sessions, 2 x $0.0364 = $0.0728 |

These are design targets. No component-level breakdown is in the repository, and no one has compared them with an AWS bill. Verify them with the AWS Pricing Calculator before you rely on them.

### Derived results

- Idle cost drop: (1,456.35 - 2.87) / 1,456.35 = **99.8%**, above the 96% bar.
- Credit runway: $4,000 / $1,456.35 = **2.7 months** for the baseline. The scale-to-zero stack spends $34.44 in 12 months while idle.
- Post-credit break-even: (1,456.35 - 2.87) / 0.0364 = **about 39,900 live sessions a month**. Below that, the scale-to-zero stack is cheaper. The calculation assumes the baseline has the same per-session cost, which makes the break-even a conservative figure.

### Proposed allocation of the $4,000 (assumptions unless marked)

| Line | USD | Basis |
|---|---|---|
| Scale-to-zero stack idle, 12 months | 34.44 | declared x 12 |
| 12 workshops at a $60 cap | 720.00 | assumption |
| Live benchmarks and red team (the `--max-usd` you set) | 500.00 | assumption |
| 200 live demos at $0.0728 | 14.56 | derived |
| Unallocated reserve | 2,731.00 | derived |

## 3. Spend guards

| Guard | Where |
|---|---|
| Monthly AWS budget and cost anomaly alerts | `security-foundation` module, variable `monthly_budget_usd` ([infra/terraform/README.md](../infra/terraform/README.md)) |
| Hard stop on benchmark spend | `benchmarks/run_matrix.py --max-usd` and `run_titan_roc.py --max-usd`. They refuse to start without a price file and stop when the running cost passes the limit ([benchmarks/README.md](../benchmarks/README.md)). |
| No hourly agent runs | Kiro Crew heartbeat stays off. The two maintenance bots run weekly ([.kiro/crew/maintenance-bots.yaml](../.kiro/crew/maintenance-bots.yaml)). |
| Workshop cap | One shared stack, a per-builder session limit ([workshops/WORKSHOP_GUIDE.md](../workshops/WORKSHOP_GUIDE.md)) |
| Offline first | The Playground replays cassettes at $0.00; live mode needs explicit Cognito and Runtime settings |

## 4. Schedule

<p align="center">
  <img src="assets/05-roadmap-60d-12m.svg" alt="Nine-week build sprint and 12-month launch timeline" width="100%">
</p>

The sprint lane is a planned schedule, not a commit history. The launch lane lists targets: Summit and re:Invent slots depend on accepted talks. Submissions and article drafts are described in [LAUNCH_PLAYBOOK.md](LAUNCH_PLAYBOOK.md).
