# Workshop guide: AgentCore Shield build-along

For an AWS User Group session of up to 40 builders. The core track costs $0.00 per builder because it runs offline. The optional live track uses one shared AWS stack and is budgeted under about $60. Costs here are planning arithmetic on the declared targets in [PROJECT_CONTEXT.md](../docs/PROJECT_CONTEXT.md); they are not measured.

## 2-minute onboarding

Give each builder this card. Nothing to sign up for, nothing to deploy.

| Minute | Do | You should see |
|---|---|---|
| 0:00 | `git clone https://github.com/vfcarida/AgentCore-Shield && cd AgentCore-Shield` | The repository |
| 0:20 | `pnpm install` (do it before the session; it takes longer than 2 minutes on conference Wi-Fi) | Dependencies installed |
| 0:30 | `pnpm dev`, then open `http://localhost:3000` | The Playground |
| 0:45 | Pick **Goal hijack** (`ASI01`) and press **Play** | Two tracks start |
| 1:15 | Watch the **Red** track: the injected instruction is followed | An unprotected agent doing the wrong thing |
| 1:40 | Watch the **Blue** track and the verdict card | The Gateway denies the call and names the policy |
| 2:00 | Done | You have seen an attack and the control that stops it |

Prerequisites on the builder's laptop: Git, Node 24, pnpm 11. For the later steps also: Python 3.12 and uv. Send these a week ahead. If a laptop fails, pair the builder with a neighbor.

## Agenda (90 minutes)

| Min | Segment | Activity |
|---|---|---|
| 0-10 | Onboarding | The 2-minute card above, then a 5-minute tour of the six layers ([ARCHITECTURE.md](../docs/ARCHITECTURE.md)) |
| 10-30 | Read a policy | Open `control-library/cedar/01-refund-abac.cedar`. Find the 250 USD threshold and the forbid. Predict what a 249 and a 250 refund do, then play `ASI02` to check. |
| 30-55 | Run the attacks | `uv sync`, then `uv run python red-team/runner.py --mode mock --scenario ASI02`. Open the scenario file and read one attack and one benign case. |
| 55-75 | Install the Kiro Power | Powers panel, **Add Custom Power**, **Import power from a repository URL** with `https://github.com/vfcarida/AgentCore-Shield/tree/main/power/agentcore-shield-power`. Ask Kiro to lint the policies with the `cedar-dogwood-authoring` skill. |
| 75-90 | Find a gap | Read [FINDINGS.md](../red-team/FINDINGS.md) finding F5 (`approve_claim` has no `when` clause, so any authenticated caller can use it). In pairs, write a failing case and propose the `when` clause. |

Learning goals: a policy decides, not a prompt; every denial leaves a record; a test that proves a control fails closed is worth more than a test that proves it works.

## Budget under about $60: the optional live track

Why one shared stack: each builder who deploys a private stack pays the idle cost. 40 stacks x $2.87 = $114.80 a month, which is already above $60. A shared stack costs $2.87.

| Line | Arithmetic | USD |
|---|---|---|
| One shared stack, idle for the month | 1 x $2.87 | 2.87 |
| Live sessions: 8 teams of 5, five sessions per team | 40 x $0.0364 | 1.46 |
| Same, with every builder running five sessions | 200 x $0.0364 | 7.28 |
| **Worst case planned** | 2.87 + 7.28 | **10.15** |
| Headroom under the $60 cap | 60 - 10.15 | 49.85 |

The headroom absorbs prices that differ from the declared targets. If your measured session cost is five times higher, the worst case is still about $39.

Rules for the live track:

1. The facilitator deploys the stack ([README quickstart 2](../README.md#2-deploy-to-aws)) in a dedicated AWS account or a clearly tagged environment, with `monthly_budget_usd = 60` and your email in `alert_emails`.
2. The code has no per-user quota. Enforce the limit by process: run the live track as teams at a shared screen, or create Cognito users only for the people in the live group.
3. Offline replay is the default for everyone else.
4. Tear down after the session: `terraform destroy` in `infra/terraform/`. Check the AWS Billing console the next day.
5. Do not share the facilitator's credentials or put tokens in chat. Builders never need AWS credentials in the core track.

## Facilitator checklist

One week before:
- [ ] Prerequisites sent. A builder who has run `pnpm dev` once has a working setup.
- [ ] Run the whole agenda yourself on the venue's kind of laptop.
- [ ] If you use the live track: stack deployed, budget alert tested, teardown command written down.

On the day:
- [ ] Offline fallback ready: [CONFERENCE_VCR_RUNBOOK.md](../docs/CONFERENCE_VCR_RUNBOOK.md) shows how to serve the static export from a USB copy.
- [ ] Say that the recordings come from the offline harness, not from a live AWS run.
- [ ] Collect questions you could not answer. Open them as issues.

After:
- [ ] Teardown done, Billing checked.
- [ ] Gaps builders found are filed as issues.
