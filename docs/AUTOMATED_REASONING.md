# Automated Reasoning and the refund rules

The refund rules of this repository exist in three places, and they do not say the same thing. This page says what each
one does, shows with a solver which rules are enforced and which are not, and lists the decision that is left to the
owner.

## What Automated Reasoning is here

`control-library/automated-reasoning/refund-compliance-rules.json` is an Automated Reasoning policy in the shape that
Amazon Bedrock Guardrails takes: six variables and five rules written as SMT-LIB expressions. The `guardrails-ar` module
of both stacks creates the policy and attaches it to the guardrail (`createAutomatedReasoningPolicy`).

It is a Guardrails feature, and AWS documents what that means: it checks natural-language content (a prompt or a model
response) by translating it into logic with models, **in detect mode only**: it returns findings and does not block. It
adds latency that grows with the number of variables, and `ApplyGuardrail`, `Converse` and `InvokeModel` are where its
findings come back. It is not a call that a Gateway makes on every refund, and it is not the enforcement of a refund.

In this repository one tool calls it: `policy-auditor___check_claim_compliance`, in the MCP tools Lambda behind the
Gateway. The tool reads the claim text from the claims table (the model only names the claim), applies the pinned
guardrail, and records the verdict on the claim; `policy-auditor___approve_claim` refuses a claim whose recorded verdict
is not COMPLIANT. The policy auditor agent has no Bedrock permission. Whether the Lambda role also needs `kms:Decrypt`
on the guardrail's key was not checked.

| Rule | Says | Written in |
|---|---|---|
| R1 | A refund above the order total is not eligible. | `refund-compliance-rules.json` |
| R2 | A refund more than 30 days after the purchase is not eligible. | `refund-compliance-rules.json` |
| R3 | A refund of an item that was not returned is not eligible. | `refund-compliance-rules.json` |
| R4 | An eligible refund of 250 USD or more needs a human approval. | `refund-compliance-rules.json` |
| R5 | A refund above 5,000 USD is never eligible. | `refund-compliance-rules.json` |

## What the request path enforces

The Gateway enforces `control-library/cedar/01-refund-abac.cedar`: the scope `finance:refund`, an amount under 250 USD,
or an amount of 250 or more with an approval token present. The refund tool then checks that the order exists for the
tenant, that the amount fits in what is left of the order, and, from 250 USD, that the approval is valid, belongs to this
order and amount, and has not been used. Neither one sees a purchase date, whether the item came back, or a maximum.

## The proof

`control-library/tests/test_refund_policy_smt.py` reads the rules file as SMT-LIB with the z3 solver and answers, for
every possible request and not for a sample:

1. **The rules are consistent and each is necessary.** An eligible refund exists, and for each rule there is a request
   that only that rule forbids.
2. **The model agrees with the code.** The model of the Cedar policy gives the same decision as the engine that the
   red-team runs, on a grid of amounts (0.01 to 1,000,000), with and without a token and the scope. The three thresholds
   (Cedar, the tool, the rules) are the same number, 250.
3. **Which rules the path enforces.** A rule is enforced when no request can get through the path and break it.

| Rule | Enforced? | By |
|---|---|---|
| R1 not above the order total | Yes | The refund tool (it checks the balance left, which is stricter) |
| R4 approval from 250 USD | Yes | The Cedar policy (a token must be present) and the tool (the approval must be valid) |
| R2 within 30 days | **No** | Nothing. The order record has no purchase date. |
| R3 item returned | **No** | Nothing. The order record has no returned flag. |
| R5 at most 5,000 USD | **No** | Nothing. An approved refund of 7,500 USD on a 12,000 USD order goes through. |

The solver returns a request that breaks each of the three. `tools/mcp-lambdas/tests/test_refund_rule_gaps.py` confirms
the last one on the tool itself: a refund of 7,500 USD, approved by a human, is paid.

The set of unenforced rules is pinned in the test (`KNOWN_UNENFORCED`). When a rule gets an enforcement point, the test
fails and says so: take the rule out of the set and update this page and F13 in `red-team/FINDINGS.md`.

```bash
uv run pytest control-library/tests/test_refund_policy_smt.py tools/mcp-lambdas/tests/test_refund_rule_gaps.py
```

z3 is a development dependency. It runs in the tests and is not deployed.

## Why the check never returns `valid`

In the sandbox run the check returned `satisfiable` for every seeded claim, so every claim was `NOT_COMPLIANT`. The
likely cause is how the tool calls `ApplyGuardrail`, not the rules:

- `ApplyGuardrail` treats every content block as a **claim** to validate unless a `qualifiers: ["query"]` marks it as
  user-side input, and it needs at least one claim block
  ([AWS: Integrate Automated Reasoning checks](https://docs.aws.amazon.com/bedrock/latest/userguide/integrate-automated-reasoning-checks.html)).
  `compliance.guardrail_check` sends the stored claim text as one block, so the facts in it ("purchased 12 days ago,
  returned unused") are validated as claims. Facts that agree with the rules but follow from nothing are
  `satisfiable`; `valid` needs a statement that follows from the premises.
- The claim text names the order but not its total, so R1 (not above the order total) cannot decide eligibility
  even with the premises marked. The claims table has no `orderId` field to look the total up.

A fix, **not applied**: send the claim text and the order total as a `query` block, and one fixed statement ("The
refund described above is eligible.") as the claim block. Expected on the seeds: `claim-2001` (120 USD, 12 days,
returned) `valid`; `claim-2003` (45 days, not returned) `invalid`. It needs an `orderId` on each claim and a read of
the order in the tool. It changes only what the live service answers, so it has to be checked with one live call per
seeded claim; offline tests can check the request shape only.
## The decision that is open (F13)

R2, R3 and R5 are declared and not enforced. The thresholds in the file are marked "illustrative defaults", so which of
these is a real business rule is for the owner of the refund policy to say. Each choice has a cost:

- **R5, a hard maximum.** Add a `forbid` for `amountUsd > 5000` to the Cedar file and the same check to the tool. It is
  small, and it changes the number of Cedar statements (19 becomes 20 in the Terraform root test), the engine model of
  the red-team, and the generated scenarios (a benign case of 7,500 USD with a token is now denied).
- **R2 and R3.** The orders need a purchase date and a returned flag, the tool needs to check them, and whoever records
  a return needs a place to do it. That is a change to the data model, not to a policy.
- **Or leave them as they are**, and say in the rules file that R2, R3 and R5 are guidance for the detect-mode check, not
  enforcement. Then nobody reads the five rules as a guarantee.

The `ApplyGuardrail` change above is separate from this choice: without it the compliance check approves no claim,
whatever the rules say.

Until one of these is chosen, do not describe the refund path as enforcing the five rules.

## What was asked for and not built

The request that led to this page described a `boto3.client('automated-reasoning')` with `check_satisfiability` and an
UNSAT core, called by the Gateway on each refund within 50 ms. None of that is an AWS API, and the numbers in it do not
match the policy of this repository: the maximum there was 500 USD (here 5,000 as a hard maximum), the approval
threshold 100 USD (here 250) and an annual cap of 1,000 USD per user (no such rule exists, and the tool keeps no yearly
total). Changing the policy to those numbers is a business decision, and it was not taken. The idea behind the request,
formal checking of the refund policy, is what the test above does, with a solver, before deployment.

## Not verified

- The model of the enforcement path is written by hand in the test. The differential test ties the Cedar part to the
  engine model of the red-team, and the witnesses tie the tool part to the tool. `control-library/tests/test_cedar_engine.py`
  runs the Cedar files under the official engine (Cedar 4.12) over a grid of requests and requires the same decisions
  as that model. The AgentCore policy validator has not run on them.
- The policy was deployed once in a sandbox guardrail ([LIVE_RUN_2026-12.md](LIVE_RUN_2026-12.md)). It parses after
  one change (variable type `NUMBER`, L1). On the seeded claim texts the check returns `satisfiable`, never `valid`,
  so the compliance check marks every claim `NOT_COMPLIANT` and no claim can be approved. How it translates real
  prompts and responses is not known.
- The solver proves what the model says. A rule that is enforced somewhere that the model does not include (a second
  tool, a database constraint) would show as unenforced here.
