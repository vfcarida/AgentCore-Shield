# Runbook: what to do when an alarm fires

One section per alarm that notifies the alerts topic. Each section says what the alarm means, what to check first and
what to do. The alarms are defined in `infra/terraform/modules/slo`, `infra/terraform/modules/security-foundation` and
their CDK equivalents. Nothing here has been run against a deployed stack, so treat the first real incident as a test of
this page and fix it afterwards.

**Rules for every incident**

- Do not turn off a control to restore service. The stack fails closed on purpose, so an error that denies requests is a
  safe error. Fix the cause and keep the control on.
- Do not paste tokens, prompts or customer data into a ticket or a chat. Logs hold identifiers and hashes. Use those.
- A denied call is not an outage. Check `UserErrors` and `DenyDecisions` before you call a spike an incident.

## Where to look first

| Question | Where |
|---|---|
| Is the Gateway failing or slow? | CloudWatch dashboard `<prefix>-slo`, rows "SLOs", "Latency" and "Traffic" |
| Which function fails? | The same dashboard, row "Functions", then the log group of that function |
| Are policies denying more than usual? | Dashboard row "Policy engine" |
| Did someone change infrastructure by hand? | The latest "Drift detection" run in GitHub Actions, and `docs/DRIFT_DETECTION.md` |
| Are approvals stuck? | Dashboard row "Approval workflow", and `docs/HITL_APPROVAL.md` |

## `<prefix>-slo-error-burn-fast`

**Means.** More than 1.44 % of Gateway requests fail with a system error, in both the last hour and the last five
minutes. At that rate a 30-day error budget lasts about two days.

**Check.**

1. Row "Traffic": do `SystemErrors` and `Invocations` rise together, or do `SystemErrors` rise alone?
2. Row "Functions": which Lambda has errors or throttles? An interceptor that errors makes the Gateway fail closed.
3. The log group of that function, for the error type and the request identifier.
4. Row "AgentCore Runtime and Memory": are the runtimes or the Memory erroring too?

**Do.**

- A function fails after a deploy: roll back to the previous version of the code and apply. The package build is
  reproducible (`scripts/build_lambdas.py --verify`), so the previous commit gives the previous package.
- A downstream dependency throttles (Bedrock, the Memory): reduce the load first. Raise a quota only after you know
  the cause.
- The schema-pin guard returns 503 for a tool: the tool has no pinned schema, or the pin store is unreachable. Check
  `tools/mcp-lambdas/schemas/` and the pin store before you touch the guard. Never bypass it.
- Nothing explains it and the dashboard shows no data: the metric dimensions may not match what the dashboard reads
  (see "Not verified" in `docs/SLO.md`).

## `<prefix>-slo-error-burn-slow`

**Means.** The error rate is above 0.6 % over six hours and 30 minutes. The budget is draining slowly, so there is time
to find the cause.

**Do.** Follow the checks of the fast-burn alarm. Look for a change that began about when the rate rose: a deploy, a
policy change, a new tool or a new tenant with unusual traffic. Open a ticket if it does not clear within the day.

## `<prefix>-slo-latency-p99`

**Means.** The p99 of the Gateway `Duration` was above the target (1000 ms by default) for three consecutive
five-minute periods. `Duration` covers the interceptors and the target.

**Check.**

1. Row "Latency": compare "first byte" with "target execution time". If the target takes most of the time, the
   tool is slow and the Gateway is not.
2. Row "Functions": p99 duration of the interceptors. A cold start or a slow Bedrock call in the memory guard shows
   here.
3. Row "Policy engine": guardrail evaluation time.

**Do.** Fix the slowest part. If the traffic is new, run `scripts/load_test.py` against a development Gateway to see
whether the target is within the SLO under load. Change `slo_latency_ms` only after you decide the target was wrong,
and record why.

## `<prefix>-security-alert`

**Means.** One of two alarms is in alarm: `<prefix>-security-policy-denies` (more than `policy_deny_threshold` denied
calls in the window) or `<prefix>-drift-detected`. Look at which one before you do anything else.

### Policy denials spike

A denial is the control working. A spike can be a prompt-injection campaign, a stolen token, a misconfigured client or
a policy that became too strict.

**Check.**

1. Row "Policy engine": which policy and which tool deny?
2. The structured logs of the denials: group by `tenantId`, tool and caller. Logs carry identifiers and hashes, not
   prompts.
3. One caller, one tenant: likely abuse or a broken client. Many callers and one tool: likely a policy or schema
   change.

**Do.**

- Abuse: revoke the caller's access at the identity provider. Rotate the client secret if a token leaked. Do not add
  a permit to let the traffic through.
- A policy that is too strict after a change: fix the policy in `control-library/` through a normal change and apply
  it. Run `uv run python scripts/kiro-hooks/validate_controls.py --all` first.
- Normal denials (a red-team run causes many): raise `policy_deny_threshold`.

### Drift detected

Someone changed a resource outside Terraform. Follow "Resolve drift" in `docs/DRIFT_DETECTION.md`. Find out who
changed it and why before you put the resource back, because the change may have been an emergency fix.

## `<prefix>-drift-check-missing`

**Means.** The drift check has not reported for two days. Nobody is checking, and silence is not a pass.

**Do.** Open the "Drift detection" workflow in GitHub Actions. Find out whether it is disabled, skipped for missing
variables or failing before it reports. `docs/DRIFT_DETECTION.md` lists the variables. After a fix, run the workflow by
hand and confirm the summary says "No drift".

## `<prefix>-slo-no-traffic` (off by default)

**Means.** Fewer than one request per five-minute period for longer than `slo_no_traffic_minutes`. Either callers are
cut off from the Gateway, or the metrics stopped arriving with the dimension the alarms read.

**Check.**

1. Can a caller reach the Gateway URL with a valid token? Run one read call by hand.
2. In CloudWatch All metrics, `AWS/Bedrock-AgentCore`: does `Invocations` exist for the Gateway ARN, and with which
   dimensions?

**Do.** Restore the path if callers are cut off. If the dimensions differ from what the dashboard reads, change them
as `docs/SLO.md` describes.

## `<prefix>-canary-failure` (off unless the canary is created)

**Means.** The Gateway canary succeeded in less than 90 percent of its runs for two periods in a row, or stopped
reporting. Each run sends one request with no credentials and expects a denial in time (`docs/CANARY.md`).

**Check.** Read the log group of the canary (`/aws/lambda/cwsyn-<prefix>-gw-canary-*`). Each failed run logs
`canary_failed` with the host and a reason.

- **"accepted an anonymous request".** The Gateway answered an unauthenticated call with 2xx. Treat it as a security
  incident now, not at the end of the day. Check the Gateway's authorizer configuration, and who changed it (the audit
  trail, if you created it, and the drift check in `docs/DRIFT_DETECTION.md`). Do not add a permit to make it pass.
- **"unexpected HTTP status" 5xx, or "no answer".** The Gateway is down or unreachable. Follow `<prefix>-slo-error-burn-fast`.
- **"over the limit".** Follow `<prefix>-slo-latency-p99`.
- **No runs at all.** Check the state of the canary (`aws synthetics get-canary --name <prefix>-gw-canary`). A stopped
  canary, a retired runtime version or a missing permission all look like silence, and the alarm treats silence as
  failure.

**Do.** Fix the cause. If the canary itself is wrong (the Gateway was changed on purpose and now answers another
status), change the script and its test, not the alarm.

## Policy-mode change

**What it means.** The EventBridge rule `<prefix>-policy-changes` saw one of `UpdateGateway`, `DeleteGateway`,
`CreatePolicy`, `UpdatePolicy`, `DeletePolicy`, `UpdatePolicyEngine` or `DeletePolicyEngine` in CloudTrail. The message on
the alerts topic is the CloudTrail event. `UpdateGateway` is the call that can switch the policy engine from `ENFORCE` to
`LOG_ONLY` or detach it; with `LOG_ONLY` every Cedar decision is logged and nothing is denied. A deploy also raises this
alert, so the first question is whether a deploy was running.

**Check first.**

1. Who made the call: `detail.userIdentity.arn` in the event. Was it the deploy role, during a planned change?
2. What the Gateway looks like now: `aws bedrock-agentcore-control get-gateway --gateway-identifier <id>`; look at
   `policyEngineConfiguration` (mode `ENFORCE`, the engine ARN of this stack).
3. For a policy call: `aws bedrock-agentcore-control list-policies --policy-engine-id <id>` and compare the names with
   `output.policy_names` of Terraform (or the CDK template).

**Do.**

- If the change was not planned, apply the stack again from the reviewed commit (`terraform apply` or `cdk deploy`):
  it sets `ENFORCE` and the policies back. Then treat the principal that made the call as compromised: rotate its
  credentials and read CloudTrail for its other calls.
- To deny the call next time instead of only seeing it, turn on the policy-mode guard SCP: `enable_org_scps = true` and
  `policy_admin_principal_arn = "<the role that runs Terraform>"` (CDK: `approvedMcpServicePrincipal` and
  `policyAdminPrincipalArn`). Only that principal may then make the seven calls. Apply it from the Organizations
  management account; an SCP does not apply to that account itself. A wrong ARN locks every deployer out of the Gateway:
  test on a sandbox OU first.
- Do not turn the alert off because deploys raise it. Filter by `userIdentity.arn` in the subscriber instead.

## A payment waits for approval too long

Not an alarm. The approval workflow has its own notification topic, separate from the alerts topic, so approval details
do not go to operations. See `docs/HITL_APPROVAL.md` for who may decide and how a pending request is listed. A request
that nobody decides times out and the payment does not happen. That is the safe result. Do not approve in the place of
the approver.

## After the incident

1. Write what happened, what you saw, what you did and what you would change. Use identifiers, not data.
2. Add a test or an alarm for the cause if there was none. Findings go in `red-team/FINDINGS.md` when a control had a
   gap, as F1 to F12 do.
3. Fix this page where it was wrong or slow to use.

## Not verified

- No alarm on this page has fired in a real account. The steps follow how the stack is built, not an incident.
- The policy-change rule assumes AgentCore control-plane calls reach EventBridge as `AWS API Call via CloudTrail` events
  with `eventSource` `bedrock-agentcore.amazonaws.com`. No such event has been received. The CLI commands in
  "Policy-mode change" were not run.
- The dashboard rows and widgets are named as the templates define them. They have not been seen with data.
- No on-call rota, escalation path or communication plan is defined here. Those belong to the adopting organization.
