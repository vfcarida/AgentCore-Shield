# SLO dashboard and burn-rate alarms

Both stacks create a CloudWatch dashboard `<prefix>-slo` and four notifying alarms for the MCP Gateway (`infra/terraform/modules/slo`, `infra/cdk/lib/slo.ts`). They are on by default (`create_slo`, `createSlo`). Dashboards and alarms are billed by CloudWatch; turn them off if you do not want that cost.

**Status.** The templates are tested offline (Terraform mock providers, CDK template tests). Nothing has been deployed, so no widget has been seen with data. See "Not verified" below.

## The three objectives

| SLO | Target | Measured as |
|---|---|---|
| Availability | 99.9 % (`slo_availability_target_pct`) | `100 * (1 - SystemErrors / Invocations)` of the Gateway |
| Error rate | below 0.1 % (the error budget, 100 minus the target) | `100 * SystemErrors / Invocations` |
| Latency | p99 below 1000 ms (`slo_latency_ms`) | p99 of the Gateway `Duration`, the whole request including the interceptors and the target |

Client errors (`UserErrors`, including a request that a policy denies) and throttles do not count against availability. A denied refund is the control working, not an outage. They are on the dashboard so that a rise is visible.

## Where the numbers come from

AgentCore publishes Gateway metrics by default in the `AWS/Bedrock-AgentCore` namespace, one-minute batches, with the Gateway ARN as the `Resource` dimension: `Invocations`, `SystemErrors`, `UserErrors`, `Throttles`, `Latency` (time to first byte), `Duration` and `TargetExecutionTime`. ([AWS documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-gateway-metrics.html).) The dashboard also reads the standard `AWS/Lambda` metrics of the functions the stack creates, and `AWS/States` and `AWS/ApiGateway` for the approval workflow when `create_hitl` is on. No code in this repository publishes a metric for the SLOs.

## Alarms

Burn rate is how many times faster than allowed the error budget is spent. The alarms use two windows each, so a short blip does not page and a real outage does not wait for a long window.

| Alarm | Fires when | Windows | Threshold (99.9 %) | Notifies |
|---|---|---|---|---|
| `<prefix>-slo-error-burn-fast` | both windows are above the threshold | 1 hour and 5 minutes | 14.4 x budget = 1.44 % errors | alerts topic |
| `<prefix>-slo-error-burn-slow` | both windows are above the threshold | 6 hours and 30 minutes | 6 x budget = 0.6 % errors | alerts topic |
| `<prefix>-slo-latency-p99` | p99 `Duration` above the target for 3 consecutive 5-minute periods | 15 minutes | 1000 ms | alerts topic |
| `<prefix>-security-alert` | the policy-denials alarm or the drift alarm is in ALARM (composite, OR) | 5 minutes, 2 periods | more than 10 denied calls (`policy_deny_threshold`) | alerts topic |

A fast burn of 14.4 spends 2 % of a 30-day budget in an hour; a slow burn of 6 spends 5 % in six hours. These are the usual starting values from the Google SRE workbook. The four window alarms (named `<prefix>-slo-error-burn-<fast|slow>-<long|short>`) have no actions of their own; only the composites notify. With no traffic the metrics have no data, and the alarms treat that as healthy: no traffic is not an outage of the service, and the latency and error alarms cannot see a Gateway that nobody calls.

### Security alarm

`<prefix>-security-policy-denies` reads `DenyDecisions` (Sum, 5 minutes, 2 periods in a row) from the AgentCore policy engine. Denials are the control working, so they do not count in the SLOs; a spike of them can mean a prompt-injection campaign, a stolen token or a policy that is too strict. The composite `<prefix>-security-alert` is in ALARM when that alarm or the drift alarm (`<prefix>-drift-detected`) is. The drift alarm also notifies on its own, so an open denial spike never hides a drift; the cost is two messages for one drift. Some denials are normal (the red-team suite causes many), so set `policy_deny_threshold` above your usual rate. The input alarm has no action of its own. This is a view of one security state in the console and one rule to tune, not a large cut in the number of messages.

## Not verified

- **Dimension sets.** The AWS page says the Gateway metrics use the dimensions Operation, Protocol, Method, Resource and Name, and its alarm example filters on `Resource` alone. The dashboard and alarms use `Resource` alone. If the Metrics console shows that `Invocations` is published only with other dimension combinations, the graphs will be empty and the alarms will stay in "no data". Check this first in a development account (CloudWatch, All metrics, `AWS/Bedrock-AgentCore`) and change `Resource` to the combination you see.
- **Policy dimensions.** The AWS page lists `OperationName`, `PolicyEngine`, `Policy`, `TargetResource`, `ToolName` and others, but not which combinations `DenyDecisions` is published with. The alarm uses `OperationName = AuthorizeAction` and `PolicyEngine`. If your account publishes another combination, the alarm stays in no data (which counts as healthy) and the security alarm only reacts to drift. Look at the metric in the console and set `policy_deny_dimensions` (CDK `policyDenyDimensions`).
- **Traffic.** Run some tool calls through the Gateway and check each widget and the expression `100 * (1 - errors / requests)`.
- **Alarm behaviour.** The burn-rate alarms were not triggered. Test them once with a target that always fails.

## Layers that are not on the dashboard

The request was to show four layers: edge, runtime, gateway and memory.

- **Gateway:** done (above), plus the Lambda functions behind it.
- **Edge (the Playground BFF):** not covered. It does not run in this stack, and no metric exists for it.
- **Runtime, Memory and Policy widgets:** AgentCore publishes metrics for them in the same namespace (for example Runtime `Latency` and `OverheadLatency`, Policy `AllowDecisions`, `DenyDecisions` and `GuardrailLatency`). The AWS pages do not list their dimension sets for Runtime and Memory, and for Policy they do not say which combinations each metric uses. A widget with a guessed dimension set would be empty, so these are left out. Only the one alarm on `DenyDecisions` above exists, with its dimensions open to override. After the first deploy, look at the metrics in the console and add widgets for the combinations you see.
- **Cedar evaluation time** is a Policy metric of AgentCore, not something the interceptors measure. The interceptors do not publish a drift-check time either.
- **Cost** is not on this dashboard. Budgets and anomaly detection are in `security-foundation` (`monthly_budget_usd`).

## Settings

| | Terraform | CDK (`-c shield=...`) |
|---|---|---|
| On or off | `create_slo` (default true) | `"createSlo"` |
| Availability target | `slo_availability_target_pct` | `"sloAvailabilityTargetPct"` |
| Latency target | `slo_latency_ms` | `"sloLatencyMs"` |

The burn rates are module inputs (`fast_burn_rate`, `slow_burn_rate`; CDK `fastBurnRate`, `slowBurnRate`). The alarm names start with the stack prefix, which the alerts topic policy requires.
