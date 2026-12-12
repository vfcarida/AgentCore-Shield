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

## What the dashboard shows

The dashboard is a list of rows of two widgets. A row that does not apply is left out and leaves no gap.

| Row | Widgets |
|---|---|
| SLOs | Availability with its target; error rate with the budget and the fast-burn line |
| Latency | Request duration p50 and p99 with the target; first byte against target execution time |
| Functions | p99 duration; errors and throttles of the Lambda functions the stack creates |
| AgentCore Runtime and Memory | Latency p99, platform overhead p99, system errors and throttles of the runtimes; latency, errors and throttles of the Memory |
| Policy engine | Allowed and denied decisions; guardrail evaluation time p99 |
| Approval workflow | State machine executions; approval API 5xx and p99 latency (with `create_hitl`) |
| Traffic | Invocations, system errors, user errors and throttles of the Gateway; the SLO alarms |

The Runtime, Memory and Policy widgets do not name dimensions. AWS does not list the dimension sets of those metrics, so each widget uses a CloudWatch `SEARCH` on the namespace, the metric name and the stack prefix, for example `SEARCH(' Namespace="AWS/Bedrock-AgentCore" runtime shield MetricName="Latency" ', 'p99', 300)`. The prefix matches the resource names (`<prefix>_<runtime>`, `<prefix>_memory`, `<prefix>_policies`). The widgets therefore show every runtime of the stack and do not break when the dimension sets differ from what the documentation suggests. A prefix that other resources in the account share (`prod`, say) will also match those. Turn them off with `slo_include_agentcore_layers = false` (CDK `sloIncludeAgentcoreLayers`).

## Alarms

Burn rate is how many times faster than allowed the error budget is spent. The alarms use two windows each, so a short blip does not page and a real outage does not wait for a long window.

| Alarm | Fires when | Windows | Threshold (99.9 %) | Notifies |
|---|---|---|---|---|
| `<prefix>-slo-error-burn-fast` | both windows are above the threshold | 1 hour and 5 minutes | 14.4 x budget = 1.44 % errors | alerts topic |
| `<prefix>-slo-error-burn-slow` | both windows are above the threshold | 6 hours and 30 minutes | 6 x budget = 0.6 % errors | alerts topic |
| `<prefix>-slo-latency-p99` | p99 `Duration` above the target for 3 consecutive 5-minute periods | 15 minutes | 1000 ms | alerts topic |
| `<prefix>-security-alert` | the policy-denials alarm or the drift alarm is in ALARM (composite, OR) | 5 minutes, 2 periods | more than 10 denied calls (`policy_deny_threshold`) | alerts topic |
| `<prefix>-slo-no-traffic` (off by default) | fewer than one request in every 5-minute period for `no_traffic_minutes` | 60 minutes by default | 1 request | alerts topic |

A fast burn of 14.4 spends 2 % of a 30-day budget in an hour; a slow burn of 6 spends 5 % in six hours. These are the usual starting values from the Google SRE workbook. The four window alarms (named `<prefix>-slo-error-burn-<fast|slow>-<long|short>`) have no actions of their own; only the composites notify. With no traffic the metrics have no data, and the burn-rate and latency alarms treat that as healthy: no traffic is not an outage of the service, and those alarms cannot see a Gateway that nobody calls.

### No-traffic alarm

The silence that the other alarms ignore can hide two real problems: the Gateway is cut off from its callers, or its metrics do not arrive with the `Resource` dimension that the dashboard and the alarms read. The no-traffic alarm catches both, because it treats missing data as "no request". It is off by default, because a development Gateway that nobody calls would alarm all night. Turn it on (`slo_alarm_on_no_traffic = true`, CDK `sloAlarmOnNoTraffic`) once the Gateway has steady traffic, and set `slo_no_traffic_minutes` (a multiple of 5) to the longest quiet period that is normal.

### Security alarm

`<prefix>-security-policy-denies` reads `DenyDecisions` (Sum, 5 minutes, 2 periods in a row) from the AgentCore policy engine. Denials are the control working, so they do not count in the SLOs; a spike of them can mean a prompt-injection campaign, a stolen token or a policy that is too strict. The composite `<prefix>-security-alert` is in ALARM when that alarm or the drift alarm (`<prefix>-drift-detected`) is. The drift alarm also notifies on its own, so an open denial spike never hides a drift; the cost is two messages for one drift. Some denials are normal (the red-team suite causes many), so set `policy_deny_threshold` above your usual rate. The input alarm has no action of its own. This is a view of one security state in the console and one rule to tune, not a large cut in the number of messages.

## Give it traffic

`scripts/load_test.py` sends a steady stream of calls to one tool through your own Gateway and prints the p50, p95 and p99, the error rate and whether both are within the SLO. It uses `GatewayClient`, so the URL must be a Gateway host for the Region and only the tool you name is called. It needs `--i-own-this-gateway` and a bearer token in `GATEWAY_TOKEN`, never on the command line. The rate is capped at 50 per second and the time at one hour. Use a read tool.

```bash
GATEWAY_TOKEN=... uv run python scripts/load_test.py \
  --url https://<id>.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp --region us-east-1 \
  --tool customer-db___query_customer --arguments '{"customerId": "c-1001"}' \
  --rps 5 --duration 600 --i-own-this-gateway
```

## Not verified

- **Dimension sets of the Gateway.** The AWS page says the Gateway metrics use the dimensions Operation, Protocol, Method, Resource and Name, and its alarm example filters on `Resource` alone. The SLO widgets and alarms use `Resource` alone. If the Metrics console shows that `Invocations` is published only with other dimension combinations, the graphs will be empty and the burn-rate alarms will stay in "no data". The no-traffic alarm would then fire, which is how you find out. Check this first in a development account (CloudWatch, All metrics, `AWS/Bedrock-AgentCore`) and change `Resource` to the combination you see.
- **Policy dimensions.** The AWS page lists `OperationName`, `PolicyEngine`, `Policy`, `TargetResource`, `ToolName` and others, but not which combinations `DenyDecisions` is published with. The alarm uses `OperationName = AuthorizeAction` and `PolicyEngine`. If your account publishes another combination, the alarm stays in no data (which counts as healthy) and the security alarm only reacts to drift. Look at the metric in the console and set `policy_deny_dimensions` (CDK `policyDenyDimensions`). The Policy widgets are not affected, because they search by name.
- **Searches.** The `SEARCH` expressions follow the CloudWatch syntax (partial matches on the namespace, the metric name and dimension values), but they were not run. A search returns at most 500 series per graph and finds metrics that reported in the last two weeks.
- **Traffic.** Run `scripts/load_test.py` and check each widget and the expression `100 * (1 - errors / requests)`.
- **Alarm behaviour.** The burn-rate alarms were not triggered. Test them once with a target that always fails.

## What is not on the dashboard

- **Edge (the Playground BFF):** not covered. It does not run in this stack, and no metric exists for it.
- **Cedar evaluation time** is a Policy metric of AgentCore, not something the interceptors measure. The interceptors do not publish a drift-check time either.
- **Cost** is not on this dashboard. Budgets and anomaly detection are in `security-foundation` (`monthly_budget_usd`).

## Settings

| | Terraform | CDK (`-c shield=...`) |
|---|---|---|
| On or off | `create_slo` (default true) | `"createSlo"` |
| Availability target | `slo_availability_target_pct` | `"sloAvailabilityTargetPct"` |
| Latency target | `slo_latency_ms` | `"sloLatencyMs"` |
| Runtime, Memory and Policy widgets | `slo_include_agentcore_layers` (default true) | `"sloIncludeAgentcoreLayers"` |
| No-traffic alarm | `slo_alarm_on_no_traffic`, `slo_no_traffic_minutes` | `"sloAlarmOnNoTraffic"`, `"sloNoTrafficMinutes"` |

The burn rates are module inputs (`fast_burn_rate`, `slow_burn_rate`; CDK `fastBurnRate`, `slowBurnRate`). The alarm names start with the stack prefix, which the alerts topic policy requires.
