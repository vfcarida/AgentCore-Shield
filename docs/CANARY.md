# Gateway canary

A CloudWatch Synthetics canary sends one request to the MCP Gateway every five minutes. It sends no credentials. A
healthy Gateway that fails closed answers `401` (or `403`) fast. Both stacks can create the canary, an alarm and a
dashboard (`create_canary` in Terraform, `createCanary` in CDK). It is off by default: a canary is billed per run.

**Status.** The code, the templates and the alarm are tested offline (the script with a fake opener, Terraform mock
providers, CDK template tests). Nothing has been deployed and the canary has never run in an account. See "Not
verified".

## What a run checks

The script (`tools/canary/src/gateway_canary.py`) POSTs a JSON-RPC `tools/list` to `GATEWAY_URL` with no `Authorization`
header. The run **fails** when:

| The Gateway... | Why it fails |
|---|---|
| answers 2xx | An anonymous caller was accepted. The authorizer is not doing its job. This is a security failure, and the alarm tells you. |
| answers anything but 401 or 403 (5xx, a redirect, another 4xx) | The Gateway is down, misconfigured or changed. A redirect is not followed. |
| does not answer within `TIMEOUT_SECONDS` (10) | Unreachable or hung. |
| answers 401 or 403 slower than `LATENCY_MS` (2000) | Too slow. The limit applies to one request, measured by the script. |

Before it sends anything the script checks that `GATEWAY_URL` is an `https` AgentCore Gateway host (no user info, port,
query or fragment), so the canary cannot be pointed at another address. A bad setting fails the run before any request.
The log line holds the host, the status and the time, never a response body.

The canary calls no tool and changes nothing. It does not show that an authenticated call works: for that you need a
client of your own (see "What it does not cover").

## The alarm and the dashboard

`<prefix>-canary-failure` goes into alarm when `SuccessPercent` is below `success_threshold_pct` (90) for two periods of
`schedule_minutes` in a row. It notifies the alerts topic when it fires and when it recovers. **Missing data counts as
failing**: a canary that was stopped, deleted or cannot start sends nothing, and silence is not a pass. The alarm name
starts with the stack prefix, which the alerts topic policy needs.

The dashboard `<prefix>-canary` shows the success percentage with the alarm threshold, the duration of the runs, the
failed runs and the alarm. The `Duration` metric is the whole run, including its start-up, so it is larger than the
request time. The request time is checked inside the script and shows as a failed run, not as its own metric.

About "p99 under 2 seconds": a run checks one request. If `SuccessPercent` stays at 99 or above over a window, at least 99
percent of the runs got a denial within the limit. That is the statement the canary can support. It does not compute a
percentile of latency. The Gateway's own latency objectives are in [SLO.md](SLO.md).

## Settings

| | Terraform | CDK (`-c shield=...`) |
|---|---|---|
| Create it | `create_canary` (default false) | `"createCanary"` |
| How often | `canary_schedule_minutes` (5) | `"canaryScheduleMinutes"` |
| Latency limit | `canary_latency_ms` (2000) | `"canaryLatencyMs"` |
| Alarm threshold | `canary_success_threshold_pct` (90) | `"canarySuccessThresholdPct"` |
| Package | `canary_package_file` (`dist/canary/gateway-canary.zip`) | the script is read from `tools/canary/src` |

The canary name is `<prefix>-gw-canary` and Synthetics allows 21 characters, so the prefix can have 10.

## Deploy

```bash
uv run python scripts/build_canary.py        # Terraform: writes dist/canary/gateway-canary.zip
terraform apply -var create_canary=true
```

With CDK, set `createCanary` and deploy. Both stacks run the same script bytes. The runtime is pinned
(`syn-python-selenium-14.0`). Synthetics retires runtime versions, so check the
[runtime list](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_Synthetics_Library_python_selenium.html)
when you update.

Check it:

```bash
aws synthetics get-canary-runs --name <prefix>-gw-canary --max-results 5
```

Test the alarm in a development account: stop the canary (`aws synthetics stop-canary --name <prefix>-gw-canary`).
With no data the alarm goes to ALARM after two periods (about ten minutes at the default). Start it again to recover.

## Cost

Synthetics bills each run, and the canary runs 288 times a day at the default. The artifact bucket, the log group of the
canary and the alarm and dashboard are billed as usual. Raise `canary_schedule_minutes` if five minutes is more than you
need.

## What it does not cover

- **A user journey.** The request that asked for this described a browser journey: sign in, ask for a balance, read the
  answer. The Edge in this repository is a static Playground that replays recorded cassettes, with no sign-in form and no
  agent behind it, and there is no deployed URL. A browser canary would test nothing of the stack. The script in that
  request also held a username and password, which this repository's rules forbid.
- **An authenticated call.** To check that a real tool call works, add a client that can call the Gateway with a
  narrow scope, keep its secret in Secrets Manager, and extend the script. The identity pool of this stack has only a
  public PKCE client, so nothing here can mint such a token without a person. Do not give the canary a broad scope: it
  would be a standing credential.
- **Screenshots.** The script starts no browser, so there are none. The run artifacts and the canary's log hold the
  result.

## Not verified

- That a real Gateway answers an unauthenticated `tools/list` with 401 or 403 and not with another status. If your
  Gateway answers differently, the first runs fail and show the status in the log.
- That a canary with this script runs in `syn-python-selenium-14.0` as written (the file name, the handler and the
  `aws_synthetics` import follow the runtime documentation).
- That the role has every permission Synthetics needs. It has what the documentation names for a canary that does not use
  a VPC or tracing. If a run fails to start, read the canary's log group for `AccessDenied`.
- That the `Duration`, `SuccessPercent` and `Failed` metrics and the `CanaryName` dimension are as the dashboard and the
  alarm assume.
