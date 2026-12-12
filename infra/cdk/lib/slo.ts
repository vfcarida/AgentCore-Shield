// SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md). Mirrors infra/terraform/modules/slo.
//
// SLIs come from the metrics AgentCore publishes by default in AWS/Bedrock-AgentCore (Invocations, SystemErrors,
// UserErrors, Throttles, Duration, TargetExecutionTime). Nothing in the code publishes a custom metric for them.
//
// - Availability = 1 - SystemErrors / Invocations. Client errors (4xx, including policy denials) are not failures of
//   the service, so they do not spend the budget. Throttles are shown, and do not spend it either.
// - Latency = p99 of Duration, the whole request including the interceptors and the target.
//
// Alarms follow the multiwindow burn-rate method: an alarm fires only when a long and a short window both burn the
// error budget faster than the given rate, so a short blip does not page and a real outage does not wait.
import { Stack, aws_cloudwatch as cloudwatch } from "aws-cdk-lib";
import { Construct } from "constructs";

const NS = "AWS/Bedrock-AgentCore";
/** Seconds of the long and the short window of each burn-rate alarm. */
const FAST = { long: 3600, short: 300 } as const;
const SLOW = { long: 21600, short: 1800 } as const;

export interface SloProps {
  readonly namePrefix: string;
  /** ARN of the MCP Gateway. AgentCore publishes its metrics with this ARN as the Resource dimension. */
  readonly gatewayArn: string;
  /** SNS topic for the burn-rate and latency alarms. */
  readonly alarmTopicArn: string;
  /** Names of the Lambda functions to show. */
  readonly functionNames?: readonly string[];
  /** Show the approval state machine and API. Needs stateMachineArn and approvalApiId. */
  readonly includeHitl?: boolean;
  readonly stateMachineArn?: string;
  readonly approvalApiId?: string;
  readonly availabilityTargetPct?: number;
  readonly latencySloMs?: number;
  /** 14.4 spends 2 percent of a 30-day budget in an hour. */
  readonly fastBurnRate?: number;
  /** 6 spends 5 percent of a 30-day budget in six hours. */
  readonly slowBurnRate?: number;
  /** Identifier of the AgentCore policy engine. Setting it creates the policy-denials alarm. */
  readonly policyEngineId?: string;
  /** Dimensions of DenyDecisions when your account publishes another combination than OperationName and PolicyEngine. */
  readonly policyDenyDimensions?: Readonly<Record<string, string>>;
  /** Denied tool calls in 5 minutes, for 2 periods in a row, that count as a security event. Some denials are normal. */
  readonly policyDenyThreshold?: number;
  /** Name of the drift alarm of security-foundation. The security alarm includes it; that alarm also notifies on its own. */
  readonly driftAlarmName?: string;
  /**
   * Show the AgentCore Runtime, Memory and Policy widgets (default true). They search the namespace by metric name and
   * by the stack prefix, so they do not depend on the dimension sets.
   */
  readonly includeAgentcoreLayers?: boolean;
  /** Alarm when the Gateway has no requests, or its metrics do not arrive with the Resource dimension. Off by default. */
  readonly alarmOnNoTraffic?: boolean;
  /** Minutes without a request before the no-traffic alarm fires: a multiple of 5, from 5 to 1440. */
  readonly noTrafficMinutes?: number;
}

/** Rounded to 3 decimals: 100 - 99.9 is 0.10000000000000142 in floating point. */
const r3 = (x: number): number => Math.round(x * 1000) / 1000;

type Widget = Record<string, unknown>;

export class Slo extends Construct {
  readonly dashboard: cloudwatch.CfnDashboard;
  readonly alarms: { readonly errorBurnFast: cloudwatch.CfnCompositeAlarm; readonly errorBurnSlow: cloudwatch.CfnCompositeAlarm; readonly latency: cloudwatch.CfnAlarm };
  /** Composite security alarm (policy denials or drift). Undefined when neither is configured. */
  readonly securityAlarm?: cloudwatch.CfnCompositeAlarm;
  /** Alarm for a Gateway without requests. Undefined when alarmOnNoTraffic is off. */
  readonly noTrafficAlarm?: cloudwatch.CfnAlarm;
  readonly errorBudgetPct: number;

  constructor(scope: Construct, id: string, props: SloProps) {
    super(scope, id);
    const stack = Stack.of(this);
    const prefix = props.namePrefix;
    const target = props.availabilityTargetPct ?? 99.9;
    const latencyMs = props.latencySloMs ?? 1000;
    const fastRate = props.fastBurnRate ?? 14.4;
    const slowRate = props.slowBurnRate ?? 6;
    const functions = props.functionNames ?? [];
    if (!(target > 90 && target < 100)) throw new Error("availabilityTargetPct must be above 90 and below 100.");
    if (!(latencyMs > 0)) throw new Error("latencySloMs must be positive.");
    const noTrafficMinutes = props.noTrafficMinutes ?? 60;
    if (!(noTrafficMinutes >= 5 && noTrafficMinutes <= 1440 && noTrafficMinutes % 5 === 0)) throw new Error("noTrafficMinutes must be a multiple of 5, from 5 to 1440.");
    const denyThreshold = props.policyDenyThreshold ?? 10;
    if (!(denyThreshold > 0)) throw new Error("policyDenyThreshold must be positive.");
    if (props.includeHitl && (!props.stateMachineArn || !props.approvalApiId)) throw new Error("includeHitl needs stateMachineArn and approvalApiId.");

    const budget = r3(100 - target);
    this.errorBudgetPct = budget;
    const fastThreshold = r3(fastRate * budget);
    const slowThreshold = r3(slowRate * budget);
    const region = stack.region;

    // ---- alarms ------------------------------------------------------------------------------------
    // The two windows of each burn-rate alarm are separate alarms without actions. A composite alarm needs both.
    const windows: Array<[string, number, number, number]> = [
      ["fast-long", FAST.long, fastThreshold, fastRate],
      ["fast-short", FAST.short, fastThreshold, fastRate],
      ["slow-long", SLOW.long, slowThreshold, slowRate],
      ["slow-short", SLOW.short, slowThreshold, slowRate],
    ];
    const windowAlarms = new Map<string, cloudwatch.CfnAlarm>();
    const alarmName = (key: string): string => `${prefix}-slo-error-burn-${key}`;
    for (const [key, period, threshold, rate] of windows) {
      const metric = (metricName: string): object => ({ namespace: NS, metricName, dimensions: [{ name: "Resource", value: props.gatewayArn }] });
      windowAlarms.set(key, new cloudwatch.CfnAlarm(this, `ErrorBurn-${key}`, {
        alarmName: alarmName(key),
        alarmDescription: `Gateway error rate over ${period / 60} minutes is above ${threshold} percent, ${rate} times the error budget of ${budget} percent. One window of a burn-rate alarm; the composite alarm decides.`,
        comparisonOperator: "GreaterThanThreshold",
        threshold,
        evaluationPeriods: 1,
        datapointsToAlarm: 1,
        // No traffic means no data, and no traffic is not an outage of the service.
        treatMissingData: "notBreaching",
        metrics: [
          { id: "rate", expression: "100 * errors / requests", label: "Error rate (%)", returnData: true },
          { id: "errors", metricStat: { metric: metric("SystemErrors"), period, stat: "Sum" }, returnData: false },
          { id: "requests", metricStat: { metric: metric("Invocations"), period, stat: "Sum" }, returnData: false },
        ],
      }));
    }
    const composite = (id: string, name: string, description: string, long: string, short: string): cloudwatch.CfnCompositeAlarm => {
      const created = new cloudwatch.CfnCompositeAlarm(this, id, {
        alarmName: name,
        alarmDescription: description,
        alarmRule: `ALARM(${alarmName(long)}) AND ALARM(${alarmName(short)})`,
        alarmActions: [props.alarmTopicArn],
      });
      created.addDependency(windowAlarms.get(long) as cloudwatch.CfnAlarm);
      created.addDependency(windowAlarms.get(short) as cloudwatch.CfnAlarm);
      return created;
    };
    const errorBurnFast = composite("ErrorBurnFast", `${prefix}-slo-error-burn-fast`,
      `Page: the Gateway spends its ${target} percent availability budget ${fastRate} times too fast (1 hour and 5 minute windows).`, "fast-long", "fast-short");
    const errorBurnSlow = composite("ErrorBurnSlow", `${prefix}-slo-error-burn-slow`,
      `Warning: the Gateway spends its ${target} percent availability budget ${slowRate} times too fast (6 hour and 30 minute windows).`, "slow-long", "slow-short");
    // Three consecutive 5-minute periods above the target: a sustained slowdown, not one slow call.
    const latency = new cloudwatch.CfnAlarm(this, "LatencyP99", {
      alarmName: `${prefix}-slo-latency-p99`,
      alarmDescription: `Gateway p99 request duration is above ${latencyMs} ms for 15 minutes.`,
      namespace: NS,
      metricName: "Duration",
      dimensions: [{ name: "Resource", value: props.gatewayArn }],
      extendedStatistic: "p99",
      period: 300,
      evaluationPeriods: 3,
      datapointsToAlarm: 3,
      threshold: latencyMs,
      comparisonOperator: "GreaterThanThreshold",
      treatMissingData: "notBreaching",
      alarmActions: [props.alarmTopicArn],
    });
    this.alarms = { errorBurnFast, errorBurnSlow, latency };

    // A spike of denied tool calls: a prompt-injection campaign, a stolen token, or a policy that is too strict.
    // The 4xx errors of the SLO do not show it, because a denial is the control working.
    const securityParts: string[] = [];
    let policyDeny: cloudwatch.CfnAlarm | undefined;
    if (props.policyEngineId !== undefined) {
      const dims = props.policyDenyDimensions ?? { OperationName: "AuthorizeAction", PolicyEngine: props.policyEngineId };
      policyDeny = new cloudwatch.CfnAlarm(this, "PolicyDeny", {
        alarmName: `${prefix}-security-policy-denies`,
        alarmDescription: `More than ${denyThreshold} tool calls denied by the policy engine in 5 minutes, twice in a row. One input of the security alarm.`,
        namespace: NS,
        metricName: "DenyDecisions",
        dimensions: Object.entries(dims).map(([name, value]) => ({ name, value })),
        statistic: "Sum",
        period: 300,
        evaluationPeriods: 2,
        datapointsToAlarm: 2,
        threshold: denyThreshold,
        comparisonOperator: "GreaterThanThreshold",
        treatMissingData: "notBreaching",
      });
      securityParts.push(`${prefix}-security-policy-denies`);
    }
    if (props.driftAlarmName !== undefined) securityParts.push(props.driftAlarmName);
    // One state for "something security-relevant is happening". The drift alarm also notifies on its own, so a drift
    // is never hidden by an open denial spike.
    if (securityParts.length > 0) {
      this.securityAlarm = new cloudwatch.CfnCompositeAlarm(this, "SecurityAlert", {
        alarmName: `${prefix}-security-alert`,
        alarmDescription: "Security event: a spike of policy denials or drift found outside the IaC.",
        alarmRule: securityParts.map((n) => `ALARM(${n})`).join(" OR "),
        alarmActions: [props.alarmTopicArn],
      });
      if (policyDeny) this.securityAlarm.addDependency(policyDeny);
    }

    // ---- stopped reporting ---------------------------------------------------------------------------
    // Off by default: with no traffic there is no data, and that is not an outage. Turn it on when the Gateway has
    // steady traffic. It also catches the case in which the metrics are published with other dimensions than the
    // dashboard reads.
    if (props.alarmOnNoTraffic) {
      this.noTrafficAlarm = new cloudwatch.CfnAlarm(this, "NoTraffic", {
        alarmName: `${prefix}-slo-no-traffic`,
        alarmDescription: `The Gateway has had no requests for ${noTrafficMinutes} minutes, or its metrics are not reaching CloudWatch with the Resource dimension that the SLO alarms read.`,
        namespace: NS,
        metricName: "Invocations",
        dimensions: [{ name: "Resource", value: props.gatewayArn }],
        statistic: "Sum",
        period: 300,
        evaluationPeriods: noTrafficMinutes / 5,
        datapointsToAlarm: noTrafficMinutes / 5,
        threshold: 1,
        comparisonOperator: "LessThanThreshold",
        treatMissingData: "breaching",
        alarmActions: [props.alarmTopicArn],
      });
    }

    // ---- dashboard ---------------------------------------------------------------------------------
    // A list of rows of two widgets. Each row gets its own y, so a row that is left out leaves no gap.
    const gw = (name: string, opts: Record<string, unknown> = {}): unknown[] => [NS, name, "Resource", props.gatewayArn, opts];
    const half = (x: 0 | 12, properties: Record<string, unknown>, type = "metric"): Widget => ({ type, x, width: 12, height: 6, properties });
    // AgentCore publishes Runtime, Memory and Policy metrics in this namespace. The search matches the namespace, the
    // metric name and the dimension values, so it needs no dimension names (docs/SLO.md).
    const search = (kind: string, metric: string, stat: string): string => `SEARCH(' Namespace="${NS}" ${kind} ${prefix} MetricName="${metric}" ', '${stat}', 300)`;
    const policySearch = (metric: string, stat: string): string => `SEARCH(' Namespace="${NS}" ${prefix} MetricName="${metric}" ', '${stat}', 300)`;
    const expr = (expression: string, id: string, label: string, right = false): unknown[] => [{ expression, id, label, ...(right ? { yAxis: "right" } : {}) }];
    const alarmArns = [errorBurnFast.attrArn, errorBurnSlow.attrArn, latency.attrArn, ...(this.securityAlarm ? [this.securityAlarm.attrArn] : []), ...(this.noTrafficAlarm ? [this.noTrafficAlarm.attrArn] : [])];

    const rows: Widget[][] = [
      [
        half(0, {
          title: `Availability SLO (target ${target}%)`, region, view: "timeSeries", period: 300,
          metrics: [
            gw("Invocations", { id: "requests", stat: "Sum", visible: false }),
            gw("SystemErrors", { id: "errors", stat: "Sum", visible: false }),
            [{ expression: "100 * (1 - errors / requests)", label: "Availability (%)", id: "availability" }],
          ],
          yAxis: { left: { min: 90, max: 100 } },
          annotations: { horizontal: [{ label: `SLO ${target}%`, value: target }] },
        }),
        half(12, {
          title: `Error rate (budget ${budget}%; fast burn ${fastThreshold}%)`, region, view: "timeSeries", period: 300,
          metrics: [
            gw("Invocations", { id: "requests", stat: "Sum", visible: false }),
            gw("SystemErrors", { id: "errors", stat: "Sum", visible: false }),
            [{ expression: "100 * errors / requests", label: "Error rate (%)", id: "rate" }],
          ],
          yAxis: { left: { min: 0 } },
          annotations: { horizontal: [{ label: "Budget", value: budget }, { label: "Fast burn", value: fastThreshold }] },
        }),
      ],
      [
        half(0, {
          title: `Request duration, p50 and p99 (target p99 < ${latencyMs} ms)`, region, view: "timeSeries", period: 300,
          metrics: [gw("Duration", { stat: "p50", label: "p50" }), gw("Duration", { stat: "p99", label: "p99" })],
          yAxis: { left: { min: 0 } },
          annotations: { horizontal: [{ label: "SLO", value: latencyMs }] },
        }),
        half(12, {
          title: "Where the time goes: first byte vs target (p99, ms)", region, view: "timeSeries", period: 300,
          metrics: [gw("Latency", { stat: "p99", label: "Time to first byte" }), gw("TargetExecutionTime", { stat: "p99", label: "Target (Lambda) execution" })],
        }),
      ],
    ];
    if (functions.length > 0) {
      rows.push([
        half(0, {
          title: "Functions: p99 duration (ms)", region, view: "timeSeries", period: 300,
          metrics: functions.map((n) => ["AWS/Lambda", "Duration", "FunctionName", n, { stat: "p99", label: n }]),
        }),
        half(12, {
          title: "Functions: errors and throttles", region, view: "timeSeries", period: 300, stat: "Sum",
          metrics: [
            ...functions.map((n) => ["AWS/Lambda", "Errors", "FunctionName", n, { label: `${n} errors` }]),
            ...functions.map((n) => ["AWS/Lambda", "Throttles", "FunctionName", n, { label: `${n} throttles` }]),
          ],
        }),
      ]);
    }
    if (props.includeAgentcoreLayers ?? true) {
      rows.push(
        [
          half(0, {
            title: "AgentCore Runtime: latency p99 and errors (every runtime of this stack)", region, view: "timeSeries", period: 300,
            metrics: [
              expr(search("runtime", "Latency", "p99"), "rtLatency", "Latency p99 (ms)"),
              expr(search("runtime", "OverheadLatency", "p99"), "rtOverhead", "Platform overhead p99 (ms)"),
              expr(search("runtime", "SystemErrors", "Sum"), "rtErrors", "System errors", true),
              expr(search("runtime", "Throttles", "Sum"), "rtThrottles", "Throttles", true),
            ],
          }),
          half(12, {
            title: "AgentCore Memory: latency p99 and errors", region, view: "timeSeries", period: 300,
            metrics: [
              expr(search("memory", "Latency", "p99"), "memLatency", "Latency p99 (ms)"),
              expr(search("memory", "Errors", "Sum"), "memErrors", "Errors", true),
              expr(search("memory", "Throttles", "Sum"), "memThrottles", "Throttles", true),
            ],
          }),
        ],
        [
          half(0, {
            title: "Policy engine: allowed and denied decisions", region, view: "timeSeries", period: 300,
            metrics: [expr(policySearch("AllowDecisions", "Sum"), "polAllow", "Allowed"), expr(policySearch("DenyDecisions", "Sum"), "polDeny", "Denied")],
          }),
          half(12, {
            title: "Policy engine: guardrail evaluation time (p99, ms)", region, view: "timeSeries", period: 300,
            metrics: [expr(policySearch("GuardrailLatency", "p99"), "polGuard", "Guardrail latency p99 (ms)")],
          }),
        ],
      );
    }
    if (props.includeHitl) {
      rows.push([
        half(0, {
          title: "Approval state machine (executions)", region, view: "timeSeries", stat: "Sum", period: 300,
          metrics: ["ExecutionsStarted", "ExecutionsSucceeded", "ExecutionsFailed", "ExecutionsTimedOut", "ExecutionsAborted"].map((m) => ["AWS/States", m, "StateMachineArn", props.stateMachineArn]),
        }),
        half(12, {
          title: "Approval API (5xx and p99 latency)", region, view: "timeSeries", period: 300,
          metrics: [
            ["AWS/ApiGateway", "5xx", "ApiId", props.approvalApiId, { stat: "Sum", label: "5xx" }],
            ["AWS/ApiGateway", "Latency", "ApiId", props.approvalApiId, { stat: "p99", label: "p99 latency (ms)", yAxis: "right" }],
          ],
        }),
      ]);
    }
    rows.push([
      half(0, {
        title: "Traffic and failures", region, view: "timeSeries", period: 300, stat: "Sum",
        metrics: ["Invocations", "SystemErrors", "UserErrors", "Throttles"].map((m) => [NS, m, "Resource", props.gatewayArn]),
      }),
      half(12, { title: "SLO alarms", alarms: alarmArns }, "alarm"),
    ]);
    const widgets = rows.flatMap((row, i) => row.map((w) => ({ ...w, y: i * 6 })));
    this.dashboard = new cloudwatch.CfnDashboard(this, "Dashboard", {
      dashboardName: `${prefix}-slo`,
      dashboardBody: stack.toJsonString({ widgets }),
    });
  }
}
