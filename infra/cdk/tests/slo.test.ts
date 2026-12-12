// The same assertions as infra/terraform/modules/slo/tests/slo.tftest.hcl.
import { resolve } from "node:path";
import { App, Stack } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { ShieldStack } from "../lib/shield-stack.js";
import { Slo, type SloProps } from "../lib/slo.js";

const GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123";
const TOPIC = "arn:aws:sns:us-east-1:111122223333:shield-alerts";
const env = { account: "111122223333", region: "us-east-1" };
const PACKAGE = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package");

type Resource = { Properties: Record<string, any> };
function slo(extra: Partial<SloProps> = {}): Template {
  const stack = new Stack(new App(), "s", { env });
  new Slo(stack, "Slo", { namePrefix: "shield", gatewayArn: GATEWAY, alarmTopicArn: TOPIC, functionNames: ["shield-request-pipeline", "shield-response-pii-scrubber"], ...extra });
  return Template.fromStack(stack);
}
const alarms = (t: Template): Resource[] => Object.values(t.findResources("AWS::CloudWatch::Alarm")) as Resource[];
const alarm = (t: Template, name: string): Record<string, any> => alarms(t).find((a) => a.Properties["AlarmName"] === name)?.Properties ?? {};
// A body with tokens (the alarm ARNs) is an Fn::Join. Resolve it to text, with a placeholder for each reference.
const flat = (v: any): string => (typeof v === "string" ? v : v?.["Fn::Join"] ? (v["Fn::Join"][1] as any[]).map(flat).join(v["Fn::Join"][0]) : "<ref>");
const body = (t: Template): { widgets: Array<Record<string, any>> } => {
  const d = (Object.values(t.findResources("AWS::CloudWatch::Dashboard")) as Resource[])[0] as Resource;
  return JSON.parse(flat(d.Properties["DashboardBody"]));
};
const period = (a: Record<string, any>, id: string): number => a["Metrics"].find((m: any) => m.Id === id).MetricStat.Period;

describe("burn-rate alarms", () => {
  const t = slo();

  it("derive the budget and the thresholds from the target", () => {
    expect(alarm(t, "shield-slo-error-burn-fast-long")["Threshold"]).toBe(1.44); // 14.4 x 0.1, not 1.4400000000000002
    expect(alarm(t, "shield-slo-error-burn-slow-long")["Threshold"]).toBe(0.6);
    expect(alarm(slo({ availabilityTargetPct: 99.5 }), "shield-slo-error-burn-fast-long")["Threshold"]).toBe(7.2);
  });

  it("use a long and a short window, and the composite needs both", () => {
    expect([["fast-long", 3600], ["fast-short", 300], ["slow-long", 21600], ["slow-short", 1800]].map(([k, p]) => period(alarm(t, `shield-slo-error-burn-${k}`), "errors") === p)).toEqual([true, true, true, true]);
    const composites = Object.values(t.findResources("AWS::CloudWatch::CompositeAlarm")) as Resource[];
    expect(composites).toHaveLength(2);
    const rules = composites.map((c) => c.Properties["AlarmRule"] as string);
    expect(rules).toContain("ALARM(shield-slo-error-burn-fast-long) AND ALARM(shield-slo-error-burn-fast-short)");
    expect(rules).toContain("ALARM(shield-slo-error-burn-slow-long) AND ALARM(shield-slo-error-burn-slow-short)");
    for (const r of rules) expect(r).not.toContain(" OR ");
  });

  it("count system errors only, and treat no traffic as healthy", () => {
    for (const k of ["fast-long", "fast-short", "slow-long", "slow-short"]) {
      const a = alarm(t, `shield-slo-error-burn-${k}`);
      expect(a["Metrics"].find((m: any) => m.Id === "errors").MetricStat.Metric.MetricName).toBe("SystemErrors");
      expect(a["Metrics"].find((m: any) => m.Id === "requests").MetricStat.Metric.MetricName).toBe("Invocations");
      expect(a["Metrics"].find((m: any) => m.Id === "rate").Expression).toBe("100 * errors / requests");
      expect(a["TreatMissingData"]).toBe("notBreaching");
      expect(a["AlarmActions"]).toBeUndefined(); // only the composites notify
    }
  });

  it("notify the alerts topic from the composites and the latency alarm only", () => {
    for (const c of Object.values(t.findResources("AWS::CloudWatch::CompositeAlarm")) as Resource[]) expect(c.Properties["AlarmActions"]).toEqual([TOPIC]);
    const latency = alarm(t, "shield-slo-latency-p99");
    expect(latency).toMatchObject({ ExtendedStatistic: "p99", MetricName: "Duration", Namespace: "AWS/Bedrock-AgentCore", Threshold: 1000, EvaluationPeriods: 3, DatapointsToAlarm: 3, AlarmActions: [TOPIC] });
    expect(latency["Dimensions"]).toEqual([{ Name: "Resource", Value: GATEWAY }]);
  });
});

describe("security alarm", () => {
  const engine = "shield_policies-abcde12345";
  const composites = (t: Template): Resource[] => Object.values(t.findResources("AWS::CloudWatch::CompositeAlarm")) as Resource[];
  const security = (t: Template): Resource | undefined => composites(t).find((c) => c.Properties["AlarmName"] === "shield-security-alert");

  it("is absent without inputs", () => {
    const t = slo();
    expect(security(t)).toBeUndefined();
    expect(alarm(t, "shield-security-policy-denies")).toEqual({});
  });

  it("joins policy denials and drift with OR and notifies the alerts topic", () => {
    const t = slo({ policyEngineId: engine, driftAlarmName: "shield-drift-detected" });
    expect(security(t)?.Properties["AlarmRule"]).toBe("ALARM(shield-security-policy-denies) OR ALARM(shield-drift-detected)");
    expect(security(t)?.Properties["AlarmActions"]).toEqual([TOPIC]);
    expect(alarm(t, "shield-security-policy-denies")).toMatchObject({
      Namespace: "AWS/Bedrock-AgentCore", MetricName: "DenyDecisions", Statistic: "Sum", Period: 300, EvaluationPeriods: 2, DatapointsToAlarm: 2,
      Threshold: 10, ComparisonOperator: "GreaterThanThreshold", TreatMissingData: "notBreaching",
      Dimensions: [{ Name: "OperationName", Value: "AuthorizeAction" }, { Name: "PolicyEngine", Value: engine }],
    });
    expect(alarm(t, "shield-security-policy-denies")["AlarmActions"]).toBeUndefined(); // an input, not a notifier
    expect(body(t).widgets).toHaveLength(12); // the alarm widget lists it, no widget is added
    expect(body(t).widgets.find((w) => w["type"] === "alarm")?.["properties"]["alarms"]).toHaveLength(4); // two burn rates, latency, security
  });

  it("takes other dimensions when the account publishes another combination", () => {
    const t = slo({ policyEngineId: engine, policyDenyDimensions: { PolicyEngine: engine } });
    expect(alarm(t, "shield-security-policy-denies")["Dimensions"]).toEqual([{ Name: "PolicyEngine", Value: engine }]);
  });

  it("can rest on drift alone, and rejects a non-positive threshold", () => {
    const t = slo({ driftAlarmName: "shield-drift-detected" });
    expect(security(t)?.Properties["AlarmRule"]).toBe("ALARM(shield-drift-detected)");
    expect(alarm(t, "shield-security-policy-denies")).toEqual({});
    expect(() => slo({ policyEngineId: engine, policyDenyThreshold: 0 })).toThrow(/policyDenyThreshold/);
  });
});

describe("AgentCore layers", () => {
  const text = (t: Template): string => JSON.stringify(body(t).widgets);

  it("are searched by metric name and prefix, not by dimension set", () => {
    const t = slo();
    const titles = body(t).widgets.map((w) => w["properties"]["title"] as string);
    expect(titles.filter((x) => /AgentCore Runtime|AgentCore Memory|Policy engine/.test(x))).toHaveLength(4);
    const s = text(t);
    expect(s).toContain(`SEARCH(' Namespace=\\"AWS/Bedrock-AgentCore\\" runtime shield MetricName=\\"Latency\\" ', 'p99', 300)`);
    expect(s).toContain(`SEARCH(' Namespace=\\"AWS/Bedrock-AgentCore\\" memory shield MetricName=\\"Errors\\" ', 'Sum', 300)`);
    expect(s).toContain('MetricName=\\"DenyDecisions\\"');
    expect(s).toContain('MetricName=\\"GuardrailLatency\\"');
    for (const m of s.match(/SEARCH\([^)]*\)/g) ?? []) expect(m.length).toBeLessThan(200);
  });

  it("can be left out", () => {
    const t = slo({ includeAgentcoreLayers: false });
    expect(body(t).widgets).toHaveLength(8);
    expect(text(t)).not.toContain("SEARCH(");
  });

  it("leave no gap when a row is left out", () => {
    const ys = [...new Set(body(slo({ functionNames: [] })).widgets.map((w) => w["y"] as number))].sort((a, b) => a - b);
    expect(ys).toEqual([0, 6, 12, 18, 24]);
  });
});

describe("no-traffic alarm", () => {
  it("is off by default", () => {
    expect(alarm(slo(), "shield-slo-no-traffic")).toEqual({});
  });

  it("watches the Gateway for the given time and counts missing data as no request", () => {
    const t = slo({ alarmOnNoTraffic: true, noTrafficMinutes: 30 });
    expect(alarm(t, "shield-slo-no-traffic")).toMatchObject({
      Namespace: "AWS/Bedrock-AgentCore", MetricName: "Invocations", Statistic: "Sum", Period: 300, EvaluationPeriods: 6, DatapointsToAlarm: 6,
      Threshold: 1, ComparisonOperator: "LessThanThreshold", TreatMissingData: "breaching", AlarmActions: [TOPIC],
      Dimensions: [{ Name: "Resource", Value: GATEWAY }],
    });
    expect(body(t).widgets.find((w) => w["type"] === "alarm")?.["properties"]["alarms"]).toHaveLength(4);
  });

  it("rejects a time that is not a multiple of five", () => {
    expect(() => slo({ alarmOnNoTraffic: true, noTrafficMinutes: 7 })).toThrow(/noTrafficMinutes/);
    expect(() => slo({ alarmOnNoTraffic: true, noTrafficMinutes: 1445 })).toThrow(/noTrafficMinutes/);
  });
});

describe("dashboard", () => {
  it("shows the SLOs with their targets and the functions", () => {
    const t = slo();
    const widgets = body(t).widgets;
    expect(widgets).toHaveLength(12);
    const text = JSON.stringify(widgets);
    for (const v of ['"value":99.9', '"value":1000', '"value":0.1']) expect(text).toContain(v);
    expect(text).toContain("shield-request-pipeline");
    expect(text).toContain("TargetExecutionTime");
    expect(text).not.toContain('["AgentCore'); // no invented custom namespace
    expect(text).not.toContain("AWS/States");
  });

  it("adds the approval widgets only when asked, and leaves out empty function widgets", () => {
    const hitl = slo({ includeHitl: true, stateMachineArn: "arn:aws:states:us-east-1:111122223333:stateMachine:shield-high-value-disbursement-hitl", approvalApiId: "abc123" });
    expect(body(hitl).widgets).toHaveLength(14);
    expect(JSON.stringify(body(hitl).widgets)).toContain("ExecutionsFailed");
    expect(body(slo({ functionNames: [] })).widgets).toHaveLength(10);
  });

  it.each([
    [{ availabilityTargetPct: 100 }, /availabilityTargetPct/],
    [{ availabilityTargetPct: 90 }, /availabilityTargetPct/],
    [{ latencySloMs: 0 }, /latencySloMs/],
    [{ includeHitl: true }, /stateMachineArn/],
  ] as Array<[Partial<SloProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => slo(extra)).toThrow(message);
  });
});

describe("the whole stack", () => {
  const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));

  it("creates the dashboard and alarms by default, with the functions that exist", () => {
    const t = shield({ createLambdas: true, createHitl: true, createMcpTools: true, lambdaPackageDir: PACKAGE });
    t.hasResourceProperties("AWS::CloudWatch::Dashboard", { DashboardName: "shield-slo" });
    const text = flat((Object.values(t.findResources("AWS::CloudWatch::Dashboard")) as Resource[]).find((d) => flat(d.Properties["DashboardName"]) === "shield-slo")?.Properties["DashboardBody"]);
    for (const n of ["shield-request-pipeline", "shield-mcp-tools", "shield-hitl-callback", "ExecutionsFailed"]) expect(text).toContain(n);
    t.resourceCountIs("AWS::CloudWatch::CompositeAlarm", 3); // two burn rates and the security alarm
    t.hasResourceProperties("AWS::CloudWatch::CompositeAlarm", { AlarmName: "shield-security-alert", AlarmRule: "ALARM(shield-security-policy-denies) OR ALARM(shield-drift-detected)" });
  }, 60000);

  it("can be turned off", () => {
    const t = shield({ createSlo: false });
    t.resourceCountIs("AWS::CloudWatch::CompositeAlarm", 0);
    expect(Object.keys(t.findResources("AWS::CloudWatch::Dashboard"))).toHaveLength(1); // the drift dashboard only
  });
});
