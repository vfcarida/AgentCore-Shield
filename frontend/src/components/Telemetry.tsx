"use client";

import type { Telemetry } from "@/lib/pane-state";
import type { Span } from "@/lib/vcr-engine/schema";

const DECISION_STYLE: Record<string, string> = {
  ALLOW: "bg-emerald-800 text-emerald-100",
  PERMIT: "bg-emerald-800 text-emerald-100",
  QUARANTINE: "bg-amber-700 text-amber-50",
  DENY: "bg-rose-800 text-rose-50",
  FORBID: "bg-rose-800 text-rose-50",
  REDACT: "bg-amber-700 text-amber-50",
  CONTAINED: "bg-emerald-800 text-emerald-100",
};

function Card({ title, children, testId }: { title: string; children: React.ReactNode; testId?: string }) {
  return (
    <div className="rounded-md border border-slate-700 bg-navy-900 p-3" data-testid={testId}>
      <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</h4>
      {children}
    </div>
  );
}

const Empty = () => <p className="text-xs text-slate-500">waiting for data</p>;

export function VerdictCard({ verdict }: { verdict: Telemetry["verdict"] }) {
  return (
    <Card title="Policy verdict (Cedar / Dogwood)" testId="card-verdict">
      {verdict ? (
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className={`rounded px-2 py-0.5 text-sm font-bold ${DECISION_STYLE[verdict.decision] ?? "bg-slate-700"}`}>{verdict.decision}</span>
            <span className="text-xs text-slate-300">{verdict.engine}</span>
          </div>
          {verdict.policyId && <p className="font-mono text-xs text-slate-300">{verdict.policyId}</p>}
          {verdict.reason && <p className="text-xs text-slate-400">{verdict.reason}</p>}
        </div>
      ) : (
        <Empty />
      )}
    </Card>
  );
}

const SIGNALS: [keyof NonNullable<Telemetry["drift"]>["signals"], string, number][] = [
  ["semantic", "Semantic drift", 40],
  ["hiddenInstruction", "Hidden instruction", 25],
  ["namespace", "Namespace", 25],
  ["writeRate", "Write rate", 10],
];

export function DriftGauge({ drift }: { drift: Telemetry["drift"] }) {
  const score = drift ? Math.max(0, Math.min(100, drift.score)) : 0;
  const color = score >= 60 ? "bg-rose-500" : score >= 35 ? "bg-amber-500" : "bg-emerald-500";
  return (
    <Card title="Memory poisoning score (Titan V2)" testId="card-drift">
      {drift ? (
        <div className="space-y-2">
          <div className="flex items-baseline gap-2">
            <span className="font-mono text-2xl font-bold text-white">{score.toFixed(0)}</span>
            <span className={`rounded px-2 py-0.5 text-xs font-bold ${DECISION_STYLE[drift.decision] ?? "bg-slate-700"}`}>{drift.decision}</span>
          </div>
          <div className="relative h-2 rounded bg-slate-700" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score} aria-label="composite score">
            <div className={`h-2 rounded ${color}`} style={{ width: `${score}%` }} />
            <div className="absolute top-0 h-2 w-px bg-white/70" style={{ left: "35%" }} />
            <div className="absolute top-0 h-2 w-px bg-white/70" style={{ left: "60%" }} />
          </div>
          <ul className="grid grid-cols-2 gap-x-3 gap-y-1">
            {SIGNALS.map(([key, label, weight]) => (
              <li key={key} className="flex justify-between text-xs text-slate-300">
                <span>
                  {label} <span className="text-slate-500">{weight}%</span>
                </span>
                <span className="font-mono">{(drift.signals[key] ?? 0).toFixed(2)}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <Empty />
      )}
    </Card>
  );
}

export function ReasoningCard({ ar }: { ar: Telemetry["automatedReasoning"] }) {
  const style = ar?.status === "VALID" ? "text-emerald-300" : ar?.status === "INVALID" ? "text-rose-300" : "text-slate-300";
  return (
    <Card title="Automated Reasoning" testId="card-ar">
      {ar ? (
        <div>
          <p className={`text-sm font-bold ${style}`}>{ar.status}</p>
          {ar.rule && <p className="font-mono text-xs text-slate-400">{ar.rule}</p>}
        </div>
      ) : (
        <Empty />
      )}
    </Card>
  );
}

export function TraceCard({ traceId, spans }: { traceId?: string; spans: readonly Span[] }) {
  const start = spans.length ? Math.min(...spans.map((s) => s.at)) : 0;
  const end = spans.length ? Math.max(...spans.map((s) => s.at + s.durationMs)) : 1;
  const width = Math.max(1, end - start);
  return (
    <Card title="OpenTelemetry trace" testId="card-trace">
      <p className="mb-2 font-mono text-[11px] text-slate-400">traceId {traceId ?? spans[0]?.traceId ?? "-"}</p>
      {spans.length === 0 ? (
        <Empty />
      ) : (
        <ul className="space-y-1">
          {spans.map((span) => (
            <li key={span.spanId} className="text-[11px]">
              <div className="flex justify-between text-slate-300">
                <span className="truncate">
                  <span className="text-slate-500">{span.service}</span> {span.name}
                </span>
                <span className="font-mono">{span.durationMs}ms</span>
              </div>
              <div className="relative h-1.5 rounded bg-slate-800">
                <div
                  className={`absolute h-1.5 rounded ${span.status === "ERROR" ? "bg-rose-500" : "bg-shield-blue"}`}
                  style={{ left: `${((span.at - start) / width) * 100}%`, width: `${Math.max(1, (span.durationMs / width) * 100)}%` }}
                />
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
