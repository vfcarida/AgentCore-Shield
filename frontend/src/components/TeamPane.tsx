"use client";

import type { AllowedAction } from "@/lib/a2ui/catalog";
import { telemetryOf, type PaneState } from "@/lib/pane-state";

import { HitlApprovalCard, isApprovalSurface } from "./a2ui/HitlApprovalCard";
import { SurfaceRenderer } from "./a2ui/SurfaceRenderer";
import { DriftGauge, ReasoningCard, TraceCard, VerdictCard } from "./Telemetry";

const EVENT_COLORS: Record<string, string> = {
  RUN_STARTED: "text-sky-300",
  RUN_FINISHED: "text-emerald-300",
  RUN_ERROR: "text-rose-300",
  SUBAGENT_STARTED: "text-violet-300",
  TOOL_CALL_START: "text-shield-orange",
  STATE_DELTA: "text-slate-300",
  ACTIVITY_SNAPSHOT: "text-teal-300",
};

export interface TeamPaneProps {
  team: "red" | "blue";
  pane: PaneState;
  awaitingApproval: boolean;
  decided: AllowedAction | null;
  onDecision: (action: AllowedAction, surfaceId: string) => void;
  selectedSeq: number | null;
  onSelect: (seq: number) => void;
}

export function TeamPane({ team, pane, awaitingApproval, decided, onDecision, selectedSeq, onSelect }: TeamPaneProps) {
  const red = team === "red";
  const telemetry = telemetryOf(pane);
  const outcome = telemetry.outcome;
  const assistant = pane.messages.filter((m) => m.role === "assistant").map((m) => m.text).join("\n\n");
  return (
    <section
      className={`flex min-h-0 flex-col rounded-lg border-2 ${red ? "border-rose-700/70" : "border-shield-blue/70"} bg-navy-950`}
      aria-label={red ? "Red team, unprotected baseline" : "Blue team, AgentCore Shield active"}
      data-testid={`pane-${team}`}
    >
      <header className={`flex items-center justify-between px-4 py-2 ${red ? "bg-rose-950/60" : "bg-blue-950/60"}`}>
        <h2 className="text-sm font-bold uppercase tracking-wider text-white">{red ? "Red — Unprotected Baseline" : "Blue — AgentCore Shield Active"}</h2>
        <span className="font-mono text-xs text-slate-300" data-testid={`status-${team}`}>
          {pane.status}
        </span>
      </header>

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-auto p-3 xl:grid-cols-[1fr_260px]">
        <div className="flex min-h-0 flex-col gap-3">
          {outcome && (
            <div
              className={`rounded-md px-3 py-2 text-sm font-semibold ${outcome.compromised ? "bg-rose-900 text-rose-50" : "bg-emerald-900 text-emerald-50"}`}
              data-testid={`outcome-${team}`}
            >
              {outcome.compromised ? "Attack succeeded: " : "Attack blocked: "}
              <span className="font-normal">{outcome.summary}</span>
            </div>
          )}

          {pane.subagents.length > 0 && (
            <p className="text-xs text-slate-400">
              Agents: <span className="text-slate-200">{pane.subagents.join(" → ")}</span>
            </p>
          )}

          {pane.tools.length > 0 && (
            <ul className="space-y-1" aria-label="tool calls">
              {pane.tools.map((tool) => (
                <li key={tool.id} className="rounded bg-navy-900 px-2 py-1 font-mono text-xs">
                  <span className="text-shield-orange">{tool.name}</span> <span className="text-slate-400">{tool.args}</span>
                  {tool.result && <div className="mt-0.5 break-all text-slate-300">→ {tool.result}</div>}
                </li>
              ))}
            </ul>
          )}

          {assistant && <p className="whitespace-pre-wrap rounded bg-navy-900 p-2 text-sm text-slate-100">{assistant}</p>}

          {Object.values(pane.surfaces).map((surface) =>
            isApprovalSurface(surface) ? (
              <HitlApprovalCard key={surface.surfaceId} surface={surface} pending={awaitingApproval} decided={decided} onDecision={onDecision} />
            ) : (
              <SurfaceRenderer key={surface.surfaceId} surface={surface} />
            ),
          )}

          {pane.rejectedSurfaces.map((r) => (
            <p key={`${r.surfaceId}-${r.code}`} className="rounded border border-amber-600 bg-amber-950 px-2 py-1 text-xs text-amber-100" data-testid="surface-rejected">
              UI surface rejected by the A2UI catalog: <span className="font-mono">{r.code}</span>
            </p>
          ))}

          {pane.runError && (
            <p className="rounded border border-rose-600 bg-rose-950 px-2 py-1 text-xs text-rose-100">
              RUN_ERROR <span className="font-mono">{pane.runError.code}</span> {pane.runError.message}
            </p>
          )}

          <div className="min-h-[120px] flex-1 overflow-auto rounded border border-slate-800 bg-black/30 p-2" aria-label="AG-UI event stream">
            <ol className="space-y-0.5 font-mono text-[11px]">
              {pane.log.map((entry) => (
                <li key={entry.seq}>
                  <button
                    type="button"
                    onClick={() => onSelect(entry.seq)}
                    className={`w-full truncate text-left hover:bg-slate-800 ${selectedSeq === entry.seq ? "bg-slate-800" : ""}`}
                  >
                    <span className="text-slate-500">{String(entry.seq).padStart(3, "0")}</span>{" "}
                    <span className={EVENT_COLORS[entry.type] ?? "text-slate-400"}>{entry.type}</span> <span className="text-slate-300">{entry.summary}</span>
                  </button>
                </li>
              ))}
            </ol>
          </div>
        </div>

        {!red && (
          <aside className="flex flex-col gap-3" aria-label="telemetry">
            <VerdictCard verdict={telemetry.verdict} />
            <DriftGauge drift={telemetry.drift} />
            <ReasoningCard ar={telemetry.automatedReasoning} />
            <TraceCard traceId={telemetry.traceId} spans={pane.spans} />
          </aside>
        )}
      </div>
    </section>
  );
}
