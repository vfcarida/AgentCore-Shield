"use client";

import { SCENARIOS, type Scenario } from "@/lib/scenarios";
import { SPEEDS, type PlayerSnapshot, type Speed } from "@/lib/vcr-engine";

export type Mode = "vcr" | "live";

const SEVERITY: Record<Scenario["severity"], string> = {
  critical: "bg-rose-700 text-white",
  high: "bg-shield-orange text-navy-950",
  medium: "bg-amber-300 text-navy-950",
};

export interface ControlBarProps {
  mode: Mode;
  onMode: (mode: Mode) => void;
  liveAvailable: boolean;
  liveReason: string;
  scenario: Scenario;
  onScenario: (id: string) => void;
  player: PlayerSnapshot | null;
  onPlay: () => void;
  onPause: () => void;
  onStep: () => void;
  onRestart: () => void;
  onSpeed: (speed: Speed) => void;
  inspectorOpen: boolean;
  onInspector: () => void;
}

export function ControlBar(props: ControlBarProps) {
  const { mode, scenario, player } = props;
  const vcr = mode === "vcr";
  const playing = player?.status === "playing";
  return (
    <div className="flex flex-wrap items-center gap-4 border-b border-slate-700 bg-navy-900 px-4 py-3" role="toolbar" aria-label="Playground controls">
      <span className="mr-2 text-sm font-bold tracking-wide text-white">
        AgentCore <span className="text-shield-orange">Shield</span> Playground
      </span>

      <div className="flex overflow-hidden rounded border border-slate-600" role="radiogroup" aria-label="mode">
        <button
          type="button"
          role="radio"
          aria-checked={vcr}
          onClick={() => props.onMode("vcr")}
          className={`px-3 py-1.5 text-sm ${vcr ? "bg-shield-blue text-white" : "text-slate-300 hover:bg-slate-800"}`}
        >
          Offline VCR Replay ($0.00)
        </button>
        <button
          type="button"
          role="radio"
          aria-checked={!vcr}
          disabled={!props.liveAvailable}
          title={props.liveAvailable ? "Cognito sign-in required" : props.liveReason}
          onClick={() => props.onMode("live")}
          className={`px-3 py-1.5 text-sm disabled:cursor-not-allowed disabled:opacity-40 ${!vcr ? "bg-shield-orange text-navy-950" : "text-slate-300 hover:bg-slate-800"}`}
        >
          Live AWS AgentCore
        </button>
      </div>

      <label className="flex items-center gap-2 text-sm text-slate-300">
        Scenario
        <select
          value={scenario.id}
          onChange={(e) => props.onScenario(e.target.value)}
          className="rounded border border-slate-600 bg-navy-950 px-2 py-1.5 text-sm text-white"
          aria-label="scenario"
        >
          {(["Agentic 2026", "MCP 2025"] as const).map((list) => (
            <optgroup key={list} label={`OWASP ${list === "Agentic 2026" ? "Top 10 for Agentic Applications 2026" : "MCP Top 10 2025"}`}>
              {SCENARIOS.filter((s) => s.list === list).map((s) => (
                <option key={s.id} value={s.id} disabled={vcr && !s.cassette}>
                  {s.owaspId} — {s.title}
                  {vcr && !s.cassette ? " (cassette pending)" : ""}
                </option>
              ))}
            </optgroup>
          ))}
        </select>
      </label>
      <span className={`rounded px-2 py-0.5 text-xs font-bold uppercase ${SEVERITY[scenario.severity]}`} data-testid="severity">
        {scenario.severity}
      </span>
      {scenario.cve && (
        <a href={scenario.cve.url} target="_blank" rel="noopener noreferrer" className="text-xs text-sky-300 underline hover:text-sky-200">
          {scenario.cve.id} · {scenario.cve.summary}
        </a>
      )}

      {vcr && (
        <div className="ml-auto flex items-center gap-2" aria-label="playback">
          <button type="button" onClick={playing ? props.onPause : props.onPlay} disabled={!player || player.status === "finished" || player.status === "awaiting"} className="rounded bg-slate-700 px-3 py-1.5 text-sm text-white hover:bg-slate-600 disabled:opacity-40">
            {playing ? "Pause" : "Play"}
          </button>
          <button type="button" onClick={props.onStep} disabled={!player || player.status === "finished" || player.status === "awaiting"} className="rounded bg-slate-700 px-3 py-1.5 text-sm text-white hover:bg-slate-600 disabled:opacity-40">
            Step
          </button>
          <button type="button" onClick={props.onRestart} className="rounded bg-slate-700 px-3 py-1.5 text-sm text-white hover:bg-slate-600">
            Restart
          </button>
          <div className="flex overflow-hidden rounded border border-slate-600" role="radiogroup" aria-label="speed">
            {SPEEDS.map((speed) => (
              <button
                key={speed}
                type="button"
                role="radio"
                aria-checked={player?.speed === speed}
                onClick={() => props.onSpeed(speed)}
                className={`px-2 py-1.5 font-mono text-xs ${player?.speed === speed ? "bg-shield-blue text-white" : "text-slate-300 hover:bg-slate-800"}`}
              >
                {speed}x
              </button>
            ))}
          </div>
          <button type="button" onClick={props.onInspector} aria-pressed={props.inspectorOpen} className={`rounded px-3 py-1.5 text-sm ${props.inspectorOpen ? "bg-shield-orange text-navy-950" : "bg-slate-700 text-white hover:bg-slate-600"}`}>
            Event Inspector
          </button>
          <span className="font-mono text-xs text-slate-400" data-testid="position">
            {player ? `${player.position}/${player.total} · ${player.time}ms` : "-"}
          </span>
        </div>
      )}
    </div>
  );
}
