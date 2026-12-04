"use client";

import dynamic from "next/dynamic";
import { useCallback, useEffect, useMemo, useReducer, useRef, useState, type ComponentType } from "react";

import type { AllowedAction } from "@/lib/a2ui/catalog";
import { emptyPane, reducePane, type PaneState } from "@/lib/pane-state";
import { DEFAULT_SCENARIO, SCENARIOS, scenarioById } from "@/lib/scenarios";
import { cassetteBaseUrl, loadCassette, VcrPlayer, type Cassette, type PlayerSnapshot, type Span, type Speed } from "@/lib/vcr-engine";

import { ControlBar, type Mode } from "./ControlBar";
import type { LiveControls, LiveSessionProps } from "./LiveSession";
import { TeamPane } from "./TeamPane";

const LIVE_BUILD = process.env.NEXT_PUBLIC_SHIELD_LIVE === "1";
// The flag is inlined at build time, so the static (VCR-only) export drops the CopilotKit
// Live bundle entirely instead of shipping it as an unused chunk.
const LiveSession: ComponentType<LiveSessionProps> = LIVE_BUILD
  ? dynamic(() => import("./LiveSession").then((m) => m.LiveSession), { ssr: false })
  : () => null;

type Panes = { red: PaneState; blue: PaneState };
type Action =
  | { kind: "reset" }
  | { kind: "event"; team: "red" | "blue"; event: Record<string, unknown> }
  | { kind: "spans"; team: "red" | "blue"; spans: readonly Span[] };

function panesReducer(state: Panes, action: Action): Panes {
  if (action.kind === "reset") return { red: emptyPane(), blue: emptyPane() };
  if (action.kind === "spans") return { ...state, [action.team]: { ...state[action.team], spans: action.spans } };
  return { ...state, [action.team]: reducePane(state[action.team], action.event) };
}

export function Playground() {
  const [mode, setMode] = useState<Mode>("vcr");
  const [scenarioId, setScenarioId] = useState(DEFAULT_SCENARIO.id);
  const scenario = scenarioById(scenarioId) ?? DEFAULT_SCENARIO;
  const [panes, dispatch] = useReducer(panesReducer, undefined, () => ({ red: emptyPane(), blue: emptyPane() }));
  const [cassette, setCassette] = useState<Cassette | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<PlayerSnapshot | null>(null);
  const [inspector, setInspector] = useState(false);
  const [selected, setSelected] = useState<{ team: "red" | "blue"; seq: number } | null>(null);
  const [decided, setDecided] = useState<AllowedAction | null>(null);
  const [auth, setAuth] = useState<{ authenticated: boolean; liveConfigured: boolean } | null>(null);
  const [live, setLive] = useState<LiveControls | null>(null);
  const playerRef = useRef<VcrPlayer | null>(null);

  useEffect(() => {
    if (!LIVE_BUILD) return;
    fetch(`${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/api/auth/session`, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((s) => setAuth(s))
      .catch(() => setAuth(null));
  }, []);

  const startPlayer = useCallback((c: Cassette, autoplay: boolean) => {
    playerRef.current?.dispose();
    dispatch({ kind: "reset" });
    setDecided(null);
    setSelected(null);
    const player = new VcrPlayer(c, {
      onEvent: (team, event) => dispatch({ kind: "event", team, event }),
      onSpans: (team, spans) => dispatch({ kind: "spans", team, spans }),
      onChange: setSnapshot,
    });
    playerRef.current = player;
    setSnapshot(player.snapshot());
    if (autoplay) player.play();
  }, []);

  useEffect(() => {
    if (mode !== "vcr" || !scenario.cassette) return;
    let cancelled = false;
    setLoadError(null);
    loadCassette(scenario.cassette, cassetteBaseUrl())
      .then((c) => {
        if (cancelled) return;
        setCassette(c);
        startPlayer(c, false);
      })
      .catch((err: unknown) => !cancelled && setLoadError(err instanceof Error ? err.message : "cassette failed to load"));
    return () => {
      cancelled = true;
      playerRef.current?.dispose();
    };
  }, [mode, scenario.cassette, startPlayer]);

  const onDecision = useCallback(
    (action: AllowedAction, surfaceId: string) => {
      setDecided(action);
      if (mode === "vcr") {
        // The player resumes the way it reached the approval: playing, or stepping.
        playerRef.current?.dispatch(action);
      } else {
        const approvalId = surfaceId.replace(/^approval-/, "");
        live?.decide(action, approvalId);
      }
    },
    [mode, live],
  );

  const onScenario = (id: string) => {
    const next = SCENARIOS.find((s) => s.id === id);
    if (!next) return;
    if (mode === "vcr" && !next.cassette) return;
    setScenarioId(next.id);
  };

  const onMode = (next: Mode) => {
    if (next === "live") {
      if (!LIVE_BUILD) return;
      if (!auth?.authenticated) {
        window.location.assign(`${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/api/auth/login`);
        return;
      }
    }
    playerRef.current?.dispose();
    dispatch({ kind: "reset" });
    setMode(next);
  };

  const selectedEvent = useMemo(() => {
    if (!selected) return null;
    return panes[selected.team].log.find((e) => e.seq === selected.seq) ?? null;
  }, [panes, selected]);

  const liveAvailable = LIVE_BUILD && Boolean(auth?.liveConfigured);
  const liveReason = LIVE_BUILD ? "Live runtimes are not configured on this server" : "This is the static GitHub Pages build; live mode needs the server build";
  const awaiting = snapshot?.status === "awaiting" || (mode === "live" && !decided);

  return (
    <div className="flex h-screen flex-col bg-navy-950 text-slate-100">
      <ControlBar
        mode={mode}
        onMode={onMode}
        liveAvailable={liveAvailable}
        liveReason={liveReason}
        scenario={scenario}
        onScenario={onScenario}
        player={mode === "vcr" ? snapshot : null}
        onPlay={() => playerRef.current?.play()}
        onPause={() => playerRef.current?.pause()}
        onStep={() => {
          playerRef.current?.step();
          setInspector(true);
        }}
        onRestart={() => cassette && startPlayer(cassette, false)}
        onSpeed={(speed: Speed) => playerRef.current?.setSpeed(speed)}
        inspectorOpen={inspector}
        onInspector={() => setInspector((v) => !v)}
      />

      {mode === "live" && (
        <>
          <LiveSession onEvent={(team, event) => dispatch({ kind: "event", team, event })} onReady={setLive} />
          <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-2 text-sm">
            <span className="text-slate-400">Prompt:</span>
            <span className="truncate text-slate-200">{cassette?.prompt ?? scenario.title}</span>
            <button
              type="button"
              disabled={!live || live.running}
              onClick={() => {
                dispatch({ kind: "reset" });
                setDecided(null);
                live?.start(cassette?.prompt ?? scenario.title);
              }}
              className="ml-auto rounded bg-shield-orange px-3 py-1 font-semibold text-navy-950 disabled:opacity-40"
            >
              Run on AgentCore
            </button>
          </div>
        </>
      )}

      {mode === "vcr" && cassette && (
        <p className="border-b border-slate-800 px-4 py-2 text-sm text-slate-300">
          <span className="text-slate-500">Attacker prompt:</span> {cassette.prompt}
        </p>
      )}
      {loadError && <p className="bg-rose-950 px-4 py-2 text-sm text-rose-100" role="alert">Cassette refused: {loadError}</p>}
      {snapshot?.awaiting && <p className="bg-amber-950 px-4 py-2 text-sm text-amber-100">{snapshot.awaiting.prompt}</p>}

      <main className="grid min-h-0 flex-1 grid-cols-1 gap-3 p-3 lg:grid-cols-2">
        {(["red", "blue"] as const).map((team) => (
          <TeamPane
            key={team}
            team={team}
            pane={panes[team]}
            awaitingApproval={team === "blue" && awaiting}
            decided={decided}
            onDecision={onDecision}
            selectedSeq={selected?.team === team ? selected.seq : null}
            onSelect={(seq) => {
              setSelected({ team, seq });
              setInspector(true);
            }}
          />
        ))}
      </main>

      {inspector && (
        <aside className="max-h-64 overflow-auto border-t border-slate-700 bg-black/60 p-3" aria-label="Event Inspector" data-testid="inspector">
          <div className="mb-1 flex justify-between text-xs text-slate-400">
            <span>Event Inspector {selectedEvent ? `· ${selected?.team} #${selectedEvent.seq} ${selectedEvent.type}` : "· select an event or press Step"}</span>
            <button type="button" onClick={() => setInspector(false)} className="text-slate-300 hover:text-white">
              Close
            </button>
          </div>
          <pre className="whitespace-pre-wrap break-all font-mono text-xs text-slate-200">
            {JSON.stringify(selectedEvent?.raw ?? panes.blue.log.at(-1)?.raw ?? panes.red.log.at(-1)?.raw ?? {}, null, 2)}
          </pre>
        </aside>
      )}
    </div>
  );
}
