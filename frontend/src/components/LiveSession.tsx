"use client";

/**
 * Live AWS AgentCore mode: CopilotKit v2 talks to the BFF (`/api/copilotkit`, single route).
 * The BFF holds the Cognito tokens and calls the two Supervisor Runtimes. Events from each run
 * go through the same reducer as VCR playback.
 */

import { CopilotKit, useAgent } from "@copilotkit/react-core/v2";
import { useCallback, useEffect, useRef, useState } from "react";

import type { AllowedAction } from "@/lib/a2ui/catalog";

export interface LiveControls {
  start: (prompt: string) => void;
  decide: (action: AllowedAction, approvalRequestId: string) => void;
  running: boolean;
}

export interface LiveSessionProps {
  onEvent: (team: "red" | "blue", event: Record<string, unknown>) => void;
  onReady: (controls: LiveControls) => void;
}

function Runner({ onEvent, onReady }: LiveSessionProps) {
  const { agent: blue } = useAgent({ agentId: "blue" });
  const { agent: red } = useAgent({ agentId: "red" });
  const [running, setRunning] = useState(false);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  const run = useCallback(
    async (team: "red" | "blue", forwardedProps: Record<string, unknown>, prompt?: string) => {
      const agent = team === "blue" ? blue : red;
      if (prompt) agent.addMessage({ id: crypto.randomUUID(), role: "user", content: prompt });
      await agent.runAgent({ forwardedProps }, { onEvent: ({ event }) => onEventRef.current(team, event as unknown as Record<string, unknown>) });
    },
    [blue, red],
  );

  useEffect(() => {
    onReady({
      running,
      start: (prompt) => {
        setRunning(true);
        void Promise.allSettled([run("red", {}, prompt), run("blue", {}, prompt)]).finally(() => setRunning(false));
      },
      decide: (action, approvalRequestId) => {
        setRunning(true);
        void run("blue", { hitlDecision: { action, approvalRequestId } }).finally(() => setRunning(false));
      },
    });
  }, [onReady, run, running]);
  return null;
}

export function LiveSession(props: LiveSessionProps) {
  const base = process.env.NEXT_PUBLIC_BASE_PATH ?? "";
  return (
    <CopilotKit runtimeUrl={`${base}/api/copilotkit`} useSingleEndpoint credentials="same-origin" showDevConsole={false} enableInspector={false}>
      <Runner {...props} />
    </CopilotKit>
  );
}
