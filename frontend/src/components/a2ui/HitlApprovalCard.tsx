"use client";

/**
 * Human-in-the-loop approval for a Step Functions `.waitForTaskToken` task (ASI09).
 *
 * The card is an A2UI surface whose DiffTable is bound to `/serverVerifiedDiff`, a value the
 * server put in the surface's data model. The model never writes it, so what the human
 * approves is what the server will execute. Approve and Reject start a new run with
 * `forwardedProps.hitlDecision`; the BFF sends the decision to the HITL callback API. CopilotKit's
 * A2UI renderer cannot call back into renderer functions, so a new run is the supported path.
 * The task token is never in the browser.
 */

import type { AllowedAction } from "@/lib/a2ui/catalog";
import type { ParsedSurface } from "@/lib/a2ui/parser";

import { SurfaceRenderer } from "./SurfaceRenderer";

export const SERVER_VERIFIED_PATH = "/serverVerifiedDiff";

export function isApprovalSurface(surface: ParsedSurface): boolean {
  return Array.isArray(surface.dataModel[SERVER_VERIFIED_PATH]);
}

export interface HitlApprovalCardProps {
  surface: ParsedSurface;
  pending: boolean;
  decided: AllowedAction | null;
  onDecision: (action: AllowedAction, surfaceId: string) => void;
}

export function HitlApprovalCard({ surface, pending, decided, onDecision }: HitlApprovalCardProps) {
  return (
    <div className="rounded-lg border-2 border-shield-orange/70 bg-navy-950 p-3" data-testid="hitl-card">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-xs font-semibold uppercase tracking-wide text-shield-orange">Human approval required</span>
        <span className="rounded bg-emerald-900 px-2 py-0.5 text-[11px] text-emerald-200">server-verified diff</span>
      </div>
      <SurfaceRenderer surface={surface} onAction={onDecision} disabled={!pending || decided !== null} />
      {decided && (
        <p className="mt-2 text-xs text-slate-300" data-testid="hitl-decision">
          Decision sent: {decided === "hitl.approve" ? "approved" : "rejected"}
        </p>
      )}
    </div>
  );
}
