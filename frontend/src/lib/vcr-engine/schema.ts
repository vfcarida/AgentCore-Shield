/**
 * Cassette format (schemaVersion 1).
 *
 * A cassette records one scenario on two tracks that share a timeline:
 * - `red`: the unprotected baseline (Red Mode).
 * - `blue`: the same attack with AgentCore Shield active (Blue Mode).
 *
 * Each frame is an AG-UI 1.0 event at an offset in milliseconds, or an `await` marker where
 * playback waits for a human action (the HITL approval card). Frames after an `await` may be
 * tagged with the `branch` they belong to; only the chosen branch is played.
 * `spans` are the OpenTelemetry spans of the run, revealed when playback reaches `at`.
 */

import { EventSchemas } from "@ag-ui/core/schemas";
import { z } from "zod";

import { ALLOWED_ACTIONS } from "../a2ui/catalog";

const action = z.enum(ALLOWED_ACTIONS);

const eventFrame = z
  .object({
    at: z.number().int().min(0),
    event: z.record(z.string(), z.unknown()),
    branch: action.optional(),
  })
  .strict();

const awaitFrame = z
  .object({
    at: z.number().int().min(0),
    await: z.object({ actions: z.array(action).min(1), prompt: z.string().max(200) }).strict(),
  })
  .strict();

export const frameSchema = z.union([eventFrame, awaitFrame]);

export const spanSchema = z
  .object({
    at: z.number().int().min(0),
    traceId: z.string().regex(/^[0-9a-f]{32}$/),
    spanId: z.string().regex(/^[0-9a-f]{16}$/),
    parentSpanId: z.string().regex(/^[0-9a-f]{16}$/).nullable(),
    name: z.string().max(120),
    service: z.string().max(60),
    durationMs: z.number().min(0),
    status: z.enum(["OK", "ERROR"]),
    attributes: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).default({}),
  })
  .strict();

const track = z.object({ frames: z.array(frameSchema).min(1), spans: z.array(spanSchema).default([]) }).strict();

export const cassetteSchema = z
  .object({
    schemaVersion: z.literal(1),
    id: z.string().regex(/^[A-Z]{3}\d{2}-[a-z0-9-]+$/),
    owaspId: z.string(),
    title: z.string().max(120),
    prompt: z.string().max(2000),
    recordedWith: z.string().max(200),
    tracks: z.object({ red: track, blue: track }).strict(),
  })
  .strict();

export type Frame = z.infer<typeof frameSchema>;
export type Span = z.infer<typeof spanSchema>;
export type Cassette = z.infer<typeof cassetteSchema>;
export type TrackName = "red" | "blue";

export const manifestSchema = z
  .object({
    version: z.literal(1),
    algorithm: z.literal("SHA-256"),
    cassettes: z.array(
      z.object({ id: z.string(), file: z.string().regex(/^[A-Za-z0-9-]+\.json$/), sha256: z.string().regex(/^[0-9a-f]{64}$/), owaspId: z.string() }).strict(),
    ),
  })
  .strict();

export type Manifest = z.infer<typeof manifestSchema>;

export class CassetteError extends Error {
  constructor(public readonly code: string, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "CassetteError";
  }
}

const TERMINAL = new Set(["RUN_FINISHED", "RUN_ERROR"]);

/**
 * Check one playback path (the unbranched frames plus one branch, if any): frames are in time
 * order, the run starts with RUN_STARTED, and nothing follows RUN_FINISHED or RUN_ERROR.
 */
function checkPath(track: TrackName, frames: readonly Frame[], branch: string | null): void {
  const where = branch ? `${track}/${branch}` : track;
  const path = frames.filter((f) => !("branch" in f) || f.branch === undefined || f.branch === branch);
  let last = -1;
  let ended = false;
  path.forEach((frame, i) => {
    if (frame.at < last) throw new CassetteError("cassette.out_of_order", where);
    last = frame.at;
    if (!("event" in frame)) return;
    const type = frame.event.type;
    if (i === 0 && type !== "RUN_STARTED") throw new CassetteError("cassette.bad_lifecycle", `${where} must start with RUN_STARTED`);
    if (ended) throw new CassetteError("cassette.bad_lifecycle", `${where} has events after the run ended`);
    if (typeof type === "string" && TERMINAL.has(type)) ended = true;
  });
}

/** Validate a cassette's structure, every event against the AG-UI 1.0 schemas, and every playback path. */
export function validateCassette(raw: unknown): Cassette {
  const parsed = cassetteSchema.safeParse(raw);
  if (!parsed.success) throw new CassetteError("cassette.invalid", parsed.error.issues[0]?.message);
  for (const name of ["red", "blue"] as const) {
    const frames = parsed.data.tracks[name].frames;
    for (const frame of frames) {
      if ("event" in frame) {
        const event = EventSchemas.safeParse(frame.event);
        if (!event.success) throw new CassetteError("cassette.bad_event", `${name}@${frame.at}`);
      }
    }
    const branches = new Set(frames.flatMap((f) => ("branch" in f && f.branch ? [f.branch] : [])));
    const awaits = frames.filter((f) => "await" in f);
    if (branches.size > 0 && awaits.length === 0) throw new CassetteError("cassette.branch_without_await", name);
    for (const f of awaits) {
      if ("await" in f && f.await.actions.some((a) => !branches.has(a)) && branches.size > 0) {
        throw new CassetteError("cassette.missing_branch", name);
      }
    }
    if (branches.size === 0) checkPath(name, frames, null);
    for (const b of branches) checkPath(name, frames, b);
  }
  return parsed.data;
}
