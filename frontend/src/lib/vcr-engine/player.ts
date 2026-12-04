/**
 * Deterministic cassette player.
 *
 * Both tracks share one timeline. Frames are emitted in `at` order (red before blue at equal
 * times, then file order), spaced by `(next.at - current.at) / speed`. The player never reads
 * the wall clock directly; it uses an injected scheduler, so tests replay at full speed with a
 * fake scheduler and get the same sequence every time.
 */

import type { AllowedAction } from "../a2ui/catalog";
import type { Cassette, Span, TrackName } from "./schema";

export const SPEEDS = [0.5, 1, 2] as const;
export type Speed = (typeof SPEEDS)[number];

export interface Scheduler {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

export const realScheduler: Scheduler = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (h) => globalThis.clearTimeout(h as ReturnType<typeof setTimeout>),
};

export type TimelineItem =
  | { kind: "event"; at: number; track: TrackName; event: Record<string, unknown>; branch?: AllowedAction; index: number }
  | { kind: "await"; at: number; track: TrackName; actions: readonly AllowedAction[]; prompt: string; index: number };

export type PlayerStatus = "idle" | "playing" | "paused" | "awaiting" | "finished";

export interface PlayerSnapshot {
  readonly status: PlayerStatus;
  readonly position: number;
  readonly total: number;
  readonly time: number;
  readonly speed: Speed;
  readonly awaiting: { track: TrackName; actions: readonly AllowedAction[]; prompt: string } | null;
  readonly chosen: AllowedAction | null;
}

export interface PlayerListener {
  onEvent(track: TrackName, event: Record<string, unknown>, item: TimelineItem): void;
  onSpans?(track: TrackName, spans: readonly Span[]): void;
  onChange?(snapshot: PlayerSnapshot): void;
}

/** Merge both tracks into one ordered timeline. */
export function buildTimeline(cassette: Cassette): TimelineItem[] {
  const items: TimelineItem[] = [];
  for (const track of ["red", "blue"] as const) {
    cassette.tracks[track].frames.forEach((frame) => {
      const index = items.length;
      if ("await" in frame) {
        items.push({ kind: "await", at: frame.at, track, actions: frame.await.actions, prompt: frame.await.prompt, index });
      } else {
        items.push({ kind: "event", at: frame.at, track, event: frame.event, branch: frame.branch, index });
      }
    });
  }
  return items
    .map((item, order) => ({ item, order }))
    .sort((a, b) => a.item.at - b.item.at || (a.item.track === b.item.track ? 0 : a.item.track === "red" ? -1 : 1) || a.order - b.order)
    .map(({ item }, index) => ({ ...item, index }));
}

export class VcrPlayer {
  private readonly timeline: TimelineItem[];
  private position = 0;
  private time = 0;
  private status: PlayerStatus = "idle";
  private speed: Speed = 1;
  private handle: unknown = null;
  private chosen: AllowedAction | null = null;
  private awaiting: PlayerSnapshot["awaiting"] = null;
  private reachedBy: "play" | "pause" = "play";
  private readonly revealed = { red: 0, blue: 0 };

  constructor(
    private readonly cassette: Cassette,
    private readonly listener: PlayerListener,
    private readonly scheduler: Scheduler = realScheduler,
  ) {
    this.timeline = buildTimeline(cassette);
  }

  snapshot(): PlayerSnapshot {
    return { status: this.status, position: this.position, total: this.timeline.length, time: this.time, speed: this.speed, awaiting: this.awaiting, chosen: this.chosen };
  }

  setSpeed(speed: Speed): void {
    if (!SPEEDS.includes(speed)) throw new RangeError("unsupported speed");
    this.speed = speed;
    if (this.status === "playing") {
      this.cancel();
      this.scheduleNext();
    }
    this.notify();
  }

  play(): void {
    if (this.status === "finished" || this.status === "awaiting" || this.status === "playing") return;
    this.status = "playing";
    this.notify();
    this.scheduleNext();
  }

  pause(): void {
    if (this.status !== "playing") return;
    this.cancel();
    this.status = "paused";
    this.notify();
  }

  /** Emit exactly one frame (the Step-by-Step Event Inspector). Pauses continuous playback. */
  step(): TimelineItem | null {
    if (this.status === "awaiting" || this.status === "finished") return null;
    this.cancel();
    this.status = "paused";
    this.reachedBy = "pause";
    const item = this.emitNext();
    if (this.status === "paused" && this.position >= this.timeline.length) this.finish();
    this.notify();
    return item;
  }

  /**
   * Resolve an `await` marker with a human action, then continue the way playback reached it:
   * playing if it was playing, paused if it was stepping. `resume` overrides that.
   */
  dispatch(action: AllowedAction, resume: "play" | "pause" = this.reachedBy): void {
    if (this.status !== "awaiting" || !this.awaiting?.actions.includes(action)) throw new Error("no matching approval is waiting");
    this.chosen = action;
    this.awaiting = null;
    this.status = resume === "play" ? "playing" : "paused";
    this.notify();
    if (resume === "play") this.scheduleNext();
  }

  dispose(): void {
    this.cancel();
  }

  private skipOtherBranches(): void {
    while (this.position < this.timeline.length) {
      const item = this.timeline[this.position];
      if (item.kind === "event" && item.branch && item.branch !== this.chosen) {
        this.position += 1;
        continue;
      }
      break;
    }
  }

  private emitNext(): TimelineItem | null {
    this.skipOtherBranches();
    const item = this.timeline[this.position];
    if (!item) return null;
    this.position += 1;
    this.time = item.at;
    if (item.kind === "await") {
      this.status = "awaiting";
      this.awaiting = { track: item.track, actions: item.actions, prompt: item.prompt };
      return item;
    }
    this.listener.onEvent(item.track, item.event, item);
    this.revealSpans();
    return item;
  }

  private revealSpans(): void {
    for (const track of ["red", "blue"] as const) {
      const spans = this.cassette.tracks[track].spans.filter((s) => s.at <= this.time);
      if (spans.length !== this.revealed[track]) {
        this.revealed[track] = spans.length;
        this.listener.onSpans?.(track, spans);
      }
    }
  }

  private scheduleNext(): void {
    this.skipOtherBranches();
    const next = this.timeline[this.position];
    if (!next) {
      this.finish();
      return;
    }
    const delay = Math.max(0, (next.at - this.time) / this.speed);
    this.handle = this.scheduler.setTimeout(() => {
      this.handle = null;
      if (this.status !== "playing") return;
      this.reachedBy = "play";
      this.emitNext();
      this.notify();
      if (this.status === "playing") this.scheduleNext();
    }, delay);
  }

  private finish(): void {
    this.status = "finished";
    this.notify();
  }

  private cancel(): void {
    if (this.handle !== null) {
      this.scheduler.clearTimeout(this.handle);
      this.handle = null;
    }
  }

  private notify(): void {
    this.listener.onChange?.(this.snapshot());
  }
}
