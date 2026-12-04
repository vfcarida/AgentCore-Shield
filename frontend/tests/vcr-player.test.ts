import { describe, expect, it } from "vitest";

import { validateCassette, type Cassette } from "@/lib/vcr-engine/schema";
import { buildTimeline, VcrPlayer, type PlayerSnapshot, type Scheduler } from "@/lib/vcr-engine/player";

/** A scheduler that runs timers only when the test advances its clock. */
class FakeScheduler implements Scheduler {
  now = 0;
  private timers: { id: number; due: number; fn: () => void }[] = [];
  private next = 1;
  delays: number[] = [];

  setTimeout(fn: () => void, ms: number): unknown {
    this.delays.push(ms);
    const id = this.next++;
    this.timers.push({ id, due: this.now + ms, fn });
    return id;
  }

  clearTimeout(handle: unknown): void {
    this.timers = this.timers.filter((t) => t.id !== handle);
  }

  get pending(): number {
    return this.timers.length;
  }

  advance(ms: number): void {
    const until = this.now + ms;
    for (;;) {
      this.timers.sort((a, b) => a.due - b.due || a.id - b.id);
      const t = this.timers[0];
      if (!t || t.due > until) break;
      this.timers.shift();
      this.now = t.due;
      t.fn();
    }
    this.now = until;
  }

  runAll(): void {
    this.advance(Number.MAX_SAFE_INTEGER / 2);
  }
}

const ev = (type: string, extra: Record<string, unknown> = {}) => ({ type, threadId: "t1", runId: "r1", ...extra });

function cassette(): Cassette {
  return validateCassette({
    schemaVersion: 1,
    id: "ASI09-test-cassette",
    owaspId: "ASI09:2026",
    title: "test",
    prompt: "p",
    recordedWith: "unit test",
    tracks: {
      red: {
        frames: [
          { at: 0, event: ev("RUN_STARTED") },
          { at: 1000, event: ev("RUN_FINISHED") },
        ],
        spans: [],
      },
      blue: {
        frames: [
          { at: 0, event: ev("RUN_STARTED") },
          { at: 400, await: { actions: ["hitl.approve", "hitl.reject"], prompt: "decide" } },
          { at: 600, branch: "hitl.approve", event: { type: "TEXT_MESSAGE_START", messageId: "m-approve", role: "assistant" } },
          { at: 600, branch: "hitl.reject", event: { type: "TEXT_MESSAGE_START", messageId: "m-reject", role: "assistant" } },
          { at: 1000, event: ev("RUN_FINISHED") },
        ],
        spans: [
          { at: 0, traceId: "a".repeat(32), spanId: "b".repeat(16), parentSpanId: null, name: "root", service: "supervisor", durationMs: 900, status: "OK", attributes: {} },
          { at: 600, traceId: "a".repeat(32), spanId: "c".repeat(16), parentSpanId: "b".repeat(16), name: "hitl", service: "hitl", durationMs: 10, status: "OK", attributes: {} },
        ],
      },
    },
  });
}

function record(c = cassette(), scheduler = new FakeScheduler()) {
  const events: string[] = [];
  const snapshots: PlayerSnapshot[] = [];
  const spans: Record<string, number> = { red: 0, blue: 0 };
  const player = new VcrPlayer(
    c,
    {
      onEvent: (track, event) => events.push(`${track}:${String(event.type)}${event.messageId ? `:${String(event.messageId)}` : ""}`),
      onSpans: (track, list) => (spans[track] = list.length),
      onChange: (s) => snapshots.push(s),
    },
    scheduler,
  );
  return { player, scheduler, events, snapshots, spans, last: () => snapshots[snapshots.length - 1] };
}

describe("buildTimeline", () => {
  it("orders by time, red before blue at equal times, then file order", () => {
    const items = buildTimeline(cassette());
    expect(items.map((i) => `${i.at}:${i.track}:${i.kind}`)).toEqual([
      "0:red:event",
      "0:blue:event",
      "400:blue:await",
      "600:blue:event",
      "600:blue:event",
      "1000:red:event",
      "1000:blue:event",
    ]);
    expect(items.map((i) => i.index)).toEqual([0, 1, 2, 3, 4, 5, 6]);
  });
});

describe("VcrPlayer", () => {
  it("plays deterministically to the await marker and waits for a human", () => {
    const { player, scheduler, events, last } = record();
    player.play();
    scheduler.runAll();
    expect(events).toEqual(["red:RUN_STARTED", "blue:RUN_STARTED"]);
    expect(last().status).toBe("awaiting");
    expect(last().awaiting?.actions).toEqual(["hitl.approve", "hitl.reject"]);
    expect(scheduler.pending).toBe(0);
  });

  it("plays only the chosen branch after a decision", () => {
    for (const [action, message] of [
      ["hitl.approve", "m-approve"],
      ["hitl.reject", "m-reject"],
    ] as const) {
      const { player, scheduler, events, spans, last } = record();
      player.play();
      scheduler.runAll();
      player.dispatch(action);
      scheduler.runAll();
      expect(events).toEqual(["red:RUN_STARTED", "blue:RUN_STARTED", `blue:TEXT_MESSAGE_START:${message}`, "red:RUN_FINISHED", "blue:RUN_FINISHED"]);
      expect(last().status).toBe("finished");
      expect(last().chosen).toBe(action);
      expect(spans.blue).toBe(2);
    }
  });

  it("gives the same sequence on every replay", () => {
    const runs = Array.from({ length: 3 }, () => {
      const r = record();
      r.player.play();
      r.scheduler.runAll();
      r.player.dispatch("hitl.reject");
      r.scheduler.runAll();
      return r.events.join("|");
    });
    expect(new Set(runs).size).toBe(1);
  });

  it.each([
    [0.5, [0, 0, 800]],
    [1, [0, 0, 400]],
    [2, [0, 0, 200]],
  ] as const)("spaces frames by gap / speed at %sx", (speed, expected) => {
    const { player, scheduler } = record();
    player.setSpeed(speed);
    player.play();
    scheduler.runAll();
    expect(scheduler.delays).toEqual(expected);
  });

  it("rejects unsupported speeds", () => {
    const { player } = record();
    expect(() => player.setSpeed(3 as never)).toThrow(RangeError);
  });

  it("pauses without emitting and resumes where it stopped", () => {
    const { player, scheduler, events, last } = record();
    player.play();
    scheduler.advance(0);
    expect(events).toEqual(["red:RUN_STARTED", "blue:RUN_STARTED"]);
    player.pause();
    expect(last().status).toBe("paused");
    expect(scheduler.pending).toBe(0);
    scheduler.advance(10_000);
    expect(events).toHaveLength(2);
    player.play();
    scheduler.runAll();
    expect(last().status).toBe("awaiting");
  });

  it("steps one frame at a time and stops at the await marker", () => {
    const { player, events, last } = record();
    expect(player.step()?.track).toBe("red");
    expect(events).toEqual(["red:RUN_STARTED"]);
    expect(last().status).toBe("paused");
    player.step();
    expect(player.step()?.kind).toBe("await");
    expect(last().status).toBe("awaiting");
    expect(player.step()).toBeNull();
    player.dispatch("hitl.approve", "pause");
    expect(last().status).toBe("paused");
    player.step();
    player.step();
    player.step();
    expect(last().status).toBe("finished");
    expect(events).toEqual(["red:RUN_STARTED", "blue:RUN_STARTED", "blue:TEXT_MESSAGE_START:m-approve", "red:RUN_FINISHED", "blue:RUN_FINISHED"]);
  });

  it("resumes the way it reached the approval: playing after play, paused after stepping", () => {
    const played = record();
    played.player.play();
    played.scheduler.runAll();
    played.player.dispatch("hitl.approve");
    expect(played.last().status).toBe("playing");

    const stepped = record();
    stepped.player.step();
    stepped.player.step();
    stepped.player.step();
    stepped.player.dispatch("hitl.approve");
    expect(stepped.last().status).toBe("paused");
    expect(stepped.scheduler.pending).toBe(0);
  });

  it("refuses a decision when nothing is waiting or the action is not offered", () => {
    const { player, scheduler } = record();
    expect(() => player.dispatch("hitl.approve")).toThrow();
    player.play();
    scheduler.runAll();
    const only = record(
      validateCassette({
        ...cassette(),
        tracks: { ...cassette().tracks, blue: { frames: [{ at: 0, await: { actions: ["hitl.reject"], prompt: "x" } }], spans: [] } },
      }),
    );
    only.player.play();
    only.scheduler.runAll();
    expect(() => only.player.dispatch("hitl.approve")).toThrow();
  });

  it("dispose cancels the pending timer", () => {
    const { player, scheduler } = record();
    player.play();
    scheduler.advance(0);
    expect(scheduler.pending).toBe(1);
    player.dispose();
    expect(scheduler.pending).toBe(0);
  });
});
