// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { focusProjection, pickedRow } from "@/lib/browse-index";
import { materializeWalk, projectWalk } from "@/lib/walk-snapshot";
import { entry, mount } from "./fixtures";
import { renderWorkspace, reset } from "./workspace-harness";
import { state, streamWalk } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

beforeEach(() => {
  reset();
  vi.useFakeTimers();
  state.mounts = [mount("m1", "/a.dd")];
});
afterEach(() => vi.useRealTimers());

const paths = (snapshot: Parameters<typeof materializeWalk>[0]) => materializeWalk(snapshot).map((e) => e.path);

it("publishes only new batches and retains the unflushed tail on stop without auto-restart", async () => {
  const h = renderWorkspace("m1");
  const run = state.walks[0];
  const empty = h.ws.walks.m1.entries;
  act(() => {
    h.ws.ensureWalk("m1");
    run.cb.onEntry!(entry("/first"));
    vi.advanceTimersByTime(200);
  });
  const one = h.ws.walks.m1.entries;
  expect(one.generation).toBe(empty.generation);
  expect(one.tail?.previous).toBe(empty.tail);
  expect(paths(one)).toEqual(["/first"]);
  expect(paths(empty)).toEqual([]);
  act(() => vi.advanceTimersByTime(200));
  expect(h.ws.walks.m1.entries).toBe(one);
  await act(async () => {
    run.cb.onEntry!(entry("/pending", { status: "deleted" }));
    h.ws.stopWalk("m1");
    run.cb.onEntry!(entry("/late"));
  });
  const stopped = h.ws.walks.m1;
  expect(stopped).toMatchObject({ stopped: true, done: false, running: false });
  expect(paths(stopped.entries)).toEqual(["/first", "/pending"]);
  expect(stopped.entries.tail?.previous).toBe(one.tail);
  expect(stopped.entries.findings.deleted).toBe(1);
  expect(one.findings.deleted).toBe(0);
  h.remountPage();
  expect(streamWalk).toHaveBeenCalledTimes(1);
  expect(h.ws.walks.m1.entries).toBe(stopped.entries);
});

it("starts a fresh generation and ignores callbacks from a superseded run", async () => {
  const h = renderWorkspace("m1");
  const old = state.walks[0];
  act(() => {
    old.cb.onEntry!(entry("/same"));
    vi.advanceTimersByTime(200);
  });
  const committed = h.ws.walks.m1.entries;
  await act(async () => { void h.ws.startWalk("m1"); });
  expect(h.ws.walks.m1.entries.generation).not.toBe(committed.generation);
  expect(h.ws.walks.m1.entries.length).toBe(0);
  const restarted = state.walks[1];
  act(() => {
    old.cb.onEntry!(entry("/stale"));
    old.resolve();
    restarted.cb.onEntry!(entry("/same", { status: "deleted" }));
    vi.advanceTimersByTime(200);
  });
  const updated = h.ws.walks.m1.entries;
  expect(updated.tail?.previous).toBeNull();
  expect(updated.findings.deleted).toBe(1);
  expect(paths(updated)).toEqual(["/same"]);
  expect(committed.findings.deleted).toBe(0);
  await act(async () => restarted.resolve());
  expect(h.ws.walks.m1.done).toBe(true);
  expect(h.ws.walks.m1.entries).toBe(updated);
});

it("publishes a stopped walk's partial result at once, even while the transport is still settling", async () => {
  state.settleOnAbort = false;
  const h = renderWorkspace("m1");
  const run = state.walks[0];
  act(() => {
    run.cb.onEntry!(entry("/flushed"));
    vi.advanceTimersByTime(200);
  });
  // No flush tick and no stream settlement between Stop and the assertion.
  act(() => {
    run.cb.onEntry!(entry("/unflushed"));
    h.ws.stopWalk("m1");
    run.cb.onEntry!(entry("/after-stop"));
  });
  const stopped = h.ws.walks.m1;
  expect(stopped).toMatchObject({ stopped: true, done: false, running: false, err: "Stopped before the walk finished." });
  expect(paths(stopped.entries)).toEqual(["/flushed", "/unflushed"]);
  // A later settlement (or a stray tick) changes nothing.
  act(() => vi.advanceTimersByTime(1000));
  await act(async () => run.reject(new Error("transport closed")));
  expect(h.ws.walks.m1).toBe(stopped);
  expect(vi.getTimerCount()).toBe(0);
});

it("a restart supersedes the old run without publishing a stop for it", async () => {
  state.settleOnAbort = false;
  const h = renderWorkspace("m1");
  const old = state.walks[0];
  act(() => {
    old.cb.onEntry!(entry("/old"));
    vi.advanceTimersByTime(200);
  });
  const oldGeneration = h.ws.walks.m1.entries.generation;
  await act(async () => { void h.ws.startWalk("m1"); });
  const current = h.ws.walks.m1;
  expect(current.entries.generation).not.toBe(oldGeneration);
  expect(current).toMatchObject({ running: true, stopped: false, err: null });
  expect(current.entries.length).toBe(0);
});

it("a detail row picked before a restart no longer resolves against the new run", async () => {
  const h = renderWorkspace("m1");
  act(() => {
    state.walks[0].cb.onEntry!(entry("/picked"));
    vi.advanceTimersByTime(200);
  });
  const first = h.ws.walks.m1.entries;
  const row = projectWalk(first, focusProjection("/picked")).value!;
  const pick = { generation: first.generation, row };
  expect(pickedRow(pick, first)).toBe(row);
  await act(async () => { void h.ws.startWalk("m1"); });
  act(() => {
    state.walks[1].cb.onEntry!(entry("/picked"));
    vi.advanceTimersByTime(200);
  });
  const second = h.ws.walks.m1.entries;
  expect(paths(second)).toEqual(["/picked"]);
  expect(pickedRow(pick, second)).toBeNull();
});
