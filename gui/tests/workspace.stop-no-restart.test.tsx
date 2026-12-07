// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { walkStatus } from "@/lib/workspace";
import { entry, mount } from "./fixtures";
import { flush, renderWorkspace, reset } from "./workspace-harness";
import { state, streamWalk } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

describe("ensureWalk does not restart stopped or failed walks (BUG-012)", () => {
  beforeEach(() => {
    reset();
    state.mounts = [mount("m1", "/img/a.dd")];
  });
  afterEach(() => vi.useRealTimers());

  it("stops a walk, remounts a consumer and keeps the partial entries", async () => {
    const h = renderWorkspace("m1");
    await flush();
    expect(streamWalk).toHaveBeenCalledTimes(1);
    act(() => {
      state.walks[0].cb.onEntry!(entry("/one"));
      state.walks[0].cb.onEntry!(entry("/two"));
    });
    await flush(250);
    act(() => h.ws.stopWalk("m1"));
    await flush();
    const w = h.ws.walks.m1;
    expect(w.stopped).toBe(true);
    expect(w.entries).toHaveLength(2);
    expect(walkStatus(w)).toBe("incomplete");

    // Route change: Timeline / Recovery / Overview call ensureWalk again.
    h.remountPage();
    await flush();
    h.remountPage();
    await flush();
    expect(streamWalk).toHaveBeenCalledTimes(1);
    expect(h.ws.walks.m1.entries).toHaveLength(2);

    // Only an explicit start re-walks.
    act(() => void h.ws.startWalk("m1"));
    await flush();
    expect(streamWalk).toHaveBeenCalledTimes(2);
  });

  it("does not auto-retry a failed walk", async () => {
    const h = renderWorkspace("m1");
    await flush();
    act(() => state.walks[0].cb.onEntry!(entry("/x")));
    await act(async () => state.walks[0].reject(new Error("bad superblock")));
    await flush();
    const w = h.ws.walks.m1;
    expect(w.err).toBe("bad superblock");
    expect(w.stopped).toBe(false);
    expect(w.entries).toHaveLength(1);
    expect(walkStatus(w)).toBe("incomplete");
    for (let i = 0; i < 3; i++) {
      h.remountPage();
      await flush();
    }
    expect(streamWalk).toHaveBeenCalledTimes(1);
  });

  it("reports never-walked volumes as not-started", async () => {
    expect(walkStatus(undefined)).toBe("not-started");
    const h = renderWorkspace("");
    await flush();
    expect(walkStatus(h.ws.walks.m1)).toBe("not-started");
    expect(streamWalk).not.toHaveBeenCalled();
  });
});
