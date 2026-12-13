// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { materializeWalk } from "@/lib/walk-snapshot";
import { scanMatchesVolume } from "@/lib/workspace";
import { entry, mount } from "./fixtures";
import { flush, renderWorkspace, reset } from "./workspace-harness";
import { state } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

describe("stale walk/scan state (BUG-016)", () => {
  beforeEach(() => {
    reset();
    state.mounts = [mount("m1", "/img/a.dd")];
  });

  it("a superseded walk never writes into state", async () => {
    const h = renderWorkspace("m1");
    await flush();
    const first = state.walks[0];
    act(() => void h.ws.startWalk("m1"));
    await flush();
    const second = state.walks[1];
    act(() => second.cb.onEntry!(entry("/new")));
    await act(async () => second.resolve());
    await flush();
    // The first run's late output must not land.
    act(() => first.cb.onEntry!(entry("/old")));
    await act(async () => first.resolve());
    await flush(250);
    expect(materializeWalk(h.ws.walks.m1.entries).map((e) => e.path)).toEqual(["/new"]);
    expect(h.ws.walks.m1.done).toBe(true);
  });

  it("unmount/remount drops the volume's walk and scans", async () => {
    const h = renderWorkspace("m1");
    await flush();
    act(() => state.walks[0].cb.onEntry!(entry("/a")));
    await act(async () => state.walks[0].resolve());
    act(() => {
      h.ws.claimCarve()({ image: "/img/a.dd", partition: "", baseOffset: 0, hits: [], log: "", at: 1 });
    });
    await flush();
    expect(h.ws.walks.m1.entries).toHaveLength(1);
    expect(h.ws.carve).not.toBeNull();

    // Remount under the same id: a fresh expiry.
    state.mounts = [mount("m1", "/img/a.dd", { expires_at_unix: 2000 })];
    h.rerender();
    await flush();
    expect(h.ws.walks.m1?.entries ?? []).toHaveLength(0);
    expect(h.ws.carve).toBeNull();
  });

  it("switching volumes 10 times never shows the other volume's entries", async () => {
    state.mounts = [mount("m1", "/img/a.dd"), mount("m2", "/img/b.dd")];
    const h = renderWorkspace("m1");
    await flush();
    for (let i = 0; i < 10; i++) {
      const id = i % 2 ? "m1" : "m2";
      h.rerender(id);
      await flush();
    }
    for (const w of state.walks) {
      act(() => w.cb.onEntry!(entry(`/${w.handle}-file`)));
      await act(async () => w.resolve());
    }
    await flush(250);
    for (const id of ["m1", "m2"]) {
      const ws = h.ws.walks[id];
      expect(materializeWalk(ws.entries).every((e) => e.mount === id)).toBe(true);
    }
  });

  it("a claimed carve that was superseded is rejected", () => {
    const h = renderWorkspace("m1");
    const w1 = h.ws.claimCarve();
    const w2 = h.ws.claimCarve();
    let r1 = true;
    act(() => {
      r1 = w1({ image: "/img/a.dd", partition: "", baseOffset: 0, hits: [], log: "old", at: 1 });
    });
    expect(r1).toBe(false);
    act(() => void w2({ image: "/img/a.dd", partition: "", baseOffset: 0, hits: [], log: "new", at: 2 }));
    expect(h.ws.carve?.log).toBe("new");
  });

  it("hides scans of another mounted volume", () => {
    const mounted = new Set(["/img/a.dd", "/img/b.dd"]);
    expect(scanMatchesVolume({ image: "/img/a.dd", partition: "" }, { image: "/img/b.dd" }, mounted)).toBe(false);
    expect(scanMatchesVolume({ image: "/img/a.dd", partition: "1" }, { image: "/img/a.dd", partition: 2 }, mounted)).toBe(false);
    expect(scanMatchesVolume({ image: "/img/a.dd", partition: "2" }, { image: "/img/a.dd", partition: 2 }, mounted)).toBe(true);
  });
});
