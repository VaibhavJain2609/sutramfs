// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CarveResult, RemnantResult } from "@/lib/workspace";
import { mount } from "./fixtures";
import { flush, renderWorkspace, reset } from "./workspace-harness";
import { state } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

const carveOf = (image: string): CarveResult => ({ image, partition: "", baseOffset: 0, hits: [], log: image, at: 1 });
const remnantsOf = (image: string): RemnantResult => ({ image, partition: "", records: [], log: [], at: 1, done: true });

// A carve or remnant scan is claimed when it starts and written when it
// finishes. Anything that changes the scope in between must void the write.
describe("in-flight carve and remnant scans (BUG-016)", () => {
  beforeEach(reset);

  it("drops a carve that finishes after its volume was unmounted and another mounted", async () => {
    state.mounts = [mount("m1", "/img/a.dd")];
    const h = renderWorkspace("");
    await flush();
    const write = h.ws.claimCarve();
    state.mounts = [mount("m2", "/img/b.dd")];
    h.rerender("");
    await flush();
    let landed = true;
    act(() => {
      landed = write(carveOf("/img/a.dd"));
    });
    expect(landed).toBe(false);
    expect(h.ws.carve).toBeNull();
  });

  it("drops a carve that finishes after its volume was remounted", async () => {
    state.mounts = [mount("m1", "/img/a.dd")];
    const h = renderWorkspace("");
    await flush();
    const write = h.ws.claimCarve();
    state.mounts = [mount("m1", "/img/a.dd", { expires_at_unix: 2000 })];
    h.rerender("");
    await flush();
    let landed = true;
    act(() => {
      landed = write(carveOf("/img/a.dd"));
    });
    expect(landed).toBe(false);
    expect(h.ws.carve).toBeNull();
  });

  it("drops a carve that finishes after the examiner switched volume, even after switching back", async () => {
    state.mounts = [mount("m1", "/img/a.dd"), mount("m2", "/img/b.dd")];
    const h = renderWorkspace("");
    await flush();
    act(() => h.ws.setVolume("m1"));
    await flush();
    const write = h.ws.claimCarve();
    act(() => h.ws.setVolume("m2"));
    await flush();
    let landed = true;
    act(() => {
      landed = write(carveOf("/img/a.dd"));
    });
    expect(landed).toBe(false);
    act(() => h.ws.setVolume("m1"));
    await flush();
    expect(h.ws.carve).toBeNull();
  });

  it("drops a remnant scan that finishes after its volume was unmounted", async () => {
    state.mounts = [mount("m1", "/img/a.dd")];
    const h = renderWorkspace("");
    await flush();
    const write = h.ws.claimRemnants();
    state.mounts = [mount("m2", "/img/b.dd")];
    h.rerender("");
    await flush();
    let landed = true;
    act(() => {
      landed = write(remnantsOf("/img/a.dd"));
    });
    expect(landed).toBe(false);
    expect(h.ws.remnants).toBeNull();
  });

  it("clears a discarded remnant scan's partial result instead of leaving it in progress", async () => {
    state.mounts = [mount("m1", "/img/a.dd"), mount("m2", "/img/b.dd")];
    const h = renderWorkspace("");
    await flush();
    act(() => h.ws.setVolume("m1"));
    await flush();
    const write = h.ws.claimRemnants();
    act(() => void write({ ...remnantsOf("/img/a.dd"), done: false }));
    expect(h.ws.remnants?.done).toBe(false);

    act(() => h.ws.setVolume("m2"));
    await flush();
    let landed = true;
    act(() => {
      landed = write(remnantsOf("/img/a.dd"));
    });
    expect(landed).toBe(false);
    act(() => h.ws.setVolume("m1"));
    await flush();
    expect(h.ws.remnants).toBeNull();
  });

  it("keeps a carve whose volume stayed selected and mounted", async () => {
    state.mounts = [mount("m1", "/img/a.dd")];
    const h = renderWorkspace("");
    await flush();
    const write = h.ws.claimCarve();
    let landed = false;
    act(() => {
      landed = write(carveOf("/img/a.dd"));
    });
    expect(landed).toBe(true);
    expect(h.ws.carve?.image).toBe("/img/a.dd");
  });
});
