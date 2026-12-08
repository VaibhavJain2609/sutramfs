// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { caseIdFor, sessionExportsKey, sessionLogKey } from "@/lib/case";
import { mount } from "./fixtures";
import { flush, renderWorkspace, reset } from "./workspace-harness";
import { state } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

const rec = (path: string) => ({ t: Date.now(), mount: "m1", path, name: path.slice(1), bytes: 3, sha256: "ab" });

describe("session log and exports are scoped per case (BUG-022)", () => {
  beforeEach(reset);

  it("mounts case A, logs an export, mounts case B and sees nothing from A", async () => {
    state.mounts = [mount("m1", "/cases/A.dd")];
    const h = renderWorkspace("");
    await flush();
    act(() => {
      h.ws.addLog("Exported /secret-a.txt");
      h.ws.addExport(rec("/secret-a.txt"));
    });
    await flush();
    expect(h.ws.exports).toHaveLength(1);
    const a = caseIdFor(["/cases/A.dd"]);
    expect(JSON.parse(sessionStorage.getItem(sessionExportsKey(a))!)).toHaveLength(1);
    expect(sessionStorage.getItem("sutramfs.exports")).toBeNull();
    expect(sessionStorage.getItem("sutramfs.session-log")).toBeNull();

    state.mounts = [mount("m2", "/cases/B.dd")];
    h.rerender("");
    await flush();
    expect(h.ws.exports).toEqual([]);
    expect(h.ws.log).toEqual([]);
    const b = caseIdFor(["/cases/B.dd"]);
    expect(sessionStorage.getItem(sessionExportsKey(b))).toBeNull();
    expect(sessionStorage.getItem(sessionLogKey(b))).toBeNull();

    // Back to case A: its records are still there.
    state.mounts = [mount("m1", "/cases/A.dd")];
    h.rerender("");
    await flush();
    expect(h.ws.exports.map((e) => e.path)).toEqual(["/secret-a.txt"]);
    expect(h.ws.log.map((l) => l.what)).toContain("Exported /secret-a.txt");
  });

  it("files a mount log line under the case being opened", async () => {
    const h = renderWorkspace("");
    await flush();
    const b = caseIdFor(["/cases/B.dd"]);
    act(() => h.ws.addLog("Mounted B.dd", b));
    state.mounts = [mount("m2", "/cases/B.dd")];
    h.rerender("");
    await flush();
    expect(h.ws.log.map((l) => l.what)).toEqual(["Mounted B.dd"]);
  });

  it("drops legacy global session keys on load", async () => {
    sessionStorage.setItem("sutramfs.exports", JSON.stringify([rec("/old")]));
    sessionStorage.setItem("sutramfs.session-log", JSON.stringify([{ t: 1, what: "old" }]));
    state.mounts = [mount("m1", "/cases/A.dd")];
    const h = renderWorkspace("");
    await flush();
    expect(sessionStorage.getItem("sutramfs.exports")).toBeNull();
    expect(h.ws.exports).toEqual([]);
    expect(h.ws.log).toEqual([]);
  });
});
