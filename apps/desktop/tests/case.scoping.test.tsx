// @vitest-environment jsdom
import { act } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { caseIdFor, caseKey, imageBookmarksKey, LEGACY_KEYS, migrateLegacyKeys, MIGRATION_KEY } from "@/lib/case";
import { entry, mount } from "./fixtures";
import { flush, renderWorkspace, reset } from "./workspace-harness";
import { state } from "./walk-mock";

vi.mock("@/lib/api", async () => (await import("./walk-mock")).apiMock());
vi.mock("@/lib/mounts", async () => (await import("./walk-mock")).mountsMock());

describe("localStorage case scoping (BUG-018)", () => {
  beforeEach(reset);

  it("mounts two image sets and keeps their bookmarks disjoint", async () => {
    state.mounts = [mount("m1", "/cases/A.dd")];
    const h = renderWorkspace("");
    await flush();
    act(() => h.ws.toggleBookmark("m1", entry("/a-note.txt")));
    expect(h.ws.bookmarks.map((b) => b.path)).toEqual(["/a-note.txt"]);

    state.mounts = [mount("m2", "/cases/B.dd")];
    h.rerender("");
    await flush();
    expect(h.ws.bookmarks).toEqual([]);
    act(() => h.ws.toggleBookmark("m2", entry("/b-note.txt")));
    expect(h.ws.bookmarks.map((b) => b.path)).toEqual(["/b-note.txt"]);

    const a = JSON.parse(localStorage.getItem(imageBookmarksKey("/cases/A.dd"))!);
    const b = JSON.parse(localStorage.getItem(imageBookmarksKey("/cases/B.dd"))!);
    expect(a.map((x: { path: string }) => x.path)).toEqual(["/a-note.txt"]);
    expect(b.map((x: { path: string }) => x.path)).toEqual(["/b-note.txt"]);
    for (const k of Object.keys(localStorage)) {
      if (k.startsWith("sutramfs.migrated.")) continue;
      expect(k.startsWith("sutramfs.case.")).toBe(true);
    }
  });

  it("removes legacy global keys exactly once", () => {
    for (const k of LEGACY_KEYS) localStorage.setItem(k, "x");
    expect(migrateLegacyKeys(localStorage, sessionStorage)).toBe(true);
    for (const k of LEGACY_KEYS) expect(localStorage.getItem(k)).toBeNull();
    localStorage.setItem(LEGACY_KEYS[0], "y");
    expect(migrateLegacyKeys(localStorage, sessionStorage)).toBe(false);
    expect(localStorage.getItem(LEGACY_KEYS[0])).toBe("y");
  });

  it("retires unattributable global recents once, even after the original case migration", () => {
    localStorage.setItem(MIGRATION_KEY, "1");
    const legacy = "sutramfs.recent-images";
    const aRecents = caseKey(caseIdFor(["/cases/A.dd"]), "recent-images");
    localStorage.setItem(legacy, JSON.stringify(["/old/unknown-case.dd"]));
    localStorage.setItem(aRecents, JSON.stringify(["/cases/A.dd"]));

    expect(migrateLegacyKeys(localStorage, sessionStorage)).toBe(true);
    expect(localStorage.getItem(legacy)).toBeNull();
    expect(localStorage.getItem(aRecents)).toBe(JSON.stringify(["/cases/A.dd"]));
    expect(Object.values(localStorage)).not.toContain(JSON.stringify(["/old/unknown-case.dd"]));

    localStorage.setItem(legacy, "sentinel");
    expect(migrateLegacyKeys(localStorage, sessionStorage)).toBe(false);
    expect(localStorage.getItem(legacy)).toBe("sentinel");
  });

  it("clearCaseData forgets only the active case's bookmarks and recent images", async () => {
    state.mounts = [mount("m1", "/cases/A.dd")];
    const aRecents = caseKey(caseIdFor(["/cases/A.dd"]), "recent-images");
    const bRecents = caseKey(caseIdFor(["/cases/B.dd"]), "recent-images");
    localStorage.setItem(aRecents, JSON.stringify(["/cases/A.dd"]));
    localStorage.setItem(bRecents, JSON.stringify(["/cases/B.dd"]));
    const h = renderWorkspace("");
    await flush();
    act(() => h.ws.toggleBookmark("m1", entry("/a.txt")));
    act(() => h.ws.clearCaseData());
    expect(h.ws.bookmarks).toEqual([]);
    expect(localStorage.getItem(imageBookmarksKey("/cases/A.dd"))).toBeNull();
    expect(localStorage.getItem(aRecents)).toBeNull();
    expect(localStorage.getItem(bRecents)).toBe(JSON.stringify(["/cases/B.dd"]));
  });
});
