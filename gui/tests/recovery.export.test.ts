// @vitest-environment jsdom
import { describe, expect, it, vi } from "vitest";
import { api } from "@/lib/api";
import { invokeCmd, isTauri } from "@/lib/desktop";
import { entry } from "./fixtures";

vi.mock("@/lib/desktop", () => ({ isTauri: vi.fn(() => true), invokeCmd: vi.fn() }));
vi.mock("@tauri-apps/api/core", () => ({ Channel: class {} }));

describe("Recovery export", () => {
  it("pins each chosen record and preserves paths even when two records share a path", async () => {
    const first = { ...entry("/docs/old.txt"), status: "deleted", entry_ref: "entry:9223372036854775809:512:deleted" };
    const second = { ...first, entry_ref: "entry:9223372036854775810:1024:deleted" };
    await api.recoverEntries("mh-test", [first, second], { manifest: true });
    expect(invokeCmd).toHaveBeenCalledWith("export_entries", {
      args: {
        handle: "mh-test",
        paths: [first, second].map(({ path, entry_ref }) => ({ path, reference: `${entry_ref}:${path}` })),
        manifest: true,
      },
      onProgress: expect.anything(),
    });
  });

  it("gives colliding browser downloads distinct names without changing their selectors", async () => {
    vi.mocked(isTauri).mockReturnValue(false);
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    try {
      const first = entry("/a/old.txt", { status: "deleted", entry_id: 7, disk_offset: 512 });
      const second = entry("/b/old.txt", { status: "deleted", entry_id: 7, disk_offset: 512 });
      const result = await api.recoverEntries("mh-test", [first, second]);
      expect(result?.files.map(({ source, dest }) => [source, dest])).toEqual([
        [first.path, "old.txt"], [second.path, "old (1).txt"],
      ]);
      expect(click.mock.contexts.map((a) => {
        if (!(a instanceof HTMLAnchorElement)) throw new Error("Expected a download link");
        const params = new URL(a.href).searchParams;
        return [params.get("path"), params.get("filename")];
      })).toEqual([
        ["entry:7:512:deleted:/a/old.txt", "old.txt"],
        ["entry:7:512:deleted:/b/old.txt", "old (1).txt"],
      ]);
    } finally {
      click.mockRestore();
      vi.mocked(isTauri).mockReturnValue(true);
    }
  });

  it("does not guess a rounded entry ID from an older snapshot", () => {
    const old = { ...entry("/old"), entry_id: Number.MAX_SAFE_INTEGER + 1, status: "deleted" };
    expect(() => api.recoverEntries("mh-test", [old])).toThrow("Rescan the volume");
  });

  it("does not build a selector from an unknown entry state", () => {
    const odd = { ...entry("/odd"), entry_id: 7, disk_offset: 512, status: "orphan" };
    expect(() => api.recoverEntries("mh-test", [odd])).toThrow("Rescan the volume");
  });
});
