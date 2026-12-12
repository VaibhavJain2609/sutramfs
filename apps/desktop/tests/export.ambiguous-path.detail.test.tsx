// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import DetailPanel from "@/components/files/detail-panel";
import { api } from "@/lib/api";
import type { FsEntry } from "@/lib/types";
import { appendWalk, newWalkSnapshot } from "@/lib/walk-snapshot";
import type { WalkState } from "@/lib/workspace";
import { entry } from "./fixtures";

const workspace = {
  toggleBookmark: vi.fn(),
  isBookmarked: () => false,
  addLog: vi.fn(),
  addExport: vi.fn(),
  startWalk: vi.fn(),
  caseId: "case-a",
};
let walk: WalkState;

vi.mock("@/lib/workspace", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/workspace")>()),
  useWorkspace: () => workspace,
  useWalk: () => walk,
}));

const live = entry("/evidence/report.pdf", { entry_id: 1, mount: "m1" });
const shadowed = entry("/evidence/report.pdf", { entry_id: 2, mount: "m1", status: "deleted", recovery: "intact" });

function renderPanel(selected: FsEntry, entries: FsEntry[], state: Partial<WalkState> = {}) {
  walk = {
    entries: appendWalk(newWalkSnapshot(), entries),
    running: false,
    done: true,
    stopped: false,
    err: null,
    startedAt: 1,
    finishedAt: 2,
    ...state,
  };
  render(<DetailPanel entry={selected} onClose={() => {}} />);
}

const pinned = (e: FsEntry) => `entry:${e.entry_id}:${e.disk_offset}:${e.status}:${e.path}`;
// A row from an older snapshot: its ID cannot be represented exactly, so no
// pinned selector can be built and the panel falls back to reading by path.
const legacy = (e: FsEntry) => ({ ...e, entry_id: Number.MAX_SAFE_INTEGER + e.entry_id });

describe("single-file export, hash and preview of a walk record (FSS-665)", () => {
  afterEach(cleanup);

  it("hashes, previews and saves a deleted row that shares a live file's path by its pinned selector", async () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    const read = vi.spyOn(api, "readBytes").mockReturnValue(new Promise(() => {}));
    const save = vi.spyOn(api, "saveEntry").mockResolvedValue({ path: null, bytes: null, sha256: null });
    renderPanel(shadowed, [live, shadowed]);
    expect(hash.mock.calls.map(([, source]) => source)).toEqual([pinned(shadowed)]);
    expect(screen.queryByText(/a live file has the same path/)).toBeNull();

    const button = screen.getByRole("button", { name: "Recover & export" });
    expect(button).toHaveProperty("disabled", false);
    await act(async () => fireEvent.click(button));
    expect(save).toHaveBeenCalledWith("m1", pinned(shadowed), shadowed.name);
    expect(workspace.addExport.mock.calls.at(-1)?.[0].path).toBe(shadowed.path);

    fireEvent.click(screen.getByRole("tab", { name: "Content" }));
    expect(read.mock.calls.map(([, source]) => source)).toEqual([pinned(shadowed)]);
  });

  it("reads a deleted row by its pinned selector while the walk is incomplete", () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    const unique = entry("/evidence/gone.pdf", { entry_id: 3, mount: "m1", status: "deleted", recovery: "intact" });
    renderPanel(unique, [unique], { done: false, stopped: true, err: "Stopped before the walk finished." });
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", false);
    expect(screen.queryByRole("button", { name: "Finish the walk" })).toBeNull();
    expect(hash.mock.calls.map(([, source]) => source)).toEqual([pinned(unique)]);
  });

  it("without exact identity, refuses a deleted row that shares its path with a live file", () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    const old = legacy(shadowed);
    renderPanel(old, [live, old]);
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", true);
    expect(screen.getAllByText(/a live file has the same path/).length).toBeGreaterThan(0);
    expect(hash).not.toHaveBeenCalled();
  });

  it("without exact identity, refuses a deleted row while the walk is incomplete but still exports live rows", () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    const stopped = { done: false, stopped: true, err: "Stopped before the walk finished." };
    const unique = legacy(entry("/evidence/gone.pdf", { entry_id: 3, mount: "m1", status: "deleted", recovery: "intact" }));
    renderPanel(unique, [unique], stopped);
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", true);
    expect(screen.getAllByText(/walk incomplete — path uniqueness not proven/).length).toBeGreaterThan(0);
    expect(hash).not.toHaveBeenCalled();
    screen.getByRole("button", { name: "Finish the walk" }).click();
    expect(workspace.startWalk).toHaveBeenCalledWith("m1");
    cleanup();

    const oldLive = legacy(live);
    renderPanel(oldLive, [oldLive], stopped);
    expect(screen.getByRole("button", { name: "Export" })).toHaveProperty("disabled", false);
    expect(hash.mock.calls.map(([, source]) => source)).toEqual([oldLive.path]);
  });
});
