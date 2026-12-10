// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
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

describe("single-file export of a deleted row reads by path (FSS-665)", () => {
  afterEach(cleanup);

  it("refuses to export or hash a deleted row that shares its path with a live file", () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    renderPanel(shadowed, [live, shadowed]);
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", true);
    expect(screen.getAllByText(/a live file has the same path/).length).toBeGreaterThan(0);
    expect(hash).not.toHaveBeenCalled();
  });

  it("still exports the live file and a deleted row with a unique path", () => {
    vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    renderPanel(live, [live, shadowed]);
    expect(screen.getByRole("button", { name: "Export" })).toHaveProperty("disabled", false);
    cleanup();
    const unique = entry("/evidence/gone.pdf", { entry_id: 3, mount: "m1", status: "deleted", recovery: "intact" });
    renderPanel(unique, [live, unique]);
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", false);
  });

  it("refuses a deleted row while the walk is incomplete but still exports live rows", () => {
    const hash = vi.spyOn(api, "hash").mockReturnValue(new Promise(() => {}));
    const stopped = { done: false, stopped: true, err: "Stopped before the walk finished." };
    const unique = entry("/evidence/gone.pdf", { entry_id: 3, mount: "m1", status: "deleted", recovery: "intact" });
    renderPanel(unique, [unique], stopped);
    expect(screen.getByRole("button", { name: "Recover & export" })).toHaveProperty("disabled", true);
    expect(screen.getAllByText(/walk incomplete — path uniqueness not proven/).length).toBeGreaterThan(0);
    expect(hash).not.toHaveBeenCalled();
    screen.getByRole("button", { name: "Finish the walk" }).click();
    expect(workspace.startWalk).toHaveBeenCalledWith("m1");
    cleanup();

    renderPanel(live, [live], stopped);
    expect(screen.getByRole("button", { name: "Export" })).toHaveProperty("disabled", false);
    expect(hash).toHaveBeenCalledTimes(1);
  });
});
