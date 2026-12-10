// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import RecoveryPage from "@/app/recovery/page";
import { api } from "@/lib/api";
import type { FsEntry } from "@/lib/types";
import { appendWalk, newWalkSnapshot } from "@/lib/walk-snapshot";
import type { WalkState } from "@/lib/workspace";
import { entry, mount } from "./fixtures";

const volume = mount("m1", "/cases/recovery.dd");
const workspace = {
  volume: volume.id,
  setVolume: vi.fn(),
  ensureWalk: vi.fn(),
  addLog: vi.fn(),
  addExport: vi.fn(),
  startWalk: vi.fn(),
  caseId: "case-a",
};
let walk: WalkState;

vi.mock("@/lib/mounts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/mounts")>()),
  useMounts: () => ({ mounts: [volume] }),
}));
vi.mock("@/lib/workspace", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/workspace")>()),
  useWorkspace: () => workspace,
  useWalk: () => walk,
}));

const pdf = entry("/evidence/report.pdf", { status: "deleted", recovery: "intact" });
const txt = entry("/evidence/notes.txt", { status: "deleted", recovery: "partially_overwritten" });
const otherPdf = entry("/evidence/summary.pdf", { status: "deleted", recovery: "intact" });

function renderRecovery(entries: FsEntry[] = [pdf, txt, otherPdf], state: Partial<WalkState> = {}) {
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
  render(<RecoveryPage />);
  return within(screen.getByRole("region", { name: "Deleted files" }));
}

function readBlob(blob: Blob) {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

function selectRecoverability(name: string) {
  const filter = within(screen.getByRole("group", { name: "Recoverability" }));
  fireEvent.click(filter.getByRole("button", { name }));
}

function selectFile(name: string) {
  return screen.getByRole<HTMLInputElement>("checkbox", { name: `Select ${name}` });
}

function recoverButton() {
  return screen.getByRole("button", { name: /^Recover \d+ files?$/ });
}

describe("Recovery bulk export (FSS-665)", () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("prunes selections hidden by a recoverability filter without restoring them when widened", () => {
    renderRecovery();
    fireEvent.click(selectFile(pdf.name));
    fireEvent.click(selectFile(txt.name));

    selectRecoverability("Intact");
    expect(screen.queryByRole("checkbox", { name: `Select ${txt.name}` })).toBeNull();
    selectRecoverability("All");

    expect(selectFile(pdf.name).checked).toBe(true);
    expect(selectFile(txt.name).checked).toBe(false);
  });

  it("combines an extension filter with recoverability and prunes hidden selections", () => {
    const partialPdf = entry("/evidence/partial.PDF", { status: "deleted", recovery: "partially_overwritten" });
    const backup = entry("/evidence/report.pdf.bak", { status: "deleted", recovery: "intact" });
    const region = renderRecovery([pdf, txt, partialPdf, backup]);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    const filter = region.getByRole("textbox", { name: "Filter deleted files" });

    fireEvent.change(filter, { target: { value: "*.pdf" } });
    expect(region.getAllByRole("checkbox", { name: /^Select / }).map((box) => box.getAttribute("aria-label")))
      .toEqual([`Select ${pdf.name}`, `Select ${partialPdf.name}`]);
    selectRecoverability("Intact");
    expect(recoverButton().textContent).toBe("Recover 1 file");
    selectRecoverability("All");
    fireEvent.change(filter, { target: { value: "" } });

    expect(selectFile(pdf.name).checked).toBe(true);
    expect(selectFile(txt.name).checked).toBe(false);
    expect(selectFile(partialPdf.name).checked).toBe(false);
    expect(selectFile(backup.name).checked).toBe(false);
  });

  it("downloads and lists in the SHA-256 manifest exactly the selected visible rows", async () => {
    const sha256 = "a".repeat(64);
    vi.spyOn(api, "hash").mockResolvedValue({ bytes: 1, sha256 });
    class DownloadUrl extends URL {
      static createObjectURL = vi.fn((_blob: Blob) => "blob:recovery-manifest");
      static revokeObjectURL = vi.fn();
    }
    vi.stubGlobal("URL", DownloadUrl);
    const downloads: { name: string; href: string }[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push({ name: this.download, href: this.getAttribute("href")! });
    });

    renderRecovery();
    fireEvent.click(selectFile(pdf.name));
    fireEvent.click(selectFile(txt.name));
    selectRecoverability("Intact");
    fireEvent.click(screen.getByRole("checkbox", { name: "Record original timestamps" }));
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    await act(async () => fireEvent.click(recoverButton()));

    expect.soft(downloads).toEqual([
      {
        name: pdf.name,
        href: `/api/read?handle=${volume.id}&path=${encodeURIComponent(`entry:${pdf.entry_id}:${pdf.disk_offset}:deleted:${pdf.path}`)}&download=1&filename=${pdf.name}`,
      },
      { name: "SHA256SUMS.txt", href: "blob:recovery-manifest" },
    ]);
    expect(DownloadUrl.createObjectURL).toHaveBeenCalledTimes(1);
    const [[manifest]] = DownloadUrl.createObjectURL.mock.calls;
    const lines = (await readBlob(manifest)).trimEnd().split("\n");
    expect(lines.slice(3)).toEqual([`${sha256}  ${pdf.name}  # ${pdf.path} (1 bytes)`]);
  });

  it("skips deleted rows whose path does not resolve to them and states why", async () => {
    // Export reads by path. A live file with the same path wins the lookup,
    // and two deleted rows with one path cannot be told apart.
    const live = entry("/evidence/report.pdf", { entry_id: 1 });
    const shadowed = entry("/evidence/report.pdf", { entry_id: 2, status: "deleted", recovery: "intact" });
    const twinA = entry("/evidence/twin.pdf", { entry_id: 3, status: "deleted", recovery: "intact" });
    const twinB = entry("/evidence/twin.pdf", { entry_id: 4, status: "deleted", recovery: "intact" });
    const sha256 = "b".repeat(64);
    const hash = vi.spyOn(api, "hash").mockResolvedValue({ bytes: 1, sha256 });
    class DownloadUrl extends URL {
      static createObjectURL = vi.fn((_blob: Blob) => "blob:recovery-manifest");
      static revokeObjectURL = vi.fn();
    }
    vi.stubGlobal("URL", DownloadUrl);
    const downloads: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });

    const region = renderRecovery([live, shadowed, twinA, twinB, otherPdf]);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Record original timestamps" }));

    // Before export: the count excludes the skipped rows and the UI says why.
    expect(recoverButton().textContent).toBe("Recover 1 file");
    const pending = within(screen.getByRole("list", { name: "Selected rows that will be skipped" }));
    expect(pending.getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      expect.stringMatching(/\/evidence\/report\.pdf \(record #2\).*a live file has the same path/),
      expect.stringMatching(/\/evidence\/twin\.pdf \(record #3\).*2 deleted files share this path/),
      expect.stringMatching(/\/evidence\/twin\.pdf \(record #4\).*2 deleted files share this path/),
    ]);

    vi.useFakeTimers({ toFake: ["setTimeout"] });
    await act(async () => fireEvent.click(recoverButton()));

    expect(hash.mock.calls.map(([, path]) => path)).toEqual([`entry:${otherPdf.entry_id}:${otherPdf.disk_offset}:deleted:${otherPdf.path}`]);
    expect(downloads).toEqual([otherPdf.name, "SHA256SUMS.txt"]);
    const [[manifest]] = DownloadUrl.createObjectURL.mock.calls;
    const lines = (await readBlob(manifest)).trimEnd().split("\n").filter((line) => !line.startsWith("#"));
    expect(lines).toEqual([`${sha256}  ${otherPdf.name}  # ${otherPdf.path} (1 bytes)`]);
    expect(workspace.addExport.mock.calls.map(([record]) => record.path)).toEqual([otherPdf.path]);

    // After export: the skipped rows and reasons stay on screen and in the log.
    const skipped = within(screen.getByRole("list", { name: "Rows skipped from the last export" }));
    expect(skipped.getAllByRole("listitem")).toHaveLength(3);
    const log = workspace.addLog.mock.calls.map(([line]) => line).join("\n");
    expect(log).toMatch(/Skipped \/evidence\/report\.pdf \(record #2\).*a live file has the same path/);
    expect(log).toMatch(/Skipped \/evidence\/twin\.pdf \(record #3\).*2 deleted files share this path/);
    expect(log).toMatch(/Skipped \/evidence\/twin\.pdf \(record #4\).*2 deleted files share this path/);
  });

  it.each<[string, Partial<WalkState>]>([
    ["stopped", { done: false, stopped: true, err: "Stopped before the walk finished." }],
    ["still running", { done: false, running: true }],
    ["finished with errors", { done: true, err: "bad inode 99" }],
  ])("skips deleted rows while the walk is %s, because a live twin may not be loaded yet", (_, state) => {
    // A deleted /report.pdf whose live /report.pdf was not walked yet: by
    // path it would export the live file's bytes.
    const region = renderRecovery([pdf], state);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    const skipped = within(screen.getByRole("list", { name: "Selected rows that will be skipped" }));
    expect(skipped.getByRole("listitem").textContent).toMatch(
      /\/evidence\/report\.pdf \(record #\d+\).*walk incomplete — path uniqueness not proven/,
    );
    expect(screen.getByRole("button", { name: "Select files to recover" })).toHaveProperty("disabled", true);
    const finish = screen.getByRole("button", { name: "Finish the walk" });
    expect(finish).toHaveProperty("disabled", !!state.running);
    if (!state.running) {
      fireEvent.click(finish);
      expect(workspace.startWalk).toHaveBeenCalledWith(volume.id);
    }
  });

  it("does not drop checked rows while the walk streams and re-sorts", () => {
    const target = entry("/evidence/target.pdf", { status: "deleted", recovery: "intact", size: 1 });
    walk = {
      entries: appendWalk(newWalkSnapshot(), [target]),
      running: true, done: false, stopped: false, err: null, startedAt: 1, finishedAt: 0,
    };
    const view = render(<RecoveryPage />);
    fireEvent.click(selectFile(target.name));
    const pending = () => screen.queryByRole("list", { name: "Selected rows that will be skipped" });
    expect(pending()?.textContent).toContain(target.path);

    // More rows stream in and sort ahead of it (larger), past the 300-row page.
    const later = Array.from({ length: 300 }, (_, i) =>
      entry(`/later-${i}.pdf`, { entry_id: 1000 + i, status: "deleted", recovery: "intact", size: 100 }),
    );
    walk = { ...walk, entries: appendWalk(walk.entries, later) };
    view.rerender(<RecoveryPage />);
    expect(pending()?.textContent).toContain(target.path);
    walk = { ...walk, running: false, done: true, finishedAt: 2 };
    view.rerender(<RecoveryPage />);

    // Off the first page, but still selected and counted.
    expect(screen.queryByRole("checkbox", { name: `Select ${target.name}` })).toBeNull();
    expect(recoverButton().textContent).toBe("Recover 1 file");
    fireEvent.click(screen.getByRole("button", { name: "Show more (1 remaining)" }));
    expect(selectFile(target.name).checked).toBe(true);

    // Changing the filter still re-validates against every filtered row.
    fireEvent.change(screen.getByRole("textbox", { name: "Filter deleted files" }), { target: { value: "*.txt" } });
    fireEvent.change(screen.getByRole("textbox", { name: "Filter deleted files" }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Show more (1 remaining)" }));
    expect(selectFile(target.name).checked).toBe(false);
  });

  it("selects only recoverable rows displayed in the current page of results", () => {
    const entries = Array.from({ length: 301 }, (_, i) =>
      entry(`/file-${i}.pdf`, { status: "deleted", recovery: "intact", size: 301 - i }),
    );
    const region = renderRecovery(entries);
    const filter = region.getByRole("textbox", { name: "Filter deleted files" });
    const lastRow = "Select file-300.pdf";
    fireEvent.change(filter, { target: { value: "*.pdf" } });
    expect(region.queryByLabelText(lastRow)).toBeNull();
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    expect.soft(recoverButton().textContent).toBe("Recover 300 files");
    fireEvent.click(region.getByRole("button", { name: "Show more (1 remaining)" }));
    expect(selectFile("file-300.pdf").checked).toBe(false);

    fireEvent.click(selectFile("file-300.pdf"));
    selectRecoverability("All");
    expect(region.queryByLabelText<HTMLInputElement>(lastRow)?.checked).toBe(true);
    fireEvent.change(filter, { target: { value: "*.PDF " } });
    expect(region.queryByLabelText<HTMLInputElement>(lastRow)?.checked).toBe(true);
  });
});
