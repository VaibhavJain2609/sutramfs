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

  function captureDownloads(sha256: string) {
    class DownloadUrl extends URL {
      static createObjectURL = vi.fn((_blob: Blob) => "blob:recovery-manifest");
      static revokeObjectURL = vi.fn();
    }
    vi.stubGlobal("URL", DownloadUrl);
    const downloads: { name: string; source: string | null }[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      const href = this.getAttribute("href")!;
      downloads.push({ name: this.download, source: href.startsWith("blob:") ? null : new URL(href, "http://x").searchParams.get("path") });
    });
    const manifestLines = async () => {
      const [[manifest]] = DownloadUrl.createObjectURL.mock.calls;
      return (await readBlob(manifest)).trimEnd().split("\n").filter((line) => !line.startsWith("# SUTRAM") && !line.startsWith("# handle") && !line.startsWith("# created"));
    };
    return { downloads, manifestLines, sha256 };
  }

  const pinned = (e: FsEntry) => `entry:${e.entry_id}:${e.disk_offset}:${e.status}:${e.path}`;

  it("exports each selected record by its pinned selector, even when a live file or another deleted file shares its path", async () => {
    // Reading by path would export the live file's bytes or an arbitrary
    // twin. The pinned selector names exactly the selected record.
    const live = entry("/evidence/report.pdf", { entry_id: 1 });
    const shadowed = entry("/evidence/report.pdf", { entry_id: 2, disk_offset: 4096, status: "deleted", recovery: "intact" });
    const twinA = entry("/evidence/twin.pdf", { entry_id: 3, disk_offset: 8192, status: "deleted", recovery: "intact" });
    const twinB = entry("/evidence/twin.pdf", { entry_id: 4, disk_offset: 12288, status: "deleted", recovery: "intact" });
    const sha256 = "b".repeat(64);
    const hash = vi.spyOn(api, "hash").mockResolvedValue({ bytes: 1, sha256 });
    const { downloads, manifestLines } = captureDownloads(sha256);

    const region = renderRecovery([live, shadowed, twinA, twinB, otherPdf]);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    expect(screen.queryByRole("list", { name: "Selected rows that will be skipped" })).toBeNull();
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    await act(async () => fireEvent.click(recoverButton()));

    const sent = [shadowed, twinA, twinB, otherPdf];
    expect(hash.mock.calls.map(([, source]) => source).sort()).toEqual(sent.map(pinned).sort());
    expect(downloads.filter((d) => d.source).map((d) => d.source).sort()).toEqual(sent.map(pinned).sort());
    expect(await manifestLines()).toHaveLength(4);
    expect(workspace.addExport.mock.calls.map(([record]) => record.path).sort()).toEqual(sent.map((e) => e.path).sort());
  });

  it.each<[string, Partial<WalkState>]>([
    ["stopped", { done: false, stopped: true, err: "Stopped before the walk finished." }],
    ["still running", { done: false, running: true }],
    ["finished with errors", { done: true, err: "bad inode 99" }],
  ])("exports deleted rows by their pinned selector while the walk is %s", async (_, state) => {
    const hash = vi.spyOn(api, "hash").mockResolvedValue({ bytes: 1, sha256: "c".repeat(64) });
    captureDownloads("c".repeat(64));
    const region = renderRecovery([pdf], state);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    expect(screen.queryByRole("button", { name: "Finish the walk" })).toBeNull();
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    await act(async () => fireEvent.click(recoverButton()));
    expect(hash.mock.calls.map(([, source]) => source)).toEqual([pinned(pdf)]);
  });

  it("names each refused record and keeps the manifest to the exported rows", async () => {
    // A row from an older snapshot has no lossless identity, and the daemon
    // may refuse a record. Neither may fail the batch or enter the manifest.
    const legacy = entry("/evidence/legacy.pdf", { entry_id: Number.MAX_SAFE_INTEGER + 1, status: "deleted", recovery: "intact", size: 3 });
    const refused = entry("/evidence/twin.pdf", { entry_id: 4, disk_offset: 12288, status: "deleted", recovery: "intact", size: 2 });
    const sha256 = "d".repeat(64);
    vi.spyOn(api, "hash").mockImplementation(async (_h, source) => {
      if (source === pinned(refused)) throw new Error("no entry matches the selected record");
      return { bytes: 1, sha256 };
    });
    const { downloads, manifestLines } = captureDownloads(sha256);

    const region = renderRecovery([legacy, refused, otherPdf]);
    fireEvent.click(region.getByRole("button", { name: "Select all recoverable" }));
    expect(recoverButton().textContent).toBe("Recover 3 files");
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    await act(async () => fireEvent.click(recoverButton()));

    expect(downloads.filter((d) => d.source).map((d) => d.source)).toEqual([pinned(otherPdf)]);
    expect((await manifestLines()).filter((line) => !line.startsWith("#"))).toEqual([
      `${sha256}  ${otherPdf.name}  # ${otherPdf.path} (1 bytes)`,
    ]);
    expect(workspace.addExport.mock.calls.map(([record]) => record.path)).toEqual([otherPdf.path]);
    const alert = screen.getByRole("alert").textContent ?? "";
    expect(alert).toContain(`${legacy.path} (record #${legacy.entry_id}): Rescan the volume`);
    expect(alert).toContain(`${refused.path} (record #4): no entry matches the selected record`);
    const log = workspace.addLog.mock.calls.map(([line]) => line).join("\n");
    expect(log).toContain(`Not recovered: ${legacy.path} (record #${legacy.entry_id})`);
    expect(log).toContain(`Not recovered: ${refused.path} (record #4)`);
  });

  it("does not drop checked rows while the walk streams and re-sorts", () => {
    const target = entry("/evidence/target.pdf", { status: "deleted", recovery: "intact", size: 1 });
    walk = {
      entries: appendWalk(newWalkSnapshot(), [target]),
      running: true, done: false, stopped: false, err: null, startedAt: 1, finishedAt: 0,
    };
    const view = render(<RecoveryPage />);
    fireEvent.click(selectFile(target.name));
    expect(recoverButton().textContent).toBe("Recover 1 file");

    // More rows stream in and sort ahead of it (larger), past the 300-row page.
    const later = Array.from({ length: 300 }, (_, i) =>
      entry(`/later-${i}.pdf`, { entry_id: 1000 + i, status: "deleted", recovery: "intact", size: 100 }),
    );
    walk = { ...walk, entries: appendWalk(walk.entries, later) };
    view.rerender(<RecoveryPage />);
    expect(recoverButton().textContent).toBe("Recover 1 file");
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
