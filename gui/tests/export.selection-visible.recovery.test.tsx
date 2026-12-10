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

function renderRecovery(entries: FsEntry[] = [pdf, txt, otherPdf]) {
  walk = {
    entries: appendWalk(newWalkSnapshot(), entries),
    running: false,
    done: true,
    stopped: false,
    err: null,
    startedAt: 1,
    finishedAt: 2,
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
