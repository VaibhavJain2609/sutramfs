// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import RecoveryPage from "@/app/recovery/page";
import DetailPanel from "@/components/files/detail-panel";
import { caseIdFor, sessionExportsKey, sessionLogKey } from "@/lib/case";
import { useWorkspace, WorkspaceProvider } from "@/lib/workspace";
import { entry, mount } from "./fixtures";
import { flush, reset, type Ws } from "./workspace-harness";
import { state } from "./walk-mock";

const pending = vi.hoisted(() => ({ resolve: null as null | ((v: unknown) => void) }));
const deferred = () => new Promise((resolve) => (pending.resolve = resolve));

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  const mock = (await import("./walk-mock")).apiMock();
  return {
    ...actual,
    ...mock,
    isTauri: () => false,
    api: {
      ...actual.api,
      hash: () => new Promise(() => {}),
      saveEntry: () => deferred(),
      exportEntries: () => deferred(),
      recoverEntries: () => deferred(),
    },
  };
});
vi.mock("@/lib/mounts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/mounts")>()),
  ...(await import("./walk-mock")).mountsMock(),
}));

const A = "/cases/A.dd";
const B = "/cases/B.dd";
const out: { ws: Ws | null } = { ws: null };

function Probe() {
  out.ws = useWorkspace();
  return null;
}

function stored(key: string): { path?: string; what?: string }[] {
  return JSON.parse(sessionStorage.getItem(key) ?? "[]");
}

async function switchToCaseB(rerender: (ui: React.ReactNode) => void, ui: () => React.ReactNode) {
  state.mounts = [mount("m2", B)];
  // A fresh element: rerendering the same one would let React skip the update.
  rerender(ui());
  await flush();
  expect(out.ws!.caseId).toBe(caseIdFor([B]));
}

// An export started in case A that completes after the examiner opened case
// B belongs to case A: it must not appear in case B's report (BUG-022).
describe("exports that finish after a case switch (BUG-022)", () => {
  beforeEach(() => {
    reset();
    pending.resolve = null;
    state.mounts = [mount("m1", A)];
  });
  afterEach(cleanup);

  it("files a late single-file export under the case it started in", async () => {
    const file = entry("/secret-a.pdf", { mount: "m1", size: 3 });
    const ui = () => (
      <WorkspaceProvider>
        <Probe />
        <DetailPanel entry={file} onClose={() => {}} />
      </WorkspaceProvider>
    );
    const { rerender } = render(ui());
    await flush();
    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    await switchToCaseB(rerender, ui);

    await act(async () => pending.resolve!({ path: "/downloads/secret-a.pdf", bytes: 3, sha256: "ab" }));
    await flush();

    expect(out.ws!.exports).toEqual([]);
    expect(out.ws!.log.map((l) => l.what).join("\n")).not.toContain("secret-a");
    expect(sessionStorage.getItem(sessionExportsKey(caseIdFor([B])))).toBeNull();
    expect(sessionStorage.getItem(sessionLogKey(caseIdFor([B])))).toBeNull();
    expect(stored(sessionExportsKey(caseIdFor([A]))).map((r) => r.path)).toEqual(["/secret-a.pdf"]);
    expect(stored(sessionLogKey(caseIdFor([A]))).map((l) => l.what).join("\n")).toContain("Exported /secret-a.pdf");
  });

  it("files a late Recovery export under the case it started in", async () => {
    const gone = entry("/gone-a.pdf", { status: "deleted", recovery: "intact", size: 3 });
    const ui = () => (
      <WorkspaceProvider>
        <Probe />
        <RecoveryPage />
      </WorkspaceProvider>
    );
    const { rerender } = render(ui());
    await flush();
    const walk = state.walks.find((w) => w.handle === "m1")!;
    act(() => walk.cb.onEntry!(gone));
    await act(async () => walk.resolve());
    await flush(250);
    const deleted = within(screen.getByRole("region", { name: "Deleted files" }));
    fireEvent.click(deleted.getByRole("button", { name: "Select all recoverable" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Record original timestamps" }));
    fireEvent.click(screen.getByRole("button", { name: "Recover 1 file" }));
    await switchToCaseB(rerender, ui);

    await act(async () => pending.resolve!({
      dir: null,
      manifest: "SHA256SUMS.txt",
      files: [{ source: gone.path, dest: "gone-a.pdf", bytes: 3, sha256: "cd" }],
    }));
    await flush();

    expect(out.ws!.exports).toEqual([]);
    expect(out.ws!.log.map((l) => l.what).join("\n")).not.toMatch(/Recovered/);
    expect(sessionStorage.getItem(sessionExportsKey(caseIdFor([B])))).toBeNull();
    expect(stored(sessionExportsKey(caseIdFor([A]))).map((r) => r.path)).toEqual(["/gone-a.pdf"]);
    expect(stored(sessionLogKey(caseIdFor([A]))).map((l) => l.what).join("\n")).toMatch(/Recovered 1 file/);
  });
});
