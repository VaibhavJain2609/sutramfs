// Shared mocks for workspace tests. Kept free of imports of mocked modules so
// `vi.mock(..., async () => (await import("./walk-mock")).apiMock())` works.
import { vi } from "vitest";
import type { StreamCallbacks } from "@/lib/api";
import type { FsEntry, MountInfo } from "@/lib/types";

export interface PendingWalk {
  handle: string;
  cb: StreamCallbacks<FsEntry>;
  resolve: () => void;
  reject: (e: unknown) => void;
}

export const state = {
  mounts: [] as MountInfo[],
  walks: [] as PendingWalk[],
  /** When false, an aborted stream stays pending (a slow transport). */
  settleOnAbort: true,
};

export const streamWalk = vi.fn((p: { handle: string }, cb: StreamCallbacks<FsEntry>) => {
  return new Promise<void>((resolve, reject) => {
    const w: PendingWalk = { handle: p.handle, cb, resolve, reject };
    state.walks.push(w);
    cb.signal?.addEventListener("abort", () => {
      if (!state.settleOnAbort) return;
      const e = new Error("aborted");
      e.name = "AbortError";
      reject(e);
    });
  });
});

export const apiMock = () => ({ streamWalk });
export const mountsMock = () => ({ useMounts: () => ({ mounts: state.mounts }) });

