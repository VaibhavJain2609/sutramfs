// Renders WorkspaceProvider with mocked mounts and walk stream. Each test
// file must mock "@/lib/api" and "@/lib/mounts" with the factories in
// ./walk-mock (vi.mock is hoisted per file).
import { act, render } from "@testing-library/react";
import { useEffect } from "react";
import { useWorkspace, WorkspaceProvider } from "@/lib/workspace";
import { state, streamWalk } from "./walk-mock";

export type Ws = ReturnType<typeof useWorkspace>;

/** A page that calls ensureWalk on mount, like Files/Timeline/Recovery. */
function Consumer({ id, out }: { id: string; out: { ws: Ws | null } }) {
  const ws = useWorkspace();
  out.ws = ws;
  const { ensureWalk } = ws;
  useEffect(() => {
    if (id) ensureWalk(id);
  }, [id, ensureWalk]);
  return null;
}

export function renderWorkspace(id: string) {
  const out: { ws: Ws | null } = { ws: null };
  const ui = (show: boolean, vid = id) => (
    <WorkspaceProvider>{show ? <Consumer id={vid} out={out} /> : <Consumer id="" out={out} />}</WorkspaceProvider>
  );
  const r = render(ui(true));
  return {
    get ws(): Ws {
      return out.ws!;
    },
    /** Unmount and remount the consumer page (route change). */
    remountPage(vid = id) {
      r.rerender(ui(false, vid));
      r.rerender(ui(true, vid));
    },
    rerender(vid = id) {
      r.rerender(ui(true, vid));
    },
    unmount: r.unmount,
  };
}

export async function flush(ms = 0) {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}

export function reset() {
  state.mounts = [];
  state.walks = [];
  state.settleOnAbort = true;
  streamWalk.mockClear();
  localStorage.clear();
  sessionStorage.clear();
}
