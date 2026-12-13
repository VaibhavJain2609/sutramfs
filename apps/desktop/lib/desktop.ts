"use client";

// Transport switch for the desktop (Tauri) build.
//
// Under Tauri the UI is a static export with no Next.js server, so calls go
// through Rust #[tauri::command]s (apps/desktop/src-tauri/src/commands/*.rs).
// In a normal browser (`npm run dev` / `next start`) we keep using the /api/*
// routes. `@tauri-apps/api` is imported lazily so the web bundle never
// loads it unless it is actually running inside the Tauri webview.

/** True when running inside the Tauri webview. */
export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** invoke() a desktop command; rejections become Error like jsonOrThrow. */
export async function invokeCmd<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw e instanceof Error ? e : new Error(String(e));
  }
}

/** Commands that return raw bytes (tauri::ipc::Response) arrive as ArrayBuffer. */
export async function invokeBytes(cmd: string, args?: Record<string, unknown>): Promise<Uint8Array> {
  const buf = await invokeCmd<ArrayBuffer | number[]>(cmd, args);
  return buf instanceof ArrayBuffer ? new Uint8Array(buf) : Uint8Array.from(buf);
}

function newStreamId(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random()}`;
}

/**
 * Run a streaming command over a Tauri Channel. The Rust side emits the same
 * objects the NDJSON routes produce (entries, `{__log}`, `{__error}`,
 * `{__done, code}`), then a final `{__end}` terminator; this resolves once
 * the terminator has been delivered so no queued messages are lost. Aborting
 * the signal calls `cancel_stream` and rejects with an AbortError.
 */
export async function invokeStream(
  cmd: string,
  args: Record<string, unknown>,
  onObject: (obj: any) => void,
  signal?: AbortSignal,
): Promise<void> {
  const { Channel, invoke } = await import("@tauri-apps/api/core");
  const streamId = newStreamId();
  const channel = new Channel<any>();
  let aborted = signal?.aborted ?? false;
  let markEnd!: () => void;
  const ended = new Promise<void>((r) => (markEnd = r));
  channel.onmessage = (obj) => {
    if (obj && obj.__end) return markEnd();
    if (!aborted) onObject(obj);
  };
  const onAbort = () => {
    aborted = true;
    void invoke("cancel_stream", { streamId });
  };
  if (aborted) throw new DOMException("aborted", "AbortError");
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    await invoke(cmd, { args: { ...args, stream_id: streamId }, onEvent: channel });
    if (!aborted) await ended;
  } catch (e) {
    throw e instanceof Error ? e : new Error(String(e));
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
  if (aborted) throw new DOMException("aborted", "AbortError");
}

/** Streamed walk (kept for existing callers; prefer api.ts streamWalk). */
export function invokeWalk(
  params: URLSearchParams,
  onObject: (obj: any) => void,
  signal?: AbortSignal,
): Promise<void> {
  const max = params.get("max");
  return invokeStream(
    "walk",
    {
      handle: params.get("handle") ?? "",
      status: params.get("status") ?? undefined,
      kind: params.get("kind") ?? undefined,
      prefix: params.get("prefix") ?? undefined,
      max: max ? Number(max) : undefined,
    },
    onObject,
    signal,
  );
}
