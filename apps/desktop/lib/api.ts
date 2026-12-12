"use client";

// Single transport switch for every backend call the UI makes.
//
// Inside the Tauri desktop app each function invoke()s a Rust command
// (apps/desktop/src-tauri/src/commands/*). In a browser it calls the matching
// Next.js route under apps/desktop/app/api/*. Pages and components should
// call these functions, not use raw fetch('/api/...').

import { cleanName } from "./content-disposition";
import { invokeBytes, invokeCmd, invokeStream, isTauri } from "./desktop";
import { escapeLine } from "./download";
import type {
  AndroidLayout,
  CarveHit,
  Detection,
  FsEntry,
  FsInfo,
  Health,
  MountInfo,
  Partition,
} from "./types";

export { isTauri } from "./desktop";

// ---------------------------------------------------------------------------
// Types owned by the transport layer
// ---------------------------------------------------------------------------

export interface MountBody {
  path: string;
  offset?: number;
  length?: number;
  parser?: string;
  strict?: boolean;
  check_magic?: boolean;
  include_orphans?: boolean;
}

export interface MountResult {
  mount: MountInfo;
  info: FsInfo;
}

export interface PartsResult {
  partitions: Partition[];
  raw: string;
}

export interface AndroidResult {
  layout: AndroidLayout;
  raw: string;
}

/** Digests of the recoverable bytes; `bytes` < size means a partial read. */
/** Keys: bytes, md5, sha1, sha256, sha512, blake2b512 (hex strings). */
export interface HashResult {
  bytes: number;
  [alg: string]: string | number;
}

export interface CarveParams {
  image: string;
  /** 0-based partition index (same as `sutramfs carve -p`). */
  partition?: number | string;
  /** Force a parser ("fat", "ntfs", ...). */
  type?: string;
  /** Scan only unallocated space (ignores offset/len). */
  unallocated?: boolean;
  offset?: number | string;
  len?: number | string;
  align?: number | string;
}

export interface CarveResult {
  hits: CarveHit[];
  log: string;
  code: number;
  /**
   * Absolute image offset of the scanned partition. Hit offsets are relative
   * to the partition (as in the CLI), so add this before reading raw image
   * bytes with readImageBytes/saveImageRange. 0 when no partition is chosen.
   */
  base_offset: number;
}

export interface RemnantsParams {
  image: string;
  partition?: number | string;
  offset?: number | string;
  len?: number | string;
  sector_size?: number | string;
  rec_size?: number | string;
  indx_size?: number | string;
  aligned_only?: boolean;
  exclude_live_mft?: boolean;
}

export interface RebuildBody {
  image: string;
  partition?: number | string;
  offset?: number | string;
  len?: number | string;
  under?: string;
  /** JSONL from a prior remnants scan (one JSON object per line). */
  remnantsJsonl?: string;
}

export interface RebuildRow {
  live: string;
  restore: string;
  size: number;
  live_recno: number;
  old_recno: number;
  ambiguous: boolean;
  raw?: string;
}

export interface RebuildResult {
  plan: RebuildRow[];
  log: string;
}

export interface LocalEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  /** ms since epoch */
  mtime: number;
  /**
   * The on-disk name is not valid UTF-8: `name`/`path` are lossy display
   * forms (U+FFFD) and cannot be opened by path.
   */
  non_utf8?: boolean;
  /** stat() failed (dangling link, permission); listed rather than hidden. */
  error?: string;
}

export interface DirListing {
  path: string;
  parent: string;
  entries: LocalEntry[];
  /** Entries in the directory (excluding dotfiles), before the cap. */
  total?: number;
  /** The listing was capped: only the first `entries.length` (sorted) are returned. */
  truncated?: boolean;
}

export interface DeviceInfo {
  path: string;
  block_node: string;
  raw_node: string;
  is_raw: boolean;
  readable: boolean;
  diskutil_error: string | null;
  device: {
    node: string;
    identifier: string;
    bus: string;
    size: number;
    block_size: number;
    media_type: string;
    registry_name: string;
    internal: boolean;
    ejectable: boolean;
    mounted: boolean;
    mount_point: string;
    fs_name: string;
    fs_visible: string;
    volume_name: string;
    writable: boolean;
    writable_media: boolean;
    writable_volume: boolean;
    smart: string;
    device_tree: string;
  };
}

/** Result of a single-file save. `null` from the function = user cancelled. */
export interface SaveResult {
  /** Where it was written. null in browser mode (the browser picks). */
  path: string | null;
  /** Bytes written. null in browser mode. */
  bytes: number | null;
  /** SHA-256 of the written bytes. null in browser mode. */
  sha256: string | null;
}

export interface ExportFileResult {
  /** Path inside the mounted filesystem. */
  source: string;
  /** Destination on disk (desktop) or download name (browser). */
  dest: string;
  bytes: number;
  sha256: string | null;
  error?: string;
}

export interface ExportResult {
  /** Destination directory (desktop); null in browser mode. */
  dir: string | null;
  files: ExportFileResult[];
  /** Batch stream errors not attributable to an individual file. */
  protocol_errors?: string[];
  /** Path (desktop) or download name (browser) of the manifest, if written. */
  manifest: string | null;
}

export interface ExportProgress {
  done: number;
  total: number;
  current: string;
}

export interface ExportOptions {
  /** Also write a SHA-256 manifest (sha256sum-compatible + header comments). */
  manifest?: boolean;
  onProgress?: (p: ExportProgress) => void;
}

export interface StreamCallbacks<T = FsEntry> {
  onEntry?: (e: T) => void;
  onLog?: (line: string) => void;
  onDone?: (code: number) => void;
  onError?: (msg: string) => void;
  signal?: AbortSignal;
}
/** Back-compat alias. */
export type WalkCallbacks = StreamCallbacks<FsEntry>;

export interface WalkParams {
  handle: string;
  status?: "all" | "live" | "deleted";
  kind?: "all" | "file" | "directory" | "symlink" | "other";
  prefix?: string;
  max?: number;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

async function jsonOrThrow(res: Response) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function bytesOrThrow(res: Response): Promise<Uint8Array> {
  if (!res.ok) {
    const d = await res.json().catch(() => ({}));
    throw new Error(d.error || `HTTP ${res.status}`);
  }
  return new Uint8Array(await res.arrayBuffer());
}

function qs(params: Record<string, unknown>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    q.set(k, v === true ? "1" : String(v));
  }
  return q.toString();
}

function postJson(url: string, body: unknown) {
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  }).then(jsonOrThrow);
}

/** Optional numeric field: "" / undefined -> undefined, else a number. */
function num(v: number | string | undefined | null): number | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n) || n < 0) throw new Error(`invalid number: ${v}`);
  return n;
}

function baseName(p: string): string {
  return p.split("/").filter(Boolean).pop() || "file";
}

function browserDownload(href: string, name: string) {
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

const readUrl = (handle: string, path: string, extra = "") =>
  `/api/read?handle=${encodeURIComponent(handle)}&path=${encodeURIComponent(path)}${extra}`;

/**
 * The pinned read selector for one walk record: `entry:<id>:<offset>:<state>:<path>`.
 * The daemon reads exactly that record, so a live file or another deleted
 * record with the same path cannot stand in for it, even after an incomplete
 * walk. Null when the row carries no exact identity (older saved rows): never
 * guess a rounded ID/offset. Callers then read by path, with its limits.
 */
export function entrySelector(entry: FsEntry): string | null {
  let reference = entry.entry_ref;
  if (!reference) {
    if (
      !Number.isSafeInteger(entry.entry_id) ||
      !Number.isSafeInteger(entry.disk_offset) ||
      (entry.status !== "live" && entry.status !== "deleted")
    ) {
      return null;
    }
    reference = `entry:${entry.entry_id}:${entry.disk_offset}:${entry.status}`;
  }
  return `${reference}:${entry.path}`;
}

/** Why a row without exact identity cannot be recovered as that record. */
export function missingIdentity(entry: FsEntry): string {
  return `Rescan the volume to recover ${entry.path}: exact entry identity is missing`;
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

export const api = {
  health: (): Promise<Health> =>
    isTauri() ? invokeCmd<Health>("health") : fetch("/api/health").then(jsonOrThrow),

  detect: (path: string): Promise<{ results: Detection[] }> =>
    isTauri() ? invokeCmd("detect", { path }) : postJson("/api/detect", { path }),

  parts: (image: string): Promise<PartsResult> =>
    isTauri()
      ? invokeCmd("parts", { image })
      : fetch(`/api/parts?${qs({ image })}`).then(jsonOrThrow),

  android: (image: string): Promise<AndroidResult> =>
    isTauri()
      ? invokeCmd("android", { image })
      : fetch(`/api/android?${qs({ image })}`).then(jsonOrThrow),

  mount: (body: MountBody): Promise<MountResult> =>
    isTauri() ? invokeCmd("mount", { body }) : postJson("/api/mount", body),

  unmount: (id: string): Promise<{ unmounted: boolean }> =>
    isTauri() ? invokeCmd("unmount", { id }) : postJson("/api/unmount", { id }),

  /**
   * Browser-only URL for <a href> downloads. Does NOT work in the desktop
   * app; use saveEntry() there (it works in both).
   */
  readUrl,

  /**
   * Bytes of a file inside a mount. `preview` caps the read at 64 KiB (the
   * web route's cap); otherwise `len` is capped at 8 MiB on desktop. For
   * whole-file saves use saveEntry().
   */
  readBytes: (
    handle: string,
    path: string,
    opts: { offset?: number; len?: number; preview?: boolean } = {},
  ): Promise<Uint8Array> =>
    isTauri()
      ? invokeBytes("read_entry", {
          args: { handle, path, offset: opts.offset ?? 0, len: opts.len ?? 0, preview: !!opts.preview },
        })
      : fetch(
          readUrl(
            handle,
            path,
            `&${qs({ offset: opts.offset, len: opts.len, preview: opts.preview })}`,
          ),
        ).then(bytesOrThrow),

  hash: (handle: string, path: string): Promise<HashResult> =>
    isTauri()
      ? invokeCmd("hash", { handle, path })
      : fetch(`/api/hash?${qs({ handle, path })}`).then(jsonOrThrow),

  carve: (p: CarveParams): Promise<CarveResult> => {
    const args = {
      image: p.image,
      partition: num(p.partition),
      type: p.type || undefined,
      unallocated: !!p.unallocated,
      offset: p.unallocated ? undefined : num(p.offset),
      len: p.unallocated ? undefined : num(p.len),
      align: num(p.align),
    };
    return isTauri()
      ? invokeCmd("carve", { args })
      : fetch(`/api/carve?${qs(args)}`)
          .then(jsonOrThrow)
          .then((d) => ({ base_offset: 0, ...d }));
  },

  rebuild: (body: RebuildBody): Promise<RebuildResult> => {
    const args = {
      image: body.image,
      partition: num(body.partition),
      offset: num(body.offset),
      len: num(body.len),
      under: body.under || undefined,
      remnantsJsonl: body.remnantsJsonl || undefined,
    };
    return isTauri() ? invokeCmd("rebuild", { args }) : postJson("/api/rebuild", args);
  },

  /** Local directory listing for the image picker. Empty path = home dir. */
  listDir: (path?: string): Promise<DirListing> =>
    isTauri()
      ? invokeCmd("fs_list", { path: path ?? "" })
      : fetch(`/api/fs/list?path=${encodeURIComponent(path ?? "")}`).then(jsonOrThrow),

  /** Raw bytes of a local image file at an absolute offset (max 8 MiB). */
  readImageBytes: (path: string, offset: number, len: number): Promise<Uint8Array> =>
    isTauri()
      ? invokeBytes("fs_read", { path, offset, len })
      : fetch(`/api/fs/read?${qs({ path, offset: String(offset), len })}`).then(bytesOrThrow),

  /** Device diagnostics for a /dev/* path (macOS diskutil + readability). */
  deviceInfo: (path: string): Promise<DeviceInfo> =>
    isTauri()
      ? invokeCmd("fs_device", { path })
      : fetch(`/api/fs/device?${qs({ path })}`).then(jsonOrThrow),

  /** True when pickImage() opens a native dialog (desktop only). */
  hasNativePicker: (): boolean => isTauri(),

  /**
   * Native "open image" dialog. Resolves to the chosen absolute path, or
   * null if cancelled. Desktop only: in a browser it resolves null, so keep
   * the in-app FilePicker (api.listDir) as the browser fallback.
   */
  pickImage: (): Promise<string | null> =>
    isTauri() ? invokeCmd<string | null>("pick_image") : Promise.resolve(null),

  /**
   * Save one file from a mount. Desktop: native save dialog, Rust streams
   * the recoverable bytes to disk and returns size + SHA-256. Browser:
   * triggers a download. Resolves null if the user cancelled the dialog.
   * `path` may be an entrySelector(), which reads exactly that record.
   */
  saveEntry: async (
    handle: string,
    path: string,
    suggestedName?: string,
  ): Promise<SaveResult | null> => {
    const name = suggestedName || baseName(path);
    if (isTauri()) {
      return invokeCmd<SaveResult | null>("save_entry", {
        args: { handle, path, suggested_name: name },
      });
    }
    // An entry selector names the download separately from the lookup.
    const filename = path.startsWith("entry:") ? `&filename=${encodeURIComponent(name)}` : "";
    browserDownload(readUrl(handle, path, `&download=1${filename}`), name);
    return { path: null, bytes: null, sha256: null };
  },

  /**
   * Save a raw byte range of a local image (carve hits). `offset` is an
   * absolute image offset (add CarveResult.base_offset). Desktop: native
   * save dialog, no size cap. Browser: download capped at 8 MiB by the route.
   */
  saveImageRange: async (
    image: string,
    offset: number,
    len: number,
    suggestedName?: string,
  ): Promise<SaveResult | null> => {
    const name = suggestedName || `carved-${offset.toString(16)}.bin`;
    if (isTauri()) {
      return invokeCmd<SaveResult | null>("save_image_range", {
        args: { image, offset, len, suggested_name: name },
      });
    }
    browserDownload(
      `/api/fs/read?${qs({ path: image, offset: String(offset), len: Math.min(len, 8 * 1024 * 1024), download: true })}`,
      name,
    );
    return { path: null, bytes: null, sha256: null };
  },

  /** Export the selected records, not whichever entries resolve at their paths. */
  recoverEntries: (handle: string, entries: FsEntry[], opts: ExportOptions = {}): Promise<ExportResult | null> => {
    const sources = entries.map((entry) => {
      const reference = entrySelector(entry);
      if (!reference) throw new Error(missingIdentity(entry));
      return { reference, path: entry.path };
    });
    return api.exportEntries(handle, sources, opts);
  },

  /**
   * Export several files from a mount. Desktop: pick a destination folder,
   * Rust writes each file (directory structure preserved, never overwrites)
   * and, if `manifest`, a `SHA256SUMS-<timestamp>.txt` manifest. Browser:
   * one download per file, plus a manifest built from api.hash. Resolves
   * null if the folder dialog was cancelled.
   */
  exportEntries: async (
    handle: string,
    inputs: (string | { reference: string; path: string })[],
    opts: ExportOptions = {},
  ): Promise<ExportResult | null> => {
    const sources = inputs.map((input) => typeof input === "string" ? { reference: input, path: input } : input);
    if (isTauri()) {
      const { Channel } = await import("@tauri-apps/api/core");
      const ch = new Channel<ExportProgress>();
      ch.onmessage = (p) => opts.onProgress?.(p);
      return invokeCmd<ExportResult | null>("export_entries", {
        args: { handle, paths: inputs, manifest: !!opts.manifest },
        onProgress: ch,
      });
    }
    const files: ExportFileResult[] = [];
    const usedNames = new Set<string>();
    const nameKey = (name: string) => name.normalize("NFC").toLowerCase();
    for (let i = 0; i < sources.length; i++) {
      const { reference, path } = sources[i];
      opts.onProgress?.({ done: i, total: sources.length, current: path });
      const basename = baseName(path);
      let name = basename;
      if (reference !== path) {
        // Keep the manifest and browser download name aligned, including
        // collisions caused by the header's filename sanitization.
        const clean = cleanName(basename);
        const dot = clean.lastIndexOf(".");
        const stem = dot > 0 ? clean.slice(0, dot) : clean;
        const extension = dot > 0 ? clean.slice(dot) : "";
        name = clean;
        for (let suffix = 1; usedNames.has(nameKey(name)); suffix++) {
          name = `${stem} (${suffix})${extension}`;
        }
      }
      try {
        let sha256: string | null = null;
        let bytes = 0;
        if (opts.manifest) {
          const h = await api.hash(handle, reference);
          sha256 = typeof h.sha256 === "string" ? h.sha256 : null;
          bytes = h.bytes;
        }
        const filename = reference === path ? "" : `&filename=${encodeURIComponent(name)}`;
        browserDownload(readUrl(handle, reference, `&download=1${filename}`), name);
        usedNames.add(nameKey(name));
        files.push({ source: path, dest: name, bytes, sha256 });
      } catch (e: any) {
        files.push({ source: path, dest: name, bytes: 0, sha256: null, error: e.message });
      }
    }
    opts.onProgress?.({ done: sources.length, total: sources.length, current: "" });
    let manifest: string | null = null;
    if (opts.manifest) {
      const lines = [
        `# SUTRAM-FS export manifest`,
        `# handle: ${escapeLine(handle)}`,
        `# created: ${new Date().toISOString()}`,
        // source/dest/error derive from in-image names: escape control chars.
        ...files.map((f) =>
          f.error
            ? `# FAILED ${escapeLine(f.source)}: ${escapeLine(f.error)}`
            : `${f.sha256}  ${escapeLine(f.dest)}  # ${escapeLine(f.source)} (${f.bytes} bytes)`,
        ),
      ];
      manifest = "SHA256SUMS.txt";
      const url = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain" }));
      browserDownload(url, manifest);
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
    }
    return { dir: null, files, manifest };
  },

};

// ---------------------------------------------------------------------------
// Streams (walk / journal / remnants)
// ---------------------------------------------------------------------------

function dispatch<T>(obj: any, cb: StreamCallbacks<T>) {
  if (obj.__error) cb.onError?.(obj.__error);
  else if (obj.__log) cb.onLog?.(obj.__log);
  else if (obj.__done) cb.onDone?.(obj.code);
  else cb.onEntry?.(obj as T);
}

async function fetchNdjson<T>(url: string, cb: StreamCallbacks<T>): Promise<void> {
  const res = await fetch(url, { signal: cb.signal });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  const handle = (line: string) => {
    line = line.trim();
    if (!line) return;
    let obj: any;
    try {
      obj = JSON.parse(line);
    } catch {
      return;
    }
    dispatch(obj, cb);
  };
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buf.indexOf("\n")) >= 0) {
      handle(buf.slice(0, idx));
      buf = buf.slice(idx + 1);
    }
  }
  handle(buf);
}

/** Stream the entry census of a mount. */
export function streamWalk(p: WalkParams, cb: StreamCallbacks<FsEntry>): Promise<void> {
  const args = { handle: p.handle, status: p.status, kind: p.kind, prefix: p.prefix, max: p.max };
  return isTauri()
    ? invokeStream("walk", args, (o) => dispatch(o, cb), cb.signal)
    : fetchNdjson(`/api/walk?${qs(args)}`, cb);
}

/** Stream journal / change-log pseudo-entries of a mount. */
export function streamJournal(handle: string, cb: StreamCallbacks<FsEntry>): Promise<void> {
  return isTauri()
    ? invokeStream("journal", { handle }, (o) => dispatch(o, cb), cb.signal)
    : fetchNdjson(`/api/journal?${qs({ handle })}`, cb);
}

/**
 * Stream remnant records (NTFS FILE/INDX, FAT/exFAT dirent sets, btrfs/f2fs/
 * hfs/apfs residue). Entries are the raw JSON records; progress arrives via
 * onLog, and onDone(code) fires once at the end (0 = success).
 */
export function streamRemnants(
  p: RemnantsParams,
  cb: StreamCallbacks<Record<string, any>>,
): Promise<void> {
  const args = {
    image: p.image,
    partition: num(p.partition),
    offset: num(p.offset),
    len: num(p.len),
    sector_size: num(p.sector_size),
    rec_size: num(p.rec_size),
    indx_size: num(p.indx_size),
    aligned_only: !!p.aligned_only,
    exclude_live_mft: !!p.exclude_live_mft,
  };
  return isTauri()
    ? invokeStream("remnants", args, (o) => dispatch(o, cb), cb.signal)
    : fetchNdjson(`/api/remnants?${qs(args)}`, cb);
}

/**
 * URL-based NDJSON consumer (legacy). Under Tauri, /api/walk, /api/journal
 * and /api/remnants URLs are routed to the matching command. Prefer
 * streamWalk / streamJournal / streamRemnants.
 */
export async function streamNdjson(url: string, cb: WalkCallbacks): Promise<void> {
  if (isTauri()) {
    const u = new URL(url, "http://local");
    const g = (k: string) => u.searchParams.get(k) ?? undefined;
    const max = g("max");
    switch (u.pathname) {
      case "/api/walk":
        return streamWalk(
          {
            handle: g("handle") ?? "",
            status: g("status") as WalkParams["status"],
            kind: g("kind") as WalkParams["kind"],
            prefix: g("prefix"),
            max: max ? Number(max) : undefined,
          },
          cb,
        );
      case "/api/journal":
        return streamJournal(g("handle") ?? "", cb);
      case "/api/remnants":
        return streamRemnants(
          {
            image: g("image") ?? "",
            partition: g("partition"),
            offset: g("offset"),
            len: g("len"),
            sector_size: g("sector_size"),
            rec_size: g("rec_size"),
            indx_size: g("indx_size"),
            aligned_only: g("aligned_only") === "1",
            exclude_live_mft: g("exclude_live_mft") === "1",
          },
          cb as StreamCallbacks<Record<string, any>>,
        );
      default:
        throw new Error(`${u.pathname} is not available in the desktop app`);
    }
  }
  return fetchNdjson(url, cb);
}
