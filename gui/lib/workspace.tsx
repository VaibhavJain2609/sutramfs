"use client";

// Session-wide workspace state shared by every page:
//  * walk cache per mounted volume (one walk feeds Files, Overview,
//    Timeline, Recovery and Report instead of each page re-walking)
//  * the currently selected volume
//  * bookmarks ("Add to report"), persisted in localStorage scoped per
//    evidence image (see lib/case.ts) so cases never bleed into each other
//  * a session activity log and export records (sessionStorage, scoped per
//    case like the report) — a convenience trail, NOT a tamper-evident log
//  * the last carve / remnant scan results, tagged with the image/partition
//    they came from and hidden when another volume is selected

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { streamWalk } from "./api";
import { useMounts } from "./mounts";
import { errMsg, isAbort } from "./format";
import {
  caseIdFor,
  caseKey,
  caseRecentsKey,
  imageBookmarksKey,
  migrateLegacyKeys,
  removeKeys,
  sessionExportsKey,
  sessionLogKey,
} from "./case";
import type { CarveHit, FsEntry, MountInfo, RemnantRecord } from "./types";
import {
  appendWalk, deriveView, newWalkSnapshot, projectWalk, walkEntries,
  type Derive, type WalkProjection, type WalkSnapshot,
} from "./walk-snapshot";

export interface WalkState {
  entries: WalkSnapshot;
  running: boolean;
  done: boolean;
  /** The examiner stopped the walk; `entries` holds the partial result. */
  stopped: boolean;
  err: string | null;
  startedAt: number;
  finishedAt: number;
}

export type WalkStatus = "not-started" | "running" | "done" | "incomplete";

/**
 * Coarse walk status. A stopped or failed walk is "incomplete" (it may hold
 * partial entries), never "not started".
 */
export function walkStatus(w: WalkState | undefined): WalkStatus {
  if (!w || w.startedAt === 0) return "not-started";
  if (w.running) return "running";
  if (w.done) return "done";
  return "incomplete";
}

export interface Bookmark {
  key: string;
  mount: string;
  path: string;
  name: string;
  addedAt: number;
  entry: FsEntry;
  /** Evidence image the bookmark belongs to (its case scope). */
  image?: string;
}

export interface LogItem {
  t: number;
  what: string;
}

export interface ExportRecord {
  t: number;
  mount: string;
  path: string;
  name: string;
  bytes: number;
  sha256?: string;
  modified?: number;
  created?: number;
}

export interface CarveResult {
  image: string;
  /** Partition index as entered ("" = whole image). */
  partition: string;
  /** Absolute image offset the hit offsets are relative to. */
  baseOffset: number;
  hits: CarveHit[];
  log: string;
  at: number;
}

export interface RemnantResult {
  image: string;
  /** Partition index as entered ("" = whole image). */
  partition: string;
  records: RemnantRecord[];
  log: string[];
  at: number;
  done: boolean;
}

interface Ctx {
  walks: Record<string, WalkState>;
  startWalk: (id: string) => Promise<void>;
  stopWalk: (id: string) => void;
  ensureWalk: (id: string) => void;
  volume: string;
  setVolume: (id: string) => void;
  bookmarks: Bookmark[];
  toggleBookmark: (mount: string, e: FsEntry) => void;
  isBookmarked: (mount: string, path: string) => boolean;
  log: LogItem[];
  /**
   * Append to the session log of the current case, or of `forCase` (a
   * caseIdFor(...) value) when the action is about to change the case,
   * e.g. mounting another image.
   */
  addLog: (what: string, forCase?: string) => void;
  exports: ExportRecord[];
  /**
   * Record an export in the current case, or in `forCase` (the caseId when
   * the export started) so one that finishes after a case switch stays with
   * the case it came from.
   */
  addExport: (r: ExportRecord, forCase?: string) => void;
  /** Last carve result, or null when it belongs to another volume. */
  carve: CarveResult | null;
  setCarve: (r: CarveResult | null) => void;
  /**
   * Start a carve run: returns a setter that only writes while this run is
   * the newest and the selected volume and mounts did not change in between
   * (no switch, unmount or remount while it ran).
   */
  claimCarve: () => (r: CarveResult) => boolean;
  /** Last remnant scan, or null when it belongs to another volume. */
  remnants: RemnantResult | null;
  setRemnants: (r: RemnantResult | null) => void;
  claimRemnants: () => (r: RemnantResult) => boolean;
  /** Hash of the mounted image set; scopes per-case localStorage keys. */
  caseId: string;
  /** Forget persisted case data (bookmarks, report notes, recent images). */
  clearCaseData: () => void;
}

const WorkspaceCtx = createContext<Ctx | null>(null);

const EMPTY: WalkState = {
  entries: newWalkSnapshot(),
  running: false,
  done: false,
  stopped: false,
  err: null,
  startedAt: 0,
  finishedAt: 0,
};

const VOLUME_KEY = "sutramfs.volume";

function load<T>(store: Storage, key: string, fallback: T): T {
  try {
    const raw = store.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function save(store: Storage, key: string, v: unknown) {
  try {
    store.setItem(key, JSON.stringify(v));
  } catch {
    /* quota / private mode — keep in memory only */
  }
}

/** True when a scan of `image`/`partition` belongs to the selected mount. */
export function scanMatchesVolume(
  r: { image: string; partition: string },
  sel: { image: string; partition?: number } | undefined,
  mountedImages: Set<string>,
): boolean {
  // Scans of images that are not mounted at all stay visible (the carve
  // page accepts any image path); otherwise they must match the selection.
  if (!mountedImages.has(r.image)) return true;
  if (!sel || sel.image !== r.image) return false;
  return r.partition === "" || sel.partition === undefined || String(sel.partition) === r.partition;
}

/** Changes when a mount is replaced, including a remount under the same id. */
function mountFingerprint(m: MountInfo): string {
  return `${m.id}\u0000${m.image}\u0000${m.partition ?? ""}\u0000${m.offset}\u0000${m.expires_at_unix}`;
}

export function bookmarkKey(mount: string, path: string) {
  return `${mount}::${path}`;
}

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const { mounts } = useMounts();
  const [walks, setWalks] = useState<Record<string, WalkState>>({});
  const aborts = useRef(new Map<string, AbortController>());

  const [volume, setVolumeState] = useState("");
  const [bookmarks, setBookmarks] = useState<Bookmark[]>([]);
  const [log, setLog] = useState<LogItem[]>([]);
  const [exports, setExports] = useState<ExportRecord[]>([]);
  const [carveRaw, setCarveRaw] = useState<CarveResult | null>(null);
  const [remnantsRaw, setRemnantsRaw] = useState<RemnantResult | null>(null);
  const carveTok = useRef(0);
  const remnantTok = useRef(0);

  // Case scope: bookmarks are stored per evidence image and only those of
  // currently mounted images are loaded.
  const imagesKey = useMemo(() => [...new Set(mounts.map((m) => m.image))].sort().join("\n"), [mounts]);
  const caseId = useMemo(() => caseIdFor(mounts.map((m) => m.image)), [mounts]);
  const imageOf = useRef<Map<string, string>>(new Map());
  imageOf.current = new Map(mounts.map((m) => [m.id, m.image]));
  // Scope of a carve/remnant run: the selected volume and every mount's
  // fingerprint. A run that finishes in another scope must not write (BUG-016).
  const scope = useRef("");
  scope.current = [volume, ...mounts.map(mountFingerprint)].join("\n");

  useEffect(() => {
    const images = imagesKey ? imagesKey.split("\n") : [];
    setBookmarks(images.flatMap((img) => load<Bookmark[]>(localStorage, imageBookmarksKey(img), []).map((b) => ({ ...b, image: img }))));
  }, [imagesKey]);

  useEffect(() => {
    migrateLegacyKeys(localStorage, sessionStorage);
    setVolumeState(load(sessionStorage, VOLUME_KEY, ""));
  }, []);

  // Session log and export records are scoped per case (same id as the
  // report). Entries made while nothing is mounted are held in memory and
  // handed to the first case that opens.
  const caseRef = useRef(caseId);
  const pendingLog = useRef<LogItem[]>([]);
  const pendingExports = useRef<ExportRecord[]>([]);
  useEffect(() => {
    caseRef.current = caseId;
    if (!caseId) {
      setLog(pendingLog.current);
      setExports(pendingExports.current);
      return;
    }
    const nextLog = [...pendingLog.current, ...load<LogItem[]>(sessionStorage, sessionLogKey(caseId), [])]
      .sort((a, b) => b.t - a.t)
      .slice(0, 200);
    const nextExports = [...pendingExports.current, ...load<ExportRecord[]>(sessionStorage, sessionExportsKey(caseId), [])]
      .sort((a, b) => b.t - a.t)
      .slice(0, 500);
    if (pendingLog.current.length) save(sessionStorage, sessionLogKey(caseId), nextLog);
    if (pendingExports.current.length) save(sessionStorage, sessionExportsKey(caseId), nextExports);
    pendingLog.current = [];
    pendingExports.current = [];
    setLog(nextLog);
    setExports(nextExports);
  }, [caseId]);

  // Keep the selected volume pointing at a live mount.
  useEffect(() => {
    if (!mounts.length) return;
    if (!volume || !mounts.some((m) => m.id === volume)) {
      setVolumeState(mounts[mounts.length - 1].id);
    }
  }, [mounts, volume]);

  const setVolume = useCallback((id: string) => {
    setVolumeState(id);
    save(sessionStorage, VOLUME_KEY, id);
  }, []);

  const addLog = useCallback((what: string, forCase?: string) => {
    const item: LogItem = { t: Date.now(), what };
    const target = forCase ?? caseRef.current;
    if (target !== caseRef.current) {
      // The action opens another case: file it there, not in this one.
      if (!target) {
        pendingLog.current = [item, ...pendingLog.current].slice(0, 200);
      } else {
        const key = sessionLogKey(target);
        save(sessionStorage, key, [item, ...load<LogItem[]>(sessionStorage, key, [])].slice(0, 200));
      }
      return;
    }
    if (!target) pendingLog.current = [item, ...pendingLog.current].slice(0, 200);
    setLog((prev) => {
      const next = [item, ...prev].slice(0, 200);
      if (target) save(sessionStorage, sessionLogKey(target), next);
      return next;
    });
  }, []);

  const addExport = useCallback((r: ExportRecord, forCase?: string) => {
    const target = forCase ?? caseRef.current;
    if (target !== caseRef.current) {
      // Another case is open now: file the record with its own case.
      if (!target) {
        pendingExports.current = [r, ...pendingExports.current].slice(0, 500);
      } else {
        const key = sessionExportsKey(target);
        save(sessionStorage, key, [r, ...load<ExportRecord[]>(sessionStorage, key, [])].slice(0, 500));
      }
      return;
    }
    if (!target) pendingExports.current = [r, ...pendingExports.current].slice(0, 500);
    setExports((prev) => {
      const next = [r, ...prev].slice(0, 500);
      if (target) save(sessionStorage, sessionExportsKey(target), next);
      return next;
    });
  }, []);

  const stopWalk = useCallback((id: string) => aborts.current.get(id)?.abort(), []);

  const startWalk = useCallback(async (id: string) => {
    // Supersede first, so the old run's abort handling already sees itself as stale.
    const superseded = aborts.current.get(id);
    const ac = new AbortController();
    aborts.current.set(id, ac);
    superseded?.abort();
    let pending: FsEntry[] = [];
    let entries = newWalkSnapshot();
    const initial: WalkState = { ...EMPTY, entries, running: true, startedAt: Date.now() };
    setWalks((w) => ({ ...w, [id]: initial }));

    // Only the stream owns `pending`. React receives an immutable snapshot
    // and pure updates; replaying an update cannot append the same batch twice.
    const stale = () => aborts.current.get(id) !== ac;
    let finished = false;
    const publish = (p: Partial<WalkState> = {}) => {
      if (stale() || finished) return;
      entries = appendWalk(entries, pending);
      pending = [];
      const snapshot = entries;
      setWalks((w) => {
        const current = w[id];
        if (current?.entries.generation !== snapshot.generation) return w;
        return { ...w, [id]: { ...current, ...p, entries: snapshot } };
      });
    };
    const timer = setInterval(() => {
      if (pending.length) publish();
    }, 200);
    const errs: string[] = [];
    const finish = (done: boolean, err: string | null) => {
      clearInterval(timer);
      const stopped = ac.signal.aborted;
      publish({
        running: false,
        done: done && !stopped,
        stopped,
        err: stopped ? "Stopped before the walk finished." : err,
        finishedAt: Date.now(),
      });
      finished = true;
    };
    // Stop publishes the partial result at once: the transport may take a
    // while to settle, and rows arriving after the abort are ignored anyway.
    const onAbort = () => finish(false, null);
    ac.signal.addEventListener("abort", onAbort, { once: true });
    try {
      await streamWalk(
        { handle: id },
        {
          signal: ac.signal,
          onEntry: (e) => {
            if (!stale() && !ac.signal.aborted) pending.push({ ...e, mount: id });
          },
          onError: (m) => errs.push(m),
        },
      );
      finish(true, errs.length ? errs.join(" · ") : null);
    } catch (e) {
      finish(false, isAbort(e) ? "Stopped before the walk finished." : errMsg(e));
    } finally {
      ac.signal.removeEventListener("abort", onAbort);
    }
  }, []);

  const ensureWalk = useCallback(
    (id: string) => {
      // Retain every attempted run (including stopped/failed) until remount
      // or explicit restart. Checking the controller also deduplicates calls
      // made before React commits the initial snapshot.
      if (!id || aborts.current.has(id)) return;
      void startWalk(id);
    },
    [startWalk],
  );

  useEffect(() => {
    const active = aborts.current;
    return () => {
      const running = [...active.values()];
      active.clear();
      for (const ac of running) ac.abort();
    };
  }, []);

  // Drop cached walks (and carve/remnant results) for volumes that were
  // unmounted or remounted. A remount under the same id is detected by its
  // fingerprint (the daemon issues a fresh expiry on every mount).
  const mountSig = useRef<Map<string, string>>(new Map());
  useEffect(() => {
    const sigs = new Map(mounts.map((m) => [m.id, mountFingerprint(m)]));
    const gone: string[] = [];
    for (const [id, sig] of mountSig.current) if (sigs.get(id) !== sig) gone.push(id);
    const goneImages = new Set(
      gone.map((id) => mountSig.current.get(id)?.split("\u0000")[1] ?? "").filter(Boolean),
    );
    mountSig.current = sigs;
    if (!gone.length) return;
    for (const k of gone) {
      const ac = aborts.current.get(k);
      aborts.current.delete(k);
      ac?.abort();
    }
    setWalks((w) => {
      if (!gone.some((k) => k in w)) return w;
      const next = { ...w };
      for (const k of gone) delete next[k];
      return next;
    });
    if (goneImages.size) {
      setCarveRaw((c) => {
        if (!c || !goneImages.has(c.image)) return c;
        carveTok.current++;
        return null;
      });
      setRemnantsRaw((r) => {
        if (!r || !goneImages.has(r.image)) return r;
        remnantTok.current++;
        return null;
      });
    }
  }, [mounts]);

  const setCarve = useCallback((r: CarveResult | null) => {
    carveTok.current++;
    setCarveRaw(r);
  }, []);
  const setRemnants = useCallback((r: RemnantResult | null) => {
    remnantTok.current++;
    setRemnantsRaw(r);
  }, []);
  const claimCarve = useCallback(() => {
    const tok = ++carveTok.current;
    const claimed = scope.current;
    return (r: CarveResult) => {
      if (carveTok.current !== tok || scope.current !== claimed) return false;
      setCarveRaw(r);
      return true;
    };
  }, []);
  const claimRemnants = useCallback(() => {
    const tok = ++remnantTok.current;
    const claimed = scope.current;
    // The scan publishes partial results as it runs. If its scope changes,
    // remove the last one it wrote, so it is not left "in progress".
    let written: RemnantResult | null = null;
    return (r: RemnantResult) => {
      if (remnantTok.current !== tok) return false;
      if (scope.current !== claimed) {
        const stale = written;
        written = null;
        if (stale) setRemnantsRaw((cur) => (cur === stale ? null : cur));
        return false;
      }
      written = r;
      setRemnantsRaw(r);
      return true;
    };
  }, []);

  const selected = mounts.find((m) => m.id === volume);
  const mountedImages = useMemo(() => new Set(imagesKey ? imagesKey.split("\n") : []), [imagesKey]);
  const carve = carveRaw && scanMatchesVolume(carveRaw, selected, mountedImages) ? carveRaw : null;
  const remnants = remnantsRaw && scanMatchesVolume(remnantsRaw, selected, mountedImages) ? remnantsRaw : null;

  const toggleBookmark = useCallback((mount: string, e: FsEntry) => {
    const image = imageOf.current.get(mount) ?? "";
    setBookmarks((prev) => {
      const key = bookmarkKey(mount, e.path);
      const next = prev.some((b) => b.key === key)
        ? prev.filter((b) => b.key !== key)
        : [...prev, { key, mount, path: e.path, name: e.name || e.path, addedAt: Date.now(), entry: e, image }];
      if (image) save(localStorage, imageBookmarksKey(image), next.filter((b) => b.image === image));
      return next;
    });
  }, []);

  const clearCaseData = useCallback(() => {
    const images = imagesKey ? imagesKey.split("\n") : [];
    removeKeys([
      ...images.map(imageBookmarksKey),
      ...(caseId ? [caseKey(caseId, "report-summary"), caseKey(caseId, "report-off"), caseRecentsKey(caseId)] : []),
    ]);
    if (caseId) {
      try {
        sessionStorage.removeItem(sessionLogKey(caseId));
        sessionStorage.removeItem(sessionExportsKey(caseId));
      } catch {
        /* ignore */
      }
    }
    setBookmarks([]);
    setLog([]);
    setExports([]);
  }, [imagesKey, caseId]);

  const bookmarkSet = useMemo(() => new Set(bookmarks.map((b) => b.key)), [bookmarks]);
  const isBookmarked = useCallback(
    (mount: string, path: string) => bookmarkSet.has(bookmarkKey(mount, path)),
    [bookmarkSet],
  );

  const value: Ctx = {
    walks, startWalk, stopWalk, ensureWalk, volume, setVolume,
    bookmarks, toggleBookmark, isBookmarked, log, addLog, exports, addExport,
    carve, setCarve, claimCarve, remnants, setRemnants, claimRemnants, caseId, clearCaseData,
  };
  return <WorkspaceCtx.Provider value={value}>{children}</WorkspaceCtx.Provider>;
}

export function useWorkspace(): Ctx {
  const c = useContext(WorkspaceCtx);
  if (!c) throw new Error("useWorkspace outside WorkspaceProvider");
  return c;
}

export function useWalk(id: string): WalkState {
  const { walks } = useWorkspace();
  return walks[id] ?? EMPTY;
}

/** Entries of every walked volume, concatenated. */
export function useAllEntries(): FsEntry[] {
  const { walks } = useWorkspace();
  return useMemo(() => {
    const entries: FsEntry[] = [];
    for (const walk of Object.values(walks)) {
      for (const entry of walkEntries(walk.entries)) entries.push(entry);
    }
    return entries;
  }, [walks]);
}

export function useWalkProjection<T>(snapshot: WalkSnapshot, projection: WalkProjection<T>): T {
  const [previous, setPrevious] = useState(() => projectWalk(snapshot, projection));
  const next = projectWalk(snapshot, projection, previous);
  // A conditional render-phase state update is local to this render. Unlike
  // storing the newest root in a ref, it cannot leak into a suspended render.
  if (next !== previous) setPrevious(next);
  return next.value;
}

/** Keep a view derived from `source` current, reusing it across appends. */
export function useDerivedView<S, T>(source: S, derive: Derive<S, T>): T {
  const [previous, setPrevious] = useState(() => deriveView(source, derive));
  const next = deriveView(source, derive, previous);
  if (next !== previous) setPrevious(next);
  return next.value;
}
