// Exports read file bytes by path. A path names exactly one of the walked
// rows only when no other row shares it: path lookup prefers the live file,
// and several deleted rows with one path cannot be told apart. Exporting such
// a deleted row by path would save another file's bytes under its name, so
// these rows are skipped and the reason is stated (FSS-665). Uniqueness can
// only be proven against a complete walk: until the walk finished without
// errors, a deleted row's live twin may simply not have been read yet.

import { isGone } from "./findings";
import type { FsEntry } from "./types";

export interface SkippedExport {
  entry: FsEntry;
  reason: string;
}

export interface ExportPlan {
  /** Rows whose path resolves to them, in the order given. */
  exportable: FsEntry[];
  skipped: SkippedExport[];
}

interface PathCount {
  live: number;
  deleted: number;
}

function countPaths(entries: Iterable<FsEntry>): Map<string, PathCount> {
  const counts = new Map<string, PathCount>();
  const seen = new Set<string>();
  for (const e of entries) {
    const id = `${e.mount ?? ""}|${e.entry_id}|${e.path}`;
    if (seen.has(id)) continue;
    seen.add(id);
    const key = `${e.mount ?? ""}|${e.path}`;
    const c = counts.get(key) ?? { live: 0, deleted: 0 };
    if (isGone(e)) c.deleted++;
    else c.live++;
    counts.set(key, c);
  }
  return counts;
}

export const WALK_INCOMPLETE = "walk incomplete — path uniqueness not proven";

function reasonFor(e: FsEntry, c: PathCount | undefined, walkComplete: boolean): string | null {
  if (!c) return null;
  if (!isGone(e)) return c.live > 1 ? `${c.live} live files share this path` : null;
  if (c.live > 0) return "a live file has the same path, so reading by path would export the live file's bytes";
  if (c.deleted > 1) return `${c.deleted} deleted files share this path, so reading by path cannot tell which one is exported`;
  return walkComplete ? null : WALK_INCOMPLETE;
}

/** True when the walk read the whole volume, so every path collision is known. */
export function walkProvesPaths(w: { done: boolean; err: string | null }): boolean {
  return w.done && !w.err;
}

/**
 * Split `chosen` into rows that can be exported by path and rows that cannot.
 * `walked` is every row the walk read on the volume (live and deleted), and
 * `walkComplete` says whether that walk finished without errors. Collisions
 * among loaded rows are always reported; a deleted row without one is still
 * skipped unless the walk is complete. Live rows resolve to themselves.
 */
export function planPathExports(chosen: FsEntry[], walked: Iterable<FsEntry>, walkComplete: boolean): ExportPlan {
  const counts = countPaths((function* () {
    yield* walked;
    yield* chosen;
  })());
  const plan: ExportPlan = { exportable: [], skipped: [] };
  for (const e of chosen) {
    const reason = reasonFor(e, counts.get(`${e.mount ?? ""}|${e.path}`), walkComplete);
    if (reason) plan.skipped.push({ entry: e, reason });
    else plan.exportable.push(e);
  }
  return plan;
}

/** One line naming the skipped row and why, for the UI and the session log. */
export function describeSkip(s: SkippedExport): string {
  return `${s.entry.path} (record #${s.entry.entry_id}): ${s.reason}`;
}
