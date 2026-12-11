import { entryState, hasSyntheticRecoveryPath, isDisguised, isGone, isStomped } from "./findings";
import { SYNTHETIC_RECOVERY, type DirectorySelection } from "./directory-index";
import { compareText, countBefore, indexFromSorted, indexRange, indexSize, lookup, put, type Compare, type Index } from "./ordered-index";
import { rowKey } from "./selection";
import type { FsEntry } from "./types";
import { batchesAfter, batchItems, type Batch, type Derive, type WalkProjection, type WalkSnapshot } from "./walk-snapshot";

export type Filter = "All" | "Live" | "Deleted" | "Disguised" | "Altered";
export type SortKey = "name" | "size" | "mtime" | "state";

export interface BrowseFilter {
  filter: Filter;
  kind: string;
  dir: DirectorySelection;
  search: string;
  regex: boolean;
}

export interface BrowseRow {
  readonly entry: FsEntry;
  readonly order: number;
  readonly key: string;
}

/** Rows that pass the filter, in walk order. Independent of the sort. */
export interface BrowseRows {
  readonly tail: Batch<BrowseRow> | null;
  readonly count: number;
}

/** The sorted view over a `BrowseRows` source. */
export interface BrowseIndex {
  readonly ordered: Index<BrowseRow>;
  readonly compare: Compare<BrowseRow>;
}

const EMPTY_ROWS: BrowseRows = { tail: null, count: 0 };
const row = (entry: FsEntry, order: number): BrowseRow => ({ entry, order, key: rowKey(entry) });
const byKey = (a: BrowseRow, b: BrowseRow) => compareText(a.key, b.key) || a.order - b.order;

export function browseRows({ filter, kind, dir, search, regex }: BrowseFilter): WalkProjection<BrowseRows> {
  let re: RegExp | undefined;
  if (search && regex) {
    try { re = new RegExp(search, "i"); } catch { /* invalid regex leaves the view unfiltered */ }
  }
  const text = !regex ? search.toLowerCase() : "";
  const matches = (e: FsEntry) => {
    if (dir === SYNTHETIC_RECOVERY) {
      if (!hasSyntheticRecoveryPath(e)) return false;
    } else if (dir && (hasSyntheticRecoveryPath(e) || !e.path.startsWith(dir + "/"))) {
      return false;
    }
    if (filter === "Live" && isGone(e)) return false;
    if (filter === "Deleted" && !isGone(e)) return false;
    if (filter === "Disguised" && !isDisguised(e)) return false;
    if (filter === "Altered" && !isStomped(e)) return false;
    if (kind !== "all" && e.kind !== kind) return false;
    return (!re || re.test(e.path)) && (!text || e.path.toLowerCase().includes(text));
  };
  return {
    empty: EMPTY_ROWS,
    append(value, entries, offset) {
      const added: BrowseRow[] = [];
      for (const [i, e] of entries.entries()) if (matches(e)) added.push(row(e, offset + i));
      if (!added.length) return value;
      return { tail: { previous: value.tail, offset: value.count, entries: added }, count: value.count + added.length };
    },
  };
}

/**
 * Maintain a persistent index over a rows source: a new source lineage (or a
 * new comparator) is sorted once and bulk built; an append inserts only the
 * new rows.
 */
function indexRows(compare: Compare<BrowseRow>): Derive<BrowseRows, Index<BrowseRow>> {
  return (source, previous) => {
    if (previous?.source.tail) {
      const { batches, found } = batchesAfter(source.tail, previous.source.tail);
      if (found) {
        let t = previous.value;
        for (const b of batches) for (const r of b.entries) t = put(t, r, compare);
        return t;
      }
    }
    return indexFromSorted([...batchItems(source.tail)].sort(compare));
  };
}

/** Rows by selection key, for rank lookups of a small selection. */
export const browseKeys = indexRows(byKey);

export function browseOrder(sortKey: SortKey, asc: boolean): Derive<BrowseRows, BrowseIndex> {
  const d = asc ? 1 : -1;
  const compareEntries = (a: FsEntry, b: FsEntry) => {
    switch (sortKey) {
      case "size": return (a.size - b.size) * d;
      case "mtime": {
        // Present-zero evidence stays first and absent timestamps stay last
        // in both directions. Sort other timestamps chronologically.
        const am = a.timestamps.modified, bm = b.timestamps.modified;
        if (am.has_value !== bm.has_value) return am.has_value ? -1 : 1;
        if (!am.has_value) return 0;
        return Number(bm.unix_nanos === 0) - Number(am.unix_nanos === 0) ||
          ((am.unix_nanos || 0) - (bm.unix_nanos || 0)) * d;
      }
      case "state": return entryState(a).localeCompare(entryState(b)) * d;
      default: return (a.name || a.path).localeCompare(b.name || b.path) * d;
    }
  };
  const compare: Compare<BrowseRow> = (a, b) => compareEntries(a.entry, b.entry) || a.order - b.order;
  const index = indexRows(compare);
  return (source, previous) => {
    const ordered = index(source, previous && { source: previous.source, derive: index, value: previous.value.ordered });
    return previous?.value.ordered === ordered ? previous.value : { ordered, compare };
  };
}

/** A row picked in the detail pane, tied to the run it was picked from. */
export interface BrowsePick {
  readonly generation: symbol;
  readonly row: BrowseRow;
}

/** The picked row, or null once a restart (or another volume) replaced its run. */
export function pickedRow(pick: BrowsePick | null, snapshot: WalkSnapshot): BrowseRow | null {
  return pick?.generation === snapshot.generation ? pick.row : null;
}

export function focusProjection(path: string | null, key: string | null = null): WalkProjection<BrowseRow | null> {
  return {
    empty: null,
    append(value, entries, offset) {
      if (value || !path) return value;
      const i = entries.findIndex((e) => e.path === path && (key === null || rowKey(e) === key));
      return i === -1 ? null : row(entries[i], offset + i);
    },
  };
}

export function browseRank(view: BrowseIndex, selected: BrowseRow | null): number {
  if (!selected) return -1;
  const hit = lookup(view.ordered, (r) => view.compare(selected, r));
  // A restart can emit identical keys/order but not the same record object.
  if (hit?.entry !== selected.entry) return -1;
  return countBefore(view.ordered, (r) => view.compare(r, selected) < 0);
}

/**
 * Two rank lookups per key beat one pass over the view only while the
 * selection is small relative to it; otherwise scan the view in order.
 */
export function denseSelection(selected: number, rows: number): boolean {
  return selected * 2 * (Math.log2(rows + 1) + 1) >= rows;
}

function keyBounds(keyed: Index<BrowseRow>, key: string): [number, number] {
  return [
    countBefore(keyed, (r) => r.key < key),
    countBefore(keyed, (r) => r.key <= key),
  ];
}

export interface BrowseSelection {
  /** Matching rows (including duplicate keys). */
  readonly count: number;
  /** `checked` minus keys with no row in the view; `checked` itself if none. */
  readonly keys: Set<string>;
}

/**
 * Count selected rows in the view. Dense: O(n) in-order scan. Sparse:
 * O(k log n) rank lookups in `keyed` (required then; built from the same rows).
 */
export function inspectBrowseSelection(view: BrowseIndex, keyed: Index<BrowseRow> | null, checked: Set<string>): BrowseSelection {
  if (!checked.size) return { count: 0, keys: checked };
  let count = 0;
  const hidden: string[] = [];
  if (!keyed || denseSelection(checked.size, indexSize(view.ordered))) {
    const seen = new Set<string>();
    for (const r of indexRange(view.ordered)) {
      if (!checked.has(r.key)) continue;
      count++;
      seen.add(r.key);
    }
    if (seen.size < checked.size) for (const key of checked) if (!seen.has(key)) hidden.push(key);
  } else {
    for (const key of checked) {
      const [start, end] = keyBounds(keyed, key);
      count += end - start;
      if (start === end) hidden.push(key);
    }
  }
  if (!hidden.length) return { count, keys: checked };
  const keys = new Set(checked);
  for (const key of hidden) keys.delete(key);
  return { count, keys };
}

/** Export matching rows (including duplicate keys), in the view's order. */
export function exportBrowseSelection(view: BrowseIndex, keyed: Index<BrowseRow> | null, checked: ReadonlySet<string>): FsEntry[] {
  if (!checked.size) return [];
  const out: FsEntry[] = [];
  if (!keyed || denseSelection(checked.size, indexSize(view.ordered))) {
    for (const r of indexRange(view.ordered)) if (checked.has(r.key)) out.push(r.entry);
    return out;
  }
  const rows: BrowseRow[] = [];
  for (const key of checked) {
    const [start, end] = keyBounds(keyed, key);
    for (const r of indexRange(keyed, start, end)) rows.push(r);
  }
  return rows.sort(view.compare).map((r) => r.entry);
}
