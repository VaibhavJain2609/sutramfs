import { hasSiFn, isDisguised, isGone, isStomped } from "./findings";
import { countBefore, indexAt, indexFromSorted, indexRange, indexSize, put, type Index } from "./ordered-index";
import type { FsEntry } from "./types";
import { batchesAfter, type Batch, type Derive, type WalkProjection } from "./walk-snapshot";

export type K = "M" | "A" | "C" | "B" | "D";
export const KINDS: { k: K; label: string; field: keyof FsEntry["timestamps"] }[] = [
  { k: "M", label: "Modified", field: "modified" },
  { k: "A", label: "Accessed", field: "accessed" },
  { k: "C", label: "Changed", field: "changed" },
  { k: "B", label: "Born", field: "created" },
  { k: "D", label: "Deleted", field: "deleted" },
];
const DAY = 86_400e9;
export const HOUR = 3_600e9;

interface Event {
  readonly nanos: number;
  readonly k: K;
  readonly what: string;
  readonly path: string;
  readonly src: string;
  readonly deleted: boolean;
  readonly flag: string;
  readonly journal: boolean;
  readonly order: number;
}

/** The filter-independent chronological index: it only ever grows on append. */
export interface TimelineSource {
  readonly ordered: Index<Event>;
  readonly total: number;
  /** New events per append, in arrival order (the source's lineage). */
  readonly tail: Batch<Event> | null;
}
/** A filtered view; `total` counts the unfiltered source. */
export interface TimelineIndex {
  readonly ordered: Index<Event>;
  readonly total: number;
}
const EMPTY: TimelineSource = { ordered: null, total: 0, tail: null };

// Stable descending timestamps: metadata first, then journal, with each
// source's arrival/field order breaking ties.
const compare = (a: Event, b: Event) => b.nanos - a.nanos || Number(a.journal) - Number(b.journal) || a.order - b.order;

export function timelineFilter(on: Record<K, boolean>, delOnly: boolean, text: string) {
  const f = text.toLowerCase();
  return (e: Pick<Event, "k" | "path" | "deleted">) => on[e.k] && (!delOnly || e.deleted) && (!f || e.path.toLowerCase().includes(f));
}
type Matches = ReturnType<typeof timelineFilter>;

/** Metadata events of every walked entry, independent of the active filter. */
export function timelineProjection(fsType: string | undefined): WalkProjection<TimelineSource> {
  const defaultSource = (fsType ?? "").toUpperCase() || "metadata";
  return {
    empty: EMPTY,
    append(value, entries, offset) {
      let { ordered } = value;
      const added: Event[] = [];
      for (const [i, e] of entries.entries()) {
        const deleted = isGone(e);
        const src = hasSiFn(e) ? "$SI" : defaultSource;
        const flag = isStomped(e) ? "$SI earlier than $FN" : isDisguised(e) ? "Disguised" : "";
        for (const [j, { k, label, field }] of KINDS.entries()) {
          const t = e.timestamps[field];
          if (!t?.has_value || !Number.isFinite(t.unix_nanos)) continue;
          const event: Event = { nanos: t.unix_nanos, k, what: label, path: e.path, src, deleted, flag, journal: false, order: (offset + i) * KINDS.length + j };
          ordered = put(ordered, event, compare);
          added.push(event);
        }
      }
      if (!added.length) return value;
      return { ordered, total: value.total + added.length, tail: { previous: value.tail, offset: value.total, entries: added } };
    },
  };
}

/** Index one journal result once, sorted; filters then scan it linearly. */
export function indexJournal(entries: readonly FsEntry[]): TimelineSource {
  const events: Event[] = [];
  for (const [order, e] of entries.entries()) {
    const t = e.timestamps.changed.has_value ? e.timestamps.changed : e.timestamps.modified;
    if (!t.has_value || !Number.isFinite(t.unix_nanos)) continue;
    const parent = e.meta.parent_name ? `${e.meta.parent_name}/` : "";
    const name = e.meta.target_file_name || e.meta.target_name || e.name;
    const deleted = /delete/i.test(e.meta.usn_reason_names ?? "");
    const src = e.path.startsWith("/$USN_JRNL/") ? "$UsnJrnl"
      : e.path.startsWith("/$LOGFILE/") ? "$LogFile"
      : e.meta.journal ? `${e.meta.journal} journal` : "journal";
    const what = e.meta.usn_reason_names
      ? e.meta.usn_reason_names.split(",").map((r) => r.replace(/_/g, " ").toLowerCase()).join(", ")
      : e.meta.op || "Journal record";
    events.push({ nanos: t.unix_nanos, k: deleted ? "D" : "C", what, path: parent + name, src, deleted, flag: "", journal: true, order });
  }
  if (!events.length) return EMPTY;
  events.sort(compare);
  return { ordered: indexFromSorted(events), total: events.length, tail: { previous: null, offset: 0, entries: events } };
}

/**
 * Filter a chronological source. A new filter costs one in-order scan of the
 * source plus a linear bulk build (no comparisons); an append under the same
 * filter tests and inserts only the new events.
 */
export function timelineFilterView(matches: Matches): Derive<TimelineSource, TimelineIndex> {
  return (source, previous) => {
    if (previous?.source.tail) {
      const { batches, found } = batchesAfter(source.tail, previous.source.tail);
      if (found) {
        let ordered = previous.value.ordered;
        const shared = ordered === previous.source.ordered;
        const kept: Event[] = [];
        for (const b of batches) for (const e of b.entries) if (matches(e)) kept.push(e);
        // A view that passes everything keeps sharing the source's index.
        if (shared && kept.length === source.total - previous.source.total) return { ordered: source.ordered, total: source.total };
        for (const e of kept) ordered = put(ordered, e, compare);
        return { ordered, total: source.total };
      }
    }
    const kept: Event[] = [];
    for (const e of indexRange(source.ordered)) if (matches(e)) kept.push(e);
    return { ordered: kept.length === indexSize(source.ordered) ? source.ordered : indexFromSorted(kept), total: source.total };
  };
}

function bounds(index: Index<Event>, start: number, end: number) {
  return {
    index,
    first: countBefore(index, (e) => e.nanos >= end),
    last: countBefore(index, (e) => e.nanos >= start),
  };
}

export function timelineBuckets(a: TimelineIndex, b: TimelineIndex) {
  const x = a.ordered, y = b.ordered;
  if (!x && !y) return { step: DAY, days: [] };
  const lo = Math.min(indexAt(x, indexSize(x) - 1)?.nanos ?? Infinity, indexAt(y, indexSize(y) - 1)?.nanos ?? Infinity);
  const hi = Math.max(indexAt(x, 0)?.nanos ?? -Infinity, indexAt(y, 0)?.nanos ?? -Infinity);
  // Preserve the original hour/day threshold's zero floor for pre-epoch data.
  const step = Math.max(hi, 0) - lo <= 2 * DAY ? HOUR : DAY;
  const last = Math.floor(hi / step);
  const length = Math.min(120, last - Math.floor(lo / step) + 1);
  const days: { d: number; n: number }[] = [];
  // Bucket exactly as Math.floor(event.nanos / step), including rounded
  // boundary values above JS's safe integer precision.
  const countTo = (index: Index<Event>, bucket: number) => countBefore(index, (e) => Math.floor(e.nanos / step) >= bucket);
  let after = 0;
  for (let back = 0; back < length; back++) {
    const bucket = last - back;
    const count = countTo(x, bucket) + countTo(y, bucket);
    days.push({ d: bucket * step, n: count - after });
    after = count;
  }
  days.reverse();
  return { step, days };
}

// Keep the index chronological for bucket/range queries. Only the displayed
// sequence gives present-zero times priority over newer or pre-epoch events.
function* epochFirst({ index, first, last }: ReturnType<typeof bounds>) {
  const epochStart = Math.max(first, countBefore(index, (e) => e.nanos > 0));
  const epochEnd = Math.min(last, countBefore(index, (e) => e.nanos >= 0));
  if (epochStart >= epochEnd) {
    yield* indexRange(index, first, last);
    return;
  }
  yield* indexRange(index, epochStart, epochEnd);
  yield* indexRange(index, first, epochStart);
  yield* indexRange(index, epochEnd, last);
}

const compareDisplay = (a: Event, b: Event) => Number(b.nanos === 0) - Number(a.nanos === 0) || compare(a, b);

export function timelineWindow(a: TimelineIndex, b: TimelineIndex, day: number | null, step: number) {
  const start = day ?? -Infinity, end = day === null ? Infinity : day + step;
  const x = bounds(a.ordered, start, end), y = bounds(b.ordered, start, end);
  return {
    length: (x.last - x.first) + (y.last - y.first),
    // Merge lazily on read: a flush cannot re-copy all previous events.
    *events(limit = Infinity): IterableIterator<Event> {
      const ai = epochFirst(x), bi = epochFirst(y);
      let nextA = ai.next(), nextB = bi.next();
      while (limit-- > 0 && (!nextA.done || !nextB.done)) {
        if (!nextA.done && (nextB.done || compareDisplay(nextA.value, nextB.value) < 0)) {
          yield nextA.value;
          nextA = ai.next();
        } else if (!nextB.done) {
          yield nextB.value;
          nextB = bi.next();
        }
      }
    },
  };
}
