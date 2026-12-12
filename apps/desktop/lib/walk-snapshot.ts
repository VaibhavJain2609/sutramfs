import { summarize, type Findings } from "./findings";
import type { FsEntry } from "./types";

/** An immutable, append-only list: each batch links to everything before it. */
export interface Batch<T> {
  readonly previous: Batch<T> | null;
  readonly offset: number;
  readonly entries: readonly T[];
}

export interface WalkSnapshot {
  readonly generation: symbol;
  readonly tail: Batch<FsEntry> | null;
  readonly length: number;
  readonly findings: Readonly<Findings>;
}

export function newWalkSnapshot(): WalkSnapshot {
  return { generation: Symbol(), tail: null, length: 0, findings: summarize([]) };
}

export function appendWalk(snapshot: WalkSnapshot, entries: readonly FsEntry[]): WalkSnapshot {
  if (!entries.length) return snapshot;
  return {
    generation: snapshot.generation,
    tail: { previous: snapshot.tail, offset: snapshot.length, entries: entries.slice() },
    length: snapshot.length + entries.length,
    findings: summarize(entries, snapshot.findings),
  };
}

/** Batches appended after `stop`, oldest first; `found` is false off-lineage. */
export function batchesAfter<T>(tail: Batch<T> | null, stop: Batch<T> | null) {
  const batches: Batch<T>[] = [];
  let batch = tail;
  while (batch && batch !== stop) {
    batches.push(batch);
    batch = batch.previous;
  }
  return { batches: batches.reverse(), found: batch === stop };
}

export function* batchItems<T>(tail: Batch<T> | null): IterableIterator<T> {
  for (const batch of batchesAfter(tail, null).batches) yield* batch.entries;
}

export function walkEntries(snapshot: WalkSnapshot): IterableIterator<FsEntry> {
  return batchItems(snapshot.tail);
}

// Array-based pages can still request a stable array without costing the
// streaming pages (or status-only readers) a full copy on each publication.
const arrays = new WeakMap<WalkSnapshot, readonly FsEntry[]>();
export function materializeWalk(snapshot: WalkSnapshot): readonly FsEntry[] {
  let out = arrays.get(snapshot);
  if (!out) {
    out = [...walkEntries(snapshot)];
    arrays.set(snapshot, out);
  }
  return out;
}

export interface WalkProjection<T> {
  readonly empty: T;
  append(value: T, entries: readonly FsEntry[], offset: number): T;
}

export interface ProjectedWalk<T> {
  readonly snapshot: WalkSnapshot;
  readonly projection: WalkProjection<T>;
  readonly value: T;
}

/** Reuse a projection only on the same, explicitly linked append lineage. */
export function projectWalk<T>(
  snapshot: WalkSnapshot,
  projection: WalkProjection<T>,
  previous?: ProjectedWalk<T>,
): ProjectedWalk<T> {
  if (previous?.projection !== projection || previous.snapshot.generation !== snapshot.generation) previous = undefined;
  if (previous?.snapshot === snapshot) return previous;
  const { batches, found } = batchesAfter(snapshot.tail, previous?.snapshot.tail ?? null);
  // A missing old tail means a sibling/older revision, even if all row keys match.
  let value = found && previous ? previous.value : projection.empty;
  for (const b of batches) value = projection.append(value, b.entries, b.offset);
  return { snapshot, projection, value };
}

/**
 * A view derived from an immutable source (e.g. a filter or sort over a
 * projection). `derive` sees the previous result only when it was produced by
 * the same function, so a settings change always starts from scratch, while an
 * append to the same source can be folded in incrementally.
 */
export type Derive<S, T> = (source: S, previous: Derived<S, T> | undefined) => T;
export interface Derived<S, T> {
  readonly source: S;
  readonly derive: Derive<S, T>;
  readonly value: T;
}

export function deriveView<S, T>(source: S, derive: Derive<S, T>, previous?: Derived<S, T>): Derived<S, T> {
  if (previous?.derive !== derive) previous = undefined;
  if (previous?.source === source) return previous;
  return { source, derive, value: derive(source, previous) };
}
