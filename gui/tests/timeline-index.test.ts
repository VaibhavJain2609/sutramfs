import { expect, it } from "vitest";
import { HOUR, indexJournal, timelineBuckets, timelineFilter, timelineFilterView, timelineProjection, timelineWindow, type K, type TimelineSource } from "@/lib/timeline-index";
import { indexRange, indexSize, type Index } from "@/lib/ordered-index";
import { appendWalk, deriveView, newWalkSnapshot, projectWalk } from "@/lib/walk-snapshot";
import type { FsEntry } from "@/lib/types";
import { entry } from "./fixtures";

const DAY = HOUR * 24;
const all: Record<K, boolean> = { M: true, A: true, C: true, B: true, D: true };
function timed(path: string, modified: number, changed?: number, extra?: Partial<FsEntry>) {
  const e = entry(path, extra);
  e.timestamps.modified = { ...e.timestamps.modified, has_value: true, unix_nanos: modified };
  if (changed !== undefined) e.timestamps.changed = { ...e.timestamps.changed, has_value: true, unix_nanos: changed };
  return e;
}

it("combines metadata deltas with sorted journal events in full-sort order, with stable ties", () => {
  const a = timed("/dir/first", HOUR, HOUR, { meta: { si_created: "0", timestomp_suspect: "created" } });
  const b = timed("/dir/old", 0, undefined, { status: "deleted" });
  const c = timed("/dir/second", HOUR, 2 * HOUR);
  const d = timed("/dir/ancient", -HOUR, NaN);
  const j1 = timed("/$USN_JRNL/1", 0, HOUR, { meta: { parent_name: "/dir", target_file_name: "removed", usn_reason_names: "FILE_DELETE,CLOSE" } });
  const j2 = timed("/$LOGFILE/2", 2 * HOUR, undefined, { meta: { target_name: "renamed", op: "rename" } });
  const filter = timelineFilterView(timelineFilter(all, false, ""));
  const projection = timelineProjection("ntfs");
  const initial = appendWalk(newWalkSnapshot(), [a, b]);
  const beforeSource = projectWalk(initial, projection);
  const before = deriveView(beforeSource.value, filter);
  const snapshot = appendWalk(appendWalk(initial, [c]), [d]);
  const nextSource = projectWalk(snapshot, projection, beforeSource);
  // Incremental: the same filter folds in only the new events.
  const next = deriveView(nextSource.value, filter, before);
  const journal = deriveView(indexJournal([j1, j2]), filter).value;
  const metadataOnly = deriveView(indexJournal([]), filter).value;
  const shape = (event: { path: string; k: K; src: string; what: string; journal: boolean }) =>
    [event.path, event.k, event.src, event.what, event.journal];
  const bucketed = timelineBuckets(next.value, journal);
  expect(bucketed).toEqual({ step: HOUR, days: [
    { d: -HOUR, n: 1 }, { d: 0, n: 1 }, { d: HOUR, n: 4 }, { d: 2 * HOUR, n: 2 },
  ] });
  const merged = timelineWindow(next.value, journal, null, HOUR);
  expect([...merged.events()].map(shape)).toEqual([
    [b.path, "M", "NTFS", "Modified", false],
    [c.path, "C", "NTFS", "Changed", false], ["renamed", "C", "$LogFile", "rename", true],
    [a.path, "M", "$SI", "Modified", false], [a.path, "C", "$SI", "Changed", false],
    [c.path, "M", "NTFS", "Modified", false], ["/dir/removed", "D", "$UsnJrnl", "file delete, close", true],
    [d.path, "M", "NTFS", "Modified", false],
  ]);
  const full = deriveView(projectWalk(snapshot, projection).value, filter).value;
  expect([...merged.events()]).toEqual([...timelineWindow(full, journal, null, HOUR).events()]);
  expect(next.value.total + journal.total).toBe(8);
  expect(merged.length).toBe(8);
  expect(timelineWindow(before.value, metadataOnly, null, HOUR).length).toBe(3);
  const hour = timelineWindow(next.value, journal, HOUR, HOUR);
  expect(hour.length).toBe(4);
  expect([...hour.events(2)].map((e) => e.path)).toEqual([a.path, a.path]);
  const dFilter = timelineFilterView(timelineFilter({ ...all, C: false }, true, "DIR"));
  // A different filter never reuses the previous filter's view.
  const deleted = timelineWindow(deriveView(nextSource.value, dFilter, next).value, deriveView(indexJournal([j1, j2]), dFilter).value, null, HOUR);
  expect([...deleted.events()].map((e) => e.path)).toEqual([b.path, "/dir/removed"]);
});

it("puts present-zero events first across sources without changing histogram windows", () => {
  const projection = timelineProjection("ext4");
  const absent = entry("/no-modified-time");
  const metadata = projection.append(projection.empty, [timed("/new", HOUR), timed("/zero", 0), timed("/negative", -HOUR), absent], 0);
  const journal = indexJournal([timed("/journal/zero", 0), timed("/journal/new", 2 * HOUR)]);
  const allEvents = timelineWindow(metadata, journal, null, HOUR);
  expect(allEvents.length).toBe(5);
  expect([...allEvents.events(2)].map((e) => e.nanos)).toEqual([0, 0]);
  expect([...allEvents.events()].map((e) => e.path)).toEqual(["/zero", "zero", "new", "/new", "/negative"]);
  expect([...timelineWindow(metadata, journal, 0, HOUR).events()].map((e) => e.path)).toEqual(["/zero", "zero"]);
  expect([...timelineWindow(metadata, journal, HOUR, HOUR).events()].map((e) => e.path)).toEqual(["/new"]);
  expect(timelineBuckets(metadata, journal).days).toEqual([-HOUR, 0, HOUR, 2 * HOUR].map((d) => ({ d, n: d === 0 ? 2 : 1 })));
});

it("uses per-day buckets for wide ranges and caps the histogram at 120 including gaps", () => {
  const projection = timelineProjection(undefined);
  const initial = appendWalk(newWalkSnapshot(), [timed("/negative", -3 * DAY)]);
  const first = projectWalk(initial, projection);
  expect(timelineBuckets(first.value, projection.empty)).toEqual({ step: DAY, days: [{ d: -3 * DAY, n: 1 }] });
  const next = projectWalk(appendWalk(initial, [timed("/last", 250 * DAY)]), projection, first);
  const { step, days } = timelineBuckets(next.value, projection.empty);
  expect(step).toBe(DAY);
  expect(days).toHaveLength(120);
  expect(days[0]).toEqual({ d: 131 * DAY, n: 0 });
  expect(days.at(-1)).toEqual({ d: 250 * DAY, n: 1 });
});

// Replace each event's timestamp with a counting getter, so any comparison
// (an AVL insert or a sort) shows up as reads.
function countNanosReads(source: TimelineSource) {
  const reads = { n: 0 };
  for (const e of indexRange(source.ordered)) {
    const nanos = e.nanos;
    Object.defineProperty(e, "nanos", { get: () => { reads.n++; return nanos; } });
  }
  return reads;
}
const heightOf = <T>(t: Index<T>) => t?.height ?? 0;

it("a filter change scans the canonical index once, without comparisons; appends filter only new events", () => {
  const n = 4096;
  const entries = Array.from({ length: n }, (_, i) => timed(`/f${i % 7}/${i}`, ((i * 7919) % n) * HOUR, undefined, { status: i % 3 ? "live" : "deleted" }));
  const projection = timelineProjection("ext4");
  const snapshot = appendWalk(newWalkSnapshot(), entries);
  const source = projectWalk(snapshot, projection);
  const reads = countNanosReads(source.value);
  let tests = 0;
  const counted = (on: Record<K, boolean>, delOnly: boolean, text: string) => {
    const matches = timelineFilter(on, delOnly, text);
    return timelineFilterView((e) => { tests++; return matches(e); });
  };

  // Typing a filter: every keystroke is a new filter over the same source.
  let view = deriveView(source.value, counted(all, false, ""));
  for (const text of ["/", "/f", "/f3"]) {
    tests = 0;
    view = deriveView(source.value, counted(all, false, text), view);
    expect(tests).toBe(n);
    expect(reads.n).toBe(0);
  }
  tests = 0;
  const deleted = deriveView(source.value, counted(all, true, ""), view);
  expect(tests).toBe(n);
  expect(reads.n).toBe(0);
  const m = indexSize(deleted.value.ordered);
  expect(m).toBe(Math.ceil(n / 3));
  // Bulk built: perfectly balanced, not n persistent inserts.
  expect(heightOf(deleted.value.ordered)).toBe(Math.ceil(Math.log2(m + 1)));
  // An all-pass filter shares the canonical index outright.
  expect(deriveView(source.value, counted(all, false, "")).value.ordered).toBe(source.value.ordered);
  expect(deleted.value.total).toBe(n);

  // A streamed append under the same filter tests only the new events.
  const k = 16;
  const more = Array.from({ length: k }, (_, i) => timed(`/new/${i}`, (i * 37 % n) * HOUR, undefined, { status: "deleted" }));
  const grown = projectWalk(appendWalk(snapshot, more), projection, source);
  reads.n = 0;
  tests = 0;
  const appended = deriveView(grown.value, deleted.derive, deleted);
  expect(tests).toBe(k);
  expect(reads.n).toBeLessThan(k * 4 * (Math.log2(n) + 2));
  const rebuilt = deriveView(grown.value, counted(all, true, ""));
  expect([...indexRange(appended.value.ordered)]).toEqual([...indexRange(rebuilt.value.ordered)]);
  expect(indexSize(appended.value.ordered)).toBe(m + k);
  const allPass = deriveView(source.value, counted(all, false, ""));
  expect(deriveView(grown.value, allPass.derive, allPass).value.ordered).toBe(grown.value.ordered);
  // The previous view (possibly still on screen) is untouched.
  expect(indexSize(deleted.value.ordered)).toBe(m);
});

it("indexes journal events once per result and filters them linearly", () => {
  const n = 1024;
  const journal = indexJournal(Array.from({ length: n }, (_, i) =>
    timed(`/$USN_JRNL/${i}`, 0, ((i * 31) % n) * HOUR, { meta: { parent_name: "/d", target_file_name: `f${i}`, usn_reason_names: i % 2 ? "FILE_DELETE" : "DATA_EXTEND" } })));
  const reads = countNanosReads(journal);
  let tests = 0;
  const view = (delOnly: boolean, text: string) => {
    const matches = timelineFilter(all, delOnly, text);
    return timelineFilterView((e) => { tests++; return matches(e); });
  };
  const deleted = deriveView(journal, view(true, ""));
  const text = deriveView(journal, view(true, "f1"), deleted);
  expect(tests).toBe(2 * n);
  expect(reads.n).toBe(0);
  expect(indexSize(deleted.value.ordered)).toBe(n / 2);
  const paths = [...indexRange(text.value.ordered)].map((e) => e.path);
  expect(paths.every((p) => p.includes("f1"))).toBe(true);
  const ordered = [...indexRange(text.value.ordered)];
  expect(ordered.every((e, i) => !i || ordered[i - 1].nanos >= e.nanos)).toBe(true);
});
