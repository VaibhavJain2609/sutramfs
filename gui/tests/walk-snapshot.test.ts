import { describe, expect, it } from "vitest";
import {
  browseKeys, browseOrder, browseRank, browseRows, denseSelection, exportBrowseSelection, focusProjection,
  inspectBrowseSelection, pickedRow, type BrowseFilter, type BrowseRow, type SortKey,
} from "@/lib/browse-index";
import { directoryProjection, SYNTHETIC_RECOVERY, type DirNode } from "@/lib/directory-index";
import { entryState, summarize } from "@/lib/findings";
import { indexAt, indexRange, indexSize, put, type Index } from "@/lib/ordered-index";
import { rowKey } from "@/lib/selection";
import { appendWalk, deriveView, materializeWalk, newWalkSnapshot, projectWalk, type WalkProjection, type WalkSnapshot } from "@/lib/walk-snapshot";
import type { FsEntry } from "@/lib/types";
import { entry } from "./fixtures";

const asTree = (node: DirNode): [string, number, number, unknown[]] => [
  node.path, node.files, node.deleted, Array.from(indexRange(node.children), asTree),
];

function fullTree(entries: FsEntry[]) {
  const counts = new Map<string, { files: number; deleted: number; kids: Set<string> }>();
  const dir = (key: string) => {
    if (!counts.has(key)) counts.set(key, { files: 0, deleted: 0, kids: new Set() });
    return counts.get(key)!;
  };
  for (const e of entries) {
    const parts = e.path.split("/").filter(Boolean);
    if (e.kind !== "directory") parts.pop();
    let at = "/";
    for (const name of parts) {
      dir(at).kids.add(name);
      at = `${at === "/" ? "" : at}/${name}`;
    }
    dir(at).files += Number(e.kind === "file");
    dir(at).deleted += Number(e.status === "deleted");
  }
  function build(path: string): ReturnType<typeof asTree> {
    const n = dir(path);
    const children = [...n.kids].sort((a, b) => a.localeCompare(b)).map((name) => build(`${path === "/" ? "" : path}/${name}`));
    return [path, n.files + children.reduce((a, b) => a + b[1], 0), n.deleted + children.reduce((a, b) => a + b[2], 0), children];
  }
  return build("/");
}

describe("walk snapshots", () => {
  it("matches a full summary/tree after skipped revisions and keeps earlier views unchanged", () => {
    const a = [entry("/a/dir/test", { status: "deleted", recovery: "intact" }), entry("/root")];
    const b = [entry("/b", { kind: "directory", status: "deleted" }), entry("/é/foo")];
    const c = [entry("/é/foo"), entry("/a/dir/manual", { meta: { si_created: "0" } }), entry("/b/no", { error: "read failed" })];
    const first = appendWalk(newWalkSnapshot(), a);
    const tree = projectWalk(first, directoryProjection);
    const next = appendWalk(appendWalk(first, b), c);
    const updated = projectWalk(next, directoryProjection, tree);
    expect(asTree(updated.value)).toEqual(fullTree([...a, ...b, ...c]));
    expect(next.findings).toEqual(summarize([...a, ...b, ...c]));
    expect(asTree(tree.value)).toEqual(fullTree(a));
    expect(first.findings).toEqual(summarize(a));
    expect(materializeWalk(first)).toEqual(a);
    expect(materializeWalk(next)).toEqual([...a, ...b, ...c]);
    expect(materializeWalk(next)).toBe(materializeWalk(next));
    const owned = [entry("/owned")];
    const snapshot = appendWalk(next, owned);
    owned.push(entry("/mutation"));
    expect(materializeWalk(snapshot).map((e) => e.path).slice(-1)).toEqual(["/owned"]);
    expect(appendWalk(next, [])).toBe(next);
  });

  it("requires append ancestry, not equal length, first-row identity, or generation alone", () => {
    const projection: WalkProjection<string> = { empty: "", append: (s, es) => s + es.map((e) => e.path).join("") };
    const same = entry("/same");
    const prefix = appendWalk(newWalkSnapshot(), [same]);
    const a = appendWalk(prefix, [entry("/a")]);
    const b = appendWalk(prefix, [entry("/b")]);
    const running = projectWalk(a, projection);
    expect(projectWalk(b, projection, running).value).toBe("/same/b");
    expect(projectWalk(prefix, projection, running).value).toBe("/same");
    const restart = appendWalk(newWalkSnapshot(), [same, entry("/r")]);
    expect(projectWalk(restart, projection, running).value).toBe("/same/r");
  });

  it("reads each new path once for the folder tree and reuses unaffected branches", () => {
    let pathReads = 0;
    let snapshot = appendWalk(newWalkSnapshot(), [entry("/untouched/file")]);
    let view = projectWalk(snapshot, directoryProjection);
    const untouched = indexAt(view.value.children, 0);
    const n = 128;
    for (let i = 0; i < n; i++) {
      const path = `/other/sub${i}/file`;
      const e = entry(path);
      Object.defineProperty(e, "path", { get: () => { pathReads++; return path; } });
      snapshot = appendWalk(snapshot, [e]);
      view = projectWalk(snapshot, directoryProjection, view);
    }
    expect(pathReads).toBe(n);
    expect(indexAt(view.value.children, 1)).toBe(untouched);
    expect(view.value.files).toBe(n + 1);
  });

  it("classifies each streamed row once per active projection and doesn't re-sort the prefix", () => {
    const n = 1024;
    let compares = 0;
    let inspected = 0;
    let builds = 0;
    const projection: WalkProjection<Index<number>> = {
      empty: null,
      append(t, entries, offset) {
        builds++;
        for (const [i, e] of entries.entries()) {
          inspected++;
          expect(e.size).toBe(offset + i);
          t = put(t, e.size, (a, b) => { compares++; return a - b; });
        }
        return t;
      },
    };
    let snapshot = newWalkSnapshot();
    let view = projectWalk(snapshot, projection);
    for (let i = 0; i < n; i++) {
      snapshot = appendWalk(snapshot, [entry(`/f${i}`, { size: i })]);
      view = projectWalk(snapshot, projection, view);
      expect(indexSize(view.value)).toBe(i + 1);
      expect(indexAt(view.value, i)).toBe(i);
      expect([...indexRange(view.value, Math.max(0, i - 1), i + 1)]).toEqual(i ? [i - 1, i] : [0]);
    }
    expect(inspected).toBe(n);
    expect(builds).toBe(n);
    expect(compares).toBeLessThan(n * 12);
    expect(projectWalk(snapshot, projection, view)).toBe(view);
  });
});

describe("Browse orphan provenance", () => {
  it("never gives a deleted entry an orphan badge from its path", () => {
    const path = "/$ORPHANED/0x14";
    expect(entryState(entry(path, { status: "deleted" }))).toBe("Deleted");
    expect(entryState(entry(path, { status: "deleted", meta: { orphan: "false" } }))).toBe("Deleted");
    expect(entryState(entry(path, { status: "deleted", meta: { orphan: "true" } }))).toBe("Orphan");
    expect(entryState(entry("/$ORPHANED/archive_slack", { status: "deleted", meta: { source: "archive-slack" } }))).toBe("Remnant");
  });

  it("does not include orphan rows or counts in a real folder with the same path", () => {
    const dir = entry("/$ORPHANED", { kind: "directory" });
    const live = entry("/$ORPHANED/0x14");
    const orphan = entry(live.path, { entry_id: 20, status: "deleted", meta: { orphan: "true", synthetic_path: "true" } });
    const snapshot = appendWalk(appendWalk(newWalkSnapshot(), [dir, live]), [orphan]);
    const tree = projectWalk(snapshot, directoryProjection).value;
    const real = indexAt(tree.children, 0);
    expect(real?.path).toBe(dir.path);
    expect(real?.files).toBe(1);
    expect(real?.deleted).toBe(0);
    expect(tree.synthetic).toBe(1);
    const settings = { filter: "All", kind: "all", search: "", regex: false } as const;
    const result = projectWalk(snapshot, browseRows({ ...settings, dir: dir.path })).value;
    expect(result.count).toBe(1);
    expect(result.tail?.entries[0].entry).toBe(live);
    const synthetic = projectWalk(snapshot, browseRows({ ...settings, dir: SYNTHETIC_RECOVERY })).value;
    expect(synthetic.count).toBe(1);
    expect(synthetic.tail?.entries[0].entry).toBe(orphan);
    expect(projectWalk(snapshot, focusProjection(live.path, rowKey(orphan))).value?.entry).toBe(orphan);
  });

  it("keeps a named orphan in the folder where it was found", () => {
    const named = entry("/BIGDIR/STRAYBIN", { status: "deleted", meta: { orphan: "true" } });
    const snapshot = appendWalk(newWalkSnapshot(), [named]);
    const tree = projectWalk(snapshot, directoryProjection).value;
    expect(tree.synthetic).toBe(0);
    expect(indexAt(tree.children, 0)?.deleted).toBe(1);
    const rows = projectWalk(snapshot, browseRows({ dir: "/BIGDIR", filter: "All", kind: "all", search: "", regex: false })).value;
    expect(rows.tail?.entries[0].entry).toBe(named);
    expect(entryState(named)).toBe("Orphan");
  });
});

describe("Browse active ordering", () => {
  it("retains stable ties, missing timestamps last, selection/export keys and focus identity", () => {
    const a = entry("/sub/z", { name: "same", mount: "m", size: 4 });
    const b = entry("/sub/b", { name: "same", mount: "m", size: 4, status: "deleted" });
    b.timestamps.modified = { ...b.timestamps.modified, has_value: true };
    const duplicate = { ...b, size: 0 };
    const c = entry("/else/a", { mount: "m", size: 4 });
    const base = appendWalk(newWalkSnapshot(), [a, b]);
    const next = appendWalk(base, [duplicate, c]);
    const settings = { kind: "all", dir: "/sub", search: "[", regex: true };
    const rows = browseRows({ ...settings, filter: "All" });
    const byName = browseOrder("name", false);
    const beforeRows = projectWalk(base, rows);
    const before = deriveView(beforeRows.value, byName);
    const afterRows = projectWalk(next, rows, beforeRows);
    const after = deriveView(afterRows.value, byName, before);
    const ordered = [...indexRange(after.value.ordered)];
    expect(ordered.map((r) => r.entry)).toEqual([a, b, duplicate]);
    expect([...indexRange(before.value.ordered)].map((r) => r.entry)).toEqual([a, b]);
    expect(browseRank(after.value, ordered[1])).toBe(1);
    const restarted = deriveView(projectWalk(appendWalk(newWalkSnapshot(), [{ ...b }]), rows).value, byName);
    expect(browseRank(restarted.value, ordered[1])).toBe(-1);
    const checked = new Set([rowKey(a), rowKey(b), rowKey(c)]);
    const keyed = deriveView(afterRows.value, browseKeys).value;
    for (const k of [keyed, null]) {
      expect(inspectBrowseSelection(after.value, k, checked)).toEqual({ count: 3, keys: new Set([rowKey(a), rowKey(b)]) });
      expect(exportBrowseSelection(after.value, k, checked)).toEqual([a, b, duplicate]);
    }
    // A sort change reuses the filtered rows (and the by-key index).
    const mtime = deriveView(afterRows.value, browseOrder("mtime", false), after);
    expect([...indexRange(mtime.value.ordered)].map((r) => r.entry)).toEqual([b, duplicate, a]);
    expect(deriveView(afterRows.value, browseKeys, { source: afterRows.value, derive: browseKeys, value: keyed }).value).toBe(keyed);
    const deletedRows = projectWalk(next, browseRows({ ...settings, filter: "Deleted", search: "B$" })).value;
    const deleted = deriveView(deletedRows, browseOrder("size", false)).value;
    expect(exportBrowseSelection(deleted, deriveView(deletedRows, browseKeys).value, checked)).toEqual([b, duplicate]);
    const focus = focusProjection(b.path);
    const focused = projectWalk(base, focus);
    expect(projectWalk(next, focus, focused).value).toBe(focused.value);
    expect(focused.value?.entry).toBe(b);
  });

  // Reference: the pre-index page sorted a filtered copy of every entry.
  const settings: BrowseFilter = { filter: "All", kind: "all", dir: "", search: "", regex: false };
  function streamed(entries: FsEntry[], sortKey: SortKey, asc: boolean, chunk: number) {
    const rows = browseRows(settings);
    const order = browseOrder(sortKey, asc);
    let snapshot: WalkSnapshot = newWalkSnapshot();
    let projected = projectWalk(snapshot, rows);
    let view = deriveView(projected.value, order);
    for (let i = 0; i < entries.length; i += chunk) {
      snapshot = appendWalk(snapshot, entries.slice(i, i + chunk));
      projected = projectWalk(snapshot, rows, projected);
      view = deriveView(projected.value, order, view);
    }
    return { rows: projected.value, view: view.value };
  }
  const many = (n: number) => Array.from({ length: n }, (_, i) => entry(`/d${i % 5}/f${(i * 37) % n}`, { mount: "m", size: (i * 13) % 17 }));

  it("streamed appends, bulk builds and sort changes all match a full sort", () => {
    const entries = many(600);
    for (const [sortKey, asc] of [["name", true], ["size", false], ["mtime", true]] as const) {
      const full = [...entries].map((e, i) => ({ e, i })).sort((x, y) => {
        const d = asc ? 1 : -1;
        const c = sortKey === "size" ? (x.e.size - y.e.size) * d
          : sortKey === "name" ? x.e.name.localeCompare(y.e.name) * d : 0;
        return c || x.i - y.i;
      }).map((x) => x.e);
      const incremental = streamed(entries, sortKey, asc, 7);
      expect([...indexRange(incremental.view.ordered)].map((r) => r.entry)).toEqual(full);
      const bulk = deriveView(incremental.rows, browseOrder(sortKey, asc)).value;
      expect([...indexRange(bulk.ordered)].map((r) => r.entry)).toEqual(full);
    }
  });

  // Count reads of each row's selection key: rank lookups read it O(log n)
  // times per checked key, an in-order scan once (twice if selected).
  function countKeyReads(rows: Iterable<BrowseRow>) {
    const reads = { n: 0 };
    for (const r of rows) {
      const key = r.key;
      Object.defineProperty(r, "key", { get: () => { reads.n++; return key; } });
    }
    return reads;
  }

  it("a dense selection is inspected and exported by one linear scan, a small one by rank lookups", () => {
    const n = 2048;
    const entries = many(n);
    const { rows, view } = streamed(entries, "size", true, 64);
    const keyed = deriveView(rows, browseKeys).value;
    const all = [...indexRange(view.ordered)];
    const reads = countKeyReads(all);
    // Every other row: far past the point where lookups pay off.
    const dense = new Set(all.filter((_, i) => i % 2 === 0).map((r) => rowKey(r.entry)));
    dense.add("m|gone|/hidden");
    expect(denseSelection(dense.size, n)).toBe(true);
    const inspected = inspectBrowseSelection(view, keyed, dense);
    expect(reads.n).toBeLessThanOrEqual(n + dense.size);
    expect(inspected.count).toBe(n / 2);
    expect(inspected.keys.has("m|gone|/hidden")).toBe(false);
    expect(inspected.keys.size).toBe(n / 2);
    reads.n = 0;
    const exported = exportBrowseSelection(view, keyed, dense);
    expect(reads.n).toBe(n);
    expect(exported).toEqual(all.map((r) => r.entry).filter((e) => dense.has(rowKey(e))));
    // Already pruned: the same Set comes back, so React state does not churn.
    expect(inspectBrowseSelection(view, keyed, inspected.keys).keys).toBe(inspected.keys);

    const small = new Set([all[5], all[900], all[2000]].map((r) => rowKey(r.entry)));
    expect(denseSelection(small.size, n)).toBe(false);
    reads.n = 0;
    expect(inspectBrowseSelection(view, keyed, small)).toEqual({ count: 3, keys: small });
    expect(exportBrowseSelection(view, keyed, small)).toEqual([all[5], all[900], all[2000]].map((r) => r.entry));
    expect(reads.n).toBeLessThan(n / 4);
  });

  it("drops a picked detail row once a restart or another volume replaces its run", () => {
    const e = entry("/picked");
    const run = appendWalk(newWalkSnapshot(), [e]);
    const row = projectWalk(run, focusProjection("/picked")).value!;
    const pick = { generation: run.generation, row };
    expect(pickedRow(pick, appendWalk(run, [entry("/later")]))).toBe(row);
    const restart = appendWalk(newWalkSnapshot(), [e]);
    expect(pickedRow(pick, restart)).toBeNull();
    expect(pickedRow(null, run)).toBeNull();
  });
});
