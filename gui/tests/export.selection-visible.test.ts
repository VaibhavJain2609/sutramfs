import { describe, expect, it } from "vitest";
import { pruneSelection, rowKey, selectedVisible } from "@/lib/selection";
import { entry } from "./fixtures";

const all = ["/a.pdf", "/b.pdf", "/c.txt", "/d.txt"].map((p) => entry(p, { mount: "m1" }));
const pdfs = all.filter((e) => e.path.endsWith(".pdf"));

describe("bulk export selection (BUG-019)", () => {
  it("exports only rows that are checked and visible", () => {
    const checked = new Set(all.map(rowKey));
    expect(selectedVisible(pdfs, checked).map((e) => e.path)).toEqual(["/a.pdf", "/b.pdf"]);
  });
  it("re-validates the selection when the filter changes", () => {
    const checked = new Set(all.map(rowKey));
    const pruned = pruneSelection(checked, pdfs);
    expect([...pruned].sort()).toEqual(pdfs.map(rowKey).sort());
    // Widening the filter again does not resurrect dropped rows.
    expect(selectedVisible(all, pruned)).toHaveLength(2);
  });
  it("keeps state identity when nothing was dropped", () => {
    const checked = new Set(pdfs.map(rowKey));
    expect(pruneSelection(checked, all)).toBe(checked);
  });
  it("export count equals the visible selected row count", () => {
    const checked = new Set([rowKey(all[0]), rowKey(all[2])]);
    expect(selectedVisible(pdfs, checked)).toHaveLength(1);
  });
});
