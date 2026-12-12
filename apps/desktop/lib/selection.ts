// Row selection for bulk export on the Files page. Exports act only on rows
// that are both checked and pass the current filter/search/folder, so a file
// the examiner filtered out never lands in an export or its manifest.

import type { FsEntry } from "./types";

export function rowKey(e: FsEntry): string {
  // entry_ref keeps two records that share a rounded ID and a path apart.
  return `${e.mount}|${e.entry_ref ?? e.entry_id}|${e.path}`;
}

/** Entries to export: checked AND currently shown by the filter, in view order. */
export function selectedVisible(filtered: FsEntry[], checked: ReadonlySet<string>): FsEntry[] {
  if (!checked.size) return [];
  return filtered.filter((e) => checked.has(rowKey(e)));
}

/**
 * Re-validate a selection after the filter changed: keep only keys of rows
 * that are still shown. Returns `checked` itself when nothing was dropped so
 * React state does not churn.
 */
export function pruneSelection(checked: Set<string>, filtered: FsEntry[]): Set<string> {
  if (!checked.size) return checked;
  const shown = new Set(filtered.map(rowKey));
  let dropped = false;
  const next = new Set<string>();
  for (const k of checked) {
    if (shown.has(k)) next.add(k);
    else dropped = true;
  }
  return dropped ? next : checked;
}
