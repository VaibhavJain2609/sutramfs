"use client";

import { csvCell, saveBlob } from "./download";
import { entryState, isDisguised, isStomped } from "./findings";
import type { FsEntry } from "./types";

export type ListFormat = "csv" | "json" | "bodyfile";

function iso(t: { has_value: boolean; unix_nanos: number }) {
  return t.has_value ? new Date(t.unix_nanos / 1e6).toISOString() : "";
}

/**
 * Bodyfile field escaping. In-image names are attacker-controlled: a `|` or
 * newline would forge extra fields/records in mactime/plaso. Like TSK's
 * `tsk_print_sanitized`, control characters (C0, DEL, C1, line/paragraph
 * separators and bidi overrides) become `^`; `\` and `|` are backslash-escaped.
 */
export function bodyfileField(s: string): string {
  return s
    .replace(/[\\|]/g, (c) => `\\${c}`)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, "^");
}

/** Export walked entries as CSV, JSON, or a TSK-style bodyfile. */
export function exportEntries(entries: FsEntry[], fmt: ListFormat, stem = "sutram-files") {
  if (fmt === "json") {
    saveBlob(`${stem}.json`, JSON.stringify(entries, null, 2), "application/json");
    return;
  }
  if (fmt === "csv") {
    const head =
      "volume,path,kind,size,state,recovery,disguised,altered_timestamps,content,modified,created,accessed,changed,disk_offset\n";
    const rows = entries.map((e) =>
      [
        e.mount ?? "", e.path, e.kind, e.size, entryState(e), e.recovery,
        isDisguised(e) ? "yes" : "", isStomped(e) ? e.meta.timestomp_suspect : "",
        e.magic.detected, iso(e.timestamps.modified), iso(e.timestamps.created),
        iso(e.timestamps.accessed), iso(e.timestamps.changed), e.disk_offset,
      ].map(csvCell).join(","),
    );
    saveBlob(`${stem}.csv`, head + rows.join("\n"), "text/csv");
    return;
  }
  const sec = (t: { has_value: boolean; unix_nanos: number }) => (t.has_value ? Math.floor(t.unix_nanos / 1e9) : 0);
  const body = entries
    .map((e) => {
      const t = e.timestamps;
      return `0|${bodyfileField(e.path)}|${e.entry_id}|0|0|0|${e.size}|${sec(t.accessed)}|${sec(t.modified)}|${sec(t.changed)}|${sec(t.created)}`;
    })
    .join("\n");
  saveBlob(`${stem}.bodyfile`, body, "text/plain");
}
