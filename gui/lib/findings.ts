// Derivations from real walk data: entry state, disguised-file and
// altered-timestamp findings, recoverability, carve groupings.

import { dirname } from "./format";
import type { FsEntry } from "./types";

export type EntryState = "Live" | "Deleted" | "Orphan" | "Remnant";

export const STATE_STYLE: Record<EntryState, { color: string; bg: string }> = {
  Live: { color: "var(--color-live)", bg: "var(--color-live-bg)" },
  Deleted: { color: "var(--color-deleted)", bg: "var(--color-deleted-bg)" },
  Orphan: { color: "var(--color-orphan)", bg: "var(--color-orphan-bg)" },
  Remnant: { color: "var(--color-carved)", bg: "var(--color-carved-bg)" },
};

/** An image can contain any display name; only the parser can attest orphan provenance. */
export function isOrphan(e: FsEntry): boolean {
  return e.meta.orphan === "true";
}

/** Records with a generated recovery location rather than an on-disk folder. */
export function hasSyntheticRecoveryPath(e: FsEntry): boolean {
  return e.meta.synthetic_path === "true";
}

/** Folder column for recovered rows: the on-disk folder, or why there is none. */
export function recoveryLocation(e: FsEntry): string {
  if (!hasSyntheticRecoveryPath(e)) return dirname(e.path);
  return isOrphan(e) ? "$ORPHANED (parent lost)" : "(recovered — location unknown)";
}

/** Entries recovered from slack/INDX residue rather than a live record. */
export function isRemnant(e: FsEntry): boolean {
  return e.meta.deleted_marker === "indx_residue" || /residue|slack|remnant|carv/i.test(e.meta.source ?? "");
}

export function entryState(e: FsEntry): EntryState {
  if (isRemnant(e)) return "Remnant";
  if (isOrphan(e)) return "Orphan";
  if (e.status === "deleted") return "Deleted";
  return "Live";
}

export function isGone(e: FsEntry): boolean {
  return entryState(e) !== "Live";
}

export function isDisguised(e: FsEntry): boolean {
  return e.magic.present && e.magic.mismatch;
}

/** NTFS sets `timestomp_suspect` when a $STANDARD_INFORMATION time precedes its $FILE_NAME twin. */
export function isStomped(e: FsEntry): boolean {
  return !!e.meta.timestomp_suspect;
}

/** True when the walk carries $SI/$FN pairs (NTFS), i.e. timestomp detection is possible. */
export function hasSiFn(e: FsEntry): boolean {
  return "si_created" in e.meta || "fn_created" in e.meta;
}

function nanos(v: string | undefined): number {
  if (!v) return 0;
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export interface SiFn {
  si: { created: number; modified: number; changed: number; accessed: number };
  fn: { created: number; modified: number; changed: number; accessed: number };
  suspect: string[];
}

export function siFn(e: FsEntry): SiFn | null {
  if (!hasSiFn(e)) return null;
  const m = e.meta;
  return {
    si: {
      created: nanos(m.si_created),
      modified: nanos(m.si_modified),
      changed: nanos(m.si_mft_changed),
      accessed: nanos(m.si_accessed),
    },
    fn: {
      created: nanos(m.fn_created),
      modified: nanos(m.fn_modified),
      changed: nanos(m.fn_mft_changed),
      accessed: nanos(m.fn_accessed),
    },
    suspect: (m.timestomp_suspect ?? "").split(",").filter(Boolean),
  };
}

/** Recoverable fraction 0..100 for a deleted entry, or null when unknown. */
export function recoverPct(e: FsEntry): number | null {
  if (e.recovery === "intact") return 100;
  if (e.recovery === "unrecoverable") return 0;
  if (e.total_bytes > 0) return Math.round((e.recovered_bytes / e.total_bytes) * 100);
  if (e.recovery === "partially_overwritten") return null;
  return null;
}

export function recoverLabel(e: FsEntry): string {
  if (entryState(e) === "Live") return "allocated";
  // A named orphan can still sit in a known folder; only a generated location means the parent is lost.
  if (isOrphan(e) && hasSyntheticRecoveryPath(e)) return "parent folder lost";
  switch (e.recovery) {
    case "intact":
      return "fully recoverable";
    case "partially_overwritten": {
      const p = recoverPct(e);
      return p !== null ? `${p}% recoverable` : "partly overwritten";
    }
    case "unrecoverable":
      return "content overwritten";
    default:
      return "recoverability unknown";
  }
}

export type RecoveryBucket = "Intact" | "Partial" | "Lost" | "Unknown";

export function recoveryBucket(e: FsEntry): RecoveryBucket {
  if (e.recovery === "intact") return "Intact";
  if (e.recovery === "partially_overwritten") return "Partial";
  if (e.recovery === "unrecoverable") return "Lost";
  return "Unknown";
}

export function disguiseWhy(e: FsEntry): string {
  const m = e.magic;
  const declared = m.declared || "its extension";
  const detected = m.detected || "something else";
  const base = `Named as ${declared}, but its content is ${detected}.`;
  return m.reasons.length ? `${base} ${m.reasons.join(" ")}` : base;
}

export interface Findings {
  total: number;
  files: number;
  live: number;
  deleted: number;
  orphan: number;
  remnant: number;
  intact: number;
  partial: number;
  lost: number;
  disguised: number;
  stomped: number;
  siFnAvailable: boolean;
  errors: number;
}

const EMPTY_FINDINGS: Readonly<Findings> = {
  total: 0, files: 0, live: 0, deleted: 0, orphan: 0, remnant: 0,
  intact: 0, partial: 0, lost: 0, disguised: 0, stomped: 0, siFnAvailable: false, errors: 0,
};

/** Fold only new entries into a fresh summary; earlier revisions stay unchanged. */
export function summarize(entries: readonly FsEntry[], previous = EMPTY_FINDINGS): Findings {
  const f: Findings = { ...previous, total: previous.total + entries.length };
  for (const e of entries) {
    if (e.error) {
      f.errors++;
      continue;
    }
    if (e.kind === "file") f.files++;
    const s = entryState(e);
    if (s === "Live") f.live++;
    else if (s === "Orphan") f.orphan++;
    else if (s === "Remnant") f.remnant++;
    else f.deleted++;
    if (s !== "Live") {
      const b = recoveryBucket(e);
      if (b === "Intact") f.intact++;
      else if (b === "Partial") f.partial++;
      else if (b === "Lost") f.lost++;
    }
    if (isDisguised(e)) f.disguised++;
    if (isStomped(e)) f.stomped++;
    if (!f.siFnAvailable && hasSiFn(e)) f.siFnAvailable = true;
  }
  return f;
}

// ---- carving ----------------------------------------------------------------

export type CarveGroup = "Images" | "Documents" | "Archives" | "Programs" | "Media" | "Records" | "Other";

export const CARVE_STYLE: Record<CarveGroup, { bg: string; ink: string }> = {
  Images: { bg: "var(--color-carved-bg)", ink: "var(--color-carved)" },
  Documents: { bg: "var(--color-success-bg)", ink: "var(--color-success)" },
  Archives: { bg: "var(--color-orphan-bg)", ink: "var(--color-orphan)" },
  Programs: { bg: "var(--color-mismatch-bg)", ink: "var(--color-mismatch)" },
  Media: { bg: "var(--color-deleted-bg)", ink: "var(--color-deleted)" },
  Records: { bg: "var(--color-subtle)", ink: "var(--color-ink-2)" },
  Other: { bg: "var(--color-subtle)", ink: "var(--color-ink-2)" },
};

export function carveGroup(kind: string): CarveGroup {
  const k = kind.toLowerCase();
  if (/jpe?g|png|gif|bmp|tiff?|webp|heic|heif|ico|psd|svg|raw|cr2|nef|dng/.test(k)) return "Images";
  if (/pdf|docx?|xlsx?|pptx?|od[tsp]|rtf|postscript|text|html|xml|json|csv|sqlite|eml|vcf/.test(k)) return "Documents";
  if (/zip|rar|7z|gzip|gz|bzip|bz2|xz|tar|cab|lz|zst|iso|dmg|apk|jar/.test(k)) return "Archives";
  if (/^pe$|elf|mach|wasm|class|dex|script|lnk|dyld|exe|dll/.test(k)) return "Programs";
  if (/mp[34]|wav|avi|mov|mkv|flac|ogg|webm|m4a|aac|midi/.test(k)) return "Media";
  return "Other";
}

/** Short tile label for a carve kind, e.g. "Jpeg" -> "JPEG". */
export function carveExt(kind: string): string {
  const k = kind.replace(/[^A-Za-z0-9]/g, "");
  return (k.length > 5 ? k.slice(0, 5) : k).toUpperCase() || "BIN";
}
