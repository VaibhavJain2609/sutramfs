// Display helpers for `sutramfs remnants` JSONL records, whose shape differs
// per filesystem (NTFS FILE/INDX, FAT dirents, btrfs items, APFS objects…).

import type { RemnantRecord } from "./types";

function str(v: unknown): string | undefined {
  return typeof v === "string" && v ? v : undefined;
}

function num(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v && Number.isFinite(Number(v))) return Number(v);
  return undefined;
}

export function remnantKind(r: RemnantRecord): string {
  return str(r.kind) ?? str(r.record_type) ?? "RECORD";
}

export function remnantOffset(r: RemnantRecord): number | undefined {
  return num(r.off) ?? num(r.offset) ?? num(r.disk_offset);
}

function firstName(list: unknown): string | undefined {
  if (!Array.isArray(list) || !list.length) return undefined;
  const f = list[0] as Record<string, unknown>;
  return str(f?.name);
}

export function remnantName(r: RemnantRecord): string {
  return (
    str(r.path) ??
    str(r.name) ??
    firstName(r.names) ??
    firstName(r.entries) ??
    `${remnantKind(r).toLowerCase()} record`
  );
}

export function remnantDetail(r: RemnantRecord): string {
  const parts: string[] = [];
  if (Array.isArray(r.entries)) parts.push(`${r.entries.length} names`);
  if (Array.isArray(r.names) && r.names.length > 1) parts.push(`${r.names.length} names`);
  const size = num(r.size) ?? num(r.real);
  if (size !== undefined) parts.push(`${size.toLocaleString("en-US")} bytes`);
  if (r.is_dir === true) parts.push("folder");
  if (r.in_use === false) parts.push("not in use");
  return parts.join(" · ");
}
