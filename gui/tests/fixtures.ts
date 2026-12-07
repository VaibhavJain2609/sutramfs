import type { FsEntry, MountInfo, TimestampVal } from "@/lib/types";

const ts = (): TimestampVal => ({ has_value: false, unix_nanos: 0, raw_value: 0, raw_encoding: "", granularity_nanos: 0 });

export function entry(path: string, extra: Partial<FsEntry> = {}): FsEntry {
  return {
    path,
    name: path.split("/").pop() ?? path,
    entry_id: path.length,
    kind: "file",
    size: 1,
    disk_offset: 0,
    allocated_ranges: [],
    timestamps: { modified: ts(), accessed: ts(), created: ts(), changed: ts(), deleted: ts() },
    status: "live",
    recovery: "",
    recovered_bytes: 0,
    total_bytes: 0,
    meta: {},
    magic: { present: false, declared: "", detected: "", mismatch: false, severity: "info", reasons: [] },
    error: "",
    ...extra,
  };
}

export function mount(id: string, image: string, extra: Partial<MountInfo> = {}): MountInfo {
  return { id, parser: "ext4", fs_type: "ext4", expires_at_unix: 1000, image, offset: 0, length: 1, ...extra };
}
