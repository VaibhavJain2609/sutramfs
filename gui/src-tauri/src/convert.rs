//! prost messages -> the plain-JSON shapes the UI consumes.
//!
//! Mirrors gui/lib/convert.ts field for field so lib/types.ts stays the single
//! description of the wire format for both the web and desktop builds.

use serde_json::{json, Value};

use crate::pb;

fn ts(v: Option<&pb::TimestampProto>) -> Value {
    let d = pb::TimestampProto::default();
    let v = v.unwrap_or(&d);
    json!({
        "has_value": v.has_value,
        "unix_nanos": v.unix_nanos,
        "raw_value": v.raw_value,
        "raw_encoding": v.raw_encoding,
        "granularity_nanos": v.granularity_nanos,
    })
}

fn timestamps(v: Option<&pb::TimestampsProto>) -> Value {
    let d = pb::TimestampsProto::default();
    let v = v.unwrap_or(&d);
    json!({
        "modified": ts(v.modified.as_ref()),
        "accessed": ts(v.accessed.as_ref()),
        "created": ts(v.created.as_ref()),
        "changed": ts(v.changed.as_ref()),
        "deleted": ts(v.deleted.as_ref()),
    })
}

pub fn entry(e: &pb::FsEntryProto) -> Value {
    let m = e.magic.clone().unwrap_or_default();
    json!({
        "path": e.path,
        "name": e.name,
        "entry_id": e.entry_id,
        // Build the selector before JSON crosses into JavaScript (u64 may round).
        "entry_ref": format!("entry:{}:{}:{}", e.entry_id, e.disk_offset, e.status),
        "kind": if e.kind.is_empty() { "other" } else { e.kind.as_str() },
        "size": e.size,
        "disk_offset": e.disk_offset,
        "allocated_ranges": e.allocated_ranges.iter()
            .map(|r| json!({ "offset": r.offset, "len": r.len }))
            .collect::<Vec<_>>(),
        "timestamps": timestamps(e.timestamps.as_ref()),
        "status": e.status,
        "recovery": e.recovery,
        "recovered_bytes": e.recovered_bytes,
        "total_bytes": e.total_bytes,
        "meta": e.meta,
        "magic": {
            "present": m.present,
            "declared": m.declared,
            "detected": m.detected,
            "mismatch": m.mismatch,
            "severity": if m.severity.is_empty() { "info".to_string() } else { m.severity },
            "reasons": m.reasons,
        },
        "error": e.error,
    })
}

pub fn info(i: &pb::FsInfoProto) -> Value {
    json!({
        "fs_type": i.fs_type,
        "label": i.label,
        "uuid": i.uuid,
        "block_size": i.block_size,
        "total_blocks": i.total_blocks,
        "free_blocks": if i.has_free_blocks { json!(i.free_blocks) } else { Value::Null },
        "total_nodes": if i.has_total_nodes { json!(i.total_nodes) } else { Value::Null },
        "fs_meta": i.fs_meta,
    })
}

pub fn mount(h: &pb::MountHandle) -> Value {
    json!({
        "id": h.id,
        "parser": h.parser,
        "fs_type": h.fs_type,
        "expires_at_unix": h.expires_at_unix,
    })
}
