//! Standalone remnant carving — NTFS `scan_remnants` parity.
//!
//! HFS+ keeps three residue sources, all computed against the live
//! allocation-block map by [`crate::Walk`]:
//!
//! * **Leaf free space** — bytes past the last record in every live
//!   catalog leaf; deleted-file records linger until compaction.
//! * **Dead B-tree nodes** — node indexes the catalog file holds but the
//!   leaf chain no longer reaches (freed by compaction); whole records
//!   plus their own free space are re-scanned.
//! * **Orphaned extents-overflow records** — `extents_<cnid>` records
//!   whose CNID no longer exists in the catalog.
//!
//! Stale copies of live records are deduplicated against `live_keys`, so
//! everything emitted is genuinely dead metadata. Each remnant carries
//! the surviving allocation-block ranges (`allocated_ranges`) and a
//! [`RecoveryState`] verdict.
//!
//! Output mirrors the NTFS/exFAT carvers: one JSON object per line via
//! [`scan_to_jsonl`], or push-style callbacks via [`scan_remnants`].
//! Read-only; never replays or writes.

use std::io::Write;

use sutram_fs::{EntryKind, FileSystem, FsEntryStatus, RecoveryState, Result};

use crate::fs::HfsFs;

/// What produced the remnant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsRemnantKind {
    /// Catalog record carved from a live leaf's free-space tail.
    LeafFreeSpace,
    /// Catalog record from a dead B-tree node (freed by compaction).
    DeadNode,
    /// Catalog record from a dead node's own free-space tail.
    DeadNodeFreeSpace,
    /// Extents-overflow record for a CNID with no catalog entry.
    OrphanExtents,
    /// Other deleted entry surfaced by the walk (name index residue).
    Other,
}

/// One carved remnant with provenance and recovery assessment.
#[derive(Debug, Clone)]
pub struct HfsRemnant {
    /// Reconstructed path (parent may be `/$DELETED` when unknown).
    pub path: String,
    pub name: String,
    /// Catalog node ID (`entry_id`); 0 when the residue record's own
    /// cnid field could not be recovered.
    pub cnid: u64,
    pub kind: HfsRemnantKind,
    /// `File`, `Directory`, or `Other` (orphan extents).
    pub is_dir: bool,
    /// Logical size for files; allocation size for orphan extents.
    pub size: u64,
    /// Absolute disk offset of the record bytes.
    pub offset: u64,
    /// Surviving absolute extents — `(offset, len)` pairs.
    pub surviving_ranges: Vec<(u64, u64)>,
    /// Recovery verdict derived from the live allocation map.
    pub recovery: RecoveryState,
    /// Extra provenance (`residue`/`orphan`/`recovery_note_*` keys
    /// flatten into JSONL meta).
    pub meta: Vec<(String, String)>,
}

/// Aggregate run statistics.
#[derive(Debug, Default)]
pub struct RemnantStats {
    /// Walk items examined (live + dead + errors).
    pub items: u64,
    /// Remnant records emitted.
    pub hits: u64,
    /// Per-kind breakdown: `(leaf, dead_node, dead_node_fs, orphan_ext, other)`.
    pub leaf_free_space: u64,
    pub dead_node: u64,
    pub dead_node_free_space: u64,
    pub orphan_extents: u64,
    pub other: u64,
    /// Walk errors seen while scanning (corrupt nodes etc.).
    pub errors: u64,
}

/// Scan the mounted filesystem for remnants, invoking `on` per find.
///
/// Drives the standard walk — which already deduplicates residue against
/// live records and assesses recovery — and surfaces only the dead
/// entries as structured remnants.
pub fn scan_remnants<F: FnMut(HfsRemnant)>(fs: &HfsFs, mut on: F) -> RemnantStats {
    let mut stats = RemnantStats::default();
    for item in FileSystem::walk(fs) {
        stats.items += 1;
        let e = match item {
            Ok(e) => e,
            Err(_) => {
                stats.errors += 1;
                continue;
            }
        };
        if !matches!(e.status, FsEntryStatus::Deleted { .. }) {
            continue;
        }
        let kind = if e.meta.contains_key("orphan") {
            HfsRemnantKind::OrphanExtents
        } else {
            match e.meta.get("residue").map(String::as_str) {
                Some("leaf_free_space") => HfsRemnantKind::LeafFreeSpace,
                Some("dead_node") => HfsRemnantKind::DeadNode,
                Some("dead_node_free_space") => HfsRemnantKind::DeadNodeFreeSpace,
                Some(_) => HfsRemnantKind::Other,
                None => continue, // deleted-but-catalogued isn't residue
            }
        };
        match kind {
            HfsRemnantKind::LeafFreeSpace => stats.leaf_free_space += 1,
            HfsRemnantKind::DeadNode => stats.dead_node += 1,
            HfsRemnantKind::DeadNodeFreeSpace => stats.dead_node_free_space += 1,
            HfsRemnantKind::OrphanExtents => stats.orphan_extents += 1,
            HfsRemnantKind::Other => stats.other += 1,
        }
        stats.hits += 1;
        let recovery = match e.status {
            FsEntryStatus::Deleted { recovery } => recovery,
            FsEntryStatus::Live => RecoveryState::Unknown,
        };
        on(HfsRemnant {
            path: e.path,
            name: e.name,
            cnid: e.entry_id,
            kind,
            is_dir: e.kind == EntryKind::Directory,
            size: e.size,
            offset: e.disk_offset,
            surviving_ranges: e.allocated_ranges,
            recovery,
            meta: e
                .meta
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        });
    }
    stats
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c < ' ' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn recovery_json(r: &RecoveryState) -> String {
    match r {
        RecoveryState::Intact => r#"{"state":"Intact"}"#.into(),
        RecoveryState::PartiallyOverwritten {
            recovered_bytes,
            total_bytes,
        } => format!(
            r#"{{"state":"PartiallyOverwritten","recovered_bytes":{recovered_bytes},"total_bytes":{total_bytes}}}"#
        ),
        RecoveryState::Unrecoverable => r#"{"state":"Unrecoverable"}"#.into(),
        RecoveryState::Unknown => r#"{"state":"Unknown"}"#.into(),
    }
}

fn remnant_json(r: &HfsRemnant) -> String {
    let kind = match r.kind {
        HfsRemnantKind::LeafFreeSpace => "HFS_LEAF_FREE_SPACE",
        HfsRemnantKind::DeadNode => "HFS_DEAD_NODE",
        HfsRemnantKind::DeadNodeFreeSpace => "HFS_DEAD_NODE_FREE_SPACE",
        HfsRemnantKind::OrphanExtents => "HFS_ORPHAN_EXTENTS",
        HfsRemnantKind::Other => "HFS_RESIDUE",
    };
    let mut o = format!(
        r#"{{"kind":"{kind}","name":"{}","path":"{}","cnid":{},"is_dir":{},"size":{},"offset":{},"recovery":{},"ranges":["#,
        esc(&r.name),
        esc(&r.path),
        r.cnid,
        r.is_dir,
        r.size,
        r.offset,
        recovery_json(&r.recovery),
    );
    for (i, (off, len)) in r.surviving_ranges.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!(r#"{{"offset":{off},"len":{len}}}"#));
    }
    o.push_str(r#"],"meta":{"#);
    for (i, (k, v)) in r.meta.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!(r#""{}":"{}""#, esc(k), esc(v)));
    }
    o.push_str("}}");
    o
}

/// Scan and write one JSON object per remnant to `w` (JSONL).
pub fn scan_to_jsonl<W: Write + ?Sized>(fs: &HfsFs, w: &mut W) -> Result<RemnantStats> {
    let mut out = Vec::new();
    let stats = scan_remnants(fs, |r| {
        out.push(remnant_json(&r));
    });
    for line in out {
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    Ok(stats)
}
