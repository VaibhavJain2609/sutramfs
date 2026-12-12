//! Standalone remnant carving — NTFS `scan_remnants` parity.
//!
//! Every APFS object carries a Fletcher-64 checksum over its block, so
//! stale copies of metadata are *strongly* identifiable: sweep every
//! container block, verify the checksum, decode the `obj_hdr_t`, and
//! emit objects whose block is **not** part of the live object graph
//! (`ApfsFs::live_blocks`). Those are:
//!
//! * superseded COW versions — an object modified in transaction *n*
//!   leaves its *n-1* image intact until space reclamation;
//! * freed omap / B-tree nodes from prior checkpoints;
//! * stale `nx_superblock_t` / checkpoint-descriptor copies (the
//!   descriptor area is a ring buffer — old checkpoints persist);
//! * file-system record blocks (`FSTREE` leaf nodes) containing
//!   deleted jrec data.
//!
//! Each remnant reports `oid`, `xid`, object type/subtype, storage
//! class, and the absolute disk offset. Blocks that fail Fletcher-64 are
//! counted (`csum_failed`) but never emitted — corruption is evidence,
//! not a crash.
//!
//! Output mirrors the other carvers: push-style [`scan_remnants`] or
//! one JSON object per line via [`scan_to_jsonl`]. Read-only.

use std::io::Write;

use sutram_fs::Result;

use crate::fs::ApfsFs;
use crate::object::{oflags, otype, ObjHdr, Storage};

/// One checksum-verified object block outside the live object graph.
#[derive(Debug, Clone)]
pub struct ApfsRemnant {
    /// Physical block address.
    pub paddr: u64,
    /// Absolute byte offset (`paddr * block_size`).
    pub offset: u64,
    /// `o_oid`.
    pub oid: u64,
    /// `o_xid` — the transaction that wrote this copy.
    pub xid: u64,
    /// `o_type & OBJECT_TYPE_MASK` (NX_SUPERBLOCK, BTREE_NODE, OMAP, ...).
    pub type_code: u32,
    /// `o_subtype` (for btree nodes: the tree's object type).
    pub subtype: u32,
    /// `virtual` / `ephemeral` / `physical` storage class.
    pub storage: &'static str,
    /// `o_type & OBJECT_TYPE_FLAGS_MASK` (encrypted, noheader, ...).
    pub flags: u32,
    /// `true` when `o_xid > checkpoint_xid` — written *after* the mounted
    /// checkpoint (future or uncommitted data; still valid metadata).
    pub post_checkpoint: bool,
}

/// Aggregate run statistics.
#[derive(Debug, Default)]
pub struct RemnantStats {
    /// Container blocks examined.
    pub blocks_scanned: u64,
    /// Fletcher-64-valid object blocks found.
    pub valid_objects: u64,
    /// Valid objects that are part of the live graph (skipped).
    pub live_skipped: u64,
    /// Blocks that failed Fletcher-64 (corrupt or never-written).
    pub csum_failed: u64,
    /// Blocks too short / unreadable.
    pub unreadable: u64,
    /// Remnants emitted.
    pub hits: u64,
    /// Per-type counts for quick triage.
    pub nx_superblocks: u64,
    pub btree_nodes: u64,
    pub omaps: u64,
    pub checkpoint_maps: u64,
    pub fs_trees: u64,
    pub spacemans: u64,
    pub other_types: u64,
}

/// Scan every container block for checksum-valid objects that are not
/// reachable from the live mount. `on` is invoked once per remnant.
pub fn scan_remnants<F: FnMut(ApfsRemnant)>(fs: &ApfsFs, mut on: F) -> RemnantStats {
    let mut stats = RemnantStats::default();
    let bs = fs.nx.block_size as u64;
    // Hostile `nx_block_count` clamp: never scan past the source's end.
    let avail = fs.src.len() / bs.max(1);
    let blocks = fs.nx.block_count.min(avail);
    for paddr in 0..blocks {
        let off = paddr * bs;
        stats.blocks_scanned += 1;
        let block = match fs.src.read_slice(off, bs as usize) {
            Ok(b) if b.len() == bs as usize => b,
            Ok(_) | Err(_) => {
                stats.unreadable += 1;
                continue;
            }
        };
        let hdr = match ObjHdr::parse(&block, off, true) {
            Ok(h) => h,
            Err(_) => {
                stats.csum_failed += 1;
                continue;
            }
        };
        stats.valid_objects += 1;
        if fs.live_blocks.contains(&paddr) {
            stats.live_skipped += 1;
            continue;
        }
        stats.hits += 1;
        match hdr.type_code() {
            otype::NX_SUPERBLOCK => stats.nx_superblocks += 1,
            otype::BTREE | otype::BTREE_NODE | otype::FSTREE
            | otype::SNAPMETATREE => stats.btree_nodes += 1,
            otype::OMAP => stats.omaps += 1,
            otype::CHECKPOINT_MAP => stats.checkpoint_maps += 1,
            otype::FS => stats.fs_trees += 1,
            otype::SPACEMAN => stats.spacemans += 1,
            _ => stats.other_types += 1,
        }
        on(ApfsRemnant {
            paddr,
            offset: off,
            oid: hdr.oid,
            xid: hdr.xid,
            type_code: hdr.type_code(),
            subtype: hdr.osubtype,
            storage: match hdr.storage() {
                Storage::Virtual => "virtual",
                Storage::Ephemeral => "ephemeral",
                Storage::Physical => "physical",
            },
            flags: hdr.otype & !oflags::TYPE_MASK,
            post_checkpoint: hdr.xid > fs.checkpoint_xid,
        });
    }
    stats
}

fn type_name(t: u32) -> &'static str {
    match t {
        otype::NX_SUPERBLOCK => "NX_SUPERBLOCK",
        otype::BTREE => "BTREE",
        otype::BTREE_NODE => "BTREE_NODE",
        otype::SPACEMAN => "SPACEMAN",
        otype::OMAP => "OMAP",
        otype::CHECKPOINT_MAP => "CHECKPOINT_MAP",
        otype::FS => "FS",
        otype::FSTREE => "FSTREE",
        otype::SNAPMETATREE => "SNAPMETATREE",
        _ => "OBJECT",
    }
}

fn remnant_json(r: &ApfsRemnant) -> String {
    format!(
        concat!(
            r#"{{"kind":"APFS_OBJECT","type":"{}","type_code":{},"#,
            r#""subtype":{},"storage":"{}","flags":{},"oid":{},"#,
            r#""xid":{},"paddr":{},"offset":{},"post_checkpoint":{}}}"#
        ),
        type_name(r.type_code),
        r.type_code,
        r.subtype,
        r.storage,
        r.flags,
        r.oid,
        r.xid,
        r.paddr,
        r.offset,
        r.post_checkpoint,
    )
}

/// Scan and write one JSON object per remnant to `w` (JSONL).
pub fn scan_to_jsonl<W: Write + ?Sized>(fs: &ApfsFs, w: &mut W) -> Result<RemnantStats> {
    let mut out = Vec::new();
    let stats = scan_remnants(fs, |r| out.push(remnant_json(&r)));
    for line in out {
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    Ok(stats)
}
