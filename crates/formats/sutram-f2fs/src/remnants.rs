//! Remnant carving: sweep SIT-free segments for stale blocks — F2FS is
//! log-structured and never overwrites in place, so freed segments keep
//! the previous checkpoint's node blocks and dentry tables until garbage
//! collection reuses them. This is the F2FS analogue of NTFS's
//! `FILE`/`INDX` remnant scan and BTRFS's stale-COW-block scan.
//!
//! Two artefact classes are carved per free-segment block:
//!
//! * **Node blocks** — the 24-byte footer is self-describing
//!   (`nid`, `ino`, `cp_ver`). Inode nodes (`nid == ino`) yield deleted
//!   inode metadata; nodes whose nid is live elsewhere are *prior
//!   versions* superseded by a later checkpoint.
//! * **Dentry blocks** — a dead directory's name table: slot bitmap,
//!   hash, child nid and name survive deletion until the segment is
//!   rewritten. Both bitmap-live and bitmap-clear slots are reported
//!   (`live` flag) — in a free segment, everything is residue.
//!
//! Everything here is evidence, never mutation: no table is rewritten
//! and no segment is reallocated.

use std::io::Write;

use sutram_fs::{FsError, Result};

use crate::dentry;
use crate::fs::F2fsFs;
use crate::node::{self, NodeView};

/// What kind of stale block a remnant came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F2fsRemnantKind {
    /// Inode node block (`footer.nid == footer.ino`): a deleted inode's
    /// metadata — mode, size, times, flags.
    InodeNode,
    /// Non-inode node block (dnode/indirect): navigation residue, still
    /// evidence of where a deleted file's tree lived.
    OtherNode,
    /// Dentry block: a dead directory's slot table — name + child nid.
    Dentry,
}

/// One artefact carved from a free segment.
#[derive(Debug)]
pub struct F2fsRemnant {
    /// Absolute physical offset of the block.
    pub offset: u64,
    /// Segment and block index (block address in main area).
    pub segno: u64,
    pub blk: u64,
    pub kind: F2fsRemnantKind,
    /// Node nid (inode/dir blocks) — `None` for dentry remnants.
    pub nid: Option<u32>,
    /// Checkpoint version that wrote the node block.
    pub cp_ver: Option<u64>,
    /// `true` when the nid is live but at a *different* block — this
    /// block is a superseded prior version.
    pub prior_version: bool,
    /// The segment's last-checkpoint mtime (SIT), seconds.
    pub seg_mtime: u64,
    // -- dentry remnants ------------------------------------------------
    /// Dentry slot index within the block.
    pub slot: Option<u16>,
    /// Bitmap bit still set (in a dead segment this is residue-of-residue).
    pub dentry_live: bool,
    /// Name hash + child nid the dentry last pointed at.
    pub name: Option<String>,
    /// Child nid the dentry referenced.
    pub child_nid: Option<u32>,
    /// `F2FS_FT_*` type byte.
    pub file_type: Option<u8>,
    // -- inode-node remnants ---------------------------------------------
    pub size: Option<u64>,
    pub mode: Option<u16>,
    pub nlink: Option<u32>,
    /// (atime, ctime, mtime) seconds.
    pub times: Option<(u64, u64, u64)>,
    /// Inode flags word (encryption etc.).
    pub flags: Option<u32>,
}

/// Scan tallies.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemnantStats {
    /// SIT-free segments swept.
    pub free_segments: u64,
    /// Blocks read.
    pub blocks_scanned: u64,
    /// Blocks whose footer looked node-like.
    pub node_blocks: u64,
    /// Blocks that looked like dentry tables.
    pub dentry_blocks: u64,
    /// Remnants emitted.
    pub hits: u64,
    /// Read errors tolerated.
    pub io_errors: u64,
}

/// Inspect one free-segment block and emit whatever residue it holds.
fn scan_block(fs: &F2fsFs, blk: u64, segno: u64, seg_mtime: u64, bytes: &[u8],
              emit: &mut dyn FnMut(F2fsRemnant), stats: &mut RemnantStats) {
    let offset = fs.sb.blk_off(blk);
    if let Some(footer) =
        node::looks_like_node(bytes, fs.sb.max_nid(), fs.ckpt.checkpoint_ver)
    {
        stats.node_blocks += 1;
        let live_blk = fs.node_blk_for(footer.nid).ok().flatten().filter(|&b| b != 0);
        if live_blk == Some(blk as u32) {
            return; // SIT says free but NAT still maps here — inconsistent
        }
        let prior = live_blk.is_some();
        let base = |kind| F2fsRemnant {
            offset,
            segno,
            blk,
            kind,
            nid: Some(footer.nid),
            cp_ver: Some(footer.cp_ver),
            prior_version: prior,
            seg_mtime,
            slot: None,
            dentry_live: false,
            name: None,
            child_nid: None,
            file_type: None,
            size: None,
            mode: None,
            nlink: None,
            times: None,
            flags: None,
        };
        if footer.nid == footer.ino {
            if let Ok((_, _, NodeView::Inode(inode))) =
                fs.read_node_at(blk as u32, Some(footer.nid))
            {
                let mut r = base(F2fsRemnantKind::InodeNode);
                r.size = Some(inode.size);
                r.mode = Some(inode.mode);
                r.nlink = Some(inode.links);
                r.times = Some((inode.atime, inode.ctime, inode.mtime));
                r.flags = Some(inode.flags);
                stats.hits += 1;
                emit(r);
            } else {
                stats.hits += 1;
                emit(base(F2fsRemnantKind::InodeNode));
            }
        } else {
            stats.hits += 1;
            emit(base(F2fsRemnantKind::OtherNode));
        }
        return;
    }
    if !dentry::looks_like_dentry_block(bytes, fs.sb.max_nid()) {
        return;
    }
    let Ok((des, _)) =
        dentry::parse_dentries(bytes, 0, fs.sb.block_size as usize, fs.sb.max_nid())
    else {
        return;
    };
    stats.dentry_blocks += 1;
    for de in des {
        let name = String::from_utf8_lossy(&de.name).to_string();
        if name == "." || name == ".." {
            continue;
        }
        stats.hits += 1;
        emit(F2fsRemnant {
            offset: offset + de.rec_off,
            segno,
            blk,
            kind: F2fsRemnantKind::Dentry,
            nid: None,
            cp_ver: None,
            prior_version: false,
            seg_mtime,
            slot: Some(de.slot),
            dentry_live: de.live,
            name: Some(sutram_fs::util::sanitize_name(&name)),
            child_nid: Some(de.ino),
            file_type: Some(de.file_type),
            size: None,
            mode: None,
            nlink: None,
            times: None,
            flags: None,
        });
    }
}

/// Sweep every SIT-free segment's blocks for stale nodes and dentry
/// tables. One block per read — memory stays bounded regardless of how
/// much of the main area is free.
pub fn scan_remnants(fs: &F2fsFs, mut emit: impl FnMut(F2fsRemnant)) -> RemnantStats {
    let mut stats = RemnantStats::default();
    for seg in 0..fs.sb.segment_count_main as u64 {
        let (free, mtime) = match fs.sit_entry(seg) {
            Some(e) if e.is_free() => (true, e.mtime),
            _ => (false, 0),
        };
        if !free {
            continue;
        }
        stats.free_segments += 1;
        for b in 0..fs.sb.blks_per_seg {
            let blk = fs.sb.main_seg_blk(seg) + b;
            match fs.read_block(blk) {
                Ok(bytes) => {
                    stats.blocks_scanned += 1;
                    scan_block(fs, blk, seg, mtime, &bytes, &mut emit, &mut stats);
                }
                Err(_) => {
                    stats.io_errors += 1;
                    break; // truncated image — skip the rest of the segment
                }
            }
        }
    }
    stats
}

fn esc(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Render one remnant as a JSONL line.
pub fn to_jsonl(r: &F2fsRemnant) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"kind\":\"F2FS_");
    s.push_str(match r.kind {
        F2fsRemnantKind::InodeNode => "INODE",
        F2fsRemnantKind::OtherNode => "NODE",
        F2fsRemnantKind::Dentry => "DENTRY",
    });
    s.push_str("\",\"off\":");
    s.push_str(&r.offset.to_string());
    s.push_str(",\"seg\":");
    s.push_str(&r.segno.to_string());
    s.push_str(",\"blk\":");
    s.push_str(&r.blk.to_string());
    if let Some(nid) = r.nid {
        s.push_str(",\"nid\":");
        s.push_str(&nid.to_string());
    }
    if let Some(v) = r.cp_ver {
        s.push_str(&format!(",\"cp_ver\":{v}"));
    }
    if r.prior_version {
        s.push_str(",\"prior_version\":true");
    }
    if r.seg_mtime != 0 {
        s.push_str(",\"seg_mtime\":");
        s.push_str(&r.seg_mtime.to_string());
    }
    if let Some(name) = &r.name {
        s.push_str(",\"name\":");
        esc(name, &mut s);
    }
    if let Some(n) = r.child_nid {
        s.push_str(",\"child_nid\":");
        s.push_str(&n.to_string());
    }
    if let Some(t) = r.file_type {
        s.push_str(",\"ft\":");
        s.push_str(&t.to_string());
    }
    if r.kind == F2fsRemnantKind::Dentry {
        s.push_str(",\"bitmap_live\":");
        s.push_str(if r.dentry_live { "true" } else { "false" });
    }
    if let Some(v) = r.size {
        s.push_str(",\"size\":");
        s.push_str(&v.to_string());
    }
    if let Some(m) = r.mode {
        s.push_str(&format!(",\"mode\":\"{m:o}\""));
    }
    if let Some(n) = r.nlink {
        s.push_str(",\"nlink\":");
        s.push_str(&n.to_string());
    }
    if let Some((a, c, m)) = r.times {
        s.push_str(&format!(",\"atime\":{a},\"ctime\":{c},\"mtime\":{m}"));
    }
    if let Some(f) = r.flags {
        s.push_str(&format!(",\"flags\":\"{f:#x}\""));
    }
    s.push('}');
    s
}

/// Convenience: run the scan and stream JSONL to `w`.
pub fn scan_to_jsonl(fs: &F2fsFs, w: &mut dyn Write) -> Result<RemnantStats> {
    let mut werr: Option<String> = None;
    let stats = scan_remnants(fs, |r| {
        if werr.is_none() {
            if let Err(e) = writeln!(w, "{}", to_jsonl(&r)) {
                werr = Some(e.to_string());
            }
        }
    });
    if let Some(e) = werr {
        return Err(FsError::Io(std::io::Error::other(e)));
    }
    Ok(stats)
}
