//! Remnant carving: sweep *unallocated* clusters for orphaned file entry
//! sets — the residue of deleted directories whose clusters the
//! allocation bitmap has released.
//!
//! exFAT deletion is unusually forensic-friendly: freeing a file set just
//! clears bit 7 of each entry-type byte (`0x85 → 0x05`, `0xC0 → 0x40`,
//! `0x41 → 0x41`), leaving names, timestamps, extents *and* the stored
//! set checksum intact. Re-summing the set with the in-use bits restored
//! is therefore a strong validity test — this scanner emits only
//! checksum-verified hits, so random slack cannot produce false
//! positives.
//!
//! Everything here is evidence, never mutation.

use std::io::Write;

use sutram_fs::{FsError, RecoveryState, Result, Timestamps};
use sutram_io::ByteSource;

use crate::dirent::{self, CODE_FILE};
use crate::fs::ExFatFs;

/// A file entry set recovered from an unallocated cluster.
#[derive(Debug)]
pub struct ExFatRemnant {
    /// Absolute offset of the set's primary `0x85`/`0x05` entry.
    pub offset: u64,
    /// The unallocated cluster this remnant was found in.
    pub cluster: u32,
    /// Assembled UTF-16 name, when name secondaries survived.
    pub name: Option<String>,
    /// In-use bit clear on the primary → deleted entry set.
    pub deleted: bool,
    pub attr: u16,
    pub is_dir: bool,
    /// ValidDataLength (logical byte count).
    pub valid_len: u64,
    /// DataLength (allocated length, ≥ `valid_len`).
    pub data_len: u64,
    pub first_cluster: u32,
    /// `NoFatChain` — data is one contiguous extent.
    pub no_fat_chain: bool,
    /// Secondary entries declared vs. actually present.
    pub secondary_count: u8,
    pub secondaries_seen: usize,
    /// SetChecksum verified — always `Some(true)` for emitted remnants
    /// (with in-use bits restored for deleted sets).
    pub checksum_ok: Option<bool>,
    /// MAC timestamps with raw encodings preserved.
    pub timestamps: Timestamps,
    /// UTC offsets in minutes (create/modify/access).
    pub tz_minutes: [Option<i32>; 3],
    /// Recovery assessment for the entry's data extent(s).
    pub recovery: RecoveryState,
    /// Surviving byte extents (unallocated clusters only).
    pub surviving_ranges: Vec<(u64, u64)>,
    /// Forensic notes.
    pub notes: Vec<String>,
}

/// Scan tallies.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemnantStats {
    /// Unallocated clusters read.
    pub clusters_scanned: u64,
    /// Checksum-verified entry sets emitted.
    pub hits: u64,
    /// Candidate `0x85`/`0x05` slots that failed checksum verification.
    pub rejected: u64,
    /// Clusters skipped on read error.
    pub errors: u64,
}

/// Cheap sanity gate before running the full set parse: plausible
/// secondary count and attribute bits. Keeps random `0x05`/`0x85` bytes
/// from even attempting a checksum.
fn plausible_primary(s: &[u8]) -> bool {
    // secondary_count: 1..=18 covers any real file (255 is the format
    // ceiling; >18 is a file with >16 name parts — not produced by real
    // implementations and a magnet for false positives).
    let sc = s[1];
    if sc == 0 || sc > 18 {
        return false;
    }
    // Only attribute bits 0..5 are defined.
    sutram_io::le::u16(s, 4).unwrap_or(0) & !0x3F == 0
}

/// Scan one unallocated cluster's bytes for entry sets.
fn scan_cluster(
    fs: &ExFatFs,
    cluster: u32,
    data: &[u8],
    base_off: u64,
    emit: &mut dyn FnMut(ExFatRemnant),
    stats: &mut RemnantStats,
) {
    for (i, slot) in data.chunks_exact(32).enumerate() {
        let t = slot[0];
        if dirent::code(t) != CODE_FILE || !plausible_primary(slot) {
            continue;
        }
        // Entry sets never span clusters (per spec) — parse within this
        // cluster's bytes only.
        let Ok((set, _consumed)) = dirent::parse_file_set(&data[i * 32..], 0) else {
            stats.rejected += 1;
            continue;
        };
        if set.checksum_ok != Some(true) || !set.has_stream {
            stats.rejected += 1;
            continue;
        }
        let (recovery, ranges, notes) = fs.recovery_for(
            set.first_cluster,
            set.valid_len,
            set.data_len,
            set.no_fat_chain,
        );
        let is_dir = set.is_dir();
        stats.hits += 1;
        emit(ExFatRemnant {
            offset: base_off + (i * 32) as u64,
            cluster,
            name: set.name,
            deleted: set.deleted,
            attr: set.attr,
            is_dir,
            valid_len: set.valid_len,
            data_len: set.data_len,
            first_cluster: set.first_cluster,
            no_fat_chain: set.no_fat_chain,
            secondary_count: set.secondary_count,
            secondaries_seen: set.secondaries_seen,
            checksum_ok: set.checksum_ok,
            timestamps: set.timestamps,
            tz_minutes: set.tz_minutes,
            recovery,
            surviving_ranges: ranges,
            notes,
        });
    }
}

/// Sweep every cluster the allocation bitmap (or FAT, when no bitmap
/// exists) marks free for orphaned file entry sets. Streaming per
/// cluster — memory bounded by one cluster of directory bytes.
pub fn scan_remnants(fs: &ExFatFs, mut emit: impl FnMut(ExFatRemnant)) -> RemnantStats {
    let mut stats = RemnantStats::default();
    for c in 2..fs.bs.cluster_count as u32 + 2 {
        if !fs.valid_cluster(c) || fs.allocated(c) || fs.live.contains_key(&c) {
            continue;
        }
        let Some((off, len)) = fs.cluster_range(c) else {
            continue;
        };
        let Ok(data) = fs.src.read_slice(off, len as usize) else {
            stats.errors += 1;
            continue;
        };
        stats.clusters_scanned += 1;
        scan_cluster(fs, c, &data, off, &mut emit, &mut stats);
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

fn recovery_name(r: &RecoveryState) -> &'static str {
    match r {
        RecoveryState::Intact => "intact",
        RecoveryState::PartiallyOverwritten { .. } => "partial",
        RecoveryState::Unrecoverable => "unrecoverable",
        RecoveryState::Unknown => "unknown",
    }
}

/// Render one remnant as a JSONL line — same interchange role as
/// `sutram_ntfs::remnants::to_jsonl`.
pub fn to_jsonl(r: &ExFatRemnant) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"kind\":\"EXFAT_ENTRY_SET\",\"off\":");
    s.push_str(&r.offset.to_string());
    s.push_str(",\"cluster\":");
    s.push_str(&r.cluster.to_string());
    s.push_str(",\"name\":");
    match &r.name {
        Some(n) => esc(n, &mut s),
        None => s.push_str("null"),
    }
    s.push_str(",\"deleted\":");
    s.push_str(if r.deleted { "true" } else { "false" });
    s.push_str(",\"is_dir\":");
    s.push_str(if r.is_dir { "true" } else { "false" });
    s.push_str(",\"attr\":");
    s.push_str(&r.attr.to_string());
    s.push_str(",\"valid_len\":");
    s.push_str(&r.valid_len.to_string());
    s.push_str(",\"data_len\":");
    s.push_str(&r.data_len.to_string());
    s.push_str(",\"first_cluster\":");
    s.push_str(&r.first_cluster.to_string());
    s.push_str(",\"no_fat_chain\":");
    s.push_str(if r.no_fat_chain { "true" } else { "false" });
    s.push_str(",\"recovery\":");
    esc(recovery_name(&r.recovery), &mut s);
    if let RecoveryState::PartiallyOverwritten {
        recovered_bytes,
        total_bytes,
    } = r.recovery
    {
        s.push_str(",\"recovered\":");
        s.push_str(&recovered_bytes.to_string());
        s.push_str(",\"total\":");
        s.push_str(&total_bytes.to_string());
    }
    if !r.surviving_ranges.is_empty() {
        s.push_str(",\"ranges\":[");
        for (i, (off, len)) in r.surviving_ranges.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('[');
            s.push_str(&off.to_string());
            s.push(',');
            s.push_str(&len.to_string());
            s.push(']');
        }
        s.push(']');
    }
    if let Some(v) = r.timestamps.modified.as_ref().and_then(|t| t.value) {
        s.push_str(",\"mtime\":");
        s.push_str(&v.to_string());
    }
    s.push('}');
    s
}

/// Convenience: run the scan and stream JSONL to `w`.
pub fn scan_to_jsonl(fs: &ExFatFs, w: &mut dyn Write) -> Result<RemnantStats> {
    let mut werr: Option<String> = None;
    let stats = scan_remnants(fs, |r| {
        if werr.is_none() {
            if let Err(e) = writeln!(w, "{}", to_jsonl(&r)) {
                werr = Some(e.to_string());
            }
        }
    });
    if let Some(e) = werr {
        return Err(FsError::Io(std::io::Error::new(std::io::ErrorKind::Other, e)));
    }
    Ok(stats)
}
