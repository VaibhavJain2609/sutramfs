//! Remnant carving: sweep *free* clusters for orphaned directory-entry
//! sets — the residue of deleted directories whose cluster chains were
//! freed wholesale. This is the FAT analogue of NTFS's `FILE`/`INDX`
//! remnant scan: the live `walk()` already surfaces `0xE5` slots inside
//! live directories; this module recovers entries whose parent directory
//! itself is gone.
//!
//! A "hit" is a plausible dirent set inside an unallocated cluster:
//! zero or more LFN slots followed by one 8.3 entry whose name, attribute
//! bits, cluster pointer and DOS dates all pass sanity checks. LFN↔8.3
//! binding is verified via the LFN checksum exactly as the live walk
//! does — unverifiable fragments are reported, not trusted.
//!
//! Everything here is evidence, never mutation: FAT links are not
//! rebuilt and no cluster is reallocated.

use std::io::Write;

use sutram_fs::{FsError, RecoveryState, Result, Timestamps};
use sutram_io::ByteSource;

use crate::dirent::{self, DirEntry, LfnPart, Slot};
use crate::fs::FatFs;

/// A directory-entry set recovered from a free cluster.
#[derive(Debug)]
pub struct FatRemnant {
    /// Absolute offset of the entry set's first slot (first LFN part, or
    /// the 8.3 slot itself when no LFNs precede it).
    pub offset: u64,
    /// The free cluster this remnant was found in.
    pub cluster: u32,
    /// Best-effort name: checksum-verified LFN when available, else the
    /// 8.3 name (deleted entries show `_` for the destroyed first byte).
    pub name: String,
    /// Raw 8.3 rendering, always present.
    pub dos_name: String,
    /// Assembled LFN (even when its checksum did NOT verify — flagged).
    pub lfn: Option<String>,
    /// `Some(ok)` when LFN parts were present: did every part's checksum
    /// match the 8.3 name?
    pub lfn_checksum_ok: Option<bool>,
    /// At least one LFN part was itself `0xE5`-deleted (name partial).
    pub lfn_partial: bool,
    /// The 8.3 entry's first byte was `0xE5`.
    pub deleted_marker: bool,
    pub attr: u8,
    pub is_dir: bool,
    pub size: u64,
    /// First data cluster recorded by the entry.
    pub first_cluster: u32,
    /// DOS timestamps (raw encodings preserved).
    pub timestamps: Timestamps,
    /// Recovery assessment for the entry's data chain.
    pub recovery: RecoveryState,
    /// Surviving byte extents (free clusters only).
    pub surviving_ranges: Vec<(u64, u64)>,
    /// Forensic notes (chain truncation, reallocation, …).
    pub notes: Vec<String>,
}

/// Scan tallies.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemnantStats {
    /// Free clusters read.
    pub clusters_scanned: u64,
    /// Dirent sets emitted.
    pub hits: u64,
    /// Clusters skipped on FAT-read error.
    pub fat_errors: u64,
}

/// Plausibility filter for an 8.3 entry found in a free cluster —
/// random slack bytes must not produce remnant records.
fn plausible_dirent(e: &DirEntry, count_of_clusters: u64) -> bool {
    // Attribute high bits are reserved in the spec.
    if e.attr & 0xC0 != 0 || e.is_volume_label() {
        return false;
    }
    // Name bytes: 0x00/0xFF anywhere means padding/garbage, not a name.
    // (0x05 escaped lead and 0xE5 deleted-lead are legal in byte 0.)
    if e.raw_name.iter().any(|&b| b == 0x00 || b == 0xFF) {
        return false;
    }
    // Directories always record size 0.
    if e.is_dir() && e.size != 0 {
        return false;
    }
    // Cluster pointer must be 0 (no data) or inside the data region.
    if e.first_cluster == 1 || e.first_cluster as u64 > count_of_clusters + 1 {
        return false;
    }
    // At least one plausible DOS date: month 1–12, day 1–31. Deleted
    // entries keep their date fields; pure slack almost never does.
    let plausible_date = |d: u16| {
        d != 0 && ((d >> 5) & 0x0F) >= 1 && ((d >> 5) & 0x0F) <= 12 && (d & 0x1F) >= 1
    };
    plausible_date(e.wdate) || plausible_date(e.crt_date) || plausible_date(e.acc_date)
}

/// Plausibility for an LFN slot: seq 1..=20 (the 0x40 last-part flag is
/// masked off by the parser) and at least one non-terminator unit.
fn plausible_lfn(p: &LfnPart) -> bool {
    ((1..=20).contains(&p.seq) || p.deleted)
        && p.units.iter().any(|&u| u != 0 && u != 0xFFFF)
}

/// LFN checksum over the 11 raw 8.3 name bytes (same as the walk's).
fn lfn_checksum(raw: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in raw {
        sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b);
    }
    sum
}

/// Scan one free cluster's bytes for dirent sets, emitting remnants.
fn scan_cluster(
    fs: &FatFs,
    cluster: u32,
    data: &[u8],
    base_off: u64,
    emit: &mut dyn FnMut(FatRemnant),
    stats: &mut RemnantStats,
) {
    let mut lfn_parts: Vec<LfnPart> = Vec::new();
    let mut lfn_first_off = 0usize;
    let mut lfn_partial = false;
    for (i, chunk) in data.chunks_exact(32).enumerate() {
        let slot_off = i * 32;
        match dirent::parse_slot(chunk) {
            Slot::EndOfDir => {
                lfn_parts.clear();
                lfn_partial = false;
            }
            Slot::Lfn(p) => {
                if plausible_lfn(&p) {
                    if lfn_parts.is_empty() {
                        lfn_first_off = slot_off;
                    }
                    lfn_partial |= p.deleted;
                    lfn_parts.push(p);
                } else {
                    lfn_parts.clear();
                    lfn_partial = false;
                }
            }
            Slot::Entry(e) => {
                if plausible_dirent(&e, fs.bs.count_of_clusters) {
                    let first_slot = if lfn_parts.is_empty() {
                        slot_off
                    } else {
                        lfn_first_off
                    };
                    let dos_name = dirent::name83(&e);
                    if dos_name != "." && dos_name != ".." {
                        let expected = lfn_checksum(&e.raw_name);
                        let lfn_checksum_ok = (!lfn_parts.is_empty()).then(|| {
                            lfn_parts.iter().all(|p| {
                                p.checksum == expected && p.checksum == lfn_parts[0].checksum
                            })
                        });
                        let lfn = dirent::assemble_lfn(&lfn_parts);
                        let name = if lfn_checksum_ok == Some(true) {
                            lfn.clone().unwrap_or_else(|| dos_name.clone())
                        } else {
                            dos_name.clone()
                        };
                        let (recovery, ranges, notes) =
                            fs.recovery_for(e.first_cluster, e.size as u64);
                        stats.hits += 1;
                        emit(FatRemnant {
                            offset: base_off + first_slot as u64,
                            cluster,
                            name,
                            dos_name,
                            lfn,
                            lfn_checksum_ok,
                            lfn_partial,
                            deleted_marker: e.deleted,
                            attr: e.attr,
                            is_dir: e.is_dir(),
                            size: e.size as u64,
                            first_cluster: e.first_cluster,
                            timestamps: dirent::timestamps(&e),
                            recovery,
                            surviving_ranges: ranges,
                            notes,
                        });
                    }
                }
                lfn_parts.clear();
                lfn_partial = false;
            }
        }
    }
}

/// Sweep every FAT-free cluster for orphaned dirent sets. Streaming per
/// cluster — memory bounded by one cluster of directory bytes.
///
/// `emit` receives each [`FatRemnant`]; FAT read errors are folded into
/// `stats.fat_errors` (lenient by design — carving never aborts).
pub fn scan_remnants(fs: &FatFs, mut emit: impl FnMut(FatRemnant)) -> RemnantStats {
    let mut stats = RemnantStats::default();
    for c in 2..fs.bs.count_of_clusters as u32 + 2 {
        match fs.fat_entry(c) {
            Ok(0) => {}
            Ok(_) => continue,
            Err(_) => {
                stats.fat_errors += 1;
                continue;
            }
        }
        // Skip clusters live entries still claim (defensive: FAT said
        // free, but a corrupt FAT can disagree with the live map — the
        // live map wins for provenance hygiene).
        if fs.live.contains_key(&c) {
            continue;
        }
        let (off, len) = fs.cluster_range(c);
        let Ok(data) = fs.src.read_slice(off, len as usize) else {
            stats.fat_errors += 1;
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
pub fn to_jsonl(r: &FatRemnant) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"kind\":\"FAT_DIRENT\",\"off\":");
    s.push_str(&r.offset.to_string());
    s.push_str(",\"cluster\":");
    s.push_str(&r.cluster.to_string());
    s.push_str(",\"name\":");
    esc(&r.name, &mut s);
    s.push_str(",\"dos_name\":");
    esc(&r.dos_name, &mut s);
    if let Some(l) = &r.lfn {
        s.push_str(",\"lfn\":");
        esc(l, &mut s);
        if let Some(ok) = r.lfn_checksum_ok {
            s.push_str(",\"lfn_ok\":");
            s.push_str(if ok { "true" } else { "false" });
        }
    }
    s.push_str(",\"deleted\":");
    s.push_str(if r.deleted_marker { "true" } else { "false" });
    s.push_str(",\"is_dir\":");
    s.push_str(if r.is_dir { "true" } else { "false" });
    s.push_str(",\"attr\":");
    s.push_str(&r.attr.to_string());
    s.push_str(",\"size\":");
    s.push_str(&r.size.to_string());
    s.push_str(",\"first_cluster\":");
    s.push_str(&r.first_cluster.to_string());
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
pub fn scan_to_jsonl(fs: &FatFs, w: &mut dyn Write) -> Result<RemnantStats> {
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
