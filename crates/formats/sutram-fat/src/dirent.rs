//! Directory-entry decoding: 8.3 names, LFN assembly, DOS timestamps.

use std::time::Duration;

use sutram_fs::{FsTimestamp, Timestamps};
use sutram_fs::util;
use sutram_io::le;

/// Attribute bits.
pub(crate) const ATTR_RO: u8 = 0x01;
pub(crate) const ATTR_HIDDEN: u8 = 0x02;
pub(crate) const ATTR_SYSTEM: u8 = 0x04;
pub(crate) const ATTR_VOLUME_ID: u8 = 0x08;
pub(crate) const ATTR_DIR: u8 = 0x10;
pub(crate) const ATTR_LFN: u8 = 0x0F;

const NT_LOWERCASE_BASE: u8 = 0x08;
const NT_LOWERCASE_EXT: u8 = 0x10;

const MAX_LFN_UNITS: usize = 255;
const MAX_LFN_SLOTS: usize = MAX_LFN_UNITS.div_ceil(13);

/// What a 32-byte directory slot decodes to.
pub(crate) enum Slot {
    /// byte0 = 0x00 — end-of-directory marker. Anything after it is
    /// "unused" space where deleted entries often survive.
    EndOfDir,
    /// An LFN name part (deleted flag preserved).
    Lfn(LfnPart),
    /// A normal entry (live or `0xE5`-deleted).
    Entry(DirEntry),
}

/// One LFN slot: 13 UTF-16 code units + ordering.
pub(crate) struct LfnPart {
    /// Sequence number with LAST_LONG_ENTRY stripped; 1-based for live slots.
    pub seq: u8,
    /// The highest ordinal, stored first on disk in a live LFN run.
    pub last: bool,
    /// `true` when the 0xE5 deletion marker has erased the sequence byte.
    pub deleted: bool,
    /// FAT reserves the order byte's high bit (when live), type and
    /// first-cluster fields; these must be zero.
    pub reserved_fields_clear: bool,
    /// LFN checksum byte (matches the 8.3 entry it precedes).
    pub checksum: u8,
    /// The 13 code units (0x0000/0xFFFF terminators included; strip later).
    pub units: [u16; 13],
}

/// A decoded non-LFN directory entry.
pub(crate) struct DirEntry {
    /// byte0 == 0xE5 → deleted.
    pub deleted: bool,
    /// Raw 8.3 name bytes.
    pub raw_name: [u8; 11],
    pub attr: u8,
    /// Raw NT reserved byte, including the 8.3 lowercase flags.
    pub nt_case_flags: u8,
    pub first_cluster: u32,
    pub size: u32,
    pub crt_tenth: u8,
    pub crt_time: u16,
    pub crt_date: u16,
    pub acc_date: u16,
    pub wrt_time: u16,
    pub wdate: u16,
}

impl DirEntry {
    pub fn is_dir(&self) -> bool {
        self.attr & ATTR_DIR != 0
    }
    pub fn is_volume_label(&self) -> bool {
        self.attr & ATTR_VOLUME_ID != 0 && self.attr & ATTR_LFN != ATTR_LFN
    }
}

/// Decode one 32-byte slot. `buf.len()` must be ≥ 32 (caller guarantees;
/// short tails are handled by the cursor).
pub(crate) fn parse_slot(buf: &[u8]) -> Slot {
    debug_assert!(buf.len() >= 32);
    let first = buf[0];
    if first == 0x00 {
        return Slot::EndOfDir;
    }
    let attr = buf[11];
    if attr == ATTR_LFN {
        // LFN slot (possibly deleted — byte0 0xE5 clobbers seq).
        let mut units = [0u16; 13];
        let fields = [(1usize, 5usize), (14, 6), (28, 2)];
        let mut i = 0;
        for (off, n) in fields {
            for j in 0..n {
                units[i] = u16::from_le_bytes([buf[off + j * 2], buf[off + j * 2 + 1]]);
                i += 1;
            }
        }
        let deleted = first == 0xE5;
        return Slot::Lfn(LfnPart {
            seq: first & 0x3F,
            last: !deleted && first & 0x40 != 0,
            deleted,
            reserved_fields_clear: (deleted || first & 0x80 == 0)
                && buf[12] == 0
                && buf[26] == 0
                && buf[27] == 0,
            checksum: buf[13],
            units,
        });
    }
    let deleted = first == 0xE5;
    let mut raw_name = [0u8; 11];
    raw_name.copy_from_slice(&buf[0..11]);
    let cluster = (le::u16(buf, 20).unwrap_or(0) as u32) << 16
        | le::u16(buf, 26).unwrap_or(0) as u32;
    Slot::Entry(DirEntry {
        deleted,
        raw_name,
        attr,
        nt_case_flags: buf[12],
        first_cluster: cluster,
        size: le::u32(buf, 28).unwrap_or(0),
        crt_tenth: buf[13],
        crt_time: le::u16(buf, 14).unwrap_or(0),
        crt_date: le::u16(buf, 16).unwrap_or(0),
        acc_date: le::u16(buf, 18).unwrap_or(0),
        wrt_time: le::u16(buf, 22).unwrap_or(0),
        wdate: le::u16(buf, 24).unwrap_or(0),
    })
}

/// Render the undecorated 8.3 alias as `NAME.EXT`.
pub(crate) fn name83(e: &DirEntry) -> String {
    render_name83(e, 0)
}

/// Render the short display name when either NT lowercase bit is set.
pub(crate) fn cased_name83(e: &DirEntry) -> Option<String> {
    (e.nt_case_flags & (NT_LOWERCASE_BASE | NT_LOWERCASE_EXT) != 0)
        .then(|| render_name83(e, e.nt_case_flags))
}

fn render_name83(e: &DirEntry, case_flags: u8) -> String {
    let mut b = e.raw_name;
    if b[0] == 0x05 {
        b[0] = 0xE5; // escaped lead byte
    }
    if e.deleted {
        b[0] = b'_'; // lost first byte (TSK convention)
    }
    if case_flags & NT_LOWERCASE_BASE != 0 {
        b[..8].make_ascii_lowercase();
    }
    if case_flags & NT_LOWERCASE_EXT != 0 {
        b[8..].make_ascii_lowercase();
    }
    let base = String::from_utf8_lossy(&b[0..8]);
    let ext = String::from_utf8_lossy(&b[8..11]);
    let base = base.trim_end();
    let ext = ext.trim_end();
    if ext.is_empty() {
        util::sanitize_name(base)
    } else {
        util::sanitize_name(&format!("{base}.{ext}"))
    }
}

pub(crate) struct ResolvedName {
    pub(crate) display_override: Option<String>,
    pub(crate) lfn: Option<String>,
    pub(crate) lfn_checksum_ok: Option<bool>,
    pub(crate) lfn_partial: bool,
    pub(crate) lfn_overflow: bool,
    pub(crate) lfn_first_byte_inferred: bool,
    pub(crate) lfn_no_terminator: bool,
}

/// The adjacent run of LFN slots before the next short entry.
#[derive(Default)]
pub(crate) struct PendingLfn {
    parts: Vec<LfnPart>,
    partial: bool,
    overflow: bool,
    discarded_deleted_prefix: bool,
}

impl PendingLfn {
    pub(crate) fn clear(&mut self) {
        self.parts.clear();
        self.partial = false;
        self.overflow = false;
        self.discarded_deleted_prefix = false;
    }

    pub(crate) fn push(&mut self, part: LfnPart) {
        // LAST_LONG_ENTRY marks a separate live run after deleted residue.
        // Only restart from a purely deleted, bounded prefix; don't hide an
        // overflow or splice a live run that already contained erased ordinals.
        if part.last
            && part.reserved_fields_clear
            && !self.overflow
            && self.partial
            && self.parts.iter().all(|p| p.deleted)
        {
            self.parts.clear();
            self.partial = false;
            self.discarded_deleted_prefix = true;
        }
        self.partial |= part.deleted;
        if self.parts.len() < MAX_LFN_SLOTS {
            self.parts.push(part);
        } else {
            self.overflow = true;
        }
    }

    /// Use the same display name in the walk and live allocation scan.
    pub(crate) fn resolve(&self, e: &DirEntry) -> ResolvedName {
        // A live restart doesn't make the originally mixed run evidence for a deleted alias.
        let mixed_before_deleted_alias = e.deleted && self.discarded_deleted_prefix;
        let mut resolved = ResolvedName {
            display_override: None,
            lfn: None,
            lfn_checksum_ok: (!self.parts.is_empty()).then_some(false),
            lfn_partial: self.partial || mixed_before_deleted_alias,
            lfn_overflow: self.overflow,
            lfn_first_byte_inferred: false,
            lfn_no_terminator: false,
        };
        if !self.overflow && !mixed_before_deleted_alias {
            if e.deleted && self.partial {
                if let Some((name, no_terminator)) = assemble_deleted_lfn(&self.parts) {
                    let ok = deleted_lfn_checksum_matches(&e.raw_name, &self.parts);
                    resolved.lfn = Some(name);
                    resolved.lfn_checksum_ok = Some(ok);
                    resolved.lfn_first_byte_inferred = ok;
                    resolved.lfn_no_terminator = ok && no_terminator;
                }
            } else {
                let parts = &self.parts;
                if is_complete_live_lfn(parts) {
                    resolved.lfn = assemble_lfn(parts);
                    resolved.lfn_partial = false;
                    // A live run beside a deleted alias is evidence only, even
                    // if its checksum happens to match the recorded alias.
                    if !e.deleted && resolved.lfn.is_some() {
                        let expected = e
                            .raw_name
                            .iter()
                            .fold(0u8, |sum, &byte| sum.rotate_right(1).wrapping_add(byte));
                        resolved.lfn_checksum_ok =
                            Some(parts.iter().all(|part| part.checksum == expected));
                    }
                }
            }
        }
        resolved.display_override = resolved
            .lfn
            .as_ref()
            .filter(|_| resolved.lfn_checksum_ok == Some(true))
            .cloned()
            .or_else(|| cased_name83(e));
        resolved
    }
}

fn is_complete_live_lfn(parts: &[LfnPart]) -> bool {
    !parts.is_empty()
        && parts.iter().enumerate().all(|(i, part)| {
            !part.deleted
                && part.reserved_fields_clear
                && part.last == (i == 0)
                && usize::from(part.seq) == parts.len() - i
        })
}

/// Assemble an LFN from collected parts. `parts` are in table order
/// (last chunk first, per the 0x40 "last" flag). Returns `None` when no
/// usable characters survive.
pub(crate) fn assemble_lfn(parts: &[LfnPart]) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    // Order by ascending seq (seq 1 holds chars 0–12, seq 2 the next 13, …;
    // the on-disk order is the reverse, so we sort rather than trust order).
    let mut sorted: Vec<&LfnPart> = parts.iter().collect();
    sorted.sort_by_key(|p| p.seq);
    // chars in seq order 1..N each contributing 13 units.
    let mut units: Vec<u16> = Vec::with_capacity(sorted.len() * 13);
    for p in sorted {
        units.extend_from_slice(&p.units);
    }
    // Strip at first NUL; drop 0xFFFF filler.
    let end = units
        .iter()
        .position(|&u| u == 0)
        .unwrap_or(units.len());
    let units: Vec<u16> = units[..end]
        .iter()
        .copied()
        .filter(|&u| u != 0xFFFF)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(util::sanitize_name(&String::from_utf16_lossy(&units)))
}

/// Deleted order bytes are lost. The nearest slot supplies the first 13
/// units; only the farthest surviving slot can contain a NUL and padding.
fn assemble_deleted_lfn(parts: &[LfnPart]) -> Option<(String, bool)> {
    if !parts.iter().all(|p| p.deleted && p.reserved_fields_clear) {
        return None;
    }
    let (tail, prefix) = parts.split_first()?;
    let tail_len = match tail.units.iter().position(|&u| u == 0) {
        Some(n) if n > 0 && tail.units[n + 1..].iter().all(|&u| u == 0xFFFF) => n,
        Some(_) => return None,
        None => tail.units.len(),
    };
    let len = prefix.len() * 13 + tail_len;
    if len > MAX_LFN_UNITS {
        return None;
    }
    let mut units = Vec::with_capacity(len);
    for part in prefix.iter().rev() {
        units.extend_from_slice(&part.units);
    }
    units.extend_from_slice(&tail.units[..tail_len]);
    if units.iter().any(|&u| u == 0 || u == 0xFFFF) {
        return None;
    }
    let name = String::from_utf16(&units).ok()?;
    if name == "." || name == ".." || name.chars().any(|c| c < ' ' || "\"*/:<>?\\|".contains(c)) {
        return None;
    }
    Some((util::sanitize_name(&name), tail_len == tail.units.len()))
}

/// Check agreement and whether the inferred alias is a plausible 8.3 name.
fn deleted_lfn_checksum_matches(raw: &[u8; 11], parts: &[LfnPart]) -> bool {
    let Some((part, rest)) = parts.split_first() else {
        return false;
    };
    if !rest.iter().all(|p| p.checksum == part.checksum) {
        return false;
    }
    // Undo the ten known checksum steps to recover one candidate lead byte.
    // This reversible checksum establishes compatibility, not provenance.
    let first = raw[1..].iter().rev().fold(part.checksum, |sum, &byte| {
        sum.wrapping_sub(byte).rotate_left(1)
    });
    // 0x05 represents a literal 0xE5 only in the first stored byte.
    (first == 0x05 || (first != 0xE5 && valid_short_name_byte(first)))
        && valid_short_name_field(&raw[1..8])
        && valid_short_name_field(&raw[8..])
}

fn valid_short_name_field(field: &[u8]) -> bool {
    let len = field
        .iter()
        .rposition(|&byte| byte != b' ')
        .map_or(0, |i| i + 1);
    field[..len].iter().copied().all(valid_short_name_byte)
}

fn valid_short_name_byte(byte: u8) -> bool {
    byte > b' ' && !b"\"*+,./:;<=>?[\\]|".contains(&byte)
}

/// Decode the DOS date/time fields into a [`Timestamps`] set.
pub(crate) fn timestamps(e: &DirEntry) -> Timestamps {
    Timestamps {
        modified: dos_datetime(e.wdate, e.wrt_time, 0, Duration::from_secs(2), "fat-dos-write"),
        created: dos_datetime(
            e.crt_date,
            e.crt_time,
            e.crt_tenth,
            Duration::from_millis(10),
            "fat-dos-create",
        ),
        accessed: dos_date(e.acc_date),
        ..Default::default()
    }
}

/// DOS date+time. `tenth` is the 10 ms resolution creation sub-second
/// field (0–199).
fn dos_datetime(
    date: u16,
    time: u16,
    tenth: u8,
    granularity: Duration,
    enc: &'static str,
) -> Option<FsTimestamp> {
    if date == 0 {
        return None;
    }
    let year = ((date >> 9) & 0x7F) as i64 + 1980;
    let month = ((date >> 5) & 0x0F) as i64;
    let day = (date & 0x1F) as i64;
    let hour = ((time >> 11) & 0x1F) as i64;
    let min = ((time >> 5) & 0x3F) as i64;
    let sec = ((time & 0x1F) as i64) * 2 + (tenth.min(199) as i64) / 100;
    let nanos = ((tenth.min(199) as i64) % 100) * 10_000_000;
    let raw = ((date as u64) << 32) | ((time as u64) << 16) | tenth as u64;
    Some(FsTimestamp {
        value: util::unix_nanos(year, month, day, hour, min, sec, nanos),
        raw_value: raw,
        raw_encoding: enc,
        granularity,
    })
}

/// Access date only — 1-day granularity.
fn dos_date(date: u16) -> Option<FsTimestamp> {
    if date == 0 {
        return None;
    }
    dos_datetime(date, 0, 0, Duration::from_secs(86_400), "fat-dos-access-date")
}
