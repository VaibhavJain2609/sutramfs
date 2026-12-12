//! XFS log (journal) forensics — parses the internal circular log into
//! typed [`LogRecord`]s. Parsed, never replayed: every record is prior-
//! state evidence, not instructions.
//!
//! Record layout assumed by this scanner:
//!
//! ```text
//! xlog_rec_header (per 512B-aligned record):
//!   0x00 h_magicno      be32  0xFEEDBABB
//!   0x04 h_cycle        be32  log-wrap cycle
//!   0x08 h_version      be32  1 = classic, 2 = v5 (uuid + crc32c)
//!   0x0C h_len          be32  payload bytes (ophdr array + item data)
//!   0x10 h_lsn          be64  log sequence number
//!   0x18 h_tail_lsn     be64
//!   0x20 h_crc          le32  crc32c, seed ~0, stored complemented (v2)
//!   0x24 h_prev_block   be32  BB offset of previous record (or -1)
//!   0x28 h_num_logops   be32  xlog_op_header count
//!   0x2C h_cycle_data[] be32  one u32 per 512B BB of log cycle capacity
//!   ...  h_fmt          be32
//!   ...  h_fs_uuid      uuid  16 bytes — filesystem uuid (v2 anchor)
//!   ...  h_size         be32  iclog size
//!   ...  h_pad0         u32
//!   ...  h_ext[]              xlog_rec_ext_header array when the record
//!                             spans more BBs than h_cycle_data covers
//! then: xlog_op_header[num_logops] (20B each), then item payloads.
//! ```
//!
//! The `h_cycle_data` array length differs between kernel vintages
//! (128/256 entries). For v2 records the header size is recovered by
//! scanning for `h_fs_uuid` — the filesystem UUID is a strong anchor —
//! and the cycle-data count is inferred from its offset.
//!
//! CRC recipe (kernel `xlog_cksum`): crc32c raw-state over the record
//! header with `h_crc` zeroed, then each `h_ext` header up to
//! `xh_cycle_data`'s end, then the `h_len` payload bytes; the stored
//! `__le32` is the complemented result.

use std::ops::Range;

use sutram_fs::{FsError, Result};
use sutram_io::le::{u16_be, u32_be, u64_be};
use sutram_io::ByteSource;

/// `XLOG_HEADER_MAGIC_NUM`.
pub(crate) const XLOG_MAGIC: u32 = 0xFEED_BABB;

/// `XLOG_BASIC_SPACE` unit — log records are 512-byte-sector aligned.
const BB: u64 = 512;
/// Minimum header probe needed for the fixed record fields.
const MIN_HEADER: u64 = 0x30;

/// `xlog_op_header` size: tid + len + clientid + flags + res2.
const OPHDR_SIZE: usize = 20;

/// Cap on a single record's payload (guards false-positive magic hits).
const MAX_RECORD_LEN: u64 = 128 * 1024 * 1024;
/// Cap on ophdr count within one record.
const MAX_LOGOPS: u32 = 65536;

/// `xlog_op_header` — one logged operation inside a record.
#[derive(Debug, Clone)]
pub struct LogOp {
    /// Transaction id.
    pub tid: u32,
    /// Payload bytes claimed by this op.
    pub len: u32,
    /// `oh_clientid` — `XFS_TRANSACTION`/`XFS_VOLUME`/`XFS_LOG`.
    pub clientid: u32,
    /// `oh_flags` — XLOG_*_TRANS bits.
    pub flags: u32,
    /// Absolute offset of a nonempty, fully in-window payload, or 0 otherwise.
    pub payload_off: u64,
    /// Item-type magic at the payload start (`XFS_LI_*`), when decoded.
    pub item_magic: Option<u16>,
}

impl LogOp {
    pub fn client_name(&self) -> &'static str {
        match self.clientid {
            0x69 => "XFS_TRANSACTION",
            0x02 => "XFS_VOLUME",
            0xAA => "XFS_LOG",
            _ => "unknown",
        }
    }
    /// Flag names for the XLOG_*_TRANS bits actually set.
    pub fn flag_names(&self) -> Vec<&'static str> {
        [
            (0x01, "start"),
            (0x02, "commit"),
            (0x04, "continue"),
            (0x08, "was_cont"),
            (0x10, "end"),
            (0x20, "unmount"),
        ]
        .iter()
        .filter(|(b, _)| self.flags & b != 0)
        .map(|(_, n)| *n)
        .collect()
    }
    /// Item-type name for `item_magic` (`XFS_LI_*` values).
    pub fn item_name(&self) -> Option<&'static str> {
        match self.item_magic? {
            0x1232 => Some("QUOTAOFF"),
            0x1236 => Some("EFI"),
            0x1237 => Some("EFD"),
            0x1238 => Some("IUNLINK"),
            0x123B => Some("INODE"),
            0x123C => Some("BUF"),
            0x123D => Some("DQUOT"),
            0x123F => Some("ICREATE"),
            0x1240 => Some("CUI"),
            0x1241 => Some("CUD"),
            0x1242 => Some("BUI"),
            0x1243 => Some("BUD"),
            0x1246 => Some("RUI"),
            0x1247 => Some("RUD"),
            0x1244 => Some("ATTRI"),
            0x1245 => Some("ATTRD"),
            _ => None,
        }
    }
}

/// One xlog record — a transaction's journaled metadata.
#[derive(Debug, Clone)]
pub struct LogRecord {
    /// Absolute offset of the record header.
    pub disk_offset: u64,
    /// Absolute data section offset, or 0 if unknown or outside the readable window.
    pub data_off: u64,
    /// Raw bytes available in the log window starting at `disk_offset`.
    /// For a header-only finding with unknown layout, this covers at most one sector.
    pub readable_len: u64,
    /// Whether acquisition EOF cuts off decoded record bytes inside the declared log.
    /// `None` if the record layout is unknown.
    pub truncated: Option<bool>,
    /// Whether the decoded contiguous record span exceeds the declared log end.
    /// This does not establish a wrap. `None` if the record layout is unknown.
    pub exceeds_log_end: Option<bool>,
    /// `h_cycle` — increments each wrap of the circular log.
    pub cycle: u32,
    /// `h_version` (1 or 2; 2 = v5 log with uuid + crc).
    pub version: u32,
    /// `h_len` — payload bytes (op headers + item data).
    pub len: u32,
    pub lsn: u64,
    pub tail_lsn: u64,
    /// `h_prev_block` — BB offset of the previous record (-1 = none).
    pub prev_block: i64,
    pub num_logops: u32,
    /// `h_crc` verification (v2 only; `None` when unverifiable).
    pub crc_stored: u32,
    pub crc_ok: Option<bool>,
    /// Detected `h_cycle_data` element count (kernel-vintage dependent).
    pub cycle_data_len: usize,
    /// Whether `h_fs_uuid` matched the mounted filesystem's uuid (v2).
    pub uuid_match: bool,
    pub ops: Vec<LogOp>,
}

/// Raw-state crc32c, kernel convention (seed verbatim, raw result out) —
/// matches `crate::crc::crc32c`.
fn crc32c(seed: u32, buf: &[u8]) -> u32 {
    crate::crc::crc32c(seed, buf)
}

/// Parse one record header at `off`. Returns the record (with ops) and
/// the next scan offset within the log window, or `None` when the
/// magic/fields fail sanity checks.
fn parse_record(
    src: &dyn ByteSource,
    off: u64,
    uuid: &[u8; 16],
    readable_end: u64,
    declared_remaining: u64,
) -> Result<Option<(LogRecord, u64)>> {
    // Header window: enough to cover the largest plausible fixed header
    // (256-entry cycle_data → 0x448) plus a little more for uuid search.
    let remaining = readable_end - off;
    let sector_end = off + BB.min(remaining);
    let probe_len = 0x600u64.min(remaining);
    let h = src.read_slice(off, probe_len as usize).map_err(FsError::Io)?;
    if h.len() < MIN_HEADER as usize || u32_be(&h, 0) != Some(XLOG_MAGIC) {
        return Ok(None);
    }
    let cycle = u32_be(&h, 4).unwrap_or(0);
    let version = u32_be(&h, 8).unwrap_or(0);
    let len = u32_be(&h, 0x0C).unwrap_or(0);
    let lsn = u64_be(&h, 0x10).unwrap_or(0);
    let tail_lsn = u64_be(&h, 0x18).unwrap_or(0);
    let crc_stored = sutram_io::le::u32(&h, 0x20).unwrap_or(0);
    let prev_block = u32_be(&h, 0x24).unwrap_or(0) as i32 as i64;
    let num_logops = u32_be(&h, 0x28).unwrap_or(0);

    // Sanity: plausible version/len/num_logops, else treat as residue.
    if !(1..=2).contains(&version)
        || len == 0
        || len as u64 > MAX_RECORD_LEN
        || num_logops > MAX_LOGOPS
        || num_logops as u64 * OPHDR_SIZE as u64 > len as u64
    {
        return Ok(None);
    }

    // ---- locate the header end / cycle_data size ----
    // v2: anchor on h_fs_uuid (== sb uuid) directly after h_fmt.
    let mut cds = 0usize; // h_cycle_data element count
    let mut rec_size = 0usize; // bytes: start .. end of fixed header
    let mut uuid_match = false;
    if version == 2 {
        if let Some(rel) = h[0x30..].windows(16).position(|w| w == uuid.as_slice()) {
            let uuid_off = 0x30 + rel;
            if rel % 4 == 0 {
                cds = rel / 4;
                rec_size = uuid_off + 24; // uuid + h_size + h_pad0
                uuid_match = true;
            }
        }
        if !uuid_match {
            // No UUID anchor in the bounded probe. The layout could be
            // incomplete, unsupported or foreign; surface header fields only.
            return Ok(Some((
                LogRecord {
                    disk_offset: off,
                    data_off: 0,
                    readable_len: sector_end - off,
                    truncated: None,
                    exceeds_log_end: None,
                    cycle,
                    version,
                    len,
                    lsn,
                    tail_lsn,
                    prev_block,
                    num_logops,
                    crc_stored,
                    crc_ok: None,
                    cycle_data_len: 0,
                    uuid_match: false,
                    ops: Vec::new(),
                },
                sector_end,
            )));
        }
    } else {
        // v1: no uuid anchor. Kernel cycle_data was 128 entries
        // (XLOG_HEADER_CYCLE_SIZE = 64 KiB); accept 128, else 256.
        for &c in &[128usize, 256] {
            let rs = 0x2C + c * 4;
            if rec_size == 0 && plausible_ops(&h, rs, num_logops) {
                cds = c;
                rec_size = rs;
            }
        }
        if rec_size == 0 {
            return Ok(None);
        }
    }

    // ---- extended headers + payload ----
    // xheads = ceil(h_len / (cds*512)) - 1  (extra cycle-data headers).
    let cycle_cap = (cds * BB as usize) as u64;
    let xheads = if cycle_cap > 0 && len as u64 > cycle_cap {
        (len as u64).div_ceil(cycle_cap) as usize - 1
    } else {
        0
    };
    // on-disk ext header: xh_cycle(4) + xh_cycle_data(cds*4) + pad to BB.
    let ext_disk = ((4 + cds * 4 + 252) as u64).div_ceil(BB) * BB;
    let data_start = rec_size as u64 + xheads as u64 * ext_disk;
    let record_span = data_start + len as u64;
    let in_log_span = record_span.min(declared_remaining);
    let readable_span = in_log_span.min(remaining);
    // Keep the record header even when its data area is not readable.
    let data_off = if data_start < readable_span {
        off + data_start
    } else {
        0
    };

    // ---- op headers ----
    let ops_span = num_logops as u64 * OPHDR_SIZE as u64;
    let mut ops = Vec::new();
    if ops_span > 0 && data_start + ops_span <= readable_span {
        let d = src
            .read_slice(data_off, ops_span as usize)
            .map_err(FsError::Io)?;
        let mut payload_start = data_start + ops_span;
        for i in 0..(d.len() / OPHDR_SIZE).min(num_logops as usize) {
            let o = i * OPHDR_SIZE;
            let (tid, olen, clientid, flags) = (
                u32_be(&d, o).unwrap_or(0),
                u32_be(&d, o + 4).unwrap_or(0),
                u32_be(&d, o + 8).unwrap_or(0),
                u32_be(&d, o + 12).unwrap_or(0),
            );
            // At most MAX_LOGOPS u32 lengths are accumulated, relative to off.
            let payload_end = payload_start + u64::from(olen);
            let payload_off = if olen > 0 && payload_end <= readable_span {
                off + payload_start
            } else {
                0
            };
            let item_magic = if olen >= 2 && payload_off != 0 {
                src.read_slice(payload_off, 2)
                    .ok()
                    .and_then(|b| u16_be(&b, 0))
            } else {
                None
            };
            ops.push(LogOp {
                tid,
                len: olen,
                clientid,
                flags,
                payload_off,
                item_magic,
            });
            payload_start = payload_end;
        }
    }

    // ---- crc verification (v2) ----
    let crc_ok = if uuid_match && record_span == readable_span {
        verify_crc(src, off, &h, rec_size, ext_disk, xheads, cds, data_off, len)
    } else {
        None
    };

    // Align the readable end without advancing beyond the log window.
    let end = off + readable_span;
    let padding = (BB - end % BB) % BB;
    let next = (end + padding.min(readable_end - end)).max(sector_end);

    Ok(Some((
        LogRecord {
            disk_offset: off,
            data_off,
            readable_len: readable_span,
            truncated: Some(readable_span < in_log_span),
            exceeds_log_end: Some(record_span > in_log_span),
            cycle,
            version,
            len,
            lsn,
            tail_lsn,
            prev_block,
            num_logops,
            crc_stored,
            crc_ok,
            cycle_data_len: cds,
            uuid_match,
            ops,
        },
        next,
    )))
}

/// v1 heuristic: check whether `num_logops` plausible ophdrs sit at `rs`.
fn plausible_ops(h: &[u8], rs: usize, num_logops: u32) -> bool {
    if num_logops == 0 {
        return true;
    }
    let need = num_logops as usize * OPHDR_SIZE;
    if rs + need > h.len() {
        return false;
    }
    (0..num_logops as usize).all(|i| {
        let o = rs + i * OPHDR_SIZE;
        let olen = u32_be(h, o + 4).unwrap_or(0);
        let cid = u32_be(h, o + 8).unwrap_or(0);
        olen <= 64 * 1024 * 1024 && matches!(cid, 0x69 | 0x02 | 0xAA)
    })
}

/// Verify `h_crc` per `xlog_cksum`: raw crc32c over the header (crc field
/// zeroed), each ext header up to `xh_cycle_data` end, and the payload.
/// Stored value is the complemented result, little-endian.
#[allow(clippy::too_many_arguments)]
fn verify_crc(
    src: &dyn ByteSource,
    off: u64,
    head: &[u8],
    rec_size: usize,
    ext_disk: u64,
    xheads: usize,
    cds: usize,
    data_off: u64,
    len: u32,
) -> Option<bool> {
    let mut hdr = head[..rec_size.min(head.len())].to_vec();
    if hdr.len() < rec_size {
        let extra = src
            .read_slice(off + hdr.len() as u64, rec_size - hdr.len())
            .ok()?;
        hdr.extend_from_slice(&extra);
    }
    if hdr.len() < rec_size {
        return None;
    }
    hdr[0x20] = 0;
    hdr[0x21] = 0;
    hdr[0x22] = 0;
    hdr[0x23] = 0;
    let mut crc = crc32c(!0, &hdr);
    // Extended headers: checksum covers xh_cycle + xh_cycle_data only.
    let ext_payload = (4 + cds * 4) as u64;
    for i in 0..xheads {
        let eoff = off + rec_size as u64 + i as u64 * ext_disk;
        let e = src.read_slice(eoff, ext_payload as usize).ok()?;
        if e.len() < ext_payload as usize {
            return None;
        }
        crc = crc32c(crc, &e);
    }
    // Payload (ophdrs + item data), chunked.
    let mut remaining = len as u64;
    let mut pos = data_off;
    while remaining > 0 {
        let n = remaining.min(1 << 20) as usize;
        let b = src.read_slice(pos, n).ok()?;
        if b.is_empty() {
            return None;
        }
        crc = crc32c(crc, &b);
        pos += b.len() as u64;
        remaining -= b.len() as u64;
    }
    let stored = sutram_io::le::u32(head, 0x20)?;
    Some(stored == !crc)
}

/// Intersect the declared internal log span with the source before adding.
pub(crate) fn bounded_log_span(off: u64, len: u64, source_len: u64) -> Option<Range<u64>> {
    let len = len.min(source_len.checked_sub(off)?);
    (len > 0).then(|| off..off + len)
}

/// Stream every plausible xlog record in the internal log region.
///
/// `log_off`/`log_len` locate the log (fsblocks × blocksize); `uuid` is
/// the filesystem UUID used as the v2 header anchor.
pub(crate) fn scan_log(
    src: &dyn ByteSource,
    log_off: u64,
    log_len: u64,
    uuid: &[u8; 16],
) -> Vec<Result<LogRecord>> {
    let mut out = Vec::new();
    let Some(span) = bounded_log_span(log_off, log_len, src.len()) else {
        return out;
    };
    let mut pos = span.start;
    while span.end - pos >= MIN_HEADER {
        let declared_remaining = log_len - (pos - span.start);
        pos = match parse_record(src, pos, uuid, span.end, declared_remaining) {
            Ok(Some((rec, next))) => {
                out.push(Ok(rec));
                next
            }
            Ok(None) => pos + BB.min(span.end - pos),
            Err(e) => {
                out.push(Err(e));
                pos + BB.min(span.end - pos)
            }
        };
    }
    out
}
