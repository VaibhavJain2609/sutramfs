//! Remnant carving: sweep *unallocated* space for stale COW tree blocks —
//! the residue BTRFS copy-on-write leaves behind when transactions write
//! new nodes and free the old ones. This is the BTRFS analogue of NTFS's
//! `FILE`/`INDX` remnant scan, but with far stronger validation: every
//! metadata block carries its fsid, its logical address, and a CRC32C
//! over the whole block, so hits are near-certain rather than heuristic.
//!
//! A carved block is parsed for its leaf items; the items that carry
//! forensic value — directory entries (`DIR_ITEM`/`DIR_INDEX`), inode
//! bodies (`INODE_ITEM`), file-extent pointers (`EXTENT_DATA`) and
//! xattrs (`XATTR_ITEM`) — are emitted as remnants with both physical
//! and logical provenance. `EXTENT_DATA` remnants are cross-checked
//! against the live extent tree to report whether the pointed-to file
//! data is still unallocated (recoverable) or has been reallocated.
//!
//! Everything here is evidence, never mutation: no tree is modified and
//! no extent is reallocated.

use std::io::Write;

use sutram_fs::{FileSystem, FsError, Result};
use sutram_io::ByteSource;

use crate::fs::BtrfsFs;
use crate::ondisk::{self, ty, DirItem, FileExtentItem, Header, InodeItem, Item};
use crate::ondisk::{CSUM_SIZE, HEADER_SIZE, ITEM_SIZE};
use crate::superblock::CSUM_CRC32C;

/// What a carved leaf item carries.
#[derive(Debug)]
pub enum RemnantPayload {
    /// `DIR_ITEM`/`DIR_INDEX`/`XATTR_ITEM` — a name that used to exist.
    DirEntry {
        /// Parent directory inode (item key's objectid for DIR_INDEX;
        /// the name-hash key for DIR_ITEM stores the same inode).
        dir_ino: u64,
        /// Child inode (`location.objectid`).
        ino: u64,
        name: String,
        /// `BTRFS_FT_*` file type.
        file_type: u8,
        /// Name-hash for DIR_ITEM keys (`key.offset`) — lets callers
        /// join a DIR_ITEM to its DIR_INDEX counterpart.
        name_hash: u64,
        transid: u64,
    },
    /// `INODE_ITEM` — a deleted inode's metadata.
    Inode {
        ino: u64,
        size: u64,
        nlink: u32,
        mode: u32,
        gen: u64,
        /// atime/ctime/mtime/otime seconds (raw values).
        times: [u64; 4],
    },
    /// `EXTENT_DATA` — a pointer at file content on disk.
    Extent {
        ino: u64,
        /// Logical file offset covered.
        file_offset: u64,
        /// Logical disk address of the data (0 = inline/hole).
        disk_bytenr: u64,
        disk_num_bytes: u64,
        num_bytes: u64,
        compression: u8,
        /// Does the live extent tree still claim this data range?
        /// `false` = data probably survives unallocated → recoverable.
        reallocated: bool,
    },
    /// Any other item type — counted, body not interpreted.
    Other,
}

/// One item recovered from a stale tree block.
#[derive(Debug)]
pub struct BtrfsRemnant {
    /// Absolute physical offset of the carved tree block.
    pub offset: u64,
    /// Logical address the block claims (`header.bytenr`).
    pub logical: u64,
    /// The chunk map maps `logical` back to where the block was found —
    /// strong corroboration. `false` is still evidence (the chunk map
    /// may have changed since this block was live) but weaker.
    pub bytenr_consistent: bool,
    /// Transaction that wrote the block.
    pub generation: u64,
    /// Owning tree objectid (5 = FS tree, 2 = extent tree, …).
    pub owner: u64,
    /// Item's key type (`ty::DIR_ITEM` etc.).
    pub item_ty: u8,
    /// Item key — objectid and offset.
    pub key_objectid: u64,
    pub key_offset: u64,
    /// Absolute physical offset of the item body.
    pub item_offset: u64,
    /// Node CRC32C verdict (`None` = non-crc32c checksum type).
    pub csum_ok: Option<bool>,
    pub payload: RemnantPayload,
}

/// Scan tallies.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemnantStats {
    /// Free-space bytes swept.
    pub bytes_scanned: u64,
    /// Candidate positions probed.
    pub probes: u64,
    /// Blocks whose fsid+geometry looked header-like.
    pub header_hits: u64,
    /// Blocks whose CRC32C verified.
    pub crc_verified: u64,
    /// Blocks that looked header-like but failed CRC (dead/partial).
    pub crc_failed: u64,
    /// Remnant items emitted.
    pub hits: u64,
    /// Read errors tolerated.
    pub io_errors: u64,
}

/// Is `(level, nritems)` plausible for a `nodesize` block?
fn plausible_items(level: u8, nritems: u32, nodesize: u32) -> bool {
    if level > 8 {
        return false; // BTRFS_MAX_LEVEL
    }
    let slot = if level == 0 {
        ITEM_SIZE as u32
    } else {
        ondisk::KEY_PTR_SIZE as u32
    };
    nritems <= nodesize.saturating_sub(HEADER_SIZE as u32) / slot
}

/// Probe one physical offset for a valid BTRFS tree block; on success
/// parse its leaf items and emit remnants. `block_off` is absolute
/// physical; `data` is the already-read header window.
#[allow(clippy::too_many_arguments)]
fn probe_block(
    fs: &BtrfsFs,
    block_off: u64,
    head: &[u8],
    emit: &mut dyn FnMut(BtrfsRemnant),
    stats: &mut RemnantStats,
) {
    let Some(header) = Header::parse(head) else {
        return;
    };
    // Cheap rejects before paying for the full block read + CRC.
    if header.fsid != fs.sb.fsid
        || !plausible_items(header.level, header.nritems, fs.sb.nodesize)
        || header.generation == 0
    {
        return;
    }
    stats.header_hits += 1;
    let nodesize = fs.sb.nodesize as usize;
    let Ok(block) = fs.src.read_slice(block_off, nodesize) else {
        stats.io_errors += 1;
        return;
    };
    if block.len() < nodesize {
        stats.io_errors += 1;
        return;
    }
    let csum_ok = if fs.sb.csum_type == CSUM_CRC32C {
        let stored = u32::from_le_bytes(header.csum[0..4].try_into().unwrap_or([0; 4]));
        let ok = crc32fast::hash(&block[CSUM_SIZE..nodesize]) == stored;
        if ok {
            stats.crc_verified += 1;
        } else {
            stats.crc_failed += 1;
        }
        Some(ok)
    } else {
        None
    };
    // A failed CRC means the block is dead residue — partial overwrites
    // happen mid-block — so report only verified blocks' items. The
    // failed count stays in stats as "blocks were here" evidence.
    if csum_ok == Some(false) {
        return;
    }
    if header.level != 0 {
        return; // internal nodes carry keyptrs only — little item value
    }
    let bytenr_consistent =
        fs.map.logical_to_physical(header.bytenr) == Some(block_off);

    let mut pos = HEADER_SIZE;
    for _ in 0..header.nritems {
        let Some(item) = Item::parse(&block, pos) else {
            break;
        };
        pos += ITEM_SIZE;
        let body_off = HEADER_SIZE + item.offset as usize;
        let body_end = body_off.saturating_add(item.size as usize);
        if body_off < HEADER_SIZE || body_end > block.len() {
            continue;
        }
        let body = &block[body_off..body_end];
        let item_offset = block_off + body_off as u64;
        let payload = match item.key.ty {
            ty::DIR_ITEM | ty::DIR_INDEX | ty::XATTR_ITEM => {
                match DirItem::parse(body, 0) {
                    Some(d) => RemnantPayload::DirEntry {
                        dir_ino: item.key.objectid,
                        ino: d.location.objectid,
                        name: d
                            .name(body)
                            .map(|n| crate::index::name_str(n))
                            .unwrap_or_default(),
                        file_type: d.ty,
                        name_hash: item.key.offset,
                        transid: d.transid,
                    },
                    None => RemnantPayload::Other,
                }
            }
            ty::INODE_ITEM => match InodeItem::parse(body, 0) {
                Some(i) => RemnantPayload::Inode {
                    ino: item.key.objectid,
                    size: i.size,
                    nlink: i.nlink,
                    mode: i.mode,
                    gen: i.generation,
                    times: [
                        i.atime.sec, i.ctime.sec, i.mtime.sec, i.otime.sec,
                    ],
                },
                None => RemnantPayload::Other,
            },
            ty::EXTENT_DATA => match FileExtentItem::parse(body) {
                Some(x) => {
                    let reallocated = x.disk_bytenr != 0
                        && !fs
                            .extent_index
                            .overlapping(x.disk_bytenr, x.disk_num_bytes)
                            .is_empty();
                    RemnantPayload::Extent {
                        ino: item.key.objectid,
                        file_offset: item.key.offset,
                        disk_bytenr: x.disk_bytenr,
                        disk_num_bytes: x.disk_num_bytes,
                        num_bytes: x.num_bytes,
                        compression: x.compression,
                        reallocated,
                    }
                }
                None => RemnantPayload::Other,
            },
            _ => continue, // not individually reportable
        };
        stats.hits += 1;
        emit(BtrfsRemnant {
            offset: block_off,
            logical: header.bytenr,
            bytenr_consistent,
            generation: header.generation,
            owner: header.owner,
            item_ty: item.key.ty,
            key_objectid: item.key.objectid,
            key_offset: item.key.offset,
            item_offset,
            csum_ok,
            payload,
        });
    }
}

/// Sweep the volume's unallocated ranges for stale tree blocks and emit
/// the leaf items they still hold. Blocks are probed at `sectorsize`
/// alignment inside each free physical range (chunk stripes are
/// sector-aligned, so nodesize-aligned logical blocks stay
/// sector-aligned physically).
pub fn scan_remnants(fs: &BtrfsFs, mut emit: impl FnMut(BtrfsRemnant)) -> RemnantStats {
    let mut stats = RemnantStats::default();
    let step = fs.sb.sectorsize.max(512) as u64;
    for (off, len) in fs.unallocated_ranges() {
        stats.bytes_scanned = stats.bytes_scanned.saturating_add(len);
        let end = off.saturating_add(len).min(fs.src.len());
        let mut pos = off;
        while pos + HEADER_SIZE as u64 <= end {
            stats.probes += 1;
            match fs.src.read_slice(pos, HEADER_SIZE) {
                Ok(head) => probe_block(fs, pos, &head, &mut emit, &mut stats),
                Err(_) => stats.io_errors += 1,
            }
            pos += step;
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

fn item_ty_name(ty: u8) -> &'static str {
    match ty {
        t if t == ty::INODE_ITEM => "inode_item",
        t if t == ty::DIR_ITEM => "dir_item",
        t if t == ty::DIR_INDEX => "dir_index",
        t if t == ty::XATTR_ITEM => "xattr_item",
        t if t == ty::EXTENT_DATA => "extent_data",
        _ => "other",
    }
}

/// Render one remnant as a JSONL line — same interchange role as
/// `sutram_ntfs::remnants::to_jsonl`.
pub fn to_jsonl(r: &BtrfsRemnant) -> String {
    let mut s = String::with_capacity(320);
    s.push_str("{\"kind\":\"BTRFS_ITEM\",\"item_ty\":");
    esc(item_ty_name(r.item_ty), &mut s);
    s.push_str(",\"off\":");
    s.push_str(&r.item_offset.to_string());
    s.push_str(",\"block_off\":");
    s.push_str(&r.offset.to_string());
    s.push_str(",\"logical\":");
    s.push_str(&r.logical.to_string());
    s.push_str(",\"bytenr_ok\":");
    s.push_str(if r.bytenr_consistent { "true" } else { "false" });
    s.push_str(",\"gen\":");
    s.push_str(&r.generation.to_string());
    s.push_str(",\"tree\":");
    s.push_str(&r.owner.to_string());
    if let Some(ok) = r.csum_ok {
        s.push_str(",\"csum_ok\":");
        s.push_str(if ok { "true" } else { "false" });
    }
    match &r.payload {
        RemnantPayload::DirEntry {
            dir_ino,
            ino,
            name,
            file_type,
            name_hash,
            transid,
        } => {
            s.push_str(",\"dir_ino\":");
            s.push_str(&dir_ino.to_string());
            s.push_str(",\"ino\":");
            s.push_str(&ino.to_string());
            s.push_str(",\"name\":");
            esc(name, &mut s);
            s.push_str(",\"ft\":");
            s.push_str(&file_type.to_string());
            s.push_str(",\"name_hash\":");
            s.push_str(&name_hash.to_string());
            s.push_str(",\"transid\":");
            s.push_str(&transid.to_string());
        }
        RemnantPayload::Inode {
            ino,
            size,
            nlink,
            mode,
            gen,
            times,
        } => {
            s.push_str(",\"ino\":");
            s.push_str(&ino.to_string());
            s.push_str(",\"size\":");
            s.push_str(&size.to_string());
            s.push_str(",\"nlink\":");
            s.push_str(&nlink.to_string());
            s.push_str(&format!(",\"mode\":\"{mode:o}\",\"gen\":{gen}"));
            s.push_str(",\"times\":[");
            for (i, t) in times.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&t.to_string());
            }
            s.push(']');
        }
        RemnantPayload::Extent {
            ino,
            file_offset,
            disk_bytenr,
            disk_num_bytes,
            num_bytes,
            compression,
            reallocated,
        } => {
            s.push_str(",\"ino\":");
            s.push_str(&ino.to_string());
            s.push_str(",\"file_offset\":");
            s.push_str(&file_offset.to_string());
            s.push_str(",\"disk_bytenr\":");
            s.push_str(&disk_bytenr.to_string());
            s.push_str(",\"disk_num_bytes\":");
            s.push_str(&disk_num_bytes.to_string());
            s.push_str(",\"num_bytes\":");
            s.push_str(&num_bytes.to_string());
            s.push_str(",\"compression\":");
            s.push_str(&compression.to_string());
            s.push_str(",\"recovery\":");
            esc(if *reallocated { "reallocated" } else { "survives" }, &mut s);
        }
        RemnantPayload::Other => {}
    }
    s.push('}');
    s
}

/// Convenience: run the scan and stream JSONL to `w`.
pub fn scan_to_jsonl(fs: &BtrfsFs, w: &mut dyn Write) -> Result<RemnantStats> {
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
