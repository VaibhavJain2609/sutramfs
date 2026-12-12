//! Compact (32 byte) and extended (64 byte) EROFS inodes.

use std::time::Duration;

use sutram_fs::{EntryKind, FsError, FsTimestamp, Result};
use sutram_io::ByteSource;

use crate::disk::{read_exact, Fields};
use crate::superblock::{SuperBlock, INCOMPAT_CHUNKED_FILE};

#[derive(Clone, Copy)]
pub(crate) enum Layout {
    Plain(u32),
    Inline(u32),
    Compressed { compact: bool },
    Chunked { size: u64, indexed: bool },
}

impl Layout {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Plain(_) => "flat_plain",
            Self::Inline(_) => "flat_inline",
            Self::Compressed { compact: false } => "compressed_full",
            Self::Compressed { compact: true } => "compressed_compact",
            Self::Chunked { .. } => "chunk_based",
        }
    }
}

pub(crate) struct Inode {
    pub(crate) nid: u64,
    pub(crate) offset: u64,
    pub(crate) payload: u64,
    pub(crate) layout: Layout,
    pub(crate) size: u64,
    pub(crate) mode: u16,
    pub(crate) kind: EntryKind,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) nlink: u32,
    pub(crate) mtime: FsTimestamp,
    pub(crate) mtime_nsec: u32,
}

impl Inode {
    pub(crate) fn read(
        src: &dyn ByteSource,
        sb: &SuperBlock,
        nid: u64,
        reference: u64,
    ) -> Result<Self> {
        let offset = sb.inode_offset(nid, reference)?;
        let mut compact = [0; 32];
        sb.check_inode_range(offset, compact.len() as u64, reference)?;
        read_exact(src, offset, &mut compact)?;
        let f = Fields(&compact, offset);
        let format = f.u16(0)?;
        if format & !0x1f != 0 {
            return Err(FsError::unsupported(format!(
                "EROFS i_format {format:#x} at {offset:#x}"
            )));
        }
        let mode = f.u16(4)?;
        let kind = match mode >> 12 {
            0x4 => EntryKind::Directory,
            0x8 => EntryKind::File,
            0xa => EntryKind::Symlink,
            0x1 | 0x2 | 0x6 | 0xc => EntryKind::Other,
            _ => return Err(FsError::corrupt(offset + 4, "invalid EROFS inode mode")),
        };
        let extended = format & 1 != 0;
        let nlink_one = !extended && kind != EntryKind::Directory && format & 0x10 != 0;
        let layout_id = (format >> 1) & 7;
        let layout = match layout_id {
            0 | 2 => {
                if kind != EntryKind::Other && (extended || nlink_one) && f.u16(6)? != 0 {
                    return Err(FsError::unsupported(format!(
                        "EROFS 48-bit inode block address at {offset:#x}"
                    )));
                }
                if layout_id == 0 {
                    Layout::Plain(f.u32(16)?)
                } else {
                    Layout::Inline(f.u32(16)?)
                }
            }
            1 | 3 => Layout::Compressed {
                compact: layout_id == 3,
            },
            4 => {
                if sb.incompat & INCOMPAT_CHUNKED_FILE == 0 {
                    return Err(FsError::corrupt(
                        offset,
                        "EROFS chunk layout without CHUNKED_FILE feature",
                    ));
                }
                let chunk_format = f.u16(16)?;
                if chunk_format & !0x3f != 0 {
                    return Err(FsError::unsupported(format!(
                        "EROFS chunk format {chunk_format:#x} at {:#x}",
                        offset + 16
                    )));
                }
                Layout::Chunked {
                    size: sb.block_size << (chunk_format & 0x1f),
                    indexed: chunk_format & 0x20 != 0,
                }
            }
            _ => {
                return Err(FsError::unsupported(format!(
                    "EROFS inode layout {layout_id} at {offset:#x}"
                )))
            }
        };
        let xattr_count = u64::from(f.u16(2)?);
        let xattr_size = if xattr_count == 0 {
            0
        } else {
            12 + (xattr_count - 1) * 4
        };
        let header_len = if extended { 64 } else { 32 };
        sb.check_inode_range(offset, header_len + xattr_size, offset + 2)?;
        let payload = offset + header_len + xattr_size;
        let (size, uid, gid, nlink, raw, seconds, nsec) = if extended {
            let mut buf = [0; 32];
            read_exact(src, offset + 32, &mut buf)?;
            let tail = Fields(&buf, offset + 32);
            let raw = tail.u64(0)?;
            (
                f.u64(8)?,
                f.u32(24)?,
                f.u32(28)?,
                tail.u32(12)?,
                raw,
                Some(raw as i64),
                tail.u32(8)?,
            )
        } else {
            let delta = u64::from(f.u32(12)?);
            let nlink = if nlink_one { 1 } else { u32::from(f.u16(6)?) };
            (
                u64::from(f.u32(8)?),
                u32::from(f.u16(24)?),
                u32::from(f.u16(26)?),
                nlink,
                delta,
                sb.epoch.checked_add(delta as i64),
                sb.fixed_nsec,
            )
        };
        if size > i64::MAX as u64 {
            return Err(FsError::corrupt(
                offset + 8,
                "EROFS inode size exceeds signed 64-bit length",
            ));
        }
        if kind == EntryKind::Other && (size != 0 || layout_id != 0) {
            return Err(FsError::corrupt(
                offset,
                "EROFS special inode has a data payload",
            ));
        }
        let value = seconds
            .filter(|&seconds| nsec < 1_000_000_000 && (seconds != 0 || nsec != 0))
            .and_then(|seconds| {
                i64::try_from(i128::from(seconds) * 1_000_000_000 + i128::from(nsec)).ok()
            });
        let (raw_encoding, granularity) = if extended {
            ("erofs-unix-seconds", Duration::from_nanos(1))
        } else {
            ("erofs-epoch-delta-seconds", Duration::from_secs(1))
        };
        Ok(Self {
            nid,
            offset,
            payload,
            layout,
            size,
            mode,
            kind,
            uid,
            gid,
            nlink,
            mtime: FsTimestamp {
                value,
                raw_value: raw,
                raw_encoding,
                granularity,
            },
            mtime_nsec: nsec,
        })
    }
}
