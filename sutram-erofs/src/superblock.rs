//! 32-bit superblock layout from Linux `fs/erofs/erofs_fs.h` and `super.c`.

use sutram_fs::{DetectConfidence, FsError, Result};
use sutram_io::ByteSource;

use crate::disk::{read_exact, within, Fields};

const SUPER_OFFSET: u64 = 1024;
const SUPER_SIZE: usize = 128;
const MAGIC: u32 = 0xe0f5_e1e2;
const COMPAT_CHECKSUM: u32 = 1;
pub(crate) const INCOMPAT_CHUNKED_FILE: u32 = 4;
// 0x08 also denotes a compression feature, so check the actual device count.
// Compression feature bits do not change the layout of uncompressed inodes.
const KNOWN_32_BIT_FEATURES: u32 = 0x7f;
pub(crate) const MAX_BLOCK_SIZE: usize = 4096;
pub(crate) const SLOT_SIZE: u64 = 32;

pub(crate) enum Checksum {
    Absent,
    Verified,
    Mismatch,
    Unavailable { needed: u64, available: u64 },
}

impl Checksum {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Verified => "verified",
            Self::Mismatch => "mismatch",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

pub(crate) struct SuperBlock {
    pub(crate) block_size: u64,
    pub(crate) blocks: u64,
    pub(crate) volume_len: u64,
    pub(crate) acquired_len: u64,
    pub(crate) checksum: Checksum,
    pub(crate) root_nid: u64,
    pub(crate) nodes: u64,
    pub(crate) meta_offset: u64,
    pub(crate) epoch: i64,
    pub(crate) fixed_nsec: u32,
    pub(crate) compat: u32,
    pub(crate) incompat: u32,
    pub(crate) uuid: Option<String>,
    pub(crate) label: Option<String>,
    pub(crate) compression_algorithms: u16,
    pub(crate) super_end: u64,
}

impl SuperBlock {
    pub(crate) fn detect(src: &dyn ByteSource) -> DetectConfidence {
        match Self::read(src) {
            Ok(sb) if sb.require_complete().is_ok() => DetectConfidence::Certain,
            Ok(_) => DetectConfidence::Medium,
            Err(FsError::Unsupported { .. }) => DetectConfidence::High,
            Err(FsError::Truncated { .. }) => {
                let mut prefix = [0; 13];
                if read_exact(src, SUPER_OFFSET, &mut prefix).is_ok()
                    && prefix[..4] == MAGIC.to_le_bytes()
                    && (9..=16).contains(&prefix[12])
                {
                    DetectConfidence::Low
                } else {
                    DetectConfidence::None
                }
            }
            Err(_) => DetectConfidence::None,
        }
    }

    pub(crate) fn read(src: &dyn ByteSource) -> Result<Self> {
        let mut buf = [0; SUPER_SIZE];
        read_exact(src, SUPER_OFFSET, &mut buf)?;
        let f = Fields(&buf, SUPER_OFFSET);
        if f.u32(0)? != MAGIC {
            return Err(FsError::corrupt(SUPER_OFFSET, "missing EROFS magic"));
        }
        let shift = f.u8(12)?;
        if !(9..=16).contains(&shift) {
            return Err(FsError::corrupt(
                SUPER_OFFSET + 12,
                "invalid EROFS block size",
            ));
        }
        let block_size = 1u64 << shift;
        if block_size > MAX_BLOCK_SIZE as u64 {
            return Err(FsError::unsupported("EROFS block size above 4096 bytes"));
        }
        let compat = f.u32(8)?;
        let incompat = f.u32(80)?;
        if incompat & !KNOWN_32_BIT_FEATURES != 0 {
            return Err(FsError::unsupported(format!(
                "EROFS incompatible feature bits {:#x} (including 48-bit addresses or metadata boxes)",
                incompat & !KNOWN_32_BIT_FEATURES
            )));
        }
        if f.u16(86)? != 0 {
            return Err(FsError::unsupported("EROFS external devices"));
        }
        if f.u8(90)? != 0 {
            return Err(FsError::unsupported("EROFS separate directory block size"));
        }
        let blocks = u64::from(f.u32(36)?);
        let volume_len = block_size * blocks;
        let super_size = SUPER_SIZE as u64 + u64::from(f.u8(13)?) * 16;
        let super_end = SUPER_OFFSET + super_size;
        if super_end > MAX_BLOCK_SIZE as u64 {
            return Err(FsError::corrupt(
                SUPER_OFFSET + 13,
                "EROFS superblock extensions exceed the superblock area",
            ));
        }
        within(SUPER_OFFSET, super_size, volume_len, SUPER_OFFSET + 36)?;
        let meta_offset = u64::from(f.u32(40)?) * block_size;
        let nodes = f.u64(16)?;
        if nodes == 0 || nodes > volume_len / SLOT_SIZE {
            return Err(FsError::corrupt(
                SUPER_OFFSET + 16,
                "invalid EROFS inode count",
            ));
        }
        let fixed_nsec = f.u32(32)?;
        if fixed_nsec >= 1_000_000_000 {
            return Err(FsError::corrupt(
                SUPER_OFFSET + 32,
                "invalid EROFS superblock nanoseconds",
            ));
        }
        let acquired_len = src.len().min(volume_len);
        let checksum = if compat & COMPAT_CHECKSUM != 0 {
            let len = if block_size > SUPER_OFFSET {
                block_size - SUPER_OFFSET
            } else {
                block_size
            };
            within(SUPER_OFFSET, len, volume_len, SUPER_OFFSET + 36)?;
            verify_checksum(src, len as usize, f.u32(4)?)?
        } else {
            Checksum::Absent
        };
        let label = f.bytes(64, 16)?;
        let label = label.split(|&b| b == 0).next().unwrap_or_default();
        let sb = Self {
            block_size,
            blocks,
            volume_len,
            acquired_len,
            checksum,
            root_nid: u64::from(f.u16(14)?),
            nodes,
            meta_offset,
            epoch: f.u64(24)? as i64,
            fixed_nsec,
            compat,
            incompat,
            uuid: uuid(f.bytes(48, 16)?),
            label: (!label.is_empty()).then(|| String::from_utf8_lossy(label).into_owned()),
            compression_algorithms: f.u16(84)?,
            super_end,
        };
        let root_offset = sb.inode_offset(sb.root_nid, SUPER_OFFSET + 14)?;
        sb.check_inode_range(root_offset, SLOT_SIZE, SUPER_OFFSET + 14)?;
        Ok(sb)
    }

    pub(crate) fn require_complete(&self) -> Result<()> {
        if self.acquired_len < self.volume_len {
            return Err(FsError::truncated(0, self.volume_len, self.acquired_len));
        }
        match self.checksum {
            Checksum::Mismatch => Err(FsError::corrupt(
                SUPER_OFFSET + 4,
                "EROFS superblock checksum mismatch",
            )),
            Checksum::Unavailable { needed, available } => {
                Err(FsError::truncated(SUPER_OFFSET, needed, available))
            }
            Checksum::Absent | Checksum::Verified => Ok(()),
        }
    }

    pub(crate) fn inode_offset(&self, nid: u64, field: u64) -> Result<u64> {
        if nid & (1 << 63) != 0 {
            return Err(FsError::unsupported(format!(
                "EROFS metadata box NID at {field:#x}"
            )));
        }
        nid.checked_mul(SLOT_SIZE)
            .and_then(|n| self.meta_offset.checked_add(n))
            .ok_or_else(|| FsError::corrupt(field, "EROFS inode address overflow"))
    }

    pub(crate) fn check_inode_range(&self, offset: u64, len: u64, field: u64) -> Result<()> {
        within(offset, len, self.volume_len, field)?;
        if offset < self.super_end && offset + len > SUPER_OFFSET {
            return Err(FsError::corrupt(
                field,
                "EROFS inode metadata overlaps the superblock",
            ));
        }
        Ok(())
    }
}

fn uuid(bytes: &[u8]) -> Option<String> {
    use std::fmt::Write as _;

    if bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let mut hex = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            hex.push('-');
        }
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

fn verify_checksum(src: &dyn ByteSource, len: usize, expected: u32) -> Result<Checksum> {
    let mut bytes = [0; MAX_BLOCK_SIZE];
    let bytes = &mut bytes[..len];
    match read_exact(src, SUPER_OFFSET, bytes) {
        Err(FsError::Truncated {
            needed, available, ..
        }) => return Ok(Checksum::Unavailable { needed, available }),
        result => result?,
    }
    // The formatter calculates CRC32C with the checksum field zero.
    bytes[4..8].fill(0);
    Ok(if crc32c(bytes) == expected {
        Checksum::Verified
    } else {
        Checksum::Mismatch
    })
}

// Reflected Castagnoli CRC, initial seed all ones, no final complement.
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn matches_crc32c_check_value_without_final_complement() {
        assert_eq!(crc32c(b"123456789"), !0xe306_9283);
    }

    #[test]
    fn matches_linux_seed_after_magic_and_zero_checksum() {
        assert_eq!(crc32c(b"\xe2\xe1\xf5\xe0\0\0\0\0"), 0x5045_b54a);
    }
}
