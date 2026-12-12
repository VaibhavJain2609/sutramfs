//! Block-group descriptor table (GDT) decoding.
//!
//! Group descriptors are `s_desc_size` bytes each (32 without the 64bit
//! feature, ≥32 with it). For 1 KiB volumes the GDT starts at block 2,
//! otherwise at block 1 — [`Superblock::gdt_offset`] computes it.

use sutram_fs::{FsError, Result};
use sutram_io::{le, ByteSource};

use crate::superblock::{Superblock, INCOMPAT_64BIT, RO_GDT_CSUM};

/// `bg_flags`: inode table and bitmap uninitialised.
pub(crate) const BG_INODE_UNINIT: u16 = 0x0001;
/// `bg_flags`: block bitmap uninitialised.
pub(crate) const BG_BLOCK_UNINIT: u16 = 0x0002;
/// `bg_flags`: inode table zeroed past `bg_itable_unused`.
pub(crate) const BG_INODE_ZEROED: u16 = 0x0004;

/// One block-group descriptor.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GroupDesc {
    /// Block holding the group's block-allocation bitmap.
    pub block_bitmap: u64,
    /// Block holding the group's inode-allocation bitmap.
    pub inode_bitmap: u64,
    /// First block of the group's inode table.
    pub inode_table: u64,
    pub free_blocks: u32,
    pub free_inodes: u32,
    pub used_dirs: u32,
    pub flags: u16,
    /// Inodes at the tail of the table never used (for `INODE_ZEROED`).
    pub itable_unused: u32,
    /// Absolute byte offset of this descriptor (provenance).
    pub disk_offset: u64,
    /// Historical `bg_checksum` result used by ordinary traversal.
    pub csum_ok: Option<bool>,
    /// On-disk `bg_checksum` verification for allocation evidence, including
    /// legacy `gdt_csum`. `None` means neither feature is advertised.
    pub evidence_csum_ok: Option<bool>,
    block_bitmap_csum_lo: u16,
    /// `None` when the descriptor does not contain the high checksum field.
    block_bitmap_csum_hi: Option<u16>,
    inode_bitmap_csum_lo: u16,
    /// `None` when the descriptor does not contain the high checksum field.
    inode_bitmap_csum_hi: Option<u16>,
}

impl GroupDesc {
    /// Decode one descriptor from `buf` at `off` (relative), honouring the
    /// 64-bit high halves when `has_64bit` is set.
    pub(crate) fn parse(
        buf: &[u8],
        off: usize,
        has_64bit: bool,
        disk_offset: u64,
    ) -> Option<Self> {
        let get16 = |o: usize| le::u16(buf, off + o).unwrap_or(0) as u32;
        let get32 = |o: usize| le::u32(buf, off + o).unwrap_or(0) as u64;
        let mut d = GroupDesc {
            block_bitmap: get32(0x00),
            inode_bitmap: get32(0x04),
            inode_table: get32(0x08),
            free_blocks: get16(0x0C),
            free_inodes: get16(0x0E),
            used_dirs: get16(0x10),
            flags: get16(0x12) as u16,
            itable_unused: get16(0x1C),
            disk_offset,
            csum_ok: None,
            evidence_csum_ok: None,
            block_bitmap_csum_lo: get16(0x18) as u16,
            block_bitmap_csum_hi: None,
            inode_bitmap_csum_lo: get16(0x1A) as u16,
            inode_bitmap_csum_hi: None,
        };
        if has_64bit {
            d.block_bitmap |= get32(0x20) << 32;
            d.inode_bitmap |= get32(0x24) << 32;
            d.inode_table |= get32(0x28) << 32;
            d.free_blocks |= get16(0x2C) << 16;
            d.free_inodes |= get16(0x2E) << 16;
            d.used_dirs |= get16(0x30) << 16;
            // bg_itable_unused_hi @0x32 (0x34 is bg_exclude_bitmap_hi).
            d.itable_unused |= get16(0x32) << 16;
        }
        Some(d)
    }

    /// Verify the inode bitmap bytes covered by `metadata_csum`.
    pub(crate) fn inode_bitmap_csum_ok(&self, seed: u32, bitmap: &[u8]) -> bool {
        Self::bitmap_csum_ok(
            seed,
            bitmap,
            self.inode_bitmap_csum_lo,
            self.inode_bitmap_csum_hi,
        )
    }

    /// Verify the block bitmap bytes covered by `metadata_csum`.
    pub(crate) fn block_bitmap_csum_ok(&self, seed: u32, bitmap: &[u8]) -> bool {
        Self::bitmap_csum_ok(
            seed,
            bitmap,
            self.block_bitmap_csum_lo,
            self.block_bitmap_csum_hi,
        )
    }

    fn bitmap_csum_ok(seed: u32, bitmap: &[u8], lo: u16, hi: Option<u16>) -> bool {
        let crc = crate::csum::crc32c(seed, bitmap);
        match hi {
            Some(hi) => crc == ((u32::from(hi) << 16) | u32::from(lo)),
            None => crc as u16 == lo,
        }
    }
}

/// Read the whole GDT. Bounded by `groups_count * desc_size` — live
/// metadata, not image bytes.
pub(crate) fn read_gdt(src: &dyn ByteSource, sb: &Superblock) -> Result<Vec<GroupDesc>> {
    let has_64bit = sb.feature_incompat & INCOMPAT_64BIT != 0;
    let has_legacy_csum = sb.feature_ro_compat & RO_GDT_CSUM != 0;
    let desc = sb.desc_size as u64;
    let total = sb.groups_count as u64 * desc;
    let off = sb.gdt_offset();
    let raw = src.read_slice(off, total as usize).map_err(FsError::Io)?;
    if (raw.len() as u64) < total {
        return Err(FsError::truncated(off, total, raw.len() as u64));
    }
    let seed = sb.csum_seed();
    let mut out = Vec::with_capacity(sb.groups_count as usize);
    for g in 0..sb.groups_count {
        let rel = g as usize * desc as usize;
        match GroupDesc::parse(&raw, rel, has_64bit, off + rel as u64) {
            Some(mut d) => {
                let descriptor = &raw[rel..rel + desc as usize];
                if let Some(s) = seed {
                    d.csum_ok = crate::csum::gdt_ok(s, g, descriptor, sb.desc_size);
                    d.evidence_csum_ok = Some(crate::csum::gdt_metadata_csum_ok(s, g, descriptor));
                    // Decode within the descriptor, not into the next group's bytes.
                    if has_64bit {
                        d.block_bitmap_csum_hi = le::u16(descriptor, 0x38);
                        d.inode_bitmap_csum_hi = le::u16(descriptor, 0x3A);
                    }
                } else if has_legacy_csum {
                    d.evidence_csum_ok =
                        Some(crate::csum::gdt_legacy_csum_ok(&sb.uuid_raw, g, descriptor));
                }
                out.push(d);
            }
            None => {
                return Err(FsError::corrupt(
                    off + rel as u64,
                    "short group descriptor".to_string(),
                ))
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::superblock::{INCOMPAT_64BIT, RO_GDT_CSUM, RO_METADATA_CSUM};

    fn read_test_descriptor(features_ro: u32, desc: &[u8]) -> (GroupDesc, Option<u32>) {
        let mut src = vec![0; 2048 + desc.len()];
        let sb = &mut src[1024..2048];
        for (offset, value) in [
            (0x00, 16_u32),
            (0x04, 256),
            (0x14, 1),
            (0x20, 256),
            (0x28, 16),
        ] {
            sb[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        sb[0x38..0x3A].copy_from_slice(&0xEF53_u16.to_le_bytes());
        sb[0x64..0x68].copy_from_slice(&features_ro.to_le_bytes());
        if desc.len() == 64 {
            sb[0x60..0x64].copy_from_slice(&INCOMPAT_64BIT.to_le_bytes());
            sb[0xFE..0x100].copy_from_slice(&64_u16.to_le_bytes());
        }
        src[2048..].copy_from_slice(desc);
        let sb = Superblock::parse(&src).unwrap();
        (read_gdt(&src, &sb).unwrap()[0], sb.csum_seed())
    }

    #[test]
    fn descriptor_evidence_distinguishes_absent_and_legacy_checksum() {
        let mut desc = [0u8; 32];
        let (d, _) = read_test_descriptor(0, &desc);
        assert_eq!(d.evidence_csum_ok, None);
        let (d, _) = read_test_descriptor(RO_GDT_CSUM, &desc);
        assert_eq!(d.evidence_csum_ok, Some(false));
        desc[0x1E..0x20].copy_from_slice(&0x107F_u16.to_le_bytes());
        let (d, _) = read_test_descriptor(RO_GDT_CSUM, &desc);
        assert_eq!(d.evidence_csum_ok, Some(true));
        assert_eq!(d.csum_ok, None);
    }

    #[test]
    fn block_bitmap_checksum_uses_the_present_width() {
        // e2fsprogs 1.47.4: UUID-derived seed, bitmap CRC 0xBAAD_BA5F.
        let mut desc = [0u8; 64];
        let bitmap = b"123456789";
        desc[0x18..0x1A].copy_from_slice(&0xBA5F_u16.to_le_bytes());
        desc[0x1E..0x20].copy_from_slice(&0x6541_u16.to_le_bytes());
        let (d, seed) = read_test_descriptor(RO_METADATA_CSUM, &desc[..32]);
        assert_eq!(d.evidence_csum_ok, Some(true));
        assert!(d.block_bitmap_csum_ok(seed.unwrap(), bitmap));
        assert!(!d.block_bitmap_csum_ok(seed.unwrap(), b"123456788"));

        desc[0x1E..0x20].copy_from_slice(&0x27E9_u16.to_le_bytes());
        let (d, seed) = read_test_descriptor(RO_METADATA_CSUM, &desc);
        assert_eq!(d.evidence_csum_ok, Some(true));
        assert!(!d.block_bitmap_csum_ok(seed.unwrap(), bitmap));

        desc[0x38..0x3A].copy_from_slice(&0xBAAD_u16.to_le_bytes());
        desc[0x1E..0x20].copy_from_slice(&0xFCA8_u16.to_le_bytes());
        let (d, seed) = read_test_descriptor(RO_METADATA_CSUM | RO_GDT_CSUM, &desc);
        assert_eq!(d.evidence_csum_ok, Some(true));
        assert!(d.block_bitmap_csum_ok(seed.unwrap(), bitmap));
    }
}
