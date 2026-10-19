//! crc32c (Castagnoli) verification of ext4 `metadata_csum` structures.
//!
//! Every modern ext4 metadata structure carries a crc32c checksum seeded
//! from `s_checksum_seed` (when `INCOMPAT_CSUM_SEED` is set) or from
//! `crc32c(~0, uuid)`. A mismatch is forensic evidence — bit-rot, torn
//! writes, or deliberate tampering — so verification is always reported,
//! never used to skip parsing.
//!
//! [`crc32c`] mirrors the Linux `crc32c(seed, buf)` contract exactly (the
//! same convention `sutram-xfs::crc` documents and e2fsprogs'
//! `ext2fs_crc32c_le` implements): the seed is the running CRC state
//! verbatim and the return value is the raw final state — **no** implicit
//! complement. ext4 stores that raw value in the checksum field.
//!
//! Verified here:
//!
//! * **superblock** — `s_checksum` @0x3FC over `sb[0..0x3FC]`, seed `~0`.
//! * **group descriptors** — `bg_checksum` @0x1E (plus `bg_checksum_hi`
//!   @0x3E when `desc_size == 64`) over `seed || le32(group) || desc`
//!   with the checksum fields zeroed.
//! * **inodes** — `i_checksum_lo` @0x7C (plus `i_checksum_hi` @0x82 when
//!   `i_extra_isize` covers it) over `seed || le32(ino) || le32(gen) ||
//!   inode[0..s_inode_size]` with the checksum fields zeroed.

/// Reflected CRC-32C (poly 0x82F63B78), kernel raw-state convention:
/// `crc32c(seed, a)` then `crc32c(crc, b)` equals `crc32c(seed, a ++ b)`.
pub(crate) fn crc32c(seed: u32, buf: &[u8]) -> u32 {
    const fn make_table() -> [u32; 256] {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    }
    const TABLE: [u32; 256] = make_table();
    let mut crc = seed;
    for &b in buf {
        crc = TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// `s_checksum` lives at 0x3FC of the 1024-byte superblock.
pub(crate) const SB_CSUM_OFF: usize = 0x3FC;

/// Verify the superblock's own `s_checksum`. Returns `None` when the
/// checksum is absent (no `metadata_csum`) or the buffer is short.
pub(crate) fn superblock_ok(raw: &[u8], metadata_csum: bool) -> Option<bool> {
    if !metadata_csum || raw.len() < 0x400 {
        return None;
    }
    let stored = u32::from_le_bytes(raw[SB_CSUM_OFF..SB_CSUM_OFF + 4].try_into().ok()?);
    Some(crc32c(!0, &raw[..SB_CSUM_OFF]) == stored)
}

/// `s_checksum_seed` (superblock offset 0x270).
pub(crate) const SB_SEED_OFF: usize = 0x270;

/// Metadata checksum seed: `s_checksum_seed` when `INCOMPAT_CSUM_SEED`,
/// else `crc32c(~0, uuid)` — matching `sbi->s_csum_seed` in the kernel.
pub(crate) fn seed(
    metadata_csum: bool,
    has_seed_feature: bool,
    seed_raw: u32,
    uuid: &[u8; 16],
) -> Option<u32> {
    if !metadata_csum {
        return None;
    }
    Some(if has_seed_feature {
        seed_raw
    } else {
        crc32c(!0, uuid)
    })
}

/// Verify one group descriptor's `bg_checksum` (+ `_hi` for 64-byte
/// descriptors). `desc` is the raw descriptor, `g` its group number.
pub(crate) fn gdt_ok(seed: u32, g: u32, desc: &[u8], desc_size: u16) -> Option<bool> {
    let n = desc_size as usize;
    if n < 0x20 || desc.len() < n {
        return None;
    }
    let stored_lo = u32::from(u16::from_le_bytes([desc[0x1E], desc[0x1F]]));
    // bg_checksum_hi @0x3E exists in 64-byte descriptors, but mkfs tools
    // commonly leave it zero — verify it only when actually recorded.
    let has_hi = n >= 0x40
        && u16::from_le_bytes([desc[0x3E], desc[0x3F]]) != 0;
    let stored = if has_hi {
        stored_lo | ((u16::from_le_bytes([desc[0x3E], desc[0x3F]]) as u32) << 16)
    } else {
        stored_lo
    };
    let mut d = desc[..n].to_vec();
    d[0x1E] = 0;
    d[0x1F] = 0;
    if n >= 0x40 {
        d[0x3E] = 0;
        d[0x3F] = 0;
    }
    let crc = crc32c(crc32c(seed, &g.to_le_bytes()), &d);
    let want = if has_hi { crc } else { crc & 0xFFFF };
    Some(want == stored)
}

/// Inode `i_checksum_lo` / `i_checksum_hi` offsets.
pub(crate) const INODE_CSUM_LO: usize = 0x7C;
pub(crate) const INODE_CSUM_HI: usize = 0x82;

/// Verify an inode's checksum. `raw` is the full `s_inode_size` buffer.
/// Returns `None` when no checksum field is stored (both halves zero —
/// never written) or the buffer is too small.
pub(crate) fn inode_ok(seed: u32, raw: &[u8], ino: u32) -> Option<bool> {
    if raw.len() < 0x84 {
        return None;
    }
    let extra_isize = u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize;
    let has_hi = extra_isize >= 4;
    let lo = u32::from(u16::from_le_bytes([
        raw[INODE_CSUM_LO],
        raw[INODE_CSUM_LO + 1],
    ]));
    let hi = if has_hi {
        u32::from(u16::from_le_bytes([
            raw[INODE_CSUM_HI],
            raw[INODE_CSUM_HI + 1],
        ]))
    } else {
        0
    };
    let stored = lo | (hi << 16);
    if stored == 0 {
        return None;
    }
    let mut r = raw.to_vec();
    r[INODE_CSUM_LO] = 0;
    r[INODE_CSUM_LO + 1] = 0;
    if has_hi {
        r[INODE_CSUM_HI] = 0;
        r[INODE_CSUM_HI + 1] = 0;
    }
    let gen = u32::from_le_bytes([r[0x64], r[0x65], r[0x66], r[0x67]]);
    let crc = crc32c(crc32c(seed, &ino.to_le_bytes()), &gen.to_le_bytes());
    let crc = crc32c(crc, &r);
    let want = if has_hi { crc } else { crc & 0xFFFF };
    Some(want == stored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_vectors() {
        // Raw-state convention: the canonical CRC-32C check value
        // 0xE3069283 for "123456789" is ~crc32c(!0, ..) — the raw state
        // stored by kernels is the complement of the textbook value.
        assert_eq!(!crc32c(!0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(!0, b""), !0);
    }

    #[test]
    fn crc32c_chains() {
        let whole = crc32c(!0, b"123456789");
        let part = crc32c(!0, b"1234");
        assert_eq!(crc32c(part, b"56789"), whole);
    }

    #[test]
    fn gdt_roundtrip() {
        let seed = 0xABCD_EF01;
        let mut desc = vec![0u8; 64];
        desc[0..4].copy_from_slice(&123u32.to_le_bytes());
        desc[0x12] = 0x55;
        let mut d = desc.clone();
        d[0x1E] = 0;
        d[0x1F] = 0;
        d[0x3E] = 0;
        d[0x3F] = 0;
        let crc = crc32c(crc32c(seed, &7u32.to_le_bytes()), &d);
        desc[0x1E..0x20].copy_from_slice(&(crc as u16).to_le_bytes());
        desc[0x3E..0x40].copy_from_slice(&((crc >> 16) as u16).to_le_bytes());
        assert_eq!(gdt_ok(seed, 7, &desc, 64), Some(true));
        desc[0x12] ^= 1;
        assert_eq!(gdt_ok(seed, 7, &desc, 64), Some(false));
    }

    #[test]
    fn inode_roundtrip() {
        let seed = 0x1122_3344;
        let ino = 13u32;
        let mut raw = vec![0u8; 256];
        raw[0..2].copy_from_slice(&0o100644u16.to_le_bytes());
        raw[0x80..0x82].copy_from_slice(&24u16.to_le_bytes()); // extra_isize
        raw[0x64..0x68].copy_from_slice(&9u32.to_le_bytes()); // generation
        let mut r = raw.clone();
        r[INODE_CSUM_LO] = 0;
        r[INODE_CSUM_LO + 1] = 0;
        r[INODE_CSUM_HI] = 0;
        r[INODE_CSUM_HI + 1] = 0;
        let crc = crc32c(crc32c(seed, &ino.to_le_bytes()), &9u32.to_le_bytes());
        let crc = crc32c(crc, &r);
        raw[INODE_CSUM_LO..INODE_CSUM_LO + 2].copy_from_slice(&(crc as u16).to_le_bytes());
        raw[INODE_CSUM_HI..INODE_CSUM_HI + 2]
            .copy_from_slice(&((crc >> 16) as u16).to_le_bytes());
        assert_eq!(inode_ok(seed, &raw, ino), Some(true));
        raw[0x20] ^= 1;
        assert_eq!(inode_ok(seed, &raw, ino), Some(false));
        // Wrong inode number under the same bytes also fails.
        let mut raw2 = raw.clone();
        raw2[0x20] ^= 1; // restore
        assert_eq!(inode_ok(seed, &raw2, ino + 1), Some(false));
    }
}
