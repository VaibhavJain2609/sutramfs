//! Small, clean ext4 image with legacy GDT checksums and shared file data.

mod common;

use std::{io::Read, sync::Arc};

use common::{
    blk_off, extent_root, put_data, put_dirent, put_inode, set_inode_bit, w16, w32, BBM_BLK, BLK,
    BPG, EXT4_EXTENTS_FL, FT_DIR, FT_REG, GDT_BLK, IBM_BLK, INODE_SIZE, ITABLE_BLK,
};
use sutram_ext4::Ext4Parser;
use sutram_fs::{FsEntryStatus, FsParser, MountOptions};

const BLOCKS: u32 = 64;
const INODES: u32 = 16;
const FIRST_DATA_BLOCK: u32 = 1;
const ROOT_BLOCK: u32 = 9;
const SHARED_BLOCK: u32 = 10;
const DATA: &[u8] = b"shared file data\n";

fn legacy_shared_image() -> Vec<u8> {
    let mut image = vec![0; BLOCKS as usize * BLK];
    let sb = blk_off(1);
    // Blocks 1..=8 are fixed metadata (including a four-block inode table),
    // block 9 is the directory, and block 10 is data allocated once.
    let free_blocks = BLOCKS - SHARED_BLOCK - 1;
    let free_inodes = INODES - 12;
    for (offset, value) in [
        (0x00, INODES),
        (0x04, BLOCKS),
        (0x0C, free_blocks),
        (0x10, free_inodes),
        (0x14, FIRST_DATA_BLOCK),
        (0x20, BPG),
        (0x24, BPG),
        (0x28, INODES),
        (0x4C, 1),                        // dynamic revision
        (0x54, 11),                       // first nonreserved inode
        (0x60, 0x0002 | 0x0040),          // filetype | extents
        (0x64, 0x0010 | 0x0040 | 0x4000), // gdt_csum | extra_isize | shared_blocks
    ] {
        w32(&mut image, sb + offset, value);
    }
    w16(&mut image, sb + 0x38, 0xEF53);
    w16(&mut image, sb + 0x3A, 1); // clean; no journal or orphan list
    w16(&mut image, sb + 0x3C, 1); // errors: continue
    w16(&mut image, sb + 0x58, INODE_SIZE as u16);
    image[sb + 0x68..sb + 0x78].copy_from_slice(&[
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
        0x1F,
    ]);
    w16(&mut image, sb + 0xFE, 32); // descriptor size
    w16(&mut image, sb + 0x15C, 32); // minimum extra inode bytes
    w16(&mut image, sb + 0x15E, 32); // desired extra inode bytes

    let gd = blk_off(GDT_BLK);
    w32(&mut image, gd, BBM_BLK);
    w32(&mut image, gd + 4, IBM_BLK);
    w32(&mut image, gd + 8, ITABLE_BLK);
    w16(&mut image, gd + 0x0C, free_blocks as u16);
    w16(&mut image, gd + 0x0E, free_inodes as u16);
    w16(&mut image, gd + 0x10, 1); // one directory
    w16(&mut image, gd + 0x12, 4); // inode table zeroed
    w16(&mut image, gd + 0x1C, free_inodes as u16); // unused tail of inode table

    // Precomputed reflected CRC16 (initial 0xffff) of UUID, LE group 0,
    // and the first 30 descriptor bytes; the checksum field is skipped.
    w16(&mut image, gd + 0x1E, 0x95E5);

    // Group 0 bit 0 represents block 1. Tail bits beyond the last block
    // are unavailable, as are inode bitmap bits beyond the inode table.
    let bbm = blk_off(BBM_BLK);
    for bit in (0..=SHARED_BLOCK - FIRST_DATA_BLOCK).chain(BLOCKS - FIRST_DATA_BLOCK..BPG) {
        image[bbm + bit as usize / 8] |= 1 << (bit % 8);
    }
    for ino in 1..=12 {
        set_inode_bit(&mut image, ino);
    }
    image[blk_off(IBM_BLK) + INODES as usize / 8..blk_off(IBM_BLK) + BLK].fill(0xff);

    for (ino, mode, size, links, block) in [
        (2, 0o40755, BLK, 2, ROOT_BLOCK),
        (11, 0o100644, DATA.len(), 2, SHARED_BLOCK),
        (12, 0o100644, DATA.len(), 1, SHARED_BLOCK),
    ] {
        put_inode(
            &mut image,
            ino,
            mode,
            size as u64,
            links,
            2, // i_blocks is in 512-byte sectors
            EXT4_EXTENTS_FL,
            extent_root(&[(0, 1, u64::from(block))]),
            0,
            1_705_314_620,
            0,
            None,
            0,
        );
    }

    put_dirent(&mut image, ROOT_BLOCK, 0, 2, 12, b".", FT_DIR);
    put_dirent(&mut image, ROOT_BLOCK, 12, 2, 12, b"..", FT_DIR);
    put_dirent(&mut image, ROOT_BLOCK, 24, 11, 16, b"first", FT_REG);
    put_dirent(&mut image, ROOT_BLOCK, 40, 11, 16, b"alias", FT_REG);
    put_dirent(
        &mut image,
        ROOT_BLOCK,
        56,
        12,
        (BLK - 56) as u16,
        b"second",
        FT_REG,
    );
    put_data(&mut image, SHARED_BLOCK, DATA);
    image
}

#[test]
fn shared_blocks_feature_flag_cleared_ordinary_files_are_readable_without_annotations() {
    let mut image = legacy_shared_image();
    let sb = blk_off(1);
    let gd = blk_off(GDT_BLK);
    let second_block = SHARED_BLOCK + 1;
    w32(&mut image, sb + 0x64, 0x0010 | 0x0040);
    w32(&mut image, sb + 0x0C, BLOCKS - second_block - 1);
    w16(&mut image, gd + 0x0C, (BLOCKS - second_block - 1) as u16);
    let bit = second_block - FIRST_DATA_BLOCK;
    image[blk_off(BBM_BLK) + bit as usize / 8] |= 1 << (bit % 8);
    let off = common::inode_off(12) + 0x28;
    image[off..off + 60].copy_from_slice(&extent_root(&[(0, 1, u64::from(second_block))]));
    put_data(&mut image, second_block, DATA);

    // Legacy descriptor CRC16 covers the UUID, group number and descriptor.
    let mut crc = 0xffffu16;
    for byte in image[sb + 0x68..sb + 0x78]
        .iter()
        .copied()
        .chain([0u8; 4])
        .chain(image[gd..gd + 30].iter().copied())
    {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    w16(&mut image, gd + 0x1e, crc);

    let fs = Ext4Parser
        .mount_with(Arc::new(image), &MountOptions::strict())
        .unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    for name in ["first", "alias", "second"] {
        let entry = entries.iter().find(|entry| entry.name == name).unwrap();
        assert_eq!(entry.status, FsEntryStatus::Live);
        assert!(!entry.meta.contains_key("shared_ranges"));
        let mut bytes = Vec::new();
        fs.read_file(entry)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, DATA, "{name}");
    }
}

#[test]
fn shared_blocks_feature_legacy_gdt_keeps_distinct_owners_and_hardlink_identity() {
    let fs = Ext4Parser
        .mount_with(Arc::new(legacy_shared_image()), &MountOptions::strict())
        .unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let find = |name: &str| entries.iter().find(|entry| entry.name == name).unwrap();
    let (first, second, alias) = (find("first"), find("second"), find("alias"));
    assert_ne!(first.entry_id, second.entry_id);
    assert_eq!(first.entry_id, alias.entry_id);
    assert_eq!(alias.meta["hardlink_of"], first.path);

    for entry in [first, second, alias] {
        assert_eq!(entry.status, FsEntryStatus::Live);
        assert_eq!(entry.meta["shared_ranges"], "0x2800:1024", "{}", entry.name);
        let mut bytes = Vec::new();
        fs.read_file(entry)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, DATA, "{}", entry.name);
    }
}
