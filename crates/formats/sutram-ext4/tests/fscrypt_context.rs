mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use sutram_ext4::Ext4Parser;
use sutram_fs::{ByteSource, FsParser};

const CIPHERTEXT: &[u8] = b"\x8f\x12\x9a\x44\x01\xb7\x3c\x9e\x55\x01\x02\x03\x04\x05\x06\x07";

fn fixture() -> Vec<u8> {
    let mut img = common::build_ext4();
    img[1024 + 98] |= 1; // EXT4_FEATURE_INCOMPAT_ENCRYPT
    for ino in [11, 12, 14] {
        common::w32(
            &mut img,
            common::inode_off(ino) + 32,
            common::EXT4_EXTENTS_FL | 0x800,
        );
    }
    common::put_dirent(&mut img, 42, 24, 14, 1000, CIPHERTEXT, 1);
    let body = common::inode_off(12) + 160;
    common::w32(&mut img, body, 0xea02_0000);
    img[body + 4..body + 6].copy_from_slice(&[1, 9]);
    common::w16(&mut img, body + 6, 64); // relative to the first entry, NOT the inode
    common::w32(&mut img, body + 12, 28);
    img[body + 20] = b'c';
    img[body + 68..body + 72].copy_from_slice(&[1, 1, 4, 2]);
    img[body + 72..body + 80].fill(0xab);

    let block = common::blk_off(59);
    let entry = block + 56; // after the existing user.comment entry
    img[entry..entry + 2].copy_from_slice(&[1, 9]);
    common::w16(&mut img, entry + 2, 984); // relative to the block start
    common::w32(&mut img, entry + 8, 40);
    img[entry + 16] = b'c';
    img[block + 984..block + 988].copy_from_slice(&[2, 1, 4, 0x10]);
    img[block + 992..block + 1008].fill(0xcd);
    img
}

#[test]
fn fscrypt_context_ext4_walk_and_info_include_inode_body_and_block() {
    let fs = Ext4Parser.mount(Arc::new(fixture())).unwrap();
    let info = fs.info(); // counts are available without walking
    assert_eq!(
        info.meta["fscrypt_key_counts"],
        "abababababababab:1,cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:1"
    );
    assert_eq!(info.meta["fscrypt_key_counts_complete"], "false"); // inode 14 lacks a context

    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let vault = entries.iter().find(|e| e.path == "/subdir").unwrap();
    assert_eq!(vault.meta["fscrypt_key_id"], "abababababababab");
    assert_eq!(vault.meta["fscrypt_version"], "1");
    assert!(!vault.meta.contains_key("name_encrypted"));
    let file = entries.iter().find(|e| e.path == "/hello.txt").unwrap();
    assert_eq!(file.meta["fscrypt_version"], "2");
    assert_eq!(file.meta["fscrypt_contents_mode"], "1");
    assert_eq!(file.meta["fscrypt_filenames_mode"], "4");
    assert_eq!(
        file.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
    let child = entries
        .iter()
        .find(|e| e.path.starts_with("/subdir/") && !e.is_deleted())
        .unwrap();
    assert_eq!(child.meta["name_encrypted"], "true");
    assert_eq!(child.meta["name_raw_base64"], "jxKaRAG3PJ5VAQIDBAUGBw==");
    assert_eq!(child.meta["fscrypt_context_status"], "missing");
    assert!(!child.meta.contains_key("fscrypt_key_id"));
}

#[test]
fn fscrypt_context_ext4_rejects_bad_value_offset_or_bytes() {
    for offset in [32, 1020] {
        let mut img = fixture();
        common::w16(&mut img, common::blk_off(59) + 58, offset);
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let file = fs
            .walk()
            .map(Result::unwrap)
            .find(|e| e.path == "/hello.txt")
            .unwrap();
        assert_eq!(file.meta["fscrypt_context_status"], "invalid");
        assert!(!file.meta.contains_key("fscrypt_key_id"));
    }
}

fn android_fixture(img: &mut [u8], container: &[u8], encrypted: bool) {
    // /<container>/10 uses the existing block-backed dirs 12 and 36.
    for block in [40, 42, 64] {
        img[common::blk_off(block)..common::blk_off(block + 1)].fill(0);
    }
    common::put_dirent(img, 40, 0, 2, 12, b".", 2);
    common::put_dirent(img, 40, 12, 2, 12, b"..", 2);
    common::put_dirent(img, 40, 24, 12, 1000, container, 2);
    common::put_dirent(img, 42, 0, 12, 12, b".", 2);
    common::put_dirent(img, 42, 12, 2, 12, b"..", 2);
    common::put_dirent(img, 42, 24, 36, 1000, b"10", 2);
    common::put_dirent(img, 64, 0, 36, 12, b".", 2);
    common::put_dirent(img, 64, 12, 12, 12, b"..", 2);
    if encrypted {
        common::put_dirent(img, 64, 24, 14, 24, CIPHERTEXT, 1);
        common::put_dirent(img, 64, 48, 11, 976, &[0xa2; 16], 1);
        let body = common::inode_off(12) + 160;
        for ino in [14, 36] {
            let target = common::inode_off(ino) + 160;
            img.copy_within(body..body + 96, target);
            img[target + 80] = ino as u8; // same policy, distinct file nonce
            common::w32(
                img,
                common::inode_off(ino) + 32,
                common::EXT4_EXTENTS_FL | 0x800,
            );
        }
        img[body..body + 96].fill(0);
        common::w32(img, common::inode_off(12) + 32, common::EXT4_EXTENTS_FL);
    } else {
        common::put_dirent(img, 64, 24, 14, 1000, b"plain.txt", 1);
    }
}

#[test]
fn fscrypt_context_ext4_does_not_label_plain_android_like_paths() {
    let mut img = common::build_ext4();
    android_fixture(&mut img, b"user", false);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    for path in ["/user/10", "/user/10/plain.txt"] {
        let entry = entries.iter().find(|e| e.path == path).unwrap();
        assert_eq!(entry.meta.get("fscrypt_android_storage"), None, "{path}");
    }
}

#[test]
fn fscrypt_context_ext4_labels_only_a_valid_matching_android_policy() {
    for (container, expected) in [("misc_de", Some("DE")), ("other", None)] {
        let mut img = fixture();
        android_fixture(&mut img, container.as_bytes(), true);
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
        let root = format!("/{container}/10");
        for (ino, label) in [(36, expected), (14, expected), (11, None)] {
            let entry = entries
                .iter()
                .find(|e| e.path.starts_with(&root) && e.entry_id == ino)
                .unwrap();
            assert_eq!(entry.meta["fscrypt_context_status"], "valid");
            assert_eq!(
                entry
                    .meta
                    .get("fscrypt_android_storage")
                    .map(String::as_str),
                label
            );
        }
    }
}

#[test]
fn fscrypt_context_ext4_does_not_use_dirents_past_size_for_android_evidence() {
    let mut img = fixture();
    android_fixture(&mut img, b"misc_de", true);
    common::w32(&mut img, common::inode_off(12) + 4, 24);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let entry = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/misc_de/10")
        .unwrap();
    assert_eq!(entry.meta["fscrypt_context_status"], "valid");
    assert_eq!(entry.meta.get("fscrypt_android_storage"), None);
}

#[test]
fn fscrypt_context_ext4_android_hint_requires_a_data_unit_that_fits() {
    for (unit, label) in [(10, Some("DE")), (11, None)] {
        let mut img = fixture();
        android_fixture(&mut img, b"misc_de", true);
        // Both contexts decode normally, but this volume has 1 KiB blocks.
        let body = common::inode_off(36) + 160;
        common::w16(&mut img, body + 6, 52); // value starts at body + 56
        common::w32(&mut img, body + 12, 40);
        img[body + 56..body + 96].fill(0);
        img[body + 56..body + 61].copy_from_slice(&[2, 1, 4, 0, unit]);
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let entry = fs
            .walk()
            .map(Result::unwrap)
            .find(|e| e.path == "/misc_de/10")
            .unwrap();
        assert_eq!(entry.meta["fscrypt_context_status"], "valid");
        assert_eq!(
            entry
                .meta
                .get("fscrypt_android_storage")
                .map(String::as_str),
            label
        );
    }
}

#[test]
fn fscrypt_context_ext4_does_not_trust_missing_android_root_context() {
    let mut img = fixture();
    android_fixture(&mut img, b"misc_de", true);
    let body = common::inode_off(36) + 160;
    img[body..body + 96].fill(0);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    for (ino, status) in [(36, "missing"), (14, "valid")] {
        let entry = entries
            .iter()
            .find(|e| e.path.starts_with("/misc_de/10") && e.entry_id == ino)
            .unwrap();
        assert_eq!(entry.meta["fscrypt_context_status"], status);
        assert_eq!(entry.meta.get("fscrypt_android_storage"), None);
    }
}

#[test]
fn fscrypt_context_ext4_info_counts_complete_when_all_contexts_are_known() {
    let mut img = fixture();
    common::w32(
        &mut img,
        common::inode_off(14) + 32,
        common::EXT4_EXTENTS_FL,
    );
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    assert_eq!(fs.info().meta["fscrypt_key_counts_complete"], "true");
    let entries = fs
        .walk()
        .map(Result::unwrap)
        .filter(|e| {
            e.path == "/hello.txt"
                || e.meta
                    .get("hardlink_of")
                    .is_some_and(|path| path == "/hello.txt")
        })
        .count();
    assert_eq!(
        entries, 2,
        "fixture must actually exercise hardlink deduplication"
    );
    assert_eq!(
        fs.info().meta["fscrypt_key_counts"],
        "abababababababab:1,cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:1"
    );
}

#[test]
fn fscrypt_context_ext4_keeps_valid_ibody_despite_a_bad_external_block() {
    let mut img = fixture();
    common::w32(&mut img, common::inode_off(12) + 0x68, 70);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let info = fs.info();
    assert!(info.meta["fscrypt_key_counts"].contains("abababababababab:1"));
    let vault = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/subdir")
        .unwrap();
    assert_eq!(vault.meta["fscrypt_key_id"], "abababababababab");
}

#[test]
fn fscrypt_context_ext4_does_not_attribute_a_live_xattr_block_to_a_deleted_inode() {
    let mut img = fixture();
    common::w32(
        &mut img,
        common::inode_off(13) + 32,
        common::EXT4_EXTENTS_FL | 0x800,
    );
    common::w32(&mut img, common::inode_off(13) + 0x68, 59); // same block as live inode 11
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let deleted = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.entry_id == 13 && e.is_deleted())
        .unwrap();
    assert_eq!(deleted.meta["fscrypt_context_status"], "unreadable");
    assert!(!deleted.meta.contains_key("fscrypt_key_id"));
}

fn crc(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f63b78 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    crc
}

fn checksum_group(img: &mut [u8], seed: u32, group: u32, desc_size: usize) {
    let off = common::blk_off(common::GDT_BLK) + group as usize * desc_size;
    common::w16(img, off + 0x1e, 0);
    let csum = crc(crc(seed, &group.to_le_bytes()), &img[off..off + desc_size]);
    common::w16(img, off + 0x1e, csum as u16);
}

fn checksummed_census(desc_size: usize, with_uninit_group: bool) -> (Vec<u8>, u32) {
    let mut img = fixture();
    let sb = 1024;
    img[sb + 0x65] |= 4; // RO_COMPAT_METADATA_CSUM
    img[sb + 0x175] = 1; // CRC32C
    let seed = if desc_size == 64 {
        img[sb + 0x60] |= 0x80; // INCOMPAT_64BIT
        img[sb + 0x61] |= 0x20; // INCOMPAT_CSUM_SEED
        common::w16(&mut img, sb + 0xfe, 64);
        let seed = 0x1234_5678;
        common::w32(&mut img, sb + 0x270, seed);
        seed
    } else {
        crc(!0, &img[sb + 0x68..sb + 0x78])
    };
    let bitmap = common::blk_off(common::IBM_BLK);
    let bitmap_end = bitmap + common::IPG as usize / 8;
    let gdt = common::blk_off(common::GDT_BLK);
    let csum = crc(seed, &img[bitmap..bitmap_end]);
    assert_ne!(csum as u16, 0);
    common::w16(&mut img, gdt + 0x1a, csum as u16);
    if desc_size == 64 {
        assert_ne!(csum >> 16, 0);
        common::w16(&mut img, gdt + 0x3a, (csum >> 16) as u16);
    }
    checksum_group(&mut img, seed, 0, desc_size);
    if with_uninit_group {
        common::w32(&mut img, sb, 2 * common::IPG);
        common::w32(&mut img, sb + 0x20, 128);
        common::w32(&mut img, sb + 0x24, 128);
        let gd = gdt + desc_size;
        common::w32(&mut img, gd, 131);
        common::w32(&mut img, gd + 4, 132);
        common::w32(&mut img, gd + 8, 133);
        common::w16(&mut img, gd + 0x0e, common::IPG as u16);
        common::w16(&mut img, gd + 0x12, 1); // BG_INODE_UNINIT; no bitmap checksum
        checksum_group(&mut img, seed, 1, desc_size);
    }
    let csum = crc(!0, &img[sb..sb + 0x3fc]);
    common::w32(&mut img, sb + 0x3fc, csum);

    // Only inode 12 is encrypted; its policy context lives in the inode body.
    for ino in [11, 14] {
        common::w32(
            &mut img,
            common::inode_off(ino) + 32,
            common::EXT4_EXTENTS_FL,
        );
    }
    for ino in 1..=common::IPG {
        let bit = ino as usize - 1;
        if img[bitmap + bit / 8] & (1 << (bit % 8)) == 0 {
            continue;
        }
        let off = common::inode_off(ino);
        let raw = &img[off..off + common::INODE_SIZE];
        let csum = crc(crc(crc(seed, &ino.to_le_bytes()), &raw[0x64..0x68]), raw);
        let has_high = raw[0x80] >= 4;
        common::w16(&mut img, off + 0x7c, csum as u16);
        if has_high {
            common::w16(&mut img, off + 0x82, (csum >> 16) as u16);
        }
    }
    (img, seed)
}

#[test]
fn fscrypt_context_ext4_census_verifies_checksummed_inode_bitmaps() {
    for desc_size in [32, 64] {
        let (img, _) = checksummed_census(desc_size, true);
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let info = fs.info();
        assert_eq!(info.meta["gdt_csum_bad"], "0");
        assert_eq!(info.meta["fscrypt_key_counts_complete"], "true");
        assert_eq!(info.meta["fscrypt_key_counts"], "abababababababab:1");
    }
}

#[test]
fn fscrypt_context_ext4_census_excludes_bitmap_with_checksum_mismatch() {
    for desc_size in [32, 64] {
        let (mut img, _) = checksummed_census(desc_size, false);
        // Simulate a stale allocation bit for unencrypted inode 11. The
        // encrypted inode's bit and its valid context are unchanged.
        img[common::blk_off(common::IBM_BLK) + 1] ^= 1 << 2;
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let info = fs.info();
        assert_eq!(info.meta["fscrypt_key_counts_complete"], "false");
        assert_eq!(info.meta["fscrypt_key_counts"], "");
    }
}

#[test]
fn fscrypt_context_ext4_census_excludes_bitmap_with_unverified_checksum_field() {
    for desc_size in [32, 64] {
        let (mut img, seed) = checksummed_census(desc_size, false);
        let gdt = common::blk_off(common::GDT_BLK);
        // In the 64-byte case, keep the valid low half: a zero high half
        // is still part of the stored 32-bit checksum, not a width signal.
        let half = if desc_size == 64 { 0x3a } else { 0x1a };
        common::w16(&mut img, gdt + half, 0);
        checksum_group(&mut img, seed, 0, desc_size);
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let info = fs.info();
        assert_eq!(info.meta["gdt_csum_bad"], "0");
        assert_eq!(info.meta["fscrypt_key_counts_complete"], "false");
        assert_eq!(info.meta["fscrypt_key_counts"], "");
    }
}

#[test]
fn fscrypt_context_ext4_census_excludes_unavailable_bitmap() {
    let (mut img, seed) = checksummed_census(32, false);
    let gdt = common::blk_off(common::GDT_BLK);
    common::w32(&mut img, gdt + 4, common::TOTAL_BLOCKS);
    checksum_group(&mut img, seed, 0, 32);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let info = fs.info();
    assert_eq!(info.meta["fscrypt_key_counts_complete"], "false");
    assert_eq!(info.meta["fscrypt_key_counts"], "");
}

#[test]
fn fscrypt_context_ext4_census_does_not_mutate_the_checksum_read_counter() {
    let (mut img, _) = checksummed_census(32, false);
    img[common::inode_off(11) + 0x7c] ^= 1; // bad stored inode checksum
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let first = fs.info();
    assert_eq!(first.meta["gdt_csum_bad"], "0");
    assert_eq!(first.meta["fscrypt_key_counts_complete"], "false");
    assert_eq!(
        first.meta["inode_csum_bad"],
        fs.info().meta["inode_csum_bad"]
    );
}

#[test]
fn fscrypt_context_ext4_unverified_uninit_group_cannot_hide_allocated_inodes() {
    let mut img = fixture();
    common::w16(&mut img, common::blk_off(common::GDT_BLK) + 0x12, 1); // BG_INODE_UNINIT
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    assert!(fs.info().meta["fscrypt_key_counts"].contains("abababababababab:1"));
}

#[test]
fn fscrypt_context_ext4_census_limits_inode_reads_and_caches_the_result() {
    struct CountInodes {
        img: Vec<u8>,
        reads: AtomicUsize,
    }
    impl ByteSource for CountInodes {
        fn len(&self) -> u64 {
            self.img.as_slice().len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.len() == common::INODE_SIZE {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            self.img.read_at(offset, buf)
        }
    }
    let mut img = fixture();
    let slots = sutram_fs::fscrypt::KEY_SCAN_LIMIT;
    img.resize(common::blk_off(common::BPG + 1), 0);
    common::w32(&mut img, 1024, slots + 1);
    common::w32(&mut img, 1024 + 4, common::BPG + 1);
    common::w32(&mut img, 1024 + 0x28, slots);
    let bitmap = common::blk_off(common::IBM_BLK);
    img[bitmap..bitmap + common::BLK].fill(0xff);
    let src = Arc::new(CountInodes {
        img,
        reads: AtomicUsize::new(0),
    });
    let fs = Ext4Parser.mount(src.clone()).unwrap();
    let reads = src.reads.load(Ordering::Relaxed);
    assert_eq!(fs.fs_type(), "EXT4");
    assert_eq!(src.reads.load(Ordering::Relaxed), reads);
    assert_eq!(fs.info().meta["fscrypt_key_counts_complete"], "false");
    let after_scan = src.reads.load(Ordering::Relaxed);
    assert_eq!(after_scan - reads, slots as usize);
    let _ = fs.info();
    assert_eq!(src.reads.load(Ordering::Relaxed), after_scan);
}

#[test]
fn fscrypt_context_ext4_keeps_local_context_and_lists_external_attributes() {
    let mut img = fixture();
    // A separate block containing only a non-fscrypt xattr.
    let src = common::blk_off(59);
    let dst = common::blk_off(70);
    img.copy_within(src..src + 56, dst);
    common::w16(&mut img, dst + 34, 1016);
    img[dst + 1016..dst + 1021].copy_from_slice(b"hello");
    common::w32(&mut img, common::inode_off(12) + 0x68, 70);
    common::set_block(&mut img, 70);
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let vault = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/subdir")
        .unwrap();
    assert_eq!(vault.meta["fscrypt_key_id"], "abababababababab");
    assert!(vault.meta["xattrs"]
        .split(';')
        .any(|name| name == "user.comment"));
}

#[test]
fn fscrypt_context_ext4_legacy_uninit_without_verified_checksum_is_partial() {
    let mut img = fixture();
    img[1024 + 0x64] |= 0x10; // RO_COMPAT_GDT_CSUM; parser doesn't verify this legacy checksum.
    common::w32(
        &mut img,
        common::inode_off(14) + 32,
        common::EXT4_EXTENTS_FL,
    );
    common::w16(&mut img, common::blk_off(common::GDT_BLK) + 0x12, 1); // BG_INODE_UNINIT
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let info = fs.info();
    assert_eq!(info.meta["fscrypt_key_counts_complete"], "false");
    assert!(
        info.meta["fscrypt_key_counts"].is_empty(),
        "unverified group should not be inventoried"
    );
}
