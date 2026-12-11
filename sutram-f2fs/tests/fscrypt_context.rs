mod common;

use common::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use sutram_f2fs::F2fsParser;
use sutram_fs::{ByteSource, FsParser};

#[test]
fn fscrypt_context_f2fs_inline_and_external() {
    let fs = F2fsParser.mount(image()).unwrap();
    let info = fs.info();
    assert_eq!(
        info.meta["fscrypt_key_counts"],
        "abababababababab:1,cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:1"
    );
    assert_eq!(info.meta["fscrypt_key_counts_complete"], "false"); // HIDDEN_NID lacks a context
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let secret = entries.iter().find(|e| e.path == "/secret.bin").unwrap();
    assert_eq!(secret.meta["fscrypt_version"], "2");
    assert_eq!(secret.meta["fscrypt_contents_mode"], "1");
    assert_eq!(secret.meta["fscrypt_filenames_mode"], "4");
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
    let vault = entries.iter().find(|e| e.path == "/vault").unwrap();
    assert_eq!(vault.meta["fscrypt_version"], "1");
    assert_eq!(vault.meta["fscrypt_key_id"], "abababababababab");
    assert!(!vault.meta.contains_key("name_encrypted"));
    let child = entries
        .iter()
        .find(|e| e.entry_id == u64::from(HIDDEN_NID))
        .unwrap();
    assert_eq!(child.meta["name_encrypted"], "true");
    assert_eq!(child.meta["name_raw_base64"], "jxKaRAG3PJ5VAQIDBAUGBw==");
    assert_eq!(child.meta["fscrypt_context_status"], "missing");
}

#[test]
fn fscrypt_context_f2fs_legacy_inline_xattrs_use_fixed_reservation() {
    let mut img = image().as_ref().clone();
    for off in [0x400, 0x1400] {
        let sb = &mut img[off..off + 3072];
        sb[2180] &= !0x40; // legacy filesystem without FLEXIBLE_INLINE_XATTR
        let checksum = crc32(0xF2F5_2010, &sb[..3068]);
        sb[3068..].copy_from_slice(&checksum.to_le_bytes());
    }
    set_sit_liveness(&mut img, None);
    let secret = SECRET_INODE_BLK as usize * BLK;
    // Legacy inline xattrs reserve 50 address words; the extra-attribute
    // size field remains, but the flexible inline size is not populated.
    img[secret + 362..secret + 364].fill(0);
    img.copy_within(secret + 4052 - 80..secret + 4052, secret + 4052 - 200);
    img[secret + 4052 - 80..secret + 4052].fill(0);
    let vault = VAULT_INODE_BLK as usize * BLK;
    // Legacy inline dentries reserve the same space, even when the only
    // xattrs are in an external node. Rewrite their bitmap and records.
    img[vault + 364..vault + 4052].fill(0);
    write_dentries(
        &mut img[vault..vault + BLK],
        364,
        4052 - 200 - 364,
        &[
            (b".", VAULT_NID, 2, true),
            (b"..", ROOT_NID, 2, true),
            (
                b"\x8f\x12\x9a\x44\x01\xb7\x3c\x9e\x55\x01\x02\x03\x04\x05\x06\x07",
                HIDDEN_NID,
                1,
                true,
            ),
        ],
    );
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let secret = entries.iter().find(|e| e.path == "/secret.bin").unwrap();
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
    let vault = entries.iter().find(|e| e.path == "/vault").unwrap();
    assert_eq!(vault.meta["fscrypt_key_id"], "abababababababab");
    let child = entries
        .iter()
        .find(|e| e.entry_id == u64::from(HIDDEN_NID))
        .unwrap();
    assert_eq!(child.meta["name_raw_base64"], "jxKaRAG3PJ5VAQIDBAUGBw==");
    assert_eq!(
        fs.info().meta["fscrypt_key_counts"],
        "abababababababab:1,cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:1"
    );
}

// The kernel encodes SIT block-validity bits most-significant bit first.
fn set_sit_liveness(img: &mut [u8], absent: Option<u64>) {
    let sit = SIT_BLKADDR as usize * BLK;
    let valid_map = &mut img[sit + 2..sit + 66];
    valid_map[..3].copy_from_slice(&[0xff, 0xff, 0xf8]); // offsets 0..=20
    if let Some(blk) = absent {
        let off = (blk - MAIN_BLKADDR) as usize;
        valid_map[off / 8] &= !(0x80 >> (off % 8));
    }
    img[sit..sit + 2].copy_from_slice(&(21u16 - u16::from(absent.is_some())).to_le_bytes());
}

#[test]
fn fscrypt_context_f2fs_labels_only_a_corroborated_android_root() {
    for (encrypted, absent, label) in [
        (false, None, None),
        (true, None, Some("CE")),
        (true, Some(VAULT_INODE_BLK), None),
        (true, Some(SUBDIR_DENTRY_BLK), None),
        (true, Some(VAULT_XATTR_BLK), None),
    ] {
        let mut img = image().as_ref().clone();
        set_sit_liveness(&mut img, absent);
        let root = ROOT_DENTRY_BLK as usize * BLK;
        img[root..root + BLK].fill(0);
        write_dentries(
            &mut img[root..root + BLK],
            0,
            BLK,
            &[
                (b".", ROOT_NID, 2, true),
                (b"..", ROOT_NID, 2, true),
                (b"user", SUBDIR_NID, 2, true),
            ],
        );
        let subdir = SUBDIR_DENTRY_BLK as usize * BLK;
        img[subdir..subdir + BLK].fill(0);
        write_dentries(
            &mut img[subdir..subdir + BLK],
            0,
            BLK,
            &[
                (b".", SUBDIR_NID, 2, true),
                (b"..", ROOT_NID, 2, true),
                (b"10", VAULT_NID, 2, true),
            ],
        );
        let vault = VAULT_INODE_BLK as usize * BLK;
        img[vault + 84..vault + 88].copy_from_slice(&SUBDIR_NID.to_le_bytes());
        let (child_name, child_nid): (&[u8], u32) = if encrypted {
            (
                b"\x8f\x12\x9a\x44\x01\xb7\x3c\x9e\x55\x01\x02\x03\x04\x05\x06\x07",
                HIDDEN_NID,
            )
        } else {
            img[vault + 2] = 0;
            img[vault + 76..vault + 80].fill(0);
            let deep = DEEP_INODE_BLK as usize * BLK;
            img[deep + 84..deep + 88].copy_from_slice(&VAULT_NID.to_le_bytes());
            (b"plain.txt", DEEP_NID)
        };
        img[vault + 364..vault + 4052].fill(0);
        write_dentries(
            &mut img[vault..vault + BLK],
            364,
            4052 - 364,
            &[
                (b".", VAULT_NID, 2, true),
                (b"..", SUBDIR_NID, 2, true),
                (child_name, child_nid, 1, true),
            ],
        );
        let fs = F2fsParser.mount(Arc::new(img)).unwrap();
        let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
        let vault = entries.iter().find(|e| e.path == "/user/10").unwrap();
        assert_eq!(
            vault
                .meta
                .get("fscrypt_android_storage")
                .map(String::as_str),
            label,
            "encrypted={encrypted}, SIT-free block={absent:?}"
        );
        let child = entries
            .iter()
            .find(|e| e.path.starts_with("/user/10/"))
            .unwrap();
        assert_eq!(child.meta.get("fscrypt_android_storage"), None);
    }
}

#[test]
fn fscrypt_context_f2fs_android_ancestry_requires_in_size_dentries() {
    const INLINE_START: usize = 364;
    const INLINE_LEN: usize = 4052 - INLINE_START;
    // The two-slot name follows `.` and `..`. Require all four filename
    // slots through the end of this name, including its last slot's padding.
    const BLOCK_ENTRY_END: usize = BLK - 214 * 8 + 4 * 8;
    const INLINE_ENTRY_END: usize = INLINE_LEN - 192 * 8 + 4 * 8;
    for (inline, dir_size, continuation_live, expected) in [
        (false, 2 * BLK, true, Some("DE")),
        (false, BLK + BLOCK_ENTRY_END, true, Some("DE")),
        (false, BLK + BLOCK_ENTRY_END - 1, true, None),
        (false, BLK, true, None),
        (false, 2 * BLK, false, None),
        (true, INLINE_ENTRY_END, true, Some("DE")),
        (true, INLINE_ENTRY_END - 1, true, None),
        (true, 0, true, None),
    ] {
        let mut img = image().as_ref().clone();
        set_sit_liveness(&mut img, None);
        let root = ROOT_DENTRY_BLK as usize * BLK;
        img[root..root + BLK].fill(0);
        write_dentries(
            &mut img[root..root + BLK],
            0,
            BLK,
            &[
                (b".", ROOT_NID, 2, true),
                (b"..", ROOT_NID, 2, true),
                (b"user_de", SUBDIR_NID, 2, true),
            ],
        );
        let dir = SUBDIR_INODE_BLK as usize * BLK;
        img[dir + 16..dir + 24].copy_from_slice(&(dir_size as u64).to_le_bytes());
        img[dir + 360..dir + 364].fill(0);
        let (off, len) = if inline {
            img[dir + 3] |= 0x04; // INLINE_DENTRY
            (dir + INLINE_START, INLINE_LEN)
        } else {
            // The only present extent is logical block 1, not block 0.
            img[dir + 364..dir + 368].copy_from_slice(&(SUBDIR_DENTRY_BLK as u32).to_le_bytes());
            (SUBDIR_DENTRY_BLK as usize * BLK, BLK)
        };
        let region = &mut img[off..off + len];
        region.fill(0);
        write_dentries(
            region,
            0,
            len,
            &[
                (b".", SUBDIR_NID, 2, true),
                (b"..", ROOT_NID, 2, true),
                (b"4294967295", VAULT_NID, 2, true),
            ],
        );
        if !continuation_live {
            region[0] &= !(1 << 3);
        }
        let vault = VAULT_INODE_BLK as usize * BLK;
        img[vault + 84..vault + 88].copy_from_slice(&SUBDIR_NID.to_le_bytes());
        let fs = F2fsParser.mount(Arc::new(img)).unwrap();
        let entry = fs
            .walk()
            .map(Result::unwrap)
            .find(|e| e.path == "/user_de/4294967295")
            .expect("the directory row remains visible regardless of ancestry evidence");
        assert_eq!(entry.status, sutram_fs::FsEntryStatus::Live);
        assert_eq!(entry.meta["fscrypt_version"], "1");
        assert_eq!(
            entry
                .meta
                .get("fscrypt_android_storage")
                .map(String::as_str),
            expected,
            "inline={inline}, dir_size={dir_size}, continuation_live={continuation_live}"
        );
    }
}

#[test]
fn fscrypt_context_f2fs_old_flags_do_not_prove_encryption() {
    let mut img = image().as_ref().clone();
    let off = HELLO_INODE_BLK as usize * BLK;
    img[off + 81] |= 8; // i_flags = 0x800, not i_advise
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let entry = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/hello.txt")
        .unwrap();
    assert!(!entry.meta.contains_key("encrypted"));
}

#[test]
fn fscrypt_context_f2fs_external_node_must_belong_to_inode() {
    let mut img = image().as_ref().clone();
    let off = (VAULT_XATTR_BLK as usize + 1) * BLK - 20;
    img[off..off + 4].copy_from_slice(&SECRET_NID.to_le_bytes());
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let vault = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/vault")
        .unwrap();
    assert_eq!(vault.meta["fscrypt_context_status"], "invalid");
    assert!(!vault.meta.contains_key("fscrypt_key_id"));
}

#[test]
fn fscrypt_context_f2fs_entry_can_span_inline_and_node_storage() {
    let mut img = image().as_ref().clone();
    let secret = SECRET_INODE_BLK as usize * BLK;
    let vault = VAULT_INODE_BLK as usize * BLK;
    let external = VAULT_XATTR_BLK as usize * BLK;
    let nat = NAT_BLKADDR as usize * BLK;
    let xnid = VAULT_XATTR_NID as usize;
    let inline = img[secret + 4052 - 80..secret + 4052].to_vec();
    // Only the first 32 bytes fit inline; the rest begins at byte zero of
    // the xattr node, without another xattr header or entry alignment.
    img[secret + 362..secret + 364].copy_from_slice(&8u16.to_le_bytes());
    img[secret + 4052 - 32..secret + 4052].copy_from_slice(&inline[..32]);
    img[external..external + BLK - 24].fill(0);
    img[external..external + 48].copy_from_slice(&inline[32..]);
    img[secret + 76..secret + 80].copy_from_slice(&(xnid as u32).to_le_bytes());
    img[vault + 76..vault + 80].fill(0);
    img[external + BLK - 20..external + BLK - 16].copy_from_slice(&SECRET_NID.to_le_bytes());
    img[nat + xnid * 9 + 1..nat + xnid * 9 + 5].copy_from_slice(&SECRET_NID.to_le_bytes());
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let secret = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/secret.bin")
        .unwrap();
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
}

#[test]
fn fscrypt_context_f2fs_rejects_corrupt_inline_geometry_or_context() {
    let secret = SECRET_INODE_BLK as usize * BLK;
    for (off, value) in [(secret + 363, 0xff), (secret + 4052 - 80 + 30, 4)] {
        let mut img = image().as_ref().clone();
        img[off] = value;
        let fs = F2fsParser.mount(Arc::new(img)).unwrap();
        let secret = fs
            .walk()
            .map(Result::unwrap)
            .find(|e| e.path == "/secret.bin")
            .unwrap();
        assert_eq!(secret.meta["fscrypt_context_status"], "invalid");
        assert!(!secret.meta.contains_key("fscrypt_key_id"));
    }
}

#[test]
fn fscrypt_context_f2fs_inline_last_entry_can_end_at_region_boundary() {
    let mut img = image().as_ref().clone();
    let secret = SECRET_INODE_BLK as usize * BLK;
    img.copy_within(secret + 4052 - 80..secret + 4052 - 8, secret + 4052 - 72);
    img[secret + 362..secret + 364].copy_from_slice(&18u16.to_le_bytes());
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let secret = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/secret.bin")
        .unwrap();
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
}

#[test]
fn fscrypt_context_f2fs_keeps_inline_value_if_external_node_is_unreadable() {
    let mut img = image().as_ref().clone();
    let secret = SECRET_INODE_BLK as usize * BLK;
    // The inline context ends at byte 72 of its 80-byte stream. Append
    // an unrelated xattr header/name whose value would need the node.
    img[secret + 4052 - 8..secret + 4052].copy_from_slice(&[1, 4, 10, 0, b'n', b'a', b'm', b'e']);
    img[secret + 76..secret + 80].copy_from_slice(&76u32.to_le_bytes()); // unallocated NID
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    assert!(fs.info().meta["fscrypt_key_counts"].contains("cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:1"));
    let secret = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/secret.bin")
        .unwrap();
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
}

#[test]
fn fscrypt_context_f2fs_census_bounds_and_caches_nat_block_reads() {
    struct CountNat {
        img: Arc<Vec<u8>>,
        reads: AtomicUsize,
    }
    impl ByteSource for CountNat {
        fn len(&self) -> u64 {
            self.img.as_slice().len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if (NAT_BLKADDR * BLK as u64..SSA_BLKADDR * BLK as u64).contains(&offset)
                && buf.len() == BLK
            {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            self.img.read_at(offset, buf)
        }
    }
    let src = Arc::new(CountNat {
        img: image(),
        reads: AtomicUsize::new(0),
    });
    let fs = F2fsParser.mount(src.clone()).unwrap();
    assert_eq!(fs.fs_type(), "F2FS");
    assert_eq!(src.reads.load(Ordering::Relaxed), 0);
    assert_eq!(fs.info().meta["fscrypt_key_counts_complete"], "false");
    let expected = (sutram_fs::fscrypt::KEY_SCAN_LIMIT as usize + 1).div_ceil(BLK / 9);
    assert_eq!(src.reads.load(Ordering::Relaxed), expected);
    let _ = fs.info();
    assert_eq!(src.reads.load(Ordering::Relaxed), expected);
}

#[test]
fn fscrypt_context_f2fs_keeps_local_context_and_lists_external_verity() {
    let mut img = image().as_ref().clone();
    let secret = SECRET_INODE_BLK as usize * BLK;
    let vault = VAULT_INODE_BLK as usize * BLK;
    let external = VAULT_XATTR_BLK as usize * BLK;
    let nat = NAT_BLKADDR as usize * BLK;
    let xnid = VAULT_XATTR_NID as usize;
    // Pack the complete inline context to the region boundary. The only
    // external record is a verity xattr (no second header).
    img.copy_within(secret + 4052 - 80..secret + 4052 - 8, secret + 4052 - 72);
    img[secret + 362..secret + 364].copy_from_slice(&18u16.to_le_bytes());
    img[secret + 76..secret + 80].copy_from_slice(&(xnid as u32).to_le_bytes());
    img[vault + 76..vault + 80].fill(0);
    img[external..external + BLK - 24].fill(0);
    img[external..external + 8].copy_from_slice(&[11, 1, 3, 0, b'v', 1, 2, 3]);
    img[external + BLK - 20..external + BLK - 16].copy_from_slice(&SECRET_NID.to_le_bytes());
    img[nat + xnid * 9 + 1..nat + xnid * 9 + 5].copy_from_slice(&SECRET_NID.to_le_bytes());
    let fs = F2fsParser.mount(Arc::new(img)).unwrap();
    let secret = fs
        .walk()
        .map(Result::unwrap)
        .find(|e| e.path == "/secret.bin")
        .unwrap();
    assert_eq!(
        secret.meta["fscrypt_key_id"],
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
    );
    assert_eq!(secret.meta["fsverity_xattr"], "true");
    assert!(secret.meta["xattrs"].split(',').any(|name| name == "11:v"));
}
