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
