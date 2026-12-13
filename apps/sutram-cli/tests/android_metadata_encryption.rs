//! Exercise the Android CLI and real filesystem parsers on synthetic images.

mod common;
#[path = "../../../crates/formats/sutram-ext4/tests/common/mod.rs"]
mod ext4_img;
#[path = "../../../crates/formats/sutram-f2fs/tests/common/mod.rs"]
mod f2fs_img;
#[path = "../../../crates/core/sutram-part/tests/common/mod.rs"]
mod part_img;

use std::{io, process::Command, sync::Arc};
use sutram_io::ByteSource;
use sutram_part::metadata_encryption::{MetadataKeys, UserdataState};

const PAYLOAD: &[u8] = b"synthetic do not read or report";
const KEY_BLOCKS: [u32; 2] = [73, 74];

fn metadata_image() -> Vec<u8> {
    use ext4_img::*;
    let mut img = build_ext4();
    for (idx, (ino, blk, parent, child, name)) in [
        (2, 40, 2, 37, b"vold".as_slice()),
        (37, 70, 2, 38, b"metadata_encryption"),
        (38, 71, 37, 39, b"key"),
        (39, 72, 38, 40, b"encrypted_key"),
    ]
    .into_iter()
    .enumerate()
    {
        img[blk_off(blk)..blk_off(blk + 1)].fill(0);
        set_block(&mut img, blk);
        set_inode_bit(&mut img, ino);
        put_inode(
            &mut img,
            ino,
            0o40700,
            BLK as u64,
            2,
            2,
            EXT4_EXTENTS_FL,
            extent_root(&[(0, 1, blk as u64)]),
            0,
            0,
            0,
            None,
            0,
        );
        put_dirent(&mut img, blk, 0, ino, 12, b".", FT_DIR);
        put_dirent(&mut img, blk, 12, parent, 12, b"..", FT_DIR);
        if idx == 3 {
            put_dirent(&mut img, blk, 24, child, 24, name, FT_REG);
            put_dirent(
                &mut img,
                blk,
                48,
                41,
                (BLK - 48) as u16,
                b"keymaster_key_blob",
                FT_REG,
            );
        } else {
            put_dirent(&mut img, blk, 24, child, (BLK - 24) as u16, name, FT_DIR);
        }
    }
    for (ino, blk) in (40..=41).zip(KEY_BLOCKS) {
        set_block(&mut img, blk);
        set_inode_bit(&mut img, ino);
        put_inode(
            &mut img,
            ino,
            0o100600,
            PAYLOAD.len() as u64,
            1,
            2,
            EXT4_EXTENTS_FL,
            extent_root(&[(0, 1, blk as u64)]),
            0,
            0,
            0,
            None,
            0,
        );
        put_data(&mut img, blk, PAYLOAD);
    }
    img
}

fn disk(userdata: Vec<u8>, metadata: Option<Vec<u8>>) -> Vec<u8> {
    let mut parts = vec![part_img::GptPart {
        name: "userdata",
        type_guid: part_img::test_guid(1),
        data: userdata,
    }];
    if let Some(data) = metadata {
        parts.push(part_img::GptPart {
            name: "metadata",
            type_guid: part_img::test_guid(2),
            data,
        });
    }
    part_img::gpt_img(&parts)
}

fn android(bytes: &[u8]) -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let tag = format!(
        "android-metadata-encryption-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let img = common::temp_image(bytes, &tag);
    let output = Command::new(env!("CARGO_BIN_EXE_sutramfs"))
        .arg("android")
        .arg(img.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn populated_userdata() -> Vec<u8> {
    (0..32 * 1024).map(|i| (i * 73) as u8).collect()
}

#[test]
fn metadata_encryption_detect_android_reports_keys_and_legacy_separately() {
    let mut userdata = populated_userdata();
    part_img::with_crypt_footer(&mut userdata, 1, "aes-256-xts");
    let out = android(&disk(userdata, Some(metadata_image())));
    assert!(
        out.contains("metadata-encryption: MetadataEncrypted userdata —"),
        "{out}"
    );
    assert!(
        out.contains("/vold/metadata_encryption/key/encrypted_key"),
        "{out}"
    );
    assert!(
        out.contains("/vold/metadata_encryption/key/keymaster_key_blob"),
        "{out}"
    );
    assert!(out.contains("crypto:    CryptFooter userdata —"), "{out}");
    assert!(
        !out.contains(std::str::from_utf8(PAYLOAD).unwrap()),
        "{out}"
    );
}

#[test]
fn metadata_encryption_detect_android_plaintext_wins_with_both_real_parsers() {
    for (userdata, kind) in [
        (ext4_img::build_ext4(), "ext4"),
        (f2fs_img::image().as_ref().clone(), "f2fs"),
    ] {
        let out = android(&disk(userdata, Some(metadata_image())));
        assert!(
            out.contains("metadata-encryption: Plaintext userdata —"),
            "{out}"
        );
        assert!(out.contains(&format!("plaintext {kind}")), "{out}");
        assert!(
            out.contains("metadata-encryption-keys: metadata —"),
            "{out}"
        );
        assert!(!out.contains("MetadataEncrypted"), "{out}");
    }
}

#[test]
fn metadata_encryption_detect_android_reports_unknown_for_missing_and_weak_evidence() {
    for (metadata, reason) in [
        (None, "no metadata partition"),
        (
            Some(vec![0; 256 * 1024]),
            "metadata filesystem is unreadable",
        ),
        (
            Some(ext4_img::build_ext4()),
            "no complete live vold key pair",
        ),
    ] {
        let out = android(&disk(populated_userdata(), metadata));
        assert!(
            out.contains("metadata-encryption: Unknown userdata —"),
            "{out}"
        );
        assert!(out.contains(reason), "{out}");
        assert!(!out.contains("MetadataEncrypted"), "{out}");
        if reason == "no metadata partition" {
            assert!(
                !out.lines().any(|line| line.starts_with("crypto:")),
                "{out}"
            );
        }
    }
}

#[test]
fn metadata_encryption_detect_android_rejects_corrupt_f2fs_geometry() {
    let mut userdata = populated_userdata();
    userdata[0x400..0x404].copy_from_slice(&0xf2f5_2010u32.to_le_bytes());
    userdata[0x408..0x40c].copy_from_slice(&9u32.to_le_bytes());
    userdata[0x40c..0x410].copy_from_slice(&u32::MAX.to_le_bytes());
    let out = android(&disk(userdata, Some(metadata_image())));
    assert!(
        out.contains("metadata-encryption: Unknown userdata —"),
        "{out}"
    );
    assert!(out.contains("unvalidated ext/F2FS superblock"), "{out}");
    assert!(!out.contains("MetadataEncrypted"), "{out}");
}

#[test]
fn metadata_encryption_detect_android_does_not_assume_bare_image_is_userdata() {
    let out = android(&populated_userdata());
    assert!(
        !out.lines()
            .any(|line| line.starts_with("metadata-encryption")),
        "{out}"
    );
    assert!(
        !out.lines().any(|line| line.starts_with("crypto:")),
        "{out}"
    );
}

#[test]
fn metadata_encryption_detect_real_parsers_do_not_read_key_payload_blocks() {
    struct GuardedDisk {
        bytes: Vec<u8>,
        metadata_start: u64,
    }

    impl ByteSource for GuardedDisk {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            assert!(
                KEY_BLOCKS.into_iter().all(|block| {
                    let lo = self.metadata_start + ext4_img::blk_off(block) as u64;
                    offset >= lo + ext4_img::BLK as u64 || offset + buf.len() as u64 <= lo
                }),
                "attempted to read a key payload block at {offset:#x}"
            );
            self.bytes.read_at(offset, buf)
        }
    }

    let userdata = populated_userdata();
    let metadata_start = (34 * 512 + userdata.len()) as u64;
    let bytes = disk(userdata, Some(metadata_image()));
    let layout = sutram_part::analyze(Arc::new(GuardedDisk {
        bytes,
        metadata_start,
    }))
    .unwrap();
    let report =
        layout.assess_metadata_encryption(&[&sutram_ext4::Ext4Parser, &sutram_f2fs::F2fsParser]);
    assert_eq!(report.keys, MetadataKeys::Found);
    assert_eq!(report.userdata[0].state, UserdataState::MetadataEncrypted);
}
