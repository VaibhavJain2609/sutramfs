//! Byte-built regression fixture; this is not a real Android system image.

mod common;

use std::io::Read;
use std::sync::Arc;

use sutram_ext4::Ext4Parser;
use sutram_fs::{
    FileSystem, FsEntry, FsEntryStatus, FsError, FsParser, MountOptions, RecoveryState,
};

const FEATURE_RO_COMPAT: usize = 1024 + 0x64;
const SHARED: u32 = 0x4000;
const BASE_FEATURES: u32 = 0x0043;
const DATA: &[u8] = b"SHARED-EXTENT\n";

fn shared_blocks_image() -> Vec<u8> {
    let mut img = common::build_ext4();
    common::w32(&mut img, FEATURE_RO_COMPAT, BASE_FEATURES | SHARED);
    // big.dat already maps logical block 1 to physical block 48.
    // Make big2.dat's depth-one tree map logical block 0 to it as well.
    let leaf = common::blk_off(54);
    img[leaf..leaf + common::BLK].copy_from_slice(&common::extent_leaf(&[(0, 1, 48), (1, 1, 56)]));
    common::put_data(&mut img, 48, DATA);
    // Deleted inode 13 retains a mapping to the same physical block.
    let gone = common::inode_off(13);
    common::w32(&mut img, gone + 4, DATA.len() as u32);
    img[gone + 0x28..gone + 0x28 + 60].copy_from_slice(&common::extent_root(&[(0, 1, 48)]));
    // newfile.bin was born after old.log was deleted: evidence of reuse,
    // even on an image which advertises sharing elsewhere.
    common::w32(&mut img, common::inode_off(16) + 0x90, 1_705_320_101);
    // Use a free tail whose bit is clear with both real group-relative
    // indexing and the legacy base-corpus indexing (absolute in group 0).
    let old = common::inode_off(15) + 0x28;
    img[old..old + 60].copy_from_slice(&common::extent_root(&[(0, 1, 45), (1, 1, 70)]));
    img.copy_within(
        common::blk_off(46)..common::blk_off(47),
        common::blk_off(70),
    );
    // An allocated block with no live claimant does not validate sharing either.
    let notes = common::inode_off(24) + 0x28;
    img[notes..notes + 60].copy_from_slice(&common::extent_root(&[(0, 1, 50)]));
    img
}

fn find<'a>(entries: &'a [FsEntry], name: &str) -> &'a FsEntry {
    entries.iter().find(|e| e.name == name).unwrap()
}

fn read(fs: &dyn FileSystem, entry: &FsEntry) -> Vec<u8> {
    let mut bytes = Vec::new();
    fs.read_file(entry)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

#[test]
fn shared_blocks_feature() {
    let mut img = shared_blocks_image();
    for enabled in [true, false] {
        if !enabled {
            common::w32(&mut img, FEATURE_RO_COMPAT, BASE_FEATURES);
        }
        let fs = Ext4Parser.mount(Arc::new(img.clone())).unwrap();
        let (entries, errors): (Vec<_>, Vec<_>) = fs.walk().partition(Result::is_ok);
        let entries: Vec<_> = entries.into_iter().map(Result::unwrap).collect();
        let a = find(&entries, "big.dat");
        let b = find(&entries, "big2.dat");
        assert_ne!(a.entry_id, b.entry_id);
        let mut want_a = vec![0; 1500];
        want_a[..9].copy_from_slice(b"BIG-DAT-A");
        want_a[1024..1024 + DATA.len()].copy_from_slice(DATA);
        let mut want_b = vec![0; 1500];
        want_b[..DATA.len()].copy_from_slice(DATA);
        want_b[1024..1035].copy_from_slice(b"BIG2-SECOND");
        assert_eq!(read(fs.as_ref(), a), want_a);
        assert_eq!(read(fs.as_ref(), b), want_b);
        assert_eq!(
            fs.info().meta["rocompat_shared_blocks"],
            enabled.to_string()
        );

        for e in [a, b] {
            assert_eq!(
                e.meta.get("shared_ranges").map(String::as_str),
                enabled.then_some("0xc000:1024")
            );
        }
        let hello = find(&entries, "hello.txt");
        let alias = find(&entries, "hello2.txt");
        assert_eq!(hello.entry_id, alias.entry_id);
        assert!(!hello.meta.contains_key("shared_ranges"));
        assert!(!alias.meta.contains_key("shared_ranges"));

        let gone = find(&entries, "ino_13");
        if enabled {
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(gone.status, deleted(RecoveryState::Unknown));
            assert!(gone.allocated_ranges.is_empty());
            assert!(read(fs.as_ref(), gone).is_empty());
            assert!(gone.meta.values().any(
                |n| n.contains("confirmed shared") && n.contains("historical bytes unverified")
            ));

            assert!(!gone.meta.values().any(|n| n.contains("reallocated")));
        } else {
            assert!(
                errors.iter().any(|item| matches!(item,
                    Err(FsError::Corrupt { msg, .. }) if msg.contains("live allocation overlap")
                )),
                "{errors:?}"
            );
            assert_eq!(gone.status, deleted(RecoveryState::Unrecoverable));
            assert!(gone.allocated_ranges.is_empty());
            assert!(read(fs.as_ref(), gone).is_empty());
        }

        // One live claimant / no live claimant: don't extrapolate dedup
        // from the flag. The latter is also the carved-dirent recovery path.
        for name in ["ino_19", "notes.txt"] {
            let unproven = find(&entries, name);
            assert_eq!(
                unproven.status,
                deleted(if enabled {
                    RecoveryState::Unknown
                } else {
                    RecoveryState::Unrecoverable
                })
            );
            assert!(unproven.allocated_ranges.is_empty());
            if enabled {
                assert!(unproven
                    .meta
                    .values()
                    .any(|n| n.contains("survival unproven")));
                assert!(!unproven.meta.values().any(|n| n.contains("reallocated")));
            }
        }

        let reused = find(&entries, "ino_15");
        assert_eq!(
            reused.status,
            deleted(RecoveryState::PartiallyOverwritten {
                recovered_bytes: 376,
                total_bytes: 1400
            })
        );
        assert_eq!(reused.allocated_ranges, vec![(70 * 1024, 1024)]);
        assert!(reused
            .meta
            .values()
            .any(|n| n.contains("reallocated to /newfile.bin")));
        let bytes = read(fs.as_ref(), reused);
        assert_eq!(bytes.len(), 1024);
        assert!(bytes.starts_with(b"OLD LOG TAIL SURVIVES HERE"));
    }

    let fs = Ext4Parser
        .mount_with(Arc::new(img), &MountOptions::strict())
        .unwrap();
    let items: Vec<_> = fs.walk().collect();
    assert!(items[..items.len() - 1].iter().all(Result::is_ok));
    assert!(
        matches!(items.last(), Some(Err(FsError::Corrupt { msg, .. })) if msg.contains("live allocation overlap"))
    );
}

#[test]
fn shared_blocks_feature_requires_valid_live_owners() {
    // A free inode slot with a live dirent must not count as a second live
    // file owner. Nor should an unwritten extent certify surviving data.
    for invalid in ["free inode", "unwritten extent", "free block"] {
        let mut img = shared_blocks_image();
        match invalid {
            "free inode" => img[common::blk_off(common::IBM_BLK) + 3] &= !(1 << 2), // ino 27
            "unwritten extent" => common::w16(&mut img, common::blk_off(54) + 16, 0x8001),
            "free block" => img[common::blk_off(common::BBM_BLK) + 5] &= !(1 << 7), // block 48
            _ => unreachable!(),
        }
        let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
        let entries: Vec<_> = fs.walk().flatten().collect();
        assert!(
            !find(&entries, "big.dat").meta.contains_key("shared_ranges"),
            "{invalid}"
        );
        assert!(
            !find(&entries, "big2.dat")
                .meta
                .contains_key("shared_ranges"),
            "{invalid}"
        );
        let gone = find(&entries, "ino_13");
        assert!(gone.allocated_ranges.is_empty(), "{invalid}");
        assert_eq!(gone.status, deleted(RecoveryState::Unknown), "{invalid}");
    }
}

#[test]
fn shared_blocks_feature_later_claimants_are_evidence_of_reuse() {
    let mut img = shared_blocks_image();
    for ino in [18, 27] {
        common::w32(&mut img, common::inode_off(ino) + 0x90, 1_705_320_001);
    }
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(
        find(&entries, "big.dat").meta["shared_ranges"],
        "0xc000:1024"
    );
    let gone = find(&entries, "ino_13");
    assert_eq!(gone.status, deleted(RecoveryState::Unrecoverable));
    assert!(read(fs.as_ref(), gone).is_empty());
    assert!(gone
        .meta
        .values()
        .any(|n| n.contains("born after deletion")));
}

#[test]
fn shared_blocks_feature_preserves_known_bytes_when_other_blocks_are_unproven() {
    let mut img = shared_blocks_image();
    let old = common::inode_off(15);
    common::w32(&mut img, old + 4, 3 * 1024 + DATA.len() as u32);
    img[old + 0x28..old + 0x28 + 60].copy_from_slice(&common::extent_root(&[
        (0, 1, 45),
        (1, 1, 70),
        (2, 1, 49),
        (3, 1, 48),
    ]));
    let fs = Ext4Parser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let old = find(&entries, "ino_15");
    assert_eq!(old.status, deleted(RecoveryState::Unknown));
    assert_eq!(old.allocated_ranges, vec![(70 * 1024, 1024)]);
    let bytes = read(fs.as_ref(), old);
    assert_eq!(bytes.len(), 1024);
    assert!(bytes.starts_with(b"OLD LOG TAIL SURVIVES HERE"));
    for evidence in ["reallocated", "survival unproven", "confirmed shared"] {
        assert!(
            old.meta.values().any(|n| n.contains(evidence)),
            "{evidence}"
        );
    }
}

#[test]
fn shared_blocks_feature_reports_root_and_hardlink_overlap_once_per_inode() {
    let mut img = common::build_ext4();
    // Both hello.txt and hello2.txt (inode 11) now claim the root's block.
    let off = common::inode_off(11) + 0x28;
    img[off..off + 60].copy_from_slice(&common::extent_root(&[(0, 1, 40)]));
    let fs = Ext4Parser.mount(Arc::new(img.clone())).unwrap();
    let items: Vec<_> = fs.walk().collect();
    let errors: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            Err(FsError::Corrupt { msg, .. }) if msg.contains("live allocation overlap") => {
                Some(msg.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors
            .iter()
            .filter(|m| m.contains("inodes 2 and 11"))
            .count(),
        1
    );
    assert_eq!(
        errors
            .iter()
            .filter(|m| m.contains("inodes 11 and 2"))
            .count(),
        1
    );
    for name in ["/", "hello.txt", "hello2.txt"] {
        assert!(items
            .iter()
            .any(|item| item.as_ref().is_ok_and(|e| e.name == name)));
    }
    let fs = Ext4Parser
        .mount_with(Arc::new(img), &MountOptions::strict())
        .unwrap();
    let mut walk = fs.walk();
    assert!(
        matches!(walk.next(), Some(Err(FsError::Corrupt { msg, .. }))
        if msg.contains("inodes 2 and 11"))
    );
    assert!(walk.next().is_none());
}

#[test]
fn shared_blocks_feature_ordinary_scan_skips_preallocation_and_inode_bitmap() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use sutram_io::ByteSource;

    struct BitmapReads(Vec<u8>, AtomicUsize);
    impl ByteSource for BitmapReads {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset == common::blk_off(common::IBM_BLK) as u64 {
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            self.0.read_at(offset, buf)
        }
    }

    let mut img = common::build_ext4();
    // A run wholly beyond EOF is not a claim for live file data. Its
    // physical address overlaps a different inode's in-size data.
    let off = common::inode_off(11) + 0x28;
    img[off..off + 60].copy_from_slice(&common::extent_root(&[(0, 1, 41), (1, 1, 45)]));
    let src = Arc::new(BitmapReads(img, AtomicUsize::new(0)));
    let fs = Ext4Parser.mount(src.clone()).unwrap();
    assert_eq!(src.1.load(Ordering::Relaxed), 0);
    assert!(fs.walk().all(|item| item.is_ok()));
}

fn deleted(recovery: RecoveryState) -> FsEntryStatus {
    FsEntryStatus::Deleted { recovery }
}
