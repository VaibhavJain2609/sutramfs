//! Byte-built regression fixture; this is not a real Android system image.

mod common;

use std::io::Read;
use std::sync::Arc;

use sutram_ext4::Ext4Parser;
use sutram_fs::{FileSystem, FsEntry, FsEntryStatus, FsParser, RecoveryState};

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
    // newfile.bin was born after old.log was deleted, but its birth time
    // does not establish when it acquired or wrote this block.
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

        // This old fixture has no verifiable GDT and a recorded orphan
        // chain. Its observations are retained without certifying sharing.
        for e in [a, b] {
            assert!(!e.meta.contains_key("shared_ranges"));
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
            assert!(gone
                .meta
                .values()
                .any(|n| n.contains("historical bytes unverified")));
            assert!(!gone.meta.values().any(|n| n.contains("reallocated")));
        } else {
            assert!(errors.is_empty(), "{errors:?}");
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
            assert!(read(fs.as_ref(), unproven).is_empty());
            if enabled {
                assert!(unproven
                    .meta
                    .values()
                    .any(|n| n.contains("historical bytes unverified")));
                assert!(!unproven.meta.values().any(|n| n.contains("reallocated")));
            }
        }

        let old = find(&entries, "ino_15");
        if enabled {
            assert_eq!(old.status, deleted(RecoveryState::Unknown));
            assert!(old.allocated_ranges.is_empty());
            assert!(read(fs.as_ref(), old).is_empty());
            assert!(old
                .meta
                .values()
                .any(|n| n.contains("historical bytes unverified")));
            assert!(!old.meta.values().any(|n| n.contains("reallocated")));
        } else {
            assert_eq!(
                old.status,
                deleted(RecoveryState::PartiallyOverwritten {
                    recovered_bytes: 376,
                    total_bytes: 1400
                })
            );
            assert!(old
                .meta
                .values()
                .any(|n| n.contains("reallocated to /newfile.bin")));
            assert_eq!(old.allocated_ranges, vec![(70 * 1024, 1024)]);
            let bytes = read(fs.as_ref(), old);
            assert_eq!(bytes.len(), 1024);
            assert!(bytes.starts_with(b"OLD LOG TAIL SURVIVES HERE"));
            let inline = find(&entries, "ino_35");
            assert_eq!(inline.status, deleted(RecoveryState::Intact));
            assert_eq!(read(fs.as_ref(), inline), b"GONE-INLINE-DATA-123");
        }

        if !enabled {
            let phantom = find(&entries, "phantom.txt");
            assert_eq!(phantom.status, FsEntryStatus::Live);
            let orphan = find(&entries, "ino_20");
            assert_eq!(orphan.status, deleted(RecoveryState::Intact));
            assert_eq!(orphan.allocated_ranges, vec![(50 * 1024, 1024)]);
            let bytes = read(fs.as_ref(), orphan);
            assert_eq!(bytes.len(), 20);
            assert!(bytes.starts_with(b"ORPHAN-INODE-DATA"));
        }
    }
}

fn flagged_historical_entries() -> (Box<dyn FileSystem>, Vec<FsEntry>) {
    let fs = Ext4Parser.mount(Arc::new(shared_blocks_image())).unwrap();
    let entries = fs.walk().flatten().collect();
    (fs, entries)
}

#[test]
fn shared_blocks_feature_defers_stale_dirent_payload() {
    let (fs, entries) = flagged_historical_entries();
    let phantom = find(&entries, "phantom.txt");
    assert_eq!(phantom.status, deleted(RecoveryState::Unknown));
    assert!(phantom.allocated_ranges.is_empty());
    assert!(read(fs.as_ref(), phantom).is_empty());
    assert!(!phantom.meta.contains_key("shared_ranges"));
}

#[test]
fn shared_blocks_feature_defers_raw_allocated_orphan_payload() {
    let (fs, entries) = flagged_historical_entries();
    let orphan = find(&entries, "ino_20");
    assert_eq!(orphan.status, deleted(RecoveryState::Unknown));
    assert!(orphan.allocated_ranges.is_empty());
    assert!(read(fs.as_ref(), orphan).is_empty());
    assert!(!orphan.meta.contains_key("shared_ranges"));
}

#[test]
fn shared_blocks_feature_defers_free_tail_in_mixed_deleted_mapping() {
    let (fs, entries) = flagged_historical_entries();
    let old = find(&entries, "ino_15");
    assert_eq!(old.status, deleted(RecoveryState::Unknown));
    assert!(old.allocated_ranges.is_empty());
    assert!(read(fs.as_ref(), old).is_empty());
    assert!(!old.meta.values().any(|n| n.contains("reallocated")));
}

#[test]
fn shared_blocks_feature_defers_deleted_inline_bytes() {
    let fs = Ext4Parser.mount(Arc::new(shared_blocks_image())).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let inline = find(&entries, "ino_35");
    assert_eq!(inline.status, deleted(RecoveryState::Unknown));
    assert!(inline.allocated_ranges.is_empty());
    assert!(read(fs.as_ref(), inline).is_empty());
    assert!(inline
        .meta
        .values()
        .any(|n| n.contains("historical bytes unverified")));
}

fn deleted(recovery: RecoveryState) -> FsEntryStatus {
    FsEntryStatus::Deleted { recovery }
}
