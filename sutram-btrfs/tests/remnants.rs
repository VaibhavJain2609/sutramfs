//! Remnant-carving tests: stale COW tree blocks in unallocated space.

mod common;

use std::sync::Arc;

use common::*;
use sutram_btrfs::{scan_remnants, scan_to_jsonl, BtrfsFs, RemnantPayload};
use sutram_fs::MountOptions;

fn fs_with(img: Vec<u8>) -> BtrfsFs {
    BtrfsFs::mount(Arc::new(img), MountOptions::default()).unwrap()
}

#[test]
fn stale_cow_leaf_items_carved() {
    let mut img = build_image();
    // Plant a dead FS-tree leaf in FREE_AREA (unallocated): a dir entry,
    // an inode body, and an extent pointer into freed data space.
    leaf(
        &mut img,
        FREE_AREA,
        OBJID_FS_TREE,
        GEN_OLD,
        &[
            (
                256,
                T_DIR_ITEM,
                0x2BEEF,
                dir_item(300, "ghost.txt", 1, &[]),
            ),
            (
                300,
                T_INODE_ITEM,
                0,
                inode_item(GEN_OLD, GEN_OLD, 4096, 0o100644, 1, 1000, 1000),
            ),
            (
                300,
                T_EXTENT_DATA,
                0,
                extent_regular(GEN_OLD, 4096, 0, D_SECRET, 4096, 0, 4096),
            ),
        ],
    );
    let fs = fs_with(img);
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.bytes_scanned > 0);
    assert!(stats.crc_verified >= 1, "stats: {stats:?}");

    let planted: Vec<_> = hits.iter().filter(|r| r.offset == FREE_AREA).collect();
    assert_eq!(planted.len(), 3, "planted leaf items: {planted:?}");
    for r in &planted {
        assert_eq!(r.csum_ok, Some(true));
        assert_eq!(r.generation, GEN_OLD);
        assert_eq!(r.owner, OBJID_FS_TREE);
        // Chunk map is identity → logical 0x600000 maps to phys 0x600000.
        assert!(r.bytenr_consistent);
    }
    assert!(planted.iter().any(|r| matches!(
        &r.payload,
        RemnantPayload::DirEntry { name, ino: 300, .. } if name == "ghost.txt"
    )));
    assert!(planted.iter().any(|r| matches!(
        &r.payload,
        RemnantPayload::Inode { ino: 300, size: 4096, .. }
    )));
    // The extent points at D_SECRET, which the extent tree lists as free.
    let ext = planted
        .iter()
        .find_map(|r| match &r.payload {
            RemnantPayload::Extent { reallocated, .. } => Some(*reallocated),
            _ => None,
        })
        .expect("extent remnant");
    assert!(!ext, "D_SECRET extent must be reported as surviving");
}

#[test]
fn existing_corpus_old_fs_tree_carved() {
    // OLD_FS_TREE (0x420000) is a freed gen-5 COW leaf the extent tree
    // no longer allocates — the scanner must find its items on its own.
    let fs = fs_with(build_image());
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    let old: Vec<_> = hits.iter().filter(|r| r.offset == OLD_FS_TREE).collect();
    assert!(
        !old.is_empty(),
        "gen-5 FS leaf should carve items from unallocated space"
    );
    // gen-5 leaf carried a dir entry for the deleted secret.txt (ino 258).
    assert!(old.iter().any(|r| matches!(
        &r.payload,
        RemnantPayload::DirEntry { ino: 258, .. }
    )), "secret.txt dir remnant missing: {old:?}");
}

#[test]
fn corrupt_block_is_counted_not_emitted() {
    let mut img = build_image();
    leaf(&mut img, FREE_AREA, OBJID_FS_TREE, GEN_OLD, &[(
        300,
        T_INODE_ITEM,
        0,
        inode_item(GEN_OLD, GEN_OLD, 1, 0o100644, 1, 0, 0),
    )]);
    // Torn write: corrupt the leaf body, leaving header+CRC stale.
    img[FREE_AREA as usize + 200] ^= 0xFF;
    img[FREE_AREA as usize + 201] ^= 0xFF;
    let fs = fs_with(img);
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(
        hits.iter().all(|r| r.offset != FREE_AREA),
        "corrupt block emitted items: {hits:?}"
    );
    assert!(stats.crc_failed >= 1, "stats: {stats:?}");
}

#[test]
fn live_blocks_are_never_carved() {
    let fs = fs_with(build_image());
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    // Allocated blocks (chunk tree, live FS tree, …) are outside the scan.
    for off in [CHUNK_TREE, ROOT_TREE, FS_TREE, FS_LEAF1, FS_LEAF2, EXTENT_TREE] {
        assert!(
            hits.iter().all(|r| r.offset != off),
            "live block {off:#x} carved as remnant"
        );
    }
}

#[test]
fn jsonl_output_is_parseable() {
    let mut img = build_image();
    leaf(
        &mut img,
        FREE_AREA,
        OBJID_FS_TREE,
        GEN_OLD,
        &[(
            256,
            T_DIR_ITEM,
            0x1234,
            dir_item(300, "ghost.txt", 1, &[]),
        )],
    );
    let fs = fs_with(img);
    let mut out = Vec::new();
    let stats = scan_to_jsonl(&fs, &mut out).unwrap();
    assert!(stats.hits >= 1);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("\"kind\":\"BTRFS_ITEM\""));
    assert!(text.contains("ghost.txt"));
    assert!(text.lines().all(|l| l.starts_with('{') && l.ends_with('}')));
}
