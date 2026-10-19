//! Remnant-carving tests: deleted-directory residue in free clusters.

mod common;

use std::sync::Arc;

use common::*;
use sutram_fat::{scan_remnants, scan_to_jsonl, FatFs};
use sutram_fs::{MountOptions, RecoveryState};

/// Corpus image + one freed directory table planted in a free cluster.
fn image_with_freed_dir() -> Vec<u8> {
    let mut img = build_fat32();
    let (wd, wt) = (dos_date(2023, 7, 4), dos_time(9, 15, 0));
    // Cluster 30: FAT entry 0 (free), but holds a dead directory's table:
    // an LFN+8.3 set for "Very Old Archive.zip" and a plain deleted entry.
    let t = clus_off(30);
    dirent(&mut img, t, 0, b".          ", ATTR_DIR, 30, 0, false, wt, wd, 0, wt, wd, 0);
    let u: Vec<u16> = "Very Old Archive.zip".encode_utf16().collect();
    let sum = lfn_checksum(b"VERYOL~1ZIP");
    lfn(&mut img, t, 1, 0x42, sum, &u[13..], false);
    lfn(&mut img, t, 2, 0x01, sum, &u[..13], false);
    dirent(&mut img, t, 3, b"VERYOL~1ZIP", ATTR_ARCHIVE, 31, 500, false, wt, wd, 0, wt, wd, 0);
    dirent(&mut img, t, 4, b"LOST    DAT", ATTR_ARCHIVE, 32, 100, true, wt, wd, 0, wt, wd, 0);
    // Garbage slot — must not produce a remnant.
    let g = t + 5 * 32;
    for (i, b) in img[g..g + 32].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(0x80);
    }
    img
}

#[test]
fn free_cluster_dirent_sets_carved() {
    let img = image_with_freed_dir();
    let fs = FatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.clusters_scanned > 0);
    assert_eq!(hits.len(), 2, "expected the two planted sets, got {hits:?}");

    let zip = hits.iter().find(|r| r.dos_name == "VERYOL~1.ZIP").unwrap();
    assert_eq!(zip.cluster, 30);
    assert_eq!(zip.name, "Very Old Archive.zip");
    assert_eq!(zip.lfn_checksum_ok, Some(true));
    assert!(!zip.deleted_marker);
    assert_eq!(zip.first_cluster, 31);
    assert_eq!(zip.size, 500);
    // Cluster 31 is free → the whole file survives.
    assert_eq!(zip.recovery, RecoveryState::Intact);
    assert_eq!(zip.surviving_ranges.len(), 1);

    let lost = hits.iter().find(|r| r.dos_name == "_OST.DAT").unwrap();
    assert!(lost.deleted_marker);
    assert_eq!(lost.first_cluster, 32);
    assert_eq!(lost.recovery, RecoveryState::Intact);

    // Provenance: offsets land inside cluster 30's byte range.
    let (co, clen) = (clus_off(30) as u64, 512u64);
    for h in &hits {
        assert!(h.offset >= co && h.offset < co + clen);
    }
}

#[test]
fn planted_garbage_produces_no_false_positives() {
    // Fill several free clusters with PRNG noise — no plausible dirents.
    let mut img = build_fat32();
    let mut x = 0x1234_5678_9abc_def0u64;
    for c in [40u32, 41, 42] {
        let off = clus_off(c);
        for b in &mut img[off..off + 512] {
            x ^= x << 13;
            x ^= x >> 7;
            *b = (x >> 32) as u8;
        }
    }
    let fs = FatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    assert!(hits.is_empty(), "false positives: {hits:?}");
}

#[test]
fn jsonl_output_is_parseable() {
    let img = image_with_freed_dir();
    let fs = FatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut out = Vec::new();
    let stats = scan_to_jsonl(&fs, &mut out).unwrap();
    assert_eq!(stats.hits, 2);
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"kind\":\"FAT_DIRENT\""));
    assert!(text.contains("Very Old Archive.zip"));
    assert!(text.contains("\"recovery\":\"intact\""));
}

