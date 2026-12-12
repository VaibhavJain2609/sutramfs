//! Remnant-carving tests: deleted entry sets in unallocated clusters.

mod common;

use std::sync::Arc;

use common::*;
use sutram_exfat::{scan_remnants, scan_to_jsonl, ExFatFs};
use sutram_fs::{MountOptions, RecoveryState};

/// Corpus image + a dead directory's residue planted in free cluster 60.
fn image_with_freed_dir() -> Vec<u8> {
    let mut img = build_exfat();
    let ts = [
        exdt(2023, 7, 4, 9, 15, 0),
        exdt(2023, 7, 4, 9, 15, 0),
        exdt(2023, 7, 5, 0, 0, 0),
    ];
    let tz = [0x80, 0x80, 0x80];
    let cl = &[60];
    // Deleted directory set (data extent = cluster 61, also free).
    file_set(&mut img, cl, 0, "OLDDIR", 0x10, 61, 512, 512, true, ts, [0, 0], tz, true);
    // Deleted file set (NoFatChain extent = cluster 62, free).
    file_set(&mut img, cl, 4, "ARCHIVE.ZIP", 0x20, 62, 400, 512, true, ts, [0, 0], tz, true);
    // A corrupt "set" — plausible primary but wrong checksum: rejected.
    file_set(&mut img, cl, 8, "CORRUPT.BIN", 0x20, 63, 10, 512, true, ts, [0, 0], tz, true);
    let poff = doff(cl, 8);
    img[poff + 2] ^= 0xFF; // break the stored checksum
    img
}

#[test]
fn unallocated_cluster_entry_sets_carved() {
    let img = image_with_freed_dir();
    let fs = ExFatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.clusters_scanned > 0);
    assert_eq!(stats.hits, 2);
    assert_eq!(stats.rejected, 1, "corrupt set must be rejected");
    assert_eq!(hits.len(), 2);

    let dir = hits.iter().find(|r| r.name.as_deref() == Some("OLDDIR")).unwrap();
    assert!(dir.deleted);
    assert!(dir.is_dir);
    assert_eq!(dir.cluster, 60);
    assert_eq!(dir.checksum_ok, Some(true));
    assert_eq!(dir.first_cluster, 61);
    assert_eq!(dir.recovery, RecoveryState::Intact);

    let zip = hits.iter().find(|r| r.name.as_deref() == Some("ARCHIVE.ZIP")).unwrap();
    assert!(zip.deleted);
    assert_eq!(zip.first_cluster, 62);
    assert_eq!(zip.valid_len, 400);
    assert_eq!(zip.recovery, RecoveryState::Intact);
    assert_eq!(zip.surviving_ranges.len(), 1);

    // Provenance: offsets inside cluster 60.
    let co = clus_off(60) as u64;
    for h in &hits {
        assert!(h.offset >= co && h.offset < co + 512);
    }
}

#[test]
fn noise_clusters_produce_no_hits() {
    let mut img = build_exfat();
    let mut x = 0xDEAD_BEEF_1234_5678u64;
    for c in [70u32, 71, 72] {
        let off = clus_off(c);
        for b in &mut img[off..off + 512] {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 32) as u8;
        }
    }
    let fs = ExFatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(hits.is_empty(), "false positives: {hits:?}");
    // Any primary-looking candidates are checksum-rejected, not emitted.
    let _ = stats.rejected;
}

#[test]
fn jsonl_output_is_parseable() {
    let img = image_with_freed_dir();
    let fs = ExFatFs::mount(Arc::new(img), MountOptions::default()).unwrap();
    let mut out = Vec::new();
    let stats = scan_to_jsonl(&fs, &mut out).unwrap();
    assert_eq!(stats.hits, 2);
    let text = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"kind\":\"EXFAT_ENTRY_SET\""));
    assert!(text.contains("ARCHIVE.ZIP"));
    assert!(text.contains("\"recovery\":\"intact\""));
}
