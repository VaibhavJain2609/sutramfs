//! Remnant-carving tests: Fletcher-64-verified objects outside the live
//! graph (superseded checkpoint generations, stale descriptor copies).

mod common;

use std::sync::Arc;

use sutram_apfs::{scan_remnants, scan_to_jsonl, ApfsFs};
use sutram_fs::MountOptions;
use sutram_io::ByteSource;

fn mount() -> ApfsFs {
    let src: Arc<dyn ByteSource> = Arc::new(common::build_image(false));
    ApfsFs::mount(src, MountOptions::default()).unwrap()
}

#[test]
fn superseded_xid1_objects_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert_eq!(stats.blocks_scanned, common::BLOCKS);
    assert!(stats.valid_objects > stats.live_skipped);

    // The xid-1 generation (blocks 9-14 + descriptor copies at 1,2) is
    // Fletcher-64-valid but not in the live graph → remnants.
    let xid1: Vec<_> = hits.iter().filter(|r| r.xid == 1).collect();
    assert!(xid1.len() >= 5, "xid1 remnants: {xid1:?}");
    assert!(xid1.iter().any(|r| r.oid == common::O_CMAP));
    assert!(xid1.iter().any(|r| r.oid == common::O_CMAP_TREE));
    assert!(xid1.iter().any(|r| r.oid == common::O_APSB));
    assert!(xid1.iter().any(|r| r.oid == common::O_FSTREE));

    // Everything emitted has sane provenance.
    for r in &hits {
        assert_eq!(r.offset, r.paddr * common::BS as u64);
        assert!(r.oid > 0 || r.type_code == 0x000c); // cpmap oid 0 is legal
    }
}

#[test]
fn live_objects_are_never_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    // xid-2 objects belong to the live graph.
    assert!(
        hits.iter().all(|r| r.xid < 2 || r.post_checkpoint),
        "live xid-2 object carved: {:?}",
        hits.iter().filter(|r| r.xid == 2).collect::<Vec<_>>()
    );
}

#[test]
fn corrupt_blocks_counted_not_emitted() {
    let mut img = common::build_image(false);
    // Corrupt the superseded xid-1 omap block (block 9): break Fletcher-64.
    img[9 * common::BS + 40] ^= 0xFF;
    let fs = ApfsFs::mount(
        Arc::new(img) as Arc<dyn ByteSource>,
        MountOptions::default(),
    )
    .unwrap();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.csum_failed >= 1);
    assert!(!hits.iter().any(|r| r.paddr == 9));
}

#[test]
fn jsonl_output_is_parseable() {
    let fs = mount();
    let mut out = Vec::new();
    let stats = scan_to_jsonl(&fs, &mut out).unwrap();
    assert!(stats.hits > 0);
    let text = String::from_utf8(out).unwrap();
    assert!(text.lines().all(|l| l.starts_with('{') && l.ends_with('}')));
    assert!(text.contains("\"kind\":\"APFS_OBJECT\""));
    assert!(text.contains("\"type\":\"OMAP\""));
}
