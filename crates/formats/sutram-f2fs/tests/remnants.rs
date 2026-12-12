//! Remnant-carving tests: stale blocks in SIT-free segments.

mod common;

use std::sync::Arc;

use sutram_f2fs::{scan_remnants, scan_to_jsonl, F2fsFs, F2fsRemnantKind};
use sutram_fs::MountOptions;
use sutram_io::ByteSource;

fn mount() -> F2fsFs {
    let src: Arc<dyn ByteSource> = common::image();
    F2fsFs::mount(src, MountOptions::default()).unwrap()
}

#[test]
fn free_segment_residue_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.free_segments >= 1);
    assert!(stats.blocks_scanned > 0);

    // seg-1 residue planted by the corpus: dead.txt's inode node.
    assert!(
        hits.iter().any(|r| r.kind == F2fsRemnantKind::InodeNode
            && r.nid == Some(common::DEAD_NID)),
        "dead inode remnant missing: {hits:?}"
    );

    // The stale dentry block yields the dead directory's names —
    // gone.txt (nid 14) has no surviving inode anywhere, name only here.
    let names: Vec<_> = hits
        .iter()
        .filter(|r| r.kind == F2fsRemnantKind::Dentry)
        .filter_map(|r| r.name.as_deref())
        .collect();
    assert!(names.contains(&"dead.txt"), "dent: {names:?}");
    assert!(names.contains(&"gone.txt"), "dent: {names:?}");

    // hello.txt's prior-version inode (nid 4 is live at another block).
    assert!(hits.iter().any(|r| r.kind == F2fsRemnantKind::InodeNode
        && r.nid == Some(common::HELLO_NID)
        && r.prior_version));
}

#[test]
fn live_segments_never_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    // Live blocks (seg 0 main area) must not appear.
    for r in &hits {
        assert!(
            r.blk >= common::MAIN_BLKADDR + common::SEG as u64,
            "live-area block carved: {r:?}"
        );
    }
}

#[test]
fn jsonl_output_is_parseable() {
    let fs = mount();
    let mut out = Vec::new();
    let stats = scan_to_jsonl(&fs, &mut out).unwrap();
    assert!(stats.hits > 0);
    let text = String::from_utf8(out).unwrap();
    assert!(text.lines().all(|l| l.starts_with('{') && l.ends_with('}')));
    assert!(text.contains("\"kind\":\"F2FS_"));
    assert!(text.contains("dead.txt"));
}
