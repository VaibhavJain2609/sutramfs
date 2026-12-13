//! Remnant-carving tests: catalog residue in leaf free space, dead
//! B-tree nodes, and orphaned extents-overflow records.

mod common;

use std::sync::Arc;

use sutram_fs::{MountOptions, RecoveryState};
use sutram_hfs::{scan_remnants, scan_to_jsonl, HfsFs, HfsRemnantKind};
use sutram_io::ByteSource;

fn mount() -> HfsFs {
    let src: Arc<dyn ByteSource> = Arc::new(common::build_hfsplus());
    HfsFs::mount(src, MountOptions::default()).unwrap()
}

#[test]
fn leaf_free_space_and_dead_nodes_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    let stats = scan_remnants(&fs, |r| hits.push(r));
    assert!(stats.hits >= 3, "hits: {hits:?}");
    assert!(stats.leaf_free_space >= 1);
    assert!(stats.dead_node >= 2);

    // Node 2's free space holds the deleted DELETED.TXT record.
    let del = hits
        .iter()
        .find(|r| r.kind == HfsRemnantKind::LeafFreeSpace && r.name == "DELETED.TXT")
        .expect("DELETED.TXT residue missing");
    assert_eq!(del.cnid, 60);
    assert_eq!(del.size, 14);
    // Block 31 is unallocated → data survives.
    assert!(matches!(del.recovery, RecoveryState::Intact));

    // Dead node 3: OLDFILE.TXT (block 20 reallocated to NEWFILE → partial).
    let old = hits
        .iter()
        .find(|r| r.kind == HfsRemnantKind::DeadNode && r.name == "OLDFILE.TXT")
        .expect("OLDFILE.TXT dead-node record missing");
    assert!(matches!(
        old.recovery,
        RecoveryState::PartiallyOverwritten { .. }
    ));
    // GONE.BIN's block 21 was claimed by HOLDER.BIN → unrecoverable.
    let gone = hits
        .iter()
        .find(|r| r.kind == HfsRemnantKind::DeadNode && r.name == "GONE.BIN")
        .expect("GONE.BIN dead-node record missing");
    assert!(matches!(gone.recovery, RecoveryState::Unrecoverable));

    // Orphaned extents-overflow record for cnid 99.
    assert!(hits
        .iter()
        .any(|r| r.kind == HfsRemnantKind::OrphanExtents && r.cnid == 99));
}

#[test]
fn live_records_are_never_carved() {
    let fs = mount();
    let mut hits = Vec::new();
    scan_remnants(&fs, |r| hits.push(r));
    for r in &hits {
        assert_ne!(r.name, "NEWFILE.TXT", "live record carved: {r:?}");
        assert_ne!(r.name, "HOLDER.BIN", "live record carved: {r:?}");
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
    assert!(text.contains("\"kind\":\"HFS_DEAD_NODE\""));
    assert!(text.contains("DELETED.TXT"));
    assert!(text.contains("\"state\":\"PartiallyOverwritten\""));
}
