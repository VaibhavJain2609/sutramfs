//! Read-count regression test for a full ext4 walk with read-ahead caching.

mod common;

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sutram_ext4::Ext4Parser;
use sutram_fs::{EntryKind, FsEntry, FsEntryStatus, FsParser, FsTimestamp, RecoveryState};
use sutram_io::{ByteSource, CachedSource};

struct CountingSource {
    data: Arc<Vec<u8>>,
    reads: Arc<AtomicUsize>,
}

impl ByteSource for CountingSource {
    fn len(&self) -> u64 {
        self.data.as_slice().len() as u64
    }

    fn supports_read_ahead(&self) -> bool {
        // The underlying bytes are immutable for both walks.
        true
    }

    fn supports_read_at_coalescing(&self) -> bool {
        self.data.supports_read_at_coalescing()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.data.read_at(offset, buf)
    }
}

/// Returns the entries and underlying read counts for mount and walk separately.
fn walk_image(data: Arc<Vec<u8>>, cached: bool) -> (Vec<FsEntry>, usize, usize) {
    let reads = Arc::new(AtomicUsize::new(0));
    let inner = CountingSource {
        data,
        reads: Arc::clone(&reads),
    };
    let source: Arc<dyn ByteSource> = if cached {
        Arc::new(CachedSource::new(inner))
    } else {
        Arc::new(inner)
    };

    let fs = Ext4Parser
        .mount(source)
        .expect("mount synthetic ext4 image");
    let mount_reads = reads.load(Ordering::Relaxed);
    let entries = fs
        .walk()
        .collect::<Result<Vec<_>, _>>()
        .expect("synthetic ext4 walk must complete without errors");
    (
        entries,
        mount_reads,
        reads.load(Ordering::Relaxed) - mount_reads,
    )
}

fn timestamp_fields(ts: &FsTimestamp) -> (Option<i64>, u64, &'static str, Duration) {
    (ts.value, ts.raw_value, ts.raw_encoding, ts.granularity)
}

fn assert_same_entry(cached: &FsEntry, uncached: &FsEntry) {
    assert_eq!(cached.path, uncached.path);
    let path = &uncached.path;
    assert_eq!(cached.name, uncached.name, "{path}");
    assert_eq!(cached.entry_id, uncached.entry_id, "{path}");
    assert_eq!(cached.kind, uncached.kind, "{path}");
    assert_eq!(cached.size, uncached.size, "{path}");
    assert_eq!(cached.disk_offset, uncached.disk_offset, "{path}");
    assert_eq!(cached.allocated_ranges, uncached.allocated_ranges, "{path}");
    assert_eq!(cached.status, uncached.status, "{path}");
    assert_eq!(cached.meta, uncached.meta, "{path}");
    let a = &cached.timestamps;
    let b = &uncached.timestamps;
    for (a, b) in [
        (&a.modified, &b.modified),
        (&a.accessed, &b.accessed),
        (&a.created, &b.created),
        (&a.changed, &b.changed),
        (&a.deleted, &b.deleted),
    ] {
        assert_eq!(
            a.as_ref().map(timestamp_fields),
            b.as_ref().map(timestamp_fields),
            "{path}"
        );
    }
    match (&cached.magic, &uncached.magic) {
        (Some(a), Some(b)) => {
            assert_eq!(a.declared, b.declared, "{path}");
            assert_eq!(a.detected, b.detected, "{path}");
            assert_eq!(a.mismatch, b.mismatch, "{path}");
            assert_eq!(a.severity, b.severity, "{path}");
            assert_eq!(a.reasons, b.reasons, "{path}");
        }
        (None, None) => {}
        _ => panic!("magic verdict presence differs for {path}"),
    }
}

fn assert_walk_equivalence_and_read_reduction(data: Vec<u8>) -> Vec<FsEntry> {
    let data = Arc::new(data);
    let (uncached, uncached_mount, uncached_walk) = walk_image(Arc::clone(&data), false);
    let (cached, cached_mount, cached_walk) = walk_image(data, true);
    let uncached_total = uncached_mount + uncached_walk;
    let cached_total = cached_mount + cached_walk;
    println!(
        "ext4 underlying reads: uncached {uncached_total} (mount {uncached_mount}, walk \
         {uncached_walk}); cached {cached_total} (mount {cached_mount}, walk {cached_walk})"
    );

    assert_eq!(cached.len(), uncached.len());
    for (a, b) in cached.iter().zip(&uncached) {
        assert_same_entry(a, b);
    }
    assert!(
        cached_total > 0 && cached_total <= uncached_total / 10,
        "expected at least 10x fewer mount + walk reads: uncached {uncached_total}, cached {cached_total}"
    );
    assert!(
        uncached_walk > 0 && cached_walk <= uncached_walk / 10,
        "expected at least 10x fewer walk reads: uncached {uncached_walk}, cached {cached_walk}"
    );
    uncached
}

#[test]
fn cached_ext4_walk_preserves_entries_and_reduces_underlying_reads() {
    let uncached = assert_walk_equivalence_and_read_reduction(common::build_ext4_walk());
    let live_files = (common::WALK_DIRS * common::WALK_FILES_PER_DIR) as usize;
    let dirs = 1 + common::WALK_DIRS as usize; // includes the root
    assert_eq!(uncached.len(), dirs + live_files + 1); // plus the deleted inode
    assert_eq!(
        uncached
            .iter()
            .filter(|e| e.kind == EntryKind::Directory)
            .count(),
        dirs
    );
    assert_eq!(
        uncached
            .iter()
            .filter(|e| e.kind == EntryKind::File && e.status == FsEntryStatus::Live)
            .count(),
        live_files
    );
    assert!(uncached.iter().any(|e| e.status
        == FsEntryStatus::Deleted {
            recovery: RecoveryState::Intact
        }));
}

/// Test a local corpus snapshot, not live file-backed I/O. Run with
/// `EXT4_IMG=/path/to/img cargo test --test cached_walk -- --ignored --nocapture`.
#[test]
#[ignore = "requires EXT4_IMG and enough RAM to load a local corpus image"]
fn cached_real_ext4_snapshot_reduces_underlying_reads() {
    let path = std::env::var_os("EXT4_IMG").expect("set EXT4_IMG to a large ext4 image");
    let data = std::fs::read(path).expect("load immutable ext4 image snapshot");
    let size = data.len();
    let entries = assert_walk_equivalence_and_read_reduction(data);
    println!("ext4 snapshot: {size} bytes, {} entries", entries.len());
}
