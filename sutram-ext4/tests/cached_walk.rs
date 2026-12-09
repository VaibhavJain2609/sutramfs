//! Read-count regression test for a full ext4 walk with read-ahead caching.

mod common;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sutram_ext4::Ext4Parser;
use sutram_fs::{EntryKind, FsEntry, FsEntryStatus, FsParser, FsTimestamp, RecoveryState};
use sutram_io::{ByteSource, CachedSource, FileSource};

struct CountingSource {
    file: FileSource,
    reads: Arc<AtomicUsize>,
}

impl ByteSource for CountingSource {
    fn len(&self) -> u64 {
        self.file.len()
    }

    fn cacheable_regular_file(&self) -> bool {
        self.file.cacheable_regular_file()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // Each nonempty, in-range FileSource read on a regular Unix file
        // issues one pread. The file's metadata checks are not reads.
        if !buf.is_empty() && offset < self.file.len() {
            self.reads.fetch_add(1, Ordering::Relaxed);
        }
        self.file.read_at(offset, buf)
    }
}

/// Returns the entries and underlying read counts for mount and walk separately.
fn walk_image(path: &Path, cached: bool) -> (Vec<FsEntry>, usize, usize) {
    let reads = Arc::new(AtomicUsize::new(0));
    let inner = CountingSource {
        file: FileSource::open(path).expect("open ext4 image read-only"),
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

fn assert_walk_equivalence_and_read_reduction(path: &Path) -> Vec<FsEntry> {
    let (uncached, uncached_mount, uncached_walk) = walk_image(path, false);
    let (cached, cached_mount, cached_walk) = walk_image(path, true);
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

struct TempImage(PathBuf);

impl Drop for TempImage {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn cached_ext4_walk_preserves_entries_and_reduces_underlying_reads() {
    let path = std::env::temp_dir().join(format!("sutram-ext4-cached-{}.img", std::process::id()));
    let mut file = std::fs::File::create_new(&path).unwrap();
    let image = TempImage(path);
    file.write_all(&common::build_ext4_walk()).unwrap();
    drop(file);
    let uncached = assert_walk_equivalence_and_read_reduction(&image.0);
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

/// Run with `EXT4_IMG=/path/to/img cargo test --test cached_walk -- --ignored --nocapture`.
#[test]
#[ignore = "requires EXT4_IMG to point to an immutable regular file"]
fn cached_real_ext4_file_reduces_underlying_reads() {
    let path =
        PathBuf::from(std::env::var_os("EXT4_IMG").expect("set EXT4_IMG to a large ext4 image"));
    let size = path.metadata().unwrap().len();
    let entries = assert_walk_equivalence_and_read_reduction(&path);
    println!("ext4 file: {size} bytes, {} entries", entries.len());
}
