//! Walk and read files on the synthetic FAT32 image used by the forensic tests.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{hint::black_box, io::Read, sync::Arc, time::Duration};

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use sutram_fat::FatParser;
use sutram_fs::{EntryKind, FsParser};

// Sorted by path; includes the root, deleted slots and synthetic orphan entry.
const EXPECTED_ENTRIES: &[(&str, EntryKind)] = &[
    ("/", EntryKind::Directory),
    ("/$ORPHANED/0x14", EntryKind::Other),
    ("/EVIL.DOC", EntryKind::File),
    ("/HELLO.TXT", EntryKind::File),
    ("/HOLDER.BIN", EntryKind::File),
    ("/Long File Name.txt", EntryKind::File),
    ("/NEWFILE.TXT", EntryKind::File),
    ("/RESUME.DOCX", EntryKind::File),
    ("/SUBDIR", EntryKind::Directory),
    ("/SUBDIR/INNER.TXT", EntryKind::File),
    ("/_ELETED.TXT", EntryKind::File),
    ("/_HOST.TMP", EntryKind::File),
    ("/_LDFILE.TXT", EntryKind::File),
    ("/_ONE.BIN", EntryKind::File),
];

fn bench(c: &mut Criterion) {
    let fs = FatParser.mount(Arc::new(common::build_fat32())).unwrap();
    let entries: Vec<_> = fs
        .walk()
        .map(|item| item.expect("walk synthetic FAT32"))
        .collect();
    let mut manifest: Vec<_> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry.kind))
        .collect();
    manifest.sort_unstable_by_key(|&(path, _)| path);
    assert_eq!(manifest, EXPECTED_ENTRIES, "synthetic FAT32 walk manifest");

    let files: &[(&str, &[u8])] = &[
        ("/HELLO.TXT", b"hello world!"),
        ("/SUBDIR/INNER.TXT", b"TEST"),
    ];
    let files: Vec<_> = files
        .iter()
        .map(|(path, expected)| {
            let entry = entries.iter().find(|entry| entry.path == *path).unwrap();
            let mut bytes = Vec::new();
            fs.read_file(entry)
                .unwrap()
                .read_to_end(&mut bytes)
                .unwrap();
            assert_eq!(&bytes, expected, "{path}");
            (entry, bytes.len())
        })
        .collect();

    let mut group = c.benchmark_group("fat32");
    group.throughput(Throughput::Elements(entries.len() as u64));
    group.bench_function("walk", |b| {
        b.iter(|| {
            for entry in fs.walk() {
                black_box(entry.expect("walk synthetic FAT32"));
            }
        });
    });

    let size: usize = files.iter().map(|(_, len)| len).sum();
    group.throughput(Throughput::Bytes(size as u64));
    group.bench_function("read_file", |b| {
        let mut bytes = Vec::with_capacity(size);
        b.iter(|| {
            for (entry, _) in &files {
                bytes.clear();
                fs.read_file(black_box(entry))
                    .unwrap()
                    .read_to_end(&mut bytes)
                    .unwrap();
                black_box(&bytes);
            }
        });
    });
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2)).sample_size(10);
    targets = bench
}
criterion_main!(benches);
