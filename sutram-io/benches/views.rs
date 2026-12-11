//! Measure E01 chunk reads and sparse extent reads on generated memory sources.

use std::{sync::Arc, time::Duration};

use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput,
};
use miniz_oxide::{deflate::compress_to_vec_zlib, mz_adler32_oxide, MZ_ADLER32_INIT};
use sutram_io::{
    ewf::{EwfSource, EWF_SIGNATURE},
    ByteSource, SparseExtent, SparseFile, SparseKind,
};

const CHUNK: usize = 32 * 1024;
const SECTION_HEADER: usize = 76;

fn checksum(bytes: &[u8]) -> [u8; 4] {
    mz_adler32_oxide(MZ_ADLER32_INIT, bytes).to_le_bytes()
}

fn push_section(image: &mut Vec<u8>, name: &[u8], payload: &[u8]) {
    let offset = image.len();
    let mut section = [0; SECTION_HEADER];
    section[..name.len()].copy_from_slice(name);
    // In EWF1 the section size covers both descriptor and payload; the
    // terminal `done` descriptor instead points to itself and records zero.
    let size = if name == b"done" {
        assert!(payload.is_empty());
        0
    } else {
        SECTION_HEADER + payload.len()
    };
    section[16..24].copy_from_slice(&((offset + size) as u64).to_le_bytes());
    section[24..32].copy_from_slice(&(size as u64).to_le_bytes());
    let sum = checksum(&section[..72]);
    section[72..].copy_from_slice(&sum);
    image.extend_from_slice(&section);
    image.extend_from_slice(payload);
}

fn e01(media: &[u8]) -> Vec<u8> {
    let mut image = EWF_SIGNATURE.to_vec();
    image.extend_from_slice(&[1, 1, 0, 0, 0]); // segment 1

    let count = u32::try_from(media.len() / CHUNK).unwrap();
    let mut volume = [0; 1052];
    volume[0] = 1;
    volume[4..8].copy_from_slice(&count.to_le_bytes());
    volume[8..12].copy_from_slice(&64u32.to_le_bytes()); // sectors per chunk
    volume[12..16].copy_from_slice(&512u32.to_le_bytes());
    volume[16..24].copy_from_slice(&((media.len() / 512) as u64).to_le_bytes());
    let sum = checksum(&volume[..1048]);
    volume[1048..].copy_from_slice(&sum);
    push_section(&mut image, b"volume", &volume);

    let payload_start = image.len() + SECTION_HEADER;
    let mut sectors = Vec::new();
    let mut table = vec![0; 24];
    table[..4].copy_from_slice(&count.to_le_bytes());
    let sum = checksum(&table[..20]);
    table[20..24].copy_from_slice(&sum);
    for chunk in media.chunks_exact(CHUNK) {
        let offset = u32::try_from(payload_start + sectors.len()).unwrap();
        table.extend_from_slice(&(offset | 0x8000_0000).to_le_bytes());
        sectors.extend(compress_to_vec_zlib(chunk, 6));
    }
    table.extend_from_slice(&checksum(&table[24..]));
    push_section(&mut image, b"sectors", &sectors);
    push_section(&mut image, b"table", &table);
    push_section(&mut image, b"done", &[]);
    image
}

fn media() -> Vec<u8> {
    // Alternate changing bytes and zeros to model partly compressible media.
    let mut state = 0xdab5_1234u32;
    (0..2 * CHUNK)
        .map(|i| {
            if i % 128 < 32 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            } else {
                0
            }
        })
        .collect()
}

fn ewf(c: &mut Criterion) {
    let media = media();
    let image: Arc<dyn ByteSource> = Arc::new(e01(&media));
    let open = || EwfSource::open(vec![Arc::clone(&image)]).unwrap();
    let source = open();
    let mut buf = vec![0; media.len()];
    source.read_exact_at(0, &mut buf).unwrap();
    assert_eq!(buf, media);

    let mut group = c.benchmark_group("ewf");
    group.throughput(Throughput::Bytes(CHUNK as u64));
    group.bench_function("decode_32k", |b| {
        // Each measured read starts with an empty EWF chunk cache.
        b.iter_batched_ref(
            open,
            |source| {
                source.read_exact_at(0, &mut buf[..CHUNK]).unwrap();
                black_box(&buf[..CHUNK]);
            },
            BatchSize::PerIteration,
        );
    });
    group.throughput(Throughput::Bytes(media.len() as u64));
    group.bench_function("cached_read_64k", |b| {
        b.iter(|| {
            source.read_exact_at(0, &mut buf).unwrap();
            black_box(&buf);
        });
    });
    group.finish();
}

fn sparse(c: &mut Criterion) {
    const UNIT: usize = 16 * 1024;
    const SIZE: usize = 1024 * 1024;
    const PATTERN: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];

    let data: Vec<_> = (0..UNIT).map(|i| (i % 251) as u8).collect();
    let backing: Arc<dyn ByteSource> = Arc::new(data.clone());
    let mut expected = Vec::with_capacity(SIZE);
    let mut extents = Vec::new();
    for base in (0..SIZE).step_by(4 * UNIT) {
        extents.extend([
            SparseExtent {
                out_offset: base as u64,
                len: UNIT as u64,
                kind: SparseKind::Data {
                    source: Arc::clone(&backing),
                    src_offset: 0,
                },
            },
            SparseExtent {
                out_offset: (base + UNIT) as u64,
                len: UNIT as u64,
                kind: SparseKind::Zero,
            },
            SparseExtent {
                out_offset: (base + 2 * UNIT) as u64,
                len: UNIT as u64,
                kind: SparseKind::Fill(u32::from_le_bytes(PATTERN)),
            },
        ]);
        expected.extend_from_slice(&data);
        expected.resize(base + 2 * UNIT, 0);
        expected.extend(PATTERN.into_iter().cycle().take(UNIT));
        expected.resize(base + 4 * UNIT, 0); // implicit hole
    }
    let source = SparseFile::new(SIZE as u64, extents).unwrap();
    let mut group = c.benchmark_group("sparse");
    for size in [64 * 1024, SIZE] {
        // Verify explicit zero extents and implicit holes overwrite the buffer.
        let mut buf = vec![0xff; size];
        source.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(buf, expected[..size]);
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(BenchmarkId::new("read_kib", size / 1024), |b| {
            b.iter(|| {
                source.read_exact_at(0, &mut buf).unwrap();
                black_box(&buf);
            });
        });
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2)).sample_size(10);
    targets = ewf, sparse
}
criterion_main!(benches);
