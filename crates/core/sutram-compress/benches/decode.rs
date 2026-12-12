//! Measure 32 KiB decode throughput with deterministic in-memory payloads.

use std::{hint::black_box, time::Duration};

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use miniz_oxide::deflate::{compress_to_vec, compress_to_vec_zlib};
use sutram_compress::{lz4, lzfse, lznt1, lzo1x, lzvn, zlib, Result};

const SIZE: usize = 32 * 1024;
type Decoder = fn(&[u8], usize) -> Result<Vec<u8>>;

fn lz4_block() -> Vec<u8> {
    // One 'A', an offset-one match, then the required five final literals.
    let mut block = vec![0x1f, b'A', 1, 0];
    let extended_match = SIZE - 1 - 5 - 19;
    block.extend(std::iter::repeat_n(255, extended_match / 255));
    block.push((extended_match % 255) as u8);
    block.extend_from_slice(b"\x50AAAAA");
    block
}

fn lz4_frame(block: &[u8]) -> Vec<u8> {
    let flags = [0x60, 0x40]; // independent blocks, 64 KiB max block
    let mut frame = lz4::FRAME_MAGIC.to_le_bytes().to_vec();
    frame.extend_from_slice(&flags);
    frame.push((lz4::xxh32(&flags, 0) >> 8) as u8);
    frame.extend_from_slice(&(block.len() as u32).to_le_bytes());
    frame.extend_from_slice(block);
    frame.extend_from_slice(&0u32.to_le_bytes());
    frame
}

fn lznt1_unit() -> Vec<u8> {
    // Each group emits 16 bytes: four (literal 'A', match of length 3 at
    // offset 1) pairs. Token zero has that meaning at every bit split.
    let group = [0xaa, b'A', 0, 0, b'A', 0, 0, b'A', 0, 0, b'A', 0, 0];
    let payload = group.repeat(lznt1::CHUNK / 16);
    let header = 0xb000 | (payload.len() as u16 - 1);
    let mut chunk = header.to_le_bytes().to_vec();
    chunk.extend_from_slice(&payload);
    let mut unit = chunk.repeat(SIZE / lznt1::CHUNK);
    unit.extend_from_slice(&0u16.to_le_bytes());
    unit
}

fn lzvn_stream() -> Vec<u8> {
    // One literal, an offset-one match of length three, then reuse the offset.
    let mut stream = vec![0xe1, b'A', 0x00, 0x01];
    let remaining = SIZE - 4;
    stream.extend([0xf0, 255].repeat(remaining / 271));
    stream.extend_from_slice(&[0xf0, (remaining % 271 - 16) as u8]);
    stream.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    stream
}

fn lzfse_block(stream: &[u8]) -> Vec<u8> {
    let mut block = b"bvxn".to_vec();
    block.extend_from_slice(&(SIZE as u32).to_le_bytes());
    block.extend_from_slice(&(stream.len() as u32).to_le_bytes());
    block.extend_from_slice(stream);
    block.extend_from_slice(b"bvx$");
    block
}

fn bench(c: &mut Criterion) {
    let repeated = vec![b'A'; SIZE];
    let patterned: Vec<_> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    let lz4 = lz4_block();
    let lzvn = lzvn_stream();
    let cases: Vec<(&str, Vec<u8>, &[u8], Decoder)> = vec![
        ("lz4_block", lz4.clone(), &repeated, lz4::decompress_block),
        (
            "lz4_frame",
            lz4_frame(&lz4),
            &repeated,
            lz4::decompress_frame,
        ),
        ("lznt1", lznt1_unit(), &repeated, lznt1::decompress),
        (
            "lzo1x",
            lzokay::compress::compress(&patterned).unwrap(),
            &patterned,
            lzo1x::decompress,
        ),
        (
            "lzfse_bvxn",
            lzfse_block(&lzvn),
            &repeated,
            lzfse::decompress,
        ),
        ("lzvn", lzvn, &repeated, lzvn::decompress),
        (
            "zlib",
            compress_to_vec_zlib(&patterned, 6),
            &patterned,
            zlib::decompress_zlib,
        ),
        (
            "deflate",
            compress_to_vec(&patterned, 6),
            &patterned,
            zlib::decompress_deflate,
        ),
        #[cfg(feature = "zstd")]
        (
            "zstd",
            ruzstd::encoding::compress_to_vec(
                patterned.as_slice(),
                ruzstd::encoding::CompressionLevel::Fastest,
            ),
            &patterned,
            sutram_compress::zstd::decompress,
        ),
    ];

    let mut group = c.benchmark_group("decode_32k");
    group.throughput(Throughput::Bytes(SIZE as u64));
    for (name, bytes, expected, decode) in cases {
        let decoded = decode(&bytes, SIZE).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(decoded, expected, "{name}");
        group.bench_function(name, |b| {
            b.iter(|| black_box(decode(black_box(&bytes), SIZE).unwrap()));
        });
    }
    group.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2)).sample_size(10);
    targets = bench
}
criterion_main!(benches);
