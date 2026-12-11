use std::{io, sync::Arc};

use sutram_io::{ByteSource, Error, SparseCrc32Check, SparseCrc32Scope, SparseFile};

const RAW: u16 = 0xCAC1;
const FILL: u16 = 0xCAC2;
const DONT_CARE: u16 = 0xCAC3;
const CRC32: u16 = 0xCAC4;
const BLOCK_SIZE: u32 = 4096;
const RAW_OFFSET: u64 = 28 + 12;

fn image(chunks: &[(u16, u32, &[u8])], checksum: u32) -> Vec<u8> {
    image_with_headers(chunks, checksum, BLOCK_SIZE, 28, 12)
}

fn image_with_headers(
    chunks: &[(u16, u32, &[u8])],
    checksum: u32,
    block_size: u32,
    file_hdr_size: u16,
    chunk_hdr_size: u16,
) -> Vec<u8> {
    let mut image = Vec::new();
    let blocks: u32 = chunks.iter().filter(|c| c.0 != CRC32).map(|c| c.1).sum();
    image.extend_from_slice(&0xED26_FF3Au32.to_le_bytes());
    for field in [1u16, 0, file_hdr_size, chunk_hdr_size] {
        image.extend_from_slice(&field.to_le_bytes());
    }
    for field in [block_size, blocks, chunks.len() as u32, checksum] {
        image.extend_from_slice(&field.to_le_bytes());
    }
    image.resize(usize::from(file_hdr_size), 0xCC);
    for &(kind, blocks, payload) in chunks {
        let header_end = image.len() + usize::from(chunk_hdr_size);
        image.extend_from_slice(&kind.to_le_bytes());
        image.extend_from_slice(&0u16.to_le_bytes());
        image.extend_from_slice(&blocks.to_le_bytes());
        image.extend_from_slice(&(u32::from(chunk_hdr_size) + payload.len() as u32).to_le_bytes());
        image.resize(header_end, 0xEE);
        image.extend_from_slice(payload);
    }
    image
}

fn verify(image: Vec<u8>) -> (SparseFile, Vec<SparseCrc32Check>) {
    let mut checks = Vec::new();
    let decoded =
        SparseFile::from_android_sparse_with_crc32(Arc::new(image), |check| checks.push(check))
            .unwrap();
    (decoded, checks)
}

#[test]
fn android_sparse_crc32_cumulative_and_full_image() {
    let raw = [0xAB; BLOCK_SIZE as usize];
    let (decoded, checks) = verify(image(
        &[
            (RAW, 1, &raw),
            (CRC32, 0, &0xA879_5C0Bu32.to_le_bytes()),
            (FILL, 1, &0xDEAD_BEEFu32.to_le_bytes()),
            (CRC32, 0, &0x2811_71F2u32.to_le_bytes()),
            (DONT_CARE, 1, &[]),
        ],
        0x204B_2717,
    ));
    assert_eq!(decoded.len(), u64::from(BLOCK_SIZE) * 3);
    assert_eq!(
        checks,
        [
            SparseCrc32Check {
                scope: SparseCrc32Scope::Checkpoint { chunk_index: 1 },
                expected: 0xA879_5C0B,
                computed: 0xA879_5C0B,
            },
            SparseCrc32Check {
                scope: SparseCrc32Scope::Checkpoint { chunk_index: 3 },
                expected: 0x2811_71F2,
                computed: 0x2811_71F2,
            },
            SparseCrc32Check {
                scope: SparseCrc32Scope::ImageHeader,
                expected: 0x204B_2717,
                computed: 0x204B_2717,
            },
        ]
    );
    assert!(checks.iter().all(SparseCrc32Check::matches));
}

// Reference over the literal expanded bytes: no crc32fast state or polynomial combines.
fn reference_crc32(bytes: &[u8]) -> u32 {
    let mut state = !0u32;
    for &byte in bytes {
        state ^= u32::from(byte);
        for _ in 0..8 {
            state = if state & 1 == 0 {
                state >> 1
            } else {
                (state >> 1) ^ 0xEDB8_8320
            };
        }
    }
    !state
}

#[test]
fn android_sparse_crc32_matches_literal_expansion_with_extended_headers() {
    let block_size = BLOCK_SIZE as usize;
    let raw: Vec<u8> = (0..block_size).map(|i| (i % 251) as u8).collect();
    let a = [0x80, 0xA7, 0x19, 0x52];
    let b = [0x01, 0x83, 0xF0, 0xFF];
    let mut expanded = raw.clone();
    expanded.extend(a.repeat(3 * block_size / a.len()));
    expanded.resize(9 * block_size, 0);
    let checkpoint = reference_crc32(&expanded).to_le_bytes();
    expanded.extend(b.repeat(2 * block_size / b.len()));
    expanded.extend(a.repeat(block_size / a.len()));
    expanded.extend_from_slice(&raw);
    expanded.resize(14 * block_size, 0);
    let checksum = reference_crc32(&expanded);
    assert_ne!(checksum, 0);
    let chunks = [
        (RAW, 1, raw.as_slice()),
        (FILL, 3, a.as_slice()),
        (DONT_CARE, 5, &[]),
        (CRC32, 0, checkpoint.as_slice()),
        (FILL, 2, b.as_slice()),
        (FILL, 1, a.as_slice()),
        (RAW, 1, raw.as_slice()),
        (FILL, 1, &[0; 4]),
    ];
    let img = image_with_headers(&chunks, checksum, BLOCK_SIZE, 36, 20);
    let (decoded, checks) = verify(img.clone());
    assert_eq!(decoded.extents().len(), chunks.len() - 1);
    assert_eq!(
        checks,
        [
            SparseCrc32Check {
                scope: SparseCrc32Scope::Checkpoint { chunk_index: 3 },
                expected: u32::from_le_bytes(checkpoint),
                computed: u32::from_le_bytes(checkpoint),
            },
            SparseCrc32Check {
                scope: SparseCrc32Scope::ImageHeader,
                expected: checksum,
                computed: checksum,
            },
        ]
    );
    let ordinary = SparseFile::from_android_sparse(Arc::new(img)).unwrap();
    for view in [decoded, ordinary] {
        assert_eq!(view.len(), expanded.len() as u64);
        let mut bytes = vec![0; expanded.len()];
        view.read_exact_at(0, &mut bytes).unwrap();
        assert_eq!(bytes, expanded);
    }
}

#[test]
fn android_sparse_crc32_bad_checkpoint_does_not_poison_next_check() {
    let (_, checks) = verify(image(
        &[
            (DONT_CARE, 1, &[]),
            (CRC32, 0, &0u32.to_le_bytes()),
            (CRC32, 0, &0xC71C_0011u32.to_le_bytes()),
        ],
        0,
    ));
    assert_eq!(checks.len(), 2); // A zero header checksum is not checked.
    assert_eq!(
        checks[0].scope,
        SparseCrc32Scope::Checkpoint { chunk_index: 1 }
    );
    assert_eq!(checks[0].expected, 0);
    assert_eq!(checks[0].computed, 0xC71C_0011);
    assert!(!checks[0].matches());
    assert!(checks[1].matches());
}

#[test]
fn android_sparse_crc32_skips_work_proportional_to_huge_synthesized_regions() {
    use std::{sync::mpsc, thread, time::Duration};

    // Zlib crc32_combine reference over aligned, little-endian FILL followed
    // by zeroes. The first extent alone is longer than 2^63 bytes.
    let block_size = u32::MAX - 3;
    let fill_blocks = (1 << 31) + 5;
    let zero_blocks = (1 << 31) - 6;
    let mut img = image(
        &[
            (FILL, fill_blocks, &0xDEAD_BEEFu32.to_le_bytes()),
            (CRC32, 0, &0x8F0D_5C38u32.to_le_bytes()),
            (DONT_CARE, zero_blocks, &[]),
        ],
        0x095C_5681,
    );
    img[12..16].copy_from_slice(&block_size.to_le_bytes());
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || tx.send(verify(img)).unwrap());
    let (decoded, checks) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("synthesized regions should verify without hashing every byte");
    worker.join().unwrap();
    assert_eq!(decoded.len(), u64::from(block_size) * u64::from(u32::MAX));
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0].computed, 0x8F0D_5C38);
    assert_eq!(checks[1].computed, 0x095C_5681);
    assert!(checks.iter().all(SparseCrc32Check::matches));
}

#[test]
fn android_sparse_crc32_handles_partial_fill_words() {
    // The decoder also accepts odd block sizes. Exercise each tail length,
    // including an extent shorter than one full word.
    let pattern = [0xEF, 0xBE, 0xAD, 0xDE];
    for blocks in 1..=4 {
        let len = 3 * blocks as usize;
        let mut expanded: Vec<u8> = pattern.into_iter().cycle().take(len).collect();
        expanded.extend([0; 3]);
        let checksum = reference_crc32(&expanded);
        assert_ne!(checksum, 0);
        let img = image_with_headers(
            &[(FILL, blocks, &pattern), (DONT_CARE, 1, &[])],
            checksum,
            3,
            28,
            12,
        );
        let (decoded, checks) = verify(img);
        assert_eq!(decoded.len(), expanded.len() as u64);
        assert_eq!(checks.len(), 1);
        assert!(checks[0].matches(), "{len} FILL bytes before zeroes");
    }
}

#[test]
fn android_sparse_crc32_rejects_other_major_versions_only_when_opted_in() {
    for major in [0u16, 2] {
        let mut img = image(&[(DONT_CARE, 1, &[])], 0xC71C_0011);
        img[4..6].copy_from_slice(&major.to_le_bytes());
        let src = Arc::new(img);
        assert_eq!(
            SparseFile::from_android_sparse(src.clone()).unwrap().len(),
            u64::from(BLOCK_SIZE)
        );
        let result = SparseFile::from_android_sparse_with_crc32(src, |_| {
            panic!("reported a checksum for an unsupported sparse major version")
        });
        assert!(matches!(result, Err(Error::Unsupported { .. })));
    }
}

#[test]
fn android_sparse_crc32_does_not_report_if_no_checksums_are_stored() {
    let (decoded, checks) = verify(image(&[(DONT_CARE, 1, &[])], 0));
    assert_eq!(decoded.len(), u64::from(BLOCK_SIZE));
    assert!(checks.is_empty());
}

#[test]
fn android_sparse_crc32_malformed_chunks_are_not_digest_mismatches() {
    for (kind, blocks, payload) in [
        (RAW, 1, &[0xAA][..]),
        (FILL, 1, &[0; 3][..]),
        (DONT_CARE, 1, &[0][..]),
        (CRC32, 0, &[0; 3][..]),
        (CRC32, 0, &[0; 5][..]),
        (CRC32, 1, &[0; 4][..]),
    ] {
        let result = SparseFile::from_android_sparse_with_crc32(
            Arc::new(image(&[(kind, blocks, payload)], 1)),
            |_| panic!("malformed chunk {kind:#06x} yielded a checksum result"),
        );
        assert!(
            matches!(result, Err(Error::Corrupt { .. })),
            "kind {kind:#06x}"
        );
    }
    let mut img = image(&[(DONT_CARE, 1, &[])], 0xC71C_0011);
    img[16..20].copy_from_slice(&2u32.to_le_bytes());
    let result = SparseFile::from_android_sparse_with_crc32(Arc::new(img), |_| {
        panic!("incomplete expanded image yielded a header checksum result")
    });
    assert!(matches!(result, Err(Error::Corrupt { offset: 16, .. })));
}

#[test]
fn android_sparse_crc32_truncated_payloads_are_not_compared() {
    let raw = [0; BLOCK_SIZE as usize];
    for chunk in [(RAW, 1, &raw[..]), (FILL, 1, &[0; 4]), (CRC32, 0, &[0; 4])] {
        let mut img = image(&[chunk], 1);
        img.pop();
        let result = SparseFile::from_android_sparse_with_crc32(Arc::new(img), |_| {
            panic!("truncated chunk yielded a checksum result")
        });
        assert!(matches!(
            result,
            Err(Error::Truncated {
                offset: RAW_OFFSET,
                ..
            })
        ));
    }
}

struct GuardedSource {
    data: Vec<u8>,
    fail_at: Option<u64>,
}

impl ByteSource for GuardedSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        assert!(buf.len() <= 64 * 1024, "unbounded sparse payload read");
        if self.fail_at.is_some_and(|start| offset >= start) {
            return Err(io::Error::other("injected sparse payload read failure"));
        }
        self.data.read_at(offset, buf)
    }
}

#[test]
fn android_sparse_crc32_streams_large_chunks() {
    let raw = vec![0xAB; 64 * BLOCK_SIZE as usize];
    let data = image(
        &[
            (RAW, 64, &raw),
            (FILL, 64, &0xDEAD_BEEFu32.to_le_bytes()),
            (DONT_CARE, 64, &[]),
        ],
        0x9F40_B53B,
    );
    let mut checks = Vec::new();
    SparseFile::from_android_sparse_with_crc32(
        Arc::new(GuardedSource {
            data,
            fail_at: None,
        }),
        |check| checks.push(check),
    )
    .unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].scope, SparseCrc32Scope::ImageHeader);
    assert!(checks[0].matches());
}

#[test]
fn android_sparse_crc32_read_errors_propagate_and_default_does_not_read_payloads() {
    for (kind, blocks, payload) in [
        (RAW, 1, &[0xAB; BLOCK_SIZE as usize][..]),
        (CRC32, 0, &[0; 4][..]),
    ] {
        let source = Arc::new(GuardedSource {
            data: image(&[(kind, blocks, payload)], 1),
            fail_at: Some(RAW_OFFSET),
        });
        assert_eq!(
            SparseFile::from_android_sparse(source.clone())
                .unwrap()
                .len(),
            u64::from(blocks * BLOCK_SIZE)
        );
        let result = SparseFile::from_android_sparse_with_crc32(source, |_| {
            panic!("unreadable chunk yielded a checksum result")
        });
        assert!(matches!(result, Err(Error::Io(_))));
    }
}
