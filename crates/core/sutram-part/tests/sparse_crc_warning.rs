mod common;

use std::sync::Arc;

use common::{sparse_img, w32};
use sutram_fs::FsError;
use sutram_io::ByteSource;
use sutram_part::{inspect_sparse, inspect_sparse_with_crc32};

#[test]
fn sparse_crc_warning_reports_match_mismatch_and_checkpoint_index_only_when_opted_in() {
    let mut img = sparse_img(
        &[
            (0xCAC1, 1, vec![0xAB; 4096]),
            (0xCAC4, 0, 0xA879_5C0Bu32.to_le_bytes().to_vec()),
            (0xCAC2, 1, 0xDEAD_BEEFu32.to_le_bytes().to_vec()),
            (0xCAC4, 0, 1u32.to_le_bytes().to_vec()),
            (0xCAC3, 1, vec![]),
        ],
        4096,
    );
    w32(&mut img, 24, 0x204B_2717);
    let src = Arc::new(img);
    let (_, _, warnings) = inspect_sparse(src.clone()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let (decoded, header, warnings) = inspect_sparse_with_crc32(src).unwrap();
    assert_eq!(decoded.len(), 3 * 4096);
    assert_eq!(header.image_checksum, 0x204B_2717);
    assert_eq!(
        warnings,
        [
            "android sparse: CRC32 checkpoint at chunk 1 matches (expected 0xa8795c0b, computed 0xa8795c0b)",
            "android sparse: CRC32 checkpoint at chunk 3 mismatch (expected 0x00000001, computed 0x281171f2)",
            "android sparse: CRC32 header image_checksum matches (expected 0x204b2717, computed 0x204b2717)",
        ]
    );
}

#[test]
fn sparse_crc_warning_reports_header_mismatch_without_checkpoints() {
    let mut img = sparse_img(&[(0xCAC3, 1, vec![])], 4096);
    w32(&mut img, 24, 1);
    let (_, _, warnings) = inspect_sparse_with_crc32(Arc::new(img)).unwrap();
    assert_eq!(
        warnings,
        ["android sparse: CRC32 header image_checksum mismatch (expected 0x00000001, computed 0xc71c0011)"]
    );
}

#[test]
fn sparse_crc_warning_distinguishes_no_stored_checksums_from_verified() {
    let src = Arc::new(sparse_img(&[(0xCAC3, 1, vec![])], 4096));
    let (_, _, warnings) = inspect_sparse(src.clone()).unwrap();
    assert!(warnings.is_empty());
    let (_, _, warnings) = inspect_sparse_with_crc32(src).unwrap();
    assert_eq!(
        warnings,
        ["android sparse: no CRC32 checksums present; not verified"]
    );
}

#[test]
fn sparse_crc_warning_keeps_bad_structure_and_truncation_separate() {
    let mut img = sparse_img(&[(0xCAC4, 0, vec![0; 4])], 4096);
    img.pop();
    assert!(matches!(
        inspect_sparse_with_crc32(Arc::new(img)),
        Err(FsError::Truncated { .. })
    ));

    let img = sparse_img(&[(0xCAC4, 0, vec![0; 3])], 4096);
    let src = Arc::new(img);
    assert!(matches!(
        inspect_sparse_with_crc32(src.clone()),
        Err(FsError::Corrupt { .. })
    ));
    let (_, _, warnings) = inspect_sparse(src).unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("declared/actual chunk size disagree"));
}

#[test]
fn sparse_crc_warning_bounds_checkpoint_messages_without_hiding_other_statuses() {
    let mut chunks = vec![(0xCAC4, 0, vec![0; 4]); 40];
    chunks.push((0xCAC4, 0, 1u32.to_le_bytes().to_vec()));
    let (_, _, warnings) = inspect_sparse_with_crc32(Arc::new(sparse_img(&chunks, 4096))).unwrap();
    assert_eq!(warnings.len(), 34);
    assert!(warnings.iter().any(|w| w.contains("chunk 40 mismatch")));
    assert!(warnings
        .iter()
        .any(|w| w.contains("8 further CRC32 checkpoint matches suppressed")));
}
