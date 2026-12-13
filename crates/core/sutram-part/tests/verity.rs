use std::io;
use sutram_fs::FsError;
use sutram_io::ByteSource;
use sutram_part::{parse_vbmeta, sha256::sha256, verify_verity, VbmetaDescriptor, VerityStatus};

const DATA: usize = 4096;
const HASH: usize = 512;
const SALT: &[u8] = b"\x12\x34\x00\xfe";
const DIGEST: usize = 32;

fn digest(block: &[u8]) -> [u8; DIGEST] {
    sha256(&[SALT, block].concat())
}

// A bottom-up reference independent of the production verifier (including its hash backend).
fn synthetic(blocks: usize) -> (Vec<u8>, VbmetaDescriptor) {
    let mut source: Vec<u8> = (0..blocks)
        .flat_map(|i| std::iter::repeat_n(i as u8, DATA))
        .collect();
    let image_size = source.len() as u64;
    let mut digests: Vec<_> = source.chunks_exact(DATA).map(digest).collect();
    let mut levels = Vec::new();
    while digests.len() > 1 {
        let mut level: Vec<_> = digests.into_iter().flatten().collect();
        level.resize(level.len().next_multiple_of(HASH), 0);
        digests = level.chunks_exact(HASH).map(digest).collect();
        levels.push(level);
    }
    for level in levels.into_iter().rev() {
        source.extend_from_slice(&level);
    }
    let descriptor = VbmetaDescriptor::Hashtree {
        partition_name: "system".into(),
        dm_verity_version: 1,
        image_size,
        tree_offset: image_size,
        tree_size: source.len() as u64 - image_size,
        data_block_size: DATA as u32,
        hash_block_size: HASH as u32,
        fec_num_roots: 0,
        fec_offset: 0,
        fec_size: 0,
        hash_algorithm: "sha256".into(),
        salt_len: SALT.len() as u32,
        salt: SALT.to_vec(),
        root_digest_len: DIGEST as u32,
        root_digest: digests[0].to_vec(),
        flags: 0,
    };
    (source, descriptor)
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

// Compact exact-byte reconstruction of the independent AOSP avbtool vector (see README).
fn avbtool_vector() -> (Vec<u8>, Vec<u8>) {
    const LEAF_FIRST: &str = "f561d6791a4817b6dbd23816bc97a0acb16be062737840394987319b9e7b3be1";
    const LEAF_LAST: &str = "c269b120f0c0e46ca69fb28a8930184d6cb4283d11c966eb81cc1c200d954e6e";
    let mut source = vec![0; DATA * 132];
    for (i, b) in source[DATA * 128..DATA * 129].iter_mut().enumerate() {
        *b = i as u8;
    }
    source[DATA * 129..DATA * 129 + 64].copy_from_slice(&hex(concat!(
        "ed744fce71d0afee98d96c6cd459e5aab69a63ed1d66fd18e0e54b47f6688c27a",
        "75c108d2d381b6eefcdcac2b4f057bdedef63fe9339e11297255685499c1d1c"
    )));
    for slot in source[DATA * 130..DATA * 131].chunks_exact_mut(DIGEST) {
        slot.copy_from_slice(&hex(LEAF_FIRST));
    }
    source[DATA * 131..DATA * 131 + DIGEST].copy_from_slice(&hex(LEAF_LAST));
    let mut vbmeta = vec![0; 512];
    // Only nonzero 32-byte groups from avbtool output, in situ in the blob.
    for (i, group) in [
        (
            0,
            "4156423000000001000000000000000000000000000000000000010000000000",
        ),
        (
            64,
            "00000000000000e0000000000000000000000000000000e00000000000000000",
        ),
        (
            96,
            "000000000000000000000000000000e000000000000000000000000000000000",
        ),
        (
            128,
            "6673733234342d766563746f7200000000000000000000000000000000000000",
        ),
        (
            256,
            "000000000000000100000000000000d000000001000000000008100000000000",
        ),
        (
            288,
            "0008100000000000000030000000100000001000000000000000000000000000",
        ),
        (
            320,
            "0000000000000000736861323536000000000000000000000000000000000000",
        ),
        (
            352,
            "0000000000000000000000060000000400000020000000000000000000000000",
        ),
        (
            416,
            "000000000000000000000000000000000000000073797374656d123400fe6022",
        ),
        (
            448,
            "2c59bbe8bc956749310560257dd00f00b9ceaedd157d19b92a4dc5a23b9a0000",
        ),
    ] {
        vbmeta[i..i + 32].copy_from_slice(&hex(group));
    }
    (source, vbmeta)
}

#[test]
fn verity_avbtool_system_vector_matches_and_localizes_one_changed_4k_block() {
    let (mut source, vbmeta) = avbtool_vector();
    let info = parse_vbmeta(&vbmeta.as_slice()).unwrap();
    assert!(info.warnings.is_empty());
    let descriptor = &info.descriptors[0];
    assert!(
        matches!(descriptor, VbmetaDescriptor::Hashtree { salt, root_digest, .. }
        if salt == SALT && root_digest == &hex("60222c59bbe8bc956749310560257dd00f00b9ceaedd157d19b92a4dc5a23b9a"))
    );
    let report = verify_verity(&source.as_slice(), descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Match);
    assert_eq!(report.first_data_mismatch, None);
    assert_eq!(report.data_mismatch_count, 0);
    assert_eq!(report.data_blocks_checked, 129);
    assert_eq!(report.data_blocks_total, 129);
    assert_eq!(report.first_tree_mismatch_offset, None);
    assert!(!report.fec_present);

    source[127 * DATA + 11] ^= 1;
    let report = verify_verity(&source.as_slice(), descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_data_mismatch, Some(127));
    assert_eq!(report.data_mismatch_count, 1);
    assert_eq!(report.data_blocks_checked, 129);
    assert_eq!(report.first_tree_mismatch_offset, None);
}

#[test]
fn verity_reports_first_and_count_across_leaf_blocks() {
    let (mut source, descriptor) = synthetic(35);
    for i in [9, 15, 16, 34] {
        source[i * DATA + 1] ^= 1;
    }
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_data_mismatch, Some(9));
    assert_eq!(report.data_mismatch_count, 4);
    assert_eq!(report.data_blocks_checked, 35);
    assert_eq!(report.first_tree_mismatch_offset, None);
}

#[test]
fn verity_rejects_root_block_corruption_without_using_its_children() {
    let (mut source, descriptor) = synthetic(20);
    let tree = 20 * DATA;
    source[tree + HASH - 1] ^= 1; // authenticated padding
    source[3 * DATA] ^= 1;
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_tree_mismatch_offset, Some(tree as u64));
    assert_eq!(report.first_data_mismatch, None);
    assert_eq!(report.data_mismatch_count, 0);
    assert_eq!(report.data_blocks_checked, 0);
    assert_eq!(report.data_blocks_total, 20);
}

#[test]
fn verity_skips_unauthenticated_leaf_but_checks_authenticated_sibling() {
    let (mut source, descriptor) = synthetic(20);
    let leaf = 20 * DATA + HASH;
    source[leaf] ^= 1;
    source[3 * DATA] ^= 1;
    source[18 * DATA] ^= 1;
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_tree_mismatch_offset, Some(leaf as u64));
    assert_eq!(report.first_data_mismatch, Some(18));
    assert_eq!(report.data_mismatch_count, 1);
    assert_eq!(report.data_blocks_checked, 4);
    assert_eq!(report.data_blocks_total, 20);
}

#[test]
fn verity_skips_unauthenticated_intermediate_subtree() {
    let (mut source, descriptor) = synthetic(257);
    let intermediate = 257 * DATA + HASH;
    source[intermediate] ^= 1;
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_tree_mismatch_offset, Some(intermediate as u64));
    assert_eq!(report.first_data_mismatch, None);
    assert_eq!(report.data_mismatch_count, 0);
    assert_eq!(report.data_blocks_checked, 1);
    assert_eq!(report.data_blocks_total, 257);
}

#[test]
fn verity_large_scan_keeps_first_and_count_across_subtrees() {
    const BLOCKS: usize = 1025;
    let (mut source, descriptor) = synthetic(BLOCKS);
    // Failing the second child of the root leaves 256 data blocks unchecked.
    let subtree = BLOCKS * DATA + 2 * HASH;
    source[subtree] ^= 1;
    for i in [2, 256, 1024] {
        source[i * DATA + 17] ^= 1;
    }
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_tree_mismatch_offset, Some(subtree as u64));
    assert_eq!(report.first_data_mismatch, Some(2));
    assert_eq!(report.data_mismatch_count, 2);
    assert_eq!(report.data_blocks_checked, BLOCKS as u64 - 256);

    source[BLOCKS * DATA] ^= 1;
    let report = verify_verity(&source.as_slice(), &descriptor).unwrap();
    assert_eq!(
        report.first_tree_mismatch_offset,
        Some((BLOCKS * DATA) as u64)
    );
    assert_eq!(report.data_mismatch_count, 0);
    assert_eq!(report.data_blocks_checked, 0);
}

#[test]
fn verity_single_block_uses_avbtool_direct_salted_root_without_a_partition_name() {
    let mut source: Vec<u8> = (0..DATA).map(|i| i as u8).collect();
    let (_, mut vbmeta) = avbtool_vector();
    // Exact differences in AOSP output for a single block with no --partition_name.
    for (i, group) in [
        (
            64,
            "00000000000000d8000000000000000000000000000000d80000000000000000",
        ),
        (
            96,
            "000000000000000000000000000000d800000000000000000000000000000000",
        ),
        (
            256,
            "000000000000000100000000000000c800000001000000000000100000000000",
        ),
        (
            288,
            "0000100000000000000000000000100000001000000000000000000000000000",
        ),
        (
            352,
            "0000000000000000000000000000000400000020000000000000000000000000",
        ),
        (
            416,
            "0000000000000000000000000000000000000000123400fec269b120f0c0e46c",
        ),
        (
            448,
            "a69fb28a8930184d6cb4283d11c966eb81cc1c200d954e6e0000000000000000",
        ),
    ] {
        vbmeta[i..i + 32].copy_from_slice(&hex(group));
    }
    let info = parse_vbmeta(&vbmeta.as_slice()).unwrap();
    assert!(info.warnings.is_empty(), "{:?}", info.warnings);
    let descriptor = &info.descriptors[0];
    assert_eq!(descriptor.partition_name(), Some(""));
    assert_eq!(
        verify_verity(&source.as_slice(), descriptor)
            .unwrap()
            .status,
        VerityStatus::Match
    );
    source[0] ^= 1;
    let report = verify_verity(&source.as_slice(), descriptor).unwrap();
    assert_eq!(report.status, VerityStatus::Mismatch);
    assert_eq!(report.first_data_mismatch, Some(0));
    assert_eq!(report.data_mismatch_count, 1);
    assert_eq!(report.data_blocks_checked, 1);
    assert_eq!(report.first_tree_mismatch_offset, None);
}

struct Unreadable<'a> {
    bytes: &'a [u8],
    start: u64,
    end: u64,
}

impl ByteSource for Unreadable<'_> {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset < self.end && offset + buf.len() as u64 > self.start {
            return Err(io::Error::other("cannot read this range"));
        }
        self.bytes.read_at(offset, buf)
    }
}

#[test]
fn verity_unreadable_data_or_tree_is_an_io_error_not_a_mismatch() {
    let (source, descriptor) = synthetic(20);
    for start in [3 * DATA, 20 * DATA] {
        let unreadable = Unreadable {
            bytes: &source,
            start: start as u64,
            end: (start + 1) as u64,
        };
        assert!(matches!(
            verify_verity(&unreadable, &descriptor),
            Err(FsError::Io(_))
        ));
    }
}

#[test]
fn verity_fec_is_reported_and_never_read_or_used_to_correct_a_mismatch() {
    let (mut source, mut descriptor) = synthetic(20);
    let VbmetaDescriptor::Hashtree {
        fec_num_roots,
        fec_offset,
        fec_size,
        ..
    } = &mut descriptor
    else {
        unreachable!()
    };
    let parity_start = source.len();
    *fec_num_roots = 2;
    *fec_offset = parity_start as u64;
    *fec_size = 257; // size excludes alignment padding
    source.resize(parity_start + 257, 0x55);
    for (byte, expected) in [(0, VerityStatus::Match), (1, VerityStatus::Mismatch)] {
        source[0] = byte;
        let unreadable = Unreadable {
            bytes: &source,
            start: parity_start as u64,
            end: source.len() as u64,
        };
        let report = verify_verity(&unreadable, &descriptor).unwrap();
        assert!(report.fec_present);
        assert_eq!(report.status, expected);
    }
}

#[test]
fn verity_refuses_malformed_hashtree_descriptor_without_trusting_default_fields() {
    let (_, vbmeta) = avbtool_vector();
    let malformed = [
        (104, 168u64.to_be_bytes().to_vec()), // contradicts descriptor framing
        (264, 152u64.to_be_bytes().to_vec()), // shorter than fixed prefix
        (264, 207u64.to_be_bytes().to_vec()), // unaligned/truncated digest
        (344 + 16, u32::MAX.to_be_bytes().to_vec()), // partition name length
        (348 + 16, u32::MAX.to_be_bytes().to_vec()), // salt length
        (352 + 16, u32::MAX.to_be_bytes().to_vec()), // digest length
        (437, vec![0]),                       // embedded NUL in the declared partition name
        (438, vec![0xff]),                    // invalid name UTF-8
        (335, vec![b'x']),                    // non-padding bytes after algorithm terminator
    ];
    for (offset, bytes) in malformed {
        let mut broken = vbmeta.clone();
        broken[offset..offset + bytes.len()].copy_from_slice(&bytes);
        let info = parse_vbmeta(&broken.as_slice()).unwrap();
        assert!(
            !info
                .descriptors
                .iter()
                .any(|d| matches!(d, VbmetaDescriptor::Hashtree { .. })),
            "offset {offset}"
        );
        assert!(!info.warnings.is_empty(), "offset {offset}");
    }
}

#[test]
fn verity_refuses_unsupported_or_persistent_root_instead_of_mismatch() {
    let (source, descriptor) = synthetic(2);
    for mode in 0..4 {
        let mut invalid = descriptor.clone();
        let VbmetaDescriptor::Hashtree {
            dm_verity_version,
            hash_algorithm,
            root_digest,
            root_digest_len,
            tree_size,
            ..
        } = &mut invalid
        else {
            unreachable!()
        };
        match mode {
            0 => *dm_verity_version = 0,
            1 => *hash_algorithm = "sha1".into(),
            2 => *tree_size = 0, // avbtool --no_hashtree on a multi-block image
            _ => {
                root_digest.clear();
                *root_digest_len = 0;
            }
        }
        assert!(matches!(
            verify_verity(&source.as_slice(), &invalid),
            Err(FsError::Unsupported { .. })
        ));
    }
    let not_verity = VbmetaDescriptor::Unknown { tag: 7, len: 0 };
    assert!(matches!(
        verify_verity(&source.as_slice(), &not_verity),
        Err(FsError::InvalidInput { .. })
    ));
}

#[test]
fn verity_rejects_malformed_or_overflowing_geometry() {
    let (source, descriptor) = synthetic(2);
    for mode in 0..14 {
        let mut invalid = descriptor.clone();
        let VbmetaDescriptor::Hashtree {
            image_size,
            tree_offset,
            tree_size,
            data_block_size,
            hash_block_size,
            fec_num_roots,
            fec_offset,
            fec_size,
            salt_len,
            root_digest_len,
            root_digest,
            ..
        } = &mut invalid
        else {
            unreachable!()
        };
        match mode {
            0 => *image_size = 0,
            1 => *image_size -= 1,
            2 => *tree_offset -= u64::from(*hash_block_size),
            3 => *tree_offset += 1,
            4 => *tree_size -= 1,
            5 => *tree_size *= 2,
            6 => *data_block_size = 0,
            7 => *hash_block_size = 96,
            8 => *hash_block_size = 32,
            9 => *data_block_size = 1 << 30,
            10 => {
                *root_digest_len -= 1;
                root_digest.pop();
            }
            11 => *salt_len += 1,
            12 => *fec_num_roots = 2,
            _ => {
                *fec_num_roots = 2;
                *fec_offset = *tree_offset;
                *fec_size = 1;
            }
        }
        assert!(
            matches!(
                verify_verity(&source.as_slice(), &invalid),
                Err(FsError::Corrupt { .. })
            ),
            "mode {mode}"
        );
    }

    let mut invalid = descriptor.clone();
    let VbmetaDescriptor::Hashtree { tree_offset, .. } = &mut invalid else {
        unreachable!()
    };
    *tree_offset = u64::MAX - HASH as u64 + 1;
    assert!(matches!(
        verify_verity(&source.as_slice(), &invalid),
        Err(FsError::Corrupt { .. })
    ));

    let mut invalid = descriptor;
    let VbmetaDescriptor::Hashtree {
        fec_num_roots,
        fec_offset,
        fec_size,
        ..
    } = &mut invalid
    else {
        unreachable!()
    };
    *fec_num_roots = 2;
    *fec_offset = u64::MAX;
    *fec_size = 1;
    assert!(matches!(
        verify_verity(&source.as_slice(), &invalid),
        Err(FsError::Corrupt { .. })
    ));
}

#[test]
fn verity_empty_tree_may_start_at_but_not_past_partition_end() {
    let (source, mut descriptor) = synthetic(1);
    assert_eq!(
        verify_verity(&source.as_slice(), &descriptor)
            .unwrap()
            .status,
        VerityStatus::Match
    );
    let VbmetaDescriptor::Hashtree { tree_offset, .. } = &mut descriptor else {
        unreachable!()
    };
    *tree_offset = source.len() as u64 + 1;
    assert!(matches!(
        verify_verity(&source.as_slice(), &descriptor),
        Err(FsError::Truncated { offset, needed: 0, available: 0 }) if offset == source.len() as u64 + 1
    ));
}

#[test]
fn verity_reports_truncation_before_reading_data_or_tree() {
    let (source, descriptor) = synthetic(2);
    for len in [DATA, source.len() - 1] {
        assert!(matches!(
            verify_verity(&&source[..len], &descriptor),
            Err(FsError::Truncated { .. })
        ));
    }
}
