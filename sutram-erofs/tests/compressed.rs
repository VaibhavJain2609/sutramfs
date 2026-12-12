use std::io::{self, ErrorKind, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sutram_erofs::ErofsParser;
use sutram_fs::{FileSystem, FsEntry, FsError, FsParser, MountOptions};
use sutram_io::{into_arc, ByteSource};

#[allow(dead_code)]
mod common;
use common::*;

const FILE: u64 = 8;
const INODE: usize = inode_off(FILE);
const HEADER: usize = INODE + 48; // compact inode + 12-byte xattr body, aligned to 8
const FULL: usize = HEADER + 16;
const PACK: usize = HEADER + 8;

fn image_with_file(layout: u16, size: usize, features: u32, blocks: usize) -> Vec<u8> {
    let mut data = vec![0; blocks * BLOCK];
    superblock(&mut data, 12, blocks as u32, 1, ROOT as u16);
    w64(&mut data, SUPER + 16, 2);
    w32(&mut data, SUPER + 80, features);
    let len = directory(&mut data, 2 * BLOCK, &[(FILE, 1, "sample.pdf")]);
    compact(&mut data, inode_off(ROOT), 0, 0o40755, len as u32, 2);
    compact(&mut data, INODE, layout, 0o100644, size as u32, 0);
    w16(&mut data, INODE + 2, 1);
    data
}

fn full_head(data: &mut [u8], lcn: usize, kind: u16, start: u16, block: u32) {
    let at = FULL + lcn * 8;
    w16(data, at, kind);
    w16(data, at + 2, start);
    w32(data, at + 4, block);
}

fn full_nonhead(data: &mut [u8], lcn: usize, back: u16, ahead: u16) {
    full_head(data, lcn, 2, 0, u32::from(back) | (u32::from(ahead) << 16));
}

fn pack(data: &mut [u8], at: usize, values: &[(u16, u16)], base: u32) {
    let width = match values.len() {
        2 => 16,
        16 => 14,
        _ => unreachable!(),
    };
    for (index, &(kind, lo)) in values.iter().enumerate() {
        let word = (kind << 12) | lo;
        for bit in 0..width {
            if word & (1 << bit) != 0 {
                let pos = index * width + bit;
                data[at + pos / 8] |= 1 << (pos % 8);
            }
        }
    }
    w32(data, at + values.len() * width / 8, base);
}

// Ordinary LZ4 block: five literals, an overlapping offset-1 match, then
// five final literals. Keep expected bytes independent of the production decoder.
fn lz4(size: usize) -> (Vec<u8>, Vec<u8>) {
    let mut encoded = b"\x5f%PDF-\x01\0".to_vec();
    let extension = size - 5 - 5 - 19;
    encoded.extend(std::iter::repeat_n(255, extension / 255));
    encoded.push((extension % 255) as u8);
    encoded.extend_from_slice(b"\x50end!!");
    let mut decoded = b"%PDF-".to_vec();
    decoded.resize(size - 5, b'-');
    decoded.extend_from_slice(b"end!!");
    (encoded, decoded)
}

fn put_lz4(data: &mut [u8], block: usize, blocks: usize, size: usize, leading: bool) -> Vec<u8> {
    let (encoded, decoded) = lz4(size);
    let offset = if leading {
        (block + blocks) * BLOCK - encoded.len()
    } else {
        block * BLOCK
    };
    data[offset..offset + encoded.len()].copy_from_slice(&encoded);
    decoded
}

fn mount(data: Vec<u8>, strict: bool, check_magic: bool) -> Box<dyn FileSystem> {
    ErofsParser
        .mount_with(
            into_arc(data),
            &MountOptions {
                strict,
                check_magic,
                ..MountOptions::default()
            },
        )
        .unwrap()
}

fn entry(fs: &dyn FileSystem) -> FsEntry {
    let mut entries = fs.walk();
    assert_eq!(entries.next().unwrap().unwrap().path, "/");
    let file = entries.next().unwrap().unwrap();
    assert_eq!(file.path, "/sample.pdf");
    assert!(entries.next().is_none());
    file
}

fn full_image(leading: bool) -> (Vec<u8>, Vec<u8>) {
    let split = 2 * BLOCK + 31;
    let end = split + 11;
    let mut data = image_with_file(1, end, u32::from(leading), 8);
    full_head(&mut data, 0, 1, 0, 6);
    full_nonhead(&mut data, 1, 1, 1);
    full_head(&mut data, 2, 0, 31, 4);
    let mut expected = put_lz4(&mut data, 6, 1, split, leading);
    data[4 * BLOCK..4 * BLOCK + 11].copy_from_slice(b"stored tail");
    expected.extend_from_slice(b"stored tail");
    (data, expected)
}

fn check_reads(fs: &dyn FileSystem, file: &FsEntry, expected: &[u8], split: usize) {
    let mut stream = fs.read_file(file).unwrap();
    let mut actual = Vec::new();
    let mut buf = [0; 37];
    loop {
        let read = stream.read(&mut buf).unwrap();
        if read == 0 {
            break;
        }
        actual.extend_from_slice(&buf[..read]);
    }
    assert_eq!(actual, expected);
    for start in [0, BLOCK + 4, split - 5, expected.len() - 4, expected.len()] {
        let len = fs.read_file_at(file, start as u64, &mut buf).unwrap();
        assert_eq!(
            &buf[..len],
            &expected[start..(start + buf.len()).min(expected.len())]
        );
    }
}

#[test]
fn full_index_handles_head_nonhead_plain_and_both_padding_directions() {
    for leading in [true, false] {
        let (data, expected) = full_image(leading);
        let fs = mount(data, true, true);
        let file = entry(fs.as_ref());
        assert_eq!(file.meta["mapping"], "compressed_full");
        let magic = file.magic.as_ref().unwrap();
        assert!(magic.detected.is_some());
        assert_eq!(magic.detected, magic.declared);
        assert_eq!(
            file.allocated_ranges,
            [
                (6 * BLOCK as u64, BLOCK as u64),
                (4 * BLOCK as u64, BLOCK as u64)
            ]
        );
        check_reads(fs.as_ref(), &file, &expected, 2 * BLOCK + 31);
    }
}

fn put_two_block_lz4(data: &mut [u8], disk_block: usize, size: usize) -> Vec<u8> {
    // A literal-heavy valid LZ4 stream spanning both physical blocks.
    let literals = BLOCK + 8;
    let extension = literals - 15;
    let mut block = vec![0xff];
    block.extend(std::iter::repeat_n(255, extension / 255));
    block.push((extension % 255) as u8);
    block.extend(std::iter::repeat_n(b'A', literals));
    block.extend_from_slice(b"\x01\0");
    let extension = size - literals - 5 - 19;
    block.extend(std::iter::repeat_n(255, extension / 255));
    block.push((extension % 255) as u8);
    block.extend_from_slice(b"\x50end!!");
    let mut expected = vec![b'A'; size - 5];
    expected.extend_from_slice(b"end!!");
    let end = (disk_block + 2) * BLOCK;
    data[end - block.len()..end].copy_from_slice(&block);
    expected
}

#[test]
fn full_index_honors_big_pcluster_count_and_eof_marker() {
    let size = 3 * BLOCK + 19;
    let mut data = image_with_file(1, size, 3, 11);
    w16(&mut data, SUPER + 84, 1); // available compression: LZ4
    w16(&mut data, SUPER + 128, 14); // LZ4 configuration length
    w16(&mut data, SUPER + 132, 2); // maximum pcluster blocks
    w16(&mut data, HEADER + 4, 2);
    full_head(&mut data, 0, 1, 0, 8);
    full_nonhead(&mut data, 1, 0x802, 2);
    full_nonhead(&mut data, 2, 2, 1);
    // Terminal marker, not a data reference.
    full_head(&mut data, 3, 0, 19, 0);
    let expected = put_two_block_lz4(&mut data, 8, size);
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(
        file.allocated_ranges,
        [(8 * BLOCK as u64, 2 * BLOCK as u64)]
    );
    check_reads(fs.as_ref(), &file, &expected, size);
}

// A valid full-index LZ4 file, with a data block after the complete index
// and room for several directory blocks. Large decoded extents need only a
// small, ordinary LZ4 block on disk.
fn large_full_image(size: usize, max_blocks: usize) -> (Vec<u8>, Vec<u8>, usize, usize) {
    const DATA_BLOCK: usize = 12;
    let clusters = size.div_ceil(BLOCK);
    let (encoded, expected) = lz4(size);
    let blocks = encoded.len().div_ceil(BLOCK);
    let mut data = image_with_file(1, size, 3, DATA_BLOCK + blocks + 1);
    let directory_block = (FULL + clusters * 8).div_ceil(BLOCK);
    assert!(directory_block < DATA_BLOCK);
    data.copy_within(2 * BLOCK..3 * BLOCK, directory_block * BLOCK);
    w32(&mut data, inode_off(ROOT) + 16, directory_block as u32);
    w16(&mut data, SUPER + 84, 1);
    w16(&mut data, SUPER + 128, 14);
    w16(&mut data, SUPER + 132, max_blocks as u16);
    w16(&mut data, HEADER + 4, 2);
    full_head(&mut data, 0, 1, 0, DATA_BLOCK as u32);
    full_nonhead(&mut data, 1, 0x800 | blocks as u16, (clusters - 1) as u16);
    for lcn in 2..clusters {
        // The block-count flag occupies bit 11; larger distances take two steps.
        let back = if lcn < 2048 { lcn } else { lcn - 2047 };
        full_nonhead(&mut data, lcn, back as u16, (clusters - lcn) as u16);
    }
    let end = (DATA_BLOCK + blocks) * BLOCK;
    data[end - encoded.len()..end].copy_from_slice(&encoded);
    (data, expected, DATA_BLOCK * BLOCK, blocks * BLOCK)
}

#[test]
fn enforces_physical_configuration_and_decoded_size_limits() {
    const DECODED_LIMIT: usize = 12 * 1024 * 1024;
    const DISK_LIMIT_BLOCKS: usize = 1024 * 1024 / BLOCK;
    for (size, max_blocks, error) in [
        (DECODED_LIMIT, DISK_LIMIT_BLOCKS, None),
        (DECODED_LIMIT, DISK_LIMIT_BLOCKS + 1, Some("exceeds 1 MiB")),
        (
            DECODED_LIMIT + 1,
            DISK_LIMIT_BLOCKS,
            Some("exceeds size limit"),
        ),
    ] {
        let (data, expected, disk, physical_len) = large_full_image(size, max_blocks);
        let fs = mount(data, true, false);
        if let Some(reason) = error {
            assert!(
                matches!(fs.walk().nth(1), Some(Err(FsError::Unsupported { msg })) if msg.contains(reason))
            );
        } else {
            let file = entry(fs.as_ref());
            assert_eq!(file.allocated_ranges, [(disk as u64, physical_len as u64)]);
            let mut tail = [0; 11];
            assert_eq!(
                fs.read_file_at(&file, (size - tail.len()) as u64, &mut tail)
                    .unwrap(),
                tail.len()
            );
            assert_eq!(tail, expected[size - tail.len()..]);
        }
    }
}

#[test]
fn big_head_requires_a_block_count_before_publishing_provenance() {
    for layout in [1, 3] {
        let size = 2 * BLOCK;
        let mut data = image_with_file(layout, size, 3, 8);
        w16(&mut data, SUPER + 84, 1);
        w16(&mut data, SUPER + 128, 14);
        w16(&mut data, SUPER + 132, 2);
        w16(&mut data, HEADER + 4, if layout == 1 { 2 } else { 6 });
        if layout == 1 {
            full_head(&mut data, 0, 1, 0, 4);
            full_nonhead(&mut data, 1, 1, 0);
        } else {
            pack(&mut data, PACK, &[(1, 0), (2, 1)], 4);
        }
        put_lz4(&mut data, 4, 1, size, true);
        for strict in [true, false] {
            let fs = mount(data.clone(), strict, false);
            assert!(matches!(
                fs.walk().nth(1),
                Some(Err(FsError::Corrupt { .. }))
            ));
        }
    }
}

#[test]
fn compact_four_byte_pack_reconstructs_last_nonhead_and_consecutive_heads() {
    let split = 2 * BLOCK + 31;
    let size = 3 * BLOCK + 11;
    let mut data = image_with_file(3, size, 1, 9);
    pack(&mut data, PACK, &[(1, 0), (2, 1)], 3);
    pack(&mut data, PACK + 8, &[(1, 31), (0, 0)], 4);
    let mut expected = put_lz4(&mut data, 4, 1, split, true);
    expected.extend(put_lz4(&mut data, 5, 1, 3 * BLOCK - split, true));
    data[6 * BLOCK..6 * BLOCK + 11].copy_from_slice(b"stored tail");
    expected.extend_from_slice(b"stored tail");
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(file.meta["mapping"], "compressed_compact");
    assert_eq!(
        file.allocated_ranges,
        [(4 * BLOCK as u64, 3 * BLOCK as u64)]
    );
    check_reads(fs.as_ref(), &file, &expected, split);
}

#[test]
fn compact_two_byte_pack_between_initial_and_final_four_byte_packs() {
    let size = 18 * BLOCK + 11;
    let mut data = image_with_file(3, size, 1, 9);
    w16(&mut data, HEADER + 4, 1);
    pack(&mut data, PACK, &[(1, 0), (2, 1)], 3);
    let mut middle = [(2, 0); 16];
    middle[0] = (1, 0);
    for (index, value) in middle.iter_mut().enumerate().skip(1) {
        value.1 = index as u16;
    }
    middle[15].1 = 1; // final slot holds lookahead instead
    pack(&mut data, PACK + 8, &middle, 4);
    pack(&mut data, PACK + 40, &[(0, 0), (0, 0)], 5);
    let mut expected = put_lz4(&mut data, 4, 1, 2 * BLOCK, true);
    expected.extend(put_lz4(&mut data, 5, 1, 16 * BLOCK, true));
    data[6 * BLOCK..6 * BLOCK + 11].copy_from_slice(b"stored tail");
    expected.extend_from_slice(b"stored tail");
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(
        file.allocated_ranges,
        [(4 * BLOCK as u64, 3 * BLOCK as u64)]
    );
    check_reads(fs.as_ref(), &file, &expected, 18 * BLOCK);
    let mut last = [0; 8];
    assert_eq!(
        fs.read_file_at(&file, 17 * BLOCK as u64, &mut last)
            .unwrap(),
        8
    );
    assert_eq!(&last, b"--------");
}

#[test]
fn short_acquisition_reports_only_physical_prefix_and_never_decodes_it() {
    let (mut data, _) = full_image(true);
    data.truncate(6 * BLOCK + 20);
    let fs = mount(data, false, false);
    let file = entry(fs.as_ref());
    assert_eq!(file.meta["erofs_data_status"], "truncated");
    assert_eq!(
        file.allocated_ranges,
        [(6 * BLOCK as u64, 20), (4 * BLOCK as u64, BLOCK as u64)]
    );
    let mut bytes = [0x5a; 32];
    assert!(matches!(
        fs.read_file_at(&file, 0, &mut bytes),
        Err(FsError::Truncated { .. })
    ));
    assert_eq!(bytes, [0x5a; 32]);
    let mut stream = fs.read_file(&file).unwrap();
    assert_eq!(
        stream.read(&mut bytes).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    assert_eq!(
        stream.read(&mut bytes).unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn ordinary_length_mismatch_is_an_error_without_emitting_bytes() {
    let (mut data, _) = full_image(true);
    data[6 * BLOCK..7 * BLOCK].fill(0);
    put_lz4(&mut data, 6, 1, 2 * BLOCK, true);
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    let mut bytes = [0x5a; 16];
    assert!(matches!(
        fs.read_file_at(&file, 0, &mut bytes),
        Err(FsError::Corrupt { .. })
    ));
    assert_eq!(bytes, [0x5a; 16]);
}

#[test]
fn full_big_feature_preserves_shifted_plain_across_a_logical_boundary() {
    let split = BLOCK + 31;
    let size = split + BLOCK;
    let mut data = image_with_file(1, size, 3, 9);
    w16(&mut data, SUPER + 84, 1);
    w16(&mut data, SUPER + 128, 14);
    w16(&mut data, SUPER + 132, 2);
    w16(&mut data, HEADER + 4, 2); // big HEAD1, single-block PLAIN
    full_head(&mut data, 0, 1, 0, 4);
    full_head(&mut data, 1, 0, 31, 5);
    full_nonhead(&mut data, 2, 0x801, 0); // formatter can still emit a one-block count
    let mut expected = put_lz4(&mut data, 4, 1, split, true);
    data[5 * BLOCK..6 * BLOCK].fill(b'P');
    expected.extend(std::iter::repeat_n(b'P', BLOCK));
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(
        file.allocated_ranges,
        [(4 * BLOCK as u64, 2 * BLOCK as u64)]
    );
    check_reads(fs.as_ref(), &file, &expected, split);
}

#[test]
fn compact_big_pack_counts_previous_pcluster_blocks() {
    let size = 18 * BLOCK + 11;
    let mut data = image_with_file(3, size, 3, 11);
    w16(&mut data, SUPER + 84, 1);
    w16(&mut data, SUPER + 128, 14);
    w16(&mut data, SUPER + 132, 2);
    w16(&mut data, HEADER + 4, 7);
    pack(&mut data, PACK, &[(1, 0), (2, 0x801)], 3);
    let mut middle = [(2, 0); 16];
    middle[0] = (1, 0);
    middle[1] = (2, 0x802);
    middle[2] = (2, 2);
    middle[3] = (1, 0);
    middle[4] = (2, 0x801);
    for (index, value) in middle.iter_mut().enumerate().take(15).skip(5) {
        value.1 = (index - 3) as u16;
    }
    middle[15].1 = 1;
    pack(&mut data, PACK + 8, &middle, 4);
    pack(&mut data, PACK + 40, &[(0, 0), (0, 0)], 7);
    let mut expected = put_lz4(&mut data, 3, 1, 2 * BLOCK, true);
    expected.extend(put_two_block_lz4(&mut data, 4, 3 * BLOCK));
    expected.extend(put_lz4(&mut data, 6, 1, 13 * BLOCK, true));
    data[7 * BLOCK..7 * BLOCK + 11].copy_from_slice(b"stored tail");
    expected.extend_from_slice(b"stored tail");
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(
        file.allocated_ranges,
        [(3 * BLOCK as u64, 5 * BLOCK as u64)]
    );
    check_reads(fs.as_ref(), &file, &expected, 5 * BLOCK);
}

#[test]
fn explicitly_rejects_other_compression_semantics() {
    for (at, flag, reason) in [
        (HEADER + 4, 1, "extent-record"),
        (HEADER + 4, 0x10, "interlaced"),
        (HEADER + 4, 0x20, "fragment"),
        (HEADER + 6, 1, "non-LZ4"),
        (HEADER + 6, 0x8000, "fragment"),
        (FULL, 3, "HEAD2"),
        (FULL, 0x8001, "partial reference"),
    ] {
        let (mut data, _) = full_image(true);
        w16(&mut data, at, flag);
        let fs = mount(data, true, false);
        assert!(matches!(
            fs.walk().nth(1),
            Some(Err(FsError::Unsupported { msg })) if msg.contains(reason)
        ));
    }
}

#[test]
fn compact_four_byte_only_stays_four_byte_past_sixteen_entries() {
    let size = 17 * BLOCK + 10;
    let mut data = image_with_file(3, size, 1, 22);
    for pair in 0..9 {
        let first = 3 + pair * 2;
        pack(
            &mut data,
            PACK + pair * 8,
            &[(1, 0), (1, 0)],
            (first - 1) as u32,
        );
        put_lz4(&mut data, first, 1, BLOCK, true);
        if pair != 8 {
            put_lz4(&mut data, first + 1, 1, BLOCK, true);
        }
    }
    // Replace the final HEAD1 with PLAIN since this tail is smaller than an
    // ordinary LZ4 block. Its high two type bits sit in the second slot.
    w16(&mut data, PACK + 8 * 8 + 2, 0);
    data[20 * BLOCK..20 * BLOCK + 10].copy_from_slice(b"final tail");
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    assert_eq!(
        file.allocated_ranges,
        [(3 * BLOCK as u64, 18 * BLOCK as u64)]
    );
    let mut bytes = [0; 10];
    assert_eq!(
        fs.read_file_at(&file, 17 * BLOCK as u64, &mut bytes)
            .unwrap(),
        10
    );
    assert_eq!(&bytes, b"final tail");
}

#[test]
fn short_streaming_reads_fetch_each_physical_cluster_once() {
    struct Metered {
        data: Vec<u8>,
        physical_reads: AtomicUsize,
    }
    impl ByteSource for Metered {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if offset >= 4 * BLOCK as u64 {
                self.physical_reads.fetch_add(1, Ordering::Relaxed);
                assert!(buf.len() <= BLOCK);
            }
            self.data.read_at(offset, buf)
        }
    }
    let (data, expected) = full_image(true);
    let source = Arc::new(Metered {
        data,
        physical_reads: AtomicUsize::new(0),
    });
    let opts = MountOptions {
        check_magic: false,
        ..MountOptions::strict()
    };
    let fs = ErofsParser.mount_with(source.clone(), &opts).unwrap();
    let file = entry(fs.as_ref());
    assert_eq!(source.physical_reads.load(Ordering::Relaxed), 0);
    let mut stream = fs.read_file(&file).unwrap();
    for expected in expected {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [expected]);
    }
    assert_eq!(source.physical_reads.load(Ordering::Relaxed), 2);
}

#[test]
fn lenient_preview_failure_keeps_provenance_and_strict_still_errors() {
    for (leading, status) in [(false, "unsupported"), (true, "corrupt")] {
        let (mut data, _) = full_image(leading);
        data[6 * BLOCK..7 * BLOCK].fill(0);
        // The legacy block legitimately expands beyond the logical extent;
        // it needs a partial decoder. The modern block has an incorrect length.
        let decoded = if leading { 2 * BLOCK } else { 3 * BLOCK };
        put_lz4(&mut data, 6, 1, decoded, leading);
        let fs = mount(data.clone(), false, true);
        let file = entry(fs.as_ref());
        assert!(file.magic.is_none());
        assert_eq!(file.meta["erofs_preview_status"], status);
        assert_eq!(
            file.allocated_ranges,
            [
                (6 * BLOCK as u64, BLOCK as u64),
                (4 * BLOCK as u64, BLOCK as u64)
            ]
        );
        let strict = mount(data, true, true);
        let mut entries = strict.walk();
        assert!(entries.next().unwrap().is_ok());
        match (leading, entries.next().unwrap().unwrap_err()) {
            (true, FsError::Corrupt { .. }) | (false, FsError::Unsupported { .. }) => {}
            (_, error) => panic!("unexpected strict error: {error}"),
        }
        assert!(entries.next().is_none());
    }
}

fn large_hardlinks() -> (Vec<u8>, usize, usize) {
    const NAMES: usize = 192;
    let (mut data, _, disk, physical_len) = large_full_image(12 * 1024 * 1024, 256);
    let directory_start = (FULL + 8 * 3072).div_ceil(BLOCK) * BLOCK;
    let later = (disk - BLOCK - BLOCK) as u64 / 32;
    let names: Vec<_> = (0..NAMES).map(|i| format!("link{i:03}.pdf")).collect();
    let mut entries = vec![(ROOT, 2, "."), (ROOT, 2, "..")];
    entries.extend(names.iter().map(|name| (FILE, 1, name.as_str())));
    entries.push((later, 1, "zz-later.txt"));
    w64(&mut data, SUPER + 16, 3);
    let split = 160;
    assert!(directory(&mut data, directory_start, &entries[..split]) <= BLOCK);
    let tail = directory(&mut data, directory_start + BLOCK, &entries[split..]);
    assert!(tail <= BLOCK);
    w32(&mut data, inode_off(ROOT) + 8, (BLOCK + tail) as u32);
    w16(&mut data, INODE + 6, NAMES as u16);
    let later_block = (disk + physical_len) / BLOCK;
    compact(
        &mut data,
        inode_off(later),
        0,
        0o100644,
        5,
        later_block as u32,
    );
    data[later_block * BLOCK..][..5].copy_from_slice(b"later");
    (data, disk, physical_len)
}

#[test]
fn strict_previews_of_large_compressible_files_leave_work_for_later_entries() {
    let (data, _, _) = large_hardlinks();
    let fs = mount(data, true, true);
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(entries.len(), 194);
    assert_eq!(entries.last().unwrap().path, "/zz-later.txt");
    for file in &entries[1..193] {
        let magic = file.magic.as_ref().unwrap();
        assert!(magic.detected.is_some());
        assert_eq!(magic.detected, magic.declared);
    }
}

#[test]
fn default_walk_keeps_later_files_after_expensive_hardlink_previews() {
    const CLUSTERS: usize = 3072;
    struct CountReads {
        data: Vec<u8>,
        disk: u64,
        index: AtomicUsize,
        payload: AtomicUsize,
    }
    impl ByteSource for CountReads {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if (FULL as u64..(FULL + 8 * CLUSTERS) as u64).contains(&offset) {
                self.index.fetch_add(1, Ordering::Relaxed);
            } else if offset == self.disk {
                self.payload.fetch_add(1, Ordering::Relaxed);
            }
            self.data.read_at(offset, buf)
        }
    }
    let (data, disk, physical_len) = large_hardlinks();
    let source = Arc::new(CountReads {
        data,
        disk: disk as u64,
        index: AtomicUsize::new(0),
        payload: AtomicUsize::new(0),
    });
    let fs = ErofsParser.mount(source.clone()).unwrap();
    let found: Vec<_> = fs.walk().collect::<Result<_, _>>().unwrap();
    assert_eq!(found.len(), 194);
    assert_eq!(found.last().unwrap().path, "/zz-later.txt");
    assert!(found[1].magic.is_some());
    assert!(found[192].magic.is_none());
    assert_eq!(
        found[192].meta["erofs_preview_status"],
        "skipped_work_limit"
    );
    assert_eq!(
        found[192].allocated_ranges,
        [(disk as u64, physical_len as u64)]
    );
    let previews = source.payload.load(Ordering::Relaxed);
    assert!((1..100).contains(&previews));
    // One provenance scan per name, one per attempted preview, and no
    // repeated preview scans after the optional budget is used up.
    let index_reads = source.index.load(Ordering::Relaxed);
    assert!(index_reads <= (192 + previews + 1) * CLUSTERS);
}

#[test]
fn legacy_only_accepts_zero_trailing_padding() {
    let (mut data, _) = full_image(false);
    data[7 * BLOCK - 1] = 1;
    let fs = mount(data, true, false);
    let file = entry(fs.as_ref());
    let mut bytes = [0x5a; 16];
    assert!(fs.read_file_at(&file, 0, &mut bytes).is_err());
    assert_eq!(bytes, [0x5a; 16]);
}
