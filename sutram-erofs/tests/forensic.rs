mod common;

use std::io::Read;

use common::*;
use sutram_erofs::ErofsParser;
use sutram_fs::{
    DetectConfidence, EntryKind, FileSystem, FsEntry, FsError, FsParser, MountOptions,
};
use sutram_io::into_arc;
use sutram_magic::Severity;

fn read(fs: &dyn FileSystem, entry: &FsEntry) -> Vec<u8> {
    let mut content = Vec::new();
    fs.read_file(entry)
        .unwrap()
        .read_to_end(&mut content)
        .unwrap();
    content
}

#[test]
fn detects_valid_superblock_and_reports_geometry() {
    let data = image();
    assert_eq!(ErofsParser.name(), "erofs");
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::Certain);
    assert_eq!(ErofsParser.detect(&vec![0; BLOCK]), DetectConfidence::None);
    let mut invalid = data.clone();
    invalid[SUPER + 12] = 0;
    assert_eq!(ErofsParser.detect(&invalid), DetectConfidence::None);
    assert!(matches!(
        ErofsParser.mount(into_arc(invalid)),
        Err(FsError::Corrupt { .. })
    ));
    let truncated = data[..SUPER + 13].to_vec();
    assert_eq!(ErofsParser.detect(&truncated), DetectConfidence::Low);
    assert!(matches!(
        ErofsParser.mount(into_arc(truncated)),
        Err(FsError::Truncated { .. })
    ));
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let info = fs.info();
    assert_eq!(info.fs_type, "EROFS");
    assert_eq!(info.label.as_deref(), Some("sample"));
    assert_eq!(
        info.uuid.as_deref(),
        Some("00010203-0405-0607-0809-0a0b0c0d0e0f")
    );
    assert_eq!(info.total_nodes, Some(9));
    assert_eq!(info.total_blocks, BLOCKS as u64);
    assert_eq!(info.block_size, BLOCK as u64);
    assert!(fs.unallocated_ranges().is_empty());
    assert_eq!(fs.deleted_entries().count(), 0);
}

#[test]
fn walks_live_tree_and_reconstructs_uncompressed_files_with_provenance() {
    let fs = ErofsParser.mount(into_arc(image())).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<_, _>>().unwrap();
    assert_eq!(entries.len(), 9);
    let at = |path: &str| entries.iter().find(|e| e.path == path).unwrap();
    let root = at("/");
    assert_eq!(root.disk_offset, inode_off(ROOT) as u64);
    assert!(matches!(
        fs.read_file(root),
        Err(FsError::InvalidInput { .. })
    ));
    let plain = at("/plain.pdf");
    assert_eq!(plain.entry_id, PLAIN);
    assert_eq!(plain.disk_offset, (2 * BLOCK + 6 * 12) as u64);
    assert_eq!(
        plain.meta["inode_offset"],
        format!("{:#x}", inode_off(PLAIN))
    );
    assert_eq!(plain.allocated_ranges, vec![((3 * BLOCK) as u64, 8)]);
    assert_eq!(plain.meta["uid"], "1234");
    assert_eq!(plain.meta["gid"], "4321");
    assert_eq!(plain.meta["links_count"], "2");
    assert_eq!(
        plain.timestamps.modified.as_ref().unwrap().value,
        Some(1_700_000_000_000_000_123)
    );
    assert_eq!(plain.magic.as_ref().unwrap().severity, Severity::High);
    assert_eq!(read(fs.as_ref(), plain), b"MZsample");
    let inline = at("/inline.docx");
    assert_eq!(inline.meta["uid"], "70000");
    assert_eq!(inline.meta["gid"], "80000");
    assert_eq!(inline.meta["links_count"], "1");
    assert_eq!(
        inline.timestamps.modified.as_ref().unwrap().value,
        Some(1_700_000_002_000_000_456)
    );
    assert!(inline.timestamps.created.is_none());
    assert_eq!(
        inline.allocated_ranges,
        vec![
            ((4 * BLOCK) as u64, BLOCK as u64),
            ((inode_off(INLINE) + 80) as u64, 4)
        ]
    );
    assert_ne!(inline.magic.as_ref().unwrap().severity, Severity::High);
    let bytes = read(fs.as_ref(), inline);
    assert_eq!(&bytes[..4], b"PK\x03\x04");
    assert_eq!(&bytes[BLOCK..], b"tail");
    let mut crossing = [0xff; 8];
    assert_eq!(
        fs.read_file_at(inline, (BLOCK - 2) as u64, &mut crossing)
            .unwrap(),
        6
    );
    assert_eq!(crossing, [0, 0, b't', b'a', b'i', b'l', 0xff, 0xff]);
    let subdir = at("/財務");
    assert_eq!(subdir.kind, EntryKind::Directory);
    assert_eq!(
        at("/財務/zero").disk_offset,
        (inode_off(SUBDIR) + 44) as u64
    );
    assert!(read(fs.as_ref(), at("/財務/zero")).is_empty());
    assert_eq!(read(fs.as_ref(), at("/sparse")), [0; 7]);
    assert!(at("/sparse").allocated_ranges.is_empty());
    let link = at("/link");
    assert_eq!(link.meta["symlink_target"], "plain.pdf");
    assert!(matches!(
        fs.read_file(link),
        Err(FsError::InvalidInput { .. })
    ));
}

#[test]
fn maps_sparse_chunks_and_aligned_eight_byte_indexes() {
    let fs = ErofsParser.mount(into_arc(image())).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<_, _>>().unwrap();
    let chunk = entries.iter().find(|e| e.name == "chunk.bin").unwrap();
    assert_eq!(
        chunk.allocated_ranges,
        vec![((7 * BLOCK) as u64, BLOCK as u64), ((6 * BLOCK) as u64, 4)]
    );
    let bytes = read(fs.as_ref(), chunk);
    assert_eq!(&bytes[..BLOCK], vec![b'X'; BLOCK]);
    assert_eq!(&bytes[BLOCK..2 * BLOCK], vec![0; BLOCK]);
    assert_eq!(&bytes[2 * BLOCK..], b"last");
    let mut out = [0xff; 4];
    assert_eq!(
        fs.read_file_at(chunk, (2 * BLOCK - 2) as u64, &mut out)
            .unwrap(),
        4
    );
    assert_eq!(&out, b"\0\0la");
    let indexed = entries.iter().find(|e| e.name == "indexed.bin").unwrap();
    assert_eq!(
        indexed.allocated_ranges,
        vec![
            ((8 * BLOCK) as u64, (2 * BLOCK) as u64),
            ((6 * BLOCK) as u64, 3)
        ]
    );
    let bytes = read(fs.as_ref(), indexed);
    assert_eq!(&bytes[..2 * BLOCK], vec![b'I'; 2 * BLOCK]);
    assert_eq!(&bytes[2 * BLOCK..], b"las");
}

#[test]
fn compressed_tailpacking_is_explicitly_unsupported_and_strict_walk_stops() {
    for layout in [1, 3] {
        let mut data = image();
        w16(&mut data, inode_off(CHUNK), layout << 1);
        w16(&mut data, inode_off(CHUNK) + 36, 8); // INLINE_PCLUSTER
        let verify = |strict| {
            let opts = MountOptions {
                strict,
                check_magic: false,
                ..MountOptions::default()
            };
            let fs = ErofsParser
                .mount_with(into_arc(data.clone()), &opts)
                .unwrap();
            let mut entries = fs.walk();
            assert_eq!(entries.next().unwrap().unwrap().path, "/");
            assert!(
                matches!(entries.next(), Some(Err(FsError::Unsupported { msg })) if msg.contains("compress"))
            );
            if strict {
                assert!(entries.next().is_none());
            } else {
                let later: Vec<_> = entries.collect::<Result<_, _>>().unwrap();
                assert!(later.iter().any(|e| e.path == "/plain.pdf"));
                assert!(later.iter().all(|e| e.magic.is_none()));
            }
        };
        verify(false);
        verify(true);
    }
}

#[test]
fn out_of_volume_data_cannot_read_a_source_trailer() {
    let mut data = image();
    w32(&mut data, inode_off(PLAIN) + 16, BLOCKS as u32);
    data.extend_from_slice(&vec![0x42; BLOCK]);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let items: Vec<_> = fs.walk().collect();
    assert!(items
        .iter()
        .any(|e| matches!(e, Err(FsError::Corrupt { .. }))));
    assert!(items
        .iter()
        .all(|e| !matches!(e, Ok(e) if e.entry_id == PLAIN)));
    assert!(items
        .iter()
        .any(|e| matches!(e, Ok(e) if e.path == "/財務/zero")));
}

#[test]
fn directory_uses_each_blocks_own_name_offsets_and_recovers_after_a_bad_block() {
    let mut data = image();
    let len = directory(&mut data, 11 * BLOCK, &[(EMPTY, 1, "after")]);
    compact(
        &mut data,
        inode_off(ROOT),
        0,
        0o40755,
        (BLOCK + len) as u32,
        10,
    );
    w16(&mut data, 10 * BLOCK + 8, 13); // not divisible by dirent size
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let mut entries = fs.walk();
    assert_eq!(entries.next().unwrap().unwrap().path, "/");
    assert!(matches!(entries.next(), Some(Err(FsError::Corrupt { .. }))));
    let after = entries.next().unwrap().unwrap();
    assert_eq!(after.path, "/after");
    assert_eq!(after.disk_offset, (11 * BLOCK) as u64);
    assert!(entries.next().is_none());
}

#[test]
fn short_directory_preserves_entries_in_complete_blocks() {
    let mut data = image();
    directory(&mut data, 10 * BLOCK, &[(EMPTY, 1, "present")]);
    let len = directory(&mut data, 11 * BLOCK, &[(EMPTY, 1, "missing")]);
    compact(
        &mut data,
        inode_off(ROOT),
        0,
        0o40755,
        (BLOCK + len) as u32,
        10,
    );
    data.truncate(11 * BLOCK + 2);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let mut entries = fs.walk();
    let root = entries.next().unwrap().unwrap();
    assert_eq!(
        root.allocated_ranges,
        [((10 * BLOCK) as u64, (BLOCK + 2) as u64)]
    );
    assert_eq!(root.meta["erofs_data_status"], "truncated");
    assert_eq!(entries.next().unwrap().unwrap().path, "/present");
    assert!(matches!(
        entries.next(),
        Some(Err(FsError::Truncated { available: 2, .. }))
    ));
    assert!(entries.next().is_none());
}

#[test]
fn invalid_parent_dot_record_does_not_discard_the_following_child() {
    let mut data = image();
    w64(&mut data, 2 * BLOCK + 12, PLAIN);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let mut entries = fs.walk();
    assert_eq!(entries.next().unwrap().unwrap().path, "/");
    assert!(
        matches!(entries.next(), Some(Err(FsError::Corrupt { offset, .. })) if offset == (2 * BLOCK + 12) as u64)
    );
    assert_eq!(entries.next().unwrap().unwrap().path, "/chunk.bin");
}

#[test]
fn directory_cycle_is_reported_once_and_does_not_block_siblings() {
    let mut data = image();
    w64(&mut data, 2 * BLOCK + 8 * 12, ROOT);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let items: Vec<_> = fs.walk().collect();
    assert_eq!(items.iter().filter(|e| e.is_err()).count(), 1);
    assert!(items
        .iter()
        .any(|e| matches!(e, Ok(e) if e.path == "/plain.pdf")));
}

#[test]
fn small_blocks_can_have_metadata_base_zero_and_an_extended_inode_crossing_blocks() {
    const BS: usize = 512;
    let mut data = vec![0; 12 * BS];
    superblock(&mut data, 9, 12, 0, 0);
    let len = directory(&mut data, 4 * BS, &[(15, 1, "cross")]);
    compact(&mut data, 0, 0, 0o40755, len as u32, 4);
    extended(&mut data, 15 * 32, 0, 0o100644, 3, 5);
    data[5 * BS..5 * BS + 3].copy_from_slice(b"yes");
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let file = fs.walk().nth(1).unwrap().unwrap();
    assert_eq!(file.entry_id, 15);
    assert_eq!(file.meta["uid"], "70000");
    assert_eq!(read(fs.as_ref(), &file), b"yes");
}

#[test]
fn checksum_not_fully_acquired_is_distinct_from_a_mismatch() {
    let mut data = vec![0; 4 * 512];
    superblock(&mut data, 9, 4, 0, 1);
    w32(&mut data, SUPER + 8, 3);
    let len = directory(&mut data, 64, &[(4, 1, "file")]);
    compact(&mut data, 32, 2, 0o40755, len as u32, u32::MAX);
    compact(&mut data, 128, 2, 0o100644, 3, u32::MAX);
    data[160..163].copy_from_slice(b"yes");
    data.truncate(1200);
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::Medium);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    assert_eq!(fs.info().meta["erofs_superblock_checksum"], "unavailable");
    assert_eq!(
        read(fs.as_ref(), &fs.walk().nth(1).unwrap().unwrap()),
        b"yes"
    );
}

#[test]
fn validates_checksummed_superblocks_and_ignores_padding_beyond_the_volume() {
    let mut data = image();
    w32(&mut data, SUPER + 8, 3);
    // Independent calculation using Linux's CRC32C seed after magic/checksum.
    w32(&mut data, SUPER + 4, 0xc778_ce69);
    data.extend_from_slice(b"outer image trailer");
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::Certain);
    assert!(ErofsParser.mount(into_arc(data.clone())).is_ok());
    data[SUPER + 69] ^= 1;
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::Medium);
    let fs = ErofsParser.mount(into_arc(data.clone())).unwrap();
    assert_eq!(fs.info().meta["erofs_superblock_checksum"], "mismatch");
    assert!(fs.walk().all(|entry| entry.is_ok()));
    assert!(matches!(
        ErofsParser.mount_with(into_arc(data), &MountOptions::strict()),
        Err(FsError::Corrupt { offset, .. }) if offset == SUPER as u64 + 4
    ));
}

#[test]
fn rejects_external_devices_and_reports_a_short_volume() {
    let mut data = image();
    data.truncate(8 * BLOCK + 3);
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::Medium);
    let fs = ErofsParser.mount(into_arc(data.clone())).unwrap();
    let info = fs.info();
    assert_eq!(info.meta["erofs_volume_truncated"], "true");
    assert_eq!(info.meta["erofs_acquired_bytes"], data.len().to_string());
    let items: Vec<_> = fs.walk().collect::<Result<_, _>>().unwrap();
    let entry = items.iter().find(|e| e.name == "indexed.bin").unwrap();
    assert_eq!(entry.meta["erofs_data_status"], "truncated");
    assert_eq!(
        entry.allocated_ranges,
        vec![((8 * BLOCK) as u64, 3), ((6 * BLOCK) as u64, 3)]
    );
    let mut buf = [0xff; 5];
    assert_eq!(fs.read_file_at(entry, 0, &mut buf).unwrap(), 3);
    assert_eq!(buf, [b'I', b'I', b'I', 0xff, 0xff]);
    assert!(matches!(
        fs.read_file_at(entry, 3, &mut buf),
        Err(FsError::Truncated { .. })
    ));
    assert_eq!(
        fs.read_file_at(entry, (2 * BLOCK) as u64, &mut buf)
            .unwrap(),
        3
    );
    assert_eq!(&buf[..3], b"las");
    let mut stream = fs.read_file(entry).unwrap();
    stream.read_exact(&mut buf[..3]).unwrap();
    assert_eq!(&buf[..3], b"III");
    assert_eq!(
        stream.read(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    assert!(items.iter().any(|e| e.name == "plain.pdf"));
    assert!(matches!(
        ErofsParser.mount_with(into_arc(data), &MountOptions::strict()),
        Err(FsError::Truncated { .. })
    ));
    let mut data = image();
    w16(&mut data, SUPER + 86, 1);
    assert_eq!(ErofsParser.detect(&data), DetectConfidence::High);
    assert!(
        matches!(ErofsParser.mount(into_arc(data)), Err(FsError::Unsupported { msg }) if msg.contains("external devices"))
    );
}

#[test]
fn distinct_names_for_one_regular_inode_keep_distinct_provenance() {
    let mut data = image();
    let len = directory(
        &mut data,
        2 * BLOCK,
        &[(PLAIN, 1, "a.pdf"), (PLAIN, 1, "b.pdf")],
    );
    compact(&mut data, inode_off(ROOT), 0, 0o40755, len as u32, 2);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    let files: Vec<_> = fs.walk().skip(1).collect::<Result<_, _>>().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].entry_id, files[1].entry_id);
    assert_eq!(files[0].disk_offset + 12, files[1].disk_offset);
    assert_eq!(files[0].allocated_ranges, files[1].allocated_ranges);
    let mut entry = files[0].clone();
    entry.allocated_ranges = vec![(0, entry.size)];
    assert_eq!(read(fs.as_ref(), &entry), b"MZsample");
}

#[test]
fn inline_tail_that_crosses_a_block_reports_metadata_error() {
    let mut data = image();
    let nid = 127; // last compact slot of the metadata block
    let len = directory(&mut data, 2 * BLOCK, &[(nid, 1, "inline")]);
    compact(&mut data, inode_off(ROOT), 0, 0o40755, len as u32, 2);
    // A 4092-byte xattr ibody ends four bytes before the block boundary.
    compact(&mut data, inode_off(nid), 2, 0o100644, 5, u32::MAX);
    w16(&mut data, inode_off(nid) + 2, 1021);
    let fs = ErofsParser.mount(into_arc(data)).unwrap();
    assert!(
        matches!(fs.walk().nth(1), Some(Err(FsError::Corrupt { msg, .. })) if msg.contains("tail crosses"))
    );
}
