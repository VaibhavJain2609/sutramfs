//! Integration tests over the synthetic FAT32/FAT12 corpora.
//!
//! Pattern for sibling parsers: `common::build_*()` constructs the image
//! byte-exact; mount and assert on the `FsEntry` stream — live, deleted,
//! orphan, slack, timestamps, magic verdicts, provenance offsets.

mod common;

use std::io::Read;
use std::sync::Arc;
use std::sync::OnceLock;

use sutram_fat::FatParser;
use sutram_fs::{
    DetectConfidence, FsEntry, FsEntryStatus, FsParser, RecoveryState,
};
use sutram_io::ByteSource;
use sutram_magic::{MagicType, Severity};

fn image() -> Arc<dyn ByteSource> {
    static IMG: OnceLock<Arc<dyn ByteSource>> = OnceLock::new();
    IMG.get_or_init(|| Arc::new(common::build_fat32())).clone()
}

fn mount() -> Box<dyn sutram_fs::FileSystem> {
    FatParser.mount(image()).unwrap()
}

fn all_entries() -> Vec<FsEntry> {
    mount()
        .walk()
        .collect::<Result<Vec<_>, _>>()
        .expect("walk should not error on the clean corpus")
}

fn find<'a>(entries: &'a [FsEntry], name: &str) -> &'a FsEntry {
    entries
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("entry {name} not found; got {:?}", entries.iter().map(|e| &e.path).collect::<Vec<_>>()))
}

#[test]
fn detects_fat32() {
    assert!(FatParser.detect(image().as_ref()) >= DetectConfidence::High);
}

#[test]
fn info_reports_fat32() {
    let info = mount().info();
    assert_eq!(info.fs_type, "FAT32");
    assert_eq!(info.label.as_deref(), Some("TESTVOL"));
    assert_eq!(info.uuid.as_deref(), Some("1234-5678"));
    assert_eq!(info.block_size, 512);
    assert!(info.total_blocks >= 65_525);
    assert!(info.free_blocks.unwrap() > 0);
}

#[test]
fn live_tree_walks() {
    let entries = all_entries();
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"/"));
    assert!(paths.contains(&"/HELLO.TXT"));
    assert!(paths.contains(&"/SUBDIR"));
    assert!(paths.contains(&"/SUBDIR/INNER.TXT"));
    // "." and ".." are never emitted
    assert!(!paths.iter().any(|p| p.ends_with("/.")));
}

#[test]
fn lfn_name_recovers() {
    let entries = all_entries();
    let e = find(&entries, "Long File Name.txt");
    assert_eq!(e.meta["dos_name"], "LONGFI~1.TXT");
    assert_eq!(e.path, "/Long File Name.txt");
    assert_eq!(e.meta["lfn_checksum_ok"], "true");
    assert!(!e.meta.contains_key("lfn_first_byte_inferred"));
}

#[test]
fn live_lfn_starts_fresh_after_deleted_residue() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    let sum = common::lfn_checksum(b"LONGFI~1TXT");
    common::lfn(&mut img, root, 1, 0, sum, &[b'X' as u16], true);
    let e = entry_at(img, (root + 4 * 32) as u64);
    assert_eq!(e.path, "/Long File Name.txt");
    assert_eq!(e.meta["lfn_checksum_ok"], "true");
    assert!(!e.meta.contains_key("lfn_first_byte_inferred"));
    assert!(!e.meta.contains_key("lfn_partial"));
}

#[test]
fn deleted_lfn_recovers_two_slots_in_a_subdirectory() {
    let mut img = common::build_fat32();
    let sub = common::clus_off(11);
    let name = "._deleted2.dat";
    write_deleted_lfn(&mut img, sub, 3, name, b"_DELET~1DAT");
    let offset = (sub + 5 * 32) as u64;
    let e = entry_at(img, offset);
    assert_eq!(e.path, "/SUBDIR/._deleted2.dat");
    assert_eq!(e.disk_offset, offset);
    assert!(e.is_deleted());
    assert_eq!(e.meta["deleted_marker"], "0xe5");
    assert_eq!(e.meta["dos_name"], "_DELET~1.DAT");
    assert_eq!(e.meta["lfn"], name);
    assert_eq!(e.meta["lfn_checksum_ok"], "true");
    assert_eq!(e.meta["lfn_first_byte_inferred"], "true");
    assert!(!e.meta.contains_key("lfn_no_terminator"));
}

#[test]
fn deleted_lfn_missing_tail_is_flagged_without_changing_display() {
    let root = 5 * 512;
    for (alias, valid) in [(b"DELETE~1TXT", true), (b"/ELETE~1TXT", false)] {
        let mut img = common::build_fat12();
        write_deleted_lfn(&mut img, root, 1, "abcdefghijklm.tail", alias);
        // Reuse the first physical slot, which held the logical tail.
        common::dirent(
            &mut img,
            root,
            1,
            b"REUSED  TXT",
            common::ATTR_ARCHIVE,
            0,
            0,
            false,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        let e = entry_at(img, (root + 3 * 32) as u64);
        let expected = if valid {
            "abcdefghijklm"
        } else {
            "_ELETE~1.TXT"
        };
        assert_eq!(e.name, expected);
        assert_eq!(e.meta["lfn_checksum_ok"], valid.to_string());
        assert_eq!(e.meta.contains_key("lfn_first_byte_inferred"), valid);
        assert_eq!(
            e.meta.get("lfn_no_terminator").map(String::as_str),
            valid.then_some("true")
        );
    }
}

#[test]
fn deleted_short_entry_keeps_undeleted_lfn_as_evidence_only() {
    let root = common::clus_off(2);
    for with_deleted_prefix in [false, true] {
        let mut img = common::build_fat32();
        // Delete just the SFN; the LFN sequence numbers survive.
        img[root + 4 * 32] = 0xE5;
        img[root + 4 * 32 + 12] = 0x18;
        // Even a checksum match to the now-deleted alias can't promote live evidence.
        let sum = common::lfn_checksum(b"\xE5ONGFI~1TXT");
        img[root + 2 * 32 + 13] = sum;
        img[root + 3 * 32 + 13] = sum;
        if with_deleted_prefix {
            common::lfn(&mut img, root, 1, 0, sum, &[b'X' as u16], true);
        }
        let e = entry_at(img, (root + 4 * 32) as u64);
        assert_eq!(e.path, "/_ongfi~1.txt");
        assert_eq!(e.meta["dos_name"], "_ONGFI~1.TXT");
        assert_eq!(e.meta["lfn_checksum_ok"], "false");
        assert_eq!(
            e.meta.get("lfn").map(String::as_str),
            (!with_deleted_prefix).then_some("Long File Name.txt")
        );
        assert!(!e.meta.contains_key("lfn_first_byte_inferred"));
        assert!(!e.meta.contains_key("lfn_no_terminator"));
    }
}

#[test]
fn deleted_lfn_recovers_three_slots_in_reverse_table_order() {
    let mut img = common::build_fat12();
    let root = 5 * 512;
    // The supplementary character straddles the first two logical chunks.
    let name = "._abcdefghij💾 across three slots.txt";
    write_deleted_lfn(&mut img, root, 1, name, b"DELETE~1TXT");
    let e = entry_at(img, (root + 4 * 32) as u64);
    assert_eq!(e.name, name);
    assert_eq!(e.path, format!("/{name}"));
    assert_eq!(e.meta["dos_name"], "_ELETE~1.TXT");
    assert_eq!(e.meta["lfn_checksum_ok"], "true");
    assert_eq!(e.meta["lfn_first_byte_inferred"], "true");
}

#[test]
fn deleted_lfn_rejects_inconsistent_candidates() {
    let root = 5 * 512;
    let short = root + 3 * 32;
    for problem in [
        "checksum",
        "mixed",
        "separated",
        "illegal lead",
        "illegal alias suffix",
        "illegal long name",
        "bad padding",
        "invalid UTF-16",
        "bad type field",
        "bad cluster field",
    ] {
        let mut img = common::build_fat12();
        let alias = match problem {
            "illegal lead" => b"/ELETE~1TXT",
            "illegal alias suffix" => b"DELETE~1TX\0",
            _ => b"DELETE~1TXT",
        };
        let name = if problem == "illegal long name" {
            "._deleted?.txt"
        } else {
            "._deleted2.txt"
        };
        write_deleted_lfn(&mut img, root, 1, name, alias);
        match problem {
            "checksum" => img[root + 32 + 13] ^= 1,
            "mixed" => img[root + 32] = 0x42,
            "separated" => img[root + 2 * 32] = 0,
            // The last chunk contains one character, a NUL, then padding.
            "bad padding" => img[root + 32 + 5] = b'X',
            "invalid UTF-16" => {
                img[root + 33..root + 35].copy_from_slice(&0xD800u16.to_le_bytes());
            }
            "bad type field" => img[root + 32 + 12] = 1,
            "bad cluster field" => img[root + 32 + 26] = 1,
            _ => {}
        }
        let e = entry_at(img, short as u64);
        let fallback = if problem == "illegal alias suffix" {
            "_ELETE~1.TX_"
        } else {
            "_ELETE~1.TXT"
        };
        assert_eq!(e.name, fallback, "{problem}");
        assert!(!e.meta.contains_key("lfn_first_byte_inferred"), "{problem}");
        assert_eq!(
            e.meta.get("lfn_checksum_ok").map(String::as_str),
            (problem != "separated").then_some("false"),
            "{problem}"
        );
    }
}

#[test]
fn deleted_lfn_checks_slot_and_utf16_unit_limits() {
    let root = (1 + 2 * 32) * 512; // FAT16 fixed root; room for 21 LFN slots
    for (len, recovers) in [(13usize, true), (255, true), (256, false), (273, false)] {
        let mut img = common::build_fat16();
        let name = "a".repeat(len);
        write_deleted_lfn(&mut img, root, 1, &name, b"\x05ELETE~1TXT");
        let e = entry_at(img, (root + (1 + len.div_ceil(13)) * 32) as u64);
        // The original 0x05 lead escape may be inferred, but isn't used in the fallback.
        assert_eq!(e.meta["dos_name"], "_ELETE~1.TXT");
        assert_eq!(e.meta["lfn_checksum_ok"], recovers.to_string(), "{len}");
        assert_eq!(e.meta.contains_key("lfn_first_byte_inferred"), recovers);
        assert_eq!(
            e.meta.get("lfn_overflow").map(String::as_str),
            (len == 273).then_some("true"),
            "{len}"
        );
        assert_eq!(e.name, if recovers { &name } else { "_ELETE~1.TXT" });
        assert_eq!(
            e.meta.get("lfn_no_terminator").map(String::as_str),
            (len == 13).then_some("true"),
            "{len}"
        );
    }
}

fn write_deleted_lfn(img: &mut [u8], dir: usize, start: usize, name: &str, alias: &[u8; 11]) {
    let units: Vec<_> = name.encode_utf16().collect();
    let checksum = common::lfn_checksum(alias);
    for (i, chunk) in units.chunks(13).rev().enumerate() {
        common::lfn(img, dir, start + i, 0, checksum, chunk, true);
    }
    common::dirent(
        img,
        dir,
        start + units.len().div_ceil(13),
        alias,
        common::ATTR_ARCHIVE,
        0,
        0,
        true,
        0,
        0,
        0,
        0,
        0,
        0,
    );
}

fn entry_at(img: Vec<u8>, offset: u64) -> FsEntry {
    FatParser
        .mount(Arc::new(img))
        .unwrap()
        .walk()
        .map(Result::unwrap)
        .find(|e| e.disk_offset == offset)
        .unwrap()
}

#[test]
fn nt_case_flags_render_short_name_components_independently() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    let cases = [
        (1, 0x00, "HELLO.TXT", "HELLO.TXT", "0x00"),
        (7, 0x08, "NEWFILE.TXT", "newfile.TXT", "0x08"),
        (9, 0x10, "HOLDER.BIN", "HOLDER.bin", "0x10"),
        (13, 0x18, "EVIL.DOC", "evil.doc", "0x18"),
    ];
    for (slot, flags, _, _, _) in cases {
        img[root + slot * 32 + 12] = flags;
    }
    let fs = FatParser.mount(Arc::new(img)).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    // Check names by slot so mismatches identify which flags were ignored.
    for (slot, flags, alias, name, _) in cases {
        let offset = (root + slot * 32) as u64;
        let e = entries.iter().find(|e| e.disk_offset == offset).unwrap();
        assert_eq!(e.name, name, "short name for flags {flags:#04x}");
        assert_eq!(e.path, format!("/{name}"));
        assert_eq!(e.meta["dos_name"], alias);
    }
    for (_, _, _, name, flags_hex) in cases {
        assert_eq!(find(&entries, name).meta["nt_case_flags"], flags_hex);
    }
}

#[test]
fn nt_case_flags_preserve_valid_live_lfn() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    img[root + 4 * 32 + 12] = 0x18; // raw alias LONGFI~1TXT still binds the LFN
    let fs = FatParser.mount(Arc::new(img)).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let e = find(&entries, "Long File Name.txt");
    assert_eq!(e.path, "/Long File Name.txt");
    assert_eq!(e.meta["dos_name"], "LONGFI~1.TXT");
    assert_eq!(e.meta["lfn"], "Long File Name.txt");
    assert_eq!(e.meta["lfn_checksum_ok"], "true");
    assert_eq!(e.meta["nt_case_flags"], "0x18");
}

#[test]
fn nt_case_flags_render_directory_and_descendant_paths() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    img[root + 10 * 32 + 12] = 0x88; // reserved bit does not affect rendering
    let fs = FatParser.mount(Arc::new(img)).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let dir = find(&entries, "subdir");
    assert_eq!(dir.path, "/subdir");
    assert_eq!(dir.meta["dos_name"], "SUBDIR");
    assert_eq!(dir.meta["nt_case_flags"], "0x88");
    assert_eq!(find(&entries, "INNER.TXT").path, "/subdir/INNER.TXT");
}

#[test]
fn nt_case_flags_keep_deleted_alias_marker() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    img[root + 5 * 32 + 12] = 0x18;
    let fs = FatParser.mount(Arc::new(img)).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let e = find(&entries, "_eleted.txt");
    assert_eq!(e.path, "/_eleted.txt");
    assert_eq!(e.meta["dos_name"], "_ELETED.TXT");
    assert_eq!(e.meta["deleted_marker"], "0xe5");
    assert_eq!(e.meta["nt_case_flags"], "0x18");
}

#[test]
fn timestamps_decode() {
    let entries = all_entries();
    let e = find(&entries, "HELLO.TXT");
    let m = e.timestamps.modified.as_ref().unwrap();
    assert_eq!(m.value, Some(1_705_314_620_000_000_000)); // 2024-01-15T10:30:20Z
    assert_eq!(m.raw_encoding, "fat-dos-write");
    let c = e.timestamps.created.as_ref().unwrap();
    assert_eq!(c.value, Some(1_705_314_620_500_000_000)); // +0.5 s tenth field
    assert!(e.timestamps.accessed.is_some());
}

#[test]
fn provenance_offsets() {
    let entries = all_entries();
    let e = find(&entries, "HELLO.TXT");
    // HELLO.TXT is slot 1 of the root dir at cluster 2.
    assert_eq!(e.disk_offset, common::clus_off(2) as u64 + 32);
    // its data is cluster 3
    assert_eq!(e.allocated_ranges, vec![(common::clus_off(3) as u64, 512)]);
    // slack: 12-byte file in a 512-byte cluster
    assert_eq!(e.meta["slack_len"], "500");
}

#[test]
fn deleted_intact_reads_back() {
    let entries = all_entries();
    let e = find(&entries, "_ELETED.TXT");
    assert!(matches!(
        e.status,
        FsEntryStatus::Deleted {
            recovery: RecoveryState::Intact
        }
    ));
    assert_eq!(e.meta["deleted_marker"], "0xe5");
    let mut buf = Vec::new();
    mount()
        .read_file(e)
        .unwrap()
        .read_to_end(&mut buf)
        .unwrap();
    assert_eq!(buf, b"0123456789");
}

#[test]
fn deleted_partially_overwritten() {
    let entries = all_entries();
    let e = find(&entries, "_LDFILE.TXT");
    match e.status {
        FsEntryStatus::Deleted {
            recovery:
                RecoveryState::PartiallyOverwritten {
                    recovered_bytes,
                    total_bytes,
                },
        } => {
            assert_eq!((recovered_bytes, total_bytes), (512, 700));
        }
        other => panic!("expected partial overwrite, got {other:?}"),
    }
    // surviving extent = cluster 8 only (7 was reallocated to NEWFILE.TXT)
    assert_eq!(e.allocated_ranges, vec![(common::clus_off(8) as u64, 512)]);
    // read_file returns exactly the recoverable bytes
    let mut buf = Vec::new();
    mount().read_file(e).unwrap().read_to_end(&mut buf).unwrap();
    assert_eq!(&buf[..29], b"old file tail survives here!!");
}

#[test]
fn recovery_owner_path_matches_cased_walk_path() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    img[root + 7 * 32 + 12] = 0x08;
    img[root + 10 * 32 + 12] = 0x08;
    let sub = common::clus_off(11);
    img[sub + 2 * 32 + 12] = 0x10;
    common::dirent(
        &mut img,
        sub,
        3,
        b"OLDINNERTXT",
        common::ATTR_ARCHIVE,
        12,
        4,
        true,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    let fs = FatParser.mount(Arc::new(img)).unwrap();
    let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    for (deleted, owner, cluster) in [
        ("_LDFILE.TXT", "/newfile.TXT", 7),
        ("_LDINNER.TXT", "/subdir/INNER.txt", 12),
    ] {
        assert!(entries.iter().any(|e| e.path == owner && !e.is_deleted()));
        let old = find(&entries, deleted);
        assert_eq!(
            old.meta["recovery_note_0"],
            format!("1 cluster(s) reallocated to live file(s): {cluster}→{owner}")
        );
    }
}

#[test]
fn recovery_owner_path_prefers_only_checksum_valid_live_lfn() {
    for (problem, valid) in [
        ("none", true),
        ("checksum", false),
        ("deleted prefix", true),
        ("deleted tail", false),
        ("deleted head", false),
        ("all deleted", false),
        ("missing LAST", false),
        ("incorrect ordinal", false),
        ("reserved ordinal bit", false),
    ] {
        let mut img = common::build_fat32();
        let root = common::clus_off(2);
        img[root + 4 * 32 + 12] = 0x18;
        match problem {
            "checksum" => img[root + 2 * 32 + 13] ^= 1,
            "deleted prefix" => {
                let sum = common::lfn_checksum(b"LONGFI~1TXT");
                common::lfn(&mut img, root, 1, 0, sum, &[b'X' as u16], true);
            }
            "deleted tail" => img[root + 2 * 32] = 0xE5,
            "deleted head" => img[root + 3 * 32] = 0xE5,
            "all deleted" => {
                img[root + 2 * 32] = 0xE5;
                img[root + 3 * 32] = 0xE5;
            }
            "missing LAST" => img[root + 2 * 32] = 0x02,
            "incorrect ordinal" => img[root + 3 * 32] = 0x02,
            "reserved ordinal bit" => img[root + 3 * 32] |= 0x80,
            _ => {}
        }
        let expected = if valid {
            "/Long File Name.txt"
        } else {
            "/longfi~1.txt"
        };
        // Point _ONE.BIN at the data owned by the live entry with an LFN.
        img[root + 8 * 32 + 26..root + 8 * 32 + 28].copy_from_slice(&6u16.to_le_bytes());
        let fs = FatParser.mount(Arc::new(img)).unwrap();
        let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
        let owner = entries
            .iter()
            .find(|e| e.disk_offset == (root + 4 * 32) as u64)
            .unwrap();
        assert!(!owner.is_deleted(), "{problem}");
        assert_eq!(owner.path, expected, "{problem}");
        assert_eq!(
            owner.meta["lfn_checksum_ok"],
            valid.to_string(),
            "{problem}"
        );
        assert_eq!(
            find(&entries, "_ONE.BIN").meta["recovery_note_0"],
            format!("1 cluster(s) reallocated to live file(s): 6→{expected}"),
            "{problem}"
        );
    }
}

#[test]
fn recovery_owner_path_falls_back_after_maximum_lfn_slots() {
    let alias = b"HOLDER  BIN";
    let checksum = common::lfn_checksum(alias);
    let slots_per_cluster = common::BPS / 32;
    for (deleted_slots, name_len, use_lfn) in [
        (0, 255, true),
        (15, 78, true), // 15 stale slots then a fresh, valid 6-slot live name
        (20, 13, true),
        (0, 261, false),
        (1, 261, false), // the fresh run itself overflows
        (21, 13, false), // a prior overflow must not be silently cleared
    ] {
        let mut img = common::build_fat32();
        common::set_fat(&mut img, 2, 5);
        common::set_fat(&mut img, 5, 0x0FFF_FFFF);
        let name = "x".repeat(name_len);
        let units = name.encode_utf16().collect::<Vec<_>>();
        let slots = units.len().div_ceil(13);
        let residue = [b'X' as u16; 13];
        for (i, part) in std::iter::repeat_n(residue.as_slice(), deleted_slots)
            .chain(units.chunks(13).rev())
            .enumerate()
        {
            let (cluster, slot) = if 9 + i < slots_per_cluster {
                (2, 9 + i)
            } else {
                (5, 9 + i - slots_per_cluster)
            };
            let deleted = i < deleted_slots;
            let seq = if deleted {
                0
            } else {
                (deleted_slots + slots - i) as u8 | if i == deleted_slots { 0x40 } else { 0 }
            };
            common::lfn(
                &mut img,
                common::clus_off(cluster),
                slot,
                seq,
                checksum,
                part,
                deleted,
            );
        }
        let tail = common::clus_off(5);
        let short_slot = 9 + deleted_slots + slots - slots_per_cluster;
        common::dirent(
            &mut img,
            tail,
            short_slot,
            alias,
            common::ATTR_ARCHIVE,
            9,
            50,
            false,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        img[tail + short_slot * 32 + 12] = 0x18;

        let fs = FatParser.mount(Arc::new(img)).unwrap();
        let entries = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
        let owner = entries
            .iter()
            .find(|e| e.disk_offset == (tail + short_slot * 32) as u64)
            .unwrap();
        assert_eq!(owner.name, if use_lfn { &name } else { "holder.bin" });
        assert_eq!(owner.meta["dos_name"], "HOLDER.BIN");
        assert_eq!(
            owner.meta.get("lfn_overflow").map(String::as_str),
            (!use_lfn).then_some("true"),
            "{deleted_slots} stale slots, {slots} live slots"
        );
        assert_eq!(
            owner.meta.get("lfn").map(String::as_str),
            use_lfn.then_some(name.as_str())
        );
        assert_eq!(
            find(&entries, "_ONE.BIN").meta["recovery_note_0"],
            format!("1 cluster(s) reallocated to live file(s): 9→{}", owner.path)
        );
    }
}

#[test]
fn deleted_unrecoverable() {
    let entries = all_entries();
    let e = find(&entries, "_ONE.BIN");
    assert!(matches!(
        e.status,
        FsEntryStatus::Deleted {
            recovery: RecoveryState::Unrecoverable
        }
    ));
    assert!(e.allocated_ranges.is_empty());
}

#[test]
fn deleted_beyond_eod_marker() {
    let entries = all_entries();
    let e = find(&entries, "_HOST.TMP");
    assert_eq!(e.meta["beyond_eod"], "true");
    assert!(e.is_deleted());
}

#[test]
fn orphans_emitted() {
    let entries = all_entries();
    let orphans: Vec<_> = entries
        .iter()
        .filter(|e| e.path.starts_with("/$ORPHANED/"))
        .collect();
    assert_eq!(orphans.len(), 1);
    let o = orphans[0];
    assert_eq!(o.allocated_ranges.len(), 2); // chain 20→21
    assert_eq!(o.meta["orphan"], "true");
    assert!(matches!(
        o.status,
        FsEntryStatus::Deleted {
            recovery: RecoveryState::Unknown
        }
    ));
    // orphan data is readable
    let mut buf = Vec::new();
    mount().read_file(o).unwrap().read_to_end(&mut buf).unwrap();
    assert!(buf.starts_with(b"ORPHANED-CHAIN-START"));
}

#[test]
fn magic_verdicts() {
    let entries = all_entries();
    // EVIL.DOC — MZ content under .doc extension → High masquerade
    let e = find(&entries, "EVIL.DOC");
    let v = e.magic.as_ref().unwrap();
    assert!(v.mismatch);
    assert_eq!(v.severity, Severity::High);
    assert_eq!(v.detected, Some(MagicType::Pe));
    // RESUME.DOCX — PK content under .docx → container-consistent
    let e = find(&entries, "RESUME.DOCX");
    let v = e.magic.as_ref().unwrap();
    assert!(!v.mismatch, "{:?}", v.reasons);
    // Long File Name.txt — PNG content under .txt → mismatch (suspicious)
    let e = find(&entries, "Long File Name.txt");
    let v = e.magic.as_ref().unwrap();
    assert!(v.mismatch);
    assert_eq!(v.severity, Severity::Suspicious);
}

#[test]
fn read_file_live() {
    let entries = all_entries();
    let e = find(&entries, "HELLO.TXT");
    let mut buf = Vec::new();
    mount().read_file(e).unwrap().read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"hello world!");
    // read_file_at random access
    let mut b = [0u8; 5];
    let n = mount().read_file_at(e, 6, &mut b).unwrap();
    assert_eq!(n, 5);
    assert_eq!(&b, b"world");
}

#[test]
fn deleted_entries_view() {
    let deleted: Vec<_> = mount()
        .deleted_entries()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let names: Vec<&str> = deleted.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"_ELETED.TXT"));
    assert!(names.contains(&"_LDFILE.TXT"));
    assert!(names.contains(&"_ONE.BIN"));
    assert!(!names.contains(&"HELLO.TXT"));
}

#[test]
fn unallocated_ranges_cover_free_clusters() {
    let ranges = mount().unallocated_ranges();
    assert!(!ranges.is_empty());
    // cluster 30 is free; its byte range must appear inside some range
    let target = common::clus_off(30) as u64;
    assert!(ranges
        .iter()
        .any(|(off, len)| *off <= target && target < off + len));
    // allocated cluster 3 must NOT appear in unallocated space
    let used = common::clus_off(3) as u64;
    assert!(!ranges
        .iter()
        .any(|(off, len)| *off <= used && used < off + len));
}

#[test]
fn fat12_minimal_image() {
    let src: Arc<dyn ByteSource> = Arc::new(common::build_fat12());
    assert!(FatParser.detect(src.as_ref()) >= DetectConfidence::Medium);
    let fs = FatParser.mount(src).unwrap();
    assert_eq!(fs.info().fs_type, "FAT12");
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let data = entries.iter().find(|e| e.name == "DATA.TXT").unwrap();
    let mut buf = Vec::new();
    fs.read_file(data).unwrap().read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"fat12ok");
}

#[test]
fn lenient_walk_survives_corruption() {
    let mut img = common::build_fat32();
    // Corrupt the subdir's FAT link: point cluster 11 at a wild cluster.
    common::set_fat(&mut img, 11, 60_000);
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = FatParser.mount(src).unwrap();
    // walk completes; may contain an error record but must not panic
    let items: Vec<_> = fs.walk().collect();
    assert!(items.iter().any(|i| i.is_ok()));
}

#[test]
fn cyclic_directory_chain_terminates() {
    let mut img = common::build_fat32();
    // Corrupt: make SUBDIR contain a subdirectory entry pointing back at
    // the root cluster (cycle), and one pointing at itself.
    let sub = common::clus_off(11);
    let (wd, wt) = (
        ((2024u16 - 1980) << 9) | (1 << 5) | 15,
        (10 << 11) | (30 << 5) | 10,
    );
    common::dirent(
        &mut img, sub, 3, b"LOOPUP     ", common::ATTR_DIR, 2, 0, false, wt, wd, 0, wt, wd, 0,
    );
    common::dirent(
        &mut img, sub, 4, b"SELFREF    ", common::ATTR_DIR, 11, 0, false, wt, wd, 0, wt, wd, 0,
    );
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = FatParser.mount(src).unwrap();
    // The walk must terminate — dir_seen rejects re-visiting clusters.
    let items: Vec<_> = fs.walk().collect();
    assert!(items.iter().any(|i| i.is_ok()));
    // The cyclic dirs appear once each as entries, but are not descended.
    let ok: Vec<_> = items.iter().flatten().collect();
    let loops = ok.iter().filter(|e| e.name == "LOOPUP").count();
    assert_eq!(loops, 1);
    // And the loop's own contents are never emitted under a nested path.
    assert!(!ok.iter().any(|e| e.path.starts_with("/SUBDIR/LOOPUP/")));
}

#[test]
fn nt_case_flags_lfn_checksum_mismatch_falls_back_to_short_name() {
    let mut img = common::build_fat32();
    let root = common::clus_off(2);
    // Reuse the "Long File Name.txt" slots but corrupt the checksum byte in
    // the second LFN slot — the binding no longer verifies.
    let slot2 = root + 2 * 32;
    img[slot2 + 13] ^= 0xFF;
    img[root + 4 * 32 + 12] = 0x10;
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = FatParser.mount(src).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    // Name falls back to the cased 8.3 form; the residue is still recorded.
    let e = find(&entries, "LONGFI~1.txt");
    assert_eq!(e.meta["dos_name"], "LONGFI~1.TXT");
    assert_eq!(e.meta["lfn_checksum_ok"], "false");
    assert_eq!(e.meta["lfn"], "Long File Name.txt");
    assert!(!entries.iter().any(|e| e.name == "Long File Name.txt"));
}

#[test]
fn fat32_root_dir_reports_whole_chain() {
    let mut img = common::build_fat32();
    // Extend the root dir chain: 2 → 25 → EOC, with an entry in cluster 25.
    common::set_fat(&mut img, 2, 25);
    common::set_fat(&mut img, 25, 0x0FFF_FFFF);
    let second = common::clus_off(25);
    let (wd, wt) = (
        ((2024u16 - 1980) << 9) | (1 << 5) | 15,
        (10 << 11) | (30 << 5) | 10,
    );
    common::dirent(
        &mut img, second, 0, b"TAILFILETXT", common::ATTR_ARCHIVE, 26, 4,
        false, wt, wd, 0, wt, wd, 0,
    );
    common::put_data(&mut img, 26, b"tail");
    common::set_fat(&mut img, 26, 0x0FFF_FFFF);
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = FatParser.mount(src).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    // "/" provenance covers BOTH clusters of the root chain.
    let root = entries.iter().find(|e| e.path == "/").unwrap();
    assert_eq!(
        root.allocated_ranges,
        vec![
            (common::clus_off(2) as u64, 512),
            (common::clus_off(25) as u64, 512)
        ]
    );
    let tail = find(&entries, "TAILFILE.TXT");
    assert_eq!(tail.path, "/TAILFILE.TXT");
    assert_eq!(tail.disk_offset, second as u64);
}

#[test]
fn deleted_recovery_edge_cases() {
    let mut img = common::build_fat32();
    // Use free slots inside SUBDIR (cluster 11) — the single-cluster root
    // is fully occupied (slot 15 is the last).
    let sub = common::clus_off(11);
    let (wd, wt) = (
        ((2024u16 - 1980) << 9) | (1 << 5) | 15,
        (10 << 11) | (30 << 5) | 10,
    );
    // Deleted entry recording NO start cluster → Unrecoverable.
    common::dirent(
        &mut img, sub, 3, b"NOCLSTR BIN", common::ATTR_ARCHIVE, 0, 500,
        true, wt, wd, 0, wt, wd, 0,
    );
    // Deleted entry whose FAT link was zeroed but whose start cluster is
    // unclaimed → candidate extent survives (PartiallyOverwritten).
    common::dirent(
        &mut img, sub, 4, b"FREEDLN BIN", common::ATTR_ARCHIVE, 30, 700,
        true, wt, wd, 0, wt, wd, 0,
    );
    common::put_data(&mut img, 30, b"freed-chain candidate bytes");
    // FAT[30] stays 0 → freed.
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = FatParser.mount(src).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();

    let e = find(&entries, "_OCLSTR.BIN");
    assert!(matches!(
        e.status,
        FsEntryStatus::Deleted {
            recovery: RecoveryState::Unrecoverable
        }
    ));
    assert!(e.meta["recovery_note_0"].contains("no start cluster"));

    let e = find(&entries, "_REEDLN.BIN");
    assert!(matches!(
        e.status,
        FsEntryStatus::Deleted {
            recovery: RecoveryState::PartiallyOverwritten { .. }
        }
    ));
    assert!(e.meta["recovery_note_0"].contains("truncated"));
    // The candidate cluster is still offered for carving.
    assert_eq!(e.allocated_ranges.len(), 1);
    // And its bytes are readable.
    let mut buf = Vec::new();
    fs.read_file(e).unwrap().read_to_end(&mut buf).unwrap();
    assert!(buf.starts_with(b"freed-chain candidate"));
}

#[test]
fn fat16_minimal_image() {
    let src: Arc<dyn ByteSource> = Arc::new(common::build_fat16());
    assert!(FatParser.detect(src.as_ref()) >= DetectConfidence::Medium);
    let fs = FatParser.mount(src).unwrap();
    assert_eq!(fs.info().fs_type, "FAT16");
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>, _>>().unwrap();
    let data = entries.iter().find(|e| e.name == "FILE16.TXT").unwrap();
    let mut buf = Vec::new();
    fs.read_file(data).unwrap().read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"sixteen!!");
}

#[test]
fn strict_mode_aborts_on_io_error() {
    use sutram_fs::MountOptions;
    // Image truncated mid-root-dir: mount may succeed but walk hits
    // truncation. Lenient mode still yields the root entry first.
    let img = common::build_fat32();
    let truncated = img[..common::clus_off(2) + 100].to_vec();
    let src: Arc<dyn ByteSource> = Arc::new(truncated);
    let fs = FatParser.mount(src).unwrap();
    let items: Vec<_> = fs.walk().collect();
    // Lenient: we still got entries (root dir partial read or entries).
    assert!(items.iter().any(|i| i.is_ok()));

    // Strict: same scenario via mount_with — outcome is still a Vec of
    // Results, but the first Err must be terminal (no Ok after it).
    let img = common::build_fat32();
    let truncated = img[..common::clus_off(2) + 100].to_vec();
    let fs = FatParser
        .mount_with(Arc::new(truncated) as Arc<dyn ByteSource>, &MountOptions::strict())
        .unwrap();
    let mut seen_err = false;
    let mut items_after_err = 0usize;
    for item in fs.walk() {
        if seen_err {
            items_after_err += 1;
        }
        if item.is_err() {
            seen_err = true;
        }
    }
    // Strict mode: the first error is terminal — the walk ends there.
    assert_eq!(items_after_err, 0, "strict walk yielded items after an error");
}

#[test]
fn truncated_fat_read_file_errors() {
    use sutram_fs::EntryKind;
    let full = common::build_fat32();
    let fs = FatParser.mount(Arc::new(full.clone()) as Arc<dyn ByteSource>).unwrap();
    let entries: Vec<_> = fs.walk().flatten().collect();
    let (e, start) = entries
        .iter()
        .filter(|e| e.kind == EntryKind::File && !e.is_deleted() && e.size > 1)
        .filter_map(|e| e.allocated_ranges.first().map(|r| (e, r.0)))
        .max_by_key(|x| x.1)
        .expect("a live file with data");
    let cut = full[..start as usize + 1].to_vec();
    let fs = FatParser.mount(Arc::new(cut) as Arc<dyn ByteSource>).unwrap();
    let mut buf = Vec::new();
    let err = fs
        .read_file(e)
        .unwrap()
        .read_to_end(&mut buf)
        .expect_err("short data must not read as success");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(err.to_string().contains("truncated"));
}
