//! Per-format end-to-end smoke tests for the `sutramfs` binary.
//!
//! Every parser's own synthetic test corpus — the `tests/common` builders
//! mandated by CONVENTIONS §6 — is reused here verbatim via `#[path]` (the
//! builders are pure byte assembly; no crate-private APIs). This exercises
//! the real CLI binary (`detect`, `info`, `ls`, `cat`, `carve`, `parts`,
//! `android`) against one realistic image per supported filesystem.

mod common;

#[path = "../../../crates/formats/sutram-fat/tests/common/mod.rs"]
mod fat_img;
#[path = "../../../crates/formats/sutram-exfat/tests/common/mod.rs"]
mod exfat_img;
#[path = "../../../crates/formats/sutram-ext4/tests/common/mod.rs"]
mod ext4_img;
#[allow(dead_code)]
#[path = "../../../crates/formats/sutram-btrfs/tests/common/mod.rs"]
mod btrfs_img;
#[path = "../../../crates/formats/sutram-f2fs/tests/common/mod.rs"]
mod f2fs_img;
#[allow(dead_code)]
#[path = "../../../crates/formats/sutram-erofs/tests/common/mod.rs"]
mod erofs_img;
#[path = "../../../crates/formats/sutram-xfs/tests/common/mod.rs"]
mod xfs_img;
#[path = "../../../crates/formats/sutram-hfs/tests/common/mod.rs"]
mod hfs_img;
#[path = "../../../crates/formats/sutram-ntfs/tests/common/mod.rs"]
mod ntfs_img;
#[path = "../../../crates/formats/sutram-apfs/tests/common/mod.rs"]
mod apfs_img;
#[path = "../../../crates/core/sutram-part/tests/common/mod.rs"]
mod part_img;
#[path = "../../../crates/analysis/sutram-report/tests/schema_support/mod.rs"]
mod schema_support;

use std::process::{Command, Output};

fn sutramfs() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sutramfs"))
}

fn run(args: &[&str]) -> Output {
    sutramfs().args(args).output().expect("spawn sutramfs")
}

fn ok(out: Output) -> String {
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("stdout utf8")
}

/// Minimal XFS v5 volume: root dir (shortform) with one file `hello.txt`
/// whose single extent lives at fsblock 24.
fn xfs_image() -> Vec<u8> {
    use xfs_img::*;
    let mut i = Img::new();
    let root_sf = sf_dir(ROOTINO, &[("hello.txt", 65, 1)]);
    i.write_inode(
        ROOTINO,
        &InodeSpec {
            mode: 0o40755,
            format: 1, // local/inline
            size: root_sf.len() as u64,
            nlink: 2,
            inline_data: root_sf,
            ..Default::default()
        },
    );
    let data = b"hello xfs world\n";
    i.write_data(24, data);
    i.write_inode(
        65,
        &InodeSpec {
            format: 2, // extents
            size: data.len() as u64,
            nblocks: 1,
            extents: vec![ExtentSpec {
                fileoff: 0,
                fsb: 24,
                len: 1,
                unwritten: false,
            }],
            ..Default::default()
        },
    );
    // inobt chunk for inos 64..=127: 64 (root) and 65 allocated.
    let mut free = u64::MAX;
    free &= !0b11;
    i.inobt.push(ChunkRec {
        startino: 64,
        freecount: free.count_ones(),
        free,
    });
    // Blocks in use: 0-3 AG metadata, 4-7 inode chunk, 16-23 log, 24 data.
    i.free = vec![(8, 8), (25, AGBLOCKS - 25)];
    i.icount = 64;
    i.ifree = free.count_ones() as u64;
    i.finish()
}

/// Full pipeline for one image: detect finds `parser`, `info` reports
/// `fs_marker` (uppercase substring match on the `type:` line), `ls` lists
/// `file`, `cat` returns `content`, `carve` exits cleanly.
fn smoke(tag: &str, img: &[u8], parser: &str, fs_marker: &str, file: &str, content: &str) {
    let img = common::temp_image(img, tag);
    let p = img.path().to_str().unwrap().to_string();

    // detect — the right parser must surface at Medium or better.
    let d = ok(run(&["detect", &p]));
    let row = d
        .lines()
        .find(|l| l.starts_with(parser))
        .unwrap_or_else(|| panic!("no '{parser}' row in detect output:\n{d}"));
    assert!(
        row.contains("Certain") || row.contains("High") || row.contains("Medium"),
        "{tag}: weak detect row: {row}"
    );

    // info — auto-detected mount must report the right family.
    let i = ok(run(&["info", &p]));
    let ty = i
        .lines()
        .find(|l| l.starts_with("type:"))
        .unwrap_or_else(|| panic!("{tag}: no type line:\n{i}"));
    assert!(
        ty.to_uppercase().contains(&fs_marker.to_uppercase()),
        "{tag}: fs_type mismatch: {ty}"
    );

    // ls — the known live file must appear.
    let l = ok(run(&["ls", &p]));
    assert!(l.contains(file), "{tag}: '{file}' not in ls:\n{l}");

    // ls -o json — every line a JSON object with the core keys.
    let j = ok(run(&["ls", &p, "-o", "json"]));
    assert!(
        j.lines()
            .filter(|l| !l.trim().is_empty())
            .all(|l| l.starts_with('{') && l.ends_with('}') && l.contains("\"path\"")),
        "{tag}: non-JSONL line in:\n{j}"
    );

    // cat — recover the known file's content (raw bytes: payloads may be
    // binary, e.g. the APFS PNG).
    let c = run(&["cat", &p, file]);
    assert!(
        c.status.success(),
        "{tag}: cat failed: {}",
        String::from_utf8_lossy(&c.stderr)
    );
    assert!(
        c.stdout
            .windows(content.len())
            .any(|w| w == content.as_bytes()),
        "{tag}: cat {file} did not contain expected content"
    );

    // carve — bounded scan, exits cleanly.
    let cv = run(&["carve", &p, "--len", "8192"]);
    assert!(
        cv.status.success(),
        "{tag}: carve failed: {}",
        String::from_utf8_lossy(&cv.stderr)
    );

    // journal — generic journal-entries stream; clean exit regardless
    // of whether the fs has a log.
    let jn = run(&["journal", &p]);
    assert!(
        jn.status.success(),
        "{tag}: journal failed: {}",
        String::from_utf8_lossy(&jn.stderr)
    );

    // forced -t must reach the same parser.
    let f = ok(run(&["info", &p, "-t", parser]));
    assert!(f.contains("type:"), "{tag}: -t {parser} info:\n{f}");
}

// ---- per-format smoke ---------------------------------------------------

#[test]
fn smoke_erofs() {
    smoke(
        "erofs",
        &erofs_img::image(),
        "erofs",
        "EROFS",
        "/plain.pdf",
        "MZsample",
    );
}

#[test]
fn smoke_fat32() {
    smoke(
        "fat32",
        &fat_img::build_fat32(),
        "fat",
        "FAT",
        "/HELLO.TXT",
        "hello world!",
    );
}

#[test]
fn smoke_exfat() {
    smoke(
        "exfat",
        &exfat_img::build_exfat(),
        "exfat",
        "EXFAT",
        "/HELLO.TXT",
        "hello, fragmented world",
    );
}

#[test]
fn smoke_ext4() {
    smoke(
        "ext4",
        &ext4_img::build_ext4(),
        "ext4",
        "EXT4",
        "/hello.txt",
        "hello ext4!",
    );
}

#[test]
fn smoke_btrfs() {
    smoke(
        "btrfs",
        &btrfs_img::build_image(),
        "btrfs",
        "BTRFS",
        "/hello.txt",
        "hello world!",
    );
}

#[test]
fn smoke_f2fs() {
    let img = f2fs_img::image();
    smoke(
        "f2fs",
        img.as_slice(),
        "f2fs",
        "F2FS",
        "/hello.txt",
        "Hello F2FS forensic world!",
    );
}

#[test]
fn smoke_xfs() {
    smoke(
        "xfs",
        &xfs_image(),
        "xfs",
        "XFS",
        "/hello.txt",
        "hello xfs world",
    );
}

#[test]
fn smoke_hfs() {
    smoke(
        "hfs",
        &hfs_img::build_hfsplus(),
        "hfs",
        "HFS",
        "/hello.txt",
        "hello world!",
    );
}

#[test]
fn smoke_ntfs() {
    smoke(
        "ntfs",
        &ntfs_img::build_ntfs(),
        "ntfs",
        "NTFS",
        "/HELLO.TXT",
        "hello ntfs world",
    );
}

#[test]
fn smoke_apfs() {
    let img = apfs_img::build_image(false);
    smoke("apfs", &img, "apfs", "APFS", "/photo.png", "IHDRtest");
}

#[test]
fn generated_reports_for_ten_fixtures_validate() {
    use std::sync::Arc;
    use sutram_fs::FsParser;
    use sutram_io::ByteSource;
    use sutram_report::{generate, ReportOptions};

    let validator = schema_support::closed_validator(schema_support::schema());
    let validate =
        |fs_type: &str, path: &str, parser: &dyn FsParser, image: Arc<dyn ByteSource>| {
            let image_size = image.len();
            let fs = parser
                .mount(image)
                .unwrap_or_else(|e| panic!("{fs_type} fixture must mount: {e}"));
            let report = generate(fs.as_ref(), &ReportOptions::default());
            assert_eq!(report.volume.fs_type, fs_type);
            assert_eq!(report.volume.image_size, image_size);
            assert!(
                report.census.files > 0,
                "{fs_type}: fixture must contain files"
            );
            assert_eq!(
                report.census.walk_errors, 0,
                "{fs_type}: unexpected walk errors: {:?}",
                report.anomalies
            );
            let value: serde_json::Value =
                serde_json::from_str(&report.to_json()).expect("parse report JSON");
            schema_support::assert_valid(&validator, fs_type, &value);
            let file = value["files"]
                .as_array()
                .expect("file detail rows")
                .iter()
                .find(|file| file["path"] == path && file["status"] == "live")
                .unwrap_or_else(|| panic!("{fs_type}: missing live file detail for {path}"));
            assert!(
                file["sha256"].is_string(),
                "{fs_type}: missing hash for {path}"
            );
            assert_eq!(
                file["hashed_bytes"], file["size"],
                "{fs_type}: incomplete hash for {path}"
            );
        };
    validate(
        "FAT32",
        "/HELLO.TXT",
        &sutram_fat::FatParser,
        Arc::new(fat_img::build_fat32()),
    );
    validate(
        "FAT16",
        "/FILE16.TXT",
        &sutram_fat::FatParser,
        Arc::new(fat_img::build_fat16()),
    );
    validate(
        "exFAT",
        "/HELLO.TXT",
        &sutram_exfat::ExFatParser,
        Arc::new(exfat_img::build_exfat()),
    );
    validate(
        "EXT4",
        "/hello.txt",
        &sutram_ext4::Ext4Parser,
        Arc::new(ext4_img::build_ext4()),
    );
    validate(
        "BTRFS",
        "/hello.txt",
        &sutram_btrfs::BtrfsParser,
        Arc::new(btrfs_img::build_image()),
    );
    validate(
        "F2FS",
        "/hello.txt",
        &sutram_f2fs::F2fsParser,
        f2fs_img::image(),
    );
    validate(
        "XFS v5",
        "/hello.txt",
        &sutram_xfs::XfsParser,
        Arc::new(xfs_image()),
    );
    validate(
        "HFS+",
        "/hello.txt",
        &sutram_hfs::HfsParser,
        Arc::new(hfs_img::build_hfsplus()),
    );
    let mut ntfs = ntfs_img::build_ntfs();
    // This corpus deliberately tears the first sector trailer of FILE 72
    // for lenient-walk tests. Undo that mutation for the clean report case.
    ntfs[ntfs_img::rec_off(72) + ntfs_img::BPS - 2] ^= 0xFF;
    validate(
        "NTFS",
        "/HELLO.TXT",
        &sutram_ntfs::NtfsParser,
        Arc::new(ntfs),
    );
    validate(
        "APFS",
        "/photo.png",
        &sutram_apfs::ApfsParser,
        Arc::new(apfs_img::build_image(false)),
    );
}

// ---- partition tables -----------------------------------------------------

#[test]
fn parts_lists_gpt_entries() {
    let disk = part_img::gpt_img(&[
        part_img::GptPart {
            name: "boot_a",
            type_guid: part_img::test_guid(1),
            data: common::fat12(),
        },
        part_img::GptPart {
            name: "userdata",
            type_guid: part_img::test_guid(2),
            data: vec![0xAB; 4096],
        },
    ]);
    let img = common::temp_image(&disk, "gpt");
    let s = ok(run(&["parts", img.path().to_str().unwrap()]));
    assert!(s.contains("Gpt"), "parts: {s}");
    assert!(s.contains("boot_a"), "parts: {s}");
    assert!(s.contains("userdata"), "parts: {s}");

    // -p 0 must scope into the FAT12 volume.
    let l = ok(run(&["ls", img.path().to_str().unwrap(), "-p", "0"]));
    assert!(l.contains("HELLO.TXT"), "ls -p0: {l}");
    let d = ok(run(&["detect", img.path().to_str().unwrap(), "-p", "0"]));
    assert!(d.lines().nth(1).unwrap().starts_with("fat"), "detect: {d}");
}

// ---- android ----------------------------------------------------------------

#[test]
fn android_super_image_layout() {
    let disk = part_img::super_img(
        &[part_img::SuperPart {
            name: "system_a",
            group: "sutram_dynamic_a",
            attrs: 0,
            data: vec![0xEE; 4096],
        }],
        None,
    );
    let img = common::temp_image(&disk, "super");
    let out = run(&["android", img.path().to_str().unwrap()]);
    let s = String::from_utf8_lossy(&out.stdout).to_string();
    let e = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "android failed: {e}\nstdout: {s}"
    );
    assert!(s.contains("system_a"), "android output: {s}");
}

// ---- remnants / journal commands -------------------------------------------

/// `remnants` on a FAT image: no NTFS geometry → auto-detect falls back
/// to the mount-based free-cluster dirent scan, emitting JSONL.
#[test]
fn fat_remnants_jsonl() {
    use fat_img::*;
    let mut img = build_fat32();
    let (wd, wt) = (dos_date(2023, 7, 4), dos_time(9, 15, 0));
    // Dead directory table in free cluster 30.
    let t = clus_off(30);
    dirent(&mut img, t, 0, b".          ", ATTR_DIR, 30, 0, false, wt, wd, 0, wt, wd, 0);
    let u: Vec<u16> = "Very Old Archive.zip".encode_utf16().collect();
    let sum = lfn_checksum(b"VERYOL~1ZIP");
    lfn(&mut img, t, 1, 0x42, sum, &u[13..], false);
    lfn(&mut img, t, 2, 0x01, sum, &u[..13], false);
    dirent(&mut img, t, 3, b"VERYOL~1ZIP", ATTR_ARCHIVE, 31, 500, false, wt, wd, 0, wt, wd, 0);
    let img = common::temp_image(&img, "fatrem");
    let p = img.path().to_str().unwrap().to_string();

    let out = ok(run(&["remnants", &p]));
    assert!(
        out.lines().all(|l| l.starts_with('{') && l.ends_with('}')),
        "non-JSONL remnants output: {out}"
    );
    assert!(out.contains("Very Old Archive.zip"), "remnant missed: {out}");

    // Forced -t fat reaches the same path.
    let out = ok(run(&["remnants", &p, "-t", "fat"]));
    assert!(out.contains("VERYOL~1"), "-t fat: {out}");
}
