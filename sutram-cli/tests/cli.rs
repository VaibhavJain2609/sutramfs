//! Integration tests for the `sutramfs` binary.
//!
//! Drives the compiled binary (`CARGO_BIN_EXE_sutramfs`) against the
//! synthetic FAT12 / MBR images from `common` and asserts on exit codes
//! and stdout/stderr — the CLI is thin, so end-to-end is the honest test.
//! Per-format coverage lives in `smoke.rs`; this file concentrates on
//! argument parsing, output formats, and error paths.

mod common;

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

fn fail(out: Output) -> String {
    assert!(
        !out.status.success(),
        "expected failure, got success\nstdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8(out.stderr).expect("stderr utf8")
}

// ---- detect ------------------------------------------------------------

#[test]
fn detect_lists_all_parsers_sorted() {
    let img = common::temp_image(&common::fat12(), "detect");
    let s = ok(run(&["detect", img.path().to_str().unwrap()]));
    assert!(s.contains("parser"));
    // FAT must be the top hit on a FAT12 volume.
    let first = s.lines().nth(1).unwrap();
    assert!(first.starts_with("fat"), "top row was: {first}");
    assert!(first.contains("Certain"), "top row was: {first}");
    for name in [
        "ntfs", "exfat", "fat", "ext4", "btrfs", "f2fs", "xfs", "hfs", "apfs", "erofs",
    ] {
        assert!(s.lines().any(|l| l.starts_with(name)), "missing {name}");
    }
}

#[test]
fn opt_in_read_cache_preserves_raw_image_output() {
    let img = common::temp_image(&common::fat12(), "read-cache");
    let args = ["ls", img.path().to_str().unwrap(), "-t", "fat", "-o", "csv"];
    let direct = ok(sutramfs()
        .env_remove("SUTRAM_READ_CACHE")
        .args(args)
        .output()
        .unwrap());
    let cached = ok(sutramfs()
        .env("SUTRAM_READ_CACHE", "1")
        .args(args)
        .output()
        .unwrap());
    assert!(!direct.is_empty());
    assert_eq!(cached, direct);
}

#[test]
fn detect_empty_image_still_exits_zero() {
    let img = common::temp_image(&[], "empty");
    let s = ok(run(&["detect", img.path().to_str().unwrap()]));
    assert!(s.contains("fat"));
}

#[test]
fn detect_ff_image_no_panic() {
    let img = common::temp_image(&vec![0xFFu8; 4096], "ff");
    let s = ok(run(&["detect", img.path().to_str().unwrap()]));
    assert!(s.contains("None") || s.contains("Low"));
}

#[test]
fn detect_random_image_no_panic() {
    // Deterministic "random" bytes — xorshift so the test is stable.
    let mut v = vec![0u8; 8192];
    let mut x = 0x9E3779B97F4A7C15u64;
    for b in &mut v {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    let img = common::temp_image(&v, "rand");
    ok(run(&["detect", img.path().to_str().unwrap()]));
}

// ---- usage / arg errors --------------------------------------------------

#[test]
fn no_args_prints_usage_exit_2() {
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("detect"), "usage text: {err}");
}

#[test]
fn help_flags_print_usage() {
    for f in ["-h", "--help"] {
        let out = run(&[f]);
        assert_eq!(out.status.code(), Some(2), "flag {f}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("detect"));
    }
}

#[test]
fn unknown_command_exit_2() {
    let out = run(&["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command"));
}

#[test]
fn unknown_flag_fails() {
    let img = common::temp_image(&common::fat12(), "badflag");
    let err = fail(run(&["ls", "--bogus", img.path().to_str().unwrap()]));
    assert!(err.contains("unknown flag"), "stderr: {err}");
}

#[test]
fn missing_image_fails() {
    let err = fail(run(&["ls"]));
    assert!(err.contains("missing <image>"), "stderr: {err}");
}

#[test]
fn nonexistent_image_fails() {
    let err = fail(run(&["detect", "/nonexistent/definitely-not-here.img"]));
    assert!(err.contains("open"), "stderr: {err}");
}

#[test]
fn bad_partition_index_fails() {
    let img = common::temp_image(&common::fat12(), "badpart");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-p", "9"]));
    assert!(
        err.contains("partition") || err.contains("no partition"),
        "stderr: {err}"
    );
}

#[test]
fn partition_flag_needs_value() {
    let img = common::temp_image(&common::fat12(), "pval");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-p"]));
    assert!(err.contains("-p"), "stderr: {err}");
}

#[test]
fn bad_fs_type_fails() {
    let img = common::temp_image(&common::fat12(), "badtype");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-t", "nosuchfs"]));
    assert!(err.contains("unknown fs type"), "stderr: {err}");
}

#[test]
fn type_flag_needs_value() {
    let img = common::temp_image(&common::fat12(), "tval");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-t"]));
    assert!(err.contains("-t"), "stderr: {err}");
}

#[test]
fn unrecognized_image_needs_t_flag() {
    let img = common::temp_image(&vec![0xABu8; 4096], "unrec");
    let err = fail(run(&["info", img.path().to_str().unwrap()]));
    assert!(err.contains("no parser recognised"), "stderr: {err}");
}

#[test]
fn ls_bad_output_format_fails() {
    let img = common::temp_image(&common::fat12(), "badfmt");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-o", "yaml"]));
    assert!(err.contains("unknown output format"), "stderr: {err}");
}

#[test]
fn ls_output_flag_needs_value() {
    let img = common::temp_image(&common::fat12(), "oval");
    let err = fail(run(&["ls", img.path().to_str().unwrap(), "-o"]));
    assert!(err.contains("-o"), "stderr: {err}");
}

// ---- parts ---------------------------------------------------------------

#[test]
fn parts_bare_fs_reports_none() {
    let img = common::temp_image(&common::fat12(), "partsbare");
    let s = ok(run(&["parts", img.path().to_str().unwrap()]));
    assert!(s.contains("no partition table"), "stdout: {s}");
}

#[test]
fn parts_lists_mbr_entry() {
    let disk = common::mbr_disk(&common::fat12(), 1);
    let img = common::temp_image(&disk, "parts");
    let s = ok(run(&["parts", img.path().to_str().unwrap()]));
    assert!(s.contains("Mbr"), "stdout: {s}");
    assert!(s.contains("0x01"), "stdout: {s}");
}

// ---- info / ls / cat ------------------------------------------------------

#[test]
fn info_shows_fat12_fields() {
    let img = common::temp_image(&common::fat12(), "info");
    let s = ok(run(&["info", img.path().to_str().unwrap()]));
    assert!(s.contains("type:"), "stdout: {s}");
    assert!(s.to_lowercase().contains("fat"), "stdout: {s}");
    assert!(s.contains("block_size:"), "stdout: {s}");
}

#[test]
fn info_forced_type_flag() {
    let img = common::temp_image(&common::fat12(), "infot");
    let s = ok(run(&["info", img.path().to_str().unwrap(), "-t", "fat"]));
    assert!(s.to_lowercase().contains("fat"), "stdout: {s}");
}

#[test]
fn info_strict_flag() {
    let img = common::temp_image(&common::fat12(), "infostrict");
    ok(run(&["info", img.path().to_str().unwrap(), "--strict"]));
}

#[test]
fn ls_tree_lists_root_entries() {
    let img = common::temp_image(&common::fat12(), "lstree");
    let s = ok(run(&["ls", img.path().to_str().unwrap()]));
    assert!(s.contains("HELLO.TXT"), "stdout: {s}");
    assert!(s.contains("SUBDIR"), "stdout: {s}");
    assert!(s.contains("INNER.TXT"), "stdout: {s}");
    assert!(s.contains("entries"), "stdout: {s}");
}

#[test]
fn ls_walk_alias_works() {
    let img = common::temp_image(&common::fat12(), "walkalias");
    let s = ok(run(&["walk", img.path().to_str().unwrap()]));
    assert!(s.contains("HELLO.TXT"), "stdout: {s}");
}

#[test]
fn ls_deleted_only_filters_live() {
    let img = common::temp_image(&common::fat12(), "lsdel");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-d"]));
    assert!(!s.contains("HELLO.TXT"), "stdout: {s}");
    assert!(s.contains("ELETED"), "stdout: {s}");
}

#[test]
fn ls_live_only_keeps_live_rows_in_walk_order() {
    let img = common::temp_image(&common::fat12(), "lslive");
    let path = img.path().to_str().unwrap();
    let all = ok(run(&["ls", path, "-o", "csv"]));
    assert!(all.lines().any(|row| row.contains(",deleted:")), "{all}");
    let expected: String = all
        .split_inclusive('\n')
        .filter(|row| !row.contains(",deleted:"))
        .collect();
    let live = ok(run(&["ls", path, "--live-only", "-o", "csv"]));
    assert_eq!(live, expected);
    assert!(live.lines().any(|row| row.ends_with(",/SUBDIR")), "{live}");
    assert!(
        live.lines().any(|row| row.ends_with(",/SUBDIR/INNER.TXT")),
        "{live}"
    );
}

#[test]
fn ls_no_magic_keeps_rows_and_schema_but_omits_verdicts() {
    let img = common::temp_image(&common::fat12(), "lsnomagic");
    let path = img.path().to_str().unwrap();
    let json_rows = |args: &[&str]| -> Vec<serde_json::Value> {
        ok(run(args))
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSONL row"))
            .collect()
    };
    let mut expected = json_rows(&["ls", path, "-o", "json"]);
    let fake = expected
        .iter()
        .find(|row| row["path"] == "/FAKE.TXT")
        .unwrap();
    assert_eq!(fake["magic"]["mismatch"], true);
    for row in &mut expected {
        *row.get_mut("magic").expect("magic schema field") = serde_json::Value::Null;
    }
    let no_magic = json_rows(&["ls", path, "-o", "json", "--no-magic"]);
    assert_eq!(no_magic, expected);
    let live_expected: Vec<_> = expected
        .into_iter()
        .filter(|row| row["status"] == "live")
        .collect();
    assert_eq!(
        json_rows(&["walk", path, "--no-magic", "--live-only", "-o", "jsonl"]),
        live_expected,
    );
    let tree = ok(run(&["ls", path, "--no-magic"]));
    assert!(tree.contains("/FAKE.TXT"), "{tree}");
    assert!(!tree.contains("MAGIC-MISMATCH"), "{tree}");
}

#[test]
fn listing_magic_option_skips_file_payload_reads_on_fat() {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use sutram_fs::{FsParser, MountOptions};
    use sutram_io::ByteSource;

    struct CountPayloadReads {
        image: Vec<u8>,
        reads: AtomicUsize,
    }

    impl ByteSource for CountPayloadReads {
        fn len(&self) -> u64 {
            self.image.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.image.read_at(offset, buf)?;
            // These clusters contain file data; cluster 3 contains the nested directory.
            if n > 0
                && [2, 4, 5, 6].iter().any(|&cluster| {
                    let start = common::clus_off(cluster) as u64;
                    offset < start + common::BPS as u64 && start < offset + n as u64
                })
            {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            Ok(n)
        }
    }

    let count_reads = |opts: &MountOptions| {
        let image = Arc::new(CountPayloadReads {
            image: common::fat12(),
            reads: AtomicUsize::new(0),
        });
        let fs = sutram_fat::FatParser
            .mount_with(image.clone(), opts)
            .unwrap();
        // Check the mount and the entire walk; directory reads are not file payload reads.
        let entries = fs.walk().collect::<sutram_fs::Result<Vec<_>>>().unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry.path == "/SUBDIR/INNER.TXT"));
        image.reads.load(Ordering::Relaxed)
    };
    let opts = MountOptions::default();
    assert!(count_reads(&opts) > 0);
    assert_eq!(
        count_reads(&MountOptions {
            check_magic: false,
            ..opts
        }),
        0
    );
}

#[test]
fn ls_rejects_conflicting_listing_filters() {
    let img = common::temp_image(&common::fat12(), "lsfilters");
    let path = img.path().to_str().unwrap();
    for args in [
        ["ls", path, "--deleted", "--live-only"],
        ["walk", path, "--live-only", "-d"],
    ] {
        let out = run(&args);
        assert!(out.stdout.is_empty());
        let err = fail(out);
        assert!(
            err.contains("--deleted and --live-only are mutually exclusive"),
            "{err}"
        );
    }
}

#[test]
fn listing_flags_are_not_common_flags() {
    let img = common::temp_image(&common::fat12(), "lsscope");
    let path = img.path().to_str().unwrap();
    for flag in ["--live-only", "--no-magic"] {
        for cmd in ["detect", "info", "carve", "journal", "cat"] {
            let mut args = vec![cmd, path, flag];
            if cmd == "cat" {
                args.push("/HELLO.TXT");
            }
            let err = fail(run(&args));
            assert!(err.contains(&format!("unknown flag {flag}")), "{cmd}: {err}");
        }
    }
}

#[test]
fn listing_help_names_the_new_flags() {
    let err = fail(run(&["--help"]));
    assert!(err.contains("--live-only"), "{err}");
    assert!(err.contains("--no-magic"), "{err}");
}

#[test]
fn ls_marks_masquerade_file() {
    // FAKE.TXT holds MZ/PE bytes — must be flagged in both tree and json.
    let img = common::temp_image(&common::fat12(), "masq");
    let s = ok(run(&["ls", img.path().to_str().unwrap()]));
    let fake = s.lines().find(|l| l.contains("FAKE.TXT"));
    assert!(
        fake.is_some_and(|l| l.contains("MAGIC-MISMATCH")),
        "tree row: {s}"
    );
    let j = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "json"]));
    let fj = j.lines().find(|l| l.contains("FAKE.TXT"));
    assert!(
        fj.is_some_and(|l| l.contains("\"mismatch\":true")),
        "json row: {j}"
    );
}

#[test]
fn ls_json_emits_valid_jsonl() {
    let img = common::temp_image(&common::fat12(), "lsjson");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "json"]));
    let mut saw_hello = false;
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        assert!(line.starts_with('{') && line.ends_with('}'), "not a JSON object: {line}");
        for key in [
            "\"path\"", "\"name\"", "\"entry_id\"", "\"kind\"", "\"size\"",
            "\"disk_offset\"", "\"allocated_ranges\"", "\"status\"",
            "\"timestamps\"", "\"meta\"", "\"magic\"",
        ] {
            assert!(line.contains(key), "missing {key}: {line}");
        }
        if line.contains("HELLO.TXT") {
            saw_hello = true;
        }
    }
    assert!(saw_hello, "no HELLO.TXT in: {s}");
}

#[test]
fn ls_jsonl_alias_emits_jsonl() {
    let img = common::temp_image(&common::fat12(), "jsonl");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "jsonl"]));
    // `meta` is a HashMap — key order varies per process, so assert
    // structural validity rather than byte-equality with `-o json`.
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        assert!(line.starts_with('{') && line.ends_with('}'), "non-JSONL: {line}");
    }
    assert!(s.contains("HELLO.TXT"));
}

#[test]
fn ls_csv_has_header_and_rows() {
    let img = common::temp_image(&common::fat12(), "lscsv");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "csv"]));
    let mut lines = s.lines();
    assert_eq!(
        lines.next().unwrap(),
        "entry_id,kind,size,status,mtime,disk_offset,path"
    );
    assert!(lines.any(|l| l.contains("HELLO.TXT")), "csv: {s}");
}

#[test]
fn ls_bodyfile_is_mactime_parseable() {
    let img = common::temp_image(&common::fat12(), "lsbf");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "bodyfile"]));
    let mut rows = 0;
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 11, "bodyfile field count: {line}");
        assert_eq!(f[0], "0", "md5 field: {line}");
        assert!(f[1].starts_with('/'), "name field: {line}");
        // inode + size + MACB fields must be integers.
        for (i, fld) in f.iter().enumerate() {
            if matches!(i, 2 | 4 | 5 | 6 | 7 | 8 | 9 | 10) {
                assert!(fld.parse::<i64>().is_ok(), "field {i} in: {line}");
            }
        }
        rows += 1;
    }
    assert!(rows > 0);
}

#[test]
fn ls_mactime_alias_emits_bodyfile() {
    let img = common::temp_image(&common::fat12(), "mact");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "mactime"]));
    assert!(
        s.lines().all(|l| l.split('|').count() == 11),
        "mactime rows: {s}"
    );
}

#[test]
fn ls_deleted_json_rows_are_deleted() {
    let img = common::temp_image(&common::fat12(), "lsdj");
    let s = ok(run(&[
        "ls",
        img.path().to_str().unwrap(),
        "-d",
        "-o",
        "json",
    ]));
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.contains("\"status\":\"deleted"),
            "expected deleted: {line}"
        );
    }
}

#[test]
fn cat_recovers_file_contents() {
    let img = common::temp_image(&common::fat12(), "cat");
    let s = ok(run(&["cat", img.path().to_str().unwrap(), "/HELLO.TXT"]));
    assert!(s.contains("hello world!"), "stdout: {s}");
}

#[test]
fn cat_by_full_path() {
    let img = common::temp_image(&common::fat12(), "catpath");
    let s = ok(run(&["cat", img.path().to_str().unwrap(), "/SUBDIR/INNER.TXT"]));
    assert!(s.contains("inner"), "stdout: {s}");
}

#[test]
fn cat_extract_alias_works() {
    let img = common::temp_image(&common::fat12(), "extract");
    let s = ok(run(&["extract", img.path().to_str().unwrap(), "/HELLO.TXT"]));
    assert!(s.contains("hello world!"), "stdout: {s}");
}

#[test]
fn cat_missing_path_fails() {
    let img = common::temp_image(&common::fat12(), "catmiss");
    let err = fail(run(&["cat", img.path().to_str().unwrap(), "/NOPE.BIN"]));
    assert!(err.contains("no entry"), "stderr: {err}");
}

#[test]
fn cat_missing_path_arg_fails() {
    let img = common::temp_image(&common::fat12(), "catnoarg");
    let err = fail(run(&["cat", img.path().to_str().unwrap()]));
    assert!(err.contains("usage"), "stderr: {err}");
}

#[test]
fn cat_deleted_file_recovers() {
    let img = common::temp_image(&common::fat12(), "catdel");
    // Deleted entries render with a `_` first byte (TSK convention).
    let s = ok(run(&[
        "cat",
        img.path().to_str().unwrap(),
        "/_ELETED.TXT",
        "--recover",
    ]));
    assert!(s.contains("0123456789"), "stdout: {s}");
}

// ---- carve -----------------------------------------------------------------

#[test]
fn carve_runs_and_reports_hits() {
    let img = common::temp_image(&common::fat12(), "carve");
    let out = run(&["carve", img.path().to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    ok(out);
    assert!(err.contains("carve hits"), "stderr: {err}");
}

#[test]
fn carve_offset_len_align_flags() {
    let img = common::temp_image(&common::fat12(), "carveflags");
    ok(run(&[
        "carve",
        img.path().to_str().unwrap(),
        "--offset",
        "512",
        "--len",
        "1024",
        "--align",
        "512",
    ]));
}

#[test]
fn carve_bad_offset_fails() {
    let img = common::temp_image(&common::fat12(), "carveoff");
    fail(run(&[
        "carve",
        img.path().to_str().unwrap(),
        "--offset",
        "xyz",
    ]));
}

#[test]
fn carve_bad_len_fails() {
    let img = common::temp_image(&common::fat12(), "carvelen");
    fail(run(&["carve", img.path().to_str().unwrap(), "--len", "abc"]));
}

#[test]
fn carve_bad_align_fails() {
    let img = common::temp_image(&common::fat12(), "carvealign");
    fail(run(&["carve", img.path().to_str().unwrap(), "--align", "zz"]));
}

#[test]
fn carve_offset_beyond_image_fails() {
    let img = common::temp_image(&common::fat12(), "carveoob");
    let err = fail(run(&[
        "carve",
        img.path().to_str().unwrap(),
        "--offset",
        "999999999",
    ]));
    assert!(err.contains("offset"), "stderr: {err}");
}

#[test]
fn carve_len_clamps_to_image_end() {
    // --len huge must not panic or fail; it clamps to the image end.
    let img = common::temp_image(&common::fat12(), "carveclamp");
    ok(run(&[
        "carve",
        img.path().to_str().unwrap(),
        "--offset",
        "512",
        "--len",
        "18446744073709551615",
    ]));
}

#[test]
fn carve_unallocated_flag() {
    let img = common::temp_image(&common::fat12(), "carveun");
    ok(run(&["carve", img.path().to_str().unwrap(), "--unallocated"]));
}

// ---- partition-scoped mount --------------------------------------------------

#[test]
fn partition_scoped_ls_and_detect() {
    let disk = common::mbr_disk(&common::fat12(), 1);
    let img = common::temp_image(&disk, "part");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-p", "0"]));
    assert!(s.contains("HELLO.TXT"), "stdout: {s}");
    let d = ok(run(&["detect", img.path().to_str().unwrap(), "-p", "0"]));
    assert!(d.lines().nth(1).unwrap().starts_with("fat"), "detect: {d}");
}

#[test]
fn partition_scoped_info_and_cat() {
    let disk = common::mbr_disk(&common::fat12(), 1);
    let img = common::temp_image(&disk, "partinfo");
    let s = ok(run(&["info", img.path().to_str().unwrap(), "-p", "0"]));
    assert!(s.to_lowercase().contains("fat"), "stdout: {s}");
    let c = ok(run(&["cat", img.path().to_str().unwrap(), "/HELLO.TXT", "-p", "0"]));
    assert!(c.contains("hello world!"), "stdout: {c}");
}

// ---- android -----------------------------------------------------------------

#[test]
fn android_command_runs_on_bare_image() {
    let img = common::temp_image(&common::fat12(), "android");
    // analyze() may fail on a non-Android image — that's fine; assert the
    // command exits cleanly in either direction without a panic.
    let out = run(&["android", img.path().to_str().unwrap()]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(1));
}

#[test]
fn bodyfile_has_11_fields() {
    let img = common::temp_image(&common::fat12(), "bf11");
    let s = ok(run(&["ls", img.path().to_str().unwrap(), "-o", "bodyfile"]));
    let mut saw_deleted = false;
    for line in s.lines() {
        let f: Vec<&str> = line.split('|').collect();
        assert_eq!(f.len(), 11, "{line}");
        assert_eq!(f[0], "0", "{line}");
        // TSK mode string, e.g. r/rrwxrwxrwx or d/drwxrwxrwx
        assert!(f[3].len() >= 10 && f[3].as_bytes()[1] == b'/', "mode: {line}");
        if f[1].contains("ELETED.TXT") {
            assert!(f[1].ends_with(" (deleted)"), "{line}");
            saw_deleted = true;
        }
    }
    assert!(saw_deleted, "no deleted row in: {s}");
}

#[test]
fn truncated_fat_reports_error() {
    let mut img = common::fat12();
    img.truncate(2 * 512); // boot sector + FAT only; root dir is gone
    let t = common::temp_image(&img, "truncfat");
    let out = run(&["ls", t.path().to_str().unwrap()]);
    assert!(!out.status.success(), "must exit non-zero");
    let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(err.contains("truncated"), "stderr: {err}");
}

#[test]
fn broken_pipe_no_panic() {
    use std::process::Stdio;
    let img = common::temp_image(&common::fat12(), "bpipe");
    for cmd in [vec!["carve"], vec!["info"], vec!["detect"]] {
        let mut args = cmd.clone();
        args.push(img.path().to_str().unwrap());
        let mut child = sutramfs()
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take()); // close read end immediately
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!err.contains("panicked"), "{cmd:?}: {err}");
        assert_ne!(out.status.code(), Some(101), "{cmd:?}");
    }
}

#[test]
fn cat_prefers_live_over_deleted() {
    // Deleted `_ELETED.TXT` (slot 2, walked first) and a live file with the
    // same path (slot 4): the live one must win.
    let mut v = common::fat12();
    common::fat12_set(&mut v, 7, 0xFFF);
    common::dirent(&mut v, common::ROOT_OFF, 4, b"_ELETED TXT", 0x20, 7, 4);
    let off = common::clus_off(7);
    v[off..off + 4].copy_from_slice(b"LIVE");
    let img = common::temp_image(&v, "livedel");
    let s = ok(run(&["cat", img.path().to_str().unwrap(), "/_ELETED.TXT"]));
    assert_eq!(s, "LIVE");
}

#[test]
fn cat_case_insensitive_fat() {
    let img = common::temp_image(&common::fat12(), "catcase");
    let s = ok(run(&["cat", img.path().to_str().unwrap(), "/hello.txt"]));
    assert!(s.contains("hello world!"), "stdout: {s}");
}

#[test]
fn cat_bare_name_needs_name_flag() {
    let img = common::temp_image(&common::fat12(), "catname");
    let p = img.path().to_str().unwrap();
    let err = fail(run(&["cat", p, "INNER.TXT"]));
    assert!(err.contains("no entry"), "{err}");
    let s = ok(run(&["cat", p, "--name", "INNER.TXT"]));
    assert_eq!(s, "inner");
}

#[test]
fn cat_ambiguous_name_lists_candidates() {
    let mut v = common::fat12();
    // Second INNER.TXT in the root so the bare name matches twice.
    common::fat12_set(&mut v, 7, 0xFFF);
    common::dirent(&mut v, common::ROOT_OFF, 4, b"INNER   TXT", 0x20, 7, 4);
    let img = common::temp_image(&v, "catamb");
    let err = fail(run(&["cat", img.path().to_str().unwrap(), "--name", "INNER.TXT"]));
    assert!(err.contains("ambiguous"), "{err}");
    assert!(err.contains("/INNER.TXT") && err.contains("/SUBDIR/INNER.TXT"), "{err}");
}
