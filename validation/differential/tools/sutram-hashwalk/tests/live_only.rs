// The shared fixture also builds at the CLI's Rust 1.85 MSRV.
#[allow(clippy::manual_is_multiple_of)]
#[path = "../../../../../apps/sutram-cli/tests/common/mod.rs"]
mod common;

use std::process::Command;

#[test]
fn hashwalk_usage_lists_live_only_not_ls_magic_flag() {
    let img = common::temp_image(&common::fat12(), "hashwalkscope");
    let out = Command::new(env!("CARGO_BIN_EXE_sutram-hashwalk"))
        .arg(img.path())
        .arg("--no-magic")
        .output()
        .expect("spawn sutram-hashwalk");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let usage = String::from_utf8(out.stderr).expect("stderr utf8");
    assert!(usage.contains("[--live-only]"), "{usage}");
    assert!(!usage.contains("--no-magic"), "{usage}");
}

#[test]
fn hashwalk_live_only_keeps_matching_rows_and_hashes() {
    let img = common::temp_image(&common::fat12(), "hashwalklive");
    let path = img.path().to_str().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sutram-hashwalk"))
            .args(args)
            .output()
            .expect("spawn sutram-hashwalk");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("stdout utf8")
    };
    let all = run(&[path]);
    assert!(all.contains("\"status\":\"deleted:"), "{all}");
    let expected: String = all
        .split_inclusive('\n')
        .filter(|row| !row.contains("\"status\":\"deleted:"))
        .collect();
    let live = run(&[path, "--live-only"]);
    assert_eq!(live, expected);
    assert!(live.contains("\"path\":\"/SUBDIR\""), "{live}");
    assert!(
        live.lines()
            .any(|row| row.contains("\"path\":\"/SUBDIR/INNER.TXT\"")
                && row.contains("\"sha256\":\"")),
        "{live}"
    );
}
