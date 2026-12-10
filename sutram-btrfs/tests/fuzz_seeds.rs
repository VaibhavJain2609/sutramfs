//! Validated synthetic starting images for the `parse_image` fuzz target.

#[allow(dead_code)] // Only the compact builder is used here.
mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [b"VOL001", b"testfs", b"backup", b"data-2", b"      "]
        .into_iter()
        .zip(["numbered", "lowercase", "backup", "hyphenated", "blank"])
        .map(|(label, name)| (name, common::build_compact_image(label)))
        .collect::<Vec<_>>();
    fs_seed_support::check(&sutram_btrfs::BtrfsParser, &seeds);
}
