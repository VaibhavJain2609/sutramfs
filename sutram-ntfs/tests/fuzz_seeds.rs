//! Validated synthetic starting images for the `parse_image` fuzz target.

#[allow(dead_code)] // Only the compact builder is used here.
mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("128-clusters", common::build_ntfs_with_clusters(128)),
        ("129-clusters", common::build_ntfs_with_clusters(129)),
        ("160-clusters", common::build_ntfs_with_clusters(160)),
        ("255-clusters", common::build_ntfs_with_clusters(255)),
        ("256-clusters", common::build_ntfs_with_clusters(256)),
    ];
    fs_seed_support::check(&sutram_ntfs::NtfsParser, &seeds);
}
