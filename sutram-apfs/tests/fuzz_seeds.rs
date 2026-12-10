//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("two-checkpoints", common::build_image(false)),
        ("file-xattr", with_xattr(200, "user.note", b"forensic note")),
        (
            "root-xattr",
            with_xattr(common::ROOT_DIR, "user.root", b"root metadata"),
        ),
        (
            "quarantine",
            with_xattr(200, "com.apple.quarantine", b"0081;6568;Fixture;"),
        ),
        (
            "finder-info",
            with_xattr(200, "com.apple.FinderInfo", &[0x20; 32]),
        ),
    ];
    fs_seed_support::check(&sutram_apfs::ApfsParser, &seeds);
}

fn with_xattr(oid: u64, name: &str, content: &[u8]) -> Vec<u8> {
    common::build_image_with(false, &[common::xattr_kv(oid, name, content)], &[])
}
