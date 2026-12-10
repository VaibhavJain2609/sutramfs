//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("hfs-plus", common::build_hfsplus()),
        ("wrapped-hfs-plus", common::build_wrapped()),
        ("hfsx-case-folding", hfsx()),
        ("wrapped-short-name", with_wrapper_name(b"Disk")),
        (
            "wrapped-full-name",
            with_wrapper_name(b"Twenty-seven byte disk name"),
        ),
    ];
    fs_seed_support::check(&sutram_hfs::HfsParser, &seeds);
}

fn hfsx() -> Vec<u8> {
    let mut image = common::build_hfsplus();
    // HFSX supports the same case-folding comparator as this fixture's HFS+ tree.
    common::w16(&mut image, common::VH_OFF, 0x4858);
    common::w16(&mut image, common::VH_OFF + 2, 5);
    image
}

fn with_wrapper_name(name: &[u8]) -> Vec<u8> {
    let mut image = common::build_wrapped();
    let off = common::VH_OFF + 0x24;
    image[off] = name.len() as u8;
    image[off + 1..off + 28].fill(0);
    image[off + 1..off + 1 + name.len()].copy_from_slice(name);
    image
}
