//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("extents-and-journal", common::build_ext4()),
        ("indirect-blocks", common::build_ext2()),
        ("multiple-block-groups", common::build_ext4_two_groups()),
        (
            "labelled-ext4",
            with_label(common::build_ext4(), b"EXT4 FIXTURE"),
        ),
        (
            "labelled-ext2",
            with_label(common::build_ext2(), b"EXT2 FIXTURE"),
        ),
    ];
    fs_seed_support::check(&sutram_ext4::Ext4Parser, &seeds);
}

fn with_label(mut image: Vec<u8>, label: &[u8]) -> Vec<u8> {
    let field = &mut image[1024 + 0x78..1024 + 0x88];
    field.fill(0);
    field[..label.len()].copy_from_slice(label);
    image
}
