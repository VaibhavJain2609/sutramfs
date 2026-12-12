//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("fat12", common::build_fat12()),
        (
            "mixed-case",
            fat12_file(b"MIXED   TXT", 0x18, b"short name"),
        ),
        ("hidden", fat12_file(b"HIDDEN  BIN", 0, b"hidden file")),
        ("no-extension", fat12_file(b"README     ", 0, b"FAT test")),
        (
            "full-cluster",
            fat12_file(b"DATA    BIN", 0, &[0x55; common::BPS]),
        ),
    ];
    fs_seed_support::check(&sutram_fat::FatParser, &seeds);
}
// Even with 512-byte clusters, FAT16 needs over 2 MiB to reach its minimum
// cluster count. Use complete FAT12 images instead of clipped FAT16/32 images.
fn fat12_file(name: &[u8; 11], nt_case: u8, data: &[u8]) -> Vec<u8> {
    let mut image = common::build_fat12();
    let root = 5 * common::BPS;
    let cluster = 6 * common::BPS;
    image[root..root + 11].copy_from_slice(name);
    image[root + 12] = nt_case;
    if name.starts_with(b"HIDDEN") {
        image[root + 11] |= 0x02;
    }
    image[root + 28..root + 32].copy_from_slice(&(data.len() as u32).to_le_bytes());
    image[cluster..cluster + common::BPS].fill(0);
    image[cluster..cluster + data.len()].copy_from_slice(data);
    image
}
