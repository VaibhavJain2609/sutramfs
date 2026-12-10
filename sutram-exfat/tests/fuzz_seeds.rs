//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("standard", common::build_exfat()),
        ("no-label", with_label(None)),
        ("single-character-label", with_label(Some("X"))),
        ("unicode-label", with_label(Some("媒体"))),
        ("maximum-length-label", with_label(Some("MEDIA LABEL"))),
    ];
    fs_seed_support::check(&sutram_exfat::ExFatParser, &seeds);
}

fn with_label(label: Option<&str>) -> Vec<u8> {
    let mut image = common::build_exfat();
    let slot = common::doff(&common::ROOT_CLUSTERS, 0);
    if let Some(label) = label {
        common::ent_label(&mut image, slot, label);
    } else {
        image[slot] &= 0x7f; // Mark the optional label slot inactive.
    }
    image
}
