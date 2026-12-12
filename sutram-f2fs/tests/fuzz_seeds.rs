//! Validated synthetic starting images for the `parse_image` fuzz target.

mod common;
#[path = "../../fuzz/fs_seed_support.rs"]
mod fs_seed_support;

#[test]
fn seed_corpus() {
    let seeds = [
        ("single-slot", file(b"file.txt", b"hello fuzz")),
        ("two-slots", file(b"notes.md~", b"second file")),
        (
            "multi-slot",
            file(b"name-spans-three-slots.txt", b"third file"),
        ),
        ("unicode", file("記録.txt".as_bytes(), b"unicode filename")),
        ("full-block", file(b"data.bin", &vec![0x5a; common::BLK])),
    ];
    fs_seed_support::check(&sutram_f2fs::F2fsParser, &seeds);
}

fn file(name: &[u8], payload: &[u8]) -> Vec<u8> {
    common::minimal_image_with_file(name, payload)
}
