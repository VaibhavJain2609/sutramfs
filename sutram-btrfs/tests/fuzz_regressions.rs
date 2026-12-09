//! Replays fuzzer-found inputs through the same pipeline as
//! `fuzz/fuzz_targets/parse_image.rs`: detect, mount, info,
//! unallocated_ranges, walk and read_file must not panic.

use std::io::Read;
use sutram_fs::FsParser;
use sutram_io::ByteSource;

fn replay(name: &str) {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read(&path).expect("fixture present");
    let src = sutram_io::into_arc(data);
    let parser = sutram_btrfs::BtrfsParser;
    let _ = parser.detect(src.as_ref() as &dyn ByteSource);
    if let Ok(fs) = parser.mount(src) {
        let _ = fs.info();
        for (off, len) in fs.unallocated_ranges() {
            assert!(
                off.checked_add(len).is_some(),
                "range ({off:#x}, {len:#x}) overflows u64"
            );
        }
        for e in fs.walk().take(2048).flatten() {
            if let Ok(r) = fs.read_file(&e) {
                let mut sink = Vec::new();
                let _ = r.take(1 << 20).read_to_end(&mut sink);
            }
        }
    }
}

/// A hostile stripe offset near u64::MAX overflowed `s + l` while
/// subtracting reserved zones in `unallocated_ranges`.
#[test]
fn unallocated_ranges_survive_stripe_offset_overflow() {
    replay("fuzz-crash-unallocated-overflow.bin");
}
