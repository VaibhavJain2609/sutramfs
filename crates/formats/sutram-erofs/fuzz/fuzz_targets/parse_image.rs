//! Defensive crash-only coverage of EROFS detect, mount, walk, and reads.
#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use sutram_erofs::ErofsParser;
use sutram_fs::{EntryKind, FsParser, MountOptions};

#[path = "../../tests/common/mod.rs"]
mod common;

const MAX_INPUT: usize = 256 * 1024;
const MAX_ITEMS: usize = 64;
const MAX_READ: usize = 4096;

fn exercise(image: Vec<u8>, strict: bool) {
    let src = sutram_io::into_arc(image);
    let _ = ErofsParser.detect(src.as_ref());
    let opts = MountOptions {
        strict,
        ..MountOptions::default()
    };
    if let Ok(fs) = ErofsParser.mount_with(src, &opts) {
        let _ = fs.info();
        for entry in fs.walk().take(MAX_ITEMS).flatten() {
            if entry.kind != EntryKind::File {
                continue;
            }
            let mut buf = [0; MAX_READ];
            if let Ok(reader) = fs.read_file(&entry) {
                let _ = reader.take(MAX_READ as u64).read(&mut buf);
            }
            let _ = fs.read_file_at(&entry, entry.size / 2, &mut buf);
        }
    }
}

fuzz_target!(|input: &[u8]| {
    if input.len() > MAX_INPUT {
        return;
    }
    // Also mutate a valid synthetic image so that a new run need not discover
    // the superblock and directory structures before reaching file mappings.
    if let [flags, lo, hi, patch @ ..] = input {
        if flags & 1 != 0 {
            let mut image = common::image();
            let offset = usize::from(u16::from_le_bytes([*lo, *hi])) % image.len();
            let count = patch.len().min(image.len() - offset);
            image[offset..offset + count].copy_from_slice(&patch[..count]);
            exercise(image, flags & 2 != 0);
            return;
        }
    }
    exercise(input.to_vec(), false);
});
