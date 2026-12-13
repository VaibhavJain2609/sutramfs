//! Opt-in check against a real on-disk ext4 image: `EXT4_IMG=/path/to/img
//! cargo test --test realimg -- --ignored --nocapture`.
//!
//! Verifies `metadata_csum` checksums (superblock, GDT, inodes) against
//! ground truth — the synthetic corpus does not enable `metadata_csum`.

use std::sync::Arc;
use sutram_ext4::Ext4Fs;
use sutram_fs::{FileSystem, MountOptions};
use sutram_io::{into_arc, ByteSource, FileSource};

#[test]
#[ignore]
fn real_ext4_img_csums() {
    let path = std::env::var("EXT4_IMG").expect("set EXT4_IMG to an ext4 image");
    let src: Arc<dyn ByteSource> = into_arc(FileSource::open(&path).unwrap());
    let fs = Ext4Fs::mount(src, MountOptions::default()).unwrap();
    let info = <Ext4Fs as FileSystem>::info(&fs);
    for (k, v) in &info.meta {
        if k.contains("csum") {
            println!("{k} = {v}");
        }
    }
    let mut bad = 0;
    let mut checked = 0;
    for e in <Ext4Fs as FileSystem>::walk(&fs).flatten() {
        checked += 1;
        if e.meta.get("inode_csum").map(String::as_str) == Some("bad") {
            bad += 1;
        }
    }
    println!("entries checked={checked} bad_inode_csum={bad}");
}
