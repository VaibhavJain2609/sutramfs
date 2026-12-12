//! Opt-in comparison against a source tree and an externally generated image.
//! This test never invokes a formatter or requires one for normal builds.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sutram_erofs::ErofsParser;
use sutram_fs::{util, DetectConfidence, EntryKind, FsParser, MountOptions};
use sutram_io::{into_arc, FileSource};

fn source_manifest(root: &Path) -> BTreeMap<String, PathBuf> {
    let mut manifest = BTreeMap::new();
    let mut pending = vec![(String::from("/"), root.to_path_buf())];
    while let Some((name, path)) = pending.pop() {
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            for item in fs::read_dir(&path).unwrap() {
                let item = item.unwrap();
                let name = util::join_path(
                    &name,
                    item.file_name().to_str().expect("UTF-8 fixture name"),
                );
                pending.push((name, item.path()));
            }
        }
        assert!(
            manifest.insert(name, path).is_none(),
            "duplicate path in source tree"
        );
    }
    manifest
}

#[test]
#[ignore = "requires EROFS_IMAGE and EROFS_SOURCE_TREE; see the crate README"]
fn mkfs_matches_source_tree() {
    let image = std::env::var_os("EROFS_IMAGE").expect("EROFS_IMAGE");
    let source = std::env::var_os("EROFS_SOURCE_TREE").expect("EROFS_SOURCE_TREE");
    let mut manifest = source_manifest(Path::new(&source));
    let expected_layout = std::env::var("EROFS_EXPECT_COMPRESSED").ok();
    let mut measured_layout = false;
    let src = into_arc(FileSource::open(image).unwrap());
    assert_eq!(ErofsParser.detect(src.as_ref()), DetectConfidence::Certain);
    let fs = ErofsParser
        .mount_with(src, &MountOptions::strict())
        .unwrap();
    for item in fs.walk() {
        let entry = item.unwrap();
        let path = manifest
            .remove(&entry.path)
            .unwrap_or_else(|| panic!("unexpected image path {}", entry.path));
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            assert_eq!(entry.kind, EntryKind::Directory, "{}", entry.path);
        } else if meta.is_symlink() {
            assert_eq!(entry.kind, EntryKind::Symlink, "{}", entry.path);
            let target = fs::read_link(path).unwrap();
            assert_eq!(entry.meta["symlink_target"], target.to_string_lossy());
        } else {
            assert!(
                meta.is_file(),
                "unsupported source fixture type: {}",
                path.display()
            );
            assert_eq!(entry.kind, EntryKind::File, "{}", entry.path);
            assert_eq!(entry.size, meta.len(), "{}", entry.path);
            let mut expected = File::open(path).unwrap();
            let mut observed = fs.read_file(&entry).unwrap();
            let mut expected_bytes = [0; 8192];
            let mut observed_bytes = [0; 8192];
            loop {
                let len = expected.read(&mut expected_bytes).unwrap();
                observed.read_exact(&mut observed_bytes[..len]).unwrap();
                assert_eq!(
                    &observed_bytes[..len],
                    &expected_bytes[..len],
                    "{}",
                    entry.path
                );
                if len == 0 {
                    assert_eq!(observed.read(&mut observed_bytes).unwrap(), 0);
                    break;
                }
            }
            if entry.size != 0 && entry.meta["mapping"].starts_with("compressed_") {
                measured_layout |= expected_layout.as_deref() == Some(&entry.meta["mapping"]);
                for offset in [1, 4093, 16381, entry.size / 2, entry.size - 1] {
                    if offset >= entry.size {
                        continue;
                    }
                    let len = (entry.size - offset).min(89) as usize;
                    expected.seek(SeekFrom::Start(offset)).unwrap();
                    expected.read_exact(&mut expected_bytes[..len]).unwrap();
                    assert_eq!(
                        fs.read_file_at(&entry, offset, &mut observed_bytes[..len])
                            .unwrap(),
                        len,
                        "{} at {offset}",
                        entry.path
                    );
                    assert_eq!(&observed_bytes[..len], &expected_bytes[..len]);
                }
            }
        }
    }
    if let Some(expected) = expected_layout {
        assert!(measured_layout, "no file exercised {expected}");
    }
    assert!(
        manifest.is_empty(),
        "missing image paths: {:?}",
        manifest.keys()
    );
}
