# sutram-erofs

EROFS (Enhanced Read-Only File System) is an immutable image format used for
Android system partitions and container or embedded images. This crate examines
single-device, uncompressed EROFS volumes without mounting them in the OS or
writing to the evidence source.

## Forensic features

- Detects the little-endian EROFS signature at byte 1024, checks superblock
  geometry, and verifies CRC32C when the checksum feature is present.
- Streams the directory tree, decodes compact and extended inodes, and lists
  hardlinked regular files separately by name while preserving their common NID.
- Reads plain block runs, inline tails (after any inline xattr area), and
  chunk-based files with 4-byte block maps or 8-byte indexes. Zero-filled holes
  are returned as logical bytes, not cited as physical evidence.
- Cites the on-disk directory record for each name (`disk_offset`), the inode
  offset in `meta`, and the physical payload ranges in `allocated_ranges`.
  The root cites its inode. Offsets are relative to the mounted byte source.
- Reports modified times: compact timestamps use the superblock epoch and
  nanoseconds plus the inode's seconds delta; extended timestamps carry seconds
  and nanoseconds in the inode. Other MACB fields are not stored. Symlink
  targets are reported but never followed. File magic checks use at most 4 KiB.
- Default mode yields errors and continues where the next record can be
  located. A failed directory data read skips the unreadable mapped span;
  malformed records do not prevent reading subsequent blocks. Strict mode
  stops the walk on its first error.

## Usage

```rust,no_run
use sutram_erofs::ErofsParser;
use sutram_fs::{DetectConfidence, FsParser};
use sutram_io::{into_arc, FileSource};

fn examine() -> Result<(), Box<dyn std::error::Error>> {
    let src = into_arc(FileSource::open("system.erofs")?);
    if ErofsParser.detect(src.as_ref()) == DetectConfidence::Certain {
        let fs = ErofsParser.mount(src)?;
        for item in fs.walk() {
            match item {
                Ok(entry) => println!("{} at {:#x}", entry.path, entry.disk_offset),
                Err(err) => eprintln!("{err}"),
            }
        }
    }
    Ok(())
}
```

## Deleted and recovery semantics

EROFS does not maintain mutable deletion records or a free-space allocation map.
This slice reports live entries only and does not infer deleted entries, orphans,
slack, or unallocated ranges. A plausible superblock with a checksum mismatch
or a short acquisition probes as `Medium`. Strict mount rejects it. Lenient
mount requires valid geometry and a readable root inode, reports checksum and
acquisition status in `FsInfo.meta`, and marks incomplete payload provenance
as `erofs_data_status=truncated`. Ranges never extend past the acquired bytes.
File reads do not replace missing data with zeroes: sequential reads stop at
an unreadable span with an error, and offset reads can access later mapped
spans independently.

## Scope of this slice

Both compressed inode layouts return `Unsupported`; the parser does not read
compressed bytes as uncompressed data. External devices, 48-bit addresses,
metadata boxes, non-default directory block sizes, and filesystem block sizes
above 4 KiB are not supported. Xattrs are skipped for placement, not interpreted.
Walks use one block per active directory, cap depth at 256 and distinct directory
NIDs at 262,144, and do not revisit directories. A shared 4,000,000-unit walk
budget counts directory blocks, dirents, inode lookups, mapping segments, and
bounded data previews, including work repeated for hardlinked files. Exhaustion stops the walk with an
explicit error. Provenance and reads also cap chunk maps at 262,144 records per
inode. The `sutramfs` CLI and `sutram-fsd` daemon register this parser; the same
layout and compression limits apply through both.

The layout was checked against the [Linux EROFS documentation][format], the
[on-disk structures][linux], and the [erofs-utils formatter][mkfs]. The default
suite uses synthetic images independent of `mkfs.erofs`. A defensive fuzz target
is available separately from the parser's build graph.

[format]: https://docs.kernel.org/filesystems/erofs.html
[linux]: https://github.com/torvalds/linux/tree/v6.18/fs/erofs
[mkfs]: https://github.com/erofs/erofs-utils/tree/v1.8.10

## Optional real-image verification

With an already available compatible `mkfs.erofs` (verified with erofs-utils
v1.8.6), prepare a small UTF-8 source tree with an empty file, a short file, a non-block-
aligned file larger than 8 KiB, a nested directory, and optionally a symlink or
hard link. Use distinct paths for the tree and image. Generate uncompressed
images with these options, always ending the command with `IMAGE SOURCE_TREE`:

| Feature to exercise | Options to `mkfs.erofs` |
| --- | --- |
| Compact, inline tails | `-b4096 -T1700000000 -Eforce-inode-compact` |
| Extended, plain data | `-b4096 -T1700000000 -Eforce-inode-extended,noinline_data` |
| 4-byte chunk maps | `-b4096 --chunksize=4096 -Eforce-inode-blockmap` |
| 8-byte chunk indexes | `-b4096 --chunksize=4096 -Eforce-chunk-indexes` |

For each image, compare against the source manifest and byte streams without
mounting the image or invoking the formatter from the test:

```sh
EROFS_IMAGE=/absolute/path/to/image EROFS_SOURCE_TREE=/absolute/path/to/source \
  cargo test --manifest-path /absolute/path/to/sutram-erofs/Cargo.toml \
    --test mkfs -- --ignored
```

All four uncompressed layouts above passed the source-manifest and file-byte
comparison using erofs-utils 1.8.6. `fsck.erofs` also accepted each image,
and their SHA-256 digests were unchanged after verification. This run did
not exercise compression or xattrs.

## License

Licensed under either MIT or Apache-2.0, at your option.
