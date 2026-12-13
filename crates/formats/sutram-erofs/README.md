# sutram-erofs

EROFS (Enhanced Read-Only File System) is an immutable image format used for
Android system partitions and container or embedded images. This crate examines
single-device EROFS volumes without mounting them in the OS or writing to the
evidence source.

## Forensic features

- Detects the little-endian EROFS signature at byte 1024, checks superblock
  geometry, and verifies CRC32C when the checksum feature is present.
- Streams the directory tree, decodes compact and extended inodes, and lists
  hardlinked regular files separately by name while preserving their common NID.
- Reads plain block runs, inline tails (after any inline xattr area), and
  chunk-based files with 4-byte block maps or 8-byte indexes. Zero-filled holes
  are returned as logical bytes, not cited as physical evidence.
- Reads LZ4 in full and compact (4-byte and 2-byte packs) compression indexes,
  including multi-block physical clusters and non-interlaced stored (`PLAIN`)
  extents. Streams cache one decoded cluster, and offset reads can start
  inside a cluster or cross its logical boundary.
- Cites the on-disk directory record for each name (`disk_offset`), the inode
  offset in `meta`, and the physical payload ranges in `allocated_ranges`.
  Compressed ranges describe the acquired physical allocation, including
  padding, not the decoded bytes or their logical offsets. The root cites
  its inode. All offsets are relative to the mounted byte source.
- Reports modified times: compact timestamps use the superblock epoch and
  nanoseconds plus the inode's seconds delta; extended timestamps carry seconds
  and nanoseconds in the inode. Other MACB fields are not stored. Symlink
  targets are reported but never followed. File magic checks inspect at most
  4 KiB of logical bytes. For LZ4 previews, the parser checks the complete
  compressed stream and its decoded length but only expands the prefix needed
  for file magic. In lenient mode, a corrupt, unsupported, or work-limited
  compressed preview sets `erofs_preview_status` without dropping the
  structurally checked physical ranges. Strict walks report preview errors;
  file reads still report their own errors in either mode.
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

Compressed extents support modern leading zero padding and legacy trailing
zero padding. A partially acquired physical cluster is never decoded. Inline
compressed tails, fragments, interlaced data, partial references, HEAD2, the
newer extent-record layout, legacy LZ4 that requires partial decoding, other
codecs, compressed directories, and compact indexes with logical clusters
larger than the filesystem block size return `Unsupported`. External devices,
48-bit addresses, metadata boxes, non-default directory block sizes, and
filesystem block sizes above 4 KiB are also unsupported. Xattrs are skipped for
placement, not interpreted.

Compressed clusters are limited to 1 MiB on disk and 12 MiB decoded. Walks
use one block per active directory, cap depth at 256 and distinct directory
NIDs at 262,144, and do not revisit directories. A shared 4,000,000-unit walk
budget counts directory blocks, dirents, inode lookups, file mapping work and
required previews, including work repeated for hardlinks. Exhaustion stops
that walk with an explicit error. Lenient compressed magic previews have a
separate 131,072-unit budget. LZ4 previews charge one unit per 512 bytes
of physical input and expanded prefix, plus index work; they cannot exhaust
the traversal budget.
Chunk maps and collected physical provenance are capped at 262,144 records
per inode.
The `sutramfs` CLI and `sutram-fsd` daemon register this parser; the same
layout and compression limits apply through both.

Two gaps are independent of each other. Compression: only LZ4 is decoded;
MicroLZMA and every other codec return `Unsupported`. Android: no real Android
system image has been examined, so Android-specific layouts and features are
untested here.

The layout was checked against the [Linux EROFS documentation][format], the
[on-disk structures][linux], and the [erofs-utils formatter][mkfs]. The default
suite uses synthetic images independent of `mkfs.erofs`. A defensive fuzz target
is available separately from the parser's build graph.

[format]: https://docs.kernel.org/filesystems/erofs.html
[linux]: https://github.com/torvalds/linux/tree/v6.18/fs/erofs
[mkfs]: https://github.com/erofs/erofs-utils/tree/v1.8.10

## Optional real-image verification

With an already available compatible `mkfs.erofs`, generate a source tree
and a separate image directory. This example uses only generated data,
including a mix of repeated and pseudorandom bytes that exercise multiple
physical clusters under `-C16384`:

```sh
umask 077
SOURCE_TREE=$(mktemp -d)
IMAGE_DIR=$(mktemp -d)
python3 -I - "$SOURCE_TREE" <<'PY'
from pathlib import Path
from random import Random
import sys

root = Path(sys.argv[1])
nested = root / "nested"
nested.mkdir()
(root / "empty").touch()
(root / "short.txt").write_bytes(b"short file\n")
(root / "compressible.txt").write_bytes(b"known generated textual data\n" * 30000 + b"tail\n")
rng = Random(42)
sectors = [rng.randbytes(4096) for _ in range(24)]
(nested / "hybrid.bin").write_bytes(b"".join(s + s[:3081] + s + s[37:2759] for s in sectors))
(nested / "noise.bin").write_bytes(rng.randbytes(34777))
(root / "link.txt").symlink_to("short.txt")
(nested / "short.hardlink").hardlink_to(root / "short.txt")
PY
```

Generate each image with the options below, ending `mkfs.erofs` with
`"$IMAGE_DIR/samples.erofs" "$SOURCE_TREE"` (using a new name for each image):

| Feature to exercise | Options to `mkfs.erofs` |
| --- | --- |
| Compact, inline tails | `-b4096 -T1700000000 -Eforce-inode-compact` |
| Extended, plain data | `-b4096 -T1700000000 -Eforce-inode-extended,noinline_data` |
| 4-byte chunk maps | `-b4096 --chunksize=4096 -Eforce-inode-blockmap` |
| 8-byte chunk indexes | `-b4096 --chunksize=4096 -Eforce-chunk-indexes` |
| LZ4 compact indexes, single-block physical clusters | `-b4096 -T1700000000 -zlz4 -C4096 -Eforce-inode-compact` |
| LZ4 full indexes, single-block physical clusters and legacy padding | `-b4096 -T1700000000 -zlz4 -C4096 -Elegacy-compress,force-inode-extended` |
| LZ4 multi-block physical clusters | `-b4096 -T1700000000 -zlz4 -C16384 -Eforce-inode-extended` |

For each image, compare against the source manifest and byte streams without
mounting the image or invoking the formatter from the test. For an LZ4 image,
`dump.erofs -e --path=/nested/hybrid.bin "$IMAGE_DIR/samples.erofs"` can
independently confirm the physical extent lengths. Optionally set
`EROFS_EXPECT_COMPRESSED=compressed_compact` (or `compressed_full` for the
legacy full image) to assert that the test actually read a compressed file.

```sh
image="$IMAGE_DIR/samples.erofs"
before=$(shasum -a 256 "$image")
EROFS_IMAGE="$image" EROFS_SOURCE_TREE="$SOURCE_TREE" \
  cargo test --manifest-path /absolute/path/to/sutramfs/crates/formats/sutram-erofs/Cargo.toml \
    --test mkfs -- --ignored && test "$before" = "$(shasum -a 256 "$image")"
```

The seven documented fixtures passed read-only verification with erofs-utils
1.8.6. Each matched the source tree's paths, entry types, symlink targets,
and regular-file lengths and bytes. A separate strict hashwalk matched the
file SHA-256 digests. `fsck.erofs` accepted all seven images, and their SHA-256
digests were unchanged by verification. `dump.erofs` confirmed that the hybrid
file used 4 KiB physical extents in the single-block compact and full variants,
and eight 16 KiB physical extents in the multi-block variant, all on 4 KiB
filesystem blocks.
These checks do not establish xattr or other metadata parity, or compatibility
with stock Android images.

## License

Licensed under either MIT or Apache-2.0, at your option.
