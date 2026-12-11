# sutram-part

Android partition-layer parser for the SUTRAM-FS project — the layer that
turns a seized device image (or a single `*.img` from a factory package)
into mountable `ByteSource` views that `sutram-f2fs`, `sutram-ext4` and the
other filesystem parsers can run on.

Part of the SUTRAM-FS project — see `CONVENTIONS.md` at the repository root
for the contract every crate follows. This crate is a *container* layer
(like `sutram-io`), not an `FsParser`: it produces partition views, not a
file walk.

## What this layer is

Modern Android images are not raw filesystems. `fastboot` artifacts are
`img2simg` *sparse* files; Android 10+ devices keep their logical
partitions inside a physical `super` partition described by `liblp`
metadata; verified boot state lives in AVB `vbmeta` blobs; and the whole
device carries a GPT whose names (`boot_a`, `vendor`, `userdata`,
`metadata`, `persist`, …) carry the forensic meaning. This crate unwinds
all of that into named, mountable partition sources.

## Forensic features

- **Android sparse (`simg`)** — `0xED26FF3A` detection; decoding delegated
  to `sutram-io`'s `SparseFile` (RAW/FILL/DONT_CARE extents). Extra
  validation: data extents must lie inside the backing source (truncated
  dumps fail at open, not mid-walk), and the decoded size is cross-checked
  against `total_blks * blk_sz`.
- **Dynamic partitions (`liblp`)** — `LpMetadataGeometry` at `0x1000`
  (backup at `0x2000`), metadata slots at `0x3000 + n·max_size` (backups
  follow the primaries). Header and table SHA-256 checksums are **verified**
  — a mismatch is a warning, not a refusal: tampering is a finding.
  Partition/extent/group/block-device tables are decoded; each logical
  partition becomes an extent-mapped `SparseFile` over the image (LINEAR →
  data extents, ZERO → holes). Slot fallback order: slot 0 primary →
  backup → slot 1 → …
- **A/B slots** — `LP_PARTITION_ATTR_SLOT_SUFFIXED` names get the metadata
  slot's suffix applied (`_a` for slot 0, `_b` for slot 1); GPT names keep
  their own suffix and are still classified on the de-suffixed base.
- **AVB vbmeta** — 256-byte big-endian header (algorithm, rollback index,
  `HASHTREE_DISABLED`/`VERIFICATION_DISABLED` flags → `dm_verity` state),
  descriptor walk (property, hashtree, hash, kernel cmdline, chain
  partition), and the 64-byte `AVBf` footer that embeds vbmeta inside boot
  partitions. The read-only SHA-256 dm-verity checker reports consistency
  with a supplied hashtree descriptor; it does not authenticate vbmeta.
- **Encryption flags** — `crypt_ftr` (`0xD0B5B1C4` at `end-0x4000`) on
  userdata, and the `metadata` partition as the FBE metadata-encryption
  keyblob store. Flagged in `AndroidLayout.crypto` + `warnings`;
  **never decrypted**.
- **Name heuristics** — `classify_name` maps Android partition names to
  roles (boot, vbmeta, super, system/vendor/product/odm/dlkm, userdata,
  metadata, persist, modem, bootloader chains, …).
- **Provenance** — `NamedSource.meta` carries absolute offsets, table
  GUIDs, extent counts, the LP slot used and whether a backup copy was
  needed.

## Usage

```rust,no_run
use std::sync::Arc;
use sutram_io::{ByteSource, FileSource};
use sutram_part::{analyze, ContainerKind};

let src = Arc::new(FileSource::open("flash.raw")?) as Arc<dyn ByteSource>;
let layout = analyze(src)?;
println!("container: {}", layout.container.as_str());
for p in &layout.partitions {
    println!("{:<24} role={:<10} {:#x} B  meta={:?}",
             p.name, p.role.as_str(), p.source.len(), p.meta);
    // mount p.source with sutram-f2fs / sutram-ext4 / …
}
for w in &layout.warnings { eprintln!("note: {w}"); }
# Ok::<(), sutram_fs::FsError>(())
```

Lower-level entry points: `open_sparse`, `read_geometry`,
`read_metadata`, `logical_partitions` (super only), `parse_vbmeta`,
`find_vbmeta`, `find_crypt_footer`.

### Verify Android sparse CRC32

`analyze`, `open_sparse`, and `inspect_sparse` do not verify sparse checksums.
Call `inspect_sparse_with_crc32` explicitly to get a decoded view, the sparse
header, and checksum warnings:

```rust,no_run
use std::sync::Arc;
use sutram_io::FileSource;
use sutram_part::{inspect_sparse_with_crc32, FsError};

let src = Arc::new(FileSource::open("system.img")?);
let (_decoded, _header, warnings) = inspect_sparse_with_crc32(src)?;
for warning in warnings {
    eprintln!("{warning}");
}
# Ok::<(), FsError>(())
```

Warnings include matches and mismatches for cumulative CRC32 checkpoints
(with zero-based chunk indices) and for a nonzero header `image_checksum`
(over all expanded bytes). If no checksums are stored, a warning says the image
was not verified. The verifier accepts sparse major version 1; unsupported
versions, malformed structures, truncation, and read failures return errors,
not mismatch warnings. RAW bytes are streamed through a fixed-size buffer;
FILL and DONT_CARE regions are verified without hashing every expanded byte.

Use immutable evidence: results apply only to bytes read at verification time.
A match does not authenticate the image, and a mismatch does not locate the
damaged bytes or establish the cause.

### Check partition consistency with AVB dm-verity

**A `Match` does not authenticate vbmeta, the descriptor, or the partition.**
A party who can change both the image and its descriptor can make them
agree. Establish trust in the descriptor separately before making an
authenticity claim. The caller explicitly supplies the matching partition
view; its bytes must be stable and addressed from the partition start. Decode
Android sparse images with `open_sparse` first.

```rust,no_run
use sutram_io::FileSource;
use sutram_part::{parse_vbmeta, verify_verity, FsError, VbmetaDescriptor};

let partition = FileSource::open("system.img").map_err(FsError::Io)?;
let vbmeta = FileSource::open("vbmeta.img").map_err(FsError::Io)?;
let info = parse_vbmeta(&vbmeta)?;
if let Some(descriptor) = info.descriptors.iter().find(|d| {
    matches!(d, VbmetaDescriptor::Hashtree { partition_name, .. } if partition_name == "system")
}) {
    let findings = verify_verity(&partition, descriptor)?;
    println!("{findings:?}");
}
# Ok::<(), FsError>(())
```

The check verifies dm-verity v1 SHA-256 blocks starting at the supplied root
using the descriptor's raw salt. It only counts a data block mismatch if the
expected digest was authenticated back to that root. `first_data_mismatch`
is a zero-based index. A failed tree block is reported separately by its
partition-relative byte offset; its descendants are skipped. Compare
`data_blocks_checked` with `data_blocks_total` to determine whether the
mismatch count covers the whole protected range. A `Truncated`, `Io`,
`Corrupt`, or `Unsupported` error is not a mismatch verdict. FEC presence is
reported from the descriptor. The verifier checks that any declared FEC
range fits inside the source and starts at or after the end of the tree. It
never reads parity bytes or uses them to correct data.

The verifier reads up to 1 MiB of data per chunk and keeps one hash block per
level per worker. Large scans can read the supplied `ByteSource` concurrently
from up to four workers on disjoint subtrees. Results and read errors are
selected in partition traversal order rather than by worker completion time.
An I/O error does not cancel other workers: all launched workers are joined
before the call returns, and a blocking read can delay it. RustCrypto `sha2`
provides portable SHA-256, with hardware dispatch where supported by its
default backend and no C or external assembly build dependencies.

**API compatibility:** `VbmetaDescriptor::Hashtree` now includes `salt` and
`root_digest` alongside the existing length fields. Callers constructing the
variant must populate both byte vectors. Callers matching only selected
fields can use `..` as shown above.

### Follow vbmeta chains and compare whole-image hashes

Use `verify_vbmeta_hashes` with a named root partition and a list of
explicitly bound, read-only partition sources. The example accepts raw or
Android sparse images. It opens every image read-only and never writes to it.

**Manual Pixel factory-image acceptance.** This needs an official Pixel
factory image that you have already obtained; the repository contains no
fixture and no downloader, and nothing here records a Pixel result.

1. Compare the SHA-256 of the archive with the checksum Google lists for that
   exact build, and stop if they differ:
   `shasum -a 256 /downloads/<factory-image>.zip` (or `sha256sum`).
2. Extract the archive into a new, empty directory. If it contains a nested
   `image-*.zip`, extract that into a second new, empty directory. Use the
   extracted `*.img` files as the images below. Do not run scripts from the
   archive, and do not flash or modify any image.
3. From `sutram-part`, run the starting command (the root is `vbmeta`; each
   `NAME=IMAGE` binds a descriptor's partition name to a file):

   ```sh
   cargo run --release --example verify_vbmeta_hashes -- vbmeta \
     vbmeta=/images/vbmeta.img boot=/images/boot.img dtbo=/images/dtbo.img
   ```

4. Decide whether more bindings are needed. This set is a starting point, not
   a complete list for every build. The example does not search for
   partitions, so a descriptor that names an unbound partition ends the run
   with exit status `2` and `cannot complete vbmeta hash comparison: not found:
   <name>`. Add exactly that name (`NAME=/images/<file>.img`, e.g.
   `vendor_boot=...` or a chained partition's own vbmeta image such as
   `vbmeta_system=...`) and rerun. If the exact partition image is missing,
   the acceptance run cannot complete; do not substitute another file.
5. For an image set or capture whose partitions have physical `_a`/`_b`
   names, add `--slot=a` or `--slot=b` and give the root's exact name (e.g.
   `vbmeta_a`). The `not found` name then includes the suffix, and the binding
   must use that suffixed name (e.g. `boot_a=/images/boot.img`). Files named
   without suffixes in a factory archive can be bound to suffixed names this
   way. Do not use `--slot` for unsuffixed names.

Use exact names. Descriptors that set `DO_NOT_USE_AB` still use their
unsuffixed name. The root and explicit bindings must be nonempty; partition
names in descriptors and bindings are limited to 31 UTF-8 bytes, including any
selected slot suffix. An unnamed hash applies only to its own footer-bearing
partition image. A supplied binding that is neither a visited vbmeta node nor a
whole-image hash target is listed separately on stderr; it is not verified and
does not change the exit status.

The example lists the visited vbmeta offsets and depths, prints `Match`
or `Mismatch` for each whole-image hash, and reports how many hashtree
descriptors it skipped. Exit status is `0` if at least one hash
was compared, all comparisons matched, and no unknown descriptor tags were
seen. Skipped hashtrees do not affect this hash-only result. Exit status is `1`
for a completed check that did not meet those conditions, and `2`
for an error that prevented completion, such as an unreadable partition,
malformed metadata, or a digest stored only on the device. The verifier reads
exactly the number of image bytes protected by each descriptor, using salted
SHA-256 or SHA-512. It does not write to the sources.

**Manual acceptance criteria.** Accept the run only if all of these hold:
exit status is `0`; a `Match` line is printed for both `boot` and `dtbo`
(using their resolved names, such as `boot_a` and `dtbo_a` for slotted
partitions); every printed whole-image hash line is `Match`; and no
`unrecognized descriptors not checked` warning appears. A `Match` for some
other hash does not substitute for either. Any `Mismatch` line or exit status `1` is a failed check, and exit
status `2` means the check did not complete (for example a missing binding).
A skipped-hashtree count above zero does not affect the exit status and is not
verification: those hashtrees are not checked here (see `verify_verity`).

**`Match` is a consistency finding, not an authenticated-boot verdict.**
The chain check compares a child's embedded public key bytes with the parent
descriptor's delegated key bytes; it does not validate signatures, the device
root of trust, rollback indices, boot policy, or hashtrees. Use `verify_verity`
separately for supported hashtrees. The walk visits at most eight chain edges
from the root, 64 vbmeta nodes, and 32 MiB of metadata. It rejects duplicate
named bindings, duplicate resolved hash or chain targets, cycles, and invalid
footer ranges. The existing parse and probe APIs remain available for lenient
inspection without a verification verdict. If a framed hash or chain descriptor
has a malformed payload, those APIs emit a warning and retain it as `Unknown`;
the verifier rejects it.

`VbmetaDescriptor::Hash` now exposes `salt` and `digest`, and `ChainPartition`
exposes `public_key`, in addition to the existing length fields. Use `..` in
patterns that do not need the added fields.

### Reproduce the avbtool vector and performance check

The independent vector in `tests/verity.rs` is a compact reconstruction of
AOSP `avbtool.py` from `android-15.0.0_r1` (commit
`25a14f7e3e6493a7f1a42aa9f78209d4dbe848e9`): 128 zero data blocks, one data
block of `bytes(range(256)) * 16`, the three 4 KiB tree blocks, and the exact
512-byte vbmeta blob. To regenerate it in an empty scratch directory:

```sh
python3 -I -c 'with open("system.img", "xb") as f: f.seek(128 * 4096); f.write(bytes(range(256)) * 16)'
python3 -I /path/to/avbtool.py add_hashtree_footer --image system.img \
  --partition_size 1048576 --partition_name system --algorithm NONE \
  --hash_algorithm sha256 --salt 123400fe --do_not_generate_fec \
  --internal_release_string fss244-vector
python3 -I /path/to/avbtool.py info_image --image system.img
```

For a timing and maximum-RSS run, build the read-only example from this crate:

```sh
cargo build --release --example verify_verity
```

Then, in an empty scratch directory on a filesystem supporting sparse files,
generate the data, tree, and separate vbmeta, and time the built executable
without Cargo or image generation in the measurement:

```sh
for gib in 1 4; do
  python3 -I -c 'import sys; open(sys.argv[1], "xb").truncate(int(sys.argv[2]) << 30)' "$gib.img" "$gib"
  python3 -I /path/to/avbtool.py add_hashtree_footer --image "$gib.img" \
    --partition_size "$(((gib + 1) * 1024 * 1024 * 1024))" \
    --partition_name system --algorithm NONE --hash_algorithm sha256 \
    --salt 123400fe --do_not_generate_fec --do_not_append_vbmeta_image \
    --output_vbmeta_image "$gib.vbmeta"
  /usr/bin/time -l /path/to/target/release/examples/verify_verity "$gib.img" "$gib.vbmeta"
done
```

On Linux, use `/usr/bin/time -v` instead of `-l`. The example prints
throughput over protected bytes in decimal MB/s. This measures verification on
synthetic, mostly sparse input, not the transfer speed of a physical device.

## Recovery semantics

This layer doesn't undelete files, but it preserves the truth:

- Checksum failures are surfaced as warnings (`LP slot N: tables SHA-256
  mismatch`) while parsing continues — a tampered table is still read.
- Extents pointing at other physical block devices (multi-LUN supers) are
  mapped as zero-filled holes and flagged `meta["external_extents"]` —
  never silently mapped to wrong bytes.
- A super image whose geometry is intact but whose metadata slots are all
  unreadable still reports `container: Super` with a warning, rather than
  degrading to `Raw` and hiding the classification.
- `container` reports the **outermost** layer: a sparse-wrapped
  `super.img` reports `Sparse` (partitions still come from the decoded
  inner image; `warnings` describe the nesting).

## Known limitations

- Sparse `image_checksum` (CRC32) is reported, not verified — the CRC
  chunks are skipped by `SparseFile`.
- The dm-verity checker does not validate vbmeta signatures, public keys,
  rollback indexes, boot flags, or whole-image hash descriptors. It does not
  support other dm-verity versions, non-SHA-256 hashtrees, omitted multi-block
  trees, or root digests stored persistently on the device.
- LP extents on non-zero block-device indices (multi-LUN devices) cannot
  be resolved from a single super image — flagged, mapped as holes.
- FBE/FDE content is flagged, never decrypted; the `metadata` partition's
  keyblobs are files inside an ext4 filesystem, below this layer's reach.
- MBR-only tables yield `ContainerKind::Mbr` (with an
  "unusual — GPT expected" warning) rather than `Raw`, so a report never
  claims "no partition layer" for a table that produced partitions —
  but no MBR-specific attributes (boot flags, CHS) are surfaced.
- Partition role classification is heuristic — OEM-specific names fall to
  `PartitionRole::Other`.

## License

Dual-licensed under MIT or Apache-2.0, at your option. See `LICENSE-MIT`
and `LICENSE-APACHE`.
