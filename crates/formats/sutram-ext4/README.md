# sutram-ext4

ext2/3/4 forensic filesystem parser for the SUTRAM-FS contract
(`sutram-fs` traits over `sutram-io` sources, `sutram-magic` verdicts).

Part of the SUTRAM-FS project — see `CONVENTIONS.md` at the repository root
for the contract every crate follows.

## What this filesystem is

ext4 is the default Linux filesystem family (ext2 → ext3 → ext4 evolved
the same on-disk structures). Space is divided into **block groups**, each
with a block bitmap, an inode bitmap, and an inode table; the superblock
lives at offset `0x400` with backups in sparse groups. Files map logical
blocks to physical blocks either through an **extent tree** (ext4) or the
legacy **direct/single/double/triple-indirect** map (ext2/3). Directories
are linear lists of `ext4_dir_entry_2` records (optionally HTree-indexed);
journalling lives in a separate jbd2 stream inside inode 8.

Deletion is forensically rich: dirents are merged into the previous
entry's `rec_len` (name bytes survive as *slack*), inode bitmap bits are
cleared but inode bodies — including the extent tree root inside
`i_block` — often survive until reuse, and `i_dtime` records deletion time.

## Forensic features

- **Superblock + GDT** — validation firmer than `detect()`, all feature
  flags surfaced (`extents`, `64bit`, `flex_bg`, `metadata_csum`,
  `encrypt`, `casefold`, `inline_data`, `bigalloc`, `has_journal`, …) in
  `FsInfo.meta`, backup-superblock group enumeration (sparse_super aware).
- **Block maps** — extent trees of any depth (cycle-guarded,
  `MAX_EXTENT_NODES` cap) plus the full ext2/3 indirect fallback; inline
  data (`EXT4_INLINE_DATA_FL`, in-inode portion) and fast/slow symlinks
  (`meta["symlink_target"]`).
- **Deleted-name carving** — every live dirent's `rec_len` slack is scanned
  at 4-byte alignment for surviving deleted dirents
  (`meta["carved_dirent"]`); entries whose `inode` field was zeroed on
  delete still recover the *name* (`meta["inode_cleared"]`).
- **Deleted-inode scan** — unallocated inode slots that still carry a mode
  plus extents/`i_dtime` are emitted under `/$ORPHANED/ino_<n>`; allocated
  but unreferenced inodes (incl. the journal inode 8 and the
  `s_last_orphan` chain via `i_dtime` links) are emitted as orphans with
  `meta["orphan"]` / `meta["orphan_list"]` / `meta["journal"]`.
- **Shared blocks** — `FsInfo.meta["rocompat_shared_blocks"]` reports
  `RO_COMPAT_SHARED_BLOCKS` (`0x4000`). On flagged volumes,
  `meta["shared_ranges"]` (comma-separated `0x<offset>:<length>` byte
  ranges) describes current physical overlap corroborated for two distinct
  regular-file inodes with verified directory paths. Hardlink aliases are
  not independent owners. The bounded evidence pass requires a clean,
  supported legacy CRC16 group-descriptor layout with initialized bitmaps
  whose free counts agree, and accounts for allocated inode and block roles
  before annotating any entry. It is a consistency check, not an authenticated
  bitmap or verification of file contents. Modern CRC32C layouts, journals,
  resize inodes and unsupported mappings or namespace forms get no sharing
  annotations. This does not disable ordinary listing and reads of live
  files on those layouts. The unflagged walk does not gain an overlap error.
- **Recovery assessment** — the surviving map, block bitmap and live
  ownership distinguish recoverable data, reallocation, and uncertainty.
  `allocated_ranges` lists the bytes offered by `read_file`.
- **Timestamps** — `mtime`/`atime`/`ctime` plus the ext4 `i_*_extra`
  nanosecond fields (30-bit ns + 2-bit epoch extension → 1 ns granularity),
  `i_crtime` birth time, and `i_dtime` deletion time; `FsTimestamp`
  carries `raw_value`/`raw_encoding`/`granularity`, unset fields are
  `value: None` — never fabricated.
- **xattrs** — in-inode body region and `i_file_acl` block names listed in
  `meta["xattrs"]` (SELinux, ACLs, `user.*`, `trusted.*`).
- **jbd2 journal forensics** — inode 8's log is parsed as evidence:
  the big-endian superblock plus descriptor, commit and revocation
  blocks. `Ext4Fs::journal_events()` streams typed `JournalEvent`s
  (transaction id, target fs block, tag flags); `journal_entries()`
  emits them as `/$JOURNAL/tx_<id>/…` pseudo-entries whose
  `allocated_ranges` read back each journaled copy — a snapshot of an
  inode-table block, bitmap, or freed data block as it was when the
  transaction committed (`jbd2_prior_metadata_copies` counts these).
  `FsInfo.meta` summarises the log (`jbd2_needs_replay`,
  `jbd2_descriptor_blocks`, `jbd2_revoked_blocks`, `jbd2_transactions`, …).
  The journal inode itself is also emitted as an orphan artefact.
- **Hardlinks** — `links_count` > 1 aliases get `meta["hardlink_of"]`
  pointing at the first-seen path.
- **Provenance** — `disk_offset` is the dirent (live/carved) or inode
  offset; `meta["inode_offset"]` gives the inode; `allocated_ranges` are
  absolute byte extents; file-tail slack via `slack_offset`/`slack_len`.
- **Streaming + lenient** — `walk()` buffers one directory (capped) or one
  bitmap block at a time; corruption yields `Err(FsError)` records and the
  walk continues; `MountOptions::strict` aborts on the first error.
- **Carving** — `unallocated_ranges()` enumerates free-block byte ranges
  from the bitmaps; `carve_region()` probes at block alignment.

## Usage

```rust,no_run
use std::sync::Arc;
use sutram_ext4::Ext4Parser;
use sutram_fs::{FsParser, DetectConfidence, FsEntryStatus};
use sutram_io::{ByteSource, FileSource};

let src = Arc::new(FileSource::open("disk.raw")?) as Arc<dyn ByteSource>;
if Ext4Parser.detect(src.as_ref()) >= DetectConfidence::Medium {
    let fs = Ext4Parser.mount(src)?;
    println!("{} {:?}", fs.info().fs_type, fs.info().meta.get("jbd2_needs_replay"));
    for item in fs.walk() {
        match item {
            Ok(e) => println!("{}\t{} B\t{:?}", e.path, e.size, e.status),
            Err(e) => eprintln!("corruption: {e}"),
        }
    }
}
# Ok::<(), sutram_fs::FsError>(())
```

## Deleted / recovery semantics

On volumes without the shared-blocks flag, recovery assessment compares
the surviving block map with two present-day observations: the **block
bitmap** and the **live-claim map** built at mount.

- `Intact` — every logical block `0..ceil(size/block_size)` maps to a
  block that is free in the bitmap and unclaimed by live files.
- `PartiallyOverwritten{recovered_bytes,total_bytes}` — some blocks
  survive; `allocated_ranges` lists exactly the surviving extents and
  `read_file` yields only those bytes. Reallocated blocks are named in
  `recovery_note_<n>` (`"block 45 reallocated to /newfile.bin"`).
- `Unrecoverable` — no surviving extent maps to recoverable data (all
  reallocated, `i_block` zeroed, or the inode slot wiped); metadata-only
  entries (carved dirents with cleared/reused inodes) land here too.
- `Unknown` — the block map could not be parsed, bitmap reads failed, or
  the available evidence does not establish survival.

On a volume with the shared-blocks flag, a deleted entry from a free inode
slot is reported as `Unknown` with no readable bytes, including inline data.
A dirent pointing to a known-free or allocation-unverified inode can still
be listed, but does not expose file data or a symlink target. A bitmap set bit
is not enough to offer bytes from an unreferenced orphan. Neither a currently
free block nor corroborated current sharing verifies historical content, and
a current owner's birth time does not date a block write. Journal copies
remain independently sourced records; reads use their recorded ranges, not
the target inode's present-day map.

`Intact` is an assessment, not a byte-for-byte verification against an
older copy. An overwrite in place without reallocation cannot be detected
from this metadata. The ownership index covers file data up to `i_size`
and directory maps in the live tree, not file preallocation past EOF or
unreferenced inodes. It is not a full consistency checker.

## Opt-in validation with a real AOSP system image

Use an AOSP ext4 `system.img` known to have been built with duplicate-block
sharing. The bundled Android SDK `mke2fs` does not create shared extents;
setting the flag alone is not a valid real-image substitute. The automated
`shared_blocks_feature` test uses a byte-built fixture and does not replace
this check. No image built from an exact, identified AOSP build was
available for this change; that gap remains open. The procedure below is
the AOSP-image check and is unchanged.

### Recorded production result (Pixel factory image)

One production image was checked with the steps below, read-only, as a
prior baseline. It predates the final hardened validation rules and does not
show that those gates pass. It is a vendor factory image, not an exact AOSP
build, so it does not close the gap above.

- Build: `google/redfin/redfin:11/RD1A.200810.020/6792687:user/release-keys`
- Public factory zip SHA-256:
  `c3ea1715c2f96254cc279b4602f967a57fc2a94bb464d296445b9928eec0e974`
- Sparse `system.img` SHA-256:
  `54bfc6ecdb0a05fc7e8073d641cc58170c592fbd77d606a802337238383f274f`
- Raw copy SHA-256, identical before and after the read-only checks:
  `f99d338a22b7a64a790b6f3fc6b418852b6453d67aeef59c0731b5bc7346ab43`
- `dumpe2fs` 1.47.4 reported the `shared_blocks` feature and a 4096-byte
  block size.
- `sutramfs info RAW -t ext4` (plain text) printed
  `meta.rocompat_shared_blocks: true`.
- `sutramfs ls RAW -t ext4 -o json` produced 2610 lines, 575 of them with
  `shared_ranges`, and nothing on stderr.
- `/system/framework/oat/arm/com.android.mediadrm.signer.vdex` and
  `/system/framework/oat/arm64/com.android.mediadrm.signer.vdex` are
  distinct inodes (1281 and 1344) that share block 132444 per read-only
  `debugfs stat`. `sutramfs cat` output for each matched `debugfs dump`
  byte-for-byte (76 bytes each).

This is a read-only listing and read check. The image was not mounted.

1. Record the build identifier and SHA-256 of the input. If `file` identifies
   Android sparse format, use AOSP `simg2img` to make a separate raw copy:
   `simg2img "$system_img" "$raw"`. If the input is already raw ext4, set
   `raw` to that file. Do not mount, repair, or write to the input.
2. Run `dumpe2fs -h "$raw"` and confirm `Filesystem features` includes
   `shared_blocks`. If it does not, stop: the image is not a qualifying sample.
3. Build `sutramfs` from the repository's `apps/sutram-cli/Cargo.toml`. Run
   `sutramfs info "$raw" -t ext4` and verify
   `meta.rocompat_shared_blocks: true`. Run
   `sutramfs ls "$raw" -t ext4 -o json > walk.jsonl 2> walk.err` and find
   two records with distinct `entry_id` values whose `meta.shared_ranges`
   intersect. `jq -c 'select(.meta.shared_ranges) | {path, entry_id, shared: .meta.shared_ranges}' walk.jsonl`
   lists the candidates. Check `walk.err` for overlap errors affecting them.
4. For each of the two paths, use read-only `debugfs -R "stat $path" "$raw"`
   to confirm the distinct inodes and common physical block(s). Compare
   `sutramfs cat "$raw" "$path" -t ext4 > sutram.bin` with the independent
   `debugfs -R "dump $path reference.bin" "$raw"` output using
   `cmp sutram.bin reference.bin`. Repeat for the other path. A production
   read-only image may carry no deleted mappings; use the synthetic test for
   deterministic recovery, flag-cleared, and reuse cases.

## Known limitations

- **Checksums verified** — `metadata_csum` crc32c is checked on the
  superblock (`FsInfo.meta["sb_csum"]`), every group descriptor
  (`gdt_csum_bad` count) and every inode read (`inode_csum_bad` count;
  per-entry `meta["inode_csum"]="bad"`). Mismatches are tamper/torn-write
  evidence — reported, never fatal. Journal block checksums
  (`csum_v2`/`csum_v3`) are still not verified.
- **jbd2 transaction replay is not implemented** — the journal is parsed
  as evidence (descriptor/commit/revoke blocks, per-tag journaled copies)
  but never applied to live filesystem state: a journaled inode table or
  dirent block is surfaced via `journal_events()`/`journal_entries()` for
  the examiner to interpret, not folded back into the walk. Journal
  checksums are not verified; fast-commit (TLV) blocks are surfaced as
  `JournalEventKind::FastCommit` without decoding their log entries; the
  `FsInfo.meta` summary scan is capped at 65536 journal blocks (the typed
  stream itself is unbounded).
- **HTree directories are parsed linearly** — hash-indexed directories
  still store dirents linearly inside leaf blocks, so results are correct,
  just not accelerated; `dx_node` interior blocks are skipped. Deleted
  names *inside* `dx` index blocks are not carved.
- **Inline data** — only the in-inode `i_block` payload is read; the
  `system.data` xattr spillover region is not appended (the xattr itself is
  listed, so the presence is visible).
- **Encrypted (fscrypt) / casefold volumes** — flags are surfaced
  (`meta["encrypted"]`); ciphertext bytes are returned as stored, names are
  reported raw.
- **`bigalloc`** is detected but cluster-vs-block accounting is
  approximated at block granularity.
- Deleted *directories* are emitted as artefacts but their stale dirent
  blocks are not re-walked for children.
- Backup superblocks are enumerated, not validated or used for repair.

## License

Dual-licensed under MIT or Apache-2.0, at your option. See `LICENSE-MIT`
and `LICENSE-APACHE`.
