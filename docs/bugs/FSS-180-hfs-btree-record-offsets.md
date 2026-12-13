# FSS-180 (ENG-002): HFS+ B-tree record offsets read in the wrong order

This change also corrects the synthetic B-tree fixture writers discussed in
FSS-179 (ENG-001).

Paths in this record, including the `5e43f1b:differential/...` evidence
reference, use the flat layout in effect when it was written. `sutram-hfs` is
now at `crates/formats/sutram-hfs`. Only the commands under Reproduce use the
current paths.

`sutram-hfs` parsed the record-offset table at the tail of every B-tree node
front to back. The table is stored back to front, so valid catalog nodes were
rejected as corrupt and the walk of a healthy HFS+ volume missed all nine
entries listed by The Sleuth Kit.

## Format

Apple [TN1150, "B-Trees"][tn1150] defines a node as a 14-byte descriptor,
records, free space, and an offset table. The table holds `numRecords + 1`
big-endian `u16` values and grows backwards from the end of the node:

- The last two bytes of the node are the offset of record 0.
- Each earlier pair is the offset of the next record.
- The pair at the lowest address is the offset of the free space that follows
  the last record.

In file order, the table is therefore descending: free-space offset first,
record 0 offset last. In logical order (record 0, 1, ..., free space) the
offsets rise monotonically.

## Cause

`Node::parse` in `sutram-hfs/src/btree.rs` started at `node_size - table_len`
and read `i = 0..=num_recs` upward. That visited the free-space offset first
and record 0 last. For a non-empty node, the second entry read was the last
record's offset. The `o < prev` check fired when that offset was lower than
the free-space offset. The test fixtures (`sutram-hfs/tests/common/mod.rs`)
wrote the table front to back as well, so they passed against the same wrong
layout.

## Fix

- `Node::parse` iterates the table with `rchunks_exact(2)`, so entry `i` is
  record `i` and the last entry is the free-space offset.
- The size check is now `table_len > node_size - 14`, so the table cannot reach
  into the descriptor.
- An offset beyond the start of the table now fails with a separate message
  ("extends into or beyond offset table"). An offset below the previous one
  still fails as "non-monotonic record offset".
- The `node` and `header_node` fixture builders write the table with
  `rchunks_exact_mut(2)`.
- `node_reads_reverse_catalog_offsets` in `sutram-hfs/src/tests.rs` builds a node
  from literal bytes, independent of the builders. Its tail is
  `[0,56, 0,34, 0,14]`, which must give record 0 at 14, record 1 at 34 and free
  space at 56.

## Evidence

The same image, `hfs.dd` (64 MiB, SHA-256
`665d4edc2f4846a0b0d2cef6c62629ab4ce6ce9197d5512732ae7e29c749f541`), is in both
parity reports. Both compare against The Sleuth Kit.

| | Recorded before (`5e43f1b:differential/results/hfs.dd.json`) | After the fix (local parity run, TSK 4.15.0) |
|---|---|---|
| Walk errors | 2: `node 1: non-monotonic record offset 2444` and `... 326` | 0 |
| Entries matched against TSK | 0 of 9 | 9 of 9 (7 by path, 2 by ID) |
| TSK entries missing from `sutram` | 9 | 0 |
| Live-file content hashes | none (no entries returned) | 5 of 5 equal |

The remaining differences are not parser failures:

- Two private-directory names: TSK shows `/.HFS+ Private Directory Data^` and
  `/^^^^HFS+ Private Data`; `sutram` shows `_` at those positions
  (`/.HFS+ Private Directory Data_`, `/____HFS+ Private Data`). The CNIDs match.
- Two extra `sutram` entries, both `com.apple.provenance` xattrs, on
  `/hello.txt` and `/dir1/file1.bin`. TSK does not list these.

## Limits

- The new report comes from one 64 MiB image on one run. It shows the offset
  table parses on that volume, not that every HFS+ or HFSX node is handled.
- Record offsets are checked to be non-decreasing and not exceed the start
  of the offset table. Equal offsets (empty records) are accepted. The
  free-space offset cannot point into the node descriptor, even in an empty
  node. This change does not validate record contents or key ordering.
- Deleted-entry recovery is not covered: TSK reports 0 deleted entries on this
  image.
- Timestamps agree on all compared entries (8 for m/a/c, 9 for b), but they are
  not part of this fix.
- The after-fix report was generated locally and is not checked in. The
  tracked `validation/differential/results/hfs.dd.json` is a historical baseline, not a
  measurement of the fixed parser. The local report's `sutram` version field
  is empty, so that run identifies a working tree rather than a commit.

## Reproduce

The tests use synthetic nodes and do not mount an image. From the repository
root, with Rust dependencies already cached:

```sh
cargo test --offline --manifest-path crates/formats/sutram-hfs/Cargo.toml --lib node_
cargo test --offline --manifest-path crates/formats/sutram-hfs/Cargo.toml --test forensic btree_offsets_reverse_layout -- --exact
```

The first command exercises the parser's reverse-offset and boundary checks.
The second checks the fixture writers independently of the parser. It reads
big-endian offsets directly from the end of both node types and confirms that
record zero starts at byte 14. In the original fixture writers the leaf and
header stored 156 and 248, respectively, where that first offset belonged.

[tn1150]: https://developer.apple.com/library/archive/technotes/tn/tn1150.html#BTrees
