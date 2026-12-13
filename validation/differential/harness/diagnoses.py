"""Hand-written source diagnoses for `sutram_bug_suspected` rules.

Written from reading the parser code after a harness run (commit a3fc6159).
Paths use the grouped layout; line numbers refer to the original diagnosis.
"""

DIAGNOSES: dict[str, dict[str, str]] = {
    "WALK_ERROR": {
        "where": "crates/formats/sutram-hfs/src/btree.rs:194-210 (`Node::parse`, offset-table loop); "
                 "test oracle crates/formats/sutram-hfs/tests/common/mod.rs:215-218 (`node()`) "
                 "and :253-255 (`header_node()`)",
        "cause": "HFS+ B-tree record offsets are stored in REVERSE order (TN1150: the offset of record 0 "
                 "is the last u16 of the node, record 1 the one before it, and the free-space offset is "
                 "nearest the records). `Node::parse` reads `table_off + i*2` for i = 0..=num_recs, i.e. "
                 "it starts at the free-space offset and walks toward record 0, so a real node gives a "
                 "descending sequence and trips the monotonicity check on the 2nd value. The synthetic "
                 "image builder in tests/common writes the table in the same (wrong) ascending order, so the "
                 "unit/integration tests agree with the parser and never caught it. Fix: read entry i from "
                 "`node_size - 2*(i+1)` (and fix the test builders the same way).",
        "evidence": "Catalog node 1 of hfs.dd: num_recs=20, reading u16s backwards from the node end gives "
                    "the monotonic sequence 14,124,156,...,2444,2494; sutram's forward read starts at "
                    "2494 then 2444 → 'non-monotonic record offset 2444'. Same for the attributes B-tree "
                    "(offset 326).",
        "impact": "Read forward, any spec-conformant node with >= 1 record yields a descending sequence, "
                  "so this should hit every real HFS+ volume (confirmed on hfs.dd: only `/` is listed, "
                  "0/9 entries vs TSK). `Node::parse` is also used by btree.rs:145, fs.rs:449 and "
                  "walk.rs:502/668, which includes the leaf/dead-node scan that `remnants -t hfs` consumes.",
    },
    "SUTRAM_WALK_ABORTED": {
        "where": "consequence of WALK_ERROR above (crates/formats/sutram-hfs/src/btree.rs:197)",
        "cause": "Entries TSK lists that sutram never reached because the catalog B-tree walk failed.",
    },
    "TS_DECODE_NULL": {
        "where": "crates/formats/sutram-exfat/src/dirent.rs:155-163 (`exfat_ts`); "
                 "range check in crates/core/sutram-fs/src/util.rs:67",
        "cause": "The exFAT 10 ms increment field ranges 0-199 (i.e. up to 1.99 s, carrying the odd "
                 "second that the 2-second DOS time cannot encode). `exfat_ts` turns it into "
                 "`nanos = cs*10_000_000` (up to 1_990_000_000) and passes that to `util::unix_nanos`, "
                 "which rejects nanos >= 1e9 and returns None. So every create/modify time with an odd "
                 "second is silently dropped (value=null, raw preserved). The FAT parser does this "
                 "correctly (crates/formats/sutram-fat/src/dirent.rs:201-202: `sec += tenth/100; nanos = (tenth%100)*10ms`).",
        "evidence": "exfat.dd /hello.txt modified raw=0x5d3e09fab1ea → 10ms field 0xb1=177 → value null; "
                    "/.fseventsd modified 10ms field 0x5e=94 decodes fine. 18 of 24 create/modify slots null.",
        "impact": "Every exFAT create/modify timestamp whose seconds value is odd (roughly half) decodes to null; also affects "
                  "exFAT remnants (crates/formats/sutram-exfat/src/remnants.rs reuses the decoded set).",
    },
    "FAT_NT_CASE_FLAGS": {
        "where": "crates/formats/sutram-fat/src/dirent.rs:93-110 (`parse_slot` never reads byte 12) "
                 "and :117-134 (`name83`)",
        "cause": "Windows NT (and macOS, Linux vfat) store names that are all-lower-case 8.3 without an "
                 "LFN, setting dirent byte 0x0C bit 0x08 (base lower-case) / 0x10 (extension lower-case). "
                 "sutram ignores the byte, so `hello.txt` is shown as `HELLO.TXT` and every path below a "
                 "lower-case directory (`subdir/...`) is rendered upper-case too.",
        "evidence": "fat32.dd dirent for HELLO.TXT has byte12=0x18; TSK shows `hello.txt`. 8 entries "
                    "(and every descendant path) differ only by case.",
        "impact": "Cosmetic for matching, but wrong for reporting/export and for case-sensitive path "
                  "comparison with other tools; `cat <path>` with the real name fails.",
    },
    "FAT_DELETED_LFN_DROPPED": {
        "where": "crates/formats/sutram-fat/src/walk.rs:144-160 (checksum gate) and "
                 "crates/formats/sutram-fat/src/dirent.rs:88, 146 (seq taken from byte 0, then `sort_by_key(seq)`)",
        "cause": "Two compounding issues for deleted entries. (1) The LFN checksum is computed over "
                 "`raw_name`, whose first byte is now 0xE5, so it can never match the checksum stored in "
                 "the LFN slots (computed over the original first byte) → `lfn_checksum_ok=false` and the "
                 "LFN is discarded in favour of the 8.3 alias. (2) Deleted LFN slots also have byte 0 = "
                 "0xE5, so `seq = 0xE5 & 0x3F = 0x25` for every part; the sort is a no-op and parts stay in "
                 "on-disk (reverse) order, so the assembled `meta.lfn` is the LAST chunk only (\"t\" for "
                 "`._deleteme.txt`). TSK recovers the full long name. Fix direction: for deleted sets, "
                 "order parts by physical position (reverse), and verify the checksum by trying the "
                 "candidate first bytes (or require only that all slot checksums agree).",
        "evidence": "fat32.dd @0xa19a0/0xa19c0: two deleted LFN slots (checksum 0x41) before the deleted "
                    "8.3 entry `\\xe5DELET~4TXT`; sutram emits `_DELET~4.TXT` with meta lfn=\"t\".",
        "impact": "Deleted files on FAT lose their long names — the most useful attribution evidence.",
    },
    "EWF_RELATIVE_PATH": {
        "where": "crates/core/sutram-io/src/image.rs:88 (`ewf_segment_paths`)",
        "cause": "`Path::new(\"fat32.E01\").parent()` is `Some(\"\")`, not `None`, so the `unwrap_or(\".\")` "
                 "fallback never fires and `fs::read_dir(\"\")` fails with ENOENT. Any E01 passed as a bare "
                 "filename fails to open; `./fat32.E01` or an absolute path works.",
        "evidence": "`cd images && sutramfs ls fat32.E01` → 'No such file or directory'; `sutramfs ls "
                    "./fat32.E01` lists 23 entries.",
        "impact": "CLI usability bug for the most common invocation; decoding itself is correct "
                  "(sutram-decode, TSK img_cat and the raw twin all hash identically).",
    },
    "EXT4_JOURNAL_AS_DELETED": {
        "where": "crates/formats/sutram-ext4/src/walk.rs:611 (journal inode let through the reserved-inode skip) → "
                 ":422-449 (`emit_inode_artefact`, allocated branch)",
        "cause": "Allocated inodes with no directory reference are emitted under `$ORPHANED/` with "
                 "`FsEntryStatus::Deleted { Intact }` (walk.rs:449). For the journal (inode 8) emission is "
                 "deliberate (meta journal=true), but the status is wrong: it is allocated and in use. "
                 "`FsEntryStatus` has no variant for 'allocated but unlinked', so the parser picks Deleted.",
        "impact": "Inflates deleted-file counts by one per ext4 volume and marks a 4 MiB+ live system "
                  "file as recoverable deleted evidence.",
    },
    "EXT4_ALLOCATED_UNLINKED_AS_DELETED": {
        "where": "crates/formats/sutram-ext4/src/walk.rs:422-449 (`emit_inode_artefact`, allocated branch)",
        "cause": "Same code path: an inode whose bitmap bit is set (TSK istat: 'Allocated') but which no "
                 "directory references is reported as deleted:intact. Such inodes are real artefacts "
                 "worth surfacing (open-unlinked files, fsck victims), but they are not deleted; TSK does "
                 "not list them. Needs a distinct status or at least meta flag consumers can rely on "
                 "(meta.orphan=true exists, but status still says deleted).",
        "evidence": "ext4-gen.img inode 12 (131072 B, mode 0600, made by Android mke2fs -d): TSK "
                    "istat=Allocated, not in fls; sutram `/$ORPHANED/0xc` deleted:intact.",
    },
}
