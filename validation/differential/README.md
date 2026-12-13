# Differential testing: SUTRAM-FS vs reference tools

This directory compares what `sutramfs` reports for a disk image against
independent forensic tools — currently **The Sleuth Kit (TSK)** — and triages
every difference. The output is meant to back a publishable accuracy claim,
so the harness counts everything it compares and does not hide differences.
Anything it cannot explain is reported as `unclassified`.

```
validation/differential/
├── run.py                 entry point (Python 3.9+, stdlib only)
├── images.json            image manifest (fs type, id mode, TSK flags, …)
├── make_ext4.py           builds images/ext4-gen.img deterministically
├── make_fat_partial.py    builds a FAT16 partial-reuse image and its truth JSON
├── make_xfs_partial.py    builds a kernel-created XFS fixture and its truth JSON
├── harness/
│   ├── common.py          Record type, subprocess/hash helpers, TZ=UTC env
│   ├── sutram.py          system under test: `sutramfs ls -o json` + hashwalk
│   ├── reference.py       reference adapters: Tsk, Plaso (stub), REGISTRY
│   ├── compare.py         matcher, differ, metrics, timestamp tolerances
│   ├── classify.py        rule-based triage of each diff
│   ├── diagnoses.py       hand-written source diagnoses for suspected bugs
│   ├── fixture.py         derive truth from original block maps and final image bytes
│   ├── truth.py           score recovery provenance against fixture truth, not TSK
│   └── report.py          SUMMARY.md writer
├── tools/
│   ├── sutram-decode/     E01 → raw stream through sutram-io (container check)
│   └── sutram-hashwalk/   one-pass SHA-256 of every file via FileSystem::read_file
├── images/                test images (gitignored — large binaries)
└── results/
    ├── SUMMARY.md         headline tables + classified differences + diagnoses
    ├── <image>.json       every diff and every matched pair, per image
    └── raw/               raw tool output per image (gitignored)
```

## Running

Prerequisites: Rust (stable), Python 3.9+, and TSK (`fls`, `fsstat`, `icat`,
`istat`, `img_stat`, `img_cat`) on `PATH` (`brew install sleuthkit`). For E01
images TSK must be built with libewf. The harness checks `img_stat -i list`
and skips the TSK side for EWF if support is missing.

```sh
python3 validation/differential/run.py --build          # first time: builds sutram-cli + both helpers
python3 validation/differential/run.py                  # all images in images.json (+ any unlisted file in images/)
python3 validation/differential/run.py --only hfs.dd    # one image
python3 validation/differential/run.py --no-hash        # metadata only (no icat / read_file hashing)
python3 validation/differential/make_ext4.py            # (re)generate images/ext4-gen.img (needs mke2fs with -d)
```

The harness build puts the CLI and both helpers in this checkout's
`apps/sutram-cli/target/release/` even if Cargo is configured to build elsewhere.
TSK is not required for truth scoring; pass `--tools ''` for a truth-only run.

### What a run does, per image

1. Hash the image (SHA-256), then sample it for all-zero content.
2. **CLI smoke test**: run `sutramfs detect` once with an absolute path and once
   with a bare relative filename. If only the relative call fails, that is a diff.
3. **Container check** (EWF only): SHA-256 of the decoded stream from
   `sutram-decode raw`, TSK `img_cat`, and the raw twin image must all match.
4. **sutram**: `sutramfs ls <img> -o json` (records), `sutramfs info` (volume),
   then `sutram-hashwalk` (one walk, SHA-256 of each file's `read_file` bytes).
   The hashwalk output is joined to the `ls` output by walk position, and each
   join is checked by path, entry ID, record offset, and status. For manual
   live-only comparisons, pass `--live-only` to both commands. Hashwalk skips
   deleted rows and their file hashes, but keeps live non-file rows and the
   original walk indices. The harness still uses the unfiltered default.
5. **TSK**: `fsstat`, `fls -r -m /` (bodyfile: paths, inode, type, size,
   allocation, MACB), and `fls -r -p -l` (kept raw for humans). For every matched
   file pair it also runs `icat` (allocated files) or `icat -r` (deleted files).
   For sutram-only entries on inode filesystems it runs `istat` to get the
   allocation state as evidence.
6. **Match, diff, classify, report** (below).

### Normalization

All tools run with `TZ=UTC`. TSK's `-z UTC` flag is **not** used. On the
macOS Homebrew build (TSK 4.15.0) it made FAT times render in the host's zone
(+19800 s here) instead of UTC. Each tool's output becomes a `Record`:
path, id, type (file/dir/symlink/other/virtual), size, allocated, MACB as UTC
epoch seconds, SHA-256. Control characters in names are rendered as `^` on
both sides, the same way TSK does it (HFS+ private directories). Paths are
compared after NFC normalization and, on case-insensitive filesystems, case-folding.

### Matching

1. **By path**. Keys that occur once on each side pair directly. Ambiguous keys
   (several deleted entries with the same name) pair by identity first, then by
   matching allocation state.
2. **By identity** for whatever is still unmatched. On inode filesystems
   (ext4, HFS+) the identity is the inode number. On FAT/exFAT it is the
   directory-entry slot. TSK numbers dirents by slot. sutram reports the
   byte offset of the dirent (`disk_offset`). The constant between the two
   is calibrated from the path-matched pairs, and the harness reports how
   many pairs agree with it. This shows whether sutram's provenance offsets
   are correct. Pairs matched this way still carry a `name` diff.
3. These are excluded from both recall and precision: TSK virtual entries
   (`$MBR`, `$FAT1/2`, `$OrphanFiles`, `$ALLOC_BITMAP`, `$UPCASE_TABLE`, HFS+
   special files, `(Volume Label Entry)`) and sutram's `/` root (fls never
   lists the root).

### Comparison

| field | rule |
|---|---|
| name | exact string after normalization; diffs record whether they differ only by case |
| type, size, allocation | exact; directory size diffs are `representational` |
| timestamps | sutram value is floored to whole seconds (TSK bodyfiles are whole seconds); a diff is counted when `abs(delta)` > per-fs/per-field tolerance (`compare.TOLERANCE_S`). Exact-second agreement is counted separately. When only one side has a value, the diff gets its own `missing` marker |
| content | SHA-256. Live files: always compared. Deleted files: digests compared only when sutram claims `deleted:intact`. Otherwise sutram deliberately returns fewer bytes than TSK's contiguity-assuming `icat -r`, so the two hashes would not mean anything. If TSK could read a matched file but sutram reports an open/read error, report a content difference without comparing digests. |

### Classification

`harness/classify.py` gives every diff a category and a named rule:

- **sutram_bug_suspected**: sutram's output is probably wrong (see the
  diagnosis section in SUMMARY.md).
- **tsk_limitation**: the reference is wrong or incomplete, and the rule cites
  the evidence. Example: exFAT UTC-offset bytes, which TSK ignores.
- **representational**: both answers are defensible encodings of the same fact.
- **unclassified**: nothing explains it yet. A non-zero count here means a
  human needs to look.

Rules are kept narrow on purpose. Add a rule only when the diff record itself
holds the evidence for it.

### Historical references

`results/SUMMARY.md` and `results/*.json` are generated records. They keep the
paths and commit identifiers they were produced with. The diagnosis `Where:`
entries in `SUMMARY.md` cite source locations in the former flat layout, for
example `sutram-hfs/src/btree.rs`, now `crates/formats/sutram-hfs/src/btree.rs`.
Their line numbers describe the tree that run measured and are not re-verified
against the current sources. `harness/report.py` writes the current
`validation/differential/run.py` path when the report is regenerated.

## Classic AFF conversion check

SUTRAM-FS does not read classic AFF (AFFLIB v3) images. Convert to raw first;
see the [Classic AFF assessment](../../docs/assessments/classic-aff.md) for the
procedure and caveats. `aff_check.py` verifies the conversion against a pinned
AFFLIB and TSK build:

```sh
python3 validation/differential/aff_check.py validation/differential/images/fat32.dd \
    --sutramfs /path/to/sutramfs
```

Use the path to your built CLI, including its target directory and profile.
For example, for a debug build with `CARGO_TARGET_DIR=/tmp/sutram-target`, use
`/tmp/sutram-target/debug/sutramfs`.

For this fixture, the script builds AFF (zlib), AFF (LZMA), and AFD variants.
It verifies that `affconvert -r` and `affcat` reproduce the source SHA-256,
that `affverify` accepts the stored hashes, and that TSK on the AFF and
SUTRAM-FS on the converted raw give the same listings as on the source. It
also removes one page and records each converter's behavior on the damaged
image. It exits nonzero if a check fails.

## Recovery provenance vs ground truth

The normal comparison measures agreement with TSK, not whether either tool
recovered the right bytes. The independent truth section scores only fixture
files whose original contents and physical locations were recorded independently
of either parser. Currently those are the generated FAT16 and XFS fixtures below;
the bundled images, other files in the fixtures, and other formats have no truth
coverage. By default a completed run exits successfully even when scores fail.
Use `python3 validation/differential/run.py --fail-on-truth` to write the same reports but
exit 1 if any configured sidecar is unscored or any per-file truth check fails
or is unscored. With this flag, selecting an unknown `--only` image name or
selecting no truth fixture exits 2 without replacing existing reports. The full
fixture run currently completes and writes reports but exits 1 for the two known
recovery findings documented in [results/SUMMARY.md](results/SUMMARY.md#recovery-provenance-vs-ground-truth),
not because the harness failed to run.

### Sidecar schema, version 1

Set `truth` in the image's `images.json` entry to a sidecar path relative to
`validation/differential/`, conventionally `images/<fixture>.truth.json`. The image and
sidecar are generated together and gitignored. Sidecars are not auto-discovered
as images. Unknown top-level and per-file fields are allowed for corpus metadata.
The baseline `path`, `deleted`, `size`, and `original_sha256` fields can be used
by file-list or content-only corpora; they do not need to invent provenance.

| Field | Meaning |
|---|---|
| `version` | Integer `1`. |
| `image_sha256` | Lowercase SHA-256 of the full decoded image stream before partition selection (the raw image bytes for a single raw file). This binds truth to all source bytes, including container or split-raw segments. The harness verifies it via `sutram-decode stream`. |
| `coordinate_space` | `{"stream":"decoded","scope":"whole-image"}` or `{"stream":"decoded","scope":"partition","partition":0}` for CLI `-p 0` (indices are zero-based). All physical offsets are bytes from the start of the **mounted source**, not LBAs or compressed container offsets. For partition scope, zero is the start of that partition in the decoded stream. |
| `generation` | Optional command, tool versions and evidence used by the generator. |
| `files` | Array of expected files. Each file has the fields below. |

| File field | Meaning |
|---|---|
| `path`, `deleted` | Original absolute file path, and boolean (`false` for live). |
| `size`, `original_sha256` | Original file size in bytes and lowercase SHA-256. |
| `disk_offset` | Physical byte offset of the metadata record (dirent/inode), or `null` if unknown. |
| `original_extents` | Original physical data extent mappings, as objects with `logical_offset` (from original file start), `offset` (physical), `length` (bytes). |
| `surviving_ranges` | Extent mappings for surviving original bytes, with a lowercase `sha256` of each range's content. For live files list all known data extents. |
| `overwritten_ranges` | Original extent mappings that no longer contain the original bytes. |
| `recovery_state` | Expected `live`, `intact`, `partial`, `unrecoverable`, or `unknown`. Use `null` if not independently known; `unknown` is a checkable parser state, not absence of truth. |
| `recovered_bytes`, `recovered_sha256` | Count and SHA-256 of the expected `read_file` stream. For the dense deleted fixtures, concatenate surviving original bytes in ascending **logical** offset, with no zero-padding, substituted bytes, or slack. For a fully lost file the expected stream is empty. |

Use `null` for unestablished fields (an omitted optional field also means
unestablished). Live or known-intact files can use their original size and
hash when recovery fields are absent. `[]` means known empty, not unscored.
Surviving and overwritten spans must be disjoint, and when the original map is
known they must lie inside it with the same logical-to-physical mapping. The two generators use
dense, block-aligned test payloads; they do not establish slack, sparse,
compressed, or encrypted file semantics.

### What is scored

The scorer first matches by exact `disk_offset` so a stripped first character
on a deleted FAT short name does not affect identity. Unmatched files fall back
to normalized path (case-folding as configured), which lets a wrong offset
be detected independently of file presence. Matches are one-to-one and must
agree on allocation state unless both offset and path identify the same entry;
then a wrong allocation state is scored directly. A missing match fails entry
and other available checks, except that no stream satisfies an expected empty
recovery.

Each matched entry is checked for file kind, allocation state, size, recovery state,
claimed recoverable bytes, metadata offset, and cited data ranges. The count
claim comes from the partial status's `R/T` (including original total `T`),
size for live/intact, and zero for unrecoverable. Range scoring unions overlap
and adjacency on each side, then counts cited physical bytes outside the
surviving evidence and surviving bytes not cited. Range set agreement alone
cannot establish stream order; hashwalk independently checks the actual SHA-256
and byte count. Missing or invalid citations count as zero cited bytes; valid
zero-length citations are ignored. An intact claim fails if truth shows loss
through overwritten ranges, a partial/unrecoverable state, or a short recovered
count. An expected nonempty stream that was not returned, a `read_file` error,
a wrong digest, or a wrong byte count fails the content check. If the harness
cannot reliably join a hashwalk record to a listing, content is unscored.

No sidecar, a missing fixture, an invalid sidecar or one bound to the wrong
image/mount, disabled/unavailable hashing, or an unknown field is not a pass.
These cases are shown as unscored (with per-check reasons in JSON). A capped
hashwalk is not compared as a complete stream; if it already returned more
bytes than expected, that still proves a content failure. Truth metrics are
under `truth` in `results/<image>.json` and never feed TSK metrics.

### Generate and verify the fixtures

Run from the repository root:

```sh
python3 validation/differential/make_fat_partial.py
fsstat -f fat16 validation/differential/images/fat16-partial.img
fls -f fat16 -r validation/differential/images/fat16-partial.img
icat -f fat16 -r validation/differential/images/fat16-partial.img 4 | shasum -a 256  # intact
icat -f fat16 -r validation/differential/images/fat16-partial.img 5 | shasum -a 256  # partial
```

The byte-for-byte deterministic FAT16 image has a live control, a deleted
single-cluster intact file, and a deleted three-cluster file whose middle
cluster was reallocated to a second live file. The original deleted FAT links
are cleared. TSK validates the volume and still runs as a separate reference;
its `icat -r` output for the partial entry is not the oracle.

For XFS, use a trusted Linux Docker daemon (on Docker Desktop, enable Linux
containers). The container needs `--privileged` for loop mounts. Bind only the
fixture script directory read-only and the fixture output directory writable:

```sh
mkdir -p validation/differential/images
docker run --rm --privileged \
  --mount "type=bind,src=$PWD/validation/differential,dst=/fixture,readonly" \
  --mount "type=bind,src=$PWD/validation/differential/images,dst=/output" \
  debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
  sh -ec 'apt-get update -qq; apt-get install -y -qq --no-install-recommends xfsprogs=6.1.0-1 python3=3.11.2-1+b1; python3 /fixture/make_xfs_partial.py --output-dir /output'
```

Verified on Docker 29.4.2, Linux `6.12.76-linuxkit` (aarch64), xfsprogs 6.1.0,
e2fsprogs 1.47.0-2+b2 and Python 3.11.2. The script makes a 384 MiB sparse
image, writes a live control and target A, records their `filefrag` maps, and
preallocates an allocator-fill file (not scored). It deletes A, syncs and
unmounts, then remounts and writes the smaller live B into the freed space.
It compares each block in A's original physical extents to A's known payload
on the final unmounted image and locates the inode records with `xfs_db`. The
script will not publish a fixture if it cannot verify partial reuse by B.
Operations and payloads are deterministic, but the kernel controls allocation
and metadata timestamps: a rebuilt XFS image need not have an identical SHA-256
or physical layout. The output sidecar records the exact layout and versions
for that run. XFS is explicitly skipped by the TSK adapter. On the verified
kernel, unlink clears the inode's data fork, so this case measures surviving
physical data and a metadata-only orphan; it does not establish that XFS's
partial `read_file` branch works on a stale inode that retains its extent map.

```sh
python3 -m unittest discover -s validation/differential/tests
python3 validation/differential/run.py --build
python3 validation/differential/run.py
```

## Adding images

1. Put the file in `validation/differential/images/`. The directory is gitignored, so
   publish a download URL and SHA-256 instead of committing the image.
2. Add an entry to `images.json`:
   - `fs`: the sutram parser name.
   - `id_mode`: `inode` (ext*, HFS+, NTFS, APFS, XFS) or `dirent` (FAT, exFAT).
   - `case_insensitive`: set for FAT/exFAT/HFS+/NTFS/APFS (default
     case-insensitive) volumes.
   - `tsk_fs`: the `fls -f` value.
   - Optional: `sutram_opts` (e.g. `["-p","1"]` for a partitioned disk),
     `tsk_offset` (sector offset for `fls -o`), `container: "ewf"` +
     `raw_twin`.
   Files in `images/` that are not listed are still picked up, with defaults
   and `fs` auto-detected by sutram.
3. If the image is synthetic, record how it was built (script, OS, commands)
   so the result can be reproduced.

The bundled images are small macOS-made volumes: FAT32 (`fat32.dd` and the
same image as `fat32.E01`), exFAT, and HFS+. Each has a few live and deleted
files. **`images/ext4.img` is 32 MiB of zero bytes**, so neither tool can
parse it; the harness reports that and moves on. `ext4-gen.img` replaces it
for live-file coverage. `mke2fs -d` cannot create deleted entries, so ext4
deleted-file recall needs an image made on a Linux kernel.

## Adding a reference tool (e.g. plaso)

1. Subclass `ReferenceTool` in `harness/reference.py` and implement:
   - `available()`
   - `version()`
   - `collect(image, cfg, workdir)`, which returns
     `{"records": [Record], "errors": [...], "volume": {...}, "raw": {...}}`
   - optionally `hash_record()`
2. Declare `capabilities`. For example plaso has no allocation flag and no
   content, so it would declare `{"paths","ids","times:usec"}`.
3. Register it in `REGISTRY` and run with `--tools tsk,plaso`. Results are
   stored per tool under `references.<tool>` in `<image>.json`.

`Plaso` is already registered as a stub. Its docstring gives the intended
mapping: `log2timeline.py --parsers filestat` → `psort.py -o json_line` →
group `fs:stat` events by (filename, inode) → MACB from `timestamp_desc`.
plaso reaches most filesystems through dfVFS/pytsk3, so it is **not an
independent oracle from TSK** for FAT/ext/HFS+/NTFS. It is more useful for
APFS (libfsapfs) and as a timeline-level cross-check. The comparator and
`report.py` currently put TSK in the headline table. A second reference should
get its own column group (the comparator is tool-agnostic; only the report
hard-codes `tsk`).

Other candidates worth adding as references:

- **libyal tools** (`fsntfsinfo`, `fsextinfo`, `fsapfsinfo`, `fshfsinfo`):
  independent implementations from TSK.
- **Linux kernel ground truth**: loop-mount read-only, then `find -printf` and
  `sha256sum`. This is the strongest oracle for live files, but covers live
  files only.
- **debugfs** (ext*) and **ntfs-3g `ntfsinfo`**.

## Toward a publishable validation report

Five bundled images with about 20 files each catch bugs (they found several,
see SUMMARY.md), but they are not enough for a published accuracy number.
Recommended corpus, all public and citable:

- **NIST CFReDS** (cfreds.nist.gov). Use the *Deleted File Recovery* (DFR)
  and *File Carving* series, which cover FAT/NTFS/ext with documented ground
  truth, and the *Hacking Case* / *Data Leakage Case* images (NTFS, E01) for
  realistic volumes. These images come with ground-truth file lists,
  so tool-vs-truth can be scored, not only tool-vs-tool.
- **DFTT (Digital Forensics Tool Testing, Brian Carrier)**: small targeted
  images (FAT/NTFS/ext keyword search, deleted files, unicode names, ext3
  journal). They were made to exercise TSK edge cases, so a diff against TSK
  there is very informative.
- **Digital Corpora** (digitalcorpora.org): M57-Patents, the 2009-M57 /
  Nitroba scenario disk images, and the `nps-*` test images.
- **Filesystem-specific**: the `dfvfs` and `libyal` project test-data
  directories (tiny exFAT/HFS+/APFS/XFS/ext images with known content), the
  sleuthkit `tests/` data, and the Linux `xfstests` / `e2fsprogs` `tests/`
  images (corrupt/edge-case ext images).
- **Generated matrix**: script volume creation on the native OS for each
  filesystem × {live, deleted, deleted+overwritten, unicode, long names,
  sparse, hard links, ADS/xattrs}. Record the ground truth at creation time.
  This is the only way to get exact ground truth for deleted-entry recall.

For the report, publish:

- the image SHA-256 list
- tool versions (`results/*.json` → `tool_versions`)
- the per-image metric table
- the share of diffs in each category, with `unclassified` driven to 0 by
  rules backed by evidence
- for each `sutram_bug_suspected` rule, the issue/commit that fixed it and a
  re-run showing it gone
