# Differential testing: SUTRAM-FS vs reference tools

This directory compares what `sutramfs` reports for a disk image against
independent forensic tools — currently **The Sleuth Kit (TSK)** — and triages
every difference. The output is meant to back a publishable accuracy claim,
so the harness counts everything it compares and does not hide differences.
Anything it cannot explain is reported as `unclassified`.

```
differential/
├── run.py                 entry point (Python 3.9+, stdlib only)
├── images.json            image manifest (fs type, id mode, TSK flags, …)
├── make_ext4.py           builds images/ext4-gen.img deterministically
├── harness/
│   ├── common.py          Record type, subprocess/hash helpers, TZ=UTC env
│   ├── sutram.py          system under test: `sutramfs ls -o json` + hashwalk
│   ├── reference.py       reference adapters: Tsk, Plaso (stub), REGISTRY
│   ├── compare.py         matcher, differ, metrics, timestamp tolerances
│   ├── classify.py        rule-based triage of each diff
│   ├── diagnoses.py       hand-written source diagnoses for suspected bugs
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
python3 differential/run.py --build          # first time: builds sutram-cli + both helpers
python3 differential/run.py                  # all images in images.json (+ any unlisted file in images/)
python3 differential/run.py --only hfs.dd    # one image
python3 differential/run.py --no-hash        # metadata only (no icat / read_file hashing)
python3 differential/make_ext4.py            # (re)generate images/ext4-gen.img (needs mke2fs with -d)
```

A full run over the six bundled images takes about 5 seconds.

### What a run does, per image

1. Hash the image (SHA-256), then sample it for all-zero content.
2. **CLI smoke test**: run `sutramfs detect` once with an absolute path and once
   with a bare relative filename. If only the relative call fails, that is a diff.
3. **Container check** (EWF only): SHA-256 of the decoded stream from
   `sutram-decode raw`, TSK `img_cat`, and the raw twin image must all match.
4. **sutram**: `sutramfs ls <img> -o json` (records), `sutramfs info` (volume),
   then `sutram-hashwalk` (one walk, SHA-256 of each file's `read_file` bytes).
   The hashwalk output is joined to the `ls` output by walk position, and each
   join is checked by path.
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
| content | SHA-256. Live files: always compared. Deleted files: compared only when sutram claims `deleted:intact`. Otherwise sutram deliberately returns fewer bytes than TSK's contiguity-assuming `icat -r`, so the two hashes would not mean anything |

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

### Classic AFF conversion check

SUTRAM-FS does not read classic AFF (AFFLIB v3) images. The supported path is
conversion to raw (see `docs/assessments/classic-aff.md`).
`aff_check.py` verifies that path against a pinned AFFLIB and TSK build:

```sh
python3 differential/aff_check.py differential/images/fat32.dd \
    --sutramfs /path/to/sutramfs
```

Use the path to the CLI binary actually built, including the configured target
directory and profile. For example, with `CARGO_TARGET_DIR=/tmp/sutram-target`
and a debug build, use `/tmp/sutram-target/debug/sutramfs`.

For the supplied fixture, it builds AFF (zlib), AFF (LZMA) and AFD variants
and checks that `affconvert -r` and `affcat` reproduce the source SHA-256, that `affverify`
accepts the stored hashes, and that TSK on the AFF and SUTRAM-FS on the
converted raw produce the same listings as on the source. It also removes one
page and records how each converter handles the damage. It exits non-zero if
a check fails.

## Adding images

1. Put the file in `differential/images/`. The directory is gitignored, so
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
