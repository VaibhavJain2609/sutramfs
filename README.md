# SUTRAM-FS

SUTRAM-FS is a set of open-source Rust crates that read disk images for
digital forensics, plus the applications built on them: a command-line tool, a
loopback gRPC daemon, a desktop app and a C library. It parses filesystems,
containers and partition layouts and reports what is there, including deleted
and orphaned entries, without writing to the evidence.

Crates are dual licensed MIT OR Apache-2.0 and can be used on their own.

## Contents

- [What it is, and what it is not](#what-it-is-and-what-it-is-not)
- [Intended workflows](#intended-workflows)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [Capability and evidence status](#capability-and-evidence-status)
- [Repository layout](#repository-layout) and [Build model](#build-model)
- [Testing and validation](#testing-and-validation)
- [Report schemas](#report-schemas)
- [Releases](#releases)
- [Adding a crate](#adding-a-crate)
- [Contributing](#contributing) and [License](#license)

## What it is, and what it is not

Parsers follow the contract in [CONVENTIONS.md](CONVENTIONS.md):

- **Read-only.** Sources are opened for reading. Journals are parsed as
  evidence and never replayed.
- **Bounded parsing.** Readers use checked offsets, bounded reads and limits
  on metadata traversal. Limits vary by parser and operation.
- **Explicit error handling.** Parsers are designed to report malformed or
  unsupported input rather than panic. Lenient mode (the default) can return
  partial results with warnings; supported commands offer `--strict` to stop
  on parser errors.
- **Provenance.** Where available, results preserve source offsets, raw
  timestamps, recovery state and extension-versus-content (magic) verdicts.

Limits you should know before relying on it:

- It is a parser and reporting toolkit. It does not decrypt data, recover keys
  or authenticate signatures. Where it checks an integrity value (a checksum or
  hash), the capability tables say which one.
- Recovery results are evidence to review, not proof. A deleted entry that is
  marked recoverable may be partly overwritten; the entry says what was checked.
- Test evidence is mostly synthetic images built in code. A smaller set of
  images is compared against The Sleuth Kit (see
  [Testing and validation](#testing-and-validation)). Where a format has no
  real-image comparison the table says so.
- Not every feature is available on every surface or every operating system.
  The CLI, daemon, desktop app and C ABI register different sets of parsers;
  see the tables and the notes under each quick start.
- Historical benchmark results do not establish current performance or parity
  with another product. Validate the tool on representative samples before
  relying on it for casework.

## Intended workflows

The tools are meant for examining an acquired copy of storage, not a live
device. Work from a verified copy and keep the original untouched.

1. **Triage an image.** `detect`, `parts` and `info` report which parsers
   recognize the image, its MBR or GPT partitions, and a volume summary.
2. **List entries and build timelines.** `ls` walks live, deleted and orphaned
   entries with provenance, and can emit JSON Lines, CSV or a mactime bodyfile
   for downstream timeline tools.
3. **Review deleted material.** `ls -d` lists deleted or recoverable entries.
   `cat` reads the recoverable bytes of one entry to standard output.
4. **Search unallocated space.** `carve` scans a byte range, or the
   filesystem's unallocated ranges, for file signatures. `remnants` and
   `rebuild` look for orphaned records on selected filesystems and propose a
   restore plan; treat their output as leads.
5. **Inspect Android layouts.** `android` reports sparse, `super.img`, vbmeta
   and userdata-encryption observations (see the notes under
   [Containers and partitions](#containers-and-partitions)).
6. **Integrate.** The daemon exposes the same parsers over gRPC for a local
   client, the C ABI embeds them in other programs, and the crates can be used
   directly from Rust. The desktop app is a graphical front end over the
   daemon.

## Prerequisites

| For | You need |
|---|---|
| Crates, CLI, daemon, C ABI | A Rust toolchain, practically 1.87 or newer. The manifests declare `rust-version = "1.85"`; see the note below. |
| Daemon and desktop app | `protoc` (the daemon's build script and the desktop shell compile the proto). |
| Desktop app | Node 24 or newer (CI uses Node 24) and the Tauri v2 system libraries for your OS. See the Develop section of [apps/desktop/src-tauri/README.md](apps/desktop/src-tauri/README.md#develop). |
| Repository checks and the quick-start fixture | Python 3.11 or newer (`ci/check-crates.sh` requires 3.11 for `tomllib`). |
| Quick-start fixture | `mke2fs` from e2fsprogs 1.43 or newer. On macOS Homebrew installs it keg-only, so it may not be on `PATH`. |
| Differential comparison | The Sleuth Kit. The harness README lists its own prerequisites. |
| C example | A C11 compiler. |
| Optional gRPC probe in the daemon quick start | [`grpcurl`](https://github.com/fullstorydev/grpcurl) or any gRPC client. |

**Rust version.** Use a current stable toolchain. The manifests declare Rust
1.85, but that is not a verified minimum. `sutram-btrfs` depends on `ruzstd`
0.9 unconditionally, and `ruzstd` 0.9 declares Rust 1.87. The CLI, daemon and
C ABI all include the Btrfs parser, so their practical lower bound is 1.87. The
desktop shell's lockfile pins Tauri 2.13, which declares Rust 1.92, so treat
1.92 as the lower bound for the desktop app. No build at 1.85 has been
demonstrated.

**Paths and shells.** The commands below are POSIX shell and are written for
Linux and macOS. Quote every path (`"$image"`), since temporary and home
directories can contain spaces. On Windows, run these examples inside WSL
with Linux build tools and `mke2fs`. Native Windows Rust builds instead
produce `sutramfs.exe` and `sutramfsd.exe`. The C example is for macOS and
Linux only.

## Quick start

These examples use a small synthetic image in a temporary folder; they do not
use real evidence. By default development tools also write dependency caches,
lockfiles, or local build directories. Run the blocks from the repository root
in the same shell unless noted.

```sh
scratch=$(mktemp -d "${TMPDIR:-/tmp}/sutramfs-quickstart.XXXXXXXX")
image="$scratch/image.dd"
python3 validation/differential/make_ext4.py --out "$image"
```

The generator builds a 16 MiB raw ext4 filesystem with `mke2fs -d`. Expect
`parts` to report no partition table. The generator does not deliberately
create deleted files. On the tested fixture, `ls -d` reported two allocated
inodes as deleted: the journal and an inode that no directory references.
Neither was deleted. The [differential report](validation/differential/results/SUMMARY.md)
documents both classifications. When finished, you can remove the temporary
folder whose path is in `$scratch`.

### Command line

```sh
cargo build --release --manifest-path apps/sutram-cli/Cargo.toml --target-dir "$scratch/target"
cli="$scratch/target/release/sutramfs"      # sutramfs.exe on Windows

"$cli" detect "$image"
"$cli" parts "$image"
"$cli" info "$image"
"$cli" ls "$image" -o json
"$cli" ls "$image" -d -o bodyfile           # entries reported as deleted or recoverable
"$cli" cat "$image" /hello.txt > "$scratch/hello.out"
"$cli" carve "$image" --unallocated
```

Other subcommands: `android`, `journal`, `remnants` and `rebuild`.
`sutramfs` with no arguments prints the full usage text to standard error and
exits with status 2. Output formats are `tree`, `json`/`jsonl`, `csv` and
`bodyfile`/`mactime`. The CLI and daemon open images through the shared opener,
which sniffs raw, E01, VHD, VHDX, QCOW2 and split-raw sources. Set
`SUTRAM_READ_CACHE=1` to opt into a 64 MiB read cache for immutable regular
raw images.

Use `-p N` to select a partition (0-based, from `parts`) and `-t FS` to force
a parser (`fat`, `exfat`, `ext4`, `btrfs`, `f2fs`, `xfs`, `hfs`, `ntfs`,
`apfs`, `erofs`). `ls --live-only` shows live entries only and cannot be
combined with `-d`. `ls --no-magic` skips file-header reads for signature checks; JSON
Lines output still includes `"magic": null`. Redirect `cat` output to a file
you choose, as above; it writes raw file bytes to standard output.
`carve --unallocated` scans only the ranges the parser can report as
unallocated. That list can be empty or unavailable for a volume, and zero hits
does not show that a region is free of data.

### Daemon (gRPC)

`sutramfsd` serves the parsers over gRPC. It has no authentication, so run it
only on the default loopback listener and only for local clients. Do not pass
`--listen` with a routable address. The `ImageRef.path` argument is opened on
the machine running the daemon, so the daemon can read any file its user can.

Start it in a separate terminal from the repository root. It stays in the
foreground; wait until it reports listening on `127.0.0.1:50051`:

```sh
cargo run --release --manifest-path apps/sutram-fsd/Cargo.toml --bin sutramfsd
```

Then, from the first terminal, call `Detect` (read-only; no mount is created).
This uses Python to encode the fixture path as JSON even if it contains quotes
or backslashes:

```sh
python3 -I -c 'import json, sys; print(json.dumps({"path": sys.argv[1]}))' "$image" |
  grpcurl -plaintext -import-path apps/sutram-fsd/proto -proto sutramfs.proto \
    -d @ 127.0.0.1:50051 sutramfs.v1.SutramFs/Detect
```

The daemon does not enable server reflection, so the `-proto` flag is needed.
The service, `sutramfs.v1.SutramFs`, has ten calls: `Detect`, `Mount`, `Info`,
`Unmount`, `Walk`, `Journal`, `Read`, `ReadBatch`, `ReadRaw` and `Carve`. Mounts
live in a sliding TTL table (`--ttl-secs`, default 1800 s). Stop the daemon
with Ctrl+C. Details are in [apps/sutram-fsd/README.md](apps/sutram-fsd/README.md).
(That README's table still describes the earlier six-call surface; the proto
is authoritative.)

The packaged Tauri desktop app starts its own copy of the daemon on a random
loopback port, which any local process can reach while the app runs. The
fixed `127.0.0.1:50051` above is the default of the daemon and of the desktop
browser-only mode, so a daemon you started here can be reused by that mode.

### Desktop app

The desktop app is a Next.js UI with a Tauri v2 shell. It needs the system
libraries in the prerequisites. The unit tests need no GUI and no images:

```sh
(
  cd apps/desktop
  npm ci
  npm test                 # unit tests (vitest)
)
```

To run the app, use `npm run tauri:dev` in the same folder; it builds a debug
daemon and opens a window, and you then choose an image through the app's
open dialog (point it at `$image`).

`npm run test:e2e` runs the browser regression suite against synthetic images
it creates in a temporary directory, on free loopback ports. It does not
install a browser: provision Chromium separately first (the steps are in
[apps/desktop/README.md](apps/desktop/README.md)), or set
`SUTRAM_E2E_BROWSER_CHANNEL=chrome` to use an installed Chrome.

`npm run dev` starts the browser-only mode. It is a trusted-local development
mode that can open any server-local path; it is not how the packaged app runs.
Pass `SUTRAMFS_BIN="$cli"` in the environment of `npm run dev` to reuse the
scratch CLI binary built above. This mode may rebuild the daemon even after a
Tauri build. Set `SUTRAMFSD_BIN` to the absolute path of a compatible local
daemon executable to reuse it.

The desktop UI does not yet show the metadata-encryption assessment. EROFS
reaches the desktop app through the daemon, not through the app's in-process
engine. See [Releases](#releases) for packaging and platform checks.

### C ABI

This build and link example is for macOS and Linux. The library registers nine
parsers (NTFS, exFAT, FAT, ext4, Btrfs, F2FS, XFS, HFS+, APFS); it does not
register EROFS. It opens a plain file as a raw image and does not use the
shared image opener, so convert E01, VHD, VHDX, QCOW2 and split images to raw
first.

```sh
(
  cd bindings/sutram-capi
  cargo build --release --target-dir "$scratch/capi-target"
  cc -std=c11 -Wall -Wextra -Werror -Iinclude tests/version.c \
    -L"$scratch/capi-target/release" -lsutram_capi \
    -Wl,-rpath,"$scratch/capi-target/release" \
    -o "$scratch/capi-target/release/capi-version-test"
  "$scratch/capi-target/release/capi-version-test"

  # Detect, mount, list and read one file from the synthetic image.
  cc -std=c11 -Iinclude examples/list.c \
    -L"$scratch/capi-target/release" -lsutram_capi \
    -Wl,-rpath,"$scratch/capi-target/release" \
    -o "$scratch/capi-target/release/capi-list"
  "$scratch/capi-target/release/capi-list" "$image" /hello.txt
)
```

The header is [bindings/sutram-capi/include/sutram.h](bindings/sutram-capi/include/sutram.h).
Compare `sutram_abi_version()` with `SUTRAM_ABI_VERSION` before relying on the
library; matching versions do not guarantee that an older library exports
functions added later. Building the optional Python module from source
requires a Python toolchain. Details in
[bindings/sutram-capi/README.md](bindings/sutram-capi/README.md).

## Capability and evidence status

"Synthetic" means the crate's tests build the image in memory (the corpus
pattern in CONVENTIONS.md section 6). "TSK comparison" means an image listed in
[validation/differential](validation/differential/README.md) is compared with
The Sleuth Kit, with reviewed results in its
[results/SUMMARY.md](validation/differential/results/SUMMARY.md). A listed
feature is not a guarantee of results on arbitrary images.

### Filesystems

| Filesystem | Crate | What it reports | Evidence | Known gaps |
|---|---|---|---|---|
| FAT12/16/32 | [sutram-fat](crates/formats/sutram-fat) | Live and deleted entries, long names, orphan chains, slack, free-cluster remnants | Synthetic; TSK comparison on FAT32 (raw and E01) and a FAT16 partial-reuse fixture with truth scoring | Check the differential `SUMMARY.md` for documented findings before quoting recovery accuracy |
| exFAT | [sutram-exfat](crates/formats/sutram-exfat) | Deleted entry sets, bitmap-driven recovery, remnants (entry-set checksums) | Synthetic; TSK comparison on one image | |
| NTFS | [sutram-ntfs](crates/formats/sutram-ntfs) | $MFT with fixups, standard-information vs file-name timestamps, ADS, INDX slack, deleted records, FILE/INDX remnants, $UsnJrnl / $LogFile pseudo-entries | Synthetic | No TSK comparison image on main |
| ext2/3/4 | [sutram-ext4](crates/formats/sutram-ext4) | Extents and indirect maps, deleted-inode recovery, jbd2 journal entries, metadata checksum verification, fscrypt metadata | Synthetic; TSK comparison on a generated ext4 image | No deleted-entry recall measurement in this comparison. The reader may classify allocated but unlinked inodes and the journal as deleted. Shared-block handling: see below |
| XFS (v5) | [sutram-xfs](crates/formats/sutram-xfs) | Big-endian structures, inode B-trees, deleted inodes and bmap extents | Synthetic; a partial-reuse fixture scored against recorded truth, with a known recovery discrepancy | No TSK comparison. Standard journal decoding and replay are not supported: the scanner recognizes a different magic value from standard XFS, so a zero record count does not show an empty log and a CRC mismatch is not evidence of tampering. External logs, realtime files and quota inodes are flagged, not decoded; reflink and shared extents are noted, not interpreted. See the [XFS known limitations](crates/formats/sutram-xfs/README.md#known-limitations) |
| Btrfs | [sutram-btrfs](crates/formats/sutram-btrfs) | Subvolumes and snapshots, tree-history recovery, orphan items, stale tree-block remnants (CRC32C) | Synthetic | No TSK comparison image on main |
| F2FS | [sutram-f2fs](crates/formats/sutram-f2fs) | Stale-segment and NAT recovery, orphan inodes, fscrypt flags, free-segment remnants | Synthetic | No TSK comparison image on main. Tested on Android-style layouts only through synthetic fixtures |
| HFS+ | [sutram-hfs](crates/formats/sutram-hfs) | Catalog B-tree, extents overflow, decmpfs, deleted residue, leaf and dead-node remnants, journal | Synthetic. One local run on one 64 MiB image, after the [B-tree offset fix](docs/bugs/FSS-180-hfs-btree-record-offsets.md), matched 9 of 9 TSK entries and 5 of 5 live-file content hashes with no walk errors | This is a limited comparison, not broad HFS+ support. The tracked [differential report](validation/differential/results/hfs.dd.json) and the HFS+ rows of `SUMMARY.md` predate the fix and are historical baselines; the newer report is not checked in. It does not establish HFSX or deleted-file recovery parity (TSK listed no deleted entries on this image) |
| APFS | [sutram-apfs](crates/formats/sutram-apfs) | Fletcher-64 verification, checkpoint diffing, snapshots, deletion inferred from earlier checkpoints, stale-object remnants | Synthetic | No TSK comparison image on main |
| EROFS (uncompressed) | [sutram-erofs](crates/formats/sutram-erofs) | Read-only live listing and reads for plain, inline and chunk layouts; no deleted or orphan inference | Synthetic and formatter-generated filesystems; file bytes and symlink targets compared with the source | No stock Android system-image validation. Reachable through the CLI, the daemon and the desktop app (via the daemon); not in the C ABI |
| EROFS with LZ4 | [sutram-erofs](crates/formats/sutram-erofs) | Supported compact and full indexes with bounded decompression | Formatter-generated single-block compact/full cases and a multi-block compact case checked against the source | LZ4 only. MicroLZMA and every other codec are unsupported, as are compressed inline tails, fragments, interlaced data and compressed directories. See [EROFS support limits](crates/formats/sutram-erofs/README.md#scope-of-this-slice) |

The XFS row refers to the crate's standing limitations, not to a defect list
for any one image. The HFS+ row describes one comparison; it is not evidence
for other HFS+ images.

For ext4 volumes with `shared_blocks`, positive shared-range annotations require
an initialized, supported legacy CRC16 group-descriptor profile and complete,
bounded allocation and namespace checks. The annotation describes present-day
sharing between distinct inodes, not historical file bytes. One earlier check on
an OEM Pixel factory image listed 2,610 live entries, 575 with shared ranges,
and two 76-byte files sharing one block matched independent `debugfs` reads.
That check predates the final validation rules, was not a complete-tree byte
comparison, and was not an AOSP image validation; the comparison with an
identified AOSP build is still open. See the
[ext4 parser notes](crates/formats/sutram-ext4/README.md).

### Containers and partitions

| Layer | Crate | Support | Not supported |
|---|---|---|---|
| Raw images, MBR and GPT | [sutram-io](crates/core/sutram-io), [sutram-part](crates/core/sutram-part) | Offset, concatenated and sparse views | |
| EWF (E01) | sutram-io | Single and multi-segment E01, opened through the shared image opener in the CLI and daemon | EWF2 (Ex01), logical EWF |
| VHD, VHDX, QCOW2, split raw | sutram-io | Readers sniffed by the shared opener (VHD fixed and dynamic, non-differencing VHDX, QCOW2, split sets with numbered or lettered suffixes) | Evidence level not assessed here; see the [sutram-io README](crates/core/sutram-io/README.md) for stated limits |
| Android sparse | sutram-io | Decodes RAW, FILL and DONT_CARE extents. A CRC32 check is available only as an opt-in library API (`SparseFile::from_android_sparse_with_crc32`) | The CLI has no switch to verify the CRC. A mismatch is a warning, not authentication |
| Android `super.img` (liblp) | sutram-part | Logical partitions, A/B slots, geometry and table checksums (a mismatch is a finding, not a refusal) | |
| Android verified boot (AVB) | sutram-part | Reads vbmeta structures. Compares whole-image hashes from supplied vbmeta descriptors, optionally following chained descriptors, and checks a supplied SHA-256 hashtree descriptor | It does not verify vbmeta signatures. A hash match shows an image is consistent with a descriptor, not that the descriptor is trustworthy |
| Android userdata encryption | CLI `android` command | Reports metadata-encryption assessments and fscrypt metadata as corroborating evidence (see below) | Decryption, key recovery, FBE content access |
| Classic AFF (`.aff`, `.afd`) | none | Not read natively. The opener rejects it with a hint. Classic AFF is supported only by converting to raw with AFFLIB first. [docs/assessments/classic-aff.md](docs/assessments/classic-aff.md) describes the conversion, which was tested on one FAT32 fixture | A native reader (deferred). Encryption, signatures and bad-sector handling are untested. A verified conversion on one fixture is not a general guarantee |
| AFF4 | [sutram-aff4](crates/formats/sutram-aff4) | AFF4-L logical containers with hash verification, as a library | AFF4 disk-image streams and any wiring into image intake. AFF4 is a different format from classic AFF |
| ZIP, TAR, CPIO | [sutram-archive](crates/formats/sutram-archive) | Entries, deleted or hidden entries, anomalies, as a library | |

The `android` command reports `metadata-encryption:` rows. `MetadataEncrypted`
means no plaintext ext4 or F2FS superblock was recognized on userdata and the
`metadata` partition holds the live key files; it does not open the key files.
Anything weaker is `Unknown`. It is corroborating evidence, not proof, and a
plaintext superblock does not rule out file-based encryption.

### Analysis and tools

| Crate | Purpose |
|---|---|
| [sutram-analyze](crates/analysis/sutram-analyze) | Content hashing, entropy, MACB timelines, suspicion scoring, keyword search |
| [sutram-artifacts](crates/analysis/sutram-artifacts) | LNK, registry hive, `$I` recycle-bin, bplist and prefetch parsers |
| [sutram-report](crates/analysis/sutram-report) | JSON, Markdown and HTML reports, and image diffs |
| [sutram-reputation](crates/analysis/sutram-reputation) | Hash-first VirusTotal lookup (uploads are opt-in) and a sandbox trait |
| [sutram-compress](crates/core/sutram-compress) | LZNT1, LZO1X, LZVN, LZ4, Snappy and zlib/deflate; zstd is a default feature; LZFSE decoding is always compiled, and the `lzfse` feature is only a compatibility marker |
| [sutram-magic](crates/core/sutram-magic) | Signature database and extension-versus-content verdicts |

`sutram-reputation` can send a hash to an external service if you configure
it, and uploads are opt-in; none of the examples above use it.

## Repository layout

There is no root Cargo workspace. Every crate is built on its own, and package
names do not depend on directories. See [Build model](#build-model).

```text
apps/
  sutram-cli/        `sutramfs` command-line tool
  sutram-fsd/        `sutramfsd` loopback gRPC daemon
  desktop/           Next.js UI and Tauri v2 shell (src-tauri/)
bindings/
  sutram-capi/       C ABI (cdylib), header, optional PyO3 module
crates/
  core/              io, fs, magic, compress, part
  formats/           fat, exfat, ntfs, ext4, xfs, btrfs, f2fs, hfs, apfs,
                     archive, aff4, erofs
  analysis/          analyze, artifacts, report, reputation
validation/
  differential/      comparison against The Sleuth Kit, truth scoring
  benchmarks/        benchmark scripts and historical results
ci/                  crates.txt, check-crates.sh, report-schema checks
docs/
  adr/               architecture decision records
  assessments/       format assessments
  bugs/              bug write-ups
  schemas/           report JSON Schema
  archive/           retired material, not built or tested
```

## Build model

Each crate is independent: it has its own `Cargo.toml`, depends on its siblings
through `path` plus `version`, and is built from its own directory or with
`--manifest-path`. [ci/crates.txt](ci/crates.txt) is the canonical ordered list
of 24 crates with their relative directories, in dependency order. CI iterates
over it. `ci/check-crates.sh` checks that every
listed directory exists, that nothing is listed twice, that no crate is
missing, and that the order respects path dependencies. The desktop
`src-tauri`, the differential helper tools and the fuzz crates are deliberately
not listed. The reasoning is in
[ADR 0001](docs/adr/0001-build-topology.md), and the move to this layout is in
[ADR 0002](docs/adr/0002-directory-layout.md).

```sh
bash ci/check-crates.sh
cargo test --manifest-path crates/formats/sutram-fat/Cargo.toml --target-dir "$scratch/test-target"
```

A machine-local `.cargo/config.toml` (git-ignored) may set a shared
`target-dir` or `[patch.crates-io]`. Do not rely on it: CI and release builds
run without it. Build output lands in `target/` next to each manifest unless
you pass `--target-dir`; these directories are git-ignored and can be large.

## Testing and validation

- **Unit and integration tests**: `cargo test` per crate, as above. CI runs
  every listed crate on six targets (Linux, macOS and Windows, x86_64 and
  aarch64; aarch64 Windows is build-only) with warnings denied. It runs
  `ci/check-crates.sh` first.
- **Differential testing** measures agreement with The Sleuth Kit (TSK), not
  accuracy against ground truth. Start with the synthetic fixtures in the
  [harness guide](validation/differential/README.md). Use a scratch clone: the
  harness regenerates reports under `validation/differential/results/`.
  Fixtures with recorded truth are scored separately.
  [results/SUMMARY.md](validation/differential/results/SUMMARY.md) holds the
  reviewed snapshot, including unclassified differences.
- **Fuzzing**: the parser crates for compress, part, APFS, Btrfs, EROFS, exFAT,
  ext4, F2FS, FAT, HFS+, NTFS and XFS have separate `fuzz/` manifests that are
  not part of the default build or the quick starts. The presence of a target
  does not establish campaign coverage, and this README does not describe how
  to run them.
- **Benchmarks**: [validation/benchmarks](validation/benchmarks) contains scripts
  and historical runs, not a current performance guarantee. The
  [measurement method](validation/benchmarks/METHOD.md) records revision, input
  digest, cache policy, median and interquartile range. The manually dispatched
  [Criterion smoke workflow](.github/workflows/bench.yml) checks that cases
  execute; it does not certify throughput.
- **Desktop and C ABI**: the `GUI browser tests` and `C API version checks`
  workflows build and exercise those surfaces on Linux.

## Report schemas

`sutram-report` produces volume reports as JSON, Markdown and HTML.
The JSON contract is
[docs/schemas/report.v1.schema.json](docs/schemas/report.v1.schema.json)
(JSON Schema 2020-12). Its `schema_version` is currently `1.0.0` and follows
the contract, not the tool release. The schema does not describe image diffs.
[report.v1.stable-fields.json](docs/schemas/report.v1.stable-fields.json) lists
the fields that must stay stable, and CI compares each pull request with its
base:

```sh
python3 -I ci/test-check-report-schema.py
python3 -I ci/check-report-schema.py 'HEAD^1' HEAD
```

The second command expects a pull-request merge commit, so it is meaningful
only in CI or on a checkout of such a commit.

## Releases

Desktop installers are built by the
[desktop release workflow](.github/workflows/desktop-release.yml) on pushes to
`release/desktop-v*` branches or manual dispatch. It builds seven targets
(Linux x86_64 and aarch64; Windows x64, x86 and arm64; macOS arm64 and x86_64).
The workflow checks all seven bundle targets. It runs installation smoke tests
on Linux and Windows and verifies the signature of the macOS app inside each
DMG. The macOS app is ad hoc signed; no Developer ID signing, notarization or
Authenticode is configured, so expect OS warnings.
These instructions build from source.

## Adding a crate

1. Create it in `crates/core`, `crates/formats` or `crates/analysis`, following
   the layout and contract in [CONVENTIONS.md](CONVENTIONS.md): MIT OR
   Apache-2.0 license files, `rust-version = "1.85"`, and synthetic test images
   built in `tests/common`.
2. Declare internal dependencies with a `path` relative to the new manifest
   and `version = "0.1"`. Do not add the crate to a workspace.
3. Add its relative directory to [ci/crates.txt](ci/crates.txt), after every
   crate it depends on, and run `bash ci/check-crates.sh`.
4. If it is a filesystem parser, register it in the intended applications and
   add it to the capability table above with its evidence level.
5. Run `cargo test`, `cargo clippy --all-targets -- -D warnings` and
   `cargo fmt --check` in the crate.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Every non-merge commit needs a
`Signed-off-by:` trailer under the Developer Certificate of Origin 1.1; use
`git commit -s`. The `DCO sign-off` check runs on pull requests. Design
conventions are in [CONVENTIONS.md](CONVENTIONS.md) and decisions in
[docs/adr](docs/adr).
Test with synthetic images you generate yourself; do not commit evidence,
third-party private data or credentials.

## License

Dual licensed under MIT OR Apache-2.0, at your option. The license files live
in each crate directory (`LICENSE-MIT`, `LICENSE-APACHE`). Third-party notices
are in [NOTICE](NOTICE). The Apple LZFSE/LZVN code (BSD-3-Clause) is covered by
[crates/core/sutram-compress/NOTICE](crates/core/sutram-compress/NOTICE).
