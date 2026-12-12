# sutram-report

Forensic report generator and image differ for the SUTRAM-FS parser
family. Feed it any mounted `sutram_fs::FileSystem` — FAT, NTFS, ext4,
APFS, whatever `detect` found — and it walks the volume once, producing a
structured `Report` renderable as JSON, Markdown, or self-contained HTML.
`diff` compares two mounted images path-by-path.

The library depends directly only on SUTRAM-FS crates. JSON rendering uses
its own writer, schema validation is test-only, and content hashing uses
`sutram-analyze`'s pure-Rust `Sha256`.

## What a report contains

- **Volume summary** — fs type, label, UUID, geometry, image size, format
  extras.
- **Entry census** — counts by kind / live-vs-deleted / recovery state,
  byte totals, walk-error count.
- **Deleted-recovery table** — every deleted entry with intact / partial /
  lost classification and recovered/total bytes.
- **Magic-mismatch table** — extension↔content verdicts sorted worst
  severity first, with the parser's human-readable reasons.
- **Anomalies** — orphans (identified by parser-supplied `orphan` or
  `orphan_list` metadata, not path text), suspicious metadata (`beyond_eod`,
  `lfn_checksum_ok=false`, carved/reused/unallocated inodes), and walk errors.
- **Per-file detail** — path, size, SHA-256 over *recoverable* bytes (with
  `hashed_bytes` so partial recovery/caps are explicit), MAC timestamps,
  and `disk_offset` + `allocated_ranges` provenance.
- **Examiner notes** — free text carried through verbatim.

## Usage

```rust
use std::sync::Arc;
use sutram_fs::FsParser;
use sutram_report::{generate, diff, ReportOptions, DiffOptions};

let fs = sutram_fat::FatParser.mount(Arc::new(image_bytes))?;
let report = generate(fs.as_ref(), &ReportOptions {
    title: "Case 2024-001".into(),
    examiner_notes: "…".into(),
    ..Default::default()
});
std::fs::write("report.json", report.to_json_pretty())?;
std::fs::write("report.md", report.to_markdown())?;
std::fs::write("report.html", report.to_html())?;

// Image diff:
let other = sutram_fat::FatParser.mount(Arc::new(other_bytes))?;
let d = diff(fs.as_ref(), other.as_ref(), &DiffOptions::default());
println!("{}", d.to_text());
```

`ImageDiff` buckets: `added` / `removed` (paths), `modified` (same path +
status; size, MAC times, then content hash — catches same-size
overwrites), `deleted_changes` (status/recovery transitions, e.g.
`live → deleted(intact)`). Both JSON and plain-text renderings.

## JSON report contract

Both `Report::to_json()` and `Report::to_json_pretty()` emit
`"schema_version": "1.0.0"`, independently of the crate version. Validate
reports from `generate()` against [`report.v1.schema.json`](../../../docs/schemas/report.v1.schema.json)
(JSON Schema Draft 2020-12). This contract does not apply to `ImageDiff`.

All v1 fields are required where their containing objects occur. Unavailable
values that allow `null` use it explicitly; disabled or empty sections are empty
arrays, not omitted keys. Readers should tolerate new fields. Removing a stable
field or changing its type requires a new major version; preserve the
[stable-field baseline](../../../docs/schemas/report.v1.stable-fields.json) for v1.
The sets of enumerated labels are closed in v1: introducing, removing or
renaming a label also requires a new major version. Parser-defined `meta` keys
are open and may be added without a version bump.

On pull requests, CI compares declared schema fields in the merge commit
with its base parent. For an unchanged major it rejects removing required or
optional fields or making a required field optional. The stable-field baseline
is append-only: existing field types and value shapes cannot be rewritten or
removed in a pull request. To run the guard from the repository root, use
`python3 -I ci/check-report-schema.py <base-ref> HEAD`. Run
`python3 -I ci/test-check-report-schema.py` to exercise these checks with
synthetic Git histories.

The schema and stable-field baseline are published in the source repository,
not bundled with the standalone crate archive. The schema integration tests
run from a source checkout, where the schema and fixtures are available. The report crate checks compatibility with
its FAT corpus; `sutram-cli`'s smoke tests validate reports from all ten mounted
fixtures. Keeping those tests in the CLI avoids raising the report crate's
Rust 1.85 MSRV: the CLI already uses the BTRFS parser, which requires Rust 1.87
for `ruzstd` 0.9.

## Deleted / recovery semantics

The report uses each parser's recovery classification to calculate
`recovered_bytes`/`total_bytes` and the `intact`/`partial`/`lost` split.
`allocated_ranges` reports the parser's source offsets; for a deleted entry,
an extent is not by itself evidence that its bytes remain recoverable.

## Known limitations

- Only SHA-256 is emitted (`sutram-analyze` also ships SHA-1/MD5 hashers
  for callers that need them); `hash_max_bytes` (default 64 MiB) caps
  per-file reads.
- `generate`/`diff` buffer the walk into memory — bounded by
  `max_entries` (default 1M); hitting the cap is an anomaly/truncation
  flag, not a panic.
- Path is the diff key: a rename reads as remove+add, and a FAT
  deleted-marker flip reads as a transition only when the rendered name
  is unchanged.
- `sutram-fat` is a dev-dependency (test corpus only); the library itself
  is parser-agnostic over `dyn FileSystem`.

## License

Dual-licensed under MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
