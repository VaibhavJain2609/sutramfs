# Benchmark method

## Corpus identity and reconstruction

`corpus.json` records the size and SHA-256 of six retained synthetic images. Set `SUTRAM_BENCH_HOME` to read a local copy (default: `$HOME/sutram-bench`). No image files are tracked. Verify a named image with `--only fat32`; `--quick` checks only presence and size. An image's `depends_on` entries must appear earlier in the manifest; build FAT32 before acquiring its E01.

**Do not run the attached-device recipes in the manifest's historical notes.** The legacy `build_hdiutil.sh` and `build_exfat.sh` use fixed scratch names, can overwrite outputs, and rely on disk or mount identification that is not safe enough for this procedure. They are not supported builders here. No attached devices, root, or FUSE are required for the recipes below. Use a fresh directory on a local filesystem that supports hard links; the builders create new outputs and refuse to replace existing files or symlinks.

```sh
python3 -B validation/benchmarks/scripts/verify_corpus.py --only fat32

scratch="$(mktemp -d "${TMPDIR:-/tmp}/sutram-bench.XXXXXXXX")"
python3 -B validation/benchmarks/scripts/corpus/build_fat32.py "$scratch/fat32.img" 40 250 --aged
bash validation/benchmarks/scripts/corpus/build_e01.sh "$scratch/fat32.img" "$scratch/fat32" fast
bash validation/benchmarks/scripts/corpus/build_ext4.sh "$scratch/ext4.img" 16384 500 50 1337 --aged
bash validation/benchmarks/scripts/corpus/build_ntfs.sh "$scratch/ntfs.img" 100 10
bash validation/benchmarks/scripts/corpus/build_apfs.sh "$scratch/apfs.img" 128m
```

FAT32 uses macOS `newfs_msdos` and `fsck_msdos` on a regular file. `--aged` adds deleted entries and a live fragmented file. E01 uses libewf's `ewfacquirestream` and `ewfverify`; the single segment is published only when its decoded SHA-256 matches the source. ext4 uses `mke2fs -d` to copy live files. `--aged` additionally requires `e2fsck` and `debugfs` to index a wide directory and delete files in the image. Before publishing, read-only `debugfs` confirms the index flag, 32 deleted directory entries, and all 992 expected live siblings. The Rust NTFS generator uses abbreviated directory indexes, not a native NTFS filesystem workload. The wrapper and generator cap the file count at 1,000,000, the size of the retained workload (about 1.23 GiB), to bound the in-memory file specifications. Before opening the output, the generator also rejects calculated images over 2 GiB. The deletion count cannot exceed the file count, and an explicit seed must be nonzero. The APFS builder uses macOS `newfs_apfs` and `fsck_apfs` on an empty regular-file image; it tests format/open behavior, not directory or file throughput. These APFS and aged FAT32/ext4 images are separate scratch fixtures, not retained corpus entries.

The manifest's `build_command` field is either a reconstruction recipe or `null` when no supported reconstruction is available. Read any recipe before running it; the tools do not execute the field. Native formatter IDs and timestamps, E01 acquisition timestamps, and different workload generators may change output bytes. An exact digest identifies only the retained image. For new images, record sizes and hashes in a separate schema-1 **corpus manifest**, verify with `--manifest`, and pass that manifest to named benchmarks. Named runs verify the selected image before and after timing and write its size and digest to the results. A changed image invalidates the run and prevents result output. Leave images unchanged during verification and sampling. Named runs accept single-file images only, not split evidence sets. Keep the manifest and differential with the results.

## Running warm benchmarks

Build the CLI and instrumented driver (Python 3.10+ on macOS or Linux for the runner):

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --manifest-path apps/sutram-cli/Cargo.toml --release --bin sutramfs --example bench_driver
python3 -B validation/benchmarks/scripts/bench.py --self-test
python3 -B validation/benchmarks/scripts/bench.py --metrics fat32 hash -t fat \
  --driver "$CARGO_TARGET_DIR/release/examples/bench_driver" \
  --output validation/benchmarks/results/local/fat32-hash.jsonl
python3 -B validation/benchmarks/scripts/bench.py --thread-scaling fat32 hash -t fat \
  --driver "$CARGO_TARGET_DIR/release/examples/bench_driver" \
  --output validation/benchmarks/results/local/fat32-hash-scale.jsonl
python3 -B validation/benchmarks/scripts/validate_results.py validation/benchmarks/results/local/fat32-hash{,-scale}.jsonl
```

Run in an exclusive measurement window. The runner records the 1-, 5- and 15-minute load averages and available power, thermal and Spotlight status on the image's backing volume. A one-minute load above 1.0 suppresses speedup claims. `--dry-run` prints commands and sample counts without executing workloads, probing the host, reading image contents, or writing results. This harness supports warm runs only; it does not reset or certify host cache residency.

Result rows record the resolved executable path, its SHA-256 (verified before and after timing), and the checkout revision. A `-dirty` suffix covers benchmark and product source paths, including untracked source files; ignored files and benchmark result output do not set it. For a script or wrapper, the digest identifies only that entry point, not its interpreter, libraries, or other executables it launches; time the actual binaries for release comparisons.

Each variant gets at least two warmups and ten recorded samples. A/B alternates `AB`, `BA` across warmups and measured rounds, and records each measured round's order alongside the paired samples. Scaling executes 1, 2, 4, 8 threads in each round. Elapsed time includes child process startup and exit. The runner reports the median, interquartile range (IQR), nearest-rank p90, unscaled median absolute deviation (MAD), and population standard deviation divided by the mean (CV). IQR is Q3 minus Q1, in seconds. For each quartile at fraction `p` (0.25 or 0.75), linearly interpolate between the sorted samples around the zero-based index `(n - 1) * p`. CV above 5% marks a variant noisy. Rerun noisy groups once under the same conditions and retain both rounds with distinct output filenames.

## Output coverage and speedup claims

Use `--a 'baseline arg …' --b 'candidate arg …'` to compare explicit commands; arguments are parsed without shell expansion. Pass `--driver-output` only when both emit the driver's `BENCH_RESULT` protocol. Different output scope or policy invalidates a speedup claim. Run an independent differential before timing; for filesystem workloads, compare the complete in-scope paths, sizes and content digests. The instrumented checksums are diagnostic (e.g. read and stream do not hash payload content) and are not a substitute for that differential.

To allow a claim, pass `--coverage path/to/report.json` with your differential's verdict, scope counts and method, both exact argv lists and executable SHA-256 digests, and the size and SHA-256 of the single input file. Use the same absolute image path as an argument in both commands. For example:

```json
{
  "matched": true,
  "baseline_count": 100,
  "candidate_count": 100,
  "method": "sorted live-file paths, sizes and SHA-256 compared with an independent extractor",
  "baseline_command": ["/bench/baseline", "/corpus/disk.img"],
  "candidate_command": ["/bench/candidate", "/corpus/disk.img"],
  "baseline_executable_sha256": "<replace with the baseline executable's 64-character lowercase SHA-256>",
  "candidate_executable_sha256": "<replace with the candidate executable's 64-character lowercase SHA-256>",
  "image_path": "/corpus/disk.img",
  "image_bytes": 4096,
  "image_sha256": "<replace with the actual 64-character lowercase SHA-256>"
}
```

The coverage verdict is an operator attestation; equal counts alone do not establish parity. Do not reuse a report after changing the executables, relevant environment settings, scope or input. The harness checks the report's argv, executable digests, and image identity before sampling, and rechecks the image and executables before writing results. The two-sided Mann–Whitney U test uses average ranks for ties, an exact permutation null for at most 30 combined samples, and a tie-corrected normal approximation with continuity correction for larger samples. Report a speedup only when the candidate median is lower overall **and** in each order group (`AB` and `BA`), with matched coverage, two clean CVs, preflight load at or below 1.0, and `p < 0.01`. Speedup claims require a clean, identified Git worktree; dirty or unidentified worktrees may only produce exploratory results. The ratio is the baseline median divided by the candidate median.

## Results and metrics

`--output` creates a new result file; it never appends to or overwrites one. The validator checks current **result schema 2** rows, including sample counts, statistics recomputed from the recorded samples (with IQR stored as `iqr`), child return code, measurement fields, and comparison evidence. An explicit A/B candidate row must immediately follow its matching explicit baseline row in the same file. Matched coverage requires both rows to agree with the report's verified input identity. `results/history.jsonl` remains unchanged and stores **result schema 1** observations with three or five samples per variant, incomplete provenance and varying coverage. It is a historical reference, not suitable for v2 validation or as evidence supporting today's speedup claims. For example, `L0001` recorded a 7.884 s median and 7.690–12.470 s min–max for a five-sample FAT32 recursive CLI listing.

`--metrics IMAGE OPERATION` supports `ls`, `hash`, `read`, `carve`, and decoded `stream`; `-p` or `-t` selects the partition or parser. Peak RSS is the maximum per-child RSS across recorded samples, in MiB, from `wait4`. It does not sum memory across a process tree.

`bytes_read` (bytes returned) and `read_calls` (attempts, including EOF and errors) count requests at the logical image `ByteSource` after container opening. They are not disk reads or syscall counts. Generic commands report source metrics as JSON `null`. `time_to_first_result` starts before opening the image and ends at the first formatted row, completed file or digest, carve hit, or stream chunk; no result means `null`. `files_per_s` counts regular files listed or read/hashed to completion; `mb_per_s` divides logical bytes read by elapsed seconds and one million. Rows report the median of each driver metric.

Filesystem enumeration is serial. Listing workers format bounded batches in the CLI's tree format and discard the output. Hashing workers concurrently read and SHA-256 live regular files, including empty files. Reads of live files and decoded streams fail if they do not match the advertised length. Walk, bounds and read errors fail the driver. The validator checks named workload flags against the driver command. A scaling result file must contain the complete 1-, 2-, 4-, and 8-thread series with the same workload, executable and image identities, output counters, and diagnostic checksum. For end-to-end CLI listing, time the real CLI and verify coverage independently.

Run the Python tests with `python3 -B -m unittest discover -s validation/benchmarks/tests` and the Rust driver tests with `cargo test --manifest-path apps/sutram-cli/Cargo.toml --example bench_driver`.
