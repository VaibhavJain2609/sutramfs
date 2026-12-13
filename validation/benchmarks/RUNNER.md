# Benchmark runner

The **Benchmark Smoke** workflow runs only when manually dispatched. Once the
workflow is on the default branch, use **Actions → Benchmark Smoke → Run
workflow**. It uses one GitHub-hosted `ubuntu-24.04` job with a 10-minute timeout
and Cargo limited to two build jobs. It builds the three Criterion targets and
runs each case once with `--test`. That mode checks fixture setup and the
benchmark code paths; it skips warm-up and measurement. The job log shows
per-case output, and the summary reports passed and expected case counts and a
pass/fail result per suite. It does not publish samples or upload artifacts.
A pass is not evidence of a performance improvement.

| Target | Cases | Input |
| --- | ---: | --- |
| `crates/core/sutram-compress/decode` | 9 | Synthetic 32 KiB decoded buffers, including Zstandard with default features |
| `crates/core/sutram-io/views` | 4 | Synthetic in-memory E01 chunks and sparse extent reads |
| `crates/formats/sutram-fat/walk_read` | 2 | In-memory FAT32 test image, shared with the parser tests |

The decode suite covers the `bvxn` LZFSE path. The archived `bvx2` case is
not included: the current decoder rejects that otherwise valid encoded stream.

These targets require the non-default `bench` feature. Without it, ordinary
`cargo build` and `cargo test --all-targets` do not compile Criterion or the
benchmark targets. Cargo can still resolve optional dependencies for the
lockfile. With `bench` enabled, Criterion is pinned to `0.5.1` with its default
features disabled; transitive versions follow normal Cargo resolution. The
hosted job may need to download uncached dependencies.

## Run the smoke checks locally

From the repository root, using stable Rust:

```sh
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_BENCH_DEBUG=0
export CARGO_TARGET_DIR="$PWD/target/bench-smoke"
cargo bench --manifest-path crates/core/sutram-compress/Cargo.toml --features bench --bench decode -- --test
cargo bench --manifest-path crates/core/sutram-io/Cargo.toml --features bench --bench views -- --test
cargo bench --manifest-path crates/formats/sutram-fat/Cargo.toml --features bench --bench walk_read -- --test
```

Add `--offline` before `--` if the dependency cache is populated. To compile
without executing, replace `-- --test` with `--no-run`.

On a local Apple Silicon machine with Rust 1.96.0, a fresh target directory and
an already-populated Cargo cache, the complete offline smoke took 61 seconds
and used 183 MiB of build output. A repeat with the binaries already built took
under one second. These are local resource observations, not hosted runner
estimates or codec throughput measurements.

## Compare revisions locally

Use a dedicated, otherwise idle host, not GitHub Actions. Keep the Rust
toolchain, dependency versions, benchmark code and fixtures, feature flags,
and machine settings the same. In each revision's checkout, run the commands
above without `-- --test` for Criterion's local measurement mode. Use a separate
build directory per revision and compare the same named cases. The settings
request a 0.5-second warm-up, 2-second measurement window and 10 samples per
case; actual wall time includes setup and can exceed those windows. These are
small synthetic workloads, not representative of disk or end-to-end performance.
