# ADR 0001: Monorepo build topology for root CI

- Status: Accepted
- Date: 2026-12-09
- Ticket: FSS-435 (PLT-007)
- Affects: `ci/crates.txt`, `ci/check-crates.sh`, CONVENTIONS.md §1 and §7,
  the root `.github/workflows/ci.yml` (FSS-436/437)

## Context

The repo holds 23 top-level `sutram-*` crates, each with its own
`Cargo.toml` and path dependencies on its siblings (`path = "../sutram-io",
version = "0.1"`). There is no root workspace. CONVENTIONS.md §1 forbids
workspace membership so every crate can be published, and consumed,
on its own. §7 told each crate to copy the CI matrix from `sutram-io` into
its own `.github/workflows/ci.yml`, but GitHub only runs workflows from the
repo-root `.github/`, so those per-crate files never run. Root CI needs one
entry point that covers every crate.

## Options

**(a) Root virtual workspace.** Add a root `Cargo.toml` with
`[workspace] members = [...]`. CI runs one `cargo build/test --workspace`.
Publishing uses `cargo publish -p <crate>` (or `--workspace`).

**(b) Manifest iteration.** Keep the crates standalone. List them in
`ci/crates.txt` in dependency order. CI loops over the list and runs cargo
inside each crate directory. Each crate resolves its own dependency graph.
The target directory can be shared (one `CARGO_TARGET_DIR`) or per crate.

## Measurements

### Setup

- Machine: Apple M1, 8 cores, 8 GiB RAM, macOS (Darwin 27.2.0), arm64.
- Toolchain: `rustc 1.96.0 (ac68faa20 2026-05-25)`, `cargo 1.96.0 (30a34c682 2026-05-25)`.
- Source: `origin/main` at `4154ea4`. All 23 crates were copied to a scratch
  directory outside the checkout, so the machine-local
  `.cargo/config.toml` (shared `target-dir` and `[patch.crates-io]`) did not
  apply.
- (a): the scratch copy got a temporary root `Cargo.toml` with
  `[workspace] resolver = "2"` and all 23 crates as `members`. It was not
  committed.
- (b): a second scratch copy, with no root manifest, was built by
  `for c in <non-comment lines of ci/crates.txt>; do (cd $c && cargo …); done`,
  sharing one `CARGO_TARGET_DIR`. Each crate generated its own lockfile.
- Commands, each timed as one step:
  1. cold: `cargo build --offline --all-targets` into an empty target dir;
  2. `cargo test --offline --no-run`;
  3. a no-op `cargo build --offline --all-targets`;
  4. warm, leaf: `touch sutram-fat/src/lib.rs`, then rebuild everything;
  5. warm, root: `touch sutram-io/src/lib.rs`, then rebuild everything.
- `wall` is elapsed seconds. `cpu` is user+sys seconds summed over all cargo
  and rustc processes. `units` counts the `Compiling <pkg>` lines cargo
  printed, which is how many package builds it ran.

**Caveat: the host was heavily loaded.** Other agents were compiling at the
same time. The 1-minute load average was 56 to 293 on 8 cores, and free disk
fell to about 1 GiB. Wall times are therefore noisy and only roughly
comparable between options. CPU seconds and unit counts are much less
sensitive to load, so the comparison rests on them.

### Results (run 2: same conditions back to back, with CPU accounting)

| Step                     | (a) workspace wall / cpu / units | (b) shared target wall / cpu / units |
|--------------------------|----------------------------------|--------------------------------------|
| cold `build --all-targets` | 339.7 s / 315.2 s / 140        | 427.8 s / 321.5 s / 178              |
| `test --no-run` after it | 0.5 s / 0.2 s / 0                | 9.0 s / 1.4 s / 0                    |
| no-op rebuild            | 0.4 s / 0.2 s / 0                | 6.0 s / 1.4 s / 0                    |
| warm: touch `sutram-fat` | 13.0 s / 16.8 s / 6              | 21.0 s / 16.8 s / 8                  |
| warm: touch `sutram-io`  | 28.2 s / 41.6 s / 20             | 123.2 s / 43.5 s / 22                |
| target dir size (`du -sk`) | 2,398,880 KiB (2.29 GiB)       | 2,779,768 KiB (2.65 GiB)             |
| load average during cold | 230 → 219                        | 179 → 165                            |

Run 1 had no CPU accounting and ran under different load. Cold wall times
were (a) 277.6 s (load 56 → 157) and (b) 1060.9 s (load 175 → 243). Warm
times were 12.8 s and 34.1 s for (a), and 38.1 s for (b) after touching
`sutram-fat`. In run 1, (b)'s warm `sutram-io` step failed at `sutram-fsd`
with `No space left on device (os error 28)` because other jobs filled the
disk. That is an environment failure, not a topology result. Run 2 passed
every step for both options.

**Per-crate target dirs ((b) with 23 separate dirs): not measured.** One
shared dir already took 2.65 GiB, and free disk on the host varied between
about 1 and 6 GiB while other jobs ran. Twenty-three dirs, each rebuilding
`sutram-io`, `sutram-fs`, `sutram-magic` and their registry dependencies,
could not fit. This variant can only use more disk and CPU than the shared
dir, so it is dominated and is not considered further.

### What the numbers say

- Cache efficiency: (b) ran 27% more package builds on a cold build (178 vs
  140) and its target dir was 16% larger. The extra units are not
  duplicated work in the usual sense. Each crate resolves its own features,
  so for example `miniz_oxide` gets `with-alloc` only from crates that ask
  for it, and that changes the hash of everything above it. As a result
  `sutram-io` was built 3 times, `sutram-compress` 4 times and `lzokay` 4
  times, once per distinct feature set. These are exactly the
  configurations that crates.io consumers of each crate will compile.
- Total CPU was essentially equal: cold 315 s vs 322 s (+2%), warm 16.8 s
  vs 16.8 s and 41.6 s vs 43.5 s. The duplicated units are small crates.
- The wall-time gap comes from scheduling, not from extra work. One
  workspace invocation lets cargo parallelise across the whole graph. (b)
  runs 23 smaller graphs back to back and pays about 0.25 s of cargo
  start-up and resolution per crate (6.0 s no-op vs 0.4 s). On a loaded
  host that serialisation shows up as wall time. On a dedicated CI runner it
  should shrink, but it will not vanish.

## Constraint findings

1. **(a) resolves.** All 23 crates resolve under one root workspace with
   one lockfile (174 packages, 0 conflicts). None of the top-level crates
   has its own `[workspace]` table, and no dependency versions conflict.
   (`cargo metadata --offline` failed only because `r-efi`, a
   UEFI-only target dependency, was not in the offline cache. That is a
   download issue, not a resolution issue. `cargo build` was unaffected.)
2. **(a) breaks crates that are nested but not members.** With a root
   workspace present, both differential helpers fail to load:

   ```
   error: current package believes it's in a workspace when it's not:
   current:   …/differential/tools/sutram-decode/Cargo.toml
   workspace: …/Cargo.toml
   ```

   The same error hits `differential/tools/sutram-hashwalk`. Each would need
   an `exclude` entry or an empty `[workspace]` table. `gui/src-tauri` and
   the `*/fuzz` crates already declare their own `[workspace]` and are
   unaffected.
3. **(a) checks a different build from the one consumers get.** In the
   workspace, cargo unifies features across members. `sutram-compress` has
   `default = ["zstd"]`. `sutram-ntfs` and `sutram-hfs` depend on it with
   `default-features = false` because ruzstd 0.9 needs Rust 1.87 and the
   crates promise MSRV 1.85. `cargo tree --workspace` shows that both still
   link `sutram-compress` with `default,zstd`. Built standalone, they link it
   with no features. Consequences:
   - a workspace `cargo test` never exercises the configuration a crates.io
     user of `sutram-ntfs` or `sutram-hfs` actually compiles;
   - a workspace MSRV (1.85) job would fail on ruzstd even though both
     crates are 1.85-clean on their own;
   - a missing feature in some crate's `Cargo.toml` can be masked by a
     sibling that enables it, and that crate then fails only after
     publication.

   `cargo build -p <crate>` inside the workspace avoids unification, but
   then the workspace runs one invocation per crate, like (b), and loses
   its speed advantage.
4. **What (a) would break in §1.** The rule "never a cargo workspace member"
   would go. In practice member crates stay publishable: `cargo publish -p`
   rewrites path dependencies to their versions, and since no crate uses
   `workspace = true` inheritance, each `Cargo.toml` stays valid outside the
   repo. Publishing itself is not the problem. The problem is item 3: CI
   would stop proving that each crate builds and tests the way it ships.

## Decision

**Option (b): iterate `ci/crates.txt` with one shared `CARGO_TARGET_DIR`.**

Measured CPU cost was within 5% between the options: 2% on cold builds and
0–5% on warm rebuilds. (a) had a 14% smaller target dir, 21% fewer cold
units, and better wall-clock parallelism from a single cargo invocation.
Those gains are real but modest. The disk and unit savings come from
feature unification, and unification is exactly what stops the build from
verifying that each crate works standalone, the property §1 protects. (b)
costs about 2% more CPU and some serial wall time (about 0.25 s of cargo
overhead per crate, plus less cross-crate parallelism), and in exchange
each crate is built and tested the way its consumers will build it. (a)
also needs `exclude` entries for
the differential tools.

The decision is not a matter of taste. It would flip if the crates stopped
being published independently, for example if they were merged into one
published facade crate. In that case the speed and single-lockfile benefits
of (a) would win, and §1 would be rewritten instead.

## Consequences

- `ci/crates.txt` is the single list of open crates. Root CI and publishing
  both follow it in order. `ci/check-crates.sh` verifies three things: every
  listed directory has a `Cargo.toml`, every top-level `sutram-*/Cargo.toml`
  is listed, and every crate comes after its `path` dependencies.
- Root CI (`.github/workflows/ci.yml`) runs `ci/check-crates.sh`, then loops
  over the list with one shared `CARGO_TARGET_DIR`. Per-crate
  `.github/workflows` copies are no longer the source of truth (§7).
- No crate commits a lockfile (§7 `.gitignore`). CI therefore resolves the
  latest compatible versions on each run, the same versions a fresh
  consumer would get. A cache key for the shared target dir should hash all
  the `Cargo.toml` files, because no lockfile exists to hash.
- The layer order also gives the publish order. Since 1.90, cargo can order
  a publish itself with `publish --workspace`, but only inside a workspace,
  so under (b) the list provides the order.

## What is in `ci/crates.txt` and what is not

Included: the 23 top-level `sutram-*` crates. These are the open,
independently publishable library and binary crates. Layers follow the
longest chain of `path` dependencies, counting normal, dev and build
dependencies:

| Layer | Crates |
|-------|--------|
| 0 | sutram-io, sutram-magic, sutram-compress, sutram-artifacts |
| 1 | sutram-fs |
| 2 | sutram-part, -fat, -exfat, -ntfs, -ext4, -xfs, -btrfs, -f2fs, -hfs, -apfs, -archive, -reputation |
| 3 | sutram-aff4, sutram-analyze (dev-dep on sutram-fat), sutram-capi, sutram-fsd |
| 4 | sutram-report |
| 5 | sutram-cli (dev-dep on sutram-report) |

Excluded:

- **`gui/src-tauri`** (`sutramfs-desktop`, `publish = false`, own
  `[workspace]`). Building it needs the Next.js export in `../out`
  (`frontendDist`), Tauri system libraries on Linux (WebKitGTK), `protoc`,
  and a much larger dependency tree. It already has its own pipeline,
  `desktop-release.yml`. Adding it to the per-crate loop would make every
  row of the matrix depend on Node and WebKit.
- **`differential/tools/sutram-decode` and `sutram-hashwalk`.** These are
  test helpers for the differential harness, built with
  `differential/run.py --build`. They are not open crates (`sutram-hashwalk`
  is `publish = false`) and they sit at a different depth
  (`../../../sutram-io`). They also only compile code from crates already in
  the list. If they need a CI job, it belongs to the differential-harness
  job, not this list.
- **`sutram-*/fuzz`** (10 crates, `publish = false`, own `[workspace]`).
  They need nightly and `cargo-fuzz`. The parent crates' own comments say
  the fuzz crate "stays out of the build graph". A nightly fuzz-build job
  can loop over them separately.

`ci/check-crates.sh` checks only top-level `sutram-*/Cargo.toml` for
completeness, so these exclusions do not trip it.
