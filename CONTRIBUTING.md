# Contributing

## Developer Certificate of Origin

Every non-merge commit in a pull request must have a `Signed-off-by:` trailer
matching the commit author's name and email. By signing off, you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/).

Use `git commit -s` to add your sign-off when committing.

To sign off commits already on your branch:
`git rebase --signoff origin/main && git push --force-with-lease`.

The `DCO sign-off` check runs on `pull_request`, so the workflow file comes
from the pull request itself. Any change to `.github/workflows/dco.yml` is a
change to the merge gate and needs explicit review. There is no exemption
for bots: commits made in the GitHub web editor or by a bot need the same
trailer (enable "Require contributors to sign off on web-based commits" in the
repository settings for web commits).

## Parser fuzz tests

With `rustup toolchain install nightly` and
`cargo install cargo-fuzz --version 0.13.2 --locked`:

```sh
fuzz/run_all.sh 60             # 60 seconds per parser, plus build time
fuzz/run_all.sh 60 sutram-fat  # run just one parser
```

Each invocation prints a fresh `fuzz/runs/run.*` directory containing the
logs, working corpora, and any failure artifacts. A target that fails to
build or run, or writes a failure artifact, makes the overall command fail;
the remaining targets still run. Ordinary parse errors are expected and do
not fail the fuzz test. Each input has a 25-second timeout, and the runner
sets a 2 GiB memory limit. The slow-input reporting threshold is above the
per-input timeout; a timed-out input still fails the run. The runner covers
the ten parser `parse_image`
targets, not standalone codec targets. Generated corpora and artifacts are
ignored by Git. Public CI uploads only status summaries, never failure inputs,
corpora, or raw parser logs.
The default build cache is inside the run directory. Set `CARGO_TARGET_DIR`
to an absolute scratch path to reuse one cache across sequential runs; use
separate caches for concurrent runners because the binaries have the same name.

The `fuzz_seeds` integration test in each parser crate validates at least five
unique deterministic images of at most 1 MiB. Filesystem seeds must mount,
walk, and yield a readable file; partition seeds validate the intended container
and its partition data or verified-boot metadata. These are synthetic fixtures,
not a substitute for the full format tests (for example, FAT seeds use FAT12
because valid FAT16/32 volumes do not fit the seed size limit). To generate the
baseline without running the fuzzer:

```sh
SUTRAM_FUZZ_SEED_DIR="$PWD/sutram-fat/fuzz/corpus/parse_image" \
  cargo test --manifest-path sutram-fat/Cargo.toml --test fuzz_seeds
```
