#!/bin/sh
# Run our parse_image targets locally without writing into the seed corpus.
set -eu

usage() {
    printf 'Usage: %s <seconds> [sutram-crate]\n' "$0" >&2
    exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
case "$1" in
    ''|0*|*[!0123456789]*) usage ;;
esac
[ "${#1}" -le 10 ] && [ "$1" -le 2147483647 ] || usage
seconds=$1
crates='sutram-apfs sutram-btrfs sutram-exfat sutram-ext4 sutram-f2fs sutram-fat sutram-hfs sutram-ntfs sutram-part sutram-xfs'
if [ "$#" -eq 2 ]; then
    case " $crates " in
        *" $2 "*) crates=$2 ;;
        *) usage ;;
    esac
    # Reject an empty selector or a substring spanning multiple crate names.
    case "$2" in
        ''|*' '*) usage ;;
    esac
fi

root=$(CDPATH='' cd -P -- "$(dirname -- "$0")/.." && pwd -P)
mkdir -p "$root/fuzz/runs"
run_dir=$(mktemp -d "$root/fuzz/runs/run.XXXXXXXX")
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$run_dir/target}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"
printf 'Run directory: %s\n' "$run_dir"

status=0
for crate in $crates; do
    fuzz_dir="$root/$crate/fuzz"
    corpus="$run_dir/corpus/$crate"
    artifacts="$run_dir/artifacts/$crate"
    logs="$run_dir/logs/$crate"
    mkdir -p "$corpus" "$artifacts" "$logs"
    summary="$logs/summary.txt"
    printf 'target=%s\nseconds=%s\n' "$crate" "$seconds" >"$summary"

    printf 'Generating seeds for %s\n' "$crate"
    if ! SUTRAM_FUZZ_SEED_DIR="$corpus" cargo +nightly test \
        --manifest-path "$root/$crate/Cargo.toml" --test fuzz_seeds \
        -- seed_corpus --exact >"$logs/seeds.log" 2>&1; then
        printf '%s: seed generation failed; see %s\n' "$crate" "$logs/seeds.log" >&2
        printf 'result=seed_generation_failed\n' >>"$summary"
        status=1
        continue
    fi

    printf 'Running %s (budget: %s seconds)\n' "$crate" "$seconds"
    run_exit=0
    # libFuzzer does not treat zero as disabled. Set the slow-unit threshold
    # above the timeout so normal slow inputs do not create failure artifacts.
    cargo +nightly fuzz run --fuzz-dir "$fuzz_dir" parse_image "$corpus" -- \
        "-dict=$fuzz_dir/parse_image.dict" "-max_total_time=$seconds" \
        -max_len=1048576 -timeout=25 -rss_limit_mb=2048 -report_slow_units=60 \
        "-artifact_prefix=$artifacts/" >"$logs/parse_image.log" 2>&1 || run_exit=$?
    if [ "$run_exit" -ne 0 ]; then
        printf '%s: runner exited unsuccessfully; see %s\n' "$crate" "$logs/parse_image.log" >&2
        status=1
    fi
    printf 'runner_exit=%s\n' "$run_exit" >>"$summary"
    # A saved input is a failure even if the runner somehow reports success.
    # Only the status is safe to include in public CI artifacts.
    if ! saved=$(find "$artifacts" -type f -print); then
        printf '%s: could not check for failure artifacts in %s\n' "$crate" "$artifacts" >&2
        printf 'failure_artifact=unknown\n' >>"$summary"
        status=1
    elif [ -n "$saved" ]; then
        printf '%s: failure artifacts retained in %s\n' "$crate" "$artifacts" >&2
        printf 'failure_artifact=present\n' >>"$summary"
        status=1
    else
        printf 'failure_artifact=absent\n' >>"$summary"
    fi
done
exit "$status"
