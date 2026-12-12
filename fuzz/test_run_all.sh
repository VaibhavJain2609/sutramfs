#!/bin/sh
# Exercise runner control flow with a fake cargo, never a crashing parser.
set -eu

script=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)/run_all.sh
tmp=$(CDPATH='' cd -P -- "${TMPDIR:-/tmp}" && pwd -P)
scratch=$(mktemp -d "$tmp/sutram-runner-test.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
repo="$scratch/test workspace"
mkdir -p "$repo/fuzz" "$scratch/bin"
cp "$script" "$repo/fuzz/run_all.sh"
runner="$repo/fuzz/run_all.sh"

cat >"$scratch/bin/cargo" <<'MOCK'
#!/bin/sh
set -eu
case "$2" in
    test)
        [ "${MOCK_SEED_ERROR:-}" = 0 ] || exit 1
        test -d "$SUTRAM_FUZZ_SEED_DIR"
        ;;
    fuzz)
        case "$5" in */sutram-fat/fuzz) selected=1 ;; *) selected=0 ;; esac
        printf '%s\n' "$5" >> "$MOCK_CALLS"
        timeout=0
        memory=0
        slow_units=0
        for arg; do
            case "$arg" in
                -artifact_prefix=*) artifacts=${arg#*=} ;;
                -timeout=25) timeout=1 ;;
                -rss_limit_mb=2048) memory=1 ;;
                -report_slow_units=60) slow_units=1 ;;
            esac
        done
        test -d "$artifacts"
        test "$timeout$memory$slow_units" = 111
        case "$selected:${MOCK_FUZZ_RESULT:-}" in
            1:artifact) : >"${artifacts}mock-failure" ;;
            1:exit) exit 1 ;;
        esac
        ;;
    *) exit 99 ;;
esac
MOCK
chmod +x "$scratch/bin/cargo"
PATH="$scratch/bin:$PATH"
MOCK_CALLS="$scratch/calls"
export PATH MOCK_CALLS

expect_status() {
    expected=$1
    shift
    actual=0
    "$runner" "$@" >"$scratch/log" 2>&1 || actual=$?
    if [ "$actual" -ne "$expected" ]; then
        printf 'Expected exit %s, got %s for %s\n' "$expected" "$actual" "$*" >&2
        cat "$scratch/log" >&2
        exit 1
    fi
}

expect_status 2
expect_status 2 0
expect_status 2 -1
expect_status 2 2147483648
expect_status 2 99999999999999999
expect_status 2 0.5
expect_status 2 1 ''
expect_status 2 1 'sutram-fat sutram-hfs'
expect_status 2 1 unknown
expect_status 2 1 sutram-fat extra
[ ! -e "$repo/fuzz/runs" ]

export MOCK_SEED_ERROR=0 MOCK_FUZZ_RESULT=none
expect_status 0 1 sutram-fat
[ "$(cat "$MOCK_CALLS")" = "$repo/sutram-fat/fuzz" ]
export MOCK_FUZZ_RESULT=artifact
: >"$MOCK_CALLS"
expect_status 1 1
[ "$(wc -l <"$MOCK_CALLS" | tr -d '[:space:]')" -eq 10 ]
test -n "$(find "$repo/fuzz/runs" -name mock-failure -print)"
export MOCK_FUZZ_RESULT=exit
expect_status 1 1 sutram-fat
export MOCK_FUZZ_RESULT=none
expect_status 0 1 sutram-fat # Old artifacts must not affect the new run.
export MOCK_SEED_ERROR=1
: >"$MOCK_CALLS"
expect_status 1 1 sutram-fat
[ ! -s "$MOCK_CALLS" ]
[ "$(find "$repo/fuzz/runs" -type d -name 'run.*' | wc -l | tr -d '[:space:]')" -eq 5 ]
printf 'Runner checks passed\n'
