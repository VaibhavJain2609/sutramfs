#!/usr/bin/env bash
# Verify ci/crates.txt (FSS-435, docs/adr/0001-build-topology.md):
#   1. every listed directory exists and has a Cargo.toml;
#   2. no directory is listed twice;
#   3. every top-level sutram-*/Cargo.toml in the repo is listed, so a new
#      crate cannot be left out of root CI;
#   4. layer order holds: each crate comes after every crate it names in a
#      `path = "../sutram-*"` dependency.
# Portable to the macOS system bash (3.2): no associative arrays.
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
list=$root/ci/crates.txt
cd "$root" || exit 1

crates=$(grep -vE '^[[:space:]]*(#|$)' "$list" | sed -e 's/[[:space:]]*$//')
fail=0
err() { echo "check-crates: $*" >&2; fail=1; }

seen=" "
for c in $crates; do
  [ -f "$c/Cargo.toml" ] || err "$c is listed but has no $c/Cargo.toml"
  case $seen in *" $c "*) err "$c is listed twice" ;; esac
  for d in $(sed -nE 's/.*path[[:space:]]*=[[:space:]]*"\.\.\/(sutram-[a-z0-9-]+)".*/\1/p' "$c/Cargo.toml" 2>/dev/null); do
    case $seen in *" $d "*) ;; *) err "$c depends on $d, which is not listed before it" ;; esac
  done
  seen="$seen$c "
done

for toml in sutram-*/Cargo.toml; do
  [ -f "$toml" ] || continue
  c=${toml%/Cargo.toml}
  case $seen in *" $c "*) ;; *) err "$c has a Cargo.toml but is missing from ci/crates.txt" ;; esac
done

[ "$fail" -eq 0 ] && echo "check-crates: OK ($(echo $crates | wc -w | tr -d ' ') crates)"
exit "$fail"
