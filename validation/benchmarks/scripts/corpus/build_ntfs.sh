#!/bin/bash
# Synthetic NTFS (no NTFS formatter on macOS): streams records via the sutram-ntfs example.
# usage: build_ntfs.sh <out.img> <nfiles> <ndeleted> [seed]
set -euo pipefail
if [[ "$#" -lt 3 || "$#" -gt 4 ]]; then
    printf 'usage: build_ntfs.sh <out.img> <nfiles> <ndeleted> [seed]\n' >&2
    exit 2
fi
# Validate before invoking an alternate generator or creating scratch files.
python3 -I - "$2" "$3" "${4-1}" <<'PY'
import sys

args = sys.argv[1:]
if not all(value.isascii() and value.isdecimal() for value in args):
    sys.exit("expected decimal file and deletion counts and optional seed")
files, deleted, seed = map(int, args)
# Keep this in sync with MAX_FILES in gen_perf_ntfs.rs (the retained recipe).
if files > 1_000_000:
    sys.exit("file count must not exceed 1,000,000")
if deleted > files:
    sys.exit("deletion count must not exceed file count")
if not 0 < seed < 2**64:
    sys.exit("seed must be a nonzero unsigned 64-bit integer")
PY
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../../.." && pwd)"
source "$HERE/publish_image.sh"
new_image_path "$1"
shift
WORK="$(mktemp -d "$(dirname "$OUT")/.ntfs-XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
if [[ -n "${SUTRAM_NTFS_GENERATOR:-}" ]]; then
    "$SUTRAM_NTFS_GENERATOR" "$WORK/volume.img" "$@"
else
    cargo run -q --manifest-path "$REPO/crates/formats/sutram-ntfs/Cargo.toml" --release --example gen_perf_ntfs -- "$WORK/volume.img" "$@"
fi
publish_image "$WORK/volume.img" "$OUT"
