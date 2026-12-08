#!/bin/bash
# Synthetic NTFS (no NTFS formatter on macOS): streams records via the sutram-ntfs example.
# usage: build_ntfs.sh <out.img> <nfiles> <ndeleted> [seed]
set -euo pipefail
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
cargo run -q --manifest-path "$REPO/sutram-ntfs/Cargo.toml" --release --example gen_perf_ntfs -- "$@"
ls -l "$1"
