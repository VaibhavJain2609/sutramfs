#!/bin/bash
# ext4 via mke2fs -d (populates from a generated tree; no mount, no root).
# Note: mke2fs -d copies live files only, so ext4.img has no deleted-entry remnants.
# usage: build_ext4.sh <out.img> <blocks_4k> <nfiles> <ndel> [seed]
set -euo pipefail
OUT="$1"; BLOCKS="$2"; N="$3"; D="$4"; SEED="${5:-1337}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${SUTRAM_BENCH_HOME:-$HOME/sutram-bench}/work/ext4-tree"; rm -rf "$W"; mkdir -p "$W"
python3 "$HERE/gen_tree.py" "$W" "$N" "$D" "$SEED"
rm -f "$OUT"
mke2fs -q -t ext4 -b 4096 -I 256 -N $((N + N / 5)) -L PERF -d "$W" "$OUT" "$BLOCKS"
rm -rf "$W"
ls -l "$OUT"
