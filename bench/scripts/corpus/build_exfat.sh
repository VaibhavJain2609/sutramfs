#!/bin/bash
# exFAT with an explicit 4 KiB cluster (hdiutil's default cluster is far larger and
# wastes disk on 100k+ small files).
# usage: build_exfat.sh <out.img> <size> <nfiles> <ndel> [seed]
set -euo pipefail
OUT="$1"; SIZE="$2"; N="$3"; D="$4"; SEED="${5:-1337}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${SUTRAM_BENCH_HOME:-$HOME/sutram-bench}/work"; mkdir -p "$W"; rm -f "$W/t.sparseimage" "$W/t.cdr"
hdiutil create -size "$SIZE" -layout NONE -type SPARSE "$W/t" >/dev/null
DEV=$(hdiutil attach -nomount -nobrowse "$W/t.sparseimage" | awk 'NR==1{print $1}')
RDEV=${DEV/disk/rdisk}
newfs_exfat -c 8 -v PERF "$RDEV"
MP="$W/mnt"; mkdir -p "$MP"
diskutil mount -mountPoint "$MP" "$DEV"
mdutil -i off "$MP" >/dev/null 2>&1 || true
python3 "$HERE/gen_tree.py" "$MP" "$N" "$D" "$SEED"
sync; df -h "$MP" | tail -1
diskutil unmount "$MP" >/dev/null
hdiutil detach "$DEV" >/dev/null
hdiutil convert "$W/t.sparseimage" -format UDTO -o "$W/t" >/dev/null
mv "$W/t.cdr" "$OUT"; rm -f "$W/t.sparseimage"
ls -l "$OUT"
