#!/bin/bash
# Build a synthetic FAT32 / HFS+ / APFS image with hdiutil (macOS, no root).
# usage: build_hdiutil.sh <hdiutil -fs name> <out.img> <size> <nfiles> <ndel> [seed]
# e.g.   build_hdiutil.sh "MS-DOS FAT32" "$SUTRAM_BENCH_HOME/images/fat32.img" 1200m 80000 8000
set -euo pipefail
FS="$1"; OUT="$2"; SIZE="$3"; N="$4"; D="$5"; SEED="${6:-1337}"
HERE="$(cd "$(dirname "$0")" && pwd)"
W="${SUTRAM_BENCH_HOME:-$HOME/sutram-bench}/work"; mkdir -p "$W"; rm -f "$W/t.sparseimage" "$W/t.cdr"
hdiutil create -size "$SIZE" -layout NONE -fs "$FS" -volname PERF -type SPARSE "$W/t" >/dev/null
DEV=$(hdiutil attach -nobrowse -noverify -noautofsck "$W/t.sparseimage" | awk 'NR==1{print $1}')
MP=$(mount | grep "^$DEV" | sed 's/.* on \(.*\) (.*/\1/')
echo "mounted $DEV at $MP"
mdutil -i off "$MP" >/dev/null 2>&1 || true
python3 "$HERE/gen_tree.py" "$MP" "$N" "$D" "$SEED"
sync; df -h "$MP" | tail -1
hdiutil detach "$DEV" >/dev/null
hdiutil convert "$W/t.sparseimage" -format UDTO -o "$W/t" >/dev/null
mv "$W/t.cdr" "$OUT"; rm -f "$W/t.sparseimage"
ls -l "$OUT"
