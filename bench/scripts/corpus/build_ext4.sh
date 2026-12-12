#!/bin/bash
# ext4 via mke2fs -d (populates from a generated tree; no mount, no root).
# usage: build_ext4.sh <out.img> <blocks_4k> <nfiles> <ndel> [seed] [--aged]
# --aged requires e2fsck and debugfs to index a wide directory and then delete
# files in the image. Without that option, gen_tree deletions precede formatting.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/publish_image.sh"
new_image_path "$1"
BLOCKS="$2"; N="$3"; D="$4"; SEED="${5:-1337}"; MODE="${6:-}"
[[ -z "$MODE" || "$MODE" == --aged ]]
if [[ ! "$BLOCKS" =~ ^[1-9][0-9]*$ || ! "$N" =~ ^(0|[1-9][0-9]*)$ || ! "$D" =~ ^(0|[1-9][0-9]*)$ ]]; then
    printf 'Expected decimal block, file and deletion counts\n' >&2
    exit 1
fi
if [[ "$MODE" == --aged ]]; then
    command -v e2fsck >/dev/null
    command -v debugfs >/dev/null
fi
WORK="$(mktemp -d "$(dirname "$OUT")/.ext4-XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"
IMAGE="$WORK/volume.img"
mkdir "$TREE"
python3 "$HERE/gen_tree.py" "$TREE" "$N" "$D" "$SEED"
INODES=$((N + N / 5))
if [[ "$MODE" == --aged ]]; then
    mkdir "$TREE/wide"
    for ((i=0; i<1024; i++)); do
        printf 'synthetic directory index fixture %d\n' "$i" > "$TREE/wide/entry-$i.txt"
    done
    INODES=$((INODES + 1024 + 128))
fi
# Create a regular file before handing the private path to filesystem tools.
: > "$IMAGE"
mke2fs -q -t ext4 -b 4096 -I 256 -N "$INODES" -L PERF -d "$TREE" "$IMAGE" "$BLOCKS"
if [[ "$MODE" == --aged ]]; then
    rc=0
    e2fsck -fyD "$IMAGE" || rc=$?
    [[ "$rc" -le 1 ]]
    for ((i=0; i<32; i++)); do
        printf 'rm /wide/entry-%d.txt\n' "$i"
    done > "$WORK/delete"
    debugfs -w -f "$WORK/delete" "$IMAGE"
    e2fsck -fn "$IMAGE"
    # debugfs can exit 0 even when an individual command fails. Require
    # read-only evidence that the wide directory is indexed and that every
    # intended dirent is present in precisely its expected live/deleted state.
    LC_ALL=C debugfs -R 'stat /wide' "$IMAGE" > "$WORK/wide-stat"
    LC_ALL=C debugfs -R 'ls -d -p /wide' "$IMAGE" > "$WORK/wide-entries"
    python3 -I - "$WORK/wide-stat" "$WORK/wide-entries" <<'PY'
from collections import Counter
from pathlib import Path
import re
import sys

stat = Path(sys.argv[1]).read_text()
flags = re.search(r'^Inode: .*\bFlags: (0x[0-9a-fA-F]+)\s*$', stat, re.MULTILINE)
if not flags or not (int(flags[1], 16) & 0x1000):  # EXT4_INDEX_FL
    sys.exit("Expected an indexed ext4 /wide directory")

entries = Counter()
for line in Path(sys.argv[2]).read_text().splitlines():
    match = re.fullmatch(r'/(\d+)/[^/]+/[^/]+/[^/]+/(entry-\d+\.txt)/\d+/', line)
    if match:
        entries[(match[2], int(match[1]) == 0)] += 1
expected = Counter((f"entry-{index}.txt", index < 32) for index in range(1024))
if entries != expected:
    sys.exit("Expected 32 deleted /wide entries and exactly 992 live siblings")
print("Verified indexed /wide: 32 deleted entries, 992 live siblings")
PY
fi
publish_image "$IMAGE" "$OUT"
