#!/bin/bash
# Format and verify an empty APFS volume without attaching a disk image.
# Usage: bash build_apfs.sh <out.img> <size>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/publish_image.sh"
new_image_path "$1"
SIZE="$2"
WORK="$(mktemp -d "$(dirname "$OUT")/.apfs-XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
TMP="$WORK/volume.img"
[[ "$SIZE" =~ ^[1-9][0-9]*[kKmMgG]?$ ]] || { printf 'Expected a positive image size\n' >&2; exit 1; }
truncate -s "$SIZE" "$TMP"
/sbin/newfs_apfs -v CORPUS "$TMP"
/sbin/fsck_apfs -n "$TMP"
publish_image "$TMP" "$OUT"
