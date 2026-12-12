#!/bin/bash
# E01 from a raw image with libewf. Record the SHA-256 after acquisition.
# usage: build_e01.sh <raw.img> <out-basename-without-.E01> <fast|best|none>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/publish_image.sh"
IN="$1"; BASE="$2"; C="${3:-fast}"
[[ -f "$IN" ]] || { printf 'Expected a regular input image: %s\n' "$IN" >&2; exit 1; }
new_image_path "$BASE.E01"
[[ ! -e "$BASE.E02" && ! -L "$BASE.E02" ]] || { printf 'Existing E02 segment: %s.E02\n' "$BASE" >&2; exit 1; }
WORK="$(mktemp -d "$(dirname "$OUT")/.e01-XXXXXXXX")"
trap 'rm -rf "$WORK"' EXIT
ewfacquirestream -q -f encase6 -b 64 -P 512 -c "$C" -M logical -C case -D desc -e examiner -E ev -N notes -t "$WORK/image" < "$IN"
[[ ! -e "$WORK/image.E02" ]] || { echo "Expected a single E01 segment" >&2; exit 1; }
verification="$(LC_ALL=C ewfverify -q -d sha256 "$WORK/image.E01")"
printf '%s\n' "$verification"
raw_sha="$(shasum -a 256 < "$IN")"
decoded_sha="$(awk '/^SHA256 hash calculated over data:/ {print $NF}' <<< "$verification")"
[[ -n "$decoded_sha" && "$decoded_sha" == "${raw_sha%% *}" ]]
publish_image "$WORK/image.E01" "$OUT"
