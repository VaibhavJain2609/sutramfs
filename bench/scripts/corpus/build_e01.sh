#!/bin/bash
# E01 from a raw image with libewf. Case metadata is fixed so the only
# non-determinism is libewf's acquisition timestamp (record the SHA-256 after building).
# usage: build_e01.sh <raw.img> <out-basename-without-.E01> <fast|best|none>
set -euo pipefail
IN="$1"; OUT="$2"; C="${3:-fast}"
rm -f "$OUT".E01 "$OUT".E02
ewfacquirestream -q -f encase6 -b 64 -P 512 -c "$C" -M logical -C case -D desc -e examiner -E ev -N notes -t "$OUT" < "$IN"
ls -l "$OUT".E0*
