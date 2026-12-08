#!/usr/bin/env python3
"""Check every corpus image against bench/corpus.json (size + SHA-256).

usage: verify_corpus.py [--only NAME ...] [--quick] [--manifest PATH]

Images are resolved under $SUTRAM_BENCH_HOME (default ~/sutram-bench).
--quick checks presence and size only. Exit 0 only if every selected image
matches; images marked "optional": true may be absent (reported as SKIP).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def image_path(entry: dict) -> Path:
    return Path(common.expand(entry["path"]))


def verify(entries: list[dict], quick: bool = False) -> list[tuple[str, str, str]]:
    out = []
    for e in entries:
        p = image_path(e)
        if not p.exists():
            out.append((e["name"], "SKIP" if e.get("optional") else "MISSING", str(p)))
            continue
        size = p.stat().st_size
        if size != e["bytes"]:
            out.append((e["name"], "BAD-SIZE", f"{size} != {e['bytes']}"))
            continue
        if quick:
            out.append((e["name"], "OK-SIZE", str(size)))
            continue
        h = common.sha256_file(p)
        out.append((e["name"], "OK" if h == e["sha256"] else "BAD-HASH", h))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--manifest", type=Path, default=common.CORPUS_MANIFEST)
    a = ap.parse_args()
    entries = json.loads(a.manifest.read_text())["images"]
    if a.only:
        entries = [e for e in entries if e["name"] in a.only]
    bad = 0
    for name, status, detail in verify(entries, a.quick):
        print(f"{status:9} {name:28} {detail}")
        bad += status not in ("OK", "OK-SIZE", "SKIP")
    print(f"{len(entries) - bad}/{len(entries)} ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
