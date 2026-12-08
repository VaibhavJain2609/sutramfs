#!/usr/bin/env python3
"""Import the 170 rows of the first (Dec 2026) perf study into results/history.jsonl.

usage: import_legacy.py <legacy results.jsonl> [--out PATH]

Every imported row gets status "legacy-warm-unvalidated": those runs were warm
cache only, n=3..5, on a loaded host, without CV gating or coverage matching.
Absolute scratch paths are rewritten to $LEGACY_ROOT so no host path is committed.
Idempotent: rows already imported (same legacy_index) are skipped.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

STATUS = "legacy-warm-unvalidated"


def scrub(v):
    if isinstance(v, str):
        return v.replace("/tmp/sutram-perf", "$LEGACY_ROOT").replace(str(Path.home()), "$HOME")
    if isinstance(v, list):
        return [scrub(x) for x in v]
    if isinstance(v, dict):
        return {k: scrub(x) for k, x in v.items()}
    return v


def convert(i: int, old: dict) -> dict:
    row: dict = {"schema": common.SCHEMA, "status": STATUS, "legacy_index": i,
                 "source": "legacy perf study 2026-12-08 (results.jsonl row %d)" % i,
                 "cache": "warm", "tag": old.get("tag"), "label": old.get("label")}
    if "wall_med" in old:
        samples = [r["wall"] for r in old.get("runs", []) if "wall" in r]
        row.update(n=old.get("n"), median=old["wall_med"], min=old.get("wall_min"),
                   max=old.get("wall_max"), cpu_med=old.get("cpu_med"),
                   user_med=old.get("user_med"), sys_med=old.get("sys_med"),
                   peak_rss_mib=old.get("rss_mib"), rc=old.get("rc"), cmd=old.get("cmd"),
                   result=old.get("result"))
        if samples:
            row["samples"] = samples
            m = statistics.mean(samples)
            row["cv"] = statistics.pstdev(samples) / m if m else None
    else:  # provenance / coverage-audit rows: keep verbatim
        row["kind"] = old.get("kind", "note")
        row["data"] = {k: v for k, v in old.items() if k not in ("tag", "label")}
    return scrub(row)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("legacy")
    ap.add_argument("--out", type=Path, default=common.RESULTS)
    a = ap.parse_args()
    have = {r.get("legacy_index") for r in common.read_rows(a.out) if r.get("status") == STATUS}
    new = []
    for i, line in enumerate(Path(a.legacy).read_text().splitlines(), 1):
        if line.strip() and i not in have:
            new.append(convert(i, json.loads(line)))
    # legacy rows get L-prefixed ids that match their original row number
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "a") as f:
        for r in new:
            r["id"] = "L%04d" % r["legacy_index"]
            f.write(json.dumps(r, sort_keys=True) + "\n")
    print(f"imported {len(new)} legacy rows into {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
