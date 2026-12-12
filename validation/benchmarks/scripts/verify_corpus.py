#!/usr/bin/env python3
"""Check every corpus image against validation/benchmarks/corpus.json (size + SHA-256).

usage: verify_corpus.py [--only NAME ...] [--quick] [--manifest PATH]

Images are resolved under $SUTRAM_BENCH_HOME (default ~/sutram-bench).
--quick checks presence and size only. Exit 0 only if every selected image
matches; images marked "optional": true may be absent (reported as SKIP).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def image_path(entry: dict) -> Path:
    return Path(common.expand(entry["path"]))


def load_manifest(path: Path) -> list[dict]:
    manifest = json.loads(path.read_text())
    if (not isinstance(manifest, dict) or set(manifest) != {"schema", "images"}
            or type(manifest["schema"]) is not int or manifest["schema"] != 1):
        raise ValueError("expected corpus manifest schema 1 with schema and images fields")
    entries = manifest.get("images")
    if not isinstance(entries, list) or not entries:
        raise ValueError("manifest must contain at least one image")
    required = {"name", "path", "bytes", "sha256", "build_command", "depends_on", "byte_reproducible"}
    allowed = required | {"optional", "synthetic", "notes"}
    names, paths = set(), set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("expected an image object")
        if required - entry.keys() or entry.keys() - allowed:
            raise ValueError(f"invalid image fields: missing={sorted(required - entry.keys())}, "
                             f"unknown={sorted(entry.keys() - allowed)}")
        name, image, build = (entry[field] for field in ("name", "path", "build_command"))
        if not all(isinstance(value, str) and value.strip() and "\0" not in value for value in (name, image)):
            raise ValueError("each image requires nonempty name and path strings")
        if build is not None and not (isinstance(build, str) and build.strip()):
            raise ValueError(f"{name}: build_command must be nonempty text or null when unavailable")
        size, sha = entry["bytes"], entry["sha256"]
        if type(size) is not int or size <= 0 or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError(f"{name}: invalid bytes or SHA-256")
        for field in ("byte_reproducible", "optional", "synthetic"):
            if field in entry and type(entry[field]) is not bool:
                raise ValueError(f"{name}: {field} must be a boolean")
        if "notes" in entry and not isinstance(entry["notes"], str):
            raise ValueError(f"{name}: notes must be a string")
        deps = entry["depends_on"]
        if (not isinstance(deps, list) or any(not isinstance(dep, str) or dep not in names for dep in deps)
                or len(set(deps)) != len(deps)):
            raise ValueError(f"{name}: depends_on must list distinct earlier images")
        resolved = image_path(entry).resolve()
        if name in names or resolved in paths:
            raise ValueError(f"{name}: duplicate image name or path")
        names.add(name)
        paths.add(resolved)
    return entries


def verify(entries: list[dict], quick: bool = False) -> list[tuple[str, str, str]]:
    out = []
    for e in entries:
        p = image_path(e)
        try:
            size = p.stat().st_size
            if not p.is_file():
                out.append((e["name"], "UNREADABLE", "expected a regular file"))
            elif size != e["bytes"]:
                out.append((e["name"], "BAD-SIZE", f"{size} != {e['bytes']}"))
            elif quick:
                out.append((e["name"], "OK-SIZE", str(size)))
            else:
                h = common.sha256_file(p)
                out.append((e["name"], "OK" if h == e["sha256"] else "BAD-HASH", h))
        except FileNotFoundError:
            out.append((e["name"], "SKIP" if e.get("optional") else "MISSING", str(p)))
        except OSError as exc:
            out.append((e["name"], "UNREADABLE", str(exc)))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--manifest", type=Path, default=common.CORPUS_MANIFEST)
    a = ap.parse_args()
    try:
        entries = load_manifest(a.manifest)
    except (OSError, ValueError, RuntimeError) as exc:
        ap.error(str(exc))
    if a.only:
        unknown = set(a.only) - {e["name"] for e in entries}
        if unknown:
            ap.error(f"unknown image(s): {', '.join(sorted(unknown))}")
        entries = [e for e in entries if e["name"] in a.only]
    rows = verify(entries, a.quick)
    bad = 0
    for name, status, detail in rows:
        print(f"{status:9} {name:28} {detail}")
        bad += status not in ("OK", "OK-SIZE", "SKIP")
    skipped = sum(status == "SKIP" for _, status, _ in rows)
    print(f"{len(entries) - bad - skipped}/{len(entries)} ok, {skipped} skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
