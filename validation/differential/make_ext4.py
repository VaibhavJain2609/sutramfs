#!/usr/bin/env python3
"""Generate a deterministic ext4 test image for the differential harness.

    python3 validation/differential/make_ext4.py [--out validation/differential/images/ext4-gen.img]

Why this exists: the checked-in-by-convention `images/ext4.img` is 32 MiB of
zero bytes (no superblock), so neither TSK nor sutramfs can parse it. This
script builds a small, reproducible ext4 volume with `mke2fs -d` (e2fsprogs
>= 1.43, or the Android platform-tools build) from a seeded source tree.

Limitations: `mke2fs -d` can only populate *live* files; it cannot produce
deleted inodes/dirents. Deleted-entry recall for ext4 therefore needs an
image made on a real kernel (see README.md "Adding images").
"""
from __future__ import annotations

import argparse
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXED_EPOCH = 1_700_000_000  # 2023-11-14T22:13:20Z


def build_tree(root: Path) -> None:
    rng = random.Random(0x5757)  # fixed seed
    (root / "dir1" / "deep" / "deeper").mkdir(parents=True)
    (root / "many").mkdir()
    (root / "hello.txt").write_text("hello ext4\n")
    (root / "empty").write_bytes(b"")
    (root / "one_block.bin").write_bytes(bytes(rng.getrandbits(8) for _ in range(4096)))
    (root / "dir1" / "big.bin").write_bytes(bytes(rng.getrandbits(8) for _ in range(300_000)))
    (root / "dir1" / "deep" / "nested.md").write_text("# nested\n")
    (root / "dir1" / "deep" / "deeper" / "leaf.txt").write_text("leaf\n")
    (root / "spaced ünicode name.txt").write_text("unicode\n")
    # >1 block of dirents so the directory needs multiple blocks / htree
    for i in range(300):
        (root / "many" / f"file_{i:04d}_with_a_reasonably_long_name.dat").write_bytes(
            f"payload {i}\n".encode()
        )
    os.symlink("hello.txt", root / "fast_link")  # inline (fast) symlink
    os.symlink("dir1/deep/deeper/" + "x" * 80, root / "slow_link")  # block symlink
    os.link(root / "hello.txt", root / "dir1" / "hardlink_to_hello.txt")
    # Distinct, sub-second mtimes/atimes so timestamp comparison is meaningful.
    for n, p in enumerate(sorted(root.rglob("*"))):
        if p.is_symlink():
            continue
        ns = (FIXED_EPOCH + n * 3601) * 1_000_000_000 + 123_456_789
        os.utime(p, ns=(ns + 7_000_000_000, ns))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(HERE / "images" / "ext4-gen.img"))
    ap.add_argument("--size", default="16M")
    args = ap.parse_args()
    mke2fs = shutil.which("mke2fs") or shutil.which("mkfs.ext4")
    if not mke2fs:
        print("mke2fs not found (brew install e2fsprogs)", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "src"
        src.mkdir()
        build_tree(src)
        if out.exists():
            out.unlink()
        env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(FIXED_EPOCH))
        cmd = [
            mke2fs, "-q", "-t", "ext4", "-b", "4096", "-I", "256",
            "-L", "SUTRAMEXT4", "-U", "5a7e0000-0000-4000-8000-000000000001",
            "-E", "hash_seed=5a7e0000-0000-4000-8000-000000000002",
            "-d", str(src), str(out), args.size,
        ]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout + r.stderr, file=sys.stderr)
            return r.returncode
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
