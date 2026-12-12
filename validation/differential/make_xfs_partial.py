#!/usr/bin/env python3
"""Make an XFS partial-reuse fixture in a privileged Linux container (see README)."""
from __future__ import annotations

import argparse
import errno
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from harness.fixture import file_truth, write_truth

BLOCK = 4096
MIB = 1 << 20
BASE_IMAGE = "debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
EXTENT = re.compile(r"^\s*\d+:\s*(\d+)\.\.\s*\d+:\s*(\d+)\.\.\s*\d+:\s*(\d+):", re.M)


def run(*args: str | Path) -> str:
    return subprocess.check_output(args, text=True, env=dict(os.environ, LC_ALL="C"))


def map_file(path: Path) -> tuple[int, list[tuple[int, int, int]], str]:
    output = run("filefrag", "-v", f"-b{BLOCK}", path)
    extents = [(int(l) * BLOCK, int(p) * BLOCK, int(n) * BLOCK) for l, p, n in EXTENT.findall(output)]
    if not extents or any(word in output for word in ("delalloc", "unwritten", "unknown_loc")):
        raise ValueError(f"no fully materialized extents for {path.name}:\n{output}")
    return path.stat().st_ino, extents, output.replace(str(path), path.name)


def fill_disk(path: Path) -> None:
    # Reserve (unwritten) blocks before deleting A so B has to reuse A's
    # freed data blocks. Keep B's inode live the whole time to avoid inode reuse.
    with path.open("wb") as filler:
        offset, chunk = 0, 128 * MIB
        while chunk >= BLOCK:
            try:
                os.posix_fallocate(filler.fileno(), offset, chunk)
                offset += chunk
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
                chunk //= 2


def payload(tag: str, blocks: int) -> bytes:
    return b"".join(hashlib.sha256(f"{tag}:{i}".encode()).digest() * (BLOCK // 32) for i in range(blocks))


def put(path: Path, data: bytes) -> None:
    with path.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.utime(path, (1704153600, 1704153600))


def inode_offset(image: Path, inode: int) -> int:
    output = run("xfs_db", "-r", "-c", f"convert inode {inode} fsbyte", image)
    m = re.fullmatch(r"\s*0x([0-9a-fA-F]+)\s*\(\d+\)\s*", output)
    if not m:
        raise ValueError(f"could not convert XFS inode {inode} to bytes: {output!r}")
    offset = int(m[1], 16)
    with image.open("rb") as f:
        f.seek(offset)
        if f.read(2) != b"IN":
            raise ValueError(f"XFS inode magic missing at xfs_db offset {offset}")
    return offset


def populate(image: Path, mount: Path) -> tuple[list[dict], dict]:
    with image.open("xb") as f:
        f.truncate(384 * MIB)
    loop = run("losetup", "--find", "--show", image).strip()
    mounted = False
    control, target, reuse = (mount / name for name in ("control.bin", "target-a.bin", "reuse-b.bin"))
    contents = [payload("control", 1), payload("target-a", 8192), payload("reuse-b", 2048)]
    try:
        mkfs = run("mkfs.xfs", "-m", "uuid=10731073-1073-4073-8073-107310731073", "-b", f"size={BLOCK}", loop)
        run("mount", "-t", "xfs", loop, mount)
        mounted = True
        put(control, contents[0])
        put(target, contents[1])
        reuse.touch()
        fill_disk(mount / "allocator-filler")
        before = [map_file(control), map_file(target)]
        target.unlink()
        run("sync")
        run("umount", mount)
        mounted = False
        run("mount", "-t", "xfs", loop, mount)
        mounted = True
        put(reuse, contents[2])
        after = map_file(reuse)
        run("umount", mount)
        mounted = False
    finally:
        try:
            if mounted:
                run("umount", mount)
        finally:
            run("losetup", "-d", loop)

    files = []
    with image.open("rb") as stream:
        for path, deleted, data, (ino, extents, _) in zip(
            (control, target, reuse), (False, True, False), contents, (*before, after)
        ):
            files.append(file_truth(stream, f"/{path.name}", deleted, data,
                                    inode_offset(image, ino), extents, BLOCK))
    overwritten = files[1]["overwritten_ranges"]
    # Verify the post-delete file occupies original blocks with changed bytes,
    # not merely that a metadata write happened to alter target data.
    if files[1]["recovery_state"] != "partial" or not any(
        span["offset"] < p + n and p < span["offset"] + span["length"]
        for span in overwritten for _, p, n in after[1]
    ):
        raise RuntimeError("allocator did not reproduce partial reuse by reuse-b.bin; no fixture published")
    generation = {
        "container": BASE_IMAGE,
        "command": "python3 /fixture/make_xfs_partial.py --output-dir /output",
        "kernel": run("uname", "-r").strip(),
        "architecture": run("uname", "-m").strip(),
        "xfsprogs": run("xfs_db", "-V").strip(),
        "e2fsprogs": run("dpkg-query", "-W", "-f=${Version}", "e2fsprogs"),
        "python": run("python3", "--version").strip(),
        "mkfs_geometry": mkfs.replace(loop, "<loop>").strip(),
        "filefrag": {f["path"]: m[2] for f, m in zip(files, (*before, after))},
    }
    return files, generation


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", type=Path, required=True)
    out = p.parse_args().output_dir
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp, tempfile.TemporaryDirectory() as mount:
        image = Path(tmp) / "xfs-partial.img"
        sidecar = Path(tmp) / "xfs-partial.truth.json"
        files, generation = populate(image, Path(mount))
        write_truth(image, sidecar, files, generation)
        image.replace(out / image.name)
        sidecar.replace(out / sidecar.name)


if __name__ == "__main__":
    main()
