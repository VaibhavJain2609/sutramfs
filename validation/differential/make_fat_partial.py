#!/usr/bin/env python3
"""Make a deterministic, unpartitioned FAT16 recovery fixture and truth JSON."""
from __future__ import annotations

import struct
from pathlib import Path

from harness.fixture import file_truth, write_truth

SECTOR = 512
SECTORS = 8192
FAT_SECTORS = 32
ROOT_ENTRIES = 32
ROOT = (1 + 2 * FAT_SECTORS) * SECTOR
DATA = ROOT + ROOT_ENTRIES * 32


def cluster_offset(cluster: int) -> int:
    return DATA + (cluster - 2) * SECTOR


def build(image: Path, sidecar: Path) -> None:
    # FAT16 BPB: 8125 data clusters, two FATs, two-sector fixed root directory.
    disk = bytearray(SECTORS * SECTOR)
    struct.pack_into("<3s8sHBHBHHBHHHII", disk, 0,
                     b"\xeb\x3c\x90", b"MSDOS5.0", SECTOR, 1, 1, 2, ROOT_ENTRIES,
                     SECTORS, 0xF8, FAT_SECTORS, 32, 64, 0, 0)
    struct.pack_into("<BBBI11s8s", disk, 36, 0x80, 0, 0x29, 0x10731073, b"NO NAME    ", b"FAT16   ")
    disk[510:512] = b"\x55\xaa"
    fat = bytearray(FAT_SECTORS * SECTOR)
    struct.pack_into("<HH", fat, 0, 0xFFF8, 0xFFFF)
    # FAT entries 4, 5, and 7 have been cleared by deletion. Cluster 6 has
    # since been reallocated and written by REUSE.BIN.
    for live_cluster in (2, 6):
        struct.pack_into("<H", fat, live_cluster * 2, 0xFFFF)
    for copy in range(2):
        start = (1 + copy * FAT_SECTORS) * SECTOR
        disk[start:start + len(fat)] = fat

    # Short-name deletions preserve the start cluster and size, but erase the
    # first directory-entry name byte. All blocks carry distinct test bytes.
    layout = [
        ("CONTROL.BIN", 2, b"L", False),
        ("INTACT.BIN", 4, b"I", True),
        ("PARTIAL.BIN", 5, b"ABC", True),
        ("REUSE.BIN", 6, b"R", False),
    ]
    originals = []
    date = ((2024 - 1980) << 9) | (1 << 5) | 2  # 2024-01-02
    for i, (name, start, fills, deleted) in enumerate(layout):
        off = ROOT + i * 32
        stem, ext = name.split(".")
        short = (stem.ljust(8) + ext).encode("ascii")
        if deleted:
            short = b"\xe5" + short[1:]
        original = b"".join(bytes([fill]) * SECTOR for fill in fills)
        struct.pack_into("<11sBBBHHHHHHHI", disk, off, short, 0x20, 0, 0, 0, date, date,
                         0, 0, date, start, len(original))
        physical = cluster_offset(start)
        disk[physical:physical + len(original)] = original
        originals.append((f"/{name}", deleted, original, off, [(0, physical, len(original))]))
    image.parent.mkdir(parents=True, exist_ok=True)
    image.write_bytes(disk)
    with image.open("rb") as stream:
        files = [file_truth(stream, *args, SECTOR) for args in originals]
    write_truth(image, sidecar, files, {"command": "python3 validation/differential/make_fat_partial.py"})


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "images"
    build(out / "fat16-partial.img", out / "fat16-partial.truth.json")
