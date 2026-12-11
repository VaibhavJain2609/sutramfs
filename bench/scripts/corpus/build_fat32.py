#!/usr/bin/env python3
"""Populate a macOS-formatted FAT32 image without attaching a device."""

import argparse
import os
import random
import struct
import subprocess
import tempfile
from array import array
from pathlib import Path


END = 0x0FFFFFFF
SECTOR = 512


def entry(name, attributes, cluster, size=0):
    record = bytearray(32)
    record[:11] = name
    record[11] = attributes
    date = ((2024 - 1980) << 9) | (3 << 5) | 15
    struct.pack_into("<7HI", record, 14, 0, date, date, cluster >> 16, 0,
                     date, cluster & 0xFFFF, size)
    return record


class Volume:
    def __init__(self, image):
        self.image = image
        boot = image.read(SECTOR)
        sector_size, sectors_per_cluster, self.reserved, self.copies = struct.unpack_from(
            "<HBHB", boot, 11
        )
        self.fat_sectors, _, _, self.root, self.info, self.backup = struct.unpack_from(
            "<IHHIHH", boot, 36
        )
        if sector_size != SECTOR or sectors_per_cluster != 1 or boot[82:90] != b"FAT32   ":
            raise ValueError("expected FAT32 with 512-byte clusters")
        self.data = self.reserved + self.copies * self.fat_sectors
        total_sectors = struct.unpack_from("<I", boot, 32)[0]
        self.limit = total_sectors - self.data + 2
        self.fat = array("I", [0]) * (self.fat_sectors * SECTOR // 4)
        image.seek(self.reserved * SECTOR)
        self.fat[:2] = array("I", struct.unpack("<II", image.read(8)))
        self.fat[self.root] = END
        self.next_cluster = self.root + 1

    def allocate(self, count):
        first = self.next_cluster
        self.next_cluster += count
        if self.next_cluster > self.limit:
            raise ValueError("FAT32 image full")
        clusters = range(first, self.next_cluster)
        self.link(clusters)
        return clusters

    def link(self, clusters):
        for left, right in zip(clusters, clusters[1:]):
            self.fat[left] = right
        self.fat[clusters[-1]] = END

    def offset(self, cluster):
        return (self.data + cluster - 2) * SECTOR

    def write(self, clusters, data):
        if isinstance(clusters, range):
            self.image.seek(self.offset(clusters[0]))
            self.image.write(data)
        else:
            for index, cluster in enumerate(clusters):
                self.image.seek(self.offset(cluster))
                self.image.write(data[index * SECTOR:(index + 1) * SECTOR])

    def directory(self, records, first=None):
        data = b"".join(records) + bytes(32)
        count = (len(data) + SECTOR - 1) // SECTOR
        if first is None:
            clusters = self.allocate(count)
        elif count > 1:
            clusters = [first, *self.allocate(count - 1)]
            self.link(clusters)
        else:
            clusters = range(first, first + 1)
        self.write(clusters, data)
        return clusters[0]

    def finish(self):
        free = self.fat.count(0) - (len(self.fat) - self.limit)
        for copy in range(self.copies):
            self.image.seek((self.reserved + copy * self.fat_sectors) * SECTOR)
            # macOS runs on little-endian CPUs, as required by FAT.
            self.fat.tofile(self.image)
        for sector in (self.info, self.backup + self.info):
            self.image.seek(sector * SECTOR + 488)
            hint = self.next_cluster if self.next_cluster < self.limit else 0xFFFFFFFF
            self.image.write(struct.pack("<II", free, hint))


def payload_size(rng):
    bucket = rng.randrange(10_000)
    if bucket < 9500:
        return rng.randint(16, 384)
    if bucket < 9950:
        return rng.randint(512, 8192)
    if bucket < 9995:
        return rng.randint(8193, 32768)
    return rng.randint(32769, 262144)


def populate(volume, files, seed, aged):
    rng = random.Random(seed)
    text = (b"2024-03-15 INFO Synthetic file activity for storage benchmarking.\n" * 8192)
    binary = rng.randbytes(len(text))
    root_entries = [entry(b"CORPUS     ", 0x08, 0)]

    for group, start in enumerate(range(0, files, 256)):
        directory = volume.allocate(1)[0]
        records = [entry(b".          ", 0x10, directory),
                   entry(b"..         ", 0x10, 0)]
        for index in range(start, min(start + 256, files)):
            size = payload_size(rng)
            source = binary if index % 3 == 0 else text
            offset = rng.randrange(len(source) - size)
            contents = source[offset:offset + size]
            clusters = volume.allocate((size + SECTOR - 1) // SECTOR)
            volume.write(clusters, contents)
            name = f"F{index:07d}".encode() + (b"BIN" if source is binary else b"LOG")
            records.append(entry(name, 0x20, clusters[0], size))
        volume.directory(records, directory)
        root_entries.append(entry(f"D{group:07d}   ".encode(), 0x10, directory))

    if aged:
        directory = volume.allocate(1)[0]
        records = [entry(b".          ", 0x10, directory),
                   entry(b"..         ", 0x10, 0)]
        scratch_files = []
        for index in range(256):
            cluster = volume.allocate(1)[0]
            volume.write(range(cluster, cluster + 1), binary[index:index + SECTOR])
            scratch_file = entry(f"T{index:07d}TMP".encode(), 0x20, cluster, SECTOR)
            records.append(scratch_file)
            scratch_files.append((cluster, scratch_file))
        holes = []
        for cluster, record in scratch_files[::2]:
            holes.append(cluster)
            record[0] = 0xE5
            volume.fat[cluster] = 0
        # Grow a live file using the freed clusters between surviving files.
        first = volume.allocate(1)[0]
        volume.write(range(first, first + 1), text[:SECTOR])
        growth = holes[:64]
        volume.link([first, *growth])
        volume.write(growth, binary[:len(growth) * SECTOR])
        records.append(entry(b"GROW    BIN", 0x20, first, (len(growth) + 1) * SECTOR))
        volume.directory(records, directory)
        root_entries.append(entry(b"AGED       ", 0x10, directory))

    volume.directory(root_entries, volume.root)
    volume.finish()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("size_mib", type=int)
    parser.add_argument("files", type=int)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--aged", action="store_true")
    args = parser.parse_args()
    output = args.output.absolute()
    if not (40 <= args.size_mib <= 4096 and 1 <= args.files <= 1_000_000):
        parser.error("expected 40–4096 MiB and 1–1,000,000 files")
    if output.exists() or output.is_symlink():
        parser.error(f"already exists: {output}")

    with tempfile.TemporaryDirectory(prefix=".fat32-", dir=output.parent) as scratch:
        image = Path(scratch) / "volume.img"
        size = args.size_mib * 1024 * 1024
        with image.open("wb") as stream:
            stream.truncate(size)
        subprocess.run(["/sbin/newfs_msdos", "-F", "32", "-S", "512", "-c", "1",
                        "-s", str(size // SECTOR), "-I", "0x513f018", "-v", "CORPUS",
                        str(image)], check=True)
        with image.open("r+b") as stream:
            populate(Volume(stream), args.files, args.seed, args.aged)
        subprocess.run(["/sbin/fsck_msdos", "-n", str(image)], check=True)
        os.link(image, output)


if __name__ == "__main__":
    main()
