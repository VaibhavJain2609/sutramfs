"""Fail unless every given ELF/PE binary was built for the expected machine.

    python check-arch.py <rust-target-triple> <binary>...
"""
import struct
import sys

# ELF e_machine / PE Machine values per Rust target triple.
EXPECTED = {
    "x86_64-unknown-linux-gnu": ("ELF", 0x3E),
    "aarch64-unknown-linux-gnu": ("ELF", 0xB7),
    "x86_64-pc-windows-msvc": ("PE", 0x8664),
    "i686-pc-windows-msvc": ("PE", 0x014C),
    "aarch64-pc-windows-msvc": ("PE", 0xAA64),
}


def machine(path):
    with open(path, "rb") as f:
        head = f.read(4096)
    if head[:4] == b"\x7fELF":
        little = head[5] == 1
        return "ELF", struct.unpack_from("<H" if little else ">H", head, 18)[0]
    if head[:2] == b"MZ":
        pe = struct.unpack_from("<I", head, 0x3C)[0]
        if head[pe:pe + 4] != b"PE\0\0":
            raise ValueError(f"{path}: bad PE signature")
        return "PE", struct.unpack_from("<H", head, pe + 4)[0]
    raise ValueError(f"{path}: neither ELF nor PE")


def main():
    target, paths = sys.argv[1], sys.argv[2:]
    want = EXPECTED[target]
    if not paths:
        sys.exit("no binaries given")
    bad = False
    for path in paths:
        got = machine(path)
        print(f"{path}: {got[0]} machine 0x{got[1]:04x} (want 0x{want[1]:04x})")
        bad |= got != want
    if bad:
        sys.exit(f"wrong architecture for {target}")


main()
