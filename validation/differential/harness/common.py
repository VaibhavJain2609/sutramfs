"""Shared helpers: subprocess, hashing, the normalized record shape."""
from __future__ import annotations

import hashlib
import os
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Every tool runs with TZ=UTC so tools that render "local" time (TSK on FAT,
# whose timestamps carry no zone) all assume the same zone.
ENV_UTC = dict(os.environ, TZ="UTC", LC_ALL="C.UTF-8")

TIME_FIELDS = ("m", "a", "c", "b")  # mactime MACB order


def run(cmd: list[str], *, cwd: str | Path | None = None, timeout: int = 600,
        binary: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, env=ENV_UTC, capture_output=True, timeout=timeout,
        text=not binary, **({} if binary else {"errors": "surrogateescape"}),
    )


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.hexdigest()


def sha256_stream(cmd: list[str], max_bytes: int | None = None) -> tuple[str | None, int, str | None]:
    """Hash a command's stdout without buffering it all. Returns
    (sha256, nbytes, error)."""
    h = hashlib.sha256()
    n = 0
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV_UTC)
    assert p.stdout is not None
    truncated = False
    while chunk := p.stdout.read(1 << 20):
        h.update(chunk)
        n += len(chunk)
        if max_bytes is not None and n > max_bytes:
            truncated = True
            p.kill()
            break
    p.stdout.close()
    err = p.stderr.read().decode(errors="replace").strip() if p.stderr else ""
    rc = p.wait()
    if truncated:
        return None, n, "truncated:max-bytes"
    if rc != 0:
        return None, n, f"exit {rc}: {err[:300]}"
    return h.hexdigest(), n, None


def is_all_zero(path: str | Path, sample: int = 1 << 20) -> bool:
    """Cheap check: first/middle/last `sample` bytes all zero."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        for off in (0, max(0, size // 2 - sample // 2), max(0, size - sample)):
            f.seek(off)
            if any(f.read(sample)):
                return False
    return True


def display_name(s: str) -> str:
    """TSK renders control characters (HFS+ private dir NULs/CRs) as '^'.
    Apply the same to sutram names so both sides compare on equal terms."""
    return "".join("^" if ord(c) < 0x20 else c for c in s)


def match_key(path: str, case_insensitive: bool) -> str:
    p = unicodedata.normalize("NFC", display_name(path))
    return p.casefold() if case_insensitive else p


@dataclass
class Record:
    """One filesystem entry as reported by one tool, normalized."""
    tool: str
    path: str
    name: str
    id: str                      # tool-native id string (TSK inode "128-128-1", sutram entry_id)
    id_num: int | None           # numeric inode/entry id when meaningful
    type: str                    # file | dir | symlink | other | virtual
    size: int | None
    allocated: bool
    times: dict[str, float | None] = field(default_factory=dict)   # m/a/c/b → UTC epoch seconds
    time_raw: dict[str, Any] = field(default_factory=dict)          # provenance (sutram raw/encoding/granularity)
    addr: int | None = None      # sutram disk_offset of the metadata record
    status: str = ""             # tool-native status text
    meta: dict[str, str] = field(default_factory=dict)
    virtual: bool = False        # tool-synthesised (TSK $FAT1, $OrphanFiles, …)
    synthetic: bool = False      # sutram parser explicitly marked a generated location
    sha256: str | None = None
    hash_bytes: int | None = None
    hash_note: str | None = None
    allocated_ranges: list[list[int]] | None = None  # sutram data extents on the mounted source

    def brief(self) -> dict[str, Any]:
        d = {
            "path": self.path, "id": self.id, "type": self.type, "size": self.size,
            "allocated": self.allocated, "status": self.status,
            "times": self.times,
        }
        if self.addr is not None:
            d["addr"] = self.addr
        if self.sha256 or self.hash_note:
            d["sha256"] = self.sha256
            d["hash_bytes"] = self.hash_bytes
            if self.hash_note:
                d["hash_note"] = self.hash_note
        if self.meta:
            d["meta"] = self.meta
        if self.time_raw:
            d["time_raw"] = self.time_raw
        return d
