"""Ground truth from an independent original map and the final raw image."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import BinaryIO

from .common import sha256_file


def file_truth(image: BinaryIO, path: str, deleted: bool, original: bytes,
               disk_offset: int | None, extents: list[tuple[int, int, int]],
               block_size: int) -> dict:
    """Check each originally occupied block, then pack survivors in logical order.

    Extents are (logical offset, physical offset, length). These fixtures are
    dense, block-aligned files; their original bytes are known independently.
    """
    surviving, overwritten = [], []
    recovered = hashlib.sha256()
    count = logical_end = 0
    extents = sorted(extents)
    for logical, physical, length in extents:
        if logical != logical_end or length <= 0 or length % block_size or physical % block_size:
            raise ValueError(f"{path}: expected dense, block-aligned extents")
        for i in range(0, length, block_size):
            off = logical + i
            expected = original[off:off + block_size]
            image.seek(physical + i)
            actual = image.read(block_size)
            if len(expected) != block_size or len(actual) != block_size:
                raise ValueError(f"{path}: extent extends beyond original bytes or final image")
            pos = physical + i
            spans = surviving if actual == expected else overwritten
            last = spans[-1] if spans else None
            if last and last["logical_offset"] + last["length"] == off and last["offset"] + last["length"] == pos:
                last["length"] += block_size
            else:
                spans.append({"logical_offset": off, "offset": pos, "length": block_size})
            if actual == expected:
                recovered.update(expected)
                count += block_size
        logical_end += length
    if logical_end != len(original) or (overwritten and not deleted):
        raise ValueError(f"{path}: original map does not account for all file data")
    for span in surviving:
        start = span["logical_offset"]
        span["sha256"] = hashlib.sha256(original[start:start + span["length"]]).hexdigest()
    state = ("live" if not deleted else "intact" if not overwritten
             else "partial" if surviving else "unrecoverable")
    return {
        "path": path, "deleted": deleted, "size": len(original),
        "original_sha256": hashlib.sha256(original).hexdigest(),
        "disk_offset": disk_offset,
        "original_extents": [{"logical_offset": l, "offset": p, "length": n} for l, p, n in extents],
        "surviving_ranges": surviving, "overwritten_ranges": overwritten,
        "recovery_state": state, "recovered_bytes": count, "recovered_sha256": recovered.hexdigest(),
    }


def write_truth(image: Path, sidecar: Path, files: list[dict], generation: dict) -> None:
    data = {
        "version": 1, "image_sha256": sha256_file(image),
        "coordinate_space": {"stream": "decoded", "scope": "whole-image"},
        "generation": generation, "files": files,
    }
    sidecar.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
