"""Score sutram recovery provenance against independent fixture evidence, not TSK."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .common import Record, match_key

SHA256 = re.compile(r"[0-9a-f]{64}")
PARTIAL = re.compile(r"deleted:partially overwritten \((\d+)/(\d+) bytes recoverable\)")
STATES = {"live", "intact", "partial", "unrecoverable", "unknown"}
CHECKS = ("entry", "kind", "allocation", "size", "state", "claimed_bytes", "ranges", "disk_offset", "content")


def _uint(value: Any) -> bool:
    return type(value) is int and value >= 0


def _sha256(value: Any) -> bool:
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def coordinates(opts: list[str]) -> dict:
    """Mirror the CLI's last -p/--partition N (indices are zero-based)."""
    partition = None
    for i, arg in enumerate(opts):
        if arg in ("-p", "--partition"):
            partition = int(opts[i + 1])
            if partition < 0:
                raise ValueError("partition index must be nonnegative")
    if partition is None:
        return {"stream": "decoded", "scope": "whole-image"}
    return {"stream": "decoded", "scope": "partition", "partition": partition}


def load(path: Path, image_sha256: str, opts: list[str]) -> dict:
    """Check sidecar version, decoded image identity, coordinates, and scored fields."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or type(data.get("version")) is not int or data["version"] != 1:
        raise ValueError("unsupported truth version (expected 1)")
    if data.get("image_sha256") != image_sha256:
        raise ValueError("truth image SHA-256 does not match the fixture")
    expected_coordinates = coordinates(opts)
    if data.get("coordinate_space") != expected_coordinates:
        raise ValueError(f"truth coordinate space does not match the mount: {expected_coordinates}")
    files = data.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("truth files must be a nonempty list")
    for f in files:
        if (not isinstance(f, dict) or not isinstance(f.get("path"), str)
                or not f["path"].startswith("/") or type(f.get("deleted")) is not bool):
            raise ValueError("truth entry requires an absolute path and boolean deleted flag")
        for key in ("size", "disk_offset", "recovered_bytes"):
            if f.get(key) is not None and not _uint(f[key]):
                raise ValueError(f"{f['path']}: invalid {key}")
        for key in ("original_sha256", "recovered_sha256"):
            if f.get(key) is not None and not _sha256(f[key]):
                raise ValueError(f"{f['path']}: invalid {key}")
        state = f.get("recovery_state")
        if state is not None and (not isinstance(state, str) or state not in STATES
                                  or (state == "live") == f["deleted"]):
            raise ValueError(f"{f['path']}: invalid recovery_state")
        for key in ("original_extents", "surviving_ranges", "overwritten_ranges"):
            spans = f.get(key)
            if spans is None:
                continue
            if not isinstance(spans, list) or any(
                not isinstance(s, dict) or not all(_uint(s.get(k)) for k in ("logical_offset", "offset", "length"))
                or not s["length"] or (key == "surviving_ranges" and not _sha256(s.get("sha256")))
                for s in spans
            ):
                raise ValueError(f"{f['path']}: invalid {key}")
        _validate_recovery(f)
    return data


def _recovered(f: dict) -> tuple[int | None, str | None]:
    count, digest = f.get("recovered_bytes"), f.get("recovered_sha256")
    if not f["deleted"] or f.get("recovery_state") == "intact":
        count = f.get("size") if count is None else count
        digest = f.get("original_sha256") if digest is None else digest
    return count, digest


def _validate_recovery(f: dict) -> None:
    def require(ok: bool, message: str) -> None:
        if not ok:
            raise ValueError(f"{f['path']}: {message}")

    state, size, original = f.get("recovery_state"), f.get("size"), f.get("original_sha256")
    count, digest = _recovered(f)
    survives, overwritten = f.get("surviving_ranges"), f.get("overwritten_ranges")
    if count is not None and size is not None:
        require(count <= size, "recovered byte count exceeds original size")
    if not f["deleted"] or state == "intact":
        require(not overwritten, "live/intact truth cannot report overwritten bytes")
        require(count is None or size is None or count == size, "live/intact size differs from recovered count")
        require(digest is None or original is None or digest == original, "live/intact hashes differ")
    elif state == "partial":
        require(count != 0 and (count is None or size is None or count < size), "partial count is not partial")
        require(survives != [] and overwritten != [], "partial truth lists no surviving or no overwritten ranges")
    elif state == "unrecoverable":
        require(not survives and count in (None, 0), "unrecoverable truth reports surviving bytes")
    if count == 0 and digest is not None:
        require(digest == hashlib.sha256(b"").hexdigest(), "empty recovered stream has nonempty hash")

    coverage = (survives or []) + (overwritten or [])
    for key in ("logical_offset", "offset"):
        merged = _union((span[key], span["length"]) for span in coverage)
        require(sum(end - start for start, end in merged) == sum(s["length"] for s in coverage),
                f"surviving/overwritten ranges overlap in {key} space")
    originals = f.get("original_extents")
    if originals is not None:
        # Preserve the logical-to-physical mapping, not only membership in
        # two independent interval sets. Adjacent original extents may merge.
        maps = defaultdict(list)
        for s in originals:
            maps[s["offset"] - s["logical_offset"]].append((s["logical_offset"], s["length"]))
        unions = {delta: _union(spans) for delta, spans in maps.items()}
        for s in coverage:
            logical = s["logical_offset"]
            require(any(start <= logical and logical + s["length"] <= end
                        for start, end in unions.get(s["offset"] - logical, [])),
                    "surviving/overwritten range is outside the original extent mapping")


def _match(files: list[dict], records: list[Record], case_insensitive: bool) -> tuple[list, list[list[str]]]:
    """One-to-one; assign offset matches before any path fallback."""
    by_offset, by_path = defaultdict(list), defaultdict(list)
    for i, r in enumerate(records):
        if r.addr is not None:
            by_offset[r.addr].append(i)
        by_path[match_key(r.path, case_insensitive)].append(i)
    used = set()
    matches = [(None, None)] * len(files)
    collisions: list[list[str]] = [[] for _ in files]
    for via in ("disk_offset", "path"):
        for i, f in enumerate(files):
            if matches[i][0] is not None:
                continue
            path_key = match_key(f["path"], case_insensitive)
            hits = (by_offset.get(f.get("disk_offset"), []) if via == "disk_offset"
                    else by_path.get(path_key, []))
            available = [j for j in hits if j not in used]
            candidates = [j for j in available if records[j].allocated != f["deleted"]]
            if via == "disk_offset" and len(candidates) != 1:
                # Matching both identity cues can establish a match even
                # when sutram reports the wrong allocation state.
                named = [j for j in (candidates or available)
                         if match_key(records[j].path, case_insensitive) == path_key]
                candidates = named or candidates
            if len(candidates) == 1:
                used.add(candidates[0])
                matches[i] = records[candidates[0]], via
            elif hits:
                if via == "path":
                    collisions[i].append("path_collision")
                elif any(match_key(records[j].path, case_insensitive) == path_key for j in hits):
                    collisions[i].append("ambiguous_offset")
                else:
                    collisions[i].append("offset_collision")
    return matches, collisions


def _union(ranges) -> list[tuple[int, int]]:
    """Sorted, disjoint half-open intervals, including merged adjacencies."""
    merged: list[tuple[int, int]] = []
    for off, length in sorted(ranges):
        end = off + length
        if merged and off <= merged[-1][1]:
            off, last = merged.pop()
            end = max(end, last)
        merged.append((off, end))
    return merged


def _range_counts(expected: list[dict], cited: list) -> dict[str, int]:
    evidence = _union((s["offset"], s["length"]) for s in expected)
    claims = _union(cited)
    surviving = sum(b - a for a, b in evidence)
    cited_bytes = sum(b - a for a, b in claims)
    overlap = i = j = 0
    while i < len(evidence) and j < len(claims):
        a, b = evidence[i]
        c, d = claims[j]
        overlap += max(0, min(b, d) - max(a, c))
        if b <= d:
            i += 1
        else:
            j += 1
    return {"surviving_bytes": surviving, "cited_bytes": cited_bytes,
            "extra_cited_bytes": cited_bytes - overlap, "missing_cited_bytes": surviving - overlap}


def _claim(rec: Record) -> tuple[str, int | None, int | None]:
    if m := PARTIAL.fullmatch(rec.status):
        return "partial", int(m[1]), int(m[2])
    for status, state, count in (("live", "live", rec.size), ("deleted:intact", "intact", rec.size),
                                 ("deleted:unrecoverable", "unrecoverable", 0),
                                 ("deleted:unknown", "unknown", None)):
        if rec.status == status:
            return state, count, rec.size
    return "unrecognized", None, None


def _score_file(f: dict, rec: Record | None, via: str | None, collisions: list[str],
                hash_unavailable: str | None) -> dict:
    detail: dict[str, Any] = {"truth": f, "matched_by": via, "sutram": rec.brief() if rec else None,
                              "checks": {}, "failures": list(collisions), "unscored": {}}

    def check(name: str, equal: bool, failure: str | None = None) -> None:
        detail["checks"][name] = "pass" if equal else "fail"
        if not equal and failure:
            detail["failures"].append(failure)

    def skip(name: str, reason: str) -> None:
        detail["checks"][name] = "unscored"
        detail["unscored"][name] = reason

    check("entry", rec is not None, "missing_entry")
    expected_count, expected_hash = _recovered(f)
    expected_size, expected_state = f.get("size"), f.get("recovery_state")
    state, count, total = _claim(rec) if rec else (None, None, None)
    if rec:
        detail["sutram"]["allocated_ranges"] = rec.allocated_ranges
        detail["claim"] = {"state": state, "recovered_bytes": count, "total_bytes": total}
    if state == "intact" and (
        f.get("overwritten_ranges") or expected_state in {"partial", "unrecoverable"}
        or (expected_count is not None and expected_size is not None and expected_count < expected_size)
    ):
        detail["failures"].append("false_intact")
    check("kind", rec is not None and rec.type == "file", "wrong_kind" if rec else None)
    check("allocation", rec is not None and rec.allocated != f["deleted"], "wrong_allocation" if rec else None)
    for name, actual, expected in (
        ("size", rec.size if rec else None, expected_size),
        ("disk_offset", rec.addr if rec else None, f.get("disk_offset")),
        ("state", state, expected_state), ("claimed_bytes", count, expected_count),
    ):
        if expected is None:
            skip(name, "truth unavailable")
        else:
            correct = actual == expected
            if name == "claimed_bytes" and state == "partial" and expected_size is not None:
                correct = correct and total == expected_size
            check(name, correct, f"wrong_{name}" if rec else None)

    spans = f.get("surviving_ranges")
    cited = rec.allocated_ranges if rec else None
    if spans is None:
        skip("ranges", "truth unavailable")
    else:
        valid = isinstance(cited, list) and all(
            isinstance(r, (tuple, list)) and len(r) == 2 and _uint(r[0]) and _uint(r[1]) for r in cited
        )
        counts = _range_counts(spans, [r for r in cited if r[1]] if valid else [])
        detail["range_counts"] = counts
        if rec and not valid:
            detail["failures"].append("invalid_cited_ranges")
        if counts["extra_cited_bytes"]:
            detail["failures"].append("extra_cited_bytes")
        if counts["missing_cited_bytes"]:
            detail["failures"].append("missing_cited_bytes")
        check("ranges", valid and not (counts["extra_cited_bytes"] or counts["missing_cited_bytes"]))

    no_file = rec is None or rec.type != "file"
    if expected_hash is None or expected_count is None:
        skip("content", "truth hash or byte count unavailable")
    elif no_file and expected_count == 0:
        detail["observed_recovered_bytes"] = 0
        check("content", True)
    elif hash_unavailable:
        skip("content", hash_unavailable)
    elif no_file:
        detail["observed_recovered_bytes"] = 0
        check("content", False, "no_recovered_stream")
    elif rec.hash_note == "truncated:max-bytes":
        if rec.hash_bytes is not None and rec.hash_bytes > expected_count:
            check("content", False, "wrong_recovered_content")
        else:
            skip("content", rec.hash_note)
    elif (rec.hash_note or "").startswith(("read:", "open:")):
        check("content", False, "read_file_error")
    elif (rec.hash_note or "").startswith("hashwalk join"):
        skip("content", rec.hash_note)
    elif rec.sha256 is None or rec.hash_bytes is None:
        check("content", False, "no_recovered_stream")
    else:
        detail["observed_recovered_bytes"] = rec.hash_bytes
        check("content", rec.sha256 == expected_hash and rec.hash_bytes == expected_count,
              "wrong_recovered_content")
    return detail


def score(data: dict, records: list[Record], *, case_insensitive: bool = False,
          hash_unavailable: str | None = None) -> dict:
    files = data["files"]
    matches, collisions = _match(files, records, case_insensitive)
    details = [_score_file(f, rec, via, issues, hash_unavailable)
               for f, (rec, via), issues in zip(files, matches, collisions)]
    failures = Counter(code for d in details for code in d["failures"])
    return {
        "status": "scored", "version": data["version"], "coordinate_space": data["coordinate_space"],
        "generation": data.get("generation"), "files": details,
        "metrics": {
            "truth_files": len(details), "matched_files": sum(d["sutram"] is not None for d in details),
            "files_with_failures": sum(bool(d["failures"]) for d in details),
            "files_with_unscored_checks": sum(bool(d["unscored"]) for d in details),
            "checks": {k: {outcome: sum(d["checks"][k] == outcome for d in details)
                           for outcome in ("pass", "fail", "unscored")} for k in CHECKS},
            "failure_counts": dict(failures),
            **{k: sum(d.get("range_counts", {}).get(k, 0) for d in details)
               for k in ("surviving_bytes", "cited_bytes", "extra_cited_bytes", "missing_cited_bytes")},
        },
    }
