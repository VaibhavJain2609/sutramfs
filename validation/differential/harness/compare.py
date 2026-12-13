"""Tool-agnostic matcher + differ between sutram records and one reference."""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .common import Record, TIME_FIELDS, match_key

# Whole-second tolerance per (fs, field), applied AFTER flooring sutram's
# value to whole seconds (TSK bodyfiles carry whole seconds only). Values are
# the on-disk precision of the field, rounded up to >= 1 s where the field is
# sub-second (a floor artefact can then still be absorbed).
#   FAT: write 2 s, create 10 ms, access = date only (both tools land on
#        00:00:00 of the same day, so 0 is expected).
#   exFAT: create/modify 10 ms, access 2 s.
#   ext4 (256-byte inodes) / HFS+: ns / 1 s.
TOLERANCE_S: dict[str, dict[str, int]] = {
    "fat": {"m": 2, "a": 0, "c": 0, "b": 1},
    "exfat": {"m": 1, "a": 2, "c": 0, "b": 1},
    "ext4": {"m": 1, "a": 1, "c": 1, "b": 1},
    "hfs": {"m": 1, "a": 1, "c": 1, "b": 1},
    "ntfs": {"m": 1, "a": 1, "c": 1, "b": 1},
}
PRECISION_NOTE = {
    "fat": "M 2 s, B 10 ms, A 1 day (date only), C not stored; local time, no zone",
    "exfat": "M/B 10 ms, A 2 s, C not stored; local time + optional UTC-offset byte",
    "ext4": "1 s (128-byte inode) or 1 ns via *_extra (256-byte inode); TSK bodyfile truncates to 1 s",
    "hfs": "1 s, seconds since 1904-01-01 UTC",
    "ntfs": "100 ns FILETIME; TSK bodyfile truncates to 1 s",
}


@dataclass
class Pair:
    ref: Record
    sut: Record
    via: str  # "path" | "id"


@dataclass
class Matching:
    pairs: list[Pair] = field(default_factory=list)
    only_ref: list[Record] = field(default_factory=list)
    only_sut: list[Record] = field(default_factory=list)
    ref_virtual: list[Record] = field(default_factory=list)
    sut_root: list[Record] = field(default_factory=list)
    addr_offset: int | None = None       # dirent-mode calibration constant
    addr_offset_support: tuple[int, int] = (0, 0)


def _sut_idkey(s: Record, id_mode: str, k: int | None) -> int | None:
    if id_mode == "inode":
        return s.id_num
    if id_mode == "dirent" and k is not None and s.addr is not None:
        return s.addr // 32 - k
    return None


def match(sut: list[Record], ref: list[Record], cfg: dict) -> Matching:
    ci = cfg.get("case_insensitive", False)
    id_mode = cfg.get("id_mode", "inode")
    m = Matching()
    ref_real = []
    for r in ref:
        (m.ref_virtual if r.virtual else ref_real).append(r)
    sut_real = []
    for s in sut:
        (m.sut_root if s.path == "/" else sut_real).append(s)

    by_t: dict[str, list[Record]] = defaultdict(list)
    by_s: dict[str, list[Record]] = defaultdict(list)
    for r in ref_real:
        by_t[match_key(r.path, ci)].append(r)
    for s in sut_real:
        by_s[match_key(s.path, ci)].append(s)

    used_t: set[int] = set()
    used_s: set[int] = set()

    def pair(t: Record, s: Record, via: str) -> None:
        m.pairs.append(Pair(t, s, via))
        used_t.add(id(t))
        used_s.add(id(s))

    # Pass A: keys unique on both sides.
    deferred = []
    for key, ts in by_t.items():
        ss = by_s.get(key, [])
        if len(ts) == 1 and len(ss) == 1:
            pair(ts[0], ss[0], "path")
        elif ss:
            deferred.append((ts, ss))

    # Calibrate dirent addressing: TSK FAT/exFAT inode = dirent slot index
    # relative to some base; sutram disk_offset is the slot's byte offset.
    k = None
    if id_mode == "dirent":
        c = Counter(p.sut.addr // 32 - p.ref.id_num for p in m.pairs
                    if p.sut.addr is not None and p.ref.id_num is not None)
        if c:
            k, n = c.most_common(1)[0]
            m.addr_offset = k
            m.addr_offset_support = (n, sum(c.values()))

    # Pass B: ambiguous keys — prefer id agreement, then same allocation.
    for ts, ss in deferred:
        for t in ts:
            cands = [s for s in ss if id(s) not in used_s]
            if not cands:
                break
            best = max(cands, key=lambda s: (
                _sut_idkey(s, id_mode, k) == t.id_num, s.allocated == t.allocated))
            pair(t, best, "path")

    # Pass C: identity fallback (renamed/LFN-lost/orphan entries).
    rest_s = {}
    for s in sut_real:
        if id(s) in used_s:
            continue
        key = _sut_idkey(s, id_mode, k)
        if key is not None:
            rest_s.setdefault(key, []).append(s)
    for t in ref_real:
        if id(t) in used_t or t.id_num is None:
            continue
        cands = [s for s in rest_s.get(t.id_num, []) if id(s) not in used_s]
        # Only accept same-kind identity matches to avoid pairing a dir with a file.
        cands = [s for s in cands if s.type == t.type] or []
        if cands:
            pair(t, cands[0], "id")

    m.only_ref = [t for t in ref_real if id(t) not in used_t]
    m.only_sut = [s for s in sut_real if id(s) not in used_s]
    return m


def _content_comparable(p: Pair) -> bool:
    """Live files always; deleted files only when sutram claims full
    recovery (otherwise it deliberately returns fewer bytes than TSK's
    contiguity-assuming `icat -r`, and a hash mismatch says nothing)."""
    if p.ref.allocated and p.sut.allocated:
        return True
    return (not p.ref.allocated and not p.sut.allocated
            and p.sut.status == "deleted:intact" and p.ref.status == "deleted")


def _content_matches(p: Pair) -> bool | None:
    """None means not compared; an explicit file read/open error is a mismatch."""
    if not p.ref.sha256 or p.ref.allocated != p.sut.allocated:
        return None
    if (p.sut.hash_note or "").startswith(("read:", "open:")):
        return False
    return p.sut.sha256 == p.ref.sha256 if p.sut.sha256 and _content_comparable(p) else None


def _floor(x: float) -> int:
    return math.floor(x + 1e-9)


def diff(m: Matching, cfg: dict, id_mode: str) -> list[dict[str, Any]]:
    fs = cfg["fs"]
    tol = TOLERANCE_S.get(fs, {f: 1 for f in TIME_FIELDS})
    ci = cfg.get("case_insensitive", False)
    out: list[dict[str, Any]] = []

    def d(kind: str, p: Pair | None = None, **kw) -> None:
        rec = {"kind": kind}
        if p is not None:
            rec["ref"] = p.ref.brief()
            rec["sutram"] = p.sut.brief()
            rec["via"] = p.via
        rec.update(kw)
        out.append(rec)

    for r in m.only_ref:
        out.append({"kind": "only_ref", "ref": r.brief()})
    for s in m.only_sut:
        out.append({"kind": "only_sutram", "sutram": s.brief()})

    for p in m.pairs:
        t, s = p.ref, p.sut
        if t.path != s.path:
            d("name", p, ref_path=t.path, sutram_path=s.path,
              case_only=match_key(t.path, True) == match_key(s.path, True))
        if id_mode == "inode" and t.id_num is not None and s.id_num != t.id_num:
            d("id", p, ref_id=t.id, sutram_id=s.id)
        if id_mode == "dirent" and m.addr_offset is not None and s.addr is not None \
                and s.addr // 32 - m.addr_offset != t.id_num:
            d("addr", p, detail=f"sutram disk_offset {s.addr} -> slot {s.addr // 32 - m.addr_offset}, TSK inode {t.id_num}")
        if t.type != s.type:
            d("type", p, ref_type=t.type, sutram_type=s.type)
        if t.size is not None and s.size is not None and t.size != s.size:
            d("size", p, ref_size=t.size, sutram_size=s.size, entry_type=t.type)
        if t.allocated != s.allocated:
            d("alloc", p, ref_status=t.status, sutram_status=s.status)
        for f in TIME_FIELDS:
            tv, sv = t.times.get(f), s.times.get(f)
            if tv is None and sv is None:
                continue
            if tv is None or sv is None:
                d("time", p, field=f, ref_value=tv, sutram_value=sv, delta_s=None,
                  missing="ref" if tv is None else "sutram",
                  sutram_raw=s.time_raw.get(f))
                continue
            delta = _floor(sv) - int(tv)
            if abs(delta) > tol.get(f, 1):
                d("time", p, field=f, ref_value=tv, sutram_value=sv, delta_s=delta,
                  tolerance_s=tol.get(f, 1), sutram_raw=s.time_raw.get(f))
        if t.type == "file" and s.type == "file" and _content_matches(p) is False:
            d("content", p, ref_sha256=t.sha256, ref_bytes=t.hash_bytes,
              sutram_sha256=s.sha256, sutram_bytes=s.hash_bytes)
    return out


def metrics(m: Matching, diffs: list[dict[str, Any]], cfg: dict) -> dict[str, Any]:
    pairs = m.pairs
    ref_real = len(pairs) + len(m.only_ref)
    sut_real = len(pairs) + len(m.only_sut)
    ref_del = [p for p in pairs if not p.ref.allocated] + [r for r in m.only_ref if not r.allocated]
    sut_del = [p for p in pairs if not p.sut.allocated] + [s for s in m.only_sut if not s.allocated]
    both_del = [p for p in pairs if not p.ref.allocated and not p.sut.allocated]
    ref_del_found = [p for p in pairs if not p.ref.allocated]
    sut_del_found = [p for p in pairs if not p.sut.allocated]

    def ratio(a: int, b: int) -> float | None:
        return round(a / b, 4) if b else None

    kinds = Counter(x["kind"] for x in diffs)
    times = {}
    for f in TIME_FIELDS:
        compared = sum(1 for p in pairs if p.ref.times.get(f) is not None and p.sut.times.get(f) is not None)
        one_side = sum(1 for p in pairs if (p.ref.times.get(f) is None) != (p.sut.times.get(f) is None))
        mism = sum(1 for x in diffs if x["kind"] == "time" and x["field"] == f and x.get("delta_s") is not None)
        exact = sum(1 for p in pairs if p.ref.times.get(f) is not None and p.sut.times.get(f) is not None
                    and _floor(p.sut.times[f]) == int(p.ref.times[f]))
        times[f] = {"compared": compared, "exact": exact, "within_tol": compared - mism,
                    "mismatch": mism, "one_side_unset": one_side}

    def content(alloc: bool) -> dict[str, int]:
        sel = [p for p in pairs if p.ref.type == "file" and p.sut.type == "file"
               and p.ref.allocated == alloc and p.sut.allocated == alloc]
        cmp_ = [equal for p in sel if (equal := _content_matches(p)) is not None]
        eq = sum(cmp_)
        return {"pairs": len(sel), "compared": len(cmp_), "equal": eq, "mismatch": len(cmp_) - eq,
                "not_comparable": len(sel) - len(cmp_)}

    cats = Counter(x.get("category", "unclassified") for x in diffs)
    return {
        "ref_entries": ref_real,
        "ref_virtual_excluded": len(m.ref_virtual),
        "sutram_entries": sut_real,
        "sutram_root_excluded": len(m.sut_root),
        "matched": len(pairs),
        "matched_by_path": sum(1 for p in pairs if p.via == "path"),
        "matched_by_id": sum(1 for p in pairs if p.via == "id"),
        "only_ref": len(m.only_ref),
        "only_sutram": len(m.only_sut),
        "recall_vs_ref": ratio(len(pairs), ref_real),
        "precision_vs_ref": ratio(len(pairs), sut_real),
        "path_exact": sum(1 for p in pairs if p.ref.path == p.sut.path),
        "name_diffs": kinds["name"],
        "type_mismatch": kinds["type"],
        "size_mismatch_files": sum(1 for x in diffs if x["kind"] == "size" and x["entry_type"] == "file"),
        "size_mismatch_dirs": sum(1 for x in diffs if x["kind"] == "size" and x["entry_type"] != "file"),
        "alloc_mismatch": kinds["alloc"],
        "id_or_addr_mismatch": kinds["id"] + kinds["addr"],
        "dirent_addr_calibration": (
            {"offset_slots": m.addr_offset, "agreeing_pairs": m.addr_offset_support[0],
             "total_pairs": m.addr_offset_support[1]} if m.addr_offset is not None else None),
        "deleted": {
            "ref_deleted": len(ref_del),
            "sutram_deleted": len(sut_del),
            "ref_deleted_found_by_sutram": len(ref_del_found),
            "sutram_deleted_found_by_ref": len(sut_del_found),
            "both_deleted": len(both_del),
            "sutram_recall_of_ref_deleted": ratio(len(ref_del_found), len(ref_del)),
            "ref_recall_of_sutram_deleted": ratio(len(sut_del_found), len(sut_del)),
        },
        "timestamps": times,
        "content_allocated": content(True),
        "content_deleted": content(False),
        "diff_categories": dict(cats),
        "diff_kinds": dict(kinds),
    }
