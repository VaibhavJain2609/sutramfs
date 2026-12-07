"""Rule-based triage of diffs into:

  sutram_bug_suspected  — sutram output is likely wrong (needs a parser look)
  tsk_limitation        — the reference is wrong/incomplete; sutram is right
  representational      — both are defensible encodings of the same fact
  unclassified          — not yet explained; needs human review

Rules are deliberately narrow: each must cite evidence available in the
diff record, and anything that does not fit falls to `unclassified` rather
than being explained away.
"""
from __future__ import annotations

from typing import Any

BUG, TSK, REP, UNK = "sutram_bug_suspected", "tsk_limitation", "representational", "unclassified"

RULES: dict[str, tuple[str, str]] = {
    "SUTRAM_WALK_ABORTED": (BUG, "sutram's walk emitted errors and stopped early, so this entry was never reached."),
    "WALK_ERROR": (BUG, "sutram walk() yielded an Err record on an image the reference parses cleanly."),
    "HFS_PRIVATE_DIRS": (REP, "HFS+ hard-link/metadata private directories; TSK lists them (control chars shown as '^'), a parser may hide them."),
    "EXT4_JOURNAL_AS_DELETED": (BUG, "the jbd2 journal inode (reserved, allocated) is emitted under $ORPHANED with status deleted:intact. Emitting it is intentional; the DELETED status is not (TSK does not list it at all)."),
    "EXT4_ALLOCATED_UNLINKED_AS_DELETED": (BUG, "inode is allocated per TSK istat (bitmap set) but no directory references it; sutram reports it as deleted:intact. TSK lists only UNallocated inodes under $OrphanFiles."),
    "FAT_NT_CASE_FLAGS": (BUG, "8.3 entry has no LFN; its lowercase rendering comes from the NT case bits in dirent byte 0x0C (0x08 base, 0x10 ext). TSK/Windows/Linux honour them, sutram shows upper case."),
    "FAT_DELETED_LFN_DROPPED": (BUG, "deleted entry's LFN slots survive but sutram falls back to the 8.3 alias (LFN checksum is computed over the 0xE5-clobbered name)."),
    "DIR_SIZE_CONVENTION": (REP, "directory size convention differs (TSK: allocated cluster-chain/inode size; sutram: 0 or logical size)."),
    "FILE_SIZE": (BUG, "regular-file logical size differs for a live entry."),
    "DELETED_FILE_SIZE": (UNK, "deleted-entry size differs."),
    "ALLOC_STATE": (BUG, "allocated/deleted state disagrees."),
    "EXFAT_UTC_OFFSET_IGNORED_BY_TSK": (TSK, "exFAT stores local time + a UTC-offset byte (OffsetValid bit set). sutram applies the offset to produce a true UTC instant; TSK 4.x ignores it and prints local time as-is. Delta equals the stored offset."),
    "TS_DECODE_NULL": (BUG, "the on-disk timestamp field is non-zero (raw value present) but sutram decoded value=null."),
    "TS_REF_UNSET": (REP, "reference does not report this timestamp slot; sutram does."),
    "CONTENT_MISMATCH": (BUG, "allocated file content differs (SHA-256)."),
    "DELETED_CONTENT_DIFFERS": (UNK, "recovered bytes of a deleted file differ; recovery heuristics differ (TSK assumes contiguous clusters on FAT, sutram follows/validates the chain)."),
    "EWF_RELATIVE_PATH": (BUG, "sutramfs cannot open an E01 given as a bare relative filename (works with ./name or an absolute path)."),
    "VOLUME_FIELD": (UNK, "volume-level field differs."),
    "CONTAINER_HASH": (BUG, "decoded container stream differs from the reference decode."),
}


def _offset_seconds(s: str | None) -> int | None:
    if not s or ":" not in s:
        return None
    sign = -1 if s.startswith("-") else 1
    h, m = s.lstrip("+-").split(":", 1)
    return sign * (int(h) * 3600 + int(m) * 60)


def classify(x: dict[str, Any], ctx: dict[str, Any]) -> None:
    rule = _rule(x, ctx)
    cat, expl = RULES.get(rule, (UNK, "")) if rule else (UNK, "")
    x["category"] = cat
    x["rule"] = rule
    if expl:
        x["explanation"] = expl


def _rule(x: dict[str, Any], ctx: dict[str, Any]) -> str | None:
    fs = ctx["fs"]
    k = x["kind"]
    sut = x.get("sutram") or {}
    ref = x.get("ref") or {}
    smeta = sut.get("meta") or {}

    if k in ("walk_error", "cli", "volume", "container"):
        return x.get("rule")

    if k == "only_ref":
        name = ref["path"].rsplit("/", 1)[-1]
        if fs == "hfs" and name in ("^^^^HFS+ Private Data", ".HFS+ Private Directory Data^") \
                and not ctx.get("walk_errors"):
            return "HFS_PRIVATE_DIRS"
        if ctx.get("walk_errors"):
            return "SUTRAM_WALK_ABORTED"
        return None

    if k == "only_sutram":
        if fs == "ext4" and sut["path"].startswith("/$ORPHANED"):
            first_ino = ctx.get("ext4_first_ino", 11)
            iid = int(sut["id"])
            if iid < first_ino:
                return "EXT4_JOURNAL_AS_DELETED" if smeta.get("journal") == "true" else "EXT4_ALLOCATED_UNLINKED_AS_DELETED"
            if x.get("ref_alloc_state") == "Allocated":
                return "EXT4_ALLOCATED_UNLINKED_AS_DELETED"
        return None

    if k == "name":
        if fs == "fat":
            if x.get("case_only"):
                # Every component that differs must be an all-upper-case
                # sutram rendering of a lower/mixed-case TSK component (the
                # entry itself, or an ancestor directory, lacks an LFN).
                pairs = zip(ref["path"].split("/"), sut["path"].split("/"))
                if all(s == r or s == r.upper() for r, s in pairs):
                    return "FAT_NT_CASE_FLAGS"
            if not sut.get("allocated") and (smeta.get("lfn_checksum_ok") == "false" or smeta.get("lfn_partial")):
                return "FAT_DELETED_LFN_DROPPED"
        return None

    if k == "size":
        if x.get("entry_type") == "dir":
            return "DIR_SIZE_CONVENTION"
        return "FILE_SIZE" if sut.get("allocated") else "DELETED_FILE_SIZE"

    if k == "alloc":
        return "ALLOC_STATE"

    if k == "time":
        f = x["field"]
        raw = x.get("sutram_raw") or {}
        if x.get("missing") == "sutram" and raw.get("raw"):
            return "TS_DECODE_NULL"
        if x.get("missing") == "ref":
            return "TS_REF_UNSET"
        if fs == "exfat" and x.get("delta_s") is not None:
            slot = {"m": "modified", "a": "accessed", "b": "created"}.get(f)
            off = _offset_seconds(smeta.get(f"{slot}_utc_offset")) if slot else None
            if off is not None and abs(x["delta_s"] + off) <= 2:
                return "EXFAT_UTC_OFFSET_IGNORED_BY_TSK"
        return None

    if k == "content":
        if not sut.get("allocated") or not ref.get("allocated"):
            return "DELETED_CONTENT_DIFFERS"
        return "CONTENT_MISMATCH"

    return None
