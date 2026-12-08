"""System under test: the `sutramfs` CLI (+ sutram-hashwalk for content)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .common import Record, display_name, run

KIND = {"file": "file", "dir": "dir", "symlink": "symlink", "other": "other"}
SLOT = {"m": "modified", "a": "accessed", "c": "changed", "b": "created"}


class Sutram:
    name = "sutram"

    def __init__(self, cli: Path, hashwalk: Path | None, decode: Path | None):
        self.cli = cli
        self.hashwalk = hashwalk if hashwalk and hashwalk.exists() else None
        self.decode = decode if decode and decode.exists() else None

    def version(self) -> str:
        root = self.cli.resolve().parents[3]
        r = run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"])
        d = run(["git", "-C", str(root), "status", "--porcelain", "--", "sutram-*"])
        dirty = "+dirty" if d.stdout.strip() else ""
        return f"sutramfs @ {r.stdout.strip()}{dirty}"

    # -- volume -------------------------------------------------------------
    def detect(self, image: Path, cwd: Path | None = None, rel: bool = False) -> dict[str, Any]:
        arg = image.name if rel else str(image)
        r = run([str(self.cli), "detect", arg], cwd=cwd or image.parent)
        best = None
        for line in r.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) == 2 and parts[1] in ("Certain", "High", "Medium"):
                best = best or parts[0]
        return {"rc": r.returncode, "best": best, "stdout": r.stdout, "stderr": r.stderr.strip()}

    def info(self, image: Path, opts: list[str]) -> dict[str, Any]:
        r = run([str(self.cli), "info", str(image), *opts])
        out: dict[str, Any] = {"rc": r.returncode, "stderr": r.stderr.strip()}
        for line in r.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
        return out

    # -- entries ------------------------------------------------------------
    def walk(self, image: Path, opts: list[str]) -> tuple[list[Record], list[str], dict]:
        r = run([str(self.cli), "ls", str(image), *opts, "-o", "json"])
        errors = [l for l in r.stderr.splitlines() if l.strip()]
        recs: list[Record] = []
        for line in r.stdout.splitlines():
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError as x:
                errors.append(f"unparseable JSON line: {x}: {line[:200]}")
                continue
            recs.append(self._record(e))
        raw = {"rc": r.returncode, "lines": len(recs)}
        return recs, errors, raw

    @staticmethod
    def _record(e: dict) -> Record:
        times: dict[str, float | None] = {}
        traw: dict[str, Any] = {}
        for k, slot in SLOT.items():
            t = (e.get("timestamps") or {}).get(slot)
            if t is None:
                times[k] = None  # format does not store this slot
                continue
            v = t.get("value")
            times[k] = None if v is None else v / 1e9
            traw[k] = {"raw": t.get("raw"), "enc": t.get("encoding"),
                       "gran_s": (t.get("granularity_ns") or 0) / 1e9, "value_ns": v}
        status = e.get("status", "")
        path = display_name(e["path"])
        synthetic = path == "/" or path.startswith("/$ORPHANED") or path.startswith("/$LOST")
        return Record(
            tool="sutram", path=path, name=display_name(e.get("name", "")),
            id=str(e.get("entry_id")), id_num=e.get("entry_id"),
            type=KIND.get(e.get("kind"), "other"), size=e.get("size"),
            allocated=status == "live", times=times, time_raw=traw,
            addr=e.get("disk_offset"), status=status, meta=e.get("meta") or {},
            synthetic=synthetic,
        )

    def hash_entries(self, image: Path, opts: list[str], recs: list[Record],
                     max_bytes: int) -> list[str]:
        """Attach sha256 to records via one sutram-hashwalk pass. Returns
        notes/errors. Walk order is deterministic, so records are joined by
        position among successful walk items and verified by path."""
        if not self.hashwalk:
            return ["sutram-hashwalk not built: content hashes skipped"]
        r = run([str(self.hashwalk), str(image), *opts, "--max-bytes", str(max_bytes)])
        if r.returncode != 0:
            return [f"hashwalk failed rc={r.returncode}: {r.stderr.strip()[:300]}"]
        items = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
        items = [i for i in items if "walk_error" not in i]
        notes = []
        if len(items) != len(recs):
            notes.append(f"hashwalk/ls length mismatch {len(items)} vs {len(recs)}; joining by (path, entry_id, disk_offset)")
            idx = {(display_name(i["path"]), str(i["entry_id"]), i["disk_offset"]): i for i in items}
            pairs = [(rec, idx.get((rec.path, rec.id, rec.addr))) for rec in recs]
        else:
            pairs = list(zip(recs, items))
        for rec, it in pairs:
            if it is None:
                continue
            if display_name(it["path"]) != rec.path:
                notes.append(f"join mismatch {rec.path!r} vs {it['path']!r}")
                continue
            if rec.type == "file":
                rec.sha256 = it.get("sha256")
                rec.hash_bytes = it.get("bytes")
                rec.hash_note = it.get("error")
        return notes

    def decode_sha256(self, image: Path) -> tuple[str | None, str | None]:
        """Logical-stream SHA-256 of a container through sutram-io (EWF)."""
        if not self.decode:
            return None, "sutram-decode not built"
        from .common import sha256_stream
        h, _, err = sha256_stream([str(self.decode), "raw", str(image)])
        return h, err
