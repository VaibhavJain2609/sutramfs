"""System under test: the `sutramfs` CLI (+ sutram-hashwalk for content)."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from subprocess import TimeoutExpired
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
        git = ["git", "-C", str(self.cli.resolve().parent)]
        r = run([*git, "rev-parse", "--short", "HEAD"])
        # --cli may point to a binary in a pre-relocation checkout.
        d = run([*git, "status", "--porcelain", "--", ":(top)apps/sutram-cli", ":(top)apps/sutram-fsd",
                 ":(top)crates", ":(top)bindings/sutram-capi", ":(top)sutram-*"])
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
        meta = e.get("meta") or {}
        synthetic = meta.get("synthetic_path") == "true"
        return Record(
            tool="sutram", path=path, name=display_name(e.get("name", "")),
            id=str(e.get("entry_id")), id_num=e.get("entry_id"),
            type=KIND.get(e.get("kind"), "other"), size=e.get("size"),
            allocated=status == "live", times=times, time_raw=traw,
            addr=e.get("disk_offset"), status=status, meta=meta,
            synthetic=synthetic, allocated_ranges=e.get("allocated_ranges"),
        )

    def hash_entries(self, image: Path, opts: list[str], recs: list[Record],
                     max_bytes: int) -> tuple[list[str], str | None]:
        """Attach hashes; return join notes and the reason for a global outage, if any."""
        def outage(reason: str) -> tuple[list[str], str]:
            return [reason], reason

        if not self.hashwalk:
            return outage("sutram-hashwalk not built: content hashes skipped")
        try:
            r = run([str(self.hashwalk), str(image), *opts, "--max-bytes", str(max_bytes)])
            if r.returncode != 0:
                return outage(f"hashwalk failed rc={r.returncode}: {r.stderr.strip()[:300]}")
            items = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
            items = [i for i in items if "walk_error" not in i]
            item_keys = [(display_name(i["path"]), str(i["entry_id"]), i["disk_offset"], i["status"]) for i in items]
        except (OSError, TimeoutExpired, ValueError, KeyError, TypeError) as err:
            return outage(f"hashwalk failed: {err}")

        rec_keys = [(r.path, r.id, r.addr, r.status) for r in recs]
        notes = []
        if rec_keys != item_keys:
            notes.append(f"hashwalk/ls order or count mismatch ({len(items)} vs {len(recs)}); joining unique identities")
        ls_counts = Counter(rec_keys)
        idx = defaultdict(list)
        for key, item in zip(item_keys, items):
            idx[key].append(item)
        for rec, key in zip(recs, rec_keys):
            if rec.type != "file":
                continue
            hits = idx.get(key, [])
            if len(hits) > 1 or ls_counts[key] > 1:
                rec.hash_note = "hashwalk join ambiguous: identity is not unique"
            elif not hits:
                rec.hash_note = "hashwalk join missing: identity not found"
            else:
                rec.sha256 = hits[0].get("sha256")
                rec.hash_bytes = hits[0].get("bytes")
                rec.hash_note = hits[0].get("error")
        return notes, None

    def decode_sha256(self, image: Path) -> tuple[str | None, str | None]:
        """SHA-256 of the full image stream through the CLI's source opener."""
        if not self.decode:
            return None, "sutram-decode not built"
        from .common import sha256_stream
        h, _, err = sha256_stream([str(self.decode), "stream", str(image)])
        return h, err
