"""Reference tools. Each adapter turns its tool's output into `Record`s.

To add a tool (e.g. plaso), subclass `ReferenceTool`, implement
`available()` and `collect()`, and register it in `REGISTRY`. The comparator
(`compare.py`) is tool-agnostic: it only sees `Record`s plus the adapter's
`capabilities` (which fields the tool can speak to).
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

from .common import Record, TIME_FIELDS, run, sha256_stream


class ReferenceTool:
    name = "base"
    # Which comparisons this tool's data supports.
    capabilities: frozenset[str] = frozenset()

    def available(self) -> tuple[bool, str]:
        raise NotImplementedError

    def version(self) -> str:
        return "?"

    def supports_image(self, image: Path, cfg: dict) -> tuple[bool, str]:
        return True, ""

    def collect(self, image: Path, cfg: dict, workdir: Path) -> dict[str, Any]:
        """Return {"records": [Record], "errors": [str], "volume": {...},
        "raw": {name: path-of-raw-output}}."""
        raise NotImplementedError

    def hash_record(self, image: Path, cfg: dict, rec: Record, max_bytes: int) -> None:
        rec.hash_note = "content hashing not supported by this tool"


# ---------------------------------------------------------------------------
# The Sleuth Kit
# ---------------------------------------------------------------------------

# TSK-synthesised entries that have no on-disk directory entry. Counted
# separately and excluded from recall/precision.
TSK_VIRTUAL_NAMES = {
    "$MBR", "$FAT1", "$FAT2", "$OrphanFiles", "$ALLOC_BITMAP", "$UPCASE_TABLE",
    "$ExtentsFile", "$CatalogFile", "$BadBlockFile", "$AllocationFile",
    "$AttributesFile", "$StartupFile",
}
TSK_FS = {"fat": "fat", "exfat": "exfat", "ext4": "ext4", "ext2": "ext", "ext3": "ext",
          "hfs": "hfs", "ntfs": "ntfs", "apfs": "apfs", "xfs": "xfs", "iso9660": "iso9660"}


class Tsk(ReferenceTool):
    name = "tsk"
    capabilities = frozenset({"paths", "ids", "types", "sizes", "alloc", "times:sec", "content", "volume"})

    def __init__(self, bindir: str | None = None):
        self.bindir = bindir

    def _bin(self, tool: str) -> str:
        if self.bindir:
            return str(Path(self.bindir) / tool)
        return shutil.which(tool) or tool

    def available(self) -> tuple[bool, str]:
        if not shutil.which(self._bin("fls")):
            return False, "fls not found on PATH"
        return True, ""

    def version(self) -> str:
        return run([self._bin("fls"), "-V"]).stdout.strip()

    def image_types(self) -> set[str]:
        out = run([self._bin("img_stat"), "-i", "list"]).stderr + run([self._bin("img_stat"), "-i", "list"]).stdout
        return {m.group(1) for m in re.finditer(r"^\s+(\w+)\s+\(", out, re.M)}

    def supports_image(self, image: Path, cfg: dict) -> tuple[bool, str]:
        if cfg.get("tsk_skip"):
            return False, cfg["tsk_skip"]
        if cfg.get("container") == "ewf" and "ewf" not in self.image_types():
            return False, "TSK built without libewf (img_stat -i list has no 'ewf')"
        return True, ""

    def _fsargs(self, cfg: dict) -> list[str]:
        args = []
        if cfg.get("tsk_fs"):
            args += ["-f", cfg["tsk_fs"]]
        if cfg.get("tsk_offset"):
            args += ["-o", str(cfg["tsk_offset"])]
        return args

    def collect(self, image: Path, cfg: dict, workdir: Path) -> dict[str, Any]:
        errors: list[str] = []
        raw: dict[str, str] = {}
        fsa = self._fsargs(cfg)

        fsstat = run([self._bin("fsstat"), *fsa, str(image)])
        (workdir / "tsk.fsstat.txt").write_text(fsstat.stdout + fsstat.stderr)
        raw["fsstat"] = "tsk.fsstat.txt"
        volume = parse_fsstat(fsstat.stdout)
        volume["rc"] = fsstat.returncode
        if fsstat.returncode != 0:
            errors.append(f"fsstat: {fsstat.stderr.strip()[:300]}")
            return {"records": [], "errors": errors, "volume": volume, "raw": raw}

        body = run([self._bin("fls"), *fsa, "-r", "-m", "/", str(image)])
        (workdir / "tsk.bodyfile").write_text(body.stdout)
        raw["bodyfile"] = "tsk.bodyfile"
        if body.returncode != 0:
            errors.append(f"fls -m: rc={body.returncode} {body.stderr.strip()[:300]}")
        elif body.stderr.strip():
            errors.append(f"fls -m stderr: {body.stderr.strip()[:300]}")
        long = run([self._bin("fls"), *fsa, "-r", "-p", "-l", str(image)])
        (workdir / "tsk.fls-rpl.txt").write_text(long.stdout)
        raw["fls_long"] = "tsk.fls-rpl.txt"

        recs = [r for r in (parse_body_line(l) for l in body.stdout.splitlines()) if r]
        return {"records": recs, "errors": errors, "volume": volume, "raw": raw}

    def hash_record(self, image: Path, cfg: dict, rec: Record, max_bytes: int) -> None:
        if rec.type != "file":
            return
        if rec.status == "deleted-realloc":
            rec.hash_note = "name deleted, inode reallocated: content belongs to another file"
            return
        cmd = [self._bin("icat"), *self._fsargs(cfg)]
        if not rec.allocated:
            cmd.append("-r")  # TSK recovery mode for deleted files
        cmd += [str(image), rec.id]
        rec.sha256, rec.hash_bytes, rec.hash_note = sha256_stream(cmd, max_bytes)

    def istat_alloc(self, image: Path, cfg: dict, inode: str) -> str | None:
        r = run([self._bin("istat"), *self._fsargs(cfg), str(image), inode])
        for line in r.stdout.splitlines()[:6]:
            if line.strip() in ("Allocated", "Not Allocated"):
                return line.strip()
        return None


def parse_fsstat(text: str) -> dict[str, Any]:
    v: dict[str, Any] = {}
    m = re.search(r"^File System Type:\s*(.+)$", text, re.M)
    if m:
        v["fs_type"] = m.group(1).strip()
    labels = re.findall(r"^(?:Volume Label[^:]*|Volume Name):\s*(.*)$", text, re.M)
    v["labels"] = [l.strip() for l in labels if l.strip()]
    m = re.search(r"^(?:Cluster Size|Block Size|Allocation Block Size):\s*(\d+)", text, re.M)
    if m:
        v["block_size"] = int(m.group(1))
    m = re.search(r"^(?:Volume Serial Number|Volume ID|Volume Identifier):\s*(\S+)", text, re.M)
    if m:
        v["serial"] = m.group(1)
    return v


def _tsk_type(mode: str) -> str:
    # bodyfile mode: "<name-type>/<meta-type><perms>", e.g. "r/rrwxrwxrwx", "d/d...", "v/v..."
    meta = mode[2] if len(mode) > 2 else "-"
    t = meta if meta != "-" else mode[:1]
    return {"r": "file", "d": "dir", "l": "symlink", "v": "virtual", "V": "virtual"}.get(t, "other")


def parse_body_line(line: str) -> Record | None:
    f = line.split("|")
    if len(f) < 11:
        return None
    md5, name, inode, mode, uid, gid, size, atime, mtime, ctime, crtime = (
        f[0], "|".join(f[1:-9]), *f[-9:])
    status = "allocated"
    allocated = True
    for suf, st in ((" (deleted-realloc)", "deleted-realloc"), (" (deleted)", "deleted")):
        if name.endswith(suf):
            name, status, allocated = name[: -len(suf)], st, False
            break
    # fls -m with "/" prefix yields "/path"; strip "//" if mount prefix doubled.
    if not name.startswith("/"):
        name = "/" + name
    typ = _tsk_type(mode)
    link_target = None
    if typ == "symlink" and " -> " in name:
        # fls -m appends " -> target" for symlinks whose target it can read.
        name, link_target = name.split(" -> ", 1)
    base = name.rsplit("/", 1)[-1]
    parent = name.rsplit("/", 1)[0] or "/"
    virtual = (
        typ == "virtual"
        or name.endswith("(Volume Label Entry)")
        or (parent == "/" and base in TSK_VIRTUAL_NAMES)
    )
    times = {}
    for k, v in zip(("a", "m", "c", "b"), (atime, mtime, ctime, crtime)):
        try:
            t = int(v)
        except ValueError:
            t = 0
        times[k] = None if t == 0 else float(t)
    try:
        id_num = int(inode.split("-")[0])
    except ValueError:
        id_num = None
    return Record(
        tool="tsk", path=name, name=base, id=inode, id_num=id_num, type=typ,
        size=int(size) if size.isdigit() else None, allocated=allocated,
        times={k: times[k] for k in TIME_FIELDS}, status=status, virtual=virtual,
        meta={"mode": mode, "uid": uid, "gid": gid,
              **({"symlink_target": link_target} if link_target is not None else {})},
    )


# ---------------------------------------------------------------------------
# plaso (log2timeline) — plug-in point, not implemented
# ---------------------------------------------------------------------------

class Plaso(ReferenceTool):
    """Timeline reference via plaso. Not installed in the dev environment.

    Intended implementation:
      log2timeline.py --status_view none --parsers filestat --storage_file
          <workdir>/plaso.plaso <image>
      psort.py -o json_line -w <workdir>/plaso.jsonl <workdir>/plaso.plaso
    then, per event with data_type "fs:stat": path = `filename`, inode =
    `inode`, timestamp_desc ∈ {Content Modification Time, Last Access Time,
    Metadata Modification Time, Creation Time} → m/a/c/b, timestamp is
    microseconds since epoch (UTC). Group events by (filename, inode) into
    one Record. plaso uses dfVFS → pytsk3 for most filesystems, so it is NOT
    an independent oracle from TSK for FAT/ext/HFS/NTFS; it IS independent
    for APFS (dfVFS libfsapfs) and ext (libfsext) depending on build.
    capabilities: paths, ids, times:usec (no allocation flag, no content).
    """
    name = "plaso"
    capabilities = frozenset({"paths", "ids", "times:usec"})

    def available(self) -> tuple[bool, str]:
        if shutil.which("log2timeline.py") and shutil.which("psort.py"):
            return False, "plaso found, but the adapter's collect() is not implemented yet"
        return False, "plaso (log2timeline.py/psort.py) not installed"

    def collect(self, image: Path, cfg: dict, workdir: Path) -> dict[str, Any]:
        raise NotImplementedError("see class docstring for the intended mapping")


REGISTRY: dict[str, type[ReferenceTool]] = {"tsk": Tsk, "plaso": Plaso}
