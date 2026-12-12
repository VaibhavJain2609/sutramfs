"""Shared helpers for the SUTRAM-FS benchmark harness (stdlib only).

Paths are never hard-coded: the corpus lives under $SUTRAM_BENCH_HOME
(default ~/sutram-bench) and the repository root is derived from this file.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any, Iterable

BENCH_DIR = Path(__file__).resolve().parent.parent          # <repo>/validation/benchmarks
REPO = BENCH_DIR.parents[1]
RESULTS = BENCH_DIR / "results" / "history.jsonl"
CORPUS_MANIFEST = BENCH_DIR / "corpus.json"
SCHEMA = 1


def bench_home() -> Path:
    return Path(os.environ.get("SUTRAM_BENCH_HOME", str(Path.home() / "sutram-bench"))).expanduser()


def expand(s: str) -> str:
    """Expand $SUTRAM_BENCH_HOME / $REPO placeholders used in corpus.json and suites."""
    return (s.replace("$SUTRAM_BENCH_HOME", str(bench_home()))
             .replace("$REPO", str(REPO)))


def sha256_file(path: Path, bufsize: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _run(cmd: list[str], timeout: float = 20) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def git_sha(repo: Path = REPO) -> str:
    sha = _run(["git", "-C", str(repo), "rev-parse", "HEAD"])
    dirty = _run(["git", "-C", str(repo), "status", "--porcelain", "--untracked-files=no"])
    return sha + ("-dirty" if dirty else "") if sha else "unknown"


def machine_info() -> dict[str, Any]:
    """Coarse hardware description. Deliberately contains no serial number,
    hostname or user name; machine_id is a hash of the coarse fields only."""
    info: dict[str, Any] = {"os": platform.system(), "os_release": platform.release(),
                            "arch": platform.machine(), "cpus": os.cpu_count()}
    if platform.system() == "Darwin":
        info["model"] = _run(["sysctl", "-n", "hw.model"])
        info["cpu"] = _run(["sysctl", "-n", "machdep.cpu.brand_string"])
        mem = _run(["sysctl", "-n", "hw.memsize"])
        info["mem_gib"] = round(int(mem) / 2**30) if mem.isdigit() else None
        info["os_version"] = _run(["sw_vers", "-productVersion"])
    else:
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    info["cpu"] = line.split(":", 1)[1].strip()
                    break
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal"):
                    info["mem_gib"] = round(int(line.split()[1]) / 2**20)
        except OSError:
            pass
    key = json.dumps({k: info.get(k) for k in ("model", "cpu", "mem_gib", "arch", "os")}, sort_keys=True)
    info["machine_id"] = hashlib.sha256(key.encode()).hexdigest()[:12]
    return info


def _first_line(s: str) -> str:
    for line in s.splitlines():
        if line.strip():
            return line.strip()[:120]
    return ""


def tool_versions() -> dict[str, str]:
    v: dict[str, str] = {}
    probes = {
        "rustc": ["rustc", "--version"],
        "fls": ["fls", "-V"],
        "photorec": ["photorec", "/version"],
        "ewfexport": ["ewfexport", "-V"],
        "hyperfine": ["hyperfine", "--version"],
        "python": ["python3", "--version"],
    }
    for name, cmd in probes.items():
        if shutil.which(cmd[0]):
            out = _run(cmd)
            if name == "photorec":
                out = next((l for l in out.splitlines() if "PhotoRec" in l), out)
            v[name] = _first_line(out)
    return v


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def read_rows(path: Path = RESULTS) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def next_row_id(rows: Iterable[dict[str, Any]], prefix: str = "R") -> str:
    n = 0
    for r in rows:
        rid = str(r.get("id", ""))
        if rid.startswith(prefix) and rid[len(prefix):].isdigit():
            n = max(n, int(rid[len(prefix):]))
    return f"{prefix}{n + 1:04d}"


def append_rows(new: list[dict[str, Any]], path: Path = RESULTS) -> list[str]:
    """Assign ids and append; returns the ids written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = read_rows(path)
    ids = []
    with open(path, "a") as f:
        for r in new:
            r = dict(r)
            r.setdefault("schema", SCHEMA)
            r["id"] = next_row_id(rows)
            rows.append(r)
            ids.append(r["id"])
            f.write(json.dumps(r, sort_keys=True) + "\n")
    return ids
