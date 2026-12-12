#!/usr/bin/env python3
"""Verify the classic-AFF -> raw conversion workflow (FSS-1075).

SUTRAM-FS does not read classic AFF (AFFLIB v3) images; `sutram_io::open_image`
rejects them with a conversion hint. This script checks that the documented
conversion path is lossless and that SUTRAM-FS reads the result, using a pinned
AFFLIB build and TSK (built with AFFLIB) as the reference.

    python3 validation/differential/aff_check.py <raw-image> [--sutramfs PATH] [--keep]

For the given raw image it:
  1. builds classic AFF variants with affconvert: AFF (zlib), AFF (LZMA), AFD;
  2. converts each back to raw with `affconvert -r` and with `affcat`, and
     compares SHA-256 against the source image;
  3. checks the AFF's stored MD5 and SHA-1 with affverify (both must be
     present and reported VERIFIES);
  4. compares TSK `fls -r -m /` on the AFF and on the converted raw;
  5. lists the converted raw with sutramfs (if given) and compares the entry count;
  6. removes one data-bearing page from a copy (confirmed with affinfo) and
     shows how each conversion path behaves (the missing-page hazard: affcat
     drops the page and shifts every later byte; affconvert -r zero-fills it
     in place; affverify reports both hashes INVALID).

Python 3.9+, stdlib only. Needs affconvert/affcat/affinfo/affverify/affsegment
(AFFLIB) and fls/img_stat (TSK) on PATH. Exit status 1 if any check fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PAGE = 64 * 1024  # small AFF page size so the hazard test has many pages
TOOLS = ["affconvert", "affcat", "affinfo", "affverify", "affsegment", "fls", "img_stat"]


TIMEOUT = 3600  # seconds per external command


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=TIMEOUT
    )


def affverify_status(img: Path) -> dict[str, str]:
    """`affverify` result per stored hash: {"SHA1": "VERIFIES" | "INVALID", "MD5": ...}.

    affverify exits 0 even for INVALID, and prints no "Calculated" lines at all
    when the AFF has no stored hashes, so absence must count as unverified.
    """
    status: dict[str, str] = {}
    for line in run(["affverify", str(img)]).stdout.decode(errors="replace").splitlines():
        if line.startswith("Calculated "):
            alg = line.split()[1].rstrip(":")
            status[alg] = line.split()[-1]
    return status


def hashes_verify(status: dict[str, str]) -> bool:
    return status.get("SHA1") == "VERIFIES" and status.get("MD5") == "VERIFIES"


def aff_segments(img: Path) -> set[str]:
    """Segment names listed by `affinfo -a`."""
    r = run(["affinfo", "-a", str(img)])
    return {line.split()[0] for line in r.stdout.decode(errors="replace").splitlines() if line.strip()}


def compare_sectors(a: Path, b: Path, lo: int, hi: int) -> tuple[int, int, bool]:
    """Stream-compare two images in 512-byte sectors.

    Returns (differing sectors, differing sectors outside [lo, hi), whether
    every byte of `a` inside [lo, hi) is zero).
    """
    diff = outside = 0
    zero_in_span = True
    off = 0
    with a.open("rb") as fa, b.open("rb") as fb:
        while True:
            ca, cb = fa.read(1 << 20), fb.read(1 << 20)
            if not ca and not cb:
                break
            for i in range(0, max(len(ca), len(cb)), 512):
                sa, sb = ca[i:i + 512], cb[i:i + 512]
                pos = off + i
                if lo <= pos < hi and any(sa):
                    zero_in_span = False
                if sa != sb:
                    diff += 1
                    if not lo <= pos < hi:
                        outside += 1
            off += max(len(ca), len(cb))
    return diff, outside, zero_in_span


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_cmd(cmd: list[str]) -> tuple[str, int]:
    """SHA-256 and byte count of a command's stdout, streamed."""
    h, n = hashlib.sha256(), 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
        assert p.stdout is not None
        for chunk in iter(lambda: p.stdout.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
        if p.wait(timeout=TIMEOUT) != 0:
            raise RuntimeError(f"{cmd[0]} exited {p.returncode}")
    return h.hexdigest(), n


def to_raw_affconvert(aff: Path, work: Path, label: str) -> Path:
    """`affconvert -r` writes <stem>.raw next to its input; isolate it."""
    d = work / f"raw-{label}"
    d.mkdir()
    src = d / aff.name
    if aff.is_dir():
        shutil.copytree(aff, src)
    else:
        shutil.copy2(aff, src)
    r = run(["affconvert", "-q", "-r", src.name], cwd=d)
    out = d / (src.stem + ".raw")
    if r.returncode != 0 or not out.exists():
        raise RuntimeError(f"affconvert -r {aff.name} failed: {r.stderr.decode(errors='replace')[:300]}")
    return out


def parse_jsonl(data: bytes) -> list:
    return [json.loads(line) for line in data.splitlines() if line.strip()]


def fls_hash(img: Path) -> str | None:
    """SHA-256 of TSK's body-file listing, or None if fls failed."""
    r = run(["fls", "-r", "-m", "/", str(img)])
    if r.returncode != 0 or not r.stdout:
        return None
    return hashlib.sha256(r.stdout).hexdigest()


def first_data_page(raw: Path) -> int | None:
    """Index of the first non-zero PAGE after page 0 (so the volume still mounts)."""
    with raw.open("rb") as f:
        i = 0
        while chunk := f.read(PAGE):
            if i > 0 and any(chunk):
                return i
            i += 1
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("raw", type=Path, help="raw (dd) source image")
    ap.add_argument("--sutramfs", type=Path, help="sutramfs binary, to list the converted raw")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    a = ap.parse_args()

    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        sys.exit(f"missing tools on PATH: {', '.join(missing)} (brew install afflib sleuthkit)")
    fmts = run(["img_stat", "-i", "list"])
    if "aff" not in fmts.stderr.decode() + fmts.stdout.decode():
        sys.exit("this TSK build has no AFF support (img_stat -i list)")

    src = a.raw.resolve()
    work = Path(tempfile.mkdtemp(prefix="aff-check-"))
    failures: list[str] = []
    out: dict = {
        "source": str(src),
        "source_sha256": sha256_file(src),
        "versions": {
            "afflib": run(["affconvert", "-V"]).stdout.decode().strip(),
            "tsk": run(["fls", "-V"]).stdout.decode().strip(),
        },
        "variants": {},
    }

    def check(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    try:
        # affconvert requires a .raw (or .aff) input extension.
        raw = work / "source.raw"
        shutil.copy2(src, raw)
        baseline_fls = fls_hash(raw)
        check(baseline_fls is not None, "TSK fls failed on the source raw")
        baseline_ls: list = []
        if a.sutramfs:
            r = run([str(a.sutramfs), "ls", str(raw), "-o", "json"])
            check(r.returncode == 0, "sutramfs could not list the source raw")
            baseline_ls = parse_jsonl(r.stdout)
        variants: dict[str, Path] = {}
        for name, args in {"aff-zlib": [], "aff-lzma": ["-L"]}.items():
            d = work / name
            d.mkdir()
            r = run(["affconvert", "-q", *args, f"-O{d}", str(raw)])
            if r.returncode == 0 and (d / "source.aff").exists():
                variants[name] = d / "source.aff"
            else:
                check(False, f"{name}: affconvert failed")
        afd = work / "afd" / "source.afd"
        afd.parent.mkdir()
        r = run(["affconvert", "-q", "-o", str(afd), str(raw)])
        if r.returncode == 0 and afd.is_dir():
            variants["afd"] = afd
        else:
            check(False, "afd: affconvert failed")

        for name, img in variants.items():
            v: dict = {}
            out["variants"][name] = v
            try:
                conv = to_raw_affconvert(img, work, name)
                v["affconvert_r_sha256"] = sha256_file(conv)
                v["affcat_sha256"], v["affcat_bytes"] = sha256_cmd(["affcat", "-q", str(img)])
            except (RuntimeError, subprocess.SubprocessError) as e:
                check(False, f"{name}: conversion failed: {e}")
                continue
            v["affverify"] = affverify_status(img)
            v["stored_hashes_valid"] = hashes_verify(v["affverify"])
            aff_fls = fls_hash(img)
            v["tsk_fls_on_aff_equals_raw"] = aff_fls is not None and aff_fls == baseline_fls
            check(v["affconvert_r_sha256"] == out["source_sha256"], f"{name}: affconvert -r output differs from source")
            check(v["affcat_sha256"] == out["source_sha256"], f"{name}: affcat output differs from source")
            check(v["stored_hashes_valid"], f"{name}: affverify did not report both stored MD5 and SHA-1 as VERIFIES")
            check(v["tsk_fls_on_aff_equals_raw"], f"{name}: TSK listing on AFF failed or differs from raw")
            if a.sutramfs:
                r = run([str(a.sutramfs), "ls", str(conv), "-o", "json"])
                v["sutramfs_entries"] = sum(1 for line in r.stdout.splitlines() if line.strip())
                v["sutramfs_rc"] = r.returncode
                rr = run([str(a.sutramfs), "detect", str(img)])
                lines = (rr.stderr or rr.stdout).decode(errors="replace").strip().splitlines()
                v["sutramfs_on_aff"] = lines[-1] if lines else ""
                # Compare parsed records: `meta` key order varies between runs.
                v["sutramfs_listing_equals_source"] = parse_jsonl(r.stdout) == baseline_ls
                check(r.returncode == 0 and v["sutramfs_entries"] > 0, f"{name}: sutramfs could not list the converted raw")
                check(v["sutramfs_listing_equals_source"], f"{name}: sutramfs listing of the converted raw differs from the source")
                # Needs the FSS-1074 opener; older builds open AFF as raw bytes.
                msg = v["sutramfs_on_aff"]
                check("unsupported:" in msg and "classic AFF" in msg, f"{name}: sutramfs did not report AFF as unsupported")

        # Missing-page hazard: a damaged AFF with one data page removed.
        page = first_data_page(raw)
        if page is None:
            out["missing_page"] = "skipped: no non-zero page after page 0"
        else:
            d = work / "holed"
            d.mkdir()
            holed = d / "source.aff"
            seg = f"page{page}"
            r = run(["affconvert", "-q", f"-s{PAGE // 1024}k", f"-O{d}", str(raw)])
            check(r.returncode == 0 and seg in aff_segments(holed), f"missing page: {seg} absent before deletion")
            # affsegment exits 0 even for a segment that does not exist.
            r = run(["affsegment", f"-d{seg}", str(holed)])
            removed = r.returncode == 0 and seg not in aff_segments(holed)
            check(removed, f"missing page: affsegment did not remove {seg}")
            size = src.stat().st_size
            lo, hi = page * PAGE, (page + 1) * PAGE
            cat_sha, cat_bytes = sha256_cmd(["affcat", "-q", str(holed)])
            conv = to_raw_affconvert(holed, work, "holed")
            diff, outside, zero_filled = compare_sectors(conv, src, lo, hi)
            ver = affverify_status(holed)
            mp = {
                "page_removed": page,
                "page_span": [lo, hi],
                "segment_removed": removed,
                "affcat_bytes": cat_bytes,
                "expected_bytes": size,
                "affcat_shifts_offsets": cat_bytes != size,
                "affconvert_r_bytes": conv.stat().st_size,
                "affconvert_r_diff_sectors": diff,
                "affconvert_r_diff_sectors_outside_page": outside,
                "affconvert_r_page_zero_filled": zero_filled,
                "affverify": ver,
                "affverify_flags_damage": ver.get("SHA1") == "INVALID" and ver.get("MD5") == "INVALID",
            }
            check(diff > 0, "missing page: affconvert -r output is identical to the source (nothing was removed)")
            check(mp["affconvert_r_bytes"] == size, "missing page: affconvert -r changed the image size")
            check(outside == 0, "missing page: affconvert -r damage spread outside the missing page")
            check(zero_filled, "missing page: affconvert -r did not zero-fill the missing page")
            check(mp["affverify_flags_damage"], "missing page: affverify did not report both hashes INVALID")
            out["missing_page"] = mp
    except Exception as e:  # report what ran, then fail
        failures.append(f"aborted: {type(e).__name__}: {e}")
    finally:
        out["failures"] = failures
        print(json.dumps(out, indent=2))
        if a.keep:
            print(f"work directory kept: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
