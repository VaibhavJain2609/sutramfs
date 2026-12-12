#!/usr/bin/env python3
"""SUTRAM-FS vs reference-tool differential harness.

    python3 validation/differential/run.py                 # all images in images.json
    python3 validation/differential/run.py --only fat32.dd --only hfs.dd
    python3 validation/differential/run.py --build         # cargo build sutram-cli + helpers first
    python3 validation/differential/run.py --no-hash       # skip content hashing

Writes validation/differential/results/<image>.json and validation/differential/results/SUMMARY.md;
raw tool outputs go to validation/differential/results/raw/<image>/ (gitignored).
Python 3.9+ stdlib only.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

from harness import compare, report, truth  # noqa: E402
from harness.classify import classify  # noqa: E402
from harness.common import is_all_zero, run, sha256_file, sha256_stream  # noqa: E402
from harness.reference import REGISTRY, Tsk  # noqa: E402
from harness.sutram import Sutram  # noqa: E402

CLI_CRATE = ROOT / "apps" / "sutram-cli"
TARGET = CLI_CRATE / "target"
CLI = TARGET / "release" / "sutramfs"
HASHWALK = TARGET / "release" / "sutram-hashwalk"
DECODE = TARGET / "release" / "sutram-decode"


def build() -> None:
    for d in (CLI_CRATE, HERE / "tools" / "sutram-hashwalk", HERE / "tools" / "sutram-decode"):
        print(f"[build] cargo build --release in {d.relative_to(ROOT)}", file=sys.stderr)
        r = run(["cargo", "build", "--release", "--target-dir", str(TARGET)], cwd=d, timeout=3600)
        if r.returncode != 0:
            sys.exit(f"build failed in {d}:\n{r.stderr[-2000:]}")


def load_manifest(only: list[str]) -> list[dict[str, Any]]:
    data = json.loads((HERE / "images.json").read_text())
    imgs = data["images"]
    known = {i["path"] for i in imgs}
    # Auto-discover unlisted images with conservative defaults.
    for p in sorted((HERE / "images").glob("*")):
        rel = str(p.relative_to(HERE))
        if (p.is_file() and rel not in known and not p.name.startswith(".")
                and not p.name.endswith(".truth.json")):
            imgs.append({"name": p.name, "path": rel, "fs": "auto", "id_mode": "inode",
                         "case_insensitive": False, "autodiscovered": True})
    if only:
        imgs = [i for i in imgs if i["name"] in only]
    return imgs


def process(cfg: dict[str, Any], sut: Sutram, refs: list, args) -> dict[str, Any]:
    img = (HERE / cfg["path"]).resolve()
    name = cfg["name"]
    raw_dir = HERE / "results" / "raw" / name
    raw_dir.mkdir(parents=True, exist_ok=True)
    res: dict[str, Any] = {"image": name, "path": cfg["path"], "config": cfg,
                           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if not img.exists():
        res["status"] = "missing"
        if cfg.get("generated_by"):
            res["note"] = cfg.get("generate_note", f"generate with: python3 validation/differential/{cfg['generated_by']}")
        if cfg.get("truth"):
            res["truth"] = {"status": "unscored", "reason": "fixture image missing"}
        return res
    res["image_sha256"] = sha256_file(img)
    res["image_bytes"] = img.stat().st_size
    if is_all_zero(img):
        res["all_zero_sample"] = True

    sopts = list(cfg.get("sutram_opts", []))
    diffs: list[dict[str, Any]] = []

    # -- CLI smoke: same image by absolute path and by bare relative name ---
    det_abs = sut.detect(img)
    det_rel = sut.detect(img, cwd=img.parent, rel=True)
    res["sutram_detect"] = {"best": det_abs["best"], "rc": det_abs["rc"], "stderr": det_abs["stderr"]}
    if det_abs["rc"] == 0 and det_rel["rc"] != 0:
        diffs.append({"kind": "cli", "rule": "EWF_RELATIVE_PATH" if cfg.get("container") == "ewf" else None,
                      "detail": f"`sutramfs detect {img.name}` (cwd={img.parent.name}/) failed: {det_rel['stderr']}; absolute path works"})
    if cfg["fs"] == "auto":
        cfg["fs"] = det_abs["best"] or "unknown"

    # -- container decode check --------------------------------------------
    if cfg.get("container") == "ewf":
        cont: dict[str, Any] = {}
        cont["sutram_decode_sha256"], err = sut.decode_sha256(img)
        if err:
            cont["sutram_decode_error"] = err
        if any(isinstance(ref, Tsk) for ref in refs) and shutil.which("img_cat"):
            try:
                cont["tsk_img_cat_sha256"], _, e2 = sha256_stream(["img_cat", str(img)])
            except OSError as err:
                e2 = str(err)
            if e2:
                cont["tsk_img_cat_error"] = e2
        if cfg.get("raw_twin"):
            cont["raw_twin_sha256"] = sha256_file(HERE / cfg["raw_twin"])
        vals = {v for k, v in cont.items() if k.endswith("sha256") and v}
        cont["all_equal"] = len(vals) == 1
        res["container"] = cont
        if len(vals) > 1:
            diffs.append({"kind": "container", "rule": "CONTAINER_HASH", "detail": cont})

    # -- sutram ---------------------------------------------------------------
    srecs, serrs, sraw = sut.walk(img, sopts)
    (raw_dir / "sutram.ls.stderr.txt").write_text("\n".join(serrs))
    sinfo = sut.info(img, sopts)
    res["sutram"] = {"entries": len(srecs), "walk_errors": serrs, "rc": sraw["rc"], "info": sinfo}
    if not res.get("all_zero_sample"):
        for e in serrs:
            diffs.append({"kind": "walk_error", "rule": "WALK_ERROR", "detail": e})
    hash_unavailable = ("disabled by --no-hash" if args.no_hash else
                        "sutram-hashwalk not built" if not sut.hashwalk else None)
    if not args.no_hash and srecs:
        res["sutram"]["hash_notes"], hash_unavailable = sut.hash_entries(img, sopts, srecs, args.max_hash_bytes)
    (raw_dir / "sutram.records.json").write_text(json.dumps([r.brief() for r in srecs], indent=1))

    # -- independent fixture ground truth ----------------------------------
    if cfg.get("truth"):
        try:
            if cfg.get("container") == "ewf":
                digest, decode_error = cont["sutram_decode_sha256"], cont.get("sutram_decode_error")
            else:
                digest, decode_error = sut.decode_sha256(img)
            if not digest:
                raise ValueError(f"cannot verify decoded image identity: {decode_error}")
            evidence = truth.load(HERE / cfg["truth"], digest, sopts)
        except (OSError, ValueError, IndexError) as err:
            res["truth"] = {"status": "unscored", "reason": str(err)}
        else:
            res["truth"] = truth.score(evidence, srecs, case_insensitive=cfg.get("case_insensitive", False),
                                       hash_unavailable=hash_unavailable)

    # -- each reference -----------------------------------------------------
    res["references"] = {}
    for ref in refs:
        rr: dict[str, Any] = {"tool": ref.name}
        res["references"][ref.name] = rr
        try:
            ok, why = ref.supports_image(img, cfg)
            if not ok:
                rr["skipped"] = why
                continue
            got = ref.collect(img, cfg, raw_dir)
        except (OSError, subprocess.TimeoutExpired) as err:
            rr["skipped"] = "reference tool could not collect records"
            rr["errors"] = [str(err)]
            continue
        rr["errors"] = got["errors"]
        rr["volume"] = got["volume"]
        rrecs = got["records"]
        rr["entries_total"] = len(rrecs)
        if not rrecs and not srecs:
            rr["skipped"] = "neither tool produced entries"
            if res.get("all_zero_sample"):
                rr["skipped"] += " (image sampled all-zero: no filesystem present)"
            rr["diffs"] = diffs
            for x in diffs:
                classify(x, {"fs": cfg["fs"], "walk_errors": serrs})
            continue
        m = compare.match(srecs, rrecs, cfg)
        if not args.no_hash and "content" in ref.capabilities:
            for p in m.pairs:
                if p.ref.type == "file" and p.sut.type == "file":
                    try:
                        ref.hash_record(img, cfg, p.ref, args.max_hash_bytes)
                    except (OSError, subprocess.TimeoutExpired) as err:
                        p.ref.hash_note = str(err)
                        rr["errors"].append(f"{p.ref.path}: {err}")
        d = compare.diff(m, cfg, cfg.get("id_mode", "inode"))
        # Evidence for unexplained sutram-only entries (inode filesystems).
        if isinstance(ref, Tsk) and cfg.get("id_mode") == "inode":
            for x in d:
                if x["kind"] == "only_sutram" and x["sutram"]["id"].isdigit():
                    try:
                        x["ref_alloc_state"] = ref.istat_alloc(img, cfg, x["sutram"]["id"])
                    except (OSError, subprocess.TimeoutExpired) as err:
                        rr["errors"].append(f"istat {x['sutram']['id']}: {err}")
        # Volume-level comparison.
        vol = got["volume"]
        if vol.get("block_size") and sinfo.get("block_size") and str(vol["block_size"]) != sinfo["block_size"]:
            d.append({"kind": "volume", "rule": "VOLUME_FIELD", "field": "block_size",
                      "ref": vol["block_size"], "sutram": sinfo["block_size"]})
        if vol.get("labels") and sinfo.get("label") is not None and \
                sinfo["label"].strip() not in [l.strip() for l in vol["labels"]]:
            d.append({"kind": "volume", "rule": "VOLUME_FIELD", "field": "label",
                      "ref": vol["labels"], "sutram": sinfo["label"]})
        all_d = diffs + d
        ctx = {"fs": cfg["fs"], "walk_errors": serrs}
        for x in all_d:
            classify(x, ctx)
        rr["metrics"] = compare.metrics(m, all_d, cfg)
        rr["virtual_excluded"] = [r.path for r in m.ref_virtual]
        rr["diffs"] = all_d
        rr["pairs"] = [{"via": p.via, "ref": p.ref.path, "ref_id": p.ref.id,
                        "sutram": p.sut.path, "sutram_id": p.sut.id} for p in m.pairs]
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description="SUTRAM-FS differential harness")
    ap.add_argument("--only", action="append", default=[], help="image name (repeatable)")
    ap.add_argument("--build", action="store_true", help="cargo build --release the CLI and helpers first")
    ap.add_argument("--no-hash", action="store_true", help="skip content hashing")
    ap.add_argument("--fail-on-truth", action="store_true",
                    help="require selected truth fixtures; exit 1 for any failed or unscored truth check or sidecar")
    ap.add_argument("--max-hash-bytes", type=int, default=256 << 20)
    ap.add_argument("--tools", default="tsk,plaso", help="reference tools to try (comma list)")
    ap.add_argument("--cli", default=str(CLI), help="path to sutramfs binary")
    args = ap.parse_args()

    configs = load_manifest(args.only)
    has_truth = any(cfg.get("truth") for cfg in configs)
    if args.fail_on_truth:
        unknown = sorted(set(args.only) - {cfg["name"] for cfg in configs})
        if unknown:
            ap.error(f"unknown image name(s): {', '.join(unknown)}")
        if not has_truth:
            ap.error("--fail-on-truth requires at least one selected truth fixture")

    if args.build:
        build()
    cli = Path(args.cli)
    if not cli.exists():
        sys.exit(f"{cli} missing: run with --build (or cargo build --release in {CLI_CRATE.relative_to(ROOT)})")
    sut = Sutram(cli, HASHWALK, DECODE)
    for path, available, impact in (
        (HASHWALK, sut.hashwalk, "content checks will be unscored"),
        (DECODE, sut.decode, "decoded-image truth and container checks will be unscored"),
    ):
        if not available:
            print(f"[warning] {path} missing; {impact}; run with --build", file=sys.stderr)

    refs, tool_status = [], {}
    for t in filter(None, map(str.strip, args.tools.split(","))):
        cls = REGISTRY.get(t)
        if not cls:
            tool_status[t] = "unknown tool"
            continue
        inst = cls()
        try:
            ok, why = inst.available()
            tool_status[t] = inst.version() if ok else f"unavailable: {why}"
        except (OSError, subprocess.TimeoutExpired) as err:
            tool_status[t] = f"unavailable: {err}"
            continue
        if ok:
            refs.append(inst)
    if not refs and not has_truth:
        sys.exit(f"no reference tool available: {tool_status}")

    out = HERE / "results"
    out.mkdir(exist_ok=True)
    results = []
    for cfg in configs:
        print(f"[run] {cfg['name']}", file=sys.stderr)
        r = process(cfg, sut, refs, args)
        r["tool_versions"] = {"sutram": sut.version(), **tool_status,
                              "hashwalk": "built" if sut.hashwalk else "missing"}
        (out / f"{cfg['name']}.json").write_text(json.dumps(r, indent=1, ensure_ascii=False, default=str))
        results.append(r)
    (out / "SUMMARY.md").write_text(report.summary(results, tool_status, sut.version()))
    print(f"[done] wrote {out}/SUMMARY.md", file=sys.stderr)
    if args.fail_on_truth:
        failed = []
        for r in results:
            if not r["config"].get("truth"):
                continue
            outcome = r["truth"]
            if (outcome["status"] != "scored" or outcome["metrics"]["files_with_failures"]
                    or outcome["metrics"]["files_with_unscored_checks"]):
                failed.append(r["image"])
        if failed:
            print(f"[truth] failed or unscored truth checks or sidecars: {', '.join(failed)}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
