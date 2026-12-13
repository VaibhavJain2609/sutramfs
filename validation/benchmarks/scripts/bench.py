#!/usr/bin/env python3
"""Run warm-cache benchmarks with interleaved samples, rusage, and claim checks."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

import common
from bench_stats import CLAIM_P, mann_whitney_u, summarize
from validate_results import (
    COVERAGE_FIELDS, INPUT_FIELDS, MIN_RUNS, MIN_WARMUPS, SCHEMA, SOURCE_METRICS, THREADS, ab_round_order, clean_git_sha,
    faster_in_both_orders, matched_coverage, nonnegative, validate_driver_output, validate_pair, validate_row,
    validate_scaling,
)
from verify_corpus import image_path, load_manifest, verify

GIT_SOURCE_PATHS = (
    "validation/benchmarks/METHOD.md", "validation/benchmarks/corpus.json",
    "validation/benchmarks/scripts", "validation/benchmarks/tests",
    "crates", "apps", "bindings", "Cargo.toml", "Cargo.lock", ".cargo", ":(glob)rust-toolchain*",
)


def source_revision(repo=common.REPO):
    git = ["git", "-C", str(repo)]
    revision = probe(*git, "rev-parse", "HEAD")
    if revision == "unknown":
        return revision
    # Unlike probe(), empty porcelain output is a successful clean status.
    status = subprocess.check_output([*git, "status", "--porcelain", "--untracked-files=normal",
                                      "--", *GIT_SOURCE_PATHS], timeout=10)
    return revision + ("-dirty" if status else "")


def executable_identity(command):
    program = shutil.which(command[0])
    if program is None:
        raise ValueError(f"executable not found: {command[0]}")
    path = Path(program).resolve(strict=True)
    if not path.is_file():
        raise ValueError(f"expected a regular executable file: {path}")
    return str(path), common.sha256_file(path)


def verify_image_identity(path, size, digest, message):
    if not path.is_file() or path.stat().st_size != size or common.sha256_file(path) != digest:
        raise ValueError(f"{message}: {path}")


def probe(*command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def preflight(corpus):
    volume = corpus.resolve()
    while not volume.exists() and volume != volume.parent:
        volume = volume.parent
    # macOS APFS firmlinks can make an image path appear beneath / even
    # though df identifies the backing Data volume.
    filesystem = probe("df", "-P", str(volume)).splitlines()[-1].split(None, 5)
    if len(filesystem) == 6:
        volume = Path(filesystem[5])
    else:
        while not volume.is_mount() and volume != volume.parent:
            volume = volume.parent
    load = os.getloadavg()
    if platform.system() == "Darwin":
        power = probe("pmset", "-g", "batt").splitlines()[0]
        thermal = probe("pmset", "-g", "therm")
        spotlight = probe("mdutil", "-s", str(volume))
        heading, _, status = spotlight.partition("\n")
        if heading == f"{volume}:":
            spotlight = status.strip() or "unknown"
    else:
        def readings(pattern):
            values = {}
            for path in sorted(Path("/sys/class").glob(pattern)):
                try:
                    values[path.parent.name] = path.read_text().strip()
                except OSError:
                    continue
            return values or "unknown"

        power = {"mains_online": readings("power_supply/*/online"),
                 "battery_status": readings("power_supply/*/status")}
        thermal = readings("thermal/thermal_zone*/temp")
        spotlight = "not-applicable"
    return {"load_average": list(load), "high_load": load[0] > 1.0, "power": power,
            "thermal": thermal, "spotlight": spotlight, "corpus_volume": str(volume)}


def measure(command, instrumented=False, *, executable=None):
    """Time one child; wait4 returns that child's status and per-run peak RSS."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        with subprocess.Popen(command, executable=executable, stdin=subprocess.DEVNULL, stderr=err,
                              stdout=out if instrumented else subprocess.DEVNULL,
                              start_new_session=True) as child:
            try:
                _, status, usage = os.wait4(child.pid, 0)
            except KeyboardInterrupt:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status, _ = os.wait4(child.pid, 0)
                child.returncode = os.waitstatus_to_exitcode(status)
                raise
            elapsed = time.perf_counter() - start
            child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode != 0:
            err.seek(0)
            detail = err.read(8192).decode(errors="replace").strip()
            raise ValueError(f"{shlex.join(command)} exited {child.returncode}: {detail}")
        result = {"elapsed": elapsed, "peak_rss_mib": usage.ru_maxrss /
                  (2**20 if sys.platform == "darwin" else 2**10)}
        if instrumented:
            out.seek(0)
            line = out.readline(16384).decode("utf-8")
            if not line.startswith("BENCH_RESULT ") or out.read(1):
                raise ValueError("expected one BENCH_RESULT line from the driver")
            payload = json.loads(line.removeprefix("BENCH_RESULT "))
            if not isinstance(payload, dict):
                raise ValueError("expected a BENCH_RESULT object")
            for metric in SOURCE_METRICS:
                if metric == "time_to_first_result" and metric in payload and payload[metric] is None:
                    continue
                if not nonnegative(payload.get(metric)):
                    raise ValueError(f"invalid driver metric {metric}")
            validate_driver_output(payload)
            result["driver"] = payload
        return result


def run_interleaved(commands, warmups, runs, instrumented=False, run=measure, executables=None):
    """Counterbalance A/B; keep samples indexed by variant, then round."""
    result = [[] for _ in commands]
    orders = []
    for round_index in range(warmups + runs):
        order = ab_round_order(round_index) if len(commands) == 2 else None
        indices = (1, 0) if order == "BA" else range(len(commands))
        for index in indices:
            command = commands[index]
            sample = (run(command, instrumented) if executables is None
                      else run(command, instrumented, executable=executables[index]))
            if round_index >= warmups:
                result[index].append(sample)
        if round_index >= warmups and order is not None:
            orders.append(order)
    return result, orders


def stable_output(samples):
    """Check that all measured instrumented runs performed the same work."""
    first = samples[0]["driver"]
    expected = tuple(first[field] for field in COVERAGE_FIELDS)
    if any(tuple(sample["driver"][field] for field in COVERAGE_FIELDS) != expected for sample in samples):
        raise ValueError("driver output changed across runs")
    return {field: first[field] for field in COVERAGE_FIELDS}


def make_row(command, label, samples, metadata, instrumented):
    elapsed = [s["elapsed"] for s in samples]
    row = {**metadata, **summarize(elapsed), "schema": SCHEMA, "label": label, "command": command,
           "rc": 0, "samples": elapsed, "peak_rss_mib": max(s["peak_rss_mib"] for s in samples),
           "metric_source": "bytesource" if instrumented else "unavailable"}
    row.update(dict.fromkeys(SOURCE_METRICS))
    if instrumented:
        row["driver_output"] = stable_output(samples)
        for metric in SOURCE_METRICS:
            values = [s["driver"][metric] for s in samples]
            if all(value is not None for value in values):
                row[metric] = statistics.median(values)
            elif any(value is not None for value in values):
                raise ValueError(f"driver reported inconsistent {metric}")
    return row


def compare(baseline, candidate, coverage, orders):
    u, p_value = mann_whitney_u(baseline["samples"], candidate["samples"])
    ratio = baseline["median"] / candidate["median"]
    claim = (matched_coverage(coverage, baseline["command"], candidate["command"],
                              baseline["executable_sha256"], candidate["executable_sha256"])
             and not baseline["noisy"] and not candidate["noisy"]
             and not baseline["preflight"]["high_load"] and not candidate["preflight"]["high_load"]
             and candidate["cache"] == "warm"
             and baseline["git_sha"] == candidate["git_sha"] and clean_git_sha(candidate["git_sha"])
             and p_value < CLAIM_P and ratio > 1
             and faster_in_both_orders(baseline["samples"], candidate["samples"], orders))
    return {"baseline_samples": baseline["samples"], "baseline_command": baseline["command"],
            "baseline_executable_sha256": baseline["executable_sha256"],
            "round_order": orders, "coverage": coverage, "u": u,
            "p_value": p_value, "claim": claim, "speedup": ratio if claim else None}


def format_row(row):
    line = (f"{row['label']} n={row['n']} median={row['median']:.6f}s IQR={row['iqr']:.6f}s "
            f"p90={row['p90']:.6f}s MAD={row['mad']:.6f}s CV={row['cv']:.2%} "
            f"peak_rss_mib={row['peak_rss_mib']:.2f}")
    if row["noisy"]:
        line += " noisy"
    if row["metric_source"] == "bytesource":
        for metric in SOURCE_METRICS:
            value = row[metric]
            line += f" {metric}={'n/a' if value is None else format(value, '.8g')}"
    return line


def self_test():
    print("preflight " + json.dumps(preflight(common.bench_home() / "images"), sort_keys=True), flush=True)
    commands = [["/bin/sleep", seconds] for seconds in ("2", "1.8")]
    batches, orders = run_interleaved(commands, MIN_WARMUPS, MIN_RUNS)
    samples = [[sample["elapsed"] for sample in variant] for variant in batches]
    a, b = map(summarize, samples)
    _, p_value = mann_whitney_u(*samples)
    improvement = 1 - b["median"] / a["median"]
    print(f"self-test A median={a['median']:.6f}s CV={a['cv']:.2%} n={a['n']} | "
          f"B median={b['median']:.6f}s CV={b['cv']:.2%} n={b['n']}; "
          f"reduction={improvement:.2%}, p={p_value:.6g}")
    if (a["noisy"] or b["noisy"] or p_value >= CLAIM_P or not 0.05 <= improvement <= 0.15
            or not faster_in_both_orders(*samples, orders)):
        print("self-test failed to resolve the 10% synthetic sleep difference", file=sys.stderr)
        return 1
    return 0


def invocation(args):
    if args.a is not None:
        commands = [shlex.split(value) for value in (args.a, args.b) if value is not None]
        if not all(commands):
            raise ValueError("empty command")
        labels = ["A", "B"] if args.b is not None else [args.label or "run"]
        return commands, labels, args.corpus, args.driver_output, None

    name, mode = args.metrics or args.thread_scaling
    modes = ("ls", "hash") if args.thread_scaling else ("ls", "hash", "read", "carve", "stream")
    if mode not in modes:
        raise ValueError(f"operation must be one of {', '.join(modes)}")
    entry = next((entry for entry in load_manifest(args.manifest) if entry["name"] == name), None)
    if entry is None:
        raise ValueError(f"unknown corpus image {name!r}")
    image = image_path(entry).absolute()
    if not args.dry_run:
        _, status, detail = verify([entry])[0]
        if status != "OK":
            raise ValueError(f"{name}: corpus verification {status}: {detail}")
    cmd = [str(args.driver.resolve()), str(image), "--mode", mode]
    if args.partition is not None:
        cmd.extend(("-p", str(args.partition)))
    if args.fstype:
        cmd.extend(("-t", args.fstype))
    threads = THREADS if args.thread_scaling else (1,)
    return ([cmd + ["--threads", str(n)] for n in threads],
            [f"{name} {mode} {n}t" for n in threads], image, True, entry)


def write_results(path, rows):
    lines = "".join(json.dumps(row, sort_keys=True, allow_nan=False) + "\n" for row in rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        stream.write(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--self-test", action="store_true")
    modes.add_argument("--a", "--command", metavar="COMMAND", help="baseline or standalone command")
    modes.add_argument("--metrics", nargs=2, metavar=("IMAGE", "OPERATION"))
    modes.add_argument("--thread-scaling", nargs=2, metavar=("IMAGE", "OPERATION"))
    parser.add_argument("--b", metavar="COMMAND", help="candidate command for interleaved A/B")
    parser.add_argument("--coverage", type=Path, help="differential coverage JSON for A/B")
    parser.add_argument("--driver-output", action="store_true", help="read BENCH_RESULT from explicit commands")
    parser.add_argument("--label", help="label for a standalone command")
    parser.add_argument("--driver", type=Path, default=common.REPO / ".bench-bin/bench_driver")
    parser.add_argument("--corpus", type=Path, default=common.bench_home() / "images",
                        help="corpus path for preflight in command mode")
    parser.add_argument("--manifest", type=Path, default=common.CORPUS_MANIFEST)
    parser.add_argument("-p", "--partition", type=int)
    parser.add_argument("-t", "--fstype")
    parser.add_argument("-n", "--runs", type=int, default=MIN_RUNS)
    parser.add_argument("--warmups", type=int, default=MIN_WARMUPS)
    parser.add_argument("--output", type=Path, help="write validated JSONL rows to a new file")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.runs < MIN_RUNS or args.warmups < MIN_WARMUPS:
        parser.error(f"need at least {MIN_RUNS} measured runs and {MIN_WARMUPS} warmups per variant")
    if args.b is not None and args.a is None:
        parser.error("--b requires --a")
    if args.coverage and args.b is None:
        parser.error("--coverage requires --a and --b")
    if args.driver_output and args.a is None:
        parser.error("--driver-output requires --a")
    if args.self_test:
        if args.dry_run or args.output:
            parser.error("--self-test runs directly without --dry-run or --output")
        return self_test()

    try:
        if args.output and (args.output.exists() or args.output.is_symlink()):
            raise ValueError(f"output already exists: {args.output}")
        coverage = json.loads(args.coverage.read_text()) if args.coverage else None
        if coverage is not None and not isinstance(coverage, dict):
            raise ValueError("expected a coverage report object")
        commands, labels, corpus, instrumented, image_entry = invocation(args)
        if args.dry_run:
            for label, command in zip(labels, commands):
                print(f"{label} {shlex.join(command)}")
            print(f"{args.warmups} interleaved warmup rounds, {args.runs} interleaved measured rounds")
            return 0

        executables = [executable_identity(command) for command in commands]
        covered = False
        fixture = None
        if image_entry is not None:
            fixture = (corpus, image_entry["bytes"], image_entry["sha256"])
        if coverage is not None and coverage.get("matched") is True:
            covered = matched_coverage(coverage, *commands, *(digest for _, digest in executables))
            if not covered:
                raise ValueError("coverage report does not match the commands, executables, or image identity fields")
            corpus = Path(coverage["image_path"])
            fixture = (corpus, coverage["image_bytes"], coverage["image_sha256"])
            verify_image_identity(*fixture, "coverage report image bytes or digest do not match")
        environment = preflight(corpus)
        print("preflight " + json.dumps(environment, sort_keys=True), flush=True)
        if environment["high_load"]:
            print("WARNING: one-minute load average exceeds 1.0; claims disabled", flush=True)
        metadata = {"preflight": environment, "git_sha": source_revision(), "machine": common.machine_info(),
                    "tool_versions": common.tool_versions(), "timestamp": common.now_iso(),
                    "cache": "warm", "warmups": args.warmups}
        if args.b is not None:
            if not clean_git_sha(metadata["git_sha"]):
                print("WARNING: speedup claims require a clean, identified Git worktree", flush=True)
            verdict = "yes" if covered else "no" if coverage else "unverified"
            print(f"coverage-match: {verdict}", flush=True)
        batches, orders = run_interleaved(commands, args.warmups, args.runs, instrumented,
                                          executables=[path for path, _ in executables])
        if fixture is not None:
            verify_image_identity(*fixture, "image bytes or digest changed during timing")
        for command, identity in zip(commands, executables):
            if executable_identity(command) != identity:
                raise ValueError(f"executable changed during timing: {command[0]}")
        if source_revision() != metadata["git_sha"]:
            raise ValueError("source revision changed during timing")
        rows = [make_row(command, label, samples, {**metadata, "executable_path": path,
                                                  "executable_sha256": digest}, instrumented)
                for command, label, samples, (path, digest) in zip(commands, labels, batches, executables)]
        if instrumented and covered and rows[0]["driver_output"] != rows[1]["driver_output"]:
            raise ValueError("driver output differs between variants")
        if args.a is None:
            image, operation = args.metrics or args.thread_scaling
            workers = THREADS if args.thread_scaling else (1,)
            for row, threads in zip(rows, workers):
                row.update(image=image, image_path=str(corpus), image_sha256=image_entry["sha256"],
                           image_bytes=image_entry["bytes"], operation=operation, threads=threads,
                           series="thread-scaling" if args.thread_scaling else "metrics")
        if args.b is not None:
            if covered:
                for row in rows:
                    row["comparison_input"] = {field: coverage[field] for field in INPUT_FIELDS}
            rows[1]["comparison"] = compare(*rows, coverage, orders)
        for row in rows:
            validate_row(row)
        if args.b is not None:
            validate_pair(*rows)
        validate_scaling(rows)
        for row in rows:
            print(format_row(row))
        if args.b is not None:
            comparison = rows[1]["comparison"]
            verdict = f"speedup={comparison['speedup']:.3f}x" if comparison["claim"] else "no speedup claim"
            print(f"Mann–Whitney U={comparison['u']:g} p={comparison['p_value']:.6g} {verdict}")
        if args.output:
            write_results(args.output, rows)
    except (ImportError, OSError, ValueError, RuntimeError, OverflowError, subprocess.SubprocessError) as exc:
        print(f"bench: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
