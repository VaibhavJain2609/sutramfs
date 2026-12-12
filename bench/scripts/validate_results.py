#!/usr/bin/env python3
"""Validate current benchmark JSONL rows and any attached speedup claims."""

import argparse
import json
import math
import re
from pathlib import Path
from statistics import median

from bench_stats import CLAIM_P, mann_whitney_u, summarize

SCHEMA = 2
MIN_RUNS = 10
MIN_WARMUPS = 2
THREADS = (1, 2, 4, 8)
SOURCE_METRICS = ("bytes_read", "read_calls", "files_per_s", "mb_per_s", "time_to_first_result")
OUTPUT_COUNTS = ("entries", "files", "processed", "data_bytes")
COVERAGE_FIELDS = (*OUTPUT_COUNTS, "checksum")
INPUT_FIELDS = ("image_path", "image_bytes", "image_sha256")


def nonnegative(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def validate_driver_output(output):
    if not isinstance(output, dict):
        raise ValueError("missing driver_output")
    for field in OUTPUT_COUNTS:
        value = output.get(field)
        if type(value) is not int or value < 0:
            raise ValueError(f"invalid or missing driver {field}")
    checksum = output.get("checksum")
    if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{16}", checksum):
        raise ValueError("invalid or missing driver checksum")


def valid_command(command):
    return (isinstance(command, list) and bool(command) and bool(command[0])
            and all(isinstance(arg, str) for arg in command))


def absolute_path(value):
    return isinstance(value, str) and "\0" not in value and Path(value).is_absolute()


def sha256_hex(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def matched_coverage(report, baseline_command, candidate_command, baseline_sha256, candidate_sha256):
    """Check the differential verdict, its exact argv, and single-file identity."""
    if not isinstance(report, dict) or not all(map(valid_command, (baseline_command, candidate_command))):
        return False
    baseline, candidate = report.get("baseline_count"), report.get("candidate_count")
    method, image = report.get("method"), report.get("image_path")
    digest, size = report.get("image_sha256"), report.get("image_bytes")
    return (report.get("matched") is True and type(baseline) is int and type(candidate) is int
            and baseline >= 0 and candidate == baseline and isinstance(method, str) and bool(method.strip())
            and report.get("baseline_command") == baseline_command
            and report.get("candidate_command") == candidate_command
            and sha256_hex(baseline_sha256) and report.get("baseline_executable_sha256") == baseline_sha256
            and sha256_hex(candidate_sha256) and report.get("candidate_executable_sha256") == candidate_sha256
            and absolute_path(image) and image in baseline_command and image in candidate_command
            and sha256_hex(digest)
            and type(size) is int and size > 0)


def validate_samples(samples):
    return (isinstance(samples, list) and len(samples) >= MIN_RUNS
            and all(nonnegative(value) and value > 0 for value in samples))


def same_number(value, expected):
    return nonnegative(value) and math.isclose(value, expected, rel_tol=1e-9, abs_tol=1e-12)


def ab_round_order(round_index):
    return "AB" if round_index % 2 == 0 else "BA"


def faster_in_both_orders(baseline, candidate, orders):
    """The candidate median must be lower with either execution order."""
    for order in ("AB", "BA"):
        positions = [index for index, observed in enumerate(orders) if observed == order]
        if not positions or median(candidate[i] for i in positions) >= median(baseline[i] for i in positions):
            return False
    return True


def clean_git_sha(revision):
    return isinstance(revision, str) and bool(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision))


def valid_driver_options(args):
    # Named runs generate only optional partition and parser flags in this order.
    if args[:1] == ["-p"]:
        if len(args) < 2 or not re.fullmatch(r"[0-9]+", args[1]):
            return False
        args = args[2:]
    return not args or (len(args) == 2 and args[0] == "-t" and bool(args[1]))


def validate_row(row):
    if not isinstance(row, dict) or type(row.get("schema")) is not int or row["schema"] != SCHEMA:
        raise ValueError(f"expected a schema {SCHEMA} result object")
    if type(row.get("rc")) is not int or row["rc"] != 0:
        raise ValueError("rc must be 0")
    command = row.get("command")
    if not valid_command(command):
        raise ValueError("missing command arguments")
    if not absolute_path(row.get("executable_path")) or not sha256_hex(row.get("executable_sha256")):
        raise ValueError("missing or invalid executable path or SHA-256")
    for key in ("label", "git_sha", "timestamp"):
        if not isinstance(row.get(key), str) or not row[key].strip():
            raise ValueError(f"missing {key}")
    if row.get("cache") != "warm":
        raise ValueError("only warm-cache results are supported")
    image_fields = {"image", "image_path", "image_sha256", "image_bytes", "operation", "threads", "series"}
    if image_fields & row.keys():
        series = row.get("series")
        if (not isinstance(row.get("image"), str) or not row["image"].strip()
                or not absolute_path(row.get("image_path")) or not sha256_hex(row.get("image_sha256"))
                or type(row.get("image_bytes")) is not int or row["image_bytes"] <= 0
                or row.get("operation") not in ("ls", "hash", "read", "carve", "stream")
                or type(row.get("threads")) is not int or row["threads"] not in THREADS
                or series not in ("metrics", "thread-scaling")
                or (series == "metrics" and row["threads"] != 1)
                or (series == "thread-scaling" and row["operation"] not in ("ls", "hash"))
                or row.get("metric_source") != "bytesource" or "comparison" in row or "comparison_input" in row):
            raise ValueError("invalid or incomplete named image metadata")
        if (command[:4] != [row["executable_path"], row["image_path"], "--mode", row["operation"]]
                or command[-2:] != ["--threads", str(row["threads"])]
                or not valid_driver_options(command[4:-2])):
            raise ValueError("named image metadata does not match the driver command")
    for key in ("machine", "tool_versions", "preflight"):
        if not isinstance(row.get(key), dict):
            raise ValueError(f"missing {key}")
    environment = row["preflight"]
    load = environment.get("load_average")
    if not isinstance(load, list) or len(load) != 3 or not all(nonnegative(value) for value in load):
        raise ValueError("invalid or missing preflight load_average")
    if environment.get("high_load") is not (load[0] > 1):
        raise ValueError("invalid or missing preflight high_load")
    for key in ("power", "thermal", "spotlight", "corpus_volume"):
        if not isinstance(environment.get(key), (str, dict)) or not environment[key]:
            raise ValueError(f"missing preflight {key}")
    if type(row.get("warmups")) is not int or row["warmups"] < MIN_WARMUPS:
        raise ValueError(f"expected at least {MIN_WARMUPS} warmups")
    if not validate_samples(row.get("samples")):
        raise ValueError(f"expected at least {MIN_RUNS} positive timing samples")
    for name, expected in summarize(row["samples"]).items():
        value = row.get(name)
        if name == "noisy":
            valid = value is expected
        elif name == "n":
            valid = type(value) is int and value == expected
        else:
            valid = same_number(value, expected)
        if not valid:
            raise ValueError(f"invalid or missing {name}")
    if not nonnegative(row.get("peak_rss_mib")) or row["peak_rss_mib"] == 0:
        raise ValueError("missing peak_rss_mib")
    if row.get("metric_source") not in ("unavailable", "bytesource"):
        raise ValueError("missing metric_source")
    if row["metric_source"] == "bytesource":
        validate_driver_output(row.get("driver_output"))
    for name in SOURCE_METRICS:
        if name not in row or (row[name] is not None and not nonnegative(row[name])):
            raise ValueError(f"invalid or missing {name}")
        if row["metric_source"] == "bytesource" and row[name] is None and name != "time_to_first_result":
            raise ValueError(f"missing instrumented {name}")
        if row["metric_source"] == "unavailable" and row[name] is not None:
            raise ValueError(f"{name} requires instrumentation")

    if "comparison_input" in row:
        identity = row["comparison_input"]
        if (not isinstance(identity, dict) or set(identity) != set(INPUT_FIELDS)
                or not absolute_path(identity["image_path"]) or identity["image_path"] not in command
                or type(identity["image_bytes"]) is not int or identity["image_bytes"] <= 0
                or not sha256_hex(identity["image_sha256"])):
            raise ValueError("invalid A/B input identity")
    if "comparison" not in row:
        return
    comparison = row["comparison"]
    if not isinstance(comparison, dict):
        raise ValueError("invalid comparison")
    baseline = comparison.get("baseline_samples")
    if not validate_samples(baseline) or len(baseline) != row["n"]:
        raise ValueError("expected balanced baseline samples")
    orders = comparison.get("round_order")
    if orders != [ab_round_order(row["warmups"] + index) for index in range(row["n"])]:
        raise ValueError("expected one alternating AB/BA order per measured round")
    baseline_command = comparison.get("baseline_command")
    baseline_sha256 = comparison.get("baseline_executable_sha256")
    if not valid_command(baseline_command) or not sha256_hex(baseline_sha256):
        raise ValueError("missing comparison baseline command or executable SHA-256")
    u, p_value = mann_whitney_u(baseline, row["samples"])
    if not same_number(comparison.get("u"), u) or not same_number(comparison.get("p_value"), p_value):
        raise ValueError("invalid Mann–Whitney U or p-value")
    claim = comparison.get("claim")
    if type(claim) is not bool:
        raise ValueError("missing comparison claim verdict")
    coverage = comparison.get("coverage")
    if coverage is not None and not isinstance(coverage, dict):
        raise ValueError("invalid comparison coverage report")
    covered = coverage is not None and coverage.get("matched") is True
    if covered:
        if not matched_coverage(coverage, baseline_command, command, baseline_sha256, row["executable_sha256"]):
            raise ValueError("comparison requires matched output coverage for these commands and image")
        if row.get("comparison_input") != {field: coverage[field] for field in INPUT_FIELDS}:
            raise ValueError("A/B input identity disagrees with the coverage report")
    elif "comparison_input" in row:
        raise ValueError("A/B input identity requires verified coverage")
    if not claim:
        if comparison.get("speedup") is not None:
            raise ValueError("speedup requires an eligible claim")
        return
    if not covered:
        raise ValueError("speedup claim requires matched output coverage for these commands and image")
    if not clean_git_sha(row["git_sha"]):
        raise ValueError("speedup claims require a clean, identified Git worktree")
    if not faster_in_both_orders(baseline, row["samples"], orders):
        raise ValueError("speedup claims require a lower candidate median in both AB and BA orders")
    reference = summarize(baseline)
    if (row["cache"] != "warm" or row["preflight"]["high_load"] or row["noisy"] or reference["noisy"]
            or p_value >= CLAIM_P or row["median"] >= reference["median"]):
        raise ValueError("comparison does not support a speedup claim")
    if not same_number(comparison.get("speedup"), reference["median"] / row["median"]):
        raise ValueError("invalid claimed speedup")


def validate_pair(baseline, candidate):
    comparison = candidate.get("comparison")
    if comparison is None:
        if baseline is not None and "comparison_input" in baseline and "comparison" not in baseline:
            raise ValueError("verified A/B baseline must immediately precede its candidate")
        return
    if (baseline is None or "comparison" in baseline
            or baseline["command"] != comparison["baseline_command"]
            or baseline["executable_sha256"] != comparison["baseline_executable_sha256"]
            or baseline["samples"] != comparison["baseline_samples"]):
        raise ValueError("candidate must immediately follow its matching baseline row")
    if "series" in baseline or "series" in candidate:
        raise ValueError("A/B results cannot use a named benchmark row")
    if baseline.get("comparison_input") != candidate.get("comparison_input"):
        raise ValueError("A/B rows do not identify the same input image")
    for field in ("git_sha", "machine", "tool_versions", "timestamp", "cache", "warmups", "preflight",
                  "metric_source"):
        if baseline[field] != candidate[field]:
            raise ValueError(f"A/B rows disagree on {field}")
    if ("comparison_input" in candidate and baseline["metric_source"] == "bytesource"
            and baseline["driver_output"] != candidate["driver_output"]):
        raise ValueError("coverage-matched A/B rows disagree on driver output")


def validate_scaling(rows):
    """A scaling result file is one complete, interleaved, equal-work series."""
    if not any(row.get("series") == "thread-scaling" for row in rows):
        return
    if tuple(row.get("threads") for row in rows) != THREADS or any(
            row.get("series") != "thread-scaling" for row in rows):
        raise ValueError("thread scaling must contain one ordered 1, 2, 4, 8 thread series")
    first = rows[0]
    common = ("image", "image_path", "image_sha256", "image_bytes", "operation", "n", "warmups",
              "timestamp", "git_sha", "machine", "tool_versions", "preflight", "executable_sha256")
    for row in rows[1:]:
        if row["command"][:-2] != first["command"][:-2] or any(row[key] != first[key] for key in common):
            raise ValueError("thread scaling rows do not describe the same workload")
        if row["driver_output"] != first["driver_output"]:
            raise ValueError("thread scaling driver counters or checksum differ")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    errors = rows = 0
    for path in args.files:
        try:
            with path.open() as stream:
                count = 0
                previous = None
                valid_rows = []
                for line_number, line in enumerate(stream, 1):
                    if not line.strip():
                        continue
                    count += 1
                    try:
                        row = json.loads(line)
                        validate_row(row)
                        validate_pair(previous, row)
                        valid_rows.append(row)
                        previous = row
                    except (ValueError, OverflowError) as exc:
                        previous = None
                        errors += 1
                        print(f"{path}:{line_number}: {exc}")
                if not count:
                    raise ValueError("no results")
                rows += count
                if previous is not None and "comparison_input" in previous and "comparison" not in previous:
                    raise ValueError("verified A/B baseline is missing its candidate row")
                validate_scaling(valid_rows)
        except (OSError, ValueError) as exc:
            errors += 1
            print(f"{path}: {exc}")
    print(f"{rows} rows checked, {errors} errors")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
