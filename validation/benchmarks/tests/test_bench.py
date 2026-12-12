"""Methodology tests, runnable with pytest or unittest discovery."""

import contextlib
import hashlib
import io
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import bench
from bench_stats import mann_whitney_u, summarize
from validate_results import INPUT_FIELDS, SOURCE_METRICS, validate_pair, validate_row, validate_scaling
from verify_corpus import load_manifest, verify


class StatisticsTests(unittest.TestCase):
    def test_summary(self):
        result = summarize(list(range(1, 11)))
        self.assertEqual(result["n"], 10)
        self.assertEqual(result["median"], 5.5)
        self.assertEqual(result["p90"], 9)
        self.assertEqual(result["mad"], 2.5)
        self.assertAlmostEqual(result["cv"], 0.5222329679)
        self.assertTrue(result["noisy"])
        self.assertFalse(summarize([1.0] * 10)["noisy"])
        self.assertFalse(summarize([19, 21] * 5)["noisy"])  # exactly 5%

    def test_iqr_uses_inclusive_linear_interpolation(self):
        for samples, iqr in (([10, 3, 1, 4, 2, 19, 15, 8, 30, 5], 10.5),
                             ([1.0] * 10, 0.0), ([1.0], 0.0)):
            with self.subTest(samples=samples):
                self.assertEqual(summarize(samples).get("iqr"), iqr)

    def test_exact_u_for_separated_samples(self):
        a, b = list(range(10)), list(range(10, 20))
        self.assertEqual(mann_whitney_u(a, b), (0, 2 / 184756))
        self.assertEqual(mann_whitney_u(b, a), (100, 2 / 184756))

    def test_tied_exact_u_matches_permutations(self):
        a, b = [1, 2, 2], [2, 4, 4]
        combined = a + b

        def brute_u(left, right):
            return sum((x > y) + 0.5 * (x == y) for x in left for y in right)

        observed, p = mann_whitney_u(a, b)
        self.assertEqual(observed, brute_u(a, b))
        perms = list(itertools.combinations(range(6), 3))
        null_u = [brute_u([combined[i] for i in group],
                          [value for i, value in enumerate(combined) if i not in group])
                  for group in perms]
        self.assertEqual(p, sum(abs(u - 4.5) >= abs(observed - 4.5) for u in null_u) / len(perms))

    def test_asymptotic_u_with_ties(self):
        self.assertEqual(mann_whitney_u([1] * 20, [1] * 20), (200, 1))
        u, p = mann_whitney_u([1] * 20, [2] * 20)
        self.assertEqual(u, 0)
        self.assertLess(p, 0.01)


class RunnerTests(unittest.TestCase):
    def test_spotlight_uses_the_backing_apfs_mount(self):
        df = "Filesystem stats Mounted on\n/dev/disk3s5 100 20 80 20% /System/Volumes/Data"
        with (patch.object(bench.platform, "system", return_value="Darwin"),
              patch.object(bench.os, "getloadavg", return_value=(1.1, 0.8, 0.5)),
              patch.object(bench, "probe", side_effect=[
                  df, "Now drawing from 'AC Power'", "No thermal warning level has been recorded",
                  "/System/Volumes/Data:\n    Indexing enabled.",
              ]) as probe):
            result = bench.preflight(Path("."))
        self.assertTrue(result["high_load"])
        self.assertEqual(result["spotlight"], "Indexing enabled.")
        probe.assert_called_with("mdutil", "-s", "/System/Volumes/Data")

    def test_spotlight_retains_a_single_line_server_status(self):
        with (patch.object(bench.platform, "system", return_value="Darwin"),
              patch.object(bench, "probe", side_effect=[
                  "unknown", "unknown", "unknown", "Spotlight server is disabled.",
              ])):
            self.assertEqual(bench.preflight(Path("."))["spotlight"], "Spotlight server is disabled.")

    def test_warmups_precede_interleaved_measurements(self):
        calls = []

        def run(command, instrumented):
            calls.append(command)
            return len(calls)

        result, orders = bench.run_interleaved(["A", "B"], 3, 10, run=run)
        self.assertEqual(calls, ["A", "B", "B", "A"] * 6 + ["A", "B"])
        self.assertEqual(orders, ["BA", "AB"] * 5)
        self.assertEqual(result[0], [i for i, v in enumerate(calls, 1) if i > 6 and v == "A"])
        self.assertEqual(result[1], [i for i, v in enumerate(calls, 1) if i > 6 and v == "B"])

    def test_counterbalancing_cancels_repeatable_position_penalty(self):
        position = itertools.cycle((1.0, 0.9))
        batches, orders = bench.run_interleaved(["A", "B"], 2, 10, run=lambda *_: next(position))
        self.assertEqual(orders, ["AB", "BA"] * 5)
        self.assertEqual(batches, [[1.0, 0.9] * 5, [0.9, 1.0] * 5])
        self.assertEqual(mann_whitney_u(*batches), (50, 1))
        self.assertFalse(bench.faster_in_both_orders(*batches, orders))

    def test_dry_run_executes_nothing_and_cold_is_unsupported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed"
            output = root / "result.jsonl"
            base = [sys.executable, "-B", bench.__file__, "--a", f"touch '{marker}'",
                    "--output", str(output)]
            result = subprocess.run([*base, "--dry-run"], check=True, capture_output=True, text=True)
            self.assertIn("2 interleaved warmup rounds, 10 interleaved measured rounds", result.stdout)
            result = subprocess.run([*base, "--cold", "--dry-run"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("unrecognized arguments: --cold", result.stderr)
            self.assertFalse(marker.exists())
            self.assertFalse(output.exists())

    def test_ntfs_wrapper_rejects_hanging_arguments_before_starting_generator(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "bench.img"
            wrapper = bench.common.BENCH_DIR / "scripts/corpus/build_ntfs.sh"
            environment = {**bench.os.environ, "SUTRAM_NTFS_GENERATOR": "/not-called"}
            for arguments, message in [
                (["1", "2"], "deletion count"), (["2", "1", "0"], "seed must"),
                (["1000001", "0"], "file count must not exceed 1,000,000"),
                (["18446744073709551615", "0"], "file count must not exceed 1,000,000"),
            ]:
                with self.subTest(arguments=arguments):
                    result = subprocess.run(["bash", str(wrapper), str(output), *arguments], env=environment,
                                            capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertEqual(list(root.iterdir()), [])

    def test_timing_row_records_and_displays_iqr(self):
        samples = [{"elapsed": elapsed, "peak_rss_mib": 10.0} for elapsed in range(1, 11)]
        row = bench.make_row(["/test"], "test", samples, {}, False)
        self.assertEqual(row.get("iqr"), 4.5)
        self.assertIn("IQR=4.500000s", bench.format_row(row))

    def test_results_create_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "result.jsonl"
            row = {"schema": 2}
            bench.write_results(output, [row])
            with self.assertRaises(FileExistsError):
                bench.write_results(output, [{"schema": 1}])
            self.assertEqual(json.loads(output.read_text()), row)
            symlink = root / "dangling"
            symlink.symlink_to(root / "missing")
            with self.assertRaises(FileExistsError):
                bench.write_results(symlink, [row])
            self.assertFalse(symlink.exists())
            self.assertTrue(symlink.is_symlink())

    def test_runner_rejects_stale_image_bound_coverage_without_sampling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "disk.img"
            image.write_bytes(b"new")
            output = root / "results.jsonl"
            marker = root / "executed"
            baseline = ["touch", str(marker), str(image)]
            candidate = ["true", str(image)]
            report = {"matched": True, "baseline_count": 1, "candidate_count": 1, "method": "diff",
                      "baseline_command": baseline, "candidate_command": candidate, "image_path": str(image),
                      "baseline_executable_sha256": bench.executable_identity(baseline)[1],
                      "candidate_executable_sha256": bench.executable_identity(candidate)[1],
                      "image_bytes": 3, "image_sha256": hashlib.sha256(b"old").hexdigest()}
            coverage = root / "coverage.json"
            coverage.write_text(json.dumps(report))
            result = subprocess.run([sys.executable, "-B", bench.__file__, "--a", bench.shlex.join(baseline),
                                     "--b", bench.shlex.join(candidate), "--coverage", str(coverage),
                                     "--output", str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("image bytes or digest do not match", result.stderr)
            self.assertEqual(image.read_bytes(), b"new")
            self.assertFalse(marker.exists())
            self.assertFalse(output.exists())

    def test_scoped_revision_detects_untracked_sources_but_not_results(self):
        for source in ("apps/sutram-cli/src", "bindings/sutram-capi/src"):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
                clean = "a" * 40
                with patch.object(bench, "probe", return_value=clean):
                    self.assertEqual(bench.source_revision(root), clean)
                    results = root / "validation/benchmarks/results"
                    results.mkdir(parents=True)
                    (results / "new.jsonl").touch()
                    self.assertEqual(bench.source_revision(root), clean)
                    product = root / source
                    product.mkdir(parents=True)
                    (product / "new.rs").touch()
                    self.assertEqual(bench.source_revision(root), clean + "-dirty")

    def test_fixture_modified_during_timing_cannot_be_published(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "disk.img"
            image.write_bytes(b"old")
            output = root / "results.jsonl"
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"schema": 1, "images": [{
                "name": "fixture", "path": str(image), "bytes": 3,
                "sha256": hashlib.sha256(b"old").hexdigest(), "build_command": "fixture",
                "depends_on": [], "byte_reproducible": False,
            }]}))
            options = ["bench.py", "--metrics", "fixture", "stream", "--manifest", str(manifest),
                       "--driver", sys.executable, "--output", str(output)]

            def spoil_fixture(*args, **kwargs):
                image.write_bytes(b"new")  # Same size; only the digest changes.
                return [], []

            with (patch.object(sys, "argv", options), patch.object(bench, "preflight", return_value={"high_load": False}),
                  patch.object(bench, "run_interleaved", side_effect=spoil_fixture) as run,
                  contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as stderr):
                self.assertEqual(bench.main(), 1)
            run.assert_called_once()
            self.assertIn("image bytes or digest changed during timing", stderr.getvalue())
            self.assertFalse(output.exists())

    def test_wait4_collects_child_metrics_and_errors(self):
        payload = dict.fromkeys(SOURCE_METRICS, 1.5)
        payload.update(dict.fromkeys(bench.COVERAGE_FIELDS, 1))
        payload["checksum"] = "430bd75844c48694"
        payload["time_to_first_result"] = None
        command = [sys.executable, "-c", f"print({'BENCH_RESULT ' + json.dumps(payload)!r})"]
        binary, digest = bench.executable_identity(command)
        self.assertEqual(digest, bench.common.sha256_file(Path(sys.executable)))
        result = bench.measure(command, instrumented=True, executable=binary)
        self.assertGreater(result["elapsed"], 0)
        self.assertGreater(result["peak_rss_mib"], 0)
        self.assertEqual(result["driver"], payload)
        with self.assertRaisesRegex(ValueError, "exited 3"):
            bench.measure([sys.executable, "-c", "raise SystemExit(3)"])


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        preflight = {"high_load": False, "load_average": [0, 0, 0], "power": "unknown",
                     "thermal": "unknown", "spotlight": "unknown", "corpus_volume": "/"}
        self.orders = ["AB", "BA"] * 5
        self.metadata = {"preflight": preflight, "git_sha": "c" * 40, "machine": {},
                         "tool_versions": {}, "timestamp": "now", "cache": "warm", "warmups": 2}
        self.baseline = self.make_row(1.0)
        self.candidate = self.make_row(0.9, "other")
        self.coverage = {"matched": True, "baseline_count": 100, "candidate_count": 100,
                         "method": "compared sorted paths and content digests",
                         "baseline_command": self.baseline["command"],
                         "candidate_command": self.candidate["command"], "image_path": "/disk.img",
                         "baseline_executable_sha256": self.baseline["executable_sha256"],
                         "candidate_executable_sha256": self.candidate["executable_sha256"],
                         "image_bytes": 4096, "image_sha256": "a" * 64}
        for row in (self.baseline, self.candidate):
            row["comparison_input"] = {field: self.coverage[field] for field in INPUT_FIELDS}
        self.candidate["comparison"] = bench.compare(self.baseline, self.candidate, self.coverage, self.orders)

    def make_row(self, elapsed, executable="test"):
        samples = [{"elapsed": elapsed, "peak_rss_mib": 10.0} for _ in range(10)]
        path = "/" + executable
        metadata = {**self.metadata, "executable_path": path,
                    "executable_sha256": hashlib.sha256(path.encode()).hexdigest()}
        return bench.make_row([path, "/disk.img"], "test", samples, metadata, False)

    def test_accepts_valid_claim(self):
        validate_row(self.baseline)
        validate_row(self.candidate)
        validate_pair(self.baseline, self.candidate)
        self.assertTrue(self.candidate["comparison"]["claim"])

    def test_schema_2_rejects_missing_or_falsified_iqr(self):
        for row in (self.baseline, self.candidate, self.named_row()):
            missing = {field: value for field, value in row.items() if field != "iqr"}
            for variant in (missing, {**row, "iqr": 0.125}):
                with self.subTest(command=row["command"], iqr=variant.get("iqr")):
                    with self.assertRaisesRegex(ValueError, "invalid or missing iqr"):
                        validate_row(variant)

    def test_rejects_stale_coverage_and_substituted_baseline(self):
        stale = {**self.coverage, "candidate_command": ["old", "/disk.img"]}
        self.assertFalse(bench.compare(self.baseline, self.candidate, stale, self.orders)["claim"])
        stale = {**self.coverage, "candidate_executable_sha256": "0" * 64}
        self.assertFalse(bench.compare(self.baseline, self.candidate, stale, self.orders)["claim"])
        substituted = self.make_row(1.2)
        validate_row(substituted)
        with self.assertRaisesRegex(ValueError, "matching baseline"):
            validate_pair(substituted, self.candidate)
        with self.assertRaisesRegex(ValueError, "matching baseline"):
            validate_pair(None, self.candidate)

    def test_rejects_unmatched_claim_and_unverified_speedup(self):
        comparison = self.candidate["comparison"]
        comparison["coverage"] = {**self.coverage, "candidate_count": 99}
        with self.assertRaisesRegex(ValueError, "coverage"):
            validate_row(self.candidate)
        comparison["coverage"] = self.coverage
        comparison["claim"] = False
        with self.assertRaisesRegex(ValueError, "eligible claim"):
            validate_row(self.candidate)

    def test_rejects_failures_and_missing_fields(self):
        with self.assertRaisesRegex(ValueError, "rc"):
            validate_row({**self.baseline, "rc": [0, 3]})
        with self.assertRaisesRegex(ValueError, "rc"):
            validate_row({**self.baseline, "rc": 3})
        for key in ("n", "cv", "peak_rss_mib", "bytes_read", "time_to_first_result"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_row({field: value for field, value in self.baseline.items() if field != key})

    def test_requires_instrumented_coverage_counters(self):
        output = dict.fromkeys(bench.COVERAGE_FIELDS, 1)
        output["checksum"] = "430bd75844c48694"
        row = {**self.baseline, **dict.fromkeys(SOURCE_METRICS, 1),
               "metric_source": "bytesource", "driver_output": output}
        validate_row(row)
        del output["checksum"]
        with self.assertRaisesRegex(ValueError, "driver checksum"):
            validate_row(row)
        output["checksum"] = True
        with self.assertRaisesRegex(ValueError, "driver checksum"):
            validate_row(row)

    def named_row(self, threads=1, series="metrics"):
        output = dict.fromkeys(bench.COVERAGE_FIELDS, 1)
        output["checksum"] = "430bd75844c48694"
        generic = {key: value for key, value in self.baseline.items() if key != "comparison_input"}
        return {**generic, **dict.fromkeys(SOURCE_METRICS, 1),
                "executable_path": "/bench_driver",
                "command": ["/bench_driver", "/disk.img", "--mode", "ls", "--threads", str(threads)],
                "metric_source": "bytesource", "driver_output": output,
                "image": "fat32", "image_path": "/disk.img", "image_sha256": "a" * 64, "image_bytes": 4096,
                "operation": "ls", "threads": threads, "series": series}

    def test_named_results_require_verified_identity(self):
        row = self.named_row()
        validate_row(row)
        for key in ("image", "image_path", "image_sha256", "image_bytes", "operation", "threads", "series"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "image metadata"):
                validate_row({field: value for field, value in row.items() if field != key})
        with self.assertRaisesRegex(ValueError, "executable"):
            validate_row({**row, "executable_sha256": "not-a-sha"})
        for changed in ({"executable_path": "/other"}, {"operation": "hash"}, {"image_path": "/another.img"}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "driver command"):
                validate_row({**row, **changed})
        with self.assertRaisesRegex(ValueError, "driver command"):
            validate_row({**self.named_row(2, "thread-scaling"), "threads": 4})

    def test_scaling_requires_one_complete_equal_work_series(self):
        rows = [self.named_row(n, "thread-scaling") for n in bench.THREADS]
        for row in rows:
            validate_row(row)
        validate_scaling(rows)
        with self.assertRaisesRegex(ValueError, "ordered"):
            validate_scaling(rows[:-1])
        rows[-1]["driver_output"]["checksum"] = "0" * 16
        with self.assertRaisesRegex(ValueError, "checksum differ"):
            validate_scaling(rows)

    def test_rejects_dirty_or_unknown_revision_speedup(self):
        for revision in ("c" * 40 + "-dirty", "unknown", "revision"):
            with self.subTest(revision=revision):
                baseline = {**self.baseline, "git_sha": revision}
                candidate = {**self.candidate, "git_sha": revision}
                self.assertFalse(bench.compare(baseline, candidate, self.coverage, self.orders)["claim"])
                with self.assertRaisesRegex(ValueError, "clean, identified Git worktree"):
                    validate_row(candidate)

    def test_requires_recorded_order_and_faster_median_in_each_order(self):
        forged = {**self.candidate["comparison"], "round_order": ["AB"] * 10}
        with self.assertRaisesRegex(ValueError, "alternating AB/BA"):
            validate_row({**self.candidate, "comparison": forged})
        # A pooled test finds a significant gain even though the candidate is
        # slower whenever it runs first. Isolate the order-stratum gate.
        baseline_samples, candidate_samples = [1.05, 1.0] * 10, [0.91, 1.001] * 10
        baseline = {**self.baseline, **summarize(baseline_samples), "samples": baseline_samples}
        candidate = {**self.candidate, **summarize(candidate_samples), "samples": candidate_samples}
        self.assertFalse(baseline["noisy"] or candidate["noisy"])
        verdict = bench.compare(baseline, candidate, self.coverage, self.orders * 2)
        self.assertLess(verdict["p_value"], 0.01)
        self.assertFalse(verdict["claim"])
        verdict.update(claim=True, speedup=baseline["median"] / candidate["median"])
        with self.assertRaisesRegex(ValueError, "both AB and BA"):
            validate_row({**candidate, "comparison": verdict})

    def test_pair_accepts_only_generic_scope_and_one_verified_input(self):
        baseline = self.named_row()
        validate_row(baseline)
        candidate = {**self.candidate, "metric_source": "bytesource", "driver_output": baseline["driver_output"],
                     **dict.fromkeys(SOURCE_METRICS, 1)}
        coverage = {**self.coverage, "baseline_command": baseline["command"],
                    "baseline_executable_sha256": baseline["executable_sha256"]}
        candidate["comparison"] = bench.compare(baseline, candidate, coverage, self.orders)
        validate_row(candidate)
        with self.assertRaisesRegex(ValueError, "named benchmark row"):
            validate_pair(baseline, candidate)
        bad_image = {**self.baseline["comparison_input"], "image_sha256": "9" * 64}
        baseline = {**self.baseline, "comparison_input": bad_image}
        validate_row(baseline)
        with self.assertRaisesRegex(ValueError, "same input image"):
            validate_pair(baseline, self.candidate)
        with self.assertRaisesRegex(ValueError, "disagrees with the coverage report"):
            validate_row({**self.candidate, "comparison_input": bad_image})

    def test_rejects_noisy_or_high_load_claim(self):
        noisy = [0.8, 0.94] * 5
        self.assertTrue(summarize(noisy)["noisy"])
        variants = [
            {**self.candidate, **summarize(noisy), "samples": noisy},
            {**self.candidate, "preflight": {**self.metadata["preflight"], "high_load": True,
                                             "load_average": [2, 1, 1]}},
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                verdict = bench.compare(self.baseline, variant, self.coverage, self.orders)
                self.assertFalse(verdict["claim"])
                verdict.update(claim=True, speedup=1.1)
                with self.assertRaisesRegex(ValueError, "does not support"):
                    validate_row({**variant, "comparison": verdict})


class CorpusTests(unittest.TestCase):
    def test_retained_manifest_keeps_six_images_in_dependency_order(self):
        images = load_manifest(bench.common.CORPUS_MANIFEST)
        self.assertEqual([entry["name"] for entry in images],
                         ["exfat", "ext4", "fat32", "fat32-e01", "hfs", "ntfs"])
        self.assertTrue(all(entry["synthetic"] for entry in images))
        self.assertEqual(images[3]["depends_on"], ["fat32"])

    def test_rejects_bad_entry_fields_or_dependency_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = {"name": "raw", "path": str(root / "disk.img"), "bytes": 1,
                     "sha256": "a" * 64, "build_command": "fixture", "depends_on": [],
                     "byte_reproducible": True}
            second = {**first, "name": "e01", "path": str(root / "disk.E01"), "depends_on": ["raw"]}
            path = root / "manifest.json"

            def load(images):
                path.write_text(json.dumps({"schema": 1, "images": images}))
                return load_manifest(path)

            self.assertEqual(load([first, second]), [first, second])
            with self.assertRaisesRegex(ValueError, "depends_on"):
                load([second, first])
            for updates, message in [
                ({"bytes": True}, "bytes"), ({"sha256": "A" * 64}, "SHA-256"),
                ({"optional": "true"}, "optional"), ({"synthetic": 1}, "synthetic"),
                ({"notes": []}, "notes"), ({"byte_reproducible": 1}, "byte_reproducible"),
                ({"depends_on": "raw"}, "depends_on"), ({"depends_on": ["raw", "raw"]}, "depends_on"),
                ({"depends_on": ["e01"]}, "depends_on"), ({"extra": True}, "unknown"),
            ]:
                with self.subTest(updates=updates), self.assertRaisesRegex(ValueError, message):
                    load([first, {**second, **updates}])
            for field in first:
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "missing"):
                    load([{key: value for key, value in first.items() if key != field}])

    def test_hash_mismatch_and_optional_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "test.img"
            image.write_bytes(b"synthetic")
            data = {"name": "test", "path": str(image), "bytes": image.stat().st_size,
                    "sha256": hashlib.sha256(b"synthetic").hexdigest(), "build_command": "fixture",
                    "depends_on": [], "byte_reproducible": True}
            manifest = root / "corpus.json"
            manifest.write_text(json.dumps({"schema": 1, "images": [data]}))
            entries = load_manifest(manifest)
            self.assertEqual(verify(entries)[0][1], "OK")
            image.write_bytes(b"synthetix")
            self.assertEqual(verify(entries)[0][1], "BAD-HASH")
            self.assertEqual(verify(entries, quick=True)[0][1], "OK-SIZE")
            image.unlink()
            self.assertEqual(verify([data])[0][1], "MISSING")
            self.assertEqual(verify([{**data, "optional": True}])[0][1], "SKIP")

    def test_rejects_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = {"name": "a", "path": str(root / "x"), "bytes": 1, "sha256": "a" * 64,
                     "build_command": "fixture", "depends_on": [], "byte_reproducible": True}
            manifest = root / "corpus.json"
            manifest.write_text(json.dumps({"schema": 1, "images": [entry, {**entry, "name": "b"}]}))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
