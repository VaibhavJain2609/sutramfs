"""Regression tests for tool output handling and truth CLI gating."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run as harness_run
from harness import classify, compare, report, truth
from harness.sutram import Sutram


def live_file():
    return Sutram._record({"path": "/test", "name": "test", "entry_id": 1, "disk_offset": 20,
                           "kind": "file", "size": 1, "status": "live", "allocated_ranges": [[100, 1]]})


class LayoutTests(unittest.TestCase):
    def test_build_uses_relocated_crates_and_shared_release_directory(self):
        repo = Path(__file__).resolve().parents[3]
        cli_crate = repo / "apps" / "sutram-cli"
        target = cli_crate / "target"
        tools = repo / "validation" / "differential" / "tools"
        with patch.object(harness_run, "run", return_value=subprocess.CompletedProcess([], 0)) as run, \
             contextlib.redirect_stderr(io.StringIO()):
            harness_run.build()
        self.assertEqual([call.kwargs["cwd"] for call in run.call_args_list],
                         [cli_crate, tools / "sutram-hashwalk", tools / "sutram-decode"])
        for call in run.call_args_list:
            self.assertEqual(call.args[0], ["cargo", "build", "--release", "--target-dir", str(target)])
        self.assertEqual(harness_run.CLI, target / "release" / "sutramfs")
        self.assertEqual(harness_run.HASHWALK, target / "release" / "sutram-hashwalk")
        self.assertEqual(harness_run.DECODE, target / "release" / "sutram-decode")

    def test_version_queries_from_the_binary_checkout(self):
        cli = Path("/another-checkout/custom-output/sutramfs")
        rev = subprocess.CompletedProcess([], 0, stdout="abc123\n")
        status = subprocess.CompletedProcess([], 0, stdout=" M crates/core/example.rs\n")
        with patch("harness.sutram.run", side_effect=[rev, status]) as run:
            self.assertEqual(Sutram(cli, None, None).version(), "sutramfs @ abc123+dirty")
        git = ["git", "-C", str(cli.resolve().parent)]
        self.assertEqual(run.call_args_list[0].args[0], git + ["rev-parse", "--short", "HEAD"])
        self.assertEqual(run.call_args_list[1].args[0], git + ["status", "--porcelain", "--",
                         ":(top)apps/sutram-cli", ":(top)apps/sutram-fsd", ":(top)crates",
                         ":(top)bindings/sutram-capi", ":(top)sutram-*"])


class DiagnosisReportTests(unittest.TestCase):
    def test_diagnosis_locations_are_rendered_with_grouped_paths(self):
        locations = {
            "WALK_ERROR": ("crates/formats/sutram-hfs/src/btree.rs", "crates/formats/sutram-hfs/tests/common/mod.rs"),
            "SUTRAM_WALK_ABORTED": ("crates/formats/sutram-hfs/src/btree.rs",),
            "TS_DECODE_NULL": ("crates/formats/sutram-exfat/src/dirent.rs", "crates/core/sutram-fs/src/util.rs"),
            "FAT_NT_CASE_FLAGS": ("crates/formats/sutram-fat/src/dirent.rs",),
            "FAT_DELETED_LFN_DROPPED": ("crates/formats/sutram-fat/src/walk.rs", "crates/formats/sutram-fat/src/dirent.rs"),
            "EWF_RELATIVE_PATH": ("crates/core/sutram-io/src/image.rs",),
            "EXT4_JOURNAL_AS_DELETED": ("crates/formats/sutram-ext4/src/walk.rs",),
            "EXT4_ALLOCATED_UNLINKED_AS_DELETED": ("crates/formats/sutram-ext4/src/walk.rs",),
        }
        diffs = [{"rule": rule, "category": classify.BUG, "kind": "walk_error"} for rule in locations]
        result = {"image": "sample.img", "references": {"tsk": {"diffs": diffs}}}
        rendered = report.summary([result], {}, "sutram")
        for rule, paths in locations.items():
            with self.subTest(rule=rule):
                _, heading, diagnosis = rendered.partition(f"### {rule}\n")
                self.assertTrue(heading)
                self.assertTrue(diagnosis.startswith("\n- **Where:** "))
                where = diagnosis.splitlines()[1]
                for path in paths:
                    self.assertIn(f"{path}:", where)


class HashWalkTests(unittest.TestCase):
    def test_duplicate_listing_identity_cannot_share_one_hash(self):
        sut = Sutram(Path("cli"), None, None)
        sut.hashwalk = Path("hashwalk")
        recs = [live_file(), live_file()]
        item = {"path": "/test", "entry_id": 1, "disk_offset": 20, "status": "live",
                "sha256": "9" * 64, "bytes": 1, "error": None}
        proc = subprocess.CompletedProcess([], 0, stdout=json.dumps(item), stderr="")
        with patch("harness.sutram.run", return_value=proc):
            notes, outage = sut.hash_entries(Path("disk"), [], recs, 10)
        self.assertIsNone(outage)
        self.assertTrue(notes)
        for rec in recs:
            self.assertIsNone(rec.sha256)
            self.assertIn("ambiguous", rec.hash_note)

    def test_failed_hashwalk_is_a_global_outage(self):
        sut = Sutram(Path("cli"), None, None)
        sut.hashwalk = Path("hashwalk")
        proc = subprocess.CompletedProcess([], 1, stdout="", stderr="helper failed")
        with patch("harness.sutram.run", return_value=proc):
            _, outage = sut.hash_entries(Path("disk"), [], [live_file()], 10)
        self.assertIn("helper failed", outage)

    def test_legacy_comparison_counts_open_and_read_errors_without_a_sutram_hash(self):
        s = live_file()
        ref = replace(s, tool="tsk", sha256="9" * 64, hash_bytes=1)
        matching = compare.Matching(pairs=[compare.Pair(ref, s, "path")])
        cfg = {"fs": "fat"}
        for allocated in (True, False):
            ref.allocated = s.allocated = allocated
            ref.status = "live" if allocated else "deleted"
            s.status = "live" if allocated else "deleted:partially overwritten (0/1 bytes recoverable)"
            for note in ("open: permission denied", "read: unexpected end", "truncated:max-bytes"):
                with self.subTest(allocated=allocated, note=note):
                    s.hash_note = note
                    diffs = compare.diff(matching, cfg, "inode")
                    metric = "content_allocated" if allocated else "content_deleted"
                    metrics = compare.metrics(matching, diffs, cfg)[metric]
                    expected = int(not note.startswith("truncated:"))
                    self.assertEqual(len(diffs), expected)
                    self.assertEqual(metrics["compared"], expected)
                    self.assertEqual(metrics["mismatch"], expected)


class TruthCliTests(unittest.TestCase):
    def invoke(self, provenance, *flags):
        cfg = {"name": "sample.img", "truth": "missing.truth.json"}
        result = {"image": "sample.img", "config": cfg, "truth": provenance}
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()) as stderr:
            here = Path(tmp)
            cli = here / "sutramfs"
            cli.touch()
            missing = here / "missing"
            args = ["run.py", "--tools", "", "--cli", str(cli), *flags]
            with patch.object(harness_run, "HERE", here), patch.object(harness_run, "HASHWALK", missing), \
                 patch.object(harness_run, "DECODE", missing), patch.object(harness_run.Sutram, "version"), \
                 patch.object(harness_run, "load_manifest", return_value=[cfg]), \
                 patch.object(harness_run, "process", return_value=result), \
                 patch.object(harness_run.report, "summary", return_value="summary"), \
                 patch.object(sys, "argv", args):
                code = harness_run.main()
            self.assertTrue((here / "results/sample.img.json").is_file())
            self.assertTrue((here / "results/SUMMARY.md").is_file())
            return code, stderr.getvalue()

    def test_fail_on_truth_gates_failed_checks_and_unscored_sidecar_but_writes_reports(self):
        failed = {"status": "scored", "metrics": {"files_with_failures": 1, "files_with_unscored_checks": 0}}
        partial = {"status": "scored", "metrics": {"files_with_failures": 0, "files_with_unscored_checks": 1}}
        clean = {"status": "scored", "metrics": {"files_with_failures": 0, "files_with_unscored_checks": 0}}
        unscored = {"status": "unscored", "reason": "sidecar missing"}
        self.assertEqual(self.invoke(failed)[0], 0)
        self.assertEqual(self.invoke(partial)[0], 0)
        self.assertEqual(self.invoke(failed, "--fail-on-truth")[0], 1)
        self.assertEqual(self.invoke(partial, "--fail-on-truth")[0], 1)
        self.assertEqual(self.invoke(unscored, "--fail-on-truth")[0], 1)
        self.assertEqual(self.invoke(clean, "--fail-on-truth")[0], 0)

    def test_truth_gate_rejects_invalid_fixture_selection(self):
        # Even when a reference is available, an empty or reference-only
        # selection must not look like a successful fixture truth run.
        configs = [{"name": "reference.img", "path": "reference.img"},
                   {"name": "fixture.img", "path": "fixture.img", "truth": "fixture.truth.json"}]
        for names, message in (
            (["typo.img"], "unknown image name(s): typo.img"),
            (["fixture.img", "typo.img"], "unknown image name(s): typo.img"),
            (["reference.img"], "--fail-on-truth requires at least one selected truth fixture"),
        ):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp:
                here = Path(tmp)
                cli = here / "sutramfs"
                cli.touch()
                (here / "images.json").write_text(json.dumps({"images": configs}))
                args = ["run.py", "--cli", str(cli), "--tools", "tsk", "--fail-on-truth",
                        *(arg for name in names for arg in ("--only", name))]
                stderr = io.StringIO()
                with patch.object(harness_run, "HERE", here), patch.object(sys, "argv", args), \
                     patch.object(harness_run.Tsk, "available", return_value=(True, None)), \
                     patch.object(harness_run.Tsk, "version", return_value="TSK"), \
                     patch.object(harness_run.Sutram, "version", return_value="sutram"), \
                     patch.object(harness_run.report, "summary", return_value="summary"), \
                     patch.object(harness_run, "process", side_effect=lambda cfg, *_: {
                         "image": cfg["name"], "config": cfg, "truth": {"status": "unscored"},
                     }) as process, contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        harness_run.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(message, stderr.getvalue())
                process.assert_not_called()
                self.assertFalse((here / "results").exists())

    def test_missing_helpers_warn_on_stderr(self):
        _, stderr = self.invoke({"status": "unscored"})
        self.assertIn("[warning]", stderr)
        self.assertIn("content checks will be unscored", stderr)
        self.assertIn("decoded-image truth and container checks will be unscored", stderr)
        self.assertIn("--build", stderr)


class TruthReportTests(unittest.TestCase):
    def test_report_describes_and_counts_survival_for_a_missing_entry(self):
        sidecar = {"version": 1, "coordinate_space": truth.coordinates([]), "files": [
            {"path": "/absent", "deleted": True,
             "surviving_ranges": [{"logical_offset": 0, "offset": 100, "length": 8}]},
        ]}
        result = {"image": "sample.img", "truth": truth.score(sidecar, [])}
        summary = report.summary([result], {}, "sutram")
        self.assertIn("Byte totals cover every truth file with known surviving ranges, including missing entries.",
                      summary)
        self.assertIn("| sample.img | 1 | 0 | 1 | 1 | 8 | 0 | 8 |", summary)


if __name__ == "__main__":
    unittest.main()
