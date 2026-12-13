"""Regression coverage for independent recovery scoring (no external tools)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness import truth
from harness.sutram import Sutram
from make_fat_partial import build


def sha(data):
    return hashlib.sha256(data).hexdigest()


class TruthTests(unittest.TestCase):
    def setUp(self):
        self.file = {
            "path": "/ALPHA.BIN", "deleted": True, "size": 12, "disk_offset": 40,
            "original_sha256": sha(b"AAAABBBBCCCC"), "recovery_state": "partial",
            "original_extents": [{"logical_offset": 0, "offset": 100, "length": 12}],
            "surviving_ranges": [
                {"logical_offset": 0, "offset": 100, "length": 4, "sha256": sha(b"AAAA")},
                {"logical_offset": 8, "offset": 108, "length": 4, "sha256": sha(b"CCCC")},
            ],
            "overwritten_ranges": [{"logical_offset": 4, "offset": 104, "length": 4}],
            "recovered_bytes": 8, "recovered_sha256": sha(b"AAAACCCC"),
        }
        self.data = {"version": 1, "coordinate_space": truth.coordinates([]), "files": [self.file]}
        self.rec = Sutram._record({"path": "/_LPHA.BIN", "name": "_LPHA.BIN", "kind": "file",
                                   "entry_id": 7, "status": "deleted:partially overwritten (8/12 bytes recoverable)",
                                   "size": 12, "disk_offset": 40, "allocated_ranges": [[100, 4], [108, 4]]})
        self.rec.sha256 = self.file["recovered_sha256"]
        self.rec.hash_bytes = self.file["recovered_bytes"]

    def detail(self, **opts):
        return truth.score(self.data, [self.rec], **opts)["files"][0]

    def test_matches_renamed_entry_by_offset_and_normalizes_range_union(self):
        self.rec.allocated_ranges = [[108, 4], [100, 2], [102, 2], [109, 1]]
        d = self.detail()
        self.assertEqual(d["matched_by"], "disk_offset")
        self.assertEqual(d["failures"], [])
        self.assertEqual(d["unscored"], {})
        self.assertEqual(d["range_counts"], {"surviving_bytes": 8, "cited_bytes": 8,
                                             "extra_cited_bytes": 0, "missing_cited_bytes": 0})

    def test_wrong_disk_offset_with_case_insensitive_path_fallback(self):
        self.rec.path = "/alpha.bin"
        self.rec.addr = 41
        d = self.detail(case_insensitive=True)
        self.assertEqual(d["matched_by"], "path")
        self.assertEqual(d["failures"], ["wrong_disk_offset"])

    def test_metadata_only_orphan_is_not_a_missing_entry(self):
        self.rec.type = "other"
        self.rec.size = 0
        self.rec.status = "deleted:intact"
        self.rec.allocated_ranges = []
        d = self.detail()
        self.assertEqual(d["matched_by"], "disk_offset")
        self.assertEqual(d["checks"]["entry"], "pass")
        self.assertEqual(d["checks"]["disk_offset"], "pass")
        self.assertIn("wrong_kind", d["failures"])
        self.assertIn("false_intact", d["failures"])
        self.assertEqual(d["checks"]["content"], "fail")
        self.assertIn("no_recovered_stream", d["failures"])
        self.assertEqual(d["observed_recovered_bytes"], 0)

    def test_live_content_only_truth_uses_original_hash(self):
        self.file = {"path": self.rec.path, "deleted": False, "size": 12,
                     "original_sha256": sha(b"AAAABBBBCCCC")}
        self.data["files"] = [self.file]
        self.rec.allocated = True
        self.rec.status = "live"
        self.rec.hash_bytes = 12
        self.assertEqual(self.detail()["failures"], ["wrong_recovered_content"])
        self.rec.sha256 = self.file["original_sha256"]
        self.assertEqual(self.detail()["failures"], [])

    def test_missing_entry(self):
        self.rec.addr = 41
        result = truth.score(self.data, [self.rec])
        d = result["files"][0]
        self.assertCountEqual(d["failures"], ["missing_entry", "no_recovered_stream", "missing_cited_bytes"])
        self.assertTrue(all(state == "fail" for state in d["checks"].values()))
        self.assertEqual(result["metrics"]["surviving_bytes"], 8)
        self.assertEqual(result["metrics"]["missing_cited_bytes"], 8)
        self.assertEqual(self.detail(hash_unavailable="helper failed")["checks"]["content"], "unscored")

    def test_offset_and_path_collisions_require_matching_allocation(self):
        self.rec.status = "live"
        self.rec.allocated = True
        d = self.detail()
        self.assertIsNone(d["matched_by"])
        self.assertIn("offset_collision", d["failures"])
        self.assertIn("missing_entry", d["failures"])
        self.rec.path = self.file["path"]
        self.rec.addr = 99
        d = self.detail()
        self.assertIsNone(d["matched_by"])
        self.assertIn("path_collision", d["failures"])

    def test_matching_path_and_offset_expose_wrong_allocation(self):
        self.rec.status = "live"
        self.rec.allocated = True
        self.rec.path = self.file["path"]
        d = self.detail()
        self.assertEqual(d["matched_by"], "disk_offset")
        self.assertEqual(d["checks"]["entry"], "pass")
        self.assertIn("wrong_allocation", d["failures"])
        self.assertNotIn("offset_collision", d["failures"])

    def test_missing_or_nonfile_entry_satisfies_empty_recovered_stream(self):
        self.file.update(recovery_state="unrecoverable", recovered_bytes=0, recovered_sha256=sha(b""),
                         surviving_ranges=[], overwritten_ranges=self.file["original_extents"])
        self.rec.type = "other"
        for records in ([], [self.rec]):
            with self.subTest(matched=bool(records)):
                d = truth.score(self.data, records)["files"][0]
                self.assertEqual(d["checks"]["content"], "pass")
                self.assertEqual(d["observed_recovered_bytes"], 0)
                self.assertNotIn("no_recovered_stream", d["failures"])
                self.assertIn("wrong_kind" if records else "missing_entry", d["failures"])

    def test_hashwalk_join_limitation_is_unscored(self):
        self.rec.sha256 = None
        self.rec.hash_bytes = None
        self.rec.hash_note = "hashwalk join ambiguous: identity is not unique"
        d = self.detail()
        self.assertEqual(d["checks"]["content"], "unscored")
        self.assertEqual(d["unscored"]["content"], self.rec.hash_note)
        self.assertEqual(d["failures"], [])

    def test_invalid_citations_are_empty_but_zero_length_is_ignored(self):
        for ranges in (None, [[100, 4], [-1, 2]], [[100]]):
            with self.subTest(ranges=ranges):
                self.rec.allocated_ranges = ranges
                d = self.detail()
                self.assertIn("invalid_cited_ranges", d["failures"])
                self.assertEqual(d["range_counts"]["missing_cited_bytes"], 8)
                self.assertEqual(d["checks"]["ranges"], "fail")
        self.rec.allocated_ranges = [[99, 0], [100, 4], [108, 4]]
        self.assertEqual(self.detail()["checks"]["ranges"], "pass")

    def test_wrong_cited_range_counts_both_missing_and_extra_bytes(self):
        self.rec.allocated_ranges = [[100, 4], [106, 4]]
        d = self.detail()
        self.assertCountEqual(d["failures"], ["extra_cited_bytes", "missing_cited_bytes"])
        self.assertEqual(d["range_counts"]["extra_cited_bytes"], 2)
        self.assertEqual(d["range_counts"]["missing_cited_bytes"], 2)

    def test_wrong_recovered_content_and_extra_count(self):
        for digest, count in ((sha(b"CCCCAAAA"), 8), (self.file["recovered_sha256"], 9)):
            with self.subTest(digest=digest, count=count):
                self.rec.sha256, self.rec.hash_bytes = digest, count
                self.assertEqual(self.detail()["failures"], ["wrong_recovered_content"])

    def test_false_intact_and_wrong_recoverable_count(self):
        self.rec.status = "deleted:intact"
        self.assertCountEqual(self.detail()["failures"], ["false_intact", "wrong_state", "wrong_claimed_bytes"])
        self.rec.status = "deleted:partially overwritten (8/13 bytes recoverable)"
        self.assertEqual(self.detail()["failures"], ["wrong_claimed_bytes"])

    def test_false_intact_without_explicit_overwrites(self):
        self.rec.status = "deleted:intact"
        self.file["overwritten_ranges"] = None
        for state, count in (("partial", None), ("unrecoverable", None), (None, 8)):
            with self.subTest(state=state, count=count):
                self.file.update(recovery_state=state, recovered_bytes=count)
                self.assertIn("false_intact", self.detail()["failures"])

    def test_read_error_is_failure_but_capped_read_is_unscored_without_extra_bytes(self):
        self.rec.hash_note = "read: failed to read recovery extent"
        self.assertEqual(self.detail()["failures"], ["read_file_error"])
        self.rec.hash_note = "truncated:max-bytes"
        self.assertEqual(self.detail()["unscored"], {"content": "truncated:max-bytes"})
        self.rec.hash_bytes = 9
        self.assertEqual(self.detail()["failures"], ["wrong_recovered_content"])

    def test_reports_unscored_truth_and_disabled_hashing_separately(self):
        self.file["disk_offset"] = None
        self.file["surviving_ranges"] = None
        self.rec.path = self.file["path"]
        d = self.detail(hash_unavailable="disabled by --no-hash")
        self.assertEqual(d["failures"], [])
        self.assertEqual(d["unscored"], {"disk_offset": "truth unavailable", "ranges": "truth unavailable",
                                         "content": "disabled by --no-hash"})

    def test_validates_mount_coordinate_and_image_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp) / "fixture.truth.json"
            self.data["image_sha256"] = sha(b"disk image")
            self.data["coordinate_space"] = truth.coordinates(["-p", "1"])
            sidecar.write_text(json.dumps(self.data), encoding="utf-8")
            self.assertEqual(truth.load(sidecar, self.data["image_sha256"], ["--partition", "1"]), self.data)
            with self.assertRaisesRegex(ValueError, "coordinate space"):
                truth.load(sidecar, self.data["image_sha256"], [])
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                truth.load(sidecar, sha(b"other image"), ["-p", "1"])
            self.file.update(deleted=False, recovery_state="live")
            sidecar.write_text(json.dumps(self.data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cannot report overwritten bytes"):
                truth.load(sidecar, self.data["image_sha256"], ["-p", "1"])

    def test_rejects_overlapping_and_out_of_map_evidence(self):
        self.data["image_sha256"] = sha(b"image")
        span = self.file["overwritten_ranges"][0]
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp) / "fixture.truth.json"
            for offsets, reason in (((2, 102), "overlap"), ((4, 102), "overlap"),
                                    ((4, 500), "outside the original extent"),
                                    ((20, 104), "outside the original extent")):
                with self.subTest(offsets=offsets):
                    span["logical_offset"], span["offset"] = offsets
                    sidecar.write_text(json.dumps(self.data), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, reason):
                        truth.load(sidecar, self.data["image_sha256"], [])

    def test_fat_fixture_is_deterministic_and_has_two_surviving_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "fixture.img"
            sidecar = Path(tmp) / "fixture.truth.json"
            build(image, sidecar)
            image_hash, evidence = sha(image.read_bytes()), sidecar.read_bytes()
            data = truth.load(sidecar, image_hash, [])
            build(image, sidecar)
            self.assertEqual(sha(image.read_bytes()), image_hash)
            self.assertEqual(sidecar.read_bytes(), evidence)
            partial = next(f for f in data["files"] if f["recovery_state"] == "partial")
            self.assertEqual([r["logical_offset"] for r in partial["surviving_ranges"]], [0, 1024])
            self.assertEqual(partial["recovered_sha256"], sha(b"A" * 512 + b"C" * 512))


if __name__ == "__main__":
    unittest.main()
