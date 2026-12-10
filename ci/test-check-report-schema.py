"""Exercise the compatibility guard against commits in a temporary repository."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

GUARD = Path(__file__).with_name("check-report-schema.py").resolve()


class SchemaCompatibility(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q")
        self.git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "no schema", "--allow-empty")
        self.empty = self.git("rev-parse", "HEAD")
        self.base = self.commit_schema(1, ["path", "disk_offset"])

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", *args],
            cwd=self.repo, text=True,
        ).strip()

    def commit_schema(self, version, required, optional=()):
        schema = {
            "required": ["schema_version", "files"],
            "properties": {
                "schema_version": {"const": f"{version}.0.0"},
                "files": {
                    "items": {
                        "required": required,
                        "properties": {key: {} for key in [*required, *optional]},
                    },
                },
            },
        }
        path = self.repo / f"docs/schemas/report.v{version}.schema.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(schema), encoding="utf-8")
        self.git("add", "docs/schemas/")
        self.git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "report schema")
        return self.git("rev-parse", "HEAD")

    def check(self, base, head):
        return subprocess.run(
            [sys.executable, "-I", str(GUARD), base, head],
            cwd=self.repo, capture_output=True, text=True,
        )

    def test_initial_schema_and_additive_change(self):
        self.assertEqual(self.check(self.empty, self.base).returncode, 0)
        head = self.commit_schema(1, ["path", "disk_offset", "extra"])
        self.assertEqual(self.check("HEAD^1", head).returncode, 0)

    def test_removing_nested_path_under_same_major_fails(self):
        head = self.commit_schema(1, ["path"])
        result = self.check(self.base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("/properties/files/items/properties/disk_offset", result.stderr)

    def test_removing_optional_path_under_same_major_fails(self):
        base = self.commit_schema(1, ["path", "disk_offset"], optional=["extra"])
        head = self.commit_schema(1, ["path", "disk_offset"])
        result = self.check(base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("/properties/files/items/properties/extra", result.stderr)

    def test_making_a_required_path_optional_fails(self):
        head = self.commit_schema(1, ["path"], optional=["disk_offset"])
        result = self.check(self.base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no longer required", result.stderr)
        self.assertIn("/properties/files/items/properties/disk_offset", result.stderr)

    def test_new_major_can_omit_old_path(self):
        head = self.commit_schema(2, ["path"])
        self.assertEqual(self.check(self.base, head).returncode, 0)


if __name__ == "__main__":
    unittest.main()
