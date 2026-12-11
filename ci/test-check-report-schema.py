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

    def commit_schema(self, version, required, optional=(), overrides=None):
        defaults = {
            "disk_offset": {"type": "integer"},
            "status": {"type": "string", "enum": ["live", "deleted"]},
            **(overrides or {}),
        }
        properties = {key: defaults.get(key, {"type": "string"}) for key in [*required, *optional]}
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["schema_version", "files"],
            "properties": {
                "schema_version": {"type": "string", "const": f"{version}.0.0"},
                "files": {
                    "type": "array",
                    "items": {"type": "object", "required": required, "properties": properties},
                },
            },
        }
        baseline = {
            "required_fields": {
                "": {"schema_version": "string", "files": "array"},
                "/properties/files/items": {key: properties[key]["type"] for key in required},
            },
            "value_shapes": {
                f"/properties/files/items/properties/{key}/enum": value["enum"]
                for key, value in properties.items() if "enum" in value
            },
        }
        for filename, data in [("schema", schema), ("stable-fields", baseline)]:
            path = self.repo / f"docs/schemas/report.v{version}.{filename}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data), encoding="utf-8")
        return self.commit_files()

    def commit_files(self):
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
        head = self.commit_schema(1, ["path", "disk_offset", "extra", "status"])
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

    def test_coordinated_schema_and_baseline_change_fails(self):
        required = ["path", "disk_offset", "status"]
        base = self.commit_schema(1, required)
        head = self.commit_schema(1, required, overrides={
            "disk_offset": {"type": "string"},
            "status": {"type": "string", "enum": ["live", "deleted", "archived"]},
        })
        result = self.check(base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("required_fields", result.stderr)
        self.assertIn("disk_offset", result.stderr)
        self.assertIn("value_shapes", result.stderr)
        self.assertIn("/properties/files/items/properties/status/enum", result.stderr)

    def test_deleting_baseline_entry_or_file_fails(self):
        base = self.commit_schema(1, ["path", "disk_offset", "status"])
        path = self.repo / "docs/schemas/report.v1.stable-fields.json"
        baseline = json.loads(path.read_text(encoding="utf-8"))
        del baseline["required_fields"]["/properties/files/items"]["disk_offset"]
        baseline["value_shapes"].clear()
        path.write_text(json.dumps(baseline), encoding="utf-8")
        result = self.check(base, self.commit_files())
        self.assertEqual(result.returncode, 1)
        self.assertIn("entry removed: required_fields /properties/files/items disk_offset", result.stderr)
        self.assertIn("/properties/files/items/properties/status/enum", result.stderr)
        path.unlink()
        result = self.check(base, self.commit_files())
        self.assertEqual(result.returncode, 1)
        self.assertIn("baseline removed", result.stderr)

    def test_new_major_can_omit_old_path(self):
        head = self.commit_schema(2, ["path"])
        self.assertEqual(self.check(self.base, head).returncode, 0)


if __name__ == "__main__":
    unittest.main()
