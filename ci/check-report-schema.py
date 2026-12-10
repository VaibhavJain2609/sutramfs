#!/usr/bin/env python3
"""Check published report fields and stable baselines across pull requests."""

import json
import re
import subprocess
import sys

SCHEMA_PATH = re.compile(r"docs/schemas/report\.v([1-9][0-9]*)\.schema\.json")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def read_schemas(ref):
    commit = git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").strip()
    schemas = {}
    paths = set(git("ls-tree", "-r", "--name-only", "-z", commit, "--", "docs/schemas/").split("\0"))
    for path in sorted(paths):
        if match := SCHEMA_PATH.fullmatch(path):
            # Read tracked blobs as JSON; don't execute code from the base commit.
            schema = json.loads(git("show", f"{commit}:{path}"))
            version = major(schema)
            if version != int(match[1]):
                raise ValueError(f"schema major does not match path: {path}")
            baseline_path = f"docs/schemas/report.v{version}.stable-fields.json"
            baseline = (
                json.loads(git("show", f"{commit}:{baseline_path}"))
                if baseline_path in paths else None
            )
            schemas[version] = (schema, baseline)
    return schemas


def major(schema):
    version = schema["properties"]["schema_version"]["const"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError(f"invalid report schema version: {version!r}")
    return int(version.split(".")[0])


def field_paths(schema, parent=""):
    # The current contract describes records inline, including array items.
    # Open metadata maps have no fixed children to check.
    if not isinstance(schema, dict):
        return
    required = set(schema.get("required", []))
    for key, property_schema in schema.get("properties", {}).items():
        escaped = key.replace("~", "~0").replace("/", "~1")
        path = f"{parent}/properties/{escaped}"
        yield path, key in required
        yield from field_paths(property_schema, path)
    yield from field_paths(schema.get("items"), f"{parent}/items")


def baseline_entries(baseline):
    for parent, fields in baseline["required_fields"].items():
        for field, value in fields.items():
            yield ("required_fields", parent, field), value
    for path, value in baseline["value_shapes"].items():
        yield ("value_shapes", path), value


def baseline_changes(old, new):
    if old is None:
        return []
    if new is None:
        return ["stable baseline removed"]
    old_entries = dict(baseline_entries(old))
    new_entries = dict(baseline_entries(new))
    changes = []
    for key in sorted(old_entries):
        label = " ".join(part for part in key if part)
        if key not in new_entries:
            changes.append(f"stable baseline entry removed: {label}")
        elif json.dumps(old_entries[key], sort_keys=True) != json.dumps(new_entries[key], sort_keys=True):
            changes.append(f"stable baseline entry changed: {label}")
    return changes


def check(base, head):
    if not base:
        return  # The first PR introducing a schema has no prior contract.
    if not head or max(head) < max(base):
        raise ValueError("latest published report schema major was removed")
    for version in sorted(base.keys() & head.keys()):
        old_schema, old_baseline = base[version]
        new_schema, new_baseline = head[version]
        old_fields = dict(field_paths(old_schema))
        new_fields = dict(field_paths(new_schema))
        changes = [f"{path} removed" for path in sorted(old_fields.keys() - new_fields.keys())]
        changes += [
            f"{path} no longer required"
            for path in sorted(old_fields.keys() & new_fields.keys())
            if old_fields[path] and not new_fields[path]
        ]
        changes += baseline_changes(old_baseline, new_baseline)
        if changes:
            raise ValueError(
                f"report contract changed incompatibly within v{version}:\n"
                + "\n".join(f"  {change}" for change in changes)
            )


def main():
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} BASE HEAD")
    try:
        check(read_schemas(sys.argv[1]), read_schemas(sys.argv[2]))
    except (KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"check-report-schema: {error}")
    print("check-report-schema: OK")


if __name__ == "__main__":
    main()
