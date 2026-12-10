#!/usr/bin/env python3
"""Reject removals from the published report contract without a major bump."""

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
    for path in git("ls-tree", "-r", "--name-only", "-z", commit, "--", "docs/schemas/").split("\0"):
        if match := SCHEMA_PATH.fullmatch(path):
            # Read tracked blobs as JSON; don't execute code from the base commit.
            schema = json.loads(git("show", f"{commit}:{path}"))
            version = major(schema)
            if version != int(match[1]):
                raise ValueError(f"schema major does not match path: {path}")
            schemas[version] = schema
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


def check(base, head):
    if not base:
        return  # The first PR introducing a schema has no prior contract.
    if not head or max(head) < max(base):
        raise ValueError("latest published report schema major was removed")
    for version in sorted(base.keys() & head.keys()):
        old_fields = dict(field_paths(base[version]))
        new_fields = dict(field_paths(head[version]))
        changes = [f"{path} removed" for path in sorted(old_fields.keys() - new_fields.keys())]
        changes += [
            f"{path} no longer required"
            for path in sorted(old_fields.keys() & new_fields.keys())
            if old_fields[path] and not new_fields[path]
        ]
        if changes:
            raise ValueError(
                f"report field paths changed incompatibly without a major version bump (v{version}):\n"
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
