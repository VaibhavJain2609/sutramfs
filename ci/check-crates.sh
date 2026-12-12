#!/usr/bin/env bash
# Verify the standalone Cargo package inventory and dependency order (ADR 0001).
# Requires Git and Python 3.11+ (stdlib tomllib); the launcher supports Bash 3.2.
set -eu
CDPATH='' cd -- "$(dirname -- "$0")/.."

# Windows runners may provide python.exe but not python3.exe.
for python in python3 python; do
  if "$python" -I -c 'import tomllib' >/dev/null 2>&1; then break; fi
  python=
done
if [ -z "$python" ]; then
  printf '%s\n' 'check-crates: Python 3.11 or newer is required (python3 or python)' >&2
  exit 1
fi

exec "$python" -I - <<'PY'
import os
import re
import subprocess
import sys
import tomllib
from functools import cache
from pathlib import Path, PurePosixPath, PureWindowsPath

ROOT = Path.cwd().resolve()
REGISTRY = "ci/crates.txt"
ENTRY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")
EXCLUDED = tuple(map(PurePosixPath, (
    "gui/src-tauri",
    "apps/desktop/src-tauri",
    "differential/tools",
    "validation/differential/tools",
)))
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies",
              "dev_dependencies", "build_dependencies")


def excluded(crate, registered):
    return (any(crate.is_relative_to(scope) for scope in EXCLUDED)
            or any(scope.name == "fuzz" and scope.parent in registered
                   for scope in (crate, *crate.parents)))


@cache
def manifest(crate):
    path = ROOT / crate / "Cargo.toml"
    if not path.is_file():
        raise ValueError(f"{crate} has no Cargo.toml")
    if path.resolve(strict=True) != path:
        raise ValueError(f"{crate}/Cargo.toml must not resolve through a symlink or alias")
    with path.open("rb") as source:
        try:
            return tomllib.load(source)
        except (tomllib.TOMLDecodeError, UnicodeError) as exc:
            raise ValueError(f"{crate}/Cargo.toml: {exc}") from exc


def package_table(crate, document):
    # Cargo accepts [project] as a legacy spelling for [package].
    for table_name in ("package", "project"):
        if table_name not in document:
            continue
        package = document[table_name]
        name = package.get("name") if isinstance(package, dict) else None
        if not isinstance(name, str) or not name:
            raise ValueError(f"{crate}/Cargo.toml: [{table_name}] must be a table with a nonempty string name")
    return document.get("package", document.get("project"))


def check_standalone(crate, document, package):
    if "workspace" in document or "workspace" in package:
        raise ValueError(f"{crate}: registered Cargo packages must be standalone")
    for parent in crate.parents:
        if parent.parts and (ROOT / parent / "Cargo.toml").is_file():
            if "workspace" in manifest(parent):
                raise ValueError(f"{crate}: nested under the Cargo workspace at {parent}")


def registry():
    crates = {}
    seen = set()
    with (ROOT / REGISTRY).open(encoding="utf-8", newline="\n") as entries:
        for line_number, line in enumerate(entries, 1):
            # Match the LF records and optional trailing CR in root CI's awk reader.
            line = line.removesuffix("\n").removesuffix("\r")
            if "\r" in line:
                raise ValueError(f"{REGISTRY}:{line_number}: unexpected carriage return")
            entry = line.strip(" \t")
            if not entry or entry.startswith("#"):
                continue
            # Root CI writes these paths to a GitHub Actions heredoc delimited by EOF.
            if not ENTRY.fullmatch(entry) or entry == "EOF":
                raise ValueError(f"{REGISTRY}:{line_number}: invalid crate directory {entry!r}")
            if entry.lower() in seen:
                raise ValueError(f"{entry} is listed twice (ignoring case)")
            seen.add(entry.lower())
            crate = PurePosixPath(entry)
            document = manifest(crate)
            package = package_table(crate, document)
            if package is None:
                raise ValueError(f"{crate} is listed but is not a Cargo package")
            check_standalone(crate, document, package)
            crates[crate] = document
    if not crates:
        raise ValueError(f"{REGISTRY} is empty")
    return crates


def discovered():
    # Include new source files before staging, without walking ignored build output.
    paths = subprocess.check_output([
        "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
        "--", ":(glob)**/Cargo.toml",
    ])
    return {PurePosixPath(os.fsdecode(path)).parent for path in paths.split(b"\0") if path}


def table(document, name, source):
    value = document.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"{source}: expected {name!r} to be a table")
    return value


def check_dependencies(crate, document, earlier):
    source = f"{crate}/Cargo.toml"
    targets = table(document, "target", source)
    scopes = [document, *(table(targets, name, source) for name in targets)]
    for scope in scopes:
        for kind in DEP_TABLES:
            for name, dep in table(scope, kind, source).items():
                if not isinstance(dep, dict) or "path" not in dep:
                    continue
                path = dep["path"]
                context = f"{source}: {kind} entry {name!r}, path {path!r}"
                if (not isinstance(path, str) or not path or "\\" in path
                        or PureWindowsPath(path).anchor):
                    raise ValueError(f"{context}: expected a portable relative dependency directory")
                # Cargo collapses `.` and `..` before consulting the filesystem.
                normalized = Path(os.path.normpath(ROOT / crate / path))
                if not normalized.is_relative_to(ROOT):
                    raise ValueError(f"{context}: dependency is outside the repository")
                try:
                    dependency = normalized.resolve(strict=True)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ValueError(f"{context}: cannot resolve dependency directory: {exc}") from exc
                if not dependency.is_relative_to(ROOT):
                    raise ValueError(f"{context}: dependency is outside the repository")
                if not (dependency / "Cargo.toml").is_file():
                    raise ValueError(f"{context}: dependency has no Cargo.toml")
                relative = PurePosixPath(dependency.relative_to(ROOT).as_posix())
                if relative not in earlier:
                    raise ValueError(f"{context}: {relative} is not listed before {crate}")


def check():
    root_manifest = ROOT / "Cargo.toml"
    if root_manifest.exists() or root_manifest.is_symlink():
        raise ValueError("the standalone crate layout does not allow a root Cargo.toml")
    crates = registry()
    earlier = set()
    for crate, document in crates.items():
        if excluded(crate, crates):
            raise ValueError(f"{crate} is excluded from {REGISTRY}")
        check_dependencies(crate, document, earlier)
        earlier.add(crate)
    for crate in sorted(discovered() - crates.keys()):
        # Git's index can still contain manifests removed in the working tree.
        if excluded(crate, crates) or not (ROOT / crate / "Cargo.toml").is_file():
            continue
        if package_table(crate, manifest(crate)) is not None:
            raise ValueError(f"{crate.as_posix()!r} has a Cargo package but is missing from {REGISTRY}")
    print(f"check-crates: OK ({len(crates)} crates)")


try:
    check()
except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
    sys.exit(f"check-crates: {exc}")
PY
