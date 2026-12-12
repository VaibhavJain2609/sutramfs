#!/usr/bin/env bash
# Contract tests for check-crates.sh. Each case uses its own temporary Git repo.
set -eu
if [ "$#" -gt 0 ] && { [ "$1" != --only ] || [ "$#" -ne 2 ]; }; then
  printf 'usage: %s [--only CASE]\n' "$0" >&2
  exit 2
fi
only=${2-}
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)

# Hooks and other callers can export Git state pointing at a different checkout.
# Clear it before initializing, staging, or invoking the checker in a fixture.
git_local_env=$(git rev-parse --local-env-vars)
while IFS= read -r variable; do
  unset "$variable"
done <<< "$git_local_env"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/check-crates-test.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# Do not let user/system Git settings change the fixture repositories.
fixture_root=$(CDPATH='' cd -- "$tmp" && pwd -P)
empty_config=$fixture_root/empty-gitconfig
empty_excludes=$fixture_root/empty-excludes
: > "$empty_config"
: > "$empty_excludes"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$empty_config"

passed=0
failed=0

package() {
  mkdir -p "$repo/$1/src"
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$2" > "$repo/$1/Cargo.toml"
  printf 'pub fn fixture() {}\n' > "$repo/$1/src/lib.rs"
}

run_case() {
  name=$1 expected=$2 diagnostic=${3-}
  [ -z "$only" ] || [ "$only" = "$name" ] || return 0
  repo=$tmp/$name/repo
  mkdir -p "$repo/ci"
  cp "$script_dir/check-crates.sh" "$repo/ci/check-crates.sh"
  git -C "$repo" init -q --template=
  # Suppress Git's implicit XDG/HOME ignore file, independently of its config.
  git -C "$repo" config --local core.excludesFile "$empty_excludes"
  : > "$repo/ci/crates.txt"
  tracked=(.)
  case "$name" in
    flat)
      package sutram-base sutram-base
      package sutram-core sutram-core
      printf '[dependencies]\nbase = { package = "sutram-base", path = "../sutram-base" }\n' >> "$repo/sutram-core/Cargo.toml"
      printf 'sutram-base\nsutram-core\n' > "$repo/ci/crates.txt" ;;
    groups)
      package crates/core/sutram-base sutram-base
      package crates/formats/sutram-erofs sutram-erofs
      package crates/formats/widget widget
      printf 'crates/core/sutram-base\ncrates/formats/sutram-erofs\ncrates/formats/widget\n' > "$repo/ci/crates.txt" ;;
    exclusions)
      package crates/core/sutram-base sutram-base
      printf 'crates/core/sutram-base\n' > "$repo/ci/crates.txt"
      for dir in crates/core/sutram-base/fuzz apps/desktop/src-tauri validation/differential/tools/example; do
        package "$dir" ignored
      done ;;
    unlisted)
      package crates/core/sutram-base sutram-base
      package crates/formats/sutram-erofs sutram-erofs
      printf 'crates/core/sutram-base\n' > "$repo/ci/crates.txt" ;;
    unlisted-app|unlisted-binding|unlisted-old-desktop|unlisted-old-tool)
      package crates/core/sutram-base sutram-base
      case $name in
        unlisted-app) dir=apps/desktop/launcher ;;
        unlisted-binding) dir=bindings/c/sutram-capi ;;
        unlisted-old-desktop) dir=gui/src-tauri ;;
        unlisted-old-tool) dir=differential/tools/example ;;
      esac
      package "$dir" addition
      printf 'crates/core/sutram-base\n' > "$repo/ci/crates.txt" ;;
    unlisted-unstaged|ignored-manifest)
      package crates/core/base base
      package generated/addition addition
      printf 'crates/core/base\n' > "$repo/ci/crates.txt"
      tracked=(ci crates/core/base)
      if [ "$name" = ignored-manifest ]; then
        printf '/generated/\n' > "$repo/.gitignore"
        tracked+=(.gitignore)
      fi ;;
    malformed-package-*|malformed-project-*|unlisted-nonempty-name)
      package crates/core/base base
      package crates/core/addition addition
      printf 'crates/core/base\n' > "$repo/ci/crates.txt"
      case $name in
        malformed-package-missing) definition='[package]' ;;
        malformed-package-empty) definition=$'[package]\nname = ""' ;;
        malformed-package-type) definition=$'[package]\nname = 1' ;;
        malformed-package-table) definition='package = true' ;;
        malformed-project-missing) definition='[project]' ;;
        malformed-project-table) definition='project = true' ;;
        unlisted-nonempty-name) definition=$'[project]\nname = "bad.name"' ;;
      esac
      printf '%s\nversion = "0.1.0"\n' "$definition" > "$repo/crates/core/addition/Cargo.toml" ;;
    dangling)
      package crates/core/sutram-base sutram-base
      printf 'crates/core/sutram-base\ncrates/missing\n' > "$repo/ci/crates.txt" ;;
    outside)
      package crates/core/sutram-base sutram-base
      package ../outside outside
      printf 'crates/core/sutram-base\n../outside\n' > "$repo/ci/crates.txt" ;;
    dependency-dangling|dependency-outside)
      package crates/core/base base
      printf 'crates/core/base\n' > "$repo/ci/crates.txt"
      if [ "$name" = dependency-dangling ]; then
        printf '[dependencies]\nmissing = { path = "../missing" }\n' >> "$repo/crates/core/base/Cargo.toml"
      else
        package ../outside outside
        printf '[dependencies]\noutside = { path = "../../../../outside" }\n' >> "$repo/crates/core/base/Cargo.toml"
      fi ;;
    unregistered-fuzz)
      package crates/core/base base
      package crates/formats/unregistered/fuzz fuzz
      printf 'crates/core/base\n' > "$repo/ci/crates.txt" ;;
    empty) ;;
    duplicate)
      package crates/core/sutram-base sutram-base
      printf 'crates/core/sutram-base\ncrates/core/sutram-base\n' > "$repo/ci/crates.txt" ;;
    same-order|same-reversed)
      package crates/core/base base
      package crates/core/consumer consumer
      printf '[dependencies]\nrenamed = { package = "base", path = "../base" }\n' >> "$repo/crates/core/consumer/Cargo.toml"
      if [ "$name" = same-order ]; then
        printf 'crates/core/base\ncrates/core/consumer\n' > "$repo/ci/crates.txt"
      else
        printf 'crates/core/consumer\ncrates/core/base\n' > "$repo/ci/crates.txt"
      fi ;;
    cross-order|cross-reversed)
      package crates/core/base base
      package crates/formats/erofs erofs
      printf '[dependencies.renamed]\npackage = "base"\npath = "../../core/base"\n' >> "$repo/crates/formats/erofs/Cargo.toml"
      if [ "$name" = cross-order ]; then
        printf 'crates/core/base\ncrates/formats/erofs\n' > "$repo/ci/crates.txt"
      else
        printf 'crates/formats/erofs\ncrates/core/base\n' > "$repo/ci/crates.txt"
      fi ;;
    bin-path)
      package crates/core/sutram-base sutram-base
      package crates/core/consumer consumer
      printf '[[bin]]\nname = "consumer"\npath = "../sutram-base/main.rs"\n' >> "$repo/crates/core/consumer/Cargo.toml"
      printf 'fn main() {}\n' > "$repo/crates/core/sutram-base/main.rs"
      printf 'crates/core/consumer\ncrates/core/sutram-base\n' > "$repo/ci/crates.txt" ;;
    normalized-order|normalized-reversed)
      package crates/core/base base
      package crates/formats/erofs erofs
      printf '[dependencies]\nbase = { path = "../../core/./base/../base" }\n' >> "$repo/crates/formats/erofs/Cargo.toml"
      if [ "$name" = normalized-order ]; then
        printf 'crates/core/base\ncrates/formats/erofs\n' > "$repo/ci/crates.txt"
      else
        printf 'crates/formats/erofs\ncrates/core/base\n' > "$repo/ci/crates.txt"
      fi ;;
  esac
  git -C "$repo" add -f -- "${tracked[@]}"
  if bash "$repo/ci/check-crates.sh" > "$repo/output" 2>&1; then actual=pass; else actual=fail; fi
  if [ "$actual" = "$expected" ] &&
     { [ "$expected" = pass ] || grep -Fq -- "check-crates: $diagnostic" "$repo/output"; }; then
    printf 'PASS %s\n' "$name"
    passed=$((passed + 1))
  else
    printf 'FAIL %s: expected %s, got %s\n' "$name" "$expected" "$actual"
    if [ -n "$diagnostic" ]; then printf '  expected diagnostic: %s\n' "$diagnostic"; fi
    while IFS= read -r line; do printf '  %s\n' "$line"; done < "$repo/output"
    failed=$((failed + 1))
  fi
}

run_case flat pass
run_case groups pass
run_case exclusions pass
run_case unlisted fail "'crates/formats/sutram-erofs' has a Cargo package but is missing from ci/crates.txt"
run_case unlisted-app fail "'apps/desktop/launcher' has a Cargo package but is missing from ci/crates.txt"
run_case unlisted-binding fail "'bindings/c/sutram-capi' has a Cargo package but is missing from ci/crates.txt"
run_case unlisted-old-desktop fail "'gui/src-tauri' has a Cargo package but is missing from ci/crates.txt"
run_case unlisted-old-tool fail "'differential/tools/example' has a Cargo package but is missing from ci/crates.txt"
run_case unlisted-unstaged fail "'generated/addition' has a Cargo package but is missing from ci/crates.txt"
run_case ignored-manifest pass
for variant in missing empty type table; do
  run_case "malformed-package-$variant" fail 'crates/core/addition/Cargo.toml: [package] must be a table with a nonempty string name'
done
for variant in missing table; do
  run_case "malformed-project-$variant" fail 'crates/core/addition/Cargo.toml: [project] must be a table with a nonempty string name'
done
# Cargo checks name syntax when building; inventory still finds this package.
run_case unlisted-nonempty-name fail "'crates/core/addition' has a Cargo package but is missing from ci/crates.txt"
run_case dangling fail 'crates/missing has no Cargo.toml'
run_case outside fail "ci/crates.txt:2: invalid crate directory '../outside'"
run_case dependency-dangling fail "crates/core/base/Cargo.toml: dependencies entry 'missing', path '../missing': cannot resolve dependency directory"
run_case dependency-outside fail "crates/core/base/Cargo.toml: dependencies entry 'outside', path '../../../../outside': dependency is outside the repository"
run_case unregistered-fuzz fail "'crates/formats/unregistered/fuzz' has a Cargo package but is missing from ci/crates.txt"
run_case empty fail 'ci/crates.txt is empty'
run_case duplicate fail 'crates/core/sutram-base is listed twice'
run_case same-order pass
run_case same-reversed fail "crates/core/consumer/Cargo.toml: dependencies entry 'renamed', path '../base': crates/core/base is not listed before crates/core/consumer"
run_case cross-order pass
run_case cross-reversed fail "crates/formats/erofs/Cargo.toml: dependencies entry 'renamed', path '../../core/base': crates/core/base is not listed before crates/formats/erofs"
run_case bin-path pass
run_case normalized-order pass
run_case normalized-reversed fail "crates/formats/erofs/Cargo.toml: dependencies entry 'base', path '../../core/./base/../base': crates/core/base is not listed before crates/formats/erofs"
if [ "$passed" -eq 0 ] && [ "$failed" -eq 0 ]; then
  printf 'unknown case: %s\n' "$only" >&2
  exit 2
fi
printf '%s passed, %s failed\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
