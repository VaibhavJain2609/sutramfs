# ADR 0002: Grouped directory layout

- Status: Accepted
- Date: 2026-12-12
- Ticket: FSS-1092 (PLT-126)
- Amends: [ADR 0001](0001-build-topology.md) (directory paths only; the build
  topology decision stands)
- Affects: `ci/crates.txt`, `ci/check-crates.sh`, `CONVENTIONS.md` §1 and §7,
  `.github/workflows/*.yml` path filters and `working-directory` values, every
  crate `Cargo.toml` that names a sibling by path, `.gitignore`

## Context

ADR 0001 chose manifest iteration over a root workspace and listed 23 crates
that sat directly under the repository root as `sutram-*`. The registry now
lists 24 crates, and the same flat root holds the desktop app, the differential
and benchmark harnesses, and a demo. This puts four kinds of material in one
listing:

- libraries that other crates build on;
- one crate per container or filesystem format;
- applications and bindings that consume those libraries;
- test, measurement and archival material that ships no product code.

A reader cannot tell from `ls` which crates are foundations and which are
leaves. Tooling that wants "all parsers" has to match on a name prefix.

## Decision

Group directories by role. Package names, versions, features and the
dependency graph do not change.

| Directory | Contents |
|---|---|
| `crates/core/` | `sutram-io`, `sutram-fs`, `sutram-magic`, `sutram-compress`, `sutram-part` |
| `crates/formats/` | `sutram-fat`, `-exfat`, `-ntfs`, `-ext4`, `-xfs`, `-btrfs`, `-f2fs`, `-hfs`, `-apfs`, `-archive`, `-aff4`, `-erofs` |
| `crates/analysis/` | `sutram-analyze`, `-artifacts`, `-report`, `-reputation` |
| `apps/` | `sutram-cli`, `sutram-fsd`, `desktop` (the former `gui`) |
| `bindings/` | `sutram-capi` (at `bindings/sutram-capi`) |
| `validation/` | `differential/`, `benchmarks/` (the former `bench`) |
| `docs/archive/` | `nginx-demo`, kept for reference and not built; see its [README](../archive/README.md) |

`ci/`, `docs/`, `.github/`, `CONVENTIONS.md`, `CONTRIBUTING.md` and `NOTICE`
stay at the root. `ci/` stays because `.gitattributes` pins
`/ci/check-crates.sh`, `/ci/crates.txt` and `/ci/test-check-crates.sh` to LF
line endings and the root workflows call it by that path.

There is no root fuzz harness or `validation/fuzz/` directory. Each per-crate
`fuzz/` crate moves with its parent crate.

Unchanged from ADR 0001:

- There is no root `Cargo.toml` or repository-wide workspace. The crates in
  `ci/crates.txt` remain standalone.
- Each crate owns its manifest and its own dependency resolution. Each is
  built and tested the way a consumer of the published crate builds it.
- `ci/crates.txt` is the single ordered list of open crates. Root CI and
  publishing both follow it.
- `apps/desktop/src-tauri`, `validation/differential/tools/*` and the
  per-crate parser fuzz crates stay outside the list, for the reasons ADR 0001
  gives. They keep their own `[workspace]` tables where they had them.
- Generated output stays controlled: one shared `CARGO_TARGET_DIR` in CI, and
  ignore rules that name the new locations.

### Grouping is a filesystem fact, not a package fact

The groups describe where a directory lives. They do not describe the
dependency layers in `ci/crates.txt`, and the two do not line up:

- `crates/analysis/sutram-artifacts` is layer 0, below `crates/core/sutram-part`
  at layer 2.
- `crates/formats/sutram-aff4` is layer 3 because of its dependencies, while
  its siblings are layer 2.
- `apps/sutram-fsd` and `bindings/sutram-capi` are layer 3, next to
  `crates/analysis/sutram-analyze`.

So build order is read from the registry, never from the directory a crate
sits in, and a new crate is placed in a group by its role and in the registry
by its dependencies. Moving a crate between groups later changes only its
path, never its package name or its published identity.

## How the registry follows the move

- `ci/crates.txt` lists one relative directory per line, such as
  `crates/core/sutram-io`, instead of a bare name. The existing topological
  order is kept line for line. The migration reorders nothing.
- `ci/check-crates.sh` keeps the ADR 0001 checks, with paths made relative:
  1. every listed directory exists and has a `Cargo.toml`;
  2. no directory is listed twice;
  3. every Cargo package found in the repository, outside the excluded
     locations, is listed, so a new crate cannot be left out of root CI;
  4. every crate comes after every local crate it reaches through a `path`
     dependency (normal, dev or build).
  Because a dependency path can now look like `../../core/sutram-io` or
  `../sutram-reputation`, check 4 resolves each `path` value against the
  manifest's own directory and compares the result to the registry, rather
  than matching the text `../sutram-*`.
- The checker and its fixture tests require Git, Bash 3.2 or newer (including
  Git Bash on Windows), and Python 3.11+ for the standard-library `tomllib`.
  Root CI provisions Python 3.12 before running both inventory checks on all
  six matrix entries. The Linux x86-64 entry also runs standard-library
  `unittest` discovery for `validation/differential/tests` and
  `validation/benchmarks/tests` (see `CONVENTIONS.md` §7).
- Crates that depend on a sibling inside the same group use `../sutram-x`.
  Crates that depend across groups use `../../<group>/sutram-x`. Crates under
  `apps/` and `bindings/` use `../../crates/<group>/sutram-x`. Every
  dependency keeps its `version = "0.1"` field, so each manifest stays valid
  once published.
- Workflow path filters and `working-directory` values, the desktop sidecar
  staging, the differential runner and the benchmark scripts that compute a
  repository root from their own location are updated to the new depth in the
  path-fixup commit. That commit is the authoritative list of what changed.

## Why rename by prefix first, then edit paths

The migration lands as one pull request with separate commits, in this order:

1. **A pure rename.** Every moved file is renamed with `git mv` from a
   scripted prefix table (`sutram-io/` to `crates/core/sutram-io/`, `gui/`
   to `apps/desktop/`, and so on). The commit contains only renames at 100%
   similarity: no file content changes. This is checked mechanically, by
   requiring that a diff against the parent with the rename threshold set to
   100% and added, copied, deleted, modified and type-changed files selected
   is empty.
2. **Path fixups.** Manifests, `#[path]` and `include_str!` references,
   build scripts, workflows, scripts and the registry are edited to match.
3. **Documentation.** Links, `CONVENTIONS.md`, this ADR and the READMEs.

Doing it in this order, rather than editing and moving together, gives:

- **History survives.** A commit with no content change is recorded as
  exact renames, so `git log --follow` and `git blame` keep working across the
  move. A commit that also edits files drops below the similarity threshold
  for small files and shows up as delete plus add.
- **Review is tractable.** The rename commit is verified by the 100% check
  instead of being read. The fixup commit then contains only the edits a
  person needs to judge.
- **The mapping has one source.** The prefix table is the only statement of
  where things go. Path edits are derived from it, not guessed.
- **It is merged, not squashed.** The PR is merged with a merge commit so the
  three commits stay separate. A squash would collapse them and lose the
  rename record.

The migration is done last, after the feature pull requests, because any open
branch that touches a moved directory would conflict with the rename in every
file it edits.

## Trade-offs

Costs accepted:

- **The rename commit does not build.** Every relative path is wrong until
  commit 2. `git bisect` through that one commit needs `git bisect skip`.
  The pull request is the unit that is tested, and CI runs on its head.
- **Deeper relative paths.** Cross-group dependencies are two or three
  `..` segments long, and a crate's depth is now part of its identity for
  scripts that compute the repository root from `__file__` or a manifest
  path. A missed one fails at run time in that script, not at compile time.
- **Churn for outside readers.** Permalinks, bookmarks and external notes
  that name the old paths break. Git history stays reachable through
  `--follow`.
- **Open work must be rebased.** Branches created before the move need the
  prefix map applied. The map is in the pull request for that purpose.
- **A taxonomy to maintain.** "Which group does this crate belong to" becomes
  a decision, and an arguable one at the edges (`sutram-part` parses
  partition tables, not a filesystem, and is placed in `crates/core/` by
  choice, as is `sutram-compress`). The rule is the role: shared foundations
  and partitioning are core; a crate that implements one format is a format;
  a crate that consumes parser output is analysis.

Alternatives considered:

- **Keep the flat root.** Costs nothing now and keeps every path in ADR 0001
  valid. It leaves the discoverability problem and the name-prefix matching
  in place, and the root keeps growing with each parser.
- **A root workspace to make the grouping free.** Rejected for the reasons
  in ADR 0001: it would verify a feature-unified build that consumers never
  get. Grouping on disk does not require it.
- **Group by directory only for new crates.** Leaves two conventions in one
  tree and forces every script to know both.

## Updating an existing clone

Git moves tracked files only. It does not relocate ignored evidence, local
benchmark output or private configuration, nor does it update editor settings,
bookmarks or issue links that refer to the old paths.

If you want the new harness paths to use your existing local files, review and
back them up first, then copy only what you intend to keep:

| Old path | New path |
|---|---|
| `differential/images/` | `validation/differential/images/` |
| `differential/results/raw/` | `validation/differential/results/raw/` |
| `bench/results/local/` | `validation/benchmarks/results/local/` |

Keep evidence and its associated sidecars together. Copy only to destinations
that do not exist; if both locations contain a file, leave both untouched until
reviewed. Verify the copies before removing any originals. Private config
stays local; review any path overrides manually. Recreate disposable output
such as `gui/node_modules/`, `gui/.next/` and `bench/.venv/` rather than moving
it. The old local paths stay ignored, so relocation is optional.

## Consequences

- The registry and checker, the workflows, `CONVENTIONS.md` §1 and §7, and
  the READMEs that link by path all use the grouped paths. ADR 0001's body
  keeps its original paths as a historical record; this ADR is the current
  statement of where things live.
- Adding a crate means choosing a group, adding the directory, and adding its
  line to `ci/crates.txt` in dependency order. The checker fails if the line
  is missing or out of order.
- Ignore rules cover generated output and evidence at the new locations and
  the corresponding old paths that may be left in existing clones. They do
  not hide the old source trees or benchmark history (`results/history.jsonl`).
- Benchmark scripts resolve the repository root from their new location. The
  benchmark method and runner documents are
  `validation/benchmarks/METHOD.md` and `validation/benchmarks/RUNNER.md`.
- Historical evidence keeps the paths it was recorded with. Commit-qualified
  references such as `5e43f1b:differential/results/hfs.dd.json`, the
  `Where:` diagnoses in `validation/differential/results/SUMMARY.md` and the
  legacy rows in `validation/benchmarks/results/history.jsonl` are not
  rewritten.
- `docs/archive/` holds material kept for reference. Nothing there is built
  or run by CI.
