# SUTRAM-FS desktop (Tauri v2)

Native desktop packaging for the SUTRAM-FS GUI. Every Next.js API route
the UI uses now has a Rust command, so the packaged app no longer needs a
Node server for any screen. See [Route port status](#route-port-status).

## Architecture

```
┌──────────────────────── SUTRAM-FS.app ────────────────────────┐
│  WebView ── static export (apps/desktop/out, embedded assets) │
│     │  invoke() / Channel (Tauri IPC, no HTTP)                │
│     ▼                                                         │
│  sutramfs-desktop (Rust)                                      │
│     src/commands/*   one #[tauri::command] per API route      │
│     src/engine.rs    parts/android/remnants/rebuild in-process│
│                      (sutram-* crates, no CLI sidecar)        │
│     src/dialogs.rs   native open/save/folder dialogs          │
│     src/daemon.rs    spawns + kills sidecar, tonic client     │
│     │  gRPC over 127.0.0.1:<random port>                      │
│     ▼                                                         │
│  sutramfsd (bundled sidecar, externalBin)                     │
└───────────────────────────────────────────────────────────────┘
```

### Why this approach (option b, static export + Rust commands)

The options evaluated:

| | (a) Next standalone server as sidecar | (b) Static export + Tauri commands | (c) Hybrid |
|---|---|---|---|
| Processes | app + Node runtime + sutramfsd | app + sutramfsd | app + Node + sutramfsd (shrinking) |
| Open ports | Next HTTP port **and** gRPC port | gRPC loopback only (removable, see below) | both, for now |
| Bundle | needs a Node binary (~40-90 MB) per target | ~10 MB app + daemon | Node binary |
| Attack surface | any local process/browser tab can hit the HTTP API, which opens arbitrary server-local paths | IPC only reachable from the app's webview | as (a) |
| Porting cost | none | rewrite ~15 thin route handlers in Rust | incremental |

We chose **(b)**. For a forensics tool the decisive points are: no HTTP server
on the machine that will read any path it is given, no bundled Node runtime to
patch and sign, fewer processes to supervise, and fully offline operation. The
routes are thin adapters over gRPC (or the CLI), so porting them is mechanical.

The web build is unaffected: `npm run dev` / `npm run build` still use the
API routes. `lib/api.ts` picks the transport at runtime: `invoke()` inside
Tauri, `fetch('/api/...')` in a browser. During `tauri dev` the webview
loads the Next dev server, so routes that are not yet ported still work
there through the fetch fallback. In a packaged build they do not.

### Remaining network exposure

`sutramfsd` can only listen on TCP (`--listen HOST:PORT`), so the app picks a
random free loopback port at startup. Any local process could connect to it
while the app is running, and the daemon has no authentication. Two ways to
remove the port, both needing changes outside `apps/desktop/`:

1. **In-process (preferred):** depend on the `sutram-fsd` crate (or the
   `sutram-*` crates directly) and call `SutramFsService` in-process. That
   removes the sidecar, the port, and the orphan problem. The sidecar is kept
   for now because the brief asked for managed daemon lifecycle, and it keeps
   the parsers out of the UI process.
2. Teach `sutramfsd` to serve on a Unix domain socket / Windows named pipe
   (`tonic` supports both via `serve_with_incoming`) inside the app's data dir
   with 0600 permissions, or add a per-launch bearer token the app passes on
   the command line or through stdin.

## Layout

```
apps/desktop/
  next.config.ts          static export when TAURI_ENV_PLATFORM / SUTRAM_STATIC_EXPORT=1
  lib/desktop.ts          isTauri(), invokeCmd(), invokeWalk() (Channel streaming)
  lib/api.ts              transport switch for the ported calls
  scripts/prepare-sidecar.mjs   builds + stages sutramfsd for the target triple
  src-tauri/
    Cargo.toml            standalone crate (own [workspace])
    build.rs              tonic-build client stubs from ../../sutram-fsd/proto (apps/sutram-fsd/proto) + tauri-build
    tauri.conf.json       window, CSP, bundle.externalBin
    capabilities/default.json   core:default only: no shell, dialog or fs permission for the webview
    src/lib.rs            builder, setup (spawn), RunEvent::Exit (kill)
    src/daemon.rs         sidecar lifecycle, log ring buffer, tonic client
    src/commands/         core.rs (gRPC), data.rs (read/hash/save/export),
                          carve.rs, engine.rs, local.rs (fs_*), stream.rs (cancel)
    src/engine.rs         CLI-equivalent logic on the sutram-* crates
    src/dialogs.rs        Rust-side native dialogs
    src/convert.rs        prost -> JSON, mirrors lib/convert.ts
    tests/commands.rs     end-to-end test against a real sutramfsd + fat32.dd
    icons/                PLACEHOLDER icons (generated from icons/app-icon-source.png)
    binaries/             staged sidecar binaries (git-ignored)
```

## Develop

Prerequisites: Rust 1.85+, Node 24+, `protoc` (tonic-build), and the
[Tauri v2 system prerequisites](https://v2.tauri.app/start/prerequisites/)
(Xcode CLT on macOS, WebView2 + MSVC on Windows, webkit2gtk-4.1 on Linux).
The Tauri CLI comes from devDependencies, so no global `cargo-tauri` is needed.

```sh
cd apps/desktop
npm install
npm run tauri:dev        # stages a debug sutramfsd, starts next dev, opens the app
```

To attach to a daemon you run yourself (e.g. under a debugger) instead of the
sidecar:

```sh
SUTRAMFSD_ADDR=127.0.0.1:50051 npm run tauri dev
```

Plain web mode works as before: `npm run dev`.

## Build

```sh
cd apps/desktop
npm run tauri:build      # release sutramfsd + static export + bundles
# or a single bundle type:
npm run sidecar -- --release && npx tauri build --bundles app
```

`beforeBuildCommand` runs `npm run build:desktop-ui`, which runs `next build`
with `output: "export"` into `apps/desktop/out`. In that mode `pageExtensions` is
`["tsx","jsx"]`, so the `.ts` route handlers are left out of the export.

## Sidecar naming

`tauri.conf.json` declares `"externalBin": ["binaries/sutramfsd"]`. At build
time Tauri looks for that path **with the Rust target triple appended**:

| Target | File to stage |
|---|---|
| macOS Apple Silicon | `binaries/sutramfsd-aarch64-apple-darwin` |
| macOS Intel | `binaries/sutramfsd-x86_64-apple-darwin` |
| Windows x64 | `binaries/sutramfsd-x86_64-pc-windows-msvc.exe` |
| Windows x86 (32-bit) | `binaries/sutramfsd-i686-pc-windows-msvc.exe` |
| Windows Arm64 | `binaries/sutramfsd-aarch64-pc-windows-msvc.exe` |
| Linux x64 | `binaries/sutramfsd-x86_64-unknown-linux-gnu` |
| Linux Arm64 | `binaries/sutramfsd-aarch64-unknown-linux-gnu` |

`.github/workflows/desktop-release.yml` builds all seven targets natively
(32-bit Windows is cross-compiled on x64) and smoke-tests the Linux and
Windows installers. 32-bit Linux is not built: there are no hosted runners
for it and current distributions no longer ship 32-bit WebKitGTK.

`scripts/prepare-sidecar.mjs` builds `sutram-fsd` and copies the binary under
the right name (host triple from `rustc -vV`, or `--target <triple>`, or
`TAURI_ENV_TARGET_TRIPLE`). `SUTRAMFSD_PREBUILT=/path/to/sutramfsd` stages an
existing binary instead. In the bundle the suffix is removed
(`SUTRAM-FS.app/Contents/MacOS/sutramfsd`), and the Rust side spawns it with
`app.shell().sidecar("sutramfsd")`.

**macOS universal builds** (`--target universal-apple-darwin`) need
`binaries/sutramfsd-universal-apple-darwin`, made with `lipo -create` from
the two arch builds. The script does not do this yet.

`tauri-build` checks that the sidecar file exists, so **`cargo check` /
`cargo build` in `src-tauri` fails until you have run `npm run sidecar`
once.**

## Code signing and notarization (TODO)

None of this is configured. `signingIdentity` and `certificateThumbprint` are
`null` in `tauri.conf.json`.

**macOS**
- [ ] Developer ID Application certificate in CI keychain; set
      `bundle.macOS.signingIdentity` (or `APPLE_SIGNING_IDENTITY`).
- [ ] The sidecar must be signed with the same identity and hardened runtime.
      Tauri signs `externalBin`s when signing is configured. Verify with
      `codesign -dv --verbose=4 SUTRAM-FS.app/Contents/MacOS/sutramfsd`.
- [ ] Entitlements file. The app needs no JIT. Reading evidence images under
      user-chosen paths may need `com.apple.security.files.user-selected.read-only`
      if sandboxing is turned on later (it is not on now). Raw device access
      (`/dev/rdiskN`) is not possible from a sandboxed app.
- [ ] Notarization: `APPLE_ID` / `APPLE_PASSWORD` (app-specific) / `APPLE_TEAM_ID`,
      or an App Store Connect API key (`APPLE_API_KEY`, `APPLE_API_ISSUER`,
      `APPLE_API_KEY_PATH`). `tauri build` notarizes and staples when these are set.
- [ ] Universal binary (see above) or separate arm64/x64 DMGs.

**Windows**
- [ ] Authenticode certificate (EV recommended for SmartScreen). Set
      `bundle.windows.certificateThumbprint` and `timestampUrl`, or use
      `signCommand` for cloud HSM signing (Azure Trusted Signing etc.).
- [ ] Make sure the sidecar `.exe` is signed as well as the MSI/NSIS installer.
- [ ] WebView2 install mode (`bundle.windows.webviewInstallMode`). For offline
      or air-gapped forensic workstations use `offlineInstaller` or
      `fixedRuntime`.

**Linux**
- [ ] Decide on AppImage/deb/rpm; optional GPG signing of AppImage.

**All**
- [ ] Replace placeholder icons (`npx tauri icon <1024px png>`).
- [ ] Reproducible-build / SBOM notes for evidentiary use.
- [ ] Updater (`tauri-plugin-updater`) with signed manifests, or deliberately
      none for offline deployments.

## Route port status

All routes are ported. `lib/api.ts` is the only place the UI reaches the
backend: each function `invoke()`s the command under Tauri and fetches the
route in a browser.

| Route | Command(s) | Backing | api.ts |
|---|---|---|---|
| `GET /api/health` | `health` | gRPC connect | `api.health` |
| `POST /api/detect` | `detect` | gRPC `Detect` | `api.detect` |
| `POST /api/mount` | `mount` | gRPC `Mount`+`Info` | `api.mount` |
| `POST /api/unmount` | `unmount` | gRPC `Unmount` | `api.unmount` |
| `GET /api/walk` | `walk` (Channel) | gRPC `Walk` stream | `streamWalk` |
| `GET /api/journal` | `journal` (Channel) | gRPC `Journal` stream | `streamJournal` |
| `GET /api/read` (preview) | `read_entry` (raw bytes) | gRPC `Read`, 64 KiB preview / 8 MiB cap | `api.readBytes` |
| `GET /api/read?download=1` | `save_entry` | save dialog + gRPC `Read` streamed to disk + SHA-256 | `api.saveEntry` |
| (new) Recovery export | `export_entries` (progress Channel) | folder dialog, per-file write, optional `SHA256SUMS-<UTC>.txt` | `api.exportEntries` |
| `GET /api/hash` | `hash` | gRPC `Read` + md5/sha1/sha256/sha512/blake2b512 (RustCrypto) | `api.hash` |
| `GET /api/carve` | `carve` | partition window in-process, then gRPC `Mount`+`Carve`+`Unmount` | `api.carve` |
| `GET /api/parts` | `parts` | `sutram_io::partitions` in-process | `api.parts` |
| `GET /api/android` | `android` | `sutram_part::analyze` in-process | `api.android` |
| `GET /api/remnants` | `remnants` (Channel) | `sutram_{ntfs,fat,exfat,btrfs,f2fs,hfs,apfs}` scans in-process | `streamRemnants` |
| `POST /api/rebuild` | `rebuild` | `sutram_ntfs` RemnantTree + match_live in-process | `api.rebuild` |
| `GET /api/fs/list` | `fs_list`, plus `pick_image` (native dialog) | `std::fs::read_dir` | `api.listDir`, `api.pickImage` |
| `GET /api/fs/read` | `fs_read` (raw bytes, 8 MiB cap) | `std::fs` | `api.readImageBytes` |
| `GET /api/fs/read?download=1` | `save_image_range` | save dialog + ranged copy + SHA-256 (no cap) | `api.saveImageRange` |
| `GET /api/fs/device` | `fs_device` | `/usr/sbin/diskutil info -plist` + `plutil`, 10 s timeout | `api.deviceInfo` |
| (cancel) | `cancel_stream` (`cancel_walk` kept) | flag checked by walk/journal/remnants | used internally |

**Why the CLI routes went in-process and not to a second sidecar.** The CLI's
logic lives in its binary crate (`apps/sutram-cli/src/main.rs`), not in a library,
so `src/engine.rs` repeats those calls on the same crates (path dependencies).
That gives one process fewer to sign and supervise, structured JSON instead of
parsing `println!` text, cancellation (remnant scans read through a
`CancelSource` that fails reads once cancelled), and no temporary file for
`rebuild --remnants`. The cost is that if `cmd_remnants`/`cmd_rebuild`/
`cmd_parts`/`cmd_android` change, `engine.rs` has to change with them. The
clean fix is to move those functions into a `sutram-cli` library target and
call it from both places. That needs changes outside `apps/desktop/`.

**Carve** uses gRPC as requested: the partition window (`-p N`) is resolved
in-process, then the daemon mounts that window, carves (`unallocated` or
`range`), and the transient handle is unmounted. Hit offsets are
partition-relative, like the CLI. The result adds `base_offset` (the
partition's absolute offset) so raw image reads/saves can add it. In the
browser `base_offset` is always 0, which keeps the old route's behaviour.

### Validation in commands

- Image/device/dir paths must be non-empty, absolute, ≤ 4096 bytes, no NUL.
- Handles: ≤ 256 bytes, no control characters. In-filesystem paths: bounded, no NUL.
- Byte windows: `read_entry` ≤ 8 MiB (64 KiB preview), `fs_read` 1 B..8 MiB.
- `fs_device` accepts only `/dev/<[A-Za-z0-9._-]+>`. diskutil runs only for
  `/dev/(r)diskN(sM)` names, by absolute path with no shell.
- Export: destination paths are rebuilt from sanitized normal components
  (no `..`, separators or Windows-reserved characters), so writes cannot leave
  the chosen folder. Files are opened with `create_new`, and clashes become
  `name (1).ext`. Partial files are deleted on error.
- Stream ids are capped (≤ 128 bytes, ≤ 256 concurrent).

### Tests

```sh
npm run sidecar                       # once: stage sutramfsd
cd src-tauri && cargo test -- --nocapture
```

`tests/commands.rs` starts the staged `sutramfsd` on a free port and drives
the functions behind the commands against `validation/differential/images/fat32.dd`:
health, detect, parts, android, mount, walk, read (preview and full), hash
(checked against a local SHA-256), journal, export with manifest (and no
overwrite on re-export), unmount, carve (whole and unallocated) with a raw
ranged save, remnants (including cancellation), rebuild (expected error on
FAT), fs_list and fs_read. Dialog-driven commands (`save_entry`,
`save_image_range`, `export_entries`, `pick_image`) are only covered through
their non-dialog cores (`write_entry_to`, `copy_range`, `export_to_dir`). The
dialogs themselves need a manual check in `npm run tauri:dev`.

### Known gaps

- **Dialog commands untested end-to-end** (see above). `fs_device` was only
  unit-tested for path validation, not against a real `/dev/disk*`.
- **Carve kind strings differ by transport.** Desktop returns the daemon's
  `MagicType::name()` (e.g. `"FAT filesystem"`, `"png"`). The browser route
  parses the CLI's `{:?}` (e.g. `Png`).
- **Engine duplication** of CLI logic (see above).
- **Rebuild is NTFS-only**, the same as the CLI.
- **`fs_list` is not confined to a root.** That is deliberate for an evidence
  picker. It returns metadata only and is reachable only over IPC.
- **Sidecar lifetime.** The sidecar runs in its own process group and is
  killed and reaped on `RunEvent::ExitRequested`/`Exit`, main-window
  destruction, SIGTERM/SIGINT/SIGHUP, and a main-thread panic. On macOS/Linux a
  `/bin/sh` watchdog polls the app PID and kills the sidecar after a SIGKILL
  or crash (verified for TERM, INT and KILL). Windows relies on the exit
  handlers and `kill_on_drop` only. A daemon-side fix (exit on stdin EOF or
  parent change) needs a `sutramfsd` change (APP-001/APP-002).
- **No restart on daemon crash.** The cached tonic channel reconnects, but
  nothing respawns the sidecar. `health` shows the exit in its log tail.
- **Port race.** The free port is found by binding `:0` and releasing it
  before the daemon binds. Another process could take it in between.
  Removed by the in-process or UDS options above.
- **Unauthenticated loopback gRPC.** See above. Not fixed here: every
  cheap fix (token, UDS) needs a `sutramfsd` change.
- **CSP** (`script-src 'self'`) relies on Tauri hashing the inline scripts
  that Next's static export emits. The packaged app loaded and called
  `health` under this CSP on macOS. It has not been tested on Windows or Linux,
  and it has not been re-tested with the new UI. Byte-returning commands use
  `tauri::ipc::Response` over the existing `ipc:` connect-src, so the CSP is
  unchanged. `devCsp` is `null` so `next dev` HMR works.
- `cargo` warns "patch `sutram-reputation` was not used". That comes from a
  `[patch]` outside this crate and does no harm.
- `npm audit` reports advisories against the pinned `next` 15.5.x and `postcss`.
  These were there before this change and are not addressed here.
