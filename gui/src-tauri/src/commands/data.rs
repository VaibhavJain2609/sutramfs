//! File content from a mount: preview bytes, hashing, save and export.
//!
//! All of these stream gRPC `Read` from the daemon. Hashing happens in Rust
//! so file bytes never cross into the webview unless it asked for a preview.

use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use blake2::Blake2b512;
use md5::Md5;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use tauri::ipc::{Channel, Response};
use tauri::{AppHandle, State};

use super::dest::{check_dest, commit, temp_beside};
use super::{check_fs_path, check_handle, escape_line, is_line_hazard, status_msg};
use crate::daemon::Daemon;
use crate::dialogs;
use crate::pb;

/// Non-preview `read_entry` cap (same as fs/read): the webview gets bytes
/// for display; whole files go through save_entry / export_entries.
pub const MAX_READ: u64 = 8 * 1024 * 1024;
/// Preview cap, matching /api/read?preview=1.
pub const PREVIEW_READ: u64 = 64 * 1024;
const CHUNK: u32 = 256 * 1024;
/// Upper bound on files per export call.
const MAX_EXPORT: usize = 100_000;

/// Stream a file's recoverable bytes through `f`. Returns bytes delivered.
pub async fn read_stream(
    daemon: &Daemon,
    handle: &str,
    path: &str,
    offset: u64,
    len: u64,
    mut f: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    check_handle(handle)?;
    check_fs_path(path)?;
    let mut c = daemon.client().await?;
    let mut stream = c
        .read(pb::ReadRequest {
            handle_id: handle.to_string(),
            path: path.to_string(),
            offset,
            len,
            chunk_size: CHUNK,
        })
        .await
        .map_err(status_msg)?
        .into_inner();
    let mut n = 0u64;
    while let Some(chunk) = stream.message().await.map_err(status_msg)? {
        if !chunk.data.is_empty() {
            n += chunk.data.len() as u64;
            f(&chunk.data)?;
        }
        if chunk.eof {
            break;
        }
    }
    Ok(n)
}

#[derive(Debug, Default, Deserialize)]
pub struct ReadArgs {
    pub handle: String,
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    /// 0 = default (64 KiB for preview, else up to the 8 MiB cap).
    #[serde(default)]
    pub len: u64,
    #[serde(default)]
    pub preview: bool,
}

/// GET /api/read (non-download use): bounded bytes for preview/hex panes.
pub async fn read_entry_op(daemon: &Daemon, a: ReadArgs) -> Result<Vec<u8>, String> {
    let cap = if a.preview { PREVIEW_READ } else { MAX_READ };
    let len = if a.len == 0 { cap } else { a.len.min(cap) };
    let mut out = Vec::with_capacity(len.min(1 << 20) as usize);
    read_stream(daemon, &a.handle, &a.path, a.offset, len, |d| {
        out.extend_from_slice(d);
        Ok(())
    })
    .await?;
    out.truncate(len as usize);
    Ok(out)
}

#[tauri::command]
pub async fn read_entry(args: ReadArgs, daemon: State<'_, Daemon>) -> Result<Response, String> {
    Ok(Response::new(read_entry_op(&daemon, args).await?))
}

/// One pass, five digests (same set as /api/hash).
#[derive(Default)]
pub struct MultiHash {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    sha512: Sha512,
    blake2b: Blake2b512,
}

impl MultiHash {
    pub fn update(&mut self, d: &[u8]) {
        self.md5.update(d);
        self.sha1.update(d);
        self.sha256.update(d);
        self.sha512.update(d);
        self.blake2b.update(d);
    }

    pub fn finish(self, bytes: u64) -> Value {
        json!({
            "bytes": bytes,
            "md5": hex::encode(self.md5.finalize()),
            "sha1": hex::encode(self.sha1.finalize()),
            "sha256": hex::encode(self.sha256.finalize()),
            "sha512": hex::encode(self.sha512.finalize()),
            "blake2b512": hex::encode(self.blake2b.finalize()),
        })
    }
}

/// GET /api/hash
pub async fn hash_op(daemon: &Daemon, handle: String, path: String) -> Result<Value, String> {
    let mut h = MultiHash::default();
    let n = read_stream(daemon, &handle, &path, 0, 0, |d| {
        h.update(d);
        Ok(())
    })
    .await?;
    Ok(h.finish(n))
}

#[tauri::command]
pub async fn hash(handle: String, path: String, daemon: State<'_, Daemon>) -> Result<Value, String> {
    hash_op(&daemon, handle, path).await
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveResult {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Stream a mount file into `dest`, returning size and SHA-256.
///
/// * `overwrite == false` (exports): `dest` is created exclusively, so no
///   existing file can be touched; the partial file we created is removed
///   on failure.
/// * `overwrite == true` (save dialog): `dest` must not be any mounted
///   evidence image or a non-regular file; bytes go to a temp file beside
///   it which replaces `dest` only after a complete, synced write. A failure
///   leaves a pre-existing `dest` untouched.
pub async fn write_entry_to(
    daemon: &Daemon,
    handle: &str,
    path: &str,
    dest: &Path,
    overwrite: bool,
) -> Result<SaveResult, String> {
    let (target, file) = if overwrite {
        check_dest(dest, &daemon.mounted_images())?;
        temp_beside(dest)?
    } else {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?;
        (dest.to_path_buf(), f)
    };
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let mut sha = Sha256::new();
    let r = read_stream(daemon, handle, path, 0, 0, |d| {
        sha.update(d);
        w.write_all(d).map_err(|e| format!("{}: {e}", dest.display()))
    })
    .await
    .and_then(|n| {
        w.flush().map_err(|e| format!("{}: {e}", dest.display()))?;
        w.get_ref().sync_all().map_err(|e| format!("{}: {e}", dest.display()))?;
        Ok(n)
    });
    drop(w);
    let r = match r {
        Ok(n) if overwrite => commit(&target, dest).map(|_| n),
        other => other,
    };
    match r {
        Ok(bytes) => Ok(SaveResult {
            path: dest.display().to_string(),
            bytes,
            sha256: hex::encode(sha.finalize()),
        }),
        Err(e) => {
            // `target` is our own temp file, or a file we just created.
            let _ = fs::remove_file(&target);
            Err(e)
        }
    }
}

/// Longest file name we create, in UTF-8 bytes (most filesystems cap at 255).
const MAX_NAME_BYTES: usize = 200;

/// Device names Windows reserves regardless of extension ("con.txt" too).
fn is_windows_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches([' ', '.']);
    let up = stem.to_ascii_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let mut it = up.chars();
    let prefix: String = it.by_ref().take(3).collect();
    let rest: String = it.collect();
    (prefix == "COM" || prefix == "LPT")
        && matches!(rest.as_str(), "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "\u{b9}" | "\u{b2}" | "\u{b3}")
}

fn trim_name(s: &str) -> &str {
    s.trim().trim_end_matches(['.', ' '])
}

/// Last path component, made safe as a file name on every OS: no path or
/// reserved characters, no control/bidi characters (they can disguise an
/// extension, e.g. "exe\u{202E}fdp."), no trailing dots/spaces, not a Windows
/// device name, at most MAX_NAME_BYTES bytes of UTF-8.
pub fn safe_file_name(name: &str) -> String {
    let s: String = name
        .chars()
        // Bidi/format hazards are dropped outright; plain controls become '_'.
        .filter(|c| c.is_control() || !is_line_hazard(*c))
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let mut s = trim_name(&s).to_string();
    if matches!(s.as_str(), "" | "." | "..") {
        return "file".into();
    }
    // Prefix before truncating so the result stays within MAX_NAME_BYTES
    // (a 200-byte cut cannot shorten a stem into a reserved name).
    if is_windows_reserved(&s) {
        s.insert(0, '_');
    }
    if s.len() > MAX_NAME_BYTES {
        let mut cut = MAX_NAME_BYTES;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s = trim_name(&s).to_string();
    }
    if s.is_empty() {
        "file".into()
    } else {
        s
    }
}

/// Map an in-filesystem path ("/dir/a.txt", "/$ORPHANED/chain_20") to a
/// relative destination path with only normal, sanitized components, so an
/// export can never escape the chosen folder.
pub fn safe_relative(fs_path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in fs_path.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        out.push(safe_file_name(part));
    }
    if out.as_os_str().is_empty() {
        out.push("file");
    }
    debug_assert!(out.components().all(|c| matches!(c, Component::Normal(_))));
    out
}

/// `dest` if free, else "name (1).ext", "name (2).ext", ...
pub fn unique_path(dest: &Path) -> PathBuf {
    if !dest.exists() {
        return dest.to_path_buf();
    }
    let stem = dest.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = dest.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for i in 1..10_000 {
        let p = dest.with_file_name(format!("{stem} ({i}){ext}"));
        if !p.exists() {
            return p;
        }
    }
    dest.with_file_name(format!("{stem} ({}){ext}", std::process::id()))
}

#[derive(Debug, Deserialize)]
pub struct SaveEntryArgs {
    pub handle: String,
    pub path: String,
    pub suggested_name: Option<String>,
}

/// Download replacement: native save dialog, then a Rust-side write.
/// Returns null if the user cancelled.
#[tauri::command]
pub async fn save_entry(
    args: SaveEntryArgs,
    app: AppHandle,
    daemon: State<'_, Daemon>,
) -> Result<Option<SaveResult>, String> {
    check_handle(&args.handle)?;
    check_fs_path(&args.path)?;
    let name = safe_file_name(
        args.suggested_name
            .as_deref()
            .unwrap_or_else(|| args.path.rsplit('/').next().unwrap_or("file")),
    );
    let Some(dest) = dialogs::save_file(&app, &name).await? else {
        return Ok(None);
    };
    // The native dialog already confirmed any overwrite with the user.
    write_entry_to(&daemon, &args.handle, &args.path, &dest, true).await.map(Some)
}

#[derive(Debug, Deserialize)]
pub struct ExportArgs {
    pub handle: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub manifest: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportFile {
    pub source: String,
    pub dest: String,
    pub bytes: u64,
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub dir: String,
    pub files: Vec<ExportFile>,
    pub manifest: Option<String>,
}

/// UTC "YYYYMMDDTHHMMSSZ" and ISO-8601 forms of now, without a date crate.
fn utc_now() -> (String, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let (hh, mm, ss) = (rem / 3600, rem % 3600 / 60, rem % 60);
    (
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"),
    )
}

/// Export `paths` from a mount into `dir`. Directory structure is kept;
/// existing files are never overwritten. With `manifest`, also writes
/// `SHA256SUMS-<UTC>.txt` in sha256sum format (`<hex>  <relative path>`)
/// after `#` comment lines describing the export.
pub async fn export_to_dir(
    daemon: &Daemon,
    args: &ExportArgs,
    dir: &Path,
    mut progress: impl FnMut(usize, usize, &str),
) -> Result<ExportResult, String> {
    check_handle(&args.handle)?;
    if args.paths.len() > MAX_EXPORT {
        return Err(format!("too many files ({} > {MAX_EXPORT})", args.paths.len()));
    }
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let total = args.paths.len();
    let mut files = Vec::with_capacity(total);
    for (i, src) in args.paths.iter().enumerate() {
        progress(i, total, src);
        let rel = safe_relative(src);
        let target = unique_path(&dir.join(&rel));
        let rel_dest = target.strip_prefix(dir).unwrap_or(&target).to_path_buf();
        let res = async {
            check_fs_path(src)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            write_entry_to(daemon, &args.handle, src, &target, false).await
        }
        .await;
        files.push(match res {
            Ok(r) => ExportFile {
                source: src.clone(),
                dest: target.display().to_string(),
                bytes: r.bytes,
                sha256: Some(r.sha256),
                error: None,
            },
            Err(e) => ExportFile {
                source: src.clone(),
                dest: rel_dest.display().to_string(),
                bytes: 0,
                sha256: None,
                error: Some(e),
            },
        });
    }
    progress(total, total, "");

    let manifest = if args.manifest {
        let (stamp, iso) = utc_now();
        let mpath = unique_path(&dir.join(format!("SHA256SUMS-{stamp}.txt")));
        let mut s = String::new();
        s.push_str("# SUTRAM-FS export manifest (sha256sum format)\n");
        s.push_str(&format!("# created: {iso}\n# mount handle: {}\n", escape_line(&args.handle)));
        s.push_str(&format!(
            "# files: {} ok, {} failed\n",
            files.iter().filter(|f| f.error.is_none()).count(),
            files.iter().filter(|f| f.error.is_some()).count()
        ));
        s.push_str("# columns: sha256  destination (relative to this file); source path and byte count follow as comments\n");
        for f in &files {
            let rel = Path::new(&f.dest)
                .strip_prefix(dir)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| f.dest.clone());
            match (&f.sha256, &f.error) {
                // Source paths and errors carry in-image names: escape every
                // control/bidi character so no line can be forged or hidden.
                (Some(h), None) => s.push_str(&format!(
                    "# source: {} ({} bytes)\n{h}  {}\n",
                    escape_line(&f.source),
                    f.bytes,
                    escape_line(&rel)
                )),
                (_, Some(e)) => s.push_str(&format!("# FAILED {}: {}\n", escape_line(&f.source), escape_line(e))),
                _ => {}
            }
        }
        let mut fh = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&mpath)
            .map_err(|e| format!("{}: {e}", mpath.display()))?;
        fh.write_all(s.as_bytes())
            .and_then(|_| fh.sync_all())
            .map_err(|e| format!("{}: {e}", mpath.display()))?;
        Some(mpath.display().to_string())
    } else {
        None
    };

    Ok(ExportResult {
        dir: dir.display().to_string(),
        files,
        manifest,
    })
}

/// Recovery export: folder picker, then export_to_dir. Null = cancelled.
#[tauri::command]
pub async fn export_entries(
    args: ExportArgs,
    on_progress: Channel<Value>,
    app: AppHandle,
    daemon: State<'_, Daemon>,
) -> Result<Option<ExportResult>, String> {
    check_handle(&args.handle)?;
    if args.paths.is_empty() {
        return Err("no files selected".into());
    }
    let Some(dir) = dialogs::pick_folder(&app).await? else {
        return Ok(None);
    };
    export_to_dir(&daemon, &args, &dir, |done, total, current| {
        let _ = on_progress.send(json!({ "done": done, "total": total, "current": current }));
    })
    .await
    .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_reserved_names_are_prefixed() {
        for n in ["CON", "con.txt", "Nul.tar.gz", "COM1", "lpt9.log", "aux .txt", "PRN.", "COM\u{b9}"] {
            assert!(safe_file_name(n).starts_with('_'), "{n} -> {}", safe_file_name(n));
        }
        for n in ["CONSOLE", "com10", "lpt", "nulls.txt", "icon.png"] {
            assert_eq!(safe_file_name(n), n);
        }
    }

    #[test]
    fn bidi_and_controls_are_removed() {
        // "invoice\u{202E}fdp.exe" displays as "invoiceexe.pdf".
        let n = safe_file_name("invoice\u{202E}fdp.exe");
        assert_eq!(n, "invoicefdp.exe");
        let n = safe_file_name("a\u{2066}b\u{2069}c\u{200F}\u{2028}d\ne\r\u{85}f");
        assert!(!n.chars().any(is_line_hazard), "{n:?}");
        assert_eq!(n, "abcd_e__f");
        assert_eq!(safe_file_name("a/b\\c:d*e?f\"g<h>i|j"), "a_b_c_d_e_f_g_h_i_j");
        assert_eq!(safe_file_name(" .. "), "file");
        assert_eq!(safe_file_name("\u{202E}"), "file");
    }

    #[test]
    fn truncation_is_by_utf8_bytes_on_a_char_boundary() {
        let long = "é".repeat(150); // 300 bytes
        let n = safe_file_name(&long);
        assert!(n.len() <= MAX_NAME_BYTES, "{}", n.len());
        assert_eq!(n, "é".repeat(100));
        // Truncation must re-trim trailing dots/spaces it exposes.
        let tricky = format!("{}. .{}", "a".repeat(197), "b".repeat(50));
        let n = safe_file_name(&tricky);
        assert_eq!(n, "a".repeat(197));
        // A reserved stem survives truncation as reserved and is prefixed.
        let n = safe_file_name(&format!("CON.{}", "x".repeat(300)));
        assert!(n.starts_with("_CON.") && n.len() <= MAX_NAME_BYTES, "{n}");
    }

    #[test]
    fn safe_relative_never_escapes() {
        let p = safe_relative("/../../etc/\u{202E}passwd/./CON");
        assert!(p.components().all(|c| matches!(c, Component::Normal(_))));
        assert_eq!(p, PathBuf::from("etc").join("passwd").join("_CON"));
    }
}
