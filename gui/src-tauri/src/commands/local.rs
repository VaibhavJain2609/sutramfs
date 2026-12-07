//! Local-machine commands: image picker, directory listing, raw byte
//! windows of an image file, carved-range save, and /dev/* diagnostics.
//!
//! The listing is deliberately not confined to a root: a forensic examiner
//! opens images from anywhere (external drives, /Volumes, /dev). It returns
//! metadata only, hides dotfiles, caps the entry count, and is reachable only
//! over IPC from the app's own webview (no network listener).

use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::ipc::Response;
use tauri::{AppHandle, Manager};

use super::data::{safe_file_name, SaveResult};
use super::dest::{check_dest, commit, temp_beside};
use super::{catch_panic, check_image_path};
use crate::daemon::Daemon;
use crate::dialogs;

/// fs_read cap, same as /api/fs/read.
pub const MAX_RAW_READ: u64 = 8 * 1024 * 1024;
const MAX_LIST: usize = 2000;

#[tauri::command]
pub async fn pick_image(app: AppHandle) -> Result<Option<String>, String> {
    Ok(dialogs::pick_file(&app).await?.map(|p| p.display().to_string()))
}

/// GET /api/fs/list
///
/// Every entry is stat'ed through its real `OsString` path, so names that are
/// not valid UTF-8 are listed (with a lossy display name and
/// `non_utf8: true`) instead of failing the stat and vanishing. The whole
/// directory is sorted (directories first, then case-insensitive name)
/// *before* the `MAX_LIST` cap, and a capped listing says so with
/// `truncated: true` and the real `total`.
pub fn fs_list_op(dir: &Path) -> Result<Value, String> {
    fs_list_capped(dir, MAX_LIST)
}

fn fs_list_capped(dir: &Path, cap: usize) -> Result<Value, String> {
    let dir = fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let rd = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // Gather names first (cheap), sort, then stat only what is returned.
    let mut names: Vec<(bool, String, std::ffi::OsString)> = Vec::new();
    for ent in rd.flatten() {
        let raw = ent.file_name();
        let name = raw.to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        // file_type() does not follow symlinks; only symlinks need a stat
        // to sort a link-to-directory with the directories.
        let is_dir = match ent.file_type() {
            Ok(t) if t.is_symlink() => fs::metadata(ent.path()).map(|m| m.is_dir()).unwrap_or(false),
            Ok(t) => t.is_dir(),
            Err(_) => false,
        };
        names.push((is_dir, name, raw));
    }
    names.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.to_lowercase().cmp(&b.1.to_lowercase()))
            .then_with(|| a.2.cmp(&b.2))
    });
    let total = names.len();
    let truncated = total > cap;
    let mut entries: Vec<Value> = Vec::with_capacity(total.min(cap));
    let mut unreadable = 0usize;
    for (_, name, raw) in names.into_iter().take(cap) {
        let full = dir.join(&raw);
        let non_utf8 = raw.to_str().is_none();
        // stat() follows symlinks, like the Node route. A dangling link or a
        // permission error is still listed, flagged, rather than hidden.
        let md = fs::metadata(&full).or_else(|_| fs::symlink_metadata(&full));
        let (is_dir, size, mtime, err) = match md {
            Ok(md) => {
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                (md.is_dir(), if md.is_dir() { 0 } else { md.len() }, mtime, None)
            }
            Err(e) => {
                unreadable += 1;
                (false, 0, 0, Some(e.to_string()))
            }
        };
        let mut v = json!({
            "name": name,
            "path": full.display().to_string(),
            "dir": is_dir,
            "size": size,
            "mtime": mtime,
        });
        if non_utf8 {
            v["non_utf8"] = json!(true);
        }
        if let Some(e) = err {
            v["error"] = json!(e);
        }
        entries.push(v);
    }
    let parent = dir.parent().unwrap_or(&dir).display().to_string();
    Ok(json!({
        "path": dir.display().to_string(),
        "parent": parent,
        "entries": entries,
        "total": total,
        "truncated": truncated,
        "unreadable": unreadable,
    }))
}

#[tauri::command]
pub async fn fs_list(path: String, app: AppHandle) -> Result<Value, String> {
    let dir: PathBuf = if path.is_empty() {
        app.path().home_dir().map_err(|e| e.to_string())?
    } else {
        check_image_path(&path)?;
        PathBuf::from(path)
    };
    tauri::async_runtime::spawn_blocking(move || fs_list_op(&dir))
        .await
        .map_err(|e| e.to_string())?
}

/// GET /api/fs/read: raw bytes of a local file (not a directory) at an
/// absolute offset, `len` clamped to [1, 8 MiB].
pub fn fs_read_op(path: &str, offset: u64, len: u64) -> Result<Vec<u8>, String> {
    check_image_path(path)?;
    let len = len.clamp(1, MAX_RAW_READ) as usize;
    let mut f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    if f.metadata().map(|m| m.is_dir()).unwrap_or(false) {
        return Err(format!("{path} is a directory"));
    }
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(len);
    f.take(len as u64).read_to_end(&mut buf).map_err(|e| format!("{path}: {e}"))?;
    Ok(buf)
}

#[tauri::command]
pub async fn fs_read(path: String, offset: u64, len: u64) -> Result<Response, String> {
    let bytes = tauri::async_runtime::spawn_blocking(move || fs_read_op(&path, offset, len))
        .await
        .map_err(|e| e.to_string())??;
    Ok(Response::new(bytes))
}

/// Copy `[offset, offset+len)` of a local file into `dest`, hashing it.
///
/// `dest` must not be `src` or any of `protect` (same file by dev/inode), and
/// is only replaced after a complete write: bytes go to a temp file beside it
/// first, so a failure (or a refusal) never truncates an existing file.
pub fn copy_range(src: &str, offset: u64, len: u64, dest: &Path) -> Result<SaveResult, String> {
    copy_range_protected(src, offset, len, dest, &[])
}

pub fn copy_range_protected(
    src: &str,
    offset: u64,
    len: u64,
    dest: &Path,
    protect: &[PathBuf],
) -> Result<SaveResult, String> {
    check_image_path(src)?;
    let mut guarded: Vec<PathBuf> = protect.to_vec();
    guarded.push(PathBuf::from(src));
    check_dest(dest, &guarded)?;
    if len == 0 {
        return Err("len must be > 0".into());
    }
    let mut f = File::open(src).map_err(|e| format!("{src}: {e}"))?;
    let size = f.metadata().map_err(|e| e.to_string())?.len();
    // Block devices report 0 here; only bounds-check regular files.
    if size > 0 && offset >= size {
        return Err(format!("offset {offset:#x} beyond end of {src} ({size:#x})"));
    }
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let (tmp, out) = temp_beside(dest)?;
    let mut w = BufWriter::with_capacity(1 << 20, out);
    let mut sha = Sha256::new();
    let mut r = f.take(len);
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    let res = (|| -> std::io::Result<()> {
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            sha.update(&buf[..n]);
            w.write_all(&buf[..n])?;
            total += n as u64;
        }
        w.flush()?;
        w.get_ref().sync_all()
    })();
    drop(w);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", dest.display()));
    }
    commit(&tmp, dest)?;
    Ok(SaveResult {
        path: dest.display().to_string(),
        bytes: total,
        sha256: hex::encode(sha.finalize()),
    })
}

#[derive(Debug, Deserialize)]
pub struct SaveRangeArgs {
    pub image: String,
    pub offset: u64,
    pub len: u64,
    pub suggested_name: Option<String>,
}

/// Carve download: save dialog, then copy the raw range (no size cap).
#[tauri::command]
pub async fn save_image_range(
    args: SaveRangeArgs,
    app: AppHandle,
    daemon: tauri::State<'_, Daemon>,
) -> Result<Option<SaveResult>, String> {
    check_image_path(&args.image)?;
    let name = safe_file_name(
        args.suggested_name
            .as_deref()
            .unwrap_or(&format!("carved-{:x}.bin", args.offset)),
    );
    let Some(dest) = dialogs::save_file(&app, &name).await? else {
        return Ok(None);
    };
    let protect = daemon.mounted_images();
    tauri::async_runtime::spawn_blocking(move || {
        catch_panic("save", || copy_range_protected(&args.image, args.offset, args.len, &dest, &protect).map(Some))
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---------------------------------------------------------------------------
// /api/fs/device
// ---------------------------------------------------------------------------

/// `/dev/diskN`, `/dev/rdiskNsM`, ... only. Anything else is rejected before
/// it reaches diskutil.
fn parse_dev(p: &str) -> Option<(String, bool)> {
    let base = p.strip_prefix("/dev/")?;
    let (raw, blk) = match base.strip_prefix('r') {
        Some(rest) if rest.starts_with("disk") => (true, rest),
        _ => (false, base),
    };
    let tail = blk.strip_prefix("disk")?;
    let ok = !tail.is_empty()
        && tail.chars().next().is_some_and(|c| c.is_ascii_digit())
        && tail.chars().all(|c| c.is_ascii_digit() || c == 's')
        && !tail.ends_with('s')
        && !tail.contains("ss");
    ok.then(|| (blk.to_string(), raw))
}

fn probe_readable(p: &str) -> bool {
    let Ok(mut f) = File::open(p) else { return false };
    let mut b = [0u8; 1];
    matches!(f.read(&mut b), Ok(1))
}

async fn diskutil_info(block_node: &str) -> Result<Value, String> {
    if !cfg!(target_os = "macos") {
        return Err("diskutil is only available on macOS".into());
    }
    use tokio::process::Command;
    let t = std::time::Duration::from_secs(10);
    let out = tokio::time::timeout(
        t,
        Command::new("/usr/sbin/diskutil")
            .args(["info", "-plist", block_node])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "diskutil timed out".to_string())?
    .map_err(|e| format!("diskutil: {e}"))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if msg.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_string() } else { msg };
        return Err(if msg.is_empty() { format!("diskutil exited {}", out.status) } else { msg });
    }
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("plutil: {e}"))?;
    {
        use tokio::io::AsyncWriteExt;
        let mut stdin = child.stdin.take().ok_or("plutil stdin")?;
        stdin.write_all(&out.stdout).await.map_err(|e| e.to_string())?;
    }
    let conv = tokio::time::timeout(t, child.wait_with_output())
        .await
        .map_err(|_| "plutil timed out".to_string())?
        .map_err(|e| e.to_string())?;
    if !conv.status.success() {
        return Err(String::from_utf8_lossy(&conv.stderr).trim().to_string());
    }
    serde_json::from_slice(&conv.stdout).map_err(|e| e.to_string())
}

/// GET /api/fs/device
pub async fn fs_device_op(path: &str) -> Result<Value, String> {
    let name = path.strip_prefix("/dev/").ok_or("expected a /dev/ path")?;
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || name.starts_with('.')
    {
        return Err("expected a /dev/ path".into());
    }
    let disk = parse_dev(path);
    let (blk, is_raw) = disk.clone().unwrap_or_else(|| (name.to_string(), false));
    let block_node = format!("/dev/{blk}");
    let raw_node = if disk.is_some() { format!("/dev/r{blk}") } else { block_node.clone() };
    let probe = path.to_string();
    let readable = tauri::async_runtime::spawn_blocking(move || probe_readable(&probe))
        .await
        .unwrap_or(false);
    let diskutil = if disk.is_some() {
        diskutil_info(&block_node).await
    } else {
        Err("not a macOS disk node (/dev/diskN); no diskutil info".to_string())
    };
    let (info, err) = match diskutil {
        Ok(v) => (v, Value::Null),
        Err(e) => (json!({}), json!(e)),
    };
    let s = |k: &str| info.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let b = |k: &str| info.get(k).and_then(Value::as_bool).unwrap_or(false);
    let n = |keys: &[&str]| keys.iter().find_map(|k| info.get(*k).and_then(Value::as_u64)).unwrap_or(0);
    let mount_point = s("MountPoint");
    Ok(json!({
        "path": path,
        "block_node": block_node,
        "raw_node": raw_node,
        "is_raw": is_raw,
        "readable": readable,
        "diskutil_error": err,
        "device": {
            "node": info.get("DeviceNode").and_then(Value::as_str).unwrap_or(&block_node),
            "identifier": info.get("DeviceIdentifier").and_then(Value::as_str).unwrap_or(&blk),
            "bus": info.get("BusProtocol").or_else(|| info.get("Protocol")).and_then(Value::as_str).unwrap_or(""),
            "size": n(&["IOKitSize", "Size", "TotalSize"]),
            "block_size": n(&["DeviceBlockSize"]),
            "media_type": s("MediaType"),
            "registry_name": s("IORegistryEntryName"),
            "internal": b("Internal"),
            "ejectable": b("Ejectable"),
            "mounted": !mount_point.is_empty(),
            "mount_point": mount_point,
            "fs_name": s("FilesystemName"),
            "fs_visible": s("FilesystemUserVisibleName"),
            "volume_name": s("VolumeName"),
            "writable": b("Writable"),
            "writable_media": b("WritableMedia"),
            "writable_volume": b("WritableVolume"),
            "smart": s("SMARTStatus"),
            "device_tree": s("DeviceTreePath"),
        }
    }))
}

#[tauri::command]
pub async fn fs_device(path: String) -> Result<Value, String> {
    fs_device_op(&path).await
}

#[cfg(test)]
mod tests {
    use super::{fs_list_capped, fs_list_op, parse_dev, MAX_LIST};
    use std::fs;

    #[test]
    fn dev_paths() {
        assert_eq!(parse_dev("/dev/disk4"), Some(("disk4".into(), false)));
        assert_eq!(parse_dev("/dev/rdisk4s1"), Some(("disk4s1".into(), true)));
        for bad in ["/dev/disk", "/dev/disks1", "/dev/disk4s", "/dev/disk4;rm", "/dev/../etc/passwd", "/dev/sda", "/tmp/disk1"] {
            assert_eq!(parse_dev(bad), None, "{bad}");
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sutram-fs-list-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn fs_list_non_utf8_name() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let d = scratch("nonutf8");
        let raw = OsStr::from_bytes(b"evid\xffence.bin");
        // Some filesystems (APFS) refuse non-UTF-8 names; nothing to test there.
        if let Err(e) = fs::write(d.join(raw), b"abc") {
            eprintln!("fs_list_non_utf8_name: skipped, this filesystem refuses non-UTF-8 names ({e})");
            let _ = fs::remove_dir_all(&d);
            return;
        }
        fs::write(d.join("plain.txt"), b"x").unwrap();
        let v = fs_list_op(&d).unwrap();
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2, "{v}");
        let bad = entries.iter().find(|e| e["non_utf8"] == true).expect("non-UTF-8 entry listed");
        assert_eq!(bad["name"], "evid\u{fffd}ence.bin");
        assert_eq!(bad["size"], 3, "stat'ed through the real OsString path");
        assert!(bad.get("error").is_none());
        assert_eq!(v["truncated"], false);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn fs_list_reports_truncation() {
        let d = scratch("trunc");
        for i in 0..=MAX_LIST {
            fs::write(d.join(format!("f{i:05}")), b"").unwrap();
        }
        fs::create_dir(d.join("zz-dir")).unwrap();
        let v = fs_list_op(&d).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(v["total"], MAX_LIST + 2);
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), MAX_LIST);
        // Sorted before the cap: the directory and the first names survive.
        assert_eq!(entries[0]["name"], "zz-dir");
        assert_eq!(entries[1]["name"], "f00000");
        assert_eq!(entries[MAX_LIST - 1]["name"], format!("f{:05}", MAX_LIST - 2));
        let small = fs_list_capped(&d, 5000).unwrap();
        assert_eq!(small["truncated"], false);
        let _ = fs::remove_dir_all(&d);
    }
}
