//! File content from a mount: preview bytes, hashing, save and export.
//!
//! These stream gRPC `Read` or `ReadBatch` from the daemon. Hashing happens
//! in Rust so bytes never cross into the webview unless it asked for a preview.

use std::fs::{self, File, OpenOptions};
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

fn record_path(reference: &str) -> Option<&str> {
    reference.strip_prefix("entry:")?.splitn(4, ':').nth(3)
}

fn check_read_reference(reference: &str) -> Result<(), String> {
    if let Some(path) = record_path(reference) {
        // `entry:` plus two decimal u64s, state, and separators fit in 64 bytes.
        if reference.len() - path.len() > 64 || reference.contains('\0') {
            return Err("invalid entry reference".into());
        }
        check_fs_path(path)
    } else {
        check_fs_path(reference)
    }
}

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
    check_read_reference(path)?;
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
    let mut output = EntryOutput::open(dest, overwrite, daemon)?;
    read_stream(daemon, handle, path, 0, 0, |d| output.write(d)).await?;
    output.finish()
}

/// Shared output lifecycle for single reads and ordered batch reads. Remove
/// only the file we created, including on cancellation or a mid-stream error.
struct EntryOutput<'a> {
    dest: &'a Path,
    target: PathBuf,
    writer: Option<BufWriter<File>>,
    overwrite: bool,
    complete: bool,
    sha: Sha256,
    bytes: u64,
}

impl<'a> EntryOutput<'a> {
    fn open(dest: &'a Path, overwrite: bool, daemon: &Daemon) -> Result<Self, String> {
        let (target, file) = if overwrite {
            check_dest(dest, &daemon.mounted_images())?;
            temp_beside(dest)?
        } else {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest)
                .map_err(|e| format!("{}: {e}", dest.display()))?;
            (dest.to_path_buf(), file)
        };
        Ok(Self {
            dest,
            target,
            writer: Some(BufWriter::with_capacity(1 << 20, file)),
            overwrite,
            complete: false,
            sha: Sha256::new(),
            bytes: 0,
        })
    }

    fn write(&mut self, data: &[u8]) -> Result<(), String> {
        self.writer.as_mut().expect("open writer").write_all(data)
            .map_err(|e| format!("{}: {e}", self.dest.display()))?;
        self.sha.update(data);
        self.bytes += data.len() as u64;
        Ok(())
    }

    fn finish(mut self) -> Result<SaveResult, String> {
        let writer = self.writer.as_mut().expect("open writer");
        writer.flush().and_then(|_| writer.get_ref().sync_all())
            .map_err(|e| format!("{}: {e}", self.dest.display()))?;
        drop(self.writer.take());
        if self.overwrite {
            commit(&self.target, self.dest)?;
        }
        self.complete = true;
        Ok(SaveResult {
            path: self.dest.display().to_string(),
            bytes: self.bytes,
            sha256: hex::encode(self.sha.finalize_reset()),
        })
    }
}

impl Drop for EntryOutput<'_> {
    fn drop(&mut self) {
        if !self.complete {
            // Close before unlinking (Windows); do not flush a failed file.
            drop(self.writer.take().map(BufWriter::into_parts));
            let _ = fs::remove_file(&self.target);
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

/// Validate a save request and choose the file name offered in the dialog.
fn save_entry_name(args: &SaveEntryArgs) -> Result<String, String> {
    check_handle(&args.handle)?;
    check_read_reference(&args.path)?;
    let path = record_path(&args.path).unwrap_or(&args.path);
    Ok(safe_file_name(
        args.suggested_name
            .as_deref()
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("file")),
    ))
}

/// Download replacement: native save dialog, then a Rust-side write.
/// Returns null if the user cancelled.
#[tauri::command]
pub async fn save_entry(
    args: SaveEntryArgs,
    app: AppHandle,
    daemon: State<'_, Daemon>,
) -> Result<Option<SaveResult>, String> {
    let name = save_entry_name(&args)?;
    let Some(dest) = dialogs::save_file(&app, &name).await? else {
        return Ok(None);
    };
    // The native dialog already confirmed any overwrite with the user.
    write_entry_to(&daemon, &args.handle, &args.path, &dest, true).await.map(Some)
}

#[derive(Debug, Deserialize)]
pub struct ExportArgs {
    pub handle: String,
    pub paths: Vec<ExportSource>,
    #[serde(default)]
    pub manifest: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ExportSource {
    Path(String),
    Record { path: String, reference: String },
}

impl ExportSource {
    fn paths(&self) -> (&str, &str) {
        match self {
            Self::Path(path) => (path, path),
            Self::Record { path, reference } => (path, reference),
        }
    }

    fn validate(&self) -> Result<(), String> {
        let (path, reference) = self.paths();
        check_fs_path(path)?;
        if matches!(self, Self::Record { .. }) && record_path(reference) != Some(path) {
            return Err("entry reference does not match the selected path".into());
        }
        check_read_reference(reference)
    }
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

impl ExportFile {
    fn from_save_result(source: &str, target: &Path, dir: &Path, result: Result<SaveResult, String>) -> Self {
        match result {
            Ok(r) => Self {
                source: source.into(),
                dest: r.path,
                bytes: r.bytes,
                sha256: Some(r.sha256),
                error: None,
            },
            Err(e) => Self {
                source: source.into(),
                dest: target.strip_prefix(dir).unwrap_or(target).display().to_string(),
                bytes: 0,
                sha256: None,
                error: Some(e),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub dir: String,
    pub files: Vec<ExportFile>,
    pub manifest: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protocol_errors: Vec<String>,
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

const MAX_BATCH_PATHS: usize = 1000;
// The daemon has no more work after the terminal. Do not hang on a stream
// that never closes and never yields another message.
const BATCH_END_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
// Leave ample headroom below tonic's default 4 MiB message limit.
const MAX_BATCH_BYTES: usize = 1024 * 1024;

/// Build the next bounded request. Invalid local paths still have a place in
/// the export results but do not take up an index in the daemon's stream.
fn export_batch_request(handle: &str, remaining: &[ExportSource]) -> (usize, pb::ReadBatchRequest) {
    let mut request = pb::ReadBatchRequest {
        handle_id: handle.into(),
        paths: Vec::new(),
        chunk_size: CHUNK,
    };
    // Field tags + worst-case length/varint overhead for handle, chunk and paths.
    let mut bytes = handle.len() + 16;
    let mut count = 0;
    for source in remaining.iter().take(MAX_BATCH_PATHS) {
        if source.validate().is_ok() {
            let (_, reference) = source.paths();
            bytes += reference.len() + 6;
            if bytes > MAX_BATCH_BYTES {
                break;
            }
            request.paths.push(reference.into());
        }
        count += 1;
    }
    (count, request)
}

struct ExportBatch<S> {
    stream: S,
    /// A received message not yet consumed: the first one, or one that
    /// belongs to a later file than the one being written.
    pending: Option<pb::ReadBatchChunk>,
    failure: Option<String>,
}

impl ExportBatch<tonic::Streaming<pb::ReadBatchChunk>> {
    /// `None` means an older daemon. Detect this before touching any local
    /// destinations, including when tonic surfaces the status in the stream.
    async fn start(daemon: &Daemon, request: pb::ReadBatchRequest) -> Result<Option<Self>, String> {
        let mut client = daemon.client().await?;
        let opened = async {
            let mut stream = client.read_batch(request).await?.into_inner();
            let first = stream.message().await?;
            Ok::<_, tonic::Status>((stream, first))
        }
        .await;
        match opened {
            Ok((stream, Some(first))) => Ok(Some(Self { stream, pending: Some(first), failure: None })),
            Ok((_, None)) => Err("incomplete ReadBatch response".into()),
            Err(status) if status.code() == tonic::Code::Unimplemented => Ok(None),
            Err(status) => Err(status_msg(status)),
        }
    }

}

type NextBatchChunk = Result<Option<pb::ReadBatchChunk>, tonic::Status>;

trait BatchStream {
    fn next_chunk(&mut self) -> impl std::future::Future<Output = NextBatchChunk> + Send;
}

impl BatchStream for tonic::Streaming<pb::ReadBatchChunk> {
    async fn next_chunk(&mut self) -> NextBatchChunk {
        self.message().await
    }
}

impl<S: BatchStream> ExportBatch<S> {
    async fn next_chunk(&mut self) -> NextBatchChunk {
        match self.pending.take() {
            Some(msg) => Ok(Some(msg)),
            None => self.stream.next_chunk().await,
        }
    }

    /// Once every expected file has been handled, only a clean end of stream
    /// is valid. Keep this error separate from already-verified files.
    async fn finish(&mut self, expected_files: u32) -> Result<(), String> {
        if let Some(failure) = &self.failure {
            return Err(format!("ReadBatch protocol error: stream did not finish: {failure}"));
        }
        let next = tokio::time::timeout(BATCH_END_TIMEOUT, self.next_chunk())
            .await
            .map_err(|_| "ReadBatch protocol error: timed out waiting for end of stream".to_owned())?;
        match next {
            Ok(None) => Ok(()),
            Ok(Some(msg)) if msg.index >= expected_files => Err(format!(
                "ReadBatch protocol error: file index {} out of range for {expected_files} requested files",
                msg.index
            )),
            Ok(Some(msg)) => Err(format!(
                "ReadBatch protocol error: trailing message for file {} after the final terminal",
                msg.index
            )),
            Err(status) => Err(format!("ReadBatch protocol error: expected end of stream: {}", status_msg(status))),
        }
    }

    /// Stream file `index` of the batch into `output`. Chunks must carry
    /// this index and contiguous offsets from 0; a violation fails only this
    /// file. Its remaining messages are still drained, and a message for a
    /// later index is kept for that file, so later files stay in sync.
    async fn write_file(
        &mut self,
        index: u32,
        mut output: Result<EntryOutput<'_>, String>,
    ) -> Result<SaveResult, String> {
        use pb::read_batch_chunk::Payload;

        if let Some(e) = &self.failure {
            return output.and(Err(e.clone()));
        }
        let mut received = 0u64;
        let mut violation: Option<String> = None;
        let failure = loop {
            let msg = match self.next_chunk().await {
                Ok(Some(msg)) => msg,
                Ok(None) => break "incomplete ReadBatch response".into(),
                Err(status) => break status_msg(status),
            };
            if msg.index > index {
                // This file never received its terminal.
                self.pending = Some(msg);
                let missing = format!("ReadBatch protocol error: file {index} ended without a terminal");
                return output.and(Err(violation.unwrap_or(missing)));
            }
            if msg.index < index {
                violation.get_or_insert_with(|| {
                    format!("ReadBatch protocol error: data for finished file {} during file {index}", msg.index)
                });
                continue;
            }
            match msg.payload {
                Some(Payload::Chunk(chunk)) => {
                    if chunk.offset != received {
                        violation.get_or_insert_with(|| {
                            format!(
                                "ReadBatch protocol error: file {index} chunk at offset {}, expected {received}",
                                chunk.offset
                            )
                        });
                    }
                    received += chunk.data.len() as u64;
                    // Keep consuming this index even if its output already
                    // failed. The next file begins only after a terminal.
                    if violation.is_none() && !chunk.data.is_empty() {
                        output = output.and_then(|mut out| {
                            out.write(&chunk.data)?;
                            Ok(out)
                        });
                    }
                    if chunk.eof {
                        return match violation {
                            Some(v) => output.and(Err(v)),
                            None => output.and_then(EntryOutput::finish),
                        };
                    }
                }
                Some(Payload::Error(error)) => {
                    let message = status_msg(tonic::Status::new(tonic::Code::from_i32(error.code), error.message));
                    // Preserve the daemon's per-file diagnostic even if the
                    // destination could not be opened or we saw bad chunks.
                    let messages = [output.err(), violation, Some(message)];
                    return Err(messages.into_iter().flatten().collect::<Vec<_>>().join("; "));
                }
                None => {
                    violation.get_or_insert_with(|| format!("ReadBatch protocol error: file {index} message without payload"));
                }
            }
        };
        self.failure = Some(failure.clone());
        output.and(Err(failure))
    }
}

fn create_parent(target: &Path) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    Ok(())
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
    let mut protocol_errors = Vec::new();
    let mut supports_batch = true;
    while files.len() < total {
        let start = files.len();
        let (count, mut batch) = if supports_batch {
            let (count, request) = export_batch_request(&args.handle, &args.paths[start..]);
            let batch = if request.paths.is_empty() {
                Ok(None)
            } else {
                let result = ExportBatch::start(daemon, request).await;
                if matches!(&result, Ok(None)) {
                    supports_batch = false;
                }
                result
            };
            (count, batch)
        } else {
            (total - start, Ok(None))
        };
        let mut index = 0;
        for source in &args.paths[start..start + count] {
            let (src, reference) = source.paths();
            progress(files.len(), total, src);
            // Choose the destination only after the previous file has either
            // been completed or had its partial file removed.
            let target = unique_path(&dir.join(safe_relative(src)));
            let res = match source.validate() {
                Err(e) => Err(e),
                Ok(()) => {
                    let parent = create_parent(&target);
                    let res = match &mut batch {
                        Ok(Some(batch)) => {
                            let output = parent.and_then(|()| EntryOutput::open(&target, false, daemon));
                            batch.write_file(index, output).await
                        }
                        Ok(None) => match parent {
                            Ok(()) => write_entry_to(daemon, &args.handle, reference, &target, false).await,
                            Err(e) => Err(e),
                        },
                        Err(e) => parent.and_then(|()| EntryOutput::open(&target, false, daemon)).and(Err(e.clone())),
                    };
                    index += 1;
                    res
                }
            };
            files.push(ExportFile::from_save_result(src, &target, dir, res));
        }
        if let Ok(Some(batch)) = &mut batch {
            if let Err(error) = batch.finish(index).await {
                protocol_errors.push(error);
            }
        }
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
        for error in &protocol_errors {
            s.push_str(&format!("# {}\n", escape_line(error)));
        }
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
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&mpath)
            .and_then(|mut fh| {
                fh.write_all(s.as_bytes())?;
                fh.sync_all()
            })
            .map_err(|e| {
                let manifest_error = format!("{}: {e}", mpath.display());
                std::iter::once(manifest_error)
                    .chain(protocol_errors.iter().map(|error| escape_line(error)))
                    .chain(files.iter().filter_map(|f| {
                        f.error.as_ref().map(|error| format!("{}: {}", escape_line(&f.source), escape_line(error)))
                    }))
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        Some(mpath.display().to_string())
    } else {
        None
    };

    Ok(ExportResult {
        dir: dir.display().to_string(),
        files,
        manifest,
        protocol_errors,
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
    fn export_requests_bound_path_count_and_encoded_size() {
        use prost::Message as _;

        let mut paths: Vec<_> = (0..=MAX_BATCH_PATHS).map(|_| ExportSource::Path("/a".into())).collect();
        paths[1] = ExportSource::Path("/invalid\0".into());
        let (count, request) = export_batch_request("mh-test", &paths);
        assert_eq!(count, MAX_BATCH_PATHS);
        assert_eq!(request.paths.len(), count - 1);
        assert!(request.paths.iter().all(|path| path == "/a"));

        let long = "/".to_owned() + &"é".repeat((super::super::MAX_PATH_LEN - 1) / 2);
        let paths: Vec<_> = (0..MAX_BATCH_PATHS).map(|_| ExportSource::Path(long.clone())).collect();
        let (count, request) = export_batch_request(&"h".repeat(256), &paths);
        assert!(count > 0 && count < paths.len());
        assert_eq!(request.paths.len(), count);
        assert!(request.encoded_len() <= MAX_BATCH_BYTES);
    }

    #[test]
    fn recovery_record_reference_is_separate_from_output_and_manifest_path() {
        let args: ExportArgs = serde_json::from_value(serde_json::json!({
            "handle": "mh-test",
            "paths": [{ "path": "/docs/old.txt", "reference": "entry:9223372036854775809:512:deleted:/docs/old.txt" }],
            "manifest": true,
        })).unwrap();
        let (count, request) = export_batch_request(&args.handle, &args.paths);
        assert_eq!(count, 1);
        assert_eq!(request.paths, ["entry:9223372036854775809:512:deleted:/docs/old.txt"]);
        let (source, _) = args.paths[0].paths();
        let dir = Path::new("/export");
        let target = dir.join(safe_relative(source));
        let row = ExportFile::from_save_result(source, &target, dir, Err("incomplete walk".into()));
        assert_eq!(row.source, "/docs/old.txt");
        assert_eq!(Path::new(&row.dest), Path::new("docs/old.txt"));
    }

    impl BatchStream for std::collections::VecDeque<pb::ReadBatchChunk> {
        async fn next_chunk(&mut self) -> NextBatchChunk {
            Ok(self.pop_front())
        }
    }

    fn batch_chunk(index: u32, offset: u64, bytes: &[u8], eof: bool) -> pb::ReadBatchChunk {
        pb::ReadBatchChunk {
            index,
            payload: Some(pb::read_batch_chunk::Payload::Chunk(pb::ReadChunk {
                offset,
                data: bytes.to_vec(),
                eof,
            })),
        }
    }

    fn mock_batch(messages: Vec<pb::ReadBatchChunk>) -> ExportBatch<std::collections::VecDeque<pb::ReadBatchChunk>> {
        let mut stream = std::collections::VecDeque::from(messages);
        ExportBatch { pending: stream.pop_front(), stream, failure: None }
    }

    #[tokio::test]
    async fn incomplete_walk_error_survives_a_local_failure_in_the_export_row() {
        let diagnostic = "namespace walk was incomplete (1 error(s); first: truncated at 0x4800); '/x' matched only a deleted entry";
        let mut batch = mock_batch(vec![pb::ReadBatchChunk {
            index: 0,
            payload: Some(pb::read_batch_chunk::Payload::Error(pb::ReadBatchError {
                code: tonic::Code::FailedPrecondition as i32,
                message: diagnostic.into(),
            })),
        }]);
        let dir = Path::new("/export");
        let local = "cannot create file";
        let result = batch.write_file(0, Err(local.into())).await;
        let row = ExportFile::from_save_result("/x", &dir.join("x"), dir, result);
        assert_eq!(row.source, "/x");
        assert_eq!(row.dest, "x");
        assert_eq!(row.bytes, 0);
        assert_eq!(row.sha256, None);
        assert_eq!(serde_json::to_value(row).unwrap()["error"], format!("{local}; {diagnostic}"));
    }

    #[tokio::test]
    async fn batch_drains_a_file_after_a_local_error() {
        let mut batch = mock_batch(vec![
            batch_chunk(0, 0, b"skip", false),
            batch_chunk(0, 4, b"", true),
            batch_chunk(1, 0, b"abc", true),
        ]);

        assert_eq!(batch.write_file(0, Err("cannot create file".into())).await.unwrap_err(), "cannot create file");
        let target = std::env::temp_dir().join(format!("sutram-export-batch-{}", std::process::id()));
        let daemon = Daemon::default();
        let saved = batch.write_file(1, EntryOutput::open(&target, false, &daemon)).await.unwrap();
        assert_eq!(saved.bytes, 3);
        assert_eq!(fs::read(&target).unwrap(), b"abc");
        assert!(batch.failure.is_none() && batch.stream.is_empty());
        fs::remove_file(target).unwrap();
    }

    /// Run `messages` through files 0..n, returning each file's outcome and
    /// whether its destination exists afterwards.
    async fn run_batch(name: &str, files: u32, messages: Vec<pb::ReadBatchChunk>) -> Vec<(Result<Vec<u8>, String>, bool)> {
        let dir = std::env::temp_dir().join(format!("sutram-export-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        let daemon = Daemon::default();
        let mut batch = mock_batch(messages);
        let mut out = Vec::new();
        for index in 0..files {
            let target = dir.join(index.to_string());
            let result = batch.write_file(index, EntryOutput::open(&target, false, &daemon)).await;
            let result = result.map(|saved| {
                let bytes = fs::read(&target).unwrap();
                assert_eq!(saved.bytes, bytes.len() as u64);
                bytes
            });
            out.push((result, target.exists()));
        }
        assert!(batch.failure.is_none(), "a per-file violation failed the batch");
        fs::remove_dir_all(dir).unwrap();
        out
    }

    #[tokio::test]
    async fn batch_rejects_gapped_and_overlapping_offsets_per_file() {
        let out = run_batch("offsets", 3, vec![
            batch_chunk(0, 0, b"ab", false),
            batch_chunk(0, 3, b"cd", false), // gap: expected offset 2
            batch_chunk(0, 5, b"", true),
            batch_chunk(1, 0, b"xy", false),
            batch_chunk(1, 1, b"z", false), // overlap: expected offset 2
            batch_chunk(1, 2, b"", true),
            batch_chunk(2, 0, b"ok", false),
            batch_chunk(2, 2, b"", true),
        ])
        .await;
        let (r0, exists0) = &out[0];
        assert_eq!(r0.as_ref().unwrap_err(), "ReadBatch protocol error: file 0 chunk at offset 3, expected 2");
        assert!(!exists0, "partial file kept");
        let (r1, exists1) = &out[1];
        assert_eq!(r1.as_ref().unwrap_err(), "ReadBatch protocol error: file 1 chunk at offset 1, expected 2");
        assert!(!exists1);
        assert_eq!(out[2], (Ok(b"ok".to_vec()), true));

        // A nonzero first offset is a violation too.
        let out = run_batch("first-offset", 1, vec![batch_chunk(0, 7, b"x", true)]).await;
        assert_eq!(out[0], (Err("ReadBatch protocol error: file 0 chunk at offset 7, expected 0".into()), false));
    }

    #[tokio::test]
    async fn batch_rejects_wrong_indexes_without_desyncing_later_files() {
        let out = run_batch("indexes", 4, vec![
            // File 0 never terminates; file 1's message is kept for file 1.
            batch_chunk(0, 0, b"partial", false),
            batch_chunk(1, 0, b"one", true),
            // File 2 is skipped entirely; file 3 still lines up.
            batch_chunk(3, 0, b"three", false),
            // A stale message for file 1 while file 3 is being written.
            batch_chunk(1, 3, b"late", false),
            batch_chunk(3, 5, b"", true),
        ])
        .await;
        assert_eq!(out[0], (Err("ReadBatch protocol error: file 0 ended without a terminal".into()), false));
        assert_eq!(out[1], (Ok(b"one".to_vec()), true));
        assert_eq!(out[2], (Err("ReadBatch protocol error: file 2 ended without a terminal".into()), false));
        assert_eq!(
            out[3],
            (Err("ReadBatch protocol error: data for finished file 1 during file 3".into()), false)
        );

        // The well-formed sequence after a violation is unaffected.
        let out = run_batch("recover", 2, vec![
            batch_chunk(0, 0, b"a", false),
            batch_chunk(0, 0, b"a", true),
            batch_chunk(1, 0, b"b", true),
        ])
        .await;
        assert!(out[0].0.is_err() && !out[0].1);
        assert_eq!(out[1], (Ok(b"b".to_vec()), true));
    }

    #[tokio::test]
    async fn batch_rejects_trailing_message_after_a_verified_file() {
        let dir = std::env::temp_dir().join(format!("sutram-export-trailing-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("x");
        let daemon = Daemon::default();
        let mut batch = mock_batch(vec![
            batch_chunk(0, 0, b"ok", false),
            batch_chunk(0, 2, b"", true),
            batch_chunk(0, 2, b"extra", false),
        ]);
        let saved = batch.write_file(0, EntryOutput::open(&target, false, &daemon)).await.unwrap();
        assert_eq!(saved.sha256, hex::encode(Sha256::digest(b"ok")));
        assert_eq!(batch.finish(1).await.unwrap_err(), "ReadBatch protocol error: trailing message for file 0 after the final terminal");
        assert_eq!(fs::read(&target).unwrap(), b"ok");
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn batch_rejects_out_of_range_indexes_from_pending_or_stream() {
        for after_terminal in [false, true] {
            let mut messages = vec![batch_chunk(1, 0, b"extra", true)];
            if after_terminal {
                messages.insert(0, batch_chunk(0, 0, b"", true));
            }
            let mut batch = mock_batch(messages);
            assert_eq!(batch.write_file(0, Err("no local output".into())).await.unwrap_err(), "no local output");
            assert_eq!(batch.finish(1).await.unwrap_err(), "ReadBatch protocol error: file index 1 out of range for 1 requested files");
        }
    }

    #[tokio::test]
    async fn batch_requires_clean_end_of_stream_after_the_last_terminal() {
        struct FailedStream;
        impl BatchStream for FailedStream {
            async fn next_chunk(&mut self) -> NextBatchChunk {
                Err(tonic::Status::unavailable("lost connection"))
            }
        }
        let mut batch = ExportBatch {
            stream: FailedStream,
            pending: Some(batch_chunk(0, 0, b"", true)),
            failure: None,
        };
        let _ = batch.write_file(0, Err("no local output".into())).await;
        assert_eq!(batch.finish(1).await.unwrap_err(), "ReadBatch protocol error: expected end of stream: lost connection");
        assert_eq!(mock_batch(vec![]).finish(0).await, Ok(()));
    }

    #[test]
    fn export_output_removes_partial_files_and_keeps_completed_ones() {
        let dir = std::env::temp_dir().join(format!("sutram-export-output-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("result.txt");
        let daemon = Daemon::default();
        {
            let mut out = EntryOutput::open(&target, false, &daemon).unwrap();
            out.write(b"partial").unwrap();
        }
        assert!(!target.exists());

        let mut out = EntryOutput::open(&target, false, &daemon).unwrap();
        out.write(b"abc").unwrap();
        let result = out.finish().unwrap();
        assert_eq!(result.bytes, 3);
        assert_eq!(result.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(fs::read(&target).unwrap(), b"abc");
        assert!(EntryOutput::open(&target, false, &daemon).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_entry_accepts_a_record_selector_for_a_maximum_length_path() {
        // The path inside a selector gets the full path limit, as in export.
        let path = format!("/{}", "a".repeat(super::super::MAX_PATH_LEN - 1));
        let args = |path: String| SaveEntryArgs { handle: "mh-test".into(), path, suggested_name: None };
        let selector = format!("entry:9223372036854775809:512:deleted:{path}");
        assert_eq!(save_entry_name(&args(selector)).unwrap(), safe_file_name(&path[1..]));
        assert!(save_entry_name(&args(format!("entry:1:2:deleted:{path}a"))).is_err());
        assert!(save_entry_name(&args(format!("entry:{}:2:deleted:/x", "1".repeat(80)))).is_err());
        assert!(save_entry_name(&args("entry:1:2:deleted:/x\0".into())).is_err());
    }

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
