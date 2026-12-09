//! The `SutramFs` gRPC service implementation.
//!
//! Request flow: resolve [`ImageRef`] → [`ByteSource`], run the parser
//! registry (`Detect`/`Mount`), then serve `Walk`/`Read`/`Info`/`Unmount`
//! against the [`HandleTable`]. Walk and Read pump results through bounded
//! `mpsc` channels from `spawn_blocking` workers — the parser layer is
//! synchronous, so long-running calls are kept off the async executor
//! (`Detect`/`Mount` only touch superblock-sized reads and run inline).

use std::collections::HashMap;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::Stream;
use tonic::metadata::{Ascii, MetadataMap, MetadataValue};
use tonic::{Request, Response, Status};

use sutram_fs::resolve::{self, BatchResolution, Query, ResolveError};
use sutram_fs::{FileSystem, FsEntry, FsError, FsParser};

use crate::convert;
use crate::handles::{new_mount, HandleTable, Mount};
use crate::pb;
use crate::pb::sutram_fs_server::SutramFs;
use crate::registry;
use crate::source;

/// Default `Read` chunk size: 64 KiB.
pub const DEFAULT_READ_CHUNK: usize = 64 * 1024;
/// Hard ceiling on `Read` chunk size: 1 MiB — a client hint can only shrink.
pub const MAX_READ_CHUNK: usize = 1024 * 1024;
/// Walk stream channel depth — bounds in-flight `FsEntryProto`s.
const WALK_CHANNEL: usize = 64;
/// Read stream channel depth — bounds in-flight chunks.
const READ_CHANNEL: usize = 16;
const MAX_READ_BATCH_PATHS: usize = 1000;

/// The daemon's service object: parser registry + handle table + limits.
pub struct SutramFsService {
    handles: Arc<HandleTable>,
    parsers: Vec<Box<dyn FsParser>>,
    max_inline: u64,
}

impl SutramFsService {
    /// Service with the full nine-parser registry and `ttl` handle idle
    /// lifetime.
    pub fn new(ttl: Duration) -> Self {
        SutramFsService {
            handles: Arc::new(HandleTable::new(ttl)),
            parsers: registry::registry(),
            max_inline: source::MAX_INLINE_BYTES,
        }
    }

    /// Service over an explicit registry — tests can mount a subset.
    pub fn with_parsers(parsers: Vec<Box<dyn FsParser>>, ttl: Duration) -> Self {
        SutramFsService {
            handles: Arc::new(HandleTable::new(ttl)),
            parsers,
            max_inline: source::MAX_INLINE_BYTES,
        }
    }

    /// The shared handle table (sweeper, diagnostics, tests).
    pub fn handles(&self) -> Arc<HandleTable> {
        Arc::clone(&self.handles)
    }

    /// Override the inline-image cap (tests).
    pub fn set_max_inline(&mut self, bytes: u64) {
        self.max_inline = bytes;
    }

    /// Spawn the TTL sweeper on the current tokio runtime. Runs every
    /// `min(ttl/2, 60s)`, dropping mounts that went idle.
    pub fn spawn_sweeper(&self) -> tokio::task::JoinHandle<()> {
        let handles = Arc::clone(&self.handles);
        let period = (self.handles.ttl() / 2)
            .clamp(Duration::from_millis(50), Duration::from_secs(60));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.tick().await; // first tick fires immediately — skip it
            loop {
                tick.tick().await;
                handles.sweep();
            }
        })
    }

    /// Resolve an [`pb::ImageRef`] to a source; callers map the `FsError`
    /// to a `Status` (keeps the Err path small — `Status` is ~176 B).
    fn resolve(
        &self,
        image: &pb::ImageRef,
    ) -> Result<Arc<dyn sutram_io::ByteSource>, sutram_fs::FsError> {
        source::resolve(image, self.max_inline)
    }

    /// Look up a live handle id; `None` for unknown/expired.
    fn lookup(&self, id: &str) -> Option<Arc<Mount>> {
        self.handles.get(id)
    }
}

/// Pull `x-evidence-id` / `x-job-id` out of request metadata into the
/// snake_case keys used in response `meta` maps.
/// Run a streaming worker on the blocking pool. A panic inside a parser
/// (hostile image) would otherwise drop `tx` and look like a clean end of
/// stream; instead the client receives `Status::internal("parser panic ...")`.
fn spawn_guarded<T, F>(tx: mpsc::Sender<Result<T, Status>>, work: F)
where
    T: Send + 'static,
    F: FnOnce() + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        if let Err(status) = catch_parser_panic(|| {
            work();
            Ok(())
        }) {
            let _ = tx.blocking_send(Err(status));
        }
    });
}

/// Run parser work, turning a panic into `Status::internal("parser panic ...")`.
fn catch_parser_panic<T>(work: impl FnOnce() -> Result<T, Status>) -> Result<T, Status> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|payload| {
        let msg = payload
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown".into());
        Err(Status::internal(format!("parser panic: {msg}")))
    })
}

fn extract_meta(md: &MetadataMap) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for (key, name) in [("x-evidence-id", "evidence_id"), ("x-job-id", "job_id")] {
        if let Some(v) = md.get(key) {
            if let Ok(s) = v.to_str() {
                m.insert(name.to_string(), s.to_string());
            }
        }
    }
    m
}

/// Echo evidence/job ids into *response* metadata (streaming calls have no
/// per-item meta map; headers carry the passthrough instead).
fn attach_meta<T>(resp: &mut Response<T>, meta: &HashMap<String, String>) {
    for (name, key) in [("evidence_id", "x-evidence-id"), ("job_id", "x-job-id")] {
        if let Some(v) = meta.get(name) {
            if let Ok(val) = MetadataValue::<Ascii>::try_from(v.as_str()) {
                resp.metadata_mut().insert(key, val);
            }
        }
    }
}

/// Does `e` satisfy the Walk request's filters? Unknown filter tokens are
/// treated as `"all"` — lenient like the parser layer.
fn walk_filters(req: &pb::WalkRequest, e: &sutram_fs::FsEntry) -> bool {
    match req.status_filter.as_str() {
        "live" if e.is_deleted() => return false,
        "deleted" if !e.is_deleted() => return false,
        _ => {}
    }
    match req.kind_filter.as_str() {
        "" | "all" => {}
        k => {
            // Unknown tokens are lenient (treated as "all"), matching the
            // status_filter behaviour documented above.
            if let Some(want) = convert::kind_from_str(k) {
                if e.kind != want {
                    return false;
                }
            }
        }
    }
    if !req.path_prefix.is_empty() && !e.path.starts_with(&req.path_prefix) {
        return false;
    }
    true
}

fn read_chunk_size(hint: u32) -> usize {
    if hint == 0 {
        DEFAULT_READ_CHUNK
    } else {
        (hint as usize).clamp(1, MAX_READ_CHUNK)
    }
}

/// `entry:<id>` addresses an entry by ID. `entry:<id>:<offset>:<state>:<path>`
/// pins a particular walk record even when IDs or metadata are shared.
fn read_query(path: &str) -> Result<Query<'_>, Status> {
    let Some(reference) = path.strip_prefix("entry:") else {
        return Ok(Query::Path(path));
    };
    let mut parts = reference.splitn(4, ':');
    let invalid = || Status::invalid_argument(format!("bad entry reference '{path}'"));
    // ASCII digits only: `u64::from_str` also takes a leading '+', and a
    // selector should have exactly one spelling.
    let number = |s: &str| -> Option<u64> {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| s.parse().ok()).flatten()
    };
    let id = parts.next().and_then(number).ok_or_else(invalid)?;
    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => Ok(Query::EntryId(id)),
        (Some(offset), Some(state @ ("live" | "deleted")), Some(path)) => Ok(Query::EntryRecord {
            id,
            disk_offset: number(offset).ok_or_else(invalid)?,
            deleted: state == "deleted",
            path,
        }),
        _ => Err(invalid()),
    }
}

fn read_resolve_status(path: &str, err: ResolveError, incomplete: Option<&str>) -> Status {
    match err {
        ResolveError::NotFound => not_found_status(path, incomplete),
        ResolveError::Ambiguous(entries) => {
            ambiguous_status(path, entries.len(), entries.iter().map(|e| e.entry_id))
        }
    }
}

fn incomplete_walk(errors: &[FsError]) -> Option<String> {
    errors.first().map(|first| {
        format!("namespace walk was incomplete ({} error(s); first: {first})", errors.len())
    })
}

fn not_found_status(path: &str, incomplete: Option<&str>) -> Status {
    match incomplete {
        // Keep the diagnostic before the untrusted path: batch messages are capped.
        Some(detail) => Status::not_found(format!("{detail}; could not locate '{path}'")),
        None => Status::not_found(format!("no entry at path '{path}'")),
    }
}

fn unsafe_read_match(path: &str, query: &Query<'_>, entry: &FsEntry, incomplete: Option<&str>) -> Option<Status> {
    let detail = incomplete?;
    let reason = match query {
        // Both resolvers prefer exact paths. A different spelling could
        // only have come from case folding, and the exact path may be hidden.
        Query::Path(path) if *path != entry.path => "matched only through case folding",
        // Even a bare ID can be shared with a live entry that we didn't reach.
        Query::Path(_) | Query::EntryId(_) if entry.is_deleted() => "matched only a deleted entry",
        // Deliberately allow a live exact match: it needs neither fallback.
        // Pinned records already match ID, offset, exact path and state.
        _ => return None,
    };
    let state = if entry.is_deleted() { "deleted" } else { "live" };
    Some(Status::failed_precondition(format!(
        "{detail}; {reason}; use 'entry:{}:{}:{state}:{}' to read the candidate for '{path}' explicitly",
        entry.entry_id, entry.disk_offset, entry.path
    )))
}

/// Single reads list every candidate. Batch reads pass a bounded sample and
/// say how many ids were left out.
fn ambiguous_status(path: &str, count: usize, ids: impl ExactSizeIterator<Item = u64>) -> Status {
    let listed = ids.len();
    let mut text = ids.map(|id| id.to_string()).collect::<Vec<_>>().join(", ");
    if listed < count {
        text.push_str(&format!(", … {} more", count - listed));
    }
    Status::invalid_argument(format!(
        "ambiguous: '{path}' matches {count} entries (entry ids {text}); use entry:<id>"
    ))
}

/// Per-file batch error text. Ambiguity ids are already bounded; this caps
/// what an oversized path (echoed in the message) or parser message can add,
/// so one file's error cannot approach the receiver's message limit.
const MAX_BATCH_ERROR: usize = 16 * 1024;

fn batch_error(status: &Status) -> pb::ReadBatchError {
    let mut message = status.message().to_owned();
    if message.len() > MAX_BATCH_ERROR {
        let mut end = MAX_BATCH_ERROR;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push('…');
    }
    pb::ReadBatchError { code: status.code() as i32, message }
}

/// Read one entry, reusing the caller's chunk buffer. A false return from
/// `emit` stops the read (the client dropped the stream).
fn stream_file(
    fs: &dyn FileSystem,
    entry: &FsEntry,
    offset: u64,
    len: u64,
    buf: &mut [u8],
    mut emit: impl FnMut(pb::ReadChunk) -> bool,
) -> Result<(), Status> {
    let mut reader = fs.read_file(entry).map_err(|e| convert::status_err(&e))?;
    let read_error = |e| Status::internal(format!("read failed: {e}"));
    // Seek to the requested logical offset (bounded buffer steps).
    let mut skip = offset;
    let mut scratch = [0u8; 8192];
    while skip > 0 {
        let want = skip.min(scratch.len() as u64) as usize;
        let n = reader.read(&mut scratch[..want]).map_err(read_error)?;
        if n == 0 {
            break;
        }
        skip -= n as u64;
    }

    let mut sent = 0u64;
    loop {
        let room = if len == 0 {
            buf.len()
        } else {
            (len - sent).min(buf.len() as u64) as usize
        };
        let n = reader.read(&mut buf[..room]).map_err(read_error)?;
        if n == 0 {
            break;
        }
        let off = offset + sent;
        sent += n as u64;
        let eof = len != 0 && sent == len;
        if !emit(pb::ReadChunk { offset: off, data: buf[..n].to_vec(), eof }) || eof {
            return Ok(());
        }
    }
    // Terminate with an explicit EOF marker so clients needn't guess.
    emit(pb::ReadChunk { offset: offset + sent, data: Vec::new(), eof: true });
    Ok(())
}

#[tonic::async_trait]
impl SutramFs for SutramFsService {
    async fn detect(
        &self,
        request: Request<pb::ImageRef>,
    ) -> Result<Response<pb::Detections>, Status> {
        let meta = extract_meta(request.metadata());
        let image = request.into_inner();
        let src = self.resolve(&image).map_err(|e| convert::status_err(&e))?;
        // Bounded: every detect() reads only a few KiB at fixed offsets.
        let results = registry::detect_all(&self.parsers, src.as_ref());
        Ok(Response::new(pb::Detections {
            results: results
                .into_iter()
                .map(|(parser, c)| pb::Detection {
                    parser: parser.to_string(),
                    confidence: convert::confidence_str(c).to_string(),
                })
                .collect(),
            meta,
        }))
    }

    async fn mount(
        &self,
        request: Request<pb::MountRequest>,
    ) -> Result<Response<pb::MountHandle>, Status> {
        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        let image = req
            .image
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("MountRequest.image is required"))?;
        let src = self
            .resolve(image)
            .map_err(|e| convert::status_err(&e))?;
        let opts = convert::mount_options(req.options.as_ref());

        let parser: &dyn FsParser = if req.parser.is_empty() {
            registry::best_parser(&self.parsers, src.as_ref())
                .map(|(p, _)| p)
                .ok_or_else(|| {
                    Status::failed_precondition("no registered parser recognised the image")
                })?
        } else {
            registry::by_name(&self.parsers, &req.parser).ok_or_else(|| {
                let known: Vec<_> = self.parsers.iter().map(|p| p.name()).collect();
                Status::invalid_argument(format!(
                    "unknown parser '{}'; known: {}",
                    req.parser,
                    known.join(", ")
                ))
            })?
        };

        let fs = parser
            .mount_with(src, &opts)
            .map_err(|e| convert::status_err(&e))?;
        let mount = new_mount(
            fs,
            parser.name(),
            source::describe(image),
            meta.get("evidence_id").cloned(),
            meta.get("job_id").cloned(),
        );
        let reply = pb::MountHandle {
            id: String::new(), // filled by insert()
            parser: mount.parser.to_string(),
            fs_type: mount.fs_type.clone(),
            expires_at_unix: mount.expires_at_unix(),
            meta,
        };
        let id = self.handles.insert(mount);
        Ok(Response::new(pb::MountHandle { id, ..reply }))
    }

    type WalkStream =
        Pin<Box<dyn Stream<Item = Result<pb::FsEntryProto, Status>> + Send + 'static>>;

    async fn walk(
        &self,
        request: Request<pb::WalkRequest>,
    ) -> Result<Response<Self::WalkStream>, Status> {
        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        let mount = self
            .lookup(&req.handle_id)
            .ok_or_else(|| convert::unknown_handle(&req.handle_id))?;
        let (tx, rx) = mpsc::channel(WALK_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            let mut emitted = 0u32;
            for item in mount.fs.walk() {
                let proto = match item {
                    Ok(e) => {
                        if !walk_filters(&req, &e) {
                            continue;
                        }
                        convert::entry_to_proto(&e)
                    }
                    // Errors are evidence-integrity signals: always delivered,
                    // even when a path_prefix filter is active.
                    Err(err) => convert::error_to_proto(&err),
                };
                emitted += 1;
                if tx.blocking_send(Ok(proto)).is_err() {
                    return; // client went away
                }
                if req.max_entries != 0 && emitted >= req.max_entries {
                    return;
                }
            }
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::WalkStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    type ReadStream =
        Pin<Box<dyn Stream<Item = Result<pb::ReadChunk, Status>> + Send + 'static>>;
    type ReadBatchStream =
        Pin<Box<dyn Stream<Item = Result<pb::ReadBatchChunk, Status>> + Send + 'static>>;
    type ReadRawStream =
        Pin<Box<dyn Stream<Item = Result<pb::ReadChunk, Status>> + Send + 'static>>;
    type CarveStream =
        Pin<Box<dyn Stream<Item = Result<pb::CarveHitProto, Status>> + Send + 'static>>;
    type JournalStream =
        Pin<Box<dyn Stream<Item = Result<pb::FsEntryProto, Status>> + Send + 'static>>;

    async fn read(
        &self,
        request: Request<pb::ReadRequest>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        let mount = self
            .lookup(&req.handle_id)
            .ok_or_else(|| convert::unknown_handle(&req.handle_id))?;
        let (tx, rx) = mpsc::channel(READ_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            let result = (|| {
                let q = read_query(&req.path)?;
                let resolve::Resolved { entry, walk_errors } = resolve::resolve(mount.fs.as_ref(), &q)
                    .map_err(|(err, errors)| {
                        read_resolve_status(&req.path, err, incomplete_walk(&errors).as_deref())
                    })?;
                if let Some(status) = unsafe_read_match(&req.path, &q, &entry, incomplete_walk(&walk_errors).as_deref()) {
                    return Err(status);
                }
                let mut buf = vec![0; read_chunk_size(req.chunk_size)];
                stream_file(mount.fs.as_ref(), &entry, req.offset, req.len, &mut buf, |chunk| {
                    tx.blocking_send(Ok(chunk)).is_ok()
                })
            })();
            if let Err(status) = result {
                let _ = tx.blocking_send(Err(status));
            }
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::ReadStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    async fn read_batch(
        &self,
        request: Request<pb::ReadBatchRequest>,
    ) -> Result<Response<Self::ReadBatchStream>, Status> {
        use pb::read_batch_chunk::Payload;

        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        if req.paths.len() > MAX_READ_BATCH_PATHS {
            return Err(Status::invalid_argument(format!("at most {MAX_READ_BATCH_PATHS} paths per batch")));
        }
        let mount = self
            .lookup(&req.handle_id)
            .ok_or_else(|| convert::unknown_handle(&req.handle_id))?;
        let (tx, rx) = mpsc::channel(READ_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            if tx.is_closed() {
                return;
            }
            let parsed: Vec<_> = req.paths.iter().map(|path| read_query(path)).collect();
            let queries: Vec<_> = parsed.iter().filter_map(|q| q.as_ref().ok().cloned()).collect();
            // A panic during the shared walk fails the whole batch through
            // `spawn_guarded`'s stream status, like Read.
            let Some((entries, walk_errors)) =
                resolve::resolve_many_cancellable(mount.fs.as_ref(), &queries, || tx.is_closed())
            else {
                return;
            };
            let incomplete = incomplete_walk(&walk_errors);
            let mut entries = entries.into_iter();
            let mut buf = vec![0; read_chunk_size(req.chunk_size)];
            for (index, (path, query)) in req.paths.iter().zip(parsed).enumerate() {
                if tx.is_closed() {
                    return;
                }
                // Keep the handle active across a long series of reads.
                mount.touch();
                let send = |payload| {
                    tx.blocking_send(Ok(pb::ReadBatchChunk {
                        index: index as u32,
                        payload: Some(payload),
                    }))
                    .is_ok()
                };
                // A parser panic while reading one file is that file's error;
                // the remaining files still follow.
                let result = query.and_then(|query| {
                    match entries.next().expect("one result per valid query") {
                        BatchResolution::Found(entry) => {
                            if let Some(status) = unsafe_read_match(path, &query, &entry, incomplete.as_deref()) {
                                return Err(status);
                            }
                            catch_parser_panic(|| {
                                stream_file(mount.fs.as_ref(), &entry, 0, 0, &mut buf, |chunk| {
                                    send(Payload::Chunk(chunk))
                                })
                            })
                        }
                        BatchResolution::NotFound => Err(not_found_status(path, incomplete.as_deref())),
                        BatchResolution::Ambiguous { count, sample } => {
                            Err(ambiguous_status(path, count, sample.iter().map(|e| e.entry_id)))
                        }
                    }
                });
                if let Err(status) = result {
                    if !send(Payload::Error(batch_error(&status))) {
                        return;
                    }
                }
            }
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::ReadBatchStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    async fn read_raw(
        &self,
        request: Request<pb::ReadRawRequest>,
    ) -> Result<Response<Self::ReadRawStream>, Status> {
        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        let mount = self
            .lookup(&req.handle_id)
            .ok_or_else(|| convert::unknown_handle(&req.handle_id))?;
        let src = mount.fs.source();
        let chunk = read_chunk_size(req.chunk_size);
        let (tx, rx) = mpsc::channel(READ_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            let start = req.offset;
            let total = src.len().saturating_sub(start);
            let remaining = if req.len == 0 { total } else { req.len.min(total) };
            let mut buf = vec![0u8; chunk];
            let mut sent = 0u64;
            while sent < remaining {
                let room = (remaining - sent).min(chunk as u64) as usize;
                if room == 0 {
                    break;
                }
                match src.read_at(start + sent, &mut buf[..room]) {
                    Ok(0) => break,
                    Ok(n) => {
                        let off = start + sent;
                        sent += n as u64;
                        let last = sent >= remaining;
                        if tx
                            .blocking_send(Ok(pb::ReadChunk {
                                offset: off,
                                data: buf[..n].to_vec(),
                                eof: last,
                            }))
                            .is_err()
                        {
                            return;
                        }
                        if last {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(Status::internal(format!(
                            "raw read failed: {e}"
                        ))));
                        return;
                    }
                }
            }
            let _ = tx.blocking_send(Ok(pb::ReadChunk {
                offset: start + sent,
                data: Vec::new(),
                eof: true,
            }));
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::ReadRawStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    async fn carve(
        &self,
        request: Request<pb::CarveRequest>,
    ) -> Result<Response<Self::CarveStream>, Status> {
        let meta = extract_meta(request.metadata());
        let req = request.into_inner();
        let mount = self
            .lookup(&req.handle_id)
            .ok_or_else(|| convert::unknown_handle(&req.handle_id))?;
        let align = if req.align == 0 { 512 } else { req.align };
        let (tx, rx) = mpsc::channel(READ_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            let ranges: Vec<(u64, u64)> = match req.region.as_str() {
                "whole" | "" => vec![(0, 0)],
                "range" => vec![(req.offset, req.length)],
                _ => mount.fs.unallocated_ranges(),
            };
            for (off, len) in ranges {
                let opts = sutram_fs::CarveOptions::region(off, len, align);
                let iter = match mount.fs.carve(&opts) {
                    Ok(it) => it,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(convert::status_err(&e)));
                        return;
                    }
                };
                for item in iter {
                    match item {
                        Ok(hit) => {
                            if tx
                                .blocking_send(Ok(convert::carve_hit_to_proto(&hit)))
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(e) => {
                            if tx.blocking_send(Err(convert::status_err(&e))).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::CarveStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    async fn journal(
        &self,
        request: Request<pb::HandleRequest>,
    ) -> Result<Response<Self::JournalStream>, Status> {
        let meta = extract_meta(request.metadata());
        let id = request.into_inner().id;
        let mount = self
            .lookup(&id)
            .ok_or_else(|| convert::unknown_handle(&id))?;
        let (tx, rx) = mpsc::channel(WALK_CHANNEL);
        spawn_guarded(tx.clone(), move || {
            for item in mount.fs.journal_entries() {
                let proto = match item {
                    Ok(e) => convert::entry_to_proto(&e),
                    Err(err) => convert::error_to_proto(&err),
                };
                if tx.blocking_send(Ok(proto)).is_err() {
                    return;
                }
            }
        });
        let mut resp = Response::new(Box::pin(ReceiverStream::new(rx)) as Self::JournalStream);
        attach_meta(&mut resp, &meta);
        Ok(resp)
    }

    async fn info(
        &self,
        request: Request<pb::HandleRequest>,
    ) -> Result<Response<pb::FsInfoProto>, Status> {
        let meta = extract_meta(request.metadata());
        let id = request.into_inner().id;
        let mount = self
            .lookup(&id)
            .ok_or_else(|| convert::unknown_handle(&id))?;
        let info = mount.fs.info();
        // Handle-stored ids win; per-request values fill gaps.
        let mut m = meta;
        for (k, v) in mount.meta() {
            m.insert(k, v);
        }
        Ok(Response::new(convert::info_to_proto(&info, m)))
    }

    async fn unmount(
        &self,
        request: Request<pb::HandleRequest>,
    ) -> Result<Response<pb::UnmountReply>, Status> {
        let meta = extract_meta(request.metadata());
        let id = request.into_inner().id;
        let gone = self.handles.remove(&id).is_some();
        Ok(Response::new(pb::UnmountReply {
            unmounted: gone,
            meta,
        }))
    }
}
