//! Batch protocol checks against the actual service, without opening a socket.

mod common;

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use sutram_fs::{
    DetectConfidence, EntryKind, FileSystem, FsEntry, FsEntryStatus, FsInfo, FsParser,
    MountOptions, Result as FsResult,
};

use sutram_fsd::pb::image_ref::Source;
use sutram_fsd::pb::read_batch_chunk::Payload;
use sutram_fsd::pb::sutram_fs_server::SutramFs;
use sutram_fsd::{pb, SutramFsService};
use tokio_stream::StreamExt;
use tonic::{Code, Request};

#[tokio::test]
async fn read_batch_orders_files_and_continues_after_per_file_errors() {
    let service = SutramFsService::new(Duration::from_secs(60));
    let mount = service
        .mount(Request::new(pb::MountRequest {
            image: Some(pb::ImageRef {
                source: Some(Source::Inline(common::fat12_image())),
                ..Default::default()
            }),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let mut walk = service
        .walk(Request::new(pb::WalkRequest {
            handle_id: mount.id.clone(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let entry = loop {
        let entry = walk.next().await.unwrap().unwrap();
        if entry.path == "/HELLO.TXT" {
            break format!("entry:{}", entry.entry_id);
        }
    };
    drop(walk);

    let paths = [
        "/missing",
        "/hello.txt",
        "entry:nope",
        "/TESTDIR",
        &entry,
        "/hello.txt",
    ];
    let mut request = Request::new(pb::ReadBatchRequest {
        handle_id: mount.id.clone(),
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        chunk_size: 8,
    });
    request
        .metadata_mut()
        .insert("x-job-id", "batch-1".parse().unwrap());
    let response = service.read_batch(request).await.unwrap();
    assert_eq!(response.metadata().get("x-job-id").unwrap(), "batch-1");
    let mut batch = response.into_inner();

    for (index, path) in paths.iter().enumerate() {
        let mut single = service
            .read(Request::new(pb::ReadRequest {
                handle_id: mount.id.clone(),
                path: (*path).into(),
                chunk_size: 8,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let mut bytes = Vec::new();
        loop {
            let msg = batch.next().await.expect("file terminal missing").unwrap();
            assert_eq!(msg.index, index as u32);
            match msg.payload.expect("missing payload") {
                Payload::Chunk(chunk) => {
                    assert_eq!(chunk, single.next().await.unwrap().unwrap());
                    assert_eq!(chunk.offset, bytes.len() as u64);
                    assert!(chunk.data.len() <= 8);
                    bytes.extend(chunk.data);
                    if chunk.eof {
                        assert!(matches!(index, 1 | 4 | 5), "expected error for {path}");
                        assert_eq!(bytes, b"hello forensic world");
                        break;
                    }
                }
                Payload::Error(error) => {
                    assert!(matches!(index, 0 | 2 | 3), "unexpected error for {path}");
                    let status = single.next().await.unwrap().unwrap_err();
                    assert_eq!(error.code, status.code() as i32);
                    assert_eq!(error.message, status.message());
                    assert!(!error.message.is_empty());
                    break;
                }
            }
        }
        assert!(single.next().await.is_none());
    }
    assert!(batch.next().await.is_none(), "extra terminal/chunk");

    let Err(status) = service
        .read_batch(Request::new(pb::ReadBatchRequest {
            handle_id: mount.id,
            paths: vec!["/hello.txt".into(); 1001],
            ..Default::default()
        }))
        .await
    else {
        panic!("oversized batch was accepted");
    };
    assert_eq!(status.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn incomplete_walk_never_serves_a_shadowed_remnant_as_the_file() {
    let service = SutramFsService::new(Duration::from_secs(60));
    let path = "/TESTDIR/_X.TXT";
    let missing = "/missing";
    for truncated in [false, true] {
        let handle = service
            .mount(Request::new(pb::MountRequest {
                image: Some(pb::ImageRef {
                    source: Some(Source::Inline(common::fat12_shadowed_file(truncated))),
                    ..Default::default()
                }),
                options: Some(pb::MountOptionsProto { strict: true, ..Default::default() }),
                parser: "fat".into(),
            }))
            .await
            .unwrap()
            .into_inner()
            .id;
        let pinned = format!("entry:3:{}:deleted:{path}", common::clus_off(4) + 96);
        let wrong_path = format!("entry:3:{}:deleted:{path}:wrong", common::clus_off(4) + 96);
        let signed = format!("entry:+3:{}:deleted:{path}", common::clus_off(4) + 96);
        let paths = [
            path,
            missing,
            "/HELLO.TXT",
            "entry:3",
            "/hello.txt",
            &pinned,
            &wrong_path,
            "entry:3:500:deleted",
            &signed,
        ];
        let batch = collect_batch(&service, &handle, paths.map(String::from).to_vec()).await;
        for (path, outcome) in paths.into_iter().zip(&batch) {
            let mut single = service
                .read(Request::new(pb::ReadRequest {
                    handle_id: handle.clone(),
                    path: path.into(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            match outcome {
                Ok(expected) => {
                    let mut bytes = Vec::new();
                    while let Some(chunk) = single.next().await {
                        bytes.extend(chunk.unwrap().data);
                    }
                    assert_eq!(&bytes, expected);
                }
                Err((code, message)) => {
                    let status = single.next().await.unwrap().unwrap_err();
                    assert_eq!((status.code() as i32, status.message()), (*code, message.as_str()));
                    assert!(single.next().await.is_none());
                }
            }
        }

        if truncated {
            let (code, msg) = batch[0].as_ref().expect_err("must not return the deleted remnant");
            assert_eq!(*code, Code::FailedPrecondition as i32);
            assert!(msg.contains("only a deleted entry") && msg.contains(path), "{msg}");
            assert!(msg.contains(&pinned), "candidate entry reference missing: {msg}");
            let (folded_code, folded_msg) = batch[4].as_ref().expect_err("folded-only live match");
            assert_eq!(*folded_code, Code::FailedPrecondition as i32);
            assert!(folded_msg.contains("case folding") && folded_msg.contains("/hello.txt"), "{folded_msg}");
            let (id_code, id_msg) = batch[3].as_ref().expect_err("bare ID may hide a live entry");
            assert_eq!(*id_code, Code::FailedPrecondition as i32);
            assert!(id_msg.contains(&pinned), "{id_msg}");
            let (missing_code, missing_msg) = batch[1].as_ref().unwrap_err();
            assert_eq!(*missing_code, Code::NotFound as i32);
            let first = format!("truncated at {:#x}", common::clus_off(8));
            for msg in [msg, missing_msg, folded_msg] {
                assert!(msg.contains("namespace walk was incomplete (1 error(s); first: "), "{msg}");
                assert!(msg.contains(&first), "{msg}");
            }
        } else {
            assert_eq!(batch[0], Ok(b"live".to_vec()));
            assert_eq!(batch[4], Ok(b"hello forensic world".to_vec()));
            assert_eq!(batch[3], Ok(b"deleted data".to_vec()), "clean walks retain bare IDs");
            assert_eq!(batch[1], Err((Code::NotFound as i32, "no entry at path '/missing'".into())));
        }
        assert_eq!(batch[2], Ok(b"hello forensic world".to_vec()));
        let (signed_code, _) = batch[8].as_ref().expect_err("signed numbers are not canonical");
        assert_eq!(*signed_code, Code::InvalidArgument as i32);
        assert_eq!(batch[5], Ok(b"deleted data".to_vec()), "a pinned deleted record stays usable");
        assert_eq!(batch[6].as_ref().unwrap_err().0, Code::NotFound as i32);
        assert_eq!(batch[7].as_ref().unwrap_err().0, Code::InvalidArgument as i32);
    }
}

// ---------------------------------------------------------------------------
// Mock filesystem: panicking reads/walks and a heavily ambiguous path
// ---------------------------------------------------------------------------

const DUPLICATES: u64 = 100;

/// `/OK` reads "ok"; `/BOOM` panics in `read_file`; `/MID` panics after its
/// first bytes were streamed; `/DUP` has `DUPLICATES` live candidates.
struct MockFs {
    walk_panics: bool,
}

/// Yields a few bytes, then panics on the next read.
struct PanicAfter(bool);

impl Read for PanicAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if std::mem::replace(&mut self.0, true) {
            panic!("hostile image mid-read");
        }
        buf[..3].copy_from_slice(b"mid");
        Ok(3)
    }
}

fn mock_entry(path: &str, id: u64) -> FsEntry {
    FsEntry {
        path: path.into(),
        name: path.rsplit('/').next().unwrap().into(),
        entry_id: id,
        kind: EntryKind::File,
        size: 3,
        disk_offset: 0,
        allocated_ranges: vec![],
        timestamps: Default::default(),
        status: FsEntryStatus::Live,
        meta: HashMap::new(),
        magic: None,
    }
}

impl FileSystem for MockFs {
    fn info(&self) -> FsInfo {
        FsInfo { fs_type: "MOCK".into(), ..Default::default() }
    }
    fn source(&self) -> Arc<dyn sutram_io::ByteSource> {
        Arc::new(vec![0u8; 512])
    }
    fn walk(&self) -> Box<dyn Iterator<Item = FsResult<FsEntry>> + Send + '_> {
        if self.walk_panics {
            panic!("hostile image during walk");
        }
        let mut items = vec![
            Ok(mock_entry("/OK", 1)),
            Ok(mock_entry("/BOOM", 2)),
            Ok(mock_entry("/MID", 3)),
        ];
        items.extend((0..DUPLICATES).map(|i| Ok(mock_entry("/DUP", 1000 + i))));
        Box::new(items.into_iter())
    }
    fn read_file(&self, e: &FsEntry) -> FsResult<Box<dyn Read + Send>> {
        match e.path.as_str() {
            "/OK" => Ok(Box::new(&b"ok"[..])),
            "/MID" => Ok(Box::new(PanicAfter(false))),
            _ => panic!("hostile image in read_file"),
        }
    }
}

struct MockParser {
    walk_panics: bool,
}

impl FsParser for MockParser {
    fn name(&self) -> &'static str {
        "mock"
    }
    fn detect(&self, _src: &dyn sutram_io::ByteSource) -> DetectConfidence {
        DetectConfidence::Certain
    }
    fn mount_with(
        &self,
        _src: Arc<dyn sutram_io::ByteSource>,
        _opts: &MountOptions,
    ) -> FsResult<Box<dyn FileSystem>> {
        Ok(Box::new(MockFs { walk_panics: self.walk_panics }))
    }
}

async fn mock_service(walk_panics: bool) -> (SutramFsService, String) {
    let service = SutramFsService::with_parsers(
        vec![Box::new(MockParser { walk_panics })],
        Duration::from_secs(60),
    );
    let mount = service
        .mount(Request::new(pb::MountRequest {
            image: Some(pb::ImageRef {
                source: Some(Source::Inline(vec![0; 512])),
                ..Default::default()
            }),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    (service, mount.id)
}

/// Collect a batch as one outcome per index: file bytes, or (code, message).
async fn collect_batch(
    service: &SutramFsService,
    handle: &str,
    paths: Vec<String>,
) -> Vec<Result<Vec<u8>, (i32, String)>> {
    let mut stream = service
        .read_batch(Request::new(pb::ReadBatchRequest {
            handle_id: handle.into(),
            paths: paths.clone(),
            chunk_size: 0,
        }))
        .await
        .unwrap()
        .into_inner();
    let mut out = Vec::new();
    let mut bytes = Vec::new();
    while let Some(msg) = stream.next().await {
        let msg = msg.expect("per-file failures must not fail the stream");
        assert_eq!(msg.index as usize, out.len(), "out-of-order index");
        match msg.payload.unwrap() {
            Payload::Chunk(chunk) => {
                assert_eq!(chunk.offset, bytes.len() as u64);
                bytes.extend(chunk.data);
                if chunk.eof {
                    out.push(Ok(std::mem::take(&mut bytes)));
                }
            }
            Payload::Error(e) => {
                bytes.clear();
                out.push(Err((e.code, e.message)));
            }
        }
    }
    assert_eq!(out.len(), paths.len(), "missing terminal");
    out
}

#[tokio::test]
async fn read_batch_isolates_parser_panics_per_file() {
    let (service, handle) = mock_service(false).await;
    let paths = ["/BOOM", "/OK", "/MID", "/OK"].map(String::from).to_vec();
    let out = collect_batch(&service, &handle, paths).await;

    assert_eq!(out[0], Err((Code::Internal as i32, "parser panic: hostile image in read_file".into())));
    assert_eq!(out[1], Ok(b"ok".to_vec()));
    // Bytes already streamed for /MID are followed by its error terminal.
    assert_eq!(out[2], Err((Code::Internal as i32, "parser panic: hostile image mid-read".into())));
    assert_eq!(out[3], Ok(b"ok".to_vec()));

    // The daemon is still serving this mount.
    let again = collect_batch(&service, &handle, vec!["/OK".into()]).await;
    assert_eq!(again, vec![Ok(b"ok".to_vec())]);
}

#[tokio::test]
async fn read_batch_walk_panic_fails_the_whole_batch() {
    let (service, handle) = mock_service(true).await;
    let mut stream = service
        .read_batch(Request::new(pb::ReadBatchRequest {
            handle_id: handle.clone(),
            paths: vec!["/OK".into(), "/OK".into()],
            chunk_size: 0,
        }))
        .await
        .unwrap()
        .into_inner();
    let status = stream.next().await.unwrap().unwrap_err();
    assert_eq!(status.code(), Code::Internal);
    assert_eq!(status.message(), "parser panic: hostile image during walk");
    assert!(stream.next().await.is_none());

    // Same status shape as single-path Read.
    let mut single = service
        .read(Request::new(pb::ReadRequest {
            handle_id: handle,
            path: "/OK".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(single.next().await.unwrap().unwrap_err().message(), status.message());
}

/// Block the first iterator read until the test drops the client response.
struct CountingFs {
    yielded: Arc<AtomicUsize>,
    started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    resume: Mutex<mpsc::Receiver<()>>,
    released: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for CountingFs {
    fn drop(&mut self) {
        let _ = self.released.take().unwrap().send(());
    }
}

impl FileSystem for CountingFs {
    fn info(&self) -> FsInfo {
        FsInfo { fs_type: "counting".into(), ..Default::default() }
    }

    fn source(&self) -> Arc<dyn sutram_io::ByteSource> {
        Arc::new(Vec::<u8>::new())
    }

    fn walk(&self) -> Box<dyn Iterator<Item = FsResult<FsEntry>> + Send + '_> {
        Box::new((0..10_000).map(|i| {
            self.yielded.fetch_add(1, Ordering::Relaxed);
            if i == 0 {
                self.started.lock().unwrap().take().unwrap().send(()).unwrap();
                self.resume.lock().unwrap().recv_timeout(Duration::from_secs(5)).unwrap();
            }
            Ok(mock_entry("/file", i))
        }))
    }

    fn read_file(&self, _: &FsEntry) -> FsResult<Box<dyn Read + Send>> {
        panic!("a cancelled request must not read a file")
    }
}

#[tokio::test]
async fn dropping_read_batch_response_stops_the_walk_and_releases_the_worker() {
    let service = SutramFsService::new(Duration::from_secs(60));
    let handles = service.handles();
    let (started, walking) = tokio::sync::oneshot::channel();
    let (resume, blocked) = mpsc::channel();
    let (released, stopped) = tokio::sync::oneshot::channel();
    let yielded = Arc::new(AtomicUsize::new(0));
    let handle = handles.insert(sutram_fsd::handles::new_mount(
        Box::new(CountingFs {
            yielded: Arc::clone(&yielded),
            started: Mutex::new(Some(started)),
            resume: Mutex::new(blocked),
            released: Some(released),
        }),
        "counting",
        "in-memory".into(),
        None,
        None,
    ));
    let response = service
        .read_batch(Request::new(pb::ReadBatchRequest {
            handle_id: handle.clone(),
            paths: vec!["/file".into()],
            chunk_size: 0,
        }))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), walking).await.unwrap().unwrap();
    // The worker has the only remaining mount reference when the walker resumes.
    drop(handles.remove(&handle).unwrap());
    drop(response);
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), stopped).await.unwrap().unwrap();
    assert_eq!(yielded.load(Ordering::Relaxed), 1, "advanced the walk after disconnect");
}

#[tokio::test]
async fn read_batch_bounds_duplicate_ambiguity_errors() {
    let (service, handle) = mock_service(false).await;

    // Single Read keeps the full candidate list.
    let mut single = service
        .read(Request::new(pb::ReadRequest {
            handle_id: handle.clone(),
            path: "/DUP".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    let full = single.next().await.unwrap().unwrap_err();
    let all_ids: Vec<_> = (0..DUPLICATES).map(|i| (1000 + i).to_string()).collect();
    assert_eq!(
        full.message(),
        format!(
            "ambiguous: '/DUP' matches {DUPLICATES} entries (entry ids {}); use entry:<id>",
            all_ids.join(", ")
        )
    );

    let sample = sutram_fs::resolve::AMBIGUITY_SAMPLE;
    let expected = format!(
        "ambiguous: '/DUP' matches {DUPLICATES} entries (entry ids {}, … {} more); use entry:<id>",
        all_ids[..sample].join(", "),
        DUPLICATES as usize - sample
    );
    let mut paths = vec!["/DUP".to_owned(); 999];
    paths.push("/OK".into());
    let out = collect_batch(&service, &handle, paths).await;
    let mut error_bytes = 0;
    for result in &out[..999] {
        let (code, message) = result.as_ref().unwrap_err();
        assert_eq!(*code, Code::InvalidArgument as i32);
        assert_eq!(message, &expected);
        error_bytes += message.len();
    }
    assert_eq!(out[999], Ok(b"ok".to_vec()));
    assert!(expected.len() < full.message().len());
    assert!(error_bytes <= 999 * 512, "ambiguity diagnostics grew to {error_bytes} bytes");

    // A huge path echoed back is capped per message.
    let long = format!("/{}", "x".repeat(100_000));
    let out = collect_batch(&service, &handle, vec![long]).await;
    let (code, message) = out[0].as_ref().unwrap_err();
    assert_eq!(*code, Code::NotFound as i32);
    assert!(message.len() <= 16 * 1024 + '…'.len_utf8());
    assert!(message.ends_with('…'));
}
