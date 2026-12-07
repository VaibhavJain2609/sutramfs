//! gRPC-backed commands: health, detect, mount, unmount, walk, journal.
//!
//! Each `*_op` function holds the logic and takes plain arguments so the
//! integration tests can call it without a Tauri runtime; the
//! `#[tauri::command]` wrappers only unpack state.

use serde::Deserialize;
use serde_json::{json, Value};
use tauri::ipc::Channel;
use tauri::State;

use super::stream::{channel_sink, end, Cancel, Sink, Streams};
use super::{check_handle, check_image_path, path_ref, status_msg};
use crate::convert;
use crate::daemon::Daemon;
use crate::pb;

/// GET /api/health
pub async fn health_op(daemon: &Daemon) -> Value {
    let status = match daemon.client().await {
        Ok(_) => "connected".to_string(),
        Err(e) => format!("error: {e}"),
    };
    json!({
        "daemon": status,
        "addr": daemon.addr(),
        "sutramfs": "in-process (desktop build)",
        "sutramfsd": if daemon.managed() { "bundled sidecar" } else { "external (SUTRAMFSD_ADDR)" },
        "log": daemon.log_tail(20),
    })
}

#[tauri::command]
pub async fn health(daemon: State<'_, Daemon>) -> Result<Value, String> {
    Ok(health_op(&daemon).await)
}

/// POST /api/detect
pub async fn detect_op(daemon: &Daemon, path: String) -> Result<Value, String> {
    check_image_path(&path)?;
    let mut c = daemon.client().await?;
    let res = c
        .detect(path_ref(path, 0, 0))
        .await
        .map_err(status_msg)?
        .into_inner();
    let results: Vec<Value> = res
        .results
        .iter()
        .map(|d| json!({ "parser": d.parser, "confidence": d.confidence }))
        .collect();
    Ok(json!({ "results": results }))
}

#[tauri::command]
pub async fn detect(path: String, daemon: State<'_, Daemon>) -> Result<Value, String> {
    detect_op(&daemon, path).await
}

#[derive(Debug, Default, Deserialize)]
pub struct MountArgs {
    pub path: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub length: u64,
    #[serde(default)]
    pub parser: String,
    #[serde(default)]
    pub strict: bool,
    pub check_magic: Option<bool>,
    pub include_orphans: Option<bool>,
}

/// POST /api/mount — mount, then Info, in one round-trip for the UI.
pub async fn mount_op(daemon: &Daemon, body: MountArgs) -> Result<Value, String> {
    check_image_path(&body.path)?;
    if body.parser.len() > 32 {
        return Err("parser name too long".into());
    }
    let mut c = daemon.client().await?;
    let handle = c
        .mount(pb::MountRequest {
            image: Some(path_ref(body.path.clone(), body.offset, body.length)),
            options: Some(pb::MountOptionsProto {
                strict: body.strict,
                check_magic: body.check_magic != Some(false),
                include_orphans: body.include_orphans != Some(false),
            }),
            parser: body.parser,
        })
        .await
        .map_err(status_msg)?
        .into_inner();
    let info = c
        .info(pb::HandleRequest { id: handle.id.clone() })
        .await
        .map_err(status_msg)?
        .into_inner();

    daemon.remember_mount(&handle.id, &body.path);
    let mut m = convert::mount(&handle);
    m["image"] = json!(body.path);
    m["offset"] = json!(body.offset);
    m["length"] = json!(body.length);
    Ok(json!({ "mount": m, "info": convert::info(&info) }))
}

#[tauri::command]
pub async fn mount(body: MountArgs, daemon: State<'_, Daemon>) -> Result<Value, String> {
    mount_op(&daemon, body).await
}

/// POST /api/unmount
pub async fn unmount_op(daemon: &Daemon, id: String) -> Result<Value, String> {
    check_handle(&id)?;
    let mut c = daemon.client().await?;
    let res = c
        .unmount(pb::HandleRequest { id: id.clone() })
        .await
        .map_err(status_msg)?
        .into_inner();
    daemon.forget_mount(&id);
    Ok(json!({ "unmounted": res.unmounted }))
}

#[tauri::command]
pub async fn unmount(id: String, daemon: State<'_, Daemon>) -> Result<Value, String> {
    unmount_op(&daemon, id).await
}

#[derive(Debug, Default, Deserialize)]
pub struct WalkArgs {
    pub handle: String,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub prefix: Option<String>,
    pub max: Option<u32>,
    /// Optional id for `cancel_stream` (`walk_id` accepted for older UIs).
    #[serde(alias = "walk_id")]
    pub stream_id: Option<String>,
}

/// Pump a stream of FsEntryProto into `sink` until done, cancelled, or the
/// receiver goes away. Errors become `{__error}` objects, like the routes.
async fn pump_entries(
    mut stream: tonic::Streaming<pb::FsEntryProto>,
    sink: &Sink,
    cancel: &Cancel,
) {
    loop {
        // Race the next message against cancellation so a stalled daemon
        // cannot keep a cancelled stream alive; dropping `stream` cancels
        // the RPC.
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            m = stream.message() => m,
        };
        match next {
            Ok(Some(e)) => {
                if !sink(convert::entry(&e)) {
                    break;
                }
            }
            Ok(None) => break,
            Err(s) => {
                let _ = sink(json!({ "__error": status_msg(s) }));
                break;
            }
        }
    }
}

/// GET /api/walk
pub async fn walk_op(daemon: &Daemon, args: WalkArgs, sink: Sink, cancel: Cancel) -> Result<(), String> {
    check_handle(&args.handle)?;
    let filter = |v: Option<String>, ok: &[&str]| -> Result<String, String> {
        let v = v.unwrap_or_else(|| "all".into());
        if ok.contains(&v.as_str()) {
            Ok(v)
        } else {
            Err(format!("invalid filter '{v}'"))
        }
    };
    let req = pb::WalkRequest {
        handle_id: args.handle,
        status_filter: filter(args.status, &["all", "live", "deleted"])?,
        kind_filter: filter(args.kind, &["all", "file", "directory", "symlink", "other"])?,
        path_prefix: args.prefix.unwrap_or_default(),
        max_entries: args.max.unwrap_or(0),
    };
    let result = async {
        let mut c = daemon.client().await?;
        let stream = c.walk(req).await.map_err(status_msg)?.into_inner();
        pump_entries(stream, &sink, &cancel).await;
        Ok::<(), String>(())
    }
    .await;
    end(&sink);
    result
}

#[tauri::command]
pub async fn walk(
    args: WalkArgs,
    on_event: Channel<Value>,
    daemon: State<'_, Daemon>,
    streams: State<'_, Streams>,
) -> Result<(), String> {
    let id = args.stream_id.clone();
    let cancel = streams.register(id.as_deref());
    let r = walk_op(&daemon, args, channel_sink(on_event), cancel.clone()).await;
    streams.remove(id.as_deref(), &cancel);
    r
}

#[derive(Debug, Default, Deserialize)]
pub struct JournalArgs {
    pub handle: String,
    pub stream_id: Option<String>,
}

/// GET /api/journal — gRPC Journal stream, same object shapes as walk.
pub async fn journal_op(daemon: &Daemon, handle: String, sink: Sink, cancel: Cancel) -> Result<(), String> {
    check_handle(&handle)?;
    let result = async {
        let mut c = daemon.client().await?;
        let stream = c
            .journal(pb::HandleRequest { id: handle })
            .await
            .map_err(status_msg)?
            .into_inner();
        pump_entries(stream, &sink, &cancel).await;
        Ok::<(), String>(())
    }
    .await;
    end(&sink);
    result
}

#[tauri::command]
pub async fn journal(
    args: JournalArgs,
    on_event: Channel<Value>,
    daemon: State<'_, Daemon>,
    streams: State<'_, Streams>,
) -> Result<(), String> {
    let id = args.stream_id.clone();
    let cancel = streams.register(id.as_deref());
    let r = journal_op(&daemon, args.handle, channel_sink(on_event), cancel.clone()).await;
    streams.remove(id.as_deref(), &cancel);
    r
}
