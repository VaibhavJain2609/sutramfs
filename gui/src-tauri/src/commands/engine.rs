//! Command wrappers for the in-process engine (crate::engine): parts,
//! android, remnants, rebuild. The work is blocking, so it runs on the
//! blocking pool.

use serde_json::Value;
use tauri::ipc::Channel;
use tauri::State;

use super::{catch_panic, check_image_path};
use super::stream::{channel_sink, end, Streams};
use crate::engine::{self, RebuildArgs, RemnantsArgs};

/// Run parser work on the blocking pool. The sutram parsers read hostile
/// images in-process, so a panic is caught and reported as an error.
async fn blocking<T: Send + 'static>(
    what: &'static str,
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || catch_panic(what, f))
        .await
        .map_err(|e| format!("worker failed: {e}"))?
}

#[tauri::command]
pub async fn parts(image: String) -> Result<Value, String> {
    check_image_path(&image)?;
    blocking("parts", move || engine::parts(&image)).await
}

#[tauri::command]
pub async fn android(image: String) -> Result<Value, String> {
    check_image_path(&image)?;
    blocking("android", move || engine::android(&image)).await
}

#[tauri::command]
pub async fn rebuild(args: RebuildArgs) -> Result<Value, String> {
    check_image_path(&args.image)?;
    if args.under.as_deref().is_some_and(|u| u.len() > super::MAX_PATH_LEN) {
        return Err("invalid --under path".into());
    }
    blocking("rebuild", move || engine::rebuild(&args)).await
}

#[tauri::command]
pub async fn remnants(
    args: RemnantsArgs,
    on_event: Channel<Value>,
    streams: State<'_, Streams>,
) -> Result<(), String> {
    check_image_path(&args.image)?;
    let id = args.stream_id.clone();
    let cancel = streams.register(id.as_deref());
    let sink = channel_sink(on_event);
    let s2 = sink.clone();
    let c2 = cancel.clone();
    let r = blocking("remnants", move || {
        engine::remnants(&args, &s2, &c2);
        Ok(())
    })
    .await;
    end(&sink);
    streams.remove(id.as_deref(), &cancel);
    r
}
