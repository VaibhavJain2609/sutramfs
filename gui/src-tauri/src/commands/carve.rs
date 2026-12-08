//! GET /api/carve — via gRPC: transient Mount (partition window) + Carve +
//! Unmount. Same parameters and result shape as the CLI-backed route.
//!
//! Hit offsets are relative to the mounted window (the chosen partition),
//! exactly like `sutramfs carve -p N`. `base_offset` carries the window's
//! absolute image offset so the UI can read raw image bytes for a hit.

use serde::Deserialize;
use serde_json::{json, Value};
use tauri::State;

use super::{catch_panic, check_image_path, path_ref, status_msg};
use crate::daemon::Daemon;
use crate::engine;
use crate::pb;

/// Upper bound on hits held in memory and sent to the webview. A hostile
/// image can be packed with signatures (and align can be 1), so the stream
/// is cut off here instead of growing without limit.
pub const MAX_HITS: usize = 250_000;

#[derive(Debug, Default, Deserialize)]
pub struct CarveArgs {
    pub image: String,
    pub partition: Option<usize>,
    #[serde(rename = "type")]
    pub fstype: Option<String>,
    #[serde(default)]
    pub unallocated: bool,
    pub offset: Option<u64>,
    pub len: Option<u64>,
    pub align: Option<u64>,
}

pub async fn carve_op(daemon: &Daemon, a: CarveArgs) -> Result<Value, String> {
    check_image_path(&a.image)?;
    let align = a.align.unwrap_or(512);
    if align == 0 || align > 1 << 30 {
        return Err("align must be between 1 and 1 GiB".into());
    }
    if a.fstype.as_deref().is_some_and(|t| t.len() > 32) {
        return Err("invalid type".into());
    }

    // Partition window (cheap, in-process: reads the partition table only).
    let image = a.image.clone();
    let part = a.partition;
    let (base, win_len) = tauri::async_runtime::spawn_blocking(move || catch_panic("partition table", || engine::window(&image, part)))
        .await
        .map_err(|e| e.to_string())??;

    let (region, offset, length) = if a.unallocated {
        ("unallocated", 0, 0)
    } else {
        let off = a.offset.unwrap_or(0);
        let end = a.len.map(|l| off.saturating_add(l).min(win_len)).unwrap_or(win_len);
        if off >= end {
            return Err(format!("--offset {off:#x} at or beyond image end ({win_len:#x})"));
        }
        ("range", off, end - off)
    };

    let mut c = daemon.client().await?;
    let handle = c
        .mount(pb::MountRequest {
            image: Some(path_ref(a.image.clone(), base, if part.is_some() { win_len } else { 0 })),
            options: Some(pb::MountOptionsProto {
                strict: false,
                check_magic: false,
                include_orphans: false,
            }),
            parser: a.fstype.unwrap_or_default(),
        })
        .await
        .map_err(|s| format!("mount: {}", status_msg(s)))?
        .into_inner();

    let mut hits = Vec::new();
    let mut err: Option<String> = None;
    let mut truncated = false;
    match c
        .carve(pb::CarveRequest {
            handle_id: handle.id.clone(),
            region: region.into(),
            offset,
            length,
            align,
        })
        .await
    {
        Ok(resp) => {
            let mut stream = resp.into_inner();
            loop {
                match stream.message().await {
                    Ok(Some(_)) if hits.len() >= MAX_HITS => {
                        truncated = true;
                        break; // dropping the stream cancels the RPC
                    }
                    Ok(Some(h)) => hits.push(json!({
                        "offset": h.offset,
                        "len": h.len,
                        "kind": h.kind,
                        "ext": h.ext,
                        "exact": h.exact,
                    })),
                    Ok(None) => break,
                    Err(s) => {
                        err = Some(status_msg(s));
                        break;
                    }
                }
            }
        }
        Err(s) => err = Some(status_msg(s)),
    }
    let _ = c.unmount(pb::HandleRequest { id: handle.id }).await;

    let mut log = String::new();
    if let Some(e) = &err {
        log.push_str(&format!("error: {e}\n"));
    }
    if truncated {
        log.push_str(&format!("stopped after {MAX_HITS} hits; narrow the range or raise the alignment\n"));
    }
    log.push_str(&format!("-- {} carve hits", hits.len()));
    Ok(json!({
        "hits": hits,
        "log": log,
        "code": if err.is_some() { 1 } else { 0 },
        "base_offset": base,
        "parser": handle.parser,
    }))
}

#[tauri::command]
pub async fn carve(args: CarveArgs, daemon: State<'_, Daemon>) -> Result<Value, String> {
    carve_op(&daemon, args).await
}
