//! Native dialogs, opened from Rust so the webview needs no `dialog:*`
//! permission: the frontend can only ask a command to show a dialog, it can
//! never choose a path silently.

use std::path::PathBuf;

use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt, FilePath};

fn to_path(p: Option<FilePath>) -> Result<Option<PathBuf>, String> {
    p.map(|fp| fp.into_path().map_err(|e| e.to_string())).transpose()
}

pub async fn save_file(app: &AppHandle, suggested: &str) -> Result<Option<PathBuf>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Save recovered file")
        .set_file_name(suggested)
        .save_file(move |p| {
            let _ = tx.send(p);
        });
    to_path(rx.await.map_err(|e| e.to_string())?)
}

pub async fn pick_folder(app: &AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Export to folder")
        .pick_folder(move |p| {
            let _ = tx.send(p);
        });
    to_path(rx.await.map_err(|e| e.to_string())?)
}

pub async fn pick_file(app: &AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Open evidence image")
        .pick_file(move |p| {
            let _ = tx.send(p);
        });
    to_path(rx.await.map_err(|e| e.to_string())?)
}
