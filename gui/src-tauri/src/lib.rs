//! SUTRAM-FS desktop shell.
//!
//! Architecture (see README.md): the Next.js UI is statically exported and
//! served from the app bundle; data access goes through #[tauri::command]s
//! that speak gRPC to a bundled `sutramfsd` sidecar on a random loopback
//! port. The sidecar is started in `setup` and killed on every exit path we
//! can observe: `RunEvent::ExitRequested`/`Exit`, main-window destruction,
//! SIGTERM/SIGINT/SIGHUP (Ctrl-C on Windows), and Daemon drop. SIGKILL and
//! crashes are covered by the watchdog in daemon.rs.

pub mod commands;
mod convert;
pub mod daemon;
mod dialogs;
pub mod engine;

/// Generated client stubs for sutram-fsd/proto/sutramfs.proto.
pub mod pb {
    tonic::include_proto!("sutramfs.v1");
}

use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

use crate::commands::stream::Streams;
use crate::daemon::Daemon;

/// On a termination signal: kill and reap the sidecar, then exit the app
/// (with a hard exit as fallback if the event loop does not wind down).
fn watch_signals(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
                signal(SignalKind::hangup()),
            ) else {
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
                _ = hup.recv() => {}
            }
        }
        #[cfg(not(unix))]
        if tokio::signal::ctrl_c().await.is_err() {
            return;
        }
        app.state::<Daemon>().shutdown();
        app.exit(0);
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        std::process::exit(0);
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(Daemon::default())
        .manage(Streams::default())
        .setup(|app| {
            app.state::<Daemon>().start(app.handle())?;
            watch_signals(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // Single-window app: once the main window is gone, so is the UI.
            if window.label() == "main" && matches!(event, WindowEvent::Destroyed) {
                window.app_handle().state::<Daemon>().shutdown();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::core::health,
            commands::core::detect,
            commands::core::mount,
            commands::core::unmount,
            commands::core::walk,
            commands::core::journal,
            commands::data::read_entry,
            commands::data::hash,
            commands::data::save_entry,
            commands::data::export_entries,
            commands::carve::carve,
            commands::engine::parts,
            commands::engine::android,
            commands::engine::remnants,
            commands::engine::rebuild,
            commands::local::pick_image,
            commands::local::fs_list,
            commands::local::fs_read,
            commands::local::fs_device,
            commands::local::save_image_range,
            commands::stream::cancel_stream,
            commands::stream::cancel_walk,
        ])
        .build(tauri::generate_context!())
        .expect("error while building SUTRAM-FS desktop app");

    app.run(|handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            handle.state::<Daemon>().shutdown();
        }
    });
}
