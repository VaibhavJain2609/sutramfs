fn main() {
    // gRPC client stubs for sutramfsd. The proto is the daemon's source of
    // truth; we only need the client half here.
    let proto = "../../sutram-fsd/proto/sutramfs.proto";
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[proto], &["../../sutram-fsd/proto"])
        .expect("compile sutramfs.proto");
    println!("cargo:rerun-if-changed={proto}");

    // App-command allowlist. With an AppManifest, every custom command needs
    // an explicit `allow-<command>` grant in a capability (see
    // capabilities/default.json), so a script in the webview can only reach
    // the commands the UI actually uses. `cancel_walk` (legacy alias) is
    // deliberately left out and therefore unreachable.
    const COMMANDS: &[&str] = &[
        "health",
        "detect",
        "mount",
        "unmount",
        "walk",
        "journal",
        "read_entry",
        "hash",
        "save_entry",
        "export_entries",
        "carve",
        "parts",
        "android",
        "remnants",
        "rebuild",
        "pick_image",
        "fs_list",
        "fs_read",
        "fs_device",
        "save_image_range",
        "cancel_stream",
    ];
    tauri_build::try_build(
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("tauri build");
}
