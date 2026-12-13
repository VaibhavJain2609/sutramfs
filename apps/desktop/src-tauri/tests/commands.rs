//! End-to-end test of the desktop command logic against a real `sutramfsd`.
//!
//! Starts the staged sidecar (`binaries/sutramfsd-<triple>`, or
//! `SUTRAMFSD_BIN`) on a free loopback port and drives the `*_op` functions
//! behind the Tauri commands over the FAT32 fixture
//! (`validation/differential/images/fat32.dd`, or `SUTRAM_TEST_IMAGE`).
//!
//!     cargo test --test commands -- --nocapture
//!
//! Skips (passes with a message) when the daemon binary or image is missing.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use sha2::{Digest, Sha256};
use sutramfs_desktop_lib::commands::carve::{carve_op, CarveArgs};
use sutramfs_desktop_lib::commands::core::{
    detect_op, health_op, journal_op, mount_op, unmount_op, walk_op, MountArgs, WalkArgs,
};
use sutramfs_desktop_lib::commands::data::{export_to_dir, hash_op, read_entry_op, ExportArgs, ExportSource, ReadArgs};
use sutramfs_desktop_lib::commands::local::{copy_range, fs_list_op, fs_read_op};
use sutramfs_desktop_lib::commands::stream::{Cancel, Sink};
use sutramfs_desktop_lib::daemon::Daemon;
use sutramfs_desktop_lib::engine;

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn daemon_bin() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("SUTRAMFSD_BIN") {
        return Some(PathBuf::from(p));
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries");
    std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sutramfsd-"))
    })
}

fn image() -> PathBuf {
    std::env::var("SUTRAM_TEST_IMAGE").map(PathBuf::from).unwrap_or_else(|_| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../validation/differential/images/fat32.dd")
    })
}

fn collector() -> (Sink, Arc<Mutex<Vec<Value>>>) {
    let store = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&store);
    (Arc::new(move |v| {
        s.lock().unwrap().push(v);
        true
    }), store)
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sutramfs-desktop-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_end_to_end() {
    let Some(bin) = daemon_bin().filter(|p| p.exists()) else {
        eprintln!("SKIP: no sutramfsd (run `npm run sidecar` or set SUTRAMFSD_BIN)");
        return;
    };
    let img = image();
    if !img.exists() {
        eprintln!("SKIP: fixture {} missing", img.display());
        return;
    }
    let img = std::fs::canonicalize(img).unwrap().display().to_string();

    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr = format!("127.0.0.1:{port}");
    let _child = Kill(
        Command::new(&bin)
            .args(["--listen", &addr])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sutramfsd"),
    );
    let d = Daemon::external(addr.clone());

    // health
    let h = health_op(&d).await;
    println!("health: daemon={} addr={}", h["daemon"], h["addr"]);
    assert_eq!(h["daemon"], "connected");

    // detect
    let det = detect_op(&d, img.clone()).await.expect("detect");
    println!("detect: {}", det["results"][0]);
    assert_eq!(det["results"][0]["parser"], "fat");

    // input validation
    assert!(detect_op(&d, "relative/path.dd".into()).await.is_err());
    assert!(detect_op(&d, String::new()).await.is_err());

    // parts / android (in-process engine)
    let parts = engine::parts(&img).expect("parts");
    println!("parts: {} partitions; raw={:?}", parts["partitions"].as_array().unwrap().len(), parts["raw"]);
    match engine::android(&img) {
        Ok(a) => println!("android: container={}", a["layout"]["container"]),
        Err(e) => println!("android: error (expected for a bare FAT image): {e}"),
    }

    // mount
    let m = mount_op(
        &d,
        MountArgs {
            path: img.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("mount");
    let handle = m["mount"]["id"].as_str().unwrap().to_string();
    println!("mount: id={handle} fs_type={} label={}", m["info"]["fs_type"], m["info"]["label"]);

    // walk
    let (sink, got) = collector();
    walk_op(
        &d,
        WalkArgs {
            handle: handle.clone(),
            ..Default::default()
        },
        sink,
        Cancel::default(),
    )
    .await
    .expect("walk");
    let entries = got.lock().unwrap().clone();
    assert_eq!(entries.last().unwrap()["__end"], true, "walk ends with __end");
    let files: Vec<&Value> = entries
        .iter()
        .filter(|e| e["kind"] == "file" && e["size"].as_u64().unwrap_or(0) > 0 && e["status"] == "live")
        .collect();
    let deleted = entries.iter().filter(|e| e["status"] == "deleted").count();
    println!("walk: {} objects, {} live non-empty files, {deleted} deleted", entries.len() - 1, files.len());
    assert!(!files.is_empty());
    let f = files[0];
    let fpath = f["path"].as_str().unwrap().to_string();
    let fsize = f["size"].as_u64().unwrap();

    // read (preview + bounded)
    let pv = read_entry_op(
        &d,
        ReadArgs {
            handle: handle.clone(),
            path: fpath.clone(),
            preview: true,
            ..Default::default()
        },
    )
    .await
    .expect("read preview");
    assert_eq!(pv.len() as u64, fsize.min(64 * 1024));
    let full = read_entry_op(
        &d,
        ReadArgs {
            handle: handle.clone(),
            path: fpath.clone(),
            len: fsize,
            ..Default::default()
        },
    )
    .await
    .expect("read");
    println!("read: {fpath} size={fsize} preview={} full={}", pv.len(), full.len());

    // hash
    let hs = hash_op(&d, handle.clone(), fpath.clone()).await.expect("hash");
    println!("hash: bytes={} sha256={} md5={}", hs["bytes"], hs["sha256"], hs["md5"]);
    if fsize <= 8 * 1024 * 1024 {
        assert_eq!(hs["sha256"], hex::encode(Sha256::digest(&full)));
    }
    for k in ["md5", "sha1", "sha256", "sha512", "blake2b512"] {
        assert!(hs[k].as_str().is_some_and(|s| !s.is_empty()), "{k}");
    }

    // journal
    let (sink, got) = collector();
    journal_op(&d, handle.clone(), sink, Cancel::default()).await.expect("journal");
    let j = got.lock().unwrap().clone();
    println!(
        "journal: {} objects (FAT has no journal; errors: {:?})",
        j.len() - 1,
        j.iter().filter_map(|v| v.get("__error")).collect::<Vec<_>>()
    );
    assert_eq!(j.last().unwrap()["__end"], true);

    // export with manifest
    let out = scratch("export");
    let paths: Vec<String> = files.iter().take(3).map(|e| e["path"].as_str().unwrap().to_string()).collect();
    let ex = export_to_dir(
        &d,
        &ExportArgs {
            handle: handle.clone(),
            paths: paths.iter().cloned().map(ExportSource::Path).collect(),
            manifest: true,
        },
        &out,
        |_, _, _| {},
    )
    .await
    .expect("export");
    let manifest = std::fs::read_to_string(ex.manifest.as_ref().unwrap()).unwrap();
    println!("export: {} files -> {}; manifest:\n{}", ex.files.len(), ex.dir, manifest.trim_end());
    for f in &ex.files {
        assert!(f.error.is_none(), "{:?}", f.error);
        let bytes = std::fs::read(&f.dest).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), *f.sha256.as_ref().unwrap());
        assert!(manifest.contains(f.sha256.as_ref().unwrap()));
        assert!(Path::new(&f.dest).starts_with(&out));
    }
    // A second export of the same paths must not overwrite.
    let ex2 = export_to_dir(
        &d,
        &ExportArgs {
            handle: handle.clone(),
            paths: paths.iter().cloned().map(ExportSource::Path).collect(),
            manifest: false,
        },
        &out,
        |_, _, _| {},
    )
    .await
    .unwrap();
    assert!(ex2.files.iter().all(|f| f.error.is_none() && f.dest.contains(" (1)")));

    // unmount
    let u = unmount_op(&d, handle.clone()).await.expect("unmount");
    assert_eq!(u["unmounted"], true);

    // carve (gRPC Mount + Carve + Unmount), whole image and unallocated
    let c = carve_op(
        &d,
        CarveArgs {
            image: img.clone(),
            ..Default::default()
        },
    )
    .await
    .expect("carve");
    println!(
        "carve(whole): {} hits, code={}, base={}, log={:?}, first={}",
        c["hits"].as_array().unwrap().len(),
        c["code"],
        c["base_offset"],
        c["log"],
        c["hits"].get(0).cloned().unwrap_or_default()
    );
    assert_eq!(c["code"], 0);
    let cu = carve_op(
        &d,
        CarveArgs {
            image: img.clone(),
            unallocated: true,
            ..Default::default()
        },
    )
    .await
    .expect("carve unallocated");
    println!("carve(unallocated): {} hits, code={}", cu["hits"].as_array().unwrap().len(), cu["code"]);
    if let Some(hit) = c["hits"].get(0) {
        let off = hit["offset"].as_u64().unwrap();
        let len = hit["len"].as_u64().unwrap();
        let raw = fs_read_op(&img, off, len.min(2048)).unwrap();
        let saved = copy_range(&img, off, len, &out.join("carved.bin")).unwrap();
        println!("carve save: {} bytes sha256={} (preview {} bytes)", saved.bytes, saved.sha256, raw.len());
        assert_eq!(saved.bytes, len);
    }

    // Saving over the evidence image itself is refused and leaves it intact.
    let before = Sha256::digest(std::fs::read(&img).unwrap());
    let err = copy_range(&img, 0, 4096, Path::new(&img)).unwrap_err();
    assert!(err.contains("evidence image"), "{err}");
    assert_eq!(Sha256::digest(std::fs::read(&img).unwrap()), before);
    // A failing save (offset past EOF) never touches an existing target.
    let keep = out.join("keep.bin");
    std::fs::write(&keep, b"pre-existing").unwrap();
    assert!(copy_range(&img, u64::MAX - 1, 16, &keep).is_err());
    assert_eq!(std::fs::read(&keep).unwrap(), b"pre-existing");

    // remnants (FAT free-cluster dirent scan, in-process)
    let (sink, got) = collector();
    let code = engine::remnants(
        &engine::RemnantsArgs {
            image: img.clone(),
            ..Default::default()
        },
        &sink,
        &Cancel::default(),
    );
    let r = got.lock().unwrap().clone();
    let records = r.iter().filter(|v| v.get("__log").is_none() && v.get("__done").is_none()).count();
    let logs: Vec<&Value> = r.iter().filter_map(|v| v.get("__log")).collect();
    println!("remnants: code={code} records={records} logs={logs:?}");
    assert_eq!(code, 0);
    assert_eq!(r.last().unwrap()["__done"], true);

    // remnants cancellation stops promptly with code 130
    let (sink, _) = collector();
    let cancel = Cancel::default();
    cancel.set();
    let code = engine::remnants(
        &engine::RemnantsArgs {
            image: img.clone(),
            ..Default::default()
        },
        &sink,
        &cancel,
    );
    assert_eq!(code, 130, "cancelled scan");

    // rebuild is NTFS-only: a FAT image must fail cleanly, not panic.
    let rb = engine::rebuild(&engine::RebuildArgs {
        image: img.clone(),
        ..Default::default()
    });
    println!("rebuild(fat): {:?}", rb.as_ref().err());
    assert!(rb.is_err());

    // local fs commands
    let dir = Path::new(&img).parent().unwrap();
    let ls = fs_list_op(dir).unwrap();
    assert!(ls["entries"].as_array().unwrap().iter().any(|e| e["path"] == img.as_str()));
    let hdr = fs_read_op(&img, 0, 512).unwrap();
    assert_eq!(&hdr[510..512], &[0x55, 0xAA]);
    assert!(fs_read_op("relative", 0, 1).is_err());
    assert_eq!(fs_read_op(&img, 0, u64::MAX).unwrap().len(), 8 * 1024 * 1024);
    println!("fs_list: {} entries in {}; fs_read ok", ls["entries"].as_array().unwrap().len(), ls["path"]);

    let _ = std::fs::remove_dir_all(&out);
}
