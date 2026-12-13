//! sutram-hashwalk — differential-testing helper, NOT part of any crate.
//!
//! Mounts an image exactly the way `sutramfs` does (sutram_io::open_image,
//! optional partition, best-confidence parser or `-t`), walks it ONCE, and
//! for every entry of kind `file` streams `FileSystem::read_file` through
//! SHA-256. One JSON object per walked entry, in walk order, so the harness
//! can join it 1:1 with `sutramfs ls -o json`.
//!
//! Why not `sutramfs cat` per file? `cat` re-walks the whole tree per call
//! (O(n^2)) and resolves its target by `path == x || name == x`, which is
//! ambiguous when a deleted and a live entry share a path.
//!
//!   sutram-hashwalk <image> [-p N] [-t FS] [--strict] [--max-bytes N] [--live-only]
//!
//! `--live-only` skips deleted entries, preserving the original walk indices.
//!
//! Exit codes: 0 ok, 1 error, 2 usage.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use sutram_fs::{DetectConfidence, EntryKind, FsEntryStatus, FsParser, MountOptions};
use sutram_io::ByteSource;

fn parsers() -> Vec<Box<dyn FsParser>> {
    // Same order as apps/sutram-cli/src/main.rs::parsers() — keep in sync.
    vec![
        Box::new(sutram_ntfs::NtfsParser),
        Box::new(sutram_exfat::ExFatParser),
        Box::new(sutram_fat::FatParser),
        Box::new(sutram_ext4::Ext4Parser),
        Box::new(sutram_btrfs::BtrfsParser),
        Box::new(sutram_f2fs::F2fsParser),
        Box::new(sutram_erofs::ErofsParser),
        Box::new(sutram_xfs::XfsParser),
        Box::new(sutram_hfs::HfsParser),
        Box::new(sutram_apfs::ApfsParser),
    ]
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == "usage" => {
            eprintln!(
                "usage: sutram-hashwalk <image> [-p N] [-t FS] [--strict] [--max-bytes N] [--live-only]"
            );
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut image = None;
    let mut part: Option<usize> = None;
    let mut fstype: Option<String> = None;
    let mut max_bytes: u64 = u64::MAX;
    let mut strict = false;
    let mut live_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--partition" => {
                i += 1;
                part = Some(args.get(i).and_then(|s| s.parse().ok()).ok_or("usage")?);
            }
            "-t" | "--type" => {
                i += 1;
                fstype = Some(args.get(i).ok_or("usage")?.clone());
            }
            "--strict" => strict = true,
            "--max-bytes" => {
                i += 1;
                max_bytes = args.get(i).and_then(|s| s.parse().ok()).ok_or("usage")?;
            }
            "--live-only" => live_only = true,
            s if s.starts_with('-') => return Err("usage".into()),
            s => image = Some(s.to_string()),
        }
        i += 1;
    }
    let image = image.ok_or("usage")?;

    let src = sutram_io::open_image(&image).map_err(|e| format!("open {image}: {e}"))?;
    let src: Arc<dyn ByteSource> = match part {
        None => src,
        Some(n) => {
            let parts = sutram_io::open_partitions(src).map_err(|e| format!("partitions: {e}"))?;
            parts
                .into_iter()
                .nth(n)
                .map(|p| sutram_io::into_arc(p.source))
                .ok_or_else(|| format!("no partition #{n}"))?
        }
    };
    let parser = match fstype {
        Some(name) => parsers()
            .into_iter()
            .find(|p| p.name() == name)
            .ok_or_else(|| format!("unknown fs '{name}'"))?,
        None => {
            let mut best: Option<(Box<dyn FsParser>, DetectConfidence)> = None;
            for p in parsers() {
                let c = p.detect(src.as_ref());
                if c > best
                    .as_ref()
                    .map(|(_, bc)| *bc)
                    .unwrap_or(DetectConfidence::None)
                {
                    best = Some((p, c));
                }
            }
            match best {
                Some((p, c)) if c >= DetectConfidence::Medium => p,
                _ => return Err("no parser recognised the image".into()),
            }
        }
    };
    let opts = MountOptions {
        strict,
        ..MountOptions::default()
    };
    let fs = parser
        .mount_with(src, &opts)
        .map_err(|e| format!("mount: {e}"))?;

    let out = io::stdout();
    let mut w = io::BufWriter::new(out.lock());
    let mut buf = vec![0u8; 1 << 16];
    for (idx, item) in fs.walk().enumerate() {
        let e = match item {
            Ok(e) => e,
            Err(err) => {
                writeln!(
                    w,
                    "{{\"i\":{idx},\"walk_error\":\"{}\"}}",
                    esc(&err.to_string())
                )
                .map_err(|e| e.to_string())?;
                continue;
            }
        };
        if live_only && e.is_deleted() {
            continue;
        }
        let status = match e.status {
            FsEntryStatus::Live => "live".to_string(),
            FsEntryStatus::Deleted { recovery } => format!("deleted:{recovery}"),
        };
        let (mut sha, mut nbytes, mut err) = (String::new(), 0u64, String::new());
        if e.kind == EntryKind::File {
            match fs.read_file(&e) {
                Ok(mut r) => {
                    let mut h = Sha256::new();
                    loop {
                        // At the limit, read one byte to distinguish exact EOF
                        // from truncation. Record the extra observed byte but
                        // do not expose the prefix as a complete digest.
                        let budget = (max_bytes - nbytes).min(buf.len() as u64) as usize;
                        match r.read(&mut buf[..budget.max(1)]) {
                            Ok(0) => break,
                            Ok(n) => {
                                nbytes += n as u64;
                                if budget == 0 {
                                    err = "truncated:max-bytes".into();
                                    break;
                                }
                                h.update(&buf[..n]);
                            }
                            Err(x) => {
                                err = format!("read: {x}");
                                break;
                            }
                        }
                    }
                    if err.is_empty() {
                        sha = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    }
                }
                Err(x) => err = format!("open: {x}"),
            }
        }
        writeln!(
            w,
            "{{\"i\":{idx},\"path\":\"{}\",\"entry_id\":{},\"disk_offset\":{},\"status\":\"{}\",\"sha256\":{},\"bytes\":{},\"error\":{}}}",
            esc(&e.path),
            e.entry_id,
            e.disk_offset,
            esc(&status),
            if sha.is_empty() { "null".into() } else { format!("\"{sha}\"") },
            nbytes,
            if err.is_empty() { "null".into() } else { format!("\"{}\"", esc(&err)) },
        )
        .map_err(|e| e.to_string())?;
    }
    w.flush().map_err(|e| e.to_string())
}
