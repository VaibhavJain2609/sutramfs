//! sutramfs — CLI front-end for the SUTRAM-FS forensic parser family.
//!
//! ```text
//! sutramfs detect  <image>                      probe all parsers, show confidences
//! sutramfs parts   <image>                      list MBR/GPT partitions
//! sutramfs android <image>                      Android layout (sparse/super/vbmeta/FBE)
//! sutramfs info    <image> [-p N]               mount best match (or -t fs), show FsInfo
//! sutramfs ls      <image> [-p N] [-t fs] [-d | --live-only] [--no-magic] [-o fmt]
//! sutramfs cat     <image> <path> [-p N] [-t fs] [--recover]
//! sutramfs carve   <image> [-p N] [-t fs] [--offset O --len L] [--align A]
//! ```
//! `-o` formats: `tree` (default), `json` (JSONL), `csv`, `bodyfile` (mactime).
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout)]

/// Write to stdout; a closed pipe ends the process quietly instead of
/// panicking (the only sanctioned stdout path besides `out::emit`).
fn stdout_write(args: std::fmt::Arguments<'_>) {
    let mut o = io::stdout().lock();
    if let Err(e) = o.write_fmt(args) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

macro_rules! outln {
    () => { stdout_write(format_args!("\n")) };
    ($($a:tt)*) => { stdout_write(format_args!("{}\n", format_args!($($a)*))) };
}

mod out;

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Arc;

use sutram_fs::{DetectConfidence, FsParser, MountOptions};
use sutram_io::{ByteSource, CachedSource};

fn parsers() -> Vec<Box<dyn FsParser>> {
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

fn usage() -> ! {
    eprintln!("{}", include_str!("usage.txt"));
    std::process::exit(2);
}

fn open_image(path: &str) -> io::Result<Arc<dyn ByteSource>> {
    open_image_uncached(path).map(with_read_cache)
}

fn open_image_uncached(path: &str) -> io::Result<Arc<dyn ByteSource>> {
    // sniff raw/E01/VHD/VHDX/QCOW2/split-raw in one place
    sutram_io::open_image(path).map_err(|e| match e {
        sutram_io::Error::Io(e) => e,
        e => io::Error::new(io::ErrorKind::InvalidData, e.to_string()),
    })
}

fn with_read_cache(src: Arc<dyn ByteSource>) -> Arc<dyn ByteSource> {
    if std::env::var_os("SUTRAM_READ_CACHE").is_some_and(|value| value == "1") {
        sutram_io::into_arc(CachedSource::new(src))
    } else {
        src
    }
}

#[cfg(test)]
mod read_cache_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[test]
    fn environment_switch_coalesces_reads() {
        const CHILD: &str = "SUTRAM_TEST_READ_CACHE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // Isolate the environment from other tests; do not mutate it in-process.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "read_cache_tests::environment_switch_coalesces_reads",
                ])
                .env(CHILD, "1")
                .env("SUTRAM_READ_CACHE", "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            assert!(
                stdout.contains("1 passed"),
                "child test did not run: {stdout}"
            );
            return;
        }

        struct CountingSource(AtomicUsize);
        impl ByteSource for CountingSource {
            fn len(&self) -> u64 {
                64
            }

            fn supports_read_ahead(&self) -> bool {
                true
            }

            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.0.fetch_add(1, Relaxed);
                [7; 64].as_slice().read_at(offset, buf)
            }
        }

        let inner = Arc::new(CountingSource(AtomicUsize::new(0)));
        let source = with_read_cache(inner.clone());
        assert_eq!(source.read_slice(0, 2).unwrap(), [7; 2]);
        assert_eq!(source.read_slice(8, 2).unwrap(), [7; 2]);
        assert_eq!(
            inner.0.load(Relaxed),
            1,
            "both reads must use one page fill"
        );
    }
}

/// Optional `-p N`: scope the source to partition N (0-based).
fn maybe_partition(src: Arc<dyn ByteSource>, part: Option<usize>) -> Result<Arc<dyn ByteSource>, String> {
    match part {
        None => Ok(src),
        Some(i) => {
            let parts = sutram_io::open_partitions(src).map_err(|e| format!("partition table: {e}"))?;
            parts
                .into_iter()
                .nth(i)
                .map(|p| sutram_io::into_arc(p.source))
                .ok_or_else(|| format!("no partition #{i}"))
        }
    }
}

/// Pick a parser: explicit `-t name`, else best detect() confidence.
fn choose_parser(
    src: &Arc<dyn ByteSource>,
    forced: Option<&str>,
) -> Result<(Box<dyn FsParser>, DetectConfidence), String> {
    if let Some(name) = forced {
        return parsers()
            .into_iter()
            .find(|p| p.name() == name)
            .map(|p| (p, DetectConfidence::Certain))
            .ok_or_else(|| format!("unknown fs type '{name}' (try `sutramfs detect`)"));
    }
    let mut best: Option<(Box<dyn FsParser>, DetectConfidence)> = None;
    for p in parsers() {
        let c = p.detect(src.as_ref());
        if c > best.as_ref().map(|(_, bc)| *bc).unwrap_or(DetectConfidence::None) {
            best = Some((p, c));
        }
    }
    match best {
        Some((p, c)) if c >= DetectConfidence::Medium => Ok((p, c)),
        _ => Err("no parser recognised the image (use -t to force)".into()),
    }
}

struct Common {
    image: String,
    part: Option<usize>,
    fstype: Option<String>,
    strict: bool,
}

impl Common {
    fn mount(&self) -> Result<Box<dyn sutram_fs::FileSystem>, String> {
        self.mount_with(MountOptions::default())
    }

    fn mount_with(&self, mut opts: MountOptions) -> Result<Box<dyn sutram_fs::FileSystem>, String> {
        let src = open_image(&self.image).map_err(|e| format!("open {}: {e}", self.image))?;
        let src = maybe_partition(src, self.part)?;
        let (parser, _conf) = choose_parser(&src, self.fstype.as_deref())?;
        opts.strict = self.strict;
        parser
            .mount_with(src, &opts)
            .map_err(|e| format!("mount: {e}"))
    }
}

/// Parse common flags; returns (Common, remaining positionals).
fn parse_common(args: &[String]) -> Result<(Common, Vec<String>), String> {
    let mut c = Common {
        image: String::new(),
        part: None,
        fstype: None,
        strict: false,
    };
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--partition" => {
                i += 1;
                c.part = Some(
                    args.get(i)
                        .and_then(|s| s.parse().ok())
                        .ok_or("-p needs a partition index")?,
                );
            }
            "-t" | "--type" => {
                i += 1;
                c.fstype = Some(args.get(i).ok_or("-t needs an fs name")?.clone());
            }
            "--strict" => c.strict = true,
            s if s.starts_with('-') => return Err(format!("unknown flag {s}")),
            s => pos.push(s.to_string()),
        }
        i += 1;
    }
    c.image = pos.first().cloned().unwrap_or_default();
    if c.image.is_empty() {
        return Err("missing <image>".into());
    }
    Ok((c, pos))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("detect") => run(cmd_detect(&args[1..])),
        Some("parts") => run(cmd_parts(&args[1..])),
        Some("android") => run(cmd_android(&args[1..])),
        Some("info") => run(cmd_info(&args[1..])),
        Some("ls") | Some("walk") => run(cmd_ls(&args[1..])),
        Some("cat") | Some("extract") => run(cmd_cat(&args[1..])),
        Some("carve") => run(cmd_carve(&args[1..])),
        Some("journal") => run(cmd_journal(&args[1..])),
        Some("remnants") => run(cmd_remnants(&args[1..])),
        Some("rebuild") => run(cmd_rebuild(&args[1..])),
        Some("-h") | Some("--help") | None => usage(),
        Some(other) => {
            eprintln!("unknown command '{other}'");
            usage()
        }
    }
}

fn run(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that closed the pipe (`| head`) is not a failure.
        Err(e) if e.contains("Broken pipe") => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_detect(args: &[String]) -> Result<(), String> {
    let (c, _) = parse_common(args)?;
    let src = open_image(&c.image).map_err(|e| format!("open: {e}"))?;
    let src = maybe_partition(src, c.part)?;
    let mut rows: Vec<(&'static str, DetectConfidence)> = parsers()
        .iter()
        .map(|p| (p.name(), p.detect(src.as_ref())))
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1));
    outln!("{:<10} confidence", "parser");
    for (name, conf) in rows {
        outln!("{name:<10} {conf:?}");
    }
    Ok(())
}

fn cmd_parts(args: &[String]) -> Result<(), String> {
    let (c, _) = parse_common(args)?;
    let src = open_image(&c.image).map_err(|e| format!("open: {e}"))?;
    let parts = sutram_io::partitions(src.as_ref()).map_err(|e| format!("{e}"))?;
    if parts.is_empty() {
        outln!("no partition table found (image may be a bare filesystem)");
        return Ok(());
    }
    for p in parts {
        let kind = p
            .type_guid
            .clone()
            .or_else(|| p.ptype.map(|t| format!("0x{t:02x}")))
            .unwrap_or_else(|| "?".into());
        outln!(
            "#{:<2} {:>12} {:>12} {:<8} {} {}",
            p.index,
            p.offset,
            p.size,
            format!("{:?}", p.table),
            kind,
            p.label.clone().unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_android(args: &[String]) -> Result<(), String> {
    use sutram_part::metadata_encryption::{UnknownReason, UserdataState};

    let (c, _) = parse_common(args)?;
    // Don't speculatively fill CLI cache pages that could contain key payloads.
    let src = open_image_uncached(&c.image).map_err(|e| format!("open: {e}"))?;
    let layout = sutram_part::analyze(src).map_err(|e| format!("{e}"))?;
    let metadata =
        layout.assess_metadata_encryption(&[&sutram_ext4::Ext4Parser, &sutram_f2fs::F2fsParser]);
    outln!("container: {:?}", layout.container);
    // Keep legacy crypto rows unchanged for desktop's CLI output parser.
    // New assessment rows have separate prefixes and do not drive its card.
    for cf in &layout.crypto {
        outln!("crypto:    {:?} {} — {}", cf.kind, cf.partition, cf.note);
    }
    let paths = metadata.keys.paths();
    if let Some(partition) = metadata
        .metadata_partition
        .as_deref()
        .filter(|_| !paths.is_empty())
    {
        outln!(
            "metadata-encryption-keys: {partition} — {}",
            paths.join(", ")
        );
    }
    for finding in &metadata.userdata {
        let state = finding.state;
        let detail = if state == UserdataState::Unknown(UnknownReason::NoCorroboratingKeys) {
            format!("; {}", metadata.keys.description())
        } else {
            String::new()
        };
        outln!(
            "metadata-encryption: {} {} — {state}{detail}",
            state.as_str(),
            finding.partition
        );
    }
    for p in &layout.partitions {
        outln!(
            "{:<20} {:>10} bytes  role={:?} group={} {}",
            p.name,
            p.source.len(),
            p.role,
            p.group,
            if p.attrs.readonly() { "ro" } else { "" }
        );
    }
    for w in &layout.warnings {
        outln!("warning:   {w}");
    }
    Ok(())
}

fn cmd_info(args: &[String]) -> Result<(), String> {
    let (c, _) = parse_common(args)?;
    let fs = c.mount()?;
    let i = fs.info();
    outln!("type:        {}", i.fs_type);
    if let Some(l) = &i.label {
        outln!("label:       {l}");
    }
    if let Some(u) = &i.uuid {
        outln!("uuid:        {u}");
    }
    outln!("block_size:  {}", i.block_size);
    outln!("blocks:      {}", i.total_blocks);
    if let Some(f) = i.free_blocks {
        outln!("free_blocks: {f}");
    }
    if let Some(n) = i.total_nodes {
        outln!("nodes:       {n}");
    }
    for (k, v) in &i.meta {
        outln!("meta.{k}: {v}");
    }
    Ok(())
}

fn cmd_ls(args: &[String]) -> Result<(), String> {
    let mut deleted_only = false;
    let mut live_only = false;
    let mut opts = MountOptions::default();
    let mut format = "tree".to_string();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--deleted" => deleted_only = true,
            "--live-only" => live_only = true,
            "--no-magic" => opts.check_magic = false,
            "-o" | "--output" => {
                i += 1;
                format = args.get(i).ok_or("-o needs a format")?.clone();
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    if deleted_only && live_only {
        return Err("--deleted and --live-only are mutually exclusive".into());
    }
    if !matches!(
        format.as_str(),
        "tree" | "json" | "jsonl" | "csv" | "bodyfile" | "mactime"
    ) {
        return Err(format!(
            "unknown output format '{format}' (tree|json|csv|bodyfile)"
        ));
    }
    let (c, _) = parse_common(&rest)?;
    let fs = c.mount_with(opts)?;
    let out = io::stdout();
    let mut w = io::BufWriter::new(out.lock());
    if format == "csv" {
        writeln!(w, "entry_id,kind,size,status,mtime,disk_offset,path")
            .map_err(|e| e.to_string())?;
    }
    let iter = fs.walk();
    let mut n = 0usize;
    let mut errors = 0usize;
    for item in iter {
        match item {
            Ok(e) => {
                if (deleted_only && !e.is_deleted()) || (live_only && e.is_deleted()) {
                    continue;
                }
                out::emit(&mut w, &e, &format).map_err(|e| e.to_string())?;
                n += 1;
            }
            // Walk errors go to stderr so json/csv/bodyfile stay parseable.
            Err(e) => {
                eprintln!("ERROR {e}");
                // Truncation means the evidence ended early: the listing is
                // not just lossy but incomplete, so it must fail the run.
                if matches!(e, sutram_fs::FsError::Truncated { .. }) {
                    errors += 1;
                }
            }
        }
    }
    if format == "tree" {
        writeln!(w, "-- {n} entries").map_err(|e| e.to_string())?;
    }
    w.flush().map_err(|e| e.to_string())?;
    if errors > 0 {
        return Err(format!("{errors} truncation error(s): image is truncated, listing is incomplete"));
    }
    Ok(())
}

fn cmd_cat(args: &[String]) -> Result<(), String> {
    // `--recover` is advisory: cat already attempts recovery reads of
    // deleted entries, so accept (and drop) the flag the usage advertises.
    let by_name = args.iter().any(|a| a == "--name");
    let args: Vec<String> = args
        .iter()
        .filter(|a| a.as_str() != "--recover" && a.as_str() != "--name")
        .cloned()
        .collect();
    let (c, pos) = parse_common(&args)?;
    let target = pos
        .get(1)
        .ok_or("usage: sutramfs cat <image> <path> [--name]")?;
    let fs = c.mount()?;
    let q = if by_name {
        sutram_fs::resolve::Query::Name(target)
    } else {
        sutram_fs::resolve::Query::Path(target)
    };
    let e = match sutram_fs::resolve::resolve(fs.as_ref(), &q) {
        Ok(r) => {
            for w in &r.walk_errors {
                eprintln!("WARN walk error during lookup: {w}");
            }
            r.entry
        }
        Err((err, walk_errors)) => {
            for w in &walk_errors {
                eprintln!("WARN walk error during lookup: {w}");
            }
            return Err(match err {
                sutram_fs::resolve::ResolveError::NotFound => format!("no entry '{target}'"),
                sutram_fs::resolve::ResolveError::Ambiguous(c) => {
                    let mut m = format!("ambiguous: '{target}' matches {} entries:", c.len());
                    for e in &c {
                        m.push_str(&format!("\n  {} (id {}, {:?})", e.path, e.entry_id, e.status));
                    }
                    m
                }
            });
        }
    };
    let mut r = fs.read_file(&e).map_err(|e| format!("read: {e}"))?;
    let mut out = io::stdout().lock();
    let n = match io::copy(&mut r, &mut out) {
        Ok(n) => n,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
        Err(err) => {
            return Err(format!("read of {} failed (data incomplete): {err}", e.path));
        }
    };
    eprintln!("# {} bytes recovered from {} ({:?})", n, e.path, e.status);
    if !e.is_deleted() && n < e.size {
        return Err(format!(
            "truncated: only {n} of {} bytes available for {}",
            e.size, e.path
        ));
    }
    Ok(())
}

fn cmd_carve(args: &[String]) -> Result<(), String> {
    let mut offset = 0u64;
    let mut len: Option<u64> = None;
    let mut align = 512u64;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--offset" => {
                i += 1;
                offset = args.get(i).and_then(|s| s.parse().ok()).ok_or("--offset")?;
            }
            "--len" => {
                i += 1;
                len = Some(args.get(i).and_then(|s| s.parse().ok()).ok_or("--len")?);
            }
            "--align" => {
                i += 1;
                align = args.get(i).and_then(|s| s.parse().ok()).ok_or("--align")?;
            }
            "--unallocated" => { /* handled below via unallocated_ranges */ }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    let unalloc = args.iter().any(|a| a == "--unallocated");
    let (c, _) = parse_common(&rest)?;
    let fs = c.mount()?;
    let src = fs.source();
    let end = len
        .map(|l| offset.saturating_add(l).min(src.len()))
        .unwrap_or_else(|| src.len());
    if !unalloc && offset >= end {
        return Err(format!(
            "--offset {offset:#x} at or beyond image end ({:#x})",
            src.len()
        ));
    }
    let mut hits = 0usize;
    let mut skipped = 0usize;
    // Unreadable ranges are reported and skipped; the scan continues.
    let mut scan = |off: u64, len_: u64| -> Result<(), String> {
        for h in fs.carve_region(off, len_, align).map_err(|e| e.to_string())? {
            match h {
                Ok(h) => {
                    outln!("{:#x}  {:>8}  {:?}", h.offset, h.len, h.kind);
                    hits += 1;
                }
                Err(e) => {
                    eprintln!("WARN skipped unreadable range: {e}");
                    skipped += 1;
                }
            }
        }
        Ok(())
    };
    if unalloc {
        for (off, l) in fs.unallocated_ranges() {
            scan(off, l)?;
        }
    } else {
        scan(offset, end - offset)?;
    }
    eprintln!("-- {hits} carve hits");
    if skipped > 0 {
        eprintln!("-- {skipped} unreadable range(s) skipped");
    }
    Ok(())
}

/// `journal`: stream a filesystem's journal/change-log pseudo-entries
/// (`FileSystem::journal_entries()` — ext4 jbd2, HFS+ journal, XFS xlog,
/// NTFS $UsnJrnl…) with the same output formats as `ls`.
fn cmd_journal(args: &[String]) -> Result<(), String> {
    let mut format = "tree".to_string();
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                format = args.get(i).ok_or("-o needs a format")?.clone();
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    if !matches!(
        format.as_str(),
        "tree" | "json" | "jsonl" | "csv" | "bodyfile" | "mactime"
    ) {
        return Err(format!("unknown output format '{format}'"));
    }
    let (c, _) = parse_common(&rest)?;
    let fs = c.mount()?;
    let out = io::stdout();
    let mut w = io::BufWriter::new(out.lock());
    let mut n = 0usize;
    for item in fs.journal_entries() {
        match item {
            Ok(e) => {
                out::emit(&mut w, &e, &format).map_err(|e| e.to_string())?;
                n += 1;
            }
            Err(e) => eprintln!("ERROR {e}"),
        }
    }
    if format == "tree" {
        writeln!(w, "-- {n} journal entries").map_err(|e| e.to_string())?;
    }
    w.flush().map_err(|e| e.to_string())
}

/// Mount-based remnant scan for FAT/exFAT/BTRFS: orphaned dirent sets in
/// free clusters / stale COW tree blocks in unallocated space, emitted
/// as JSONL.
fn cmd_remnants_cluster_fs(
    src: Arc<dyn ByteSource>,
    fstype: &str,
    strict: bool,
    w: &mut dyn io::Write,
) -> Result<String, String> {
    let opts = MountOptions {
        strict,
        ..MountOptions::default()
    };
    match fstype {
        "fat" => {
            let fs = sutram_fat::FatFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_fat::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} clusters scanned: {} dirent-set remnants",
                stats.clusters_scanned, stats.hits
            ))
        }
        "exfat" => {
            let fs = sutram_exfat::ExFatFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_exfat::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} clusters scanned: {} entry-set remnants ({} rejected)",
                stats.clusters_scanned, stats.hits, stats.rejected
            ))
        }
        "btrfs" => {
            let fs = sutram_btrfs::BtrfsFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_btrfs::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{:.1} MB scanned: {} tree-block items carved ({} CRC-verified blocks, {} CRC-failed)",
                stats.bytes_scanned as f64 / 1e6,
                stats.hits,
                stats.crc_verified,
                stats.crc_failed
            ))
        }
        "f2fs" => {
            let fs = sutram_f2fs::F2fsFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_f2fs::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} free segments ({} blocks): {} remnants ({} node, {} dentry blocks)",
                stats.free_segments,
                stats.blocks_scanned,
                stats.hits,
                stats.node_blocks,
                stats.dentry_blocks
            ))
        }
        "apfs" => {
            let fs = sutram_apfs::ApfsFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_apfs::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} blocks: {} remnants ({} checksum-valid objects, {} CRC-failed, {} live)",
                stats.blocks_scanned,
                stats.hits,
                stats.valid_objects,
                stats.csum_failed,
                stats.live_skipped
            ))
        }
        "hfs" => {
            let fs = sutram_hfs::HfsFs::mount(src, opts).map_err(|e| e.to_string())?;
            let stats = sutram_hfs::scan_to_jsonl(&fs, w).map_err(|e| e.to_string())?;
            Ok(format!(
                "{} items: {} remnants ({} leaf-residue, {} dead-node, {} orphan-extents)",
                stats.items,
                stats.hits,
                stats.leaf_free_space,
                stats.dead_node + stats.dead_node_free_space,
                stats.orphan_extents
            ))
        }
        other => Err(format!(
            "mount-based remnant scan not supported for '{other}'"
        )),
    }
}

fn cmd_remnants(args: &[String]) -> Result<(), String> {
    let mut offset = 0u64;
    let mut len: Option<u64> = None;
    let mut aligned_only = false;
    let mut exclude_mft = false;
    let mut sector_size = 0u64;
    let mut rec_size = 0u64;
    let mut indx_size = 0u64;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--offset" => {
                i += 1;
                offset = args.get(i).and_then(|s| s.parse().ok()).ok_or("--offset")?;
            }
            "--len" => {
                i += 1;
                len = Some(args.get(i).and_then(|s| s.parse().ok()).ok_or("--len")?);
            }
            "--sector-size" => {
                i += 1;
                sector_size = args.get(i).and_then(|s| s.parse().ok()).ok_or("--sector-size")?;
            }
            "--rec-size" => {
                i += 1;
                rec_size = args.get(i).and_then(|s| s.parse().ok()).ok_or("--rec-size")?;
            }
            "--indx-size" => {
                i += 1;
                indx_size = args.get(i).and_then(|s| s.parse().ok()).ok_or("--indx-size")?;
            }
            "--aligned-only" => aligned_only = true,
            "--exclude-live-mft" => exclude_mft = true,
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    let (c, _) = parse_common(&rest)?;
    let src = open_image(&c.image).map_err(|e| format!("open {}: {e}", c.image))?;
    let src = maybe_partition(src, c.part)?;

    // FAT/exFAT get mount-based free-cluster carving instead of the raw
    // NTFS record scan. Explicit `-t` wins; otherwise fall back when the
    // image doesn't look like NTFS.
    let cluster_fs: Option<String> = match c.fstype.as_deref() {
        Some(t @ ("fat" | "exfat" | "btrfs" | "f2fs" | "hfs" | "apfs")) => {
            Some(t.to_string())
        }
        Some(_) => None,
        None if sutram_ntfs::probe_geometry(src.as_ref()).is_none() => {
            match choose_parser(&src, None) {
                Ok((p, _))
                    if matches!(p.name(), "fat" | "exfat" | "btrfs" | "f2fs" | "hfs" | "apfs") =>
                {
                    Some(p.name().to_string())
                }
                Ok((p, _)) => {
                    return Err(format!(
                        "remnants: no NTFS geometry and image detects as '{}' — \
                         mount-based carving is implemented for fat|exfat|btrfs|f2fs|hfs|apfs only",
                        p.name()
                    ))
                }
                Err(e) => return Err(format!("remnants: {e}")),
            }
        }
        None => None,
    };
    if let Some(t) = cluster_fs {
        let out = io::stdout();
        let mut w = io::BufWriter::new(out.lock());
        let summary = cmd_remnants_cluster_fs(src.clone(), &t, c.strict, &mut w)?;
        w.flush().map_err(|e| e.to_string())?;
        eprintln!("-- {t}: {summary}");
        return Ok(());
    }

    let mut opts = sutram_ntfs::RemnantScanOpts::default();
    match sutram_ntfs::probe_geometry(src.as_ref()) {
        Some((ss, rs, is_)) => {
            opts.sector_size = ss as usize;
            opts.record_size = rs;
            opts.index_size = is_ as usize;
        }
        None => eprintln!("warning: no NTFS boot sector at offset 0 — using defaults (sector 512, record 1024, index 4096)"),
    }
    if sector_size > 0 {
        opts.sector_size = sector_size as usize;
    }
    if rec_size > 0 {
        opts.record_size = rec_size;
    }
    if indx_size > 0 {
        opts.index_size = indx_size as usize;
    }
    opts.aligned_only = aligned_only;

    if exclude_mft {
        match sutram_ntfs::NtfsFs::mount(src.clone(), MountOptions::default()) {
            Ok(fs) => {
                let ex = sutram_ntfs::live_mft_extents(&fs);
                eprintln!("-- excluding {} live $MFT extent(s)", ex.len());
                opts.exclude = ex;
            }
            Err(e) => eprintln!("warning: mount failed ({e}); scanning everything"),
        }
    }

    let end = len
        .map(|l| offset.saturating_add(l).min(src.len()))
        .unwrap_or_else(|| src.len());
    if offset >= end {
        return Err(format!("--offset {offset:#x} at or beyond image end ({:#x})", src.len()));
    }

    let mut last = 0u64;
    let mut progress = |pos: u64| {
        if pos - last >= 1024 * 1024 * 1024 {
            last = pos;
            eprintln!("... {:.1} GB", pos as f64 / 1e9);
        }
    };

    let out = io::stdout();
    let mut w = io::BufWriter::new(out.lock());
    let stats = sutram_ntfs::scan_to_jsonl(
        src.as_ref(),
        offset,
        end,
        &opts,
        Some(&mut progress),
        &mut w,
    )
    .map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    eprintln!(
        "-- scanned {:.2} GB: {} FILE records, {} INDX blocks",
        stats.bytes_scanned as f64 / 1e9, stats.file_hits, stats.indx_hits
    );
    Ok(())
}

/// `rebuild`: reconstruct the dead filesystem's directory tree from remnant
/// records (live scan and/or saved JSONL), then match live files back onto
/// old paths by (basename, size). Emits a restore plan.
fn cmd_rebuild(args: &[String]) -> Result<(), String> {
    let mut offset = 0u64;
    let mut len: Option<u64> = None;
    let mut remnant_files: Vec<String> = Vec::new();
    let mut under: Vec<String> = Vec::new();
    let mut format = "csv".to_string();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--offset" => {
                i += 1;
                offset = args.get(i).and_then(|s| s.parse().ok()).ok_or("--offset")?;
            }
            "--len" => {
                i += 1;
                len = Some(args.get(i).and_then(|s| s.parse().ok()).ok_or("--len")?);
            }
            "--remnants" => {
                i += 1;
                remnant_files.push(args.get(i).ok_or("--remnants needs a file")?.clone());
            }
            "--under" => {
                i += 1;
                under.push(args.get(i).ok_or("--under needs a path")?.clone());
            }
            "-o" | "--output" => {
                i += 1;
                format = args.get(i).ok_or("-o needs a format")?.clone();
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    if !matches!(format.as_str(), "csv" | "jsonl") {
        return Err("unknown output format (csv|jsonl)".into());
    }
    let (c, _) = parse_common(&rest)?;
    let src = open_image(&c.image).map_err(|e| format!("open {}: {e}", c.image))?;
    let src = maybe_partition(src, c.part)?;

    // Mount live FS: needed for the live file list; also gives us the live
    // $MFT extents to exclude from remnant scanning.
    let fs = sutram_ntfs::NtfsFs::mount(src.clone(), MountOptions::default())
        .map_err(|e| format!("mount: {e}"))?;
    let mut opts = sutram_ntfs::RemnantScanOpts::default();
    if let Some((ss, rs, is_)) = sutram_ntfs::probe_geometry(src.as_ref()) {
        opts.sector_size = ss as usize;
        opts.record_size = rs;
        opts.index_size = is_ as usize;
    }
    opts.exclude = sutram_ntfs::live_mft_extents(&fs);

    // --- gather remnants ---
    let live_map = fs.live_names();
    let mut tree = sutram_ntfs::RemnantTree::new();
    let mut n_file = 0u64;
    let mut n_indx = 0u64;
    let mut feed = |r: &sutram_ntfs::Remnant| {
        match r {
            sutram_ntfs::Remnant::File(_) => n_file += 1,
            sutram_ntfs::Remnant::Index(_) => n_indx += 1,
        }
        tree.feed(r, Some(&live_map));
    };

    for path in &remnant_files {
        let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
        for line in std::io::BufRead::lines(std::io::BufReader::new(f)) {
            let line = line.map_err(|e| e.to_string())?;
            if let Some(r) = sutram_ntfs::parse_remnant_line(&line) {
                feed(&r);
            }
        }
        eprintln!("-- loaded {}", path);
    }

    if remnant_files.is_empty() || offset != 0 || len.is_some() {
        // live scan too (default: whole source, minus live MFT extents)
        let end = len
            .map(|l| offset.saturating_add(l).min(src.len()))
            .unwrap_or_else(|| src.len());
        eprintln!("-- scanning {:.1} GB for remnants...", (end - offset) as f64 / 1e9);
        sutram_ntfs::scan_remnants(src.as_ref(), offset, end, &opts, None, |r| feed(&r))
            .map_err(|e| e.to_string())?;
    }
    tree.normalize();
    let entries = tree.entries();
    let n_dirs = entries.iter().filter(|e| e.is_dir).count();
    eprintln!(
        "-- tree: {} FILE + {} INDX remnants -> {} entries ({} dirs)",
        n_file, n_indx, entries.len(), n_dirs
    );

    // --- live files ---
    let fsdyn: &dyn sutram_fs::FileSystem = &fs;
    let mut live = Vec::new();
    for e in fsdyn.walk().flatten() {
        if e.kind != sutram_fs::EntryKind::File {
            continue;
        }
        if !under.is_empty() && !under.iter().any(|u| e.path.starts_with(u.as_str())) {
            continue;
        }
        live.push(sutram_ntfs::LiveFile {
            entry_id: e.entry_id,
            path: e.path.clone(),
            name: e.name.clone(),
            size: e.size,
        });
    }
    eprintln!("-- live candidate files: {}", live.len());

    let plan = sutram_ntfs::match_live(&entries, &live);

    let out = io::stdout();
    let mut w = io::BufWriter::new(out.lock());
    match format.as_str() {
        "csv" => {
            writeln!(w, "live_path,restore_to,size,live_recno,old_recno,ambiguous")
                .map_err(|e| e.to_string())?;
            for p in &plan {
                writeln!(
                    w,
                    "\"{}\",\"{}\",{},{},{},{}",
                    p.live_path.replace('"', "\"\""),
                    p.restored_path.replace('"', "\"\""),
                    p.size,
                    p.live_entry_id,
                    p.old_recno,
                    p.ambiguous
                )
                .map_err(|e| e.to_string())?;
            }
        }
        _ => {
            for p in &plan {
                writeln!(
                    w,
                    "{{\"live\":\"{}\",\"restore\":\"{}\",\"size\":{},\"live_recno\":{},\"old_recno\":{},\"ambiguous\":{}}}",
                    p.live_path.replace('\\', "\\\\").replace('"', "\\\""),
                    p.restored_path.replace('\\', "\\\\").replace('"', "\\\""),
                    p.size,
                    p.live_entry_id,
                    p.old_recno,
                    p.ambiguous
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }
    w.flush().map_err(|e| e.to_string())?;
    eprintln!(
        "-- restore plan: {} files mapped ({} ambiguous)",
        plan.len(),
        plan.iter().filter(|p| p.ambiguous).count()
    );
    Ok(())
}
