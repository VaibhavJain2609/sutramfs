//! In-process replacements for the routes that shell out to the `sutramfs`
//! CLI in web mode: parts, android, remnants, rebuild (plus the partition
//! window lookup carve needs).
//!
//! The logic mirrors `apps/sutram-cli/src/main.rs` (cmd_parts, cmd_android,
//! cmd_remnants, cmd_rebuild) call for call; the CLI keeps it in its binary
//! crate, so it is duplicated here rather than shipping `sutramfs` as a
//! second sidecar. Output is structured JSON instead of text to be
//! re-parsed, but in the same shapes lib/parse.ts produces, and `raw` keeps
//! the CLI's text for parts/android.
//!
//! Everything here is blocking; callers run it on `spawn_blocking`.

use std::io::{self, Write};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use sutram_fs::{DetectConfidence, FsParser, MountOptions};
use sutram_io::ByteSource;

use crate::commands::stream::{Cancel, Sink};

/// Bound on the in-memory remnants JSONL passed to rebuild.
pub const MAX_REMNANTS_JSONL: usize = 512 * 1024 * 1024;

fn parsers() -> Vec<Box<dyn FsParser>> {
    vec![
        Box::new(sutram_ntfs::NtfsParser),
        Box::new(sutram_exfat::ExFatParser),
        Box::new(sutram_fat::FatParser),
        Box::new(sutram_ext4::Ext4Parser),
        Box::new(sutram_btrfs::BtrfsParser),
        Box::new(sutram_f2fs::F2fsParser),
        Box::new(sutram_xfs::XfsParser),
        Box::new(sutram_hfs::HfsParser),
        Box::new(sutram_apfs::ApfsParser),
    ]
}

pub fn open_image(path: &str) -> Result<Arc<dyn ByteSource>, String> {
    sutram_io::open_image(path).map_err(|e| format!("open {path}: {e}"))
}

fn maybe_partition(src: Arc<dyn ByteSource>, part: Option<usize>) -> Result<Arc<dyn ByteSource>, String> {
    match part {
        None => Ok(src),
        Some(i) => sutram_io::open_partitions(src)
            .map_err(|e| format!("partition table: {e}"))?
            .into_iter()
            .nth(i)
            .map(|p| sutram_io::into_arc(p.source))
            .ok_or_else(|| format!("no partition #{i}")),
    }
}

/// `(absolute offset, length)` of partition `part` (or the whole image).
pub fn window(image: &str, part: Option<usize>) -> Result<(u64, u64), String> {
    let src = open_image(image)?;
    match part {
        None => Ok((0, src.len())),
        Some(i) => sutram_io::open_partitions(src)
            .map_err(|e| format!("partition table: {e}"))?
            .into_iter()
            .nth(i)
            .map(|p| (p.partition.offset, p.source.len()))
            .ok_or_else(|| format!("no partition #{i}")),
    }
}

fn choose_parser(src: &Arc<dyn ByteSource>) -> Result<Box<dyn FsParser>, String> {
    let mut best: Option<(Box<dyn FsParser>, DetectConfidence)> = None;
    for p in parsers() {
        let c = p.detect(src.as_ref());
        if c > best.as_ref().map(|(_, bc)| *bc).unwrap_or(DetectConfidence::None) {
            best = Some((p, c));
        }
    }
    match best {
        Some((p, c)) if c >= DetectConfidence::Medium => Ok(p),
        _ => Err("no parser recognised the image (use -t to force)".into()),
    }
}

// ---------------------------------------------------------------------------
// parts / android
// ---------------------------------------------------------------------------

/// GET /api/parts -> `{ partitions: Partition[], raw }`.
pub fn parts(image: &str) -> Result<Value, String> {
    let src = open_image(image)?;
    let parts = sutram_io::partitions(src.as_ref()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    let mut out = Vec::new();
    if parts.is_empty() {
        raw.push_str("no partition table found (image may be a bare filesystem)\n");
    }
    for p in parts {
        let kind = p
            .type_guid
            .clone()
            .or_else(|| p.ptype.map(|t| format!("0x{t:02x}")))
            .unwrap_or_else(|| "?".into());
        let table = format!("{:?}", p.table);
        let label = p.label.clone().unwrap_or_default();
        raw.push_str(&format!(
            "#{:<2} {:>12} {:>12} {:<8} {} {}\n",
            p.index, p.offset, p.size, table, kind, label
        ));
        out.push(json!({
            "index": p.index,
            "offset": p.offset,
            "size": p.size,
            "table": table,
            "kind": kind,
            "label": label.trim(),
        }));
    }
    Ok(json!({ "partitions": out, "raw": raw }))
}

/// GET /api/android -> `{ layout: AndroidLayout, raw }`.
pub fn android(image: &str) -> Result<Value, String> {
    let src = open_image(image)?;
    let layout = sutram_part::analyze(src).map_err(|e| e.to_string())?;
    let mut raw = format!("container: {:?}\n", layout.container);
    let crypto: Vec<Value> = layout
        .crypto
        .iter()
        .map(|cf| {
            raw.push_str(&format!("crypto:    {:?} {} — {}\n", cf.kind, cf.partition, cf.note));
            json!({ "kind": format!("{:?}", cf.kind), "partition": cf.partition, "note": cf.note })
        })
        .collect();
    let partitions: Vec<Value> = layout
        .partitions
        .iter()
        .map(|p| {
            let ro = p.attrs.readonly();
            raw.push_str(&format!(
                "{:<20} {:>10} bytes  role={:?} group={} {}\n",
                p.name,
                p.source.len(),
                p.role,
                p.group,
                if ro { "ro" } else { "" }
            ));
            json!({
                "name": p.name,
                "size": p.source.len(),
                "role": format!("{:?}", p.role),
                "group": p.group,
                "readonly": ro,
            })
        })
        .collect();
    for w in &layout.warnings {
        raw.push_str(&format!("warning:   {w}\n"));
    }
    Ok(json!({
        "layout": {
            "container": format!("{:?}", layout.container),
            "crypto": crypto,
            "partitions": partitions,
            "warnings": layout.warnings,
        },
        "raw": raw,
    }))
}

// ---------------------------------------------------------------------------
// remnants (streamed)
// ---------------------------------------------------------------------------

/// Byte source that starts failing reads once cancelled, so long scans
/// (which do not all check a stop flag) unwind promptly.
struct CancelSource {
    inner: Arc<dyn ByteSource>,
    cancel: Cancel,
}

impl ByteSource for CancelSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_set() {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.read_at(offset, buf)
    }
}

/// Longest JSONL line kept in memory. A longer line (a hostile record with a
/// huge name/field) is not parsed: it is reported as a truncated `raw`
/// prefix with its real length, so memory stays bounded.
const MAX_LINE: usize = 4 << 20;
/// Bytes of an over-long line kept in its truncation marker.
const TRUNCATED_PREFIX: usize = 4096;

/// `io::Write` that turns JSONL into one sink message per line.
///
/// Linear in the output size: each written byte is scanned for `\n` exactly
/// once (only the new bytes of every `write` are searched, and the pending
/// buffer is never re-scanned or shifted).
struct LineSink {
    sink: Sink,
    cancel: Cancel,
    /// Current (unterminated) line, at most `MAX_LINE` bytes.
    buf: Vec<u8>,
    /// Real length of the current line, including bytes past `MAX_LINE`.
    line_len: usize,
    lines: u64,
}

impl LineSink {
    fn new(sink: Sink, cancel: Cancel) -> Self {
        Self { sink, cancel, buf: Vec::new(), line_len: 0, lines: 0 }
    }

    fn send(&mut self, v: Value) -> io::Result<()> {
        self.lines += 1;
        if (self.sink)(v) {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "receiver closed"))
        }
    }

    fn emit(&mut self, line: &[u8]) -> io::Result<()> {
        let s = String::from_utf8_lossy(line);
        let s = s.trim();
        if s.is_empty() {
            return Ok(());
        }
        let v = serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({ "raw": s }));
        self.send(v)
    }

    /// Append part of the current line, keeping at most `MAX_LINE` bytes.
    fn push(&mut self, part: &[u8]) {
        self.line_len = self.line_len.saturating_add(part.len());
        let room = MAX_LINE.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&part[..part.len().min(room)]);
    }

    /// The current line is complete: emit it and reset.
    fn finish_line(&mut self) -> io::Result<()> {
        let line = std::mem::take(&mut self.buf);
        let len = std::mem::replace(&mut self.line_len, 0);
        if len > MAX_LINE {
            let prefix = String::from_utf8_lossy(&line[..TRUNCATED_PREFIX.min(line.len())]).into_owned();
            return self.send(json!({
                "raw": prefix,
                "__truncated": true,
                "line_bytes": len,
                "max_line_bytes": MAX_LINE,
            }));
        }
        self.emit(&line)
    }
}

impl Write for LineSink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.cancel.is_set() {
            return Err(io::Error::other("cancelled"));
        }
        let mut rest = b;
        while let Some(i) = rest.iter().position(|&c| c == b'\n') {
            self.push(&rest[..i]);
            self.finish_line()?;
            rest = &rest[i + 1..];
        }
        self.push(rest);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.line_len > 0 {
            self.finish_line()?;
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct RemnantsArgs {
    pub image: String,
    pub partition: Option<usize>,
    pub offset: Option<u64>,
    pub len: Option<u64>,
    pub sector_size: Option<u64>,
    pub rec_size: Option<u64>,
    pub indx_size: Option<u64>,
    #[serde(default)]
    pub aligned_only: bool,
    #[serde(default)]
    pub exclude_live_mft: bool,
    pub stream_id: Option<String>,
}

const CLUSTER_FS: &[&str] = &["fat", "exfat", "btrfs", "f2fs", "hfs", "apfs"];

fn remnants_cluster_fs(src: Arc<dyn ByteSource>, fstype: &str, w: &mut dyn Write) -> Result<String, String> {
    let opts = MountOptions::default();
    let e = |e: sutram_fs::FsError| e.to_string();
    match fstype {
        "fat" => {
            let fs = sutram_fat::FatFs::mount(src, opts).map_err(e)?;
            let s = sutram_fat::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!("{} clusters scanned: {} dirent-set remnants", s.clusters_scanned, s.hits))
        }
        "exfat" => {
            let fs = sutram_exfat::ExFatFs::mount(src, opts).map_err(e)?;
            let s = sutram_exfat::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!(
                "{} clusters scanned: {} entry-set remnants ({} rejected)",
                s.clusters_scanned, s.hits, s.rejected
            ))
        }
        "btrfs" => {
            let fs = sutram_btrfs::BtrfsFs::mount(src, opts).map_err(e)?;
            let s = sutram_btrfs::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!(
                "{:.1} MB scanned: {} tree-block items carved ({} CRC-verified blocks, {} CRC-failed)",
                s.bytes_scanned as f64 / 1e6,
                s.hits,
                s.crc_verified,
                s.crc_failed
            ))
        }
        "f2fs" => {
            let fs = sutram_f2fs::F2fsFs::mount(src, opts).map_err(e)?;
            let s = sutram_f2fs::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!(
                "{} free segments ({} blocks): {} remnants ({} node, {} dentry blocks)",
                s.free_segments, s.blocks_scanned, s.hits, s.node_blocks, s.dentry_blocks
            ))
        }
        "apfs" => {
            let fs = sutram_apfs::ApfsFs::mount(src, opts).map_err(e)?;
            let s = sutram_apfs::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!(
                "{} blocks: {} remnants ({} checksum-valid objects, {} CRC-failed, {} live)",
                s.blocks_scanned, s.hits, s.valid_objects, s.csum_failed, s.live_skipped
            ))
        }
        "hfs" => {
            let fs = sutram_hfs::HfsFs::mount(src, opts).map_err(e)?;
            let s = sutram_hfs::scan_to_jsonl(&fs, w).map_err(e)?;
            Ok(format!(
                "{} items: {} remnants ({} leaf-residue, {} dead-node, {} orphan-extents)",
                s.items,
                s.hits,
                s.leaf_free_space,
                s.dead_node + s.dead_node_free_space,
                s.orphan_extents
            ))
        }
        other => Err(format!("mount-based remnant scan not supported for '{other}'")),
    }
}

fn remnants_inner(a: &RemnantsArgs, sink: &Sink, cancel: &Cancel) -> Result<(), String> {
    let log = |s: String| {
        let _ = sink(json!({ "__log": s }));
    };
    let src = open_image(&a.image)?;
    let src = maybe_partition(src, a.partition)?;
    let src: Arc<dyn ByteSource> = Arc::new(CancelSource {
        inner: src,
        cancel: cancel.clone(),
    });
    let mut w = LineSink::new(Arc::clone(sink), cancel.clone());

    let cluster_fs = if sutram_ntfs::probe_geometry(src.as_ref()).is_none() {
        let p = choose_parser(&src).map_err(|e| format!("remnants: {e}"))?;
        if CLUSTER_FS.contains(&p.name()) {
            Some(p.name().to_string())
        } else {
            return Err(format!(
                "remnants: no NTFS geometry and image detects as '{}' — \
                 mount-based carving is implemented for fat|exfat|btrfs|f2fs|hfs|apfs only",
                p.name()
            ));
        }
    } else {
        None
    };
    if let Some(t) = cluster_fs {
        let summary = remnants_cluster_fs(Arc::clone(&src), &t, &mut w)?;
        w.flush().map_err(|e| e.to_string())?;
        log(format!("-- {t}: {summary}"));
        return Ok(());
    }

    let mut opts = sutram_ntfs::RemnantScanOpts::default();
    match sutram_ntfs::probe_geometry(src.as_ref()) {
        Some((ss, rs, is_)) => {
            opts.sector_size = ss as usize;
            opts.record_size = rs;
            opts.index_size = is_ as usize;
        }
        None => log("warning: no NTFS boot sector at offset 0 — using defaults (sector 512, record 1024, index 4096)".into()),
    }
    if let Some(v) = a.sector_size.filter(|v| *v > 0) {
        opts.sector_size = v as usize;
    }
    if let Some(v) = a.rec_size.filter(|v| *v > 0) {
        opts.record_size = v;
    }
    if let Some(v) = a.indx_size.filter(|v| *v > 0) {
        opts.index_size = v as usize;
    }
    if opts.sector_size > 1 << 20 || opts.record_size > 1 << 20 || opts.index_size > 1 << 20 {
        return Err("sector/record/index size must be <= 1 MiB".into());
    }
    opts.aligned_only = a.aligned_only;

    if a.exclude_live_mft {
        match sutram_ntfs::NtfsFs::mount(Arc::clone(&src), MountOptions::default()) {
            Ok(fs) => {
                let ex = sutram_ntfs::live_mft_extents(&fs);
                log(format!("-- excluding {} live $MFT extent(s)", ex.len()));
                opts.exclude = ex;
            }
            Err(e) => log(format!("warning: mount failed ({e}); scanning everything")),
        }
    }

    let offset = a.offset.unwrap_or(0);
    let end = a
        .len
        .map(|l| offset.saturating_add(l).min(src.len()))
        .unwrap_or_else(|| src.len());
    if offset >= end {
        return Err(format!("--offset {offset:#x} at or beyond image end ({:#x})", src.len()));
    }

    let mut last = offset;
    let mut progress = |pos: u64| {
        if pos - last >= 256 * 1024 * 1024 {
            last = pos;
            log(format!("... {:.2} GB of {:.2} GB", pos as f64 / 1e9, end as f64 / 1e9));
        }
    };
    let stats = sutram_ntfs::scan_to_jsonl(src.as_ref(), offset, end, &opts, Some(&mut progress), &mut w)
        .map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    log(format!(
        "-- scanned {:.2} GB: {} FILE records, {} INDX blocks",
        stats.bytes_scanned as f64 / 1e9,
        stats.file_hits,
        stats.indx_hits
    ));
    Ok(())
}

/// GET /api/remnants: records as entries, progress as `{__log}`, then
/// `{__done, code}` (0 ok, 1 error, 130 cancelled). Does not send `{__end}`.
pub fn remnants(a: &RemnantsArgs, sink: &Sink, cancel: &Cancel) -> i32 {
    let code = match remnants_inner(a, sink, cancel) {
        Ok(()) => 0,
        Err(_) if cancel.is_set() => {
            let _ = sink(json!({ "__log": "-- scan cancelled" }));
            130
        }
        Err(e) => {
            let _ = sink(json!({ "__error": e }));
            1
        }
    };
    let _ = sink(json!({ "__done": true, "code": code }));
    code
}

// ---------------------------------------------------------------------------
// rebuild
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Deserialize)]
pub struct RebuildArgs {
    pub image: String,
    pub partition: Option<usize>,
    pub offset: Option<u64>,
    pub len: Option<u64>,
    pub under: Option<String>,
    #[serde(rename = "remnantsJsonl", alias = "remnants_jsonl")]
    pub remnants_jsonl: Option<String>,
}

/// POST /api/rebuild -> `{ plan: [...], log }` (NTFS only, as in the CLI).
pub fn rebuild(a: &RebuildArgs) -> Result<Value, String> {
    let mut log: Vec<String> = Vec::new();
    let src = open_image(&a.image)?;
    let src = maybe_partition(src, a.partition)?;

    let fs = sutram_ntfs::NtfsFs::mount(Arc::clone(&src), MountOptions::default())
        .map_err(|e| format!("mount: {e}"))?;
    let mut opts = sutram_ntfs::RemnantScanOpts::default();
    if let Some((ss, rs, is_)) = sutram_ntfs::probe_geometry(src.as_ref()) {
        opts.sector_size = ss as usize;
        opts.record_size = rs;
        opts.index_size = is_ as usize;
    }
    opts.exclude = sutram_ntfs::live_mft_extents(&fs);

    let live_map = fs.live_names();
    let mut tree = sutram_ntfs::RemnantTree::new();
    let (mut n_file, mut n_indx) = (0u64, 0u64);
    let mut feed = |r: &sutram_ntfs::Remnant| {
        match r {
            sutram_ntfs::Remnant::File(_) => n_file += 1,
            sutram_ntfs::Remnant::Index(_) => n_indx += 1,
        }
        tree.feed(r, Some(&live_map));
    };

    let jsonl = a.remnants_jsonl.as_deref().filter(|s| !s.trim().is_empty());
    if let Some(j) = jsonl {
        if j.len() > MAX_REMNANTS_JSONL {
            return Err("remnants JSONL too large".into());
        }
        let mut n = 0u64;
        for line in j.lines() {
            if let Some(r) = sutram_ntfs::parse_remnant_line(line) {
                feed(&r);
                n += 1;
            }
        }
        log.push(format!("-- loaded {n} remnant records from the previous scan"));
    }
    if jsonl.is_none() || a.offset.unwrap_or(0) != 0 || a.len.is_some() {
        let offset = a.offset.unwrap_or(0);
        let end = a
            .len
            .map(|l| offset.saturating_add(l).min(src.len()))
            .unwrap_or_else(|| src.len());
        log.push(format!("-- scanning {:.1} GB for remnants...", end.saturating_sub(offset) as f64 / 1e9));
        sutram_ntfs::scan_remnants(src.as_ref(), offset, end, &opts, None, |r| feed(&r))
            .map_err(|e| e.to_string())?;
    }
    tree.normalize();
    let entries = tree.entries();
    let n_dirs = entries.iter().filter(|e| e.is_dir).count();
    log.push(format!(
        "-- tree: {} FILE + {} INDX remnants -> {} entries ({} dirs)",
        n_file,
        n_indx,
        entries.len(),
        n_dirs
    ));

    let under: Vec<&str> = a.under.as_deref().filter(|u| !u.is_empty()).into_iter().collect();
    let fsdyn: &dyn sutram_fs::FileSystem = &fs;
    let mut live = Vec::new();
    for e in fsdyn.walk().flatten() {
        if e.kind != sutram_fs::EntryKind::File {
            continue;
        }
        if !under.is_empty() && !under.iter().any(|u| e.path.starts_with(u)) {
            continue;
        }
        live.push(sutram_ntfs::LiveFile {
            entry_id: e.entry_id,
            path: e.path.clone(),
            name: e.name.clone(),
            size: e.size,
        });
    }
    log.push(format!("-- live candidate files: {}", live.len()));

    let plan = sutram_ntfs::match_live(&entries, &live);
    log.push(format!(
        "-- restore plan: {} files mapped ({} ambiguous)",
        plan.len(),
        plan.iter().filter(|p| p.ambiguous).count()
    ));
    let rows: Vec<Value> = plan
        .iter()
        .map(|p| {
            json!({
                "live": p.live_path,
                "restore": p.restored_path,
                "size": p.size,
                "live_recno": p.live_entry_id,
                "old_recno": p.old_recno,
                "ambiguous": p.ambiguous,
            })
        })
        .collect();
    Ok(json!({ "plan": rows, "log": log.join("\n") }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    fn collecting() -> (LineSink, Arc<Mutex<Vec<Value>>>) {
        let out = Arc::new(Mutex::new(Vec::new()));
        let o = Arc::clone(&out);
        let sink: Sink = Arc::new(move |v| {
            o.lock().unwrap().push(v);
            true
        });
        (LineSink::new(sink, Cancel::default()), out)
    }

    #[test]
    fn line_sink_splits_across_writes() {
        let (mut w, out) = collecting();
        let data = b"{\"a\":1}\n\n{\"b\":\"x\\ny\"}\nnot json\n{\"c\":3}";
        for b in data.iter() {
            w.write_all(std::slice::from_ref(b)).unwrap();
        }
        w.flush().unwrap();
        let out = out.lock().unwrap();
        assert_eq!(
            *out,
            vec![json!({"a": 1}), json!({"b": "x\ny"}), json!({"raw": "not json"}), json!({"c": 3})]
        );
        assert_eq!(w.lines, 4);
    }

    #[test]
    fn line_sink_long_line_linear() {
        let (mut w, out) = collecting();
        let total = 64usize << 20;
        let chunk = vec![b'x'; 8192];
        let t0 = Instant::now();
        let mut written = 0;
        while written < total {
            w.write_all(&chunk).unwrap();
            written += chunk.len();
        }
        w.write_all(b"\n{\"ok\":true}\n").unwrap();
        w.flush().unwrap();
        let took = t0.elapsed();
        // Release builds take milliseconds; the bound leaves room for an
        // unoptimised test build while still failing a quadratic sink.
        assert!(took < Duration::from_secs(2), "64 MiB line took {took:?}");
        let out = out.lock().unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["__truncated"], json!(true));
        assert_eq!(out[0]["line_bytes"], json!(total));
        assert_eq!(out[0]["raw"].as_str().unwrap().len(), TRUNCATED_PREFIX);
        assert_eq!(out[1], json!({"ok": true}));
        assert!(w.buf.capacity() <= MAX_LINE * 2);
    }

    #[test]
    fn line_sink_single_huge_write() {
        let (mut w, out) = collecting();
        let mut data = Vec::new();
        for i in 0..200_000 {
            data.extend_from_slice(format!("{{\"i\":{i}}}\n").as_bytes());
        }
        let t0 = Instant::now();
        w.write_all(&data).unwrap();
        w.flush().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(out.lock().unwrap().len(), 200_000);
    }
}
