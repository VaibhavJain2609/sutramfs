//! Time parser workloads and report I/O counters as one BENCH_RESULT JSON object.
//!
//! bench_driver <image> [--mode ls|hash|read|carve|stream] [-p N] [-t FS]
//!                      [--threads N] [--deleted]
//!
//! Listing uses the CLI's tree formatter and hashing uses SHA-256 on live
//! regular files. Both dispatch bounded batches to workers after the serial
//! filesystem walk yields entries.
#![forbid(unsafe_code)]

#[path = "../src/out.rs"]
mod out;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use sutram_analyze::hash::Sha256;
use sutram_fs::{DetectConfidence, EntryKind, FileSystem, FsEntry, FsParser, MountOptions};
use sutram_io::ByteSource;

struct CountingSource {
    inner: Arc<dyn ByteSource>,
    bytes: AtomicU64,
    calls: AtomicU64,
}

impl CountingSource {
    fn new(inner: Arc<dyn ByteSource>) -> Self {
        Self {
            inner,
            bytes: AtomicU64::new(0),
            calls: AtomicU64::new(0),
        }
    }
}

impl ByteSource for CountingSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn supports_read_ahead(&self) -> bool {
        self.inner.supports_read_ahead()
    }

    fn supports_read_at_coalescing(&self) -> bool {
        self.inner.supports_read_at_coalescing()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.calls.fetch_add(1, Relaxed);
        let limit = self.len().saturating_sub(offset).min(buf.len() as u64) as usize;
        if limit == 0 {
            return Ok(0);
        }
        let n = self.inner.read_at(offset, &mut buf[..limit])?;
        if n > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read exceeds source bounds",
            ));
        }
        self.bytes.fetch_add(n as u64, Relaxed);
        Ok(n)
    }
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    List,
    Hash,
    Read,
    Carve,
    Stream,
}

impl Mode {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "ls" => Ok(Self::List),
            "hash" => Ok(Self::Hash),
            "read" => Ok(Self::Read),
            "carve" => Ok(Self::Carve),
            "stream" => Ok(Self::Stream),
            _ => Err(format!("unknown --mode {value}")),
        }
    }
}

struct Options {
    image: String,
    mode: Mode,
    part: Option<usize>,
    fstype: Option<String>,
    threads: usize,
    deleted: bool,
}

impl Options {
    fn parse() -> Result<Self, String> {
        let mut args = std::env::args().skip(1);
        let mut image = None;
        let mut options = Self {
            image: String::new(),
            mode: Mode::List,
            part: None,
            fstype: None,
            threads: 1,
            deleted: false,
        };
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} requires a value"));
            match arg.as_str() {
                "--mode" => options.mode = Mode::parse(&value()?)?,
                "-p" => options.part = Some(value()?.parse().map_err(|_| "invalid partition")?),
                "-t" => options.fstype = Some(value()?),
                "--threads" => {
                    options.threads = value()?.parse().map_err(|_| "invalid thread count")?;
                }
                "--deleted" => options.deleted = true,
                _ if !arg.starts_with('-') && image.is_none() => image = Some(arg),
                _ => return Err(format!("unexpected argument {arg}")),
            }
        }
        options.image = image.ok_or("missing image")?;
        if !(1..=64).contains(&options.threads) {
            return Err("--threads must be between 1 and 64".into());
        }
        if matches!(options.mode, Mode::Carve | Mode::Stream) && options.threads != 1 {
            return Err("carve and stream use one worker".into());
        }
        Ok(options)
    }
}

#[derive(Default)]
struct Work {
    entries: u64,
    files: u64,
    processed: u64,
    data_bytes: u64,
    checksum: u64,
    first: Option<Duration>,
}

impl Work {
    fn completed(&mut self, start: Instant, digest: u64) {
        self.first.get_or_insert_with(|| start.elapsed());
        self.processed += 1;
        self.checksum = self.checksum.wrapping_add(digest);
    }

    fn combine(&mut self, other: Self) {
        self.entries += other.entries;
        self.files += other.files;
        self.processed += other.processed;
        self.data_bytes += other.data_bytes;
        self.checksum = self.checksum.wrapping_add(other.checksum);
        if let Some(first) = other.first {
            self.first = Some(self.first.map_or(first, |previous| first.min(previous)));
        }
    }
}

/// Read exactly the advertised workload. A short file or trailing data must
/// not look faster (or produce a different scope) in a benchmark sample.
fn read_payload(
    mut reader: impl Read,
    expected: u64,
    buffer: &mut [u8],
    mut consume: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut remaining = expected;
    while remaining > 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        let n = read_retry(&mut reader, &mut buffer[..limit])?;
        if n == 0 || n > limit {
            return Err(io::Error::new(
                if n == 0 {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::InvalidData
                },
                format!("invalid read of {n} bytes with {remaining} of {expected} bytes remaining"),
            ));
        }
        consume(&buffer[..n]);
        remaining -= n as u64;
    }
    if read_retry(&mut reader, &mut [0])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("stream exceeds advertised size {expected}"),
        ));
    }
    Ok(())
}

fn read_retry(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn process_entries(
    fs: &dyn FileSystem,
    options: &Options,
    start: Instant,
    batches: &Mutex<mpsc::Receiver<Vec<FsEntry>>>,
) -> Result<Work, String> {
    let mut work = Work::default();
    let mut buffer = vec![0; 128 * 1024];
    let mut listing = Vec::new();
    loop {
        let batch = batches.lock().map_err(|_| "entry channel poisoned")?.recv();
        let Ok(entries) = batch else { return Ok(work) };
        for entry in entries {
            let mut key = DefaultHasher::new();
            let is_file = entry.kind == EntryKind::File;
            work.entries += 1;
            work.files += u64::from(is_file);
            if options.mode == Mode::List {
                listing.clear();
                out::emit(&mut listing, &entry, "tree").map_err(|error| error.to_string())?;
                listing.hash(&mut key);
            } else if is_file && (options.deleted || !entry.is_deleted()) {
                let reader = fs
                    .read_file(&entry)
                    .map_err(|error| format!("{}: {error}", entry.path))?;
                let mut hash = Sha256::new();
                read_payload(reader, entry.size, &mut buffer, |chunk| {
                    if options.mode == Mode::Hash {
                        hash.update(chunk);
                    }
                })
                .map_err(|error| format!("{}: {error}", entry.path))?;
                work.data_bytes += entry.size;
                (entry.path, entry.entry_id, entry.size).hash(&mut key);
                if options.mode == Mode::Hash {
                    hash.finalize().hash(&mut key);
                }
            } else {
                continue;
            }
            work.completed(start, key.finish());
        }
    }
}

fn send_entries(fs: &dyn FileSystem, sender: mpsc::SyncSender<Vec<FsEntry>>) -> Result<(), String> {
    const BATCH_SIZE: usize = 64;
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    for entry in fs.walk() {
        batch.push(entry.map_err(|error| format!("walk: {error}"))?);
        if batch.len() == BATCH_SIZE {
            sender.send(batch).map_err(|_| "workers stopped")?;
            batch = Vec::with_capacity(BATCH_SIZE);
        }
    }
    if !batch.is_empty() {
        sender.send(batch).map_err(|_| "workers stopped")?;
    }
    Ok(())
}

fn walk(fs: &dyn FileSystem, options: &Options, start: Instant) -> Result<Work, String> {
    std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(options.threads * 2);
        // Keep the receiver alive only as long as there are consumers so a
        // producer blocked on a full queue wakes if every consumer fails.
        let batches = Arc::new(Mutex::new(receiver));
        let workers: Vec<_> = (0..options.threads)
            .map(|_| {
                let batches = Arc::clone(&batches);
                scope.spawn(move || process_entries(fs, options, start, &batches))
            })
            .collect();
        drop(batches);
        let sent = send_entries(fs, sender);
        let mut work = Work::default();
        for worker in workers {
            work.combine(worker.join().map_err(|_| "worker panicked")??);
        }
        sent?;
        Ok(work)
    })
}

// Each corpus digest identifies exactly one regular file. Do not discover
// siblings: an E01 next to differently named or unverified files must still
// measure only the bytes in its manifest entry.
fn open_single_image(path: &str) -> Result<Arc<dyn ByteSource>, String> {
    use sutram_io::{ewf::EwfSource, qcow2::Qcow2Source, vhd::VhdSource, FileSource};

    let open_error = |error: io::Error| format!("open: {error}");
    if !std::fs::metadata(path).map_err(open_error)?.is_file() {
        return Err("expected a regular image file".into());
    }
    let file = std::fs::File::open(path).map_err(open_error)?;
    if !file.metadata().map_err(open_error)?.is_file() {
        return Err("expected a regular image file".into());
    }
    let source: Arc<dyn ByteSource> = Arc::new(FileSource::new(file).map_err(open_error)?);
    let format_error = |error: sutram_io::Error| format!("open: {error}");
    if EwfSource::is_ewf(source.as_ref()) {
        return Ok(Arc::new(
            EwfSource::open(vec![source]).map_err(format_error)?,
        ));
    }
    if let Some(message) = sutram_io::image::unsupported_container(source.as_ref()) {
        return Err(message.into());
    }
    if VhdSource::is_vhdx(source.as_ref()) || VhdSource::is_vhd(source.as_ref()) {
        return Ok(Arc::new(VhdSource::open(source).map_err(format_error)?));
    }
    if Qcow2Source::is_qcow2(source.as_ref()) {
        return Ok(Arc::new(Qcow2Source::open(source).map_err(format_error)?));
    }
    if sutram_io::detect_split(path) {
        return Err("split raw images are not supported by this single-file driver".into());
    }
    Ok(source)
}

fn run(options: Options) -> Result<(), String> {
    let start = Instant::now();
    let raw = open_single_image(&options.image)?;
    let counts = Arc::new(CountingSource::new(raw));
    let source: Arc<dyn ByteSource> = match options.part {
        None => counts.clone(),
        Some(part) => sutram_io::open_partitions(counts.clone())
            .map_err(|error| format!("partitions: {error}"))?
            .into_iter()
            .nth(part)
            .map(|p| sutram_io::into_arc(p.source))
            .ok_or("no such partition")?,
    };

    let work = if options.mode == Mode::Stream {
        let mut buffer = vec![0; 256 * 1024];
        let mut work = Work::default();
        read_payload(source.reader_at(0), source.len(), &mut buffer, |chunk| {
            work.first.get_or_insert_with(|| start.elapsed());
            work.data_bytes += chunk.len() as u64;
        })
        .map_err(|error| error.to_string())?;
        work
    } else {
        let parser = match options.fstype.as_deref() {
            Some(name) => parsers().into_iter().find(|parser| parser.name() == name),
            None => parsers()
                .into_iter()
                .map(|parser| (parser.detect(source.as_ref()), parser))
                .reduce(|best, candidate| {
                    if candidate.0 > best.0 {
                        candidate
                    } else {
                        best
                    }
                })
                .filter(|(confidence, _)| *confidence >= DetectConfidence::Medium)
                .map(|(_, parser)| parser),
        }
        .ok_or("no matching filesystem parser")?;
        let length = source.len();
        let fs = parser
            .mount_with(source, &MountOptions::strict())
            .map_err(|error| format!("mount: {error}"))?;
        if options.mode == Mode::Carve {
            let mut work = Work::default();
            for hit in fs
                .carve_region(0, length, 512)
                .map_err(|error| error.to_string())?
            {
                let hit = hit.map_err(|error| error.to_string())?;
                let mut key = DefaultHasher::new();
                (
                    hit.offset,
                    hit.len,
                    hit.exact,
                    format!("{:?}", hit.kind),
                    hit.header,
                )
                    .hash(&mut key);
                work.completed(start, key.finish());
            }
            work
        } else {
            walk(fs.as_ref(), &options, start)?
        }
    };

    let elapsed = start.elapsed().as_secs_f64();
    let bytes_read = counts.bytes.load(Relaxed);
    let first = work.first.map_or_else(
        || "null".into(),
        |time| format!("{:.9}", time.as_secs_f64()),
    );
    let files_done = match options.mode {
        Mode::List => work.files,
        Mode::Hash | Mode::Read => work.processed,
        Mode::Carve | Mode::Stream => 0,
    };
    println!(
        concat!(
            "BENCH_RESULT {{\"entries\":{},\"files\":{},\"processed\":{},\"data_bytes\":{},",
            "\"checksum\":\"{:016x}\",\"bytes_read\":{},\"read_calls\":{},\"files_per_s\":{:.6},",
            "\"mb_per_s\":{:.6},\"time_to_first_result\":{}}}"
        ),
        work.entries,
        work.files,
        work.processed,
        work.data_bytes,
        work.checksum,
        bytes_read,
        counts.calls.load(Relaxed),
        files_done as f64 / elapsed,
        bytes_read as f64 / 1e6 / elapsed,
        first,
    );
    Ok(())
}

fn main() {
    if let Err(error) = Options::parse().and_then(run) {
        eprintln!("bench_driver: {error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct KnownSource;

    impl ByteSource for KnownSource {
        fn len(&self) -> u64 {
            4
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if offset == 3 {
                return Err(io::Error::other("unreadable byte"));
            }
            let bytes = b"test";
            let available = &bytes[offset.min(self.len()) as usize..];
            let count = available.len().min(buf.len());
            buf[..count].copy_from_slice(&available[..count]);
            Ok(count)
        }
    }

    #[test]
    fn rejects_short_and_overlong_payloads() {
        let mut buffer = [0; 3];
        assert_eq!(
            read_payload(&b"abc"[..], 4, &mut buffer, |_| {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            read_payload(&b"abc"[..], 2, &mut buffer, |_| {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_payload(&b"a"[..], 0, &mut buffer, |_| {})
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut data = Vec::new();
        read_payload(&b"test"[..], 4, &mut buffer, |chunk| {
            data.extend_from_slice(chunk)
        })
        .unwrap();
        assert_eq!(data, b"test");
    }

    struct StrictSource;
    impl ByteSource for StrictSource {
        fn len(&self) -> u64 {
            4
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            assert!(offset + buf.len() as u64 <= self.len());
            buf.fill(1);
            Ok(buf.len())
        }
    }

    #[test]
    fn counting_source_never_forwards_reads_beyond_end() {
        let source = CountingSource::new(Arc::new(StrictSource));
        let mut buffer = [0; 3];
        assert_eq!(source.read_at(2, &mut buffer).unwrap(), 2);
        assert_eq!(buffer, [1, 1, 0]);
        assert_eq!(source.read_at(u64::MAX, &mut buffer).unwrap(), 0);
        assert_eq!(source.bytes.load(Relaxed), 2);
        assert_eq!(source.calls.load(Relaxed), 2);
    }

    #[test]
    fn counts_successful_bytes_and_all_calls() {
        let source = CountingSource::new(Arc::new(KnownSource));
        let mut buf = [0; 3];
        source.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"tes");
        assert_eq!(source.read_at(2, &mut buf).unwrap(), 2);
        assert_eq!(&buf[..2], b"st");
        assert_eq!(source.read_at(4, &mut buf).unwrap(), 0);
        assert!(source.read_at(3, &mut buf).is_err());
        assert_eq!(source.bytes.load(Relaxed), 5);
        assert_eq!(source.calls.load(Relaxed), 4);
    }
}
