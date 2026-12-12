use crate::*;
use std::sync::Arc;

#[test]
fn confidence_ordering() {
    assert!(DetectConfidence::Certain > DetectConfidence::High);
    assert!(DetectConfidence::Medium > DetectConfidence::Low);
    assert!(DetectConfidence::Low > DetectConfidence::None);
}

#[test]
fn error_display_carries_offset() {
    let e = FsError::corrupt(0x200, "bad magic");
    assert!(e.to_string().contains("0x200"));
    let e = FsError::truncated(0x10, 512, 100);
    assert!(e.to_string().contains("0x10"));
}

#[test]
fn error_variants_display_and_convert() {
    assert!(FsError::unsupported("crypto").to_string().contains("crypto"));
    assert!(FsError::NotFound { path: "/x".into() }
        .to_string()
        .contains("/x"));
    assert!(FsError::InvalidInput { msg: "align".into() }
        .to_string()
        .contains("align"));
    let io = FsError::Io(std::io::Error::other("disk"));
    assert!(io.to_string().contains("i/o error"));
    assert!(std::error::Error::source(&io).is_some());
    assert!(std::error::Error::source(&FsError::NotFound { path: "x".into() }).is_none());
    // sutram_io::Error → FsError mappings
    let t: FsError = sutram_io::Error::Truncated {
        offset: 8,
        requested: 16,
        available: 4,
    }
    .into();
    assert!(matches!(
        t,
        FsError::Truncated {
            offset: 8,
            needed: 16,
            available: 4
        }
    ));
    let u: FsError = sutram_io::Error::unsupported("ewf").into();
    assert!(matches!(u, FsError::Unsupported { .. }));
    let i: FsError = sutram_io::Error::Io(std::io::Error::other("io")).into();
    assert!(matches!(i, FsError::Io(_)));
}

#[test]
fn io_error_conversion() {
    let io_err = std::io::Error::other("x");
    let e: FsError = io_err.into();
    assert!(matches!(e, FsError::Io(_)));
    let sutram_err = sutram_io::Error::corrupt(0x40, "boom");
    let e: FsError = sutram_err.into();
    assert!(matches!(e, FsError::Corrupt { offset: 0x40, .. }));
}

#[test]
fn unix_nanos_known_dates() {
    // 1970-01-01T00:00:00Z == 0
    assert_eq!(util::unix_nanos(1970, 1, 1, 0, 0, 0, 0), Some(0));
    // 2000-01-01 == 946684800 s
    assert_eq!(
        util::unix_nanos(2000, 1, 1, 0, 0, 0, 0),
        Some(946_684_800_000_000_000)
    );
    // invalid month → None, never panic
    assert_eq!(util::unix_nanos(2000, 13, 1, 0, 0, 0, 0), None);
    assert_eq!(util::unix_nanos(2000, 1, 1, 25, 0, 0, 0), None);
    // impossible calendar dates → None (not a silent roll into next month)
    assert_eq!(util::unix_nanos(2001, 2, 29, 0, 0, 0, 0), None); // common year
    assert!(util::unix_nanos(2000, 2, 29, 0, 0, 0, 0).is_some()); // leap year
    assert_eq!(util::unix_nanos(1900, 2, 29, 0, 0, 0, 0), None); // %100 non-leap
    assert!(util::unix_nanos(2000, 4, 30, 0, 0, 0, 0).is_some());
    assert_eq!(util::unix_nanos(2000, 4, 31, 0, 0, 0, 0), None);
    // pre-epoch times work (FAT can't store them, but NTFS-era reuse can)
    assert!(util::unix_nanos(1969, 12, 31, 23, 59, 59, 0) == Some(-1_000_000_000));
}

#[test]
fn recovery_state_display() {
    assert_eq!(RecoveryState::Intact.to_string(), "intact");
    assert_eq!(RecoveryState::Unrecoverable.to_string(), "unrecoverable");
    assert_eq!(RecoveryState::Unknown.to_string(), "unknown");
    let p = RecoveryState::PartiallyOverwritten {
        recovered_bytes: 10,
        total_bytes: 100,
    };
    assert!(p.to_string().contains("10/100"));
}

#[test]
fn mount_options_presets() {
    let d = MountOptions::default();
    assert!(!d.strict && d.check_magic && d.include_orphans);
    let s = MountOptions::strict();
    assert!(s.strict && s.check_magic && s.include_orphans);
}

#[test]
fn paths_and_sanitise() {
    assert_eq!(util::join_path("/", "a"), "/a");
    assert_eq!(util::join_path("/a/b", "c"), "/a/b/c");
    assert_eq!(util::sanitize_name("a/b\\c\0d"), "a_b_c_d");
    assert_eq!(util::orphan_path(0x2a), "/$ORPHANED/0x2a");
}

// A trivial in-memory filesystem proves the trait surface is object-safe
// and that default methods (deleted_entries, carve_region) work.
struct TinyFs {
    src: Arc<dyn ByteSource>,
}

struct TinyParser;
impl FsParser for TinyParser {
    fn name(&self) -> &'static str {
        "tiny"
    }
    fn detect(&self, src: &dyn ByteSource) -> DetectConfidence {
        if src.len() >= 4 && src.read_slice(0, 4).unwrap_or_default() == b"TINY" {
            DetectConfidence::Certain
        } else {
            DetectConfidence::None
        }
    }
    fn mount_with(
        &self,
        src: Arc<dyn ByteSource>,
        _o: &MountOptions,
    ) -> Result<Box<dyn FileSystem>> {
        Ok(Box::new(TinyFs { src }))
    }
}

impl FileSystem for TinyFs {
    fn info(&self) -> FsInfo {
        FsInfo {
            fs_type: "tiny".into(),
            ..Default::default()
        }
    }
    fn source(&self) -> Arc<dyn ByteSource> {
        self.src.clone()
    }
    fn walk(&self) -> Box<dyn Iterator<Item = Result<FsEntry>> + Send + '_> {
        let mut meta = std::collections::HashMap::new();
        meta.insert("k".into(), "v".into());
        let live = FsEntry {
            path: "/a.png".into(),
            name: "a.png".into(),
            entry_id: 1,
            kind: EntryKind::File,
            size: 4,
            disk_offset: 0,
            allocated_ranges: vec![(0, 4)],
            timestamps: Timestamps::default(),
            status: FsEntryStatus::Live,
            meta,
            magic: None,
        };
        let mut gone = live.clone();
        gone.path = "/gone".into();
        gone.name = "gone".into();
        gone.status = FsEntryStatus::Deleted {
            recovery: RecoveryState::PartiallyOverwritten {
                recovered_bytes: 2,
                total_bytes: 4,
            },
        };
        Box::new(vec![Ok(live), Ok(gone)].into_iter())
    }
    fn read_file(&self, entry: &FsEntry) -> Result<Box<dyn std::io::Read + Send>> {
        let data = self
            .src
            .read_slice(entry.allocated_ranges[0].0, entry.size as usize)
            .map_err(FsError::Io)?;
        Ok(Box::new(std::io::Cursor::new(data)))
    }
}

#[test]
fn trait_surface_object_safe_and_works() {
    let mut img = vec![0u8; 64];
    img[..4].copy_from_slice(b"TINY");
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let parser = TinyParser;
    assert_eq!(parser.detect(src.as_ref()), DetectConfidence::Certain);
    let fs = parser.mount(src).unwrap();
    let entries: Vec<_> = fs.walk().collect::<Result<Vec<_>>>().unwrap();
    assert_eq!(entries.len(), 2);
    let deleted: Vec<_> = fs.deleted_entries().collect::<Result<Vec<_>>>().unwrap();
    assert_eq!(deleted.len(), 1);
    assert!(deleted[0].is_deleted());
    // default carve_region: a PNG header at offset 8 is found
    let img2 = {
        let mut v = vec![0u8; 8192];
        v[..4].copy_from_slice(b"TINY");
        v[8..16].copy_from_slice(b"\x89PNG\x0D\x0A\x1A\x0A");
        v
    };
    let fs2 = TinyParser
        .mount(Arc::new(img2) as Arc<dyn ByteSource>)
        .unwrap();
    let hits: Vec<_> = fs2
        .carve_region(0, 8192, 8)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert!(hits.iter().any(|h| h.kind == MagicType::Png && h.offset == 8));
    // align == 0 is a caller error, not a panic
    assert!(matches!(
        fs2.carve_region(0, 64, 0),
        Err(FsError::InvalidInput { .. })
    ));
    // region outside the source yields no hits, no panic
    assert_eq!(fs2.carve_region(9000, 4096, 8).unwrap().count(), 0);
    let fs3 = &fs2;
    // read_file_at skips into the file's data
    let live = entries[0].clone();
    let mut buf = [0u8; 2];
    let n = fs3.read_file_at(&live, 2, &mut buf).unwrap();
    assert_eq!(n, 2);
    assert_eq!(&buf, b"NY");
    // past EOF → 0 bytes
    let n = fs3.read_file_at(&live, 4096, &mut buf).unwrap();
    assert_eq!(n, 0);
}

#[test]
fn default_trait_methods_are_empty() {
    // journal_entries / unallocated_ranges default to "nothing to report".
    let src: Arc<dyn ByteSource> = Arc::new(vec![0u8; 16]);
    let fs = TinyParser.mount(src).unwrap();
    assert_eq!(fs.journal_entries().count(), 0);
    assert!(fs.unallocated_ranges().is_empty());
}

// A filesystem whose walk is one corruption record: `deleted_entries` must
// surface walk errors, not swallow them.
struct FailFs;

impl FileSystem for FailFs {
    fn info(&self) -> FsInfo {
        FsInfo::default()
    }
    fn source(&self) -> Arc<dyn ByteSource> {
        Arc::new(Vec::new())
    }
    fn walk(&self) -> Box<dyn Iterator<Item = Result<FsEntry>> + Send + '_> {
        Box::new(vec![Err(FsError::corrupt(0x40, "bad dirent"))].into_iter())
    }
    fn read_file(&self, _e: &FsEntry) -> Result<Box<dyn std::io::Read + Send>> {
        Err(FsError::NotFound { path: "n/a".into() })
    }
}

#[test]
fn deleted_entries_passes_error_items_through() {
    let items: Vec<_> = FailFs.deleted_entries().collect();
    assert_eq!(items.len(), 1);
    assert!(matches!(
        &items[0],
        Err(FsError::Corrupt { offset: 0x40, .. })
    ));
}

// A source that fails every read exercises CarveIter's `Err` item path.
struct BadSrc;

impl ByteSource for BadSrc {
    fn len(&self) -> u64 {
        8192
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("device gone"))
    }
}

#[test]
fn carve_region_yields_io_error_items() {
    let fs = TinyFs {
        src: Arc::new(BadSrc) as Arc<dyn ByteSource>,
    };
    let items: Vec<_> = fs.carve_region(0, 64, 8).unwrap().collect();
    assert_eq!(items.len(), 8); // one Err per probe offset, no panic
    assert!(items.iter().all(|i| matches!(i, Err(FsError::Io(_)))));
}

// ---------------------------------------------------------------------------
// bounded carving
// ---------------------------------------------------------------------------

/// Assemble a real 45-byte PNG: signature + IHDR + IEND.
fn test_png() -> Vec<u8> {
    let mut p = b"\x89PNG\x0D\x0A\x1A\x0A".to_vec();
    // IHDR: len 13, type, 13 data bytes, crc
    p.extend_from_slice(&13u32.to_be_bytes());
    p.extend_from_slice(b"IHDR");
    p.extend_from_slice(&[0u8; 13]);
    p.extend_from_slice(&[0u8; 4]);
    // IEND: len 0, type, crc
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(b"IEND");
    p.extend_from_slice(&[0u8; 4]);
    p
}

#[test]
fn carve_bounds_png_extent_exactly() {
    let png = test_png();
    let mut img = vec![0u8; 8192];
    img[512..512 + png.len()].copy_from_slice(&png);
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = TinyFs { src };
    let hits: Vec<_> = fs
        .carve_region(0, 8192, 512)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(hits.len(), 1);
    let h = &hits[0];
    assert_eq!(h.kind, MagicType::Png);
    assert_eq!(h.offset, 512);
    assert!(h.exact);
    // signature + IHDR(25) + IEND(12)
    assert_eq!(h.len as usize, png.len());
}

#[test]
fn carve_bounds_jpeg_by_footer() {
    let mut img = vec![0u8; 8192];
    // JPEG: SOI + APP0-ish data + EOI at 1024..1026
    img[1024] = 0xFF;
    img[1025] = 0xD8;
    img[1026] = 0xFF;
    img[1027] = 0xE0;
    img[2000] = 0xAA;
    img[3000] = 0xFF;
    img[3001] = 0xD9;
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = TinyFs { src };
    let hits: Vec<_> = fs
        .carve_region(0, 8192, 512)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let jpg = hits.iter().find(|h| h.kind == MagicType::Jpeg).unwrap();
    assert_eq!(jpg.offset, 1024);
    assert_eq!(jpg.len, 3002 - 1024);
    assert!(jpg.exact);
}

#[test]
fn carve_to_next_signature_when_unbounded() {
    // Two objects with ToNextHit bounds (e.g. zlib streams) carved
    // back-to-back: the second's header ends the first's extent.
    let mut img = vec![0u8; 8192];
    img[512..514].copy_from_slice(b"\x78\x9C");
    img[1024..1026].copy_from_slice(b"\x78\x01");
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = TinyFs { src };
    let hits: Vec<_> = fs
        .carve_region(0, 8192, 512)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].kind, MagicType::Zlib);
    assert_eq!(hits[0].offset, 512);
    assert_eq!(hits[0].len, 512); // next hit at 1024 bounds it
    assert!(!hits[0].exact);
    assert_eq!(hits[1].offset, 1024);
}

#[test]
fn carve_zip_eocd_extents() {
    let mut img = vec![0u8; 8192];
    // fake zip: LFH + data + EOCD record (22 bytes, comment_len 0)
    img[512..516].copy_from_slice(b"PK\x03\x04");
    let eocd = 1024usize;
    img[eocd..eocd + 4].copy_from_slice(b"PK\x05\x06");
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = TinyFs { src };
    let hits: Vec<_> = fs
        .carve_region(0, 8192, 512)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    // one Zip hit at 512, extent through EOCD end; the EOCD record's own
    // signature is inside the carved span and must not double-report.
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, MagicType::Zip);
    assert_eq!(hits[0].offset, 512);
    assert_eq!(hits[0].len as usize, eocd + 22 - 512);
    assert!(hits[0].exact);
}

#[test]
fn carve_exact_flag_distinguishes_capped() {
    // A PDF header with no %%EOF inside the region → capped, not exact.
    let mut img = vec![0u8; 4096];
    img[512..517].copy_from_slice(b"%PDF-");
    let src: Arc<dyn ByteSource> = Arc::new(img);
    let fs = TinyFs { src };
    let hits: Vec<_> = fs
        .carve_region(0, 4096, 512)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].kind, MagicType::Pdf);
    assert!(!hits[0].exact);
}

#[test]
fn unix_nanos_rejects_invalid_and_absurd_fields() {
    assert_eq!(util::unix_nanos(2000, 0, 1, 0, 0, 0, 0), None); // month 0
    assert_eq!(util::unix_nanos(2000, -3, 1, 0, 0, 0, 0), None); // month < 0
    assert_eq!(util::unix_nanos(2000, 1, 0, 0, 0, 0, 0), None); // day 0
    assert_eq!(util::unix_nanos(2000, 1, 32, 0, 0, 0, 0), None); // day 32
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, -1, 0, 0), None); // min < 0
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, 60, 0, 0), None); // min 60
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, 0, -1, 0), None); // sec < 0
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, 0, 60, 0), None); // sec 60
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, 0, 0, -1), None); // nanos < 0
    assert_eq!(util::unix_nanos(2000, 1, 1, 0, 0, 0, 1_000_000_000), None);
    // Absurd years return None instead of overflowing (hostile fields).
    assert_eq!(util::unix_nanos(i64::MAX / 2, 1, 1, 0, 0, 0, 0), None);
    assert_eq!(util::unix_nanos(i64::MIN / 2, 1, 1, 0, 0, 0, 0), None);
    assert_eq!(util::unix_nanos(i64::MIN, 1, 1, 0, 0, 0, 0), None);
    // End-of-day stays in the same day; century leap-year rules.
    assert_eq!(
        util::unix_nanos(1970, 1, 1, 23, 59, 59, 999_999_999),
        Some(86_399_999_999_999)
    );
    assert_eq!(util::unix_nanos(2100, 2, 29, 0, 0, 0, 0), None); // %100 non-leap
    // (the %400 leap rule is exercised by year 2000 in unix_nanos_known_dates)
    // Dates outside ~1678..2262 overflow i64 nanoseconds → None, not a panic.
    assert_eq!(util::unix_nanos(2400, 1, 1, 0, 0, 0, 0), None);
    assert_eq!(util::unix_nanos(1600, 1, 1, 0, 0, 0, 0), None);
}

#[test]
fn util_edge_cases() {
    assert_eq!(util::join_path("", "x"), "/x");
    assert_eq!(util::sanitize_name(""), "");
    assert_eq!(util::sanitize_name("a\nb\tc\u{7f}"), "a_b_c_");
    assert_eq!(util::sanitize_name("plain"), "plain");
    assert_eq!(util::orphan_path(0), "/$ORPHANED/0x0");
    assert_eq!(util::orphan_path(u64::MAX), "/$ORPHANED/0xffffffffffffffff");
}

#[test]
fn fstimestamp_value_is_optional_never_fabricated() {
    use std::time::Duration;
    let unset = FsTimestamp {
        value: None,
        raw_value: 0,
        raw_encoding: "fat-dos-datetime",
        granularity: Duration::from_secs(2),
    };
    assert!(unset.value.is_none());
    assert_eq!(unset.granularity, Duration::from_secs(2));
    let set = FsTimestamp {
        value: util::unix_nanos(2020, 1, 1, 0, 0, 0, 0),
        raw_value: 0x9C21,
        raw_encoding: "fat-dos-datetime",
        granularity: Duration::from_secs(2),
    };
    assert_eq!(set.value, Some(1_577_836_800_000_000_000)); // 2020-01-01 UTC
}

/// Wraps a buffer, failing any read that overlaps `[bad_lo, bad_hi)`.
struct WindowFailSrc {
    data: Vec<u8>,
    bad_lo: u64,
    bad_hi: u64,
}

impl ByteSource for WindowFailSrc {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = offset + buf.len() as u64;
        if offset < self.bad_hi && end > self.bad_lo {
            return Err(std::io::Error::other("bad sector"));
        }
        self.data.read_at(offset, buf)
    }
}

#[test]
fn carve_skips_bad_window() {
    let png = test_png();
    let mut data = vec![0u8; 12288];
    data[..png.len()].copy_from_slice(&png);
    data[8192..8192 + png.len()].copy_from_slice(&png);
    let fs = TinyFs {
        src: Arc::new(WindowFailSrc {
            data,
            bad_lo: 4096,
            bad_hi: 8192,
        }) as Arc<dyn ByteSource>,
    };
    let items: Vec<_> = fs.carve_region(0, 12288, 512).unwrap().collect();
    let offs: Vec<u64> = items
        .iter()
        .filter_map(|i| i.as_ref().ok().map(|h| h.offset))
        .collect();
    assert_eq!(offs, vec![0, 8192]);
    assert!(items.iter().any(|i| i.is_err()));
}

mod carve_probe_tests {
    use super::*;
    use std::{io, ops::Range, sync::Mutex};

    const HEADER: usize = 40 * 1024;
    const WINDOW: u64 = 256 * 1024;
    const STRIDE: u64 = 512;

    struct TraceSource {
        data: Vec<u8>,
        bad: Range<u64>,
        reads: Mutex<Vec<(u64, usize)>>,
    }

    impl TraceSource {
        fn new(data: Vec<u8>, bad: Range<u64>) -> Arc<Self> {
            Arc::new(Self {
                data,
                bad,
                reads: Mutex::default(),
            })
        }
    }

    impl ByteSource for TraceSource {
        fn supports_read_ahead(&self) -> bool {
            // A readable range cannot contain an unreadable subrange.
            true
        }

        fn len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.lock().unwrap().push((pos, buf.len()));
            if pos < self.bad.end && pos + buf.len() as u64 > self.bad.start {
                return Err(io::Error::other(format!("unreadable {pos}+{}", buf.len())));
            }
            self.data.read_at(pos, buf)
        }
    }

    fn carve(src: Arc<dyn ByteSource>, start: u64, end: u64, stride: u64) -> Vec<Result<CarveHit>> {
        TinyFs { src }
            .carve_region(start, end - start, stride)
            .unwrap()
            .collect()
    }

    fn write(data: &mut [u8], pos: u64, bytes: &[u8]) {
        let pos = pos as usize;
        data[pos..pos + bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn dense_misses_batch_reads_and_stop_at_region_end() {
        let start = 37;
        let len = 4 * WINDOW + 13;
        let end = start + len;
        let src = TraceSource::new(vec![0; (end + WINDOW) as usize], 0..0);
        assert!(carve(src.clone(), start, end, STRIDE).is_empty());

        let baseline_calls = len.div_ceil(STRIDE);
        let baseline_bytes: u64 = (start..end)
            .step_by(STRIDE as usize)
            .map(|pos| (end - pos).min(HEADER as u64))
            .sum();
        let reads = src.reads.lock().unwrap();
        let requested: u64 = reads.iter().map(|&(_, n)| n as u64).sum();
        println!(
            "baseline: {baseline_calls} requests, {baseline_bytes} bytes; windowed: {} requests, {requested} bytes",
            reads.len()
        );
        assert!(reads.len() as u64 <= baseline_calls / 100, "{reads:?}");
        assert!(requested <= baseline_bytes / 50, "requested {requested}");
        assert!(reads
            .iter()
            .all(|&(p, n)| { p >= start && p + n as u64 <= end && n as u64 <= WINDOW }));
    }

    #[test]
    fn lookahead_keeps_deep_signature_across_window_and_short_tail() {
        let start = STRIDE;
        let iso = start + WINDOW - 2048;
        let tail = start + 2 * WINDOW;
        let mut data = vec![0; (tail + 1024) as usize];
        write(&mut data, start, b"\x78\x9c");
        write(&mut data, iso + 0x9001, b"CD001");
        write(&mut data, iso + 0x8050, &32u32.to_le_bytes());
        write(&mut data, tail, b"FILE");
        let src = TraceSource::new(data, 0..0);

        let end = tail + 4;
        let hits: Vec<_> = carve(src.clone(), start, end, STRIDE)
            .into_iter()
            .collect::<Result<_>>()
            .unwrap();
        let extents: Vec<_> = hits
            .iter()
            .map(|h| (h.offset, h.kind, h.len, h.exact))
            .collect();
        assert_eq!(
            extents,
            [
                (start, MagicType::Zlib, iso - start, false),
                (iso, MagicType::Iso9660, 32 * 2048, true),
                (tail, MagicType::NtfsMftRecord, 4, true),
            ]
        );
        // The first hit's lookahead refills the window before yielding it.
        assert_eq!(
            hits[0].header,
            src.data[start as usize..start as usize + 256]
        );
        assert_eq!(hits[2].header, b"FILE");
        {
            let mut reads = src.reads.lock().unwrap();
            assert!(reads.len() <= 5, "{reads:?}");
            assert!(reads.iter().all(|&(p, n)| p + n as u64 <= end));
            reads.clear();
        }

        // The last byte is still present in the source, but outside the region.
        let end = tail + 3;
        let hits = carve(src.clone(), start, end, STRIDE);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(Result::is_ok));
        assert!(src
            .reads
            .lock()
            .unwrap()
            .iter()
            .all(|&(p, n)| p + n as u64 <= end));
    }

    #[test]
    fn failed_refill_preserves_error_order_and_iterator_only_retry() {
        let bad = WINDOW + STRIDE..WINDOW + 3 * STRIDE;
        let first_fail = bad.start - HEADER as u64 + STRIDE;
        let end = 3 * WINDOW;
        let mut data = vec![0; end as usize];
        write(&mut data, 0, b"\x78\x9c");
        write(&mut data, first_fail, b"FILE");
        write(&mut data, bad.end, b"FILE");
        let src = TraceSource::new(data, bad.clone());

        let outcomes = |source| {
            carve(source, 0, end, STRIDE)
                .into_iter()
                .map(|item| match item {
                    Ok(h) => {
                        assert_eq!(
                            (h.kind, h.len, h.exact),
                            (MagicType::NtfsMftRecord, 1024, true)
                        );
                        assert_eq!(&h.header[..4], b"FILE");
                        Ok(h.offset)
                    }
                    Err(FsError::Io(e)) => Err(e.to_string()),
                    Err(e) => panic!("unexpected error: {e}"),
                })
                .collect::<Vec<_>>()
        };
        let expected = [
            Err(format!("unreadable {first_fail}+{HEADER}")), // lookahead: no retry
            Ok(first_fail), // iterator's 512-byte retry sees the same signature
            Err(format!("unreadable {}+{STRIDE}", bad.start)),
            Err(format!("unreadable {}+{STRIDE}", bad.start + STRIDE)),
            Ok(bad.end),
        ];
        let cached = sutram_io::CachedSource::new(src.clone());
        assert!(cached.supports_read_ahead());
        assert_eq!(outcomes(Arc::new(cached)), expected);
        src.reads.lock().unwrap().clear();
        assert_eq!(outcomes(src.clone()), expected);

        let reads = src.reads.lock().unwrap();
        assert_eq!(
            reads
                .iter()
                .copied()
                .filter(|&(p, _)| p == first_fail)
                .collect::<Vec<_>>(),
            [
                (first_fail, HEADER),
                (first_fail, HEADER),
                (first_fail, 512)
            ]
        );
        let failed_refills = reads
            .iter()
            .filter(|&&(p, n)| n > HEADER && p < bad.end && p + n as u64 > bad.start);
        assert_eq!(failed_refills.count(), 1, "{reads:?}");
        assert!(reads.iter().any(|&(p, n)| p >= bad.end && n > HEADER));
    }

    #[test]
    fn offset_specific_errors_are_not_hidden_by_read_ahead() {
        struct ExactOffsetFault {
            inner: Arc<TraceSource>,
            fail_retry: bool,
        }

        impl ByteSource for ExactOffsetFault {
            fn len(&self) -> u64 {
                self.inner.len()
            }

            fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
                if pos == STRIDE && (buf.len() > 512 || self.fail_retry) {
                    self.inner.reads.lock().unwrap().push((pos, buf.len()));
                    return Err(io::Error::other(format!("offset fault {}", buf.len())));
                }
                self.inner.read_at(pos, buf)
            }
        }

        for fail_retry in [false, true] {
            let mut data = vec![0; WINDOW as usize];
            write(&mut data, 0, b"\x78\x9c");
            write(&mut data, STRIDE, b"FILE");
            write(&mut data, 4 * STRIDE, b"FILE");
            let src = TraceSource::new(data, 0..0);
            let fault = ExactOffsetFault {
                inner: src.clone(),
                fail_retry,
            };
            assert!(!fault.supports_read_ahead());
            let items = carve(Arc::new(fault), 0, WINDOW, STRIDE);
            assert_eq!(items.len(), 3);
            assert!(
                matches!(&items[0], Err(FsError::Io(e)) if e.to_string() == format!("offset fault {HEADER}"))
            );
            if fail_retry {
                assert!(
                    matches!(&items[1], Err(FsError::Io(e)) if e.to_string() == "offset fault 512")
                );
            } else {
                let hit = items[1].as_ref().unwrap();
                assert_eq!(hit.offset, STRIDE);
                assert_eq!(&hit.header[..4], b"FILE");
            }
            assert_eq!(items[2].as_ref().unwrap().offset, 4 * STRIDE);

            let reads = src.reads.lock().unwrap();
            // Lookahead returns the first error. Only the subsequent
            // iterator probe retries with 512 bytes at the same offset.
            assert_eq!(
                reads[..4],
                [(0, HEADER), (STRIDE, HEADER), (STRIDE, HEADER), (STRIDE, 512)]
            );
            assert!(reads.iter().all(|&(_, len)| len <= HEADER));
        }
    }

    #[test]
    fn short_refill_uses_exact_probe_even_if_it_returned_a_full_header() {
        struct ShortSlices(Arc<TraceSource>);
        impl ByteSource for ShortSlices {
            fn supports_read_ahead(&self) -> bool {
                true
            }

            fn len(&self) -> u64 {
                self.0.len()
            }

            fn read_at(&self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read_at(pos, buf)
            }

            fn read_slice(&self, pos: u64, len: usize) -> io::Result<Vec<u8>> {
                // Return the readable prefix if the request crosses into
                // unreadable bytes, rather than returning an outright error.
                let len = if pos < self.0.bad.start {
                    len.min((self.0.bad.start - pos) as usize)
                } else {
                    len
                };
                self.0.read_slice(pos, len)
            }
        }

        for readable in [128, HEADER] {
            let mut data = vec![0; WINDOW as usize];
            write(&mut data, 0, b"FILE");
            let src = TraceSource::new(data, readable as u64..WINDOW);
            let fs = TinyFs {
                src: Arc::new(ShortSlices(src.clone())),
            };
            let hit = fs
                .carve_region(0, WINDOW, STRIDE)
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            assert_eq!(hit.kind, MagicType::NtfsMftRecord);
            assert_eq!(hit.header, src.data[..readable.min(256)]);
            assert_eq!(*src.reads.lock().unwrap(), [(0, readable), (0, readable)]);
        }
    }

    #[test]
    fn sparse_strides_keep_baseline_exact_probe_requests() {
        let align = 64 * 1024;
        let tail = 2 * align;
        let mut data = vec![0; (tail + 1024) as usize];
        write(&mut data, 0, b"\x78\x9c");
        write(&mut data, align / 2, b"FILE"); // skipped between probe positions
        write(&mut data, tail, b"FILE");
        let src = TraceSource::new(data, 0..0);
        let hits: Vec<_> = carve(src.clone(), 0, tail + 4, align)
            .into_iter()
            .collect::<Result<_>>()
            .unwrap();
        assert_eq!(
            hits.iter().map(|h| (h.offset, h.len)).collect::<Vec<_>>(),
            [(0, tail), (tail, 4)]
        );
        assert_eq!(
            *src.reads.lock().unwrap(),
            [(0, HEADER), (align, HEADER), (tail, 4), (tail, 4)]
        );
    }
}

mod resolve_tests {
    use crate::resolve::{resolve, resolve_many, resolve_many_cancellable, BatchResolution, Query, ResolveError};
    use crate::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct ListFs {
        fs_type: &'static str,
        items: Vec<(&'static str, u64, bool)>, // path, id, deleted
        err: bool,
        walks: AtomicUsize,
        yielded: AtomicUsize,
    }

    impl FileSystem for ListFs {
        fn info(&self) -> FsInfo {
            FsInfo {
                fs_type: self.fs_type.into(),
                ..Default::default()
            }
        }
        fn source(&self) -> Arc<dyn ByteSource> {
            Arc::new(Vec::<u8>::new())
        }
        fn walk(&self) -> Box<dyn Iterator<Item = Result<FsEntry>> + Send + '_> {
            self.walks.fetch_add(1, Ordering::Relaxed);
            let mut v: Vec<Result<FsEntry>> = self
                .items
                .iter()
                .map(|(p, id, del)| {
                    Ok(FsEntry {
                        path: (*p).into(),
                        name: p.rsplit('/').next().unwrap().into(),
                        entry_id: *id,
                        kind: EntryKind::File,
                        size: 1,
                        disk_offset: 0,
                        allocated_ranges: vec![],
                        timestamps: Default::default(),
                        status: if *del {
                            FsEntryStatus::Deleted {
                                recovery: RecoveryState::Unrecoverable,
                            }
                        } else {
                            FsEntryStatus::Live
                        },
                        meta: Default::default(),
                        magic: None,
                    })
                })
                .collect();
            if self.err {
                v.push(Err(FsError::corrupt(1, "x")));
            }
            Box::new(v.into_iter().inspect(|_| {
                self.yielded.fetch_add(1, Ordering::Relaxed);
            }))
        }
        fn read_file(&self, _e: &FsEntry) -> Result<Box<dyn std::io::Read + Send>> {
            Err(FsError::unsupported("n/a"))
        }
    }

    fn fs(t: &'static str, items: Vec<(&'static str, u64, bool)>) -> ListFs {
        ListFs {
            fs_type: t,
            items,
            err: false,
            walks: AtomicUsize::new(0),
            yielded: AtomicUsize::new(0),
        }
    }

    #[test]
    fn cancelled_batch_does_not_return_partial_matches_or_advance_the_iterator() {
        let f = fs("ext4", (0..100).map(|id| ("/x", id, id < 10)).collect());
        let queries = [Query::Path("/x")];
        assert!(resolve_many_cancellable(&f, &queries, || true).is_none());
        assert_eq!(f.walks.load(Ordering::Relaxed), 0);
        let cancelled = || f.yielded.load(Ordering::Relaxed) >= 5;
        assert!(resolve_many_cancellable(&f, &queries, cancelled).is_none());
        assert_eq!(f.walks.load(Ordering::Relaxed), 1);
        assert_eq!(f.yielded.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn pinned_records_distinguish_states_offsets_and_aliases_with_the_same_id() {
        let f = fs("NTFS", vec![("/old", 5, true), ("/alias:old", 5, true), ("/old", 5, false)]);
        let record = |disk_offset, deleted, path| Query::EntryRecord { id: 5, disk_offset, deleted, path };
        let queries = [record(0, true, "/alias:old"), record(0, false, "/old"), record(1, true, "/old"), record(0, true, "/OLD")];
        let (batch, _) = resolve_many(&f, &queries);
        for (i, q) in queries.iter().enumerate() {
            match (i, resolve(&f, q), &batch[i]) {
                (0, Ok(single), BatchResolution::Found(e)) => {
                    assert_eq!(e.path, "/alias:old");
                    assert!(e.is_deleted());
                    assert_eq!(single.entry.path, e.path);
                }
                (1, Ok(single), BatchResolution::Found(e)) => {
                    assert_eq!(e.path, "/old");
                    assert!(!e.is_deleted() && !single.entry.is_deleted());
                }
                (2 | 3, Err((ResolveError::NotFound, _)), BatchResolution::NotFound) => {}
                actual => panic!("unexpected resolution: {actual:?}"),
            }
        }
    }

    #[test]
    fn batch_resolution_matches_single_resolution() {
        fn outcome(r: std::result::Result<FsEntry, ResolveError>) -> Option<Vec<u64>> {
            match r {
                Ok(e) => Some(vec![e.entry_id]),
                Err(ResolveError::NotFound) => None,
                Err(ResolveError::Ambiguous(entries)) => {
                    assert!(entries.len() > 1);
                    Some(entries.into_iter().map(|e| e.entry_id).collect())
                }
            }
        }

        for fs_type in ["FAT32", "ext4"] {
            let mut f = fs(fs_type, vec![
                ("/d/É.txt", 9, true),
                ("/d/é.txt", 8, false),
                ("/d/é.txt", 3, false),
                ("/d/é.txt", 7, true),
                ("/e/É.txt", 2, true),
                ("/gone", 5, true),
                ("/gone", 4, true),
                ("/different", 8, true),
                ("/unrequested", 99, false),
            ]);
            f.err = true;
            let queries = [
                Query::Path("/d/É.txt"), // an exact deleted entry beats folded live ones
                Query::Path("/D/É.TXT"), // folded ambiguity, in walk order
                Query::Path("/d/é.txt"), // exact live ambiguity
                Query::Path("/gone"),
                Query::Name("É.txt"),
                Query::Name("É.TXT"),
                Query::EntryId(8),
                Query::EntryId(9),
                Query::EntryId(0),
                Query::Path("É.txt"),
                Query::Path("/d/É.txt"), // duplicate queries retain their positions
            ];
            let (batch, errors) = resolve_many(&f, &queries);
            let diagnostics: Vec<_> = errors.iter().map(ToString::to_string).collect();
            assert_eq!(batch.len(), queries.len());
            for (q, actual) in queries.iter().zip(batch) {
                let (expected, errors) = match resolve(&f, q) {
                    Ok(r) => (Ok(r.entry), r.walk_errors),
                    Err((e, errors)) => (Err(e), errors),
                };
                let actual = match actual {
                    BatchResolution::Found(e) => Some(vec![e.entry_id]),
                    BatchResolution::NotFound => None,
                    BatchResolution::Ambiguous { count, sample } => {
                        assert!(count > 1 && count == sample.len());
                        Some(sample.iter().map(|e| e.entry_id).collect())
                    }
                };
                assert_eq!(actual, outcome(expected), "{fs_type}: {q:?}");
                assert_eq!(diagnostics, errors.iter().map(ToString::to_string).collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn batch_walks_once_for_hits_and_misses() {
        let f = fs("FAT32", vec![("/a", 1, false)]);
        let (empty, errors) = resolve_many(&f, &[]);
        assert!(empty.is_empty() && errors.is_empty());
        assert_eq!(f.walks.load(Ordering::Relaxed), 0);
        let mut queries = vec![Query::Path("/missing"); 1000];
        queries.extend([Query::Path("/A"), Query::Name("a"), Query::EntryId(1)]);
        let (results, _) = resolve_many(&f, &queries);
        assert_eq!(results.iter().filter(|r| matches!(r, BatchResolution::Found(_))).count(), 3);
        assert_eq!(f.walks.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn batch_duplicates_share_one_bounded_ambiguity() {
        use crate::resolve::AMBIGUITY_SAMPLE;

        // 100 deleted remnants, then 80 live copies: live wins the tier and
        // the dead candidates are discarded, not retained.
        let mut items: Vec<_> = (0..100).map(|id| ("/dup", id, true)).collect();
        items.extend((100..180).map(|id| ("/dup", id, false)));
        items.extend((200..300).map(|id| ("/DUP", id, true)));
        let f = fs("FAT32", items);
        let mut queries = vec![Query::Path("/dup"); 500];
        queries.extend(vec![Query::Path("/Dup"); 500]);
        let (results, _) = resolve_many(&f, &queries);
        assert_eq!(f.walks.load(Ordering::Relaxed), 1);

        let first = |r: &BatchResolution| match r {
            BatchResolution::Ambiguous { count, sample } => (*count, Arc::clone(sample)),
            other => panic!("expected ambiguity, got {other:?}"),
        };
        let (count, exact) = first(&results[0]);
        assert_eq!(count, 80);
        assert_eq!(exact.len(), AMBIGUITY_SAMPLE);
        let ids: Vec<_> = exact.iter().map(|e| e.entry_id).collect();
        assert_eq!(ids, (100..100 + AMBIGUITY_SAMPLE as u64).collect::<Vec<_>>());
        // The single-path resolver reports the same candidates, in order.
        let Err((ResolveError::Ambiguous(all), _)) = resolve(&f, &Query::Path("/dup")) else {
            panic!("single resolve should be ambiguous");
        };
        assert_eq!(all.len(), count);
        assert!(all.iter().zip(exact.iter()).all(|(a, b)| a.entry_id == b.entry_id));

        // Folded lookups: every live "/dup" plus deleted "/DUP" -> live wins.
        let (folded_count, folded) = first(&results[500]);
        assert_eq!(folded_count, 80);
        for r in &results[..500] {
            assert!(Arc::ptr_eq(&first(r).1, &exact), "duplicate re-materialized candidates");
        }
        for r in &results[500..] {
            assert!(Arc::ptr_eq(&first(r).1, &folded));
        }
    }

    #[test]
    fn prefers_live_over_deleted_regardless_of_order() {
        let f = fs("ext4", vec![("/a", 1, true), ("/a", 2, false)]);
        let r = resolve(&f, &Query::Path("/a")).unwrap();
        assert_eq!(r.entry.entry_id, 2);
    }

    #[test]
    fn deleted_used_only_without_live_and_ambiguity_reported() {
        let f = fs("ext4", vec![("/a", 1, true)]);
        assert_eq!(resolve(&f, &Query::Path("/a")).unwrap().entry.entry_id, 1);
        let f = fs("ext4", vec![("/a", 1, true), ("/a", 2, true)]);
        assert!(matches!(
            resolve(&f, &Query::Path("/a")),
            Err((ResolveError::Ambiguous(v), _)) if v.len() == 2
        ));
        let f = fs("ext4", vec![("/a", 1, false), ("/a", 2, false)]);
        assert!(matches!(
            resolve(&f, &Query::Path("/a")),
            Err((ResolveError::Ambiguous(_), _))
        ));
    }

    #[test]
    fn bare_name_only_with_name_query_and_ambiguous_across_dirs() {
        let f = fs("ext4", vec![("/x/B", 1, false), ("/y/B", 2, false)]);
        assert!(matches!(
            resolve(&f, &Query::Path("B")),
            Err((ResolveError::NotFound, _))
        ));
        assert!(matches!(
            resolve(&f, &Query::Name("B")),
            Err((ResolveError::Ambiguous(_), _))
        ));
    }

    #[test]
    fn case_insensitive_only_on_case_insensitive_fs() {
        let f = fs("FAT32", vec![("/HELLO.TXT", 1, false)]);
        assert_eq!(resolve(&f, &Query::Path("/hello.txt")).unwrap().entry.entry_id, 1);
        let f = fs("ext4", vec![("/HELLO.TXT", 1, false)]);
        assert!(resolve(&f, &Query::Path("/hello.txt")).is_err());
    }

    #[test]
    fn entry_id_and_walk_errors_are_returned() {
        let mut f = fs("ext4", vec![("/a", 7, false), ("/a", 8, true)]);
        f.err = true;
        let r = resolve(&f, &Query::EntryId(8)).unwrap();
        assert_eq!(r.entry.path, "/a");
        assert_eq!(r.walk_errors.len(), 1);
    }
}
