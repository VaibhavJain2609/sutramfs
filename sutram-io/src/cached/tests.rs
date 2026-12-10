use super::*;
use crate::into_arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc;
use std::time::Duration;

const PAGE: usize = 64;

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i ^ (i >> 8)) as u8).collect()
}

fn cached<S: ByteSource>(inner: S, capacity: usize) -> CachedSource<S> {
    CachedSource::with_limits(inner, NonZeroUsize::new(PAGE).unwrap(), capacity)
}

fn assert_same<T: std::fmt::Debug + PartialEq>(a: io::Result<T>, b: io::Result<T>) {
    match (a, b) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(a), Err(b)) => {
            assert_eq!(a.kind(), b.kind());
            assert_eq!(a.raw_os_error(), b.raw_os_error());
            assert_eq!(a.to_string(), b.to_string());
        }
        (a, b) => panic!("cached {a:?} != exact {b:?}"),
    }
}

fn compare_reads(cached: &dyn ByteSource, direct: &dyn ByteSource, off: u64, len: usize) {
    let mut got = vec![0xbb; len];
    let mut want = got.clone();
    assert_same(
        cached.read_at(off, &mut got),
        direct.read_at(off, &mut want),
    );
    assert_eq!(got, want, "read_at {off}+{len}");
    got.fill(0xcc);
    want.fill(0xcc);
    assert_same(
        cached.read_exact_at(off, &mut got),
        direct.read_exact_at(off, &mut want),
    );
    assert_eq!(got, want, "read_exact_at {off}+{len}");
    assert_same(cached.read_slice(off, len), direct.read_slice(off, len));
}

#[test]
fn cached_source_equivalence_random_boundaries_and_eof() {
    let data = bytes(19 * PAGE + 17);
    let src = cached(data.as_slice(), 3 * PAGE + 5);
    assert!(src.supports_read_ahead());
    for (off, len) in [
        (0, 0),
        (0, PAGE),
        (PAGE - 2, 4),
        (PAGE, 1),
        (2 * PAGE, 4 * PAGE),
        (data.len() - 9, 9),
        (data.len() - 9, 40),
        (data.len(), 1),
        (data.len() + 100, 8),
    ] {
        compare_reads(&src, &data, off as u64, len);
    }
    compare_reads(&src, &data, u64::MAX, 2);

    let mut seed = 0x65ae_f704_e6f7_1b92u64;
    for _ in 0..1000 {
        // Deterministic xorshift; no RNG dependency or test flakes.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let off = seed % (data.len() as u64 + 2 * PAGE as u64);
        let len = (seed >> 32) as usize % (3 * PAGE);
        compare_reads(&src, &data, off, len);
    }
}

#[test]
fn cached_file_source_equivalence_and_resize_bypass() {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::PathBuf;

    struct TempFile(PathBuf);
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    let path = std::env::temp_dir().join(format!("sutram-io-cached-{}.raw", std::process::id()));
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let file = TempFile(path);
    let data = bytes(3 * PAGE + 5);
    writer.write_all(&data).unwrap();
    let direct = crate::FileSource::open(&file.0).unwrap();
    let boxed: Box<dyn ByteSource> = Box::new(crate::FileSource::open(&file.0).unwrap());
    let src = cached(boxed, PAGE * 2);
    assert!(src.inner.cacheable_regular_file());
    assert!(!src.supports_read_ahead());
    assert!(!src.supports_read_at_coalescing());
    for (off, len) in [(1, 5), (62, 5), (129, 7), (193, 4), (193, 10), (199, 2)] {
        compare_reads(&src, &direct, off, len);
    }

    assert_eq!(src.read_slice(12, 1).unwrap(), [data[12]]); // warm the first page
    assert!(src
        .cache
        .lock()
        .unwrap()
        .pages
        .iter()
        .any(|page| page.start == 0));
    writer.set_len(4).unwrap();
    // Only a cross-page fallback sees the truncation before regrowth.
    compare_reads(&src, &direct, 0, PAGE + 1);

    writer.set_len(data.len() as u64).unwrap();
    assert_eq!(src.read_slice(12, 1).unwrap(), [0]); // no stale cache hit after regrowth
    assert!(!src.inner.cacheable_regular_file());

    let fresh = cached(crate::FileSource::open(&file.0).unwrap(), PAGE * 2);
    fresh.read_slice(12, 1).unwrap();
    writer.set_len(data.len() as u64 + 1).unwrap();
    assert_eq!(fresh.read_slice(PAGE as u64 + 1, 1).unwrap(), [0]);
    assert!(
        !fresh.inner.cacheable_regular_file(),
        "a fill must detect growth"
    );
}

#[cfg(unix)]
#[test]
fn nonregular_file_source_stays_uncached() {
    let src = cached(crate::FileSource::open("/dev/null").unwrap(), PAGE);
    assert!(!src.inner.cacheable_regular_file());
    assert!(!src.supports_read_ahead());
    assert_eq!(src.read_at(0, &mut [0; 2]).unwrap(), 0);
    assert_eq!(src.cache.lock().unwrap().used, 0);
}

struct TraceSource {
    data: Vec<u8>,
    fault: Fault,
    calls: Mutex<Vec<(u64, usize)>>,
}

#[derive(PartialEq)]
enum Fault {
    None,
    Sector,
    Offset,
    ShortPage,
    RejectFullPages,
    RejectSecondPage,
    InterruptedPage,
    CrossPage,
}

impl TraceSource {
    fn new(fault: Fault) -> Self {
        Self {
            data: bytes(3 * PAGE + 5),
            fault,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn take_calls(&self) -> Vec<(u64, usize)> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl ByteSource for TraceSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn supports_read_ahead(&self) -> bool {
        !matches!(self.fault, Fault::Offset | Fault::InterruptedPage)
    }

    fn cacheable_regular_file(&self) -> bool {
        matches!(self.fault, Fault::InterruptedPage)
    }

    fn validate_regular_file_cache(&self) -> bool {
        self.cacheable_regular_file()
    }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.calls.lock().unwrap().push((off, buf.len()));
        let end = off.saturating_add(buf.len() as u64);
        match self.fault {
            Fault::Sector if off < 40 && end > off.max(32) => Err(io::Error::other(format!(
                "sector fault for {off}+{}",
                buf.len()
            ))),
            Fault::Offset if off == 36 && !buf.is_empty() => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "exact offset 36",
            )),
            Fault::ShortPage if off == 0 && buf.len() == PAGE => {
                self.data.read_at(off, &mut buf[..16])
            }
            Fault::RejectFullPages if buf.len() == PAGE => {
                Err(io::Error::other("page unavailable"))
            }
            Fault::RejectSecondPage if off == PAGE as u64 && buf.len() == PAGE => {
                Err(io::Error::other("second page unavailable"))
            }
            Fault::InterruptedPage if off == 0 && buf.len() == PAGE => {
                Err(io::ErrorKind::Interrupted.into())
            }
            // Reads inside either page may succeed; that does not imply that
            // a request spanning both pages succeeds.
            Fault::CrossPage if off < PAGE as u64 && end > PAGE as u64 => {
                Err(io::Error::other("cross-page read rejected"))
            }
            _ => self.data.read_at(off, buf),
        }
    }
}

#[test]
fn interrupted_regular_file_fill_retries_only_the_requested_range() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::InterruptedPage));
    let src = cached(trace.clone(), PAGE);
    assert!(!src.supports_read_ahead());
    let mut buf = [0; 4];
    for _ in 0..2 {
        assert_eq!(src.read_at(5, &mut buf).unwrap(), buf.len());
        assert_eq!(buf, trace.data[5..9]);
        assert_eq!(trace.take_calls(), [(0, PAGE), (5, 4)]);
    }
    assert_eq!(src.cache.lock().unwrap().used, 0);
}

#[test]
fn alternating_failed_pages_do_not_repeat_speculation() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::RejectFullPages));
    let src = cached(trace.clone(), 2 * PAGE);
    for offset in [1, PAGE as u64 + 1, 1, PAGE as u64 + 1] {
        assert_eq!(
            src.read_slice(offset, 1).unwrap(),
            [trace.data[offset as usize]]
        );
    }
    assert_eq!(
        trace.take_calls(),
        [
            (0, PAGE),
            (1, 1),
            (PAGE as u64, PAGE),
            (PAGE as u64 + 1, 1),
            (1, 1),
            (PAGE as u64 + 1, 1)
        ]
    );
}

#[test]
fn failed_fill_keeps_the_page_it_would_have_evicted() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::RejectSecondPage));
    let src = cached(trace.clone(), PAGE);
    assert_eq!(src.read_slice(1, 1).unwrap(), [trace.data[1]]);
    assert_eq!(
        src.read_slice(PAGE as u64 + 1, 1).unwrap(),
        [trace.data[PAGE + 1]]
    );
    assert_eq!(src.read_slice(2, 1).unwrap(), [trace.data[2]]);
    assert_eq!(
        trace.take_calls(),
        [(0, PAGE), (PAGE as u64, PAGE), (PAGE as u64 + 1, 1)]
    );
    assert_eq!(src.cache.lock().unwrap().used, PAGE);
}

#[test]
fn cache_bounds_page_count_even_with_spare_byte_budget() {
    let src = CachedSource::with_limits(
        bytes(3 * (MAX_PAGES + 1)),
        NonZeroUsize::new(3).unwrap(),
        4096,
    );
    for page in 0..=MAX_PAGES {
        src.read_slice((3 * page) as u64, 1).unwrap();
    }
    let cache = src.cache.lock().unwrap();
    assert_eq!(cache.pages.len(), MAX_PAGES);
    assert_eq!(cache.pages.back().map(|p| p.start), Some(3));
}

#[test]
fn cached_source_equivalence_damaged_sectors() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::Sector));
    let src = cached(trace.clone(), 2 * PAGE);
    assert_eq!(src.read_slice(20, 4).unwrap(), trace.data[20..24]);
    assert_eq!(trace.take_calls(), [(0, PAGE), (20, 4)]);
    let err = src.read_slice(36, 2).unwrap_err();
    assert_eq!(err.to_string(), "sector fault for 36+2");
    assert_eq!(trace.take_calls(), [(36, 2)]);
    for (off, len) in [(20, 4), (32, 8), (36, 3), (39, 8), (40, 10), (60, 12)] {
        compare_reads(&src, trace.as_ref(), off, len);
    }
}

#[test]
fn cached_source_equivalence_untrusted_reads_bypass_cache() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::Offset));
    let src = cached(trace.clone(), PAGE);
    assert!(!src.supports_read_ahead());
    assert_eq!(src.read_slice(0, PAGE).unwrap(), trace.data[..PAGE]);
    assert_eq!(
        src.read_slice(36, 4).unwrap_err().to_string(),
        "exact offset 36"
    );
    assert_eq!(trace.take_calls(), [(0, PAGE), (36, 4)]);
    compare_reads(&src, trace.as_ref(), 36, 4);
}

#[test]
fn cached_source_equivalence_cross_page_read_stays_exact() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::CrossPage));
    let src = cached(trace.clone(), 2 * PAGE);
    src.read_slice(1, 2).unwrap();
    src.read_slice(PAGE as u64, 2).unwrap();
    assert_eq!(trace.take_calls(), [(0, PAGE), (PAGE as u64, PAGE)]);
    compare_reads(&src, trace.as_ref(), PAGE as u64 - 2, 4);
    assert!(trace
        .take_calls()
        .iter()
        .all(|&r| r == (PAGE as u64 - 2, 4)));
}

#[test]
fn short_page_fetch_retries_the_original_range() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::ShortPage));
    let src = cached(trace.clone(), PAGE);
    assert_eq!(src.read_slice(3, 4).unwrap(), trace.data[3..7]);
    assert_eq!(trace.take_calls(), [(0, PAGE), (3, 4)]);
    assert_eq!(src.read_slice(3, 4).unwrap(), trace.data[3..7]);
    assert_eq!(trace.take_calls(), [(3, 4)]);
}

#[test]
fn cap_accounts_for_payload_and_eviction_is_lru() {
    let trace = std::sync::Arc::new(TraceSource::new(Fault::None));
    let capacity = 2 * PAGE + 3;
    let src = cached(trace.clone(), capacity);
    for page in [0, 1, 0, 2, 0, 1, 3] {
        src.read_slice((page * PAGE + 1) as u64, 2).unwrap();
        let cache = src.cache.lock().unwrap();
        assert!(cache.used <= capacity);
        assert_eq!(cache.used, cache.pages.iter().map(|p| p.data.len()).sum());
    }
    assert_eq!(
        trace.take_calls(),
        [
            (0, PAGE),
            (PAGE as u64, PAGE),
            ((2 * PAGE) as u64, PAGE),
            (PAGE as u64, PAGE),
            ((3 * PAGE) as u64, 5)
        ]
    );
    let zero = cached(trace.clone(), 0);
    zero.read_slice(2, 1).unwrap();
    assert_eq!(trace.take_calls(), [(2, 1)]);
}

#[test]
fn fallback_preserves_overridden_methods_through_arc_and_box() {
    struct ExactMethodFault;

    impl ByteSource for ExactMethodFault {
        fn len(&self) -> u64 {
            PAGE as u64
        }

        fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
            [0; PAGE].as_slice().read_at(off, buf)
        }

        fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
            Err(io::Error::other(format!("exact {off}+{}", buf.len())))
        }

        fn read_slice(&self, off: u64, len: usize) -> io::Result<Vec<u8>> {
            Err(io::Error::other(format!("slice {off}+{len}")))
        }
    }

    let arc = into_arc(ExactMethodFault);
    let boxed: Box<dyn ByteSource> = Box::new(ExactMethodFault);
    for src in [into_arc(cached(arc, PAGE)), into_arc(cached(boxed, PAGE))] {
        assert_eq!(src.read_at(3, &mut [0; 4]).unwrap(), 4);
        compare_reads(src.as_ref(), &ExactMethodFault, 3, 4);
    }
}

#[test]
fn huge_page_allocation_falls_back_to_a_small_exact_read() {
    struct HugeSource;

    impl ByteSource for HugeSource {
        fn len(&self) -> u64 {
            u64::MAX
        }

        fn supports_read_ahead(&self) -> bool {
            true
        }

        fn read_at(&self, _off: u64, buf: &mut [u8]) -> io::Result<usize> {
            assert_eq!(buf.len(), 1);
            buf[0] = 0xab;
            Ok(1)
        }
    }

    let too_large = isize::MAX as usize + 1;
    let src =
        CachedSource::with_limits(HugeSource, NonZeroUsize::new(too_large).unwrap(), too_large);
    assert_eq!(src.read_slice(5, 1).unwrap(), [0xab]);
    assert_eq!(src.cache.lock().unwrap().used, 0);
}

#[test]
fn warm_page_preserves_interrupted_raw_read_at() {
    use std::sync::atomic::AtomicBool;

    struct InterruptOnce(AtomicBool);

    impl ByteSource for InterruptOnce {
        fn len(&self) -> u64 {
            PAGE as u64
        }

        fn supports_read_ahead(&self) -> bool {
            true
        }

        fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
            if off == 1 && self.0.swap(false, Relaxed) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            [0; PAGE].as_slice().read_at(off, buf)
        }
    }

    let src = cached(InterruptOnce(AtomicBool::new(true)), PAGE);
    let mut buf = [1; 2];
    src.read_exact_at(1, &mut buf).unwrap(); // warm the page without reading at offset 1
    assert_eq!(buf, [0; 2]);
    assert_eq!(src.cache.lock().unwrap().used, PAGE);
    assert_eq!(
        src.read_at(1, &mut buf).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(src.read_at(1, &mut buf).unwrap(), 2);
}

struct SlowSource {
    data: Vec<u8>,
    entered: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
    page_reads: AtomicUsize,
}

impl ByteSource for SlowSource {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn supports_read_ahead(&self) -> bool {
        true
    }

    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() == PAGE {
            self.page_reads.fetch_add(1, Relaxed);
        }
        if off == 0 && buf.len() == PAGE {
            self.entered.send(()).unwrap();
            self.resume.lock().unwrap().recv().unwrap();
        }
        self.data.read_at(off, buf)
    }
}

#[test]
fn slow_fill_respects_cap_without_locking_other_readers() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let slow = std::sync::Arc::new(SlowSource {
        data: bytes(2 * PAGE),
        entered: entered_tx,
        resume: Mutex::new(resume_rx),
        page_reads: AtomicUsize::new(0),
    });
    let src = into_arc(cached(slow.clone(), PAGE));
    let pending = {
        let src = src.clone();
        std::thread::spawn(move || src.read_slice(1, 4).unwrap())
    };
    let timeout = Duration::from_secs(5);
    entered_rx.recv_timeout(timeout).unwrap();
    let other = {
        let src = src.clone();
        std::thread::spawn(move || {
            done_tx.send(src.read_slice(PAGE as u64 + 1, 4)).unwrap();
        })
    };
    let other_result = done_rx.recv_timeout(timeout);
    let simultaneous_page_reads = slow.page_reads.load(Relaxed);
    resume_tx.send(()).unwrap();
    assert_eq!(pending.join().unwrap(), slow.data[1..5]);
    other.join().unwrap();
    assert_eq!(
        other_result.unwrap().unwrap(),
        slow.data[PAGE + 1..PAGE + 5]
    );
    assert_eq!(
        simultaneous_page_reads, 1,
        "speculative fills exceeded the cap"
    );
    assert_eq!(src.read_slice(3, 2).unwrap(), slow.data[3..5]);
    assert_eq!(
        slow.page_reads.load(Relaxed),
        1,
        "completed fill was not reused"
    );
}
