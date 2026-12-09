//! Optional bounded read-ahead for sources with stable subrange reads.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use crate::ByteSource;

const PAGE_SIZE: NonZeroUsize = NonZeroUsize::new(1024 * 1024).unwrap();
const CAPACITY: usize = 64 * 1024 * 1024;

/// An opt-in LRU cache for small random reads from a [`ByteSource`].
///
/// On a `read_slice` or `read_exact_at` miss, the cache reads ahead to the
/// enclosing page boundary. If the full page is unavailable, the original
/// request is retried unchanged. Requests spanning multiple pages go straight
/// to the source: successful small reads do not prove a larger read succeeds.
/// Raw `read_at` calls are cached only on sources that also advertise
/// [`ByteSource::supports_read_at_coalescing`].
///
/// The inner source must advertise [`ByteSource::supports_read_ahead`] before
/// any requests can be served from the cache. Otherwise this wrapper passes
/// through all requests. In particular, a successful page fetch on a plain
/// [`crate::FileSource`] is not proof that every exact read within it succeeds.
///
/// The capacity covers page data, including concurrent fills, but not cache
/// bookkeeping, caller buffers, or allocations made inside the inner source.
pub struct CachedSource<S> {
    inner: S,
    page_size: NonZeroUsize,
    capacity: usize,
    cache: Mutex<Cache>,
}

impl<S: ByteSource> CachedSource<S> {
    /// Wrap a source with 1 MiB pages and a 64 MiB page data budget.
    pub fn new(inner: S) -> Self {
        Self::with_limits(inner, PAGE_SIZE, CAPACITY)
    }

    /// Wrap a source with a custom page size and cache capacity (in bytes).
    ///
    /// A zero capacity disables caching. If a page (including the possibly
    /// shorter final page) is larger than the capacity, reads bypass it.
    pub fn with_limits(inner: S, page_size: NonZeroUsize, capacity: usize) -> Self {
        Self {
            inner,
            page_size,
            capacity,
            cache: Mutex::new(Cache::default()),
        }
    }

    fn with_page<T>(
        &self,
        offset: u64,
        len: usize,
        use_bytes: impl FnOnce(&[u8]) -> T,
    ) -> Option<T> {
        if self.capacity == 0 || len == 0 || !self.inner.supports_read_ahead() {
            return None;
        }
        let page_size = self.page_size.get() as u64;
        let start = offset - offset % page_size;
        let page_len = self.len().saturating_sub(start).min(page_size) as usize;
        let base = (offset - start) as usize;
        let end = base.checked_add(len)?;
        if end > page_len || page_len > self.capacity {
            return None;
        }

        let fill = {
            let mut cache = self.cache.lock().ok()?;
            if let Some(index) = cache.pages.iter().position(|p| p.start == start) {
                let page = cache.pages.remove(index)?;
                let result = use_bytes(&page.data[base..end]);
                cache.pages.push_front(page);
                return Some(result);
            }
            // Do not duplicate an in-flight fill or retry an unmodified page
            // request if it fails. Other readers can still make exact reads.
            if len == page_len
                || cache.loading.contains(&start)
                || cache.last_failed == Some(start)
                || cache.pending_bytes > self.capacity - page_len
            {
                return None;
            }
            while cache.used > self.capacity - page_len {
                let victim = cache.pages.pop_back()?;
                cache.used -= victim.data.len();
            }
            cache.loading.insert(start);
            cache.used += page_len;
            cache.pending_bytes += page_len;
            Fill {
                cache: &self.cache,
                start,
                len: page_len,
                committed: false,
            }
        };

        // Reserve before allocating, release the mutex before inner I/O,
        // and free the buffer before releasing a failed reservation.
        let mut data = Vec::new();
        data.try_reserve_exact(page_len).ok()?;
        data.resize(page_len, 0);
        let mut data = data.into_boxed_slice();
        if !matches!(self.inner.read_at(start, &mut data), Ok(n) if n == page_len) {
            if let Ok(mut cache) = self.cache.lock() {
                // Bounded backoff for the most recent failed speculation,
                // not a cached error: every caller still makes its exact read.
                cache.last_failed = Some(start);
            }
            return None;
        }
        let result = use_bytes(&data[base..end]);
        fill.commit(data);
        Some(result)
    }
}

impl<S: ByteSource> ByteSource for CachedSource<S> {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn supports_read_ahead(&self) -> bool {
        // Only replace reads contained in a successful page on an inner
        // source that already guarantees subrange equivalence. Everything
        // else retains the inner source's exact-read behavior, so the
        // wrapper can forward (but cannot strengthen) that guarantee.
        self.inner.supports_read_ahead()
    }

    fn supports_read_at_coalescing(&self) -> bool {
        self.supports_read_ahead() && self.inner.supports_read_at_coalescing()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // Exact reads retry Interrupted; individual read_at calls do not.
        let len = buf.len();
        if self.supports_read_at_coalescing()
            && self
                .with_page(offset, len, |data| buf.copy_from_slice(data))
                .is_some()
        {
            return Ok(len);
        }
        self.inner.read_at(offset, buf)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if let Some(()) = self.with_page(offset, buf.len(), |data| buf.copy_from_slice(data)) {
            return Ok(());
        }
        self.inner.read_exact_at(offset, buf)
    }

    fn read_slice(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if let Some(data) = self.with_page(offset, len, <[u8]>::to_vec) {
            return Ok(data);
        }
        self.inner.read_slice(offset, len)
    }
}

#[derive(Default)]
struct Cache {
    // Most recently used page first. The default budget holds only 64 pages.
    pages: VecDeque<Page>,
    loading: HashSet<u64>,
    last_failed: Option<u64>,
    pending_bytes: usize,
    used: usize,
}

struct Page {
    start: u64,
    data: Box<[u8]>,
}

struct Fill<'a> {
    cache: &'a Mutex<Cache>,
    start: u64,
    len: usize,
    committed: bool,
}

impl Fill<'_> {
    fn commit(mut self, data: Box<[u8]>) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.pages.push_front(Page {
                start: self.start,
                data,
            });
            cache.loading.remove(&self.start);
            cache.pending_bytes -= self.len;
            self.committed = true;
        }
    }
}

impl Drop for Fill<'_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Ok(mut cache) = self.cache.lock() {
                cache.loading.remove(&self.start);
                cache.pending_bytes -= self.len;
                cache.used -= self.len;
            }
        }
    }
}

#[cfg(test)]
mod tests;
