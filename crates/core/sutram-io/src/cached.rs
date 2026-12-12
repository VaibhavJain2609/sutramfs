//! Optional bounded read-ahead for sources with stable subrange reads.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use crate::ByteSource;

const PAGE_SIZE: NonZeroUsize = NonZeroUsize::new(1024 * 1024).unwrap();
const CAPACITY: usize = 64 * 1024 * 1024;
const MAX_PAGES: usize = 256;
const MAX_FAILED_PAGES: usize = 8;

/// An opt-in LRU cache for small random reads from a [`ByteSource`].
///
/// On a `read_slice` or `read_exact_at` miss, the cache reads ahead to the
/// enclosing page boundary. If the full page is unavailable, the original
/// request is retried unchanged. Requests spanning multiple pages go straight
/// to the source: successful small reads do not prove a larger read succeeds.
/// On sources with [`ByteSource::supports_read_ahead`], raw `read_at` calls
/// additionally require [`ByteSource::supports_read_at_coalescing`].
///
/// A regular [`crate::FileSource`] can also be cached. Only opt in for files
/// that will not be modified while the source is open. Length is checked on
/// fills, not hits. This TOCTOU check cannot detect same-length rewrites or
/// writes between the check and the read, which is why caching is opt-in.
/// Devices and other sources without a cache capability pass through.
///
/// The capacity bounds resident page data. Concurrent fills are bounded by
/// the same amount again, so page data peaks below twice the capacity. Cache
/// bookkeeping, caller buffers and inner-source allocations are not counted.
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
    /// At most 256 pages are resident, and at most 256 fills are in flight.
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
        exact: bool,
        use_bytes: impl FnOnce(&[u8]) -> T,
    ) -> Option<T> {
        if self.capacity == 0 || len == 0 {
            return None;
        }
        let stable =
            self.inner.supports_read_ahead() && (exact || self.inner.supports_read_at_coalescing());
        if !stable && !self.inner.cacheable_regular_file() {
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
                if !stable && !self.inner.cacheable_regular_file() {
                    return None;
                }
                let page = cache.pages.remove(index)?;
                let result = use_bytes(&page.data[base..end]);
                cache.pages.push_front(page);
                return Some(result);
            }
            // Do not duplicate an in-flight fill or retry an unmodified page
            // request if it fails. Other readers can still make exact reads.
            if len == page_len
                || cache.loading.contains(&start)
                || cache.failed.contains(&start)
                || cache.pending_bytes > self.capacity - page_len
                || cache.loading.len() >= MAX_PAGES
            {
                return None;
            }
            // Evict only when the fill commits, so a failed fill keeps the
            // resident pages it would have replaced.
            cache.loading.insert(start);
            cache.pending_bytes += page_len;
            Fill {
                cache: &self.cache,
                capacity: self.capacity,
                start,
                len: page_len,
                committed: false,
            }
        };

        if !stable && !self.inner.validate_regular_file_cache() {
            return None;
        }

        // Reserve before allocating, release the mutex before inner I/O,
        // and free the buffer before releasing a failed reservation.
        let mut data = Vec::new();
        data.try_reserve_exact(page_len).ok()?;
        data.resize(page_len, 0);
        let mut data = data.into_boxed_slice();
        match self.inner.read_at(start, &mut data) {
            Ok(n) if n == page_len => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return None,
            _ => {
                if let Ok(mut cache) = self.cache.lock() {
                    // Remember recent failed speculations, not their errors.
                    // Every caller still makes its exact read on these pages.
                    if cache.failed.len() == MAX_FAILED_PAGES {
                        cache.failed.pop_front();
                    }
                    cache.failed.push_back(start);
                }
                return None;
            }
        }
        if !stable && !self.inner.cacheable_regular_file() {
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
        // Regular-file caching is a caller's explicit immutable-evidence
        // assumption, not a lifetime-long guarantee for parser speculation.
        // Forward only the inner source's stronger read-ahead capability.
        self.inner.supports_read_ahead()
    }

    fn supports_read_at_coalescing(&self) -> bool {
        self.supports_read_ahead() && self.inner.supports_read_at_coalescing()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        // A failed speculation (including Interrupted) never supplies the
        // result of the raw read: only the original request can do that.
        let len = buf.len();
        if self
            .with_page(offset, len, false, |data| buf.copy_from_slice(data))
            .is_some()
        {
            return Ok(len);
        }
        self.inner.read_at(offset, buf)
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if let Some(()) = self.with_page(offset, buf.len(), true, |data| buf.copy_from_slice(data))
        {
            return Ok(());
        }
        self.inner.read_exact_at(offset, buf)
    }

    fn read_slice(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        if let Some(data) = self.with_page(offset, len, true, <[u8]>::to_vec) {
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
    // Recent failed speculative fills, oldest first.
    failed: VecDeque<u64>,
    // Bytes allocated for in-flight fills.
    pending_bytes: usize,
    // Bytes held by resident pages.
    used: usize,
}

struct Page {
    start: u64,
    data: Box<[u8]>,
}

struct Fill<'a> {
    cache: &'a Mutex<Cache>,
    capacity: usize,
    start: u64,
    len: usize,
    committed: bool,
}

impl Fill<'_> {
    fn commit(mut self, data: Box<[u8]>) {
        if let Ok(mut cache) = self.cache.lock() {
            while cache.used > self.capacity - self.len || cache.pages.len() >= MAX_PAGES {
                let Some(victim) = cache.pages.pop_back() else {
                    break;
                };
                cache.used -= victim.data.len();
            }
            cache.used += self.len;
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
            }
        }
    }
}

#[cfg(test)]
mod tests;
