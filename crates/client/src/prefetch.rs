//! Client-side landing cache for mount-time pushed blobs.
//!
//! The server pushes whole-file contents for recently hot files at mount
//! (`MountPrefetch`). Each file arrives as one `PrefetchBlobMeta` followed by
//! strictly ordered `PrefetchBlobData` frames starting at offset 0; this cache
//! keeps the contiguous received prefix per inode and answers reads that fall
//! entirely inside it, which removes the data-plane round trip.
//!
//! Consistency:
//! - the entry is bound to the `(size, mtime_ns)` version seen at push time;
//!   `observe_stat` drops it as soon as a lookup/getattr observes a different
//!   version (cross-client change or own metadata refresh);
//! - own writes truncate the cached prefix at the first changed byte, so a
//!   read-after-write never sees pre-write bytes;
//! - `invalidate` drops the whole inode (truncate/fallocate);
//! - a TTL bounds staleness for changes never observed through metadata.
//!
//! Memory: the cache reserves its whole byte limit from the client's shared
//! memory budget at creation, and every entry lives inside that reservation.
//! Dropped bytes are accounted immediately, so the cache can never exceed it.

use crate::{BudgetGuard, Error, MemoryBudget, Result};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

/// Version and size of one pushed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobMeta {
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: u64,
}

struct Entry {
    /// Contiguous bytes received from offset 0.
    data: Vec<u8>,
    /// File size at push time; `data.len() == size` means complete.
    size: u64,
    mtime_ns: u64,
    expires: Instant,
    tick: u64,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<u64, Entry>,
    order: BTreeMap<u64, u64>,
    tick: u64,
    used: usize,
    hits: u64,
    misses: u64,
    hit_bytes: u64,
    started: u64,
    finished: u64,
    invalidations: u64,
    evictions: u64,
    expired: u64,
    protocol_errors: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub hits: u64,
    pub misses: u64,
    pub hit_bytes: u64,
    pub blobs_started: u64,
    pub blobs_complete: u64,
    pub invalidations: u64,
    pub evictions: u64,
    pub expired: u64,
    pub protocol_errors: u64,
    pub files: usize,
    pub used: usize,
    pub limit: usize,
}

impl Snapshot {
    /// Reads served locally divided by all local lookups (hits + misses).
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

pub struct PrefetchCache {
    inner: Mutex<Inner>,
    limit: usize,
    ttl: Duration,
    /// Number of live entries, mirrored outside the lock so an empty cache
    /// (the common case) costs one relaxed load per read instead of a mutex.
    live: AtomicUsize,
    /// Keeps the whole cache limit reserved from the shared client budget for
    /// the mount's lifetime.
    _budget: BudgetGuard,
}

impl PrefetchCache {
    /// Reserve `limit` bytes from the client's shared memory budget. Fails
    /// with EBUSY when the budget cannot cover it; the mount then runs without
    /// a prefetch cache instead of oversubscribing memory.
    pub fn new(limit: usize, ttl: Duration, budget: &Arc<MemoryBudget>) -> Result<Arc<Self>> {
        if limit == 0 {
            return Err(Error::new(libc::EINVAL, "prefetch cache limit is zero"));
        }
        let guard = budget
            .try_reserve(limit)
            .ok_or_else(|| Error::new(libc::EBUSY, "prefetch cache budget unavailable"))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner::default()),
            limit,
            ttl,
            live: AtomicUsize::new(0),
            _budget: guard,
        }))
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn remove(&self, inner: &mut Inner, ino: u64) -> Option<Entry> {
        let entry = inner.entries.remove(&ino)?;
        inner.order.remove(&entry.tick);
        inner.used = inner.used.saturating_sub(entry.data.len());
        self.live.fetch_sub(1, Ordering::Relaxed);
        Some(entry)
    }

    fn bump(&self, inner: &mut Inner, ino: u64) {
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        if let Some(entry) = inner.entries.get_mut(&ino) {
            let old = entry.tick;
            entry.tick = tick;
            inner.order.remove(&old);
            inner.order.insert(tick, ino);
        }
    }

    /// Start (or restart) one file. No payload is buffered yet.
    pub fn begin(&self, meta: BlobMeta) {
        let mut inner = self.lock();
        self.remove(&mut inner, meta.ino);
        inner.tick = inner.tick.wrapping_add(1);
        let tick = inner.tick;
        inner.started = inner.started.saturating_add(1);
        inner.entries.insert(
            meta.ino,
            Entry {
                data: Vec::new(),
                size: meta.size,
                mtime_ns: meta.mtime_ns,
                expires: Instant::now() + self.ttl,
                tick,
            },
        );
        inner.order.insert(tick, meta.ino);
        self.live.fetch_add(1, Ordering::Relaxed);
        if meta.size == 0 {
            inner.finished = inner.finished.saturating_add(1);
        }
    }

    /// Append one in-order frame. Out-of-order or oversized data aborts the
    /// entry (protocol violation) and returns false; the caller falls back to
    /// ordinary reads for that file.
    pub fn append(&self, ino: u64, offset: u64, data: &[u8], last: bool) -> bool {
        let mut inner = self.lock();
        let Some(entry) = inner.entries.get(&ino) else {
            return false;
        };
        if offset != entry.data.len() as u64
            || entry.data.len() as u64 + data.len() as u64 > entry.size
        {
            self.remove(&mut inner, ino);
            inner.protocol_errors = inner.protocol_errors.saturating_add(1);
            return false;
        }
        // Make room: evict least-recently-used files (never the one growing,
        // unless it alone exceeds the limit — then the push is dropped).
        while inner.used.saturating_add(data.len()) > self.limit {
            let Some((_, victim)) = inner.order.iter().next().map(|(t, i)| (*t, *i)) else {
                break;
            };
            if victim == ino {
                self.remove(&mut inner, ino);
                inner.evictions = inner.evictions.saturating_add(1);
                return false;
            }
            if self.remove(&mut inner, victim).is_some() {
                inner.evictions = inner.evictions.saturating_add(1);
            }
        }
        let Some(entry) = inner.entries.get_mut(&ino) else {
            return false;
        };
        if entry.data.try_reserve(data.len()).is_err() {
            self.remove(&mut inner, ino);
            inner.protocol_errors = inner.protocol_errors.saturating_add(1);
            return false;
        }
        entry.data.extend_from_slice(data);
        let complete = entry.data.len() as u64 == entry.size;
        inner.used += data.len();
        self.bump(&mut inner, ino);
        if complete && last {
            inner.finished = inner.finished.saturating_add(1);
        }
        true
    }

    /// The stream ended before the promised size: drop partial data.
    pub fn abort(&self, ino: u64) {
        let mut inner = self.lock();
        self.remove(&mut inner, ino);
    }

    /// Serve `[offset, offset+len)` from the cached prefix, when present and
    /// unexpired. Counts hits/misses; `hit_bytes` is the saved backend bytes.
    pub fn get(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        if self.live.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut inner = self.lock();
        let now = Instant::now();
        let Some(entry) = inner.entries.get(&ino) else {
            inner.misses = inner.misses.saturating_add(1);
            return None;
        };
        if now >= entry.expires {
            self.remove(&mut inner, ino);
            inner.expired = inner.expired.saturating_add(1);
            inner.misses = inner.misses.saturating_add(1);
            return None;
        }
        let end = match offset.checked_add(len as u64) {
            Some(end) => end,
            None => {
                inner.misses = inner.misses.saturating_add(1);
                return None;
            }
        };
        if end > entry.data.len() as u64 {
            inner.misses = inner.misses.saturating_add(1);
            return None;
        }
        let out = entry.data[offset as usize..end as usize].to_vec();
        inner.hits = inner.hits.saturating_add(1);
        inner.hit_bytes = inner.hit_bytes.saturating_add(len as u64);
        self.bump(&mut inner, ino);
        Some(out)
    }

    /// Own write to `[offset, offset+len)`: bytes at or after `offset` are no
    /// longer trustworthy, so keep only the prefix before it.
    pub fn write_range(&self, ino: u64, offset: u64, len: usize) {
        if len == 0 {
            return;
        }
        let mut inner = self.lock();
        let (dropped, empty) = {
            let Some(entry) = inner.entries.get_mut(&ino) else {
                return;
            };
            if offset >= entry.data.len() as u64 {
                return; // pure append behind the cached prefix
            }
            let keep = (offset as usize).min(entry.data.len());
            let dropped = entry.data.len() - keep;
            entry.data.truncate(keep);
            (dropped, entry.data.is_empty())
        };
        inner.used = inner.used.saturating_sub(dropped);
        inner.invalidations = inner.invalidations.saturating_add(1);
        if empty {
            self.remove(&mut inner, ino);
        }
    }

    /// Truncate/fallocate: every byte may have changed.
    pub fn invalidate(&self, ino: u64) {
        let mut inner = self.lock();
        if self.remove(&mut inner, ino).is_some() {
            inner.invalidations = inner.invalidations.saturating_add(1);
        }
    }

    /// Version comparison against an observed stat: differing size or mtime
    /// means the pushed bytes are stale.
    pub fn observe_stat(&self, ino: u64, size: u64, mtime_ns: u64) {
        let mut inner = self.lock();
        let stale = inner
            .entries
            .get(&ino)
            .is_some_and(|entry| entry.size != size || entry.mtime_ns != mtime_ns);
        if stale && self.remove(&mut inner, ino).is_some() {
            inner.invalidations = inner.invalidations.saturating_add(1);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.lock();
        Snapshot {
            hits: inner.hits,
            misses: inner.misses,
            hit_bytes: inner.hit_bytes,
            blobs_started: inner.started,
            blobs_complete: inner.finished,
            invalidations: inner.invalidations,
            evictions: inner.evictions,
            expired: inner.expired,
            protocol_errors: inner.protocol_errors,
            files: inner.entries.len(),
            used: inner.used,
            limit: self.limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(limit: usize) -> Arc<PrefetchCache> {
        PrefetchCache::new(limit, Duration::from_secs(300), &MemoryBudget::new(1 << 20)).unwrap()
    }

    fn push(cache: &PrefetchCache, ino: u64, data: &[u8]) {
        cache.begin(BlobMeta {
            ino,
            size: data.len() as u64,
            mtime_ns: 7,
        });
        assert!(cache.append(ino, 0, data, true));
    }

    #[test]
    fn serves_ranges_from_pushed_blob() {
        let cache = cache(1 << 16);
        push(&cache, 9, b"hello world");
        assert_eq!(cache.get(9, 0, 5).unwrap(), b"hello");
        assert_eq!(cache.get(9, 6, 5).unwrap(), b"world");
        assert!(cache.get(9, 6, 6).is_none(), "range beyond the blob misses");
        let snapshot = cache.snapshot();
        assert_eq!(snapshot.hits, 2);
        assert_eq!(snapshot.hit_bytes, 10);
        assert_eq!(snapshot.misses, 1);
        assert_eq!(snapshot.blobs_complete, 1);
        assert_eq!(snapshot.hit_ratio(), 2.0 / 3.0);
    }

    #[test]
    fn out_of_order_or_oversized_frames_abort_the_entry() {
        let cache = cache(1 << 16);
        cache.begin(BlobMeta {
            ino: 4,
            size: 8,
            mtime_ns: 1,
        });
        assert!(!cache.append(4, 2, b"xx", false), "offset must be 0 first");
        assert!(cache.get(4, 0, 1).is_none());
        assert_eq!(cache.snapshot().protocol_errors, 1);
        cache.begin(BlobMeta {
            ino: 5,
            size: 4,
            mtime_ns: 1,
        });
        assert!(cache.append(5, 0, b"ab", false));
        assert!(!cache.append(5, 2, b"cde", true), "frame exceeds size");
    }

    #[test]
    fn partial_prefix_serves_until_the_stream_breaks() {
        let cache = cache(1 << 16);
        cache.begin(BlobMeta {
            ino: 6,
            size: 10,
            mtime_ns: 1,
        });
        assert!(cache.append(6, 0, b"01234", false));
        assert_eq!(cache.get(6, 0, 5).unwrap(), b"01234");
        assert!(cache.get(6, 3, 5).is_none(), "beyond received prefix");
        // Stream died: the prefix must not survive as if complete.
        cache.abort(6);
        assert!(cache.get(6, 0, 1).is_none());
    }

    #[test]
    fn own_writes_keep_the_prefix_before_the_write() {
        let cache = cache(1 << 16);
        push(&cache, 7, b"abcdefgh");
        cache.write_range(7, 4, 2);
        assert_eq!(cache.get(7, 0, 4).unwrap(), b"abcd");
        assert!(cache.get(7, 0, 5).is_none());
        // A write fully past the cached bytes leaves the prefix intact.
        push(&cache, 8, b"xy");
        cache.write_range(8, 8, 1);
        assert_eq!(cache.get(8, 0, 2).unwrap(), b"xy");
    }

    #[test]
    fn observed_version_change_invalidates() {
        let cache = cache(1 << 16);
        push(&cache, 10, b"content");
        cache.observe_stat(10, 7, 7);
        assert!(cache.get(10, 0, 7).is_some(), "same version stays");
        cache.observe_stat(10, 8, 8);
        assert!(cache.get(10, 0, 1).is_none());
        assert_eq!(cache.snapshot().invalidations, 1);
    }

    #[test]
    fn expiry_and_lru_bound_the_cache() {
        let cache = PrefetchCache::new(6, Duration::from_millis(1), &MemoryBudget::new(1 << 20))
            .unwrap();
        push(&cache, 1, b"aaa");
        push(&cache, 2, b"bbb");
        // Third blob evicts the least recently used (1, never read).
        push(&cache, 3, b"ccc");
        assert!(cache.get(1, 0, 3).is_none());
        assert!(cache.get(2, 0, 3).is_some());
        assert!(cache.get(3, 0, 3).is_some());
        assert_eq!(cache.snapshot().evictions, 1);
        std::thread::sleep(Duration::from_millis(5));
        assert!(cache.get(2, 0, 1).is_none(), "expired entries miss");
        assert!(cache.snapshot().expired >= 1);
    }

    #[test]
    fn budget_reservation_is_exclusive() {
        let budget = MemoryBudget::new(1024);
        let _cache = PrefetchCache::new(768, Duration::from_secs(60), &budget).unwrap();
        let error = match PrefetchCache::new(512, Duration::from_secs(60), &budget) {
            Ok(_) => panic!("the second reservation must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code, libc::EBUSY);
    }
}
