//! Bounded pre-faulted buffer pool for zero-page-fault BOS pack assembly.
//!
//! `PackBufPool` recycles `Vec<u8>` buffers sized up to `DIRECT_MAX_PACK_BYTES`
//! (typically 8 MiB packs). Buffers are wrapped in `PooledPackBuf`, which implements
//! `AsRef<[u8]>` and converts zero-copy into `bytes::Bytes` via `Bytes::from_owner`.
//! When `reqwest`/`hyper` finishes sending the HTTP PUT body and drops the `Bytes`,
//! `PooledPackBuf::drop` clears the vector (preserving its already-faulted physical
//! pages) and returns it to the pool under a strict byte budget.

use bytes::Bytes;
use dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES;
use std::sync::{Arc, Mutex};

/// Default pool ceiling (128 MiB = 16 × 8 MiB packs so 8-16 concurrent 8 MiB packs never churn mmap/munmap).
pub const DEFAULT_PACK_BUF_POOL_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Default pool floor (32 MiB = 4 × 8 MiB packs) when sizing dynamically from `bos_max_concurrency * pack_limit`.
pub const DEFAULT_PACK_BUF_POOL_MIN_BYTES: usize = 32 * 1024 * 1024;
/// Default minimum buffer capacity worth caching in `PackBufPool` (buffers <= 2 MiB
/// already recycle in glibc arenas under `M_MMAP_THRESHOLD = 2 MiB`; we pool >= 256 KiB
/// so medium and full 4–16 MiB packs stay pre-faulted across flush waves).
pub const DEFAULT_PACK_BUF_POOL_MIN_CAP: usize = 256 * 1024;
/// Maximum number of idle pre-faulted buffers kept warm once write pressure drops
/// (`in_flight == 0` or periodic flush completion), keeping up to 16 × 8 MiB pack buffers
/// warm without `mmap`/`munmap` churn during multi-connection striped uploads.
pub const DEFAULT_PACK_BUF_POOL_WARM_BUFS: usize = 16;

struct PoolState {
    buffers: Vec<Vec<u8>>,
    cached_bytes: usize,
    in_flight: usize,
}

struct PackBufPoolInner {
    max_cached_bytes: usize,
    min_pool_cap: usize,
    max_buf_cap: usize,
    max_warm_bufs: usize,
    state: Mutex<PoolState>,
}

/// Thread-safe bounded pool of reusable pre-faulted byte buffers.
#[derive(Clone)]
pub struct PackBufPool {
    inner: Arc<PackBufPoolInner>,
}

impl PackBufPool {
    /// Create a pool with default minimum capacity (`256 KiB`) and `max_buf_cap = DIRECT_MAX_PACK_BYTES`.
    pub fn new(max_cached_bytes: usize) -> Self {
        Self::with_limits(
            max_cached_bytes,
            DEFAULT_PACK_BUF_POOL_MIN_CAP,
            DIRECT_MAX_PACK_BYTES,
        )
    }

    /// Create a pool with explicit byte ceiling, minimum cached capacity, and maximum buffer capacity.
    pub fn with_limits(max_cached_bytes: usize, min_pool_cap: usize, max_buf_cap: usize) -> Self {
        let max_warm_bufs = if max_cached_bytes == 0 {
            0
        } else if min_pool_cap == 0 {
            DEFAULT_PACK_BUF_POOL_WARM_BUFS
        } else {
            (max_cached_bytes / min_pool_cap).min(DEFAULT_PACK_BUF_POOL_WARM_BUFS)
        };
        Self {
            inner: Arc::new(PackBufPoolInner {
                max_cached_bytes,
                min_pool_cap,
                max_buf_cap: max_buf_cap.max(min_pool_cap),
                max_warm_bufs,
                state: Mutex::new(PoolState {
                    buffers: Vec::new(),
                    cached_bytes: 0,
                    in_flight: 0,
                }),
            }),
        }
    }

    /// Check out an empty buffer with capacity `>= min_cap`, preferring the tightest
    /// pre-faulted pooled buffer whose capacity does not exceed `max(2 * min_cap, 512 KiB)`.
    pub fn checkout(&self, min_cap: usize) -> PooledPackBuf {
        let max_acceptable = min_cap.saturating_mul(2).max(512 * 1024);
        let reused = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.in_flight = st.in_flight.saturating_add(1);
            if min_cap > 0 && self.inner.max_cached_bytes > 0 {
                let mut best_idx: Option<usize> = None;
                let mut best_cap: usize = usize::MAX;
                for (idx, buf) in st.buffers.iter().enumerate() {
                    let cap = buf.capacity();
                    if cap >= min_cap && cap <= max_acceptable && cap < best_cap {
                        best_cap = cap;
                        best_idx = Some(idx);
                        if cap == min_cap {
                            break;
                        }
                    }
                }
                best_idx.map(|idx| {
                    let mut buf = st.buffers.swap_remove(idx);
                    st.cached_bytes = st.cached_bytes.saturating_sub(buf.capacity());
                    buf.clear();
                    buf
                })
            } else {
                None
            }
        };

        let buf = reused.unwrap_or_else(|| Vec::with_capacity(min_cap));
        PooledPackBuf {
            buf,
            pool: Arc::clone(&self.inner),
        }
    }

    /// Release all currently idle cached buffers back to the allocator / OS.
    pub fn trim(&self) -> usize {
        let drained = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let freed = st.cached_bytes;
            st.cached_bytes = 0;
            let bufs = std::mem::take(&mut st.buffers);
            (freed, bufs)
        };
        drop(drained.1);
        drained.0
    }

    /// Trim idle cached buffers down to at most `max_bufs` most-recently-returned buffers,
    /// releasing excess allocations back to the allocator / OS outside the pool mutex.
    pub fn trim_to(&self, max_bufs: usize) -> usize {
        let (freed, evicted) = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.buffers.len() <= max_bufs {
                return 0;
            }
            let excess = st.buffers.len() - max_bufs;
            let mut freed = 0usize;
            let mut evicted = Vec::with_capacity(excess);
            for buf in st.buffers.drain(..excess) {
                freed = freed.saturating_add(buf.capacity());
                evicted.push(buf);
            }
            st.cached_bytes = st.cached_bytes.saturating_sub(freed);
            (freed, evicted)
        };
        drop(evicted);
        freed
    }

    /// Proactively trim idle buffers down to the warm-pool ceiling (`min(max_pool_bufs, 16)`).
    pub fn trim_idle(&self) -> usize {
        self.trim_to(self.inner.max_warm_bufs)
    }

    /// Configured maximum total capacity bytes cached idle in the pool.
    pub fn max_cached_bytes(&self) -> usize {
        self.inner.max_cached_bytes
    }

    /// Configured maximum warm idle buffers retained when write pressure drops.
    pub fn max_warm_bufs(&self) -> usize {
        self.inner.max_warm_bufs
    }

    /// Current total capacity bytes cached idle in the pool.
    pub fn cached_bytes(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cached_bytes
    }

    /// Current number of buffers cached idle in the pool.
    pub fn cached_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buffers
            .len()
    }

    /// Current number of buffers checked out and still in flight.
    pub fn in_flight_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .in_flight
    }
}

/// Owned pack buffer backed by [`PackBufPool`]. Automatically returns its backing
/// `Vec<u8>` to the pool upon `Drop` (including when wrapped inside `bytes::Bytes`
/// via `Bytes::from_owner`).
pub struct PooledPackBuf {
    buf: Vec<u8>,
    pool: Arc<PackBufPoolInner>,
}

impl PooledPackBuf {
    #[inline]
    pub fn extend_from_slice(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Convert zero-copy into `bytes::Bytes`, keeping `self` as the backing owner so
    /// the physical pages return to [`PackBufPool`] once the last `Bytes` clone drops.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for PooledPackBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledPackBuf {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        let cap = buf.capacity();
        let eligible = cap > 0
            && cap >= self.pool.min_pool_cap
            && cap <= self.pool.max_buf_cap
            && self.pool.max_cached_bytes > 0;
        if eligible {
            buf.clear();
        }
        let mut to_drop: Vec<Vec<u8>> = Vec::new();
        {
            let mut st = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
            st.in_flight = st.in_flight.saturating_sub(1);
            if eligible && st.cached_bytes.saturating_add(cap) <= self.pool.max_cached_bytes {
                st.cached_bytes += cap;
                st.buffers.push(buf);
            } else if cap > 0 {
                to_drop.push(buf);
            }
            if st.in_flight == 0 && st.buffers.len() > self.pool.max_warm_bufs {
                let excess = st.buffers.len() - self.pool.max_warm_bufs;
                let mut freed = 0usize;
                for evicted in st.buffers.drain(..excess) {
                    freed = freed.saturating_add(evicted.capacity());
                    to_drop.push(evicted);
                }
                st.cached_bytes = st.cached_bytes.saturating_sub(freed);
            }
        }
        drop(to_drop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_buf_pool_proactive_idle_trim_keeps_at_most_sixteen_warm_buffers() {
        // 128 MiB cap, 256 KiB min_cap -> max_warm_bufs == 16.
        let pool = PackBufPool::new(DEFAULT_PACK_BUF_POOL_MAX_BYTES);
        assert_eq!(pool.max_cached_bytes(), 128 * 1024 * 1024);
        assert_eq!(pool.max_warm_bufs(), DEFAULT_PACK_BUF_POOL_WARM_BUFS);
        assert_eq!(pool.max_warm_bufs(), 16);

        // Simulate a burst of 20 concurrent 1 MiB pack buffers checked out simultaneously.
        let mut checked_out: Vec<PooledPackBuf> =
            (0..20).map(|_| pool.checkout(1024 * 1024)).collect();
        assert_eq!(pool.in_flight_count(), 20);
        assert_eq!(pool.cached_count(), 0);

        // Drop the first 19 while 1 remains in flight -> write pressure is still active,
        // so all 19 recycle into the pool for immediate reuse by concurrent waves.
        for _ in 0..19 {
            checked_out.pop();
        }
        assert_eq!(pool.in_flight_count(), 1);
        assert_eq!(pool.cached_count(), 19);
        assert_eq!(pool.cached_bytes(), 19 * 1024 * 1024);

        // Dropping the last in-flight buffer transitions write pressure to idle (`in_flight == 0`)
        // and proactively trims excess buffers down to `max_warm_bufs` (16).
        checked_out.pop();
        assert_eq!(pool.in_flight_count(), 0);
        assert_eq!(pool.cached_count(), 16);
        assert_eq!(pool.cached_bytes(), 16 * 1024 * 1024);
    }

    #[test]
    fn pack_buf_pool_small_and_zero_buffers_keep_in_flight_balanced_and_trim_to_works() {
        let pool = PackBufPool::with_limits(16 * 1024 * 1024, 256 * 1024, 8 * 1024 * 1024);

        // Checkout 18 large buffers + 1 unpooled small buffer (64 KiB) + 1 zero-cap buffer.
        let mut large: Vec<PooledPackBuf> = (0..18).map(|_| pool.checkout(512 * 1024)).collect();
        let small = pool.checkout(64 * 1024);
        let zero = pool.checkout(0);
        assert_eq!(pool.in_flight_count(), 20);

        // Return all 18 large buffers while small + zero are still checked out.
        large.clear();
        assert_eq!(pool.in_flight_count(), 2);
        assert_eq!(pool.cached_count(), 18);

        // Manual `trim_to(17)` trims exactly 1 oldest buffer while still active.
        let freed_one = pool.trim_to(17);
        assert_eq!(freed_one, 512 * 1024);
        assert_eq!(pool.cached_count(), 17);

        // Dropping small and zero brings `in_flight` to 0 and triggers idle trim to 16.
        drop(small);
        assert_eq!(pool.in_flight_count(), 1);
        assert_eq!(pool.cached_count(), 17);
        drop(zero);
        assert_eq!(pool.in_flight_count(), 0);
        assert_eq!(pool.cached_count(), 16);
        assert_eq!(pool.cached_bytes(), 16 * 512 * 1024);

        // Explicit `trim_to(2)` and full `trim()` release remaining capacity accurately.
        assert_eq!(pool.trim_to(2), 14 * 512 * 1024);
        assert_eq!(pool.cached_count(), 2);
        assert_eq!(pool.trim(), 2 * 512 * 1024);
        assert_eq!(pool.cached_count(), 0);
        assert_eq!(pool.cached_bytes(), 0);
    }

    #[test]
    fn pack_buf_pool_small_budget_caps_warm_bufs_to_min_max_pool_bufs_and_4() {
        // Pool cap = 512 KiB, min_cap = 256 KiB -> max_pool_bufs = 2 -> max_warm_bufs = min(2, 4) = 2.
        let pool = PackBufPool::with_limits(512 * 1024, 256 * 1024, 8 * 1024 * 1024);
        assert_eq!(pool.max_warm_bufs(), 2);

        let bufs: Vec<PooledPackBuf> = (0..5).map(|_| pool.checkout(256 * 1024)).collect();
        drop(bufs);
        assert_eq!(pool.in_flight_count(), 0);
        assert_eq!(pool.cached_count(), 2);
        assert_eq!(pool.cached_bytes(), 512 * 1024);
    }
}
