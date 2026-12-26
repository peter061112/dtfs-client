//! Tier-1 RAM Write-Coalescing Overlay, Tier-2 NVMe Disk Spill & Reordering,
//! Client-Side SHA-256 Deduplication, 4-16 MiB Pack Assembler, and Direct Read Materializer.

use crate::{
    bos_pool::{loc_digest, sha256_hex, BosPool, PutObject, EMPTY_SHA256},
    buf_pool::{PackBufPool, DEFAULT_PACK_BUF_POOL_MIN_BYTES},
    cache::CacheManager,
    config::Config,
    meta_client::MetaClient,
    metrics::Metrics,
    qos::{ClientQosController, LocalQosLimits},
    rss_governor::{RssGovernorHooks, RssPressureLevel},
};
use dtfs_proto_types::{
    constants::CHUNK,
    direct::{
        DirectCommitBatchReply, DirectCommitBatchRequest, DirectMtimeMode, DirectObjectLoc,
        DirectPackCommit, DirectPackMember, DirectReadExtent, DirectReadPlan, DirectReadPlanItem,
        DirectWriteCommit, EffectiveMountPolicy, DIRECT_MAX_COMMIT_PACKS, DIRECT_MAX_COMMIT_WRITES,
        DIRECT_MAX_LEASE_KEYS, DIRECT_MAX_PACK_BYTES,
    },
    Error, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, Notify, Semaphore};

const OVERLAY_PAGE: usize = 4096;
const OVERLAY_RECORD: usize = 1 + OVERLAY_PAGE;
const OVERLAY_MAGIC: &[u8; 8] = b"DTSOVL\0\x01";
const OVERLAY_MAX_PAGES: usize = 16;
const BARRIER_ENOENT_RETRIES: usize = 20;
const BARRIER_ENOENT_DELAY_MS: u64 = 25;
pub(crate) const MAX_FLUSH_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FLUSH_BATCH_CHUNKS: usize = 4096;
pub(crate) const MAX_BG_FLUSH_CONCURRENCY: usize = 8;
/// Maximum concurrent disjoint full-chunk upload waves allowed for a single large inode.
pub(crate) const MAX_SINGLE_INODE_CONCURRENT_WAVES: usize = 6;
/// Wave size for concurrent single-inode full-chunk striped uploads (16 MiB = 4 × 4 MiB PUTs
/// for 16..=128 MiB bursts, keeping peak in-flight RAM bounded across up to 6 concurrent waves).
const SINGLE_INODE_STRIPE_WAVE_BYTES: u64 = 16 * 1024 * 1024;
/// Independent payload budget for all flush producers of one data engine.
/// Accommodates two full 64 MiB waves or eight streaming stripes. Dirty
/// spans, cache residency and physical pack copies have separate lifetimes.
const FLUSH_MATERIALIZATION_LIMIT: u64 =
    SINGLE_INODE_STRIPE_WAVE_BYTES * MAX_BG_FLUSH_CONCURRENCY as u64;
/// Maximum bounded wait for soft streaming RAM backpressure before falling back to NVMe spill.
const STREAMING_BACKPRESSURE_MAX_WAIT: Duration = Duration::from_millis(250);
/// Cooldown after a Tier-2 NVMe stage spill ENOSPC/IO error to avoid CPU/disk spin storms.
const SPILL_ERROR_COOLDOWN: Duration = Duration::from_secs(5);
/// Double-buffered leader-follower concurrency for Group-Commit `BarrierFlushCoalescer`.
const MAX_BARRIER_FLIGHT: usize = 2;
/// Maximum waiters drained in one coalesced small-file barrier flush wave.
const MAX_BARRIER_COALESCE_WAITERS: usize = 512;
const DEFAULT_UPLOAD_LEASE_TTL_SECS: u64 = 300;
/// Minimum idle age before a non-barrier background wave flushes partial (< 1 MiB) tail
/// chunks, letting sequential writes coalesce to full 1 MiB chunks before uploading to BOS.
pub(crate) const PARTIAL_CHUNK_COALESCE_AGE: Duration = Duration::from_millis(80);
/// Tier-3 NVMe CAS write-admission ceilings: skip write-time NVMe CAS persistence on
/// bulk streaming waves (>= 16 MiB) or large small-file waves (>= 512 chunks) or while
/// Tier-2 NVMe stage spill is active, keeping cold-read CAS and normal <= 16 MiB files intact.
const CAS_WRITE_ADMIT_MAX_WAVE_BYTES: u64 = 16 * 1024 * 1024;
const CAS_WRITE_ADMIT_MAX_CHUNKS: usize = 512;
const FRESH_INODES_MAX_ENTRIES: usize = 65_536;
const KNOWN_ZERO_FROM_MAX_ENTRIES: usize = 16_384;
const L1_HASH_COPY_STRIPE: usize = 32 * 1024;
const SEQ_TRACKER_CAP: usize = 4096;
const PREFETCH_LOOKAHEAD_CHUNKS: u64 = 16;
const PREFETCH_LOOKAHEAD_MID_CHUNKS: u64 = 32;
const PREFETCH_LOOKAHEAD_MAX_CHUNKS: u64 = 64;
const PREFETCH_SKIP_DISK_CAS_STREAK: u32 = 16;
const MAX_CONCURRENT_PREFETCH_JOBS: usize = 8;
const MAX_CONCURRENT_SPILL_JOBS: usize = 8;
const SPARSE_RANGE_READ_THRESHOLD: usize = 64 * 1024;
const MAX_SHA256_FILE_SIZE: u64 = 2 * 1024 * 1024 * 1024;
static STAGE_SPILL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Provider returning authoritative `(mount_id, claim_epoch)` for claim-epoch fencing
/// on `DirectCommitBatchRequest` and `pending_enoent` retries.
pub type ClaimEpochProvider = Arc<dyn Fn() -> (u64, u64) + Send + Sync>;

/// Verified immutable Tier-3 NVMe CAS backing file handle for Linux 6.9+ `FUSE_PASSTHROUGH`.
#[derive(Debug)]
pub struct PassthroughCasFile {
    pub file: std::fs::File,
    pub digest: String,
    pub generation: u64,
    pub size: u64,
}

/// Non-overlapping, coalesced dirty byte ranges within a single 1 MiB chunk `[0..CHUNK)`.
#[derive(Debug, Clone, Default)]
struct DirtySpans {
    spans: BTreeMap<usize, Vec<u8>>,
}

impl DirtySpans {
    fn insert(&mut self, start: usize, data: &[u8]) -> isize {
        if data.is_empty() {
            return 0;
        }
        let end = start + data.len();
        debug_assert!(end <= CHUNK);

        // Fast path 1: empty map.
        if self.spans.is_empty() {
            self.spans.insert(start, data.to_vec());
            return data.len() as isize;
        }

        // Fast path 2: sequential append directly onto the immediately preceding span,
        // with no following span overlapping [start, end].
        let has_next_overlap = self
            .spans
            .range(start..=end)
            .next()
            .is_some();
        if !has_next_overlap {
            if let Some((&prev_start, prev_vec)) = self.spans.range_mut(..start).next_back() {
                if prev_start + prev_vec.len() == start {
                    prev_vec.extend_from_slice(data);
                    return data.len() as isize;
                }
            }
        }

        // General path: merge all existing spans overlapping or adjacent to [start, end].
        let mut to_merge: Vec<usize> = Vec::new();
        let mut merged_start = start;
        let mut merged_end = end;

        // Check at most one span starting strictly before `start`.
        if let Some((&ps, pv)) = self.spans.range(..start).next_back() {
            let pe = ps + pv.len();
            if pe >= start {
                to_merge.push(ps);
                merged_start = merged_start.min(ps);
                merged_end = merged_end.max(pe);
            }
        }
        // Check all spans starting in [start, end].
        for (&s, v) in self.spans.range(start..=end) {
            let e = s + v.len();
            to_merge.push(s);
            merged_end = merged_end.max(e);
        }

        let mut old_bytes = 0usize;
        let mut merged = vec![0u8; merged_end - merged_start];
        for k in to_merge {
            if let Some(v) = self.spans.remove(&k) {
                old_bytes += v.len();
                let off = k - merged_start;
                merged[off..off + v.len()].copy_from_slice(&v);
            }
        }
        let write_off = start - merged_start;
        merged[write_off..write_off + data.len()].copy_from_slice(data);
        let new_bytes = merged.len();
        self.spans.insert(merged_start, merged);
        new_bytes as isize - old_bytes as isize
    }

    fn byte_len(&self) -> usize {
        self.spans.values().map(Vec::len).sum()
    }

    fn is_full_chunk(&self) -> bool {
        self.spans.len() == 1
            && self
                .spans
                .get(&0)
                .is_some_and(|v| v.len() == CHUNK)
    }

    fn max_end(&self) -> usize {
        self.spans
            .iter()
            .next_back()
            .map_or(0, |(s, v)| *s + v.len())
    }

    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Truncate all spans to `[0..limit)`. Returns bytes removed.
    fn truncate(&mut self, limit: usize) -> usize {
        let mut removed = 0usize;
        let to_drop: Vec<usize> = self.spans.range(limit..).map(|(&k, _)| k).collect();
        for k in to_drop {
            if let Some(v) = self.spans.remove(&k) {
                removed += v.len();
            }
        }
        if let Some((&s, v)) = self.spans.range_mut(..limit).next_back() {
            if s + v.len() > limit {
                let keep = limit - s;
                removed += v.len() - keep;
                v.truncate(keep);
            }
        }
        removed
    }

    fn covers_range(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        if let Some((&s, v)) = self.spans.range(..=start).next_back() {
            s <= start && s + v.len() >= end
        } else {
            false
        }
    }

    fn deserialize(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(Error::new(libc::EIO, "corrupt stage spill header"));
        }
        let count = u32::from_be_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let mut at = 4usize;
        let mut spans = BTreeMap::new();
        for _ in 0..count {
            if at + 8 > bytes.len() {
                return Err(Error::new(libc::EIO, "corrupt stage spill record"));
            }
            let start = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            let len = u32::from_be_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
            at += 8;
            if at + len > bytes.len() || start + len > CHUNK {
                return Err(Error::new(libc::EIO, "corrupt stage spill payload"));
            }
            spans.insert(start, bytes[at..at + len].to_vec());
            at += len;
        }
        Ok(Self { spans })
    }
}

/// Refcounted RAII handle to a Tier-2 NVMe stage spill file.
///
/// Shared via `Arc<SpillFile>` across `ChunkStorage::Spilled`, `FlushingBatch`,
/// and concurrent `InodeOverlaySnapshot` readers so a spill file is NEVER unlinked
/// while any reader or reloader holds a reference, and unlinks automatically once
/// the last `Arc<SpillFile>` drops while decrementing `spill_used_bytes`.
#[derive(Debug)]
pub(crate) struct SpillFile {
    pub(crate) path: PathBuf,
    reserved_bytes: u64,
    spill_used_bytes: Option<Arc<AtomicU64>>,
    metrics: Option<Arc<Metrics>>,
    spill_done: Option<Arc<Notify>>,
}

impl SpillFile {
    fn tracked(
        path: PathBuf,
        reserved_bytes: u64,
        spill_used_bytes: Arc<AtomicU64>,
        metrics: Arc<Metrics>,
        spill_done: Arc<Notify>,
    ) -> Self {
        Self {
            path,
            reserved_bytes,
            spill_used_bytes: Some(spill_used_bytes),
            metrics: Some(metrics),
            spill_done: Some(spill_done),
        }
    }

    #[cfg(test)]
    fn untracked(path: PathBuf) -> Self {
        Self {
            path,
            reserved_bytes: 0,
            spill_used_bytes: None,
            metrics: None,
            spill_done: None,
        }
    }
}

impl Drop for SpillFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        if self.reserved_bytes > 0 {
            if let Some(counter) = &self.spill_used_bytes {
                let prev = counter.fetch_sub(self.reserved_bytes, Ordering::AcqRel);
                let rem = prev.saturating_sub(self.reserved_bytes);
                if let Some(m) = &self.metrics {
                    m.spill_used_bytes.store(rem, Ordering::Relaxed);
                }
            }
            if let Some(notify) = &self.spill_done {
                notify.notify_waiters();
            }
        }
    }
}

/// Lock-free atomic budget capping total concurrent in-flight data-plane payload bytes
/// (`max_inflight_data_bytes`).
struct InflightDataBudget {
    used: AtomicU64,
    limit: u64,
    notify: Notify,
    metrics: Arc<Metrics>,
}

struct InflightDataPermit {
    budget: Arc<InflightDataBudget>,
    bytes: u64,
}

impl Drop for InflightDataPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let prev = self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
            let rem = prev.saturating_sub(self.bytes);
            self.budget
                .metrics
                .inflight_data_bytes
                .store(rem, Ordering::Relaxed);
            self.budget.notify.notify_waiters();
        }
    }
}

impl InflightDataBudget {
    fn new(limit: u64, metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            used: AtomicU64::new(0),
            limit,
            notify: Notify::new(),
            metrics,
        })
    }

    async fn acquire(
        self: &Arc<Self>,
        bytes: u64,
        timeout: Duration,
    ) -> Result<InflightDataPermit> {
        if self.limit == 0 || bytes == 0 {
            return Ok(InflightDataPermit {
                budget: Arc::clone(self),
                bytes: 0,
            });
        }
        let charge = bytes.min(self.limit);
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut cur = self.used.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_add(charge);
                if next > self.limit {
                    break;
                }
                match self
                    .used
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => {
                        self.metrics
                            .inflight_data_bytes
                            .store(next, Ordering::Relaxed);
                        return Ok(InflightDataPermit {
                            budget: Arc::clone(self),
                            bytes: charge,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || tokio::time::timeout(rem, notified).await.is_err() {
                self.metrics
                    .dirty_backpressure_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EAGAIN,
                    "max_inflight_data_bytes backpressure timeout",
                ));
            }
        }
    }

    fn used_bytes(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
}

/// Immutable, `Arc`-shared snapshot of a chunk's dirty byte spans.
///
/// Converting a mutable [`DirtySpans`] into [`FrozenSpans`] moves each span's `Vec<u8>`
/// header into `Arc<Vec<u8>>` with ZERO byte copies. Both `ChunkStorage::Spilling` and
/// `ChunkStorage::Frozen` (in-flight `FlushingBatch`) share `Arc<FrozenSpans>` so
/// `execute_flush_batch`, `CacheManager`, `PendingEnoentCommit`, and concurrent read
/// overlays operate zero-copy without cloning 100+ GiB of chunk payloads.
#[derive(Debug)]
struct FrozenSpans {
    spans: BTreeMap<usize, Arc<Vec<u8>>>,
    byte_len: usize,
    max_end: usize,
    is_full_chunk: bool,
}

impl FrozenSpans {
    /// Save dirty page provenance before the read/modify/write step fills
    /// untouched holes with bytes indistinguishable from explicit zeros.
    fn written_pages(&self, final_len: usize) -> Option<[u64; 4]> {
        if self.is_full_chunk || self.spans.get(&0).is_some_and(|v| v.len() == final_len) {
            return None;
        }
        let mut words = [0u64; 4];
        for (&offset, span) in &self.spans {
            if !span.is_empty() {
                for page in offset / 4096..(offset + span.len()).div_ceil(4096) {
                    words[page / 64] |= 1 << (page % 64);
                }
            }
        }
        Some(words)
    }

    fn from_dirty(ds: DirtySpans) -> Self {
        let mut spans = BTreeMap::new();
        let mut byte_len = 0usize;
        let mut max_end = 0usize;
        for (start, mut data) in ds.spans {
            // Trim bloated doubled Vec capacity before wrapping in Arc<Vec<u8>> (which is
            // later shared directly into Tier-1 RamCache) so small sequential-append chunks
            // never pin 2x spare capacity in RAM.
            if data.capacity() > data.len().saturating_add(4096)
                && data.len().saturating_mul(4) < data.capacity().saturating_mul(3)
            {
                data.shrink_to_fit();
            }
            byte_len += data.len();
            max_end = max_end.max(start + data.len());
            spans.insert(start, Arc::new(data));
        }
        let is_full_chunk =
            spans.len() == 1 && spans.get(&0).is_some_and(|v| v.len() == CHUNK);
        Self {
            spans,
            byte_len,
            max_end,
            is_full_chunk,
        }
    }

    fn from_single_zero(data: Arc<Vec<u8>>) -> Self {
        let len = data.len();
        let mut spans = BTreeMap::new();
        if len > 0 {
            spans.insert(0, data);
        }
        Self {
            spans,
            byte_len: len,
            max_end: len,
            is_full_chunk: len == CHUNK,
        }
    }

    #[inline]
    fn byte_len(&self) -> usize {
        self.byte_len
    }

    #[inline]
    fn max_end(&self) -> usize {
        self.max_end
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[inline]
    fn is_full_chunk(&self) -> bool {
        self.is_full_chunk
    }

    /// Zero-copy span extraction when this chunk consists of a single span starting at
    /// byte offset `0` (covers 100% of full 1 MiB chunks AND 100% of fresh small files!).
    #[inline]
    fn single_zero_span(&self) -> Option<Arc<Vec<u8>>> {
        if self.spans.len() == 1 {
            self.spans.get(&0).cloned()
        } else {
            None
        }
    }

    /// Merge into the owned RMW materialization, never into a cached or frozen
    /// source. Keep the zero-filled fallback for growth and spare capacity so
    /// a truncated tail cannot resurface or pin uncharged bytes in the cache.
    fn overlay_owned_base(&self, base: Vec<u8>) -> Arc<Vec<u8>> {
        let final_len = base.len().max(self.max_end());
        let mut buf = if base.len() == final_len && base.capacity() == final_len {
            base
        } else {
            let mut fresh = vec![0u8; final_len];
            fresh[..base.len()].copy_from_slice(&base);
            fresh
        };
        for (&start, data) in &self.spans {
            buf[start..start + data.len()].copy_from_slice(data);
        }
        Arc::new(buf)
    }

    fn covers_range(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        if let Some((&s, v)) = self.spans.range(..=start).next_back() {
            s <= start && s + v.len() >= end
        } else {
            false
        }
    }

    fn to_dirty_spans(&self) -> DirtySpans {
        let mut spans = BTreeMap::new();
        for (&start, data) in &self.spans {
            spans.insert(start, (**data).clone());
        }
        DirtySpans { spans }
    }

    fn serialized_len(&self) -> u64 {
        4u64.saturating_add(
            self.spans
                .values()
                .map(|v| 8u64.saturating_add(v.len() as u64))
                .sum::<u64>(),
        )
    }

    fn serialize(&self) -> Vec<u8> {
        let total = 4 + self
            .spans
            .values()
            .map(|v| 8 + v.len())
            .sum::<usize>();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(self.spans.len() as u32).to_be_bytes());
        for (&start, data) in &self.spans {
            out.extend_from_slice(&(start as u32).to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }
}

#[derive(Debug, Clone)]
enum ChunkStorage {
    Ram(DirtySpans),
    /// Immutable zero-copy frozen spans (used inside in-flight `FlushingBatch` and
    /// restored uncollided chunks; detached back to `Ram` only if mutated later).
    Frozen(Arc<FrozenSpans>),
    /// Tier-2 NVMe spill write is running on `tokio::task::spawn_blocking` outside `WriteState` Mutex.
    /// Reads and flushes hit `spans` in memory without blocking; once the blocking write finishes,
    /// `Spilling` swaps atomically to `Spilled` if `spill_id` still matches.
    Spilling {
        spill_id: u64,
        spans: Arc<FrozenSpans>,
    },
    Spilled {
        file: Arc<SpillFile>,
        disk_bytes: u64,
        spans_meta: Vec<(usize, usize)>,
    },
}

/// Operations on server allocation metadata, independent of the bytes copied
/// into an RMW buffer. An untouched page inherits the server's allocation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PageDelta {
    written: [u64; 4],
    punched: [u64; 4],
}

impl PageDelta {
    fn validate_write(data: &[u8], mode: DirectMtimeMode) -> Result<()> {
        if matches!(mode, DirectMtimeMode::Punch | DirectMtimeMode::PunchTail)
            && data.iter().any(|&byte| byte != 0)
        {
            return Err(Error::new(libc::EINVAL, "nonzero data in punch write"));
        }
        Ok(())
    }

    fn record(&mut self, start: usize, len: usize, mode: DirectMtimeMode) {
        if len == 0 {
            return;
        }
        let end = start + len;
        let (first, stop, punch) = match mode {
            DirectMtimeMode::Punch => (start.div_ceil(OVERLAY_PAGE), end / OVERLAY_PAGE, true),
            DirectMtimeMode::PunchTail => (
                start.div_ceil(OVERLAY_PAGE),
                end.div_ceil(OVERLAY_PAGE),
                true,
            ),
            _ => (start / OVERLAY_PAGE, end.div_ceil(OVERLAY_PAGE), false),
        };
        let (set, clear) = if punch {
            (&mut self.punched, &mut self.written)
        } else {
            (&mut self.written, &mut self.punched)
        };
        for page in first..stop {
            let bit = 1u64 << (page % 64);
            set[page / 64] |= bit;
            clear[page / 64] &= !bit;
        }
    }

    fn from_commit(write: &DirectWriteCommit) -> Self {
        let mut pages = Self::default();
        if let Some(written) = write.written_pages {
            pages.written = written;
        } else {
            pages.record(0, write.chunk_len as usize, DirectMtimeMode::Now);
        }
        pages.punched = write.punched_pages.unwrap_or_default();
        pages
    }

    fn truncate(&mut self, len: usize) {
        let count = len.div_ceil(OVERLAY_PAGE);
        for i in 0..4 {
            let keep = count.saturating_sub(i * 64).min(64);
            let mask = u64::MAX.checked_shr((64 - keep) as u32).unwrap_or(0);
            self.written[i] &= mask;
            self.punched[i] &= mask;
        }
    }

    fn overlay(&mut self, newer: Self) {
        for i in 0..4 {
            self.written[i] = (self.written[i] & !newer.punched[i]) | newer.written[i];
            self.punched[i] = (self.punched[i] & !newer.written[i]) | newer.punched[i];
        }
    }
}

#[derive(Debug, Clone)]
struct DirtyChunk {
    storage: ChunkStorage,
    // Ordinary writes need no extra allocation. Keep exceptional provenance
    // here so freeze, spill and reload can change storage without losing it.
    pages: Option<Box<PageDelta>>,
    /// When set, committed base bytes at offsets >= limit were truncated away before these writes.
    base_truncated_at: Option<usize>,
    /// Tracks whether `(ino, cidx)` is currently queued in `WriteState::ram_spill_queue`
    /// so each RAM chunk appears at most once in the FIFO spill queue.
    in_spill_queue: bool,
}

impl DirtyChunk {
    fn new_ram() -> Self {
        Self {
            storage: ChunkStorage::Ram(DirtySpans::default()),
            pages: None,
            base_truncated_at: None,
            in_spill_queue: false,
        }
    }

    fn page_delta(&self) -> PageDelta {
        if let Some(pages) = &self.pages {
            return **pages;
        }
        let mut pages = PageDelta::default();
        let mut add = |s, len| pages.record(s, len, DirectMtimeMode::Now);
        match &self.storage {
            ChunkStorage::Ram(spans) => {
                for (&s, data) in &spans.spans {
                    add(s, data.len());
                }
            }
            ChunkStorage::Frozen(spans) | ChunkStorage::Spilling { spans, .. } => {
                for (&s, data) in &spans.spans {
                    add(s, data.len());
                }
            }
            ChunkStorage::Spilled { spans_meta, .. } => {
                for &(s, len) in spans_meta {
                    add(s, len);
                }
            }
        }
        pages
    }

    /// Called before inserting bytes. A punch modifies allocation only for
    /// complete pages; partially zeroed edges retain their prior state.
    fn mark_pages(&mut self, offset: usize, len: usize, mode: DirectMtimeMode) {
        if matches!(mode, DirectMtimeMode::Punch | DirectMtimeMode::PunchTail) {
            if self.pages.is_none() {
                self.pages = Some(Box::new(self.page_delta()));
            }
        } else if offset == 0 && len == CHUNK {
            self.pages = None;
        }
        if let Some(pages) = &mut self.pages {
            pages.record(offset, len, mode);
        }
    }

    fn merge_older_pages(&mut self, mut older: PageDelta, keep_len: usize) {
        older.truncate(keep_len);
        older.overlay(self.page_delta());
        self.pages = Some(Box::new(older));
    }

    fn ram_bytes(&self) -> u64 {
        match &self.storage {
            ChunkStorage::Ram(s) => s.byte_len() as u64,
            ChunkStorage::Frozen(spans) => spans.byte_len() as u64,
            ChunkStorage::Spilling { spans, .. } => spans.byte_len() as u64,
            ChunkStorage::Spilled { .. } => 0,
        }
    }

    fn spilling_ram_bytes(&self) -> u64 {
        match &self.storage {
            ChunkStorage::Spilling { spans, .. } => spans.byte_len() as u64,
            _ => 0,
        }
    }

    fn disk_bytes(&self) -> u64 {
        match &self.storage {
            ChunkStorage::Ram(_) | ChunkStorage::Frozen(_) | ChunkStorage::Spilling { .. } => 0,
            ChunkStorage::Spilled { disk_bytes, .. } => *disk_bytes,
        }
    }

    /// Only a proven zero base avoids a read of the old 1 MiB chunk. Even
    /// here a sparse write can require zero fill up to the end of its span.
    fn materialized_bound(&self) -> u64 {
        if self.base_truncated_at == Some(0) {
            self.max_end() as u64
        } else {
            CHUNK as u64
        }
    }

    /// Retain the original dirty/spill bound as well as the RMW bound.
    fn wave_cost(&self) -> u64 {
        self.materialized_bound()
            .max(self.ram_bytes().saturating_add(self.disk_bytes()))
    }

    fn is_full_chunk(&self) -> bool {
        match &self.storage {
            ChunkStorage::Ram(s) => s.is_full_chunk(),
            ChunkStorage::Frozen(spans) => spans.is_full_chunk(),
            ChunkStorage::Spilling { spans, .. } => spans.is_full_chunk(),
            ChunkStorage::Spilled { spans_meta, .. } => {
                spans_meta.len() == 1 && spans_meta[0] == (0, CHUNK)
            }
        }
    }

    fn max_end(&self) -> usize {
        match &self.storage {
            ChunkStorage::Ram(s) => s.max_end(),
            ChunkStorage::Frozen(spans) => spans.max_end(),
            ChunkStorage::Spilling { spans, .. } => spans.max_end(),
            ChunkStorage::Spilled { spans_meta, .. } => spans_meta
                .iter()
                .map(|&(s, l)| s.saturating_add(l))
                .max()
                .unwrap_or(0),
        }
    }

    fn covers_range(&self, start: usize, end: usize) -> bool {
        match &self.storage {
            ChunkStorage::Ram(s) => s.covers_range(start, end),
            ChunkStorage::Frozen(spans) => spans.covers_range(start, end),
            ChunkStorage::Spilling { spans, .. } => spans.covers_range(start, end),
            ChunkStorage::Spilled { spans_meta, .. } => {
                if start >= end {
                    return true;
                }
                spans_meta
                    .iter()
                    .any(|&(s, l)| s <= start && s + l >= end)
            }
        }
    }

    fn spill_file(&self) -> Option<Arc<SpillFile>> {
        match &self.storage {
            ChunkStorage::Ram(_) | ChunkStorage::Frozen(_) | ChunkStorage::Spilling { .. } => None,
            ChunkStorage::Spilled { file, .. } => Some(Arc::clone(file)),
        }
    }

    /// Load dirty spans asynchronously as zero-copy `Arc<FrozenSpans>`, offloading NVMe
    /// spill reads to `tokio::task::spawn_blocking` outside `WriteState` Mutex.
    async fn load_spans_async(&self) -> Result<Arc<FrozenSpans>> {
        match &self.storage {
            ChunkStorage::Ram(s) => Ok(Arc::new(FrozenSpans::from_dirty(s.clone()))),
            ChunkStorage::Frozen(spans) => Ok(Arc::clone(spans)),
            ChunkStorage::Spilling { spans, .. } => Ok(Arc::clone(spans)),
            ChunkStorage::Spilled { file, .. } => {
                let ds = load_spill_file_async(Arc::clone(file)).await?;
                Ok(Arc::new(FrozenSpans::from_dirty(ds)))
            }
        }
    }

    /// Zero-copy freeze `Ram` or `Spilling` storage into `Frozen(Arc<FrozenSpans>)`
    /// when moving chunks into an immutable `FlushingBatch`. Returns `spilling_ram_bytes`
    /// detached from any active `Spilling` state.
    fn freeze_in_place(&mut self) -> u64 {
        let prev = std::mem::replace(&mut self.storage, ChunkStorage::Ram(DirtySpans::default()));
        match prev {
            ChunkStorage::Ram(spans) => {
                self.storage = ChunkStorage::Frozen(Arc::new(FrozenSpans::from_dirty(spans)));
                0
            }
            ChunkStorage::Frozen(spans) => {
                self.storage = ChunkStorage::Frozen(spans);
                0
            }
            ChunkStorage::Spilling { spans, .. } => {
                let rb = spans.byte_len() as u64;
                self.storage = ChunkStorage::Frozen(spans);
                rb
            }
            other @ ChunkStorage::Spilled { .. } => {
                self.storage = other;
                0
            }
        }
    }

    /// Convert an in-flight `Spilling` chunk back into owned `Ram` (zero disk I/O).
    fn detach_spilling_into_ram(&mut self) -> u64 {
        if let ChunkStorage::Spilling { spans, .. } = &self.storage {
            let rb = spans.byte_len() as u64;
            let owned = spans.to_dirty_spans();
            self.storage = ChunkStorage::Ram(owned);
            rb
        } else {
            0
        }
    }

    /// Ensure an in-memory chunk (`Ram`, `Frozen`, or `Spilling`) is mutable `ChunkStorage::Ram`,
    /// returning any `spilling_ram_bytes` freed. Uses `Arc::try_unwrap` when unshared to avoid
    /// copying chunk payloads.
    fn ensure_ram_mut(&mut self) -> u64 {
        match &self.storage {
            ChunkStorage::Ram(_) | ChunkStorage::Spilled { .. } => 0,
            ChunkStorage::Spilling { .. } => self.detach_spilling_into_ram(),
            ChunkStorage::Frozen(_) => {
                let prev =
                    std::mem::replace(&mut self.storage, ChunkStorage::Ram(DirtySpans::default()));
                if let ChunkStorage::Frozen(arc_frozen) = prev {
                    let dirty = match Arc::try_unwrap(arc_frozen) {
                        Ok(frozen) => {
                            let mut map = BTreeMap::new();
                            for (start, arc_vec) in frozen.spans {
                                let v = Arc::try_unwrap(arc_vec).unwrap_or_else(|a| (*a).clone());
                                map.insert(start, v);
                            }
                            DirtySpans { spans: map }
                        }
                        Err(arc_frozen) => arc_frozen.to_dirty_spans(),
                    };
                    self.storage = ChunkStorage::Ram(dirty);
                }
                0
            }
        }
    }
}

struct SpillJob {
    ino: u64,
    cidx: u64,
    spill_id: u64,
    path: PathBuf,
    ram_bytes: u64,
    reserved_disk_bytes: u64,
    spans: Arc<FrozenSpans>,
}

struct SpillFlightGuard {
    in_flight: Arc<AtomicU64>,
    done: Arc<Notify>,
}

impl Drop for SpillFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.done.notify_waiters();
    }
}

#[derive(Debug, Clone)]
struct DirtyInode {
    chunks: BTreeMap<u64, DirtyChunk>,
    max_size: u64,
    truncated_to: Option<u64>,
    exact_size: bool,
    mtime_mode: DirectMtimeMode,
    mtime_ns: u64,
    last_touched: Instant,
    mount_id: u64,
    /// Exact ordered index, one key per full MiB. A blocked full overwrite
    /// cannot force each stripe to rescan a long prefix of partial chunks.
    full_chunks: BTreeSet<u64>,
    /// Key inside `WriteState::dirty_touch_order` (`0` when not currently in `st.dirty`).
    touch_seq: u64,
}

impl DirtyInode {
    fn new(mount_id: u64, mtime_mode: DirectMtimeMode, mtime_ns: u64) -> Self {
        Self {
            chunks: BTreeMap::new(),
            max_size: 0,
            truncated_to: None,
            exact_size: false,
            mtime_mode,
            mtime_ns,
            last_touched: Instant::now(),
            mount_id,
            full_chunks: BTreeSet::new(),
            touch_seq: 0,
        }
    }

    fn rebuild_full_chunks(&mut self) {
        self.full_chunks = self.chunks.iter()
            .filter_map(|(&idx, dc)| dc.is_full_chunk().then_some(idx))
            .collect();
    }

    /// Scan at most the next wave plus one chunk, even for a very large
    /// sparse inode. Never sum the whole remaining suffix on each split.
    fn whole_wave_cost(&self, remaining_bytes: u64, remaining_chunks: usize) -> Option<u64> {
        if self.chunks.len() > remaining_chunks {
            return None;
        }
        let mut bytes = 0u64;
        for chunk in self.chunks.values() {
            bytes = bytes.checked_add(chunk.wave_cost())?;
            if bytes > remaining_bytes {
                return None;
            }
        }
        Some(bytes)
    }

    /// Select only the keys this stripe can take. A full chunk skipped
    /// because of an outstanding write must be reconsidered on the next pass.
    fn full_key_prefix(
        &self,
        inflight: Option<&InodeInflightState>,
        mut remaining: u64,
    ) -> Vec<u64> {
        let mut keys = Vec::new();
        for &idx in &self.full_chunks {
            if inflight.is_some_and(|state| state.chunks.contains(&idx)) {
                continue;
            }
            let Some(left) = remaining.checked_sub(self.chunks[&idx].wave_cost()) else {
                break;
            };
            keys.push(idx);
            remaining = left;
            if remaining < CHUNK as u64 {
                break;
            }
        }
        keys
    }

    /// True if this dirty inode must flush as an exclusive single-wave barrier (cannot be
    /// split across concurrent multi-wave uploads):
    /// - `exact_size`: explicit unaligned shrink tail commit,
    /// - `DirectMtimeMode::Set`: explicit `utimensat` timestamp ordering (`R1-P2-2`),
    /// - `truncated_to > 0`: non-zero truncate limit that must never zero-fill sibling waves (`R1-P0-2`).
    #[inline]
    fn blocks_concurrent_multi_wave(&self) -> bool {
        self.exact_size
            || self.mtime_mode == DirectMtimeMode::Set
            || self.truncated_to.is_some_and(|ts| ts > 0)
    }
}

#[derive(Debug, Default)]
struct InodeInflightState {
    /// Exact set of chunk indices currently in flight across active waves for this inode.
    chunks: HashSet<u64>,
    /// Number of active inflight waves touching this inode (`1..=MAX_SINGLE_INODE_CONCURRENT_WAVES`).
    waves: usize,
    /// True when an exclusive barrier wave (partial chunk, `exact_size`, `DirectMtimeMode::Set`,
    /// or `truncated_to > 0`) is in flight for this inode; no other wave may overlap with it.
    has_barrier_wave: bool,
    /// True if this inode had `> 1` concurrent waves in flight (or was split across waves)
    /// at any point during the current inflight window (`R1-P1-4`).
    saw_concurrent_waves: bool,
}

struct FlushingBatch {
    id: u64,
    inodes: BTreeMap<u64, DirtyInode>,
    discard_epochs: HashMap<u64, u64>,
    truncate_epochs: HashMap<u64, u64>,
    /// Inodes in this batch whose wave contains any partial chunk or barrier condition.
    barrier_inos: HashSet<u64>,
    /// True if this batch was extracted as a split wave (with remaining dirty chunks) OR
    /// overlapped concurrently with another wave on any inode in `inodes` (`R1-P1-4`).
    saw_concurrent_waves: AtomicBool,
    /// Total dirty payload bytes accounted to `WriteState::inflight_bytes`.
    bytes_accounted: u64,
    claim_metrics: Arc<Metrics>,
    /// Upper bound on the final materialized chunk payloads. This can
    /// exceed bytes_accounted by CHUNK / dirty-span-size for sparse writes.
    materialized_bound: u64,
    /// The serial overlay loop can temporarily retain one old Vec during
    /// growth or truncation. Charge this up front, never while holding permits.
    needs_rmw_scratch: bool,
    /// Effective pack size ceiling for this wave (adaptive 4 MiB / 8 MiB striping for large
    /// single-inode streams, bounded by `DataEngine::pack_limit`).
    adaptive_pack_limit: usize,
    /// True when this wave belongs to a streaming large-inode flush (`>= 16 MiB` total stream),
    /// so even smaller trailing waves skip Tier-3 write-time NVMe CAS admission.
    skip_write_disk_cache: bool,
}

impl Drop for FlushingBatch {
    fn drop(&mut self) {
        self.claim_metrics.flush_claimed_bytes
            .fetch_sub(self.bytes_accounted, Ordering::Relaxed);
        self.claim_metrics.flush_claimed_batches.fetch_sub(1, Ordering::Relaxed);
    }
}

struct MaterializationGuard<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
    metrics: &'a Metrics,
    bytes: u64,
}

impl Drop for MaterializationGuard<'_> {
    fn drop(&mut self) {
        self.metrics
            .flush_materialization_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct BarrierWaiter {
    ino: u64,
    tx: oneshot::Sender<Result<()>>,
}

struct BarrierCoalescerState {
    active_flights: usize,
    waiters: Vec<BarrierWaiter>,
}

struct BarrierFlightGuard<'a> {
    coalescer: &'a Mutex<BarrierCoalescerState>,
    slot_notify: &'a Notify,
}

impl Drop for BarrierFlightGuard<'_> {
    fn drop(&mut self) {
        let has_waiters = {
            let mut cs = self.coalescer.lock().unwrap_or_else(|e| e.into_inner());
            cs.active_flights = cs.active_flights.saturating_sub(1);
            !cs.waiters.is_empty()
        };
        if has_waiters {
            self.slot_notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
struct PendingEnoentCommit {
    seq: u64,
    write: DirectWriteCommit,
    mount_id: u64,
    first_seen: Instant,
    retry_attempts: u32,
    next_retry: Instant,
    discard_epoch: u64,
    truncate_epoch: u64,
    /// Finalized chunk bytes (Arc-shared with Tier-1 RAM cache). Guarantees
    /// 100% read-your-writes visibility, partial-overwrite RMW continuity, and
    /// ESTALE self-healing re-upload even for dedup-hit chunks (`loc == None`).
    bytes: Arc<Vec<u8>>,
}

const PENDING_ENOENT_MAX_AGE: Duration = Duration::from_secs(120);
const PENDING_ENOENT_MIN_CAP_BYTES: usize = 16 * 1024 * 1024;
const PENDING_ENOENT_MAX_CAP_BYTES: usize = 128 * 1024 * 1024;
const WRITEBACK_ERRORS_MAX_ENTRIES: usize = 16_384;
const MAX_SPILL_VICTIMS_PER_TRIGGER: usize = 64;
const MAX_SPILL_STALE_POPS_PER_TRIGGER: usize = 512;
const RECENT_COMMIT_TTL: Duration = Duration::from_secs(30);

#[inline]
pub(crate) fn compute_max_pending_enoent_bytes(ram_write_bytes: u64) -> usize {
    ((ram_write_bytes / 2).min(usize::MAX as u64) as usize)
        .clamp(PENDING_ENOENT_MIN_CAP_BYTES, PENDING_ENOENT_MAX_CAP_BYTES)
}

#[inline]
pub(crate) fn is_permanent_writeback_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::EACCES
            | libc::EFBIG
            | libc::EISDIR
            | libc::EINVAL
            | libc::EROFS
            | libc::EPERM
            | libc::ENOTDIR
            | libc::EBADF
    )
}
const RECENT_COMMIT_MAX_ENTRIES: usize = 65_536;
pub const PENDING_FLAG_RECENT_COMMIT: u64 = 1 << 0;
const INODE_STATE_SHARDS: usize = 64;
const FRESH_INODES_PER_SHARD_MAX: usize = FRESH_INODES_MAX_ENTRIES / INODE_STATE_SHARDS;
const KNOWN_ZERO_FROM_PER_SHARD_MAX: usize = KNOWN_ZERO_FROM_MAX_ENTRIES / INODE_STATE_SHARDS;

#[inline]
fn ino_shard(ino: u64) -> usize {
    ((ino.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 58) as usize
}

#[derive(Default)]
struct ActiveInodeShard {
    /// Exact membership mirror of `WriteState::dirty_ino_refs` for inodes hashing to this shard
    /// (`dirty`, `inflight`, `pending_enoent`, or `inflight_enoent`).
    dirty: HashSet<u64>,
    /// Exact mirror of `WriteState::recent_commits` (`ino -> committed_at`) for inodes hashing
    /// to this shard.
    recent: HashMap<u64, Instant>,
}

/// 64-sharded active-inode membership index allowing `has_dirty_inode`, `pending_size`,
/// `mark_fresh_inode`, `discard`, `snapshot_overlays`, and `try_read_from_ram_sync` to
/// short-circuit clean inodes in ~20 ns WITHOUT acquiring global `DataEngine::state.lock()`.
///
/// Lock-ordering invariant: callers may acquire a shard lock while holding `DataEngine::state`,
/// NEVER the reverse.
struct ActiveInodeShards {
    shards: [RwLock<ActiveInodeShard>; INODE_STATE_SHARDS],
}

impl ActiveInodeShards {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(ActiveInodeShard::default())),
        }
    }

    #[inline]
    fn is_dirty(&self, ino: u64) -> bool {
        if ino == 0 {
            return false;
        }
        self.shards[ino_shard(ino)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .dirty
            .contains(&ino)
    }

    #[inline]
    fn is_dirty_or_recent_any(&self, ino: u64) -> bool {
        if ino == 0 {
            return false;
        }
        let r = self.shards[ino_shard(ino)]
            .read()
            .unwrap_or_else(|e| e.into_inner());
        r.dirty.contains(&ino) || r.recent.contains_key(&ino)
    }

    /// Atomically inspect `(is_dirty, recent_commit_flag)` for `ino` under a single shard read lock.
    #[inline]
    fn query_dirty_and_recent(&self, ino: u64) -> (bool, u64) {
        if ino == 0 {
            return (false, 0);
        }
        let r = self.shards[ino_shard(ino)]
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let is_dirty = r.dirty.contains(&ino);
        let recent_flag = if r
            .recent
            .get(&ino)
            .is_some_and(|ts| ts.elapsed() <= RECENT_COMMIT_TTL)
        {
            PENDING_FLAG_RECENT_COMMIT
        } else {
            0
        };
        (is_dirty, recent_flag)
    }

    #[inline]
    fn insert_dirty(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .dirty
            .insert(ino);
    }

    #[inline]
    fn remove_dirty(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .dirty
            .remove(&ino);
    }

    #[inline]
    fn insert_recent(&self, ino: u64, ts: Instant) {
        if ino == 0 {
            return;
        }
        self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .recent
            .insert(ino, ts);
    }

    #[inline]
    fn remove_recent(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .recent
            .remove(&ino);
    }

    #[inline]
    fn remove_recent_if_ts(&self, ino: u64, expected: Instant) {
        if ino == 0 {
            return;
        }
        let mut w = self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if w.recent.get(&ino).copied() == Some(expected) {
            w.recent.remove(&ino);
        }
    }

    fn shrink_if_sparse(&self) {
        for shard in &self.shards {
            let mut w = shard.write().unwrap_or_else(|e| e.into_inner());
            if w.dirty.capacity() > 256 && w.dirty.len().saturating_mul(4) < w.dirty.capacity() {
                let target = w.dirty.len().max(64);
                w.dirty.shrink_to(target);
            }
            if w.recent.capacity() > 256 && w.recent.len().saturating_mul(4) < w.recent.capacity() {
                let target = w.recent.len().max(64);
                w.recent.shrink_to(target);
            }
        }
    }
}

#[derive(Default)]
struct FreshInodeShard {
    fresh: HashSet<u64>,
    known_zero_from: HashMap<u64, u64>,
    known_zero_from_order: VecDeque<u64>,
}

impl FreshInodeShard {
    fn set_known_zero_from(&mut self, ino: u64, offset: u64) {
        if let Some(existing) = self.known_zero_from.get_mut(&ino) {
            *existing = offset;
            return;
        }
        while self.known_zero_from.len() >= KNOWN_ZERO_FROM_PER_SHARD_MAX {
            let Some(old_ino) = self.known_zero_from_order.pop_front() else {
                self.known_zero_from.clear();
                break;
            };
            self.known_zero_from.remove(&old_ino);
        }
        self.known_zero_from.insert(ino, offset);
        self.known_zero_from_order.push_back(ino);
        if self.known_zero_from_order.len() > KNOWN_ZERO_FROM_PER_SHARD_MAX * 2 {
            let map = &self.known_zero_from;
            self.known_zero_from_order.retain(|k| map.contains_key(k));
        }
    }
}

/// 64-sharded fresh-inode & `known_zero_from` watermark table moved out of `WriteState`
/// so high-frequency `mark_fresh_inode` / `invalidate` / `discard` calls NEVER contend
/// on global `DataEngine::state.lock()`.
///
/// Lock-ordering invariant: leaf lock; callers may acquire a shard lock while holding
/// `DataEngine::state`, NEVER the reverse and NEVER while holding `ActiveInodeShards`.
struct FreshInodeShards {
    shards: [RwLock<FreshInodeShard>; INODE_STATE_SHARDS],
}

impl FreshInodeShards {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(FreshInodeShard::default())),
        }
    }

    fn mark_fresh(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let mut w = self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if w.fresh.len() >= FRESH_INODES_PER_SHARD_MAX {
            // Bounded: drop stale hints conservatively (worst case falls back to RMW).
            w.fresh.clear();
        }
        w.fresh.insert(ino);
        w.set_known_zero_from(ino, 0);
    }

    /// Consume any `fresh_inodes` mark on write, apply `known_zero_from = 0` when `accept_fresh`,
    /// and return `(accept_fresh, known_zero_from)` under at most one shard lock.
    fn consume_for_write(
        &self,
        ino: u64,
        fresh_hint: bool,
        eligible_for_fresh: bool,
    ) -> (bool, Option<u64>) {
        if ino == 0 {
            return (false, None);
        }
        let shard = &self.shards[ino_shard(ino)];
        if !fresh_hint {
            let r = shard.read().unwrap_or_else(|e| e.into_inner());
            if !r.fresh.contains(&ino) {
                return (false, r.known_zero_from.get(&ino).copied());
            }
        }
        let mut w = shard.write().unwrap_or_else(|e| e.into_inner());
        let marked_fresh = !w.fresh.is_empty() && w.fresh.remove(&ino);
        let accept_fresh = (fresh_hint || marked_fresh) && eligible_for_fresh;
        if accept_fresh {
            w.set_known_zero_from(ino, 0);
        }
        let known_zero = w.known_zero_from.get(&ino).copied();
        (accept_fresh, known_zero)
    }

    fn on_truncate(&self, ino: u64, new_size: u64) {
        if ino == 0 {
            return;
        }
        let mut w = self.shards[ino_shard(ino)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        w.fresh.remove(&ino);
        if new_size == 0 {
            w.set_known_zero_from(ino, 0);
        } else if let Some(prev) = w.known_zero_from.get_mut(&ino) {
            *prev = (*prev).min(new_size);
        }
    }

    fn advance_known_zero_from(&self, ino: u64, next_chunk_off: u64) {
        if ino == 0 {
            return;
        }
        let shard = &self.shards[ino_shard(ino)];
        {
            let r = shard.read().unwrap_or_else(|e| e.into_inner());
            match r.known_zero_from.get(&ino) {
                Some(&cur) if cur < next_chunk_off => {}
                _ => return,
            }
        }
        let mut w = shard.write().unwrap_or_else(|e| e.into_inner());
        if let Some(z) = w.known_zero_from.get_mut(&ino) {
            *z = (*z).max(next_chunk_off);
        }
    }

    fn remove(&self, ino: u64) {
        if ino == 0 {
            for shard in &self.shards {
                let mut w = shard.write().unwrap_or_else(|e| e.into_inner());
                w.fresh.clear();
                w.known_zero_from.clear();
                w.known_zero_from_order.clear();
            }
            return;
        }
        let shard = &self.shards[ino_shard(ino)];
        {
            let r = shard.read().unwrap_or_else(|e| e.into_inner());
            if !r.fresh.contains(&ino) && !r.known_zero_from.contains_key(&ino) {
                return;
            }
        }
        let mut w = shard.write().unwrap_or_else(|e| e.into_inner());
        w.fresh.remove(&ino);
        w.known_zero_from.remove(&ino);
    }

    fn shrink_if_sparse(&self) {
        for shard_lock in &self.shards {
            let mut guard = shard_lock.write().unwrap_or_else(|e| e.into_inner());
            let w = &mut *guard;
            if w.fresh.capacity() > 256 && w.fresh.len().saturating_mul(4) < w.fresh.capacity() {
                let target = w.fresh.len().max(64);
                w.fresh.shrink_to(target);
            }
            if w.known_zero_from.capacity() > 256
                && w.known_zero_from.len().saturating_mul(4) < w.known_zero_from.capacity()
            {
                let target = w.known_zero_from.len().max(64);
                w.known_zero_from.shrink_to(target);
            }
            if w.known_zero_from_order.len() > w.known_zero_from.len().saturating_mul(2).max(256) {
                let map = &w.known_zero_from;
                w.known_zero_from_order.retain(|k| map.contains_key(k));
            }
            if w.known_zero_from_order.capacity() > 512
                && w.known_zero_from_order.len().saturating_mul(4)
                    < w.known_zero_from_order.capacity()
            {
                let target = w.known_zero_from_order.len().max(128);
                w.known_zero_from_order.shrink_to(target);
            }
        }
    }

    fn get_known_zero_from(&self, ino: u64) -> Option<u64> {
        self.shards[ino_shard(ino)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .known_zero_from
            .get(&ino)
            .copied()
    }

    #[cfg(test)]
    fn is_fresh(&self, ino: u64) -> bool {
        self.shards[ino_shard(ino)]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .fresh
            .contains(&ino)
    }

    #[cfg(test)]
    fn known_zero_from_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|e| e.into_inner()).known_zero_from.len())
            .sum()
    }
}

pub(crate) fn pending_enoent_backoff(attempts: u32) -> Duration {
    // 100ms -> 200ms -> 400ms -> 800ms -> 1600ms -> 2000ms cap.
    let shift = attempts.saturating_sub(1).min(5);
    Duration::from_millis(100u64.saturating_mul(1u64 << shift).min(2000))
}

struct WriteState {
    dirty: BTreeMap<u64, DirtyInode>,
    dirty_chunk_count: usize,
    /// Monotonic touch order (`touch_seq -> (ino, last_touched)`) for O(1) oldest-dirty
    /// eligibility / sleep-hint queries and oldest-first spill fallback.
    dirty_touch_order: BTreeMap<u64, (u64, Instant)>,
    next_touch_seq: u64,
    /// Inodes in `dirty` that currently have `!full_chunks.is_empty()` for O(1) background flush checks.
    full_chunk_dirty_inos: HashSet<u64>,
    /// FIFO queue of `(ino, chunk_index)` candidates in `Ram`/`Frozen` storage for O(1) bounded spill selection.
    ram_spill_queue: VecDeque<(u64, u64)>,
    ram_dirty_bytes: u64,
    spilling_ram_bytes: u64,
    staged_disk_bytes: u64,
    /// Total bytes across currently executing `inflight` BOS upload waves.
    inflight_bytes: u64,
    /// Cooldown deadline after a Tier-2 NVMe stage spill ENOSPC/I/O error (`P1-02`).
    spill_backoff_until: Option<Instant>,
    inflight: Vec<Arc<FlushingBatch>>,
    /// Per-inode chunk-granular inflight tracking enabling concurrent disjoint full-chunk
    /// waves while strictly serializing overlapping chunk overwrites, partial chunks, and
    /// `exact_size` shrinks (`P0-06` + multi-wave single-inode streaming).
    inflight_inos: HashMap<u64, InodeInflightState>,
    /// Indexed by `ino -> chunk_index -> PendingEnoentCommit` for O(1) read
    /// overlay lookup, write superseding, truncate trimming, and discard.
    pending_enoent: HashMap<u64, BTreeMap<u64, PendingEnoentCommit>>,
    /// Exact total payload bytes pinned by `pending_enoent`.
    pending_enoent_bytes: usize,
    /// Monotonic insertion order (`seq -> (ino, chunk_index)`) for O(log N) oldest-first
    /// byte-cap eviction of `pending_enoent`.
    pending_enoent_order: BTreeMap<u64, (u64, u64)>,
    /// Retry-deadline order (`(next_retry, seq) -> (ino, chunk_index)`) for O(1) readiness / sleep hint.
    pending_enoent_retry_order: BTreeMap<(Instant, u64), (u64, u64)>,
    /// Counts of `pending_enoent` commits currently being retried over HTTP per inode,
    /// so `truncate()` waits for them before returning and cannot race with stale retries.
    inflight_enoent: HashMap<u64, usize>,
    /// Per-inode active flush-hold refcounts (`R2-P0-3`): while `> 0`, no background or
    /// barrier flush may claim dirty chunks or retry `pending_enoent` for that inode,
    /// preventing pre-truncate dirty data resurrection across a server truncate RPC while
    /// preserving 100% of dirty bytes if the RPC fails (`EACCES`/`EROFS`).
    flush_held_inos: HashMap<u64, usize>,
    /// Bounded per-inode sticky writeback error map (FIFO-evicted at `WRITEBACK_ERRORS_MAX_ENTRIES`)
    /// surfaced & cleared on that inode's next `flush`/`fsync` or `discard`.
    writeback_errors: HashMap<u64, Error>,
    writeback_error_order: VecDeque<u64>,
    /// Reference count across (`dirty`, `inflight`, `pending_enoent`, `inflight_enoent`)
    /// mirrored into `DataEngine::active_inodes` for lock-free sharded queries.
    dirty_ino_refs: HashMap<u64, usize>,
    discard_epochs: HashMap<u64, u64>,
    truncate_epochs: HashMap<u64, u64>,
    /// Bounded recent-commit tracker (30s TTL, max 65,536 inodes) mirrored into
    /// `DataEngine::active_inodes` so post-LOOKUP cold inode instantiation detects a
    /// just-completed commit without acquiring global `WriteState` mutex.
    recent_commits: HashMap<u64, Instant>,
    recent_commit_order: VecDeque<(u64, Instant)>,
    next_batch_id: u64,
    next_pending_seq: u64,
}

impl WriteState {
    fn new() -> Self {
        Self {
            dirty: BTreeMap::new(),
            dirty_chunk_count: 0,
            dirty_touch_order: BTreeMap::new(),
            next_touch_seq: 1,
            full_chunk_dirty_inos: HashSet::new(),
            ram_spill_queue: VecDeque::new(),
            ram_dirty_bytes: 0,
            spilling_ram_bytes: 0,
            staged_disk_bytes: 0,
            inflight_bytes: 0,
            spill_backoff_until: None,
            inflight: Vec::new(),
            inflight_inos: HashMap::new(),
            pending_enoent: HashMap::new(),
            pending_enoent_bytes: 0,
            pending_enoent_order: BTreeMap::new(),
            pending_enoent_retry_order: BTreeMap::new(),
            inflight_enoent: HashMap::new(),
            flush_held_inos: HashMap::new(),
            writeback_errors: HashMap::new(),
            writeback_error_order: VecDeque::new(),
            dirty_ino_refs: HashMap::new(),
            discard_epochs: HashMap::new(),
            truncate_epochs: HashMap::new(),
            recent_commits: HashMap::new(),
            recent_commit_order: VecDeque::new(),
            next_batch_id: 1,
            next_pending_seq: 1,
        }
    }

    fn touch_dirty_inode(&mut self, ino: u64, now: Instant) {
        let Some(di) = self.dirty.get_mut(&ino) else {
            return;
        };
        if di.touch_seq != 0 {
            self.dirty_touch_order.remove(&di.touch_seq);
        }
        let seq = self.next_touch_seq;
        self.next_touch_seq = self.next_touch_seq.wrapping_add(1).max(1);
        di.last_touched = now;
        di.touch_seq = seq;
        self.dirty_touch_order.insert(seq, (ino, now));
    }

    fn sync_dirty_full_flag(&mut self, ino: u64) {
        let has_full = self.dirty.get(&ino).is_some_and(|di| !di.full_chunks.is_empty());
        if has_full {
            self.full_chunk_dirty_inos.insert(ino);
        } else {
            self.full_chunk_dirty_inos.remove(&ino);
        }
    }

    fn compact_ram_spill_queue(&mut self) {
        let dirty = &self.dirty;
        // A claim/discard followed by a new write to the same key makes
        // old queue entries look live again. Keep just the first position.
        let mut seen = HashSet::new();
        self.ram_spill_queue.retain(|&(ino, cidx)| {
            dirty
                .get(&ino)
                .and_then(|di| di.chunks.get(&cidx))
                .is_some_and(|dc| {
                    dc.in_spill_queue
                        && matches!(dc.storage, ChunkStorage::Ram(_) | ChunkStorage::Frozen(_))
                        && seen.insert((ino, cidx))
                })
        });
        if self.ram_spill_queue.capacity() > 4096
            && self.ram_spill_queue.len().saturating_mul(4) < self.ram_spill_queue.capacity()
        {
            let target = self.ram_spill_queue.len().max(1024);
            self.ram_spill_queue.shrink_to(target);
        }
    }

    fn push_ram_spill_candidate(&mut self, ino: u64, cidx: u64) {
        let limit = self.dirty_chunk_count.saturating_mul(2).max(4096);
        self.ram_spill_queue.push_back((ino, cidx));
        if self.ram_spill_queue.len() >= limit {
            self.compact_ram_spill_queue();
        }
    }

    fn insert_dirty_inode(&mut self, ino: u64, mut di: DirtyInode) {
        if let Some(old) = self.remove_dirty_inode(ino) {
            let _ = old;
        }
        di.rebuild_full_chunks();
        let seq = self.next_touch_seq;
        self.next_touch_seq = self.next_touch_seq.wrapping_add(1).max(1);
        di.touch_seq = seq;
        let touched = di.last_touched;
        let chunks_len = di.chunks.len();
        let has_full = !di.full_chunks.is_empty();
        let mut to_enqueue = Vec::new();
        for (&cidx, dc) in &mut di.chunks {
            if matches!(dc.storage, ChunkStorage::Ram(_) | ChunkStorage::Frozen(_)) {
                dc.in_spill_queue = true;
                to_enqueue.push(cidx);
            } else {
                dc.in_spill_queue = false;
            }
        }
        self.dirty.insert(ino, di);
        self.dirty_chunk_count = self.dirty_chunk_count.saturating_add(chunks_len);
        self.dirty_touch_order.insert(seq, (ino, touched));
        if has_full {
            self.full_chunk_dirty_inos.insert(ino);
        }
        for cidx in to_enqueue {
            self.push_ram_spill_candidate(ino, cidx);
        }
    }

    fn remove_dirty_inode(&mut self, ino: u64) -> Option<DirtyInode> {
        let mut di = self.dirty.remove(&ino)?;
        if di.touch_seq != 0 {
            self.dirty_touch_order.remove(&di.touch_seq);
            di.touch_seq = 0;
        }
        self.full_chunk_dirty_inos.remove(&ino);
        self.dirty_chunk_count = self.dirty_chunk_count.saturating_sub(di.chunks.len());
        if self.dirty.is_empty() {
            self.ram_spill_queue.clear();
            if self.ram_spill_queue.capacity() > 4096 {
                self.ram_spill_queue.shrink_to(0);
            }
        }
        Some(di)
    }

    fn push_inflight_batch(&mut self, batch: Arc<FlushingBatch>) -> usize {
        self.inflight_bytes = self.inflight_bytes.saturating_add(batch.bytes_accounted);
        let mut max_waves = 0usize;
        let mut newly_concurrent_inos: Vec<u64> = Vec::new();
        for (&ino, di) in &batch.inodes {
            let entry = self.inflight_inos.entry(ino).or_default();
            entry.waves = entry.waves.saturating_add(1);
            if entry.waves > 1 || batch.saw_concurrent_waves.load(Ordering::Acquire) {
                entry.saw_concurrent_waves = true;
                batch.saw_concurrent_waves.store(true, Ordering::Release);
                if entry.waves > 1 {
                    newly_concurrent_inos.push(ino);
                }
            }
            if batch.barrier_inos.contains(&ino) {
                entry.has_barrier_wave = true;
            }
            for &cidx in di.chunks.keys() {
                entry.chunks.insert(cidx);
            }
            max_waves = max_waves.max(entry.waves);
        }
        if !newly_concurrent_inos.is_empty() {
            for existing in &self.inflight {
                if newly_concurrent_inos
                    .iter()
                    .any(|ino| existing.inodes.contains_key(ino))
                {
                    existing.saw_concurrent_waves.store(true, Ordering::Release);
                }
            }
        }
        self.inflight.push(batch);
        max_waves
    }

    fn remove_inflight_batch(&mut self, batch_id: u64) {
        if let Some(pos) = self.inflight.iter().position(|b| b.id == batch_id) {
            let batch = self.inflight.remove(pos);
            self.inflight_bytes = self.inflight_bytes.saturating_sub(batch.bytes_accounted);
            for (&ino, di) in &batch.inodes {
                if let Some(entry) = self.inflight_inos.get_mut(&ino) {
                    entry.waves = entry.waves.saturating_sub(1);
                    for &cidx in di.chunks.keys() {
                        entry.chunks.remove(&cidx);
                    }
                    if entry.waves == 0 {
                        self.inflight_inos.remove(&ino);
                    } else if batch.barrier_inos.contains(&ino) {
                        entry.has_barrier_wave = self
                            .inflight
                            .iter()
                            .any(|b| b.barrier_inos.contains(&ino));
                    }
                }
            }
        }
    }

    #[inline]
    fn is_ino_inflight(&self, ino: u64) -> bool {
        self.inflight_inos.contains_key(&ino) || self.inflight_enoent.contains_key(&ino)
    }

    #[inline]
    fn is_flush_held(&self, ino: u64) -> bool {
        self.flush_held_inos.get(&ino).copied().unwrap_or(0) > 0
    }

    /// True if `ino` can legally dispatch a (possibly concurrent) full 1 MiB chunk wave
    /// without violating POSIX safety invariants:
    /// - no `inflight_enoent` retry or `flush_held_inos` active on `ino`,
    /// - `!di.blocks_concurrent_multi_wave()` (`!exact_size`, `mtime_mode != Set`,
    ///   `truncated_to <= 0`) and `!di.full_chunks.is_empty()`,
    /// - if waves are already in flight on `ino`, `!has_barrier_wave`,
    ///   `waves < MAX_SINGLE_INODE_CONCURRENT_WAVES`, and at least one full chunk is
    ///   strictly disjoint from currently in-flight chunk indices.
    fn can_extract_concurrent_full_wave(&self, ino: u64) -> bool {
        if self.inflight_enoent.contains_key(&ino) || self.is_flush_held(ino) {
            return false;
        }
        let Some(di) = self.dirty.get(&ino) else {
            return false;
        };
        if di.blocks_concurrent_multi_wave() || di.full_chunks.is_empty() {
            return false;
        }
        match self.inflight_inos.get(&ino) {
            None => true,
            Some(s) => {
                !s.has_barrier_wave
                    && s.waves < MAX_SINGLE_INODE_CONCURRENT_WAVES
                    && di
                        .full_chunks
                        .iter()
                        .any(|cidx| !s.chunks.contains(cidx))
            }
        }
    }

    fn insert_pending_enoent(
        &mut self,
        ino: u64,
        cidx: u64,
        entry: PendingEnoentCommit,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        let new_bytes = entry.bytes.len();
        let new_seq = entry.seq;
        let new_retry = entry.next_retry;
        let prev = self.pending_enoent.entry(ino).or_default().insert(cidx, entry);
        if let Some(old) = prev {
            self.pending_enoent_bytes = self.pending_enoent_bytes.saturating_sub(old.bytes.len());
            self.pending_enoent_order.remove(&old.seq);
            self.pending_enoent_retry_order
                .remove(&(old.next_retry, old.seq));
        } else {
            self.mark_dirty_ref(ino, dirty_ino_count, active_inodes);
        }
        self.pending_enoent_bytes = self.pending_enoent_bytes.saturating_add(new_bytes);
        self.pending_enoent_order.insert(new_seq, (ino, cidx));
        self.pending_enoent_retry_order
            .insert((new_retry, new_seq), (ino, cidx));
    }

    fn remove_pending_enoent_chunk(
        &mut self,
        ino: u64,
        cidx: u64,
        expected_seq: Option<u64>,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) -> Option<PendingEnoentCommit> {
        let removed = {
            let pmap = self.pending_enoent.get_mut(&ino)?;
            if let Some(seq) = expected_seq {
                if !pmap.get(&cidx).is_some_and(|e| e.seq == seq) {
                    return None;
                }
            }
            let item = pmap.remove(&cidx)?;
            if pmap.is_empty() {
                self.pending_enoent.remove(&ino);
            }
            item
        };
        self.pending_enoent_bytes = self
            .pending_enoent_bytes
            .saturating_sub(removed.bytes.len());
        self.pending_enoent_order.remove(&removed.seq);
        self.pending_enoent_retry_order
            .remove(&(removed.next_retry, removed.seq));
        self.unmark_dirty_ref(ino, 1, dirty_ino_count, active_inodes);
        Some(removed)
    }

    fn remove_pending_enoent_ino(
        &mut self,
        ino: u64,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) -> usize {
        let Some(pmap) = self.pending_enoent.remove(&ino) else {
            return 0;
        };
        let count = pmap.len();
        for item in pmap.values() {
            self.pending_enoent_bytes = self.pending_enoent_bytes.saturating_sub(item.bytes.len());
            self.pending_enoent_order.remove(&item.seq);
            self.pending_enoent_retry_order
                .remove(&(item.next_retry, item.seq));
        }
        self.unmark_dirty_ref(ino, count, dirty_ino_count, active_inodes);
        count
    }

    fn reschedule_pending_enoent(
        &mut self,
        ino: u64,
        cidx: u64,
        expected_seq: u64,
        new_next_retry: Instant,
        bump_attempts: bool,
    ) {
        if let Some(entry) = self
            .pending_enoent
            .get_mut(&ino)
            .and_then(|pmap| pmap.get_mut(&cidx))
        {
            if entry.seq == expected_seq {
                self.pending_enoent_retry_order
                    .remove(&(entry.next_retry, entry.seq));
                if bump_attempts {
                    entry.retry_attempts = entry.retry_attempts.saturating_add(1);
                }
                entry.next_retry = new_next_retry;
                self.pending_enoent_retry_order
                    .insert((new_next_retry, entry.seq), (ino, cidx));
            }
        }
    }

    fn evict_pending_enoent_to_cap(
        &mut self,
        max_bytes: usize,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
        metrics: &Metrics,
    ) -> usize {
        let mut evicted = 0usize;
        while self.pending_enoent_bytes > max_bytes {
            let Some((seq, (ino, cidx))) = self.pending_enoent_order.pop_first() else {
                break;
            };
            if let Some(old) =
                self.remove_pending_enoent_chunk(ino, cidx, Some(seq), dirty_ino_count, active_inodes)
            {
                evicted += 1;
                metrics
                    .enoent_commit_drops_total
                    .fetch_add(1, Ordering::Relaxed);
                metrics
                    .discarded_dirty_bytes_total
                    .fetch_add(old.bytes.len() as u64, Ordering::Relaxed);
            }
        }
        evicted
    }

    fn record_writeback_error(&mut self, ino: u64, err: Error, count: &AtomicU64) {
        if let Some(existing) = self.writeback_errors.get_mut(&ino) {
            *existing = err;
            return;
        }
        while self.writeback_errors.len() >= WRITEBACK_ERRORS_MAX_ENTRIES {
            let Some(old_ino) = self.writeback_error_order.pop_front() else {
                self.writeback_errors.clear();
                break;
            };
            self.writeback_errors.remove(&old_ino);
        }
        self.writeback_errors.insert(ino, err);
        self.writeback_error_order.push_back(ino);
        if self.writeback_error_order.len() > WRITEBACK_ERRORS_MAX_ENTRIES * 2 {
            let map = &self.writeback_errors;
            self.writeback_error_order.retain(|k| map.contains_key(k));
        }
        count.store(self.writeback_errors.len() as u64, Ordering::Release);
    }

    fn take_writeback_error(&mut self, ino: u64, count: &AtomicU64) -> Option<Error> {
        let err = self.writeback_errors.remove(&ino);
        if err.is_some() {
            count.store(self.writeback_errors.len() as u64, Ordering::Release);
        }
        err
    }

    fn clear_writeback_error(&mut self, ino: u64, count: &AtomicU64) {
        if self.writeback_errors.remove(&ino).is_some() {
            count.store(self.writeback_errors.len() as u64, Ordering::Release);
        }
    }

    fn note_recent_commits(
        &mut self,
        inos: impl IntoIterator<Item = u64>,
        recent_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        let now = Instant::now();
        for ino in inos {
            self.recent_commits.insert(ino, now);
            self.recent_commit_order.push_back((ino, now));
            active_inodes.insert_recent(ino, now);
        }
        self.prune_recent_commits(now, recent_count, active_inodes);
    }

    fn prune_recent_commits(
        &mut self,
        now: Instant,
        recent_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        while let Some(&(old_ino, ts)) = self.recent_commit_order.front() {
            if self.recent_commits.len() <= RECENT_COMMIT_MAX_ENTRIES
                && now.saturating_duration_since(ts) <= RECENT_COMMIT_TTL
            {
                break;
            }
            self.recent_commit_order.pop_front();
            if self.recent_commits.get(&old_ino).copied() == Some(ts) {
                self.recent_commits.remove(&old_ino);
                active_inodes.remove_recent_if_ts(old_ino, ts);
            }
        }
        if self.recent_commit_order.len() > RECENT_COMMIT_MAX_ENTRIES * 2 {
            let commits = &self.recent_commits;
            self.recent_commit_order
                .retain(|&(ino, ts)| commits.get(&ino).copied() == Some(ts));
        }
        recent_count.store(self.recent_commits.len() as u64, Ordering::Release);
    }

    fn shrink_sparse_maps(&mut self) {
        if self.ram_spill_queue.len() > self.dirty_chunk_count {
            self.compact_ram_spill_queue();
        } else if self.ram_spill_queue.capacity() > 4096
            && self.ram_spill_queue.len().saturating_mul(4) < self.ram_spill_queue.capacity()
        {
            let target = self.ram_spill_queue.len().max(1024);
            self.ram_spill_queue.shrink_to(target);
        }
        macro_rules! shrink_map {
            ($m:expr, $thresh:expr, $floor:expr) => {
                if $m.capacity() > $thresh && $m.len().saturating_mul(4) < $m.capacity() {
                    let target = $m.len().max($floor);
                    $m.shrink_to(target);
                }
            };
        }
        shrink_map!(self.full_chunk_dirty_inos, 1024, 256);
        shrink_map!(self.inflight_inos, 1024, 256);
        shrink_map!(self.pending_enoent, 1024, 256);
        shrink_map!(self.inflight_enoent, 1024, 256);
        shrink_map!(self.writeback_errors, 1024, 256);
        shrink_map!(self.writeback_error_order, 2048, 256);
        shrink_map!(self.dirty_ino_refs, 4096, 512);
        shrink_map!(self.discard_epochs, 1024, 256);
        shrink_map!(self.truncate_epochs, 1024, 256);
        shrink_map!(self.recent_commits, 4096, 1024);
        shrink_map!(self.recent_commit_order, 8192, 1024);
    }

    fn pending_enoent_count(&self) -> u64 {
        self.pending_enoent.values().map(|m| m.len() as u64).sum()
    }

    fn total_dirty_bytes(&self) -> u64 {
        self.ram_dirty_bytes
            .saturating_add(self.staged_disk_bytes)
            .saturating_add(self.pending_enoent_bytes as u64)
    }

    /// Both preflight and the final locked admission must count claimed waves.
    /// Zero disables the limit. Subtraction also rejects an oversized first write.
    fn exceeds_dirty_cap(&self, limit: u64, incoming: u64) -> bool {
        let used = self.total_dirty_bytes().saturating_add(self.inflight_bytes);
        limit != 0 && incoming > limit.saturating_sub(used)
    }

    fn queued_dirty_bytes(&self) -> u64 {
        self.ram_dirty_bytes.saturating_add(self.staged_disk_bytes)
    }

    fn inflight_has_ino(&self, target_ino: u64) -> bool {
        if target_ino == 0 {
            !self.inflight.is_empty() || !self.inflight_enoent.is_empty()
        } else {
            self.is_ino_inflight(target_ino)
        }
    }

    fn mark_dirty_ref(
        &mut self,
        ino: u64,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        self.mark_dirty_refs(ino, 1, dirty_ino_count, active_inodes);
    }

    fn mark_dirty_refs(
        &mut self,
        ino: u64,
        n: usize,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        if n == 0 {
            return;
        }
        let e = self.dirty_ino_refs.entry(ino).or_insert(0);
        if *e == 0 {
            active_inodes.insert_dirty(ino);
            dirty_ino_count.fetch_add(1, Ordering::Release);
        }
        *e = e.saturating_add(n);
    }

    fn unmark_dirty_ref(
        &mut self,
        ino: u64,
        n: usize,
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) {
        if n == 0 {
            return;
        }
        if let Some(e) = self.dirty_ino_refs.get_mut(&ino) {
            *e = e.saturating_sub(n);
            if *e == 0 {
                self.dirty_ino_refs.remove(&ino);
                self.discard_epochs.remove(&ino);
                self.truncate_epochs.remove(&ino);
                active_inodes.remove_dirty(ino);
                dirty_ino_count.fetch_sub(1, Ordering::Release);
            }
        }
    }
}

struct SeqReadEntry {
    last_chunk: u64,
    streak: u32,
    seq: u64,
}

/// Bounded per-inode sequential read detector (LRU capped at 4,096 inodes).
struct SeqReadTracker {
    entries: HashMap<u64, SeqReadEntry>,
    order: BTreeMap<u64, u64>, // lru_seq -> ino
    next_seq: u64,
}

impl SeqReadTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 1,
        }
    }

    fn record(&mut self, ino: u64, start_chunk: u64, end_chunk: u64) -> u32 {
        let span_streak = if end_chunk > start_chunk { 1 } else { 0 };
        if let Some(entry) = self.entries.get_mut(&ino) {
            let old_seq = entry.seq;
            let new_streak = if start_chunk == entry.last_chunk.saturating_add(1) {
                entry.streak.saturating_add(1).max(1)
            } else if start_chunk == entry.last_chunk && end_chunk == entry.last_chunk {
                entry.streak
            } else if start_chunk <= entry.last_chunk.saturating_add(1)
                && end_chunk > entry.last_chunk
            {
                entry.streak.saturating_add(1).max(1)
            } else {
                span_streak
            };
            entry.last_chunk = end_chunk;
            entry.streak = new_streak;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            entry.seq = seq;
            self.order.remove(&old_seq);
            self.order.insert(seq, ino);
            return new_streak;
        }
        while self.entries.len() >= SEQ_TRACKER_CAP {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            ino,
            SeqReadEntry {
                last_chunk: end_chunk,
                streak: span_streak,
                seq,
            },
        );
        self.order.insert(seq, ino);
        span_streak
    }

    fn remove(&mut self, ino: u64) {
        if let Some(old) = self.entries.remove(&ino) {
            self.order.remove(&old.seq);
        }
    }
}

struct PrefetchInflightGuard {
    inflight: Arc<Mutex<HashSet<(u64, u64)>>>,
    keys: Vec<(u64, u64)>,
}

impl Drop for PrefetchInflightGuard {
    fn drop(&mut self) {
        let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        for k in &self.keys {
            guard.remove(k);
        }
    }
}

struct InflightEnoentGuard {
    state: Arc<Mutex<WriteState>>,
    dirty_ino_count: Arc<AtomicU64>,
    active_inodes: Arc<ActiveInodeShards>,
    inflight_done: Arc<Notify>,
    counts: HashMap<u64, usize>,
}

impl Drop for InflightEnoentGuard {
    fn drop(&mut self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (&ino, &cnt) in &self.counts {
                if let Some(e) = st.inflight_enoent.get_mut(&ino) {
                    *e = e.saturating_sub(cnt);
                    if *e == 0 {
                        st.inflight_enoent.remove(&ino);
                    }
                }
                st.unmark_dirty_ref(ino, cnt, &self.dirty_ino_count, &self.active_inodes);
            }
        }
        self.inflight_done.notify_waiters();
    }
}

#[derive(Debug, Clone)]
struct TaggedWrite {
    write: DirectWriteCommit,
    mount_id: u64,
    truncate_epoch: u64,
}

struct FlushBatchResult {
    /// `(ino, chunk_index)` pairs from `batch` that are finished (committed, unlinked,
    /// discarded, stashed in `pending_enoent`, or permanently failed) and MUST NOT be
    /// restored to `st.dirty`.
    resolved_chunks: HashSet<(u64, u64)>,
    /// Inodes that encountered a permanent per-inode error (`EACCES`/`EFBIG`/`EISDIR`/
    /// `EINVAL`/`EROFS`/`EPERM`) and must be quarantined + recorded in `writeback_errors`.
    permanent_errors: HashMap<u64, Error>,
    /// Per-inode retryable errors (e.g. per-item ENOSPC/EIO/ENOENT) so coalesced
    /// barrier flush callers get strict per-inode error isolation.
    per_ino_retryable_errors: HashMap<u64, Error>,
    /// True if any uncommitted retryable chunks remain in `batch` and must be restored.
    restore_uncommitted: bool,
    /// First retryable error encountered (if any).
    retryable_error: Option<Error>,
    /// True if a barrier flush exhausted ENOENT retries and stashed live entries into
    /// `st.pending_enoent`.
    barrier_uncommitted_enoent: bool,
    /// Specific inodes that had live ENOENT entries stashed during a barrier flush.
    barrier_enoent_inos: HashSet<u64>,
}

impl FlushBatchResult {
    fn complete() -> Self {
        Self {
            resolved_chunks: HashSet::new(),
            permanent_errors: HashMap::new(),
            per_ino_retryable_errors: HashMap::new(),
            restore_uncommitted: false,
            retryable_error: None,
            barrier_uncommitted_enoent: false,
            barrier_enoent_inos: HashSet::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum WaveTarget<'a> {
    All,
    Single(u64),
    Set(&'a [u64]),
}

// A wave may remove inodes and therefore cannot hold an iterator into the
// dirty map. Seek by key instead of materializing all dirty keys every time.
impl WaveTarget<'_> {
    fn next_key(&self, st: &WriteState, cursor: &mut Option<u64>) -> Option<u64> {
        use std::ops::Bound::{Excluded, Unbounded};
        let key = match self {
            Self::All => match *cursor {
                None => *st.dirty.first_key_value()?.0,
                Some(last) => *st.dirty.range((Excluded(last), Unbounded)).next()?.0,
            },
            Self::Single(ino) if cursor.is_none() => *ino,
            Self::Single(_) => return None,
            Self::Set(inos) => {
                let index = cursor.unwrap_or(0);
                let key = *inos.get(index as usize)?;
                *cursor = Some(index + 1);
                return Some(key);
            }
        };
        *cursor = Some(key);
        Some(key)
    }
}

/// RAII guard preventing background or barrier flushes from draining `ino` across a
/// server truncate RPC (`R2-P0-3`). While held, `DataEngine::truncate` and
/// `DataEngine::stage_truncate_tail_chunk` are allowed to proceed, and dropping the guard
/// (including on RPC error such as `EACCES`/`EROFS`) unblocks flushes with ZERO dirty bytes lost.
pub struct InodeFlushHoldGuard {
    ino: u64,
    state: Arc<Mutex<WriteState>>,
    inflight_done: Arc<Notify>,
    flush_trigger: Arc<Notify>,
}

impl Drop for InodeFlushHoldGuard {
    fn drop(&mut self) {
        let has_dirty = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cnt) = st.flush_held_inos.get_mut(&self.ino) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    st.flush_held_inos.remove(&self.ino);
                }
            }
            st.dirty.contains_key(&self.ino) || st.pending_enoent.contains_key(&self.ino)
        };
        self.inflight_done.notify_waiters();
        if has_dirty {
            self.flush_trigger.notify_one();
        }
    }
}

/// RAII safety guard attached to every claimed `FlushingBatch` (`R1-P0-3`):
/// if a wave exits abnormally (cancellation or panic) BEFORE normal finalization removes it
/// from `st.inflight`, `Drop` restores all uncommitted chunks, clears `st.inflight_inos`,
/// and wakes `inflight_done` so waiters can NEVER permanently deadlock.
struct InflightBatchGuard {
    engine: Option<Arc<DataEngine>>,
    state: Arc<Mutex<WriteState>>,
    dirty_ino_count: Arc<AtomicU64>,
    active_inodes: Arc<ActiveInodeShards>,
    inflight_done: Arc<Notify>,
    metrics: Arc<Metrics>,
    batch: Option<Arc<FlushingBatch>>,
}

impl InflightBatchGuard {
    fn disarm(&mut self) {
        self.batch = None;
    }
}

impl Drop for InflightBatchGuard {
    fn drop(&mut self) {
        let Some(batch) = self.batch.take() else {
            return;
        };
        // Fast check + synchronous restore when no colliding spilled chunks need async disk I/O.
        let need_async_restore = {
            let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let st = &mut *st_guard;
            if !st.inflight.iter().any(|b| b.id == batch.id) {
                return;
            }
            let mut needs_spill_io = false;
            for (&ino, old_di) in &batch.inodes {
                let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                let snap_dep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
                let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
                if cur_dep != snap_dep || cur_tep != snap_tep {
                    continue;
                }
                if let Some(newer_di) = st.dirty.get(&ino) {
                    for (&cidx, old_dc) in &old_di.chunks {
                        if let Some(newer_dc) = newer_di.chunks.get(&cidx) {
                            if old_dc.spill_file().is_some() || newer_dc.spill_file().is_some() {
                                needs_spill_io = true;
                                break;
                            }
                        }
                    }
                }
                if needs_spill_io {
                    break;
                }
            }
            if needs_spill_io {
                true
            } else {
                let batch_saw_concurrent = batch.saw_concurrent_waves.load(Ordering::Acquire);
                let ino_had_concurrent: HashSet<u64> = batch
                    .inodes
                    .keys()
                    .copied()
                    .filter(|ino| {
                        batch_saw_concurrent
                            || st
                                .inflight_inos
                                .get(ino)
                                .is_some_and(|s| s.waves > 1 || s.saw_concurrent_waves)
                    })
                    .collect();
                st.remove_inflight_batch(batch.id);
                for (&ino, old_di) in &batch.inodes {
                    let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                    let snap_dep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
                    let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                    let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
                    if cur_dep != snap_dep || cur_tep != snap_tep {
                        st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                        continue;
                    }
                    let had_concurrent = ino_had_concurrent.contains(&ino);
                    if st.dirty.contains_key(&ino) {
                        st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                        let mut added_chunks = 0usize;
                        let mut new_spill_cands: Vec<(u64, u64)> = Vec::new();
                        {
                            let newer_di = st.dirty.get_mut(&ino).expect("checked contains_key");
                            if newer_di.mount_id == 0 && old_di.mount_id != 0 {
                                newer_di.mount_id = old_di.mount_id;
                            }
                            if let Some(ts_old) = old_di.truncated_to {
                                if !had_concurrent {
                                    for (&cidx, newer_dc) in &mut newer_di.chunks {
                                        if !old_di.chunks.contains_key(&cidx) {
                                            let c_start = cidx * (CHUNK as u64);
                                            if c_start >= ts_old {
                                                newer_dc.base_truncated_at = Some(0);
                                            } else if c_start + (CHUNK as u64) > ts_old {
                                                let lim = (ts_old - c_start) as usize;
                                                newer_dc.base_truncated_at = Some(
                                                    newer_dc
                                                        .base_truncated_at
                                                        .map_or(lim, |old| old.min(lim)),
                                                );
                                            }
                                        }
                                    }
                                    newer_di.truncated_to = Some(
                                        newer_di
                                            .truncated_to
                                            .map_or(ts_old, |old| old.min(ts_old)),
                                    );
                                }
                            }
                            for (&cidx, old_dc) in &old_di.chunks {
                                if let Some(newer_dc) = newer_di.chunks.get_mut(&cidx) {
                                    let was_full = newer_dc.is_full_chunk();
                                    let old_spans_opt = match &old_dc.storage {
                                        ChunkStorage::Ram(s) => Some(s.clone()),
                                        ChunkStorage::Frozen(spans) => Some(spans.to_dirty_spans()),
                                        ChunkStorage::Spilling { spans, .. } => {
                                            Some(spans.to_dirty_spans())
                                        }
                                        ChunkStorage::Spilled { .. } => None,
                                    };
                                    let new_spans_opt = match &newer_dc.storage {
                                        ChunkStorage::Ram(s) => Some(s.clone()),
                                        ChunkStorage::Frozen(spans) => Some(spans.to_dirty_spans()),
                                        ChunkStorage::Spilling { spans, .. } => {
                                            Some(spans.to_dirty_spans())
                                        }
                                        ChunkStorage::Spilled { .. } => None,
                                    };
                                    if let (Some(mut old_spans), Some(new_spans)) =
                                        (old_spans_opt, new_spans_opt)
                                    {
                                        if old_dc.pages.is_some() || newer_dc.pages.is_some() {
                                            newer_dc.merge_older_pages(
                                                old_dc.page_delta(),
                                                newer_dc.base_truncated_at.unwrap_or(CHUNK),
                                            );
                                        }
                                        if let Some(lim) = newer_dc.base_truncated_at {
                                            old_spans.truncate(lim);
                                        }
                                        for (&s, v) in &new_spans.spans {
                                            old_spans.insert(s, v);
                                        }
                                        let prev_ram = newer_dc.ram_bytes();
                                        let prev_spilling = newer_dc.spilling_ram_bytes();
                                        let new_ram = old_spans.byte_len() as u64;
                                        newer_dc.storage = ChunkStorage::Ram(old_spans);
                                        newer_dc.base_truncated_at = match (
                                            old_dc.base_truncated_at,
                                            newer_dc.base_truncated_at,
                                        ) {
                                            (Some(a), Some(b)) => Some(a.min(b)),
                                            (Some(a), None) => Some(a),
                                            (None, b) => b,
                                        };
                                        let now_full = newer_dc.is_full_chunk();
                                        if now_full && !was_full {
                                            newer_di.full_chunks.insert(cidx);
                                        } else if !now_full && was_full {
                                            newer_di.full_chunks.remove(&cidx);
                                        }
                                        if !newer_dc.in_spill_queue {
                                            newer_dc.in_spill_queue = true;
                                            new_spill_cands.push((ino, cidx));
                                        }
                                        st.ram_dirty_bytes = st
                                            .ram_dirty_bytes
                                            .saturating_sub(prev_ram)
                                            .saturating_add(new_ram);
                                        st.spilling_ram_bytes =
                                            st.spilling_ram_bytes.saturating_sub(prev_spilling);
                                    }
                                } else {
                                    let mut restored_dc = old_dc.clone();
                                    if restored_dc.is_full_chunk() {
                                        newer_di.full_chunks.insert(cidx);
                                    }
                                    if matches!(
                                        restored_dc.storage,
                                        ChunkStorage::Ram(_) | ChunkStorage::Frozen(_)
                                    ) {
                                        restored_dc.in_spill_queue = true;
                                        new_spill_cands.push((ino, cidx));
                                    } else {
                                        restored_dc.in_spill_queue = false;
                                    }
                                    st.ram_dirty_bytes = st
                                        .ram_dirty_bytes
                                        .saturating_add(restored_dc.ram_bytes());
                                    st.staged_disk_bytes = st
                                        .staged_disk_bytes
                                        .saturating_add(restored_dc.disk_bytes());
                                    newer_di.chunks.insert(cidx, restored_dc);
                                    added_chunks += 1;
                                }
                            }
                            newer_di.max_size = newer_di.max_size.max(old_di.max_size);
                            newer_di.exact_size |= old_di.exact_size;
                        }
                        st.dirty_chunk_count = st.dirty_chunk_count.saturating_add(added_chunks);
                        for cand in new_spill_cands {
                            st.push_ram_spill_candidate(cand.0, cand.1);
                        }
                        st.sync_dirty_full_flag(ino);
                    } else {
                        let mut restored_di = old_di.clone();
                        if had_concurrent {
                            restored_di.truncated_to = None;
                        }
                        for dc in restored_di.chunks.values() {
                            st.ram_dirty_bytes = st.ram_dirty_bytes.saturating_add(dc.ram_bytes());
                            st.staged_disk_bytes =
                                st.staged_disk_bytes.saturating_add(dc.disk_bytes());
                        }
                        restored_di.touch_seq = 0;
                        st.insert_dirty_inode(ino, restored_di);
                    }
                }
                self.metrics
                    .dirty_bytes
                    .store(st.total_dirty_bytes(), Ordering::Relaxed);
                self.metrics
                    .staged_bytes
                    .store(st.staged_disk_bytes, Ordering::Relaxed);
                false
            }
        };

        if need_async_restore {
            if let (Some(eng), Ok(handle)) =
                (self.engine.take(), tokio::runtime::Handle::try_current())
            {
                handle.spawn(async move {
                    let empty_resolved = HashSet::new();
                    let empty_perm = HashMap::new();
                    let _ = eng
                        .restore_uncommitted_batch(&batch, &empty_resolved, &empty_perm, 0)
                        .await;
                    eng.inflight_done.notify_waiters();
                });
                return;
            }
            // Fallback without runtime: clear inflight tracking so waiters never deadlock.
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.remove_inflight_batch(batch.id);
                for &ino in batch.inodes.keys() {
                    st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                }
            }
        }
        self.inflight_done.notify_waiters();
    }
}

struct ClaimedWave {
    batch: Arc<FlushingBatch>,
    guard: InflightBatchGuard,
}

impl std::ops::Deref for ClaimedWave {
    type Target = Arc<FlushingBatch>;
    fn deref(&self) -> &Self::Target {
        &self.batch
    }
}

enum ClaimWave {
    Batch(ClaimedWave, bool),
    BlockedByInflight,
    Empty,
}

struct WaveFinalDetail {
    target_perm_err: Option<Error>,
    first_perm_err: Option<Error>,
    permanent_errors: HashMap<u64, Error>,
    per_ino_retryable_errors: HashMap<u64, Error>,
    unresolved_inos: HashSet<u64>,
    retryable_error: Option<Error>,
    barrier_uncommitted_enoent: bool,
    barrier_enoent_inos: HashSet<u64>,
    any_dirty_left: bool,
}

enum TryWriteErr {
    DirtyCap,
    MissingSpills(Vec<(u64, Arc<SpillFile>)>),
    NeedsAsync,
}

/// RAII guard for active `UploadLease` IDs acquired during a flush or re-upload.
/// Runs a background renewal heartbeat every `ttl / 2` across slow BOS uploads (`P0-08`),
/// guarantees leases are NEVER leaked on early `?`, error paths, or task cancellation,
/// and aborts the heartbeat before releasing leases once commits complete.
struct UploadLeaseGuard {
    meta: Arc<MetaClient>,
    leases: Vec<(u64, String, Vec<String>)>,
    ttl_secs: u64,
    heartbeat: Option<tokio::task::JoinHandle<()>>,
}

impl UploadLeaseGuard {
    fn new(meta: Arc<MetaClient>) -> Self {
        Self {
            meta,
            leases: Vec::new(),
            ttl_secs: DEFAULT_UPLOAD_LEASE_TTL_SECS,
            heartbeat: None,
        }
    }

    fn push(&mut self, mount_id: u64, lease_id: String, keys: Vec<String>, ttl_secs: u64) {
        self.ttl_secs = ttl_secs.max(1);
        self.leases.push((mount_id, lease_id, keys));
    }

    fn start_heartbeat(&mut self, renew_interval: Duration) {
        self.stop_heartbeat();
        if self.leases.is_empty() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let meta = Arc::clone(&self.meta);
        let leases = self.leases.clone();
        let ttl_secs = self.ttl_secs;
        let interval = renew_interval.max(Duration::from_millis(20));
        self.heartbeat = Some(handle.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                for (mid, lid, keys) in &leases {
                    let _ = meta
                        .renew_upload_lease(*mid, lid.clone(), keys.clone(), ttl_secs)
                        .await;
                }
            }
        }));
    }

    fn stop_heartbeat(&mut self) {
        if let Some(h) = self.heartbeat.take() {
            h.abort();
        }
    }

    /// Return a lease ID that covers every key in `needed_keys` AND pins NO key required
    /// by any subsequent sub-batch (`future_needed_keys`), so server auto-release on commit
    /// success never unpins keys still needed by later sub-batches (`R1-P0-4` / `R2-P0-2`).
    fn find_exclusively_covering_lease(
        &self,
        needed_keys: &[String],
        future_needed_keys: &HashSet<&str>,
    ) -> Option<String> {
        for (_mid, lid, pinned) in &self.leases {
            let pinned_set: HashSet<&str> = pinned.iter().map(String::as_str).collect();
            if needed_keys.iter().all(|k| pinned_set.contains(k.as_str()))
                && pinned
                    .iter()
                    .all(|k| !future_needed_keys.contains(k.as_str()))
            {
                return Some(lid.clone());
            }
        }
        None
    }

    fn mark_released(&mut self, lease_id: &str) {
        if let Some(pos) = self.leases.iter().position(|(_, id, _)| id == lease_id) {
            self.leases.remove(pos);
        }
        if self.leases.is_empty() {
            self.stop_heartbeat();
        }
    }

    fn disarm_single(&mut self) -> Option<String> {
        self.stop_heartbeat();
        self.leases.pop().map(|(_, id, _)| id)
    }

    async fn release_all(mut self) {
        self.stop_heartbeat();
        let leases = std::mem::take(&mut self.leases);
        for (mid, lid, _) in leases {
            let _ = self.meta.release_upload_lease(mid, lid).await;
        }
    }
}

impl Drop for UploadLeaseGuard {
    fn drop(&mut self) {
        self.stop_heartbeat();
        if self.leases.is_empty() {
            return;
        }
        let leases = std::mem::take(&mut self.leases);
        let meta = Arc::clone(&self.meta);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                for (mid, lid, _) in leases {
                    let _ = meta.release_upload_lease(mid, lid).await;
                }
            });
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReadRequest {
    pub ino: u64,
    pub offset: u64,
    pub size: usize,
}

/// Result of [`DataEngine::upload_chunks_direct`]: packed/uploaded BOS blobs, per-chunk
/// SHA-256 digests in input order, and optional active `UploadLease` ID.
///
/// The caller MUST either submit `lease_id` inside `DirectCommitBatchRequest` or release it
/// via `MetaClient::release_upload_lease` on error.
#[derive(Debug, Clone)]
pub struct UploadedDirectChunks {
    pub packs: Vec<DirectPackCommit>,
    pub standalone_digests: Vec<String>,
    pub chunk_digests: Vec<String>,
    pub lease_id: Option<String>,
}

struct OverlayLayer {
    chunks: BTreeMap<u64, DirtyChunk>,
    max_size: u64,
    /// Truncation ceiling recorded on this overlay layer (`P1-09`): all bytes from earlier
    /// layers at offsets `>= trunc_limit` are zero-clipped before applying `self.chunks`.
    trunc_limit: Option<u64>,
}

struct InodeOverlaySnapshot {
    /// Ordered oldest -> newest (in-flight batches first, active dirty map last).
    layers: Vec<OverlayLayer>,
}

impl InodeOverlaySnapshot {
    fn fully_covers(&self, offset: u64, size: usize) -> bool {
        if size == 0 {
            return true;
        }
        let end = offset.saturating_add(size as u64);
        let start_chunk = offset / (CHUNK as u64);
        let end_chunk = (end - 1) / (CHUNK as u64);
        for c in start_chunk..=end_chunk {
            let c_start = (offset.saturating_sub(c * CHUNK as u64)) as usize;
            let c_end = (end.min((c + 1) * CHUNK as u64) - c * CHUNK as u64) as usize;
            let covered = self.layers.iter().any(|layer| {
                layer
                    .chunks
                    .get(&c)
                    .is_some_and(|dc| dc.covers_range(c_start, c_end))
            });
            if !covered {
                return false;
            }
        }
        true
    }

    fn apply_effective_size(&self, mut size: u64) -> u64 {
        for layer in &self.layers {
            if let Some(ts) = layer.trunc_limit {
                size = size.min(ts);
            }
            size = size.max(layer.max_size);
        }
        size
    }

    fn lowest_truncate(&self) -> Option<u64> {
        self.layers
            .iter()
            .filter_map(|l| l.trunc_limit)
            .min()
    }
}

pub struct DataEngine {
    self_weak: Weak<DataEngine>,
    cfg: Arc<Config>,
    meta: Arc<MetaClient>,
    bos: Arc<BosPool>,
    cache: Arc<CacheManager>,
    metrics: Arc<Metrics>,
    stage_dir: PathBuf,
    _cache_dir_lock: fs::File,
    pack_limit: usize,
    buf_pool: PackBufPool,
    state: Arc<Mutex<WriteState>>,
    dirty_ino_count: Arc<AtomicU64>,
    recent_commits_count: AtomicU64,
    writeback_errors_count: Arc<AtomicU64>,
    max_pending_enoent_bytes: AtomicUsize,
    active_inodes: Arc<ActiveInodeShards>,
    fresh_inodes: FreshInodeShards,
    claim_epoch_provider: Mutex<Option<ClaimEpochProvider>>,
    spill_sem: Arc<Semaphore>,
    in_flight_spills: Arc<AtomicU64>,
    spill_used_bytes: Arc<AtomicU64>,
    spill_done: Arc<Notify>,
    inflight_data_budget: Arc<InflightDataBudget>,
    qos: Arc<ClientQosController>,
    rss_hard_backpressure: AtomicBool,
    rss_notify: Arc<Notify>,
    seq_tracker: Mutex<SeqReadTracker>,
    prefetch_sem: Arc<Semaphore>,
    prefetch_inflight: Arc<Mutex<HashSet<(u64, u64)>>>,
    bg_flush_sem: Arc<Semaphore>,
    flush_materialization: Semaphore,
    flush_trigger: Arc<Notify>,
    inflight_done: Arc<Notify>,
    barrier_coalescer: Mutex<BarrierCoalescerState>,
    barrier_slot_notify: Notify,
    upload_lease_ttl_secs: AtomicU64,
    upload_lease_renew_interval_ms: AtomicU64,
    max_single_inode_inflight_waves: AtomicUsize,
}

#[cfg(test)]
pub(crate) fn compute_pack_buf_pool_cap_bytes(
    bos_max_concurrency: usize,
    pack_limit: usize,
) -> usize {
    compute_pack_buf_pool_cap_bytes_with_max(
        bos_max_concurrency,
        pack_limit,
        crate::buf_pool::DEFAULT_PACK_BUF_POOL_MAX_BYTES,
    )
}

pub(crate) fn compute_pack_buf_pool_cap_bytes_with_max(
    bos_max_concurrency: usize,
    pack_limit: usize,
    max_bytes: usize,
) -> usize {
    if max_bytes == 0 {
        return 0;
    }
    let min_bytes = DEFAULT_PACK_BUF_POOL_MIN_BYTES.min(max_bytes);
    bos_max_concurrency
        .max(1)
        .saturating_mul(pack_limit)
        .clamp(min_bytes, max_bytes)
}

impl DataEngine {
    pub fn new(
        cfg: Arc<Config>,
        meta: Arc<MetaClient>,
        bos: Arc<BosPool>,
        cache: Arc<CacheManager>,
        metrics: Arc<Metrics>,
        max_pack_bytes: usize,
    ) -> Result<Arc<Self>> {
        let cache_dir = PathBuf::from(&cfg.cache_dir);
        fs::create_dir_all(&cache_dir)?;
        // F-P0-13: Hold an exclusive non-blocking flock on `<cache_dir>/.dtfs-clientd.lock`
        // for the entire lifetime of `DataEngine` BEFORE scanning/removing `stage/` spill files
        // so a second live `DataEngine` on the same directory fails fast with `EBUSY` instead
        // of wiping active spill files belonging to another running mount.
        let lock_path = cache_dir.join(".dtfs-clientd.lock");
        let cache_dir_lock = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `cache_dir_lock` is an open file descriptor; LOCK_EX | LOCK_NB is non-blocking.
            let rc = unsafe {
                libc::flock(cache_dir_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(Error::new(
                        libc::EBUSY,
                        format!(
                            "cache_dir {} is already locked by another live DataEngine ({})",
                            cache_dir.display(),
                            lock_path.display()
                        ),
                    ));
                }
                return Err(err.into());
            }
        }
        let stage_dir = cache_dir.join("stage");
        fs::create_dir_all(&stage_dir)?;
        // Clean any leftover flat or sharded spill files from a previous crash, and
        // pre-create 256 hex shard subdirectories (`00..ff`) to avoid single-directory
        // inode lock contention under burst NVMe spills.
        if let Ok(entries) = fs::read_dir(&stage_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        for shard in 0u8..=255 {
            let sub = stage_dir.join(format!("{shard:02x}"));
            fs::create_dir_all(&sub)?;
            if let Ok(entries) = fs::read_dir(&sub) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file() {
                        let _ = fs::remove_file(p);
                    }
                }
            }
        }
        let pack_limit = cfg
            .pack_target_bytes
            .min(max_pack_bytes)
            .clamp(4096, DIRECT_MAX_PACK_BYTES);
        let pool_cap_bytes = compute_pack_buf_pool_cap_bytes_with_max(
            cfg.bos_max_concurrency,
            pack_limit,
            cfg.pack_buf_pool_max_bytes,
        );
        cache.set_durable_lru_max_digests(cfg.durable_lru_max_digests);
        cache.set_disk_max_files(cfg.disk_cache_max_files);
        cache.set_disk_space_floor(cfg.disk_cache_min_free_bytes, cfg.disk_cache_max_percent);
        let max_pending_enoent_bytes = compute_max_pending_enoent_bytes(cfg.ram_write_bytes);
        let qos = Arc::new(ClientQosController::new(LocalQosLimits {
            read_iops: cfg.max_read_iops,
            write_iops: cfg.max_write_iops,
            meta_iops: cfg.max_meta_iops,
            read_bps: cfg.max_read_bytes_per_sec,
            write_bps: cfg.max_write_bytes_per_sec,
        }));
        let inflight_data_budget =
            InflightDataBudget::new(cfg.max_inflight_data_bytes, Arc::clone(&metrics));

        metrics
            .flush_materialization_limit_bytes
            .store(FLUSH_MATERIALIZATION_LIMIT, Ordering::Relaxed);
        metrics
            .ram_read_limit_bytes
            .store(cfg.ram_read_bytes, Ordering::Relaxed);
        metrics
            .ram_write_limit_bytes
            .store(cfg.ram_write_bytes, Ordering::Relaxed);
        metrics
            .disk_cache_limit_bytes
            .store(cfg.disk_cache_bytes, Ordering::Relaxed);
        metrics
            .disk_cache_on_write
            .store(u64::from(cfg.disk_cache_on_write), Ordering::Relaxed);
        metrics
            .max_spill_limit_bytes
            .store(cfg.max_spill_bytes, Ordering::Relaxed);
        metrics
            .max_dirty_limit_bytes
            .store(cfg.max_dirty_bytes_total, Ordering::Relaxed);
        metrics
            .bos_pool_idle_limit
            .store(cfg.bos_pool_idle_per_host as u64, Ordering::Relaxed);
        metrics
            .bos_max_concurrency_limit
            .store(bos.max_concurrency() as u64, Ordering::Relaxed);
        metrics
            .read_bps_limit
            .store(cfg.read_bps.unwrap_or(0), Ordering::Relaxed);
        metrics
            .write_bps_limit
            .store(cfg.write_bps.unwrap_or(0), Ordering::Relaxed);

        Ok(Arc::new_cyclic(|self_weak| Self {
            self_weak: self_weak.clone(),
            cfg,
            meta,
            bos,
            cache,
            metrics,
            stage_dir,
            _cache_dir_lock: cache_dir_lock,
            pack_limit,
            buf_pool: PackBufPool::new(pool_cap_bytes),
            state: Arc::new(Mutex::new(WriteState::new())),
            dirty_ino_count: Arc::new(AtomicU64::new(0)),
            recent_commits_count: AtomicU64::new(0),
            writeback_errors_count: Arc::new(AtomicU64::new(0)),
            max_pending_enoent_bytes: AtomicUsize::new(max_pending_enoent_bytes),
            active_inodes: Arc::new(ActiveInodeShards::new()),
            fresh_inodes: FreshInodeShards::new(),
            claim_epoch_provider: Mutex::new(None),
            spill_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SPILL_JOBS)),
            in_flight_spills: Arc::new(AtomicU64::new(0)),
            spill_used_bytes: Arc::new(AtomicU64::new(0)),
            spill_done: Arc::new(Notify::new()),
            inflight_data_budget,
            qos,
            rss_hard_backpressure: AtomicBool::new(false),
            rss_notify: Arc::new(Notify::new()),
            seq_tracker: Mutex::new(SeqReadTracker::new()),
            prefetch_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PREFETCH_JOBS)),
            prefetch_inflight: Arc::new(Mutex::new(HashSet::new())),
            bg_flush_sem: Arc::new(Semaphore::new(MAX_BG_FLUSH_CONCURRENCY)),
            flush_materialization: Semaphore::new(FLUSH_MATERIALIZATION_LIMIT as usize),
            flush_trigger: Arc::new(Notify::new()),
            inflight_done: Arc::new(Notify::new()),
            barrier_coalescer: Mutex::new(BarrierCoalescerState {
                active_flights: 0,
                waiters: Vec::new(),
            }),
            barrier_slot_notify: Notify::new(),
            upload_lease_ttl_secs: AtomicU64::new(DEFAULT_UPLOAD_LEASE_TTL_SECS),
            upload_lease_renew_interval_ms: AtomicU64::new(0),
            max_single_inode_inflight_waves: AtomicUsize::new(0),
        }))
    }

    /// Maximum simultaneous inflight upload waves observed for a single inode.
    pub fn max_single_inode_inflight_waves(&self) -> usize {
        self.max_single_inode_inflight_waves.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn set_upload_lease_heartbeat_for_test(&self, ttl_secs: u64, renew_interval_ms: u64) {
        self.upload_lease_ttl_secs
            .store(ttl_secs.max(1), Ordering::Relaxed);
        self.upload_lease_renew_interval_ms
            .store(renew_interval_ms, Ordering::Relaxed);
    }

    pub fn buf_pool(&self) -> &PackBufPool {
        &self.buf_pool
    }

    /// Release all idle cached pack assembly buffers back to the allocator / OS.
    pub fn trim_buf_pool(&self) -> usize {
        self.buf_pool.trim()
    }

    /// Periodic low-overhead memory-governance maintenance across `WriteState`,
    /// `ActiveInodeShards`, `FreshInodeShards`, `SeqReadTracker`, `MetaClient::ReadPlanCache`,
    /// `CacheManager`, and `BosPool`. Strictly bounds queues/maps even across continuous
    /// 8h+ non-idle small-file churn.
    pub fn run_maintenance(&self) {
        let now = Instant::now();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.prune_recent_commits(now, &self.recent_commits_count, &self.active_inodes);
            st.shrink_sparse_maps();
        }
        self.active_inodes.shrink_if_sparse();
        self.fresh_inodes.shrink_if_sparse();
        {
            let mut tr = self.seq_tracker.lock().unwrap_or_else(|e| e.into_inner());
            if tr.entries.capacity() > 1024
                && tr.entries.len().saturating_mul(4) < tr.entries.capacity()
            {
                let target = tr.entries.len().max(256);
                tr.entries.shrink_to(target);
            }
        }
        {
            let mut pf = self
                .prefetch_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if pf.capacity() > 256 && pf.len().saturating_mul(4) < pf.capacity() {
                let target = pf.len().max(64);
                pf.shrink_to(target);
            }
        }
        self.meta.prune_expired_read_plans();
        self.cache.run_maintenance();
        self.bos.run_maintenance();
    }

    /// Mark a brand-new 0-byte inode (just created via `create`/`mknod`) so its initial
    /// and subsequent streaming writes can skip unnecessary `GetReadPlanBatch` RMW RPCs safely.
    /// Automatically ignored if the inode already has dirty/in-flight/recent-commit/cached state.
    /// Runs strictly on 64-sharded RwLocks without ever acquiring global `DataEngine::state.lock()`.
    pub fn mark_fresh_inode(&self, ino: u64) {
        if ino == 0 || self.meta.is_read_plan_cached(ino) {
            return;
        }
        if self.active_inodes.is_dirty_or_recent_any(ino) {
            return;
        }
        self.fresh_inodes.mark_fresh(ino);
        // Dekker re-check: if a concurrent write or commit entered `active_inodes` (or cached
        // a read plan) between our initial check and shard insert, withdraw the hint cleanly.
        if self.active_inodes.is_dirty_or_recent_any(ino) || self.meta.is_read_plan_cached(ino) {
            self.fresh_inodes.remove(ino);
        }
    }

    /// Attach an authoritative `(mount_id, claim_epoch)` provider used for claim-epoch fencing
    /// on `DirectCommitBatchRequest` and `pending_enoent` retries.
    pub fn set_claim_epoch_provider(&self, provider: ClaimEpochProvider) {
        *self
            .claim_epoch_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(provider);
    }

    fn resolve_mount_and_epoch(&self, fallback_mount_id: u64) -> (u64, u64) {
        let provider = self
            .claim_epoch_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(f) = provider {
            let (mid, epoch) = f();
            let eff_mid = if mid != 0 { mid } else { fallback_mount_id };
            (eff_mid, epoch)
        } else {
            (fallback_mount_id, 0)
        }
    }

    pub fn bos(&self) -> &Arc<BosPool> {
        &self.bos
    }

    pub fn cache(&self) -> &Arc<CacheManager> {
        &self.cache
    }

    pub fn meta(&self) -> &Arc<MetaClient> {
        &self.meta
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn config(&self) -> &Arc<Config> {
        &self.cfg
    }

    pub fn qos(&self) -> &Arc<ClientQosController> {
        &self.qos
    }

    /// Hot-reload effective mount QoS policy pushed by `dtfs-server`.
    pub fn apply_effective_policy(&self, policy: &EffectiveMountPolicy) {
        self.qos.apply_policy(policy);
    }

    /// Currently reserved/occupied Tier-2 NVMe spill bytes.
    pub fn spill_used_bytes(&self) -> u64 {
        self.spill_used_bytes.load(Ordering::Acquire)
    }

    /// Currently occupied in-flight data-plane payload bytes.
    pub fn inflight_data_bytes(&self) -> u64 {
        self.inflight_data_budget.used_bytes()
    }

    pub fn is_rss_hard_backpressure(&self) -> bool {
        self.rss_hard_backpressure.load(Ordering::Acquire)
    }

    /// RSS Soft pressure (>= 80%): halve read/pack RAM caches, trim pack buffer pool,
    /// and wake background dirty flush.
    pub fn apply_rss_pressure_soft(&self, first_entry: bool) {
        self.cache.halve_ram_cache();
        self.bos.halve_pack_cache();
        self.trim_buf_pool();
        self.flush_trigger.notify_one();
        if first_entry {
            self.metrics
                .rss_soft_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// RSS Hard pressure (>= 92%): drop all clean read/plan/pack caches and assert
    /// hard write backpressure until RSS drops below 88%.
    pub fn apply_rss_pressure_hard(&self, first_entry: bool) {
        self.rss_hard_backpressure.store(true, Ordering::Release);
        self.cache.drop_ram_cache_only();
        self.bos.clear_pack_cache();
        self.meta.invalidate_read_plan(0);
        self.trim_buf_pool();
        self.flush_trigger.notify_one();
        if first_entry {
            self.metrics
                .rss_hard_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Release RSS Hard write backpressure (Hard -> Soft transition < 88%).
    pub fn release_rss_hard_backpressure(&self) {
        self.rss_hard_backpressure.store(false, Ordering::Release);
        self.rss_notify.notify_waiters();
    }

    /// Recover to normal RSS state (< 72%): release backpressure and restore RAM cache ceilings.
    pub fn recover_rss_normal(&self) {
        self.rss_hard_backpressure.store(false, Ordering::Release);
        self.cache.restore_ram_cache_limit();
        self.bos.restore_pack_cache_limit();
        self.rss_notify.notify_waiters();
    }

    fn try_reserve_spill_bytes(&self, bytes: u64) -> bool {
        let limit = self.cfg.max_spill_bytes;
        if limit == 0 {
            return false;
        }
        let mut cur = self.spill_used_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(bytes);
            if next > limit {
                return false;
            }
            match self.spill_used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.metrics.spill_used_bytes.store(next, Ordering::Relaxed);
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_spill_bytes(&self, bytes: u64) {
        if bytes > 0 {
            let prev = self.spill_used_bytes.fetch_sub(bytes, Ordering::AcqRel);
            let rem = prev.saturating_sub(bytes);
            self.metrics.spill_used_bytes.store(rem, Ordering::Relaxed);
            self.spill_done.notify_waiters();
        }
    }

    pub fn flush_trigger(&self) -> Arc<Notify> {
        Arc::clone(&self.flush_trigger)
    }

    /// O(1) check whether `ino` has any dirty chunks, in-flight flushes, or `pending_enoent`
    /// commits. Lock-free when no inodes are dirty; otherwise uses 64-sharded read-lock
    /// membership (`~20 ns`, never acquires global `DataEngine::state.lock()`).
    pub fn has_dirty_inode(&self, ino: u64) -> bool {
        if ino == 0 || self.dirty_ino_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.active_inodes.is_dirty(ino)
    }

    #[cfg(test)]
    pub(crate) fn test_clone_spilled_file(&self, ino: u64, cidx: u64) -> Option<Arc<SpillFile>> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.dirty
            .get(&ino)
            .and_then(|di| di.chunks.get(&cidx))
            .and_then(|dc| dc.spill_file())
    }

    #[cfg(test)]
    pub(crate) fn test_epoch_map_lens(&self) -> (usize, usize) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (st.discard_epochs.len(), st.truncate_epochs.len())
    }

    #[cfg(test)]
    pub(crate) fn set_max_pending_enoent_bytes_for_test(&self, cap: usize) {
        self.max_pending_enoent_bytes.store(cap, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn pending_enoent_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_enoent_bytes
    }

    #[cfg(test)]
    pub(crate) fn max_pending_enoent_bytes(&self) -> usize {
        self.max_pending_enoent_bytes.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn test_insert_partial_dirty_over_pending(
        &self,
        ino: u64,
        cidx: u64,
        off: usize,
        data: &[u8],
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let was_dirty = st.dirty.contains_key(&ino);
        if !was_dirty {
            st.mark_dirty_ref(ino, &self.dirty_ino_count, &self.active_inodes);
        }
        let mut new_chunk = false;
        let mut enqueue_spill = false;
        let added = {
            let di = st
                .dirty
                .entry(ino)
                .or_insert_with(|| DirtyInode::new(1, DirectMtimeMode::Now, 0));
            let is_new = !di.chunks.contains_key(&cidx);
            let dc = di.chunks.entry(cidx).or_insert_with(|| {
                new_chunk = true;
                DirtyChunk::new_ram()
            });
            let was_full = !is_new && dc.is_full_chunk();
            let _ = dc.ensure_ram_mut();
            let added = if let ChunkStorage::Ram(ref mut spans) = dc.storage {
                spans.insert(off, data) as u64
            } else {
                0
            };
            let now_full = dc.is_full_chunk();
            if now_full && !was_full {
                di.full_chunks.insert(cidx);
            } else if !now_full && was_full {
                di.full_chunks.remove(&cidx);
            }
            if !dc.in_spill_queue && matches!(dc.storage, ChunkStorage::Ram(_)) {
                dc.in_spill_queue = true;
                enqueue_spill = true;
            }
            let end = cidx * (CHUNK as u64) + (off + data.len()) as u64;
            di.max_size = di.max_size.max(end);
            added
        };
        if new_chunk {
            st.dirty_chunk_count = st.dirty_chunk_count.saturating_add(1);
        }
        if enqueue_spill {
            st.push_ram_spill_candidate(ino, cidx);
        }
        st.touch_dirty_inode(ino, Instant::now());
        st.sync_dirty_full_flag(ino);
        st.ram_dirty_bytes += added;
        self.metrics
            .dirty_bytes
            .store(st.total_dirty_bytes(), Ordering::Relaxed);
    }

    /// Wait until all background Tier-2 NVMe stage spill tasks finish writing to disk.
    pub async fn wait_pending_spills(&self) {
        loop {
            let notified = self.spill_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight_spills.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    pub fn dirty_bytes(&self) -> u64 {
        if self.dirty_ino_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pending = if st.pending_enoent.is_empty() { 0 } else { 1 };
        st.total_dirty_bytes().max(pending)
    }

    /// Bytes currently queued in `st.dirty` (RAM + NVMe stage) awaiting dispatch
    /// into a flush batch (excludes already in-flight waves and `pending_enoent`).
    pub fn queued_dirty_bytes(&self) -> u64 {
        if self.dirty_ino_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.queued_dirty_bytes()
    }

    pub fn flush_dirty_bytes(&self) -> u64 {
        self.cfg.flush_dirty_bytes
    }

    /// True if at least one non-inflight dirty inode is immediately eligible for a
    /// background flush wave (has at least one full 1 MiB chunk, OR `last_touched`
    /// reached `PARTIAL_CHUNK_COALESCE_AGE`, OR total/partial dirty bytes hit emergency
    /// pressure), OR a `pending_enoent` entry has passed its retry backoff.
    ///
    /// Uses incremental `WriteState` indexes (`full_chunk_dirty_inos`, `dirty_touch_order`,
    /// `inflight_inos`, `pending_enoent_retry_order`) for O(1) common-case evaluation.
    pub(crate) fn has_eligible_bg_dirty(&self) -> bool {
        if self.dirty_ino_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if !st.pending_enoent_retry_order.is_empty() {
            for (&(next_retry, _seq), &(ino, _cidx)) in &st.pending_enoent_retry_order {
                if next_retry > now {
                    break;
                }
                if !st.inflight_enoent.contains_key(&ino) && !st.is_flush_held(ino) {
                    return true;
                }
            }
        }
        if st.dirty.is_empty() {
            return false;
        }
        let emergency_partial_bytes = self
            .cfg
            .flush_dirty_bytes
            .saturating_mul(2)
            .min(self.cfg.ram_write_bytes);
        let emergency_ram_pressure = st.total_dirty_bytes() >= self.cfg.ram_write_bytes;

        // O(1) fast path when no inodes are in flight or flush-held.
        if st.inflight_inos.is_empty()
            && st.inflight_enoent.is_empty()
            && st.flush_held_inos.is_empty()
        {
            if !st.full_chunk_dirty_inos.is_empty()
                || emergency_ram_pressure
                || st.queued_dirty_bytes() >= emergency_partial_bytes
            {
                return true;
            }
            if let Some((_, &(_ino, oldest_ts))) = st.dirty_touch_order.first_key_value() {
                if now.saturating_duration_since(oldest_ts) >= PARTIAL_CHUNK_COALESCE_AGE {
                    return true;
                }
            }
            return false;
        }

        // Inflight- and flush-hold-aware checks using incremental O(1)/bounded indexes.
        let total_blocked_inos = st
            .inflight_inos
            .len()
            .saturating_add(st.inflight_enoent.len())
            .saturating_add(st.flush_held_inos.len());
        if !st.full_chunk_dirty_inos.is_empty() {
            if st.full_chunk_dirty_inos.len() > total_blocked_inos
                || st
                    .full_chunk_dirty_inos
                    .iter()
                    .any(|&ino| st.can_extract_concurrent_full_wave(ino))
            {
                return true;
            }
        }
        if emergency_ram_pressure {
            if st.dirty.len() > total_blocked_inos
                || st
                    .dirty_touch_order
                    .values()
                    .any(|&(ino, _)| !st.is_ino_inflight(ino) && !st.is_flush_held(ino))
            {
                return true;
            }
        }
        // `dirty_touch_order` is strictly ascending by `last_touched`: stop at first young inode.
        for &(ino, ts) in st.dirty_touch_order.values() {
            if now.saturating_duration_since(ts) < PARTIAL_CHUNK_COALESCE_AGE {
                break;
            }
            if !st.is_ino_inflight(ino) && !st.is_flush_held(ino) {
                return true;
            }
        }
        // Short-circuit O(1) when total queued dirty bytes cannot reach emergency_partial_bytes.
        if st.queued_dirty_bytes() < emergency_partial_bytes {
            return false;
        }
        let mut non_inflight_partial_bytes = 0u64;
        for &(ino, _) in st.dirty_touch_order.values() {
            if st.is_ino_inflight(ino) || st.is_flush_held(ino) {
                continue;
            }
            if let Some(di) = st.dirty.get(&ino) {
                let partial_bytes: u64 = di
                    .chunks
                    .values()
                    .map(|dc| dc.ram_bytes() + dc.disk_bytes())
                    .sum();
                non_inflight_partial_bytes =
                    non_inflight_partial_bytes.saturating_add(partial_bytes);
                if non_inflight_partial_bytes >= emergency_partial_bytes {
                    return true;
                }
            }
        }
        false
    }

    /// Recommended sleep duration for `spawn_background_flusher`: caps `default_interval`
    /// to the earliest remaining `PARTIAL_CHUNK_COALESCE_AGE` (or `pending_enoent` backoff)
    /// when young partial chunks are held back, avoiding both busy-spinning and long stalls.
    pub(crate) fn bg_flush_sleep_hint(&self, default_interval: Duration) -> Duration {
        if self.dirty_ino_count.load(Ordering::Acquire) == 0 {
            return default_interval;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut wait = default_interval;
        for &(ino, ts) in st.dirty_touch_order.values() {
            if st.is_ino_inflight(ino) || st.is_flush_held(ino) {
                continue;
            }
            let age = now.saturating_duration_since(ts);
            if age < PARTIAL_CHUNK_COALESCE_AGE {
                let rem = (PARTIAL_CHUNK_COALESCE_AGE - age).max(Duration::from_millis(1));
                wait = wait.min(rem);
            }
            // Sorted oldest-first: first non-inflight entry has minimum remaining coalesce time.
            break;
        }
        for (&(next_retry, _seq), &(ino, _cidx)) in &st.pending_enoent_retry_order {
            if st.inflight_enoent.contains_key(&ino) || st.is_flush_held(ino) {
                continue;
            }
            if next_retry > now {
                let rem = next_retry
                    .saturating_duration_since(now)
                    .max(Duration::from_millis(1));
                wait = wait.min(rem);
            }
            // Sorted ascending by next_retry: first non-inflight entry is earliest deadline.
            break;
        }
        wait
    }

    /// Synchronous fast-path write into Tier-1 RAM write-coalescing overlay with ZERO disk I/O
    /// and ZERO Tokio runtime dependency (`Notify::notify_one()` is runtime-free).
    ///
    /// Returns:
    /// - `Some(Ok(n))` when accepted synchronously in memory;
    /// - `Some(Err(e))` on argument validation error (`EINVAL` / `EFBIG`);
    /// - `None` when the write requires async spill backpressure, NVMe spill reload/dispatch,
    ///   or `pending_enoent` merge so the caller falls back cleanly to `write_async(...)`.
    pub fn try_write_sync(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
    ) -> Option<Result<usize>> {
        if data.is_empty() {
            return Some(Ok(0));
        }
        if ino == 0 {
            return Some(Err(Error::new(libc::EINVAL, "invalid inode 0")));
        }
        if offset.checked_add(data.len() as u64).is_none() {
            return Some(Err(Error::new(libc::EFBIG, "write offset overflow")));
        }
        if let Err(err) = PageDelta::validate_write(data, mtime_mode) {
            return Some(Err(err));
        }
        if self.rss_hard_backpressure.load(Ordering::Acquire)
            || self.qos.has_write_limits()
            || self.cfg.max_inflight_data_bytes > 0
                && self
                    .inflight_data_budget
                    .used_bytes()
                    .saturating_add(data.len() as u64)
                    > self.cfg.max_inflight_data_bytes
        {
            return None;
        }

        let has_cached_plan = self.meta.is_read_plan_cached(ino);
        let stage_has_space = true;
        let mut preloaded: HashMap<(u64, PathBuf), DirtySpans> = HashMap::new();
        let (dropped_files, spill_jobs, should_notify) = match self.try_apply_write_locked(
            ino,
            offset,
            data,
            mtime_mode,
            mtime_ns,
            mount_id,
            false,
            has_cached_plan,
            stage_has_space,
            true,
            &mut preloaded,
        ) {
            Ok(done) => done,
            Err(TryWriteErr::DirtyCap | TryWriteErr::NeedsAsync | TryWriteErr::MissingSpills(_)) => {
                return None;
            }
        };
        debug_assert!(dropped_files.is_empty());
        debug_assert!(spill_jobs.is_empty());

        self.metrics
            .write_bytes_total
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        self.meta.invalidate_read_plan(ino);
        if should_notify {
            self.flush_trigger.notify_one();
        }
        Some(Ok(data.len()))
    }

    /// Buffer a write into Tier-1 RAM write-coalescing overlay (spilling to Tier-2 NVMe stage
    /// asynchronously on `spawn_blocking` if `ram_write_bytes` is exceeded). Never holds
    /// `WriteState` Mutex across disk I/O. Returns bytes accepted.
    pub fn write(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
    ) -> Result<usize> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let _end_off = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "write offset overflow"))?;
        PageDelta::validate_write(data, mtime_mode)?;

        let has_cached_plan = self.meta.is_read_plan_cached(ino);
        let stage_has_space = self.cache.has_stage_free_floor(data.len() as u64);
        let mut preloaded: HashMap<(u64, PathBuf), DirtySpans> = HashMap::new();
        let (dropped_files, spill_jobs, should_notify) = loop {
            match self.try_apply_write_locked(
                ino,
                offset,
                data,
                mtime_mode,
                mtime_ns,
                mount_id,
                false,
                has_cached_plan,
                stage_has_space,
                false,
                &mut preloaded,
            ) {
                Ok(done) => break done,
                Err(TryWriteErr::DirtyCap) => {
                    self.flush_trigger.notify_one();
                    return Err(Error::new(libc::EBUSY, "max_dirty_bytes_total cap reached"));
                }
                Err(TryWriteErr::MissingSpills(missing)) => {
                    // Load spilled chunks strictly OUTSIDE `self.state.lock()`, holding
                    // `Arc<SpillFile>` alive across the disk read.
                    for (cidx, file) in missing {
                        let spans = load_spill_file_sync(&file)?;
                        preloaded.insert((cidx, file.path.clone()), spans);
                    }
                }
                Err(TryWriteErr::NeedsAsync) => unreachable!("sync_only is false"),
            }
        };

        self.finish_write_post_lock(ino, data.len(), dropped_files, spill_jobs, should_notify);
        Ok(data.len())
    }

    /// Async variant of `write()` that also offloads any Tier-2 NVMe spilled-chunk reload
    /// onto `tokio::task::spawn_blocking` outside `WriteState` Mutex.
    pub async fn write_async(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
    ) -> Result<usize> {
        self.write_async_with_fresh(ino, offset, data, mtime_mode, mtime_ns, mount_id, false)
            .await
    }

    /// Async write with optional `fresh_inode` hint (`DTFS_WRITE_FLAG_FRESH_INODE` from
    /// `dtfs.ko` when the kernel guarantees this write is the first write to a brand-new
    /// 0-byte file covering `[0..i_size)`). Verified defensively against local dirty,
    /// in-flight, pending-ENOENT, recent-commit, and ReadPlanCache state before skipping RMW.
    #[allow(clippy::too_many_arguments)]
    pub async fn write_async_with_fresh(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
        fresh_inode: bool,
    ) -> Result<usize> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let _end_off = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "write offset overflow"))?;
        PageDelta::validate_write(data, mtime_mode)?;

        if self.cfg.max_dirty_bytes_total != 0 && data.len() as u64 > self.cfg.max_dirty_bytes_total {
            return Err(Error::new(libc::EBUSY, "write exceeds max_dirty_bytes_total"));
        }

        // Lock-free 5-dimensional QoS pacing (`write_iops` + `write_bps`).
        if self.qos.has_write_limits() {
            let waited_ns = self.qos.charge_write(data.len() as u64).await?;
            if waited_ns > 0 {
                self.metrics
                    .qos_throttled_ns_total
                    .fetch_add(waited_ns, Ordering::Relaxed);
            }
        }

        let bp_timeout = Duration::from_millis(self.cfg.dirty_backpressure_timeout_ms.max(1));
        let _inflight_permit = self
            .inflight_data_budget
            .acquire(data.len() as u64, bp_timeout)
            .await?;

        let hard_deadline = Instant::now() + bp_timeout;
        'admit: loop {
            let stage_has_space = self
                .wait_for_write_admission(data.len() as u64, hard_deadline)
                .await?;
            let has_cached_plan = self.meta.is_read_plan_cached(ino);
            let mut preloaded: HashMap<(u64, PathBuf), DirtySpans> = HashMap::new();
            let (dropped_files, spill_jobs, should_notify) = loop {
                match self.try_apply_write_locked(
                    ino,
                    offset,
                    data,
                    mtime_mode,
                    mtime_ns,
                    mount_id,
                    fresh_inode,
                    has_cached_plan,
                    stage_has_space,
                    false,
                    &mut preloaded,
                ) {
                    Ok(done) => break done,
                    Err(TryWriteErr::DirtyCap) => {
                        // A concurrent write won capacity after preflight or spill I/O.
                        // Release stale preloads and retry without recharging QoS.
                        if Instant::now() >= hard_deadline {
                            self.metrics
                                .dirty_backpressure_timeouts_total
                                .fetch_add(1, Ordering::Relaxed);
                            return Err(Error::new(libc::EBUSY, "max_dirty_bytes_total cap reached"));
                        }
                        continue 'admit;
                    }
                    Err(TryWriteErr::MissingSpills(missing)) => {
                        for (cidx, file) in missing {
                            let key_path = file.path.clone();
                            let spans = load_spill_file_async(file).await?;
                            preloaded.insert((cidx, key_path), spans);
                        }
                    }
                    Err(TryWriteErr::NeedsAsync) => unreachable!("sync_only is false"),
                }
            };

            self.finish_write_post_lock(ino, data.len(), dropped_files, spill_jobs, should_notify);
            return Ok(data.len());
        }
    }

    async fn wait_for_write_admission(&self, bytes: u64, hard_deadline: Instant) -> Result<bool> {
        // Hard RSS / max_dirty_bytes_total / max_spill_bytes / disk-free-floor backpressure
        // gate with bounded `dirty_backpressure_timeout_ms` deadline.
        let mut stage_has_space = self.cache.has_stage_free_floor(bytes);
        loop {
            let spill_notified = self.spill_done.notified();
            let inflight_notified = self.inflight_done.notified();
            let rss_notified = self.rss_notify.notified();
            tokio::pin!(spill_notified);
            tokio::pin!(inflight_notified);
            tokio::pin!(rss_notified);
            spill_notified.as_mut().enable();
            inflight_notified.as_mut().enable();
            rss_notified.as_mut().enable();

            let rss_hard = self.rss_hard_backpressure.load(Ordering::Acquire);
            let spill_used = self.spill_used_bytes.load(Ordering::Acquire);
            let (exceeds_dirty_cap, spill_capped_and_ram_full, any_inflight_bos, has_dirty) = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let inflight_spilled = spill_used.saturating_sub(st.staged_disk_bytes);
                let inflight_ram = st.inflight_bytes.saturating_sub(inflight_spilled);
                let ram_used = st
                    .ram_dirty_bytes
                    .saturating_add(st.pending_enoent_bytes as u64)
                    .saturating_add(inflight_ram);
                let dirty_cap_hit = st.exceeds_dirty_cap(self.cfg.max_dirty_bytes_total, bytes);
                let spill_cannot_accept = self.cfg.max_spill_bytes == 0
                    || spill_used.saturating_add(bytes) > self.cfg.max_spill_bytes
                    || !stage_has_space;
                let spill_cap_hit = ram_used > 0
                    && ram_used.saturating_add(bytes) > self.cfg.ram_write_bytes
                    && spill_cannot_accept;
                (
                    dirty_cap_hit,
                    spill_cap_hit,
                    !st.inflight.is_empty(),
                    !st.dirty.is_empty(),
                )
            };

            if !rss_hard && !exceeds_dirty_cap && !spill_capped_and_ram_full {
                break;
            }
            let rem = hard_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.metrics
                    .dirty_backpressure_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
                if rss_hard {
                    return Err(Error::new(
                        libc::EAGAIN,
                        "RSS hard memory cap write backpressure timeout",
                    ));
                }
                if spill_capped_and_ram_full {
                    return Err(Error::new(
                        libc::ENOSPC,
                        "NVMe spill cap or free-space floor reached while waiting for dirty flush",
                    ));
                }
                return Err(Error::new(
                    libc::EBUSY,
                    "max_dirty_bytes_total cap reached while waiting for dirty flush",
                ));
            }
            self.flush_trigger.notify_one();
            if !any_inflight_bos && has_dirty {
                let step_wait = rem.min(Duration::from_millis(100));
                let _ = tokio::time::timeout(step_wait, self.flush_inner(0, false, false)).await;
            } else {
                let step_wait = rem.min(Duration::from_millis(50));
                let _ = tokio::time::timeout(step_wait, async {
                    tokio::select! {
                        _ = spill_notified => {}
                        _ = inflight_notified => {}
                        _ = rss_notified => {}
                    }
                })
                .await;
            }
            stage_has_space = self.cache.has_stage_free_floor(bytes);
        }

        // Soft streaming RAM backpressure before NVMe spill: when an active BOS upload wave
        // is already draining (`inflight_bytes > 0`) and RAM approaches 7/8 of `ram_write_bytes`,
        // pause briefly (bounded 250 ms) on `inflight_done` so streaming writes pace smoothly
        // into multi-connection BOS in RAM with ZERO NVMe stage spill; falls back to NVMe spill
        // if BOS stalls beyond 250 ms.
        let streaming_backpressure_bytes = self.cfg.ram_write_bytes.saturating_mul(7) / 8;
        let soft_deadline = (Instant::now() + STREAMING_BACKPRESSURE_MAX_WAIT).min(hard_deadline);
        loop {
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let need_soft_wait = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let ram_used = st
                    .ram_dirty_bytes
                    .saturating_add(st.pending_enoent_bytes as u64);
                st.inflight_bytes > 0
                    && ram_used.saturating_add(bytes) > streaming_backpressure_bytes
            };
            if !need_soft_wait {
                break;
            }
            self.flush_trigger.notify_one();
            let rem = soft_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || tokio::time::timeout(rem, notified).await.is_err() {
                break;
            }
        }

        // P1-02 / F-P1-14: Hard RAM backpressure gate (`ram_used_bytes <= max_ram_bytes`)
        // independent of `spilling_ram_bytes`, strictly bounded by `hard_deadline`. Bounds RAM
        // pinned both during normal NVMe spills AND during NVMe ENOSPC/I/O error 5s spill
        // cooldown (triggering urgent BOS flush instead of spinning, hanging, or OOMing).
        let max_ram_bytes = self.cfg.ram_write_bytes;
        loop {
            let spill_notified = self.spill_done.notified();
            let inflight_notified = self.inflight_done.notified();
            tokio::pin!(spill_notified);
            tokio::pin!(inflight_notified);
            spill_notified.as_mut().enable();
            inflight_notified.as_mut().enable();
            let (wait_for_spill, wait_for_bos_backoff, any_inflight_bos, has_dirty_ram) = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let ram_used = st
                    .ram_dirty_bytes
                    .saturating_add(st.pending_enoent_bytes as u64);
                let in_flight_spills = self.in_flight_spills.load(Ordering::Acquire);
                let spill_in_backoff = st
                    .spill_backoff_until
                    .is_some_and(|until| Instant::now() < until);
                let spill_wait = in_flight_spills > 0
                    && (st.spilling_ram_bytes >= max_ram_bytes || ram_used > max_ram_bytes);
                let backoff_wait = st.ram_dirty_bytes > 0
                    && ((spill_in_backoff
                        && ram_used.saturating_add(bytes) > max_ram_bytes)
                        || (in_flight_spills == 0 && ram_used > max_ram_bytes));
                let hard_ram_wait = !spill_wait
                    && !backoff_wait
                    && st.ram_dirty_bytes > 0
                    && ram_used > max_ram_bytes
                    && in_flight_spills > 0;
                (
                    spill_wait || hard_ram_wait,
                    backoff_wait,
                    !st.inflight.is_empty(),
                    !st.dirty.is_empty(),
                )
            };
            if !wait_for_spill && !wait_for_bos_backoff {
                break;
            }
            let rem = hard_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.metrics
                    .dirty_backpressure_timeouts_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EBUSY,
                    "RAM write backpressure timeout waiting for spill/flush",
                ));
            }
            if wait_for_spill {
                let _ = tokio::time::timeout(rem, async {
                    tokio::select! {
                        _ = spill_notified => {}
                        _ = inflight_notified => {}
                    }
                })
                .await;
                continue;
            }
            if wait_for_bos_backoff {
                self.flush_trigger.notify_one();
                if any_inflight_bos {
                    let step_wait = rem.min(Duration::from_millis(50));
                    let _ = tokio::time::timeout(step_wait, inflight_notified).await;
                } else if has_dirty_ram {
                    match tokio::time::timeout(rem, self.flush_inner(0, false, false)).await {
                        Ok(Ok(true)) => {}
                        Ok(Ok(false)) => {
                            let rem2 = hard_deadline.saturating_duration_since(Instant::now());
                            if !rem2.is_zero() {
                                let step_wait = rem2.min(Duration::from_millis(20));
                                let _ =
                                    tokio::time::timeout(step_wait, inflight_notified).await;
                            }
                        }
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            self.metrics
                                .dirty_backpressure_timeouts_total
                                .fetch_add(1, Ordering::Relaxed);
                            return Err(Error::new(
                                libc::EBUSY,
                                "RAM write backpressure timeout during BOS flush",
                            ));
                        }
                    }
                } else {
                    break;
                }
                continue;
            }
            break;
        }
        Ok(stage_has_space)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_apply_write_locked(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
        fresh_inode: bool,
        has_cached_plan: bool,
        stage_has_space: bool,
        sync_only: bool,
        preloaded: &mut HashMap<(u64, PathBuf), DirtySpans>,
    ) -> std::result::Result<(Vec<Arc<SpillFile>>, Vec<SpillJob>, bool), TryWriteErr> {
        let page_mode = mtime_mode;
        let mtime_mode = match page_mode {
            DirectMtimeMode::Punch | DirectMtimeMode::PunchTail => DirectMtimeMode::Set,
            mode => mode,
        };
        let end_off = offset + data.len() as u64;
        let start_cidx = offset / (CHUNK as u64);
        let end_cidx = (end_off - 1) / (CHUNK as u64);
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Admission and mutation share this lock, even after an async spill reload.
        // A rejected write must not consume fresh or pending state.
        if st.exceeds_dirty_cap(self.cfg.max_dirty_bytes_total, data.len() as u64) {
            return Err(TryWriteErr::DirtyCap);
        }
        if sync_only {
            let ram_used = st
                .ram_dirty_bytes
                .saturating_add(st.pending_enoent_bytes as u64);
            // Hard backpressure: in-flight spills or total RAM already saturate budget, or
            // spill is in ENOSPC backoff, or streaming soft backpressure applies.
            if (self.in_flight_spills.load(Ordering::Acquire) > 0
                && st.spilling_ram_bytes >= self.cfg.ram_write_bytes)
                || ram_used > self.cfg.ram_write_bytes
                || (st.inflight_bytes > 0
                    && ram_used.saturating_add(data.len() as u64)
                        > self.cfg.ram_write_bytes.saturating_mul(7) / 8)
                || (st
                    .spill_backoff_until
                    .is_some_and(|until| Instant::now() < until)
                    && ram_used.saturating_add(data.len() as u64) > self.cfg.ram_write_bytes)
            {
                return Err(TryWriteErr::NeedsAsync);
            }
            // Soft spill threshold: avoid triggering async/blocking Tier-2 NVMe spill dispatch.
            let unspilling_ram = st
                .ram_dirty_bytes
                .saturating_sub(st.spilling_ram_bytes)
                .saturating_add(st.pending_enoent_bytes as u64);
            if unspilling_ram.saturating_add(data.len() as u64) > self.cfg.ram_write_bytes {
                return Err(TryWriteErr::NeedsAsync);
            }
            // Any intersecting `pending_enoent` could merge up to 1 MiB/chunk into RAM.
            if st
                .pending_enoent
                .get(&ino)
                .is_some_and(|pmap| pmap.range(start_cidx..=end_cidx).next().is_some())
            {
                return Err(TryWriteErr::NeedsAsync);
            }
            // Any intersecting spilled or spilling chunk requires NVMe I/O or unlinking.
            if let Some(inode) = st.dirty.get(&ino) {
                for (_, dc) in inode.chunks.range(start_cidx..=end_cidx) {
                    if matches!(
                        dc.storage,
                        ChunkStorage::Spilled { .. } | ChunkStorage::Spilling { .. }
                    ) {
                        return Err(TryWriteErr::NeedsAsync);
                    }
                }
            }
        }

        // Phase 1 (read-only validation): ensure every intersecting spilled chunk that is NOT
        // completely overwritten has already been reloaded outside the lock.
        if !sync_only {
            if let Some(inode) = st.dirty.get(&ino) {
                let mut missing: Vec<(u64, Arc<SpillFile>)> = Vec::new();
                let mut cursor = offset;
                let mut src_off = 0usize;
                while src_off < data.len() {
                    let cidx = cursor / (CHUNK as u64);
                    let inside = (cursor % (CHUNK as u64)) as usize;
                    let take = (CHUNK - inside).min(data.len() - src_off);
                    let full_overwrite = inside == 0 && take == CHUNK;
                    if !full_overwrite {
                        if let Some(dc) = inode.chunks.get(&cidx) {
                            if let ChunkStorage::Spilled { file, .. } = &dc.storage {
                                let key = (cidx, file.path.clone());
                                if !preloaded.contains_key(&key) {
                                    missing.push((cidx, Arc::clone(file)));
                                }
                            }
                        }
                    }
                    cursor += take as u64;
                    src_off += take;
                }
                if !missing.is_empty() {
                    return Err(TryWriteErr::MissingSpills(missing));
                }
            }
        }

        // Phase 2: apply write atomically in memory (ZERO disk I/O).
        let mut ram_delta: i64 = 0;
        let mut spilling_delta: i64 = 0;
        let mut disk_delta: i64 = 0;
        let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
        let mut pending_changed = false;

        let mut superseded_pending: BTreeMap<u64, PendingEnoentCommit> = BTreeMap::new();
        let hit_keys: Vec<u64> = st
            .pending_enoent
            .get(&ino)
            .map(|pmap| pmap.range(start_cidx..=end_cidx).map(|(&k, _)| k).collect())
            .unwrap_or_default();
        for k in hit_keys {
            if let Some(item) = st.remove_pending_enoent_chunk(
                ino,
                k,
                None,
                &self.dirty_ino_count,
                &self.active_inodes,
            ) {
                superseded_pending.insert(k, item);
                pending_changed = true;
            }
        }

        let was_dirty = st.dirty.contains_key(&ino);
        let eligible_for_fresh = !was_dirty
            && !has_cached_plan
            && superseded_pending.is_empty()
            && !st.pending_enoent.contains_key(&ino)
            && !st.inflight_has_ino(ino)
            && !st.recent_commits.contains_key(&ino);
        if !was_dirty {
            // Publish active dirty membership BEFORE consuming `fresh_inodes` (Dekker order
            // with lock-free `mark_fresh_inode`).
            st.mark_dirty_ref(ino, &self.dirty_ino_count, &self.active_inodes);
        }
        let (accept_fresh, known_zero) =
            self.fresh_inodes
                .consume_for_write(ino, fresh_inode, eligible_for_fresh);
        let now = Instant::now();
        let mut new_chunks_added = 0usize;
        let mut new_spill_candidates: Vec<(u64, u64)> = Vec::new();
        {
            let inode = st
                .dirty
                .entry(ino)
                .or_insert_with(|| DirtyInode::new(mount_id, mtime_mode, mtime_ns));
            if accept_fresh {
                inode.truncated_to = Some(0);
            }
            inode.mtime_mode = mtime_mode;
            inode.mtime_ns = mtime_ns;
            // Preserve `inode.exact_size` if an uncommitted `truncate_tail_chunk` shrink is still
            // pending in `st.dirty` (e.g. after `restore_uncommitted_batch`); `inode.max_size` grows
            // below if this write extends past the truncated size.
            inode.last_touched = now;
            if mount_id != 0 {
                inode.mount_id = mount_id;
            }
            let inode_trunc = inode.truncated_to;
            let eff_zero_from = match (inode_trunc, known_zero) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            let mut cursor = offset;
            let mut src_off = 0usize;
            while src_off < data.len() {
                let cidx = cursor / (CHUNK as u64);
                let inside = (cursor % (CHUNK as u64)) as usize;
                let take = (CHUNK - inside).min(data.len() - src_off);
                let full_overwrite = inside == 0 && take == CHUNK;
                let is_new_chunk = !inode.chunks.contains_key(&cidx);
                if is_new_chunk {
                    new_chunks_added += 1;
                }
                let chunk = inode.chunks.entry(cidx).or_insert_with(|| {
                    let mut dc = DirtyChunk::new_ram();
                    if let Some(ts) = eff_zero_from {
                        let c_start = cidx * (CHUNK as u64);
                        if c_start >= ts {
                            dc.base_truncated_at = Some(0);
                        } else if c_start + (CHUNK as u64) > ts {
                            dc.base_truncated_at = Some((ts - c_start) as usize);
                        }
                    }
                    dc
                });
                let was_full = !is_new_chunk && chunk.is_full_chunk();
                match &chunk.storage {
                    ChunkStorage::Ram(_) => {}
                    ChunkStorage::Frozen(_) => {
                        let _ = chunk.ensure_ram_mut();
                    }
                    ChunkStorage::Spilling { .. } => {
                        let detached = chunk.detach_spilling_into_ram();
                        spilling_delta -= detached as i64;
                    }
                    ChunkStorage::Spilled {
                        file, disk_bytes, ..
                    } => {
                        let prev_disk = *disk_bytes;
                        let key_path = file.path.clone();
                        disk_delta -= prev_disk as i64;
                        // Defer dropping the `Arc<SpillFile>` until outside `self.state.lock()`.
                        dropped_files.push(Arc::clone(file));
                        if full_overwrite {
                            chunk.storage = ChunkStorage::Ram(DirtySpans::default());
                        } else {
                            let spans = preloaded
                                .remove(&(cidx, key_path))
                                .expect("validated preloaded spilled chunk");
                            ram_delta += spans.byte_len() as i64;
                            chunk.storage = ChunkStorage::Ram(spans);
                        }
                    }
                }
                if let Some(old_pending) = superseded_pending.remove(&cidx) {
                    inode.max_size = inode.max_size.max(old_pending.write.file_size);
                    inode.exact_size |= old_pending.write.exact_size;
                    // Seed or merge the full pending chunk bytes beneath any newer spans
                    // so unwritten bytes in this chunk are always preserved.
                    if !full_overwrite {
                        let keep = if is_new_chunk {
                            old_pending.bytes.len()
                        } else {
                            chunk.base_truncated_at.unwrap_or(old_pending.bytes.len())
                        };
                        chunk.merge_older_pages(PageDelta::from_commit(&old_pending.write), keep);
                        if let ChunkStorage::Ram(ref mut spans) = chunk.storage {
                            if is_new_chunk {
                                ram_delta += spans.insert(0, &old_pending.bytes) as i64;
                            } else if !spans.is_full_chunk() {
                                let prev_bytes = spans.byte_len() as i64;
                                let mut merged = DirtySpans::default();
                                let keep_len = chunk
                                    .base_truncated_at
                                    .map_or(old_pending.bytes.len(), |lim| {
                                        old_pending.bytes.len().min(lim)
                                    });
                                if keep_len > 0 {
                                    merged.insert(0, &old_pending.bytes[..keep_len]);
                                }
                                for (&s, v) in &spans.spans {
                                    merged.insert(s, v);
                                }
                                let new_bytes = merged.byte_len() as i64;
                                *spans = merged;
                                ram_delta += new_bytes - prev_bytes;
                            }
                        }
                        chunk.base_truncated_at = Some(0);
                    }
                }
                chunk.mark_pages(inside, take, page_mode);
                if let ChunkStorage::Ram(ref mut spans) = chunk.storage {
                    ram_delta += spans.insert(inside, &data[src_off..src_off + take]) as i64;
                }
                let now_full = chunk.is_full_chunk();
                if now_full && !was_full {
                    inode.full_chunks.insert(cidx);
                } else if !now_full && was_full {
                    inode.full_chunks.remove(&cidx);
                }
                if !chunk.in_spill_queue && matches!(chunk.storage, ChunkStorage::Ram(_)) {
                    chunk.in_spill_queue = true;
                    new_spill_candidates.push((ino, cidx));
                }
                cursor += take as u64;
                src_off += take;
            }
            inode.max_size = inode.max_size.max(end_off);
        }
        st.dirty_chunk_count = st.dirty_chunk_count.saturating_add(new_chunks_added);
        for cand in new_spill_candidates {
            st.push_ram_spill_candidate(cand.0, cand.1);
        }
        st.touch_dirty_inode(ino, now);
        st.sync_dirty_full_flag(ino);
        if pending_changed {
            self.metrics
                .pending_enoent_chunks
                .store(st.pending_enoent_count(), Ordering::Relaxed);
        }
        st.ram_dirty_bytes = (st.ram_dirty_bytes as i64 + ram_delta).max(0) as u64;
        st.spilling_ram_bytes = (st.spilling_ram_bytes as i64 + spilling_delta).max(0) as u64;
        st.staged_disk_bytes = (st.staged_disk_bytes as i64 + disk_delta).max(0) as u64;

        // If unspilled RAM (+ pinned `pending_enoent` bytes) exceeds `ram_write_bytes` and
        // spill is not in post-ENOSPC/IO cooldown (`P1-02`), transition bounded O(K) FIFO victim
        // `Ram`/`Frozen` chunks to `Spilling` (zero-copy via `FrozenSpans`) and hand off to
        // `spawn_blocking` without full-map scan/sort.
        let mut spill_jobs: Vec<SpillJob> = Vec::new();
        let unspilling_ram = st
            .ram_dirty_bytes
            .saturating_sub(st.spilling_ram_bytes)
            .saturating_add(st.pending_enoent_bytes as u64);
        let spill_allowed = stage_has_space
            && self.cfg.max_spill_bytes > 0
            && st
                .spill_backoff_until
                .is_none_or(|until| Instant::now() >= until);
        if unspilling_ram > self.cfg.ram_write_bytes && spill_allowed {
            let target_ram = self.cfg.ram_write_bytes * 3 / 4;
            let mut planned_ram = unspilling_ram;
            let mut stale_pops = 0usize;
            let stage_dir = &self.stage_dir;

            let try_spill_one = |st: &mut WriteState,
                                 c_ino: u64,
                                 c_idx: u64,
                                 planned_ram: &mut u64,
                                 spill_jobs: &mut Vec<SpillJob>|
             -> bool {
                let Some(di) = st.dirty.get_mut(&c_ino) else {
                    return false;
                };
                let Some(dc) = di.chunks.get_mut(&c_idx) else {
                    return false;
                };
                dc.in_spill_queue = false;
                let (rb, est_disk_len) = match &dc.storage {
                    ChunkStorage::Ram(spans) => {
                        let rb = spans.byte_len() as u64;
                        let dl = 4u64.saturating_add(
                            spans
                                .spans
                                .values()
                                .map(|v| 8u64.saturating_add(v.len() as u64))
                                .sum::<u64>(),
                        );
                        (rb, dl)
                    }
                    ChunkStorage::Frozen(spans) => (spans.byte_len() as u64, spans.serialized_len()),
                    ChunkStorage::Spilling { .. } | ChunkStorage::Spilled { .. } => return false,
                };
                if rb == 0 {
                    return false;
                }
                if !self.try_reserve_spill_bytes(est_disk_len) {
                    return false;
                }
                let arc_frozen = match &mut dc.storage {
                    ChunkStorage::Ram(spans_ref) => {
                        let taken_spans = std::mem::take(spans_ref);
                        Some(Arc::new(FrozenSpans::from_dirty(taken_spans)))
                    }
                    ChunkStorage::Frozen(arc_ref) => Some(Arc::clone(arc_ref)),
                    _ => None,
                };
                if let Some(arc_spans) = arc_frozen {
                    let spill_id = STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed);
                    let shard = (spill_id & 0xff) as u8;
                    let spill_path = stage_dir
                        .join(format!("{shard:02x}"))
                        .join(format!("spill-{}-{spill_id}.bin", std::process::id()));
                    dc.storage = ChunkStorage::Spilling {
                        spill_id,
                        spans: Arc::clone(&arc_spans),
                    };
                    st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_add(rb);
                    *planned_ram = planned_ram.saturating_sub(rb);
                    spill_jobs.push(SpillJob {
                        ino: c_ino,
                        cidx: c_idx,
                        spill_id,
                        path: spill_path,
                        ram_bytes: rb,
                        reserved_disk_bytes: est_disk_len,
                        spans: arc_spans,
                    });
                    return true;
                }
                self.release_spill_bytes(est_disk_len);
                false
            };

            while planned_ram > target_ram
                && spill_jobs.len() < MAX_SPILL_VICTIMS_PER_TRIGGER
                && stale_pops < MAX_SPILL_STALE_POPS_PER_TRIGGER
            {
                let Some((c_ino, c_idx)) = st.ram_spill_queue.pop_front() else {
                    break;
                };
                if !try_spill_one(&mut st, c_ino, c_idx, &mut planned_ram, &mut spill_jobs) {
                    stale_pops += 1;
                }
            }

            if planned_ram > target_ram && spill_jobs.len() < MAX_SPILL_VICTIMS_PER_TRIGGER {
                let want = MAX_SPILL_VICTIMS_PER_TRIGGER - spill_jobs.len();
                let mut fallback: Vec<(u64, u64)> = Vec::with_capacity(want);
                let mut inspected = 0usize;
                for &(c_ino, _) in st.dirty_touch_order.values() {
                    if let Some(di) = st.dirty.get(&c_ino) {
                        for (&c_idx, dc) in &di.chunks {
                            inspected += 1;
                            if matches!(
                                dc.storage,
                                ChunkStorage::Ram(_) | ChunkStorage::Frozen(_)
                            ) && dc.ram_bytes() > 0
                            {
                                fallback.push((c_ino, c_idx));
                                if fallback.len() >= want {
                                    break;
                                }
                            }
                            if inspected >= MAX_SPILL_STALE_POPS_PER_TRIGGER {
                                break;
                            }
                        }
                    }
                    if fallback.len() >= want || inspected >= MAX_SPILL_STALE_POPS_PER_TRIGGER {
                        break;
                    }
                }
                for (c_ino, c_idx) in fallback {
                    if planned_ram <= target_ram
                        || spill_jobs.len() >= MAX_SPILL_VICTIMS_PER_TRIGGER
                    {
                        break;
                    }
                    let _ =
                        try_spill_one(&mut st, c_ino, c_idx, &mut planned_ram, &mut spill_jobs);
                }
            }
        }

        let total = st.total_dirty_bytes();
        self.metrics.dirty_bytes.store(total, Ordering::Relaxed);
        self.metrics
            .staged_bytes
            .store(st.staged_disk_bytes, Ordering::Relaxed);
        let should_notify = total >= self.cfg.flush_dirty_bytes
            || !spill_jobs.is_empty()
            || unspilling_ram > self.cfg.ram_write_bytes;
        Ok((dropped_files, spill_jobs, should_notify))
    }

    fn finish_write_post_lock(
        &self,
        ino: u64,
        written: usize,
        dropped_files: Vec<Arc<SpillFile>>,
        spill_jobs: Vec<SpillJob>,
        should_notify: bool,
    ) {
        drop_spill_files_off_mutex(dropped_files);
        self.dispatch_spills(spill_jobs);
        self.metrics
            .write_bytes_total
            .fetch_add(written as u64, Ordering::Relaxed);
        self.meta.invalidate_read_plan(ino);
        if should_notify {
            self.flush_trigger.notify_one();
        }
    }

    fn dispatch_spills(&self, jobs: Vec<SpillJob>) {
        if jobs.is_empty() {
            return;
        }
        self.in_flight_spills
            .fetch_add(jobs.len() as u64, Ordering::AcqRel);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            for job in jobs {
                let state = Arc::clone(&self.state);
                let metrics = Arc::clone(&self.metrics);
                let sem = Arc::clone(&self.spill_sem);
                let in_flight = Arc::clone(&self.in_flight_spills);
                let spill_used_bytes = Arc::clone(&self.spill_used_bytes);
                let done = Arc::clone(&self.spill_done);
                let flush_trigger = Arc::clone(&self.flush_trigger);
                handle.spawn(async move {
                    let _guard = SpillFlightGuard {
                        in_flight,
                        done: Arc::clone(&done),
                    };
                    let spill_file = Arc::new(SpillFile::tracked(
                        job.path.clone(),
                        job.reserved_disk_bytes,
                        spill_used_bytes,
                        Arc::clone(&metrics),
                        done,
                    ));
                    let Ok(_permit) = sem.acquire_owned().await else {
                        revert_spilling_on_error(
                            &state,
                            job.ino,
                            job.cidx,
                            job.spill_id,
                            job.ram_bytes,
                            false,
                        );
                        return;
                    };
                    let file_for_io = Arc::clone(&spill_file);
                    let spans_for_io = Arc::clone(&job.spans);
                    let io_res = tokio::task::spawn_blocking(move || {
                        let serialized = spans_for_io.serialize();
                        let disk_len = serialized.len() as u64;
                        let meta: Vec<(usize, usize)> = spans_for_io
                            .spans
                            .iter()
                            .map(|(&s, v)| (s, v.len()))
                            .collect();
                        write_spill_file(&file_for_io.path, &serialized)?;
                        Ok::<(u64, Vec<(usize, usize)>), Error>((disk_len, meta))
                    })
                    .await;
                    match io_res {
                        Ok(Ok((disk_len, meta))) => {
                            let orphan = commit_spill_transition(
                                &state,
                                &metrics,
                                &job,
                                spill_file,
                                disk_len,
                                meta,
                            );
                            if let Some(f) = orphan {
                                let _ = tokio::task::spawn_blocking(move || drop(f)).await;
                            }
                        }
                        _ => {
                            revert_spilling_on_error(
                                &state,
                                job.ino,
                                job.cidx,
                                job.spill_id,
                                job.ram_bytes,
                                true,
                            );
                            flush_trigger.notify_one();
                            let _ = tokio::task::spawn_blocking(move || drop(spill_file)).await;
                        }
                    }
                });
            }
        } else {
            // Sync fallback outside any Tokio runtime (still strictly outside `self.state.lock()`).
            for job in jobs {
                let _guard = SpillFlightGuard {
                    in_flight: Arc::clone(&self.in_flight_spills),
                    done: Arc::clone(&self.spill_done),
                };
                let spill_file = Arc::new(SpillFile::tracked(
                    job.path.clone(),
                    job.reserved_disk_bytes,
                    Arc::clone(&self.spill_used_bytes),
                    Arc::clone(&self.metrics),
                    Arc::clone(&self.spill_done),
                ));
                let serialized = job.spans.serialize();
                let disk_len = serialized.len() as u64;
                let meta: Vec<(usize, usize)> = job
                    .spans
                    .spans
                    .iter()
                    .map(|(&s, v)| (s, v.len()))
                    .collect();
                if write_spill_file(&spill_file.path, &serialized).is_ok() {
                    let orphan = commit_spill_transition(
                        &self.state,
                        &self.metrics,
                        &job,
                        spill_file,
                        disk_len,
                        meta,
                    );
                    drop(orphan);
                } else {
                    revert_spilling_on_error(
                        &self.state,
                        job.ino,
                        job.cidx,
                        job.spill_id,
                        job.ram_bytes,
                        true,
                    );
                    self.flush_trigger.notify_one();
                    drop(spill_file);
                }
            }
        }
    }

    /// Handle `DATA_BARRIER(TRUNCATE)`: atomically wait until `!inflight_has_ino(ino)` under
    /// the SAME `self.state` lock as bumping `truncate_epochs` and mutating `dirty` (`P0-05`),
    /// purge/trim `pending_enoent` and dirty chunks past `new_size`, and invalidate cached read
    /// plans. Never holds `WriteState` Mutex across disk I/O.
    pub async fn truncate(&self, ino: u64, new_size: u64) -> Result<()> {
        let boundary_chunk = new_size / (CHUNK as u64);
        let boundary_off = (new_size % (CHUNK as u64)) as usize;
        let drop_from = if boundary_off == 0 {
            boundary_chunk
        } else {
            boundary_chunk + 1
        };
        let mut preloaded_boundary: Option<(Arc<SpillFile>, DirtySpans)> = None;

        // P0-05: Loop-recheck `!st.inflight_has_ino(ino)` AND boundary-spill readiness under
        // the SAME `self.state` mutex acquisition before bumping `truncate_epochs` and mutating
        // `st.dirty` so no background flush can sneak in between wait and truncate!
        let mut dropped_files = loop {
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            enum TruncPrep {
                WaitInflight,
                ReloadSpill(Arc<SpillFile>),
                Done(Vec<Arc<SpillFile>>),
            }

            let step = {
                let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let st = &mut *st_guard;
                if st.inflight_has_ino(ino) {
                    TruncPrep::WaitInflight
                } else if boundary_off > 0
                    && st
                        .dirty
                        .get(&ino)
                        .and_then(|di| di.chunks.get(&boundary_chunk))
                        .is_some_and(|dc| match &dc.storage {
                            ChunkStorage::Spilled { file, .. } => !preloaded_boundary
                                .as_ref()
                                .is_some_and(|(f, _)| Arc::ptr_eq(f, file)),
                            _ => false,
                        })
                {
                    let file = st
                        .dirty
                        .get(&ino)
                        .and_then(|di| di.chunks.get(&boundary_chunk))
                        .and_then(|dc| dc.spill_file())
                        .expect("validated spilled boundary chunk");
                    TruncPrep::ReloadSpill(file)
                } else {
                    let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
                    let mut ram_freed = 0u64;
                    let mut ram_added = 0u64;
                    let mut spilling_freed = 0u64;
                    let mut disk_freed = 0u64;
                    let mut remove_inode = false;

                    let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                    self.fresh_inodes.on_truncate(ino, new_size);
                    let new_trunc_ep = if st.dirty_ino_refs.contains_key(&ino) {
                        let te = st.truncate_epochs.entry(ino).or_insert(0);
                        *te = te.wrapping_add(1);
                        *te
                    } else {
                        0
                    };

                    // Drop or trim any `pending_enoent` chunks past `new_size` so a delayed retry
                    // can never resurrect bytes past the truncated EOF.
                    let mut boundary_pending: Option<PendingEnoentCommit> = None;
                    let p_drop: Vec<u64> = st
                        .pending_enoent
                        .get(&ino)
                        .map(|pmap| pmap.range(drop_from..).map(|(&k, _)| k).collect())
                        .unwrap_or_default();
                    for k in p_drop {
                        let _ = st.remove_pending_enoent_chunk(
                            ino,
                            k,
                            None,
                            &self.dirty_ino_count,
                            &self.active_inodes,
                        );
                    }
                    if boundary_off > 0 {
                        boundary_pending = st.remove_pending_enoent_chunk(
                            ino,
                            boundary_chunk,
                            None,
                            &self.dirty_ino_count,
                            &self.active_inodes,
                        );
                    }
                    if let Some(pmap) = st.pending_enoent.get_mut(&ino) {
                        for item in pmap.values_mut() {
                            item.write.file_size = item.write.file_size.min(new_size);
                            item.truncate_epoch = new_trunc_ep;
                        }
                    }

                    let mut dropped_dirty_chunks = 0usize;
                    let mut boundary_re_enqueued = false;
                    if let Some(inode) = st.dirty.get_mut(&ino) {
                        let to_drop: Vec<u64> =
                            inode.chunks.range(drop_from..).map(|(&k, _)| k).collect();
                        for k in to_drop {
                            if let Some(dc) = inode.chunks.remove(&k) {
                                dropped_dirty_chunks += 1;
                                if dc.is_full_chunk() {
                                    inode.full_chunks.remove(&k);
                                }
                                ram_freed += dc.ram_bytes();
                                spilling_freed += dc.spilling_ram_bytes();
                                disk_freed += dc.disk_bytes();
                                if let Some(f) = dc.spill_file() {
                                    dropped_files.push(f);
                                }
                            }
                        }
                        if boundary_off > 0 {
                            if let Some(dc) = inode.chunks.get_mut(&boundary_chunk) {
                                let was_full = dc.is_full_chunk();
                                match &dc.storage {
                                    ChunkStorage::Ram(_) => {}
                                    ChunkStorage::Frozen(_) => {
                                        let _ = dc.ensure_ram_mut();
                                    }
                                    ChunkStorage::Spilling { .. } => {
                                        spilling_freed += dc.detach_spilling_into_ram();
                                    }
                                    ChunkStorage::Spilled {
                                        file, disk_bytes, ..
                                    } => {
                                        let prev_disk = *disk_bytes;
                                        dropped_files.push(Arc::clone(file));
                                        let (preloaded_file, spans) = preloaded_boundary
                                            .take()
                                            .expect("validated preloaded boundary chunk");
                                        dropped_files.push(preloaded_file);
                                        ram_added += spans.byte_len() as u64;
                                        disk_freed += prev_disk;
                                        dc.storage = ChunkStorage::Ram(spans);
                                    }
                                }
                                let mut drop_boundary = false;
                                if let Some(pages) = &mut dc.pages {
                                    pages.truncate(boundary_off);
                                }
                                if let ChunkStorage::Ram(ref mut spans) = dc.storage {
                                    ram_freed += spans.truncate(boundary_off) as u64;
                                    if spans.is_empty() {
                                        drop_boundary = true;
                                    }
                                }
                                if drop_boundary {
                                    inode.chunks.remove(&boundary_chunk);
                                    dropped_dirty_chunks += 1;
                                    if was_full {
                                        inode.full_chunks.remove(&boundary_chunk);
                                    }
                                } else {
                                    let now_full = dc.is_full_chunk();
                                    if was_full && !now_full {
                                        inode.full_chunks.remove(&boundary_chunk);
                                    } else if !was_full && now_full {
                                        inode.full_chunks.insert(boundary_chunk);
                                    }
                                    if !dc.in_spill_queue
                                        && matches!(dc.storage, ChunkStorage::Ram(_))
                                    {
                                        dc.in_spill_queue = true;
                                        boundary_re_enqueued = true;
                                    }
                                    dc.base_truncated_at = Some(
                                        dc.base_truncated_at
                                            .map_or(boundary_off, |old| old.min(boundary_off)),
                                    );
                                }
                            }
                        }
                        inode.truncated_to = Some(
                            inode
                                .truncated_to
                                .map_or(new_size, |old| old.min(new_size)),
                        );
                        inode.max_size = inode.max_size.min(new_size);
                        if inode.chunks.is_empty() {
                            remove_inode = true;
                        }
                    }
                    st.dirty_chunk_count = st.dirty_chunk_count.saturating_sub(dropped_dirty_chunks);
                    if boundary_re_enqueued {
                        st.push_ram_spill_candidate(ino, boundary_chunk);
                    }
                    if remove_inode {
                        st.remove_dirty_inode(ino);
                        st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                    } else {
                        st.sync_dirty_full_flag(ino);
                    }

                    if let Some(bp) = boundary_pending {
                        let keep_len = if bp.discard_epoch == cur_dep {
                            bp.bytes.len().min(boundary_off)
                        } else {
                            0
                        };
                        if keep_len > 0 {
                            let was_dirty = st.dirty.contains_key(&ino);
                            if !was_dirty {
                                st.mark_dirty_ref(
                                    ino,
                                    &self.dirty_ino_count,
                                    &self.active_inodes,
                                );
                            }
                            let mut added_chunk = false;
                            let mut enqueue_boundary = false;
                            {
                                let inode = st.dirty.entry(ino).or_insert_with(|| {
                                    DirtyInode::new(
                                        bp.mount_id,
                                        bp.write.mtime_mode,
                                        bp.write.mtime_ns,
                                    )
                                });
                                if let Some(dc) = inode.chunks.get_mut(&boundary_chunk) {
                                    let was_full = dc.is_full_chunk();
                                    let _ = dc.ensure_ram_mut();
                                    // Merge pending boundary bytes beneath newer partial dirty spans so
                                    // unwritten prefix/suffix bytes within `[0..keep_len)` are never lost.
                                    dc.merge_older_pages(
                                        PageDelta::from_commit(&bp.write),
                                        dc.base_truncated_at.unwrap_or(keep_len).min(keep_len),
                                    );
                                    if let ChunkStorage::Ram(ref mut spans) = dc.storage {
                                        let prev_len = spans.byte_len() as u64;
                                        let mut merged = DirtySpans::default();
                                        let bp_keep = dc
                                            .base_truncated_at
                                            .map_or(keep_len, |lim| keep_len.min(lim));
                                        if bp_keep > 0 {
                                            merged.insert(0, &bp.bytes[..bp_keep]);
                                        }
                                        for (&s, v) in &spans.spans {
                                            merged.insert(s, v);
                                        }
                                        let new_len = merged.byte_len() as u64;
                                        *spans = merged;
                                        dc.base_truncated_at = Some(0);
                                        if new_len >= prev_len {
                                            ram_added += new_len - prev_len;
                                        } else {
                                            ram_freed += prev_len - new_len;
                                        }
                                    }
                                    let now_full = dc.is_full_chunk();
                                    if now_full && !was_full {
                                        inode.full_chunks.insert(boundary_chunk);
                                    } else if !now_full && was_full {
                                        inode.full_chunks.remove(&boundary_chunk);
                                    }
                                    if !dc.in_spill_queue
                                        && matches!(dc.storage, ChunkStorage::Ram(_))
                                    {
                                        dc.in_spill_queue = true;
                                        enqueue_boundary = true;
                                    }
                                } else {
                                    let mut dc = DirtyChunk::new_ram();
                                    dc.base_truncated_at = Some(0);
                                    dc.merge_older_pages(PageDelta::from_commit(&bp.write), keep_len);
                                    if let ChunkStorage::Ram(ref mut spans) = dc.storage {
                                        ram_added += spans.insert(0, &bp.bytes[..keep_len]) as u64;
                                    }
                                    if dc.is_full_chunk() {
                                        inode.full_chunks.insert(boundary_chunk);
                                    }
                                    dc.in_spill_queue = true;
                                    enqueue_boundary = true;
                                    inode.chunks.insert(boundary_chunk, dc);
                                    added_chunk = true;
                                }
                                inode.truncated_to = Some(
                                    inode
                                        .truncated_to
                                        .map_or(new_size, |old| old.min(new_size)),
                                );
                                inode.max_size = new_size;
                                inode.exact_size |= bp.write.exact_size;
                            }
                            if added_chunk {
                                st.dirty_chunk_count = st.dirty_chunk_count.saturating_add(1);
                            }
                            if enqueue_boundary {
                                st.push_ram_spill_candidate(ino, boundary_chunk);
                            }
                            st.touch_dirty_inode(ino, Instant::now());
                            st.sync_dirty_full_flag(ino);
                        }
                    }

                    if !st.dirty_ino_refs.contains_key(&ino) {
                        st.discard_epochs.remove(&ino);
                        st.truncate_epochs.remove(&ino);
                    }

                    st.ram_dirty_bytes = st
                        .ram_dirty_bytes
                        .saturating_sub(ram_freed)
                        .saturating_add(ram_added);
                    st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(spilling_freed);
                    st.staged_disk_bytes = st.staged_disk_bytes.saturating_sub(disk_freed);
                    self.metrics
                        .dirty_bytes
                        .store(st.total_dirty_bytes(), Ordering::Relaxed);
                    self.metrics
                        .staged_bytes
                        .store(st.staged_disk_bytes, Ordering::Relaxed);
                    self.metrics
                        .pending_enoent_chunks
                        .store(st.pending_enoent_count(), Ordering::Relaxed);
                    TruncPrep::Done(dropped_files)
                }
            };

            match step {
                TruncPrep::WaitInflight => {
                    notified.await;
                }
                TruncPrep::ReloadSpill(file) => {
                    let spans = load_spill_file_async(Arc::clone(&file)).await?;
                    preloaded_boundary = Some((file, spans));
                }
                TruncPrep::Done(dropped) => break dropped,
            }
        };

        if let Some((f, _)) = preloaded_boundary {
            dropped_files.push(f);
        }
        if !dropped_files.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(dropped_files)).await;
        }
        self.remove_seq_tracker(ino);
        self.meta.invalidate_read_plan(ino);
        Ok(())
    }

    /// Acquire a non-destructive per-inode flush hold (`R2-P0-3`):
    /// waits until `!inflight_has_ino(ino)` under `self.state.lock()` and increments
    /// `st.flush_held_inos[ino]` so neither `background_flusher`, `recall_to_shared`, nor
    /// `flush` can drain dirty or `pending_enoent` bytes for `ino` while the server truncate
    /// RPC executes. `DataEngine::truncate` and `stage_truncate_tail_chunk` proceed cleanly
    /// while held; dropping the guard (including on RPC error) unblocks flushing with ZERO
    /// dirty bytes lost.
    pub async fn hold_inode_flush(&self, ino: u64) -> InodeFlushHoldGuard {
        loop {
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.inflight_has_ino(ino) {
                    *st.flush_held_inos.entry(ino).or_insert(0) += 1;
                    return InodeFlushHoldGuard {
                        ino,
                        state: Arc::clone(&self.state),
                        inflight_done: Arc::clone(&self.inflight_done),
                        flush_trigger: Arc::clone(&self.flush_trigger),
                    };
                }
            }
            notified.await;
        }
    }

    /// Stage a truncated tail chunk at `new_size` (`new_size % CHUNK != 0`) with `tail_bytes`
    /// while truncating all higher dirty/pending chunks for `ino` and setting
    /// `base_truncated_at = Some(0)` and `exact_size = true`, WITHOUT flushing yet so callers
    /// holding [`InodeFlushHoldGuard`] can complete local staging before dropping the hold
    /// and issuing [`Self::flush`].
    pub async fn stage_truncate_tail_chunk(
        &self,
        ino: u64,
        new_size: u64,
        tail_bytes: &[u8],
        mount_id: u64,
    ) -> Result<()> {
        self.truncate(ino, new_size).await?;
        let tail_rem = (new_size % (CHUNK as u64)) as usize;
        if tail_rem == 0 || tail_bytes.is_empty() {
            return Ok(());
        }
        let take = tail_bytes.len().min(tail_rem);
        let tail_cidx = new_size / (CHUNK as u64);
        let dropped_files = {
            let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let st = &mut *st_guard;
            let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
            let mut ram_delta: i64 = 0;
            let mut spilling_delta: i64 = 0;
            let mut disk_delta: i64 = 0;
            if !st.dirty.contains_key(&ino) {
                st.mark_dirty_ref(ino, &self.dirty_ino_count, &self.active_inodes);
            }
            let now = Instant::now();
            let mut added_chunk = false;
            {
                let inode = st.dirty.entry(ino).or_insert_with(|| {
                    DirtyInode::new(mount_id, DirectMtimeMode::Preserve, 0)
                });
                inode.mtime_mode = DirectMtimeMode::Preserve;
                inode.mtime_ns = 0;
                inode.last_touched = now;
                if mount_id != 0 {
                    inode.mount_id = mount_id;
                }
                // The server has already truncated the inode. Bytes copied
                // from its retained prefix are not newly allocated pages.
                let mut pages = PageDelta::default();
                if let Some(old_dc) = inode.chunks.remove(&tail_cidx) {
                    pages = old_dc.page_delta();
                    pages.truncate(take);
                    if old_dc.is_full_chunk() {
                        inode.full_chunks.remove(&tail_cidx);
                    }
                    ram_delta -= old_dc.ram_bytes() as i64;
                    spilling_delta -= old_dc.spilling_ram_bytes() as i64;
                    disk_delta -= old_dc.disk_bytes() as i64;
                    if let Some(f) = old_dc.spill_file() {
                        dropped_files.push(f);
                    }
                } else {
                    added_chunk = true;
                }
                let mut spans = DirtySpans::default();
                ram_delta += spans.insert(0, &tail_bytes[..take]) as i64;
                let new_dc = DirtyChunk {
                    storage: ChunkStorage::Ram(spans),
                    pages: Some(Box::new(pages)),
                    base_truncated_at: Some(0),
                    in_spill_queue: true,
                };
                if new_dc.is_full_chunk() {
                    inode.full_chunks.insert(tail_cidx);
                }
                inode.chunks.insert(tail_cidx, new_dc);
                inode.max_size = new_size;
                inode.truncated_to = Some(new_size);
                inode.exact_size = true;
            }
            if added_chunk {
                st.dirty_chunk_count = st.dirty_chunk_count.saturating_add(1);
            }
            st.push_ram_spill_candidate(ino, tail_cidx);
            st.touch_dirty_inode(ino, now);
            st.sync_dirty_full_flag(ino);

            st.ram_dirty_bytes = (st.ram_dirty_bytes as i64 + ram_delta).max(0) as u64;
            st.spilling_ram_bytes = (st.spilling_ram_bytes as i64 + spilling_delta).max(0) as u64;
            st.staged_disk_bytes = (st.staged_disk_bytes as i64 + disk_delta).max(0) as u64;
            self.metrics
                .dirty_bytes
                .store(st.total_dirty_bytes(), Ordering::Relaxed);
            self.metrics
                .staged_bytes
                .store(st.staged_disk_bytes, Ordering::Relaxed);
            dropped_files
        };
        if !dropped_files.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(dropped_files)).await;
        }
        Ok(())
    }

    /// Replace the tail chunk at `new_size` (`new_size % CHUNK != 0`) with `tail_bytes`
    /// while truncating all higher dirty/inflight/pending chunks for `ino`, setting
    /// `base_truncated_at = Some(0)` and `exact_size = true`, then synchronously flushing
    /// directly to BOS so `dtfs-server` never reads or stores chunk bytes on unaligned shrink.
    pub async fn truncate_tail_chunk(
        &self,
        ino: u64,
        new_size: u64,
        tail_bytes: &[u8],
        mount_id: u64,
    ) -> Result<()> {
        self.stage_truncate_tail_chunk(ino, new_size, tail_bytes, mount_id)
            .await?;
        self.flush(ino, true).await
    }

    /// Update the mtime policy of any uncommitted (`dirty` / `pending_enoent`) writes for
    /// `ino` without triggering a synchronous BOS flush. Waits ONLY if an in-flight flush
    /// batch for `ino` is actively uploading so explicit `SETATTR(mtime)` / `utimensat(2)`
    /// strictly orders after in-flight writes and is never clobbered by late writeback.
    pub async fn set_dirty_mtime(
        &self,
        ino: u64,
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
    ) -> Result<()> {
        if matches!(mtime_mode, DirectMtimeMode::Punch | DirectMtimeMode::PunchTail) {
            return Err(Error::new(libc::EINVAL, "punch requires a zeroing write"));
        }
        if ino == 0 || !self.has_dirty_inode(ino) {
            return Ok(());
        }
        loop {
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.inflight_has_ino(ino) {
                    if let Some(di) = st.dirty.get_mut(&ino) {
                        di.mtime_mode = mtime_mode;
                        di.mtime_ns = mtime_ns;
                    }
                    if let Some(pmap) = st.pending_enoent.get_mut(&ino) {
                        for item in pmap.values_mut() {
                            item.write.mtime_mode = mtime_mode;
                            item.write.mtime_ns = mtime_ns;
                        }
                    }
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    /// Handle `DATA_BARRIER(DISCARD)`: immediately drop all unflushed dirty bytes and
    /// `pending_enoent` entries for an unlinked inode. O(1) sharded fast path when clean
    /// (never acquires global `DataEngine::state.lock()` for clean inodes).
    pub fn discard(&self, ino: u64) {
        self.fresh_inodes.remove(ino);
        let has_wb_errs = self.writeback_errors_count.load(Ordering::Acquire) > 0;
        if !has_wb_errs
            && ((self.dirty_ino_count.load(Ordering::Acquire) == 0
                && self.recent_commits_count.load(Ordering::Acquire) == 0)
                || !self.active_inodes.is_dirty_or_recent_any(ino))
        {
            self.meta.invalidate_read_plan(ino);
            return;
        }
        let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
        let mut was_tracked = false;
        {
            let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let st = &mut *st_guard;
            st.clear_writeback_error(ino, &self.writeback_errors_count);
            if st.recent_commits.remove(&ino).is_some() {
                self.active_inodes.remove_recent(ino);
                self.recent_commits_count
                    .store(st.recent_commits.len() as u64, Ordering::Release);
            }
            if st.dirty_ino_refs.contains_key(&ino) {
                was_tracked = true;
                let ep = st.discard_epochs.entry(ino).or_insert(0);
                *ep = ep.wrapping_add(1);
                if st.remove_pending_enoent_ino(ino, &self.dirty_ino_count, &self.active_inodes) > 0
                {
                    self.metrics
                        .pending_enoent_chunks
                        .store(st.pending_enoent_count(), Ordering::Relaxed);
                    self.metrics
                        .dirty_bytes
                        .store(st.total_dirty_bytes(), Ordering::Relaxed);
                }
                if let Some(inode) = st.remove_dirty_inode(ino) {
                    st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                    let mut ram_freed = 0u64;
                    let mut spilling_freed = 0u64;
                    let mut disk_freed = 0u64;
                    for dc in inode.chunks.values() {
                        ram_freed += dc.ram_bytes();
                        spilling_freed += dc.spilling_ram_bytes();
                        disk_freed += dc.disk_bytes();
                        if let Some(f) = dc.spill_file() {
                            dropped_files.push(f);
                        }
                    }
                    st.ram_dirty_bytes = st.ram_dirty_bytes.saturating_sub(ram_freed);
                    st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(spilling_freed);
                    st.staged_disk_bytes = st.staged_disk_bytes.saturating_sub(disk_freed);
                    self.metrics
                        .discarded_dirty_bytes_total
                        .fetch_add(ram_freed + disk_freed, Ordering::Relaxed);
                    self.metrics
                        .dirty_bytes
                        .store(st.total_dirty_bytes(), Ordering::Relaxed);
                    self.metrics
                        .staged_bytes
                        .store(st.staged_disk_bytes, Ordering::Relaxed);
                }
            }
        }
        if was_tracked {
            self.remove_seq_tracker(ino);
        }
        drop_spill_files_off_mutex(dropped_files);
        self.meta.invalidate_read_plan(ino);
    }

    fn remove_seq_tracker(&self, ino: u64) {
        self.seq_tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ino);
    }

    /// Handle `DATA_BARRIER(INVALIDATE)` without acquiring global `DataEngine::state.lock()`.
    pub fn invalidate(&self, ino: u64) {
        self.fresh_inodes.remove(ino);
        self.meta.invalidate_read_plan(ino);
    }

    /// Return the current `known_zero_from` watermark for `ino`, if tracked.
    pub fn known_zero_from(&self, ino: u64) -> Option<u64> {
        self.fresh_inodes.get_known_zero_from(ino)
    }

    /// Handle `DATA_BARRIER(PENDING_SIZE)`: return `(pending_size, flags)` for `ino`
    /// across all uncommitted local layers (`dirty`, non-discarded `inflight`, and
    /// non-discarded `pending_enoent`), plus `PENDING_FLAG_RECENT_COMMIT` if `ino`
    /// completed a `commit_data_batch` within `RECENT_COMMIT_TTL`.
    ///
    /// Clean and recently-committed inodes resolve in ~20 ns via 64-sharded read locks
    /// without ever acquiring global `DataEngine::state.lock()`.
    pub fn pending_size(&self, ino: u64) -> (u64, u64) {
        if ino == 0 {
            return (0, 0);
        }
        if self.dirty_ino_count.load(Ordering::Acquire) == 0
            && self.recent_commits_count.load(Ordering::Acquire) == 0
        {
            return (0, 0);
        }
        let (is_dirty, recent_flag) = self.active_inodes.query_dirty_and_recent(ino);
        if !is_dirty {
            return (0, recent_flag);
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cur_ep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
        let mut max_sz = 0u64;
        if let Some(di) = st.dirty.get(&ino) {
            max_sz = max_sz.max(di.max_size);
        }
        for batch in &st.inflight {
            let snap_ep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
            if snap_ep == cur_ep {
                if let Some(di) = batch.inodes.get(&ino) {
                    max_sz = max_sz.max(di.max_size);
                }
            }
        }
        if let Some(pmap) = st.pending_enoent.get(&ino) {
            for item in pmap.values() {
                if item.discard_epoch == cur_ep {
                    max_sz = max_sz.max(item.write.file_size);
                }
            }
        }
        let recent = st
            .recent_commits
            .get(&ino)
            .is_some_and(|ts| ts.elapsed() <= RECENT_COMMIT_TTL);
        let flags = if recent { PENDING_FLAG_RECENT_COMMIT } else { 0 };
        (max_sz, flags)
    }

    /// Drop Tier-1 RAM read cache, Tier-3 NVMe CAS disk cache, and read-plan cache
    /// (NEVER drops unflushed dirty writes!). Waits for any in-flight lookahead prefetch
    /// jobs to complete so prefetched blocks do not repopulate cleared caches.
    pub async fn drop_read_caches(&self) -> Result<()> {
        let _pf_permits = self
            .prefetch_sem
            .acquire_many(MAX_CONCURRENT_PREFETCH_JOBS as u32)
            .await
            .map_err(|_| Error::new(libc::EIO, "prefetch semaphore closed"))?;
        self.meta.invalidate_read_plan(0);
        self.bos.clear_pack_cache();
        self.buf_pool.trim();
        self.cache.drop_read_caches().await
    }

    /// Submit `DirectCommitBatchRequest`, transparently retrying up to 2 times when
    /// `dtfs-server` rejects a stale coherence epoch with `ESTALE`
    /// (`"coherence lease epoch was fenced..."`) once the local coherence epoch
    /// (`self.meta.coherence_epoch()` or legacy `claim_epoch_provider`) advances past
    /// the fenced epoch within a 2-second bounded wait.
    async fn commit_batch_with_epoch_retry(
        &self,
        req: &mut DirectCommitBatchRequest,
    ) -> Result<DirectCommitBatchReply> {
        const MAX_EPOCH_REFRESHES: usize = 2;
        const EPOCH_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(50);
        const EPOCH_WAIT_MAX_ITERS: usize = 40; // 40 * 50ms = 2,000ms

        for refresh in 0..=MAX_EPOCH_REFRESHES {
            let sent_meta_epoch = self.meta.coherence_epoch();
            match self.meta.commit_batch(req).await {
                Ok(reply) => return Ok(reply),
                Err(e)
                    if refresh < MAX_EPOCH_REFRESHES
                        && e.code == libc::ESTALE
                        && e.message.contains("coherence lease epoch was fenced") =>
                {
                    let mut advanced = false;
                    // Check immediately first (coherence task may already have advanced the
                    // epoch while this HTTP request was in flight), then poll every 50ms up to 2s.
                    for iter in 0..=EPOCH_WAIT_MAX_ITERS {
                        let cur_meta_epoch = self.meta.coherence_epoch();
                        if sent_meta_epoch != 0 {
                            // Primary path: `MetaClient` attaches `X-DTFS-Coherence-Epoch`
                            // from `self.meta.coherence_epoch()` on every `commit_batch` call.
                            // Never overwrite `req.claim_epoch` (which may hold an exclusive claim).
                            if cur_meta_epoch > sent_meta_epoch {
                                advanced = true;
                                break;
                            }
                        } else if cur_meta_epoch > 0 {
                            // Coherence epoch header was just initialized after being unset (0).
                            advanced = true;
                            break;
                        } else if req.claim_epoch != 0 {
                            // Legacy/coherence-only fallback where `X-DTFS-Coherence-Epoch` is 0
                            // and `req.claim_epoch` carries the coherence epoch.
                            let (fresh_mid, fresh_epoch) =
                                self.resolve_mount_and_epoch(req.mount_id);
                            if (fresh_mid == 0 || req.mount_id == 0 || fresh_mid == req.mount_id)
                                && fresh_epoch > req.claim_epoch
                            {
                                req.claim_epoch = fresh_epoch;
                                advanced = true;
                                break;
                            }
                        }
                        if iter < EPOCH_WAIT_MAX_ITERS {
                            tokio::time::sleep(EPOCH_WAIT_POLL_INTERVAL).await;
                        }
                    }
                    if !advanced {
                        return Err(e);
                    }
                }
                Err(e)
                    if refresh < MAX_EPOCH_REFRESHES
                        && e.code == libc::ESTALE
                        && e.message.contains("direct commit claim_epoch superseded")
                        && req.claim_epoch != 0 =>
                {
                    // Fast non-blocking refresh when the mount's exclusive claim
                    // already re-claimed at a newer epoch (e.g. after a server
                    // restart) while this batch was queued; if the epoch has NOT
                    // moved, fail immediately with 0ms delay (genuine fence).
                    let (fresh_mid, fresh_epoch) = self.resolve_mount_and_epoch(req.mount_id);
                    if (fresh_mid == 0 || req.mount_id == 0 || fresh_mid == req.mount_id)
                        && fresh_epoch > req.claim_epoch
                    {
                        req.claim_epoch = fresh_epoch;
                        continue;
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("commit_batch_with_epoch_retry returns on final attempt")
    }

    fn upload_lease_renew_interval(&self, ttl_secs: u64) -> Duration {
        let override_ms = self.upload_lease_renew_interval_ms.load(Ordering::Relaxed);
        if override_ms > 0 {
            Duration::from_millis(override_ms)
        } else {
            Duration::from_secs((ttl_secs / 2).max(1))
        }
    }

    async fn acquire_leases_for_keys(
        &self,
        lease_mount_id: u64,
        keys: &[String],
        lease_guard: &mut UploadLeaseGuard,
    ) -> Result<()> {
        let ttl_secs = self.upload_lease_ttl_secs.load(Ordering::Relaxed).max(1);
        for key_chunk in keys.chunks(DIRECT_MAX_LEASE_KEYS) {
            let chunk_vec = key_chunk.to_vec();
            let lease = self
                .meta
                .acquire_upload_lease(lease_mount_id, chunk_vec.clone(), ttl_secs)
                .await?;
            lease_guard.push(lease_mount_id, lease.lease_id, chunk_vec, ttl_secs);
        }
        // P0-08: keep active leases pinned across slow multi-MiB BOS uploads with a
        // background renewal heartbeat every `ttl / 2`.
        lease_guard.start_heartbeat(self.upload_lease_renew_interval(ttl_secs));
        Ok(())
    }

    /// Submit `packs` and `items` to `dtfs-server` while enforcing (`R1-P0-4` / `R2-P0-2`):
    /// 1. Writes are strictly grouped by resolved `(mount_id, claim_epoch)` and partitioned
    ///    into self-contained sub-batches where EVERY sub-batch has
    ///    `1..=DIRECT_MAX_COMMIT_WRITES` writes AND `<= DIRECT_MAX_COMMIT_PACKS.min(DIRECT_MAX_LEASE_KEYS)`
    ///    distinct referenced `DirectPackCommit`s (NEVER emits `writes: []` pack-only batches!).
    /// 2. Each sub-batch carries ONLY the exact `DirectPackCommit`s referenced by its `writes`.
    /// 3. Every sub-batch with non-empty `packs` carries a covering `lease_id: Some(lid)` that
    ///    covers ALL pack keys in that sub-batch (reusing an existing unshared lease directly
    ///    with 0 extra RPCs in the common single-batch case, or acquiring a dedicated covering
    ///    per-sub-batch lease while keeping parent leases pinned until all sub-batches complete).
    /// 4. NEVER marks digests `known_durable` unconditionally; callers mark only digests whose
    ///    per-write commit result returned `res.errno == 0`.
    async fn commit_packs_and_writes_aligned<T>(
        &self,
        packs: Vec<DirectPackCommit>,
        items: Vec<(u64, DirectWriteCommit, T)>,
        mut lease_guard: UploadLeaseGuard,
        mut on_result: impl FnMut(
            &DirectWriteCommit,
            T,
            dtfs_proto_types::direct::DirectWriteCommitResult,
        ) -> Result<()>,
    ) -> Result<()> {
        let mut by_mount_epoch: BTreeMap<(u64, u64), Vec<(DirectWriteCommit, T)>> = BTreeMap::new();
        for (item_mount_id, write, payload) in items {
            let key = self.resolve_mount_and_epoch(item_mount_id);
            by_mount_epoch.entry(key).or_default().push((write, payload));
        }

        if by_mount_epoch.is_empty() {
            lease_guard.release_all().await;
            return Ok(());
        }

        let max_writes = DIRECT_MAX_COMMIT_WRITES.max(1);
        let max_packs = DIRECT_MAX_COMMIT_PACKS.min(DIRECT_MAX_LEASE_KEYS).max(1);

        let mut digest_to_pack_idx: HashMap<&str, usize> = HashMap::new();
        for (pidx, p) in packs.iter().enumerate() {
            for m in &p.members {
                digest_to_pack_idx.entry(m.id.as_str()).or_insert(pidx);
            }
        }

        struct SelfContainedSubBatch<T> {
            mount_id: u64,
            claim_epoch: u64,
            writes: Vec<(DirectWriteCommit, T)>,
            pack_indices: Vec<usize>,
        }

        let mut sub_batches: Vec<SelfContainedSubBatch<T>> = Vec::new();
        for ((eff_mid, claim_epoch), group) in by_mount_epoch {
            let mut cur_writes: Vec<(DirectWriteCommit, T)> = Vec::new();
            let mut cur_pack_indices: Vec<usize> = Vec::new();
            let mut cur_pack_set: HashSet<usize> = HashSet::new();
            for (w, payload) in group {
                let pidx_opt = digest_to_pack_idx.get(w.digest.as_str()).copied();
                let adds_new_pack = pidx_opt.is_some_and(|pidx| !cur_pack_set.contains(&pidx));
                if !cur_writes.is_empty()
                    && (cur_writes.len() >= max_writes
                        || (adds_new_pack && cur_pack_set.len() >= max_packs))
                {
                    sub_batches.push(SelfContainedSubBatch {
                        mount_id: eff_mid,
                        claim_epoch,
                        writes: std::mem::take(&mut cur_writes),
                        pack_indices: std::mem::take(&mut cur_pack_indices),
                    });
                    cur_pack_set.clear();
                }
                if let Some(pidx) = pidx_opt {
                    if cur_pack_set.insert(pidx) {
                        cur_pack_indices.push(pidx);
                    }
                }
                cur_writes.push((w, payload));
            }
            if !cur_writes.is_empty() {
                sub_batches.push(SelfContainedSubBatch {
                    mount_id: eff_mid,
                    claim_epoch,
                    writes: cur_writes,
                    pack_indices: cur_pack_indices,
                });
            }
        }

        let ttl_secs = self.upload_lease_ttl_secs.load(Ordering::Relaxed).max(1);
        let sub_batch_count = sub_batches.len();
        // Precompute pack keys once (`group-packs/<pack>`) so lease coverage checks are O(k).
        let pack_keys: Vec<String> = packs
            .iter()
            .map(|p| format!("group-packs/{}", p.pack))
            .collect();
        // Remaining reference count of each pack index across not-yet-committed sub-batches.
        let mut pack_remaining_refs: Vec<usize> = vec![0; packs.len()];
        for sb in &sub_batches {
            for &pidx in &sb.pack_indices {
                pack_remaining_refs[pidx] += 1;
            }
        }

        for (idx, sb) in sub_batches.into_iter().enumerate() {
            // Decrement remaining refs for this sub-batch so `future_needed_keys` reflects ONLY
            // packs still needed by strictly subsequent sub-batches (`idx + 1 .. sub_batch_count`).
            for &pidx in &sb.pack_indices {
                pack_remaining_refs[pidx] = pack_remaining_refs[pidx].saturating_sub(1);
            }
            let p_slice: Vec<DirectPackCommit> =
                sb.pack_indices.iter().map(|&pidx| packs[pidx].clone()).collect();
            let mut sub_lease_guard: Option<UploadLeaseGuard> = None;
            let mut reused_parent_lease = false;
            let attached_lease: Option<String> = if p_slice.is_empty() {
                None
            } else {
                let needed_keys: Vec<String> = sb
                    .pack_indices
                    .iter()
                    .map(|&pidx| pack_keys[pidx].clone())
                    .collect();
                let mut future_needed: HashSet<&str> = HashSet::new();
                if idx + 1 < sub_batch_count {
                    for (pidx, &rem) in pack_remaining_refs.iter().enumerate() {
                        if rem > 0 {
                            future_needed.insert(pack_keys[pidx].as_str());
                        }
                    }
                }
                if let Some(lid) =
                    lease_guard.find_exclusively_covering_lease(&needed_keys, &future_needed)
                {
                    reused_parent_lease = true;
                    Some(lid)
                } else {
                    let lease = match self
                        .meta
                        .acquire_upload_lease(sb.mount_id, needed_keys.clone(), ttl_secs)
                        .await
                    {
                        Ok(l) => l,
                        Err(e) => {
                            lease_guard.release_all().await;
                            return Err(e);
                        }
                    };
                    let lid = lease.lease_id.clone();
                    let mut guard = UploadLeaseGuard::new(Arc::clone(&self.meta));
                    guard.push(sb.mount_id, lease.lease_id, needed_keys, ttl_secs);
                    sub_lease_guard = Some(guard);
                    Some(lid)
                }
            };

            let mut writes = Vec::with_capacity(sb.writes.len());
            let mut payloads = Vec::with_capacity(sb.writes.len());
            for (w, payload) in sb.writes {
                writes.push(w);
                payloads.push(payload);
            }
            let mut req = DirectCommitBatchRequest {
                mount_id: sb.mount_id,
                claim_epoch: sb.claim_epoch,
                lease_id: attached_lease.clone(),
                packs: p_slice,
                standalone_digests: Vec::new(),
                writes,
            };
            let reply = match self.commit_batch_with_epoch_retry(&mut req).await {
                Ok(r) => r,
                Err(e) => {
                    if let Some(g) = sub_lease_guard {
                        g.release_all().await;
                    }
                    lease_guard.release_all().await;
                    return Err(e);
                }
            };
            if let Some(lid) = attached_lease.as_deref() {
                if reused_parent_lease {
                    lease_guard.mark_released(lid);
                } else if let Some(ref mut g) = sub_lease_guard {
                    g.mark_released(lid);
                }
            }
            if let Some(g) = sub_lease_guard {
                g.release_all().await;
            }
            if reply.results.len() != req.writes.len() {
                lease_guard.release_all().await;
                return Err(Error::new(
                    libc::EIO,
                    "commit-batch reply result count mismatch",
                ));
            }
            for ((w, payload), res) in req
                .writes
                .iter()
                .zip(payloads.into_iter())
                .zip(reply.results.into_iter())
            {
                if let Err(e) = on_result(w, payload, res) {
                    lease_guard.release_all().await;
                    return Err(e);
                }
            }
        }

        lease_guard.release_all().await;
        Ok(())
    }

    /// Self-healing re-upload when `dtfs-server` rejects a write commit with `ESTALE`
    /// (indicating a locally-cached `known_durable_digests` entry was swept by `data-gc`).
    async fn reupload_stale_writes(
        &self,
        fallback_mount_id: u64,
        stale_items: &[(DirectWriteCommit, Arc<Vec<u8>>)],
    ) -> Result<(
        Vec<DirectPackCommit>,
        UploadLeaseGuard,
        HashMap<String, DirectObjectLoc>,
    )> {
        let mut unique: HashMap<String, Arc<Vec<u8>>> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for (w, bytes) in stale_items {
            if !unique.contains_key(&w.digest) {
                unique.insert(w.digest.clone(), Arc::clone(bytes));
                order.push(w.digest.clone());
            }
        }
        self.cache
            .evict_known_durable(order.iter().map(String::as_str));

        let (put_objects, pack_commits, digest_to_loc, total_members) =
            assemble_and_hash_packs_fused(&self.buf_pool, self.pack_limit, &order, &unique)
                .await?;

        let (lease_mount_id, _) = self.resolve_mount_and_epoch(fallback_mount_id);
        let mut lease_guard = UploadLeaseGuard::new(Arc::clone(&self.meta));
        if !put_objects.is_empty() {
            let pack_keys: Vec<String> = put_objects.iter().map(|o| o.key.clone()).collect();
            if let Err(e) = self
                .acquire_leases_for_keys(lease_mount_id, &pack_keys, &mut lease_guard)
                .await
            {
                lease_guard.release_all().await;
                return Err(e);
            }
            if let Err(e) = self.bos.put_packs_batch(put_objects).await {
                lease_guard.release_all().await;
                return Err(e);
            }
            self.metrics
                .pack_blobs_written_total
                .fetch_add(pack_commits.len() as u64, Ordering::Relaxed);
            self.metrics
                .pack_members_written_total
                .fetch_add(total_members, Ordering::Relaxed);
            self.metrics
                .stale_digest_reuploads_total
                .fetch_add(order.len() as u64, Ordering::Relaxed);
        }
        Ok((pack_commits, lease_guard, digest_to_loc))
    }

    /// Retry pending ENOENT commits while keeping them visible in `st.pending_enoent`
    /// throughout the HTTP RPC so concurrent readers never observe an all-zero gap.
    /// When `target_ino != 0` or `target_inos` is `Some`, ONLY touches those inodes
    /// and NEVER drops other inodes' pending writes.
    async fn retry_pending_enoent_commits(
        &self,
        target_ino: u64,
        target_inos: Option<&[u64]>,
        is_barrier: bool,
    ) -> Result<()> {
        let max_attempts = if is_barrier {
            BARRIER_ENOENT_RETRIES
        } else {
            1
        };
        let respect_backoff = !is_barrier;
        let prune_aged = !is_barrier || target_ino == 0;

        let mut attempt = 0usize;
        while attempt < max_attempts {
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (queued, inflight_counts, blocked_by_hold) = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.pending_enoent.is_empty() {
                    return Ok(());
                }
                let now = Instant::now();
                let mut out = Vec::new();
                let mut counts: HashMap<u64, usize> = HashMap::new();
                let mut pruned_any = false;
                let mut any_held = false;
                let inos_to_scan: Vec<u64> = if let Some(list) = target_inos {
                    list.iter()
                        .copied()
                        .filter(|ino| st.pending_enoent.contains_key(ino))
                        .collect()
                } else if target_ino != 0 {
                    if st.pending_enoent.contains_key(&target_ino) {
                        vec![target_ino]
                    } else {
                        Vec::new()
                    }
                } else {
                    st.pending_enoent.keys().copied().collect()
                };

                for ino in inos_to_scan {
                    if st.is_flush_held(ino) {
                        any_held = true;
                        continue;
                    }
                    let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                    let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                    let mut remove_keys = Vec::new();
                    let mut armed_updates: Vec<(u64, u64, Instant)> = Vec::new();
                    if let Some(pmap) = st.pending_enoent.get(&ino) {
                        for (&cidx, item) in pmap.iter() {
                            if cur_dep != item.discard_epoch || cur_tep != item.truncate_epoch {
                                remove_keys.push(cidx);
                                continue;
                            }
                            if prune_aged
                                && now.duration_since(item.first_seen) > PENDING_ENOENT_MAX_AGE
                            {
                                eprintln!(
                                    "dtfs-clientd dropping aged ENOENT commit after {}s: ino={} chunk={}",
                                    PENDING_ENOENT_MAX_AGE.as_secs(),
                                    item.write.ino,
                                    item.write.chunk_index
                                );
                                self.metrics
                                    .enoent_commit_drops_total
                                    .fetch_add(1, Ordering::Relaxed);
                                remove_keys.push(cidx);
                                continue;
                            }
                            if respect_backoff && now < item.next_retry {
                                continue;
                            }
                            let next_attempts = item.retry_attempts.saturating_add(1);
                            let next_deadline = now + pending_enoent_backoff(next_attempts);
                            armed_updates.push((cidx, item.seq, next_deadline));
                        }
                    }
                    for (cidx, seq, next_deadline) in armed_updates {
                        // Arm backoff BEFORE releasing the lock (in-flight dedup) so
                        // concurrent callers never storm `dtfs-server` for the same entry.
                        st.reschedule_pending_enoent(ino, cidx, seq, next_deadline, true);
                        if let Some(item) = st
                            .pending_enoent
                            .get(&ino)
                            .and_then(|pmap| pmap.get(&cidx))
                        {
                            out.push(item.clone());
                            *counts.entry(ino).or_insert(0) += 1;
                        }
                    }
                    if !remove_keys.is_empty() {
                        pruned_any = true;
                        for k in remove_keys {
                            let _ = st.remove_pending_enoent_chunk(
                                ino,
                                k,
                                None,
                                &self.dirty_ino_count,
                                &self.active_inodes,
                            );
                        }
                    }
                }
                for (&ino, &cnt) in &counts {
                    *st.inflight_enoent.entry(ino).or_insert(0) += cnt;
                    st.mark_dirty_refs(ino, cnt, &self.dirty_ino_count, &self.active_inodes);
                }
                if pruned_any {
                    self.metrics
                        .pending_enoent_chunks
                        .store(st.pending_enoent_count(), Ordering::Relaxed);
                    self.metrics
                        .dirty_bytes
                        .store(st.total_dirty_bytes(), Ordering::Relaxed);
                }
                (out, counts, any_held)
            };

            if queued.is_empty() {
                if is_barrier && blocked_by_hold {
                    notified.await;
                    continue;
                }
                break;
            }
            attempt += 1;

            let _guard = InflightEnoentGuard {
                state: Arc::clone(&self.state),
                dirty_ino_count: Arc::clone(&self.dirty_ino_count),
                active_inodes: Arc::clone(&self.active_inodes),
                inflight_done: Arc::clone(&self.inflight_done),
                counts: inflight_counts,
            };

            let mut any_still_enoent = false;
            let mut committed_keys: Vec<(u64, u64, u64)> = Vec::new(); // (ino, cidx, seq)
            let mut unlinked_keys: Vec<(u64, u64, u64)> = Vec::new(); // (ino, cidx, seq)
            let mut permanent_err_keys: Vec<(u64, u64, u64, Error)> = Vec::new();
            let mut backoff_keys: Vec<(u64, u64, u64)> = Vec::new(); // (ino, cidx, seq)
            let mut stale_items: Vec<PendingEnoentCommit> = Vec::new();
            let mut first_hard_err: Option<Error> = None;

            // Group queued retries by `(eff_mount_id, claim_epoch)` before chunking by
            // `DIRECT_MAX_COMMIT_WRITES` so multi-mount retries never mix mount IDs.
            let mut by_mount_epoch: BTreeMap<(u64, u64), Vec<PendingEnoentCommit>> =
                BTreeMap::new();
            for item in queued {
                let key = self.resolve_mount_and_epoch(item.mount_id);
                by_mount_epoch.entry(key).or_default().push(item);
            }

            let rpc_res: Result<()> = async {
                for ((eff_mount_id, claim_epoch), group) in by_mount_epoch {
                    for chunk in group.chunks(DIRECT_MAX_COMMIT_WRITES) {
                        let mut req = DirectCommitBatchRequest {
                            mount_id: eff_mount_id,
                            claim_epoch,
                            lease_id: None,
                            packs: Vec::new(),
                            standalone_digests: Vec::new(),
                            writes: chunk.iter().map(|p| p.write.clone()).collect(),
                        };
                        self.metrics
                            .enoent_commit_retries_total
                            .fetch_add(req.writes.len() as u64, Ordering::Relaxed);
                        let reply = self.commit_batch_with_epoch_retry(&mut req).await?;
                        if reply.results.len() != chunk.len() {
                            return Err(Error::new(
                                libc::EIO,
                                "pending ENOENT commit-batch reply count mismatch",
                            ));
                        }
                        for (item, res) in chunk.iter().zip(reply.results.iter()) {
                            if res.errno == 0 {
                                committed_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                self.cache.mark_known_durable([item.write.digest.clone()]);
                                // Always invalidate ReadPlanCache on ENOENT recovery commits so
                                // out-of-order/mixed dedup recovery chunks can never leave a stale
                                // file_size cached.
                                self.meta.invalidate_read_plan(item.write.ino);
                            } else if res.errno == libc::ESTALE {
                                stale_items.push(item.clone());
                            } else if res.errno == libc::ENOENT && res.unlinked {
                                unlinked_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                self.meta.invalidate_read_plan(item.write.ino);
                                self.metrics
                                    .discarded_dirty_bytes_total
                                    .fetch_add(item.write.chunk_len as u64, Ordering::Relaxed);
                            } else if res.errno == libc::ENOENT {
                                any_still_enoent = true;
                                backoff_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                            } else if is_permanent_writeback_errno(res.errno) {
                                let err = Error::new(
                                    res.errno,
                                    format!(
                                        "pending ENOENT permanent commit error for ino={} chunk={}",
                                        item.write.ino, item.write.chunk_index
                                    ),
                                );
                                eprintln!(
                                    "dtfs-clientd quarantining pending ENOENT permanent errno={}: ino={} chunk={}",
                                    res.errno, item.write.ino, item.write.chunk_index
                                );
                                self.meta.invalidate_read_plan(item.write.ino);
                                permanent_err_keys.push((
                                    item.write.ino,
                                    item.write.chunk_index,
                                    item.seq,
                                    err,
                                ));
                            } else {
                                backoff_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                eprintln!(
                                    "dtfs-clientd pending ENOENT commit unexpected errno={}: ino={} chunk={}",
                                    res.errno, item.write.ino, item.write.chunk_index
                                );
                                if first_hard_err.is_none() {
                                    first_hard_err = Some(Error::new(
                                        res.errno,
                                        format!(
                                            "pending ENOENT commit failed for ino={} chunk={}",
                                            item.write.ino, item.write.chunk_index
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }

                // Self-heal any ESTALE items (digest swept by server data-gc while queued).
                if !stale_items.is_empty() {
                    let fallback_mount_id = stale_items
                        .iter()
                        .find_map(|p| (p.mount_id != 0).then_some(p.mount_id))
                        .unwrap_or(0);
                    let pairs: Vec<(DirectWriteCommit, Arc<Vec<u8>>)> = stale_items
                        .iter()
                        .map(|p| (p.write.clone(), Arc::clone(&p.bytes)))
                        .collect();
                    let (pack_commits, lease_guard, _digest_to_loc) =
                        self.reupload_stale_writes(fallback_mount_id, &pairs).await?;
                    let aligned_items: Vec<(u64, DirectWriteCommit, PendingEnoentCommit)> =
                        stale_items
                            .into_iter()
                            .map(|p| {
                                let mid = p.mount_id;
                                let w = p.write.clone();
                                (mid, w, p)
                            })
                            .collect();
                    self.commit_packs_and_writes_aligned(
                        pack_commits,
                        aligned_items,
                        lease_guard,
                        |_w, item, res| {
                            if res.errno == 0 {
                                committed_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                self.cache.mark_known_durable([item.write.digest.clone()]);
                                self.meta.invalidate_read_plan(item.write.ino);
                            } else if res.errno == libc::ENOENT && res.unlinked {
                                unlinked_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                self.meta.invalidate_read_plan(item.write.ino);
                                self.metrics
                                    .discarded_dirty_bytes_total
                                    .fetch_add(item.write.chunk_len as u64, Ordering::Relaxed);
                            } else if res.errno == libc::ENOENT {
                                any_still_enoent = true;
                                backoff_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                            } else if is_permanent_writeback_errno(res.errno) {
                                let err = Error::new(
                                    res.errno,
                                    format!(
                                        "pending ENOENT stale re-upload permanent error for ino={} chunk={}",
                                        item.write.ino, item.write.chunk_index
                                    ),
                                );
                                eprintln!(
                                    "dtfs-clientd quarantining pending ENOENT stale permanent errno={}: ino={} chunk={}",
                                    res.errno, item.write.ino, item.write.chunk_index
                                );
                                self.meta.invalidate_read_plan(item.write.ino);
                                permanent_err_keys.push((
                                    item.write.ino,
                                    item.write.chunk_index,
                                    item.seq,
                                    err,
                                ));
                            } else {
                                backoff_keys
                                    .push((item.write.ino, item.write.chunk_index, item.seq));
                                eprintln!(
                                    "dtfs-clientd pending ENOENT stale re-upload unexpected errno={}: ino={} chunk={}",
                                    res.errno, item.write.ino, item.write.chunk_index
                                );
                                if first_hard_err.is_none() {
                                    first_hard_err = Some(Error::new(
                                        res.errno,
                                        format!(
                                            "pending ENOENT stale re-upload failed for ino={} chunk={}",
                                            item.write.ino, item.write.chunk_index
                                        ),
                                    ));
                                }
                            }
                            Ok(())
                        },
                    )
                    .await?;
                }
                Ok(())
            }
            .await;

            // F-P1-15: ALWAYS remove committed/unlinked/permanently-failed entries (matching seq)
            // accumulated so far BEFORE returning on any RPC error from a later chunk or
            // `reupload_stale_writes`, and refresh post-RPC backoff deadline (without
            // double-incrementing `retry_attempts`).
            if !committed_keys.is_empty()
                || !unlinked_keys.is_empty()
                || !permanent_err_keys.is_empty()
                || !backoff_keys.is_empty()
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let mut committed_inos = HashSet::new();
                for (ino, cidx, seq) in committed_keys {
                    committed_inos.insert(ino);
                    let next_chunk_off = cidx.saturating_add(1).saturating_mul(CHUNK as u64);
                    self.fresh_inodes
                        .advance_known_zero_from(ino, next_chunk_off);
                    let _ = st.remove_pending_enoent_chunk(
                        ino,
                        cidx,
                        Some(seq),
                        &self.dirty_ino_count,
                        &self.active_inodes,
                    );
                }
                for (ino, cidx, seq) in unlinked_keys {
                    let _ = st.remove_pending_enoent_chunk(
                        ino,
                        cidx,
                        Some(seq),
                        &self.dirty_ino_count,
                        &self.active_inodes,
                    );
                }
                let mut quarantined_inos_seen: HashSet<u64> = HashSet::new();
                for (ino, cidx, seq, err) in permanent_err_keys {
                    let _ = st.remove_pending_enoent_chunk(
                        ino,
                        cidx,
                        Some(seq),
                        &self.dirty_ino_count,
                        &self.active_inodes,
                    );
                    if quarantined_inos_seen.insert(ino) {
                        self.metrics
                            .writeback_permanent_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        if target_ino == ino {
                            st.clear_writeback_error(ino, &self.writeback_errors_count);
                            if first_hard_err.is_none() {
                                first_hard_err = Some(err);
                            }
                        } else {
                            if is_barrier && target_ino == 0 && first_hard_err.is_none() {
                                first_hard_err = Some(err.clone());
                            }
                            st.record_writeback_error(ino, err, &self.writeback_errors_count);
                        }
                    }
                }
                for (ino, cidx, seq) in backoff_keys {
                    let new_deadline = st
                        .pending_enoent
                        .get(&ino)
                        .and_then(|pmap| pmap.get(&cidx))
                        .filter(|e| e.seq == seq)
                        .map(|e| now + pending_enoent_backoff(e.retry_attempts));
                    if let Some(deadline) = new_deadline {
                        st.reschedule_pending_enoent(ino, cidx, seq, deadline, false);
                    }
                }
                if !committed_inos.is_empty() {
                    st.note_recent_commits(
                        committed_inos,
                        &self.recent_commits_count,
                        &self.active_inodes,
                    );
                }
                self.metrics
                    .pending_enoent_chunks
                    .store(st.pending_enoent_count(), Ordering::Relaxed);
                self.metrics
                    .dirty_bytes
                    .store(st.total_dirty_bytes(), Ordering::Relaxed);
            }

            drop(_guard);

            // Prefer `first_hard_err` over a later transient `rpc_res` error so a consumed
            // permanent error (e.g. `EDQUOT` cleared from `writeback_errors` for `target_ino`)
            // is never lost behind a subsequent transient RPC failure.
            if let Some(err) = first_hard_err {
                return Err(err);
            }
            if let Err(err) = rpc_res {
                return Err(err);
            }
            if !any_still_enoent {
                if is_barrier && blocked_by_hold {
                    // Another inode in this barrier flush was temporarily flush-held
                    // (`InodeFlushHoldGuard`) while unheld sibling(s) committed cleanly.
                    // Re-enter immediately so the empty-queued branch awaits `inflight_done`
                    // for the held inode with a full retry budget instead of failing closed
                    // prematurely.
                    attempt = 0;
                    continue;
                }
                break;
            }
            if attempt >= max_attempts {
                break;
            }
            tokio::time::sleep(Duration::from_millis(BARRIER_ENOENT_DELAY_MS)).await;
        }

        // Barrier flushes MUST fail closed if any requested inode still has live uncommitted
        // `pending_enoent` entries after retries are exhausted.
        if is_barrier {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut remaining_chunks = 0usize;
            let inos_to_check: Vec<u64> = if let Some(list) = target_inos {
                list.iter().copied().collect()
            } else if target_ino != 0 {
                vec![target_ino]
            } else {
                st.pending_enoent.keys().copied().collect()
            };
            for ino in inos_to_check {
                if let Some(pmap) = st.pending_enoent.get(&ino) {
                    let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                    let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                    remaining_chunks += pmap
                        .values()
                        .filter(|item| {
                            item.discard_epoch == cur_dep && item.truncate_epoch == cur_tep
                        })
                        .count();
                }
            }
            if remaining_chunks > 0 {
                return Err(Error::new(
                    libc::ENOENT,
                    format!(
                        "barrier flush has {remaining_chunks} uncommitted pending ENOENT chunk(s)"
                    ),
                ));
            }
        }
        Ok(())
    }

    fn take_dirty_wave_for_targets(
        &self,
        st: &mut WriteState,
        target: WaveTarget<'_>,
        is_barrier: bool,
        holdback_young_partials: bool,
        only_full_chunks_mode: bool,
    ) -> (BTreeMap<u64, DirtyInode>, HashSet<u64>, usize, bool, bool) {
        let holdback = !is_barrier && holdback_young_partials;

        let now = Instant::now();
        let (emergency_ram_pressure, emergency_partial_pressure) = if holdback {
            let emergency_partial_bytes = self
                .cfg
                .flush_dirty_bytes
                .saturating_mul(2)
                .min(self.cfg.ram_write_bytes);
            let total_dirty = st.total_dirty_bytes();
            let ram_pressure = total_dirty >= self.cfg.ram_write_bytes;
            let partial_pressure = if ram_pressure {
                true
            } else if only_full_chunks_mode
                || st.dirty.len() == st.full_chunk_dirty_inos.len()
                || st.queued_dirty_bytes() < emergency_partial_bytes
            {
                // Partial pressure affects only inodes with no full chunks.
                false
            } else {
                let mut partial_bytes = 0u64;
                let mut cursor = None;
                'pressure: while let Some(k) = target.next_key(st, &mut cursor) {
                    if st.is_ino_inflight(k) {
                        continue;
                    }
                    if let Some(di) = st.dirty.get(&k) {
                        if di.full_chunks.len() == di.chunks.len() {
                            continue;
                        }
                        for dc in di.chunks.values() {
                            if !dc.is_full_chunk() {
                                partial_bytes = partial_bytes
                                    .saturating_add(dc.ram_bytes() + dc.disk_bytes());
                                if partial_bytes >= emergency_partial_bytes {
                                    break 'pressure;
                                }
                            }
                        }
                    }
                }
                partial_bytes >= emergency_partial_bytes
            };
            (ram_pressure, partial_pressure)
        } else {
            (false, false)
        };

        // Drain in bounded <= 64 MiB / 4,096-chunk waves (splitting large single-inode
        // full-chunk streams into 16 MiB concurrent disjoint waves) while ALWAYS enforcing
        // `InodeInflightState` under `self.state.lock()` (`P0-06`: NEVER bypass inflight checks!).
        let mut taken: BTreeMap<u64, DirtyInode> = BTreeMap::new();
        let mut barrier_inos: HashSet<u64> = HashSet::new();
        let mut wave_bytes = 0u64;
        let mut wave_chunks = 0usize;
        let mut blocked_by_inflight = false;

        let mut cursor = None;
        while let Some(k) = target.next_key(st, &mut cursor) {
            let Some(di) = st.dirty.get(&k) else {
                continue;
            };
            if st.inflight_enoent.contains_key(&k) || st.is_flush_held(k) {
                blocked_by_inflight = true;
                continue;
            }
            let di_chunks = di.chunks.len();
            let full_chunks = di.full_chunks.len();
            let is_young = holdback
                && now.saturating_duration_since(di.last_touched) < PARTIAL_CHUNK_COALESCE_AGE;
            let di_blocks_multi_wave = di.blocks_concurrent_multi_wave();
            if di_chunks == 0 {
                st.remove_dirty_inode(k);
                st.unmark_dirty_ref(k, 1, &self.dirty_ino_count, &self.active_inodes);
                continue;
            }

            // Strict POSIX Safety Invariant for per-inode concurrent multi-wave extraction:
            // If `k` already has >= 1 wave in flight, we may ONLY extract strictly disjoint
            // full 1 MiB chunks when `!di.blocks_concurrent_multi_wave() && !s.has_barrier_wave && s.waves < 6`
            // (disables concurrent splitting for `exact_size`, `DirectMtimeMode::Set`, and `truncated_to > 0`).
            if let Some(inflight_st) = st.inflight_inos.get(&k) {
                if di_blocks_multi_wave
                    || inflight_st.has_barrier_wave
                    || inflight_st.waves >= MAX_SINGLE_INODE_CONCURRENT_WAVES
                    || full_chunks == 0
                {
                    blocked_by_inflight = true;
                    continue;
                }
                let disjoint_full_keys =
                    di.full_key_prefix(Some(inflight_st), SINGLE_INODE_STRIPE_WAVE_BYTES);
                if disjoint_full_keys.is_empty() {
                    blocked_by_inflight = true;
                    continue;
                }
                if wave_chunks > 0 {
                    // Keep concurrent single-inode full-chunk waves cleanly isolated.
                    break;
                }
                let (wave_di, _taken_bytes, taken_count) = Self::extract_full_chunk_subset(
                    st,
                    k,
                    &disjoint_full_keys,
                    &self.dirty_ino_count,
                    &self.active_inodes,
                );
                if taken_count > 0 {
                    taken.insert(k, wave_di);
                    break;
                }
                continue;
            }

            // No waves currently in flight for `k`.
            if only_full_chunks_mode && (full_chunks == 0 || di_blocks_multi_wave) {
                continue;
            }
            let has_partial = full_chunks < di_chunks;
            let young_partial_holdback = is_young
                && has_partial
                && !emergency_ram_pressure
                && !(full_chunks == 0 && emergency_partial_pressure);
            if young_partial_holdback && di_blocks_multi_wave {
                // Do not split a young partial inode carrying `exact_size` / `DirectMtimeMode::Set` / `truncated_to > 0`.
                continue;
            }
            let want_striped_full_only = only_full_chunks_mode
                || (!is_barrier && !di_blocks_multi_wave && full_chunks > 16);
            let only_full_chunks = want_striped_full_only || young_partial_holdback;

            if only_full_chunks {
                if full_chunks == 0 {
                    continue;
                }
                let cap_bytes = if only_full_chunks_mode || full_chunks > 16 {
                    SINGLE_INODE_STRIPE_WAVE_BYTES
                } else {
                    MAX_FLUSH_BATCH_BYTES
                };
                if wave_chunks > 0
                    && (wave_bytes + (full_chunks as u64 * CHUNK as u64).min(cap_bytes)
                        > MAX_FLUSH_BATCH_BYTES
                        || wave_chunks + full_chunks > MAX_FLUSH_BATCH_CHUNKS)
                {
                    break;
                }
                let budget = (MAX_FLUSH_BATCH_BYTES.saturating_sub(wave_bytes)).min(cap_bytes);
                let full_keys = di.full_key_prefix(None, budget);
                if full_keys.is_empty() {
                    break;
                }
                let (wave_di, taken_bytes, taken_count) = Self::extract_full_chunk_subset(
                    st,
                    k,
                    &full_keys,
                    &self.dirty_ino_count,
                    &self.active_inodes,
                );
                if taken_count > 0 {
                    if wave_di.blocks_concurrent_multi_wave() || wave_di.truncated_to.is_some() {
                        barrier_inos.insert(k);
                    }
                    taken.insert(k, wave_di);
                    wave_bytes += taken_bytes;
                    wave_chunks += taken_count;
                }
                if wave_bytes >= cap_bytes
                    || wave_bytes >= MAX_FLUSH_BATCH_BYTES
                    || wave_chunks >= MAX_FLUSH_BATCH_CHUNKS
                {
                    break;
                }
                continue;
            }

            if let Some(di_bytes) = di.whole_wave_cost(
                MAX_FLUSH_BATCH_BYTES - wave_bytes,
                MAX_FLUSH_BATCH_CHUNKS - wave_chunks,
            ) {
                if let Some(di) = st.remove_dirty_inode(k) {
                    // Net `dirty_ino_refs` change is 0: inode leaves `st.dirty` and enters `st.inflight`.
                    let is_ino_barrier = di.blocks_concurrent_multi_wave()
                        || di.truncated_to.is_some()
                        || di.chunks.values().any(|dc| !dc.is_full_chunk());
                    if is_ino_barrier {
                        barrier_inos.insert(k);
                    }
                    taken.insert(k, di);
                    wave_bytes += di_bytes;
                    wave_chunks += di_chunks;
                    if wave_bytes >= MAX_FLUSH_BATCH_BYTES
                        || wave_chunks >= MAX_FLUSH_BATCH_CHUNKS
                    {
                        break;
                    }
                }
            } else if wave_chunks > 0 {
                // Current wave already has work; leave `k` for the next wave so we avoid
                // splitting moderately sized inodes unnecessarily.
                break;
            } else {
                // Single inode exceeds the 64 MiB / 4,096-chunk wave cap: split out a bounded
                // prefix of chunks in ascending `chunk_index` order.
                let mut part_chunks: BTreeMap<u64, DirtyChunk> = BTreeMap::new();
                let mut part_max_end = 0u64;
                let (di_empty, taken_count, part_full_chunks, meta_fields) = {
                    let di = st.dirty.get_mut(&k).expect("checked contains_key");
                    let mut removed_from_di = 0usize;
                    let mut p_full = BTreeSet::new();
                    while let Some(entry) = di.chunks.first_entry() {
                        let c_bytes = entry.get().wave_cost();
                        if c_bytes > MAX_FLUSH_BATCH_BYTES - wave_bytes {
                            break;
                        }
                        let (cidx, dc) = entry.remove_entry();
                        removed_from_di += 1;
                        if dc.is_full_chunk() {
                            di.full_chunks.remove(&cidx);
                            p_full.insert(cidx);
                        }
                        let c_end = cidx
                            .saturating_mul(CHUNK as u64)
                            .saturating_add(dc.max_end() as u64);
                        part_max_end = part_max_end.max(c_end);
                        part_chunks.insert(cidx, dc);
                        wave_bytes += c_bytes;
                        wave_chunks += 1;
                        if wave_bytes >= MAX_FLUSH_BATCH_BYTES
                            || wave_chunks >= MAX_FLUSH_BATCH_CHUNKS
                        {
                            break;
                        }
                    }
                    let orig_truncated_to = di.truncated_to;
                    if !di.chunks.is_empty()
                        && di.truncated_to.is_some_and(|ts| ts < part_max_end)
                    {
                        di.truncated_to = None;
                    }
                    (
                        di.chunks.is_empty(),
                        removed_from_di,
                        p_full,
                        (
                            di.max_size,
                            orig_truncated_to,
                            di.mtime_mode,
                            di.mtime_ns,
                            di.last_touched,
                            di.mount_id,
                        ),
                    )
                };
                st.dirty_chunk_count = st.dirty_chunk_count.saturating_sub(taken_count);
                if di_empty {
                    if let Some(mut di) = st.remove_dirty_inode(k) {
                        di.chunks = part_chunks;
                        di.full_chunks = part_full_chunks;
                        let is_ino_barrier = di.blocks_concurrent_multi_wave()
                            || di.truncated_to.is_some()
                            || di.chunks.values().any(|dc| !dc.is_full_chunk());
                        if is_ino_barrier {
                            barrier_inos.insert(k);
                        }
                        taken.insert(k, di);
                    }
                } else {
                    st.sync_dirty_full_flag(k);
                    let (max_size, truncated_to, mtime_mode, mtime_ns, last_touched, mount_id) =
                        meta_fields;
                    let is_ino_barrier = mtime_mode == DirectMtimeMode::Set
                        || truncated_to.is_some()
                        || part_chunks.values().any(|dc| !dc.is_full_chunk());
                    if is_ino_barrier {
                        barrier_inos.insert(k);
                    }
                    let wave_di = DirtyInode {
                        chunks: part_chunks,
                        max_size: part_max_end.min(max_size),
                        truncated_to,
                        // Only the final wave (when `di.chunks` empties) carries `exact_size`.
                        exact_size: false,
                        mtime_mode,
                        mtime_ns,
                        last_touched,
                        mount_id,
                        full_chunks: part_full_chunks,
                        touch_seq: 0,
                    };
                    // Inode remains in `st.dirty` AND now enters `st.inflight` -> +1 ref.
                    st.mark_dirty_ref(k, &self.dirty_ino_count, &self.active_inodes);
                    taken.insert(k, wave_di);
                }
                break;
            }
        }

        // Adaptive stripe pack size for single-inode streaming bursts:
        // - 16..=128 MiB burst -> 4 MiB stripe packs (immediate multi-conn / multi-bucket fanout)
        // - > 128 MiB burst -> 8 MiB packs (`<= self.pack_limit`)
        let (adaptive_pack_limit, stream_skip_disk_cas) = if taken.len() == 1 {
            let (&ino, di) = taken.iter().next().expect("taken len 1");
            let wave_full = di.full_chunks.len();
            let rem_dirty_full = st.dirty.get(&ino).map_or(0, |rem| rem.full_chunks.len());
            let inflight_chunks = st.inflight_inos.get(&ino).map_or(0, |s| s.chunks.len());
            let total_stream_full = wave_full
                .saturating_add(rem_dirty_full)
                .saturating_add(inflight_chunks);
            if wave_full > 0 && total_stream_full >= 16 {
                let limit = if total_stream_full <= 128 {
                    self.pack_limit.min(4 * CHUNK)
                } else {
                    self.pack_limit.min(8 * CHUNK)
                };
                (limit, true)
            } else {
                (self.pack_limit, false)
            }
        } else {
            (self.pack_limit, false)
        };

        (
            taken,
            barrier_inos,
            adaptive_pack_limit,
            stream_skip_disk_cas,
            blocked_by_inflight,
        )
    }

    fn extract_full_chunk_subset(
        st: &mut WriteState,
        k: u64,
        candidate_full_keys: &[u64],
        dirty_ino_count: &AtomicU64,
        active_inodes: &ActiveInodeShards,
    ) -> (DirtyInode, u64, usize) {
        let mut part_chunks: BTreeMap<u64, DirtyChunk> = BTreeMap::new();
        let mut part_max_end = 0u64;
        let mut taken_bytes = 0u64;
        let (di_empty, taken_count, meta_fields) = {
            let di = st.dirty.get_mut(&k).expect("checked contains_key");
            let mut removed_from_di = 0usize;
            for &cidx in candidate_full_keys {
                let Some(dc) = di.chunks.remove(&cidx) else {
                    continue;
                };
                removed_from_di += 1;
                di.full_chunks.remove(&cidx);
                let c_bytes = dc.wave_cost();
                let c_end = cidx
                    .saturating_mul(CHUNK as u64)
                    .saturating_add(dc.max_end() as u64);
                part_max_end = part_max_end.max(c_end);
                part_chunks.insert(cidx, dc);
                taken_bytes += c_bytes;
            }
            // R1-P0-2: Pure full-chunk waves NEVER need `truncated_to = Some(0)` (every full
            // chunk overwrites `0..CHUNK` with zero RMW, and carrying `truncated_to = Some(0)`
            // into `st.inflight` or `restore_uncommitted_batch` would zero-fill sibling waves'
            // already-committed chunks!). Non-zero `truncated_to > 0` is already excluded by
            // `blocks_concurrent_multi_wave()`.
            if di.truncated_to == Some(0) {
                di.truncated_to = None;
            }
            (
                di.chunks.is_empty(),
                removed_from_di,
                (
                    di.max_size,
                    di.mtime_mode,
                    di.mtime_ns,
                    di.last_touched,
                    di.mount_id,
                ),
            )
        };
        st.dirty_chunk_count = st.dirty_chunk_count.saturating_sub(taken_count);
        let wave_di = if di_empty {
            let mut di = st
                .remove_dirty_inode(k)
                .expect("inode present when di_empty");
            di.chunks = part_chunks;
            if di.truncated_to == Some(0) {
                di.truncated_to = None;
            }
            di.rebuild_full_chunks();
            di
        } else {
            st.sync_dirty_full_flag(k);
            let (max_size, mtime_mode, mtime_ns, last_touched, mount_id) = meta_fields;
            let full_chunks = part_chunks.keys().copied().collect();
            // Inode remains in `st.dirty` AND now enters `st.inflight` -> +1 ref.
            st.mark_dirty_ref(k, dirty_ino_count, active_inodes);
            DirtyInode {
                chunks: part_chunks,
                max_size: part_max_end.min(max_size),
                truncated_to: None,
                // Only the final wave (when `di.chunks` empties) carries `exact_size`.
                exact_size: false,
                mtime_mode,
                mtime_ns,
                last_touched,
                mount_id,
                full_chunks,
                touch_seq: 0,
            }
        };
        (wave_di, taken_bytes, taken_count)
    }

    /// Atomically claim one wave under `self.state.lock()` while enforcing `InodeInflightState`
    /// (`P0-06`: zero TOCTOU window between inflight check and wave extraction).
    fn try_claim_wave_locked(
        &self,
        target: WaveTarget<'_>,
        is_barrier: bool,
        holdback_young_partials: bool,
        only_full_chunks_mode: bool,
        force_skip_write_disk_cache: bool,
    ) -> ClaimWave {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (
            mut taken,
            barrier_inos,
            adaptive_pack_limit,
            stream_skip_disk_cas,
            blocked_by_inflight,
        ) = self.take_dirty_wave_for_targets(
            &mut st,
            target,
            is_barrier,
            holdback_young_partials,
            only_full_chunks_mode,
        );
        let remaining = match target {
            WaveTarget::All => !st.dirty.is_empty(),
            WaveTarget::Single(ino) => st.dirty.contains_key(&ino),
            WaveTarget::Set(inos) => inos.iter().any(|ino| st.dirty.contains_key(ino)),
        };
        let target_inflight = match target {
            WaveTarget::All => st.inflight_has_ino(0),
            WaveTarget::Single(ino) => st.inflight_has_ino(ino),
            WaveTarget::Set(inos) => inos.iter().any(|&ino| st.inflight_has_ino(ino)),
        };
        if taken.is_empty() {
            if blocked_by_inflight || (is_barrier && target_inflight) {
                return ClaimWave::BlockedByInflight;
            }
            return ClaimWave::Empty;
        }
        let mut ram_taken = 0u64;
        let mut spilling_taken = 0u64;
        let mut disk_taken = 0u64;
        let mut materialized_bound = 0u64;
        let mut needs_rmw_scratch = false;
        let mut discard_epochs = HashMap::with_capacity(taken.len());
        let mut truncate_epochs = HashMap::with_capacity(taken.len());
        for (&ino, di) in &mut taken {
            if let Some(&max_cidx) = di.chunks.keys().next_back() {
                let next_chunk_off = max_cidx.saturating_add(1).saturating_mul(CHUNK as u64);
                self.fresh_inodes
                    .advance_known_zero_from(ino, next_chunk_off);
            }
            discard_epochs.insert(ino, st.discard_epochs.get(&ino).copied().unwrap_or(0));
            truncate_epochs.insert(ino, st.truncate_epochs.get(&ino).copied().unwrap_or(0));
            for dc in di.chunks.values_mut() {
                // Zero-copy freeze `Ram` and in-flight `Spilling` chunks into immutable
                // `Frozen(Arc<FrozenSpans>)` inside `FlushingBatch`; any background
                // spill task sees the chunk removed from `st.dirty` and unlinks cleanly.
                spilling_taken += dc.freeze_in_place();
                ram_taken += dc.ram_bytes();
                disk_taken += dc.disk_bytes();
                materialized_bound += dc.materialized_bound();
                needs_rmw_scratch |= dc.base_truncated_at != Some(0) && !dc.is_full_chunk();
            }
        }
        st.ram_dirty_bytes = st.ram_dirty_bytes.saturating_sub(ram_taken);
        st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(spilling_taken);
        st.staged_disk_bytes = st.staged_disk_bytes.saturating_sub(disk_taken);
        let bytes_accounted = ram_taken.saturating_add(disk_taken);
        self.metrics.flush_claimed_batches.fetch_add(1, Ordering::Relaxed);
        self.metrics.flush_claimed_bytes.fetch_add(bytes_accounted, Ordering::Relaxed);
        self.metrics
            .dirty_bytes
            .store(st.total_dirty_bytes(), Ordering::Relaxed);
        self.metrics
            .staged_bytes
            .store(st.staged_disk_bytes, Ordering::Relaxed);
        let id = st.next_batch_id;
        st.next_batch_id = st.next_batch_id.wrapping_add(1);
        let split_any_inode = taken.keys().any(|ino| st.dirty.contains_key(ino));
        let batch = Arc::new(FlushingBatch {
            id,
            inodes: taken,
            discard_epochs,
            truncate_epochs,
            barrier_inos,
            saw_concurrent_waves: AtomicBool::new(split_any_inode),
            bytes_accounted,
            claim_metrics: Arc::clone(&self.metrics),
            materialized_bound,
            needs_rmw_scratch,
            adaptive_pack_limit,
            skip_write_disk_cache: force_skip_write_disk_cache || stream_skip_disk_cas,
        });
        let max_waves = st.push_inflight_batch(Arc::clone(&batch));
        if max_waves > 0 {
            self.max_single_inode_inflight_waves
                .fetch_max(max_waves, Ordering::Relaxed);
        }
        let guard = InflightBatchGuard {
            engine: self.self_weak.upgrade(),
            state: Arc::clone(&self.state),
            dirty_ino_count: Arc::clone(&self.dirty_ino_count),
            active_inodes: Arc::clone(&self.active_inodes),
            inflight_done: Arc::clone(&self.inflight_done),
            metrics: Arc::clone(&self.metrics),
            batch: Some(Arc::clone(&batch)),
        };
        ClaimWave::Batch(ClaimedWave { batch, guard }, remaining)
    }

    /// Flush dirty writes for `target_ino` (`0` = all inodes).
    /// When `is_barrier` is true (`DATA_BARRIER(FLUSH)` / `ENDMOUNT`), waits for any prior
    /// in-flight flush touching `target_ino`, commits all pending ENOENT and dirty writes,
    /// and fails closed if any required write cannot be committed.
    ///
    /// - Single large inode (`> 16 MiB` of full chunks) uses parallel `JoinSet` multi-wave
    ///   barrier drain (up to `MAX_SINGLE_INODE_CONCURRENT_WAVES = 6` concurrent waves).
    /// - Concurrent small-file single-inode barriers (`target_ino != 0, is_barrier = true`)
    ///   coalesce through the double-buffered Group-Commit `BarrierFlushCoalescer`
    ///   (`MAX_BARRIER_FLIGHT = 2`) with strict per-inode ordering and error isolation.
    /// - For `target_ino != 0`, also surfaces and clears any quarantined permanent writeback
    ///   error recorded for `target_ino` from an earlier background flush wave.
    pub async fn flush(&self, target_ino: u64, is_barrier: bool) -> Result<()> {
        // O(1) lock-free fast path for single-inode BARRIER_FLUSH (e.g. FICLONE / fsync
        // on an already-clean inode): avoids waking waiters or touching WriteState Mutex
        // unless `target_ino` has a recorded sticky writeback error.
        if target_ino != 0 && !self.has_dirty_inode(target_ino) {
            if self.writeback_errors_count.load(Ordering::Acquire) > 0 {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(err) =
                    st.take_writeback_error(target_ino, &self.writeback_errors_count)
                {
                    return Err(err);
                }
            }
            if is_barrier {
                return Ok(());
            }
        }
        let res = if is_barrier && target_ino != 0 {
            let is_large_stream = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.dirty.get(&target_ino).is_some_and(|di| {
                    !di.blocks_concurrent_multi_wave() && di.full_chunks.len() > 16
                })
            };
            if is_large_stream {
                self.flush_barrier_large_inode(target_ino)
                    .await
                    .map(|_| true)
            } else {
                self.flush_barrier_coalesced(target_ino).await.map(|_| true)
            }
        } else {
            self.flush_inner(target_ino, is_barrier, false).await
        };
        if target_ino != 0 && self.writeback_errors_count.load(Ordering::Acquire) > 0 {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // A coalesced wave can both report an error and record it for
            // this inode. Consume that duplicate, but never swallow a
            // distinct failure just because this flush also failed.
            if res.is_ok() || st.writeback_errors.get(&target_ino) == res.as_ref().err() {
                if let Some(err) = st.take_writeback_error(target_ino, &self.writeback_errors_count) {
                    return Err(err);
                }
            }
        }
        res.map(|_| ())
    }

    /// Parallel multi-wave barrier drain for a single large inode (`> 16 MiB` full chunks):
    /// spawns up to `MAX_SINGLE_INODE_CONCURRENT_WAVES` (6) concurrent disjoint full-chunk
    /// waves in a `JoinSet` overlapping SHA-256 + pack assembly + multi-connection BOS PUTs
    /// + `commit-batch`, then drains any final partial tail / `exact_size` / overwritten
    /// chunks only after all full-chunk waves complete.
    async fn flush_barrier_large_inode(&self, target_ino: u64) -> Result<()> {
        let Some(arc_self) = self.self_weak.upgrade() else {
            return self
                .flush_inner_with_opts(target_ino, true, false, true)
                .await
                .map(|_| ());
        };
        let mut join_set: tokio::task::JoinSet<Result<()>> = tokio::task::JoinSet::new();
        let mut first_err: Option<Error> = None;

        loop {
            while first_err.is_none() && join_set.len() < MAX_SINGLE_INODE_CONCURRENT_WAVES {
                match self.try_claim_wave_locked(
                    WaveTarget::Single(target_ino),
                    true,
                    false,
                    true,
                    true,
                ) {
                    ClaimWave::Batch(claimed, _) => {
                        let eng = Arc::clone(&arc_self);
                        let (tx, rx) = oneshot::channel();
                        tokio::spawn(async move {
                            let res = eng
                                .execute_and_finalize_wave_inner(claimed, target_ino, true)
                                .await
                                .map(|_| ());
                            let _ = tx.send(res);
                        });
                        join_set.spawn(async move {
                            rx.await.unwrap_or_else(|_| {
                                Err(Error::new(
                                    libc::EIO,
                                    "detached large-inode flush wave task terminated unexpectedly",
                                ))
                            })
                        });
                    }
                    ClaimWave::BlockedByInflight | ClaimWave::Empty => break,
                }
            }
            if join_set.is_empty() {
                break;
            }
            if let Some(joined) = join_set.join_next().await {
                match joined {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(Error::new(
                                libc::EIO,
                                format!("parallel large-inode flush wave join: {e}"),
                            ));
                        }
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        // Final serial barrier pass for partial tail chunks, `exact_size`, any overwritten
        // chunks that waited on Phase 1, and `pending_enoent` retries.
        self.flush_inner_with_opts(target_ino, true, false, true)
            .await
            .map(|_| ())
    }

    /// Group-Commit `BarrierFlushCoalescer` for concurrent small-file barrier `flush(ino, true)`
    /// calls (`MAX_BARRIER_FLIGHT = 2` double-buffered leader-follower).
    ///
    /// - Single caller (`active_flights == 0`): launches immediately with zero timer & zero yield.
    /// - Concurrent burst: Flight 1 runs immediately while Flight 2 yields once so all waiting
    ///   callers coalesce into a single pack PUT + `check-digests` + `upload-lease` + `commit-batch`,
    ///   with strict per-inode ordering and per-inode error isolation.
    async fn flush_barrier_coalesced(&self, target_ino: u64) -> Result<()> {
        loop {
            let (mut my_rx, become_leader_prev) = {
                let mut cs = self
                    .barrier_coalescer
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let (tx, rx) = oneshot::channel();
                cs.waiters.push(BarrierWaiter { ino: target_ino, tx });
                if cs.active_flights < MAX_BARRIER_FLIGHT {
                    let prev = cs.active_flights;
                    cs.active_flights += 1;
                    (rx, Some(prev))
                } else {
                    (rx, None)
                }
            };

            if let Some(prev_flights) = become_leader_prev {
                let guard = BarrierFlightGuard {
                    coalescer: &self.barrier_coalescer,
                    slot_notify: &self.barrier_slot_notify,
                };
                if prev_flights > 0 {
                    tokio::task::yield_now().await;
                }
                self.drain_one_barrier_coalesced_wave().await;
                drop(guard);
            }

            // Await our own oneshot result, stepping up as leader if a flight slot opens
            // while queued waiters remain (zero stalls, 100% cancellation-safe).
            let res = loop {
                match my_rx.try_recv() {
                    Ok(r) => break Some(r),
                    Err(oneshot::error::TryRecvError::Closed) => break None,
                    Err(oneshot::error::TryRecvError::Empty) => {}
                }
                let notified = self.barrier_slot_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                let can_lead = {
                    let mut cs = self
                        .barrier_coalescer
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if cs.active_flights < MAX_BARRIER_FLIGHT && !cs.waiters.is_empty() {
                        cs.active_flights += 1;
                        true
                    } else {
                        false
                    }
                };
                if can_lead {
                    let guard = BarrierFlightGuard {
                        coalescer: &self.barrier_coalescer,
                        slot_notify: &self.barrier_slot_notify,
                    };
                    self.drain_one_barrier_coalesced_wave().await;
                    drop(guard);
                    continue;
                }

                tokio::select! {
                    r = &mut my_rx => {
                        match r {
                            Ok(v) => break Some(v),
                            Err(_) => break None,
                        }
                    }
                    _ = notified => {}
                }
            };
            if let Some(result) = res {
                return result;
            }
            // Leader cancelled before finishing our waiter -> loop and re-enqueue cleanly.
        }
    }

    async fn drain_one_barrier_coalesced_wave(&self) {
        let (waiters, wake_more) = {
            let mut cs = self
                .barrier_coalescer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cs.waiters.is_empty() {
                return;
            }
            let take = cs.waiters.len().min(MAX_BARRIER_COALESCE_WAITERS);
            let drained: Vec<BarrierWaiter> = cs.waiters.drain(..take).collect();
            let wake_more = !cs.waiters.is_empty() && cs.active_flights < MAX_BARRIER_FLIGHT;
            (drained, wake_more)
        };
        if wake_more {
            self.barrier_slot_notify.notify_waiters();
        }
        let unique_inos: Vec<u64> = {
            let mut set = BTreeSet::new();
            for w in &waiters {
                set.insert(w.ino);
            }
            set.into_iter().collect()
        };
        let per_ino = self.flush_barrier_inos(&unique_inos).await;
        for w in waiters {
            let r = per_ino.get(&w.ino).cloned().unwrap_or(Ok(()));
            let _ = w.tx.send(r);
        }
    }

    /// Execute a coalesced barrier flush for a deduplicated set of target inodes,
    /// preserving strict per-inode ordering (waiting for any overlapping inflight wave)
    /// and strict per-inode error isolation (a permanent/per-item failure on one inode
    /// NEVER fails healthy sibling inodes in the same coalesced wave).
    async fn flush_barrier_inos(&self, target_inos: &[u64]) -> HashMap<u64, Result<()>> {
        let mut results: HashMap<u64, Result<()>> = HashMap::with_capacity(target_inos.len());
        if target_inos.is_empty() {
            return results;
        }
        // Fast-path: single inode runs directly through `flush_inner` (identical to uncoalesced).
        if target_inos.len() == 1 {
            let ino = target_inos[0];
            let r = self.flush_inner(ino, true, false).await.map(|_| ());
            results.insert(ino, r);
            return results;
        }

        let mut remaining_inos: Vec<u64> = target_inos.to_vec();

        // Retry any pre-existing `pending_enoent` entries for these inodes (per-inode isolated
        // if an individual inode fails).
        let has_any_pending = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            !st.pending_enoent.is_empty()
                && remaining_inos
                    .iter()
                    .any(|ino| st.pending_enoent.contains_key(ino))
        };
        if has_any_pending {
            if let Err(_batch_err) = self
                .retry_pending_enoent_commits(0, Some(&remaining_inos), true)
                .await
            {
                // Isolate per-inode pending_enoent failures cleanly so healthy inodes still succeed.
                let mut next_remaining = Vec::with_capacity(remaining_inos.len());
                for ino in remaining_inos {
                    let ino_has_pending = {
                        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.pending_enoent.contains_key(&ino)
                    };
                    if ino_has_pending {
                        if let Err(e) = self.retry_pending_enoent_commits(ino, None, true).await {
                            results.insert(ino, Err(e));
                            continue;
                        }
                    }
                    next_remaining.push(ino);
                }
                remaining_inos = next_remaining;
            }
        }

        loop {
            if remaining_inos.is_empty() {
                break;
            }
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.try_claim_wave_locked(
                WaveTarget::Set(&remaining_inos),
                true,
                false,
                false,
                false,
            ) {
                ClaimWave::Empty => {
                    // Check if any remaining inode picked up `pending_enoent` commits.
                    let pending_check: Vec<u64> = {
                        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        remaining_inos
                            .iter()
                            .copied()
                            .filter(|ino| st.pending_enoent.contains_key(ino))
                            .collect()
                    };
                    for ino in pending_check {
                        if let Err(e) = self.retry_pending_enoent_commits(ino, None, true).await {
                            results.entry(ino).or_insert(Err(e));
                        }
                    }
                    break;
                }
                ClaimWave::BlockedByInflight => {
                    notified.await;
                    continue;
                }
                ClaimWave::Batch(claimed, _) => {
                    let batch_inos: Vec<u64> = claimed.batch.inodes.keys().copied().collect();
                    let wave_res = self
                        .execute_and_finalize_wave_detailed(claimed, 0, true)
                        .await;
                    match wave_res {
                        Ok(detail) => {
                            for (bad_ino, err) in detail.permanent_errors {
                                results.entry(bad_ino).or_insert(Err(err));
                            }
                            for (bad_ino, err) in detail.per_ino_retryable_errors {
                                results.entry(bad_ino).or_insert(Err(err));
                            }
                            for enoent_ino in detail.barrier_enoent_inos {
                                results.entry(enoent_ino).or_insert_with(|| {
                                    Err(Error::new(
                                        libc::ENOENT,
                                        "barrier flush exhausted ENOENT retries with uncommitted writes",
                                    ))
                                });
                            }
                            if let Some(batch_retry_err) = detail.retryable_error {
                                for ino in &batch_inos {
                                    if detail.unresolved_inos.contains(ino) {
                                        results.entry(*ino).or_insert_with(|| Err(batch_retry_err.clone()));
                                    }
                                }
                            }
                            // Drop failed inodes from `remaining_inos` so we never spin on a failed inode.
                            remaining_inos.retain(|ino| !results.contains_key(ino));
                        }
                        Err(e) => {
                            for ino in &batch_inos {
                                results.entry(*ino).or_insert_with(|| Err(e.clone()));
                            }
                            remaining_inos.retain(|ino| !results.contains_key(ino));
                        }
                    }
                }
            }
        }

        // Surface any sticky writeback errors for healthy-looking inodes in this coalesced batch.
        if self.writeback_errors_count.load(Ordering::Acquire) > 0 {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for &ino in target_inos {
                if !results.contains_key(&ino) {
                    if let Some(err) = st.take_writeback_error(ino, &self.writeback_errors_count) {
                        results.insert(ino, Err(err));
                    }
                }
            }
        }

        for &ino in target_inos {
            results.entry(ino).or_insert(Ok(()));
        }
        results
    }

    /// Quarantine inodes that suffered permanent per-inode writeback errors (`EACCES`,
    /// `EFBIG`, `EISDIR`, `EINVAL`, `EROFS`, `EPERM`, etc.):
    /// - Reclaims any same-epoch dirty/pending chunks for those inodes so they can NEVER
    ///   re-enter a flush wave and livelock.
    /// - Increments `dtfs_clientd_writeback_permanent_errors_total`.
    /// - Records `(ino -> err)` in bounded `st.writeback_errors` (unless `target_ino == ino`,
    ///   where the error is returned directly to the caller right now).
    fn quarantine_permanent_errors_locked(
        &self,
        st: &mut WriteState,
        batch: &FlushingBatch,
        permanent_errors: &HashMap<u64, Error>,
        target_ino: u64,
        dropped_files: &mut Vec<Arc<SpillFile>>,
    ) -> (Option<Error>, Option<Error>) {
        let mut target_err: Option<Error> = None;
        let mut first_err: Option<Error> = None;
        if permanent_errors.is_empty() {
            return (None, None);
        }
        for (&ino, err) in permanent_errors {
            let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
            let snap_dep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
            let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
            let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
            if cur_dep != snap_dep {
                // Inode was unlinked/discarded while flush was running; no sticky error needed.
                continue;
            }
            if cur_tep == snap_tep {
                if st.remove_pending_enoent_ino(ino, &self.dirty_ino_count, &self.active_inodes) > 0
                {
                    self.metrics
                        .pending_enoent_chunks
                        .store(st.pending_enoent_count(), Ordering::Relaxed);
                }
                if let Some(inode) = st.remove_dirty_inode(ino) {
                    st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                    let mut ram_freed = 0u64;
                    let mut spilling_freed = 0u64;
                    let mut disk_freed = 0u64;
                    for dc in inode.chunks.values() {
                        ram_freed += dc.ram_bytes();
                        spilling_freed += dc.spilling_ram_bytes();
                        disk_freed += dc.disk_bytes();
                        if let Some(f) = dc.spill_file() {
                            dropped_files.push(f);
                        }
                    }
                    st.ram_dirty_bytes = st.ram_dirty_bytes.saturating_sub(ram_freed);
                    st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(spilling_freed);
                    st.staged_disk_bytes = st.staged_disk_bytes.saturating_sub(disk_freed);
                    self.metrics
                        .discarded_dirty_bytes_total
                        .fetch_add(ram_freed + disk_freed, Ordering::Relaxed);
                }
            }
            self.metrics
                .writeback_permanent_errors_total
                .fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "dtfs-clientd quarantined permanent writeback error: ino={ino} errno={} msg={}",
                err.code, err.message
            );
            if first_err.is_none() {
                first_err = Some(err.clone());
            }
            if target_ino == ino {
                st.clear_writeback_error(ino, &self.writeback_errors_count);
                target_err = Some(err.clone());
            } else {
                st.record_writeback_error(ino, err.clone(), &self.writeback_errors_count);
            }
        }
        self.metrics
            .dirty_bytes
            .store(st.total_dirty_bytes(), Ordering::Relaxed);
        self.metrics
            .staged_bytes
            .store(st.staged_disk_bytes, Ordering::Relaxed);
        (target_err, first_err)
    }

    /// Background-flusher wave entry point: claims at most one non-overlapping wave of
    /// inodes (bounded by `MAX_BG_FLUSH_CONCURRENCY`, never starved by single-inode
    /// `BARRIER_FLUSH` batches, holding back young partial tail chunks until
    /// `PARTIAL_CHUNK_COALESCE_AGE`, and preserving strict per-inode write ordering).
    /// Returns `Ok(true)` if a dirty wave was executed, `Ok(false)` if no eligible work
    /// was available or all background worker slots are busy.
    pub(crate) async fn flush_bg_wave(&self) -> Result<bool> {
        self.flush_inner(0, false, true).await
    }

    /// Execute `claimed` inside a detached `tokio::spawn` task awaited over a `oneshot`
    /// (`R1-P0-3`: 100% cancel-safe so caller cancellation never strands `FlushingBatch` in
    /// `st.inflight_inos` or permanently deadlocks surviving waiters) and finalize `WriteState`.
    async fn execute_and_finalize_wave_detailed(
        &self,
        claimed: ClaimedWave,
        target_ino: u64,
        is_barrier: bool,
    ) -> Result<WaveFinalDetail> {
        if let Some(eng) = self.self_weak.upgrade() {
            let (tx, rx) = oneshot::channel();
            tokio::spawn(async move {
                let res = eng
                    .execute_and_finalize_wave_detailed_inner(claimed, target_ino, is_barrier)
                    .await;
                let _ = tx.send(res);
            });
            match rx.await {
                Ok(res) => res,
                Err(_) => Err(Error::new(
                    libc::EIO,
                    "detached flush wave task terminated unexpectedly",
                )),
            }
        } else {
            self.execute_and_finalize_wave_detailed_inner(claimed, target_ino, is_barrier)
                .await
        }
    }

    async fn execute_and_finalize_wave_detailed_inner(
        &self,
        claimed: ClaimedWave,
        target_ino: u64,
        is_barrier: bool,
    ) -> Result<WaveFinalDetail> {
        let ClaimedWave { batch, mut guard } = claimed;
        let res = self.execute_flush_batch(&batch, is_barrier).await;
        let has_spilled = batch
            .inodes
            .values()
            .any(|di| di.chunks.values().any(|dc| dc.spill_file().is_some()));
        match res {
            Ok(outcome) => {
                let mut unresolved_inos = HashSet::new();
                if outcome.restore_uncommitted {
                    for (&ino, di) in &batch.inodes {
                        if di
                            .chunks
                            .keys()
                            .any(|&cidx| !outcome.resolved_chunks.contains(&(ino, cidx)))
                        {
                            unresolved_inos.insert(ino);
                        }
                    }
                }
                let (target_perm_err, first_perm_err, any_dirty_left, all_idle) =
                    if outcome.restore_uncommitted {
                        let out = self
                            .restore_uncommitted_batch(
                                &batch,
                                &outcome.resolved_chunks,
                                &outcome.permanent_errors,
                                target_ino,
                            )
                            .await;
                        guard.disarm();
                        out
                    } else {
                        let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
                        let (t_err, f_err, any_dirty, idle) = {
                            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.remove_inflight_batch(batch.id);
                            guard.disarm();
                            for &ino in batch.inodes.keys() {
                                st.unmark_dirty_ref(
                                    ino,
                                    1,
                                    &self.dirty_ino_count,
                                    &self.active_inodes,
                                );
                            }
                            let (t_err, f_err) = self.quarantine_permanent_errors_locked(
                                &mut st,
                                &batch,
                                &outcome.permanent_errors,
                                target_ino,
                                &mut dropped_files,
                            );
                            let any_dirty = !st.dirty.is_empty();
                            let idle = !any_dirty && st.inflight.is_empty();
                            (t_err, f_err, any_dirty, idle)
                        };
                        if !dropped_files.is_empty() {
                            let _ = tokio::task::spawn_blocking(move || drop(dropped_files)).await;
                        }
                        (t_err, f_err, any_dirty, idle)
                    };
                self.inflight_done.notify_waiters();
                if all_idle {
                    self.buf_pool.trim_idle();
                }
                if has_spilled {
                    let _ = tokio::task::spawn_blocking(move || drop(batch)).await;
                } else {
                    drop(batch);
                }
                Ok(WaveFinalDetail {
                    target_perm_err,
                    first_perm_err,
                    permanent_errors: outcome.permanent_errors,
                    per_ino_retryable_errors: outcome.per_ino_retryable_errors,
                    unresolved_inos,
                    retryable_error: outcome.retryable_error,
                    barrier_uncommitted_enoent: outcome.barrier_uncommitted_enoent,
                    barrier_enoent_inos: outcome.barrier_enoent_inos,
                    any_dirty_left,
                })
            }
            Err(err) => {
                let empty_resolved = HashSet::new();
                let empty_perm = HashMap::new();
                let (target_restore_err, _, _, _) = self
                    .restore_uncommitted_batch(&batch, &empty_resolved, &empty_perm, target_ino)
                    .await;
                guard.disarm();
                self.inflight_done.notify_waiters();
                if has_spilled {
                    let _ = tokio::task::spawn_blocking(move || drop(batch)).await;
                } else {
                    drop(batch);
                }
                // Recovery hands a target inode's EIO directly to us
                // instead of stashing it. A retryable transport error
                // must not mask the loss of an uncommitted spill.
                if let Some(restore_err) = target_restore_err {
                    return Err(Error::new(
                        restore_err.code,
                        format!("{} (original flush error: {err})", restore_err.message),
                    ));
                }
                Err(err)
            }
        }
    }

    async fn execute_and_finalize_wave_inner(
        &self,
        claimed: ClaimedWave,
        target_ino: u64,
        is_barrier: bool,
    ) -> Result<(Option<Error>, bool)> {
        let detail = self
            .execute_and_finalize_wave_detailed_inner(claimed, target_ino, is_barrier)
            .await?;
        if let Some(err) = detail.target_perm_err {
            return Err(err);
        }
        if let Some(err) = detail.retryable_error {
            return Err(err);
        }
        if detail.barrier_uncommitted_enoent {
            return Err(Error::new(
                libc::ENOENT,
                "barrier flush exhausted ENOENT retries with uncommitted writes",
            ));
        }
        Ok((detail.first_perm_err, detail.any_dirty_left))
    }

    async fn execute_and_finalize_wave(
        &self,
        claimed: ClaimedWave,
        target_ino: u64,
        is_barrier: bool,
    ) -> Result<(Option<Error>, bool)> {
        let detail = self
            .execute_and_finalize_wave_detailed(claimed, target_ino, is_barrier)
            .await?;
        if let Some(err) = detail.target_perm_err {
            return Err(err);
        }
        if let Some(err) = detail.retryable_error {
            return Err(err);
        }
        if detail.barrier_uncommitted_enoent {
            return Err(Error::new(
                libc::ENOENT,
                "barrier flush exhausted ENOENT retries with uncommitted writes",
            ));
        }
        Ok((detail.first_perm_err, detail.any_dirty_left))
    }

    async fn flush_inner(
        &self,
        target_ino: u64,
        is_barrier: bool,
        holdback_young_partials: bool,
    ) -> Result<bool> {
        self.flush_inner_with_opts(target_ino, is_barrier, holdback_young_partials, false)
            .await
    }

    async fn flush_inner_with_opts(
        &self,
        target_ino: u64,
        is_barrier: bool,
        holdback_young_partials: bool,
        force_skip_write_disk_cache: bool,
    ) -> Result<bool> {
        let _bg_permit = if !is_barrier {
            match self.bg_flush_sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => return Ok(false),
            }
        } else {
            None
        };

        let wave_target = if target_ino == 0 {
            WaveTarget::All
        } else {
            WaveTarget::Single(target_ino)
        };

        if is_barrier {
            // Wait for any already-inflight waves on `target_ino` before retrying pending ENOENT.
            loop {
                let notified = self.inflight_done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let busy = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.inflight_has_ino(target_ino)
                };
                if !busy {
                    break;
                }
                notified.await;
            }
            self.retry_pending_enoent_commits(target_ino, None, true)
                .await?;
        }
        let pending_retry_err = if !is_barrier {
            self.retry_pending_enoent_commits(target_ino, None, false)
                .await
                .err()
        } else {
            None
        };

        let mut flushed_any = false;
        let mut first_barrier_perm_err: Option<Error> = None;
        loop {
            // P0-06: Register `inflight_done` notification BEFORE acquiring `self.state.lock()`
            // and atomically check `InodeInflightState` overlap inside `try_claim_wave_locked`
            // (NEVER bypass inflight checks with `skip_inflight = false`!).
            let notified = self.inflight_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let (batch, has_more_dirty) = match self.try_claim_wave_locked(
                wave_target,
                is_barrier,
                holdback_young_partials,
                false,
                force_skip_write_disk_cache,
            ) {
                ClaimWave::Batch(batch, rem) => (batch, rem),
                ClaimWave::BlockedByInflight => {
                    if is_barrier {
                        notified.await;
                        continue;
                    }
                    if let Some(err) = pending_retry_err {
                        return Err(err);
                    }
                    return Ok(flushed_any);
                }
                ClaimWave::Empty => {
                    if let Some(err) = pending_retry_err {
                        return Err(err);
                    }
                    if is_barrier {
                        self.retry_pending_enoent_commits(target_ino, None, true)
                            .await?;
                    }
                    if let Some(err) = first_barrier_perm_err {
                        return Err(err);
                    }
                    return Ok(flushed_any);
                }
            };

            flushed_any = true;
            let (first_perm_err, any_dirty_left) = self
                .execute_and_finalize_wave(batch, target_ino, is_barrier)
                .await?;
            if is_barrier && target_ino == 0 && first_barrier_perm_err.is_none() {
                first_barrier_perm_err = first_perm_err;
            }
            if !is_barrier {
                if has_more_dirty && (!holdback_young_partials || self.has_eligible_bg_dirty()) {
                    self.flush_trigger.notify_one();
                }
                return match pending_retry_err {
                    Some(err) => Err(err),
                    None => Ok(true),
                };
            } else if any_dirty_left {
                self.flush_trigger.notify_one();
            }
        }
    }

    /// Restore ONLY uncommitted retryable chunks from `batch` back into `st.dirty`
    /// (NEVER already-committed chunks, NEVER unlinked/discarded/pending_enoent chunks,
    /// NEVER quarantined `permanent_errors` inodes), and quarantine any `permanent_errors`.
    async fn restore_uncommitted_batch(
        &self,
        batch: &FlushingBatch,
        resolved_chunks: &HashSet<(u64, u64)>,
        permanent_errors: &HashMap<u64, Error>,
        target_ino: u64,
    ) -> (Option<Error>, Option<Error>, bool, bool) {
        // Preload any spilled uncommitted retryable chunks from `batch` and any colliding newer
        // `st.dirty` chunks via `tokio::task::spawn_blocking` strictly OUTSIDE `self.state.lock()`.
        let mut preloaded: HashMap<PathBuf, DirtySpans> = HashMap::new();
        let mut failed_paths: HashMap<PathBuf, Error> = HashMap::new();
        let (dropped_files, target_perm_err, first_perm_err, any_dirty, idle) = loop {
            let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
            let mut spill_reload_errors: HashMap<u64, Error> = HashMap::new();
            let mut seen_paths = HashSet::new();
            let step: std::result::Result<(Option<Error>, Option<Error>, bool, bool), Vec<Arc<SpillFile>>> = {
                let mut st_guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let st = &mut *st_guard;

                // Validate under the SAME lock before mutating anything so a concurrent
                // `Spilling -> Spilled` transition or new spilled write can never race
                // between preload and merge.
                let mut need_files: Vec<Arc<SpillFile>> = Vec::new();
                for (&ino, old_di) in &batch.inodes {
                    if permanent_errors.contains_key(&ino) {
                        continue;
                    }
                    let cur_ep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                    let snap_ep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
                    if cur_ep != snap_ep {
                        continue;
                    }
                    if let Some(newer_di) = st.dirty.get(&ino) {
                        for (&cidx, old_dc) in &old_di.chunks {
                            if resolved_chunks.contains(&(ino, cidx)) {
                                continue;
                            }
                            if let Some(newer_dc) = newer_di.chunks.get(&cidx) {
                                for f in [old_dc.spill_file(), newer_dc.spill_file()]
                                    .into_iter().flatten()
                                {
                                    if seen_paths.insert(f.path.clone())
                                        && !preloaded.contains_key(&f.path)
                                        && !failed_paths.contains_key(&f.path)
                                    {
                                        need_files.push(f);
                                    }
                                }
                            }
                        }
                    }
                }
                if !need_files.is_empty() {
                    Err(need_files)
                } else {
                    let batch_saw_concurrent = batch.saw_concurrent_waves.load(Ordering::Acquire);
                    let ino_had_concurrent: HashSet<u64> = batch
                        .inodes
                        .keys()
                        .copied()
                        .filter(|ino| {
                            batch_saw_concurrent
                                || st
                                    .inflight_inos
                                    .get(ino)
                                    .is_some_and(|s| s.waves > 1 || s.saw_concurrent_waves)
                        })
                        .collect();
                    st.remove_inflight_batch(batch.id);
                    for (&ino, old_di) in &batch.inodes {
                        if permanent_errors.contains_key(&ino) {
                            // Quarantined permanent error: NEVER restore back to `st.dirty`!
                            st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                            continue;
                        }
                        let cur_ep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                        let snap_ep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
                        if cur_ep != snap_ep {
                            // Inode was discarded while flush was running; `batch` drop outside lock
                            // releases its `Arc<SpillFile>` handles cleanly.
                            st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                            continue;
                        }
                        let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                        let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
                        if cur_tep != snap_tep {
                            // Truncate superseded this batch defensively; do not resurrect trimmed bytes.
                            st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                            continue;
                        }
                        let uncommitted_cidxs: Vec<u64> = old_di
                            .chunks
                            .keys()
                            .copied()
                            .filter(|&cidx| !resolved_chunks.contains(&(ino, cidx)))
                            .collect();
                        if uncommitted_cidxs.is_empty() {
                            // Every chunk of this inode in `batch` was already committed/resolved!
                            st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                            continue;
                        }
                        // R1-P0-2: NEVER stamp `old_di.truncated_to` onto chunks already committed
                        // by this wave (`any_resolved_for_ino`) or any concurrent sibling wave!
                        let any_resolved_for_ino = uncommitted_cidxs.len() < old_di.chunks.len();
                        let had_concurrent = ino_had_concurrent.contains(&ino);
                        if st.dirty.contains_key(&ino) {
                            // `st.dirty` already holds its own dirty ref; release the in-flight batch ref.
                            st.unmark_dirty_ref(ino, 1, &self.dirty_ino_count, &self.active_inodes);
                            let mut added_chunks = 0usize;
                            let mut new_spill_cands: Vec<(u64, u64)> = Vec::new();
                            {
                                let newer_di = st.dirty.get_mut(&ino).expect("checked contains_key");
                                if newer_di.mount_id == 0 && old_di.mount_id != 0 {
                                    newer_di.mount_id = old_di.mount_id;
                                }
                                // Preserve older `truncated_to` on `newer_di` ONLY when no chunk
                                // of `ino` was already committed by this wave or a sibling wave.
                                if let Some(ts_old) = old_di.truncated_to {
                                    if !any_resolved_for_ino && !had_concurrent {
                                        for (&cidx, newer_dc) in &mut newer_di.chunks {
                                            if !old_di.chunks.contains_key(&cidx) {
                                                let c_start = cidx * (CHUNK as u64);
                                                if c_start >= ts_old {
                                                    newer_dc.base_truncated_at = Some(0);
                                                } else if c_start + (CHUNK as u64) > ts_old {
                                                    let lim = (ts_old - c_start) as usize;
                                                    newer_dc.base_truncated_at = Some(
                                                        newer_dc
                                                            .base_truncated_at
                                                            .map_or(lim, |old| old.min(lim)),
                                                    );
                                                }
                                            }
                                        }
                                        newer_di.truncated_to = Some(
                                            newer_di
                                                .truncated_to
                                                .map_or(ts_old, |old| old.min(ts_old)),
                                        );
                                    }
                                }
                                // Merge ONLY uncommitted older chunks beneath newer dirty writes.
                                for cidx in uncommitted_cidxs {
                                    let Some(old_dc) = old_di.chunks.get(&cidx) else {
                                        continue;
                                    };
                                    if let Some(newer_dc) = newer_di.chunks.get_mut(&cidx) {
                                        let was_full = newer_dc.is_full_chunk();
                                        let old_spans_opt = match &old_dc.storage {
                                            ChunkStorage::Ram(s) => Some(s.clone()),
                                            ChunkStorage::Frozen(spans) => {
                                                Some(spans.to_dirty_spans())
                                            }
                                            ChunkStorage::Spilling { spans, .. } => {
                                                Some(spans.to_dirty_spans())
                                            }
                                            ChunkStorage::Spilled { file, .. } => {
                                                preloaded.get(&file.path).cloned()
                                            }
                                        };
                                        let new_spans_opt = match &newer_dc.storage {
                                            ChunkStorage::Ram(s) => Some(s.clone()),
                                            ChunkStorage::Frozen(spans) => {
                                                Some(spans.to_dirty_spans())
                                            }
                                            ChunkStorage::Spilling { spans, .. } => {
                                                Some(spans.to_dirty_spans())
                                            }
                                            ChunkStorage::Spilled { file, .. } => {
                                                preloaded.get(&file.path).cloned()
                                            }
                                        };
                                        if let (Some(mut old_spans), Some(new_spans)) =
                                            (old_spans_opt, new_spans_opt)
                                        {
                                            if old_dc.pages.is_some() || newer_dc.pages.is_some() {
                                                newer_dc.merge_older_pages(
                                                    old_dc.page_delta(),
                                                    newer_dc.base_truncated_at.unwrap_or(CHUNK),
                                                );
                                            }
                                            if let Some(lim) = newer_dc.base_truncated_at {
                                                old_spans.truncate(lim);
                                            }
                                            for (&s, v) in &new_spans.spans {
                                                old_spans.insert(s, v);
                                            }
                                            let prev_ram = newer_dc.ram_bytes();
                                            let prev_spilling = newer_dc.spilling_ram_bytes();
                                            let prev_disk = newer_dc.disk_bytes();
                                            if let Some(f) = newer_dc.spill_file() {
                                                dropped_files.push(f);
                                            }
                                            let new_ram = old_spans.byte_len() as u64;
                                            newer_dc.storage = ChunkStorage::Ram(old_spans);
                                            newer_dc.base_truncated_at = match (
                                                old_dc.base_truncated_at,
                                                newer_dc.base_truncated_at,
                                            ) {
                                                (Some(a), Some(b)) => Some(a.min(b)),
                                                (Some(a), None) => Some(a),
                                                (None, b) => b,
                                            };
                                            let now_full = newer_dc.is_full_chunk();
                                            if now_full && !was_full {
                                                newer_di.full_chunks.insert(cidx);
                                            } else if !now_full && was_full {
                                                newer_di.full_chunks.remove(&cidx);
                                            }
                                            if !newer_dc.in_spill_queue {
                                                newer_dc.in_spill_queue = true;
                                                new_spill_cands.push((ino, cidx));
                                            }
                                            st.ram_dirty_bytes = st
                                                .ram_dirty_bytes
                                                .saturating_sub(prev_ram)
                                                .saturating_add(new_ram);
                                            st.spilling_ram_bytes = st
                                                .spilling_ram_bytes
                                                .saturating_sub(prev_spilling);
                                            st.staged_disk_bytes =
                                                st.staged_disk_bytes.saturating_sub(prev_disk);
                                        } else {
                                            // P1-09: NEVER silently drop dirty bytes when a spill
                                            // file fails to reload — record EIO so fsync/flush
                                            // surfaces data loss immediately!
                                            let detail = old_dc
                                                .spill_file()
                                                .and_then(|f| failed_paths.get(&f.path))
                                                .or_else(|| {
                                                    newer_dc
                                                        .spill_file()
                                                        .and_then(|f| failed_paths.get(&f.path))
                                                })
                                                .map(|e| e.message.as_str())
                                                .unwrap_or("spill reload error");
                                            spill_reload_errors.entry(ino).or_insert_with(|| {
                                                Error::new(
                                                    libc::EIO,
                                                    format!(
                                                        "spill reload failed merging uncommitted chunk ino={ino} chunk={cidx}: {detail}"
                                                    ),
                                                )
                                            });
                                        }
                                    } else {
                                        let mut restored_dc = old_dc.clone();
                                        if restored_dc.is_full_chunk() {
                                            newer_di.full_chunks.insert(cidx);
                                        }
                                        if matches!(
                                            restored_dc.storage,
                                            ChunkStorage::Ram(_) | ChunkStorage::Frozen(_)
                                        ) {
                                            restored_dc.in_spill_queue = true;
                                            new_spill_cands.push((ino, cidx));
                                        } else {
                                            restored_dc.in_spill_queue = false;
                                        }
                                        st.ram_dirty_bytes = st
                                            .ram_dirty_bytes
                                            .saturating_add(restored_dc.ram_bytes());
                                        st.staged_disk_bytes = st
                                            .staged_disk_bytes
                                            .saturating_add(restored_dc.disk_bytes());
                                        newer_di.chunks.insert(cidx, restored_dc);
                                        added_chunks += 1;
                                    }
                                }
                                newer_di.max_size = newer_di.max_size.max(old_di.max_size);
                                newer_di.exact_size |= old_di.exact_size;
                            }
                            st.dirty_chunk_count =
                                st.dirty_chunk_count.saturating_add(added_chunks);
                            for cand in new_spill_cands {
                                st.push_ram_spill_candidate(cand.0, cand.1);
                            }
                            st.sync_dirty_full_flag(ino);
                        } else {
                            // Net ref change is 0: leaving `inflight` (-1) and re-entering `st.dirty` (+1).
                            let mut restored_chunks = BTreeMap::new();
                            for cidx in uncommitted_cidxs {
                                if let Some(dc) = old_di.chunks.get(&cidx) {
                                    st.ram_dirty_bytes =
                                        st.ram_dirty_bytes.saturating_add(dc.ram_bytes());
                                    st.staged_disk_bytes =
                                        st.staged_disk_bytes.saturating_add(dc.disk_bytes());
                                    restored_chunks.insert(cidx, dc.clone());
                                }
                            }
                            let mut restored_di = old_di.clone();
                            restored_di.chunks = restored_chunks;
                            if any_resolved_for_ino || had_concurrent {
                                restored_di.truncated_to = None;
                            }
                            restored_di.touch_seq = 0;
                            st.insert_dirty_inode(ino, restored_di);
                        }
                    }
                    let (mut t_err, mut f_err) = self.quarantine_permanent_errors_locked(
                        st,
                        batch,
                        permanent_errors,
                        target_ino,
                        &mut dropped_files,
                    );
                    // Surface any P1-09 spill-reload EIO errors on affected inodes.
                    for (bad_ino, eio) in spill_reload_errors {
                        if f_err.is_none() {
                            f_err = Some(eio.clone());
                        }
                        if target_ino == bad_ino {
                            st.clear_writeback_error(bad_ino, &self.writeback_errors_count);
                            if t_err.is_none() {
                                t_err = Some(eio);
                            }
                        } else {
                            st.record_writeback_error(bad_ino, eio, &self.writeback_errors_count);
                        }
                    }
                    self.metrics
                        .dirty_bytes
                        .store(st.total_dirty_bytes(), Ordering::Relaxed);
                    self.metrics
                        .staged_bytes
                        .store(st.staged_disk_bytes, Ordering::Relaxed);
                    let any_dirty = !st.dirty.is_empty();
                    let idle = !any_dirty && st.inflight.is_empty();
                    Ok((t_err, f_err, any_dirty, idle))
                }
            };
            match step {
                Ok((t_err, f_err, any_dirty, idle)) => {
                    break (dropped_files, t_err, f_err, any_dirty, idle);
                }
                Err(missing_files) => {
                    // Concurrent rewrites can replace a staged path between
                    // passes. Drop stale copies outside the state lock.
                    preloaded.retain(|path, _| seen_paths.contains(path));
                    failed_paths.retain(|path, _| seen_paths.contains(path));
                    for f in missing_files {
                        let key_path = f.path.clone();
                        match load_spill_file_async(f).await {
                            Ok(spans) => {
                                preloaded.insert(key_path, spans);
                            }
                            Err(e) => {
                                failed_paths.insert(key_path, e);
                            }
                        }
                    }
                }
            }
        };

        if !dropped_files.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(dropped_files)).await;
        }
        (target_perm_err, first_perm_err, any_dirty, idle)
    }

    /// True if `ino` was either discarded (`discard_epochs`) OR truncated (`truncate_epochs`)
    /// since `batch` was snapshotted (`P0-05`).
    fn is_batch_inode_invalidated(&self, batch: &FlushingBatch, ino: u64) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
        let snap_dep = batch.discard_epochs.get(&ino).copied().unwrap_or(0);
        if cur_dep != snap_dep {
            return true;
        }
        let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
        let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
        cur_tep != snap_tep
    }

    /// Snapshot all inodes in `batch` whose `discard_epoch` OR `truncate_epoch` changed
    /// since `batch` was created (`P0-05`), under a single `WriteState` mutex acquisition.
    fn invalidated_inodes_in_batch(&self, batch: &FlushingBatch) -> HashSet<u64> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut invalidated = HashSet::new();
        for (&ino, &snap_dep) in &batch.discard_epochs {
            let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
            let cur_tep = st.truncate_epochs.get(&ino).copied().unwrap_or(0);
            let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
            if cur_dep != snap_dep || cur_tep != snap_tep {
                invalidated.insert(ino);
            }
        }
        invalidated
    }

    /// All wave producers pass through this single FIFO. The detached flush
    /// task holds no state lock while waiting and never needs a second charge
    /// from this budget. In particular, a writer awaiting space can continue
    /// to hold a foreground data permit without blocking writeback.
    async fn reserve_materialization(&self, bytes: u64) -> Result<MaterializationGuard<'_>> {
        if bytes > MAX_FLUSH_BATCH_BYTES + CHUNK as u64 {
            return Err(Error::new(libc::EIO, "flush exceeded materialization bound"));
        }
        let permit = match self.flush_materialization.try_acquire_many(bytes as u32) {
            Ok(permit) => permit,
            Err(_) => {
                self.metrics
                    .flush_materialization_waits_total
                    .fetch_add(1, Ordering::Relaxed);
                self.flush_materialization
                    .acquire_many(bytes as u32)
                    .await
                    .map_err(|_| Error::new(libc::EIO, "flush budget closed"))?
            }
        };
        let used = self
            .metrics
            .flush_materialization_bytes
            .fetch_add(bytes, Ordering::AcqRel)
            + bytes;
        self.metrics
            .flush_materialization_peak_bytes
            .fetch_max(used, Ordering::Relaxed);
        Ok(MaterializationGuard {
            _permit: permit,
            metrics: &self.metrics,
            bytes,
        })
    }

    /// Both write paths warm RAM. Apply the opt-out only to clean disk
    /// candidates left after the existing stream, spill and wave limits.
    fn admit_write_disk_cas(&self, unique: &HashMap<String, Arc<Vec<u8>>>) -> bool {
        if self.metrics.staged_bytes.load(Ordering::Relaxed) > 0
            || unique.len() >= CAS_WRITE_ADMIT_MAX_CHUNKS
            || unique.values().map(|b| b.len() as u64).sum::<u64>() >= CAS_WRITE_ADMIT_MAX_WAVE_BYTES
        {
            return false;
        }
        if self.cfg.disk_cache_on_write {
            return true;
        }
        if self.cfg.disk_cache_bytes > 0 {
            // Count avoided admission attempts, not physical files. Some
            // digests could already be present on disk.
            self.metrics
                .cas_skipped_write_policy_total
                .fetch_add(unique.len() as u64, Ordering::Relaxed);
        }
        false
    }

    async fn execute_flush_batch(
        &self,
        batch: &FlushingBatch,
        is_barrier: bool,
    ) -> Result<FlushBatchResult> {
        let scratch = if batch.needs_rmw_scratch { CHUNK as u64 } else { 0 };
        let _payload = self.reserve_materialization(batch.materialized_bound + scratch).await?;
        self.metrics
            .flush_cycles_total
            .fetch_add(1, Ordering::Relaxed);

        struct PendingChunk<'a> {
            ino: u64,
            chunk_index: u64,
            spans: Arc<FrozenSpans>,
            pages: Option<&'a PageDelta>,
            full_chunk: bool,
            base_truncated_at: Option<usize>,
            inode_max_size: u64,
            exact_size: bool,
            mtime_mode: DirectMtimeMode,
            mtime_ns: u64,
            mount_id: u64,
            truncate_epoch: u64,
        }

        let mut resolved_chunks: HashSet<(u64, u64)> = HashSet::new();
        let mut permanent_errors: HashMap<u64, Error> = HashMap::new();
        let mut per_ino_retryable_errors: HashMap<u64, Error> = HashMap::new();
        let mut restore_uncommitted = false;
        let mut retryable_error: Option<Error> = None;
        let mut invalidate_read_plan_inos: HashSet<u64> = HashSet::new();
        let mut barrier_enoent_inos: HashSet<u64> = HashSet::new();

        // Step 1: Collect sorted (ino, chunk_index) entries (single-lock discard+truncate filter,
        // P0-05) and batch-load any NVMe-spilled spans on bounded persistent Tokio blocking tasks.
        let invalidated_step1 = self.invalidated_inodes_in_batch(batch);
        let mut pending: Vec<PendingChunk<'_>> = Vec::new();
        let mut fallback_mount_id = 0u64;
        let mut spilled_files: Vec<Arc<SpillFile>> = Vec::new();
        let mut seen_spill_paths: HashSet<PathBuf> = HashSet::new();
        let mut live_inodes: Vec<(u64, &DirtyInode)> = Vec::with_capacity(batch.inodes.len());
        for (&ino, di) in &batch.inodes {
            if invalidated_step1.contains(&ino) {
                for &cidx in di.chunks.keys() {
                    resolved_chunks.insert((ino, cidx));
                }
                continue;
            }
            if fallback_mount_id == 0 && di.mount_id != 0 {
                fallback_mount_id = di.mount_id;
            }
            for dc in di.chunks.values() {
                if let Some(f) = dc.spill_file() {
                    if seen_spill_paths.insert(f.path.clone()) {
                        spilled_files.push(f);
                    }
                }
            }
            live_inodes.push((ino, di));
        }

        let mut loaded_spills: HashMap<PathBuf, Arc<FrozenSpans>> = if spilled_files.is_empty() {
            HashMap::new()
        } else if spilled_files.len() < 16 {
            tokio::task::spawn_blocking(move || -> Result<HashMap<PathBuf, Arc<FrozenSpans>>> {
                let mut map = HashMap::with_capacity(spilled_files.len());
                for f in spilled_files {
                    let spans = load_spill_file_sync(&f)?;
                    map.insert(f.path.clone(), Arc::new(FrozenSpans::from_dirty(spans)));
                }
                Ok(map)
            })
            .await
            .map_err(|e| Error::new(libc::EIO, format!("batch spill reload join: {e}")))??
        } else {
            let total_spills = spilled_files.len();
            let workers = 4usize.min(total_spills);
            let chunk_sz = total_spills.div_ceil(workers);
            let mut handles = Vec::with_capacity(workers);
            let mut iter = spilled_files.into_iter();
            loop {
                let shard: Vec<Arc<SpillFile>> = iter.by_ref().take(chunk_sz).collect();
                if shard.is_empty() {
                    break;
                }
                handles.push(tokio::task::spawn_blocking(
                    move || -> Result<Vec<(PathBuf, Arc<FrozenSpans>)>> {
                        let mut out = Vec::with_capacity(shard.len());
                        for f in shard {
                            let spans = load_spill_file_sync(&f)?;
                            out.push((f.path.clone(), Arc::new(FrozenSpans::from_dirty(spans))));
                        }
                        Ok(out)
                    },
                ));
            }
            join_flush_shards(handles, HashMap::with_capacity(total_spills), "batch spill reload")
                .await?
        };

        for (ino, di) in live_inodes {
            let snap_tep = batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
            for (&cidx, dc) in &di.chunks {
                let spans: Arc<FrozenSpans> = match &dc.storage {
                    ChunkStorage::Frozen(arc) => Arc::clone(arc),
                    ChunkStorage::Spilling { spans, .. } => Arc::clone(spans),
                    ChunkStorage::Ram(s) => Arc::new(FrozenSpans::from_dirty(s.clone())),
                    ChunkStorage::Spilled { file, spans_meta, .. } => {
                        let spans = loaded_spills
                            .remove(&file.path)
                            .ok_or_else(|| Error::new(libc::EIO, "missing preloaded spill file"))?;
                        // Never expand a sparse span beyond what the frozen
                        // metadata charged, even after a damaged spill read.
                        if !spans.spans.iter().map(|(&off, data)| (off, data.len()))
                            .eq(spans_meta.iter().copied())
                        {
                            return Err(Error::new(libc::EIO, "stage spill span mismatch"));
                        }
                        spans
                    }
                };
                if spans.is_empty() {
                    resolved_chunks.insert((ino, cidx));
                    continue;
                }
                pending.push(PendingChunk {
                    ino,
                    chunk_index: cidx,
                    pages: dc.pages.as_deref(),
                    full_chunk: spans.is_full_chunk(),
                    base_truncated_at: dc.base_truncated_at,
                    spans,
                    inode_max_size: di.max_size,
                    exact_size: di.exact_size,
                    mtime_mode: di.mtime_mode,
                    mtime_ns: di.mtime_ns,
                    mount_id: di.mount_id,
                    truncate_epoch: snap_tep,
                });
            }
        }
        if pending.is_empty() {
            return Ok(FlushBatchResult::complete());
        }

        // Step 2: Partial-chunk RMW — fetch committed base chunks only for chunks that did NOT
        // overwrite [0..CHUNK) and were NOT truncated to 0 (or marked fresh-inode) at this chunk.
        let mut rmw_indices: Vec<usize> = Vec::new();
        let mut rmw_plan_reqs: Vec<DirectReadPlanItem> = Vec::new();
        for (idx, p) in pending.iter().enumerate() {
            if !p.full_chunk && p.base_truncated_at != Some(0) {
                rmw_indices.push(idx);
                rmw_plan_reqs.push(DirectReadPlanItem {
                    ino: p.ino,
                    offset: p.chunk_index * (CHUNK as u64),
                    size: CHUNK,
                });
            }
        }

        let mut base_chunks: HashMap<usize, Vec<u8>> = HashMap::new();
        let mut skip_pending_indices: HashSet<usize> = HashSet::new();
        if !rmw_plan_reqs.is_empty() {
            let plans = self.meta.get_read_plan_batch(rmw_plan_reqs, true).await?;
            if plans.len() != rmw_indices.len() || plans.iter().any(|p| p.read_size > CHUNK) {
                return Err(Error::new(libc::EIO, "invalid RMW plan size"));
            }
            let mut needed_locs: Vec<DirectObjectLoc> = Vec::new();
            for plan in &plans {
                if plan.errno == 0 {
                    collect_plan_locs(plan, &mut needed_locs);
                }
            }
            let fetched_objs = self.resolve_objects(needed_locs).await?;
            for (&p_idx, plan) in rmw_indices.iter().zip(plans.iter()) {
                if plan.errno == libc::ENOENT {
                    // Brand-new inode racing with J_CREATE or unlinked: base is empty.
                    continue;
                }
                if plan.errno != 0 {
                    skip_pending_indices.insert(p_idx);
                    let err = Error::new(
                        plan.errno,
                        format!("RMW read-plan failed for ino {}", plan.ino),
                    );
                    if is_permanent_writeback_errno(plan.errno) {
                        permanent_errors.entry(plan.ino).or_insert(err);
                        invalidate_read_plan_inos.insert(plan.ino);
                    } else {
                        restore_uncommitted = true;
                        per_ino_retryable_errors
                            .entry(plan.ino)
                            .or_insert_with(|| err.clone());
                        if retryable_error.is_none() {
                            retryable_error = Some(err);
                        }
                    }
                    continue;
                }
                if plan.read_size == 0 || plan.extents.is_empty() {
                    continue;
                }
                let mut base = vec![0u8; plan.read_size];
                if let Err(e) = materialize_extents(
                    &plan.extents,
                    pending[p_idx].chunk_index * (CHUNK as u64),
                    &fetched_objs,
                    &mut base,
                ) {
                    skip_pending_indices.insert(p_idx);
                    restore_uncommitted = true;
                    per_ino_retryable_errors
                        .entry(pending[p_idx].ino)
                        .or_insert_with(|| e.clone());
                    if retryable_error.is_none() {
                        retryable_error = Some(e);
                    }
                    continue;
                }
                base_chunks.insert(p_idx, base);
            }
        }

        // Finalize chunk byte buffers ZERO-COPY wherever the frozen span already represents
        // the complete chunk payload (100% of full 1 MiB chunks AND 100% of fresh small files).
        struct FinalChunk {
            written_pages: Option<[u64; 4]>,
            punched_pages: Option<[u64; 4]>,
            ino: u64,
            chunk_index: u64,
            inode_max_size: u64,
            exact_size: bool,
            mtime_mode: DirectMtimeMode,
            mtime_ns: u64,
            mount_id: u64,
            truncate_epoch: u64,
        }
        // P0-05 pre-upload filter: drop any items whose inode was discarded or truncated during RMW.
        let invalidated_pre_upload = self.invalidated_inodes_in_batch(batch);
        let mut finalized_arc: Vec<(FinalChunk, Arc<Vec<u8>>)> =
            Vec::with_capacity(pending.len());
        for (idx, p) in pending.into_iter().enumerate() {
            if invalidated_pre_upload.contains(&p.ino) {
                resolved_chunks.insert((p.ino, p.chunk_index));
                continue;
            }
            if permanent_errors.contains_key(&p.ino) {
                resolved_chunks.insert((p.ino, p.chunk_index));
                continue;
            }
            if skip_pending_indices.contains(&idx) {
                continue;
            }
            let bytes_arc: Arc<Vec<u8>> = if p.full_chunk {
                p.spans
                    .single_zero_span()
                    .expect("full chunk single span at 0")
            } else {
                let mut base = base_chunks.remove(&idx).unwrap_or_default();
                if let Some(trunc_lim) = p.base_truncated_at {
                    base.truncate(trunc_lim);
                }
                if base.is_empty() {
                    if let Some(zero_span) = p.spans.single_zero_span() {
                        zero_span
                    } else {
                        let final_len = p.spans.max_end();
                        let mut buf = vec![0u8; final_len];
                        for (&s, data) in &p.spans.spans {
                            buf[s..s + data.len()].copy_from_slice(data);
                        }
                        Arc::new(buf)
                    }
                } else {
                    p.spans.overlay_owned_base(base)
                }
            };
            let (written_pages, punched_pages) = match p.pages {
                Some(delta) => {
                    let mut pages = *delta;
                    pages.truncate(bytes_arc.len());
                    (Some(pages.written), (pages.punched != [0; 4]).then_some(pages.punched))
                }
                None => (p.spans.written_pages(bytes_arc.len()), None),
            };
            finalized_arc.push((
                FinalChunk {
                    written_pages,
                    punched_pages,
                    ino: p.ino,
                    chunk_index: p.chunk_index,
                    inode_max_size: p.inode_max_size,
                    exact_size: p.exact_size,
                    mtime_mode: p.mtime_mode,
                    mtime_ns: p.mtime_ns,
                    mount_id: p.mount_id,
                    truncate_epoch: p.truncate_epoch,
                },
                bytes_arc,
            ));
        }

        if finalized_arc.is_empty() {
            if !invalidate_read_plan_inos.is_empty() {
                self.meta
                    .invalidate_read_plan_batch(invalidate_read_plan_inos);
            }
            return Ok(FlushBatchResult {
                resolved_chunks,
                permanent_errors,
                per_ino_retryable_errors,
                restore_uncommitted,
                retryable_error,
                barrier_uncommitted_enoent: false,
                barrier_enoent_inos,
            });
        }

        // Helper for pre-commit failures when Step 2 already quarantined some inodes:
        // preserve `permanent_errors` so quarantined inodes are never restored.
        macro_rules! fail_pre_commit {
            ($err:expr) => {{
                let e = $err;
                if !invalidate_read_plan_inos.is_empty() {
                    self.meta
                        .invalidate_read_plan_batch(invalidate_read_plan_inos);
                }
                if permanent_errors.is_empty() && resolved_chunks.is_empty() {
                    return Err(e);
                }
                restore_uncommitted = true;
                if retryable_error.is_none() {
                    retryable_error = Some(e);
                }
                return Ok(FlushBatchResult {
                    resolved_chunks,
                    permanent_errors,
                    per_ino_retryable_errors,
                    restore_uncommitted,
                    retryable_error,
                    barrier_uncommitted_enoent: false,
                    barrier_enoent_inos,
                });
            }};
        }

        // Step 3: Parallel multi-core SHA-256 hashing + Client-Side Deduplication.
        let buffers_for_hash: Vec<Arc<Vec<u8>>> =
            finalized_arc.iter().map(|(_, b)| Arc::clone(b)).collect();
        let digests = match parallel_sha256(buffers_for_hash).await {
            Ok(d) => d,
            Err(e) => fail_pre_commit!(e),
        };

        let mut unique_payloads: HashMap<String, Arc<Vec<u8>>> =
            HashMap::with_capacity(finalized_arc.len());
        let mut unique_order: Vec<String> = Vec::with_capacity(finalized_arc.len());
        for ((_, data), digest) in finalized_arc.iter().zip(digests.iter()) {
            if unique_payloads.contains_key(digest) {
                self.metrics
                    .dedup_hit_chunks_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .dedup_hit_bytes_total
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
            } else {
                unique_payloads.insert(digest.clone(), Arc::clone(data));
                unique_order.push(digest.clone());
            }
        }

        // Check local known-durable LRU under a single mutex acquisition.
        let (local_durable_hits, unknown_digests) =
            self.cache.partition_known_durable(&unique_order);
        if !local_durable_hits.is_empty() {
            let hit_bytes: u64 = local_durable_hits
                .iter()
                .filter_map(|d| unique_payloads.get(d))
                .map(|p| p.len() as u64)
                .sum();
            self.metrics
                .dedup_hit_chunks_total
                .fetch_add(local_durable_hits.len() as u64, Ordering::Relaxed);
            self.metrics
                .dedup_hit_bytes_total
                .fetch_add(hit_bytes, Ordering::Relaxed);
        }

        // Check server durable_chunks via batched CheckDigests RPC.
        let server_durable: HashSet<String> = if unknown_digests.is_empty() {
            HashSet::new()
        } else {
            let durable = match self.meta.check_digests(unknown_digests.clone()).await {
                Ok(d) => d,
                Err(e) => fail_pre_commit!(e),
            };
            self.cache.mark_known_durable(durable.iter().cloned());
            for d in &durable {
                if let Some(p) = unique_payloads.get(d) {
                    self.metrics
                        .dedup_hit_chunks_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .dedup_hit_bytes_total
                        .fetch_add(p.len() as u64, Ordering::Relaxed);
                }
            }
            durable.into_iter().collect()
        };

        let to_upload: Vec<String> = unknown_digests
            .into_iter()
            .filter(|d| !server_durable.contains(d))
            .collect();

        // Step 4: Two-pass exact PackBufPool assembly + fused L1-striped pack SHA-256
        // using adaptive stripe pack sizing (4 MiB for 16..=128 MiB single-inode bursts,
        // 8 MiB for larger streams, always `<= self.pack_limit`).
        let effective_pack_limit = batch.adaptive_pack_limit.clamp(4096, self.pack_limit);
        let (put_objects, pack_commits, mut digest_to_loc, total_pack_members) =
            match assemble_and_hash_packs_fused(
                &self.buf_pool,
                effective_pack_limit,
                &to_upload,
                &unique_payloads,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => fail_pre_commit!(e),
            };

        // Populate Tier-1 RAM Read LRU (single lock on streaming/bulk waves) and apply
        // Tier-3 NVMe CAS write-admission filtering to eliminate ~100 GiB streaming NVMe thrash.
        // Retain `retained_payloads` (`Arc<Vec<u8>>`) until `commit_batch` (+ ESTALE/ENOENT
        // recovery) completes so Tier-1 RAM LRU eviction when `skip_disk_cas = true` can NEVER
        // drop bytes needed for ESTALE re-upload or `pending_enoent` stashing!
        if batch.skip_write_disk_cache || !self.admit_write_disk_cas(&unique_payloads) {
            self.cache.put_ram_batch(
                unique_payloads
                    .iter()
                    .map(|(d, b)| (d.clone(), Arc::clone(b))),
            );
        } else {
            for (d, b) in &unique_payloads {
                self.cache
                    .put_ram_and_try_spawn_disk(d.clone(), Arc::clone(b));
            }
        }
        let retained_payloads = unique_payloads;

        // Extract lightweight metadata commit descriptors (chunk bytes stay pinned in
        // `retained_payloads` until commit finishes).
        let mut raw_writes: Vec<TaggedWrite> = Vec::with_capacity(finalized_arc.len());
        for ((fc, data), digest) in finalized_arc.into_iter().zip(digests.into_iter()) {
            let chunk_len = data.len();
            let chunk_end = fc.chunk_index * (CHUNK as u64) + chunk_len as u64;
            let file_size = if fc.exact_size {
                fc.inode_max_size
            } else {
                fc.inode_max_size.max(chunk_end)
            };
            raw_writes.push(TaggedWrite {
                write: DirectWriteCommit {
                    written_pages: fc.written_pages,
                    punched_pages: fc.punched_pages,
                    ino: fc.ino,
                    chunk_index: fc.chunk_index,
                    chunk_len: chunk_len as u32,
                    file_size,
                    exact_size: fc.exact_size,
                    digest,
                    mtime_mode: fc.mtime_mode,
                    mtime_ns: fc.mtime_ns,
                },
                mount_id: fc.mount_id,
                truncate_epoch: fc.truncate_epoch,
            });
        }

        // P0-05 pre-upload check: skip BOS PUTs completely if every inode in `raw_writes`
        // was discarded or truncated while hashing/packing ran.
        let invalidated_step5 = self.invalidated_inodes_in_batch(batch);
        let any_live_step5 = raw_writes
            .iter()
            .any(|tw| !invalidated_step5.contains(&tw.write.ino));
        if !any_live_step5 {
            for tw in raw_writes {
                resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
            }
            drop(retained_payloads);
            if !invalidate_read_plan_inos.is_empty() {
                self.meta
                    .invalidate_read_plan_batch(invalidate_read_plan_inos);
            }
            return Ok(FlushBatchResult {
                resolved_chunks,
                permanent_errors,
                per_ino_retryable_errors,
                restore_uncommitted,
                retryable_error,
                barrier_uncommitted_enoent: false,
                barrier_enoent_inos,
            });
        }

        // Step 5: Acquire UploadLease (+ background renewal heartbeat, P0-08) + Concurrent
        // Multi-Shard BOS PUTs (guarded against leaks).
        let (lease_mount_id, _) = self.resolve_mount_and_epoch(fallback_mount_id);
        let mut lease_guard = UploadLeaseGuard::new(Arc::clone(&self.meta));
        if !put_objects.is_empty() {
            let pack_keys: Vec<String> = put_objects.iter().map(|o| o.key.clone()).collect();
            if let Err(e) = self
                .acquire_leases_for_keys(lease_mount_id, &pack_keys, &mut lease_guard)
                .await
            {
                lease_guard.release_all().await;
                fail_pre_commit!(e);
            }
            if let Err(e) = self.bos.put_packs_batch(put_objects).await {
                lease_guard.release_all().await;
                fail_pre_commit!(e);
            }
            self.metrics
                .pack_blobs_written_total
                .fetch_add(pack_commits.len() as u64, Ordering::Relaxed);
            self.metrics
                .pack_members_written_total
                .fetch_add(total_pack_members, Ordering::Relaxed);
        }

        // Step 6: Filter out any inodes discarded OR truncated while BOS PUTs were in flight
        // (`P0-05` pre-commit check, single lock).
        let invalidated_step6 = self.invalidated_inodes_in_batch(batch);
        let mut writes: Vec<TaggedWrite> = Vec::with_capacity(raw_writes.len());
        for tw in raw_writes {
            if invalidated_step6.contains(&tw.write.ino) {
                resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
            } else {
                writes.push(tw);
            }
        }

        if writes.is_empty() {
            lease_guard.release_all().await;
            drop(retained_payloads);
            if !invalidate_read_plan_inos.is_empty() {
                self.meta
                    .invalidate_read_plan_batch(invalidate_read_plan_inos);
            }
            return Ok(FlushBatchResult {
                resolved_chunks,
                permanent_errors,
                per_ino_retryable_errors,
                restore_uncommitted,
                retryable_error,
                barrier_uncommitted_enoent: false,
                barrier_enoent_inos,
            });
        }

        // Send batched commit(s) keeping packs registered before writes, grouping writes
        // strictly by `(mount_id, claim_epoch)`, and holding leases until all batches finish.
        // Per-item errors NEVER abort remaining healthy items or subsequent 512-write sub-batches!
        let mut retry_enoent_writes: Vec<TaggedWrite> = Vec::new();
        let mut stale_writes: Vec<TaggedWrite> = Vec::new();
        let mut all_committed_inos: HashSet<u64> = HashSet::new();
        let mut committed_max_chunk_end: HashMap<u64, u64> = HashMap::new();
        let mut committed_digests: Vec<String> = Vec::with_capacity(writes.len());
        let mut committed_by_ino: HashMap<u64, (u64, u64, u64, Vec<(u64, usize, DirectObjectLoc)>)> =
            HashMap::new();

        let writes_for_lease_recovery = writes.clone();
        let aligned_items: Vec<(u64, DirectWriteCommit, (u64, u64))> = writes
            .into_iter()
            .map(|tw| (tw.mount_id, tw.write, (tw.mount_id, tw.truncate_epoch)))
            .collect();
        let initial_commit_res = self
            .commit_packs_and_writes_aligned(
                pack_commits,
                aligned_items,
                lease_guard,
                |w, (item_mount_id, item_tep), res| {
                    if res.errno == 0 {
                        resolved_chunks.insert((w.ino, w.chunk_index));
                        all_committed_inos.insert(w.ino);
                        let next_chunk_off =
                            w.chunk_index.saturating_add(1).saturating_mul(CHUNK as u64);
                        let e = committed_max_chunk_end.entry(w.ino).or_insert(0);
                        *e = (*e).max(next_chunk_off);
                        committed_digests.push(w.digest.clone());
                        if w.exact_size {
                            invalidate_read_plan_inos.insert(w.ino);
                        } else if let Some(loc) = digest_to_loc.get(&w.digest) {
                            let entry =
                                committed_by_ino.entry(w.ino).or_insert((0, 0, 0, Vec::new()));
                            entry.0 = entry.0.max(res.file_size);
                            entry.1 = entry.1.max(res.generation);
                            entry.2 += 1;
                            entry
                                .3
                                .push((w.chunk_index, w.chunk_len as usize, loc.clone()));
                        } else {
                            invalidate_read_plan_inos.insert(w.ino);
                        }
                    } else if res.errno == libc::ENOENT {
                        if res.unlinked {
                            resolved_chunks.insert((w.ino, w.chunk_index));
                            invalidate_read_plan_inos.insert(w.ino);
                            self.metrics
                                .discarded_dirty_bytes_total
                                .fetch_add(w.chunk_len as u64, Ordering::Relaxed);
                        } else if self.is_batch_inode_invalidated(batch, w.ino) {
                            resolved_chunks.insert((w.ino, w.chunk_index));
                        } else {
                            retry_enoent_writes.push(TaggedWrite {
                                write: w.clone(),
                                mount_id: item_mount_id,
                                truncate_epoch: item_tep,
                            });
                        }
                    } else if res.errno == libc::ESTALE {
                        if self.is_batch_inode_invalidated(batch, w.ino) {
                            resolved_chunks.insert((w.ino, w.chunk_index));
                        } else {
                            stale_writes.push(TaggedWrite {
                                write: w.clone(),
                                mount_id: item_mount_id,
                                truncate_epoch: item_tep,
                            });
                        }
                    } else if is_permanent_writeback_errno(res.errno) {
                        resolved_chunks.insert((w.ino, w.chunk_index));
                        invalidate_read_plan_inos.insert(w.ino);
                        permanent_errors.entry(w.ino).or_insert_with(|| {
                            Error::new(
                                res.errno,
                                format!(
                                    "commit-batch permanent error for ino={} chunk={}",
                                    res.ino, res.chunk_index
                                ),
                            )
                        });
                    } else {
                        // Retryable per-item error (e.g. ENOSPC / EAGAIN / EBUSY / EIO):
                        // leave `(w.ino, w.chunk_index)` unresolved so ONLY this chunk restores,
                        // and keep processing all remaining healthy items and sub-batches!
                        restore_uncommitted = true;
                        let item_err = Error::new(
                            res.errno,
                            format!(
                                "commit-batch failed for ino={} chunk={}",
                                res.ino, res.chunk_index
                            ),
                        );
                        per_ino_retryable_errors
                            .entry(w.ino)
                            .or_insert_with(|| item_err.clone());
                        if retryable_error.is_none() {
                            retryable_error = Some(item_err);
                        }
                    }
                    Ok(())
                },
            )
            .await;

        if let Err(e) = initial_commit_res {
            // P0-08: If `commit_batch` failed with a non-fenced ESTALE (expired UploadLease
            // or server restart wiping in-memory leases), re-acquire lease & re-verify/re-upload
            // unresolved non-invalidated writes ONCE before failing!
            let is_lease_estale = e.code == libc::ESTALE
                && !e.message.contains("coherence lease epoch was fenced")
                && !e.message.contains("direct commit claim_epoch superseded");
            if is_lease_estale {
                let invalidated_rec = self.invalidated_inodes_in_batch(batch);
                let mut rec_pairs: Vec<(DirectWriteCommit, Arc<Vec<u8>>)> = Vec::new();
                let mut rec_writes: Vec<TaggedWrite> = Vec::new();
                for tw in writes_for_lease_recovery {
                    if resolved_chunks.contains(&(tw.write.ino, tw.write.chunk_index)) {
                        continue;
                    }
                    if invalidated_rec.contains(&tw.write.ino) {
                        resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                        continue;
                    }
                    if let Some(b) = retained_payloads.get(&tw.write.digest).cloned() {
                        rec_pairs.push((tw.write.clone(), b));
                        rec_writes.push(tw);
                    }
                }
                if !rec_writes.is_empty() {
                    let rec_mid = rec_writes
                        .iter()
                        .find_map(|tw| (tw.mount_id != 0).then_some(tw.mount_id))
                        .unwrap_or(fallback_mount_id);
                    match self.reupload_stale_writes(rec_mid, &rec_pairs).await {
                        Ok((rec_packs, rec_lease_guard, rec_locs)) => {
                            digest_to_loc.extend(rec_locs);
                            let aligned_rec: Vec<(u64, DirectWriteCommit, (u64, u64))> = rec_writes
                                .into_iter()
                                .map(|tw| (tw.mount_id, tw.write, (tw.mount_id, tw.truncate_epoch)))
                                .collect();
                            if let Err(re_err) = self
                                .commit_packs_and_writes_aligned(
                                    rec_packs,
                                    aligned_rec,
                                    rec_lease_guard,
                                    |w, (item_mount_id, item_tep), res| {
                                        if res.errno == 0 {
                                            resolved_chunks.insert((w.ino, w.chunk_index));
                                            all_committed_inos.insert(w.ino);
                                            let next_chunk_off = w
                                                .chunk_index
                                                .saturating_add(1)
                                                .saturating_mul(CHUNK as u64);
                                            let ce = committed_max_chunk_end.entry(w.ino).or_insert(0);
                                            *ce = (*ce).max(next_chunk_off);
                                            committed_digests.push(w.digest.clone());
                                            if w.exact_size {
                                                invalidate_read_plan_inos.insert(w.ino);
                                            } else if let Some(loc) = digest_to_loc.get(&w.digest) {
                                                let entry = committed_by_ino
                                                    .entry(w.ino)
                                                    .or_insert((0, 0, 0, Vec::new()));
                                                entry.0 = entry.0.max(res.file_size);
                                                entry.1 = entry.1.max(res.generation);
                                                entry.2 += 1;
                                                entry.3.push((
                                                    w.chunk_index,
                                                    w.chunk_len as usize,
                                                    loc.clone(),
                                                ));
                                            } else {
                                                invalidate_read_plan_inos.insert(w.ino);
                                            }
                                        } else if res.errno == libc::ENOENT {
                                            if res.unlinked
                                                || self.is_batch_inode_invalidated(batch, w.ino)
                                            {
                                                resolved_chunks.insert((w.ino, w.chunk_index));
                                                invalidate_read_plan_inos.insert(w.ino);
                                            } else {
                                                retry_enoent_writes.push(TaggedWrite {
                                                    write: w.clone(),
                                                    mount_id: item_mount_id,
                                                    truncate_epoch: item_tep,
                                                });
                                            }
                                        } else if is_permanent_writeback_errno(res.errno) {
                                            resolved_chunks.insert((w.ino, w.chunk_index));
                                            invalidate_read_plan_inos.insert(w.ino);
                                            permanent_errors.entry(w.ino).or_insert_with(|| {
                                                Error::new(
                                                    res.errno,
                                                    format!(
                                                        "commit-batch lease-recovery permanent error for ino={} chunk={}",
                                                        res.ino, res.chunk_index
                                                    ),
                                                )
                                            });
                                        } else {
                                            restore_uncommitted = true;
                                            let item_err = Error::new(
                                                res.errno,
                                                format!(
                                                    "commit-batch lease-recovery failed for ino={} chunk={}",
                                                    res.ino, res.chunk_index
                                                ),
                                            );
                                            per_ino_retryable_errors
                                                .entry(w.ino)
                                                .or_insert_with(|| item_err.clone());
                                            if retryable_error.is_none() {
                                                retryable_error = Some(item_err);
                                            }
                                        }
                                        Ok(())
                                    },
                                )
                                .await
                            {
                                restore_uncommitted = true;
                                if retryable_error.is_none() {
                                    retryable_error = Some(re_err);
                                }
                            }
                        }
                        Err(re_err) => {
                            restore_uncommitted = true;
                            if retryable_error.is_none() {
                                retryable_error = Some(re_err);
                            }
                        }
                    }
                } else {
                    restore_uncommitted = true;
                    if retryable_error.is_none() {
                        retryable_error = Some(e);
                    }
                }
            } else {
                // Whole sub-batch RPC failure: earlier sub-batches already recorded in
                // `resolved_chunks` and `all_committed_inos` will NOT be restored or replayed!
                restore_uncommitted = true;
                if retryable_error.is_none() {
                    retryable_error = Some(e);
                }
            }
        }
        if !committed_digests.is_empty() {
            self.cache.mark_known_durable(committed_digests);
        }

        // Self-healing re-upload for any ESTALE writes (swept by server data-gc).
        if !stale_writes.is_empty() {
            let mut stale_pairs: Vec<(DirectWriteCommit, Arc<Vec<u8>>)> =
                Vec::with_capacity(stale_writes.len());
            let mut usable_stale: Vec<TaggedWrite> = Vec::with_capacity(stale_writes.len());
            for tw in stale_writes {
                let bytes = match retained_payloads.get(&tw.write.digest).cloned() {
                    Some(b) => Some(b),
                    None => self.cache.get(&tw.write.digest).await,
                };
                match bytes {
                    Some(b) => {
                        stale_pairs.push((tw.write.clone(), b));
                        usable_stale.push(tw);
                    }
                    None => {
                        self.cache.evict_known_durable([tw.write.digest.as_str()]);
                        restore_uncommitted = true;
                        if retryable_error.is_none() {
                            retryable_error = Some(Error::new(
                                libc::ESTALE,
                                format!(
                                    "stale digest {} missing from local cache; retrying batch",
                                    tw.write.digest
                                ),
                            ));
                        }
                    }
                }
            }
            if !usable_stale.is_empty() {
                let stale_fallback_mid = usable_stale
                    .iter()
                    .find_map(|tw| (tw.mount_id != 0).then_some(tw.mount_id))
                    .unwrap_or(fallback_mount_id);
                match self
                    .reupload_stale_writes(stale_fallback_mid, &stale_pairs)
                    .await
                {
                    Ok((stale_packs, stale_lease_guard, stale_locs)) => {
                        digest_to_loc.extend(stale_locs);
                        let aligned_stale: Vec<(u64, DirectWriteCommit, (u64, u64))> = usable_stale
                            .into_iter()
                            .map(|tw| (tw.mount_id, tw.write, (tw.mount_id, tw.truncate_epoch)))
                            .collect();
                        if let Err(e) = self
                            .commit_packs_and_writes_aligned(
                                stale_packs,
                                aligned_stale,
                                stale_lease_guard,
                                |w, (item_mount_id, item_tep), res| {
                                    if res.errno == 0 {
                                        resolved_chunks.insert((w.ino, w.chunk_index));
                                        all_committed_inos.insert(w.ino);
                                        let next_chunk_off = w
                                            .chunk_index
                                            .saturating_add(1)
                                            .saturating_mul(CHUNK as u64);
                                        let e = committed_max_chunk_end.entry(w.ino).or_insert(0);
                                        *e = (*e).max(next_chunk_off);
                                        self.cache.mark_known_durable([w.digest.clone()]);
                                        if w.exact_size {
                                            invalidate_read_plan_inos.insert(w.ino);
                                        } else if let Some(loc) = digest_to_loc.get(&w.digest) {
                                            let entry = committed_by_ino
                                                .entry(w.ino)
                                                .or_insert((0, 0, 0, Vec::new()));
                                            entry.0 = entry.0.max(res.file_size);
                                            entry.1 = entry.1.max(res.generation);
                                            entry.2 += 1;
                                            entry.3.push((
                                                w.chunk_index,
                                                w.chunk_len as usize,
                                                loc.clone(),
                                            ));
                                        } else {
                                            invalidate_read_plan_inos.insert(w.ino);
                                        }
                                    } else if res.errno == libc::ENOENT {
                                        if res.unlinked {
                                            resolved_chunks.insert((w.ino, w.chunk_index));
                                            invalidate_read_plan_inos.insert(w.ino);
                                            self.metrics
                                                .discarded_dirty_bytes_total
                                                .fetch_add(w.chunk_len as u64, Ordering::Relaxed);
                                        } else if self.is_batch_inode_invalidated(batch, w.ino) {
                                            resolved_chunks.insert((w.ino, w.chunk_index));
                                        } else {
                                            retry_enoent_writes.push(TaggedWrite {
                                                write: w.clone(),
                                                mount_id: item_mount_id,
                                                truncate_epoch: item_tep,
                                            });
                                        }
                                    } else if is_permanent_writeback_errno(res.errno) {
                                        resolved_chunks.insert((w.ino, w.chunk_index));
                                        invalidate_read_plan_inos.insert(w.ino);
                                        permanent_errors.entry(w.ino).or_insert_with(|| {
                                            Error::new(
                                                res.errno,
                                                format!(
                                                    "commit-batch stale re-upload permanent error for ino={} chunk={}",
                                                    res.ino, res.chunk_index
                                                ),
                                            )
                                        });
                                    } else {
                                        restore_uncommitted = true;
                                        let item_err = Error::new(
                                            res.errno,
                                            format!(
                                                "commit-batch stale re-upload failed for ino={} chunk={}",
                                                res.ino, res.chunk_index
                                            ),
                                        );
                                        per_ino_retryable_errors
                                            .entry(w.ino)
                                            .or_insert_with(|| item_err.clone());
                                        if retryable_error.is_none() {
                                            retryable_error = Some(item_err);
                                        }
                                    }
                                    Ok(())
                                },
                            )
                            .await
                        {
                            restore_uncommitted = true;
                            if retryable_error.is_none() {
                                retryable_error = Some(e);
                            }
                        }
                    }
                    Err(e) => {
                        restore_uncommitted = true;
                        if retryable_error.is_none() {
                            retryable_error = Some(e);
                        }
                    }
                }
            }
        }

        // ENOENT handling:
        // - Background flushes (`!is_barrier`): NEVER block the flusher in a sleep loop;
        //   enqueue directly into `st.pending_enoent` with exponential backoff armed.
        // - Barrier flushes (`is_barrier`): retry bounded (chunked by `DIRECT_MAX_COMMIT_WRITES`
        //   and grouped by `(mount_id, claim_epoch)`), self-healing `ESTALE` once via BOS
        //   re-upload; if still uncommitted after retries, stash into `st.pending_enoent` (so
        //   read-your-writes is never lost) AND surface `ENOENT`.
        let mut barrier_uncommitted_enoent = false;
        if !retry_enoent_writes.is_empty() {
            let mut remaining = retry_enoent_writes;
            if is_barrier {
                let mut healed_stale_keys: HashSet<(u64, u64)> = HashSet::new();
                'barrier_enoent: for _ in 0..BARRIER_ENOENT_RETRIES {
                    let mut live_rem = Vec::with_capacity(remaining.len());
                    for tw in remaining {
                        if self.is_batch_inode_invalidated(batch, tw.write.ino) {
                            resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                        } else {
                            live_rem.push(tw);
                        }
                    }
                    remaining = live_rem;
                    if remaining.is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(BARRIER_ENOENT_DELAY_MS)).await;

                    let mut next_remaining: Vec<TaggedWrite> = Vec::new();
                    let mut barrier_stale: Vec<TaggedWrite> = Vec::new();
                    let mut by_mount_epoch: BTreeMap<(u64, u64), Vec<TaggedWrite>> =
                        BTreeMap::new();
                    for tw in remaining {
                        let key = self.resolve_mount_and_epoch(tw.mount_id);
                        by_mount_epoch.entry(key).or_default().push(tw);
                    }
                    let mut rpc_failed = false;
                    for ((eff_mount_id, claim_epoch), group) in by_mount_epoch {
                        for chunk in group.chunks(DIRECT_MAX_COMMIT_WRITES) {
                            let mut req = DirectCommitBatchRequest {
                                mount_id: eff_mount_id,
                                claim_epoch,
                                lease_id: None,
                                packs: Vec::new(),
                                standalone_digests: Vec::new(),
                                writes: chunk.iter().map(|tw| tw.write.clone()).collect(),
                            };
                            self.metrics
                                .enoent_commit_retries_total
                                .fetch_add(req.writes.len() as u64, Ordering::Relaxed);
                            let reply = match self.commit_batch_with_epoch_retry(&mut req).await {
                                Ok(r) => r,
                                Err(e) => {
                                    restore_uncommitted = true;
                                    if retryable_error.is_none() {
                                        retryable_error = Some(e);
                                    }
                                    rpc_failed = true;
                                    break;
                                }
                            };
                            if reply.results.len() != chunk.len() {
                                restore_uncommitted = true;
                                if retryable_error.is_none() {
                                    retryable_error = Some(Error::new(
                                        libc::EIO,
                                        "barrier ENOENT retry reply count mismatch",
                                    ));
                                }
                                rpc_failed = true;
                                break;
                            }
                            for (tw, res) in chunk.iter().zip(reply.results.iter()) {
                                if res.errno == 0 {
                                    resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                                    all_committed_inos.insert(tw.write.ino);
                                    let next_chunk_off = tw
                                        .write
                                        .chunk_index
                                        .saturating_add(1)
                                        .saturating_mul(CHUNK as u64);
                                    let e =
                                        committed_max_chunk_end.entry(tw.write.ino).or_insert(0);
                                    *e = (*e).max(next_chunk_off);
                                    self.cache.mark_known_durable([tw.write.digest.clone()]);
                                    if tw.write.exact_size {
                                        invalidate_read_plan_inos.insert(tw.write.ino);
                                    } else if let Some(loc) = digest_to_loc.get(&tw.write.digest) {
                                        let entry = committed_by_ino
                                            .entry(tw.write.ino)
                                            .or_insert((0, 0, 0, Vec::new()));
                                        entry.0 = entry.0.max(res.file_size);
                                        entry.1 = entry.1.max(res.generation);
                                        entry.2 += 1;
                                        entry.3.push((
                                            tw.write.chunk_index,
                                            tw.write.chunk_len as usize,
                                            loc.clone(),
                                        ));
                                    } else {
                                        invalidate_read_plan_inos.insert(tw.write.ino);
                                    }
                                } else if res.errno == libc::ENOENT && res.unlinked {
                                    resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                                    invalidate_read_plan_inos.insert(tw.write.ino);
                                    self.metrics
                                        .discarded_dirty_bytes_total
                                        .fetch_add(tw.write.chunk_len as u64, Ordering::Relaxed);
                                } else if self.is_batch_inode_invalidated(batch, tw.write.ino) {
                                    resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                                } else if res.errno == libc::ENOENT {
                                    next_remaining.push(tw.clone());
                                } else if res.errno == libc::ESTALE {
                                    if !healed_stale_keys
                                        .insert((tw.write.ino, tw.write.chunk_index))
                                    {
                                        restore_uncommitted = true;
                                        if retryable_error.is_none() {
                                            retryable_error = Some(Error::new(
                                                libc::ESTALE,
                                                format!(
                                                    "barrier ENOENT retry persistent ESTALE for ino={} chunk={}",
                                                    tw.write.ino, tw.write.chunk_index
                                                ),
                                            ));
                                        }
                                    } else {
                                        barrier_stale.push(tw.clone());
                                    }
                                } else if is_permanent_writeback_errno(res.errno) {
                                    resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                                    invalidate_read_plan_inos.insert(tw.write.ino);
                                    permanent_errors.entry(tw.write.ino).or_insert_with(|| {
                                        Error::new(
                                            res.errno,
                                            format!(
                                                "commit-batch ENOENT retry permanent error for ino={} chunk={}",
                                                tw.write.ino, tw.write.chunk_index
                                            ),
                                        )
                                    });
                                } else {
                                    eprintln!(
                                        "dtfs-clientd ENOENT retry commit failed: ino={} chunk={} errno={}",
                                        tw.write.ino, tw.write.chunk_index, res.errno
                                    );
                                    restore_uncommitted = true;
                                    if retryable_error.is_none() {
                                        retryable_error = Some(Error::new(
                                            res.errno,
                                            format!(
                                                "commit-batch ENOENT retry failed for ino={} chunk={}",
                                                tw.write.ino, tw.write.chunk_index
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        if rpc_failed {
                            break;
                        }
                    }

                    // Self-heal any ESTALE writes observed during barrier ENOENT retries once.
                    if !barrier_stale.is_empty() && !rpc_failed {
                        let mut stale_pairs: Vec<(DirectWriteCommit, Arc<Vec<u8>>)> =
                            Vec::with_capacity(barrier_stale.len());
                        let mut usable_stale: Vec<TaggedWrite> =
                            Vec::with_capacity(barrier_stale.len());
                        for tw in barrier_stale {
                            let bytes = match retained_payloads.get(&tw.write.digest).cloned() {
                                Some(b) => Some(b),
                                None => self.cache.get(&tw.write.digest).await,
                            };
                            match bytes {
                                Some(b) => {
                                    stale_pairs.push((tw.write.clone(), b));
                                    usable_stale.push(tw);
                                }
                                None => {
                                    self.cache.evict_known_durable([tw.write.digest.as_str()]);
                                    restore_uncommitted = true;
                                    if retryable_error.is_none() {
                                        retryable_error = Some(Error::new(
                                            libc::ESTALE,
                                            format!(
                                                "barrier ENOENT stale digest {} missing from local cache",
                                                tw.write.digest
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        if !usable_stale.is_empty() {
                            let stale_mid = usable_stale
                                .iter()
                                .find_map(|tw| (tw.mount_id != 0).then_some(tw.mount_id))
                                .unwrap_or(fallback_mount_id);
                            match self
                                .reupload_stale_writes(stale_mid, &stale_pairs)
                                .await
                            {
                                Ok((stale_packs, stale_lease_guard, stale_locs)) => {
                                    digest_to_loc.extend(stale_locs);
                                    let aligned_stale: Vec<(u64, DirectWriteCommit, (u64, u64))> =
                                        usable_stale
                                            .into_iter()
                                            .map(|tw| {
                                                (tw.mount_id, tw.write, (tw.mount_id, tw.truncate_epoch))
                                            })
                                            .collect();
                                    if let Err(e) = self
                                        .commit_packs_and_writes_aligned(
                                            stale_packs,
                                            aligned_stale,
                                            stale_lease_guard,
                                            |w, (item_mount_id, item_tep), res| {
                                                if res.errno == 0 {
                                                    resolved_chunks.insert((w.ino, w.chunk_index));
                                                    all_committed_inos.insert(w.ino);
                                                    let next_chunk_off = w
                                                        .chunk_index
                                                        .saturating_add(1)
                                                        .saturating_mul(CHUNK as u64);
                                                    let e = committed_max_chunk_end
                                                        .entry(w.ino)
                                                        .or_insert(0);
                                                    *e = (*e).max(next_chunk_off);
                                                    self.cache.mark_known_durable([w.digest.clone()]);
                                                    if w.exact_size {
                                                        invalidate_read_plan_inos.insert(w.ino);
                                                    } else if let Some(loc) =
                                                        digest_to_loc.get(&w.digest)
                                                    {
                                                        let entry = committed_by_ino
                                                            .entry(w.ino)
                                                            .or_insert((0, 0, 0, Vec::new()));
                                                        entry.0 = entry.0.max(res.file_size);
                                                        entry.1 = entry.1.max(res.generation);
                                                        entry.2 += 1;
                                                        entry.3.push((
                                                            w.chunk_index,
                                                            w.chunk_len as usize,
                                                            loc.clone(),
                                                        ));
                                                    } else {
                                                        invalidate_read_plan_inos.insert(w.ino);
                                                    }
                                                } else if res.errno == libc::ENOENT && res.unlinked {
                                                    resolved_chunks.insert((w.ino, w.chunk_index));
                                                    invalidate_read_plan_inos.insert(w.ino);
                                                    self.metrics
                                                        .discarded_dirty_bytes_total
                                                        .fetch_add(
                                                            w.chunk_len as u64,
                                                            Ordering::Relaxed,
                                                        );
                                                } else if self
                                                    .is_batch_inode_invalidated(batch, w.ino)
                                                {
                                                    resolved_chunks.insert((w.ino, w.chunk_index));
                                                } else if res.errno == libc::ENOENT {
                                                    next_remaining.push(TaggedWrite {
                                                        write: w.clone(),
                                                        mount_id: item_mount_id,
                                                        truncate_epoch: item_tep,
                                                    });
                                                } else if is_permanent_writeback_errno(res.errno) {
                                                    resolved_chunks.insert((w.ino, w.chunk_index));
                                                    invalidate_read_plan_inos.insert(w.ino);
                                                    permanent_errors.entry(w.ino).or_insert_with(
                                                        || {
                                                            Error::new(
                                                                res.errno,
                                                                format!(
                                                                    "barrier ENOENT stale re-upload permanent error for ino={} chunk={}",
                                                                    res.ino, res.chunk_index
                                                                ),
                                                            )
                                                        },
                                                    );
                                                } else {
                                                    restore_uncommitted = true;
                                                    let item_err = Error::new(
                                                        res.errno,
                                                        format!(
                                                            "barrier ENOENT stale re-upload failed for ino={} chunk={}",
                                                            res.ino, res.chunk_index
                                                        ),
                                                    );
                                                    per_ino_retryable_errors
                                                        .entry(w.ino)
                                                        .or_insert_with(|| item_err.clone());
                                                    if retryable_error.is_none() {
                                                        retryable_error = Some(item_err);
                                                    }
                                                }
                                                Ok(())
                                            },
                                        )
                                        .await
                                    {
                                        restore_uncommitted = true;
                                        if retryable_error.is_none() {
                                            retryable_error = Some(e);
                                        }
                                        rpc_failed = true;
                                    }
                                }
                                Err(e) => {
                                    restore_uncommitted = true;
                                    if retryable_error.is_none() {
                                        retryable_error = Some(e);
                                    }
                                    rpc_failed = true;
                                }
                            }
                        }
                    }
                    remaining = next_remaining;
                    if rpc_failed {
                        break 'barrier_enoent;
                    }
                }
            }

            // NEVER silently drop remaining ENOENT writes that weren't discarded:
            // store them indexed in `st.pending_enoent` WITH their chunk bytes (capped by
            // `max_pending_enoent_bytes`) and initial backoff armed so:
            //   1. `read_batch` serves 100% exact read-your-writes immediately (never zeros);
            //   2. `write`/`truncate`/`discard` stay ordered against them;
            //   3. Background/read/barrier retries commit them with bounded backoff.
            if !remaining.is_empty() {
                let now = Instant::now();
                let mut prepared: Vec<(TaggedWrite, Arc<Vec<u8>>)> =
                    Vec::with_capacity(remaining.len());
                for tw in remaining {
                    if self.is_batch_inode_invalidated(batch, tw.write.ino) {
                        resolved_chunks.insert((tw.write.ino, tw.write.chunk_index));
                        continue;
                    }
                    let bytes = match retained_payloads.get(&tw.write.digest).cloned() {
                        Some(b) => Some(b),
                        None => self.cache.get(&tw.write.digest).await,
                    };
                    let Some(bytes) = bytes else {
                        restore_uncommitted = true;
                        if retryable_error.is_none() {
                            retryable_error = Some(Error::new(
                                libc::ENOENT,
                                format!(
                                    "pending ENOENT chunk {} missing from local cache; retrying batch",
                                    tw.write.digest
                                ),
                            ));
                        }
                        continue;
                    };
                    invalidate_read_plan_inos.insert(tw.write.ino);
                    prepared.push((tw, bytes));
                }
                if !prepared.is_empty() {
                    // Preload any colliding spilled dirty chunks off-mutex AND re-verify
                    // under the same lock before mutating so concurrent `Spilling -> Spilled`
                    // transitions never drop `bytes` or spin on spill-load failure.
                    let mut preloaded_spills: HashMap<PathBuf, DirtySpans> = HashMap::new();
                    let mut failed_spill_paths: HashMap<PathBuf, Error> = HashMap::new();
                    let mut dropped_files: Vec<Arc<SpillFile>> = Vec::new();
                    let mut stashed_any_live = false;
                    let max_pending_cap = self.max_pending_enoent_bytes.load(Ordering::Acquire);
                    loop {
                        let mut seen_paths = HashSet::new();
                        let missing_files: Vec<Arc<SpillFile>> = {
                            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                            let mut need_files: Vec<Arc<SpillFile>> = Vec::new();
                            for (tw, _) in &prepared {
                                if let Some(dc) = st
                                    .dirty
                                    .get(&tw.write.ino)
                                    .and_then(|di| di.chunks.get(&tw.write.chunk_index))
                                {
                                    if let Some(f) = dc.spill_file() {
                                        if seen_paths.insert(f.path.clone())
                                            && !preloaded_spills.contains_key(&f.path)
                                            && !failed_spill_paths.contains_key(&f.path)
                                        {
                                            need_files.push(f);
                                        }
                                    }
                                }
                            }
                            if !need_files.is_empty() {
                                need_files
                            } else {
                                let mut prepared_drain = Vec::new();
                                std::mem::swap(&mut prepared_drain, &mut prepared);
                                for (tw, bytes) in prepared_drain {
                                    let w = tw.write;
                                    let item_mount_id = tw.mount_id;
                                    let ino = w.ino;
                                    let cidx = w.chunk_index;
                                    resolved_chunks.insert((ino, cidx));
                                    let cur_dep = st.discard_epochs.get(&ino).copied().unwrap_or(0);
                                    let snap_dep =
                                        batch.discard_epochs.get(&ino).copied().unwrap_or(0);
                                    let cur_tep =
                                        st.truncate_epochs.get(&ino).copied().unwrap_or(0);
                                    let snap_tep =
                                        batch.truncate_epochs.get(&ino).copied().unwrap_or(0);
                                    if cur_dep != snap_dep || cur_tep != snap_tep {
                                        continue;
                                    }
                                    stashed_any_live = true;
                                    if is_barrier {
                                        barrier_enoent_inos.insert(ino);
                                    }
                                    // If a newer write already entered `st.dirty` for this exact
                                    // chunk while this wave was in flight, merge `bytes` BENEATH
                                    // the newer partial spans so newer bytes win on overlap and
                                    // older uncommitted bytes are 100% preserved.
                                    if st
                                        .dirty
                                        .get(&ino)
                                        .is_some_and(|di| di.chunks.contains_key(&cidx))
                                    {
                                        let mut ram_delta: i64 = 0;
                                        let mut spilling_delta: i64 = 0;
                                        let mut disk_delta: i64 = 0;
                                        let mut enqueue_merged = false;
                                        let mut spill_merge_err: Option<Error> = None;
                                        if let Some(di) = st.dirty.get_mut(&ino) {
                                            if let Some(dc) = di.chunks.get_mut(&cidx) {
                                                let was_full = dc.is_full_chunk();
                                                match &dc.storage {
                                                    ChunkStorage::Ram(_) => {}
                                                    ChunkStorage::Frozen(_) => {
                                                        let _ = dc.ensure_ram_mut();
                                                    }
                                                    ChunkStorage::Spilling { .. } => {
                                                        spilling_delta -=
                                                            dc.detach_spilling_into_ram() as i64;
                                                    }
                                                    ChunkStorage::Spilled {
                                                        file,
                                                        disk_bytes,
                                                        ..
                                                    } => {
                                                        if let Some(spans) =
                                                            preloaded_spills.get(&file.path).cloned()
                                                        {
                                                            let prev_disk = *disk_bytes;
                                                            dropped_files.push(Arc::clone(file));
                                                            ram_delta += spans.byte_len() as i64;
                                                            disk_delta -= prev_disk as i64;
                                                            dc.storage = ChunkStorage::Ram(spans);
                                                        } else {
                                                            // P1-09: NEVER silently drop uncommitted
                                                            // bytes on spill-reload failure -> surface EIO!
                                                            let detail = failed_spill_paths
                                                                .get(&file.path)
                                                                .map(|e| e.message.as_str())
                                                                .unwrap_or("spill reload failed");
                                                            spill_merge_err = Some(Error::new(
                                                                libc::EIO,
                                                                format!(
                                                                    "spill reload failed during ENOENT merge for ino={ino} chunk={cidx}: {detail}"
                                                                ),
                                                            ));
                                                        }
                                                    }
                                                }
                                                if !was_full {
                                                    dc.merge_older_pages(
                                                        PageDelta::from_commit(&w),
                                                        dc.base_truncated_at.unwrap_or(bytes.len()),
                                                    );
                                                }
                                                if let ChunkStorage::Ram(ref mut newer_spans) =
                                                    dc.storage
                                                {
                                                    if !newer_spans.is_full_chunk() {
                                                        let prev_ram =
                                                            newer_spans.byte_len() as i64;
                                                        let mut merged = DirtySpans::default();
                                                        let keep_len = dc
                                                            .base_truncated_at
                                                            .map_or(bytes.len(), |lim| {
                                                                bytes.len().min(lim)
                                                            });
                                                        if keep_len > 0 {
                                                            merged.insert(0, &bytes[..keep_len]);
                                                        }
                                                        for (&s, v) in &newer_spans.spans {
                                                            merged.insert(s, v);
                                                        }
                                                        let new_ram = merged.byte_len() as i64;
                                                        *newer_spans = merged;
                                                        dc.base_truncated_at = Some(0);
                                                        ram_delta += new_ram - prev_ram;
                                                    }
                                                }
                                                let now_full = dc.is_full_chunk();
                                                if now_full && !was_full {
                                                    di.full_chunks.insert(cidx);
                                                } else if !now_full && was_full {
                                                    di.full_chunks.remove(&cidx);
                                                }
                                                if !dc.in_spill_queue
                                                    && matches!(dc.storage, ChunkStorage::Ram(_))
                                                {
                                                    dc.in_spill_queue = true;
                                                    enqueue_merged = true;
                                                }
                                            }
                                            di.max_size = di.max_size.max(w.file_size);
                                        }
                                        if let Some(eio) = spill_merge_err {
                                            st.record_writeback_error(
                                                ino,
                                                eio.clone(),
                                                &self.writeback_errors_count,
                                            );
                                            per_ino_retryable_errors
                                                .entry(ino)
                                                .or_insert_with(|| eio.clone());
                                            if retryable_error.is_none() {
                                                retryable_error = Some(eio);
                                            }
                                        }
                                        if enqueue_merged {
                                            st.push_ram_spill_candidate(ino, cidx);
                                        }
                                        st.sync_dirty_full_flag(ino);
                                        st.ram_dirty_bytes =
                                            (st.ram_dirty_bytes as i64 + ram_delta).max(0) as u64;
                                        st.spilling_ram_bytes =
                                            (st.spilling_ram_bytes as i64 + spilling_delta).max(0)
                                                as u64;
                                        st.staged_disk_bytes =
                                            (st.staged_disk_bytes as i64 + disk_delta).max(0)
                                                as u64;
                                        continue;
                                    }
                                    let seq = st.next_pending_seq;
                                    st.next_pending_seq = st.next_pending_seq.wrapping_add(1);
                                    st.insert_pending_enoent(
                                        ino,
                                        cidx,
                                        PendingEnoentCommit {
                                            seq,
                                            write: w,
                                            mount_id: item_mount_id,
                                            first_seen: now,
                                            retry_attempts: 1,
                                            next_retry: now + pending_enoent_backoff(1),
                                            discard_epoch: snap_dep,
                                            truncate_epoch: snap_tep,
                                            bytes,
                                        },
                                        &self.dirty_ino_count,
                                        &self.active_inodes,
                                    );
                                }
                                // Enforce hard byte cap on `pending_enoent` (oldest-first LRU/FIFO).
                                st.evict_pending_enoent_to_cap(
                                    max_pending_cap,
                                    &self.dirty_ino_count,
                                    &self.active_inodes,
                                    &self.metrics,
                                );
                                self.metrics
                                    .dirty_bytes
                                    .store(st.total_dirty_bytes(), Ordering::Relaxed);
                                self.metrics
                                    .staged_bytes
                                    .store(st.staged_disk_bytes, Ordering::Relaxed);
                                self.metrics
                                    .pending_enoent_chunks
                                    .store(st.pending_enoent_count(), Ordering::Relaxed);
                                Vec::new()
                            }
                        };
                        if missing_files.is_empty() {
                            break;
                        }
                        preloaded_spills.retain(|path, _| seen_paths.contains(path));
                        failed_spill_paths.retain(|path, _| seen_paths.contains(path));
                        for f in missing_files {
                            let key_path = f.path.clone();
                            match load_spill_file_async(f).await {
                                Ok(spans) => {
                                    preloaded_spills.insert(key_path, spans);
                                }
                                Err(e) => {
                                    failed_spill_paths.insert(key_path, e);
                                }
                            }
                        }
                    }
                    if !dropped_files.is_empty() {
                        let _ = tokio::task::spawn_blocking(move || drop(dropped_files)).await;
                    }
                    if is_barrier && stashed_any_live {
                        barrier_uncommitted_enoent = true;
                    }
                }
            }
        }

        // Release wave-local payload references now that commit + ESTALE + ENOENT finished.
        drop(retained_payloads);

        // Record committed inodes into recent_commits BEFORE returning Ok (so before
        // `st.inflight` drops `batch`), guaranteeing zero gap for `BARRIER_PENDING_SIZE`.
        // Also detect any inode with newer `st.dirty` or `st.pending_enoent` entries so
        // `record_committed_chunks` never populates a partial/stale `file_size` into ReadPlanCache.
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for (ino, next_chunk_off) in committed_max_chunk_end {
                self.fresh_inodes
                    .advance_known_zero_from(ino, next_chunk_off);
            }
            if !all_committed_inos.is_empty() {
                st.note_recent_commits(
                    all_committed_inos,
                    &self.recent_commits_count,
                    &self.active_inodes,
                );
            }
            let batch_saw_concurrent = batch.saw_concurrent_waves.load(Ordering::Acquire);
            for &ino in committed_by_ino.keys() {
                if batch_saw_concurrent
                    || st.dirty.contains_key(&ino)
                    || st.pending_enoent.contains_key(&ino)
                    || st
                        .inflight_inos
                        .get(&ino)
                        .is_some_and(|s| s.waves > 1 || s.saw_concurrent_waves)
                {
                    invalidate_read_plan_inos.insert(ino);
                }
            }
        }

        // Invalidate any inode that had a dedup-hit commit (loc=None), exact_size truncate,
        // pending_enoent chunk, permanent error, concurrent multi-wave upload, or newer dirty write.
        for &ino in &invalidate_read_plan_inos {
            committed_by_ino.remove(&ino);
        }
        if !invalidate_read_plan_inos.is_empty() {
            self.meta
                .invalidate_read_plan_batch(invalidate_read_plan_inos);
        }

        // Update read-plan cache only for clean, completely-located committed inodes (single lock).
        if !committed_by_ino.is_empty() {
            self.meta.record_committed_chunks_batch(
                committed_by_ino
                    .into_iter()
                    .map(|(ino, (file_size, final_gen, delta, chunks))| {
                        (ino, file_size, final_gen, delta, chunks)
                    }),
            );
        }

        Ok(FlushBatchResult {
            resolved_chunks,
            permanent_errors,
            per_ino_retryable_errors,
            restore_uncommitted,
            retryable_error,
            barrier_uncommitted_enoent,
            barrier_enoent_inos,
        })
    }

    /// Direct chunk/pack upload helper for `dtfs-s3` and cross-client reuse:
    /// 1. Validates every chunk is `1..=CHUNK` bytes (empty or oversized chunks return `EINVAL`).
    /// 2. Computes SHA-256 digests in parallel (`parallel_sha256`).
    /// 3. Deduplicates intra-batch, against local `cache.is_known_durable`, and against
    ///    server `meta.check_digests`.
    /// 4. Packs unique non-durable chunks into `<= self.pack_limit` `group-packs/<pack_sha256>`
    ///    blobs and hashes packs in parallel.
    /// 5. Acquires an `UploadLease` (`meta.acquire_upload_lease`) and uploads packs via
    ///    `bos.put_packs_batch` (releasing the lease automatically if BOS upload fails).
    /// 6. Warms Tier-1 RAM and optionally Tier-3 NVMe CAS. The caller
    ///    confirms durability only after committing the uploaded packs.
    /// 7. Returns [`UploadedDirectChunks`]; caller submits `commit_batch` with `lease_id`
    ///    or calls `meta.release_upload_lease` on error.
    pub async fn upload_chunks_direct(
        self: &Arc<Self>,
        mount_id: u64,
        chunks: Vec<Vec<u8>>,
    ) -> Result<UploadedDirectChunks> {
        if chunks.is_empty() {
            return Ok(UploadedDirectChunks {
                packs: Vec::new(),
                standalone_digests: Vec::new(),
                chunk_digests: Vec::new(),
                lease_id: None,
            });
        }
        for c in &chunks {
            if c.is_empty() || c.len() > CHUNK {
                return Err(Error::new(
                    libc::EINVAL,
                    format!(
                        "direct upload chunk length {} outside valid 1..={CHUNK}",
                        c.len()
                    ),
                ));
            }
        }

        // 1. Parallel multi-core SHA-256 hashing.
        let chunk_arcs: Vec<Arc<Vec<u8>>> = chunks.into_iter().map(Arc::new).collect();
        let chunk_digests = parallel_sha256(chunk_arcs.clone()).await?;

        // 2. Intra-batch deduplication.
        let mut unique_payloads: HashMap<String, Arc<Vec<u8>>> =
            HashMap::with_capacity(chunk_arcs.len());
        let mut unique_order: Vec<String> = Vec::with_capacity(chunk_arcs.len());
        for (data, digest) in chunk_arcs.into_iter().zip(chunk_digests.iter()) {
            if unique_payloads.contains_key(digest) {
                self.metrics
                    .dedup_hit_chunks_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .dedup_hit_bytes_total
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
            } else {
                unique_payloads.insert(digest.clone(), data);
                unique_order.push(digest.clone());
            }
        }

        // 3. Local known-durable LRU dedup (single lock).
        let (local_durable_hits, unknown_digests) =
            self.cache.partition_known_durable(&unique_order);
        if !local_durable_hits.is_empty() {
            let hit_bytes: u64 = local_durable_hits
                .iter()
                .filter_map(|d| unique_payloads.get(d))
                .map(|p| p.len() as u64)
                .sum();
            self.metrics
                .dedup_hit_chunks_total
                .fetch_add(local_durable_hits.len() as u64, Ordering::Relaxed);
            self.metrics
                .dedup_hit_bytes_total
                .fetch_add(hit_bytes, Ordering::Relaxed);
        }

        // 4. Batched server `CheckDigests` RPC.
        let server_durable: HashSet<String> = if unknown_digests.is_empty() {
            HashSet::new()
        } else {
            let durable = self.meta.check_digests(unknown_digests.clone()).await?;
            self.cache.mark_known_durable(durable.iter().cloned());
            for d in &durable {
                if let Some(p) = unique_payloads.get(d) {
                    self.metrics
                        .dedup_hit_chunks_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .dedup_hit_bytes_total
                        .fetch_add(p.len() as u64, Ordering::Relaxed);
                }
            }
            durable.into_iter().collect()
        };

        let to_upload: Vec<String> = unknown_digests
            .into_iter()
            .filter(|d| !server_durable.contains(d))
            .collect();

        // 5. Pack unique non-durable chunks into <= self.pack_limit `group-packs/<sha256>`
        //    blobs via zero-realloc PackBufPool + fused L1-striped SHA-256.
        let (put_objects, pack_commits, _digest_to_loc, total_pack_members) =
            assemble_and_hash_packs_fused(&self.buf_pool, self.pack_limit, &to_upload, &unique_payloads)
                .await?;

        if pack_commits.len() > DIRECT_MAX_LEASE_KEYS {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "direct upload produced {} packs exceeding single UploadLease limit {}",
                    pack_commits.len(),
                    DIRECT_MAX_LEASE_KEYS
                ),
            ));
        }

        // 6. Acquire UploadLease (+ heartbeat) + concurrent multi-shard BOS PUTs (guarded against leaks).
        let mut lease_id: Option<String> = None;
        if !put_objects.is_empty() {
            let (lease_mount_id, _) = self.resolve_mount_and_epoch(mount_id);
            let pack_keys: Vec<String> = put_objects.iter().map(|o| o.key.clone()).collect();
            let mut lease_guard = UploadLeaseGuard::new(Arc::clone(&self.meta));
            let ttl_secs = self.upload_lease_ttl_secs.load(Ordering::Relaxed).max(1);
            let lease = self
                .meta
                .acquire_upload_lease(lease_mount_id, pack_keys.clone(), ttl_secs)
                .await?;
            lease_guard.push(lease_mount_id, lease.lease_id, pack_keys, ttl_secs);
            lease_guard.start_heartbeat(self.upload_lease_renew_interval(ttl_secs));
            if let Err(e) = self.bos.put_packs_batch(put_objects).await {
                lease_guard.release_all().await;
                return Err(e);
            }
            self.metrics
                .pack_blobs_written_total
                .fetch_add(pack_commits.len() as u64, Ordering::Relaxed);
            self.metrics
                .pack_members_written_total
                .fetch_add(total_pack_members, Ordering::Relaxed);
            lease_id = lease_guard.disarm_single();
        }

        // 7. Warm Tier-1 RAM + write-admitted Tier-3 NVMe CAS.
        //    Do NOT call `mark_known_durable(to_upload)` before the metadata server
        //    commits these packs: callers must call `confirm_direct_upload_durable`
        //    (or `cache.mark_known_durable`) only AFTER their commit/publish succeeds.
        if !self.admit_write_disk_cas(&unique_payloads) {
            self.cache.put_ram_batch(unique_payloads.drain());
        } else {
            for (d, b) in unique_payloads.drain() {
                self.cache.put_ram_and_try_spawn_disk(d, b);
            }
        }

        Ok(UploadedDirectChunks {
            packs: pack_commits,
            standalone_digests: Vec::new(),
            chunk_digests,
            lease_id,
        })
    }

    /// Mark all digests uploaded by [`DataEngine::upload_chunks_direct`] as known durable
    /// in the local dedup LRU AFTER the caller's metadata commit/publish has succeeded.
    pub fn confirm_direct_upload_durable(&self, uploaded: &UploadedDirectChunks) {
        let pack_members = uploaded
            .packs
            .iter()
            .flat_map(|p| p.members.iter().map(|m| m.id.clone()));
        let standalone = uploaded.standalone_digests.iter().cloned();
        self.cache
            .mark_known_durable(pack_members.chain(standalone));
    }

    /// Unified high-speed read path for single `READ` and batched `READ_BATCH`:
    /// 1. Snapshot local RAM/inflight write overlay (instant read-your-writes).
    /// 2. Track per-inode sequential read streaks (bounded 4,096-inode LRU).
    /// 3. Batch `GetReadPlanBatch` (with TTL cache) for non-covered reads.
    /// 4. Resolve chunks through Tier-1 RAM Read LRU -> Tier-3 NVMe CAS -> BOS
    ///    (sparse Range GET for small random reads `<= 64 KiB`, whole-pack cache otherwise).
    /// 5. Materialize base + legacy overlays + local dirty overlay (spills reloaded via `spawn_blocking`).
    /// 6. Spawn bounded non-blocking sequential multi-pack lookahead prefetch (next 4 chunks).
    pub async fn read_batch(&self, reqs: &[ReadRequest]) -> Vec<Result<Vec<u8>>> {
        self.read_batch_inner(reqs, None).await
    }

    /// Generation-verified variant of [`DataEngine::read_batch`].
    ///
    /// When `min_generation == Some(min_gen)`, any cached `ReadPlan` entry with
    /// `entry.generation < min_gen` (or unconditionally when `min_gen == u64::MAX`) is
    /// refreshed from `dtfs-server` while preserving all content-addressed Tier-1 RAM
    /// and Tier-3 NVMe CAS chunk hits.
    pub async fn read_batch_verified(
        self: &Arc<Self>,
        reqs: &[ReadRequest],
        min_generation: Option<u64>,
    ) -> Vec<Result<Vec<u8>>> {
        self.read_batch_inner(reqs, min_generation).await
    }

    /// Synchronous Tier-1 RAM fast-path read with ZERO RPCs, ZERO NVMe I/O, ZERO BOS I/O,
    /// and ZERO Tokio task spawning.
    ///
    /// Returns `Some(bytes)` when:
    /// - `ino` is NOT dirty/inflight/pending_enoent (checked via 64-sharded `active_inodes`),
    /// - `MetaClient`'s `ReadPlanCache` has a non-expired cached plan covering `[offset, offset+len)`
    ///   (or proving EOF), and
    /// - EVERY chunk/overlay object referenced by that plan is already resident in `CacheManager`'s
    ///   Tier-1 RAM LRU.
    ///
    /// Returns `None` on any dirty inode, read-plan cache miss/gap/expiry, or RAM chunk miss so
    /// the caller falls back cleanly to the normal async `read_batch` / `read_batch_verified` path.
    pub fn try_read_from_ram_sync(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.try_read_from_ram_sync_verified(ino, offset, len, None)
    }

    /// Generation-verified variant of [`DataEngine::try_read_from_ram_sync`].
    ///
    /// When `min_generation == Some(min_gen)`, a cached `ReadPlan` entry with
    /// `entry.generation < min_gen` (or any entry when `min_gen == u64::MAX`) is treated as a
    /// miss and returns `None` so the caller falls back to a verified server refresh.
    pub fn try_read_from_ram_sync_verified(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        min_generation: Option<u64>,
    ) -> Option<Vec<u8>> {
        if ino == 0 || self.has_dirty_inode(ino) || self.qos.has_read_limits() {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        let plan = self
            .meta
            .lookup_read_plan_cached_sync(ino, offset, len, min_generation)?;
        if plan.errno != 0 {
            return None;
        }
        if offset >= plan.file_size {
            if self.has_dirty_inode(ino) {
                return None;
            }
            return Some(Vec::new());
        }
        let out_len = len.min((plan.file_size - offset) as usize);
        if out_len == 0 {
            return Some(Vec::new());
        }

        // Fast path: single clean base chunk (no legacy overlays) covering the entire read.
        // Zero HashMap allocation; single `get_ram_sync` + single slice copy.
        let out = if plan.extents.len() == 1
            && plan.extents[0].overlay.is_none()
            && plan.extents[0].overlay_pages.is_empty()
        {
            let ext = &plan.extents[0];
            let chunk_base = ext.chunk_index.checked_mul(CHUNK as u64)?;
            let ext_chunk_start = ext.inside_offset.min(CHUNK);
            let ext_chunk_end = ext_chunk_start.saturating_add(ext.len).min(CHUNK);
            let ext_file_start = chunk_base.saturating_add(ext_chunk_start as u64);
            let ext_file_end = chunk_base.saturating_add(ext_chunk_end as u64);
            let read_end = offset.saturating_add(out_len as u64);
            if ext_file_start == offset && ext_file_end == read_end {
                let valid_limit = ext.extent_size.min(CHUNK);
                let chunk_slice_start = (offset - chunk_base) as usize;
                let valid_n = valid_limit.saturating_sub(chunk_slice_start).min(out_len);
                let mut buf = vec![0u8; out_len];
                if valid_n > 0 {
                    if let Some(base_loc) = &ext.base {
                        let base_bytes = self.cache.get_ram_sync(loc_digest(base_loc))?;
                        self.metrics
                            .ram_cache_hits_total
                            .fetch_add(1, Ordering::Relaxed);
                        let base_valid = &base_bytes[..base_bytes.len().min(valid_limit)];
                        if let Some(avail) = base_valid.get(chunk_slice_start..) {
                            let copy_n = valid_n.min(avail.len());
                            buf[..copy_n].copy_from_slice(&avail[..copy_n]);
                        }
                    }
                }
                buf
            } else {
                self.materialize_plan_from_ram_sync(&plan, offset, out_len)?
            }
        } else {
            self.materialize_plan_from_ram_sync(&plan, offset, out_len)?
        };

        // Re-check dirty status after assembly so a concurrent write cannot be masked by
        // stale committed RAM bytes.
        if self.has_dirty_inode(ino) {
            return None;
        }
        self.metrics
            .read_bytes_total
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Some(out)
    }

    fn materialize_plan_from_ram_sync(
        &self,
        plan: &DirectReadPlan,
        offset: u64,
        out_len: usize,
    ) -> Option<Vec<u8>> {
        let mut digests: Vec<&str> = Vec::with_capacity(plan.extents.len());
        for ext in &plan.extents {
            if let Some(loc) = &ext.base {
                digests.push(loc_digest(loc));
            }
            if let Some(loc) = &ext.overlay {
                digests.push(loc_digest(loc));
            }
            for pg in &ext.overlay_pages {
                digests.push(loc_digest(&pg.loc));
            }
        }
        let objs = self.cache.get_ram_batch_sync(digests)?;
        let mut out = vec![0u8; out_len];
        materialize_extents(&plan.extents, offset, &objs, &mut out).ok()?;
        Some(out)
    }

    async fn read_batch_inner(
        &self,
        reqs: &[ReadRequest],
        min_generation: Option<u64>,
    ) -> Vec<Result<Vec<u8>>> {
        if reqs.is_empty() {
            return Vec::new();
        }
        let total_req_bytes: u64 = reqs.iter().map(|r| r.size as u64).sum();
        if self.qos.has_read_limits() {
            match self.qos.charge_read(total_req_bytes).await {
                Ok(waited_ns) => {
                    if waited_ns > 0 {
                        self.metrics
                            .qos_throttled_ns_total
                            .fetch_add(waited_ns, Ordering::Relaxed);
                    }
                }
                Err(e) => return (0..reqs.len()).map(|_| Err(e.clone())).collect(),
            }
        }
        let bp_timeout = Duration::from_millis(self.cfg.dirty_backpressure_timeout_ms.max(1));
        let _inflight_permit = match self
            .inflight_data_budget
            .acquire(total_req_bytes, bp_timeout)
            .await
        {
            Ok(p) => p,
            Err(e) => return (0..reqs.len()).map(|_| Err(e.clone())).collect(),
        };
        // Retry any backoff-eligible `pending_enoent` entries for requested inodes before
        // reading so metadata converges once `dtfs.ko` J_CREATE lands without hammering
        // `dtfs-server` on every hot read.
        if self.dirty_ino_count.load(Ordering::Acquire) > 0
            && reqs.iter().any(|r| self.active_inodes.is_dirty(r.ino))
        {
            let pending_inos: Vec<u64> = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.pending_enoent.is_empty() {
                    Vec::new()
                } else {
                    let now = Instant::now();
                    let mut seen = HashSet::new();
                    reqs.iter()
                        .filter_map(|r| {
                            if !seen.insert(r.ino) {
                                return None;
                            }
                            let ready = st
                                .pending_enoent
                                .get(&r.ino)
                                .is_some_and(|pmap| pmap.values().any(|item| now >= item.next_retry));
                            ready.then_some(r.ino)
                        })
                        .collect()
                }
            };
            if !pending_inos.is_empty() {
                let _ = self
                    .retry_pending_enoent_commits(0, Some(&pending_inos), false)
                    .await;
            }
        }

        let (overlays, any_pending_enoent) = self.snapshot_overlays(reqs);
        let bypass_plan_cache = any_pending_enoent || overlays.iter().any(Option::is_some);

        // Track sequential read streaks per inode.
        let mut seq_streaks: Vec<u32> = Vec::with_capacity(reqs.len());
        {
            let mut tracker = self.seq_tracker.lock().unwrap_or_else(|e| e.into_inner());
            for req in reqs {
                if req.size == 0 {
                    seq_streaks.push(0);
                    continue;
                }
                let start_chunk = req.offset / (CHUNK as u64);
                let end_off = req.offset.saturating_add(req.size as u64);
                let end_chunk = (end_off - 1) / (CHUNK as u64);
                seq_streaks.push(tracker.record(req.ino, start_chunk, end_chunk));
            }
        }

        // Small non-sequential single random read (`len <= 64 KiB`): prefer sparse Range GET
        // on pack cache miss instead of fetching a 16 MiB pack blob.
        let prefer_range_get =
            reqs.len() == 1 && reqs[0].size <= SPARSE_RANGE_READ_THRESHOLD && seq_streaks[0] == 0;

        // Identify items that need committed read plans from dtfs-server.
        let mut plan_indices: Vec<usize> = Vec::new();
        let mut plan_items: Vec<DirectReadPlanItem> = Vec::new();
        for (idx, (req, ov)) in reqs.iter().zip(overlays.iter()).enumerate() {
            if req.size == 0 {
                continue;
            }
            let covered = ov
                .as_ref()
                .is_some_and(|o| o.fully_covers(req.offset, req.size));
            if !covered {
                plan_indices.push(idx);
                plan_items.push(DirectReadPlanItem {
                    ino: req.ino,
                    offset: req.offset,
                    size: req.size,
                });
            }
        }

        let mut plans_by_idx: Vec<Option<DirectReadPlan>> = vec![None; reqs.len()];
        let mut plan_errs_by_idx: Vec<Option<Error>> = vec![None; reqs.len()];
        if !plan_items.is_empty() {
            // Never cache pre-commit server read plans in ReadPlanCache while ANY
            // requested inode has a local overlay (`dirty`, `inflight`, or `pending_enoent`).
            match self
                .meta
                .get_read_plan_batch_min_gen(plan_items, bypass_plan_cache, min_generation)
                .await
            {
                Ok(plans) => {
                    for (orig_idx, plan) in plan_indices.into_iter().zip(plans.into_iter()) {
                        plans_by_idx[orig_idx] = Some(plan);
                    }
                }
                Err(e) => {
                    // Fail ONLY the items that actually needed a server read plan; items
                    // already 100% locally covered in `write_buf` (or zero-length reads)
                    // MUST NOT be poisoned by another item's server error.
                    for orig_idx in plan_indices {
                        plan_errs_by_idx[orig_idx] = Some(e.clone());
                    }
                }
            }
        }

        // Collect all unique BOS object locations required across the entire batch.
        let mut needed_locs: Vec<DirectObjectLoc> = Vec::new();
        for plan in plans_by_idx.iter().flatten() {
            if plan.errno == 0 {
                collect_plan_locs(plan, &mut needed_locs);
            }
        }

        let fetched_objs = match self
            .resolve_objects_with_hint(needed_locs, prefer_range_get)
            .await
        {
            Ok(m) => m,
            Err(e) => {
                // If batch fetch failed (e.g. one missing/corrupt chunk), resolve per item so
                // independent batch items don't poison each other!
                let mut per_item = Vec::with_capacity(reqs.len());
                for idx in 0..reqs.len() {
                    if let Some(err) = plan_errs_by_idx[idx].take() {
                        per_item.push(Err(err));
                        continue;
                    }
                    let item_res = self
                        .materialize_single_item(
                            reqs[idx],
                            overlays[idx].as_ref(),
                            plans_by_idx[idx].as_ref(),
                            None,
                            prefer_range_get,
                        )
                        .await;
                    if let Ok(ref data) = item_res {
                        self.metrics
                            .read_bytes_total
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                    }
                    per_item.push(item_res);
                }
                let _ = e;
                return per_item;
            }
        };

        let mut out = Vec::with_capacity(reqs.len());
        for idx in 0..reqs.len() {
            if let Some(err) = plan_errs_by_idx[idx].take() {
                out.push(Err(err));
                continue;
            }
            let item_res = self
                .materialize_single_item(
                    reqs[idx],
                    overlays[idx].as_ref(),
                    plans_by_idx[idx].as_ref(),
                    Some(&fetched_objs),
                    prefer_range_get,
                )
                .await;
            if let Ok(ref data) = item_res {
                self.metrics
                    .read_bytes_total
                    .fetch_add(data.len() as u64, Ordering::Relaxed);
            }
            out.push(item_res);
        }

        // Trigger bounded non-blocking adaptive sequential lookahead prefetch
        // (16 -> 32 -> 64 chunks by `seq_streak`, 1 contiguous range `DirectReadPlanItem`,
        // skipping Tier-3 NVMe CAS writes when `seq_streak >= 16` to avoid NVMe thrash on
        // multi-GiB sequential scans).
        if !bypass_plan_cache {
            for (idx, req) in reqs.iter().enumerate() {
                let streak = seq_streaks[idx];
                if streak < 1 || req.size == 0 {
                    continue;
                }
                if let Some(plan) = &plans_by_idx[idx] {
                    if plan.errno == 0 && plan.file_size > 0 {
                        let end_off =
                            req.offset.saturating_add(req.size as u64).min(plan.file_size);
                        if end_off > req.offset {
                            let last_chunk = (end_off - 1) / (CHUNK as u64);
                            let max_chunk = (plan.file_size - 1) / (CHUNK as u64);
                            if last_chunk < max_chunk {
                                let lookahead_chunks = if streak >= PREFETCH_SKIP_DISK_CAS_STREAK {
                                    PREFETCH_LOOKAHEAD_MAX_CHUNKS
                                } else if streak >= 4 {
                                    PREFETCH_LOOKAHEAD_MID_CHUNKS
                                } else {
                                    PREFETCH_LOOKAHEAD_CHUNKS
                                };
                                let skip_disk_cas = streak >= PREFETCH_SKIP_DISK_CAS_STREAK;
                                let first_pf = last_chunk + 1;
                                let last_pf = (last_chunk + lookahead_chunks).min(max_chunk);
                                let pf_min_gen = (plan.generation > 0 && plan.generation < u64::MAX)
                                    .then_some(plan.generation);
                                self.maybe_spawn_prefetch(
                                    req.ino,
                                    first_pf,
                                    last_pf,
                                    pf_min_gen,
                                    skip_disk_cas,
                                );
                            }
                        }
                    }
                }
            }
        }

        out
    }

    fn maybe_spawn_prefetch(
        &self,
        ino: u64,
        first_chunk: u64,
        last_chunk: u64,
        min_generation: Option<u64>,
        skip_disk_cas: bool,
    ) {
        let mut target_chunks: Vec<u64> = Vec::new();
        {
            let mut inflight = self
                .prefetch_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for c in first_chunk..=last_chunk {
                if inflight.insert((ino, c)) {
                    target_chunks.push(c);
                }
            }
        }
        if target_chunks.is_empty() {
            return;
        }
        let keys: Vec<(u64, u64)> = target_chunks.iter().map(|&c| (ino, c)).collect();
        let Ok(permit) = self.prefetch_sem.clone().try_acquire_owned() else {
            let mut inflight = self
                .prefetch_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for k in &keys {
                inflight.remove(k);
            }
            return;
        };
        let meta = Arc::clone(&self.meta);
        let bos = Arc::clone(&self.bos);
        let cache = Arc::clone(&self.cache);
        let metrics = Arc::clone(&self.metrics);
        let inflight_set = Arc::clone(&self.prefetch_inflight);
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = PrefetchInflightGuard {
                inflight: inflight_set,
                keys,
            };
            // Coalesce contiguous chunk indices into single contiguous range `DirectReadPlanItem`s
            // (<= 64 chunks = 64 MiB per item, matching server `DIRECT_MAX_READ_PLAN_BYTES`).
            let mut items: Vec<DirectReadPlanItem> = Vec::new();
            let mut i = 0usize;
            while i < target_chunks.len() {
                let run_start = target_chunks[i];
                let mut run_end = run_start;
                i += 1;
                while i < target_chunks.len()
                    && target_chunks[i] == run_end + 1
                    && (run_end - run_start + 1) < PREFETCH_LOOKAHEAD_MAX_CHUNKS
                {
                    run_end = target_chunks[i];
                    i += 1;
                }
                let run_chunks = (run_end - run_start + 1) as usize;
                items.push(DirectReadPlanItem {
                    ino,
                    offset: run_start.saturating_mul(CHUNK as u64),
                    size: run_chunks.saturating_mul(CHUNK),
                });
            }
            let Ok(plans) = meta
                .get_read_plan_batch_min_gen(items, false, min_generation)
                .await
            else {
                return;
            };
            let mut unique_locs: HashMap<String, DirectObjectLoc> = HashMap::new();
            let mut disk_warm_digests: Vec<String> = Vec::new();
            let mut raw_locs = Vec::new();
            for plan in &plans {
                if plan.errno == 0 {
                    collect_plan_locs(plan, &mut raw_locs);
                }
            }
            for loc in raw_locs {
                let d = loc_digest(&loc).to_owned();
                if cache.is_cached_in_ram(&d) {
                    continue;
                }
                if cache.is_cached_on_disk(&d) {
                    if disk_warm_digests.len() < 4 && !disk_warm_digests.contains(&d) {
                        disk_warm_digests.push(d);
                    }
                } else {
                    unique_locs.entry(d).or_insert(loc);
                }
            }
            // Warm up to 4 cold Tier-3 NVMe CAS chunks ahead into Tier-1 RAM concurrently
            // (deduplicated by CacheManager::get single-flight).
            if !disk_warm_digests.is_empty() {
                let mut warm_set = tokio::task::JoinSet::new();
                for d in disk_warm_digests {
                    let c = Arc::clone(&cache);
                    warm_set.spawn(async move {
                        let _ = c.get(&d).await;
                    });
                }
                while warm_set.join_next().await.is_some() {}
            }
            if unique_locs.is_empty() {
                return;
            }
            let missed: Vec<DirectObjectLoc> = unique_locs.into_values().collect();
            if let Ok(fetched) = bos.fetch_objects(missed).await {
                let count = fetched.len() as u64;
                if skip_disk_cas {
                    // Large cold sequential prefetch stream (`seq_streak >= 16`): keep chunks
                    // in Tier-1 RAM only so reading multi-GiB files does not thrash local NVMe.
                    cache.put_ram_batch(fetched);
                } else {
                    for (digest, bytes) in fetched {
                        cache.put_ram_and_try_spawn_disk(digest, bytes);
                    }
                }
                if count > 0 {
                    metrics
                        .read_prefetch_chunks_total
                        .fetch_add(count, Ordering::Relaxed);
                }
            }
        });
    }

    /// Open a verified immutable Tier-3 NVMe CAS backing file for Linux 6.9+ `FUSE_PASSTHROUGH`.
    ///
    /// Strictly returns `None` if:
    /// - `ino` has ANY dirty, in-flight, or `pending_enoent` bytes;
    /// - `expected_size == 0` or `expected_size > CHUNK` (single-chunk files only);
    /// - the `ReadPlan` has an error, size mismatch, sparse hole (`base == None`), or legacy
    ///   overlays (`overlay.is_some() || !overlay_pages.is_empty()`);
    /// - the digest is not currently materialized on Tier-3 NVMe CAS with exact `expected_size`.
    pub async fn try_open_passthrough_cas_fd(
        &self,
        ino: u64,
        expected_size: u64,
    ) -> Option<PassthroughCasFile> {
        if ino == 0 || expected_size == 0 || expected_size > CHUNK as u64 {
            return None;
        }
        if self.has_dirty_inode(ino) {
            return None;
        }
        let mut plans = self
            .meta
            .get_read_plan_batch(
                vec![DirectReadPlanItem {
                    ino,
                    offset: 0,
                    size: expected_size as usize,
                }],
                false,
            )
            .await
            .ok()?;
        let plan = plans.pop()?;
        if plan.errno != 0 || plan.file_size != expected_size || plan.extents.len() != 1 {
            return None;
        }
        let ext = &plan.extents[0];
        if ext.chunk_index != 0
            || ext.inside_offset != 0
            || ext.extent_size != expected_size as usize
            || ext.len != expected_size as usize
            || ext.overlay.is_some()
            || !ext.overlay_pages.is_empty()
        {
            return None;
        }
        let base = ext.base.as_ref()?;
        if let DirectObjectLoc::Packed { pack_len, .. } = base {
            if *pack_len as u64 != expected_size {
                return None;
            }
        }
        if self.has_dirty_inode(ino) {
            return None;
        }
        let digest = loc_digest(base);
        let file = self.cache.open_cas_file_verified(digest, expected_size)?;
        if self.has_dirty_inode(ino) {
            return None;
        }
        Some(PassthroughCasFile {
            file,
            digest: digest.to_owned(),
            generation: plan.generation,
            size: expected_size,
        })
    }

    /// Compute the lowercase 64-hex SHA-256 digest of a file strictly on the client
    /// with ZERO server data reads:
    /// - Empty files (`file_size == 0`): returns `EMPTY_SHA256` with 0 RPCs and 0 BOS GETs.
    /// - Files `> 2 GiB`: returns `Ok(None)` (matching `ENODATA` contract).
    /// - Clean single-chunk files (`<= 1 MiB`, no dirty buffers, no overlays, exact extent size):
    ///   returns the base chunk digest directly from `ReadPlan` (0 BOS GETs, 0 CPU hashing!).
    /// - Dirty single-chunk or multi-chunk files: streams chunks through `read_batch`
    ///   (dirty overlay -> RAM -> NVMe CAS -> Direct BOS) into a streaming `Sha256`.
    pub async fn compute_file_sha256(&self, ino: u64, file_size: u64) -> Result<Option<String>> {
        if file_size == 0 {
            return Ok(Some(EMPTY_SHA256.to_owned()));
        }
        if file_size > MAX_SHA256_FILE_SIZE {
            return Ok(None);
        }

        // Zero-BOS-GET single-chunk fast path (P1-09: bypass ReadPlanCache so remote
        // overwrites within TTL never return a stale cached digest).
        if file_size <= CHUNK as u64 && !self.has_dirty_inode(ino) {
            let mut plans = self
                .meta
                .get_read_plan_batch(
                    vec![DirectReadPlanItem {
                        ino,
                        offset: 0,
                        size: file_size as usize,
                    }],
                    true,
                )
                .await?;
            if let Some(plan) = plans.pop() {
                if plan.errno != 0 {
                    return Err(Error::new(
                        plan.errno,
                        format!("compute_file_sha256 read-plan failed for ino {ino}"),
                    ));
                }
                if plan.file_size == file_size && plan.extents.len() == 1 {
                    let ext = &plan.extents[0];
                    if ext.chunk_index == 0
                        && ext.inside_offset == 0
                        && ext.len == file_size as usize
                        && ext.extent_size == file_size as usize
                        && ext.overlay.is_none()
                        && ext.overlay_pages.is_empty()
                    {
                        if let Some(ref loc) = ext.base {
                            // A standalone `DirectObjectLoc::Chunk` does not carry physical
                            // object length in `ReadPlan` (a truncated or sparse-extended file
                            // can reference a chunk whose physical blob length != `file_size`).
                            // Only take the zero-BOS-GET fast path when the physical length is
                            // proven equal to `file_size` (`pack_len` or verified local cache).
                            let size_exact = match loc {
                                DirectObjectLoc::Packed { pack_len, .. } => {
                                    *pack_len as u64 == file_size
                                }
                                DirectObjectLoc::Chunk { digest } => {
                                    self.cache
                                        .get_ram_sync(digest)
                                        .is_some_and(|b| b.len() as u64 == file_size)
                                        || self
                                            .cache
                                            .open_cas_file_verified(digest, file_size)
                                            .is_some()
                                }
                            };
                            if size_exact && !self.has_dirty_inode(ino) {
                                return Ok(Some(loc_digest(loc).to_owned()));
                            }
                        }
                    }
                }
            }
        }

        // Streaming client-side SHA-256 over `read_batch` (4-chunk waves = 4 MiB max peak RAM).
        const SHA256_BATCH_CHUNKS: usize = 4;
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < file_size {
            let mut reqs = Vec::with_capacity(SHA256_BATCH_CHUNKS);
            let mut cursor = offset;
            for _ in 0..SHA256_BATCH_CHUNKS {
                if cursor >= file_size {
                    break;
                }
                let step = (file_size - cursor).min(CHUNK as u64) as usize;
                reqs.push(ReadRequest {
                    ino,
                    offset: cursor,
                    size: step,
                });
                cursor += step as u64;
            }
            let results = self.read_batch_inner(&reqs, Some(u64::MAX)).await;
            let mut eof = false;
            for (req, res) in reqs.iter().zip(results.into_iter()) {
                let data = res?;
                hasher.update(&data);
                if data.len() < req.size {
                    eof = true;
                    break;
                }
            }
            if eof {
                break;
            }
            offset = cursor;
        }
        Ok(Some(hex::encode(hasher.finalize())))
    }

    async fn materialize_single_item(
        &self,
        req: ReadRequest,
        overlay: Option<&InodeOverlaySnapshot>,
        plan: Option<&DirectReadPlan>,
        prefetched: Option<&HashMap<String, Arc<Vec<u8>>>>,
        prefer_range_get: bool,
    ) -> Result<Vec<u8>> {
        if req.size == 0 {
            return Ok(Vec::new());
        }

        // Determine effective file size & committed base extents.
        let (committed_size, extents) = match plan {
            Some(p) if p.errno == 0 => (p.file_size, Some(&p.extents)),
            Some(p) if p.errno == libc::ENOENT && overlay.is_some() => (0, None),
            Some(p) => {
                return Err(Error::new(
                    p.errno,
                    format!("read plan failed for ino {}", req.ino),
                ))
            }
            None => (0, None),
        };

        let effective_size = match overlay {
            Some(ov) => ov.apply_effective_size(committed_size),
            None => committed_size,
        };
        if req.offset >= effective_size {
            return Ok(Vec::new());
        }
        let out_len = req
            .size
            .min((effective_size - req.offset) as usize);
        let mut out = vec![0u8; out_len];

        // Layer 1: committed extents (respecting any local truncate limit).
        if let Some(exts) = extents {
            let local_fetched;
            let objs = match prefetched {
                Some(m) => m,
                None => {
                    let mut locs = Vec::new();
                    if let Some(p) = plan {
                        collect_plan_locs(p, &mut locs);
                    }
                    local_fetched = self
                        .resolve_objects_with_hint(locs, prefer_range_get)
                        .await?;
                    &local_fetched
                }
            };
            let trunc_limit = overlay.and_then(|ov| ov.lowest_truncate());
            let base_end = trunc_limit
                .map(|ts| ts.min(req.offset + out_len as u64))
                .unwrap_or(req.offset + out_len as u64);
            if base_end > req.offset {
                let base_len = (base_end - req.offset) as usize;
                materialize_extents(exts, req.offset, objs, &mut out[..base_len])?;
            }
        }

        // Layer 2: in-flight + active dirty overlay spans (oldest -> newest).
        // P1-09: apply each layer's `trunc_limit` (and per-chunk `base_truncated_at`) to
        // zero-clip bytes from earlier layers BEFORE overlaying that layer's newer spans!
        if let Some(ov) = overlay {
            let read_start = req.offset;
            let read_end = req.offset + out_len as u64;
            for layer in &ov.layers {
                if let Some(trunc_limit) = layer.trunc_limit {
                    if trunc_limit < read_end {
                        let zero_from = trunc_limit.saturating_sub(read_start) as usize;
                        if zero_from < out.len() {
                            out[zero_from..].fill(0);
                        }
                    }
                }
                for (&cidx, dc) in &layer.chunks {
                    let c_base = cidx * (CHUNK as u64);
                    if let Some(lim) = dc.base_truncated_at {
                        let z_start = c_base + lim as u64;
                        let z_end = c_base + CHUNK as u64;
                        let lo = read_start.max(z_start);
                        let hi = read_end.min(z_end);
                        if lo < hi {
                            let dst_lo = (lo - read_start) as usize;
                            let dst_hi = (hi - read_start) as usize;
                            out[dst_lo..dst_hi].fill(0);
                        }
                    }
                    let spans = dc.load_spans_async().await?;
                    for (&s_off, s_data) in &spans.spans {
                        let span_start = c_base + s_off as u64;
                        let span_end = span_start + s_data.len() as u64;
                        let lo = read_start.max(span_start);
                        let hi = read_end.min(span_end);
                        if lo < hi {
                            let dst_off = (lo - read_start) as usize;
                            let src_off = (lo - span_start) as usize;
                            let n = (hi - lo) as usize;
                            out[dst_off..dst_off + n]
                                .copy_from_slice(&s_data[src_off..src_off + n]);
                        }
                    }
                }
            }
        }

        Ok(out)
    }

    fn snapshot_overlays(&self, reqs: &[ReadRequest]) -> (Vec<Option<InodeOverlaySnapshot>>, bool) {
        if self.dirty_ino_count.load(Ordering::Acquire) == 0
            || !reqs
                .iter()
                .any(|r| r.size > 0 && self.active_inodes.is_dirty(r.ino))
        {
            return ((0..reqs.len()).map(|_| None).collect(), false);
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(reqs.len());
        let mut any_pending_enoent = false;
        for req in reqs {
            if req.size == 0 || !st.dirty_ino_refs.contains_key(&req.ino) {
                out.push(None);
                continue;
            }
            let start_chunk = req.offset / (CHUNK as u64);
            let end_chunk = req.offset.saturating_add(req.size as u64 - 1) / (CHUNK as u64);
            let cur_ep = st.discard_epochs.get(&req.ino).copied().unwrap_or(0);
            let mut layers = Vec::new();
            // Layer 0 (oldest uncommitted layer): chunks uploaded to BOS whose
            // metadata commit is awaiting `dtfs.ko` J_CREATE on `dtfs-server`.
            if let Some(pmap) = st.pending_enoent.get(&req.ino) {
                let mut chunks = BTreeMap::new();
                let mut max_size = 0u64;
                let mut any_live = false;
                for item in pmap.values() {
                    if item.discard_epoch != cur_ep {
                        continue;
                    }
                    any_live = true;
                    max_size = max_size.max(item.write.file_size);
                }
                if any_live {
                    any_pending_enoent = true;
                    for (&cidx, item) in pmap.range(start_chunk..=end_chunk) {
                        if item.discard_epoch != cur_ep {
                            continue;
                        }
                        chunks.insert(
                            cidx,
                            DirtyChunk {
                                storage: ChunkStorage::Frozen(Arc::new(
                                    FrozenSpans::from_single_zero(Arc::clone(&item.bytes)),
                                )),
                                pages: Some(Box::new(PageDelta::from_commit(&item.write))),
                                base_truncated_at: Some(0),
                                in_spill_queue: false,
                            },
                        );
                    }
                    layers.push(OverlayLayer {
                        chunks,
                        max_size,
                        trunc_limit: None,
                    });
                }
            }
            for batch in &st.inflight {
                if batch.discard_epochs.get(&req.ino).copied().unwrap_or(0) != cur_ep {
                    continue;
                }
                if let Some(di) = batch.inodes.get(&req.ino) {
                    let mut chunks = BTreeMap::new();
                    for (&cidx, dc) in di.chunks.range(start_chunk..=end_chunk) {
                        chunks.insert(cidx, dc.clone());
                    }
                    layers.push(OverlayLayer {
                        chunks,
                        max_size: di.max_size,
                        trunc_limit: di.truncated_to,
                    });
                }
            }
            if let Some(di) = st.dirty.get(&req.ino) {
                let mut chunks = BTreeMap::new();
                for (&cidx, dc) in di.chunks.range(start_chunk..=end_chunk) {
                    chunks.insert(cidx, dc.clone());
                }
                layers.push(OverlayLayer {
                    chunks,
                    max_size: di.max_size,
                    trunc_limit: di.truncated_to,
                });
            }
            if layers.is_empty() {
                out.push(None);
            } else {
                out.push(Some(InodeOverlaySnapshot { layers }));
            }
        }
        (out, any_pending_enoent)
    }

    /// Resolve object digests via Tier-1 RAM -> Tier-3 NVMe CAS -> BOS fetch (whole-pack cache).
    async fn resolve_objects(
        &self,
        locs: Vec<DirectObjectLoc>,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        self.resolve_objects_with_hint(locs, false).await
    }

    /// Resolve object digests via Tier-1 RAM -> Tier-3 NVMe CAS -> BOS fetch with sparse hint.
    async fn resolve_objects_with_hint(
        &self,
        locs: Vec<DirectObjectLoc>,
        prefer_range_get: bool,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        if locs.is_empty() {
            return Ok(HashMap::new());
        }
        let mut unique: HashMap<String, DirectObjectLoc> = HashMap::with_capacity(locs.len());
        for loc in locs {
            let d = loc_digest(&loc).to_owned();
            unique.entry(d).or_insert(loc);
        }

        let mut resolved: HashMap<String, Arc<Vec<u8>>> = HashMap::with_capacity(unique.len());
        let mut missed: Vec<DirectObjectLoc> = Vec::new();
        for (digest, loc) in unique {
            if let Some(bytes) = self.cache.get(&digest).await {
                resolved.insert(digest, bytes);
            } else {
                missed.push(loc);
            }
        }
        if !missed.is_empty() {
            let fetched = self
                .bos
                .fetch_objects_with_hint(&missed, prefer_range_get)
                .await?;
            for (digest, bytes) in fetched {
                self.cache
                    .put_ram_and_try_spawn_disk(digest.clone(), Arc::clone(&bytes));
                resolved.insert(digest, bytes);
            }
        }
        Ok(resolved)
    }
}

/// [`RssGovernorHooks`] implementation wiring the unified 500ms RSS governor into a
/// standalone [`DataEngine`].
pub struct DataEngineRssHooks {
    engine: Arc<DataEngine>,
}

impl DataEngineRssHooks {
    pub fn new(engine: Arc<DataEngine>) -> Arc<Self> {
        Arc::new(Self { engine })
    }
}

impl RssGovernorHooks for DataEngineRssHooks {
    fn on_sample(&self, rss_bytes: u64, limit_bytes: u64, _level: RssPressureLevel) {
        self.engine
            .metrics
            .rss_bytes
            .store(rss_bytes, Ordering::Relaxed);
        self.engine
            .metrics
            .rss_limit_bytes
            .store(limit_bytes, Ordering::Relaxed);
    }

    fn on_soft_pressure(&self, first_entry: bool) {
        self.engine.apply_rss_pressure_soft(first_entry);
    }

    fn on_hard_pressure(&self, first_entry: bool) {
        self.engine.apply_rss_pressure_hard(first_entry);
    }

    fn on_recover_normal(&self) {
        self.engine.recover_rss_normal();
    }

    fn on_release_hard_backpressure(&self) {
        self.engine.release_rss_hard_backpressure();
    }
}

fn commit_spill_transition(
    state: &Arc<Mutex<WriteState>>,
    metrics: &Arc<Metrics>,
    job: &SpillJob,
    file: Arc<SpillFile>,
    disk_len: u64,
    meta: Vec<(usize, usize)>,
) -> Option<Arc<SpillFile>> {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    let matched = st
        .dirty
        .get_mut(&job.ino)
        .and_then(|di| di.chunks.get_mut(&job.cidx))
        .is_some_and(|dc| {
            matches!(
                &dc.storage,
                ChunkStorage::Spilling { spill_id, .. } if *spill_id == job.spill_id
            )
        });
    if !matched {
        return Some(file);
    }
    if let Some(dc) = st
        .dirty
        .get_mut(&job.ino)
        .and_then(|di| di.chunks.get_mut(&job.cidx))
    {
        dc.in_spill_queue = false;
        dc.storage = ChunkStorage::Spilled {
            file,
            disk_bytes: disk_len,
            spans_meta: meta,
        };
    }
    st.ram_dirty_bytes = st.ram_dirty_bytes.saturating_sub(job.ram_bytes);
    st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(job.ram_bytes);
    st.staged_disk_bytes = st.staged_disk_bytes.saturating_add(disk_len);
    st.spill_backoff_until = None;
    metrics
        .stage_spill_bytes_total
        .fetch_add(disk_len, Ordering::Relaxed);
    metrics
        .dirty_bytes
        .store(st.total_dirty_bytes(), Ordering::Relaxed);
    metrics
        .staged_bytes
        .store(st.staged_disk_bytes, Ordering::Relaxed);
    None
}

fn revert_spilling_on_error(
    state: &Arc<Mutex<WriteState>>,
    ino: u64,
    cidx: u64,
    target_spill_id: u64,
    ram_bytes: u64,
    set_backoff: bool,
) {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    if set_backoff {
        // P1-02: arm 5s spill cooldown on ENOSPC/I/O error to eliminate spill spin storms.
        st.spill_backoff_until = Some(Instant::now() + SPILL_ERROR_COOLDOWN);
    }
    let matched = st
        .dirty
        .get_mut(&ino)
        .and_then(|di| di.chunks.get_mut(&cidx))
        .is_some_and(|dc| {
            matches!(
                &dc.storage,
                ChunkStorage::Spilling { spill_id, .. } if *spill_id == target_spill_id
            )
        });
    if matched {
        let mut re_enqueue = false;
        if let Some(dc) = st
            .dirty
            .get_mut(&ino)
            .and_then(|di| di.chunks.get_mut(&cidx))
        {
            let _ = dc.detach_spilling_into_ram();
            if !dc.in_spill_queue {
                dc.in_spill_queue = true;
                re_enqueue = true;
            }
        }
        if re_enqueue {
            st.push_ram_spill_candidate(ino, cidx);
        }
        st.spilling_ram_bytes = st.spilling_ram_bytes.saturating_sub(ram_bytes);
    }
}

fn drop_spill_files_off_mutex(files: Vec<Arc<SpillFile>>) {
    if files.is_empty() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || drop(files));
    } else {
        drop(files);
    }
}

async fn load_spill_file_async(file: Arc<SpillFile>) -> Result<DirtySpans> {
    tokio::task::spawn_blocking(move || load_spill_file_sync(&file))
        .await
        .map_err(|e| Error::new(libc::EIO, format!("spill reload join: {e}")))?
}

fn load_spill_file_sync(file: &SpillFile) -> Result<DirtySpans> {
    let raw = fs::read(&file.path).map_err(|e| {
        Error::new(
            libc::EIO,
            format!("stage spill reload {}: {e}", file.path.display()),
        )
    })?;
    DirtySpans::deserialize(&raw)
}

fn collect_plan_locs(plan: &DirectReadPlan, out: &mut Vec<DirectObjectLoc>) {
    for ext in &plan.extents {
        if let Some(loc) = &ext.base {
            out.push(loc.clone());
        }
        if let Some(loc) = &ext.overlay {
            out.push(loc.clone());
        }
        for pg in &ext.overlay_pages {
            out.push(pg.loc.clone());
        }
    }
}

pub(crate) fn materialize_extents(
    extents: &[DirectReadExtent],
    read_offset: u64,
    objs: &HashMap<String, Arc<Vec<u8>>>,
    out: &mut [u8],
) -> Result<()> {
    let read_end = read_offset.saturating_add(out.len() as u64);
    for ext in extents {
        let Some(chunk_base) = ext.chunk_index.checked_mul(CHUNK as u64) else {
            return Err(Error::new(libc::EFBIG, "extent chunk_index overflow"));
        };
        let ext_chunk_start = ext.inside_offset.min(CHUNK);
        let ext_chunk_end = ext_chunk_start.saturating_add(ext.len).min(CHUNK);
        if ext_chunk_end <= ext_chunk_start {
            continue;
        }
        let ext_file_start = chunk_base.saturating_add(ext_chunk_start as u64);
        let ext_file_end = chunk_base.saturating_add(ext_chunk_end as u64);
        let lo = read_offset.max(ext_file_start);
        let hi = read_end.min(ext_file_end);
        if lo >= hi {
            continue;
        }
        let dst_off = (lo - read_offset) as usize;
        let n = (hi - lo) as usize;
        let chunk_slice_start = (lo - chunk_base) as usize;
        let dst = &mut out[dst_off..dst_off + n];
        // Zero target slice first so truncated or overlapping extents can never resurrect
        // stale trailing bytes.
        dst.fill(0);

        // Respect `ext.extent_size` (clamped to `CHUNK`): any byte at offset >= `valid_limit`
        // was truncated away and MUST remain zero even if the immutable BOS blob is larger.
        let valid_limit = ext.extent_size.min(CHUNK);
        let valid_n = valid_limit.saturating_sub(chunk_slice_start).min(n);
        if valid_n == 0 {
            continue;
        }
        let valid_dst = &mut dst[..valid_n];

        // 1. Base chunk bytes (strictly bounded by `valid_limit`).
        if let Some(base_loc) = &ext.base {
            let base_bytes = objs
                .get(loc_digest(base_loc))
                .ok_or_else(|| Error::new(libc::EIO, "missing fetched base chunk"))?;
            let base_valid = &base_bytes[..base_bytes.len().min(valid_limit)];
            if let Some(avail) = base_valid.get(chunk_slice_start..) {
                let copy_n = valid_n.min(avail.len());
                valid_dst[..copy_n].copy_from_slice(&avail[..copy_n]);
            }
        }

        // 2. Legacy v0.1.5 full-chunk packed overlay (`DTSOVL\0\x01`).
        if let Some(ov_loc) = &ext.overlay {
            let ov_bytes = objs
                .get(loc_digest(ov_loc))
                .ok_or_else(|| Error::new(libc::EIO, "missing fetched overlay chunk"))?;
            apply_legacy_packed_overlay(ov_bytes, valid_limit, chunk_slice_start, valid_dst)?;
        }

        // 3. Legacy v0.1.5 4 KiB page overlays (`overlay_pages`), bounded by `valid_dst`.
        for pg in &ext.overlay_pages {
            let pg_bytes = objs
                .get(loc_digest(&pg.loc))
                .ok_or_else(|| Error::new(libc::EIO, "missing fetched overlay page"))?;
            let page_start = (pg.page_in_chunk as usize) * OVERLAY_PAGE;
            if pg_bytes.starts_with(OVERLAY_MAGIC) {
                // Group overlay starting at page_start.
                apply_legacy_packed_overlay_at(
                    pg_bytes,
                    page_start,
                    chunk_slice_start,
                    valid_dst,
                )?;
            } else {
                let p_lo = chunk_slice_start.max(page_start);
                let p_hi = (chunk_slice_start + valid_n).min(page_start + pg_bytes.len());
                if p_lo < p_hi {
                    valid_dst[p_lo - chunk_slice_start..p_hi - chunk_slice_start]
                        .copy_from_slice(&pg_bytes[p_lo - page_start..p_hi - page_start]);
                }
            }
        }
    }
    Ok(())
}

fn apply_legacy_packed_overlay(
    bytes: &[u8],
    extent_size: usize,
    start: usize,
    output: &mut [u8],
) -> Result<()> {
    let records = bytes
        .strip_prefix(OVERLAY_MAGIC)
        .ok_or_else(|| Error::new(libc::EIO, "invalid legacy overlay magic"))?;
    if records.is_empty()
        || records.len() % OVERLAY_RECORD != 0
        || records.len() > OVERLAY_MAX_PAGES * OVERLAY_RECORD
    {
        return Err(Error::new(libc::EIO, "invalid legacy overlay length"));
    }
    for rec in records.chunks_exact(OVERLAY_RECORD) {
        let page_start = usize::from(rec[0]) * OVERLAY_PAGE;
        if page_start + OVERLAY_PAGE > extent_size {
            return Err(Error::new(libc::EIO, "legacy overlay extends past extent"));
        }
        let lo = start.max(page_start);
        let hi = (start + output.len()).min(page_start + OVERLAY_PAGE);
        if lo < hi {
            output[lo - start..hi - start]
                .copy_from_slice(&rec[1 + lo - page_start..1 + hi - page_start]);
        }
    }
    Ok(())
}

fn apply_legacy_packed_overlay_at(
    bytes: &[u8],
    group_base_offset: usize,
    start: usize,
    output: &mut [u8],
) -> Result<()> {
    let records = bytes
        .strip_prefix(OVERLAY_MAGIC)
        .ok_or_else(|| Error::new(libc::EIO, "invalid legacy group overlay magic"))?;
    if records.is_empty()
        || records.len() % OVERLAY_RECORD != 0
        || records.len() > OVERLAY_MAX_PAGES * OVERLAY_RECORD
    {
        return Err(Error::new(libc::EIO, "invalid legacy group overlay length"));
    }
    for rec in records.chunks_exact(OVERLAY_RECORD) {
        let page_start = group_base_offset + usize::from(rec[0]) * OVERLAY_PAGE;
        let lo = start.max(page_start);
        let hi = (start + output.len()).min(page_start + OVERLAY_PAGE);
        if lo < hi {
            output[lo - start..hi - start]
                .copy_from_slice(&rec[1 + lo - page_start..1 + hi - page_start]);
        }
    }
    Ok(())
}

/// Dropping a JoinHandle won't stop a blocking worker. Drain *all* shards
/// before releasing their wave's budget, preserving the first error and
/// the input order of successful hashes and pack assemblies.
async fn join_flush_shards<T, C: Extend<T>>(
    handles: Vec<tokio::task::JoinHandle<Result<Vec<T>>>>,
    mut out: C,
    stage: &str,
) -> Result<C> {
    let mut first_err = None;
    for handle in handles {
        let result = handle.await.unwrap_or_else(|e| {
            Err(Error::new(libc::EIO, format!("{stage} join: {e}")))
        });
        if first_err.is_none() {
            match result {
                Ok(part) => out.extend(part),
                Err(err) => first_err = Some(err),
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(out),
    }
}

/// Two-pass exact-capacity pack planning + fused L1-striped streaming SHA-256 pack assembly
/// backed by [`PackBufPool`]. Eliminates:
/// 1. `Vec::new()` doubling reallocs (~7 MiB/pack extra memcpy on 8 MiB packs),
/// 2. per-pack `mmap`/`munmap` + minor page-fault storms (`Bytes::from_owner(PooledPackBuf)`),
/// 3. the second 100 GiB L3/DRAM read pass previously needed for pack SHA-256,
/// 4. short-lived `std::thread::scope` OS pthread creation (runs on Tokio's persistent blocking pool).
async fn assemble_and_hash_packs_fused(
    buf_pool: &PackBufPool,
    pack_limit: usize,
    order: &[String],
    payloads: &HashMap<String, Arc<Vec<u8>>>,
) -> Result<(
    Vec<PutObject>,
    Vec<DirectPackCommit>,
    HashMap<String, DirectObjectLoc>,
    u64,
)> {
    if order.is_empty() {
        return Ok((Vec::new(), Vec::new(), HashMap::new(), 0));
    }

    struct PlannedPack {
        total_len: usize,
        members: Vec<(String, u32, Arc<Vec<u8>>)>,
    }

    let mut planned: Vec<PlannedPack> = Vec::new();
    let mut cur_len = 0usize;
    let mut cur_members: Vec<(String, u32, Arc<Vec<u8>>)> = Vec::new();
    for d in order {
        let payload = &payloads[d];
        if !cur_members.is_empty() && cur_len + payload.len() > pack_limit {
            planned.push(PlannedPack {
                total_len: cur_len,
                members: std::mem::take(&mut cur_members),
            });
            cur_len = 0;
        }
        let offset = cur_len as u32;
        cur_len += payload.len();
        cur_members.push((d.clone(), offset, Arc::clone(payload)));
    }
    if !cur_members.is_empty() {
        planned.push(PlannedPack {
            total_len: cur_len,
            members: cur_members,
        });
    }

    let run_one = |plan: PlannedPack,
                   pool: PackBufPool|
     -> (
        PutObject,
        DirectPackCommit,
        Vec<(String, DirectObjectLoc)>,
        u64,
    ) {
        let mut buf = pool.checkout(plan.total_len);
        let mut hasher = Sha256::new();
        let mut members = Vec::with_capacity(plan.members.len());
        for (digest, offset, payload) in plan.members {
            let slice = payload.as_slice();
            if slice.len() > L1_HASH_COPY_STRIPE {
                for piece in slice.chunks(L1_HASH_COPY_STRIPE) {
                    hasher.update(piece);
                    buf.extend_from_slice(piece);
                }
            } else {
                hasher.update(slice);
                buf.extend_from_slice(slice);
            }
            members.push(DirectPackMember {
                id: digest,
                offset,
                len: slice.len() as u32,
            });
        }
        let pack_sha = hex::encode(hasher.finalize());
        let member_count = members.len() as u64;
        let mut locs = Vec::with_capacity(members.len());
        for m in &members {
            locs.push((
                m.id.clone(),
                DirectObjectLoc::Packed {
                    digest: m.id.clone(),
                    pack: pack_sha.clone(),
                    pack_offset: m.offset,
                    pack_len: m.len,
                },
            ));
        }
        let put_obj = PutObject {
            key: format!("group-packs/{pack_sha}"),
            sha256: pack_sha.clone(),
            data: buf.into_bytes(),
        };
        let commit = DirectPackCommit {
            pack: pack_sha,
            members,
        };
        (put_obj, commit, locs, member_count)
    };

    let pack_count = planned.len();
    let results = if pack_count == 1 && planned[0].total_len <= 256 * 1024 {
        vec![run_one(planned.pop().unwrap(), buf_pool.clone())]
    } else if pack_count == 1 {
        let plan = planned.pop().unwrap();
        let pool = buf_pool.clone();
        let one = tokio::task::spawn_blocking(move || run_one(plan, pool))
            .await
            .map_err(|e| Error::new(libc::EIO, format!("pack assembly join: {e}")))?;
        vec![one]
    } else {
        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(pack_count);
        let shard_sz = pack_count.div_ceil(max_workers);
        let mut handles = Vec::with_capacity(max_workers);
        let mut iter = planned.into_iter();
        loop {
            let shard: Vec<PlannedPack> = iter.by_ref().take(shard_sz).collect();
            if shard.is_empty() {
                break;
            }
            let pool = buf_pool.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                Ok(shard
                    .into_iter()
                    .map(|p| run_one(p, pool.clone()))
                    .collect::<Vec<_>>())
            }));
        }
        join_flush_shards(handles, Vec::with_capacity(pack_count), "pack assembly").await?
    };

    let mut put_objects = Vec::with_capacity(results.len());
    let mut pack_commits = Vec::with_capacity(results.len());
    let mut digest_to_loc = HashMap::with_capacity(order.len());
    let mut total_members = 0u64;
    for (put_obj, commit, locs, count) in results {
        total_members += count;
        for (d, loc) in locs {
            digest_to_loc.insert(d, loc);
        }
        put_objects.push(put_obj);
        pack_commits.push(commit);
    }
    Ok((put_objects, pack_commits, digest_to_loc, total_members))
}

/// Multi-core SHA-256 batch hashing sharded across Tokio's persistent blocking thread pool
/// (zero rayon dependency, zero per-wave `std::thread::scope` OS pthread creation).
async fn parallel_sha256(buffers: Vec<Arc<Vec<u8>>>) -> Result<Vec<String>> {
    if buffers.is_empty() {
        return Ok(Vec::new());
    }
    let total_bytes: usize = buffers.iter().map(|b| b.len()).sum();
    if buffers.len() <= 2 && total_bytes <= 256 * 1024 {
        return Ok(buffers.iter().map(|b| sha256_hex(b)).collect());
    }
    let max_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let desired_by_bytes = total_bytes.div_ceil(512 * 1024);
    let desired_by_count = buffers.len().div_ceil(64);
    let workers = desired_by_bytes
        .max(desired_by_count)
        .clamp(1, max_workers)
        .min(buffers.len());
    if workers <= 1 {
        return tokio::task::spawn_blocking(move || {
            buffers.iter().map(|b| sha256_hex(b)).collect()
        })
        .await
        .map_err(|e| Error::new(libc::EIO, format!("parallel sha256 join: {e}")));
    }
    let total_len = buffers.len();
    let chunk_sz = total_len.div_ceil(workers);
    let mut handles = Vec::with_capacity(workers);
    let mut iter = buffers.into_iter();
    loop {
        let shard: Vec<Arc<Vec<u8>>> = iter.by_ref().take(chunk_sz).collect();
        if shard.is_empty() {
            break;
        }
        handles.push(tokio::task::spawn_blocking(move || {
            Ok(shard
                .iter()
                .map(|b| sha256_hex(b))
                .collect::<Vec<String>>())
        }));
    }
    join_flush_shards(handles, Vec::with_capacity(total_len), "parallel sha256").await
}

fn write_spill_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use dtfs_proto_types::direct::{
        DirectCheckDigestsReply, DirectStorageLayout, DirectUploadLeaseReply,
        DirectWriteCommitResult, DIRECT_CHECK_DIGESTS_PATH, DIRECT_COMMIT_BATCH_PATH,
        DIRECT_UPLOAD_LEASE_PATH,
    };
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn punch_masks_keep_partial_holes_and_full_overwrite_resets_old_provenance() {
        let mut chunk = DirtyChunk::new_ram();
        chunk.mark_pages(123, 77, DirectMtimeMode::Punch);
        assert_eq!(chunk.page_delta(), PageDelta::default());
        chunk.mark_pages(4096 * 64 - 1, 4098, DirectMtimeMode::Punch);
        assert_eq!(chunk.page_delta().punched, [0, 1, 0, 0]);
        chunk.mark_pages(CHUNK - 4096, 1, DirectMtimeMode::PunchTail);
        assert_eq!(chunk.page_delta().punched, [0, 1, 0, 1 << 63]);
        chunk.mark_pages(0, CHUNK, DirectMtimeMode::Now);
        assert!(chunk.pages.is_none());
        assert_eq!(
            PageDelta::validate_write(b"x", DirectMtimeMode::Punch).unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn write_page_mask_excludes_rmw_padding_and_tracks_explicit_zeroes() {
        let mut dirty = DirtySpans::default();
        dirty.insert(4096 * 64 - 1, &[0, 0]);
        dirty.insert(CHUNK - 1, &[0]);
        let frozen = FrozenSpans::from_dirty(dirty);
        assert_eq!(frozen.written_pages(CHUNK), Some([1 << 63, 1, 0, 1 << 63]));
        let contiguous = FrozenSpans::from_single_zero(Arc::new(vec![0; 4097]));
        assert_eq!(contiguous.written_pages(4097), None);
        assert_eq!(contiguous.written_pages(CHUNK), Some([3, 0, 0, 0]));
    }

    #[test]
    fn rmw_reuses_only_an_exact_owned_base_and_preserves_bytes() {
        let mut dirty = DirtySpans::default();
        dirty.insert(0, &[0x11; 4096]);
        dirty.insert(CHUNK - 4096, &[0x22; 4096]);
        let spans = FrozenSpans::from_dirty(dirty);
        let mut expected = vec![0x33; CHUNK];
        expected[..4096].fill(0x11);
        expected[CHUNK - 4096..].fill(0x22);

        for capacity in [CHUNK, CHUNK + 4096] {
            let mut base = Vec::with_capacity(capacity);
            base.resize(CHUNK, 0x33);
            let ptr = base.as_ptr();
            let output = spans.overlay_owned_base(base);
            assert_eq!(output.as_ptr() == ptr, capacity == CHUNK);
            assert_eq!(output.capacity(), CHUNK);
            assert_eq!(output.as_slice(), expected.as_slice());
            assert_eq!(sha256_hex(output.as_slice()), sha256_hex(&expected));
        }

        // Capacity alone still fits. The truncated middle must be zero.
        let mut truncated = vec![0x33; CHUNK];
        truncated.truncate(8192);
        let ptr = truncated.as_ptr();
        let output = spans.overlay_owned_base(truncated);
        assert_ne!(output.as_ptr(), ptr);
        expected[8192..CHUNK - 4096].fill(0);
        assert_eq!(output.as_slice(), expected.as_slice());
    }

    async fn read_http_req(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(String, HashMap<String, String>, Vec<u8>)> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.lines();
        let req_line = lines.next()?;
        let path = req_line.split_whitespace().nth(1)?.to_owned();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some((path, headers, body))
    }

    async fn write_http_json(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    }

    fn build_test_engine(meta_url: String, workdir: &Path) -> (Arc<DataEngine>, Arc<MetaClient>) {
        build_test_engine_with_write_cas(meta_url, workdir, None)
    }

    fn build_test_engine_with_write_cas(
        meta_url: String,
        workdir: &Path,
        write_cas: Option<bool>,
    ) -> (Arc<DataEngine>, Arc<MetaClient>) {
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        if let Some(enabled) = write_cas {
            cfg.disk_cache_on_write = enabled;
        }
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&cache_dir, 8 * 1024 * 1024, 16 * 1024 * 1024, Arc::clone(&metrics)).unwrap();
        let meta = Arc::new(MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap());
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
        let eng = DataEngine::new(
            cfg,
            Arc::clone(&meta),
            bos,
            cache,
            metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        (eng, meta)
    }

    #[tokio::test]
    async fn write_cas_opt_out_preserves_ram_upload_and_read_fill() {
        let (url, server, task) = spawn_wave2_mock_server().await;
        let root = std::env::temp_dir().join(format!(
            "dtfs-write-cas-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        for enabled in [false, true] {
            let ino = 221 + u64::from(enabled);
            let (eng, meta) = build_test_engine_with_write_cas(
                url.clone(),
                &root.join(ino.to_string()),
                Some(enabled),
            );
            let bytes = vec![ino as u8; 4096];
            let direct = vec![0x36; 2048];
            let digest = sha256_hex(&bytes);
            let direct_digest = sha256_hex(&direct);
            eng.write_async_with_fresh(ino, 0, &bytes, DirectMtimeMode::Now, 0, 1, true)
                .await.unwrap();
            eng.flush(ino, false).await.unwrap();
            assert!(server.lock().unwrap().inodes.contains_key(&ino));
            // Duplicate input contributes one direct-upload candidate.
            let uploaded = eng.upload_chunks_direct(1, vec![direct.clone(), direct])
                .await.unwrap();
            assert_eq!(uploaded.chunk_digests, [direct_digest.clone(), direct_digest.clone()]);
            assert_eq!(uploaded.packs.len(), 1);
            meta.release_upload_lease(1, uploaded.lease_id.unwrap()).await.unwrap();
            eng.cache.wait_pending_disk_writes().await;
            for key in [&digest, &direct_digest] {
                assert!(eng.cache.is_cached_in_ram(key));
                assert_eq!(eng.cache.is_cached_on_disk(key), enabled);
            }
            assert!(!eng.cache.is_known_durable(&direct_digest));
            let metrics = eng.metrics.render_prometheus();
            assert!(metrics.contains(&format!("dtfs_clientd_disk_cache_on_write {}\n", u8::from(enabled))));
            assert!(metrics.contains(&format!(
                "dtfs_clientd_cas_skipped_write_policy_total {}\n",
                if enabled { 0 } else { 2 }
            )));
            eng.cache.clear_ram_only();
            let got = eng.read_batch(&[ReadRequest { ino, offset: 0, size: bytes.len() }])
                .await.pop().unwrap().unwrap();
            assert_eq!(got, bytes);
            eng.cache.wait_pending_disk_writes().await;
            assert!(eng.cache.is_cached_on_disk(&digest));
            assert_eq!(eng.cache.is_cached_on_disk(&direct_digest), enabled);
            assert_eq!(eng.metrics.cas_skipped_saturated_total.load(Ordering::Relaxed), 0);
        }
        task.abort();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn commit_batch_retries_on_fenced_coherence_epoch_until_meta_epoch_advances() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_header_epochs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen_header_epochs);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let Some((path, headers, body)) = read_http_req(&mut sock).await else {
                        return;
                    };
                    match path.as_str() {
                        DIRECT_CHECK_DIGESTS_PATH => {
                            let body = serde_json::to_string(&DirectCheckDigestsReply {
                                durable: Vec::new(),
                            })
                            .unwrap();
                            write_http_json(&mut sock, "200 OK", &body).await;
                        }
                        DIRECT_UPLOAD_LEASE_PATH => {
                            let body = serde_json::to_string(&DirectUploadLeaseReply {
                                lease_id: "lease-1".to_owned(),
                                expires_at_ns: 9_000_000_000_000_000_000,
                                pinned_keys: 1,
                            })
                            .unwrap();
                            write_http_json(&mut sock, "200 OK", &body).await;
                        }
                        DIRECT_COMMIT_BATCH_PATH => {
                            let ep = headers
                                .get("x-dtfs-coherence-epoch")
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                            seen.lock().unwrap().push(ep);
                            if ep <= 1 {
                                let err = format!(
                                    "{{\"ok\":false,\"error\":{{\"code\":{},\"message\":\"coherence lease epoch was fenced after recall timeout\"}}}}",
                                    libc::ESTALE
                                );
                                write_http_json(&mut sock, "409 Conflict", &err).await;
                            } else {
                                let req: DirectCommitBatchRequest =
                                    serde_json::from_slice(&body).unwrap();
                                assert_eq!(
                                    req.claim_epoch, 99,
                                    "exclusive claim_epoch must never be overwritten by coherence retry"
                                );
                                let results: Vec<DirectWriteCommitResult> = req
                                    .writes
                                    .iter()
                                    .map(|w| DirectWriteCommitResult {
                                        ino: w.ino,
                                        chunk_index: w.chunk_index,
                                        errno: 0,
                                        generation: 2,
                                        file_size: w.chunk_len as u64,
                                        unlinked: false,
                                    })
                                    .collect();
                                let reply = DirectCommitBatchReply {
                                    packs_registered: req.packs.len(),
                                    durable_marked: results.len(),
                                    committed: results.len(),
                                    failed: 0,
                                    results,
                                };
                                write_http_json(
                                    &mut sock,
                                    "200 OK",
                                    &serde_json::to_string(&reply).unwrap(),
                                )
                                .await;
                            }
                        }
                        _ => write_http_json(&mut sock, "404 Not Found", "{}").await,
                    }
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-fenced-meta-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, meta) = build_test_engine(format!("http://{addr}"), &workdir);
        meta.set_mount_id(77);
        meta.set_coherence_epoch(1);
        // Also attach an exclusive claim_epoch (99) to confirm coherence retry preserves it.
        eng.set_claim_epoch_provider(Arc::new(|| (77, 99)));
        eng.mark_fresh_inode(42);
        eng.write_async(42, 0, &[0xABu8; 4096], DirectMtimeMode::Now, 0, 77)
            .await
            .unwrap();

        let meta_bump = Arc::clone(&meta);
        let bumper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            meta_bump.set_coherence_epoch(2);
        });

        eng.flush(0, true)
            .await
            .expect("commit_batch must succeed after coherence_epoch advances past fenced epoch");
        bumper.await.unwrap();

        assert_eq!(*seen_header_epochs.lock().unwrap(), vec![1, 2]);
        assert!(!eng.has_dirty_inode(42));

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn commit_batch_retries_legacy_claim_epoch_and_fails_fast_on_non_fenced_estale() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_claim_epochs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_non_fenced = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let seen_srv = Arc::clone(&seen_claim_epochs);
        let non_fenced_srv = Arc::clone(&fail_non_fenced);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_srv);
                let non_fenced = Arc::clone(&non_fenced_srv);
                tokio::spawn(async move {
                    let Some((path, _headers, body)) = read_http_req(&mut sock).await else {
                        return;
                    };
                    match path.as_str() {
                        DIRECT_CHECK_DIGESTS_PATH => {
                            let body = serde_json::to_string(&DirectCheckDigestsReply {
                                durable: Vec::new(),
                            })
                            .unwrap();
                            write_http_json(&mut sock, "200 OK", &body).await;
                        }
                        DIRECT_UPLOAD_LEASE_PATH => {
                            let body = serde_json::to_string(&DirectUploadLeaseReply {
                                lease_id: "lease-2".to_owned(),
                                expires_at_ns: 9_000_000_000_000_000_000,
                                pinned_keys: 1,
                            })
                            .unwrap();
                            write_http_json(&mut sock, "200 OK", &body).await;
                        }
                        DIRECT_COMMIT_BATCH_PATH => {
                            let req: DirectCommitBatchRequest =
                                serde_json::from_slice(&body).unwrap();
                            seen.lock().unwrap().push(req.claim_epoch);
                            if non_fenced.load(Ordering::Acquire) {
                                let err = format!(
                                    "{{\"ok\":false,\"error\":{{\"code\":{},\"message\":\"direct commit claim_epoch superseded\"}}}}",
                                    libc::ESTALE
                                );
                                write_http_json(&mut sock, "409 Conflict", &err).await;
                            } else if req.claim_epoch <= 1 {
                                let err = format!(
                                    "{{\"ok\":false,\"error\":{{\"code\":{},\"message\":\"coherence lease epoch was fenced after recall timeout\"}}}}",
                                    libc::ESTALE
                                );
                                write_http_json(&mut sock, "409 Conflict", &err).await;
                            } else {
                                let results: Vec<DirectWriteCommitResult> = req
                                    .writes
                                    .iter()
                                    .map(|w| DirectWriteCommitResult {
                                        ino: w.ino,
                                        chunk_index: w.chunk_index,
                                        errno: 0,
                                        generation: 2,
                                        file_size: w.chunk_len as u64,
                                        unlinked: false,
                                    })
                                    .collect();
                                let reply = DirectCommitBatchReply {
                                    packs_registered: req.packs.len(),
                                    durable_marked: results.len(),
                                    committed: results.len(),
                                    failed: 0,
                                    results,
                                };
                                write_http_json(
                                    &mut sock,
                                    "200 OK",
                                    &serde_json::to_string(&reply).unwrap(),
                                )
                                .await;
                            }
                        }
                        _ => write_http_json(&mut sock, "404 Not Found", "{}").await,
                    }
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-fenced-legacy-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(format!("http://{addr}"), &workdir);
        let legacy_epoch = Arc::new(AtomicU64::new(1));
        let ep_read = Arc::clone(&legacy_epoch);
        eng.set_claim_epoch_provider(Arc::new(move || (88, ep_read.load(Ordering::Acquire))));

        // (a) Legacy path (MetaClient coherence_epoch == 0): refreshes req.claim_epoch 1 -> 2.
        eng.mark_fresh_inode(43);
        eng.write_async(43, 0, &[0xCDu8; 4096], DirectMtimeMode::Now, 0, 88)
            .await
            .unwrap();
        let ep_bump = Arc::clone(&legacy_epoch);
        let bumper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            ep_bump.store(2, Ordering::Release);
        });
        eng.flush(0, true)
            .await
            .expect("legacy claim_epoch coherence retry must succeed");
        bumper.await.unwrap();
        assert_eq!(*seen_claim_epochs.lock().unwrap(), vec![1, 2]);

        // (b) Non-fenced ESTALE ("direct commit claim_epoch superseded") MUST fail fast (< 500ms).
        fail_non_fenced.store(true, Ordering::Release);
        eng.mark_fresh_inode(44);
        eng.write_async(44, 0, &[0xEFu8; 4096], DirectMtimeMode::Now, 0, 88)
            .await
            .unwrap();
        let started = Instant::now();
        let err = eng
            .flush(0, true)
            .await
            .expect_err("non-fenced ESTALE must fail immediately");
        assert_eq!(err.code, libc::ESTALE);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "non-fenced ESTALE must not wait in coherence epoch retry loop, took {:?}",
            started.elapsed()
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn wave6_commit_batch_refreshes_superseded_claim_epoch_when_provider_advanced() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_claim_epochs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen_claim_epochs);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first_line = raw.lines().next().unwrap_or("");
                    let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                    let (status, resp_body) = if first_line.contains("/api/v1/direct/check-digests")
                    {
                        ("200 OK", "{\"ok\":true,\"durable\":[]}".to_string())
                    } else if first_line.contains("/api/v1/direct/upload-lease") {
                        (
                            "200 OK",
                            "{\"ok\":true,\"lease_id\":\"l-w6\",\"ttl_secs\":60}".to_string(),
                        )
                    } else if first_line.contains("/api/v1/direct/commit-batch") {
                        let req: dtfs_proto_types::direct::DirectCommitBatchRequest =
                            serde_json::from_str(body_str).unwrap();
                        seen.lock().unwrap().push(req.claim_epoch);
                        if req.claim_epoch < 2 {
                            (
                                "409 Conflict",
                                format!(
                                    "{{\"ok\":false,\"error\":{{\"code\":{},\"message\":\"direct commit claim_epoch superseded\"}}}}",
                                    libc::ESTALE
                                ),
                            )
                        } else {
                            let results: Vec<serde_json::Value> = req
                                .writes
                                .iter()
                                .map(|w| {
                                    serde_json::json!({
                                        "ino": w.ino,
                                        "chunk_index": w.chunk_index,
                                        "errno": 0,
                                        "generation": 1,
                                        "size": w.file_size
                                    })
                                })
                                .collect();
                            (
                                "200 OK",
                                serde_json::json!({
                                    "ok": true,
                                    "packs_registered": 0,
                                    "durable_marked": 0,
                                    "committed": results.len(),
                                    "failed": 0,
                                    "results": results
                                })
                                .to_string(),
                            )
                        }
                    } else {
                        ("200 OK", "{\"ok\":true}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-w6-superseded-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(format!("http://{addr}"), &workdir);
        let claim_ep = Arc::new(AtomicU64::new(1));
        let ep_read = Arc::clone(&claim_ep);
        eng.set_claim_epoch_provider(Arc::new(move || (88, ep_read.load(Ordering::Acquire))));

        // Simulate server restart: claim_epoch_provider already advanced to 2 while a
        // queued batch still carries claim_epoch = 1.
        claim_ep.store(2, Ordering::Release);
        let mut req = dtfs_proto_types::direct::DirectCommitBatchRequest {
            mount_id: 88,
            claim_epoch: 1,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            writes: Vec::new(),
        };
        eng.commit_batch_with_epoch_retry(&mut req)
            .await
            .expect("superseded claim_epoch must refresh immediately when provider advanced");
        assert_eq!(req.claim_epoch, 2);
        assert_eq!(*seen_claim_epochs.lock().unwrap(), vec![1, 2]);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[derive(Default)]
    struct Wave2MockState {
        durable: HashSet<String>,
        pack_index: HashMap<String, (String, u32, u32)>,
        inodes: HashMap<u64, (u64, u64, BTreeMap<u64, (String, usize)>)>, // (size, gen, chunks)
        commit_calls: u64,
        committed_writes: Vec<(u64, u64, u32)>,
        last_commit: Option<DirectWriteCommit>,
        read_plan_calls: u64,
        forced_commit_errno: HashMap<u64, i32>,
        forced_commit_errno_once: HashMap<u64, i32>,
        fail_commit_http_on_call: HashSet<u64>,
        commit_delay_ms: u64,
        pack_sizes_seen: Vec<usize>,
        read_plan_items_seen: Vec<DirectReadPlanItem>,
        upload_lease_requests: Vec<Option<String>>,
        next_lease_seq: u64,
        fail_commit_estale_once: Option<String>,
        hold_commit_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
        hold_check_digests_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    }

    async fn spawn_wave2_mock_server() -> (
        String,
        Arc<Mutex<Wave2MockState>>,
        tokio::task::JoinHandle<()>,
    ) {
        use dtfs_proto_types::direct::{
            DirectCheckDigestsRequest, DirectReadPlanBatchReply, DirectReadPlanBatchRequest,
            DIRECT_READ_PLAN_BATCH_PATH,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(Wave2MockState::default()));
        let srv_state = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st_arc = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    let Some((path, _headers, body)) = read_http_req(&mut sock).await else {
                        return;
                    };
                    match path.as_str() {
                        DIRECT_CHECK_DIGESTS_PATH => {
                            let req: DirectCheckDigestsRequest =
                                serde_json::from_slice(&body).unwrap();
                            let gate = st_arc.lock().unwrap().hold_check_digests_gate.take();
                            if let Some((entered, release)) = gate {
                                entered.notify_waiters();
                                release.notified().await;
                            }
                            let durable: Vec<String> = {
                                let st = st_arc.lock().unwrap();
                                req.digests
                                    .into_iter()
                                    .filter(|d| st.durable.contains(d))
                                    .collect()
                            };
                            let resp =
                                serde_json::to_string(&DirectCheckDigestsReply { durable })
                                    .unwrap();
                            write_http_json(&mut sock, "200 OK", &resp).await;
                        }
                        DIRECT_UPLOAD_LEASE_PATH => {
                            let req: dtfs_proto_types::direct::DirectUploadLeaseRequest =
                                serde_json::from_slice(&body).unwrap();
                            let lease_id = {
                                let mut st = st_arc.lock().unwrap();
                                st.upload_lease_requests.push(req.lease_id.clone());
                                match req.lease_id {
                                    Some(existing) => existing,
                                    None => {
                                        st.next_lease_seq += 1;
                                        format!("lease-w2-{}", st.next_lease_seq)
                                    }
                                }
                            };
                            let resp = serde_json::to_string(&DirectUploadLeaseReply {
                                lease_id,
                                expires_at_ns: 9_000_000_000_000_000_000,
                                pinned_keys: req.keys.len(),
                            })
                            .unwrap();
                            write_http_json(&mut sock, "200 OK", &resp).await;
                        }
                        DIRECT_COMMIT_BATCH_PATH => {
                            let req: DirectCommitBatchRequest =
                                serde_json::from_slice(&body).unwrap();
                            let (delay_ms, gate) = {
                                let mut st = st_arc.lock().unwrap();
                                (st.commit_delay_ms, st.hold_commit_gate.take())
                            };
                            if let Some((entered, release)) = gate {
                                entered.notify_waiters();
                                release.notified().await;
                            }
                            if delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            let estale_msg = st_arc.lock().unwrap().fail_commit_estale_once.take();
                            if let Some(msg) = estale_msg {
                                let err_json = serde_json::json!({
                                    "ok": false,
                                    "error": {"code": libc::ESTALE, "message": msg}
                                })
                                .to_string();
                                write_http_json(&mut sock, "409 Conflict", &err_json).await;
                                return;
                            }
                            let reply_or_err: std::result::Result<DirectCommitBatchReply, ()> = {
                                let mut st = st_arc.lock().unwrap();
                                st.commit_calls += 1;
                                let call_no = st.commit_calls;
                                if st.fail_commit_http_on_call.remove(&call_no) {
                                    Err(())
                                } else {
                                    for p in &req.packs {
                                        let pack_sz: usize =
                                            p.members.iter().map(|m| m.len as usize).sum();
                                        st.pack_sizes_seen.push(pack_sz);
                                        for m in &p.members {
                                            st.durable.insert(m.id.clone());
                                            st.pack_index.insert(
                                                m.id.clone(),
                                                (p.pack.clone(), m.offset, m.len),
                                            );
                                        }
                                    }
                                    let mut results = Vec::with_capacity(req.writes.len());
                                    let mut committed = 0usize;
                                    let mut failed = 0usize;
                                    for w in &req.writes {
                                        let forced = st
                                            .forced_commit_errno_once
                                            .remove(&w.ino)
                                            .or_else(|| st.forced_commit_errno.get(&w.ino).copied());
                                        if let Some(errno) = forced {
                                            failed += 1;
                                            results.push(DirectWriteCommitResult {
                                                ino: w.ino,
                                                chunk_index: w.chunk_index,
                                                errno,
                                                generation: 0,
                                                file_size: 0,
                                                unlinked: false,
                                            });
                                            continue;
                                        }
                                        committed += 1;
                                        st.last_commit = Some(w.clone());
                                        st.committed_writes.push((w.ino, w.chunk_index, w.chunk_len));
                                        let entry = st
                                            .inodes
                                            .entry(w.ino)
                                            .or_insert_with(|| (0, 0, BTreeMap::new()));
                                        entry.2.insert(
                                            w.chunk_index,
                                            (w.digest.clone(), w.chunk_len as usize),
                                        );
                                        if w.exact_size {
                                            entry.0 = w.file_size;
                                        } else {
                                            entry.0 = entry.0.max(w.file_size);
                                        }
                                        entry.1 += 1;
                                        let (sz, gen) = (entry.0, entry.1);
                                        results.push(DirectWriteCommitResult {
                                            ino: w.ino,
                                            chunk_index: w.chunk_index,
                                            errno: 0,
                                            generation: gen,
                                            file_size: sz,
                                            unlinked: false,
                                        });
                                    }
                                    Ok(DirectCommitBatchReply {
                                        packs_registered: req.packs.len(),
                                        durable_marked: committed,
                                        committed,
                                        failed,
                                        results,
                                    })
                                }
                            };
                            match reply_or_err {
                                Ok(reply) => {
                                    write_http_json(
                                        &mut sock,
                                        "200 OK",
                                        &serde_json::to_string(&reply).unwrap(),
                                    )
                                    .await;
                                }
                                Err(()) => {
                                    let err_json = serde_json::json!({
                                        "ok": false,
                                        "error": {"code": libc::EIO, "message": "injected commit_batch HTTP error"}
                                    })
                                    .to_string();
                                    write_http_json(&mut sock, "500 Internal Server Error", &err_json)
                                        .await;
                                }
                            }
                        }
                        DIRECT_READ_PLAN_BATCH_PATH => {
                            let req: DirectReadPlanBatchRequest =
                                serde_json::from_slice(&body).unwrap();
                            let reply = {
                                let mut st = st_arc.lock().unwrap();
                                st.read_plan_calls += 1;
                                st.read_plan_items_seen.extend(req.reads.iter().cloned());
                                let mut plans = Vec::with_capacity(req.reads.len());
                                for item in req.reads {
                                    let Some((size, gen, chunks)) = st.inodes.get(&item.ino) else {
                                        plans.push(DirectReadPlan {
                                            ino: item.ino,
                                            errno: libc::ENOENT,
                                            file_size: 0,
                                            generation: 0,
                                            read_size: 0,
                                            extents: Vec::new(),
                                        });
                                        continue;
                                    };
                                    if item.size == 0 || item.offset >= *size {
                                        plans.push(DirectReadPlan {
                                            ino: item.ino,
                                            errno: 0,
                                            file_size: *size,
                                            generation: *gen,
                                            read_size: 0,
                                            extents: Vec::new(),
                                        });
                                        continue;
                                    }
                                    let end =
                                        item.offset.saturating_add(item.size as u64).min(*size);
                                    let read_size = (end - item.offset) as usize;
                                    let mut extents = Vec::new();
                                    let mut cursor = item.offset;
                                    while cursor < end {
                                        let cidx = cursor / (CHUNK as u64);
                                        let inside = (cursor % (CHUNK as u64)) as usize;
                                        let chunk_end = ((cidx + 1) * (CHUNK as u64)).min(end);
                                        let len = (chunk_end - cursor) as usize;
                                        let ext_sz = size
                                            .saturating_sub(cidx * (CHUNK as u64))
                                            .min(CHUNK as u64)
                                            as usize;
                                        let base = chunks.get(&cidx).map(|(digest, _)| {
                                            if let Some((pack, off, plen)) =
                                                st.pack_index.get(digest)
                                            {
                                                DirectObjectLoc::Packed {
                                                    digest: digest.clone(),
                                                    pack: pack.clone(),
                                                    pack_offset: *off,
                                                    pack_len: *plen,
                                                }
                                            } else {
                                                DirectObjectLoc::Chunk {
                                                    digest: digest.clone(),
                                                }
                                            }
                                        });
                                        extents.push(DirectReadExtent {
                                            chunk_index: cidx,
                                            inside_offset: inside,
                                            len,
                                            extent_size: ext_sz,
                                            base,
                                            overlay: None,
                                            overlay_pages: Vec::new(),
                                        });
                                        cursor = chunk_end;
                                    }
                                    plans.push(DirectReadPlan {
                                        ino: item.ino,
                                        errno: 0,
                                        file_size: *size,
                                        generation: *gen,
                                        read_size,
                                        extents,
                                    });
                                }
                                DirectReadPlanBatchReply { plans }
                            };
                            write_http_json(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        _ => write_http_json(&mut sock, "404 Not Found", "{}").await,
                    }
                });
            }
        });

        (format!("http://{addr}"), state, handle)
    }

    fn build_test_engine_with_limits(
        meta_url: String,
        workdir: &Path,
        ram_write_bytes: u64,
        flush_dirty_bytes: u64,
        configure: impl FnOnce(&mut Config),
    ) -> (Arc<DataEngine>, Arc<MetaClient>) {
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.ram_write_bytes = ram_write_bytes;
        cfg.flush_dirty_bytes = flush_dirty_bytes;
        cfg.normalize_embedded().unwrap();
        // Allow sub-64KiB/small custom limits in unit tests after normalization if requested.
        cfg.ram_write_bytes = ram_write_bytes;
        cfg.flush_dirty_bytes = flush_dirty_bytes;
        configure(&mut cfg);
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&metrics),
        )
        .unwrap();
        let meta = Arc::new(
            MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap(),
        );
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            cfg,
            Arc::clone(&meta),
            bos,
            cache,
            metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        (eng, meta)
    }

    #[tokio::test]
    async fn two_writers_recheck_dirty_cap_after_shared_preflight() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admission-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine_with_limits(
            "http://127.0.0.1:1".to_owned(),
            &dir,
            256 * 1024,
            128 * 1024,
            |cfg| {
                cfg.max_dirty_bytes_total = 4096;
                cfg.dirty_backpressure_timeout_ms = 40;
            },
        );
        let page = &[0xA5; 4096];
        let mode = DirectMtimeMode::Now;
        let oversized = eng.write_async(11, 0, &[0; 4097], mode, 0, 1).await;
        assert_eq!(oversized.unwrap_err().code, libc::EBUSY);
        assert_eq!(eng.dirty_bytes(), 0);

        // Freeze the exact interleaving: both writers pass admission before
        // either can mutate. Only the locked check can reject the second.
        let gate = &tokio::sync::Barrier::new(2);
        let engine = &eng;
        let contender = |ino| async move {
            let space = engine
                .wait_for_write_admission(4096, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            gate.wait().await;
            match engine.try_apply_write_locked(
                ino, 0, page, mode, 0, 1, true, false, space, false, &mut HashMap::new(),
            ) {
                Ok((files, jobs, notify)) => {
                    engine.finish_write_post_lock(ino, page.len(), files, jobs, notify);
                    true
                }
                Err(TryWriteErr::DirtyCap) => false,
                Err(_) => panic!("unexpected admission result"),
            }
        };
        let (a, b) = tokio::join!(contender(11), contender(12));
        assert_ne!(a, b);
        let (winner, loser) = if a { (11, 12) } else { (12, 11) };
        assert_eq!(eng.dirty_bytes(), 4096);
        assert!(!eng.has_dirty_inode(loser));

        // A claimed but stalled wave still occupies all capacity. No backend
        // call is necessary. Dropping the claim restores the original bytes.
        let claimed = eng.try_claim_wave_locked(WaveTarget::Single(winner), true, false, false, false);
        assert!(matches!(&claimed, ClaimWave::Batch(_, _)));
        assert_eq!(eng.dirty_bytes(), 0);
        assert!(eng.try_write_sync(loser, 0, page, mode, 0, 1).is_none());
        assert_eq!(eng.write(loser, 0, page, mode, 0, 1).unwrap_err().code, libc::EBUSY);
        let blocked = eng.write_async(loser, 0, page, mode, 0, 1).await;
        assert_eq!(blocked.unwrap_err().code, libc::EBUSY);
        assert!(!eng.has_dirty_inode(loser));
        drop(claimed);
        assert_eq!(eng.dirty_bytes(), 4096);
        eng.discard(winner);
        assert_eq!(eng.write_async(loser, 0, page, mode, 0, 1).await.unwrap(), 4096);
        assert!(!eng.state.lock().unwrap().exceeds_dirty_cap(0, u64::MAX));
        eng.discard(loser);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn try_write_sync_happy_path_runtime_free_spilled_and_backpressure_fallback() {
        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-sync-fastpath-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        // 256 KiB RAM write budget so we can deterministically exercise soft spill & spill fallback.
        let (eng, _meta) =
            build_test_engine_with_limits(meta_url, &workdir, 256 * 1024, 128 * 1024, |_| {});

        // 1. Verify runtime-free synchronous execution on a plain OS thread (NO Tokio runtime!).
        let eng_thread = Arc::clone(&eng);
        std::thread::spawn(move || {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "must run outside any Tokio runtime"
            );
            // Empty write -> Some(Ok(0))
            assert_eq!(
                eng_thread
                    .try_write_sync(101, 0, &[], DirectMtimeMode::Now, 0, 1)
                    .unwrap()
                    .unwrap(),
                0
            );
            // Invalid ino 0 -> Some(Err(EINVAL))
            let err = eng_thread
                .try_write_sync(0, 0, b"x", DirectMtimeMode::Now, 0, 1)
                .unwrap()
                .unwrap_err();
            assert_eq!(err.code, libc::EINVAL);
            // Offset overflow -> Some(Err(EFBIG))
            let err_ovf = eng_thread
                .try_write_sync(101, u64::MAX, b"x", DirectMtimeMode::Now, 0, 1)
                .unwrap()
                .unwrap_err();
            assert_eq!(err_ovf.code, libc::EFBIG);

            // Happy-path 64 KiB sync write (below 256 KiB ram_write_bytes, no spill).
            let buf = vec![0x42u8; 64 * 1024];
            eng_thread.mark_fresh_inode(101);
            assert_eq!(
                eng_thread
                    .try_write_sync(101, 0, &buf, DirectMtimeMode::Now, 0, 1)
                    .unwrap()
                    .unwrap(),
                64 * 1024
            );
            assert_eq!(eng_thread.dirty_bytes(), 64 * 1024);
            assert_eq!(
                eng_thread
                    .metrics()
                    .write_bytes_total
                    .load(Ordering::Relaxed),
                64 * 1024
            );
            assert!(eng_thread.has_dirty_inode(101));

            // Write that would exceed ram_write_bytes (64 KiB + 256 KiB > 256 KiB) -> returns None!
            let big = vec![0x99u8; 256 * 1024];
            assert!(
                eng_thread
                    .try_write_sync(101, 64 * 1024, &big, DirectMtimeMode::Now, 0, 1)
                    .is_none(),
                "write exceeding soft spill threshold must return None for async fallback"
            );
            assert_eq!(eng_thread.dirty_bytes(), 64 * 1024);
        })
        .join()
        .unwrap();

        // 2. Hard backpressure fallback: when in-flight spills saturate `ram_write_bytes`,
        //    `try_write_sync` MUST return `None` immediately without blocking.
        {
            eng.in_flight_spills.store(1, Ordering::Release);
            let mut st = eng.state.lock().unwrap();
            let prev_spilling = st.spilling_ram_bytes;
            st.spilling_ram_bytes = 256 * 1024;
            drop(st);

            assert!(
                eng.try_write_sync(102, 0, &[0x11u8; 4096], DirectMtimeMode::Now, 0, 1)
                    .is_none(),
                "hard spill backpressure must return None immediately"
            );

            let mut st = eng.state.lock().unwrap();
            st.spilling_ram_bytes = prev_spilling;
            eng.in_flight_spills.store(0, Ordering::Release);
        }

        // 3. Spilled-chunk fallback: write enough via `write_async` on a newer inode 103 to spill
        //    older inode 101's chunk 0 to NVMe stage, then verify `try_write_sync` touching
        //    spilled chunk 0 returns `None`.
        tokio::time::sleep(Duration::from_millis(5)).await;
        for c in 0u64..4 {
            let payload = vec![((c + 1) as u8) * 17; 96 * 1024];
            eng.write_async(103, c * (CHUNK as u64), &payload, DirectMtimeMode::Now, 0, 1)
                .await
                .unwrap();
        }
        eng.wait_pending_spills().await;
        assert!(
            eng.test_clone_spilled_file(101, 0).is_some(),
            "older inode 101 chunk 0 must be spilled to Tier-2 NVMe stage"
        );
        // Discard inode 103 so unspilling RAM drops to 0 (well below 256 KiB), isolating the
        // spilled-chunk check in `try_write_sync` cleanly!
        eng.discard(103);
        assert!(
            eng.try_write_sync(101, 4096, &[0xABu8; 4096], DirectMtimeMode::Now, 0, 1)
                .is_none(),
            "try_write_sync touching a spilled chunk must return None for async reload"
        );
        // Async fallback handles the spilled chunk seamlessly.
        eng.write_async(101, 4096, &[0xABu8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let got = eng
            .read_batch(&[ReadRequest {
                ino: 101,
                offset: 0,
                size: 8192,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert!(got[..4096].iter().all(|&b| b == 0x42));
        assert!(got[4096..8192].iter().all(|&b| b == 0xAB));

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn bg_partial_chunk_holdback_coalesces_full_chunks_and_barrier_flushes_immediately() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-holdback-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        let ino = 5001u64;
        eng.mark_fresh_inode(ino);

        // 1. Write 512 KiB partial chunk -> non-barrier bg wave holds it back (0 commits!).
        let half1 = vec![0x33u8; 512 * 1024];
        assert_eq!(
            eng.try_write_sync(ino, 0, &half1, DirectMtimeMode::Now, 0, 1)
                .unwrap()
                .unwrap(),
            512 * 1024
        );
        assert!(
            !eng.has_eligible_bg_dirty(),
            "young 512 KiB partial chunk must not be marked eligible for bg wave"
        );
        assert!(
            eng.bg_flush_sleep_hint(Duration::from_secs(1)) <= PARTIAL_CHUNK_COALESCE_AGE,
            "bg_flush_sleep_hint must cap sleep to PARTIAL_CHUNK_COALESCE_AGE"
        );
        let did_flush = eng.flush_bg_wave().await.unwrap();
        assert!(!did_flush, "non-barrier bg wave must hold back young partial chunk");
        assert_eq!(mock_state.lock().unwrap().commit_calls, 0);
        assert_eq!(eng.dirty_bytes(), 512 * 1024);

        // 2. Write remaining 512 KiB -> chunk 0 is now a full 1 MiB chunk; non-barrier bg wave
        //    flushes the full 1 MiB chunk with 0 GetReadPlanBatch RPCs!
        let half2 = vec![0x44u8; 512 * 1024];
        assert_eq!(
            eng.try_write_sync(ino, 512 * 1024, &half2, DirectMtimeMode::Now, 0, 1)
                .unwrap()
                .unwrap(),
            512 * 1024
        );
        assert!(
            eng.has_eligible_bg_dirty(),
            "completed full 1 MiB chunk must immediately be eligible for bg wave"
        );
        let did_flush = eng.flush_bg_wave().await.unwrap();
        assert!(did_flush, "non-barrier bg wave must flush full 1 MiB chunk");
        {
            let st = mock_state.lock().unwrap();
            assert_eq!(st.commit_calls, 1);
            assert_eq!(st.read_plan_calls, 0);
            assert_eq!(st.committed_writes, vec![(ino, 0, CHUNK as u32)]);
        }
        assert_eq!(eng.dirty_bytes(), 0);

        // 3. Mixed inode: write full chunk 1 (1 MiB) + young partial chunk 2 (256 KiB).
        //    Non-barrier bg wave MUST flush ONLY full chunk 1 and leave chunk 2 in `st.dirty`!
        let chunk1 = vec![0x55u8; CHUNK];
        let chunk2_partial = vec![0x66u8; 256 * 1024];
        eng.try_write_sync(ino, CHUNK as u64, &chunk1, DirectMtimeMode::Now, 0, 1)
            .unwrap()
            .unwrap();
        eng.try_write_sync(
            ino,
            (2 * CHUNK) as u64,
            &chunk2_partial,
            DirectMtimeMode::Now,
            0,
            1,
        )
        .unwrap()
        .unwrap();
        let did_flush = eng.flush_bg_wave().await.unwrap();
        assert!(did_flush);
        assert_eq!(
            eng.dirty_bytes(),
            256 * 1024,
            "young partial tail chunk 2 must stay in st.dirty while full chunk 1 flushed"
        );
        {
            let st = mock_state.lock().unwrap();
            assert_eq!(st.commit_calls, 2);
            assert_eq!(st.read_plan_calls, 0);
            assert_eq!(st.committed_writes.last().copied(), Some((ino, 1, CHUNK as u32)));
        }
        // Append 4 KiB more to partial chunk 2 so `last_touched` is fresh (unaffected by
        // unoptimized debug-build SHA-256 time during the 1 MiB flush above), and verify it
        // remains held back from non-barrier bg waves.
        eng.try_write_sync(
            ino,
            (2 * CHUNK + 256 * 1024) as u64,
            &[0x66u8; 4096],
            DirectMtimeMode::Now,
            0,
            1,
        )
        .unwrap()
        .unwrap();
        assert!(!eng.has_eligible_bg_dirty());
        assert!(!eng.flush_bg_wave().await.unwrap());
        // Verify read-your-writes across committed chunk 1 (not zeroed by residual truncated_to!)
        // and dirty partial chunk 2.
        let got_c1 = eng
            .read_batch(&[ReadRequest {
                ino,
                offset: CHUNK as u64,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert!(got_c1.iter().all(|&b| b == 0x55));

        // 4. Barrier flush flushes the young 260 KiB partial chunk IMMEDIATELY with zero holdback
        //    and 0 additional RMW GetReadPlanBatch RPCs!
        let rp_before_barrier = mock_state.lock().unwrap().read_plan_calls;
        eng.flush(ino, true).await.unwrap();
        assert_eq!(eng.dirty_bytes(), 0);
        {
            let st = mock_state.lock().unwrap();
            assert_eq!(st.commit_calls, 3);
            assert_eq!(st.read_plan_calls, rp_before_barrier);
            assert_eq!(
                st.committed_writes.last().copied(),
                Some((ino, 2, (256 * 1024 + 4096) as u32))
            );
        }

        // 5. Aged partial chunk (>= PARTIAL_CHUNK_COALESCE_AGE) becomes eligible for bg wave
        //    and commits with 0 additional RMW GetReadPlanBatch RPCs.
        let chunk3_partial = vec![0x77u8; 128 * 1024];
        eng.try_write_sync(
            ino,
            (3 * CHUNK) as u64,
            &chunk3_partial,
            DirectMtimeMode::Now,
            0,
            1,
        )
        .unwrap()
        .unwrap();
        assert!(!eng.flush_bg_wave().await.unwrap());
        tokio::time::sleep(PARTIAL_CHUNK_COALESCE_AGE + Duration::from_millis(25)).await;
        assert!(eng.has_eligible_bg_dirty());
        assert!(eng.flush_bg_wave().await.unwrap());
        assert_eq!(eng.dirty_bytes(), 0);
        assert_eq!(mock_state.lock().unwrap().read_plan_calls, rp_before_barrier);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn known_zero_from_persists_across_waves_runs_rmw_on_overwrite_and_clears_on_invalidate() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-known-zero-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        let ino = 6001u64;
        eng.mark_fresh_inode(ino);

        // Wave #1: write & commit full chunk 0 ([0..1M)) -> 0 GetReadPlanBatch RPCs!
        let mut chunk0_expected: Vec<u8> = (0..CHUNK).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
        eng.write_async(ino, 0, &chunk0_expected, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.flush(ino, true).await.unwrap();
        assert_eq!(mock_state.lock().unwrap().read_plan_calls, 0);
        assert_eq!(eng.fresh_inodes.get_known_zero_from(ino), Some(CHUNK as u64));

        // Wave #2: write partial chunk 1 ([1M..1.5M)) AFTER Wave #1 removed `ino` from `st.dirty`
        // -> persistent `known_zero_from` MUST keep GetReadPlanBatch RPCs at 0!
        let chunk1_partial = vec![0x22u8; 512 * 1024];
        eng.write_async(ino, CHUNK as u64, &chunk1_partial, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.flush(ino, true).await.unwrap();
        assert_eq!(
            mock_state.lock().unwrap().read_plan_calls,
            0,
            "Wave #2 partial write past known_zero_from must fire 0 GetReadPlanBatch RPCs"
        );
        assert_eq!(
            eng.fresh_inodes.get_known_zero_from(ino),
            Some((2 * CHUNK) as u64)
        );

        // Partial overwrite of already-committed chunk 0 ([0..4K)) MUST run RMW and preserve [4K..1M)!
        let patch = vec![0xEEu8; 4096];
        chunk0_expected[..4096].copy_from_slice(&patch);
        eng.write_async(ino, 0, &patch, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.flush(ino, true).await.unwrap();
        let rp_after_rmw = mock_state.lock().unwrap().read_plan_calls;
        assert!(
            rp_after_rmw >= 1,
            "partial overwrite of committed chunk 0 must perform RMW GetReadPlanBatch"
        );

        // Cold readback proves [0..4K) was updated and [4K..1M) survived RMW intact!
        eng.drop_read_caches().await.unwrap();
        let got_chunk0 = eng
            .read_batch(&[ReadRequest {
                ino,
                offset: 0,
                size: CHUNK,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got_chunk0, chunk0_expected);

        // `invalidate(ino)` MUST clear `known_zero_from` so external writers never cause stale zero-fill!
        let rp_before_inv = mock_state.lock().unwrap().read_plan_calls;
        eng.invalidate(ino);
        assert!(
            eng.fresh_inodes.get_known_zero_from(ino).is_none(),
            "invalidate(ino) must remove known_zero_from entry"
        );
        eng.write_async(ino, (2 * CHUNK) as u64, &[0x99u8; 64 * 1024], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.flush(ino, true).await.unwrap();
        assert!(
            mock_state.lock().unwrap().read_plan_calls > rp_before_inv,
            "after invalidate(ino), partial write to chunk 2 must fall back to RMW"
        );

        // `truncate(ino, 0)` re-establishes `known_zero_from = 0`; `invalidate(0)` clears all.
        eng.truncate(ino, 0).await.unwrap();
        assert_eq!(eng.fresh_inodes.get_known_zero_from(ino), Some(0));
        eng.invalidate(0);
        assert_eq!(eng.fresh_inodes.known_zero_from_len(), 0);

        // Bounded eviction check: inserting > KNOWN_ZERO_FROM_MAX_ENTRIES stays strictly bounded.
        for i in 1..=(KNOWN_ZERO_FROM_MAX_ENTRIES as u64 + 64) {
            eng.mark_fresh_inode(100_000 + i);
        }
        assert!(
            eng.fresh_inodes.known_zero_from_len() <= KNOWN_ZERO_FROM_MAX_ENTRIES,
            "known_zero_from must stay bounded at KNOWN_ZERO_FROM_MAX_ENTRIES"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn data_engine_caps_pack_buf_pool_to_32_to_128_mib_and_trims_on_idle_flush() {
        // Formula verification across low, middle, default, and high BOS concurrencies.
        assert_eq!(
            compute_pack_buf_pool_cap_bytes(1, 8 * 1024 * 1024),
            32 * 1024 * 1024
        );
        assert_eq!(
            compute_pack_buf_pool_cap_bytes(8, 8 * 1024 * 1024),
            64 * 1024 * 1024
        );
        assert_eq!(
            compute_pack_buf_pool_cap_bytes(16, 8 * 1024 * 1024),
            128 * 1024 * 1024
        );
        assert_eq!(
            compute_pack_buf_pool_cap_bytes(64, 8 * 1024 * 1024),
            128 * 1024 * 1024
        );

        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-pool-cap-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);
        // Embedded default: bos_max_concurrency=16, pack_limit=8 MiB -> capped at 128 MiB (not 512 MiB).
        assert_eq!(eng.buf_pool().max_cached_bytes(), 128 * 1024 * 1024);

        // Simulate burst pre-faulted pool buffers while 1 unrelated checkout remains active, then
        // complete an idle flush -> flush completion must proactively trim idle buffers down to <= 16.
        let held = eng.buf_pool().checkout(512 * 1024);
        let burst: Vec<_> = (0..18)
            .map(|_| eng.buf_pool().checkout(512 * 1024))
            .collect();
        drop(burst);
        assert_eq!(eng.buf_pool().cached_count(), 18);

        eng.write_async(7001, 0, &vec![0x77u8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.flush(7001, true).await.unwrap();
        assert!(
            eng.buf_pool().cached_count() <= 16,
            "idle flush completion must trim PackBufPool to <= 16 warm buffers, got {}",
            eng.buf_pool().cached_count()
        );
        drop(held);
        assert!(eng.buf_pool().cached_count() <= 16);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn embedded_compact_config_wires_all_ram_caps_and_preserves_overrides() {
        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-compact-caps-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        // 1. Default `for_embedded_compact` wires 128 MiB write, 256 MiB read, 128 MiB PackBufPool,
        //    32 MiB PackBlobCache, and 128k DurableLru end-to-end into DataEngine/BosPool/CacheManager.
        let mut cfg = Config::for_embedded_compact(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.normalize_embedded().unwrap();
        assert_eq!(cfg.ram_write_bytes, 128 * 1024 * 1024);
        assert_eq!(cfg.ram_read_bytes, 256 * 1024 * 1024);
        assert_eq!(cfg.pack_buf_pool_max_bytes, 128 * 1024 * 1024);
        assert_eq!(cfg.pack_blob_cache_max_bytes, 32 * 1024 * 1024);
        assert_eq!(cfg.durable_lru_max_digests, 128_000);
        assert_eq!(cfg.bos_max_concurrency, 32);

        let cfg_arc = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            cfg_arc.ram_read_bytes,
            cfg_arc.disk_cache_bytes,
            Arc::clone(&metrics),
        )
        .unwrap();
        let meta = Arc::new(
            MetaClient::new(meta_url.clone(), "tok".to_owned(), 1000, Arc::clone(&metrics))
                .unwrap(),
        );
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cfg_arc, &layout, Arc::clone(&metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            Arc::clone(&cfg_arc),
            meta,
            Arc::clone(&bos),
            Arc::clone(&cache),
            Arc::clone(&metrics),
            layout.max_pack_bytes,
        )
        .unwrap();

        assert_eq!(
            metrics.ram_write_limit_bytes.load(Ordering::Relaxed),
            128 * 1024 * 1024
        );
        assert_eq!(
            metrics.ram_read_limit_bytes.load(Ordering::Relaxed),
            256 * 1024 * 1024
        );
        assert_eq!(eng.buf_pool().max_cached_bytes(), 128 * 1024 * 1024);
        assert_eq!(bos.pack_cache_max_bytes(), 32 * 1024 * 1024);
        assert_eq!(cache.durable_lru_max_digests(), 128_000);
        // Release cache_dir exclusive flock before instantiating a second DataEngine on the same dir.
        drop(eng);

        // 2. Explicit overrides on `for_embedded_compact` are preserved through normalization
        //    and propagated into PackBufPool, PackBlobCache, and DurableLru.
        let mut custom = Config::for_embedded_compact(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        custom.ram_write_bytes = 96 * 1024 * 1024;
        custom.ram_read_bytes = 384 * 1024 * 1024;
        custom.pack_buf_pool_max_bytes = 48 * 1024 * 1024;
        custom.pack_blob_cache_max_bytes = 64 * 1024 * 1024;
        custom.durable_lru_max_digests = 4_096;
        custom.normalize_embedded().unwrap();

        let custom_arc = Arc::new(custom);
        let metrics2 = Arc::new(Metrics::default());
        let cache2 = CacheManager::open_with_durable_cap(
            &cache_dir,
            custom_arc.ram_read_bytes,
            custom_arc.disk_cache_bytes,
            custom_arc.durable_lru_max_digests,
            Arc::clone(&metrics2),
        )
        .unwrap();
        let meta2 = Arc::new(
            MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics2)).unwrap(),
        );
        let bos2 = Arc::new(
            BosPool::from_config_and_layout(&custom_arc, &layout, Arc::clone(&metrics2)).unwrap(),
        );
        let eng2 = DataEngine::new(
            Arc::clone(&custom_arc),
            meta2,
            Arc::clone(&bos2),
            Arc::clone(&cache2),
            Arc::clone(&metrics2),
            layout.max_pack_bytes,
        )
        .unwrap();

        assert_eq!(
            metrics2.ram_write_limit_bytes.load(Ordering::Relaxed),
            96 * 1024 * 1024
        );
        assert_eq!(
            metrics2.ram_read_limit_bytes.load(Ordering::Relaxed),
            384 * 1024 * 1024
        );
        assert_eq!(eng2.buf_pool().max_cached_bytes(), 48 * 1024 * 1024);
        assert_eq!(bos2.pack_cache_max_bytes(), 64 * 1024 * 1024);
        assert_eq!(cache2.durable_lru_max_digests(), 4_096);

        // Verify DurableLru enforces the configured cap.
        let sample_digests: Vec<String> = (0..4_200u32)
            .map(|i| sha256_hex(&i.to_le_bytes()))
            .collect();
        cache2.mark_known_durable(sample_digests);
        assert_eq!(
            metrics2.known_durable_digests.load(Ordering::Relaxed),
            4_096
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn sharded_fresh_and_active_inodes_parity_and_zero_global_state_lock_on_clean_ops() {
        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-sharded-parity-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        let dirty_ino = 8101u64;
        let committed_ino = 8102u64;
        let clean_ino = 8103u64;
        let fresh_ino = 8104u64;
        let trunc_ino = 8105u64;
        let discard_ino = 8106u64;

        // 1. Write & commit `committed_ino` so `recent_commits` is active AND ReadPlanCache + RAM are warm.
        let committed_payload = vec![0x5Au8; 16 * 1024];
        eng.mark_fresh_inode(committed_ino);
        assert!(eng.fresh_inodes.is_fresh(committed_ino));
        eng.write_async(committed_ino, 0, &committed_payload, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        assert!(!eng.fresh_inodes.is_fresh(committed_ino));
        assert!(eng.has_dirty_inode(committed_ino));
        assert_eq!(eng.pending_size(committed_ino), (16 * 1024, 0));

        eng.flush(committed_ino, true).await.unwrap();
        assert!(!eng.has_dirty_inode(committed_ino));
        assert_eq!(
            eng.pending_size(committed_ino),
            (0, PENDING_FLAG_RECENT_COMMIT)
        );
        // `mark_fresh_inode` on a recently committed inode must be rejected.
        eng.mark_fresh_inode(committed_ino);
        assert!(!eng.fresh_inodes.is_fresh(committed_ino));

        // 2. Keep `dirty_ino` dirty so `dirty_ino_count > 0 && recent_commits_count > 0`
        //    (matching active Bazel build steady state!).
        eng.write_async(dirty_ino, 0, &[0x11u8; 8192], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        assert!(eng.has_dirty_inode(dirty_ino));
        assert_eq!(eng.pending_size(dirty_ino), (8192, 0));
        // `mark_fresh_inode` on a dirty inode must be ignored.
        eng.mark_fresh_inode(dirty_ino);
        assert!(!eng.fresh_inodes.is_fresh(dirty_ino));

        // 3. HOLD the global `DataEngine::state` mutex exclusively and prove that ALL sharded
        //    clean-metadata & fresh-inode operations complete immediately without touching it!
        {
            let _global_lock_held = eng.state.lock().unwrap();
            let eng_bg = Arc::clone(&eng);
            let expected_committed = committed_payload.clone();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let handle = std::thread::spawn(move || {
                // Clean inode checks never touch global `state.lock()`.
                assert!(!eng_bg.has_dirty_inode(clean_ino));
                assert_eq!(eng_bg.pending_size(clean_ino), (0, 0));
                // Dirty inode `has_dirty_inode` resolves directly from 64-sharded set!
                assert!(eng_bg.has_dirty_inode(dirty_ino));
                // Recently committed (clean) inode `pending_size` resolves directly from shard!
                assert!(!eng_bg.has_dirty_inode(committed_ino));
                assert_eq!(
                    eng_bg.pending_size(committed_ino),
                    (0, PENDING_FLAG_RECENT_COMMIT)
                );
                // `mark_fresh_inode` + `invalidate` + clean `discard` NEVER touch global state!
                eng_bg.mark_fresh_inode(fresh_ino);
                assert!(eng_bg.fresh_inodes.is_fresh(fresh_ino));
                assert_eq!(eng_bg.fresh_inodes.get_known_zero_from(fresh_ino), Some(0));
                eng_bg.invalidate(fresh_ino);
                assert!(!eng_bg.fresh_inodes.is_fresh(fresh_ino));
                assert_eq!(eng_bg.fresh_inodes.get_known_zero_from(fresh_ino), None);
                eng_bg.mark_fresh_inode(clean_ino);
                eng_bg.discard(clean_ino);
                assert!(!eng_bg.fresh_inodes.is_fresh(clean_ino));
                assert_eq!(eng_bg.fresh_inodes.get_known_zero_from(clean_ino), None);
                // Fast synchronous RAM read on committed inode NEVER touches global state!
                let got = eng_bg
                    .try_read_from_ram_sync(committed_ino, 0, expected_committed.len())
                    .expect("RAM-hot committed inode must serve synchronously while state mutex is held");
                assert_eq!(got, expected_committed);
                let _ = tx.send(());
            });
            rx.recv_timeout(Duration::from_secs(2))
                .expect("sharded clean/fresh/RAM operations must NEVER block on global state mutex");
            handle.join().unwrap();
        }

        // 4. Verify parity on `truncate(ino, 0)` clearing dirty + updating `known_zero_from`.
        eng.write_async(trunc_ino, 0, &[0x22u8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        assert!(eng.has_dirty_inode(trunc_ino));
        assert_eq!(eng.pending_size(trunc_ino), (4096, 0));
        eng.truncate(trunc_ino, 0).await.unwrap();
        assert!(!eng.has_dirty_inode(trunc_ino));
        assert_eq!(eng.pending_size(trunc_ino), (0, 0));
        assert_eq!(eng.fresh_inodes.get_known_zero_from(trunc_ino), Some(0));

        // 5. Verify parity on `discard` of both dirty and recently-committed inodes.
        eng.write_async(discard_ino, 0, &[0x33u8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        assert!(eng.has_dirty_inode(discard_ino));
        eng.discard(discard_ino);
        assert!(!eng.has_dirty_inode(discard_ino));
        assert_eq!(eng.pending_size(discard_ino), (0, 0));

        eng.discard(committed_ino);
        assert_eq!(
            eng.pending_size(committed_ino),
            (0, 0),
            "discard must clear recent_commits mirror in active_inodes shard"
        );

        // 6. Flush remaining dirty inode and confirm global/sharded counts return to clean.
        eng.flush(dirty_ino, true).await.unwrap();
        assert!(!eng.has_dirty_inode(dirty_ino));
        assert_eq!(eng.pending_size(dirty_ino), (0, PENDING_FLAG_RECENT_COMMIT));

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn try_read_from_ram_sync_hits_ram_hot_plans_and_falls_back_on_dirty_miss_or_stale_gen() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-ram-sync-read-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        let ino = 9201u64;
        // Write a 1.5 MiB file spanning 2 chunks (chunk 0 = 1 MiB, chunk 1 = 512 KiB).
        let payload: Vec<u8> = (0..(CHUNK + 512 * 1024))
            .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8)
            .collect();
        eng.mark_fresh_inode(ino);
        eng.write_async(ino, 0, &payload, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();

        // 1. Dirty inode -> MUST return None so caller falls back to dirty overlay path!
        assert!(
            eng.try_read_from_ram_sync(ino, 0, 4096).is_none(),
            "dirty inode must return None from try_read_from_ram_sync"
        );

        // 2. Flush commits both chunks, populates ReadPlanCache AND Tier-1 RAM Read LRU.
        eng.flush(ino, true).await.unwrap();
        let rp_before = mock_state.lock().unwrap().read_plan_calls;

        // 3. Verify synchronous execution on a plain OS thread (NO Tokio runtime!) covering:
        //    - single-chunk slice read (fast path),
        //    - multi-chunk spanning read (batch RAM path),
        //    - tail read clamped at EOF,
        //    - read past EOF -> Some(empty Vec),
        //    - zero-length read -> Some(empty Vec),
        //    - generation verification (accepts matching gen, rejects higher gen & u64::MAX).
        let eng_thread = Arc::clone(&eng);
        let expected_full = payload.clone();
        std::thread::spawn(move || {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "try_read_from_ram_sync must run outside any Tokio runtime"
            );

            // Single-chunk interior slice.
            let slice1 = eng_thread
                .try_read_from_ram_sync(ino, 4096, 65_536)
                .expect("single-chunk RAM hit");
            assert_eq!(slice1, expected_full[4096..4096 + 65_536]);

            // Multi-chunk spanning read across chunk 0 -> chunk 1 boundary.
            let span_off = (CHUNK - 16_384) as u64;
            let span_len = 49_152usize;
            let slice2 = eng_thread
                .try_read_from_ram_sync(ino, span_off, span_len)
                .expect("multi-chunk spanning RAM hit");
            assert_eq!(
                slice2,
                expected_full[span_off as usize..span_off as usize + span_len]
            );

            // Tail read requesting past EOF clamps cleanly to file_size.
            let tail_off = (expected_full.len() - 4096) as u64;
            let tail = eng_thread
                .try_read_from_ram_sync(ino, tail_off, 16_384)
                .expect("EOF-clamped RAM hit");
            assert_eq!(tail, expected_full[tail_off as usize..]);

            // Read starting at/past EOF returns Some(empty).
            let at_eof = eng_thread
                .try_read_from_ram_sync(ino, expected_full.len() as u64, 4096)
                .expect("at-EOF cached plan hit");
            assert!(at_eof.is_empty());

            // Zero-length read returns Some(empty).
            assert_eq!(eng_thread.try_read_from_ram_sync(ino, 0, 0), Some(Vec::new()));

            // Generation verification: mock server bumped gen to 2 across 2 chunks.
            let verified_ok = eng_thread
                .try_read_from_ram_sync_verified(ino, 0, 4096, Some(2))
                .expect("min_generation <= cached gen must hit");
            assert_eq!(verified_ok, expected_full[..4096]);
            assert!(
                eng_thread
                    .try_read_from_ram_sync_verified(ino, 0, 4096, Some(99))
                    .is_none(),
                "min_generation > cached gen must miss and invalidate stale plan"
            );
        })
        .join()
        .unwrap();

        // Zero server RPCs occurred during all synchronous RAM reads above!
        assert_eq!(
            mock_state.lock().unwrap().read_plan_calls,
            rp_before,
            "try_read_from_ram_sync must never issue GetReadPlanBatch RPCs"
        );

        // 4. Re-populate ReadPlanCache via normal read_batch, then evict Tier-1 RAM only:
        //    even though ReadPlanCache + NVMe CAS still have the file, `try_read_from_ram_sync`
        //    MUST return `None` on Tier-1 RAM miss (zero disk I/O)!
        let _ = eng
            .read_batch(&[ReadRequest {
                ino,
                offset: 0,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert!(eng.try_read_from_ram_sync(ino, 0, 4096).is_some());

        eng.cache().clear_ram_only();
        assert!(
            eng.try_read_from_ram_sync(ino, 0, 4096).is_none(),
            "Tier-1 RAM miss must return None without touching NVMe CAS"
        );

        // 5. Re-warm Tier-1 RAM via normal read_batch, then invalidate ReadPlanCache -> must miss.
        let _ = eng
            .read_batch(&[ReadRequest {
                ino,
                offset: 0,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert!(eng.try_read_from_ram_sync(ino, 0, 4096).is_some());

        eng.invalidate(ino);
        assert!(
            eng.try_read_from_ram_sync(ino, 0, 4096).is_none(),
            "ReadPlanCache miss must return None"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn single_item_permanent_error_isolates_wave_quarantines_bad_inode_and_surfaces_on_fsync() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-wave-isolation-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url.clone(), &workdir);

        // 1. Write 600 distinct inodes split across TWO `commit_batch` sub-batches
        //    (512 writes on mount 1 + 88 writes on mount 2) inside ONE flush wave.
        //    Poison inode #10 in sub-batch 1 with EACCES and inode #550 in sub-batch 2 with EINVAL.
        let base_ino = 50_000u64;
        let bad_ino_eacces = base_ino + 10;
        let bad_ino_einval = base_ino + 550;
        {
            let mut st = mock_state.lock().unwrap();
            st.forced_commit_errno.insert(bad_ino_eacces, libc::EACCES);
            st.forced_commit_errno.insert(bad_ino_einval, libc::EINVAL);
        }
        for i in 0..600u64 {
            let ino = base_ino + i;
            let mount_id = if i < 512 { 1 } else { 2 };
            let mut buf = vec![((i & 0xFF) as u8).wrapping_add(1); 4096];
            buf[0..8].copy_from_slice(&ino.to_le_bytes());
            eng.mark_fresh_inode(ino);
            eng.write_async(ino, 0, &buf, DirectMtimeMode::Now, 0, mount_id)
                .await
                .unwrap();
        }

        // Background flush MUST commit ALL 598 healthy inodes across BOTH sub-batches,
        // quarantine ONLY the 2 bad inodes, and leave `st.dirty` completely drained!
        eng.flush(0, false).await.unwrap();
        assert_eq!(
            mock_state.lock().unwrap().commit_calls,
            2,
            "wave must span 2 commit_batch sub-batches and NOT abort sub-batch 2 after sub-batch 1 EACCES"
        );
        assert_eq!(eng.dirty_bytes(), 0, "quarantined inodes must not remain in st.dirty");
        assert!(!eng.has_dirty_inode(bad_ino_eacces));
        assert!(!eng.has_dirty_inode(bad_ino_einval));
        {
            let st = mock_state.lock().unwrap();
            assert_eq!(
                st.inodes.len(),
                598,
                "all 598 healthy inodes across both 512-write sub-batches must commit"
            );
            assert!(!st.inodes.contains_key(&bad_ino_eacces));
            assert!(!st.inodes.contains_key(&bad_ino_einval));
        }
        assert_eq!(
            eng.metrics()
                .writeback_permanent_errors_total
                .load(Ordering::Relaxed),
            2
        );
        assert!(
            eng.metrics()
                .render_prometheus()
                .contains("dtfs_clientd_writeback_permanent_errors_total 2")
        );

        // Next background wave MUST NOT livelock or re-issue any commit_batch RPCs!
        let calls_after_wave1 = mock_state.lock().unwrap().commit_calls;
        assert!(!eng.flush_bg_wave().await.unwrap());
        assert_eq!(mock_state.lock().unwrap().commit_calls, calls_after_wave1);

        // Quarantined errno MUST surface on that inode's next flush/fsync, then clear!
        let err1 = eng.flush(bad_ino_eacces, true).await.unwrap_err();
        assert_eq!(err1.code, libc::EACCES);
        eng.flush(bad_ino_eacces, true)
            .await
            .expect("second flush after surfacing quarantined error must succeed");

        // `discard(bad_ino_einval)` MUST clear the sticky writeback error!
        eng.discard(bad_ino_einval);
        eng.flush(bad_ino_einval, true)
            .await
            .expect("discard must clear quarantined writeback error");

        // 2. Partial-commit restore on mid-wave RPC failure:
        //    Write 600 fresh inodes across 2 sub-batches (512 on mount 1 + 88 on mount 2),
        //    inject HTTP 500 EIO on the 2nd sub-batch.
        //    Sub-batch 1's 512 committed inodes MUST NOT be restored or replayed!
        let base_ino2 = 60_000u64;
        let next_commit_call = mock_state.lock().unwrap().commit_calls + 1;
        mock_state
            .lock()
            .unwrap()
            .fail_commit_http_on_call
            .insert(next_commit_call + 1); // 2nd sub-batch fails
        for i in 0..600u64 {
            let ino = base_ino2 + i;
            let mount_id = if i < 512 { 1 } else { 2 };
            let mut buf = vec![((i & 0xFF) as u8).wrapping_add(7); 4096];
            buf[0..8].copy_from_slice(&ino.to_le_bytes());
            eng.mark_fresh_inode(ino);
            eng.write_async(ino, 0, &buf, DirectMtimeMode::Now, 0, mount_id)
                .await
                .unwrap();
        }
        let writes_before = mock_state.lock().unwrap().committed_writes.len();
        let mid_err = eng.flush(0, true).await.unwrap_err();
        assert_eq!(mid_err.code, libc::EIO);
        assert_eq!(
            mock_state.lock().unwrap().committed_writes.len() - writes_before,
            512,
            "first sub-batch of 512 inodes committed cleanly"
        );
        assert_eq!(
            eng.dirty_bytes(),
            88 * 4096,
            "restore_uncommitted_batch must restore ONLY the 88 uncommitted inodes, NEVER the 512 committed ones"
        );
        // Retry commits ONLY the remaining 88 inodes (ZERO duplicate replay of the first 512!).
        eng.flush(0, true).await.unwrap();
        assert_eq!(eng.dirty_bytes(), 0);
        assert_eq!(
            mock_state.lock().unwrap().committed_writes.len() - writes_before,
            600,
            "total committed writes across partial failure + retry must equal exactly 600 (no replay)"
        );

        // 3. Premature drop(data) regression guard: when `skip_disk_cas = true` (>= 512 chunks)
        //    AND `ram_read_bytes = 0` (RAM LRU evicts everything immediately), an ESTALE commit
        //    response MUST still self-heal from retained chunk bytes!
        let workdir_nocache = workdir.join("nocache");
        let cache_dir_nc = workdir_nocache.join("cache");
        let bos_dir_nc = workdir_nocache.join("bos");
        std::fs::create_dir_all(&cache_dir_nc).unwrap();
        std::fs::create_dir_all(&bos_dir_nc).unwrap();
        let mut cfg_nc = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir_nc.to_string_lossy().to_string(),
        );
        cfg_nc.ram_read_bytes = 0;
        cfg_nc.disk_cache_bytes = 0;
        cfg_nc.normalize_embedded().unwrap();
        let cfg_nc = Arc::new(cfg_nc);
        let metrics_nc = Arc::new(Metrics::default());
        let cache_nc = CacheManager::open(&cache_dir_nc, 0, 0, Arc::clone(&metrics_nc)).unwrap();
        let meta_nc = Arc::new(
            MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics_nc)).unwrap(),
        );
        let bos_nc = Arc::new(BosPool::new_local(bos_dir_nc, 8, Arc::clone(&metrics_nc)).unwrap());
        let eng_nc = DataEngine::new(
            cfg_nc,
            meta_nc,
            bos_nc,
            cache_nc,
            Arc::clone(&metrics_nc),
            DIRECT_MAX_PACK_BYTES,
        )
        .unwrap();

        let base_ino3 = 70_000u64;
        mock_state
            .lock()
            .unwrap()
            .forced_commit_errno_once
            .insert(base_ino3 + 5, libc::ESTALE);
        for i in 0..520u64 {
            let ino = base_ino3 + i;
            let mut buf = vec![((i & 0xFF) as u8).wrapping_add(13); 4096];
            buf[0..8].copy_from_slice(&ino.to_le_bytes());
            eng_nc.mark_fresh_inode(ino);
            eng_nc
                .write_async(ino, 0, &buf, DirectMtimeMode::Now, 0, 1)
                .await
                .unwrap();
        }
        eng_nc
            .flush(0, true)
            .await
            .expect("ESTALE self-healing must succeed via retained chunk bytes even when ram_read_bytes=0 and skip_disk_cas=true");
        assert!(
            metrics_nc
                .stale_digest_reuploads_total
                .load(Ordering::Relaxed)
                >= 1
        );
        assert!(mock_state.lock().unwrap().inodes.contains_key(&(base_ino3 + 5)));

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn punch_and_overwrite_commit_bytes_and_disjoint_page_changes_together() {
        let (url, server, task) = spawn_wave2_mock_server().await;
        let root = std::env::temp_dir().join(format!(
            "dtfs-punch-{}-{}", std::process::id(), STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _) = build_test_engine(url, &root);
        let ino = 81_001;
        let mut expected = vec![0x4d; 4 * OVERLAY_PAGE + 3];
        eng.mark_fresh_inode(ino);
        eng.write(ino, 0, &expected, DirectMtimeMode::Now, 0, 1).unwrap();
        eng.write_async(ino, 1, &vec![0; 3 * OVERLAY_PAGE + 2], DirectMtimeMode::Punch, 10, 1)
            .await.unwrap();
        expected[1..3 * OVERLAY_PAGE + 3].fill(0);
        let claimed = eng.try_claim_wave_locked(WaveTarget::Single(ino), true, false, false, false);
        assert!(matches!(&claimed, ClaimWave::Batch(_, _)));
        // An explicit zero in the punched page counts as a new allocation.
        eng.write(ino, 8193, &[0], DirectMtimeMode::Now, 0, 1).unwrap();
        let tail = 3 * OVERLAY_PAGE + 1;
        expected[tail..].fill(0);
        eng.write_async(ino, tail as u64, &expected[tail..], DirectMtimeMode::PunchTail, 11, 1)
            .await.unwrap();
        // Cancel the old frozen batch after both newer updates landed.
        drop(claimed);
        eng.flush(ino, true).await.unwrap();
        let write = server.lock().unwrap().last_commit.clone().unwrap();
        assert_eq!(server.lock().unwrap().committed_writes.len(), 1);
        assert_eq!(write.digest, sha256_hex(&expected));
        assert_eq!(write.mtime_mode, DirectMtimeMode::Set);
        assert_eq!(write.mtime_ns, 11);
        assert_eq!(write.written_pages, Some([0b01101, 0, 0, 0]));
        assert_eq!(write.punched_pages, Some([0b10010, 0, 0, 0]));
        assert!(write.validate().is_ok());
        assert_eq!(eng.dirty_bytes(), 0);
        task.abort();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn pending_enoent_and_truncate_tail_do_not_allocate_synthetic_prefix_pages() {
        let (url, server, task) = spawn_wave2_mock_server().await;
        let root = std::env::temp_dir().join(format!(
            "dtfs-sparse-retry-{}-{}", std::process::id(), STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _) = build_test_engine(url, &root);
        let ino = 81_002;
        server.lock().unwrap().forced_commit_errno.insert(ino, libc::ENOENT);
        eng.mark_fresh_inode(ino);
        eng.write(ino, 12288, b"abc", DirectMtimeMode::Now, 0, 1).unwrap();
        eng.flush(0, false).await.unwrap();
        assert_eq!(eng.pending_enoent_bytes(), 12291);
        server.lock().unwrap().forced_commit_errno.clear();
        eng.write(ino, 12289, b"X", DirectMtimeMode::Now, 0, 1).unwrap();
        eng.flush(ino, true).await.unwrap();
        let write = server.lock().unwrap().last_commit.clone().unwrap();
        let mut expected = vec![0; 12288];
        expected.extend_from_slice(b"aXc");
        assert_eq!(write.digest, sha256_hex(&expected));
        assert_eq!(write.written_pages, Some([8, 0, 0, 0]));
        assert_eq!(eng.pending_enoent_bytes(), 0);

        // A clean retained prefix is just a materialization of the old base.
        eng.truncate_tail_chunk(ino, 8193, &[0; 8193], 1).await.unwrap();
        let clean = server.lock().unwrap().last_commit.clone().unwrap();
        assert!(clean.exact_size);
        assert_eq!(clean.written_pages, Some([0; 4]));
        assert_eq!(clean.punched_pages, None);
        // A dirty byte inside a later retained prefix must still be published.
        eng.write(ino, 4096, b"y", DirectMtimeMode::Now, 0, 1).unwrap();
        let mut prefix = vec![0; 4097];
        prefix[4096] = b'y';
        eng.truncate_tail_chunk(ino, 4097, &prefix, 1).await.unwrap();
        let dirty = server.lock().unwrap().last_commit.clone().unwrap();
        assert_eq!(dirty.digest, sha256_hex(&prefix));
        assert_eq!(dirty.written_pages, Some([2, 0, 0, 0]));
        assert_eq!(eng.dirty_bytes(), 0);
        task.abort();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn pending_enoent_enforces_hard_byte_cap_and_evicts_oldest_entries() {
        // 1. Verify default byte-cap formula clamping `[16 MiB, 128 MiB]`.
        assert_eq!(
            compute_max_pending_enoent_bytes(8 * 1024 * 1024),
            16 * 1024 * 1024
        );
        assert_eq!(
            compute_max_pending_enoent_bytes(128 * 1024 * 1024),
            64 * 1024 * 1024
        );
        assert_eq!(
            compute_max_pending_enoent_bytes(512 * 1024 * 1024),
            128 * 1024 * 1024
        );

        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-pending-enoent-cap-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);
        assert_eq!(eng.max_pending_enoent_bytes(), 128 * 1024 * 1024);

        // Configure tight 32 KiB cap and enqueue 12 x 4 KiB ENOENT chunks (48 KiB total).
        eng.set_max_pending_enoent_bytes_for_test(32 * 1024);
        let base_ino = 80_000u64;
        for i in 0..12u64 {
            let ino = base_ino + i;
            mock_state
                .lock()
                .unwrap()
                .forced_commit_errno
                .insert(ino, libc::ENOENT);
            let mut buf = vec![(i as u8).wrapping_add(0x30); 4096];
            buf[0..8].copy_from_slice(&ino.to_le_bytes());
            eng.mark_fresh_inode(ino);
            eng.write_async(ino, 0, &buf, DirectMtimeMode::Now, 0, 1)
                .await
                .unwrap();
        }
        // Non-barrier flush parks ENOENT items in `st.pending_enoent` and enforces the 32 KiB cap.
        eng.flush(0, false).await.unwrap();

        assert!(
            eng.pending_enoent_bytes() <= 32 * 1024,
            "pending_enoent_bytes={} must be <= 32 KiB cap",
            eng.pending_enoent_bytes()
        );
        assert_eq!(eng.pending_enoent_bytes(), 32 * 1024);
        assert_eq!(
            eng.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
            8
        );
        assert_eq!(
            eng.metrics()
                .enoent_commit_drops_total
                .load(Ordering::Relaxed),
            4,
            "oldest 4 entries must be evicted to honor 32 KiB cap"
        );
        assert_eq!(
            eng.dirty_bytes(),
            32 * 1024,
            "total_dirty_bytes must account for pending_enoent_bytes"
        );
        // Oldest 4 inodes evicted; newest 8 inodes still retain exact read-your-writes!
        for i in 0..4u64 {
            assert!(!eng.has_dirty_inode(base_ino + i));
        }
        for i in 4..12u64 {
            let ino = base_ino + i;
            assert!(eng.has_dirty_inode(ino));
            let got = eng
                .read_batch(&[ReadRequest {
                    ino,
                    offset: 0,
                    size: 4096,
                }])
                .await
                .pop()
                .unwrap()
                .unwrap();
            let mut expected = vec![(i as u8).wrapping_add(0x30); 4096];
            expected[0..8].copy_from_slice(&ino.to_le_bytes());
            assert_eq!(got, expected);
        }

        // Clear ENOENT -> barrier flush commits all 8 surviving entries and zeroes byte tracking!
        mock_state.lock().unwrap().forced_commit_errno.clear();
        eng.flush(0, true).await.unwrap();
        assert_eq!(eng.pending_enoent_bytes(), 0);
        assert_eq!(eng.dirty_bytes(), 0);
        assert_eq!(
            eng.metrics().pending_enoent_chunks.load(Ordering::Relaxed),
            0
        );
        assert_eq!(mock_state.lock().unwrap().inodes.len(), 8);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[test]
    fn spill_queue_compaction_bounds_repeated_keys_while_anchor_stays_dirty() {
        let mut st = WriteState::new();
        let mut di = DirtyInode::new(1, DirectMtimeMode::Now, 0);
        let mut dc = DirtyChunk::new_ram();
        if let ChunkStorage::Ram(ref mut spans) = dc.storage {
            spans.insert(0, &[7]);
        }
        di.chunks.insert(0, dc);
        st.insert_dirty_inode(1, di.clone());
        for _ in 0..12_000 {
            st.insert_dirty_inode(2, di.clone());
            assert!(st.ram_spill_queue.len() <= 4096);
            st.remove_dirty_inode(2);
        }
        st.insert_dirty_inode(2, di);
        st.compact_ram_spill_queue();
        assert_eq!(st.ram_spill_queue, [(1, 0), (2, 0)]);
    }

    #[tokio::test]
    async fn long_run_50k_inode_churn_keeps_write_state_and_spill_queue_strictly_bounded() {
        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-writebuf-50k-churn-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // Pin ONE anchor inode in `st.dirty` so `st.dirty` NEVER becomes empty across the
        // entire 50,000-inode churn cycle (this previously caused `ram_spill_queue` to grow
        // linearly without bound whenever total dirty RAM stayed below `ram_write_bytes`!).
        let anchor_ino = 90_000u64;
        let anchor_data = vec![0xA5u8; 512];
        eng.mark_fresh_inode(anchor_ino);
        eng.write_async(anchor_ino, 0, &anchor_data, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();

        let payload = vec![0x42u8; 128];
        let mut max_spill_queue_len = 0usize;
        for i in 0..50_000u64 {
            let ino = 100_000 + i;
            eng.mark_fresh_inode(ino);
            eng.write_async(ino, 0, &payload, DirectMtimeMode::Now, 0, 1)
                .await
                .unwrap();
            if i % 5 == 0 {
                eng.truncate(ino, 0).await.unwrap();
            }
            if i % 100 == 0 {
                // Periodically exercise flush + recent_commits + recent_commit_order!
                eng.flush(ino, true).await.unwrap();
            } else {
                eng.discard(ino);
            }
            if i % 5_000 == 4_999 {
                let st = eng.state.lock().unwrap();
                max_spill_queue_len = max_spill_queue_len.max(st.ram_spill_queue.len());
            }
        }

        // Before maintenance: `ram_spill_queue` must already be bounded by amortized compaction
        // (far below 50,000!).
        assert!(
            max_spill_queue_len <= 8_192,
            "ram_spill_queue leaked under continuous non-empty dirty churn: max_len={max_spill_queue_len}"
        );

        // Run maintenance and assert every map/queue in WriteState, ActiveInodeShards,
        // and FreshInodeShards is strictly bounded!
        eng.run_maintenance();

        {
            let st = eng.state.lock().unwrap();
            assert_eq!(st.dirty.len(), 1, "only anchor inode should remain dirty");
            assert!(
                st.ram_spill_queue.len() <= 2,
                "ram_spill_queue after maintenance should hold only live anchor chunk, got {}",
                st.ram_spill_queue.len()
            );
            assert!(
                st.ram_spill_queue.capacity() <= 4_096,
                "ram_spill_queue capacity should stay bounded, got {}",
                st.ram_spill_queue.capacity()
            );
            assert!(st.discard_epochs.is_empty());
            assert!(st.truncate_epochs.is_empty());
            assert_eq!(st.dirty_ino_refs.len(), 1);
            assert!(st.inflight_inos.is_empty());
            assert!(st.pending_enoent.is_empty());
            assert!(st.recent_commits.len() <= RECENT_COMMIT_MAX_ENTRIES);
            assert!(st.recent_commit_order.len() <= RECENT_COMMIT_MAX_ENTRIES * 2);
        }
        {
            let dirty_mirror_total: usize = eng
                .active_inodes
                .shards
                .iter()
                .map(|s| s.read().unwrap().dirty.len())
                .sum();
            let recent_mirror_total: usize = eng
                .active_inodes
                .shards
                .iter()
                .map(|s| s.read().unwrap().recent.len())
                .sum();
            assert_eq!(dirty_mirror_total, 1, "active_inodes.dirty_inos leaked");
            assert!(recent_mirror_total <= RECENT_COMMIT_MAX_ENTRIES);
        }
        {
            let fresh_total: usize = eng
                .fresh_inodes
                .shards
                .iter()
                .map(|s| s.read().unwrap().fresh.len())
                .sum();
            let kzf_total: usize = eng
                .fresh_inodes
                .shards
                .iter()
                .map(|s| s.read().unwrap().known_zero_from.len())
                .sum();
            let kzf_order_total: usize = eng
                .fresh_inodes
                .shards
                .iter()
                .map(|s| s.read().unwrap().known_zero_from_order.len())
                .sum();
            assert!(fresh_total <= 2, "fresh_inodes leaked: {fresh_total}");
            // Only the 500 flushed inodes + 1 dirty anchor remain (all 49,500 discarded inodes cleaned!).
            assert_eq!(kzf_total, 501, "known_zero_from leaked: {kzf_total}");
            assert!(
                kzf_order_total <= KNOWN_ZERO_FROM_PER_SHARD_MAX * INODE_STATE_SHARDS * 2,
                "known_zero_from_order leaked: {kzf_order_total}"
            );
        }

        // Anchor inode must still read back exact bytes!
        let got_anchor = eng
            .read_batch(&[ReadRequest {
                ino: anchor_ino,
                offset: 0,
                size: 512,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got_anchor, anchor_data);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn single_inode_large_file_parallel_multi_wave_upload_adaptive_4m_stripes_and_posix_safety() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        mock_state.lock().unwrap().commit_delay_ms = 40;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-multiwave-large-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // 1. Write 36 MiB + 4 KiB tail to 1 single inode (`ino = 9001`).
        let mut expected_hasher = Sha256::new();
        for c in 0u64..36 {
            let mut blk = vec![((c * 31 + 5) & 0xFF) as u8; CHUNK];
            blk[0..8].copy_from_slice(&c.to_le_bytes());
            expected_hasher.update(&blk);
            eng.write_async_with_fresh(9001, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 1, c == 0)
                .await
                .unwrap();
        }
        let tail = vec![0xE5u8; 4096];
        expected_hasher.update(&tail);
        eng.write_async(9001, 36 * (CHUNK as u64), &tail, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let expected_sha = hex::encode(expected_hasher.finalize());

        eng.flush(9001, true).await.unwrap();

        // Must have overlapped >= 2 concurrent disjoint full-chunk waves on the SAME inode!
        assert!(
            eng.max_single_inode_inflight_waves() >= 2,
            "36 MiB single-inode barrier flush must run concurrent disjoint waves, max_waves={}",
            eng.max_single_inode_inflight_waves()
        );
        // Adaptive 4 MiB stripe pack sizing for 16..=128 MiB single-inode burst.
        let pack_sizes = mock_state.lock().unwrap().pack_sizes_seen.clone();
        assert!(!pack_sizes.is_empty());
        assert!(
            pack_sizes.iter().all(|&sz| sz <= 4 * CHUNK),
            "16..=128 MiB single-inode burst must use adaptive <= 4 MiB stripe packs, got {:?}",
            pack_sizes
        );

        // Cold readback SHA-256 must match byte-for-byte!
        eng.drop_read_caches().await.unwrap();
        let got_sha = eng
            .compute_file_sha256(9001, 36 * (CHUNK as u64) + 4096)
            .await
            .unwrap();
        assert_eq!(got_sha, Some(expected_sha));

        // 2. POSIX safety: concurrent overwrite to chunk 0 + truncate during a 32 MiB flush.
        for c in 0u64..32 {
            let blk = vec![((c + 1) & 0xFF) as u8; CHUNK];
            eng.write_async_with_fresh(9002, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 1, c == 0)
                .await
                .unwrap();
        }
        let eng_flush = Arc::clone(&eng);
        let flush_task = tokio::spawn(async move { eng_flush.flush(9002, true).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        // Overwrite chunk 0 and truncate to 5 MiB + 123 bytes concurrently:
        // `eng.truncate` waits for inflight multi-wave uploads to complete first, then the FUSE
        // layer applies authoritative server SETATTR(size = final_len) — NO late wave may ever
        // resurrect the old 32 MiB size!
        let overwrite = vec![0x99u8; 8192];
        eng.write_async(9002, 0, &overwrite, DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let final_len = 5 * (CHUNK as u64) + 123;
        eng.truncate(9002, final_len).await.unwrap();
        {
            let mut st = mock_state.lock().unwrap();
            if let Some(entry) = st.inodes.get_mut(&9002) {
                entry.0 = final_len;
                entry.1 += 1;
                entry.2.retain(|&c, _| c * (CHUNK as u64) < final_len);
            }
        }
        flush_task.await.unwrap().unwrap();
        eng.flush(9002, true).await.unwrap();

        eng.drop_read_caches().await.unwrap();
        let head = eng
            .read_batch(&[ReadRequest {
                ino: 9002,
                offset: 0,
                size: 8192,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(head, overwrite);
        let end_read = eng
            .read_batch(&[ReadRequest {
                ino: 9002,
                offset: 5 * (CHUNK as u64),
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(end_read.len(), 123);
        assert!(end_read.iter().all(|&b| b == 6u8));

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn barrier_flush_coalescer_batches_concurrent_small_files_and_isolates_errors() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        {
            let mut st = mock_state.lock().unwrap();
            st.commit_delay_ms = 25;
            // Inject permanent EACCES on ONLY one bad inode (`9105`) among 24 concurrent callers.
            st.forced_commit_errno.insert(9105, libc::EACCES);
        }
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-barrier-coalesce-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        for ino in 9100..9124u64 {
            let payload = vec![((ino - 9100) as u8).wrapping_mul(9).wrapping_add(1); 4096];
            eng.write_async_with_fresh(ino, 0, &payload, DirectMtimeMode::Now, 0, 1, true)
                .await
                .unwrap();
        }

        // Launch 24 concurrent barrier flushes simultaneously (simulating SharedCoherent close storm).
        let mut set = tokio::task::JoinSet::new();
        for ino in 9100..9124u64 {
            let e = Arc::clone(&eng);
            set.spawn(async move { (ino, e.flush(ino, true).await) });
        }
        let mut outcomes: HashMap<u64, Result<()>> = HashMap::new();
        while let Some(res) = set.join_next().await {
            let (ino, r) = res.unwrap();
            outcomes.insert(ino, r);
        }

        // Bad inode fails with EACCES; ALL 23 healthy sibling inodes succeed!
        assert_eq!(
            outcomes[&9105].as_ref().unwrap_err().code,
            libc::EACCES,
            "poisoned inode 9105 must fail with EACCES"
        );
        for ino in 9100..9124u64 {
            if ino == 9105 {
                continue;
            }
            assert!(
                outcomes[&ino].is_ok(),
                "healthy sibling ino={ino} must NOT fail due to poisoned 9105: {:?}",
                outcomes[&ino]
            );
        }

        let commit_calls = mock_state.lock().unwrap().commit_calls;
        assert!(
            commit_calls <= 6,
            "BarrierFlushCoalescer must coalesce 24 concurrent small-file barriers into <= 6 commit-batch RPCs, got {commit_calls}"
        );

        // Verify healthy siblings committed byte-for-byte on cold readback.
        eng.drop_read_caches().await.unwrap();
        for ino in [9100u64, 9104, 9106, 9123] {
            let got = eng
                .read_batch(&[ReadRequest {
                    ino,
                    offset: 0,
                    size: 4096,
                }])
                .await
                .pop()
                .unwrap()
                .unwrap();
            let expected = vec![((ino - 9100) as u8).wrapping_mul(9).wrapping_add(1); 4096];
            assert_eq!(got, expected);
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn p0_05_truncate_waits_for_inflight_and_skips_stale_pre_truncate_batch() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-p0-05-trunc-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // 1. Hold `commit-batch` on a gate; assert `truncate(9201, 4096)` waits until inflight finishes!
        let commit_entered = Arc::new(tokio::sync::Notify::new());
        let commit_release = Arc::new(tokio::sync::Notify::new());
        mock_state.lock().unwrap().hold_commit_gate =
            Some((Arc::clone(&commit_entered), Arc::clone(&commit_release)));

        eng.write_async_with_fresh(9201, 0, &vec![0xAAu8; CHUNK], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        let eng_bg = Arc::clone(&eng);
        let flush_task = tokio::spawn(async move { eng_bg.flush(9201, false).await });
        tokio::time::timeout(Duration::from_secs(2), commit_entered.notified())
            .await
            .expect("flush must enter commit-batch");

        let eng_trunc = Arc::clone(&eng);
        let trunc_done = Arc::new(AtomicBool::new(false));
        let td_flag = Arc::clone(&trunc_done);
        let trunc_task = tokio::spawn(async move {
            eng_trunc.truncate(9201, 4096).await.unwrap();
            td_flag.store(true, Ordering::SeqCst);
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !trunc_done.load(Ordering::SeqCst),
            "P0-05: truncate MUST wait while inflight flush wave for ino=9201 is active"
        );
        commit_release.notify_waiters();
        flush_task.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(2), trunc_task)
            .await
            .expect("truncate must complete once inflight finishes")
            .unwrap();

        // 2. Stale pre-truncate wave skipped pre-upload & pre-commit when truncate_epoch advances.
        let cd_entered = Arc::new(tokio::sync::Notify::new());
        let cd_release = Arc::new(tokio::sync::Notify::new());
        mock_state.lock().unwrap().hold_check_digests_gate =
            Some((Arc::clone(&cd_entered), Arc::clone(&cd_release)));

        let commits_before = mock_state.lock().unwrap().commit_calls;
        eng.write_async_with_fresh(9202, 0, &vec![0xBBu8; 8192], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        let eng_bg2 = Arc::clone(&eng);
        let flush_task2 = tokio::spawn(async move { eng_bg2.flush(9202, false).await });
        tokio::time::timeout(Duration::from_secs(2), cd_entered.notified())
            .await
            .expect("flush must pause inside check-digests");
        // Advance truncate_epochs for 9202 while the wave is mid-flight pre-upload.
        {
            let mut st = eng.state.lock().unwrap();
            let ep = st.truncate_epochs.entry(9202).or_insert(0);
            *ep = ep.wrapping_add(1);
        }
        cd_release.notify_waiters();
        flush_task2.await.unwrap().unwrap();
        assert_eq!(
            mock_state.lock().unwrap().commit_calls,
            commits_before,
            "P0-05: stale pre-truncate wave must skip BOS PUT and commit-batch completely"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn flush_reports_spill_recovery_eio_and_original_plan_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = std::env::temp_dir().join(format!(
            "dtfs-recovery-eio-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (eng, _meta) = build_test_engine(url, &dir);
        let ino = 819;
        eng.write_async(ino, 0, b"older", DirectMtimeMode::Now, 0, 1)
            .await.unwrap();
        let engine = Arc::clone(&eng);
        let flush = tokio::spawn(async move { engine.flush(ino, true).await });
        let mut sock = tokio::time::timeout(Duration::from_secs(3), async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (path, _, _) = read_http_req(&mut sock).await.unwrap();
            assert_eq!(path, dtfs_proto_types::direct::DIRECT_READ_PLAN_BATCH_PATH);
            sock
        }).await.unwrap();

        // The old partial is frozen awaiting its base. Stage a new
        // overlapping partial and force its spill to fail deserialization.
        eng.write_async(ino, 3, b"new", DirectMtimeMode::Now, 0, 1)
            .await.unwrap();
        let path = dir.join("corrupt-stage");
        std::fs::write(&path, [0xff; 15]).unwrap();
        {
            let mut st = eng.state.lock().unwrap();
            let dc = st.dirty.get_mut(&ino).unwrap().chunks.get_mut(&0).unwrap();
            assert_eq!(dc.ram_bytes(), 3);
            dc.storage = ChunkStorage::Spilled {
                file: Arc::new(SpillFile::untracked(path)),
                disk_bytes: 15,
                spans_meta: vec![(3, 3)],
            };
            dc.in_spill_queue = false;
            st.ram_dirty_bytes -= 3;
            st.staged_disk_bytes += 15;
        }
        let body = serde_json::json!({
            "error": {"code": libc::ETIMEDOUT, "message": "injected plan timeout"}
        }).to_string();
        write_http_json(&mut sock, "500 Internal Server Error", &body).await;
        let err = tokio::time::timeout(Duration::from_secs(3), flush)
            .await.unwrap().unwrap().unwrap_err();
        assert_eq!(err.code, libc::EIO);
        assert!(err.message.contains("spill reload failed"));
        assert!(err.message.contains("injected plan timeout"));
        assert!(err.message.contains(&format!("errno {}", libc::ETIMEDOUT)));
        assert_eq!(eng.metrics.flush_claimed_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(eng.metrics.flush_claimed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(eng.metrics.flush_materialization_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(eng.writeback_errors_count.load(Ordering::Acquire), 0);
        eng.discard(ino);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn flush_first_shard_error_still_joins_remaining_workers() {
        let (release, wait) = oneshot::channel();
        let first = tokio::task::spawn_blocking(|| -> Result<Vec<u8>> {
            Err(Error::new(libc::EIO, "first"))
        });
        let second = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            wait.blocking_recv().unwrap();
            Err(Error::new(libc::ENOSPC, "second"))
        });
        let join = join_flush_shards(vec![first, second], Vec::<u8>::new(), "test");
        tokio::pin!(join);
        assert!(tokio::time::timeout(Duration::from_millis(10), &mut join).await.is_err());
        release.send(()).unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), join)
            .await.unwrap().unwrap_err();
        assert_eq!(err.code, libc::EIO);
        assert_eq!(err.message, "first");
    }

    #[tokio::test]
    async fn sparse_flush_bounds_all_targets_and_releases_fifo_budget() {
        let (meta_url, mock, server) = spawn_wave2_mock_server().await;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-sparse-budget-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &dir);
        let ino = 801;
        let page = [0x42; 4096];
        // Only 260 KiB dirty, but the 65 old bases can each be a full MiB.
        for index in 0..65 {
            eng.write_async(ino, index * CHUNK as u64, &page, DirectMtimeMode::Now, 0, 1)
                .await
                .unwrap();
        }
        let first = match eng.try_claim_wave_locked(WaveTarget::Single(ino), true, false, false, false) {
            ClaimWave::Batch(wave, true) => wave,
            _ => panic!("expected a split sparse wave"),
        };
        assert_eq!(first.materialized_bound, MAX_FLUSH_BATCH_BYTES);
        assert!(first.needs_rmw_scratch);
        assert_eq!(first.bytes_accounted, 64 * page.len() as u64);
        assert!(first.barrier_inos.contains(&ino));
        assert_eq!(first.inodes[&ino].chunks.keys().copied().collect::<Vec<_>>(), (0..64).collect::<Vec<_>>());
        assert!(matches!(
            eng.try_claim_wave_locked(WaveTarget::All, true, false, false, false),
            ClaimWave::BlockedByInflight
        ));

        // Every charge must be released on cancellation as well as success.
        let a = eng.reserve_materialization(MAX_FLUSH_BATCH_BYTES).await.unwrap();
        let b = eng.reserve_materialization(MAX_FLUSH_BATCH_BYTES).await.unwrap();
        let metrics = &eng.metrics;
        assert_eq!(metrics.flush_materialization_bytes.load(Ordering::Acquire), FLUSH_MATERIALIZATION_LIMIT);
        assert!(tokio::time::timeout(Duration::from_millis(10), eng.reserve_materialization(1))
            .await.is_err());
        let engine = Arc::clone(&eng);
        let flush = tokio::spawn(async move { engine.execute_and_finalize_wave(first, ino, true).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            while metrics.flush_materialization_waits_total.load(Ordering::Relaxed) < 2 {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        assert!(eng.state.try_lock().is_ok());
        assert_eq!(mock.lock().unwrap().read_plan_calls, 0);
        assert_eq!(metrics.flush_claimed_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.flush_claimed_bytes.load(Ordering::Relaxed), 64 * 4096);
        drop(a);
        drop(b);
        tokio::time::timeout(Duration::from_secs(5), flush)
            .await.unwrap().unwrap().unwrap();
        assert_eq!(metrics.flush_claimed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.flush_claimed_bytes.load(Ordering::Relaxed), 0);
        // The suffix is still dirty and a global barrier must commit it.
        assert_eq!(eng.dirty_bytes(), 4096);
        eng.flush(0, true).await.unwrap();
        assert_eq!(eng.dirty_bytes(), 0);
        assert_eq!(mock.lock().unwrap().committed_writes.len(), 65);

        // A group of proven fresh files keeps the efficient single-wave path.
        let fresh: Vec<u64> = (900..1500).collect();
        for &id in &fresh {
            eng.mark_fresh_inode(id);
            eng.write_async(id, 0, &page, DirectMtimeMode::Now, 0, 1).await.unwrap();
        }
        let group = match eng.try_claim_wave_locked(WaveTarget::Set(&fresh), true, false, false, false) {
            ClaimWave::Batch(wave, false) => wave,
            _ => panic!("fresh files should fit together"),
        };
        assert_eq!(group.materialized_bound, 600 * 4096);
        assert!(!group.needs_rmw_scratch);
        assert_eq!(group.inodes.len(), fresh.len());
        let reject = mock.lock().unwrap().commit_calls + 1;
        mock.lock().unwrap().fail_commit_http_on_call.insert(reject);
        assert!(eng.execute_and_finalize_wave(group, 0, true).await.is_err());
        assert_eq!(eng.dirty_bytes(), 600 * 4096);
        assert_eq!(metrics.flush_claimed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.flush_claimed_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.flush_materialization_bytes.load(Ordering::Acquire), 0);
        eng.flush(0, true).await.unwrap();
        assert_eq!(mock.lock().unwrap().committed_writes.len(), 665);
        assert_eq!(eng.dirty_bytes(), 0);
        assert_eq!(eng.flush_materialization.available_permits() as u64, FLUSH_MATERIALIZATION_LIMIT);
        assert_eq!(metrics.flush_materialization_peak_bytes.load(Ordering::Acquire), FLUSH_MATERIALIZATION_LIMIT);
        assert_eq!(metrics.flush_materialization_bytes.load(Ordering::Acquire), 0);
        assert_eq!(metrics.flush_claimed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.flush_claimed_bytes.load(Ordering::Relaxed), 0);

        // Known-zero sparse holes count up to max_end. Releasing an
        // unexecuted wave must restore the data and its exact charge.
        eng.mark_fresh_inode(1500);
        eng.write_async(1500, (CHUNK - 1) as u64, &[7], DirectMtimeMode::Now, 0, 1)
            .await.unwrap();
        let hole = match eng.try_claim_wave_locked(WaveTarget::All, true, false, false, false) {
            ClaimWave::Batch(wave, false) => wave,
            _ => panic!("expected one sparse chunk"),
        };
        assert_eq!(hole.bytes_accounted, 1);
        assert_eq!(hole.materialized_bound, CHUNK as u64);
        assert!(!hole.needs_rmw_scratch);
        drop(hole);
        assert_eq!(eng.dirty_bytes(), 1);
        assert_eq!(metrics.flush_claimed_batches.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.flush_claimed_bytes.load(Ordering::Relaxed), 0);
        eng.discard(1500);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn p0_06_try_claim_wave_atomic_inflight_prevents_overlapping_chunk_or_barrier_race() {
        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-p0-06-claim-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // 1. Barrier wave (containing partial chunk) blocks ANY concurrent wave on same inode.
        eng.write_async_with_fresh(9301, 0, &vec![0x11u8; CHUNK], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.write_async(9301, CHUNK as u64, &vec![0x22u8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let b1 = match eng.try_claim_wave_locked(WaveTarget::Single(9301), true, false, false, false)
        {
            ClaimWave::Batch(b, _) => b,
            _ => panic!("expected first barrier wave claim to succeed"),
        };
        assert!(b1.barrier_inos.contains(&9301));
        // Write another full chunk while barrier wave b1 is inflight -> MUST be BlockedByInflight!
        eng.write_async(
            9301,
            2 * (CHUNK as u64),
            &vec![0x33u8; CHUNK],
            DirectMtimeMode::Now,
            0,
            1,
        )
        .await
        .unwrap();
        assert!(
            matches!(
                eng.try_claim_wave_locked(WaveTarget::Single(9301), true, false, false, false),
                ClaimWave::BlockedByInflight
            ),
            "P0-06: barrier wave in flight must strictly block overlapping second wave"
        );
        // Clean up b1 from inflight.
        {
            let mut st = eng.state.lock().unwrap();
            st.remove_inflight_batch(b1.id);
            st.unmark_dirty_ref(9301, 1, &eng.dirty_ino_count, &eng.active_inodes);
        }

        // 2. Non-barrier full-chunk multi-wave: overlapping overwrite to chunk 0 MUST NOT be
        //    extracted while Wave 1 holds chunk 0; ONLY disjoint full chunks 16..20 extract!
        for c in 0u64..20 {
            eng.write_async_with_fresh(
                9302,
                c * (CHUNK as u64),
                &vec![(c as u8).wrapping_add(1); CHUNK],
                DirectMtimeMode::Now,
                0,
                1,
                c == 0,
            )
            .await
            .unwrap();
        }
        let w1 = match eng.try_claim_wave_locked(WaveTarget::Single(9302), true, false, true, false)
        {
            ClaimWave::Batch(b, _) => b,
            _ => panic!("expected wave 1 for 9302"),
        };
        assert!(w1.inodes[&9302].chunks.contains_key(&0));
        // Overwrite chunk 0 while wave 1 is inflight.
        eng.write_async(9302, 0, &vec![0xEEu8; CHUNK], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let w2 = match eng.try_claim_wave_locked(WaveTarget::Single(9302), true, false, true, false)
        {
            ClaimWave::Batch(b, _) => b,
            _ => panic!("expected disjoint wave 2 for 9302"),
        };
        assert!(
            !w2.inodes[&9302].chunks.contains_key(&0),
            "P0-06: overlapping inflight chunk 0 MUST NEVER be extracted into Wave 2"
        );
        assert!(w2.inodes[&9302].chunks.contains_key(&16));
        {
            let mut st = eng.state.lock().unwrap();
            st.remove_inflight_batch(w1.id);
            st.remove_inflight_batch(w2.id);
            st.unmark_dirty_ref(9302, 2, &eng.dirty_ino_count, &eng.active_inodes);
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn p0_08_upload_lease_heartbeat_renews_and_estale_recovers() {
        let (meta_url, mock_state, meta_srv) = spawn_wave2_mock_server().await;
        // Inject one non-fenced ESTALE ("upload lease expired") on the first commit-batch!
        mock_state.lock().unwrap().fail_commit_estale_once =
            Some("upload lease expired".to_owned());

        // Mock HTTP BOS server that sleeps 160 ms on PUT #1 so the 35 ms lease renewal heartbeat
        // is guaranteed to fire while holding the lease!
        let bos_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bos_addr = bos_listener.local_addr().unwrap();
        let bos_store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let bos_puts = Arc::new(AtomicU64::new(0));
        let store_srv = Arc::clone(&bos_store);
        let puts_srv = Arc::clone(&bos_puts);
        let bos_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bos_listener.accept().await else {
                    break;
                };
                let store = Arc::clone(&store_srv);
                let puts = Arc::clone(&puts_srv);
                tokio::spawn(async move {
                    let Some((path, _hdrs, body)) = read_http_req(&mut sock).await else {
                        return;
                    };
                    if !body.is_empty() {
                        let n = puts.fetch_add(1, Ordering::SeqCst) + 1;
                        if n == 1 {
                            tokio::time::sleep(Duration::from_millis(160)).await;
                        }
                        store.lock().unwrap().insert(path, body);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let maybe = store.lock().unwrap().get(&path).cloned();
                        if let Some(bytes) = maybe {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&bytes).await;
                        } else {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-p0-08-lease-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&cache_dir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics)).unwrap();
        let meta = Arc::new(MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap());
        let bos = Arc::new(
            BosPool::new_s3(
                vec![dtfs_proto_types::direct::DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "b0".to_owned(),
                    prefix: "dtfs".to_owned(),
                    endpoint: format!("http://{bos_addr}"),
                    region: "bj".to_owned(),
                }],
                "AK".to_owned(),
                "SK".to_owned(),
                4,
                4,
                DIRECT_MAX_PACK_BYTES,
                Arc::clone(&metrics),
            )
            .unwrap(),
        );
        let eng = DataEngine::new(cfg, meta, bos, cache, metrics, DIRECT_MAX_PACK_BYTES).unwrap();
        // Fast heartbeat (35 ms) so renewal fires during the 160 ms BOS PUT.
        eng.set_upload_lease_heartbeat_for_test(2, 35);

        let payload = vec![0x5Au8; 32 * 1024];
        eng.write_async_with_fresh(9401, 0, &payload, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.flush(9401, true)
            .await
            .expect("P0-08: expired lease ESTALE must recover via fresh lease + re-upload");

        let lease_reqs = mock_state.lock().unwrap().upload_lease_requests.clone();
        let initial_acquires = lease_reqs.iter().filter(|id| id.is_none()).count();
        let renewals: Vec<&str> = lease_reqs.iter().filter_map(|id| id.as_deref()).collect();
        assert!(
            !renewals.is_empty(),
            "P0-08: background upload-lease renewal heartbeat must fire during slow BOS PUT, lease_reqs={lease_reqs:?}"
        );
        assert!(
            initial_acquires >= 2,
            "P0-08: ESTALE recovery must re-acquire a fresh upload lease, lease_reqs={lease_reqs:?}"
        );
        assert!(
            bos_puts.load(Ordering::SeqCst) >= 2,
            "P0-08: ESTALE recovery must re-upload pack to BOS"
        );

        // Cold readback verifies committed bytes intact!
        eng.drop_read_caches().await.unwrap();
        let got = eng
            .read_batch(&[ReadRequest {
                ino: 9401,
                offset: 0,
                size: payload.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);

        meta_srv.abort();
        bos_srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn p1_02_spill_error_arms_5s_cooldown_and_bounds_ram_with_urgent_flush() {
        use std::os::unix::fs::PermissionsExt;

        let (meta_url, _mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-p1-02-spill-err-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.ram_write_bytes = 2 * (CHUNK as u64);
        cfg.flush_dirty_bytes = CHUNK as u64;
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&cache_dir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics)).unwrap();
        let meta = Arc::new(MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap());
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
        let eng = DataEngine::new(cfg, meta, bos, cache, metrics, layout.max_pack_bytes).unwrap();

        // Make stage/ read-only (0o555) so spill file creation fails (simulating ENOSPC / EIO).
        let stage_dir = cache_dir.join("stage");
        std::fs::create_dir_all(&stage_dir).unwrap();
        // Pre-create shard dirs so failure happens inside write_spill_file or create_dir_all cleanly.
        for b in 0u8..=255 {
            let shard = stage_dir.join(format!("{b:02x}"));
            let _ = std::fs::create_dir_all(&shard);
            let _ = std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o555));
        }
        let _ = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o555));

        // Write chunks 0..3: chunk 2 crosses `ram_write_bytes = 2 MiB` and triggers an async spill
        // which fails on the read-only `stage/` dir and arms the 5s `spill_backoff_until` cooldown.
        for c in 0u64..3 {
            let blk = vec![((c + 10) & 0xFF) as u8; CHUNK];
            eng.write_async_with_fresh(
                9450,
                c * (CHUNK as u64),
                &blk,
                DirectMtimeMode::Now,
                0,
                1,
                c == 0,
            )
            .await
            .unwrap();
        }
        // Wait for the spawned blocking spill task to fail and arm `spill_backoff_until`.
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_dl {
            if eng.in_flight_spills.load(Ordering::Acquire) == 0
                && eng.state.lock().unwrap().spill_backoff_until.is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let backoff = eng.state.lock().unwrap().spill_backoff_until;
        assert!(
            backoff.is_some_and(|dl| dl > Instant::now()),
            "P1-02: spill error must arm 5s spill_backoff_until cooldown"
        );

        // Now write chunks 3..5 while in 5s spill cooldown: hard RAM backpressure gate MUST
        // trigger urgent BOS flush to drain RAM and keep `ram_dirty_bytes <= ram_write_bytes`
        // without spinning new spill jobs!
        for c in 3u64..5 {
            let blk = vec![((c + 10) & 0xFF) as u8; CHUNK];
            eng.write_async(9450, c * (CHUNK as u64), &blk, DirectMtimeMode::Now, 0, 1)
                .await
                .expect("P1-02: write_async must survive spill cooldown via urgent BOS flush");
            let ram_now = eng.state.lock().unwrap().ram_dirty_bytes;
            assert!(
                ram_now <= 2 * (CHUNK as u64),
                "P1-02: ram_dirty_bytes ({ram_now}) must stay bounded <= ram_write_bytes during cooldown"
            );
            assert_eq!(
                eng.in_flight_spills.load(Ordering::Acquire),
                0,
                "P1-02: no new spill tasks may spin during 5s spill cooldown"
            );
        }

        eng.flush(9450, true).await.unwrap();

        // Restore permissions before deleting temp dir.
        let _ = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o755));
        for b in 0u8..=255 {
            let shard = stage_dir.join(format!("{b:02x}"));
            let _ = std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o755));
        }
        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn p1_09_overlay_trunc_limit_spill_reload_eio_and_sha256_bypass() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-p1-09-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // 1. Overlay `trunc_limit` zero-clipping across truncate-then-extend!
        eng.write_async_with_fresh(9501, 0, &vec![0xAAu8; 8192], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.flush(9501, true).await.unwrap();
        // Now overwrite 0..4096 with 0xBB, truncate to 2048, then write 0xCC at 4096..6144!
        eng.write_async(9501, 0, &vec![0xBBu8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        eng.truncate(9501, 2048).await.unwrap();
        eng.write_async(9501, 4096, &vec![0xCCu8; 2048], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        let got = eng
            .read_batch(&[ReadRequest {
                ino: 9501,
                offset: 0,
                size: 6144,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 6144);
        assert!(got[0..2048].iter().all(|&b| b == 0xBB));
        assert!(
            got[2048..4096].iter().all(|&b| b == 0x00),
            "P1-09: bytes beyond trunc_limit must be zero-clipped, not leaked from older data"
        );
        assert!(got[4096..6144].iter().all(|&b| b == 0xCC));

        // 2. `compute_file_sha256` MUST bypass stale `ReadPlanCache` and observe server updates!
        let v1 = vec![0x11u8; 4096];
        let v2 = vec![0x22u8; 4096];
        let v2_sha = sha256_hex(&v2);
        eng.write_async_with_fresh(9502, 0, &v1, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.flush(9502, true).await.unwrap();
        // Warm ReadPlanCache with v1.
        let r1 = eng
            .read_batch(&[ReadRequest {
                ino: 9502,
                offset: 0,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(r1, v1);

        // Upload v2 directly to local BOS and advance server metadata for 9502 without invalidating local ReadPlanCache.
        eng.bos
            .put_packs_batch(vec![PutObject {
                key: format!("chunks/{v2_sha}"),
                sha256: v2_sha.clone(),
                data: Bytes::from(v2.clone()),
            }])
            .await
            .unwrap();
        {
            let mut st = mock_state.lock().unwrap();
            let mut chunks = BTreeMap::new();
            chunks.insert(0, (v2_sha.clone(), v2.len()));
            st.inodes.insert(9502, (v2.len() as u64, 99, chunks));
        }
        let computed = eng.compute_file_sha256(9502, v2.len() as u64).await.unwrap();
        assert_eq!(
            computed, Some(v2_sha),
            "P1-09: compute_file_sha256 must bypass stale ReadPlanCache and return latest digest"
        );

        // 3. Spill-reload error propagates as EIO instead of silently dropping dirty bytes!
        eng.write_async_with_fresh(9503, 0, &vec![0x77u8; 4096], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        // Force chunk 0 of 9503 into Spilled state pointing to a missing/unreadable spill file.
        let missing_path = workdir.join("missing-spill-file.bin");
        {
            let mut st = eng.state.lock().unwrap();
            let di = st.dirty.get_mut(&9503).unwrap();
            let dc = di.chunks.get_mut(&0).unwrap();
            dc.storage = ChunkStorage::Spilled {
                file: Arc::new(SpillFile::untracked(missing_path)),
                disk_bytes: 4096,
                spans_meta: vec![(0, 4096)],
            };
        }
        let read_err = eng
            .read_batch(&[ReadRequest {
                ino: 9503,
                offset: 0,
                size: 4096,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap_err();
        assert_eq!(
            read_err.code,
            libc::EIO,
            "P1-09: corrupt/missing spill file reload must propagate EIO instead of silent drop"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn adaptive_sequential_cold_prefetch_ramps_contiguous_range_and_skips_nvme_cas() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-adaptive-prefetch-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // Write a 24 MiB file (24 distinct full chunks) and flush cleanly.
        for c in 0u64..24 {
            let mut blk = vec![((c * 13 + 7) & 0xFF) as u8; CHUNK];
            blk[0..8].copy_from_slice(&c.to_le_bytes());
            eng.write_async_with_fresh(
                9601,
                c * (CHUNK as u64),
                &blk,
                DirectMtimeMode::Now,
                0,
                1,
                c == 0,
            )
            .await
            .unwrap();
        }
        eng.flush(9601, true).await.unwrap();
        eng.drop_read_caches().await.unwrap();
        mock_state.lock().unwrap().read_plan_items_seen.clear();
        assert_eq!(eng.metrics().disk_cache_bytes.load(Ordering::Relaxed), 0);

        // Sequentially read chunks 0..20 to drive `seq_streak` past 16 and trigger adaptive prefetch.
        for c in 0u64..20 {
            let got = eng
                .read_batch(&[ReadRequest {
                    ino: 9601,
                    offset: c * (CHUNK as u64),
                    size: CHUNK,
                }])
                .await
                .pop()
                .unwrap()
                .unwrap();
            assert_eq!(got.len(), CHUNK);
            assert_eq!(&got[0..8], &c.to_le_bytes());
            // Brief yield so background prefetch tasks can issue their contiguous read-plan requests.
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Drain any in-flight prefetch jobs.
        let _permits = eng
            .prefetch_sem
            .acquire_many(MAX_CONCURRENT_PREFETCH_JOBS as u32)
            .await
            .unwrap();
        drop(_permits);
        eng.cache().wait_pending_disk_writes().await;

        let seen = mock_state.lock().unwrap().read_plan_items_seen.clone();
        let max_item_size = seen.iter().map(|it| it.size).max().unwrap_or(0);
        assert!(
            max_item_size >= 2 * CHUNK,
            "adaptive sequential prefetch must issue a single contiguous multi-chunk DirectReadPlanItem (size >= 2 MiB), max_item_size={max_item_size}"
        );
        // Once seq_streak >= 16, cold prefetch skips Tier-3 NVMe CAS writes so total disk bytes stays bounded well below 24 MiB.
        let disk_bytes = eng.metrics().disk_cache_bytes.load(Ordering::Relaxed);
        assert!(
            disk_bytes < 20 * (CHUNK as u64),
            "large sequential cold stream must skip NVMe CAS writes after seq_streak >= 16, got disk_bytes={disk_bytes}"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn r1_p0_2_r1_p1_4_r1_p2_2_multi_wave_truncated_to_set_mtime_and_read_plan_race() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-r1-p0-2-multi-wave-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        // 1. R1-P0-2 (fresh inode `truncated_to == Some(0)`): pure full-chunk waves MUST clear
        //    `wave_di.truncated_to = None` so Wave 2 committed chunks are NEVER zeroed out when
        //    Wave 1 remains inflight or restores uncommitted!
        let ino_fresh = 9701u64;
        for c in 0u64..20 {
            let mut blk = vec![((c + 1) & 0xFF) as u8; CHUNK];
            blk[0..8].copy_from_slice(&c.to_le_bytes());
            eng.write_async_with_fresh(
                ino_fresh,
                c * (CHUNK as u64),
                &blk,
                DirectMtimeMode::Now,
                0,
                1,
                c == 0,
            )
            .await
            .unwrap();
        }
        let w1 = match eng.try_claim_wave_locked(WaveTarget::Single(ino_fresh), true, false, true, false) {
            ClaimWave::Batch(c, _) => c,
            _ => panic!("expected wave 1 for fresh inode"),
        };
        assert_eq!(
            w1.batch.inodes[&ino_fresh].truncated_to, None,
            "R1-P0-2: pure full-chunk fresh wave must clear truncated_to=None"
        );
        assert!(
            w1.batch.saw_concurrent_waves.load(Ordering::Acquire),
            "R1-P1-4: split wave with remaining dirty chunks must set saw_concurrent_waves"
        );
        let w2 = match eng.try_claim_wave_locked(WaveTarget::Single(ino_fresh), true, false, true, false) {
            ClaimWave::Batch(c, _) => c,
            _ => panic!("expected disjoint wave 2 for fresh inode"),
        };
        assert_eq!(w2.batch.inodes[&ino_fresh].truncated_to, None);
        assert!(w2.batch.saw_concurrent_waves.load(Ordering::Acquire));

        // Commit Wave 2 FIRST (out-of-order!) while Wave 1 is still inflight!
        eng.execute_and_finalize_wave(w2, ino_fresh, true).await.unwrap();
        // Reading chunk 16 (committed by Wave 2) while Wave 1 is STILL inflight MUST return
        // real Wave 2 bytes (NEVER zero-filled by residual `truncated_to = Some(0)`)!
        let c16 = eng
            .read_batch(&[ReadRequest {
                ino: ino_fresh,
                offset: 16 * (CHUNK as u64),
                size: 16,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(&c16[0..8], &16u64.to_le_bytes());

        // Now finish Wave 1 AFTER Wave 2 already left `st.inflight_inos` (waves == 1!).
        // R1-P1-4: Wave 1 MUST STILL invalidate `ReadPlanCache` (because `saw_concurrent_waves`
        // was latched!) so a stale smaller file_size/generation is NEVER cached!
        eng.execute_and_finalize_wave(w1, ino_fresh, true).await.unwrap();
        let rp_before = mock_state.lock().unwrap().read_plan_calls;
        let _ = eng
            .read_batch(&[ReadRequest {
                ino: ino_fresh,
                offset: 0,
                size: 16,
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert!(
            mock_state.lock().unwrap().read_plan_calls > rp_before,
            "R1-P1-4: out-of-order concurrent wave completion must invalidate ReadPlanCache"
        );

        // 2. R1-P0-2 (non-zero `truncated_to > 0`): blocks concurrent multi-wave extraction!
        let ino_trunc = 9702u64;
        for c in 0u64..20 {
            eng.write_async(
                ino_trunc,
                c * (CHUNK as u64),
                &vec![0xAAu8; CHUNK],
                DirectMtimeMode::Now,
                0,
                1,
            )
            .await
            .unwrap();
        }
        eng.truncate(ino_trunc, 18 * (CHUNK as u64) + 4096).await.unwrap();
        // Re-write chunks 0..20 while `di.truncated_to == Some(18 MiB + 4 KiB)` is active.
        for c in 18u64..20 {
            eng.write_async(
                ino_trunc,
                c * (CHUNK as u64),
                &vec![0xBBu8; CHUNK],
                DirectMtimeMode::Now,
                0,
                1,
            )
            .await
            .unwrap();
        }
        assert!(
            matches!(
                eng.try_claim_wave_locked(WaveTarget::Single(ino_trunc), true, false, true, false),
                ClaimWave::Empty
            ),
            "R1-P0-2: non-zero truncated_to must NOT be extracted in only_full_chunks concurrent mode"
        );
        eng.flush(ino_trunc, true).await.unwrap();

        // 3. R1-P2-2 (`DirectMtimeMode::Set`): disables concurrent multi-wave extraction!
        let ino_set_mtime = 9703u64;
        for c in 0u64..20 {
            eng.write_async(
                ino_set_mtime,
                c * (CHUNK as u64),
                &vec![0xCCu8; CHUNK],
                DirectMtimeMode::Set,
                1_700_000_000_000_000_000,
                1,
            )
            .await
            .unwrap();
        }
        assert!(
            matches!(
                eng.try_claim_wave_locked(WaveTarget::Single(ino_set_mtime), true, false, true, false),
                ClaimWave::Empty
            ),
            "R1-P2-2: DirectMtimeMode::Set must disable concurrent multi-wave extraction"
        );
        let b_set = match eng.try_claim_wave_locked(WaveTarget::Single(ino_set_mtime), true, false, false, false) {
            ClaimWave::Batch(c, _) => c,
            _ => panic!("expected barrier wave for DirectMtimeMode::Set inode"),
        };
        assert!(
            b_set.batch.barrier_inos.contains(&ino_set_mtime),
            "R1-P2-2: DirectMtimeMode::Set wave must be marked as a barrier wave"
        );
        eng.execute_and_finalize_wave(b_set, ino_set_mtime, true).await.unwrap();

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn r1_p0_3_cancel_flush_barrier_coalesced_leader_mid_bos_put_never_deadlocks() {
        let (meta_url, _mock_state, meta_srv) = spawn_wave2_mock_server().await;

        // Mock HTTP BOS server that signals `put_started` and blocks PUT #1 on `release_put`
        // so we can deterministically cancel the `flush_barrier_coalesced` leader mid-BOS-PUT!
        let bos_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bos_addr = bos_listener.local_addr().unwrap();
        let bos_store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let put_started = Arc::new(Notify::new());
        let release_put = Arc::new(Notify::new());
        let put_count = Arc::new(AtomicU64::new(0));
        let store_s = Arc::clone(&bos_store);
        let started_s = Arc::clone(&put_started);
        let release_s = Arc::clone(&release_put);
        let count_s = Arc::clone(&put_count);
        let bos_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bos_listener.accept().await else {
                    break;
                };
                let store = Arc::clone(&store_s);
                let started = Arc::clone(&started_s);
                let release = Arc::clone(&release_s);
                let cnt = Arc::clone(&count_s);
                tokio::spawn(async move {
                    let Some((path, _hdrs, body)) = read_http_req(&mut sock).await else {
                        return;
                    };
                    if !body.is_empty() {
                        let n = cnt.fetch_add(1, Ordering::SeqCst) + 1;
                        if n == 1 {
                            started.notify_waiters();
                            release.notified().await;
                        }
                        store.lock().unwrap().insert(path, body);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let maybe = store.lock().unwrap().get(&path).cloned();
                        if let Some(bytes) = maybe {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = sock.write_all(head.as_bytes()).await;
                            let _ = sock.write_all(&bytes).await;
                        } else {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-r1-p0-3-cancel-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&cache_dir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics)).unwrap();
        let meta = Arc::new(MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap());
        let bos = Arc::new(
            BosPool::new_s3(
                vec![dtfs_proto_types::direct::DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "b0".to_owned(),
                    prefix: "dtfs".to_owned(),
                    endpoint: format!("http://{bos_addr}"),
                    region: "bj".to_owned(),
                }],
                "AK".to_owned(),
                "SK".to_owned(),
                4,
                4,
                DIRECT_MAX_PACK_BYTES,
                Arc::clone(&metrics),
            )
            .unwrap(),
        );
        let eng = DataEngine::new(cfg, meta, bos, cache, metrics, DIRECT_MAX_PACK_BYTES).unwrap();

        let ino_a = 9801u64;
        let ino_b = 9802u64;
        let data_a = vec![0xA1u8; 16 * 1024];
        let data_b = vec![0xB2u8; 16 * 1024];
        eng.write_async_with_fresh(ino_a, 0, &data_a, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.write_async_with_fresh(ino_b, 0, &data_b, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();

        // 1. Spawn leader flushing `ino_a`, wait until BOS PUT #1 is actively in flight!
        let put_notified = put_started.notified();
        tokio::pin!(put_notified);
        put_notified.as_mut().enable();

        let eng_leader = Arc::clone(&eng);
        let leader = tokio::spawn(async move { eng_leader.flush(ino_a, true).await });
        tokio::time::timeout(Duration::from_secs(3), put_notified)
            .await
            .expect("BOS PUT #1 must start");

        // Enqueue a surviving concurrent waiter on `ino_a` while leader is blocked mid-BOS-PUT!
        let eng_waiter = Arc::clone(&eng);
        let waiter = tokio::spawn(async move { eng_waiter.flush(ino_a, true).await });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Abort/drop the leader mid-BOS-PUT!
        leader.abort();
        let _ = leader.await;

        // Release BOS PUT #1 -> detached wave task completes cleanly, waking surviving waiter!
        release_put.notify_waiters();

        tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("R1-P0-3: surviving waiter must NOT hang when leader is cancelled mid-BOS-PUT")
            .expect("waiter join ok")
            .expect("waiter flush ok");

        // Subsequent `flush(ino_a, true)` and `flush(ino_b, true)` must also complete cleanly!
        tokio::time::timeout(Duration::from_secs(5), eng.flush(ino_a, true))
            .await
            .expect("subsequent flush(ino_a) must not hang")
            .expect("subsequent flush(ino_a) ok");
        tokio::time::timeout(Duration::from_secs(5), eng.flush(ino_b, true))
            .await
            .expect("subsequent flush(ino_b) must not hang")
            .expect("subsequent flush(ino_b) ok");
        assert!(eng.state.lock().unwrap().inflight_inos.is_empty());

        // Cold readback verifies both inodes committed intact!
        eng.drop_read_caches().await.unwrap();
        let got_a = eng
            .read_batch(&[ReadRequest {
                ino: ino_a,
                offset: 0,
                size: data_a.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got_a, data_a);

        // 2. Direct `InflightBatchGuard` Drop safety test: claiming a wave and dropping it
        //    without executing MUST immediately restore uncommitted chunks + clear `inflight_inos`!
        let ino_c = 9803u64;
        let data_c = vec![0xC3u8; 8192];
        eng.write_async_with_fresh(ino_c, 0, &data_c, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        {
            let _claimed = match eng.try_claim_wave_locked(WaveTarget::Single(ino_c), true, false, false, false) {
                ClaimWave::Batch(c, _) => c,
                _ => panic!("expected batch claim for ino_c"),
            };
            assert!(eng.state.lock().unwrap().inflight_inos.contains_key(&ino_c));
            // Drop `_claimed` abnormally without executing!
        }
        assert!(
            !eng.state.lock().unwrap().inflight_inos.contains_key(&ino_c),
            "InflightBatchGuard::drop must clear inflight_inos immediately"
        );
        assert!(
            eng.has_dirty_inode(ino_c),
            "InflightBatchGuard::drop must restore uncommitted chunks back to st.dirty"
        );
        eng.flush(ino_c, true).await.unwrap();
        eng.drop_read_caches().await.unwrap();
        let got_c = eng
            .read_batch(&[ReadRequest {
                ino: ino_c,
                offset: 0,
                size: data_c.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got_c, data_c);

        bos_srv.abort();
        meta_srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn r2_p0_3_hold_inode_flush_blocks_bg_and_barrier_and_preserves_dirty_on_drop() {
        let (meta_url, mock_state, srv) = spawn_wave2_mock_server().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-r2-p0-3-hold-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (eng, _meta) = build_test_engine(meta_url, &workdir);

        let ino_held = 9901u64;
        let ino_other = 9902u64;
        let held_data = vec![0xE1u8; CHUNK];
        let other_data = vec![0xE2u8; CHUNK];
        eng.write_async_with_fresh(ino_held, 0, &held_data, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.write_async_with_fresh(ino_other, 0, &other_data, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();

        // 1. Acquire `hold_inode_flush(ino_held)`: background flush MUST flush `ino_other`
        //    without touching `ino_held`, and `has_eligible_bg_dirty()` becomes false once
        //    only `ino_held` remains!
        let hold = eng.hold_inode_flush(ino_held).await;
        assert!(eng.flush_bg_wave().await.unwrap());
        assert!(!eng.has_dirty_inode(ino_other));
        assert!(eng.has_dirty_inode(ino_held));
        assert!(!eng.has_eligible_bg_dirty());
        assert!(!eng.flush_bg_wave().await.unwrap());
        {
            let st = mock_state.lock().unwrap();
            assert!(
                st.committed_writes.iter().all(|&(ino, _, _)| ino != ino_held),
                "R2-P0-3: background flusher must NEVER commit flush-held inode"
            );
        }

        // Concurrent barrier flush on `ino_held` MUST wait while `hold` is held!
        let eng_bar = Arc::clone(&eng);
        let bar_task = tokio::spawn(async move { eng_bar.flush(ino_held, true).await });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !bar_task.is_finished(),
            "R2-P0-3: barrier flush must block while InodeFlushHoldGuard is held"
        );

        // `DataEngine::truncate` proceeds cleanly while caller holds `hold`!
        eng.truncate(ino_held, 0).await.unwrap();
        assert!(!eng.has_dirty_inode(ino_held));
        drop(hold);

        tokio::time::timeout(Duration::from_secs(3), bar_task)
            .await
            .expect("barrier flush must unblock when hold drops")
            .expect("join ok")
            .expect("flush ok");
        {
            let st = mock_state.lock().unwrap();
            assert!(
                st.committed_writes.iter().all(|&(ino, _, _)| ino != ino_held),
                "R2-P0-3: zero pre-truncate bytes may be resurrected after truncate under hold"
            );
        }

        // 2. Dropping `hold` without truncating (simulated EACCES RPC error) preserves 100%
        //    of dirty bytes intact and allows subsequent flush to commit them cleanly!
        let ino_eacces = 9903u64;
        let payload = vec![0x5Fu8; 32 * 1024];
        eng.write_async_with_fresh(ino_eacces, 0, &payload, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        {
            let _hold = eng.hold_inode_flush(ino_eacces).await;
            assert!(!eng.flush_bg_wave().await.unwrap());
        }
        assert!(eng.has_dirty_inode(ino_eacces));
        eng.flush(ino_eacces, true).await.unwrap();
        eng.drop_read_caches().await.unwrap();
        let got = eng
            .read_batch(&[ReadRequest {
                ino: ino_eacces,
                offset: 0,
                size: payload.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn hard_spill_cap_dirty_cap_and_inflight_budget_enforce_backpressure_and_timeout() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-hard-limits-wb-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::create_dir_all(&workdir);

        // 1. Test `max_spill_bytes` hard cap + `dirty_backpressure_timeout_ms` returning ENOSPC
        //    when RAM is full and the flush target is unreachable/paused.
        let mut cfg = Config::default();
        cfg.cache_dir = workdir.join("cache").to_string_lossy().to_string();
        cfg.ram_write_bytes = 2 * CHUNK as u64;
        cfg.ram_read_bytes = 4 * CHUNK as u64;
        cfg.disk_cache_bytes = 4 * CHUNK as u64;
        cfg.max_spill_bytes = CHUNK as u64 + 4096; // Fits at most 1 spilled 1 MiB chunk.
        cfg.max_dirty_bytes_total = 16 * CHUNK as u64;
        cfg.dirty_backpressure_timeout_ms = 120;
        cfg.disk_cache_min_free_bytes = 0;
        cfg.write_bps = Some(0); // Pause BOS uploads so flush cannot drain during backpressure test.
        let cfg = Arc::new(cfg);

        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(
            Path::new(&cfg.cache_dir),
            cfg.ram_read_bytes,
            cfg.disk_cache_bytes,
            Arc::clone(&metrics),
        )
        .unwrap();
        struct AlwaysBusyAuthority;
        impl crate::meta_client::LocalDirectAuthority for AlwaysBusyAuthority {
            fn get_layout(&self) -> Result<dtfs_proto_types::direct::DirectStorageLayout> {
                Err(Error::new(libc::EAGAIN, "busy"))
            }
            fn check_digests(
                &self,
                _req: &dtfs_proto_types::direct::DirectCheckDigestsRequest,
            ) -> Result<dtfs_proto_types::direct::DirectCheckDigestsReply> {
                Err(Error::new(libc::EAGAIN, "busy"))
            }
            fn read_plan_batch(
                &self,
                _req: &dtfs_proto_types::direct::DirectReadPlanBatchRequest,
            ) -> Result<dtfs_proto_types::direct::DirectReadPlanBatchReply> {
                Err(Error::new(libc::EAGAIN, "busy"))
            }
            fn commit_batch(
                &self,
                _req: &DirectCommitBatchRequest,
            ) -> Result<DirectCommitBatchReply> {
                Err(Error::new(libc::EAGAIN, "busy"))
            }
            fn upload_lease(
                &self,
                _req: &dtfs_proto_types::direct::DirectUploadLeaseRequest,
            ) -> Result<dtfs_proto_types::direct::DirectUploadLeaseReply> {
                Err(Error::new(libc::EAGAIN, "busy"))
            }
        }
        let meta = Arc::new(MetaClient::new_local_ffi(
            Arc::new(crate::meta_client::LocalServerFfi::new(Arc::new(
                AlwaysBusyAuthority,
            ))),
            1000,
            Arc::clone(&metrics),
        ));
        let bos_dir = workdir.join("bos");
        let bos = Arc::new(BosPool::new_local(bos_dir, 4, Arc::clone(&metrics)).unwrap());
        bos.set_write_rate_bps(Some(0)); // Pause writes -> flush returns EAGAIN.
        let eng = DataEngine::new(
            Arc::clone(&cfg),
            meta,
            bos,
            cache,
            Arc::clone(&metrics),
            4 * CHUNK,
        )
        .unwrap();

        let one_mb = vec![0x3Cu8; CHUNK];
        // Chunk 0, 1 fit in RAM (2 MiB).
        eng.write_async_with_fresh(5001, 0, &one_mb, DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap();
        eng.write_async_with_fresh(
            5001,
            CHUNK as u64,
            &one_mb,
            DirectMtimeMode::Now,
            0,
            1,
            false,
        )
        .await
        .unwrap();
        // Chunk 2 pushes RAM > 2 MiB and spills 1 chunk (~1 MiB + 12 B) to NVMe stage.
        eng.write_async_with_fresh(
            5001,
            2 * CHUNK as u64,
            &one_mb,
            DirectMtimeMode::Now,
            0,
            1,
            false,
        )
        .await
        .unwrap();
        eng.wait_pending_spills().await;
        assert!(
            eng.spill_used_bytes() > 0 && eng.spill_used_bytes() <= cfg.max_spill_bytes,
            "spill_used_bytes={} must be tracked strictly within max_spill_bytes={}",
            eng.spill_used_bytes(),
            cfg.max_spill_bytes
        );

        // Chunk 3 overflows RAM AND cannot spill because `spill_used_bytes` is already at cap:
        // must backpressure until timeout and return ENOSPC!
        let err = eng
            .write_async_with_fresh(
                5001,
                3 * CHUNK as u64,
                &one_mb,
                DirectMtimeMode::Now,
                0,
                1,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            libc::ENOSPC,
            "expected ENOSPC on spill cap exhaustion, got {err}"
        );
        assert!(metrics.dirty_backpressure_timeouts_total.load(Ordering::Relaxed) >= 1);

        // Discard inode -> drops SpillFile -> spill_used_bytes MUST return to exact 0!
        eng.discard(5001);
        for _ in 0..50 {
            if eng.spill_used_bytes() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(eng.spill_used_bytes(), 0);
        assert_eq!(metrics.spill_used_bytes.load(Ordering::Relaxed), 0);

        // 2. Test RSS hard pressure backpressure returning EAGAIN after timeout.
        eng.apply_rss_pressure_hard(true);
        assert!(eng.is_rss_hard_backpressure());
        assert!(eng.try_write_sync(5002, 0, &one_mb[..4096], DirectMtimeMode::Now, 0, 1).is_none());
        let rss_err = eng
            .write_async_with_fresh(5002, 0, &one_mb[..4096], DirectMtimeMode::Now, 0, 1, true)
            .await
            .unwrap_err();
        assert_eq!(rss_err.code, libc::EAGAIN);
        eng.recover_rss_normal();
        assert!(!eng.is_rss_hard_backpressure());

        // 3. Test `InflightDataBudget` cap & release.
        let budget = InflightDataBudget::new(8192, Arc::clone(&metrics));
        let p1 = budget.acquire(8192, Duration::from_millis(50)).await.unwrap();
        assert_eq!(budget.used_bytes(), 8192);
        let err = budget.acquire(4096, Duration::from_millis(40)).await;
        assert!(err.is_err());
        assert_eq!(err.err().unwrap().code, libc::EAGAIN);
        drop(p1);
        assert_eq!(budget.used_bytes(), 0);
        let p2 = budget.acquire(4096, Duration::from_millis(50)).await.unwrap();
        assert_eq!(budget.used_bytes(), 4096);
        drop(p2);
        assert_eq!(budget.used_bytes(), 0);

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn f_p0_13_data_engine_cache_dir_flock_prevents_stage_wipe() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fp0-13-flock-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let make_engine = |cdir: &Path, bdir: &Path| {
            let mut cfg = Config::for_embedded(
                "http://127.0.0.1:1".to_owned(),
                "tok".to_owned(),
                cdir.to_string_lossy().to_string(),
            );
            cfg.normalize_embedded().unwrap();
            let cfg = Arc::new(cfg);
            let metrics = Arc::new(Metrics::default());
            let cache = CacheManager::open(cdir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics))
                .unwrap();
            let meta = Arc::new(
                MetaClient::new(
                    "http://127.0.0.1:1".to_owned(),
                    "tok".to_owned(),
                    1000,
                    Arc::clone(&metrics),
                )
                .unwrap(),
            );
            let layout = dtfs_proto_types::direct::DirectStorageLayout {
                layout_epoch: 1,
                chunk_bytes: CHUNK,
                max_pack_bytes: DIRECT_MAX_PACK_BYTES,
                gc_grace_seconds: 900,
                metadata_only: true,
                targets: Vec::new(),
                local_backend: Some(bdir.to_string_lossy().to_string()),
                policy: None,
                quota_headroom: None,
            };
            let bos =
                Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
            DataEngine::new(cfg, meta, bos, cache, metrics, DIRECT_MAX_PACK_BYTES)
        };

        let eng1 = make_engine(&cache_dir, &bos_dir).expect("first DataEngine acquires flock");
        let sentinel = cache_dir.join("stage").join("00").join("live-spill.bin");
        std::fs::write(&sentinel, b"live-spill-data").unwrap();

        let err = match make_engine(&cache_dir, &bos_dir) {
            Ok(_) => panic!("second concurrent DataEngine on same cache_dir must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code, libc::EBUSY, "expected EBUSY, got {err}");
        assert!(
            sentinel.exists(),
            "live stage/ spill file must NOT be wiped when flock acquisition fails"
        );

        drop(eng1);

        let _eng2 = make_engine(&cache_dir, &bos_dir)
            .expect("DataEngine must succeed once prior holder drops");
        assert!(
            !sentinel.exists(),
            "orphaned spill file should be cleaned once exclusive flock is acquired"
        );

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn f_p1_14_wait_for_write_admission_third_loop_respects_hard_deadline() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fp1-14-deadline-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cfg = Config::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.ram_write_bytes = 256 * 1024;
        cfg.max_dirty_bytes_total = 64 * 1024 * 1024;
        cfg.max_spill_bytes = 64 * 1024 * 1024;
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache =
            CacheManager::open(&cache_dir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics))
                .unwrap();
        let meta = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "tok".to_owned(),
                1000,
                Arc::clone(&metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos =
            Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
        let eng =
            DataEngine::new(cfg, meta, bos, cache, Arc::clone(&metrics), DIRECT_MAX_PACK_BYTES)
                .unwrap();

        // Case 1: `wait_for_spill` branch (in_flight_spills > 0 and ram_used > max_ram_bytes).
        eng.in_flight_spills.store(1, Ordering::Release);
        {
            let mut st = eng.state.lock().unwrap();
            st.ram_dirty_bytes = eng.cfg.ram_write_bytes + 4096;
            st.spilling_ram_bytes = eng.cfg.ram_write_bytes;
        }
        let started = Instant::now();
        let err = eng
            .wait_for_write_admission(4096, Instant::now() + Duration::from_millis(60))
            .await
            .unwrap_err();
        assert_eq!(err.code, libc::EBUSY);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "wait_for_spill must respect hard_deadline, elapsed={:?}",
            started.elapsed()
        );

        // Case 2: `wait_for_bos_backoff` branch (in_flight_spills == 0, ram_used > max_ram_bytes,
        // and an inflight BOS batch prevents direct flush_inner).
        eng.in_flight_spills.store(0, Ordering::Release);
        metrics.flush_claimed_batches.fetch_add(1, Ordering::Relaxed);
        {
            let mut st = eng.state.lock().unwrap();
            st.ram_dirty_bytes = eng.cfg.ram_write_bytes + 4096;
            st.spilling_ram_bytes = 0;
            st.inflight.push(Arc::new(FlushingBatch {
                id: 1,
                inodes: BTreeMap::new(),
                discard_epochs: HashMap::new(),
                truncate_epochs: HashMap::new(),
                barrier_inos: HashSet::new(),
                saw_concurrent_waves: AtomicBool::new(false),
                bytes_accounted: 0,
                claim_metrics: Arc::clone(&metrics),
                materialized_bound: 0,
                needs_rmw_scratch: false,
                adaptive_pack_limit: DIRECT_MAX_PACK_BYTES,
                skip_write_disk_cache: false,
            }));
        }
        let started = Instant::now();
        let err = eng
            .wait_for_write_admission(4096, Instant::now() + Duration::from_millis(60))
            .await
            .unwrap_err();
        assert_eq!(err.code, libc::EBUSY);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "wait_for_bos_backoff must respect hard_deadline, elapsed={:?}",
            started.elapsed()
        );
        assert!(metrics.dirty_backpressure_timeouts_total.load(Ordering::Relaxed) >= 2);

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn f_p1_15_retry_pending_enoent_removes_committed_chunks_before_later_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call_count = Arc::new(AtomicU64::new(0));
        let call_count_srv = Arc::clone(&call_count);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&call_count_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let _ = n;
                    let idx = calls.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        // First commit-batch (mount_id=1) succeeds with errno=0.
                        let body = r#"{"packs_registered":0,"durable_marked":0,"committed":1,"failed":0,"results":[{"ino":7101,"chunk_index":0,"errno":0,"unlinked":false}]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else {
                        // Second commit-batch (mount_id=2) returns HTTP 500 error.
                        let body = r#"{"error":"simulated failure"}"#;
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fp1-15-enoent-{}-{}",
            std::process::id(),
            STAGE_SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let meta_url = format!("http://{addr}");
        let mut cfg = Config::for_embedded(
            meta_url.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cfg.normalize_embedded().unwrap();
        let cfg = Arc::new(cfg);
        let metrics = Arc::new(Metrics::default());
        let cache =
            CacheManager::open(&cache_dir, 4 * 1024 * 1024, 4 * 1024 * 1024, Arc::clone(&metrics))
                .unwrap();
        let meta =
            Arc::new(MetaClient::new(meta_url, "tok".to_owned(), 1000, Arc::clone(&metrics)).unwrap());
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos =
            Arc::new(BosPool::from_config_and_layout(&cfg, &layout, Arc::clone(&metrics)).unwrap());
        let eng =
            DataEngine::new(cfg, meta, bos, cache, Arc::clone(&metrics), DIRECT_MAX_PACK_BYTES)
                .unwrap();

        // Queue two pending ENOENT commits under distinct mount_ids so they split into two
        // sequential `commit_batch` RPCs: chunk 1 commits, chunk 2 fails with HTTP 500.
        let now = Instant::now();
        {
            let mut st = eng.state.lock().unwrap();
            for (seq, (ino, mount_id)) in [(1u64, (7101u64, 1u64)), (2u64, (7102u64, 2u64))] {
                let bytes = Arc::new(vec![0xABu8; 4096]);
                st.insert_pending_enoent(
                    ino,
                    0,
                    PendingEnoentCommit {
                        seq,
                        write: DirectWriteCommit {
                            ino,
                            chunk_index: 0,
                            chunk_len: bytes.len() as u32,
                            written_pages: None,
                            punched_pages: None,
                            file_size: bytes.len() as u64,
                            exact_size: false,
                            digest: format!("{:064x}", ino),
                            mtime_mode: DirectMtimeMode::Now,
                            mtime_ns: 0,
                        },
                        mount_id,
                        first_seen: now,
                        retry_attempts: 0,
                        next_retry: now,
                        discard_epoch: 0,
                        truncate_epoch: 0,
                        bytes,
                    },
                    &eng.dirty_ino_count,
                    &eng.active_inodes,
                );
            }
        }

        let res = eng.retry_pending_enoent_commits(0, None, false).await;
        assert!(res.is_err(), "second mount_id batch HTTP 500 must return Err");
        assert!(call_count.load(Ordering::SeqCst) >= 2);

        let st = eng.state.lock().unwrap();
        assert!(
            !st.pending_enoent.contains_key(&7101),
            "F-P1-15: chunk committed in batch 1 MUST be removed from pending_enoent even when batch 2 errors"
        );
        assert!(
            st.pending_enoent.contains_key(&7102),
            "chunk from failed batch 2 must remain queued for retry"
        );
        drop(st);
        server.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }
}
