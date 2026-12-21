//! Shared pooled multi-shard async BOS client + optional local-directory backend.
//!
//! Features:
//! - Single shared async `reqwest::Client` (rustls-tls, TCP_NODELAY, HTTP keep-alive pool)
//!   shared across all BOS buckets (`dtfs-cache-0..4`).
//! - Exact FNV-1a32 sharding via `dtfs_proto_types::route::route_key`.
//! - Pre-hashed AWS SigV4 signing (zero double SHA-256, zero HEAD-before-PUT).
//! - Concurrent batched PUTs (`JoinSet` + `Semaphore`) with exponential retry.
//! - Async single-flight deduplication + coalesced `Range: bytes=start-end` GETs
//!   for nearby members inside the same `group-packs/<sha256>` blob (`gap <= 64 KiB`,
//!   `span <= 16 MiB`).
//! - Mandatory SHA-256 verification on every fetched chunk/member.

pub mod worker;

use crate::config::Config;
use crate::metrics::Metrics;
use crate::qos::AtomicGcraLimiter;
use bytes::Bytes;
use dtfs_proto_types::{
    direct::{DirectBucketTarget, DirectObjectLoc, DirectStorageLayout, DIRECT_MAX_PACK_BYTES},
    route::route_key,
    Error, Result,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

pub const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_RETRIES: usize = 5;
const BOS_RETRY_BASE_MS: [u64; MAX_RETRIES] = [50, 100, 250, 500, 1_000];
const PACK_CACHE_MAX_BYTES: usize = crate::config::DEFAULT_PACK_BLOB_CACHE_MAX_BYTES;
/// Hard entry-count cap for `PackBlobCache` so tiny single-member packs cannot blow up
/// HashMap/BTreeMap/String metadata overhead inside a byte-bounded budget.
const PACK_CACHE_MAX_ENTRIES: usize = 1024;
/// Per-entry metadata overhead charged to `PackBlobCache` (`String` pack id x2 + HashMap/BTreeMap/Arc).
const PACK_CACHE_ENTRY_OVERHEAD_BYTES: usize = 256;
pub(crate) fn max_concurrent_sha256_verifies() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(8, 16)
}
const L1_VERIFY_STRIPE: usize = 32 * 1024;
const BUCKET_THROTTLE_WINDOW_NS: u64 = 2_000_000_000;
const BUCKET_THROTTLE_MAX_DELAY_US: u64 = 250_000;
const BOS_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const BOS_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
static LOCAL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static BOS_ERR_LOG_SEQ: AtomicU64 = AtomicU64::new(0);
static BOS_RETRY_JITTER_SEQ: AtomicU64 = AtomicU64::new(1);

fn retry_delay(attempt: usize) -> Duration {
    let idx = attempt.saturating_sub(1).min(BOS_RETRY_BASE_MS.len() - 1);
    let base_ms = BOS_RETRY_BASE_MS[idx];
    let seq = BOS_RETRY_JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |d| d.subsec_nanos() as u64);
    let mut x = seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ now_ns;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    let max_jitter = (base_ms / 4).max(1);
    let jitter_ms = x % (max_jitter + 1);
    Duration::from_millis(base_ms.saturating_add(jitter_ms))
}

#[derive(Debug)]
struct BosAttemptError {
    err: Error,
    is_transport: bool,
    retryable: bool,
    is_throttled: bool,
}

impl From<Error> for BosAttemptError {
    fn from(err: Error) -> Self {
        let retryable = is_retryable_bos_err(&err);
        Self {
            err,
            is_transport: false,
            retryable,
            is_throttled: false,
        }
    }
}

fn classify_bos_transport_error(op: &str, phase: &str, err: &reqwest::Error) -> BosAttemptError {
    let mut code = if err.is_timeout() {
        libc::ETIMEDOUT
    } else {
        libc::EHOSTUNREACH
    };
    let mut retryable =
        err.is_connect() || err.is_timeout() || err.is_request() || err.is_body();

    let mut src = std::error::Error::source(err);
    while let Some(e) = src {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if let Some(raw) = io_err.raw_os_error() {
                match raw {
                    libc::EHOSTUNREACH | libc::ENETUNREACH => {
                        code = libc::EHOSTUNREACH;
                        retryable = true;
                    }
                    libc::EADDRNOTAVAIL => {
                        code = libc::EADDRNOTAVAIL;
                        retryable = true;
                    }
                    libc::ECONNRESET | libc::EPIPE | libc::ECONNABORTED => {
                        code = libc::ECONNRESET;
                        retryable = true;
                    }
                    libc::ECONNREFUSED => {
                        code = libc::ECONNREFUSED;
                        retryable = true;
                    }
                    libc::ETIMEDOUT => {
                        code = libc::ETIMEDOUT;
                        retryable = true;
                    }
                    _ => {}
                }
            }
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::AddrNotAvailable
            ) {
                retryable = true;
            }
        }
        let lower = e.to_string().to_ascii_lowercase();
        if lower.contains("no route to host")
            || lower.contains("cannot assign requested address")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("unexpected eof")
            || lower.contains("connection closed before message completed")
            || lower.contains("channel closed")
        {
            retryable = true;
        }
        src = e.source();
    }

    BosAttemptError {
        err: Error::new(code, format!("BOS {op} {phase}: {err}")),
        is_transport: true,
        retryable,
        is_throttled: false,
    }
}

fn log_bos_error_ratelimited(op: &str, bucket: &str, key: &str, err: &Error) {
    let n = BOS_ERR_LOG_SEQ.fetch_add(1, Ordering::Relaxed);
    if n < 20 || n % 64 == 0 {
        eprintln!(
            "dtfs-clientd BOS {op} error (#{n}): bucket={bucket} key={key} errno={} msg={}",
            err.code, err.message
        );
    }
}

/// Bounded LRU cache of recently fetched whole `group-packs/<sha256>` blobs so
/// sequential small-file or sequential chunk cold reads fetch each 8 MiB pack
/// from BOS ONCE instead of issuing thousands of tiny Range GETs.
struct PackBlobCache {
    /// `pack_id -> (blob, lru_seq, accounted_bytes)`
    entries: HashMap<String, (Arc<Vec<u8>>, u64, usize)>,
    order: BTreeMap<u64, String>,
    used_bytes: usize,
    base_max_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl PackBlobCache {
    fn new(max_bytes: usize) -> Self {
        Self::with_limits(max_bytes, PACK_CACHE_MAX_ENTRIES)
    }

    fn with_limits(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            used_bytes: 0,
            base_max_bytes: max_bytes,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn set_max_bytes(&mut self, new_max: usize) {
        self.max_bytes = new_max;
        let mut evicted_any = false;
        while !self.entries.is_empty() && self.used_bytes > self.max_bytes {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, _, evicted_cost)) = self.entries.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_cost);
                evicted_any = true;
            }
        }
        if evicted_any {
            self.shrink_if_sparse();
        }
    }

    fn halve_limit(&mut self) {
        self.set_max_bytes(self.base_max_bytes / 2);
    }

    fn restore_limit(&mut self) {
        self.max_bytes = self.base_max_bytes;
    }

    #[inline]
    fn entry_cost(blob: &Vec<u8>) -> usize {
        blob.capacity()
            .max(blob.len())
            .saturating_add(PACK_CACHE_ENTRY_OVERHEAD_BYTES)
    }

    #[inline]
    fn shrink_if_sparse(&mut self) {
        if self.entries.capacity() > 256
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            let target = self.entries.len().max(64);
            self.entries.shrink_to(target);
        }
    }

    fn get(&mut self, pack: &str) -> Option<Arc<Vec<u8>>> {
        let (blob, old_seq, _) = self.entries.get_mut(pack)?;
        self.order.remove(old_seq);
        self.seq = self.seq.wrapping_add(1);
        *old_seq = self.seq;
        self.order.insert(self.seq, pack.to_owned());
        Some(Arc::clone(blob))
    }

    fn insert(&mut self, pack: String, blob: Arc<Vec<u8>>) {
        let sz = blob.len();
        if sz == 0 || sz > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some((_, old_seq, old_cost)) = self.entries.remove(&pack) {
            self.order.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(old_cost);
        }
        let cost = Self::entry_cost(&blob);
        let mut evicted_any = false;
        while !self.entries.is_empty()
            && (self.used_bytes.saturating_add(cost) > self.max_bytes
                || self.entries.len() >= self.max_entries)
        {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, _, evicted_cost)) = self.entries.remove(&oldest_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted_cost);
                evicted_any = true;
            }
        }
        self.seq = self.seq.wrapping_add(1);
        self.used_bytes = self.used_bytes.saturating_add(cost);
        self.order.insert(self.seq, pack.clone());
        self.entries.insert(pack, (blob, self.seq, cost));
        if evicted_any {
            self.shrink_if_sparse();
        }
    }

    fn remove(&mut self, pack: &str) {
        if let Some((_, old_seq, old_cost)) = self.entries.remove(pack) {
            self.order.remove(&old_seq);
            self.used_bytes = self.used_bytes.saturating_sub(old_cost);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to(0);
        self.order.clear();
        self.used_bytes = 0;
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[derive(Debug, Clone)]
pub struct PutObject {
    pub key: String,
    pub sha256: String,
    pub data: Bytes,
}

/// Advanced S3/BOS transport options for [`BosPool::new_s3_with_options`].
#[derive(Debug, Clone)]
pub struct BosS3Options {
    pub timeout_secs: u64,
    pub http1_only: bool,
    pub http_client_shards: usize,
    pub virtual_hosted: bool,
    pub endpoint_aliases: Vec<String>,
}

impl Default for BosS3Options {
    fn default() -> Self {
        Self {
            timeout_secs: crate::config::DEFAULT_BOS_TIMEOUT_SECS,
            http1_only: crate::config::DEFAULT_BOS_HTTP1_ONLY,
            http_client_shards: crate::config::DEFAULT_BOS_HTTP_CLIENT_SHARDS,
            virtual_hosted: crate::config::DEFAULT_BOS_VIRTUAL_HOSTED,
            endpoint_aliases: Vec::new(),
        }
    }
}

enum BackendMode {
    Local(PathBuf),
    S3 {
        http_clients: Vec<reqwest::Client>,
        request_seq: AtomicU64,
        targets: Vec<DirectBucketTarget>,
        data_indices: Vec<usize>,
        authority_index: usize,
        access_key: String,
        secret_key: String,
        virtual_hosted: bool,
        endpoint_aliases: Vec<String>,
        bucket_semaphores: Vec<Arc<Semaphore>>,
        bucket_last_throttle_ns: Vec<AtomicU64>,
        bucket_throttle_ewma_us: Vec<AtomicU64>,
        pool_started_at: Instant,
    },
}

type FlightResult = std::result::Result<Arc<Vec<u8>>, Error>;

struct InflightMap {
    map: Mutex<HashMap<String, watch::Sender<Option<FlightResult>>>>,
}

impl InflightMap {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// RAII leader guard for a single-flight digest. Ensures waiters are always woken
/// even if the leader task fails, panics, or is cancelled.
struct FlightLeader {
    digest: String,
    inflight: Arc<InflightMap>,
    tx: watch::Sender<Option<FlightResult>>,
    finished: bool,
}

impl FlightLeader {
    fn finish(mut self, res: FlightResult) {
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.digest);
            if guard.is_empty() && guard.capacity() > 256 {
                guard.shrink_to(0);
            }
        }
        let _ = self.tx.send(Some(res));
        self.finished = true;
    }
}

impl Drop for FlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            {
                let mut guard = self
                    .inflight
                    .map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&self.digest);
                if guard.is_empty() && guard.capacity() > 256 {
                    guard.shrink_to(0);
                }
            }
            let _ = self
                .tx
                .send(Some(Err(Error::new(libc::EIO, "BOS single-flight cancelled"))));
        }
    }
}

type PutFlightResult = std::result::Result<(), Error>;

struct PutInflightMap {
    map: Mutex<HashMap<String, watch::Sender<Option<PutFlightResult>>>>,
    /// Shared by all PUT batches. Separate from the I/O semaphore so
    /// leaders can still acquire bucket and backend permits in order.
    tasks: Arc<Semaphore>,
    #[cfg(test)]
    peak_batch_tasks: AtomicU64,
}

impl PutInflightMap {
    fn new(max_concurrency: usize) -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            tasks: Arc::new(Semaphore::new(max_concurrency)),
            #[cfg(test)]
            peak_batch_tasks: AtomicU64::new(0),
        }
    }
}

/// RAII leader guard for a single-flight PUT key. Coalesces concurrent uploads of
/// identical immutable content-addressed blobs so Baidu BOS does not reject them
/// with HTTP 412 `PreconditionFailed` (`Uploading conflict`), while guaranteeing
/// waiters are always woken even on leader error/panic/cancellation.
struct PutFlightLeader {
    key: String,
    inflight: Arc<PutInflightMap>,
    tx: watch::Sender<Option<PutFlightResult>>,
    finished: bool,
}

impl PutFlightLeader {
    fn finish(mut self, res: PutFlightResult) {
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.key);
            if guard.is_empty() && guard.capacity() > 256 {
                guard.shrink_to(0);
            }
        }
        let _ = self.tx.send(Some(res));
        self.finished = true;
    }
}

impl Drop for PutFlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            {
                let mut guard = self
                    .inflight
                    .map
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&self.key);
                if guard.is_empty() && guard.capacity() > 256 {
                    guard.shrink_to(0);
                }
            }
            let _ = self.tx.send(Some(Err(Error::new(
                libc::EIO,
                "BOS PUT single-flight cancelled",
            ))));
        }
    }
}

const RECENT_RANGE_PACKS_CAP: usize = 256;

/// Lock-free asynchronous GCRA network rate limiter in bits/second.
/// - `rate == None`: unlimited (zero-overhead fast path).
/// - `rate == Some(0)`: transfer direction paused (`EAGAIN`), matching `dtfs-client` and `dtfs.ko`.
/// - `rate == Some(bps)`: paces cumulative bytes transferred at `bps / 8` bytes/sec via `AtomicU64` CAS.
struct AsyncRateLimiter {
    inner: AtomicGcraLimiter,
}

impl AsyncRateLimiter {
    fn new(rate_bps: Option<u64>) -> Self {
        Self {
            inner: AtomicGcraLimiter::new(rate_bps, 0),
        }
    }

    fn set_rate(&self, rate_bps: Option<u64>) {
        self.inner.set_rate(rate_bps);
    }

    fn check_paused(&self) -> Result<()> {
        self.inner.check_paused()
    }

    async fn charge(&self, bytes: usize, max_wait: Duration) -> Result<u64> {
        let bits = (bytes as u64).saturating_mul(8);
        let wait_ns = self.inner.charge_async(bits, max_wait).await?;
        Ok(wait_ns / 1_000_000)
    }
}

fn pack_cache_budget(ram_read_bytes: u64, pack_blob_cache_max_bytes: usize) -> usize {
    if ram_read_bytes == 0 || pack_blob_cache_max_bytes == 0 {
        return 0;
    }
    (ram_read_bytes / 2).min(pack_blob_cache_max_bytes as u64) as usize
}

pub struct BosPool {
    mode: BackendMode,
    semaphore: Arc<Semaphore>,
    max_concurrency: usize,
    verify_sem: Arc<Semaphore>,
    metrics: Arc<Metrics>,
    inflight: Arc<InflightMap>,
    pack_inflight: Arc<InflightMap>,
    put_inflight: Arc<PutInflightMap>,
    pack_cache: Mutex<PackBlobCache>,
    /// Tracks pack IDs recently served via sparse Range GET; a 2nd miss on the same
    /// pack indicates spatial/directory locality (e.g. small-file scan) and promotes
    /// the fetch to a whole-pack load into `pack_cache` so remaining siblings hit RAM.
    recent_range_packs: Mutex<VecDeque<String>>,
    /// Monotonic epoch bumped by `clear_pack_cache` so in-flight whole-pack fetches
    /// cannot repopulate `pack_cache` after a cache drop.
    drop_epoch: AtomicU64,
    max_pack_bytes: usize,
    read_limiter: AsyncRateLimiter,
    write_limiter: AsyncRateLimiter,
    rate_max_wait: Duration,
}

impl BosPool {
    pub fn clear_pack_cache(&self) {
        self.drop_epoch.fetch_add(1, Ordering::AcqRel);
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.recent_range_packs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Halve the `PackBlobCache` byte ceiling and immediately evict excess entries (RSS soft >= 80%).
    pub fn halve_pack_cache(&self) {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .halve_limit();
    }

    /// Restore the `PackBlobCache` byte ceiling to its configured baseline.
    pub fn restore_pack_cache_limit(&self) {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore_limit();
    }

    /// Dynamically adjust the lock-free BOS read transfer rate (bits/sec).
    pub fn set_read_rate_bps(&self, rate_bps: Option<u64>) {
        self.read_limiter.set_rate(rate_bps);
    }

    /// Dynamically adjust the lock-free BOS write transfer rate (bits/sec).
    pub fn set_write_rate_bps(&self, rate_bps: Option<u64>) {
        self.write_limiter.set_rate(rate_bps);
    }

    /// Periodic low-overhead maintenance: shrinks sparse pack cache & single-flight maps.
    pub fn run_maintenance(&self) {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shrink_if_sparse();
        for map in [&self.inflight.map, &self.pack_inflight.map] {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            if guard.capacity() > 256 && guard.len().saturating_mul(4) < guard.capacity() {
                let target = guard.len().max(64);
                guard.shrink_to(target);
            }
        }
        {
            let mut guard = self
                .put_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.capacity() > 256 && guard.len().saturating_mul(4) < guard.capacity() {
                let target = guard.len().max(64);
                guard.shrink_to(target);
            }
        }
    }

    fn evict_pack_cache(&self, pack: &str) {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(pack);
    }

    #[cfg(test)]
    pub(crate) fn is_pack_cached(&self, pack: &str) -> bool {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(pack)
    }

    /// Returns `true` if `pack` was already seen in a recent sparse Range GET (so caller
    /// should promote to whole-pack fetch), otherwise records `pack` and returns `false`.
    fn should_promote_range_to_whole_pack(&self, pack: &str) -> bool {
        let mut recent = self
            .recent_range_packs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if recent.iter().any(|p| p == pack) {
            return true;
        }
        if recent.len() >= RECENT_RANGE_PACKS_CAP {
            recent.pop_front();
        }
        recent.push_back(pack.to_owned());
        false
    }

    /// Fetch a whole `group-packs/<pack>` blob with single-flight deduplication and
    /// whole-pack caching, fusing pack + member SHA-256 into a single DRAM pass when
    /// this caller is the cold-read single-flight leader.
    ///
    /// P1-07 (#1): semaphore acquisition occurs strictly INSIDE `get_full_with_retry`
    /// for the single-flight leader only (never pinned by waiting followers).
    async fn get_whole_pack_cached_fused(
        &self,
        pack: &str,
        member_specs: Option<Vec<(usize, usize, String)>>,
    ) -> Result<(Arc<Vec<u8>>, Option<Vec<Result<Arc<Vec<u8>>>>>)> {
        {
            let mut cache = self.pack_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(blob) = cache.get(pack) {
                return Ok((blob, None));
            }
        }
        let leader_or_waiter = {
            let mut guard = self
                .pack_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(pack) {
                Err(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                guard.insert(pack.to_owned(), tx.clone());
                Ok(FlightLeader {
                    digest: pack.to_owned(),
                    inflight: Arc::clone(&self.pack_inflight),
                    tx,
                    finished: false,
                })
            }
        };
        match leader_or_waiter {
            Ok(leader) => {
                let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
                let key = format!("group-packs/{pack}");
                let fetched = self.get_full_with_retry(&key, self.max_pack_bytes).await;
                let verified = match fetched {
                    Ok(bytes) if bytes.is_empty() => {
                        Err(Error::new(libc::EIO, "BOS pack object is empty"))
                    }
                    Ok(bytes) => {
                        if let Some(specs) = member_specs {
                            verify_pack_and_members_fused_async(
                                &self.verify_sem,
                                bytes,
                                pack.to_owned(),
                                specs,
                            )
                            .await
                            .map(|(arc, mems)| (arc, Some(mems)))
                        } else {
                            verify_digest_async(&self.verify_sem, bytes, pack.to_owned())
                                .await
                                .map(|arc| (arc, None))
                        }
                    }
                    Err(e) => Err(e),
                };
                match verified {
                    Ok((arc, fused_members)) => {
                        // Only cache verified complete pack blobs, and never repopulate
                        // across a concurrent `clear_pack_cache()` epoch bump.
                        if self.drop_epoch.load(Ordering::Acquire) == epoch_at_start {
                            self.pack_cache
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(pack.to_owned(), Arc::clone(&arc));
                        }
                        leader.finish(Ok(Arc::clone(&arc)));
                        Ok((arc, fused_members))
                    }
                    Err(e) => {
                        self.evict_pack_cache(pack);
                        leader.finish(Err(e.clone()));
                        Err(e)
                    }
                }
            }
            Err(mut rx) => {
                let waited = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map_err(|_| Error::new(libc::EIO, "pack single-flight sender dropped"))?;
                let arc = waited.as_ref().expect("wait_for Some").clone()?;
                Ok((arc, None))
            }
        }
    }

    pub fn from_config_and_layout(
        cfg: &Config,
        layout: &DirectStorageLayout,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let local_override = cfg
            .local_backend
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                layout
                    .local_backend
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let data_buckets = layout
            .targets
            .iter()
            .filter(|t| matches!(t.role.as_str(), "data" | "metadata-data"))
            .count();
        let effective_max_concurrency = if data_buckets > 1
            && cfg.bos_max_concurrency >= crate::config::DEFAULT_BOS_MAX_CONCURRENCY
        {
            cfg.bos_max_concurrency.max((data_buckets * 4).clamp(32, 64))
        } else {
            cfg.bos_max_concurrency.max(1)
        };
        let pack_budget = pack_cache_budget(cfg.ram_read_bytes, cfg.pack_blob_cache_max_bytes);
        let rate_max_wait = Duration::from_secs(cfg.bos_timeout_secs.max(120));
        if let Some(dir) = local_override {
            let root = prepare_local_root(Path::new(dir))?;
            return Ok(Self {
                mode: BackendMode::Local(root),
                semaphore: Arc::new(Semaphore::new(effective_max_concurrency)),
                max_concurrency: effective_max_concurrency,
                verify_sem: Arc::new(Semaphore::new(max_concurrent_sha256_verifies())),
                metrics,
                inflight: Arc::new(InflightMap::new()),
                pack_inflight: Arc::new(InflightMap::new()),
                put_inflight: Arc::new(PutInflightMap::new(effective_max_concurrency)),
                pack_cache: Mutex::new(PackBlobCache::new(pack_budget)),
                recent_range_packs: Mutex::new(VecDeque::new()),
                drop_epoch: AtomicU64::new(0),
                max_pack_bytes: layout.max_pack_bytes.clamp(1024 * 1024, DIRECT_MAX_PACK_BYTES),
                read_limiter: AsyncRateLimiter::new(cfg.read_bps),
                write_limiter: AsyncRateLimiter::new(cfg.write_bps),
                rate_max_wait,
            });
        }
        let access_key = std::env::var(&cfg.bos_access_key_env).map_err(|_| {
            Error::new(
                libc::EACCES,
                format!("missing BOS access key env {}", cfg.bos_access_key_env),
            )
        })?;
        let secret_key = std::env::var(&cfg.bos_secret_key_env).map_err(|_| {
            Error::new(
                libc::EACCES,
                format!("missing BOS secret key env {}", cfg.bos_secret_key_env),
            )
        })?;
        let opts = BosS3Options {
            timeout_secs: cfg.bos_timeout_secs,
            http1_only: cfg.bos_http1_only,
            http_client_shards: cfg.bos_http_client_shards,
            virtual_hosted: cfg.bos_virtual_hosted,
            endpoint_aliases: cfg.bos_endpoint_aliases.clone(),
        };
        let mut pool = Self::new_s3_with_options(
            layout.targets.clone(),
            access_key,
            secret_key,
            effective_max_concurrency,
            cfg.bos_pool_idle_per_host,
            layout.max_pack_bytes,
            opts,
            metrics,
        )?;
        pool.pack_cache = Mutex::new(PackBlobCache::new(pack_budget));
        pool.read_limiter = AsyncRateLimiter::new(cfg.read_bps);
        pool.write_limiter = AsyncRateLimiter::new(cfg.write_bps);
        pool.rate_max_wait = rate_max_wait;
        Ok(pool)
    }

    pub fn new_local(
        root: PathBuf,
        max_concurrency: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let root = prepare_local_root(&root)?;
        let eff = max_concurrency.max(1);
        Ok(Self {
            mode: BackendMode::Local(root),
            semaphore: Arc::new(Semaphore::new(eff)),
            max_concurrency: eff,
            verify_sem: Arc::new(Semaphore::new(max_concurrent_sha256_verifies())),
            metrics,
            inflight: Arc::new(InflightMap::new()),
            pack_inflight: Arc::new(InflightMap::new()),
            put_inflight: Arc::new(PutInflightMap::new(eff)),
            pack_cache: Mutex::new(PackBlobCache::new(PACK_CACHE_MAX_BYTES)),
            recent_range_packs: Mutex::new(VecDeque::new()),
            drop_epoch: AtomicU64::new(0),
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            read_limiter: AsyncRateLimiter::new(None),
            write_limiter: AsyncRateLimiter::new(None),
            rate_max_wait: Duration::from_secs(120),
        })
    }

    pub fn new_s3(
        targets: Vec<DirectBucketTarget>,
        access_key: String,
        secret_key: String,
        max_concurrency: usize,
        pool_idle_per_host: usize,
        max_pack_bytes: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        Self::new_s3_with_timeout(
            targets,
            access_key,
            secret_key,
            max_concurrency,
            pool_idle_per_host,
            max_pack_bytes,
            crate::config::DEFAULT_BOS_TIMEOUT_SECS,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_s3_with_timeout(
        targets: Vec<DirectBucketTarget>,
        access_key: String,
        secret_key: String,
        max_concurrency: usize,
        pool_idle_per_host: usize,
        max_pack_bytes: usize,
        bos_timeout_secs: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let opts = BosS3Options {
            timeout_secs: bos_timeout_secs,
            ..BosS3Options::default()
        };
        Self::new_s3_with_options(
            targets,
            access_key,
            secret_key,
            max_concurrency,
            pool_idle_per_host,
            max_pack_bytes,
            opts,
            metrics,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_s3_with_options(
        targets: Vec<DirectBucketTarget>,
        access_key: String,
        secret_key: String,
        max_concurrency: usize,
        pool_idle_per_host: usize,
        max_pack_bytes: usize,
        opts: BosS3Options,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        if targets.is_empty() {
            return Err(Error::new(libc::EINVAL, "no BOS targets configured"));
        }
        let authority_index = targets
            .iter()
            .position(|t| matches!(t.role.as_str(), "metadata" | "metadata-data"))
            .unwrap_or(0);
        let data_indices: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter(|(_, t)| matches!(t.role.as_str(), "data" | "metadata-data"))
            .map(|(idx, _)| idx)
            .collect();
        if data_indices.is_empty() {
            return Err(Error::new(libc::EINVAL, "no BOS data buckets in layout"));
        }
        let eff_concurrency = max_concurrency.max(1);
        let timeout_secs = opts.timeout_secs.clamp(5, 600);
        let shards = opts.http_client_shards.clamp(1, 16);
        let effective_pool_idle = pool_idle_per_host.max(eff_concurrency).max(32);
        let mut http_clients = Vec::with_capacity(shards);
        for _ in 0..shards {
            let mut builder = reqwest::Client::builder()
                .tcp_nodelay(true)
                .tcp_keepalive(Some(BOS_TCP_KEEPALIVE))
                .pool_max_idle_per_host(effective_pool_idle)
                .pool_idle_timeout(Some(BOS_POOL_IDLE_TIMEOUT))
                .timeout(Duration::from_secs(timeout_secs))
                .connect_timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none());
            if opts.http1_only {
                builder = builder.http1_only();
            }
            let client = builder
                .build()
                .map_err(|e| Error::new(libc::EIO, format!("BOS reqwest client init: {e}")))?;
            http_clients.push(client);
        }

        let per_bucket_cap = (eff_concurrency.saturating_mul(2) / data_indices.len().max(1)).max(4);
        let bucket_semaphores = (0..targets.len())
            .map(|_| Arc::new(Semaphore::new(per_bucket_cap)))
            .collect();
        let bucket_last_throttle_ns = (0..targets.len()).map(|_| AtomicU64::new(0)).collect();
        let bucket_throttle_ewma_us = (0..targets.len()).map(|_| AtomicU64::new(0)).collect();
        let endpoint_aliases: Vec<String> = opts
            .endpoint_aliases
            .into_iter()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            mode: BackendMode::S3 {
                http_clients,
                request_seq: AtomicU64::new(0),
                targets,
                data_indices,
                authority_index,
                access_key,
                secret_key,
                virtual_hosted: opts.virtual_hosted,
                endpoint_aliases,
                bucket_semaphores,
                bucket_last_throttle_ns,
                bucket_throttle_ewma_us,
                pool_started_at: Instant::now(),
            },
            semaphore: Arc::new(Semaphore::new(eff_concurrency)),
            max_concurrency: eff_concurrency,
            verify_sem: Arc::new(Semaphore::new(max_concurrent_sha256_verifies())),
            metrics,
            inflight: Arc::new(InflightMap::new()),
            pack_inflight: Arc::new(InflightMap::new()),
            put_inflight: Arc::new(PutInflightMap::new(eff_concurrency)),
            pack_cache: Mutex::new(PackBlobCache::new(PACK_CACHE_MAX_BYTES)),
            recent_range_packs: Mutex::new(VecDeque::new()),
            drop_epoch: AtomicU64::new(0),
            max_pack_bytes: max_pack_bytes.clamp(1024 * 1024, DIRECT_MAX_PACK_BYTES),
            read_limiter: AsyncRateLimiter::new(None),
            write_limiter: AsyncRateLimiter::new(None),
            rate_max_wait: Duration::from_secs(timeout_secs.max(120)),
        })
    }

    /// Return the effective global BOS concurrency limit.
    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Return the number of sharded HTTP clients (`0` for local backend).
    pub fn http_client_shards(&self) -> usize {
        match &self.mode {
            BackendMode::Local(_) => 0,
            BackendMode::S3 { http_clients, .. } => http_clients.len(),
        }
    }

    /// Return the configured PackBlobCache maximum capacity in bytes.
    pub fn pack_cache_max_bytes(&self) -> usize {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_bytes
    }

    /// Return the currently used PackBlobCache bytes.
    pub fn pack_cache_used_bytes(&self) -> usize {
        self.pack_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes
    }

    /// Resolve the primary shard target index for `key` matching `MultiBucketBackend::route_index`.
    pub fn route_target_index(&self, key: &str) -> Result<usize> {
        match &self.mode {
            BackendMode::Local(_) => Ok(0),
            BackendMode::S3 {
                data_indices,
                authority_index,
                ..
            } => {
                let r = route_key(key, data_indices.len())?;
                Ok(if r == 0 {
                    *authority_index
                } else {
                    data_indices[r - 1]
                })
            }
        }
    }

    /// Upload a batch of pack/chunk objects concurrently across shards.
    /// Concurrent uploads of identical content-addressed keys are coalesced
    /// via `put_inflight` so only the leader acquires a semaphore permit and
    /// hits BOS (preventing Baidu BOS HTTP 412 `Uploading conflict` errors).
    ///
    /// Bound live leader tasks across the pool and outstanding JoinSet
    /// entries (including completed results) per batch to max_concurrency.
    /// The caller's Vec and unsubmitted payloads still scale with input size.
    /// Each concurrent caller may also have one pending admission or waiter.
    pub async fn put_packs_batch(self: &Arc<Self>, objects: Vec<PutObject>) -> Result<()> {
        if objects.is_empty() {
            return Ok(());
        }
        let mut objects = objects.into_iter();
        let mut set = JoinSet::new();
        let mut first_err: Option<Error> = None;
        loop {
            while set.len() < self.max_concurrency {
                let Some(obj) = objects.next() else { break };
                if let Err(err) = self.enqueue_put(&mut set, obj).await {
                    first_err.get_or_insert(err);
                }
            }
            let Some(joined) = set.join_next().await else { break };
            let result = joined.unwrap_or_else(|e| {
                Err(Error::new(libc::EIO, format!("BOS put task failed: {e}")))
            });
            if let Err(err) = result {
                first_err.get_or_insert(err);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    async fn enqueue_put(
        self: &Arc<Self>,
        set: &mut JoinSet<Result<()>>,
        obj: PutObject,
    ) -> Result<()> {
        safe_key(&obj.key)?;
        // Elect before waiting for a task slot, even at concurrency one.
        // The leader guard wakes subscribers on cancellation both before
        // spawn and after ownership moves into the JoinSet task.
        let leader_or_waiter = {
            let mut guard = self
                .put_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(&obj.key) {
                Err(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                guard.insert(obj.key.clone(), tx.clone());
                Ok(PutFlightLeader {
                    key: obj.key.clone(),
                    inflight: Arc::clone(&self.put_inflight),
                    tx,
                    finished: false,
                })
            }
        };
        match leader_or_waiter {
            Ok(leader) => {
                let slot = self.put_inflight.tasks.clone().acquire_owned().await
                    .map_err(|_| Error::new(libc::EIO, "BOS PUT task budget closed"))?;
                let pool = Arc::clone(self);
                set.spawn(async move {
                    // Return the slot on task completion, never on join:
                    // another caller might already be waiting to enqueue.
                    let _slot = slot;
                    let res = pool.put_one_leader(&obj).await;
                    leader.finish(res.clone());
                    res
                });
                #[cfg(test)]
                self.put_inflight.peak_batch_tasks.fetch_max(set.len() as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(mut rx) => {
                // A follower needs neither a task nor a backend permit.
                drop(obj);
                let waited = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map_err(|_| Error::new(libc::EIO, "BOS PUT single-flight sender dropped"))?;
                waited.as_ref().expect("wait_for guaranteed Some").clone()
            }
        }
    }

    async fn put_one_leader(&self, obj: &PutObject) -> Result<()> {
        let waited_ms = self
            .write_limiter
            .charge(obj.data.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_write_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        match &self.mode {
            BackendMode::Local(root) => {
                let root = root.clone();
                let key = obj.key.clone();
                let data = obj.data.clone();
                let len = data.len() as u64;
                run_local_io(&self.semaphore, "put", move || {
                    local_atomic_write(&root, &key, &data, File::sync_all)
                })
                .await?;
                self.metrics
                    .bos_put_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_put_bytes_total
                    .fetch_add(len, Ordering::Relaxed);
                Ok(())
            }
            BackendMode::S3 {
                http_clients,
                request_seq,
                targets,
                access_key,
                secret_key,
                virtual_hosted,
                endpoint_aliases,
                bucket_semaphores,
                bucket_last_throttle_ns,
                bucket_throttle_ewma_us,
                pool_started_at,
                ..
            } => {
                let target_idx = self.route_target_index(&obj.key)?;
                let target = &targets[target_idx];
                // Acquire per-bucket semaphore BEFORE global semaphore so one throttled
                // bucket cannot starve permits from healthy buckets.
                let _bucket_permit = bucket_semaphores[target_idx]
                    .acquire()
                    .await
                    .map_err(|_| Error::new(libc::EIO, "BOS bucket semaphore closed"))?;
                let base_seq = request_seq.fetch_add(1, Ordering::Relaxed) as usize;
                let mut attempt = 0usize;
                loop {
                    maybe_pace_throttled_bucket(
                        *pool_started_at,
                        &bucket_last_throttle_ns[target_idx],
                        &bucket_throttle_ewma_us[target_idx],
                    )
                    .await;
                    let (http, endpoint_override) = select_client_and_endpoint(
                        http_clients,
                        endpoint_aliases,
                        target_idx,
                        base_seq,
                        attempt,
                    );
                    let res = {
                        let _permit = self
                            .semaphore
                            .acquire()
                            .await
                            .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
                        s3_put_object(
                            http,
                            target,
                            endpoint_override,
                            *virtual_hosted,
                            access_key,
                            secret_key,
                            &obj.key,
                            &obj.sha256,
                            obj.data.clone(),
                        )
                        .await
                    };
                    match res {
                        Ok(()) => {
                            record_bucket_success(&bucket_throttle_ewma_us[target_idx]);
                            self.metrics
                                .bos_put_requests_total
                                .fetch_add(1, Ordering::Relaxed);
                            self.metrics
                                .bos_put_bytes_total
                                .fetch_add(obj.data.len() as u64, Ordering::Relaxed);
                            return Ok(());
                        }
                        Err(ae) => {
                            if ae.is_throttled {
                                record_bucket_throttle(
                                    *pool_started_at,
                                    &bucket_last_throttle_ns[target_idx],
                                    &bucket_throttle_ewma_us[target_idx],
                                );
                            }
                            if ae.is_transport {
                                self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                            }
                            if attempt < MAX_RETRIES
                                && (ae.retryable || is_retryable_bos_err(&ae.err))
                            {
                                attempt += 1;
                                self.metrics
                                    .bos_retries_total
                                    .fetch_add(1, Ordering::Relaxed);
                                if ae.is_transport {
                                    log_bos_error_ratelimited(
                                        "PUT(retry)",
                                        &target.bucket,
                                        &obj.key,
                                        &ae.err,
                                    );
                                }
                                tokio::time::sleep(retry_delay(attempt)).await;
                                continue;
                            }
                            if !ae.is_transport {
                                self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                            }
                            log_bos_error_ratelimited("PUT", &target.bucket, &obj.key, &ae.err);
                            return Err(ae.err);
                        }
                    }
                }
            }
        }
    }

    /// Fetch a batch of chunk/packed objects with async single-flight deduplication,
    /// whole-pack caching (128 MiB LRU), and mandatory SHA-256 verification.
    pub async fn fetch_objects(
        self: &Arc<Self>,
        locs: Vec<DirectObjectLoc>,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        self.fetch_objects_with_hint(&locs, false).await
    }

    /// Fetch a batch of chunk/packed objects with an explicit sparse Range GET hint.
    ///
    /// - When `prefer_range_get == false` (default for sequential/multi-member/large reads),
    ///   packed members fetch & cache the whole `group-packs/<pack>` blob in the 128 MiB
    ///   `PackBlobCache`.
    /// - When `prefer_range_get == true` (small non-sequential random reads `<= 64 KiB`),
    ///   if the pack is already in `PackBlobCache` it is sliced from RAM with 0 BOS GETs;
    ///   otherwise a single-member pack miss issues an exact `Range: bytes=off-(off+len-1)`
    ///   GET via `get_range_with_retry` to avoid 8-16 MiB read amplification.
    pub async fn fetch_objects_with_hint(
        self: &Arc<Self>,
        locs: &[DirectObjectLoc],
        prefer_range_get: bool,
    ) -> Result<HashMap<String, Arc<Vec<u8>>>> {
        if locs.is_empty() {
            return Ok(HashMap::new());
        }
        // Deduplicate requested locations by digest.
        let mut unique: HashMap<String, DirectObjectLoc> = HashMap::with_capacity(locs.len());
        for loc in locs {
            let d = loc_digest(loc).to_owned();
            unique.entry(d).or_insert_with(|| loc.clone());
        }

        // Partition into single-flight leaders vs followers.
        let mut waiters: Vec<(String, watch::Receiver<Option<FlightResult>>)> = Vec::new();
        let mut leaders: Vec<(DirectObjectLoc, FlightLeader)> = Vec::new();
        {
            let mut guard = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (digest, loc) in unique {
                if let Some(tx) = guard.get(&digest) {
                    waiters.push((digest, tx.subscribe()));
                } else {
                    let (tx, _rx) = watch::channel(None);
                    guard.insert(digest.clone(), tx.clone());
                    leaders.push((
                        loc,
                        FlightLeader {
                            digest,
                            inflight: Arc::clone(&self.inflight),
                            tx,
                            finished: false,
                        },
                    ));
                }
            }
        }

        // Split leaders into standalone chunks vs packed members grouped by pack blob.
        let mut standalone: Vec<(String, FlightLeader)> = Vec::new();
        let mut by_pack: BTreeMap<String, Vec<(u32, u32, String, FlightLeader)>> = BTreeMap::new();
        for (loc, leader) in leaders {
            match loc {
                DirectObjectLoc::Chunk { digest } => standalone.push((digest, leader)),
                DirectObjectLoc::Packed {
                    digest,
                    pack,
                    pack_offset,
                    pack_len,
                } => {
                    by_pack
                        .entry(pack)
                        .or_default()
                        .push((pack_offset, pack_len, digest, leader));
                }
            }
        }

        let mut results: HashMap<String, Arc<Vec<u8>>> =
            HashMap::with_capacity(standalone.len() + waiters.len() + by_pack.len() * 4);
        let mut set: JoinSet<Result<Vec<(String, Arc<Vec<u8>>)>>> = JoinSet::new();

        // Spawn standalone chunk GETs (P1-07: semaphore acquired inside get_full_with_retry
        // strictly around I/O, released before read_limiter.charge() and SHA-256 verify).
        for (digest, leader) in standalone {
            let pool = Arc::clone(self);
            set.spawn(async move {
                let key = format!("chunks/{digest}");
                let fetched = pool.get_full_with_retry(&key, pool.max_pack_bytes).await;
                let verified = match fetched {
                    Ok(bytes) => verify_digest_async(&pool.verify_sem, bytes, digest.clone()).await,
                    Err(e) => Err(e),
                };
                match verified {
                    Ok(arc_bytes) => {
                        pool.metrics
                            .bos_fetches_total
                            .fetch_add(1, Ordering::Relaxed);
                        leader.finish(Ok(Arc::clone(&arc_bytes)));
                        Ok(vec![(digest, arc_bytes)])
                    }
                    Err(e) => {
                        leader.finish(Err(e.clone()));
                        Err(e)
                    }
                }
            });
        }

        // Packed members: hit 128 MiB PackBlobCache first, else either sparse Range GET
        // (when `prefer_range_get && members.len() == 1`) or whole-pack single-flight fetch.
        let max_span = self.max_pack_bytes as u64;
        for (pack, mut members) in by_pack {
            members.sort_by_key(|(off, _, _, _)| *off);
            for item in &members {
                let item_end = (item.0 as u64).checked_add(item.1 as u64);
                if item.1 == 0 || item_end.is_none_or(|e| e > max_span) {
                    let err = Error::new(libc::EINVAL, "pack member exceeds max pack size");
                    for (_, _, _, leader) in members {
                        leader.finish(Err(err.clone()));
                    }
                    return Err(err);
                }
            }

            let cached_blob = self
                .pack_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&pack);

            if cached_blob.is_none()
                && prefer_range_get
                && members.len() == 1
                && !self.should_promote_range_to_whole_pack(&pack)
            {
                // Smart sparse Range GET: fetch ONLY `[pack_offset .. pack_offset + pack_len)`
                // instead of pulling an entire 8-16 MiB pack for a single small random read.
                let (off, len, digest, leader) = members.pop().expect("single member");
                let pool = Arc::clone(self);
                set.spawn(async move {
                    let key = format!("group-packs/{pack}");
                    let fetched = pool
                        .get_range_with_retry(&key, off as u64, len as usize)
                        .await;
                    let verified = match fetched {
                        Ok(bytes) => verify_digest_async(&pool.verify_sem, bytes, digest.clone()).await,
                        Err(e) => Err(e),
                    };
                    match verified {
                        Ok(arc_bytes) => {
                            pool.metrics
                                .bos_fetches_total
                                .fetch_add(1, Ordering::Relaxed);
                            leader.finish(Ok(Arc::clone(&arc_bytes)));
                            Ok(vec![(digest, arc_bytes)])
                        }
                        Err(e) => {
                            leader.finish(Err(e.clone()));
                            Err(e)
                        }
                    }
                });
                continue;
            }

            if members.len() > 1 {
                self.metrics
                    .coalesced_range_gets_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let pool = Arc::clone(self);
            // P1-07 (#1): Do NOT acquire `self.semaphore` outside `get_whole_pack_cached_fused`!
            // Only the single-flight leader acquires a semaphore permit inside `get_full_with_retry`,
            // so 31 concurrent waiters on the same pack hold 0 semaphore permits.
            set.spawn(async move {
                let member_specs: Vec<(usize, usize, String)> = members
                    .iter()
                    .map(|(off, len, d, _)| (*off as usize, *len as usize, d.clone()))
                    .collect();
                let (pack_blob, fused_verified_opt) = match cached_blob {
                    Some(b) => (b, None),
                    None => match pool
                        .get_whole_pack_cached_fused(&pack, Some(member_specs.clone()))
                        .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            for (_, _, _, leader) in members {
                                leader.finish(Err(e.clone()));
                            }
                            return Err(e);
                        }
                    },
                };
                let verified_members = if let Some(already_verified) = fused_verified_opt {
                    already_verified
                } else {
                    let total_verify_bytes: usize = member_specs.iter().map(|(_, l, _)| *l).sum();
                    let verify_fn = move || {
                        let mut out: Vec<Result<Arc<Vec<u8>>>> =
                            Vec::with_capacity(member_specs.len());
                        for (off, len, expected) in member_specs {
                            if off + len > pack_blob.len() {
                                out.push(Err(Error::new(
                                    libc::EIO,
                                    "pack blob shorter than member range",
                                )));
                                continue;
                            }
                            let slice = pack_blob[off..off + len].to_vec();
                            let actual = sha256_hex(&slice);
                            if actual != expected {
                                out.push(Err(Error::new(
                                    libc::EIO,
                                    format!(
                                        "pack member sha256 mismatch: expected {expected}, got {actual}"
                                    ),
                                )));
                            } else {
                                out.push(Ok(Arc::new(slice)));
                            }
                        }
                        out
                    };
                    if total_verify_bytes < 64 * 1024 {
                        verify_fn()
                    } else {
                        let verify_permit = pool
                            .verify_sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| Error::new(libc::EIO, "BOS verify semaphore closed"))?;
                        tokio::task::spawn_blocking(move || {
                            let _verify_permit = verify_permit;
                            verify_fn()
                        })
                        .await
                        .map_err(|e| Error::new(libc::EIO, format!("verify join: {e}")))?
                    }
                };
                let mut ok_out = Vec::with_capacity(members.len());
                let mut first_err: Option<Error> = None;
                for ((_, _, digest, leader), res) in members.into_iter().zip(verified_members) {
                    match res {
                        Ok(arc_bytes) => {
                            pool.metrics
                                .bos_fetches_total
                                .fetch_add(1, Ordering::Relaxed);
                            leader.finish(Ok(Arc::clone(&arc_bytes)));
                            ok_out.push((digest, arc_bytes));
                        }
                        Err(e) => {
                            leader.finish(Err(e.clone()));
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                }
                if let Some(e) = first_err {
                    // Never leave a pack blob in `pack_cache` if any member slice failed
                    // bounds or SHA-256 verification.
                    pool.evict_pack_cache(&pack);
                    Err(e)
                } else {
                    Ok(ok_out)
                }
            });
        }

        // Collect leader results.
        let mut first_err: Option<Error> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(pairs)) => {
                    for (d, b) in pairs {
                        results.insert(d, b);
                    }
                }
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, format!("BOS fetch task: {e}")));
                    }
                }
            }
        }

        // Collect follower results (single-flight waits).
        for (digest, mut rx) in waiters {
            let waited = rx.wait_for(|v| v.is_some()).await;
            match waited {
                Ok(guard) => match guard.as_ref().expect("wait_for guaranteed Some") {
                    Ok(arc_bytes) => {
                        results.insert(digest, Arc::clone(arc_bytes));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e.clone());
                        }
                    }
                },
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(Error::new(libc::EIO, "BOS single-flight sender dropped"));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(results)
        }
    }

    async fn get_full_with_retry(&self, key: &str, max_bytes: usize) -> Result<Vec<u8>> {
        safe_key(key)?;
        // P1-07 (#2): reject paused reads (`read_bps == Some(0)`) BEFORE issuing any network GET.
        self.read_limiter.check_paused()?;
        let bytes = match &self.mode {
            BackendMode::Local(root) => {
                let path = root.join(key);
                let bytes = run_local_io(&self.semaphore, "get", move || {
                    local_read_full(&path, max_bytes)
                })
                .await?;
                self.metrics
                    .bos_get_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_get_bytes_total
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                bytes
            }
            BackendMode::S3 { data_indices, .. } => {
                let primary = self.route_target_index(key)?;
                let res = self.s3_get_retry_target(primary, key, None, max_bytes).await;
                match res {
                    Ok(bytes) => bytes,
                    Err(e) if e.code == libc::ENOENT && data_indices.len() > 1 => {
                        let mut found = None;
                        for &idx in data_indices {
                            if idx == primary {
                                continue;
                            }
                            match self.s3_get_retry_target(idx, key, None, max_bytes).await {
                                Ok(bytes) => {
                                    found = Some(bytes);
                                    break;
                                }
                                Err(fe) if fe.code == libc::ENOENT => continue,
                                Err(fe) => return Err(fe),
                            }
                        }
                        match found {
                            Some(bytes) => bytes,
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        // P1-07 (#2): all semaphore permits are already released BEFORE rate-limiter sleep!
        let waited_ms = self
            .read_limiter
            .charge(bytes.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_read_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        Ok(bytes)
    }

    async fn get_range_with_retry(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        safe_key(key)?;
        if len == 0 || offset.checked_add(len as u64).is_none_or(|e| e > self.max_pack_bytes as u64) {
            return Err(Error::new(libc::EINVAL, "invalid BOS range"));
        }
        // P1-07 (#2): reject paused reads (`read_bps == Some(0)`) BEFORE issuing any network GET.
        self.read_limiter.check_paused()?;
        let bytes = match &self.mode {
            BackendMode::Local(root) => {
                let path = root.join(key);
                let bytes = run_local_io(&self.semaphore, "range", move || {
                    local_read_range(&path, offset, len)
                })
                .await?;
                self.metrics
                    .bos_get_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .bos_get_bytes_total
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                bytes
            }
            BackendMode::S3 { data_indices, .. } => {
                let primary = self.route_target_index(key)?;
                let res = self
                    .s3_get_retry_target(primary, key, Some((offset, len)), len)
                    .await;
                match res {
                    Ok(bytes) => bytes,
                    Err(e) if e.code == libc::ENOENT && data_indices.len() > 1 => {
                        let mut found = None;
                        for &idx in data_indices {
                            if idx == primary {
                                continue;
                            }
                            match self
                                .s3_get_retry_target(idx, key, Some((offset, len)), len)
                                .await
                            {
                                Ok(bytes) => {
                                    found = Some(bytes);
                                    break;
                                }
                                Err(fe) if fe.code == libc::ENOENT => continue,
                                Err(fe) => return Err(fe),
                            }
                        }
                        match found {
                            Some(bytes) => bytes,
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        // P1-07 (#2): all semaphore permits are already released BEFORE rate-limiter sleep!
        let waited_ms = self
            .read_limiter
            .charge(bytes.len(), self.rate_max_wait)
            .await?;
        if waited_ms > 0 {
            self.metrics
                .bos_read_throttle_ms_total
                .fetch_add(waited_ms, Ordering::Relaxed);
        }
        Ok(bytes)
    }

    async fn s3_get_retry_target(
        &self,
        target_idx: usize,
        key: &str,
        range: Option<(u64, usize)>,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let BackendMode::S3 {
            http_clients,
            request_seq,
            targets,
            access_key,
            secret_key,
            virtual_hosted,
            endpoint_aliases,
            bucket_semaphores,
            bucket_last_throttle_ns,
            bucket_throttle_ewma_us,
            pool_started_at,
            ..
        } = &self.mode
        else {
            return Err(Error::new(libc::EINVAL, "s3_get_retry_target on local mode"));
        };
        let target = &targets[target_idx];
        let _bucket_permit = bucket_semaphores[target_idx]
            .acquire()
            .await
            .map_err(|_| Error::new(libc::EIO, "BOS bucket semaphore closed"))?;
        let base_seq = request_seq.fetch_add(1, Ordering::Relaxed) as usize;
        let mut attempt = 0usize;
        loop {
            maybe_pace_throttled_bucket(
                *pool_started_at,
                &bucket_last_throttle_ns[target_idx],
                &bucket_throttle_ewma_us[target_idx],
            )
            .await;
            let (http, endpoint_override) = select_client_and_endpoint(
                http_clients,
                endpoint_aliases,
                target_idx,
                base_seq,
                attempt,
            );
            let res = {
                let _permit = self
                    .semaphore
                    .acquire()
                    .await
                    .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
                s3_get_object(
                    http,
                    target,
                    endpoint_override,
                    *virtual_hosted,
                    access_key,
                    secret_key,
                    key,
                    range,
                    max_bytes,
                    self.max_pack_bytes,
                )
                .await
            };
            match res {
                Ok(bytes) => {
                    record_bucket_success(&bucket_throttle_ewma_us[target_idx]);
                    self.metrics
                        .bos_get_requests_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .bos_get_bytes_total
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    return Ok(bytes);
                }
                Err(ae) => {
                    if ae.is_throttled {
                        record_bucket_throttle(
                            *pool_started_at,
                            &bucket_last_throttle_ns[target_idx],
                            &bucket_throttle_ewma_us[target_idx],
                        );
                    }
                    if ae.is_transport {
                        self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                    }
                    if attempt < MAX_RETRIES && (ae.retryable || is_retryable_bos_err(&ae.err)) {
                        attempt += 1;
                        self.metrics
                            .bos_retries_total
                            .fetch_add(1, Ordering::Relaxed);
                        if ae.is_transport {
                            log_bos_error_ratelimited("GET(retry)", &target.bucket, key, &ae.err);
                        }
                        tokio::time::sleep(retry_delay(attempt)).await;
                        continue;
                    }
                    if !ae.is_transport && ae.err.code != libc::ENOENT {
                        self.metrics.bos_errors_total.fetch_add(1, Ordering::Relaxed);
                    }
                    if ae.err.code != libc::ENOENT {
                        log_bos_error_ratelimited("GET", &target.bucket, key, &ae.err);
                    }
                    return Err(ae.err);
                }
            }
        }
    }
}

pub fn loc_digest(loc: &DirectObjectLoc) -> &str {
    match loc {
        DirectObjectLoc::Chunk { digest } => digest,
        DirectObjectLoc::Packed { digest, .. } => digest,
    }
}

fn select_client_and_endpoint<'a>(
    http_clients: &'a [reqwest::Client],
    endpoint_aliases: &'a [String],
    target_idx: usize,
    base_seq: usize,
    attempt: usize,
) -> (&'a reqwest::Client, Option<&'a str>) {
    // Pin a single logical request to its assigned client shard so clean HTTP status
    // retries (408/412/429/503 after body drain) preserve warm HTTP/1.1 keep-alive
    // sockets, while distinct concurrent requests spread evenly across all shards.
    let client = &http_clients[(target_idx.wrapping_add(base_seq)) % http_clients.len()];
    let endpoint_override = if endpoint_aliases.is_empty() {
        None
    } else {
        let total = 1 + endpoint_aliases.len();
        let slot = target_idx
            .wrapping_add(base_seq)
            .wrapping_add(attempt)
            % total;
        if slot == 0 {
            None
        } else {
            Some(endpoint_aliases[slot - 1].as_str())
        }
    };
    (client, endpoint_override)
}

fn record_bucket_throttle(
    pool_started_at: Instant,
    last_ns: &AtomicU64,
    ewma_us: &AtomicU64,
) {
    let now_ns = pool_started_at
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128)
        .max(1) as u64;
    last_ns.store(now_ns, Ordering::Relaxed);
    let prev = ewma_us.load(Ordering::Relaxed);
    let next = if prev == 0 {
        20_000
    } else {
        prev.saturating_mul(3)
            .saturating_add(80_000)
            .saturating_div(4)
            .min(BUCKET_THROTTLE_MAX_DELAY_US)
    };
    ewma_us.store(next, Ordering::Relaxed);
}

fn record_bucket_success(ewma_us: &AtomicU64) {
    let prev = ewma_us.load(Ordering::Relaxed);
    if prev > 0 {
        ewma_us.store(prev / 2, Ordering::Relaxed);
    }
}

async fn maybe_pace_throttled_bucket(
    pool_started_at: Instant,
    last_ns: &AtomicU64,
    ewma_us: &AtomicU64,
) {
    let last = last_ns.load(Ordering::Relaxed);
    if last == 0 {
        return;
    }
    let now_ns = pool_started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    if now_ns.saturating_sub(last) >= BUCKET_THROTTLE_WINDOW_NS {
        return;
    }
    let delay_us = ewma_us.load(Ordering::Relaxed).min(BUCKET_THROTTLE_MAX_DELAY_US);
    if delay_us > 0 {
        tokio::time::sleep(Duration::from_micros(delay_us)).await;
    }
}

/// Cold-read single-pass fused verification: computes the whole-pack SHA-256 AND
/// extracts + SHA-256 verifies all requested members in ONE L1-striped DRAM pass.
fn verify_pack_and_members_fused_sync(
    bytes: Vec<u8>,
    expected_pack: &str,
    member_specs: Vec<(usize, usize, String)>,
) -> Result<(Arc<Vec<u8>>, Vec<Result<Arc<Vec<u8>>>>)> {
    let mut pack_hasher = Sha256::new();
    let mut cursor = 0usize;
    let total_len = bytes.len();
    let mut member_results: Vec<Result<Arc<Vec<u8>>>> = Vec::with_capacity(member_specs.len());

    for (off, len, expected_member) in member_specs {
        let end = match off.checked_add(len) {
            Some(e) if e <= total_len => e,
            _ => {
                member_results.push(Err(Error::new(
                    libc::EIO,
                    "pack blob shorter than member range",
                )));
                continue;
            }
        };
        if off > cursor {
            pack_hasher.update(&bytes[cursor..off]);
            cursor = off;
        }
        let mut member_hasher = Sha256::new();
        let mut member_buf = Vec::with_capacity(len);
        if off == cursor {
            // Single-pass L1-striped fused copy + pack hash + member hash!
            for piece in bytes[off..end].chunks(L1_VERIFY_STRIPE) {
                pack_hasher.update(piece);
                member_hasher.update(piece);
                member_buf.extend_from_slice(piece);
            }
            cursor = end;
        } else {
            // Overlapping range (rare): hash+copy member and advance pack_hasher for any unseen tail.
            let overlap_end = cursor.min(end);
            for piece in bytes[off..overlap_end].chunks(L1_VERIFY_STRIPE) {
                member_hasher.update(piece);
                member_buf.extend_from_slice(piece);
            }
            if end > cursor {
                for piece in bytes[cursor..end].chunks(L1_VERIFY_STRIPE) {
                    pack_hasher.update(piece);
                    member_hasher.update(piece);
                    member_buf.extend_from_slice(piece);
                }
                cursor = end;
            }
        }
        let actual_member = hex::encode(member_hasher.finalize());
        if actual_member != expected_member {
            member_results.push(Err(Error::new(
                libc::EIO,
                format!(
                    "pack member sha256 mismatch: expected {expected_member}, got {actual_member}"
                ),
            )));
        } else {
            member_results.push(Ok(Arc::new(member_buf)));
        }
    }
    if cursor < total_len {
        pack_hasher.update(&bytes[cursor..total_len]);
    }
    let actual_pack = hex::encode(pack_hasher.finalize());
    if actual_pack != expected_pack {
        return Err(Error::new(
            libc::EIO,
            format!("chunk sha256 mismatch: expected {expected_pack}, got {actual_pack}"),
        ));
    }
    Ok((Arc::new(bytes), member_results))
}

async fn verify_pack_and_members_fused_async(
    verify_sem: &Arc<Semaphore>,
    bytes: Vec<u8>,
    expected_pack: String,
    member_specs: Vec<(usize, usize, String)>,
) -> Result<(Arc<Vec<u8>>, Vec<Result<Arc<Vec<u8>>>>)> {
    if bytes.len() < 64 * 1024 {
        return verify_pack_and_members_fused_sync(bytes, &expected_pack, member_specs);
    }
    let verify_permit = verify_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "BOS verify semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _verify_permit = verify_permit;
        verify_pack_and_members_fused_sync(bytes, &expected_pack, member_specs)
    })
    .await
    .map_err(|e| Error::new(libc::EIO, format!("fused pack sha256 verify join: {e}")))?
}

async fn verify_digest_async(
    verify_sem: &Arc<Semaphore>,
    bytes: Vec<u8>,
    expected: String,
) -> Result<Arc<Vec<u8>>> {
    if bytes.len() < 64 * 1024 {
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(Error::new(
                libc::EIO,
                format!("chunk sha256 mismatch: expected {expected}, got {actual}"),
            ));
        }
        return Ok(Arc::new(bytes));
    }
    let verify_permit = verify_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "BOS verify semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _verify_permit = verify_permit;
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(Error::new(
                libc::EIO,
                format!("chunk sha256 mismatch: expected {expected}, got {actual}"),
            ));
        }
        Ok(Arc::new(bytes))
    })
    .await
    .map_err(|e| Error::new(libc::EIO, format!("sha256 verify join: {e}")))?
}

fn is_retryable_bos_err(err: &Error) -> bool {
    matches!(
        err.code,
        libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::EADDRNOTAVAIL
            | libc::ETIMEDOUT
            | libc::ECONNRESET
            | libc::ECONNREFUSED
            | libc::EPIPE
            | libc::EBUSY
            | libc::EAGAIN
    )
}

fn safe_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.starts_with('/')
        || key
            .split('/')
            .any(|s| s == ".." || s == "." || s.is_empty())
    {
        Err(Error::new(libc::EINVAL, "invalid BOS object key"))
    } else {
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], value: &str) -> Vec<u8> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts arbitrary key sizes");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn encode_uri_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_signed_request(
    http: &reqwest::Client,
    method: reqwest::Method,
    target: &DirectBucketTarget,
    endpoint_override: Option<&str>,
    virtual_hosted: bool,
    access_key: &str,
    secret_key: &str,
    key: &str,
    payload_sha256: &str,
    body: Bytes,
    range: Option<(u64, usize)>,
) -> Result<reqwest::RequestBuilder> {
    let base_endpoint = endpoint_override
        .unwrap_or(&target.endpoint)
        .trim_end_matches('/');
    let prefix = target.prefix.trim_matches('/');
    let url = if virtual_hosted {
        let base_parsed = reqwest::Url::parse(base_endpoint)
            .map_err(|_| Error::new(libc::EINVAL, "invalid BOS endpoint URL"))?;
        if !base_parsed.username().is_empty()
            || base_parsed.password().is_some()
            || base_parsed.query().is_some()
        {
            return Err(Error::new(
                libc::EINVAL,
                "BOS endpoint cannot contain credentials or query",
            ));
        }
        let base_host = base_parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| Error::new(libc::EINVAL, "BOS endpoint missing host"))?;
        let port_part = match base_parsed.port() {
            Some(p) => format!(":{p}"),
            None => String::new(),
        };
        let base_path = base_parsed.path().trim_end_matches('/');
        let suffix = if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}/{key}")
        };
        format!(
            "{}://{}.{}{}{}/{}",
            base_parsed.scheme(),
            target.bucket,
            base_host,
            port_part,
            base_path,
            encode_uri_path(&suffix)
        )
    } else {
        let suffix = if prefix.is_empty() {
            format!("{}/{}", target.bucket, key)
        } else {
            format!("{}/{}/{}", target.bucket, prefix, key)
        };
        format!("{base_endpoint}/{}", encode_uri_path(&suffix))
    };
    let parsed = reqwest::Url::parse(&url)
        .map_err(|_| Error::new(libc::EINVAL, "invalid BOS endpoint URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() {
        return Err(Error::new(
            libc::EINVAL,
            "BOS endpoint cannot contain credentials or query",
        ));
    }
    let host = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_owned(),
    };
    let now = time::OffsetDateTime::now_utc();
    let date = now
        .format(time::macros::format_description!("[year][month][day]"))
        .map_err(|_| Error::new(libc::EIO, "sigv4 date format"))?;
    let stamp = now
        .format(time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|_| Error::new(libc::EIO, "sigv4 timestamp format"))?;

    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{stamp}\n"
    );
    let canonical_request = format!(
        "{}\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
        method.as_str(),
        parsed.path()
    );
    let scope = format!("{date}/{}/s3/aws4_request", target.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let kd = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), &date);
    let kr = hmac_sha256(&kd, &target.region);
    let ks = hmac_sha256(&kr, "s3");
    let k_signing = hmac_sha256(&ks, "aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, &string_to_sign));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let is_put = method == reqwest::Method::PUT;
    let mut req = http
        .request(method, parsed)
        .header("host", host)
        .header("x-amz-date", stamp)
        .header("x-amz-content-sha256", payload_sha256)
        .header("authorization", authorization);
    if is_put || !body.is_empty() {
        req = req.body(body);
    }
    if let Some((offset, len)) = range {
        let end_incl = offset + (len as u64) - 1;
        req = req.header("range", format!("bytes={offset}-{end_incl}"));
    }
    Ok(req)
}

enum BoundedBodyError {
    TooLarge,
    Allocation,
    Transport(reqwest::Error),
}

// Charging the final body length alone misses Vec's geometric growth for
// chunked responses, especially a last chunk just beyond the current capacity.
fn append_body_chunk(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
) -> std::result::Result<(), BoundedBodyError> {
    let needed = buf.len().checked_add(chunk.len())
        .filter(|n| *n <= limit)
        .ok_or(BoundedBodyError::TooLarge)?;
    if needed > buf.capacity() {
        let target = needed.max(buf.capacity().saturating_mul(2)).min(limit);
        buf.try_reserve_exact(target - buf.len())
            .map_err(|_| BoundedBodyError::Allocation)?;
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// P1-07 (#3): stream response body chunks with a strict byte ceiling even when
/// `Transfer-Encoding: chunked` omits `Content-Length`, dropping the response
/// immediately if the cap would be exceeded.
async fn read_body_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, BoundedBodyError> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(BoundedBodyError::TooLarge);
        }
    }
    let init_cap = resp
        .content_length()
        .map_or(0, |cl| (cl as usize).min(max_bytes));
    let mut buf = Vec::new();
    buf.try_reserve_exact(init_cap)
        .map_err(|_| BoundedBodyError::Allocation)?;
    while let Some(chunk) = resp.chunk().await.map_err(BoundedBodyError::Transport)? {
        append_body_chunk(&mut buf, &chunk, max_bytes)?;
    }
    Ok(buf)
}

async fn drain_small_response_body(mut resp: reqwest::Response) {
    // Drain bounded error/status bodies (<= 64 KiB) even for chunked responses so
    // hyper returns HTTP keep-alive connections cleanly without unbounded buffering.
    const MAX_DRAIN_BYTES: usize = 64 * 1024;
    if resp
        .content_length()
        .is_some_and(|cl| cl > MAX_DRAIN_BYTES as u64)
    {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut total = 0usize;
        while let Ok(Some(chunk)) = resp.chunk().await {
            total = total.saturating_add(chunk.len());
            if total > MAX_DRAIN_BYTES {
                break;
            }
        }
    })
    .await;
}

/// Drain a bounded error response body (<= 64 KiB, enforcing streaming cap on chunked
/// responses too) for HTTP keep-alive reuse and extract a compact single-line diagnostic
/// snippet (<= 240 bytes) for retry classification (e.g. `RequestTimeout` / `SlowDown`).
async fn read_error_snippet_and_drain(mut resp: reqwest::Response) -> String {
    const MAX_DRAIN_BYTES: usize = 64 * 1024;
    const MAX_SNIPPET_BYTES: usize = 240;
    if resp
        .content_length()
        .is_some_and(|cl| cl > MAX_DRAIN_BYTES as u64)
    {
        return String::new();
    }
    let mut snippet_buf: Vec<u8> = Vec::with_capacity(MAX_SNIPPET_BYTES);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut total = 0usize;
        while let Ok(Some(chunk)) = resp.chunk().await {
            if snippet_buf.len() < MAX_SNIPPET_BYTES {
                let take = (MAX_SNIPPET_BYTES - snippet_buf.len()).min(chunk.len());
                snippet_buf.extend_from_slice(&chunk[..take]);
            }
            total = total.saturating_add(chunk.len());
            if total > MAX_DRAIN_BYTES {
                break;
            }
        }
    })
    .await;
    String::from_utf8_lossy(&snippet_buf)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_owned()
}

pub(crate) fn is_retryable_bos_http_error(status: u16, snippet: &str) -> bool {
    status == 408
        || status == 429
        || status >= 500
        || (status == 409 && snippet.contains("OperationAborted"))
        || (status == 400
            && (snippet.contains("RequestTimeout")
                || snippet.contains("SlowDown")
                || snippet.contains("InternalError")))
}

fn is_throttled_bos_http_error(status: u16, snippet: &str) -> bool {
    status == 429 || status == 503 || snippet.contains("SlowDown")
}

pub(crate) fn is_retryable_bos_put_error(status: u16, snippet: &str) -> bool {
    // Baidu BOS rejects concurrent identical PUTs on the same key with HTTP 412
    // PreconditionFailed ("Uploading conflict, it must be someone uploading the
    // same file."). DTFS PUTs are strictly unconditional uploads of immutable
    // content-addressed blobs, so HTTP 412 is always a transient lock conflict.
    status == 412 || is_retryable_bos_http_error(status, snippet)
}

#[allow(clippy::too_many_arguments)]
async fn s3_put_object(
    http: &reqwest::Client,
    target: &DirectBucketTarget,
    endpoint_override: Option<&str>,
    virtual_hosted: bool,
    access_key: &str,
    secret_key: &str,
    key: &str,
    payload_sha256: &str,
    body: Bytes,
) -> std::result::Result<(), BosAttemptError> {
    let req = build_signed_request(
        http,
        reqwest::Method::PUT,
        target,
        endpoint_override,
        virtual_hosted,
        access_key,
        secret_key,
        key,
        payload_sha256,
        body,
        None,
    )?;
    let resp = req
        .send()
        .await
        .map_err(|e| classify_bos_transport_error("PUT", "transport", &e))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        drain_small_response_body(resp).await;
        return Ok(());
    }
    let snippet = read_error_snippet_and_drain(resp).await;
    let throttled = is_throttled_bos_http_error(status, &snippet);
    if is_retryable_bos_put_error(status, &snippet) {
        Err(BosAttemptError {
            err: Error::new(
                libc::EBUSY,
                if snippet.is_empty() {
                    format!("BOS PUT HTTP {status}")
                } else {
                    format!("BOS PUT HTTP {status}: {snippet}")
                },
            ),
            is_transport: false,
            retryable: true,
            is_throttled: throttled,
        })
    } else if status == 403 {
        Err(BosAttemptError {
            err: Error::new(
                libc::EACCES,
                if snippet.is_empty() {
                    "BOS PUT 403 Forbidden".to_owned()
                } else {
                    format!("BOS PUT 403 Forbidden: {snippet}")
                },
            ),
            is_transport: false,
            retryable: false,
            is_throttled: false,
        })
    } else {
        Err(BosAttemptError {
            err: Error::new(
                libc::EIO,
                if snippet.is_empty() {
                    format!("BOS PUT HTTP {status}")
                } else {
                    format!("BOS PUT HTTP {status}: {snippet}")
                },
            ),
            is_transport: false,
            retryable: false,
            is_throttled: throttled,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn s3_get_object(
    http: &reqwest::Client,
    target: &DirectBucketTarget,
    endpoint_override: Option<&str>,
    virtual_hosted: bool,
    access_key: &str,
    secret_key: &str,
    key: &str,
    range: Option<(u64, usize)>,
    max_bytes: usize,
    max_pack_bytes: usize,
) -> std::result::Result<Vec<u8>, BosAttemptError> {
    let req = build_signed_request(
        http,
        reqwest::Method::GET,
        target,
        endpoint_override,
        virtual_hosted,
        access_key,
        secret_key,
        key,
        EMPTY_SHA256,
        Bytes::new(),
        range,
    )?;
    let resp = req
        .send()
        .await
        .map_err(|e| classify_bos_transport_error("GET", "transport", &e))?;
    let status = resp.status().as_u16();
    if status == 404 {
        drain_small_response_body(resp).await;
        return Err(BosAttemptError {
            err: Error::new(libc::ENOENT, "BOS object not found"),
            is_transport: false,
            retryable: false,
            is_throttled: false,
        });
    }
    if !resp.status().is_success() {
        let snippet = read_error_snippet_and_drain(resp).await;
        let throttled = is_throttled_bos_http_error(status, &snippet);
        if is_retryable_bos_http_error(status, &snippet) {
            return Err(BosAttemptError {
                err: Error::new(
                    libc::EBUSY,
                    if snippet.is_empty() {
                        format!("BOS GET HTTP {status}")
                    } else {
                        format!("BOS GET HTTP {status}: {snippet}")
                    },
                ),
                is_transport: false,
                retryable: true,
                is_throttled: throttled,
            });
        }
        if status == 403 {
            return Err(BosAttemptError {
                err: Error::new(
                    libc::EACCES,
                    if snippet.is_empty() {
                        "BOS GET 403 Forbidden".to_owned()
                    } else {
                        format!("BOS GET 403 Forbidden: {snippet}")
                    },
                ),
                is_transport: false,
                retryable: false,
                is_throttled: false,
            });
        }
        return Err(BosAttemptError {
            err: Error::new(
                libc::EIO,
                if snippet.is_empty() {
                    format!("BOS GET HTTP {status}")
                } else {
                    format!("BOS GET HTTP {status}: {snippet}")
                },
            ),
            is_transport: false,
            retryable: false,
            is_throttled: throttled,
        });
    }
    if let Some((offset, len)) = range {
        let end = offset + len as u64;
        if status != 206 {
            drain_small_response_body(resp).await;
            return Err(BosAttemptError::from(Error::new(
                libc::EIO,
                format!("BOS Range GET returned HTTP {status}"),
            )));
        }
        if let Some(cr) = resp
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        {
            let prefix = format!("bytes {offset}-{}/", end - 1);
            let total = cr.strip_prefix(&prefix).and_then(|s| s.parse::<u64>().ok());
            if total.is_none_or(|t| t < end || t > max_pack_bytes as u64) {
                drain_small_response_body(resp).await;
                return Err(BosAttemptError::from(Error::new(
                    libc::EIO,
                    format!("BOS invalid Content-Range: {cr}"),
                )));
            }
        }
        if let Some(cl) = resp.content_length() {
            if cl != len as u64 {
                drain_small_response_body(resp).await;
                return Err(BosAttemptError::from(Error::new(
                    libc::EIO,
                    "BOS Range GET length mismatch",
                )));
            }
        }
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            drain_small_response_body(resp).await;
            return Err(BosAttemptError::from(Error::new(
                libc::EFBIG,
                "BOS GET exceeds max_bytes",
            )));
        }
    }
    let body = read_body_bounded(resp, max_bytes).await.map_err(|e| match e {
        BoundedBodyError::TooLarge => {
            BosAttemptError::from(Error::new(libc::EFBIG, "BOS GET body exceeds max_bytes"))
        }
        BoundedBodyError::Allocation => {
            BosAttemptError::from(Error::new(libc::ENOMEM, "BOS GET buffer reservation failed"))
        }
        BoundedBodyError::Transport(te) => classify_bos_transport_error("GET", "body read", &te),
    })?;
    if let Some((_, len)) = range {
        if body.len() != len {
            return Err(BosAttemptError::from(Error::new(
                libc::EIO,
                "BOS Range GET short body",
            )));
        }
    }
    Ok(body)
}

// Dropping the async caller does not stop a blocking syscall. Charge queued
// and running operations until the actual worker releases its buffers.
async fn run_local_io<T: Send + 'static>(
    semaphore: &Arc<Semaphore>,
    operation: &'static str,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let permit = Arc::clone(semaphore)
        .acquire_owned()
        .await
        .map_err(|_| Error::new(libc::EIO, "BOS semaphore closed"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| Error::new(libc::EIO, format!("local {operation} join: {e}")))?
}

fn sync_local_dirs(
    leaf: &Path,
    through: &Path,
    mut sync: impl FnMut(&File) -> std::io::Result<()>,
) -> Result<()> {
    for dir in leaf.ancestors() {
        sync(&File::open(dir)?)?;
        if dir == through {
            return Ok(());
        }
    }
    Err(Error::new(libc::EINVAL, "invalid local object directory"))
}

fn prepare_local_root(path: &Path) -> Result<PathBuf> {
    let root = std::path::absolute(path)?;
    if !root.is_dir() {
        let existing = root
            .ancestors()
            .find(|dir| dir.is_dir())
            .ok_or_else(|| Error::new(libc::ENOENT, "missing local backend ancestor"))?;
        fs::create_dir_all(&root)?;
        sync_local_dirs(&root, existing, File::sync_all)?;
    }
    Ok(root)
}

fn local_atomic_write(
    root: &Path,
    key: &str,
    data: &[u8],
    mut sync: impl FnMut(&File) -> std::io::Result<()>,
) -> Result<()> {
    // The metadata server has no dirty-data flag for client-direct writes.
    // Its checkpoint may reference this object as soon as the PUT succeeds.
    let path = root.join(key);
    let parent = path
        .parent()
        .ok_or_else(|| Error::new(libc::EINVAL, "no parent dir"))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".tmp-bos-{}-{}",
        std::process::id(),
        LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(data)?;
        sync(&f)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res?;
    // Also cover a freshly created prefix, even if another writer won the
    // mkdir race. A failed directory sync leaves a complete but unconfirmed
    // object in place. A retry must sync the whole path again.
    sync_local_dirs(parent, root, sync)
}

fn local_read_full(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    if size > max_bytes as u64 {
        return Err(Error::new(libc::EFBIG, "local BOS object exceeds bound"));
    }
    let buf = read_local_exact(&mut f, size as usize)?;
    // Detect a change after stat without allowing read_to_end to grow.
    let mut extra = [0u8; 1];
    if f.read(&mut extra)? != 0 {
        return Err(Error::new(libc::EFBIG, "local BOS object grew during read"));
    }
    Ok(buf)
}

fn read_local_exact(reader: &mut impl Read, len: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| Error::new(libc::ENOMEM, "local BOS buffer reservation failed"))?;
    buf.resize(len, 0);
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn local_read_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    if offset.checked_add(len as u64).is_none_or(|end| end > size) {
        return Err(Error::new(libc::EIO, "local BOS range out of bounds"));
    }
    f.seek(SeekFrom::Start(offset))?;
    read_local_exact(&mut f, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn local_and_chunked_read_buffers_respect_the_admitted_maximum() {
        let mut body = Vec::new();
        for len in [1, 1024, 3071, 1] {
            assert!(append_body_chunk(&mut body, &vec![9; len], 4097).is_ok());
            assert!(body.capacity() <= 4097);
        }
        assert!(matches!(
            append_body_chunk(&mut body, b"x", 4097),
            Err(BoundedBodyError::TooLarge)
        ));
        assert_eq!(body.len(), 4097);
        assert_eq!(read_local_exact(&mut body.as_slice(), 4097).unwrap(), body);
        assert!(read_local_exact(&mut body.as_slice(), 4098).is_err());
        assert_eq!(
            read_local_exact(&mut body.as_slice(), usize::MAX).unwrap_err().code,
            libc::ENOMEM
        );
    }

    #[tokio::test]
    async fn put_task_budget_coalesces_and_drains_after_failure_and_cancellation() {
        fn object(n: u32) -> PutObject {
            let data = Bytes::from(n.to_le_bytes().to_vec());
            let sha256 = sha256_hex(&data);
            PutObject { key: format!("group-packs/{sha256}"), sha256, data }
        }
        async fn until(mut condition: impl FnMut() -> bool) {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !condition() {
                    tokio::task::yield_now().await;
                }
            }).await.expect("PUT scheduling stalled");
        }
        let root = std::env::temp_dir().join(format!(
            "dtfs-put-window-{}-{}", std::process::id(), LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let pool = Arc::new(BosPool::new_local(root.clone(), 2, metrics.clone()).unwrap());
        let put = |batch| {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.put_packs_batch(batch).await })
        };
        let flights = &pool.put_inflight;
        let attached = |n| flights.map.lock().unwrap().get(&object(n).key)
            .is_some_and(|tx| tx.receiver_count() > 0);
        // Zero *available* backend permits must not reduce the task window
        // to zero. Keep both slots occupied until the cancellation checks.
        let hold = pool.semaphore.acquire_many(2).await.unwrap();
        let mut batch: Vec<_> = (0..32).map(object).collect();
        batch.insert(2, PutObject { key: "../bad".into(), ..object(100) });
        // Backend error in a subsequent wave must not skip the tail either.
        fs::write(root.join("blocked"), b"file").unwrap();
        batch.insert(5, PutObject { key: "blocked/key".into(), ..object(101) });
        let first = put(batch);
        until(|| flights.tasks.available_permits() == 0).await;
        assert_eq!(flights.map.lock().unwrap().len(), 2);
        let subscriber = put(vec![object(0)]);
        until(|| attached(0)).await;
        let queued = put(vec![object(99)]);
        until(|| flights.map.lock().unwrap().contains_key(&object(99).key)).await;
        let waiting = put(vec![object(99)]);
        until(|| attached(99)).await;
        queued.abort();
        assert!(queued.await.unwrap_err().is_cancelled());
        assert_eq!(waiting.await.unwrap().unwrap_err().code, libc::EIO);
        assert_eq!(flights.map.lock().unwrap().len(), 2);
        let second = put((32..40).map(object).collect());
        until(|| flights.map.lock().unwrap().len() == 3).await;
        drop(hold);
        tokio::time::timeout(Duration::from_secs(4), async {
            assert_eq!(first.await.unwrap().unwrap_err().code, libc::EINVAL);
            subscriber.await.unwrap().unwrap();
            second.await.unwrap().unwrap();
        }).await.unwrap();
        assert_eq!(flights.peak_batch_tasks.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 40);
        for n in 0..40 {
            let obj = object(n);
            assert_eq!(fs::read(root.join(obj.key)).unwrap(), obj.data);
        }

        // Aborting a caller also aborts its already-spawned leader and
        // signals all watch subscribers without needing a free I/O permit.
        let hold = pool.semaphore.acquire_many(2).await.unwrap();
        let running = put(vec![object(99)]);
        until(|| flights.tasks.available_permits() == 1).await;
        let waiting = put(vec![object(99)]);
        until(|| attached(99)).await;
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        let error = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await.unwrap().unwrap().unwrap_err();
        assert_eq!(error.code, libc::EIO);
        until(|| flights.tasks.available_permits() == 2).await;
        assert!(flights.map.lock().unwrap().is_empty());
        assert!(!root.join(object(99).key).exists());
        drop(hold);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn cancelled_local_io_keeps_its_slot_until_worker_exit() {
        let slots = Arc::new(Semaphore::new(1));
        let worker_slots = Arc::clone(&slots);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            run_local_io(&worker_slots, "test", move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .await
        });
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(slots.try_acquire().is_err());
        release.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(5), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
        assert_eq!(slots.available_permits(), 1);
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn local_put_syncs_before_rename_and_retries_unconfirmed_directories() {
        let base = std::env::temp_dir().join(format!(
            "dtfs-bospool-sync-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let root = base.join("new/backend");
        let metrics = Arc::new(Metrics::default());
        let pool = Arc::new(BosPool::new_local(root.clone(), 1, metrics.clone()).unwrap());
        let payload = b"complete";
        let digest = sha256_hex(payload);
        let key = format!("group-packs/{digest}");
        let path = root.join(&key);
        let object = PutObject {
            key: key.clone(),
            sha256: digest,
            data: Bytes::from_static(payload),
        };
        let prefix = path.parent().unwrap();
        fs::write(prefix, b"not a directory").unwrap();
        assert!(pool.put_packs_batch(vec![object.clone()]).await.is_err());
        assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.bos_put_bytes_total.load(Ordering::Relaxed), 0);
        fs::remove_file(prefix).unwrap();

        let error = local_atomic_write(&root, &key, payload, |file| {
            assert!(file.metadata()?.is_file());
            assert!(!path.exists());
            Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
        })
        .unwrap_err();
        assert_eq!(error.code, libc::ENOSPC);
        assert_eq!(fs::read_dir(prefix).unwrap().count(), 0);

        let mut calls = 0;
        let error = local_atomic_write(&root, &key, payload, |file| {
            calls += 1;
            if calls == 1 {
                assert!(file.metadata()?.is_file());
                assert!(!path.exists());
            } else {
                assert!(file.metadata()?.is_dir());
                assert_eq!(fs::read(&path)?, payload);
            }
            if calls == 3 {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            file.sync_all()
        })
        .unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert_eq!(calls, 3);
        assert_eq!(fs::read(&path).unwrap(), payload);
        pool.put_packs_batch(vec![object]).await.unwrap();
        assert_eq!(metrics.bos_put_requests_total.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.bos_put_bytes_total.load(Ordering::Relaxed), payload.len() as u64);
        assert_eq!(fs::read(&path).unwrap(), payload);
        fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn verify_sem_bounds_sha256_blocking_verification_to_parallelism_permits() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-bospool-verify-sem-{}-{}",
            std::process::id(),
            LOCAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let pool = Arc::new(BosPool::new_local(dir.clone(), 16, metrics).unwrap());
        let expected_permits = max_concurrent_sha256_verifies();
        assert!((8..=16).contains(&expected_permits));
        assert_eq!(pool.verify_sem.available_permits(), expected_permits);

        // Store one 128 KiB standalone chunk and one 128 KiB packed blob in local backend.
        let chunk_payload = vec![0x42u8; 128 * 1024];
        let chunk_digest = sha256_hex(&chunk_payload);
        let pack_member = vec![0x55u8; 128 * 1024];
        let member_digest = sha256_hex(&pack_member);
        let pack_digest = member_digest.clone();
        pool.put_packs_batch(vec![
            PutObject {
                key: format!("chunks/{chunk_digest}"),
                sha256: chunk_digest.clone(),
                data: Bytes::from(chunk_payload.clone()),
            },
            PutObject {
                key: format!("group-packs/{pack_digest}"),
                sha256: pack_digest.clone(),
                data: Bytes::from(pack_member.clone()),
            },
        ])
        .await
        .unwrap();

        // Hold all verify_sem permits: >= 64 KiB SHA-256 verification must block until released.
        let held = pool
            .verify_sem
            .clone()
            .acquire_many_owned(expected_permits as u32)
            .await
            .unwrap();
        assert_eq!(pool.verify_sem.available_permits(), 0);

        let pool_c = Arc::clone(&pool);
        let cd = chunk_digest.clone();
        let mut chunk_task = tokio::spawn(async move {
            pool_c
                .fetch_objects(vec![DirectObjectLoc::Chunk { digest: cd }])
                .await
        });

        let pool_p = Arc::clone(&pool);
        let md = member_digest.clone();
        let pd = pack_digest.clone();
        let mut pack_task = tokio::spawn(async move {
            pool_p
                .fetch_objects(vec![DirectObjectLoc::Packed {
                    digest: md,
                    pack: pd,
                    pack_offset: 0,
                    pack_len: 128 * 1024,
                }])
                .await
        });

        // Neither verification task can complete while all verify_sem permits are held.
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut chunk_task)
                .await
                .is_err(),
            "chunk SHA-256 verification must wait on verify_sem"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut pack_task)
                .await
                .is_err(),
            "pack-member SHA-256 verification must wait on verify_sem"
        );

        // Release permits -> both tasks complete cleanly and restore all permits.
        drop(held);
        let got_chunk = chunk_task.await.unwrap().unwrap();
        assert_eq!(got_chunk.get(&chunk_digest).unwrap().as_slice(), &chunk_payload[..]);
        let got_pack = pack_task.await.unwrap().unwrap();
        assert_eq!(got_pack.get(&member_digest).unwrap().as_slice(), &pack_member[..]);
        assert!(pool.is_pack_cached(&pack_digest));

        // Second fetch of the cached pack bypasses `get_whole_pack_cached_fused` and directly hits
        // the pack-member `spawn_blocking` verify path — confirm it also respects `verify_sem`.
        let held_cached = pool
            .verify_sem
            .clone()
            .acquire_many_owned(expected_permits as u32)
            .await
            .unwrap();
        let pool_p2 = Arc::clone(&pool);
        let md2 = member_digest.clone();
        let pd2 = pack_digest.clone();
        let mut cached_pack_task = tokio::spawn(async move {
            pool_p2
                .fetch_objects(vec![DirectObjectLoc::Packed {
                    digest: md2,
                    pack: pd2,
                    pack_offset: 0,
                    pack_len: 128 * 1024,
                }])
                .await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut cached_pack_task)
                .await
                .is_err(),
            "cached pack-member SHA-256 verification must wait on verify_sem"
        );
        drop(held_cached);
        let got_pack2 = cached_pack_task.await.unwrap().unwrap();
        assert_eq!(got_pack2.get(&member_digest).unwrap().as_slice(), &pack_member[..]);
        assert_eq!(pool.verify_sem.available_permits(), expected_permits);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bos_pool_retries_transient_transport_errors_and_accounts_metrics() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let payload = vec![0xABu8; 8192];
        let digest = sha256_hex(&payload);

        // 1. Mock BOS server that abruptly drops the TCP connection (transport error!)
        //    on the first 2 GET attempts and succeeds with 200 OK on attempt 3.
        let get_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let get_addr = get_listener.local_addr().unwrap();
        let get_attempts = Arc::new(AtomicU64::new(0));
        let get_attempts_srv = Arc::clone(&get_attempts);
        let payload_srv = payload.clone();
        let get_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = get_listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let n = get_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 2 {
                    // Abruptly close without sending response headers -> transport error!
                    drop(sock);
                    continue;
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&payload_srv).await;
                let _ = sock.flush().await;
                break;
            }
        });

        let metrics = Arc::new(Metrics::default());
        let pool = Arc::new(
            BosPool::new_s3(
                vec![DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "io-cache-0".to_owned(),
                    prefix: "dtfs/test".to_owned(),
                    endpoint: format!("http://{get_addr}"),
                    region: "bj".to_owned(),
                }],
                "AKTEST".to_owned(),
                "SKTEST".to_owned(),
                8,
                8,
                DIRECT_MAX_PACK_BYTES,
                Arc::clone(&metrics),
            )
            .unwrap(),
        );

        let got = pool
            .fetch_objects(vec![DirectObjectLoc::Chunk {
                digest: digest.clone(),
            }])
            .await
            .expect("BOS GET must retry transient transport drops and succeed");
        get_srv.await.unwrap();
        assert_eq!(got.get(&digest).unwrap().as_slice(), payload.as_slice());
        assert_eq!(get_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            metrics.bos_errors_total.load(Ordering::Relaxed),
            2,
            "every BOS transport error must increment bos_errors_total"
        );
        assert_eq!(
            metrics.bos_retries_total.load(Ordering::Relaxed),
            2,
            "every BOS transport retry must increment bos_retries_total"
        );

        // 2. Mock BOS server for PUT: transport drop on attempt 1, HTTP 503 on attempt 2, 200 OK on attempt 3.
        let put_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let put_addr = put_listener.local_addr().unwrap();
        let put_attempts = Arc::new(AtomicU64::new(0));
        let put_attempts_srv = Arc::clone(&put_attempts);
        let put_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = put_listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let n = put_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    drop(sock);
                    continue;
                } else if n == 2 {
                    let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    continue;
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                break;
            }
        });

        let put_metrics = Arc::new(Metrics::default());
        let put_pool = Arc::new(
            BosPool::new_s3(
                vec![DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "io-cache-0".to_owned(),
                    prefix: "dtfs/test".to_owned(),
                    endpoint: format!("http://{put_addr}"),
                    region: "bj".to_owned(),
                }],
                "AKTEST".to_owned(),
                "SKTEST".to_owned(),
                8,
                8,
                DIRECT_MAX_PACK_BYTES,
                Arc::clone(&put_metrics),
            )
            .unwrap(),
        );
        put_pool
            .put_packs_batch(vec![PutObject {
                key: format!("group-packs/{digest}"),
                sha256: digest.clone(),
                data: Bytes::from(payload),
            }])
            .await
            .expect("BOS PUT must retry transport drop + 503 and succeed");
        put_srv.await.unwrap();
        assert_eq!(put_attempts.load(Ordering::SeqCst), 3);
        assert_eq!(put_metrics.bos_errors_total.load(Ordering::Relaxed), 1);
        assert_eq!(put_metrics.bos_retries_total.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn pack_blob_cache_caps_entry_count_accounts_overhead_and_shrinks() {
        // Even with a huge 64 MiB byte budget, tiny packs must never exceed PACK_CACHE_MAX_ENTRIES!
        let mut cache = PackBlobCache::new(64 * 1024 * 1024);
        for i in 0..(PACK_CACHE_MAX_ENTRIES + 500) {
            let pack = format!("pack-{i:06}");
            let blob = Arc::new(vec![(i & 0xFF) as u8; 128]);
            cache.insert(pack, blob);
            assert!(
                cache.entries.len() <= PACK_CACHE_MAX_ENTRIES,
                "PackBlobCache len {} exceeded cap {PACK_CACHE_MAX_ENTRIES}",
                cache.entries.len()
            );
        }
        assert_eq!(cache.entries.len(), PACK_CACHE_MAX_ENTRIES);
        assert_eq!(cache.order.len(), PACK_CACHE_MAX_ENTRIES);
        assert_eq!(
            cache.used_bytes,
            PACK_CACHE_MAX_ENTRIES * (128 + PACK_CACHE_ENTRY_OVERHEAD_BYTES)
        );
        // Oldest 500 evicted; newest surviving entry still readable.
        assert!(cache.get("pack-000000").is_none());
        assert!(cache
            .get(&format!("pack-{:06}", PACK_CACHE_MAX_ENTRIES + 499))
            .is_some());

        // Clear zeroes used_bytes and shrinks capacity.
        cache.clear();
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.order.len(), 0);
        assert_eq!(cache.used_bytes, 0);
        assert!(cache.entries.capacity() <= 64);
    }

    async fn read_http1_request_full(
        sock: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        while header_end.is_none() {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
            }
        }
        let he = header_end?;
        let hdr_str = String::from_utf8_lossy(&buf[..he]).to_string();
        let cl: usize = hdr_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < he + cl {
            let n = sock.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let path = hdr_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("")
            .to_owned();
        let body = buf[he..buf.len().min(he + cl)].to_vec();
        Some((path, hdr_str, body))
    }

    #[tokio::test]
    async fn bos_pool_http1_sharded_multi_conn_concurrent_sockets_and_endpoint_aliases() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l1.local_addr().unwrap();
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();

        let active_conns = Arc::new(AtomicUsize::new(0));
        let max_conns = Arc::new(AtomicUsize::new(0));
        let hits1 = Arc::new(AtomicU64::new(0));
        let hits2 = Arc::new(AtomicU64::new(0));

        let spawn_mock = |listener: TcpListener,
                          hits: Arc<AtomicU64>,
                          active: Arc<AtomicUsize>,
                          max_c: Arc<AtomicUsize>| {
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let hits = Arc::clone(&hits);
                    let active = Arc::clone(&active);
                    let max_c = Arc::clone(&max_c);
                    tokio::spawn(async move {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_c.fetch_max(cur, Ordering::SeqCst);
                        loop {
                            let Some((_path, _hdrs, _body)) =
                                read_http1_request_full(&mut sock).await
                            else {
                                break;
                            };
                            hits.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let resp =
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                            if sock.write_all(resp.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            })
        };

        let srv1 = spawn_mock(
            l1,
            Arc::clone(&hits1),
            Arc::clone(&active_conns),
            Arc::clone(&max_conns),
        );
        let srv2 = spawn_mock(
            l2,
            Arc::clone(&hits2),
            Arc::clone(&active_conns),
            Arc::clone(&max_conns),
        );

        let metrics = Arc::new(Metrics::default());
        let opts = BosS3Options {
            timeout_secs: 15,
            http1_only: true,
            http_client_shards: 4,
            virtual_hosted: false,
            endpoint_aliases: vec![format!("http://{addr2}")],
        };
        let pool = Arc::new(
            BosPool::new_s3_with_options(
                vec![DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "b0".to_owned(),
                    prefix: "dtfs/test".to_owned(),
                    endpoint: format!("http://{addr1}"),
                    region: "bj".to_owned(),
                }],
                "AKTEST".to_owned(),
                "SKTEST".to_owned(),
                16,
                8,
                DIRECT_MAX_PACK_BYTES,
                opts,
                Arc::clone(&metrics),
            )
            .unwrap(),
        );

        let objs: Vec<PutObject> = (0u8..8)
            .map(|i| {
                let data = vec![i.wrapping_mul(17).wrapping_add(1); 16 * 1024];
                let sha = sha256_hex(&data);
                PutObject {
                    key: format!("group-packs/{sha}"),
                    sha256: sha,
                    data: Bytes::from(data),
                }
            })
            .collect();

        pool.put_packs_batch(objs)
            .await
            .expect("8 concurrent PUTs across sharded HTTP/1.1 pool must succeed");

        assert!(
            max_conns.load(Ordering::SeqCst) >= 4,
            "HTTP/1.1 sharded client pool must open >= 4 simultaneous TCP sockets (no H2 collapse), got {}",
            max_conns.load(Ordering::SeqCst)
        );
        assert!(
            hits1.load(Ordering::SeqCst) >= 2 && hits2.load(Ordering::SeqCst) >= 2,
            "bos_endpoint_aliases must round-robin across primary ({}) and alias ({})",
            hits1.load(Ordering::SeqCst),
            hits2.load(Ordering::SeqCst)
        );
        assert_eq!(hits1.load(Ordering::SeqCst) + hits2.load(Ordering::SeqCst), 8);

        srv1.abort();
        srv2.abort();
    }

    #[test]
    fn bos_pool_virtual_hosted_sigv4_and_multi_bucket_auto_scaling() {
        let http = reqwest::Client::builder().http1_only().build().unwrap();
        let target = DirectBucketTarget {
            role: "metadata-data".to_owned(),
            bucket: "dtfs-b0".to_owned(),
            prefix: "prod/v1".to_owned(),
            endpoint: "https://bj.bcebos.com".to_owned(),
            region: "bj".to_owned(),
        };

        // 1. Virtual-hosted mode rewrites URL and SigV4 host header to `{bucket}.{endpoint_host}`.
        let req = build_signed_request(
            &http,
            reqwest::Method::PUT,
            &target,
            None,
            true,
            "AKTEST",
            "SKTEST",
            "group-packs/abcd1234",
            EMPTY_SHA256,
            Bytes::new(),
            None,
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            req.url().as_str(),
            "https://dtfs-b0.bj.bcebos.com/prod/v1/group-packs/abcd1234"
        );
        assert_eq!(
            req.headers().get("host").unwrap().to_str().unwrap(),
            "dtfs-b0.bj.bcebos.com"
        );
        let auth = req
            .headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));

        // 2. Virtual-hosted mode with endpoint_override + explicit port preserves port in URL & host.
        let req_alias = build_signed_request(
            &http,
            reqwest::Method::GET,
            &target,
            Some("http://bos-vip2.internal:18080"),
            true,
            "AKTEST",
            "SKTEST",
            "group-packs/abcd1234",
            EMPTY_SHA256,
            Bytes::new(),
            None,
        )
        .unwrap()
        .build()
        .unwrap();
        assert_eq!(
            req_alias.url().as_str(),
            "http://dtfs-b0.bos-vip2.internal:18080/prod/v1/group-packs/abcd1234"
        );
        assert_eq!(
            req_alias.headers().get("host").unwrap().to_str().unwrap(),
            "dtfs-b0.bos-vip2.internal:18080"
        );

        // 3. Multi-bucket concurrency auto-scaling: 12 data buckets -> `(12 * 4).clamp(32, 64) == 48`,
        //    while explicit tighter user cap (`12`) is strictly respected!
        std::env::set_var("DTFS_TEST_BOS_AK_AUTOSCALE", "AK");
        std::env::set_var("DTFS_TEST_BOS_SK_AUTOSCALE", "SK");
        let targets: Vec<DirectBucketTarget> = (0..12)
            .map(|i| DirectBucketTarget {
                role: if i == 0 {
                    "metadata-data".to_owned()
                } else {
                    "data".to_owned()
                },
                bucket: format!("dtfs-b{i}"),
                prefix: "p".to_owned(),
                endpoint: "http://127.0.0.1:1".to_owned(),
                region: "bj".to_owned(),
            })
            .collect();
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: 1024 * 1024,
            max_pack_bytes: DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: false,
            local_backend: None,
            targets,
            policy: None,
            quota_headroom: None,
        };

        let mut cfg_default =
            crate::config::Config::for_embedded("http://127.0.0.1:1", "tok", "/tmp/dtfs-test");
        cfg_default.bos_access_key_env = "DTFS_TEST_BOS_AK_AUTOSCALE".to_owned();
        cfg_default.bos_secret_key_env = "DTFS_TEST_BOS_SK_AUTOSCALE".to_owned();
        let pool_scaled =
            BosPool::from_config_and_layout(&cfg_default, &layout, Arc::new(Metrics::default()))
                .unwrap();
        assert_eq!(pool_scaled.max_concurrency, 48);

        let mut cfg_tight = cfg_default.clone();
        cfg_tight.bos_max_concurrency = 12;
        let pool_tight =
            BosPool::from_config_and_layout(&cfg_tight, &layout, Arc::new(Metrics::default()))
                .unwrap();
        assert_eq!(pool_tight.max_concurrency, 12);
    }

    #[tokio::test]
    async fn bos_pool_per_bucket_throttle_isolation_never_starves_healthy_bucket() {
        let l_slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_slow = l_slow.local_addr().unwrap();
        let l_fast = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_fast = l_fast.local_addr().unwrap();

        let slow_calls = Arc::new(AtomicU64::new(0));
        let slow_calls_srv = Arc::clone(&slow_calls);
        let srv_slow = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l_slow.accept().await else {
                    break;
                };
                let calls = Arc::clone(&slow_calls_srv);
                tokio::spawn(async move {
                    while read_http1_request_full(&mut sock).await.is_some() {
                        let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = if n <= 2 {
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 44\r\nConnection: keep-alive\r\n\r\n<Error><Code>SlowDown</Code></Error>        "
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        };
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let srv_fast = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l_fast.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    while read_http1_request_full(&mut sock).await.is_some() {
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let targets = vec![
            DirectBucketTarget {
                role: "data".to_owned(),
                bucket: "bucket-0".to_owned(),
                prefix: "dtfs".to_owned(),
                endpoint: format!("http://{addr_slow}"),
                region: "bj".to_owned(),
            },
            DirectBucketTarget {
                role: "data".to_owned(),
                bucket: "bucket-1".to_owned(),
                prefix: "dtfs".to_owned(),
                endpoint: format!("http://{addr_fast}"),
                region: "bj".to_owned(),
            },
        ];
        let pool = Arc::new(
            BosPool::new_s3(
                targets,
                "AK".to_owned(),
                "SK".to_owned(),
                8,
                4,
                DIRECT_MAX_PACK_BYTES,
                Arc::new(Metrics::default()),
            )
            .unwrap(),
        );

        let mut slow_obj = None;
        let mut fast_obj = None;
        for i in 0u32..256 {
            let data = format!("throttle-iso-payload-{i}").into_bytes();
            let sha = sha256_hex(&data);
            let key = format!("group-packs/{sha}");
            let idx = pool.route_target_index(&key).unwrap();
            if idx == 0 && slow_obj.is_none() {
                slow_obj = Some(PutObject {
                    key,
                    sha256: sha,
                    data: Bytes::from(data),
                });
            } else if idx == 1 && fast_obj.is_none() {
                fast_obj = Some(PutObject {
                    key,
                    sha256: sha,
                    data: Bytes::from(data),
                });
            }
            if slow_obj.is_some() && fast_obj.is_some() {
                break;
            }
        }
        let slow_obj = slow_obj.unwrap();
        let fast_obj = fast_obj.unwrap();

        let p_slow = Arc::clone(&pool);
        let t_slow = tokio::spawn(async move { p_slow.put_packs_batch(vec![slow_obj]).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let t0 = Instant::now();
        pool.put_packs_batch(vec![fast_obj])
            .await
            .expect("healthy bucket must complete without waiting on throttled bucket");
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "healthy bucket was starved by throttled bucket: {:?}",
            t0.elapsed()
        );
        t_slow.await.unwrap().expect("throttled bucket retries and succeeds");

        if let BackendMode::S3 {
            bucket_last_throttle_ns,
            ..
        } = &pool.mode
        {
            assert!(bucket_last_throttle_ns[0].load(Ordering::Relaxed) > 0);
            assert_eq!(bucket_last_throttle_ns[1].load(Ordering::Relaxed), 0);
        } else {
            panic!("expected S3 mode");
        }

        srv_slow.abort();
        srv_fast.abort();
    }

    #[tokio::test]
    async fn bos_pool_p1_07_singleflight_permits_paused_read_bps_and_chunked_cap() {
        // Build pack-A with 12 DISTINCT 4 KiB members so all 12 concurrent tasks miss
        // digest-level `self.inflight` and contend on `get_whole_pack_cached_fused`'s
        // pack-level singleflight. Under a 2-permit semaphore, ONLY the 1 pack-A leader
        // may hold a permit (the 11 waiters hold 0 permits), leaving permit #2 free for pack-B!
        let mut pack_a_bytes = Vec::new();
        let mut member_data: Vec<(Vec<u8>, String, u32)> = Vec::new();
        for i in 0u8..12 {
            let m = vec![i.wrapping_mul(19).wrapping_add(7); 4096];
            let sha = sha256_hex(&m);
            let off = pack_a_bytes.len() as u32;
            pack_a_bytes.extend_from_slice(&m);
            member_data.push((m, sha, off));
        }
        let pack_a_sha = sha256_hex(&pack_a_bytes);

        let pack_b_member = vec![0x33u8; 4096];
        let pack_b_sha = sha256_hex(&pack_b_member);

        let pack_a_started = Arc::new(tokio::sync::Notify::new());
        let pack_a_release = Arc::new(tokio::sync::Notify::new());
        let get_requests = Arc::new(AtomicU64::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pa_bytes_srv = pack_a_bytes.clone();
        let pb_bytes_srv = pack_b_member.clone();
        let pa_sha_srv = pack_a_sha.clone();
        let pb_sha_srv = pack_b_sha.clone();
        let started_srv = Arc::clone(&pack_a_started);
        let release_srv = Arc::clone(&pack_a_release);
        let gets_srv = Arc::clone(&get_requests);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let pa_b = pa_bytes_srv.clone();
                let pb_b = pb_bytes_srv.clone();
                let pa_s = pa_sha_srv.clone();
                let pb_s = pb_sha_srv.clone();
                let started = Arc::clone(&started_srv);
                let release = Arc::clone(&release_srv);
                let gets = Arc::clone(&gets_srv);
                tokio::spawn(async move {
                    while let Some((path, _hdrs, _body)) = read_http1_request_full(&mut sock).await
                    {
                        gets.fetch_add(1, Ordering::SeqCst);
                        if path.contains(&pa_s) {
                            started.notify_waiters();
                            release.notified().await;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                pa_b.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&pa_b).await;
                        } else if path.contains(&pb_s) {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                pb_b.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&pb_b).await;
                        } else if path.contains(
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                        ) {
                            let head =
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(head.as_bytes()).await;
                            let chunk = vec![0x7Au8; 64 * 1024];
                            let hdr = format!("{:x}\r\n", chunk.len());
                            for _ in 0..40 {
                                if sock.write_all(hdr.as_bytes()).await.is_err() {
                                    break;
                                }
                                if sock.write_all(&chunk).await.is_err() {
                                    break;
                                }
                                if sock.write_all(b"\r\n").await.is_err() {
                                    break;
                                }
                            }
                            let _ = sock.write_all(b"0\r\n\r\n").await;
                            break;
                        } else {
                            let resp =
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        let pool = Arc::new(
            BosPool::new_s3(
                vec![DirectBucketTarget {
                    role: "metadata-data".to_owned(),
                    bucket: "b0".to_owned(),
                    prefix: "dtfs".to_owned(),
                    endpoint: format!("http://{addr}"),
                    region: "bj".to_owned(),
                }],
                "AK".to_owned(),
                "SK".to_owned(),
                2,
                4,
                1024 * 1024,
                Arc::new(Metrics::default()),
            )
            .unwrap(),
        );

        let mut pack_a_tasks = Vec::new();
        for (m, sha, off) in &member_data {
            let p = Arc::clone(&pool);
            let loc = DirectObjectLoc::Packed {
                pack: pack_a_sha.clone(),
                pack_offset: *off,
                pack_len: m.len() as u32,
                digest: sha.clone(),
            };
            pack_a_tasks.push(tokio::spawn(async move {
                // `prefer_range_get = false` forces whole-pack singleflight path.
                p.fetch_objects_with_hint(&[loc], false).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(2), pack_a_started.notified())
            .await
            .expect("pack-A leader must reach mock server");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let got_b = tokio::time::timeout(
            Duration::from_secs(2),
            pool.fetch_objects_with_hint(
                &[DirectObjectLoc::Chunk {
                    digest: pack_b_sha.clone(),
                }],
                false,
            ),
        )
        .await
        .expect("pack-B must NOT be starved by 11 singleflight waiters on pack-A")
        .unwrap();
        assert_eq!(got_b[&pack_b_sha].as_slice(), pack_b_member.as_slice());

        pack_a_release.notify_waiters();
        for ((m, sha, _), t) in member_data.iter().zip(pack_a_tasks.into_iter()) {
            let map = t.await.unwrap().unwrap();
            assert_eq!(map[sha].as_slice(), m.as_slice());
        }

        let gets_before_pause = get_requests.load(Ordering::SeqCst);
        let mut paused_raw = BosPool::new_s3(
            vec![DirectBucketTarget {
                role: "metadata-data".to_owned(),
                bucket: "b0".to_owned(),
                prefix: "dtfs".to_owned(),
                endpoint: format!("http://{addr}"),
                region: "bj".to_owned(),
            }],
            "AK".to_owned(),
            "SK".to_owned(),
            2,
            4,
            1024 * 1024,
            Arc::new(Metrics::default()),
        )
        .unwrap();
        paused_raw.read_limiter = AsyncRateLimiter::new(Some(0));
        let paused_pool = Arc::new(paused_raw);
        let pause_err = paused_pool
            .fetch_objects(vec![DirectObjectLoc::Chunk {
                digest: "0000000000000000000000000000000000000000000000000000000000000001"
                    .to_owned(),
            }])
            .await
            .unwrap_err();
        assert_eq!(pause_err.code, libc::EAGAIN);
        assert_eq!(
            get_requests.load(Ordering::SeqCst),
            gets_before_pause,
            "read_bps=Some(0) must reject BEFORE issuing any network GET"
        );

        let chunked_err = pool
            .get_full_with_retry(
                "chunks/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                256 * 1024,
            )
            .await
            .unwrap_err();
        assert_eq!(
            chunked_err.code,
            libc::EFBIG,
            "oversized chunked body without Content-Length must abort with EFBIG, got: {chunked_err:?}"
        );

        srv.abort();
    }
}
