//! Bounded synchronous DTFS transport shared by CLI, FUSE and CSI helpers.
//! A Client is a mount session; cloning it shares inflight and bandwidth budgets.
pub mod auth;
mod claim;
mod local_disk_cache;
pub mod local_ffi;
mod meta_batch;
mod peer;
mod peer_executor;
mod peer_write;
mod prefetch;
mod proto;
mod read_batch;
mod retry;
mod write_batch;
use base64::{engine::general_purpose::STANDARD, Engine};
pub use claim::{
    ClaimGrant, ClaimGuard, ClaimLease, ClaimState, CLAIM_METADATA_TTL_CAP, CLAIM_RENEW_INTERVAL,
};
pub use local_disk_cache::{
    CacheMode, CacheStat, LocalDiskCache, LocalDiskCacheConfig, DEFAULT_BLOCK_BYTES,
    DEFAULT_MAX_PERCENT, DEFAULT_MIN_FREE_BYTES, DISK_CACHE_OPTION_KEYS,
};

/// Peer-read hook accounting (UC-033 A8): immutable read-plan extents served
/// from the local disk tier, extents fetched from a peer instead, and the peer
/// bytes the hits avoided.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerReadCacheStat {
    pub hits: u64,
    pub misses: u64,
    pub bytes_saved: u64,
}
pub use local_ffi::{
    DtfsCookieEntryC, DtfsInvalCallback, DtfsInvalEventC, DtfsListCookieOutC, DtfsLocalHandle,
    DtfsLocalVtable, DtfsOwnedBufC, DtfsSliceC, DtfsStatC, DtfsStatFsC, LocalInvalEvent,
    LocalInvalEventKind, LocalServerFfi, LocalServerLoadOptions, DTFS_LOCAL_ABI_VERSION,
};
pub use meta_batch::{
    AsyncMetaBatchStats, AsyncMetaBatcher, AsyncMetaExecutor, BoxMetaBatchFuture, MetaBatcher,
    MetaOp, MetaOutcome, DEFAULT_ASYNC_MAX_INFLIGHT, DEFAULT_ASYNC_MAX_PENDING, MAX_BATCH_BYTES,
    MAX_BATCH_ITEMS,
};
use peer_write::RawWriteBody;
pub use prefetch::{BlobMeta, PrefetchCache, Snapshot as PrefetchSnapshot};
pub use proto::{
    pb, CookieEntry, FuseClient, FuseTransport, ListCookiePage, ReplyErrno,
    DEFAULT_RPC_CONCURRENCY, DEFAULT_RPC_CONNECTIONS, DEFAULT_RPC_ENDPOINT, LIST_MAX_ENTRIES,
};
use reqwest::blocking::Body;
use reqwest::StatusCode;
pub use retry::{is_fencing, is_transient, is_transport_retryable, Backoff};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    io::Read,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

pub const MAX_IO: usize = 1024 * 1024;
const MAX_REPLY: u64 = 16 * 1024 * 1024;
const MAX_RAW_ERROR: u64 = 64 * 1024;

fn copy_raw_request(data: &[u8]) -> Result<Body> {
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(data.len())
        .map_err(|_| Error::new(libc::ENOMEM, "raw request allocation"))?;
    payload.extend_from_slice(data);
    Ok(payload.into())
}

#[derive(Serialize)]
struct RpcRequest<'a> {
    op: &'a str,
    args: &'a Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Error {
    pub code: i32,
    pub message: String,
}
impl Error {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (errno {})", self.message, self.code)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.raw_os_error().unwrap_or(libc::EIO), error.to_string())
    }
}
pub type Result<T> = std::result::Result<T, Error>;
/// Xattr presence hint carried in [`FileStat::xattr_hint`] (additive v1, Wave 3).
pub const XATTR_HINT_UNKNOWN: u8 = 0;
pub const XATTR_HINT_NONE: u8 = 1;
pub const XATTR_HINT_PRESENT: u8 = 2;

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStat {
    pub ino: u64,
    pub kind: String,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    #[serde(default)]
    pub blocks: Option<u64>,
    #[serde(default)]
    pub rdev: u32,
    /// Additive v1 (Wave 3): xattr presence hint from `pb::Stat.xattr_hint`.
    /// `0` = unknown (legacy server / JSON / synthetic), `1` = no xattrs, `2` = has xattrs.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub xattr_hint: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatResponse {
    ok: bool,
    #[serde(with = "StatResult")]
    result: FileStat,
}

// Reject extensions on the fast path so unknown values still get the legacy
// JSON validation rather than serde's relaxed ignored-value parsing.
#[derive(Deserialize)]
#[serde(remote = "FileStat", deny_unknown_fields)]
struct StatResult {
    ino: u64,
    kind: String,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    #[serde(default)]
    blocks: Option<u64>,
    #[serde(default)]
    rdev: u32,
    #[serde(default)]
    xattr_hint: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub stat: FileStat,
}
/// Process-wide client cache budget. The read cache, batch frame cohorts and
/// the FUSE writeback queue reservation all draw from this one limit, so their
/// combined memory can never exceed it. Reservation is strict (compare-and-set
/// / condvar); over-limit callers either evict (read cache) or get backpressure.
/// How long a pressured operation may wait for capacity before failing.
///
/// The product policy is wait-first: under load, admission/writeback/budget
/// waits may block for a long window (default 120 s) instead of answering
/// EAGAIN immediately, because real workloads (docker build, dpkg) treat a
/// failed syscall as data-loss-grade failure while a slow one is acceptable.
/// `DTFS_PRESSURE_TIMEOUT_MS` overrides the window (1..=600000) for tests and
/// tunings.
pub fn pressure_timeout() -> Duration {
    std::env::var("DTFS_PRESSURE_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(1, 600_000)))
        .unwrap_or(Duration::from_secs(120))
}

/// Rate-limited pressure logging: one line per site every five seconds, on
/// stderr (the daemon log), never per-operation. The detail closure only runs
/// when the line is actually due.
/// A wait shorter than this is scheduling noise, not pressure; only longer
/// waits are reported (the per-site five-second throttle bounds the volume).
pub const PRESSURE_LOG_WAIT: Duration = Duration::from_millis(25);

pub fn pressure_log(site: &str, detail: impl FnOnce() -> String) {
    use std::sync::Mutex;
    static SITES: Mutex<Option<std::collections::HashMap<String, Instant>>> = Mutex::new(None);
    let now = Instant::now();
    {
        let mut sites = SITES.lock().unwrap_or_else(|poison| poison.into_inner());
        let sites = sites.get_or_insert_with(std::collections::HashMap::new);
        let due = sites
            .get(site)
            .is_none_or(|last| now.saturating_duration_since(*last) >= Duration::from_secs(5));
        if !due {
            return;
        }
        sites.insert(site.to_owned(), now);
    }
    eprintln!("dtfs-wait site={site} {}", detail());
}

pub struct MemoryBudget {
    limit: usize,
    used: Mutex<usize>,
    changed: Condvar,
}

pub struct BudgetGuard {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl MemoryBudget {
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: Mutex::new(0),
            changed: Condvar::new(),
        })
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        *self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<BudgetGuard> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if used.saturating_add(bytes) > self.limit {
            return None;
        }
        *used += bytes;
        Some(BudgetGuard {
            budget: self.clone(),
            bytes,
        })
    }

    /// Blocking reservation for admission paths. `None` once the deadline (or
    /// immediately with no deadline when it cannot fit at all) passes.
    pub fn reserve(
        self: &Arc<Self>,
        bytes: usize,
        deadline: Option<Instant>,
    ) -> Option<BudgetGuard> {
        if bytes > self.limit {
            return None;
        }
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            if used.saturating_add(bytes) <= self.limit {
                *used += bytes;
                return Some(BudgetGuard {
                    budget: self.clone(),
                    bytes,
                });
            }
            match deadline {
                None => {
                    used = self
                        .changed
                        .wait(used)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return None;
                    }
                    let (next, _) = self
                        .changed
                        .wait_timeout(used, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    used = next;
                }
            }
        }
    }

    fn release(&self, bytes: usize) {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *used = used.saturating_sub(bytes);
        self.changed.notify_all();
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Node total memory from /proc/meminfo (Linux); None elsewhere.
fn node_memory_bytes() -> Option<usize> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kilobytes: usize = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kilobytes.saturating_mul(1024));
        }
    }
    None
}

/// Hard cap of transport retries after the first attempt (B12 CLI hardening,
/// 2026-11-19): a flapping peer must not turn one CLI query into a reconnect
/// storm. The kernel client bounds the same way (attempts < 4).
pub const MAX_IDEMPOTENT_RETRIES: u32 = 2;

/// Bounded reconnect-and-resend policy for idempotent RPCs.
///
/// One *attempt* is one request on the transport; `retries` extra attempts
/// follow a transport failure. All attempts share one wall-clock `budget`
/// derived from the CLI's `--timeout-seconds`, mirroring the kernel client's
/// single `DTFS_TIMEOUT` deadline across a reconnect/resend sequence. A
/// fast RST leaves nearly the whole budget for the retry; a hung attempt
/// consumes it and no retry starts (the deadline is the caller's bound).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcRetry {
    /// Extra attempts after the first, `0..=MAX_IDEMPOTENT_RETRIES`.
    /// Zero disables the policy entirely (the default).
    pub retries: u32,
    /// Total wall clock for the first attempt plus every retry. Must be
    /// nonzero when `retries` is nonzero.
    pub budget: Duration,
}

impl Default for RpcRetry {
    fn default() -> Self {
        Self {
            retries: 0,
            budget: Duration::ZERO,
        }
    }
}

/// Operations whose resend after an ambiguous transport failure is
/// side-effect free.
///
/// This mirrors the kernel client's `dtfs_rpc_transport_retry_safe()` list,
/// widened with the CLI's control-plane reads (usage cache, snapshot registry,
/// status). Namespace mutations (mkdir/rm/rename/link/symlink/mknod/create/
/// clone/fallocate), xattr/acl writes, uploads and snapshot create/delete/
/// upload are deliberately absent: the server does not dedupe request ids, so
/// a resent mutation whose reply was lost could double-apply (or answer
/// EEXIST for work that already happened).
pub fn is_idempotent_rpc(op: &str) -> bool {
    matches!(
        op,
        // Metadata and data reads (kernel safe list).
        "stat"
            | "read"
            | "list"
            | "readlink"
            | "statfs"
            | "acl_get"
            | "xattr_get"
            | "xattr_list"
            // CLI control-plane reads over the JSON transport.
            | "usage"
            | "status"
            | "capacity"
            | "quota_get"
            | "snapshots"
            | "snapshot_list"
            | "snapshot_status"
    )
}

#[derive(Clone)]
pub struct Config {
    pub endpoints: Vec<String>,
    pub token: String,
    pub timeout: Duration,
    /// Bounded transport-retry policy for idempotent RPCs. The default is
    /// disabled: every existing caller keeps one-shot semantics, and only
    /// operations a caller explicitly routes through `rpc_idempotent` /
    /// `stat_idempotent` / `read_idempotent` observe this policy.
    pub rpc_retry: RpcRetry,
    /// Explicit absolute cap. Zero means "derive from `cache_percent` of node
    /// memory". A nonzero value is additionally capped by the percentage.
    pub cache_bytes: usize,
    /// Client cache budget as a percentage of node total memory (hard cap).
    pub cache_percent: u32,
    pub cache_entries: usize,
    pub max_inflight: usize,
    /// Explicit opt-in. Metadata and upload APIs remain JSON RPC. Enabling the
    /// file data path requires a server capability precheck by the caller.
    pub raw_http_io: bool,
    /// Coalesce small typed reads in the selected authority or peer transport.
    pub raw_read_batch: bool,
    /// Coalesce small non-append typed writes on the authority.
    pub raw_write_batch: bool,
    /// Opt-in immutable durable reads through secondary endpoints.
    pub peer_reads: bool,
    /// Request immutable page locations from a page-capable authority.
    pub peer_page_reads: bool,
    /// Stage complete aligned chunks on a secondary before one authority commit.
    pub peer_writes: bool,
    /// Stage aligned 4 KiB write cohorts on one peer before ordered publication.
    pub peer_page_writes: bool,
    /// Accept shared page pack locations from a capable authority and peer.
    pub peer_page_pack_coalescing: bool,
    /// None means unlimited; Some(0) explicitly pauses transfers.
    pub read_bits_per_second: Option<u64>,
    pub write_bits_per_second: Option<u64>,
    /// Client-local ephemeral-disk cache (prd/local-disk-cache.md). `None`
    /// keeps the historical memory-only behaviour. The tier is a clean,
    /// content-addressed read cache: disk IO never sits on a write's return
    /// path, and the direct-I/O path bypasses it entirely.
    pub local_disk_cache: Option<LocalDiskCacheConfig>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            endpoints: vec!["http://127.0.0.1:9840".into()],
            token: String::new(),
            timeout: Duration::from_secs(30),
            rpc_retry: RpcRetry::default(),
            cache_bytes: 0,
            cache_percent: 10,
            cache_entries: 4096,
            max_inflight: 16,
            raw_http_io: false,
            raw_read_batch: false,
            raw_write_batch: false,
            peer_reads: false,
            peer_page_reads: false,
            peer_writes: false,
            peer_page_writes: false,
            peer_page_pack_coalescing: false,
            read_bits_per_second: None,
            write_bits_per_second: None,
            local_disk_cache: None,
        }
    }
}
#[derive(Debug, Clone, Copy)]
struct RawFileIo {
    ino: u64,
    handle: Option<u64>,
    offset: u64,
    size: usize,
}
impl RawFileIo {
    fn new(ino: u64, handle: Option<u64>, offset: u64, size: usize, write: bool) -> Result<Self> {
        if ino == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "raw file IO requires a positive inode",
            ));
        }
        if write && offset.checked_add(size as u64).is_none() {
            return Err(Error::new(libc::EFBIG, "raw write offset overflow"));
        }
        Ok(Self {
            ino,
            handle: handle.filter(|fh| *fh != 0),
            offset,
            size,
        })
    }

    fn parse(args: &Value, size: usize, write: bool) -> Result<Self> {
        let ino = args
            .get("ino")
            .and_then(Value::as_u64)
            .filter(|ino| *ino != 0)
            .ok_or_else(|| Error::new(libc::EINVAL, "raw file IO requires a positive inode"))?;
        let offset = args
            .get("offset")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::new(libc::EINVAL, "raw file IO requires an unsigned offset"))?;
        let handle = match args.get("fh") {
            None => None,
            Some(value) => {
                let fh = value
                    .as_u64()
                    .ok_or_else(|| Error::new(libc::EINVAL, "raw file handle must be unsigned"))?;
                if fh == 0 {
                    None
                } else {
                    Some(fh)
                }
            }
        };
        if let Some(value) = args.get("size") {
            if value.as_u64() != Some(size as u64) {
                return Err(Error::new(
                    libc::EINVAL,
                    "raw file IO size disagrees with the call",
                ));
            }
        }
        Self::new(ino, handle, offset, size, write)
    }
}

struct Gate {
    used: Mutex<usize>,
    changed: Condvar,
    max: usize,
}
struct Permit<'a>(&'a Gate);
impl Gate {
    fn new(max: usize) -> Self {
        Self {
            used: Mutex::new(0),
            changed: Condvar::new(),
            max,
        }
    }

    fn acquire(&self, timeout: Duration) -> Result<Permit<'_>> {
        let deadline = Instant::now() + timeout;
        let started = Instant::now();
        let mut n = self
            .used
            .lock()
            .map_err(|_| Error::new(libc::EIO, "inflight lock poisoned"))?;
        let mut waited = false;
        while *n >= self.max {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                let used = *n;
                drop(n);
                pressure_log("inflight", || {
                    format!(
                        "waited_ms={} used={} max={} acquired=false",
                        started.elapsed().as_millis(),
                        used,
                        self.max
                    )
                });
                let error = if timeout.is_zero() {
                    Error::new(libc::EAGAIN, "inflight budget exhausted")
                } else {
                    Error::new(libc::ETIMEDOUT, "inflight deadline")
                };
                return Err(error);
            }
            waited = true;
            let (next, result) = self
                .changed
                .wait_timeout(n, wait)
                .map_err(|_| Error::new(libc::EIO, "inflight lock poisoned"))?;
            n = next;
            if *n < self.max {
                break;
            }
            if result.timed_out() {
                let used = *n;
                drop(n);
                pressure_log("inflight", || {
                    format!(
                        "waited_ms={} used={} max={} acquired=false",
                        started.elapsed().as_millis(),
                        used,
                        self.max
                    )
                });
                return Err(Error::new(libc::ETIMEDOUT, "inflight deadline"));
            }
        }
        *n += 1;
        let used = *n;
        drop(n);
        if waited && started.elapsed() >= PRESSURE_LOG_WAIT {
            pressure_log("inflight", || {
                format!(
                    "waited_ms={} used={} max={} acquired=true",
                    started.elapsed().as_millis(),
                    used,
                    self.max
                )
            });
        }
        Ok(Permit(self))
    }
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Ok(mut n) = self.0.used.lock() {
            *n = n.saturating_sub(1);
            self.0.changed.notify_one();
        }
    }
}
struct Rate {
    rate: Option<u64>,
    is_write: bool,
    is_loopback: bool,
    next: Mutex<Instant>,
}
impl Rate {
    #[cfg(test)]
    fn new(rate: Option<u64>) -> Self {
        Self::new_dir(rate, false, true)
    }
    fn new_dir(rate: Option<u64>, is_write: bool, is_loopback: bool) -> Self {
        Self {
            rate,
            is_write,
            is_loopback,
            next: Mutex::new(Instant::now()),
        }
    }
    fn charge(&self, bytes: usize, timeout: Duration) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        if let Some(rate) = self.rate {
            if rate == 0 {
                return Err(Error::new(libc::EAGAIN, "transfer direction paused"));
            }
            let seconds = bytes as f64 * 8.0 / rate as f64;
            if seconds > timeout.as_secs_f64() {
                return Err(Error::new(libc::EAGAIN, "transfer exceeds rate deadline"));
            }
            let now = Instant::now();
            let delay = {
                let mut next = self
                    .next
                    .lock()
                    .map_err(|_| Error::new(libc::EIO, "rate lock poisoned"))?;
                let start = (*next).max(now);
                let end = start + Duration::from_secs_f64(seconds);
                if end.duration_since(now) > timeout {
                    return Err(Error::new(libc::EAGAIN, "rate queue budget exhausted"));
                }
                *next = end;
                end.duration_since(now)
            };
            std::thread::sleep(delay);
        }
        let host_bw = dtfs_proto_types::bw::HostBwLimiter::global();
        if self.is_write {
            host_bw.pace_tx(bytes, self.is_loopback);
        } else {
            host_bw.pace_rx(bytes, self.is_loopback);
        }
        Ok(())
    }
}
/// Cache keys must contain immutable content identity, never only a path or mtime.
struct CachedValue {
    data: Arc<[u8]>,
    _budget: Option<BudgetGuard>,
}
struct Cache {
    limit: usize,
    entries: usize,
    used: usize,
    values: HashMap<String, CachedValue>,
    order: VecDeque<String>,
    budget: Option<Arc<MemoryBudget>>,
}
impl Cache {
    fn insert(&mut self, key: String, value: Arc<[u8]>) {
        if value.len() > self.limit || self.entries == 0 {
            return;
        }
        if let Some(old) = self.values.remove(&key) {
            self.used -= old.data.len();
            self.order.retain(|k| k != &key);
        }
        // Reserve the shared budget first; evict our own entries to make room.
        // Content IDs make this cache content-addressed: equal bytes share one
        // entry and one reservation.
        let budget = self.budget.clone();
        let guard = match &budget {
            Some(budget) => loop {
                if let Some(guard) = budget.try_reserve(value.len()) {
                    break Some(guard);
                }
                if !self.evict_one() {
                    break None;
                }
            },
            None => None,
        };
        if budget.is_some() && guard.is_none() {
            // Another component holds the budget: do not cache.
            return;
        }
        while self.used + value.len() > self.limit || self.values.len() >= self.entries {
            if !self.evict_one() {
                break;
            }
        }
        self.used += value.len();
        self.order.push_back(key.clone());
        self.values.insert(
            key,
            CachedValue {
                data: value,
                _budget: guard,
            },
        );
    }

    fn evict_one(&mut self) -> bool {
        match self.order.pop_front() {
            Some(key) => {
                if let Some(old) = self.values.remove(&key) {
                    self.used -= old.data.len();
                }
                true
            }
            None => false,
        }
    }
}
struct Inner {
    config: Config,
    http: reqwest::blocking::Client,
    /// Metadata control RPC budget. Kept separate from the data gate so a
    /// saturating data stream cannot starve stat/lookup or vice versa (C11:
    /// read paths stay usable under write backpressure).
    gate: Arc<Gate>,
    /// Data-path budget (raw IO, typed reads/writes, batch transport).
    data_gate: Arc<Gate>,
    read: Rate,
    read_batch: read_batch::ReadBatch,
    write: Rate,
    write_batch: write_batch::WriteBatch,
    cache: Mutex<Cache>,
    /// Effective client cache budget (percentage cap applied).
    cache_bytes: usize,
    /// One shared budget for the read cache, batch cohorts and the writeback
    /// queue reservation.
    memory_budget: Arc<MemoryBudget>,
    /// Permanent reservation of the fixed cohort/deferred buffers.
    _memory_reserved: BudgetGuard,
    peer_cooldown: Arc<Mutex<Vec<Option<Instant>>>>,
    peer_executor: Option<peer_executor::PeerReadExecutor>,
    /// Client-local ephemeral-disk tier for immutable chunks; opened only when
    /// `Config::local_disk_cache` is set. All entry IO is best-effort.
    disk_cache: Option<LocalDiskCache>,
    /// Peer-read hook counters (UC-033 A8): cacheable read-plan extents served
    /// from the local disk tier, extents fetched from a peer instead, and the
    /// peer bytes those hits avoided.
    peer_cache_hits: AtomicU64,
    peer_cache_misses: AtomicU64,
    peer_cache_bytes: AtomicU64,
}
#[derive(Clone)]
pub struct Client(Arc<Inner>);
impl Client {
    pub fn new(config: Config) -> Result<Self> {
        if config.endpoints.is_empty()
            || config.endpoints.len() > 64
            || config.token.len() > 8192
            || config.max_inflight == 0
            || config.max_inflight > 1024
            || config.cache_entries > 1_000_000
            || config.cache_percent == 0
            || config.cache_percent > 90
            || config.timeout.is_zero()
            || config.timeout > Duration::from_secs(3600)
            || config.rpc_retry.retries > MAX_IDEMPOTENT_RETRIES
            || (config.rpc_retry.retries > 0 && config.rpc_retry.budget.is_zero())
            || config.rpc_retry.budget > Duration::from_secs(3600)
        {
            return Err(Error::new(libc::EINVAL, "invalid client limits"));
        }
        if !config.token.is_empty() {
            reqwest::header::HeaderValue::from_str(&format!("Bearer {}", config.token))
                .map_err(|_| Error::new(libc::EINVAL, "invalid bearer token"))?;
        }
        // Effective cache budget: `--cache-bytes` is an absolute cap, the
        // percentage of node memory is the hard ceiling; zero means derive.
        let percent_cap =
            node_memory_bytes().map(|total| total / 100 * config.cache_percent as usize);
        let cache_bytes = match (config.cache_bytes, percent_cap) {
            (0, Some(cap)) => cap,
            (0, None) => 64 * 1024 * 1024,
            (explicit, Some(cap)) => explicit.min(cap),
            (explicit, None) => explicit,
        };
        // Fixed reservation inside the budget: the write/read batch frame
        // cohorts. The read cache and the writeback queue share the rest; the
        // FUSE layer additionally reserves its write-admission allowance.
        let batch_reserve = usize::from(config.raw_write_batch) * 512 * 1024
            + usize::from(config.raw_read_batch) * 512 * 1024;
        let fixed = batch_reserve;
        if cache_bytes < fixed.saturating_add(MAX_IO) {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "cache budget must cover {} bytes of fixed frame reservations",
                    fixed.saturating_add(MAX_IO)
                ),
            ));
        }
        let memory_budget = MemoryBudget::new(cache_bytes);
        let memory_reserved = memory_budget
            .try_reserve(fixed)
            .ok_or_else(|| Error::new(libc::EINVAL, "cache budget reservation failed"))?;
        for endpoint in &config.endpoints {
            let u = reqwest::Url::parse(endpoint)
                .map_err(|_| Error::new(libc::EINVAL, "invalid endpoint"))?;
            if !matches!(u.scheme(), "http" | "https")
                || !u.username().is_empty()
                || u.password().is_some()
                || u.query().is_some()
                || u.fragment().is_some()
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "endpoint must be HTTP(S) without credentials/query",
                ));
            }
        }
        if config.peer_writes && (!config.peer_reads || !config.raw_http_io) {
            return Err(Error::new(
                libc::EINVAL,
                "peer writes require peer reads and raw IO",
            ));
        }
        if config.peer_page_writes
            && (!config.peer_writes || !config.raw_write_batch || !config.raw_read_batch)
        {
            return Err(Error::new(
                libc::EINVAL,
                "peer page writes require peer writes and raw read/write batching",
            ));
        }
        if config.peer_page_pack_coalescing && !config.peer_page_writes {
            return Err(Error::new(
                libc::EINVAL,
                "peer page pack coalescing requires peer page writes",
            ));
        }
        if config.peer_page_reads && !config.peer_reads {
            return Err(Error::new(
                libc::EINVAL,
                "peer page reads require peer reads",
            ));
        }
        if config.raw_read_batch && !config.raw_http_io {
            return Err(Error::new(libc::EINVAL, "read batching requires raw IO"));
        }
        if config.raw_write_batch && !config.raw_http_io {
            return Err(Error::new(libc::EINVAL, "write batching requires raw IO"));
        }
        if config.peer_writes
            && config.endpoints.iter().any(|endpoint| {
                endpoint.len() > 512
                    || reqwest::Url::parse(endpoint)
                        .map_or(true, |url| url.origin().ascii_serialization() != *endpoint)
            })
        {
            return Err(Error::new(
                libc::EINVAL,
                "peer writes require canonical HTTP(S) origins without trailing slash",
            ));
        }
        if config.peer_reads {
            let unique: std::collections::BTreeSet<_> = config
                .endpoints
                .iter()
                .map(|e| {
                    reqwest::Url::parse(e).map(|u| u.as_str().trim_end_matches('/').to_owned())
                })
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| Error::new(libc::EINVAL, "invalid peer endpoint"))?;
            if !config.raw_http_io
                || config.endpoints.len() < 2
                || unique.len() != config.endpoints.len()
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "peer reads require raw IO and distinct authority/peer endpoints",
                ));
            }
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(config.max_inflight.min(32))
            .pool_idle_timeout(Some(Duration::from_secs(60)))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .build()
            .map_err(|e| Error::new(libc::EIO, e.to_string()))?;
        let peer_executor = (config.raw_read_batch && config.peer_reads)
            .then(|| peer_executor::PeerReadExecutor::new(config.max_inflight))
            .transpose()?;
        // The local disk tier is opened only when the operator configured it;
        // open errors are configuration/runtime-capability errors (EINVAL: the
        // path or budget is unusable), while later per-entry IO trouble only
        // ever degrades to a miss inside the store.
        let disk_cache = match &config.local_disk_cache {
            Some(settings) => Some(LocalDiskCache::open_with_budget(
                settings,
                memory_budget.clone(),
            )?),
            None => None,
        };
        let is_loopback = config.endpoints.first().is_some_and(|ep| {
            ep.contains("://127.") || ep.contains("://localhost") || ep.contains("://[::1]")
        });
        Ok(Self(Arc::new(Inner {
            gate: Arc::new(Gate::new(config.max_inflight)),
            data_gate: Arc::new(Gate::new(config.max_inflight)),
            read: Rate::new_dir(config.read_bits_per_second, false, is_loopback),
            read_batch: read_batch::ReadBatch::new(config.max_inflight),
            write: Rate::new_dir(config.write_bits_per_second, true, is_loopback),
            write_batch: write_batch::WriteBatch::default(),
            cache: Mutex::new(Cache {
                limit: cache_bytes,
                entries: config.cache_entries,
                used: 0,
                values: HashMap::new(),
                order: VecDeque::new(),
                budget: Some(memory_budget.clone()),
            }),
            cache_bytes,
            memory_budget,
            _memory_reserved: memory_reserved,
            peer_cooldown: Arc::new(Mutex::new(if config.peer_reads {
                vec![None; config.endpoints.len()]
            } else {
                Vec::new()
            })),
            peer_executor,
            disk_cache,
            peer_cache_hits: AtomicU64::new(0),
            peer_cache_misses: AtomicU64::new(0),
            peer_cache_bytes: AtomicU64::new(0),
            config,
            http,
        })))
    }
    pub fn rpc(&self, op: &str, args: Value) -> Result<Value> {
        self.rpc_to(0, op, args)
    }
    /// One JSON RPC bounded by an explicit absolute deadline (the local
    /// snapshot capture charges its chunk reads against one settle budget).
    pub fn rpc_with_deadline(&self, op: &str, args: Value, deadline: Instant) -> Result<Value> {
        self.rpc_until(0, op, args, deadline)
    }
    pub fn rpc_to(&self, server: usize, op: &str, args: Value) -> Result<Value> {
        self.rpc_until(server, op, args, Instant::now() + crate::pressure_timeout())
    }
    fn rpc_until(&self, server: usize, op: &str, args: Value, deadline: Instant) -> Result<Value> {
        self.rpc_with_gate(
            &self.0.gate,
            server,
            op,
            args,
            deadline,
            Self::decode_rpc_response,
        )
    }

    /// Idempotent RPC with the configured bounded transport retry.
    ///
    /// Only operations listed in [`is_idempotent_rpc`] are accepted, so a
    /// mutation can never be replayed by mistake. With the default disabled
    /// policy (`Config::rpc_retry.retries == 0`) this is exactly one attempt
    /// with the historical `pressure_timeout` deadline; the CLI opts in.
    pub fn rpc_idempotent(&self, op: &str, args: Value) -> Result<Value> {
        self.rpc_idempotent_to(0, op, args)
    }

    /// [`Client::rpc_idempotent`] against one endpoint of a multi-endpoint
    /// configuration (peer `status` probes and the like).
    pub fn rpc_idempotent_to(&self, server: usize, op: &str, args: Value) -> Result<Value> {
        if !is_idempotent_rpc(op) {
            return Err(Error::new(
                libc::EINVAL,
                format!("operation {op} is not transport-retry safe"),
            ));
        }
        self.idempotent_until(op, crate::pressure_timeout(), |deadline| {
            self.rpc_until(server, op, args.clone(), deadline)
        })
    }

    /// `stat` on the idempotent path: the same decoder as [`Client::stat`],
    /// but a transport failure reconnects and resends inside the configured
    /// budget instead of surfacing the raw RST to the operator.
    pub fn stat_idempotent(&self, path: &str) -> Result<FileStat> {
        self.idempotent_until("stat", self.0.config.timeout, |deadline| {
            self.rpc_with_gate(
                &self.0.gate,
                0,
                "stat",
                json!({"path": path}),
                deadline,
                Self::decode_stat_response,
            )
        })
    }

    /// Bounded reconnect-and-resend loop shared by the idempotent entry
    /// points. All attempts share one wall-clock budget derived from the
    /// caller's timeout; a transport failure (`is_transport_retryable`) is
    /// retried at most `Config::rpc_retry.retries` extra times. Exhaustion
    /// surfaces one error naming the operation, the attempt count and the
    /// original failure; a server answer (any non-transport errno) is never
    /// retried.
    fn idempotent_until<T>(
        &self,
        op: &str,
        legacy_timeout: Duration,
        mut attempt: impl FnMut(Instant) -> Result<T>,
    ) -> Result<T> {
        let policy = self.0.config.rpc_retry;
        if policy.retries == 0 {
            // Default: exactly one attempt with the historical deadline.
            return attempt(Instant::now() + legacy_timeout);
        }
        let started = Instant::now();
        let budget_deadline = started + policy.budget;
        let mut backoff = Backoff::new(Duration::from_millis(20), Duration::from_millis(250));
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let now = Instant::now();
            let remaining = budget_deadline.saturating_duration_since(now);
            let attempt_deadline = now + self.0.config.timeout.min(remaining);
            match attempt(attempt_deadline) {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let transport = crate::retry::is_transport_retryable(&error);
                    let budget_left = budget_deadline.saturating_duration_since(Instant::now());
                    if transport && attempts <= policy.retries && !budget_left.is_zero() {
                        let delay = backoff.next_delay().min(budget_left);
                        crate::pressure_log("rpc-transport-retry", || {
                            format!(
                                "op={op} errno={} attempt={} waited_ms={} next_delay_ms={}",
                                error.code,
                                attempts,
                                started.elapsed().as_millis(),
                                delay.as_millis()
                            )
                        });
                        std::thread::sleep(delay);
                        if Instant::now() < budget_deadline {
                            continue;
                        }
                    }
                    if transport {
                        return Err(Error::new(
                            error.code,
                            format!(
                                "{op}: transport error after {attempts} attempt(s) in {} ms \
                                 (budget {} ms, {} retries): {}",
                                started.elapsed().as_millis(),
                                policy.budget.as_millis(),
                                policy.retries,
                                error.message
                            ),
                        ));
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Data-bearing RPC (typed read/write, uploads, content fetch) uses the
    /// data gate so metadata stays responsive under data saturation.
    fn rpc_data_until(
        &self,
        server: usize,
        op: &str,
        args: Value,
        deadline: Instant,
    ) -> Result<Value> {
        self.rpc_with_gate(
            &self.0.data_gate,
            server,
            op,
            args,
            deadline,
            Self::decode_rpc_response,
        )
    }

    fn rpc_with_gate<T>(
        &self,
        gate: &Gate,
        server: usize,
        op: &str,
        args: Value,
        deadline: Instant,
        decode: impl FnOnce(StatusCode, &[u8]) -> Result<T>,
    ) -> Result<T> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "request deadline expired"));
        }
        let _permit = gate.acquire(remaining)?;
        let endpoint = self
            .0
            .config
            .endpoints
            .get(server)
            .ok_or_else(|| Error::new(libc::EINVAL, "server index out of range"))?;
        let payload = serde_json::to_vec(&RpcRequest { op, args: &args })
            .map_err(|_| Error::new(libc::EINVAL, "invalid RPC payload"))?;
        if payload.len() as u64 > MAX_REPLY {
            return Err(Error::new(libc::EFBIG, "RPC request exceeds byte budget"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "request deadline expired"));
        }
        let path = if op == "read_plan_batch" {
            "/api/v1/peer-read-plan-batch"
        } else {
            "/api/v1/rpc"
        };
        let mut request = self
            .0
            .http
            .post(format!("{}{path}", endpoint.trim_end_matches('/')))
            .timeout(remaining.min(self.0.config.timeout))
            .header("content-type", "application/json")
            .body(payload);
        if !self.0.config.token.is_empty() {
            request = request.bearer_auth(&self.0.config.token);
        }
        let response = request.send().map_err(|e| {
            Error::new(
                if e.is_timeout() {
                    libc::ETIMEDOUT
                } else {
                    libc::EHOSTUNREACH
                },
                // Keep the socket-level cause (e.g. `Connection reset by
                // peer (os error 104)`) in the surface: the classification
                // is transport-retryable, and an exhausted idempotent retry
                // must tell the operator what actually failed.
                format!("DTFS request failed: {e}"),
            )
        })?;
        let status = response.status();
        // Peer control replies never need an unbounded metadata response.
        let reply_limit = match op {
            "read_plan" | "write_commit" => 8 * 1024,
            "read_plan_batch" => 32 * 1024,
            _ => MAX_REPLY,
        };
        if let Some(n) = response.content_length() {
            if n > reply_limit {
                return Err(Error::new(libc::EOVERFLOW, "response exceeds byte budget"));
            }
        }
        let mut bytes = Vec::new();
        response
            .take(reply_limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Self::body_read_error(&error, "response read failed"))?;
        if bytes.len() as u64 > reply_limit {
            return Err(Error::new(libc::EOVERFLOW, "response exceeds byte budget"));
        }
        decode(status, &bytes)
    }

    fn decode_rpc_response(status: StatusCode, bytes: &[u8]) -> Result<Value> {
        let mut body: Value = match serde_json::from_slice(bytes) {
            Ok(body) => body,
            // A proxy or an overloaded authority may answer 5xx without the
            // JSON envelope. Map by status so capacity pressure stays
            // retryable instead of turning into a protocol error (C11).
            Err(_) if !status.is_success() => {
                return Err(Self::status_error(status));
            }
            Err(_) => return Err(Error::new(libc::EPROTO, "invalid JSON response")),
        };
        if body["ok"] == true && status.is_success() {
            return Ok(body
                .get_mut("result")
                .map(Value::take)
                .unwrap_or(Value::Null));
        }
        if let Some(error) = body
            .get_mut("error")
            .and_then(|value| serde_json::from_value::<Error>(value.take()).ok())
        {
            if error.code <= 0 || error.code > 4095 {
                return Err(Error::new(libc::EPROTO, "invalid server errno"));
            }
            return Err(error);
        }
        Err(Self::status_error(status))
    }

    fn status_error(status: StatusCode) -> Error {
        Error::new(
            match status.as_u16() {
                400 => libc::EINVAL,
                401 | 403 => libc::EACCES,
                404 => libc::ENOENT,
                408 => libc::ETIMEDOUT,
                409 => libc::ESTALE,
                413 => libc::EFBIG,
                // C11: the authority (and any proxy in front of it) signals
                // capacity with HTTP 503 + Retry-After. A bodyless 503 must
                // stay retryable backpressure instead of becoming EIO.
                429 | 503 => libc::EBUSY,
                502 | 504 => libc::EHOSTUNREACH,
                507 => libc::ENOSPC,
                _ => libc::EIO,
            },
            format!("DTFS HTTP {}", status.as_u16()),
        )
    }
    /// One authenticated raw request to the same metadata authority as JSON
    /// file IO. Errors never fall back to JSON or retry a mutation.
    fn raw_io_until(
        &self,
        io: RawFileIo,
        write: bool,
        data: Cow<'_, [u8]>,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        self.raw_io_body_until(io, write, data.len(), deadline, || match data {
            Cow::Owned(payload) => Ok(payload.into()),
            Cow::Borrowed(data) => copy_raw_request(data),
        })
    }

    fn raw_io_body_until(
        &self,
        io: RawFileIo,
        write: bool,
        payload_len: usize,
        deadline: Instant,
        make_body: impl FnOnce() -> Result<Body>,
    ) -> Result<Vec<u8>> {
        let expected_payload_len = if write { io.size } else { 0 };
        if io.size > MAX_IO || payload_len != expected_payload_len {
            return Err(Error::new(libc::EINVAL, "invalid raw IO byte bounds"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "request deadline expired"));
        }
        let _permit = self.0.data_gate.acquire(remaining)?;
        let endpoint = &self.0.config.endpoints[0];
        let payload = make_body()?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "request deadline expired"));
        }
        let mut request = self
            .0
            .http
            .post(format!("{}/api/v1/data", endpoint.trim_end_matches('/')))
            .timeout(remaining.min(self.0.config.timeout))
            .header("content-type", "application/octet-stream")
            .header("content-length", payload_len.to_string())
            .header("x-dtfs-io", if write { "write" } else { "read" })
            .header("x-dtfs-inode", io.ino.to_string())
            .header("x-dtfs-offset", io.offset.to_string())
            .header("x-dtfs-size", io.size.to_string())
            .body(payload);
        if let Some(handle) = io.handle {
            request = request.header("x-dtfs-handle", handle.to_string());
        }
        if !self.0.config.token.is_empty() {
            request = request.bearer_auth(&self.0.config.token);
        }
        let response = request.send().map_err(|error| {
            Error::new(
                if error.is_timeout() {
                    libc::ETIMEDOUT
                } else {
                    libc::EHOSTUNREACH
                },
                format!("DTFS raw request failed: {error}"),
            )
        })?;
        Self::read_raw_response(response, if write { 8 } else { io.size as u64 })
    }

    /// Classify a failure while reading a reply body (C11). A broken reply
    /// body is transport pressure, not a data error: callers classify
    /// ETIMEDOUT/EHOSTUNREACH as retryable, and a raw write retried on
    /// EHOSTUNREACH rewrites the same offset with the same bytes (content
    /// idempotent). A real deadline — io TimedOut/WouldBlock or a wrapped
    /// reqwest timeout — stays ETIMEDOUT; every other mid-reply failure
    /// (connection reset, truncated body, unexpected EOF, other body-stream
    /// errors) is EHOSTUNREACH. EIO here would be terminal for the FUSE
    /// writeback queue, which quarantines the inode and strands acknowledged
    /// bytes (A3-3).
    fn body_read_error(error: &std::io::Error, message: &str) -> Error {
        let timeout = matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) || error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<reqwest::Error>())
            .is_some_and(reqwest::Error::is_timeout);
        Error::new(
            if timeout {
                libc::ETIMEDOUT
            } else {
                libc::EHOSTUNREACH
            },
            message,
        )
    }

    fn read_raw_response(
        response: reqwest::blocking::Response,
        success_limit: u64,
    ) -> Result<Vec<u8>> {
        let status = response.status();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap_or("")
            .trim();
        let raw_success = status == reqwest::StatusCode::OK
            && content_type.eq_ignore_ascii_case("application/octet-stream");
        let encodings = response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING);
        let mut encodings = encodings.iter();
        if let Some(encoding) = encodings.next() {
            if encodings.next().is_some()
                || !encoding
                    .to_str()
                    .ok()
                    .is_some_and(|value| value.eq_ignore_ascii_case("identity"))
            {
                return Err(Error::new(
                    libc::EPROTO,
                    "raw response uses an unsupported or malformed content encoding",
                ));
            }
        }
        let limit = if raw_success {
            success_limit
        } else {
            MAX_RAW_ERROR
        };
        if response
            .content_length()
            .is_some_and(|length| length > limit)
        {
            return Err(Error::new(
                if raw_success {
                    libc::EPROTO
                } else {
                    libc::EOVERFLOW
                },
                "raw response exceeds byte bound",
            ));
        }
        let capacity = response.content_length().unwrap_or(limit).min(limit) as usize;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity.saturating_add(1))
            .map_err(|_| Error::new(libc::ENOMEM, "raw response allocation"))?;
        response
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Self::body_read_error(&error, "raw response read failed"))?;
        if bytes.len() as u64 > limit {
            return Err(Error::new(
                if raw_success {
                    libc::EPROTO
                } else {
                    libc::EOVERFLOW
                },
                "raw response exceeds byte bound",
            ));
        }
        if raw_success {
            return Ok(bytes);
        }
        // A3-13: mirror decode_rpc_response's bodyless-5xx rule. A proxy/LB
        // in front of the authority can answer a raw read/write with
        // 5xx/429 and an empty or HTML body; that is capacity/transport
        // pressure, so map it through status_error (503/429 -> EBUSY,
        // 502/504 -> EHOSTUNREACH) instead of a terminal EPROTO. A parseable
        // JSON envelope keeps its embedded errno.
        let mut envelope: Value = match serde_json::from_slice(&bytes) {
            Ok(envelope) => envelope,
            Err(_) if !status.is_success() => return Err(Self::status_error(status)),
            Err(_) => return Err(Error::new(libc::EPROTO, "invalid raw error envelope")),
        };
        if envelope.get("ok") != Some(&Value::Bool(false)) {
            if !status.is_success() {
                return Err(Self::status_error(status));
            }
            return Err(Error::new(
                libc::EPROTO,
                "unexpected raw response status or content type",
            ));
        }
        let error: Error = match serde_json::from_value(
            envelope
                .get_mut("error")
                .map(Value::take)
                .unwrap_or(Value::Null),
        ) {
            Ok(error) => error,
            Err(_) if !status.is_success() => return Err(Self::status_error(status)),
            Err(_) => return Err(Error::new(libc::EPROTO, "invalid raw error schema")),
        };
        if error.code <= 0 || error.code > 4095 {
            return Err(Error::new(libc::EPROTO, "invalid server errno"));
        }
        Err(error)
    }

    pub fn stat(&self, path: &str) -> Result<FileStat> {
        self.stat_request(json!({"path":path}))
    }
    pub fn stat_ino(&self, ino: u64) -> Result<FileStat> {
        self.stat_request(json!({"ino":ino}))
    }

    fn stat_request(&self, args: Value) -> Result<FileStat> {
        self.rpc_with_gate(
            &self.0.gate,
            0,
            "stat",
            args,
            Instant::now() + self.0.config.timeout,
            Self::decode_stat_response,
        )
    }

    fn decode_stat_response(status: StatusCode, bytes: &[u8]) -> Result<FileStat> {
        // The normal stat object can be decoded without a temporary JSON map.
        // Other envelopes use the legacy decoder on the same response bytes.
        if status.is_success() && bytes.trim_ascii_start().first() == Some(&b'{') {
            if let Ok(StatResponse { ok: true, result }) = serde_json::from_slice(bytes) {
                return Ok(result);
            }
        }
        serde_json::from_value(Self::decode_rpc_response(status, bytes)?)
            .map_err(|_| Error::new(libc::EPROTO, "invalid result schema"))
    }

    pub fn decode<T: serde::de::DeserializeOwned>(&self, op: &str, args: Value) -> Result<T> {
        serde_json::from_value(self.rpc(op, args)?)
            .map_err(|_| Error::new(libc::EPROTO, "invalid result schema"))
    }
    pub fn list(&self, path: &str) -> Result<Vec<Entry>> {
        self.decode("list", json!({"path":path}))
    }
    pub fn max_inflight(&self) -> usize {
        self.0.config.max_inflight
    }
    /// Effective client cache budget (percentage cap applied). The FUSE
    /// writeback queue and read cache both reserve from [`Client::memory_budget`].
    pub fn cache_bytes(&self) -> usize {
        self.0.cache_bytes
    }

    pub fn memory_budget(&self) -> Arc<MemoryBudget> {
        self.0.memory_budget.clone()
    }
    pub fn timeout(&self) -> Duration {
        self.0.config.timeout
    }
    /// FUSE file data must use the raw binary transport; the JSON data path is
    /// not permitted for FUSE mounts.
    pub fn raw_http_io(&self) -> bool {
        self.0.config.raw_http_io
    }
    pub fn raw_read_batch_limit(&self) -> Option<usize> {
        self.0.config.raw_read_batch.then_some(self.max_inflight())
    }
    pub fn read(&self, args: Value, size: usize) -> Result<Vec<u8>> {
        self.read_until(args, size, Instant::now() + crate::pressure_timeout())
    }

    /// Idempotent read with the configured bounded transport retry. Reads
    /// carry no side effect (a resend re-reads the same range), so a transport
    /// failure reconnects and retries while the budget lasts.
    pub fn read_idempotent(&self, args: Value, size: usize) -> Result<Vec<u8>> {
        if size > MAX_IO {
            return Err(Error::new(libc::EINVAL, "read exceeds request budget"));
        }
        self.idempotent_until("read", crate::pressure_timeout(), |deadline| {
            self.read_until(args.clone(), size, deadline)
        })
    }

    fn read_until(&self, args: Value, size: usize, deadline: Instant) -> Result<Vec<u8>> {
        if size > MAX_IO {
            return Err(Error::new(libc::EINVAL, "read exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            return self.read_raw_until(
                RawFileIo::parse(&args, size, false)?,
                CacheMode::Cached,
                deadline,
            );
        }
        self.0.read.charge(
            size,
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        )?;
        let result = self.rpc_data_until(0, "read", args, deadline)?;
        let data = STANDARD
            .decode(
                result["data"]
                    .as_str()
                    .ok_or_else(|| Error::new(libc::EPROTO, "missing read bytes"))?,
            )
            .map_err(|_| Error::new(libc::EPROTO, "invalid base64"))?;
        if data.len() > size {
            return Err(Error::new(libc::EPROTO, "oversized read"));
        }
        Ok(data)
    }

    /// Read a file range without building a JSON value on the raw transport.
    pub fn read_at(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        self.read_at_mode(ino, handle, offset, size, CacheMode::Cached)
    }

    /// O_DIRECT-class read: identical bytes, but the client-local disk tier is
    /// bypassed entirely (no lookup, no spill) so direct latency never
    /// inherits local-cache IO. Coalescing is skipped too: a direct read is
    /// already the caller's explicit low-latency path.
    pub fn read_at_direct(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>> {
        self.read_at_mode(ino, handle, offset, size, CacheMode::Direct)
    }

    /// Read a file range bounded by an explicit absolute `deadline`.
    ///
    /// Every stage of the data transport charges its wait against this one
    /// deadline (cohort collection, inflight permit, connect, request and
    /// reply body), so a request that is already late — for example one that
    /// sat behind other work in a FUSE worker queue while the data plane was
    /// down — fails immediately instead of opening a fresh pressure window.
    pub fn read_at_until(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        self.read_at_mode_until(ino, handle, offset, size, CacheMode::Cached, deadline)
    }

    /// [`Client::read_at_until`] for the O_DIRECT-class path (local disk tier
    /// bypassed, no coalescing).
    pub fn read_at_direct_until(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        self.read_at_mode_until(ino, handle, offset, size, CacheMode::Direct, deadline)
    }

    fn read_at_mode(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
        mode: CacheMode,
    ) -> Result<Vec<u8>> {
        self.read_at_mode_until(
            ino,
            handle,
            offset,
            size,
            mode,
            Instant::now() + crate::pressure_timeout(),
        )
    }

    fn read_at_mode_until(
        &self,
        ino: u64,
        handle: Option<u64>,
        offset: u64,
        size: usize,
        mode: CacheMode,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        if size > MAX_IO {
            return Err(Error::new(libc::EINVAL, "read exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            let io = RawFileIo::new(ino, handle, offset, size, false)?;
            if mode == CacheMode::Direct {
                return self.read_raw_until(io, mode, deadline);
            }
            if self.0.config.raw_read_batch && (1..=read_batch::MAX_COALESCED_READ).contains(&size)
            {
                return self.read_batch_or_raw_until(io, deadline);
            }
            return self.read_raw_until(io, mode, deadline);
        }
        let mut args = json!({"ino":ino,"offset":offset,"size":size});
        if let Some(fh) = handle {
            args["fh"] = json!(fh);
        }
        self.read_until(args, size, deadline)
    }

    fn read_raw_until(&self, io: RawFileIo, mode: CacheMode, deadline: Instant) -> Result<Vec<u8>> {
        self.0.read.charge(
            io.size,
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        )?;
        if self.0.config.peer_reads {
            return self.read_peers(io, deadline, mode);
        }
        self.raw_io_until(io, false, Cow::Borrowed(&[]), deadline)
    }

    pub fn write(&self, args: Value, data: &[u8]) -> Result<usize> {
        self.write_buffer(args, Cow::Borrowed(data))
    }

    /// Transfer an owned buffer to the raw HTTP body without a second copy.
    pub fn write_owned(&self, args: Value, data: Vec<u8>) -> Result<usize> {
        self.write_buffer(args, Cow::Owned(data))
    }

    /// Write an owned buffer without building a JSON value on the raw transport.
    pub fn write_at_owned(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        data: Vec<u8>,
    ) -> Result<usize> {
        if data.len() > MAX_IO {
            return Err(Error::new(libc::EINVAL, "write exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            let io = RawFileIo::new(ino, Some(fh), offset, data.len(), true)?;
            let peer = self.0.config.peer_writes && peer_write::eligible_flags(io, flags);
            if self.0.config.raw_write_batch
                && !peer
                && flags & libc::O_APPEND == 0
                && !data.is_empty()
                && data.capacity() <= write_batch::MAX_WRITE
            {
                return self.write_batch_or_raw(io, data);
            }
            return self.write_raw(io, Cow::Owned(data), peer);
        }
        self.write_owned(
            json!({"ino":ino,"fh":fh,"offset":offset,"flags":flags}),
            data,
        )
    }

    /// [`Client::write_at_owned`] bounded by an explicit absolute deadline.
    /// The <=16 KiB write cohort is skipped for the same reason as
    /// [`Client::write_at_until`]: a cohort cannot hand the owned buffer back
    /// on a transient error.
    pub fn write_at_owned_until(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        data: Vec<u8>,
        deadline: Instant,
    ) -> Result<usize> {
        if data.len() > MAX_IO {
            return Err(Error::new(libc::EINVAL, "write exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            let io = RawFileIo::new(ino, Some(fh), offset, data.len(), true)?;
            let peer = self.0.config.peer_writes && peer_write::eligible_flags(io, flags);
            return self.write_raw_within(io, Cow::Owned(data), peer, deadline);
        }
        self.write_buffer_until(
            json!({"ino":ino,"fh":fh,"offset":offset,"flags":flags}),
            Cow::Owned(data),
            deadline,
        )
    }

    /// Borrowed write used by retrying senders: the caller keeps ownership of
    /// the bytes across attempts and the transport copies once per attempt.
    /// Unlike [`Client::write_at_owned`] this skips the <=16 KiB write cohort,
    /// because a cohort cannot return the caller's buffer on a transient error.
    pub fn write_at(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        data: &[u8],
    ) -> Result<usize> {
        self.write_at_until(
            ino,
            fh,
            offset,
            flags,
            data,
            Instant::now() + crate::pressure_timeout(),
        )
    }

    /// [`Client::write_at`] bounded by an explicit absolute deadline: the
    /// inflight permit, bandwidth charge, connect, request and reply body all
    /// charge against `deadline`. A retrying sender that already spent most
    /// of its budget gets the remainder (or an immediate ETIMEDOUT), never a
    /// fresh pressure window per attempt.
    pub fn write_at_until(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        data: &[u8],
        deadline: Instant,
    ) -> Result<usize> {
        if data.len() > MAX_IO {
            return Err(Error::new(libc::EINVAL, "write exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            let io = RawFileIo::new(ino, Some(fh), offset, data.len(), true)?;
            let peer = self.0.config.peer_writes && peer_write::eligible_flags(io, flags);
            return self.write_raw_within(io, Cow::Borrowed(data), peer, deadline);
        }
        self.write_buffer_until(
            json!({"ino":ino,"fh":fh,"offset":offset,"flags":flags}),
            Cow::Borrowed(data),
            deadline,
        )
    }

    fn write_buffer(&self, args: Value, data: Cow<'_, [u8]>) -> Result<usize> {
        self.write_buffer_until(args, data, Instant::now() + crate::pressure_timeout())
    }

    fn write_buffer_until(
        &self,
        mut args: Value,
        data: Cow<'_, [u8]>,
        deadline: Instant,
    ) -> Result<usize> {
        if data.len() > MAX_IO {
            return Err(Error::new(libc::EINVAL, "write exceeds request budget"));
        }
        if self.0.config.raw_http_io {
            let io = RawFileIo::parse(&args, data.len(), true)?;
            let peer = self.0.config.peer_writes && peer_write::eligible(io, &args);
            return self.write_raw_within(io, data, peer, deadline);
        }
        self.0.write.charge(
            data.len(),
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        )?;
        args["data"] = Value::String(STANDARD.encode(&data));
        let result = self.rpc_data_until(0, "write", args, deadline)?;
        let n = result["written"]
            .as_u64()
            .ok_or_else(|| Error::new(libc::EPROTO, "missing written count"))?;
        if n > data.len() as u64 {
            return Err(Error::new(libc::EPROTO, "invalid written count"));
        }
        Ok(n as usize)
    }

    fn write_raw(&self, io: RawFileIo, data: Cow<'_, [u8]>, peer: bool) -> Result<usize> {
        self.write_raw_within(io, data, peer, Instant::now() + crate::pressure_timeout())
    }

    fn write_raw_within(
        &self,
        io: RawFileIo,
        data: Cow<'_, [u8]>,
        peer: bool,
        deadline: Instant,
    ) -> Result<usize> {
        self.0.write.charge(
            data.len(),
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        )?;
        if !peer {
            return self.write_raw_until(io, data, deadline);
        }
        let payload_len = data.len();
        let data = match data {
            Cow::Owned(payload) => RawWriteBody::Shared(payload.into()),
            Cow::Borrowed(data) => RawWriteBody::Borrowed(data),
        };
        if let Some(result) = self.peer_write(io, &data, deadline) {
            return result;
        }
        let reply =
            self.raw_io_body_until(io, true, payload_len, deadline, || data.to_http_body())?;
        Self::raw_written_count(io, reply)
    }

    fn write_raw_until(
        &self,
        io: RawFileIo,
        data: Cow<'_, [u8]>,
        deadline: Instant,
    ) -> Result<usize> {
        let reply = self.raw_io_until(io, true, data, deadline)?;
        Self::raw_written_count(io, reply)
    }

    fn raw_written_count(io: RawFileIo, reply: Vec<u8>) -> Result<usize> {
        let encoded: [u8; 8] = reply.try_into().map_err(|_| {
            Error::new(
                libc::EPROTO,
                "raw written count must be exactly eight bytes",
            )
        })?;
        let written = u64::from_le_bytes(encoded);
        if written > io.size as u64 {
            return Err(Error::new(libc::EPROTO, "invalid raw written count"));
        }
        Ok(written as usize)
    }
    pub fn upload_part(&self, id: &str, offset: u64, data: &[u8]) -> Result<u64> {
        if data.len() > MAX_IO {
            return Err(Error::new(libc::EINVAL, "upload part exceeds budget"));
        }
        let expected = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::new(libc::EFBIG, "upload offset overflow"))?;
        let deadline = Instant::now() + crate::pressure_timeout();
        self.0.write.charge(data.len(), crate::pressure_timeout())?;
        let result = self.rpc_data_until(
            0,
            "upload_part",
            json!({"id":id,"offset":offset,"data":STANDARD.encode(data)}),
            deadline,
        )?;
        let next = result["offset"]
            .as_u64()
            .ok_or_else(|| Error::new(libc::EPROTO, "missing upload offset"))?;
        if next != expected {
            return Err(Error::new(
                libc::EPROTO,
                "server acknowledged wrong upload range",
            ));
        }
        Ok(next)
    }
    /// Rendezvous ownership is deterministic and independent of process hash seeds.
    pub fn chunk_owner(&self, id: &str) -> usize {
        self.chunk_owner_in(id, 0).unwrap_or(0)
    }
    fn chunk_owner_in(&self, id: &str, first: usize) -> Option<usize> {
        self.0
            .config
            .endpoints
            .iter()
            .enumerate()
            .skip(first)
            .max_by_key(|(_, endpoint)| {
                let mut h = Sha256::new();
                h.update(id.as_bytes());
                h.update([0]);
                h.update(endpoint.as_bytes());
                let digest = h.finalize();
                u64::from_be_bytes(digest[..8].try_into().expect("eight-byte digest prefix"))
            })
            .map(|(i, _)| i)
    }
    /// Fetch an immutable verified chunk; currently used by native content clients.
    pub fn chunk(&self, id: &str) -> Result<Arc<[u8]>> {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::new(libc::EINVAL, "invalid SHA256 content ID"));
        }
        {
            let cache = self
                .0
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache lock poisoned"))?;
            if let Some(v) = cache.values.get(id) {
                return Ok(v.data.clone());
            }
        }
        // Second tier: the local ephemeral disk. A miss (or any per-entry IO
        // trouble, already folded into a miss by the store) falls through to
        // the network; a hit refills the memory tier.
        let disk_hit = match &self.0.disk_cache {
            Some(disk) => disk.get_mode(id, CacheMode::Cached)?,
            None => None,
        };
        if let Some(data) = disk_hit {
            self.0
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache lock poisoned"))?
                .insert(id.to_owned(), data.clone());
            return Ok(data);
        }
        let result = self.rpc_data_until(
            self.chunk_owner(id),
            "chunk_get",
            json!({"id":id}),
            Instant::now() + crate::pressure_timeout(),
        )?;
        let data = STANDARD
            .decode(
                result["data"]
                    .as_str()
                    .ok_or_else(|| Error::new(libc::EPROTO, "missing chunk"))?,
            )
            .map_err(|_| Error::new(libc::EPROTO, "invalid chunk encoding"))?;
        if format!("{:x}", Sha256::digest(&data)) != id.to_ascii_lowercase() {
            return Err(Error::new(libc::EIO, "chunk checksum mismatch"));
        }
        self.0.read.charge(data.len(), self.0.config.timeout)?;
        let data: Arc<[u8]> = data.into();
        self.0
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache lock poisoned"))?
            .insert(id.to_owned(), data.clone());
        // Spill to the disk tier off the caller's path: the bounded worker
        // queue never blocks this read, and a full queue simply drops the
        // entry (it is a cache).
        if let Some(disk) = &self.0.disk_cache {
            let _ = disk.put_async(id, data.clone());
        }
        Ok(data)
    }
    pub fn cache_usage(&self) -> Result<(usize, usize)> {
        let c = self
            .0
            .cache
            .lock()
            .map_err(|_| Error::new(libc::EIO, "cache lock poisoned"))?;
        Ok((c.used, c.values.len()))
    }
    /// Accounting for the local disk tier, when the operator enabled it.
    pub fn disk_cache_stat(&self) -> Option<CacheStat> {
        self.0.disk_cache.as_ref().map(LocalDiskCache::stat)
    }
    /// Client-local disk cache configuration (clean capacity + dirty staging
    /// caps); `None` when the tier is disabled. FUSE derives its writeback
    /// staging root/capacity from this.
    pub fn local_disk_cache_config(&self) -> Option<&LocalDiskCacheConfig> {
        self.0.config.local_disk_cache.as_ref()
    }
    /// Peer-read hook accounting (UC-033 A8); `None` when the local disk tier
    /// is disabled. `bytes_saved` is the extent bytes a disk hit served
    /// instead of the peer (the authority `read_plan` RPC still runs either
    /// way — the plan is where the content digests come from).
    pub fn peer_read_cache_stat(&self) -> Option<PeerReadCacheStat> {
        self.0.disk_cache.as_ref()?;
        Some(PeerReadCacheStat {
            hits: self.0.peer_cache_hits.load(Ordering::Relaxed),
            misses: self.0.peer_cache_misses.load(Ordering::Relaxed),
            bytes_saved: self.0.peer_cache_bytes.load(Ordering::Relaxed),
        })
    }
    fn note_peer_cache_hit(&self, bytes: usize) {
        self.0.peer_cache_hits.fetch_add(1, Ordering::Relaxed);
        self.0
            .peer_cache_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
    fn note_peer_cache_miss(&self) {
        self.0.peer_cache_misses.fetch_add(1, Ordering::Relaxed);
    }
    pub fn clear_cache(&self) -> Result<()> {
        {
            let mut c = self
                .0
                .cache
                .lock()
                .map_err(|_| Error::new(libc::EIO, "cache lock poisoned"))?;
            c.values.clear();
            c.order.clear();
            c.used = 0;
        }
        if let Some(disk) = &self.0.disk_cache {
            disk.clear()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_is_bounded_and_replacement_accounts_once() {
        let mut c = Cache {
            limit: 5,
            entries: 2,
            used: 0,
            values: HashMap::new(),
            order: VecDeque::new(),
            budget: None,
        };
        c.insert("a".into(), Arc::from(&b"123"[..]));
        c.insert("b".into(), Arc::from(&b"456"[..]));
        assert_eq!(c.used, 3);
        assert!(!c.values.contains_key("a"));
        c.insert("b".into(), Arc::from(&b"x"[..]));
        assert_eq!(c.used, 1);
        c.insert("huge".into(), Arc::from(&b"123456"[..]));
        assert_eq!(c.used, 1);
    }
    #[test]
    fn gate_releases_after_scope() {
        let gate = Gate {
            used: Mutex::new(0),
            changed: Condvar::new(),
            max: 1,
        };
        let first = gate.acquire(Duration::from_millis(10)).unwrap();
        assert!(gate.acquire(Duration::from_millis(1)).is_err());
        drop(first);
        assert!(gate.acquire(Duration::from_millis(1)).is_ok());
    }
    #[test]
    fn zero_rate_is_pause_not_unlimited() {
        assert_eq!(
            Rate::new(Some(0))
                .charge(1, Duration::from_secs(1))
                .unwrap_err()
                .code,
            libc::EAGAIN
        );
        assert!(Rate::new(None).charge(100, Duration::from_secs(1)).is_ok());
    }
    #[test]
    fn config_rejects_credential_urls() {
        let mut c = Config::default();
        c.endpoints = vec!["http://user:secret@localhost".into()];
        assert!(Client::new(c).is_err());
    }
    #[test]
    fn ownership_is_stable() {
        let mut c = Config::default();
        c.endpoints = vec!["http://a".into(), "http://b".into(), "http://c".into()];
        let c = Client::new(c).unwrap();
        assert_eq!(c.chunk_owner("test"), c.chunk_owner("test"));
        let owners: std::collections::HashSet<_> =
            (0..100).map(|i| c.chunk_owner(&i.to_string())).collect();
        assert_eq!(owners.len(), 3);
    }

    #[test]
    fn reply_body_read_errors_follow_the_c11_mapping_table() {
        use std::io::{Error as IoError, ErrorKind};
        // Real deadlines keep their retryable-but-distinct ETIMEDOUT.
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let error = Client::body_read_error(&IoError::from(kind), "probe");
            assert_eq!(error.code, libc::ETIMEDOUT, "{kind:?}");
            assert_eq!(error.message, "probe");
        }
        // A broken reply body (reset/truncation/EOF) is transport pressure:
        // EHOSTUNREACH is retryable in every caller, EIO is terminal (the
        // FUSE writeback queue quarantines the inode on it).
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::UnexpectedEof,
            ErrorKind::BrokenPipe,
            ErrorKind::Other,
        ] {
            let error = Client::body_read_error(&IoError::from(kind), "probe");
            assert_eq!(error.code, libc::EHOSTUNREACH, "{kind:?}");
            assert_ne!(error.code, libc::EIO, "{kind:?}");
        }
    }

    #[test]
    fn truncated_raw_reply_body_is_retryable_not_eio() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            // Announce an 8-byte body, deliver three bytes, close early.
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: 8\r\n\r\nabc",
            );
            let _ = stream.flush();
        });
        let response = reqwest::blocking::Client::new()
            .get(format!("http://{address}/api/v1/data"))
            .send()
            .unwrap();
        let error = Client::read_raw_response(response, 8).unwrap_err();
        assert_eq!(error.code, libc::EHOSTUNREACH, "{}", error.message);
        assert_ne!(error.code, libc::EIO);
        server.join().unwrap();
    }

    #[test]
    fn stalled_raw_reply_body_is_a_timeout_not_eio() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: 8\r\n\r\nab",
            );
            let _ = stream.flush();
            // Hold the incomplete body open so the client deadline fires.
            std::thread::sleep(Duration::from_secs(2));
        });
        let response = reqwest::blocking::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap()
            .get(format!("http://{address}/api/v1/data"))
            .send()
            .unwrap();
        let error = Client::read_raw_response(response, 8).unwrap_err();
        assert_eq!(error.code, libc::ETIMEDOUT, "{}", error.message);
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn percent_budget_is_derived_and_capped() {
        let client = Client::new(Config {
            cache_percent: 10,
            cache_bytes: 0,
            ..Default::default()
        })
        .unwrap();
        let limit = client.memory_budget().limit();
        assert_eq!(limit, client.cache_bytes());
        if let Some(total) = node_memory_bytes() {
            assert_eq!(limit, total / 100 * 10);
        }
        // An explicit smaller value wins.
        let client = Client::new(Config {
            cache_bytes: 32 * 1024 * 1024,
            cache_percent: 90,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(client.cache_bytes(), 32 * 1024 * 1024);
        // An explicit larger value is capped by the percentage.
        if let Some(total) = node_memory_bytes() {
            let client = Client::new(Config {
                cache_bytes: total,
                cache_percent: 1,
                ..Default::default()
            })
            .unwrap();
            assert_eq!(client.cache_bytes(), total / 100);
        }
    }

    #[test]
    fn memory_budget_is_strict_and_guard_drop_releases() {
        let budget = MemoryBudget::new(100);
        let first = budget.try_reserve(60).unwrap();
        assert_eq!(budget.used(), 60);
        assert!(budget.try_reserve(41).is_none());
        let second = budget.try_reserve(40).unwrap();
        assert_eq!(budget.used(), 100);
        drop(first);
        assert_eq!(budget.used(), 40);
        assert!(budget.try_reserve(60).is_some());
        drop(second);
        // Blocking reservation respects a deadline when nothing frees.
        let _held = budget.try_reserve(100).unwrap();
        assert!(budget
            .reserve(1, Some(Instant::now() + Duration::from_millis(20)))
            .is_none());
        assert!(budget.reserve(101, None).is_none());
    }

    #[test]
    fn read_cache_shares_identical_content_and_reserves_once() {
        let budget = MemoryBudget::new(1024);
        let mut cache = Cache {
            limit: 1024,
            entries: 8,
            used: 0,
            values: HashMap::new(),
            order: VecDeque::new(),
            budget: Some(budget.clone()),
        };
        let content: Arc<[u8]> = Arc::from(&b"same-bytes"[..]);
        cache.insert("sha256:aa".into(), content.clone());
        cache.insert("sha256:aa".into(), content.clone());
        assert_eq!(cache.values.len(), 1, "content id must have one entry");
        assert_eq!(cache.used, content.len());
        assert_eq!(budget.used(), content.len(), "one reservation per content");
        let shared = cache.values.get("sha256:aa").unwrap().data.clone();
        assert!(
            Arc::ptr_eq(&shared, &content),
            "identical content is shared"
        );
    }

    #[test]
    fn read_cache_evicts_itself_under_shared_pressure() {
        let budget = MemoryBudget::new(20);
        let mut cache = Cache {
            limit: 20,
            entries: 8,
            used: 0,
            values: HashMap::new(),
            order: VecDeque::new(),
            budget: Some(budget.clone()),
        };
        // Another component (e.g. the writeback queue reservation) holds most
        // of the budget: the cache must not exceed it and simply skips.
        let external = budget.try_reserve(15).unwrap();
        cache.insert("a".into(), Arc::from(&[1u8; 10][..]));
        assert!(cache.values.is_empty(), "cache must not overcommit");
        assert_eq!(budget.used(), 15);
        drop(external);
        cache.insert("b".into(), Arc::from(&[2u8; 10][..]));
        cache.insert("c".into(), Arc::from(&[3u8; 10][..]));
        assert_eq!(cache.used, 20);
        assert_eq!(budget.used(), 20);
        cache.insert("d".into(), Arc::from(&[4u8; 10][..]));
        assert_eq!(cache.used, 20);
        assert_eq!(budget.used(), 20);
        assert!(
            !cache.values.contains_key("b"),
            "LRU entry evicted to stay inside the shared budget"
        );
        assert!(cache.values.contains_key("d"));
    }
}

/// B12 2026-11-19: the CLI's JSON transport hardening, proven against a real
/// TCP boundary. The stub authority resets the first connection (peer RST via
/// SO_LINGER 0) and answers subsequent ones, exactly the idle-pruner/NAT
/// signature that failed idempotent `dtfs du` on the dedicated node.
#[cfg(test)]
mod rpc_retry_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy)]
    enum Behavior {
        Reset,
        Reply(&'static str),
        /// Accept, consume the request and never answer: a dropped data
        /// plane (iptables DROP) or a wedged authority. The stub holds the
        /// connection open for the rest of its window.
        Silent,
    }

    fn read_request(stream: &mut TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut received = Vec::new();
        let mut byte = [0u8; 1];
        while !received.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).is_err() || received.len() > 8192 {
                return;
            }
            received.push(byte[0]);
        }
        let headers = String::from_utf8_lossy(&received).to_ascii_lowercase();
        let len = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length: ")
                    .and_then(|value| value.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        let _ = stream.read_exact(&mut body);
    }

    /// RST on close: SO_LINGER with a zero timeout discards the socket.
    /// (`TcpStream::set_linger` is still unstable; the raw sockopt is the
    /// stable equivalent.)
    fn reset(stream: TcpStream) {
        use std::os::fd::AsRawFd;
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the fd is a live socket owned by `stream`; the option
        // struct and length match SO_LINGER's ABI.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
        drop(stream);
    }

    fn reply(mut stream: TcpStream, body: &'static str) {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    /// Stub authority: connection i runs `behaviors[i]` (the last behavior
    /// repeats). With `stop_after` the thread exits after serving that many
    /// connections; otherwise it keeps accepting for `window` so a test can
    /// observe how many attempts (if any) a client actually makes.
    fn stub(
        behaviors: Vec<Behavior>,
        window: Duration,
        stop_after: Option<usize>,
    ) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = connections.clone();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + window;
            let mut index = 0usize;
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        seen.fetch_add(1, Ordering::AcqRel);
                        let behavior = behaviors
                            .get(index)
                            .copied()
                            .or_else(|| behaviors.last().copied())
                            .unwrap_or(Behavior::Reset);
                        index += 1;
                        read_request(&mut stream);
                        match behavior {
                            Behavior::Reset => reset(stream),
                            Behavior::Reply(body) => reply(stream, body),
                            Behavior::Silent => {
                                // Hold the request open without an answer for
                                // the rest of the stub window.
                                std::thread::sleep(
                                    deadline.saturating_duration_since(Instant::now()),
                                );
                                drop(stream);
                            }
                        }
                        if stop_after.is_some_and(|limit| index >= limit) {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{address}"), connections, handle)
    }

    fn retrying_client(endpoint: &str, retries: u32, budget: Duration) -> Client {
        Client::new(Config {
            endpoints: vec![endpoint.to_owned()],
            timeout: Duration::from_secs(2),
            rpc_retry: RpcRetry { retries, budget },
            ..Config::default()
        })
        .unwrap()
    }

    const STATUS_OK: &str = r#"{"ok":true,"result":{"raw_http_io":true}}"#;
    const STAT_OK: &str = r#"{"ok":true,"result":{"ino":1,"kind":"dir","size":0,"mode":16877,"uid":0,"gid":0,"nlink":2,"atime_ns":0,"mtime_ns":0,"ctime_ns":0}}"#;
    const READ_OK: &str = r#"{"ok":true,"result":{"data":"YWJj"}}"#;

    #[test]
    fn safe_op_list_covers_reads_and_excludes_every_mutation() {
        for op in [
            "stat",
            "read",
            "list",
            "readlink",
            "statfs",
            "usage",
            "status",
            "acl_get",
            "xattr_get",
            "xattr_list",
            "snapshots",
            "snapshot_list",
            "snapshot_status",
        ] {
            assert!(is_idempotent_rpc(op), "{op}");
        }
        for op in [
            "mkdir",
            "unlink",
            "rmdir",
            "rename",
            "clone",
            "create",
            "symlink",
            "mknod",
            "link",
            "truncate",
            "setattr",
            "write",
            "fallocate",
            "acl_set",
            "xattr_set",
            "xattr_remove",
            "snapshot",
            "snapshot_delete",
            "snapshot_begin",
            "snapshot_commit",
            "upload_begin",
            "upload_commit",
            "upload_abort",
            "refresh",
            "fsync",
            "open",
            "close",
        ] {
            assert!(!is_idempotent_rpc(op), "{op}");
        }
    }

    #[test]
    fn idempotent_rpc_reconnects_and_resends_after_a_reset() {
        let (endpoint, connections, server) = stub(
            vec![Behavior::Reset, Behavior::Reply(STATUS_OK)],
            Duration::from_millis(800),
            Some(2),
        );
        let client = retrying_client(&endpoint, MAX_IDEMPOTENT_RETRIES, Duration::from_secs(2));
        let reply = client.rpc_idempotent("status", json!({})).unwrap();
        assert_eq!(reply["raw_http_io"], true);
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            2,
            "one reset connection + one successful resend"
        );
    }

    #[test]
    fn idempotent_stat_and_read_resend_after_a_reset() {
        let (endpoint, connections, server) = stub(
            vec![
                Behavior::Reset,
                Behavior::Reply(STAT_OK),
                Behavior::Reset,
                Behavior::Reply(READ_OK),
            ],
            Duration::from_millis(800),
            Some(4),
        );
        let client = retrying_client(&endpoint, MAX_IDEMPOTENT_RETRIES, Duration::from_secs(2));
        // Each operation RSTs once and then answers on a fresh connection.
        let stat = client.stat_idempotent("/work").unwrap();
        assert_eq!(stat.ino, 1);
        let bytes = client
            .read_idempotent(json!({"ino": 1, "offset": 0, "size": 3}), 3)
            .unwrap();
        assert_eq!(bytes, b"abc");
        server.join().unwrap();
        assert_eq!(connections.load(Ordering::Acquire), 4);
    }

    #[test]
    fn namespace_mutations_keep_one_shot_semantics() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Reset], Duration::from_millis(300), None);
        let client = retrying_client(&endpoint, MAX_IDEMPOTENT_RETRIES, Duration::from_secs(2));
        let error = client.rpc("mkdir", json!({"path": "/x"})).unwrap_err();
        assert!(is_transport_retryable(&error), "{}", error.message);
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            1,
            "a namespace mutation must never be resent"
        );
        assert!(
            !error.message.contains("attempt(s)"),
            "no retry wrapper on a one-shot op: {}",
            error.message
        );
        // The idempotent entry point refuses mutation ops structurally.
        let error = client
            .rpc_idempotent("mkdir", json!({"path": "/x"}))
            .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
    }

    #[test]
    fn retry_allowance_is_bounded_and_surfaces_attempts() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Reset], Duration::from_millis(500), None);
        let client = retrying_client(&endpoint, MAX_IDEMPOTENT_RETRIES, Duration::from_secs(2));
        let error = client.rpc_idempotent("status", json!({})).unwrap_err();
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            3,
            "first attempt plus exactly two retries"
        );
        assert_eq!(error.code, libc::EHOSTUNREACH);
        assert!(error.message.contains("status"), "{}", error.message);
        assert!(
            error.message.contains("after 3 attempt(s)"),
            "exhaustion must name the operation and attempts: {}",
            error.message
        );
        assert!(
            error.message.contains("DTFS request failed")
                || error.message.contains("response read failed"),
            "the transport cause must survive: {}",
            error.message
        );
    }

    #[test]
    fn disabled_policy_is_exactly_one_attempt() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Reset], Duration::from_millis(300), None);
        let client = retrying_client(&endpoint, 0, Duration::ZERO);
        assert!(client.rpc_idempotent("list", json!({"path": "/"})).is_err());
        server.join().unwrap();
        assert_eq!(connections.load(Ordering::Acquire), 1);
        // A policy that asks for retries without a budget is a config error.
        let invalid = Config {
            endpoints: vec![endpoint],
            rpc_retry: RpcRetry {
                retries: 1,
                budget: Duration::ZERO,
            },
            ..Config::default()
        };
        assert!(Client::new(invalid).is_err());
        let over = Config {
            rpc_retry: RpcRetry {
                retries: MAX_IDEMPOTENT_RETRIES + 1,
                budget: Duration::from_secs(1),
            },
            ..Config::default()
        };
        assert!(Client::new(over).is_err());
    }

    fn raw_client(endpoint: &str) -> Client {
        Client::new(Config {
            endpoints: vec![endpoint.to_owned()],
            raw_http_io: true,
            raw_read_batch: false,
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap()
    }

    /// A dropped data plane (iptables DROP on the data port) must fail a raw
    /// read inside its configured budget. B10 w15/w16: a clone readpage sat
    /// uninterruptible for 20+ minutes because the daemon-side data-plumbing
    /// never returned; SIGKILL cannot end a kernel page wait.
    #[test]
    fn raw_reads_fail_within_the_explicit_deadline_on_a_dead_plane() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Silent], Duration::from_millis(900), None);
        let client = raw_client(&endpoint);
        let started = Instant::now();
        let error = client
            .read_at_until(7, None, 0, 4096, Instant::now() + Duration::from_millis(250))
            .unwrap_err();
        assert_eq!(error.code, libc::ETIMEDOUT, "{}", error.message);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "read outlived its deadline: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
        assert_eq!(connections.load(Ordering::Acquire), 1);
    }

    /// Same fail-closed requirement for the writeback retry loop's transport
    /// call: a retrying sender passes one absolute deadline, not a fresh
    /// pressure window per attempt.
    #[test]
    fn raw_writes_fail_within_the_explicit_deadline_on_a_dead_plane() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Silent], Duration::from_millis(900), None);
        let client = raw_client(&endpoint);
        let started = Instant::now();
        let error = client
            .write_at_until(
                7,
                9,
                0,
                0,
                b"hello",
                Instant::now() + Duration::from_millis(250),
            )
            .unwrap_err();
        assert_eq!(error.code, libc::ETIMEDOUT, "{}", error.message);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "write outlived its deadline: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
        assert_eq!(connections.load(Ordering::Acquire), 1);
    }

    /// A request whose budget was consumed while it waited (for example in a
    /// FUSE worker queue) fails immediately instead of starting a fresh
    /// transport window against the dead plane.
    #[test]
    fn expired_data_deadlines_fail_without_touching_the_transport() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::Silent], Duration::from_millis(200), None);
        let client = raw_client(&endpoint);
        let expired = Instant::now() - Duration::from_millis(1);
        let started = Instant::now();
        let read = client.read_at_until(7, None, 0, 4096, expired).unwrap_err();
        assert_eq!(read.code, libc::ETIMEDOUT);
        let write = client
            .write_at_until(7, 9, 0, 0, b"hello", expired)
            .unwrap_err();
        assert_eq!(write.code, libc::ETIMEDOUT);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "expired requests still paid transport time: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
        assert_eq!(connections.load(Ordering::Acquire), 0);
    }

    // P1-9: rpc_with_gate and raw_io_body_until must cap per-request HTTP
    // timeout to config.timeout instead of stretching to pressure_timeout().
    #[test]
    fn rpc_and_raw_io_cap_per_request_timeout_to_config_timeout() {
        let (endpoint, _connections, server) =
            stub(vec![Behavior::Silent], Duration::from_millis(900), None);
        let client = Client::new(Config {
            endpoints: vec![endpoint],
            raw_http_io: true,
            timeout: Duration::from_millis(200),
            ..Config::default()
        })
        .unwrap();

        let started = Instant::now();
        let rpc_err = client.rpc("status", json!({})).unwrap_err();
        assert_eq!(rpc_err.code, libc::ETIMEDOUT, "{}", rpc_err.message);
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "rpc stretched past config.timeout: {:?}",
            started.elapsed()
        );

        let started = Instant::now();
        let read_err = client.read_at(7, None, 0, 4).unwrap_err();
        assert_eq!(read_err.code, libc::ETIMEDOUT, "{}", read_err.message);
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "raw read stretched past config.timeout: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
    }

    // P2-6: invalid bearer tokens are rejected upfront in Client::new.
    #[test]
    fn client_new_rejects_invalid_bearer_tokens() {
        for bad in ["bad\ntoken", "bad\rtoken", "bad\x00token"] {
            let err = Client::new(Config {
                token: bad.into(),
                ..Config::default()
            })
            .err()
            .expect("invalid token must fail Client::new");
            assert_eq!(err.code, libc::EINVAL, "{bad:?}");
        }
    }

    // P2-8: Gate::acquire zero vs nonzero timeout errno + recheck on timeout,
    // status_error 400/507 mapping, and idempotent_until budget preservation.
    #[test]
    fn gate_status_error_and_idempotent_budget_edge_cases() {
        let gate = Gate::new(1);
        let held = gate.acquire(Duration::from_millis(10)).unwrap();
        assert_eq!(gate.acquire(Duration::ZERO).err().unwrap().code, libc::EAGAIN);
        assert_eq!(
            gate.acquire(Duration::from_millis(10)).err().unwrap().code,
            libc::ETIMEDOUT
        );
        drop(held);

        assert_eq!(
            Client::status_error(StatusCode::BAD_REQUEST).code,
            libc::EINVAL
        );
        assert_eq!(
            Client::status_error(StatusCode::INSUFFICIENT_STORAGE).code,
            libc::ENOSPC
        );

        // idempotent_until must preserve the transport error if sleeping
        // consumes the remaining budget instead of overwriting it with
        // ETIMEDOUT("request deadline expired").
        let client = Client::new(Config {
            timeout: Duration::from_secs(1),
            rpc_retry: RpcRetry {
                retries: 2,
                budget: Duration::from_millis(10),
            },
            ..Config::default()
        })
        .unwrap();
        let err = client
            .idempotent_until::<()>("status", Duration::from_secs(1), |_| {
                Err(Error::new(libc::ECONNRESET, "peer reset"))
            })
            .unwrap_err();
        assert_eq!(
            err.code,
            libc::ECONNRESET,
            "overslept retry must preserve original transport errno: {}",
            err.message
        );
        assert!(err.message.contains("peer reset"), "{}", err.message);
    }

    #[test]
    fn json_stat_xattr_hint_defaults_to_zero_and_decodes_when_present() {
        let legacy = br#"{"ok":true,"result":{"ino":7,"kind":"file","size":12,"mode":420,"uid":0,"gid":0,"nlink":1,"atime_ns":1,"mtime_ns":2,"ctime_ns":3}}"#;
        let stat = Client::decode_stat_response(StatusCode::OK, legacy).unwrap();
        assert_eq!(stat.ino, 7);
        assert_eq!(stat.xattr_hint, XATTR_HINT_UNKNOWN);

        let with_hint = br#"{"ok":true,"result":{"ino":8,"kind":"file","size":12,"mode":420,"uid":0,"gid":0,"nlink":1,"atime_ns":1,"mtime_ns":2,"ctime_ns":3,"xattr_hint":1}}"#;
        let stat = Client::decode_stat_response(StatusCode::OK, with_hint).unwrap();
        assert_eq!(stat.ino, 8);
        assert_eq!(stat.xattr_hint, XATTR_HINT_NONE);
    }
}
