//! Production-grade Linux 6.0–6.18+ Direct-BOS FUSE v2 Filesystem Adapter (`DtfsFuseV2`).
//!
//! Architecture invariants:
//! - **Zero data bytes through `dtfs-server`**: all reads/writes/digests execute
//!   directly against `DirectDataPlane` (embedded `dtfs_clientd::write_buf::DataEngine`
//!   or optional shared external `dtfs-clientd` over DTF1 loopback).
//! - **Async HTTP/2 gRPC metadata only**: uses `dtfs_client::FuseClient` native
//!   async RPCs on the shared Tokio runtime (starts at 1 HTTP/2 connection, scales
//!   on demand up to `rpc_max_connections`).
//! - **64-shard metadata & handle tables**: zero global mutexes; no `std::sync::RwLock`
//!   guard is ever held across `.await`.
//! - **Red-Line #2 compliance**: `FUSE_PASSTHROUGH` (6.9+) is strictly gated to
//!   `O_RDONLY`, non-`O_DIRECT`, zero active writers, zero dirty/pending chunks,
//!   and complete single-chunk Tier-3 NVMe CAS files; `setattr(size|mtime)`,
//!   `fallocate`, `fsync`, and `copy_file_range` enforce strict per-inode ordering
//!   barriers.
//! - **Adaptive coherence (`CoherenceMode`)**: supports runtime `SingleWriter` ↔
//!   `SharedCoherent` transitions (`recall_to_shared`, `promote_single_writer`,
//!   `apply_remote_invalidation`, `apply_full_resync`).

use super::abi::{
    mode_to_dtype, DirentBuf, FuseAccessIn, FuseAttr, FuseAttrOut, FuseCopyFileRangeIn,
    FuseCreateIn, FuseCreateOut, FuseDirentPlus, FuseEntryOut, FuseFallocateIn, FuseFlushIn,
    FuseForgetOne, FuseFsyncIn, FuseGetattrIn, FuseInitConfig, FuseIoctlIn, FuseKstatfs,
    FuseLseekIn, FuseMkdirIn, FuseMknodIn, FuseOpenIn, FuseOpenOut, FuseReadIn, FuseReleaseIn,
    FuseSetattrIn, FuseSetxattrIn, FuseStatx, FuseStatxIn, FuseStatxOut, FuseSxTime, FuseWriteIn,
    NegotiatedCaps, FATTR_ATIME, FATTR_ATIME_NOW, FATTR_CTIME, FATTR_FH, FATTR_GID,
    FATTR_KILL_SUIDGID, FATTR_LOCKOWNER, FATTR_MODE, FATTR_MTIME, FATTR_MTIME_NOW, FATTR_SIZE,
    FATTR_UID, FICLONE, FICLONERANGE, FOPEN_CACHE_DIR, FOPEN_DIRECT_IO, FOPEN_KEEP_CACHE,
    FOPEN_NOFLUSH, FOPEN_PARALLEL_DIRECT_WRITES, FOPEN_PASSTHROUGH, FUSE_FSYNC_FDATASYNC,
    FUSE_OPEN_KILL_SUIDGID, FUSE_RENAME_EXCHANGE, FUSE_RENAME_WHITEOUT, FUSE_ROOT_ID,
    FUSE_WRITE_KILL_SUIDGID, STATX_BASIC_STATS,
};
use super::coherence::{
    extract_coherence_listen_from_status, resolve_coherence_endpoints, spawn_coherence_tasks,
    wire_to_local_mode, CoherenceClient, CoherenceClientConfig, CoherenceTarget,
    RegisterLeaseOutcome,
};
use super::data_plane::{DataPlaneMode, DirectDataPlane};
use super::dev_fuse::{
    BoxFuture, FuseHandler, FuseNotifier, FuseSession, FuseSessionConfig, IoctlReply, ReadReply,
    RequestContext, XattrReply,
};
use super::dtf1_client::Dtf1DataClient;
use super::http_obs::{serve_http_obs, CapsSnapshot, HttpObsState};
use super::meta_cache::{
    monotonic_now_us, CompactDirEntry, CompactStat, DirLookupResult, InodeMeta, MetaCache,
    MetaCacheConfig, OpenIoMode, META_CACHE_SHARDS,
};
use super::metrics::FuseV2Metrics;
use super::positive_lease::{now_ns as lease_now, PositiveLease};
use super::mount::{FuseMount, MountConfig};
use super::passthrough::{can_use_passthrough, PassthroughManager, DEFAULT_MAX_PASSTHROUGH_FDS};
use bytes::Bytes;
use dtfs_client::{
    AsyncMetaBatcher, ClaimGrant, CookieEntry, FileStat, FuseClient, LocalServerFfi, MetaOp,
    MetaOutcome, CLAIM_RENEW_INTERVAL,
};
use dtfs_clientd::bos_pool::BosPool;
use dtfs_clientd::cache::CacheManager;
use dtfs_clientd::config::Config as ClientdConfig;
use dtfs_clientd::meta_client::{
    LocalDirectAuthority, LocalServerFfi as ClientdLocalServerFfi, MetaClient,
};
use dtfs_clientd::metrics::Metrics as ClientdMetrics;
use dtfs_clientd::qos::{ClientQosController, LocalQosLimits};
use dtfs_clientd::rss_governor::{
    resolve_max_rss_bytes, RssGovernor, RssGovernorHooks, RssPressureLevel,
    DEFAULT_FUSE_MAX_RSS_BYTES,
};
use dtfs_clientd::write_buf::DataEngine;
use dtfs_proto_types::direct::{
    DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectCommitBatchReply,
    DirectCommitBatchRequest, DirectMtimeMode, DirectReadPlanBatchReply,
    DirectReadPlanBatchRequest, DirectStorageLayout, DirectUploadLeaseReply,
    DirectUploadLeaseRequest, EffectiveMountPolicy, QuotaHeadroom,
};
use dtfs_proto_types::constants::{CHUNK, DIGEST_XATTR};
use dtfs_proto_types::dentry::{decode as linux_name, encode as dentry_name};
use dtfs_proto_types::{now_ns, Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Notify};

const DEFAULT_BLKSIZE: u32 = 4096;
const SPLICE_MIN_READ_BYTES: u32 = 32 * 1024;
const LIST_COOKIE_PAGE_LIMIT: u32 = 1024;
const RECALL_TOTAL_BUDGET: Duration = Duration::from_millis(1_100);
const RECALL_SYNCFS_TIMEOUT: Duration = Duration::from_millis(450);
const RECALL_INFLIGHT_DRAIN_TIMEOUT: Duration = Duration::from_millis(150);
const FULL_RESYNC_KERNEL_INVAL_CAP: usize = 4096;
const NOTIFY_QUEUE_CAP: usize = 4096;
const BG_TASK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const CLAIM_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_COHERENCE_LEASE_TTL_SECS: u64 = 60;
const SHARED_COHERENT_MAX_TTL: Duration = Duration::from_millis(50);
const SINGLE_WRITER_MAX_TTL: Duration = Duration::from_secs(30);
/// Frozen per-RPC item ceiling enforced by `dtfs-server` (`MetadataBatch`).
const CLOSE_BATCH_MAX_ITEMS: usize = dtfs_client::MAX_BATCH_ITEMS;
/// Queue depth threshold that triggers immediate close dispatch without waiting for the 2ms window.
const CLOSE_BATCH_IMMEDIATE_FLUSH_ITEMS: usize = 64;
/// Maximum concurrently in-flight `MetadataBatch(Close)` RPCs (up to 4 × 64 = 256 handles in flight).
const CLOSE_BATCH_MAX_CONCURRENCY: usize = 4;
/// Hard cap on queued handles in `CloseBatcher` before applying backpressure to callers.
const CLOSE_BATCH_QUEUE_CAP: usize = 16_384;
const CLOSE_BATCH_FLUSH_WINDOW: Duration = Duration::from_millis(2);
const CLOSE_RETRY_MAX_ATTEMPTS: usize = 3;
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(15);
/// Default soft ceiling on kernel-pinned inodes before proactive cold regular-file dentry
/// reclaim (`FUSE_NOTIFY_INVAL_ENTRY`, `force_unhash = true`) bounds dcache + `MetaCache` RSS.
pub const DEFAULT_MAX_PINNED_INODES: usize = 131_072;
/// Environment variable overriding [`DEFAULT_MAX_PINNED_INODES`] (`0` disables proactive reclaim).
pub const MAX_PINNED_INODES_ENV: &str = "DTFS_FUSE_MAX_PINNED_INODES";
const PROACTIVE_RECLAIM_MIN_AGE: Duration = Duration::from_secs(30);
// Budget at most eight 512-entry optional batches, including the one the
// notifier is processing. Keep the rest of the queue for coherent invalidations.
const PROACTIVE_RECLAIM_MAX_PER_TICK: usize = 512;
const PROACTIVE_NOTIFY_WINDOW: usize = 8;
const PROACTIVE_RECLAIM_COALESCE: Duration = Duration::from_millis(5);
const PROACTIVE_INLINE_INTERVAL: Duration = Duration::from_millis(1);
const PROACTIVE_RECLAIM_FAST_INTERVAL: Duration = Duration::from_secs(2);
const HEAP_TRIM_INTERVAL: Duration = Duration::from_secs(30);

fn default_max_pinned_inodes() -> usize {
    match std::env::var(MAX_PINNED_INODES_ENV) {
        Ok(raw) => raw
            .trim()
            .parse::<usize>()
            .unwrap_or(DEFAULT_MAX_PINNED_INODES),
        Err(_) => DEFAULT_MAX_PINNED_INODES,
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
extern "C" {
    fn malloc_trim(pad: libc::size_t) -> libc::c_int;
}

#[inline]
fn trim_glibc_heap_now() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = malloc_trim(0);
    }
}

/// Apply Linux glibc `mallopt` arena and trim/mmap thresholds at FUSE v2 mount startup
/// to minimize multi-worker RSS fragmentation (errors are ignored gracefully).
#[inline]
fn tune_glibc_allocator_for_fuse_mount() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = libc::mallopt(libc::M_ARENA_MAX, 4);
        let _ = libc::mallopt(libc::M_TRIM_THRESHOLD, 128 * 1024);
        let _ = libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
    }
}
/// Constant kernel `FuseEntryOut.generation` (DTFS never reuses inode numbers;
/// changing `FuseEntryOut.generation` for a live inode causes Linux `fuse_iget`
/// to mark the inode stale). Content version tracking lives in `MetaCache`.
const FUSE_INODE_INCARNATION: u64 = 1;

/// Runtime cache-coherence mode for [`DtfsFuseV2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoherenceMode {
    /// Single-writer / exclusive fast mode: full `metadata_ttl` (up to 30s),
    /// directory & negative caching, `FOPEN_KEEP_CACHE`, `FOPEN_CACHE_DIR`,
    /// `FUSE_PASSTHROUGH`, and `ReadPlanCache` hits.
    SingleWriter = 0,
    /// Multi-client coherent mode: short TTL (<= 200ms), flush on `FLUSH`/`RELEASE`,
    /// generation-verified reads (`min_generation = Some(u64::MAX)`), no negative
    /// dentry caching, no `FOPEN_CACHE_DIR`, and no stale `FOPEN_KEEP_CACHE` on clean RO opens.
    SharedCoherent = 1,
}

impl CoherenceMode {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::SingleWriter,
            _ => Self::SharedCoherent,
        }
    }

    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleWriter => "single_writer",
            Self::SharedCoherent => "shared_coherent",
        }
    }
}

/// Default hard open regular-file handle cap (`EMFILE` on overflow).
pub const DEFAULT_MAX_OPEN_HANDLES: usize = 16_384;
/// Default hard open directory handle cap (`EMFILE` on overflow).
pub const DEFAULT_MAX_OPEN_DIR_HANDLES: usize = 4_096;
/// Default hard unlinked `O_TMPFILE` cap (`EMFILE` on overflow).
pub const DEFAULT_MAX_UNLINKED_TMPFILES: usize = 4_096;
/// Quota low-headroom byte threshold (16 MiB): auto-switches to sync pre-commit barrier.
pub const QUOTA_LOW_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;
/// Quota low-headroom inode threshold (64 files): auto-switches to sync pre-commit barrier.
pub const QUOTA_LOW_HEADROOM_INODES: u64 = 64;

/// Controls whether `statfs(2)` reports global filesystem capacity or mounted-subtree usage
/// (matching `dtfs.ko`'s `statfs_usage=mount_root|global`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatfsUsageMode {
    #[default]
    Global,
    MountRoot,
}

impl StatfsUsageMode {
    pub fn parse(raw: &str) -> std::result::Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "mount_root" | "mount-root" | "subtree" => Ok(Self::MountRoot),
            other => Err(format!(
                "invalid --statfs-usage {other:?}; expected 'mount_root' or 'global'"
            )),
        }
    }
}

/// Tracks server-pushed [`QuotaHeadroom`] plus local uncommitted deltas and optional CLI
/// `--quota-bytes`/`--quota-files` limits so `write(2)`/`create(2)`/`truncate(2)` switch to
/// synchronous pre-commit barriers whenever remaining headroom drops to `<= 16 MiB` or `<= 64`
/// files, returning exact `EDQUOT`/`ENOSPC` synchronously (parity with `dtfs.ko`).
pub struct QuotaHeadroomTracker {
    server: RwLock<Option<QuotaHeadroom>>,
    local_quota_bytes: AtomicU64,
    local_quota_files: AtomicU64,
    uncommitted_bytes: AtomicI64,
    uncommitted_inodes: AtomicI64,
}

impl QuotaHeadroomTracker {
    pub fn new(local_quota_bytes: u64, local_quota_files: u64) -> Self {
        Self {
            server: RwLock::new(None),
            local_quota_bytes: AtomicU64::new(local_quota_bytes),
            local_quota_files: AtomicU64::new(local_quota_files),
            uncommitted_bytes: AtomicI64::new(0),
            uncommitted_inodes: AtomicI64::new(0),
        }
    }

    pub fn update_from_server(&self, headroom: &QuotaHeadroom) {
        *self.server.write().unwrap_or_else(|p| p.into_inner()) = Some(headroom.clone());
        self.uncommitted_bytes.store(0, Ordering::Release);
        self.uncommitted_inodes.store(0, Ordering::Release);
    }

    pub fn update_policy_limits(&self, quota_bytes: u64, quota_inodes: u64) {
        if quota_bytes > 0 {
            let cur = self.local_quota_bytes.load(Ordering::Acquire);
            let next = if cur == 0 { quota_bytes } else { cur.min(quota_bytes) };
            self.local_quota_bytes.store(next, Ordering::Release);
        }
        if quota_inodes > 0 {
            let cur = self.local_quota_files.load(Ordering::Acquire);
            let next = if cur == 0 {
                quota_inodes
            } else {
                cur.min(quota_inodes)
            };
            self.local_quota_files.store(next, Ordering::Release);
        }
    }

    #[inline]
    pub fn note_local_bytes_delta(&self, delta: i64) {
        if delta != 0 {
            self.uncommitted_bytes.fetch_add(delta, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_local_inodes_delta(&self, delta: i64) {
        if delta != 0 {
            self.uncommitted_inodes.fetch_add(delta, Ordering::Relaxed);
        }
    }

    /// Check whether a local CLI quota override (`--quota-bytes` / `--quota-files`) is already
    /// strictly exceeded by `used + uncommitted + add`.
    pub fn check_local_quota(&self, add_bytes: u64, add_inodes: u64) -> std::result::Result<(), i32> {
        let local_b = self.local_quota_bytes.load(Ordering::Acquire);
        let local_f = self.local_quota_files.load(Ordering::Acquire);
        if local_b == 0 && local_f == 0 {
            return Ok(());
        }
        let srv = self.server.read().unwrap_or_else(|p| p.into_inner()).clone();
        let base_bytes = srv.as_ref().map_or(0, |s| s.bytes_used);
        let base_inodes = srv.as_ref().map_or(0, |s| s.inodes_used);
        let delta_b = self.uncommitted_bytes.load(Ordering::Relaxed).max(0) as u64;
        let delta_f = self.uncommitted_inodes.load(Ordering::Relaxed).max(0) as u64;
        if local_b > 0
            && add_bytes > 0
            && base_bytes
                .saturating_add(delta_b)
                .saturating_add(add_bytes)
                > local_b
        {
            return Err(libc::EDQUOT);
        }
        if local_f > 0
            && add_inodes > 0
            && base_inodes
                .saturating_add(delta_f)
                .saturating_add(add_inodes)
                > local_f
        {
            return Err(libc::EDQUOT);
        }
        Ok(())
    }

    /// Returns `true` when remaining quota headroom is `<= 16 MiB` or `<= 64` files (or server
    /// set `low_headroom = true`), switching buffered ops to a synchronous pre-commit barrier.
    pub fn needs_sync_barrier(&self, add_bytes: u64, add_inodes: u64) -> bool {
        let delta_b = self.uncommitted_bytes.load(Ordering::Relaxed).max(0) as u64;
        let delta_f = self.uncommitted_inodes.load(Ordering::Relaxed).max(0) as u64;
        if let Some(ref srv) = *self.server.read().unwrap_or_else(|p| p.into_inner()) {
            if srv.low_headroom {
                return true;
            }
            if srv.bytes_limit > 0 {
                let rem = srv
                    .bytes_remaining
                    .saturating_sub(delta_b)
                    .saturating_sub(add_bytes);
                if rem <= QUOTA_LOW_HEADROOM_BYTES {
                    return true;
                }
            }
            if srv.inodes_limit > 0 {
                let rem = srv
                    .inodes_remaining
                    .saturating_sub(delta_f)
                    .saturating_sub(add_inodes);
                if rem <= QUOTA_LOW_HEADROOM_INODES {
                    return true;
                }
            }
        }
        let local_b = self.local_quota_bytes.load(Ordering::Acquire);
        if local_b > 0 {
            let rem = local_b.saturating_sub(delta_b).saturating_sub(add_bytes);
            if rem <= QUOTA_LOW_HEADROOM_BYTES {
                return true;
            }
        }
        let local_f = self.local_quota_files.load(Ordering::Acquire);
        if local_f > 0 {
            let rem = local_f.saturating_sub(delta_f).saturating_sub(add_inodes);
            if rem <= QUOTA_LOW_HEADROOM_INODES {
                return true;
            }
        }
        false
    }
}

/// Zero-copy bridge connecting `dtfs_client::LocalServerFfi` directly into embedded
/// `dtfs_clientd::meta_client::MetaClient` with zero TCP/HTTP2/JSON sockets.
struct LocalFfiDirectBridge(Arc<LocalServerFfi>);

impl LocalDirectAuthority for LocalFfiDirectBridge {
    fn get_layout(&self) -> Result<DirectStorageLayout> {
        self.0
            .get_layout()
            .map_err(|e| Error::new(e.code, e.message))
    }

    fn check_digests(&self, req: &DirectCheckDigestsRequest) -> Result<DirectCheckDigestsReply> {
        self.0
            .check_digests(req)
            .map_err(|e| Error::new(e.code, e.message))
    }

    fn read_plan_batch(
        &self,
        req: &DirectReadPlanBatchRequest,
    ) -> Result<DirectReadPlanBatchReply> {
        self.0
            .read_plan_batch(req)
            .map_err(|e| Error::new(e.code, e.message))
    }

    fn commit_batch(&self, req: &DirectCommitBatchRequest) -> Result<DirectCommitBatchReply> {
        self.0
            .commit_batch(req)
            .map_err(|e| Error::new(e.code, e.message))
    }

    fn upload_lease(&self, req: &DirectUploadLeaseRequest) -> Result<DirectUploadLeaseReply> {
        self.0
            .upload_lease(req)
            .map_err(|e| Error::new(e.code, e.message))
    }
}

/// [`RssGovernorHooks`] implementation for [`DtfsFuseV2`].
struct FuseRssHooks {
    handler: Arc<DtfsFuseV2>,
}

impl RssGovernorHooks for FuseRssHooks {
    fn on_sample(&self, rss_bytes: u64, limit_bytes: u64, _level: RssPressureLevel) {
        self.handler
            .metrics
            .rss_bytes
            .store(rss_bytes, Ordering::Relaxed);
        self.handler
            .metrics
            .rss_limit_bytes
            .store(limit_bytes, Ordering::Relaxed);
    }

    fn on_soft_pressure(&self, first_entry: bool) {
        self.handler.data_plane.apply_rss_pressure_soft(first_entry);
        self.handler.reclaim_wake.notify_one();
        if first_entry {
            self.handler
                .metrics
                .rss_soft_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn on_hard_pressure(&self, first_entry: bool) {
        self.handler.data_plane.apply_rss_pressure_hard(first_entry);
        // Give one bounded batch a chance to use exact name evidence before
        // dropping clean caches. Never wait for a FORGET or an available slot.
        self.handler.maybe_reclaim_cold_dentries(PROACTIVE_RECLAIM_MAX_PER_TICK);
        self.handler.meta_cache.drop_all_clean_caches();
        self.handler.reclaim_wake.notify_one();
        if first_entry {
            self.handler
                .metrics
                .rss_hard_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn on_recover_normal(&self) {
        self.handler.data_plane.recover_rss_normal();
    }

    fn on_release_hard_backpressure(&self) {
        self.handler.data_plane.release_rss_hard_backpressure();
    }
}

/// Complete runtime configuration for mounting [`DtfsFuseV2`].
#[derive(Debug, Clone)]
pub struct FuseV2Config {
    /// HTTP endpoint for `/api/v1/direct/*` metadata calls (e.g. `http://127.0.0.1:7940`).
    pub meta_http_endpoint: String,
    /// gRPC endpoint for `dtfs.fuse.v1.Fuse` metadata calls (e.g. `http://127.0.0.1:7941`).
    pub meta_grpc_endpoint: String,
    /// Bearer token for authenticating against both gRPC and `/api/v1/direct/*`.
    pub token: String,
    /// Remote subtree path to mount (default `"/"`).
    pub root_path: String,
    /// Local host mountpoint directory.
    pub mountpoint: PathBuf,
    /// Pass `allow_other` to `mount(2)` / `fusermount3`.
    pub allow_other: bool,
    /// Mount filesystem read-only (`MS_RDONLY` / `ro`).
    pub read_only: bool,
    /// Acquire exclusive mount claim lease and fence `DirectCommitBatchRequest` via `(mount_id, claim_epoch)`.
    pub exclusive: bool,
    /// Reuse positive metadata only under a continuous dual lease on a local backend.
    pub exclusive_positive_cache: bool,
    /// When `true` (server configured with `fsync=memory` & `--allow-weakened-fsync`),
    /// `FSYNC`/`SYNCFS` completes BOS PUT + `commit-batch` durability via `DirectDataPlane::flush`
    /// and skips the server `Fsync` RPC.
    pub fsync_memory: bool,
    /// Embedded in-process `DataEngine` (default) or external `dtfs-clientd` loopback address.
    pub data_plane_mode: DataPlaneMode,
    /// Configuration for the embedded `dtfs_clientd::write_buf::DataEngine`.
    pub clientd_config: ClientdConfig,
    /// Base metadata entry/attr TTL (capped at 30s in `SingleWriter`, 200ms in `SharedCoherent`).
    pub metadata_ttl: Duration,
    /// Maximum cached inodes across the 64 `MetaCache` shards.
    pub max_inodes: usize,
    /// Maximum cached directory entries across the 64 `MetaCache` shards.
    pub max_dir_entries: usize,
    /// Soft cap on kernel-pinned inodes before proactive cold regular-file dentry reclaim
    /// runs (defaults to `DTFS_FUSE_MAX_PINNED_INODES` or `131_072`; `0` disables).
    pub max_pinned_inodes: usize,
    /// Minimum idle age before a closed, clean regular file is eligible for proactive dentry reclaim.
    pub proactive_reclaim_min_age: Duration,
    /// Number of cloned `/dev/fuse` worker threads (default `available_parallelism().clamp(4, 16)`).
    pub fuse_workers: usize,
    /// Kernel `max_background` pending async FUSE requests (default 128).
    pub max_background: u16,
    /// Kernel `congestion_threshold` (default 96).
    pub congestion_threshold: u16,
    /// Request `FUSE_WRITEBACK_CACHE` when kernel supports it (default true).
    pub writeback_cache: bool,
    /// Request `FUSE_SPLICE_READ | FUSE_SPLICE_WRITE | FUSE_SPLICE_MOVE` (default true).
    pub splice: bool,
    /// Request Linux 6.9+ `FUSE_PASSTHROUGH` (auto-negotiated, active on 6.9+ only).
    pub passthrough: bool,
    /// Request Linux 6.14+ `FUSE_OVER_IO_URING` (auto-negotiated, active on 6.14+ only).
    pub io_uring: bool,
    /// Kernel request timeout in seconds on Linux 6.13+ (`FUSE_REQUEST_TIMEOUT`, default 300).
    pub request_timeout_secs: u16,
    /// Maximum pooled HTTP/2 gRPC connections (starts at 1, scales on demand; default 4).
    pub rpc_max_connections: usize,
    /// Maximum concurrent in-flight gRPC metadata RPCs (default 64).
    pub rpc_concurrency: usize,
    /// Per-RPC timeout for gRPC metadata calls (default 30s).
    pub rpc_timeout: Duration,
    /// Optional embedded HTTP observability listener (`GET /healthz`, `/metrics`, `/debug/*`).
    pub metrics_listen: Option<SocketAddr>,
    /// Optional explicit adaptive coherence endpoint (`http://ip:port`, or `"off"` to disable).
    /// When `None`, auto-discovers `coherence_listen` from gRPC `Status.extras_json` and falls
    /// back to `meta_http_endpoint` (gracefully disabling on legacy v0.2 404/405/501 servers).
    pub coherence_endpoint: Option<String>,
    /// Requested coherence lease TTL in seconds (`15..=300`, default `60`).
    pub coherence_lease_ttl_secs: u64,
    /// Initial cache coherence mode (`SingleWriter` when `exclusive`, else `SharedCoherent`).
    pub initial_coherence_mode: CoherenceMode,
    /// Process RSS hard cap in bytes (`0` = auto `min(cgroup_limit * 75%, 2 GiB)`).
    pub max_rss_bytes: u64,
    /// Hard open file handle ceiling (`EMFILE` on overflow, default `16_384`).
    pub max_open_handles: usize,
    /// Hard open directory handle ceiling (`EMFILE` on overflow, default `4_096`).
    pub max_open_dir_handles: usize,
    /// Hard unlinked `O_TMPFILE` ceiling (`EMFILE` on overflow, default `4_096`).
    pub max_unlinked_tmpfiles: usize,
    /// Hard pinned-inode ceiling (`0` = auto `2 * max_pinned_inodes = 262_144`).
    pub hard_max_pinned_inodes: usize,
    /// `statfs(2)` usage accounting scope (`Global` or `MountRoot`, matching `dtfs.ko`).
    pub statfs_usage: StatfsUsageMode,
    /// Optional path to `libdtfs_local_server.so` for zero-copy in-process local server mode.
    pub local_server_lib: Option<PathBuf>,
    /// Expected hex SHA-256 digest of `libdtfs_local_server.so` (fail-closed unless allowed).
    pub local_server_sha256: Option<String>,
    /// Explicit unsafe opt-in allowing unverified `dlopen` of `libdtfs_local_server.so`.
    pub allow_unverified_local_lib: bool,
    /// Optional JSON configuration string passed to `dtfs_local_create` in local server mode.
    pub local_server_config_json: Option<String>,
    /// Local CLI quota byte ceiling (`0` = unlimited).
    pub quota_bytes: u64,
    /// Local CLI quota file/inode ceiling (`0` = unlimited).
    pub quota_files: u64,
    /// Local CLI read IOPS ceiling (`0` = unlimited).
    pub max_read_iops: u64,
    /// Local CLI write IOPS ceiling (`0` = unlimited).
    pub max_write_iops: u64,
    /// Local CLI metadata IOPS ceiling (`0` = unlimited).
    pub max_meta_iops: u64,
    /// Local CLI read bytes/sec ceiling (`0` = unlimited).
    pub max_read_bps: u64,
    /// Local CLI write bytes/sec ceiling (`0` = unlimited).
    pub max_write_bps: u64,
}

impl FuseV2Config {
    pub fn validate_exclusive_positive_cache(&self) -> std::result::Result<(), &'static str> {
        if !self.exclusive_positive_cache {
            return Ok(());
        }
        let loopback = |raw: &str| {
            raw.strip_prefix("http://").unwrap_or(raw).trim_end_matches('/')
                .parse::<std::net::SocketAddr>().is_ok_and(|addr| addr.ip().is_loopback())
        };
        if !self.exclusive || self.metadata_ttl.is_zero() || self.token.is_empty()
            || self.max_meta_iops != 0 || self.local_server_lib.is_some()
            || !matches!(self.data_plane_mode, DataPlaneMode::Embedded)
            || !self.clientd_config.local_backend.as_deref().is_some_and(|s| std::path::Path::new(s).is_absolute())
            || !loopback(&self.meta_http_endpoint) || !loopback(&self.meta_grpc_endpoint)
            || !self.coherence_endpoint.as_deref().is_some_and(loopback)
        {
            return Err("--fuse-exclusive-positive-cache needs exclusive embedded local-backend, authentication, loopback metadata and explicit coherence, a positive metadata TTL and no metadata QoS limit");
        }
        Ok(())
    }
}

impl Default for FuseV2Config {
    fn default() -> Self {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(4, 16);
        Self {
            meta_http_endpoint: "http://127.0.0.1:7940".to_owned(),
            meta_grpc_endpoint: "http://127.0.0.1:7941".to_owned(),
            token: String::new(),
            root_path: "/".to_owned(),
            mountpoint: PathBuf::new(),
            allow_other: false,
            read_only: false,
            exclusive: false,
            exclusive_positive_cache: false,
            fsync_memory: false,
            data_plane_mode: DataPlaneMode::Embedded,
            clientd_config: ClientdConfig::default().with_compact_embedded_ram_defaults(),
            metadata_ttl: Duration::from_secs(1),
            max_inodes: 262_144,
            max_dir_entries: 524_288,
            max_pinned_inodes: default_max_pinned_inodes(),
            proactive_reclaim_min_age: PROACTIVE_RECLAIM_MIN_AGE,
            fuse_workers: workers,
            max_background: 128,
            congestion_threshold: 96,
            writeback_cache: false,
            splice: true,
            passthrough: false,
            io_uring: false,
            request_timeout_secs: 300,
            rpc_max_connections: 4,
            rpc_concurrency: 64,
            rpc_timeout: Duration::from_secs(30),
            metrics_listen: None,
            coherence_endpoint: None,
            coherence_lease_ttl_secs: DEFAULT_COHERENCE_LEASE_TTL_SECS,
            initial_coherence_mode: CoherenceMode::SharedCoherent,
            max_rss_bytes: 0,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_open_dir_handles: DEFAULT_MAX_OPEN_DIR_HANDLES,
            max_unlinked_tmpfiles: DEFAULT_MAX_UNLINKED_TMPFILES,
            hard_max_pinned_inodes: 0,
            statfs_usage: StatfsUsageMode::Global,
            local_server_lib: None,
            local_server_sha256: None,
            allow_unverified_local_lib: false,
            local_server_config_json: None,
            quota_bytes: 0,
            quota_files: 0,
            max_read_iops: 0,
            max_write_iops: 0,
            max_meta_iops: 0,
            max_read_bps: 0,
            max_write_bps: 0,
        }
    }
}

impl FuseV2Config {
    /// Construct a `FuseV2Config` with sensible defaults for the given endpoints and mountpoint.
    pub fn new(
        meta_http_endpoint: impl Into<String>,
        meta_grpc_endpoint: impl Into<String>,
        token: impl Into<String>,
        mountpoint: impl Into<PathBuf>,
        cache_dir: impl Into<String>,
    ) -> Self {
        let http = meta_http_endpoint.into();
        let tok = token.into();
        let clientd_config =
            ClientdConfig::for_embedded_compact(http.clone(), tok.clone(), cache_dir);
        Self {
            meta_http_endpoint: http,
            meta_grpc_endpoint: meta_grpc_endpoint.into(),
            token: tok,
            mountpoint: mountpoint.into(),
            clientd_config,
            ..Self::default()
        }
    }
}

struct InflightWriteGuard<'a> {
    fs: &'a DtfsFuseV2,
}

impl<'a> InflightWriteGuard<'a> {
    fn enter(fs: &'a DtfsFuseV2) -> Self {
        fs.inflight_writes.fetch_add(1, Ordering::AcqRel);
        fs.inflight_writes_seq.fetch_add(1, Ordering::Relaxed);
        Self { fs }
    }
}

impl Drop for InflightWriteGuard<'_> {
    fn drop(&mut self) {
        if self.fs.inflight_writes.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.fs.inflight_writes_zero.notify_waiters();
        }
    }
}

/// RAII guard bracketing an unresolved `unlink` or overwriting `rename` RPC whose target
/// inode was not cached in `MetaCache` (`R2-P1-7`). While `> 0`, `try_open_sync` refuses
/// zero-RPC unpinned opens (with SeqCst Dekker ordering against `open_unpinned_count`),
/// guaranteeing no open-unlinked inode can ever slip past lazy server pinning.
struct UnresolvedUnlinkGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> UnresolvedUnlinkGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter }
    }
}

impl Drop for UnresolvedUnlinkGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

impl CoherenceTarget for DtfsFuseV2 {
    fn fence_positive_lease(&self) {
        if let Some(lease) = self.positive_lease.get() {
            lease.fence();
        }
    }

    fn note_stream_activity(&self, timeout: Duration) {
        if let Some(lease) = self.positive_lease.get() {
            lease.stream_activity(lease_now(), timeout.as_secs());
        }
    }

    fn note_heartbeat(&self, sent: u64, reply: &dtfs_proto_types::direct::CoherenceLeaseReply) {
        if let Some(lease) = self.positive_lease.get() {
            lease.heartbeat(sent, lease_now(), reply);
        }
    }

    fn coherence_mode(&self) -> CoherenceMode {
        DtfsFuseV2::coherence_mode(self)
    }

    fn metrics(&self) -> &Arc<FuseV2Metrics> {
        DtfsFuseV2::metrics(self)
    }

    fn set_coherence_epoch(&self, epoch: u64) {
        DtfsFuseV2::set_coherence_epoch(self, epoch);
    }

    fn recall_to_shared(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(DtfsFuseV2::recall_to_shared(self))
    }

    fn promote_single_writer(&self) {
        DtfsFuseV2::promote_single_writer(self);
    }

    fn apply_remote_invalidation(&self, ino: u64, parent_ino: Option<u64>, name: Option<&str>) {
        DtfsFuseV2::apply_remote_invalidation(self, ino, parent_ino, name);
    }

    fn apply_full_resync(&self) {
        DtfsFuseV2::apply_full_resync(self);
        // When coherence detects a server restart or lost lease, wake the
        // exclusive claim renewal loop immediately so the mount re-claims its
        // exclusive root within milliseconds rather than waiting up to 30s.
        self.claim_renew_notify.notify_one();
    }

    fn drain_touched_inos(&self, max: usize) -> Vec<u64> {
        self.meta_cache.drain_touched_inos(max)
    }

    fn apply_effective_policy(&self, policy: &EffectiveMountPolicy) {
        DtfsFuseV2::apply_effective_policy(self, policy);
    }

    fn update_quota_headroom(&self, headroom: &QuotaHeadroom) {
        DtfsFuseV2::update_quota_headroom(self, headroom);
    }

    fn on_auth_revoked(&self) {
        DtfsFuseV2::on_auth_revoked(self);
    }
}

#[derive(Debug, Clone)]
struct OpenHandle {
    remote_ino: u64,
    remote_fh: u64,
    flags: u32,
    write_opened: bool,
    direct_io: bool,
    io_mode: OpenIoMode,
    dirty_written: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
struct BufferedDirPage {
    after_cookie: u64,
    next_cookie: u64,
    eof: bool,
    entries: Arc<Vec<CompactDirEntry>>,
}

#[derive(Debug, Clone)]
struct DirHandle {
    remote_ino: u64,
    cached_page: Arc<Mutex<Option<BufferedDirPage>>>,
}

#[inline]
fn is_close_already_gone(code: i32) -> bool {
    matches!(code, libc::ENOENT | libc::EBADF | libc::ESTALE)
}

#[inline]
fn is_close_errno_retryable(code: i32) -> bool {
    code == libc::EWOULDBLOCK
        || matches!(
            code,
            libc::EAGAIN
                | libc::EBUSY
                | libc::EINTR
                | libc::ETIMEDOUT
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ECONNRESET
                | libc::ECONNREFUSED
                | libc::EPIPE
                | libc::ENOTCONN
        )
}

#[inline]
fn close_retry_backoff(attempt: usize) -> Duration {
    Duration::from_millis(20u64.saturating_mul(1u64 << attempt.min(4)))
}

/// Close a single server file handle with bounded transient-error retries (`EAGAIN`, `EBUSY`,
/// `ETIMEDOUT`, `EHOSTUNREACH`, transport resets). Drops cleanly on `ENOENT`/`EBADF`/`ESTALE`
/// (handle already closed on server) and increments `dtfs_fuse_close_errors_total` if exhausted.
async fn close_single_with_retry(meta: &FuseClient, metrics: &FuseV2Metrics, fh: u64) {
    if fh == 0 {
        return;
    }
    for attempt in 0..CLOSE_RETRY_MAX_ATTEMPTS {
        match meta.async_close(fh).await {
            Ok(()) => return,
            Err(e) if is_close_already_gone(e.code) => return,
            Err(e) if is_close_errno_retryable(e.code) && attempt + 1 < CLOSE_RETRY_MAX_ATTEMPTS => {
                metrics.close_retries_total.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(close_retry_backoff(attempt)).await;
            }
            Err(_) => {
                metrics.close_errors_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
}

struct CloseBatchState {
    queue: VecDeque<u64>,
    inflight_batches: usize,
    drain_requested: bool,
    closed: bool,
}

/// Background coalescing close batcher that packs up to `CLOSE_BATCH_MAX_ITEMS` (64, server
/// protocol ceiling) `MetaOp::Close { fh }` operations per `MetadataBatch` gRPC RPC with up to
/// `CLOSE_BATCH_MAX_CONCURRENCY` (4) concurrently in-flight RPCs, a hard `CLOSE_BATCH_QUEUE_CAP`
/// (16,384) queue cap for backpressure, and bounded transient-error retries.
struct CloseBatcher {
    meta: Arc<FuseClient>,
    metrics: Arc<FuseV2Metrics>,
    state: Mutex<CloseBatchState>,
    active: AtomicBool,
    /// Wakes the dispatcher from idle when work arrives or drain/stop is requested.
    wakeup: Notify,
    /// Wakes the dispatcher early out of the 2ms aggregation window when a full batch
    /// arrives or `drain()` / `stop_and_drain()` is requested.
    flush_now: Notify,
    drained: Notify,
}

impl CloseBatcher {
    fn new(meta: Arc<FuseClient>, metrics: Arc<FuseV2Metrics>) -> Arc<Self> {
        Arc::new(Self {
            meta,
            metrics,
            state: Mutex::new(CloseBatchState {
                queue: VecDeque::new(),
                inflight_batches: 0,
                drain_requested: false,
                closed: false,
            }),
            active: AtomicBool::new(false),
            wakeup: Notify::new(),
            flush_now: Notify::new(),
            drained: Notify::new(),
        })
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn has_capacity(&self, needed: usize) -> bool {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        !st.closed && st.queue.len().saturating_add(needed) <= CLOSE_BATCH_QUEUE_CAP
    }

    #[cfg(test)]
    fn queue_len(&self) -> usize {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).queue.len()
    }

    /// Idempotently start the background dispatcher task on `handle`.
    fn start(self: &Arc<Self>, handle: &tokio::runtime::Handle) {
        if self.active.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = Arc::clone(self);
        handle.spawn(async move {
            this.run_loop().await;
        });
    }

    /// Enqueue a `remote_fh` for batched closing. Returns `false` if the batcher is not active,
    /// has already been stopped, or has reached `CLOSE_BATCH_QUEUE_CAP` (backpressure).
    fn enqueue(&self, remote_fh: u64) -> bool {
        if remote_fh == 0 {
            return true;
        }
        if !self.is_active() {
            return false;
        }
        let (accepted, wake_idle, wake_window) = {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.closed {
                return false;
            }
            if st.queue.len() >= CLOSE_BATCH_QUEUE_CAP {
                (false, true, true)
            } else {
                let was_empty = st.queue.is_empty();
                st.queue.push_back(remote_fh);
                let len = st.queue.len();
                let hit_batch = len >= CLOSE_BATCH_IMMEDIATE_FLUSH_ITEMS
                    && (len == CLOSE_BATCH_IMMEDIATE_FLUSH_ITEMS
                        || len % CLOSE_BATCH_MAX_ITEMS == 0);
                (
                    true,
                    was_empty || st.drain_requested || hit_batch,
                    hit_batch || st.drain_requested,
                )
            }
        };
        if wake_idle {
            self.wakeup.notify_one();
        }
        if wake_window {
            self.flush_now.notify_one();
        }
        accepted
    }

    #[inline]
    fn is_drained(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.queue.is_empty() && st.inflight_batches == 0
    }

    /// Immediately flush all queued closes and wait until every in-flight batch completes.
    async fn drain(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if st.queue.is_empty() && st.inflight_batches == 0 {
                return;
            }
            st.drain_requested = true;
        }
        self.wakeup.notify_one();
        self.flush_now.notify_one();

        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let fallback_batch = {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.queue.is_empty() && st.inflight_batches == 0 {
                    st.drain_requested = false;
                    return;
                }
                if !self.is_active() && !st.queue.is_empty() {
                    let take = st.queue.len().min(CLOSE_BATCH_MAX_ITEMS);
                    let batch: Vec<u64> = st.queue.drain(..take).collect();
                    st.inflight_batches += 1;
                    Some(batch)
                } else {
                    None
                }
            };

            if let Some(batch) = fallback_batch {
                self.flush_batch(batch).await;
                continue;
            }

            self.wakeup.notify_one();
            self.flush_now.notify_one();
            notified.await;
        }
    }

    /// Stop accepting new enqueues, drain all queued & in-flight batches, and terminate the worker.
    async fn stop_and_drain(&self) {
        {
            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
            st.closed = true;
            st.drain_requested = true;
        }
        self.wakeup.notify_one();
        self.flush_now.notify_one();
        self.drain().await;
    }

    async fn run_loop(self: Arc<Self>) {
        let mut inflight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        let mut window_deadline: Option<tokio::time::Instant> = None;

        loop {
            while inflight.try_join_next().is_some() {}

            let mut dispatched = false;
            loop {
                let next_batch = {
                    let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                    if st.inflight_batches < CLOSE_BATCH_MAX_CONCURRENCY
                        && !st.queue.is_empty()
                        && (st.queue.len() >= CLOSE_BATCH_IMMEDIATE_FLUSH_ITEMS
                            || st.drain_requested
                            || st.closed)
                    {
                        let take = st.queue.len().min(CLOSE_BATCH_MAX_ITEMS);
                        let batch: Vec<u64> = st.queue.drain(..take).collect();
                        st.inflight_batches += 1;
                        Some(batch)
                    } else {
                        None
                    }
                };
                if let Some(batch) = next_batch {
                    window_deadline = None;
                    let this = Arc::clone(&self);
                    inflight.spawn(async move {
                        this.flush_batch(batch).await;
                    });
                    dispatched = true;
                } else {
                    break;
                }
            }
            if dispatched {
                continue;
            }

            let idle_wait = self.wakeup.notified();
            tokio::pin!(idle_wait);
            idle_wait.as_mut().enable();

            let window_wait = self.flush_now.notified();
            tokio::pin!(window_wait);
            window_wait.as_mut().enable();

            let (has_queued, has_inflight, is_closed, at_concurrency_cap) = {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if st.queue.is_empty() && st.inflight_batches == 0 {
                    if st.drain_requested {
                        st.drain_requested = false;
                        self.drained.notify_waiters();
                    }
                    if st.queue.capacity() > 1024 {
                        st.queue.shrink_to(256);
                    }
                }
                (
                    !st.queue.is_empty(),
                    st.inflight_batches > 0,
                    st.closed,
                    st.inflight_batches >= CLOSE_BATCH_MAX_CONCURRENCY,
                )
            };

            if is_closed && !has_queued && !has_inflight {
                while inflight.join_next().await.is_some() {}
                self.active.store(false, Ordering::Release);
                self.drained.notify_waiters();
                break;
            }

            if at_concurrency_cap {
                if inflight.join_next().await.is_none() {
                    idle_wait.await;
                }
            } else if has_queued {
                let deadline = *window_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + CLOSE_BATCH_FLUSH_WINDOW);
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        window_deadline = None;
                        let batch = {
                            let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                            if st.queue.is_empty()
                                || st.inflight_batches >= CLOSE_BATCH_MAX_CONCURRENCY
                            {
                                None
                            } else {
                                let take = st.queue.len().min(CLOSE_BATCH_MAX_ITEMS);
                                let batch: Vec<u64> = st.queue.drain(..take).collect();
                                st.inflight_batches += 1;
                                Some(batch)
                            }
                        };
                        if let Some(batch) = batch {
                            let this = Arc::clone(&self);
                            inflight.spawn(async move {
                                this.flush_batch(batch).await;
                            });
                        }
                    }
                    _ = window_wait => {}
                    Some(_) = inflight.join_next(), if has_inflight => {}
                }
            } else if has_inflight {
                window_deadline = None;
                tokio::select! {
                    _ = idle_wait => {}
                    Some(_) = inflight.join_next() => {}
                }
            } else {
                window_deadline = None;
                idle_wait.await;
            }
        }
    }

    async fn flush_batch(&self, fhs: Vec<u64>) {
        struct InflightGuard<'a> {
            batcher: &'a CloseBatcher,
        }
        impl Drop for InflightGuard<'_> {
            fn drop(&mut self) {
                let mut st = self
                    .batcher
                    .state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                st.inflight_batches = st.inflight_batches.saturating_sub(1);
                if st.queue.is_empty() && st.inflight_batches == 0 {
                    st.drain_requested = false;
                    self.batcher.drained.notify_waiters();
                }
            }
        }
        let _guard = InflightGuard { batcher: self };

        let mut remaining = fhs;
        let mut fallback_single = false;

        for attempt in 0..CLOSE_RETRY_MAX_ATTEMPTS {
            if remaining.is_empty() {
                return;
            }
            let ops: Vec<MetaOp> = remaining.iter().map(|&fh| MetaOp::Close { fh }).collect();
            match self.meta.async_metadata_batch(ops).await {
                Ok(outcomes) => {
                    let mut next_retry = Vec::new();
                    for (fh, outcome) in remaining.into_iter().zip(outcomes) {
                        if outcome.errno == 0 || is_close_already_gone(outcome.errno) {
                            continue;
                        }
                        if is_close_errno_retryable(outcome.errno) {
                            next_retry.push(fh);
                        } else {
                            self.metrics
                                .close_errors_total
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    remaining = next_retry;
                    if remaining.is_empty() {
                        return;
                    }
                    if attempt + 1 < CLOSE_RETRY_MAX_ATTEMPTS {
                        self.metrics
                            .close_retries_total
                            .fetch_add(remaining.len() as u64, Ordering::Relaxed);
                        tokio::time::sleep(close_retry_backoff(attempt)).await;
                    } else {
                        self.metrics
                            .close_errors_total
                            .fetch_add(remaining.len() as u64, Ordering::Relaxed);
                        return;
                    }
                }
                Err(e) if is_close_already_gone(e.code) => {
                    return;
                }
                Err(e) if is_close_errno_retryable(e.code) => {
                    if attempt + 1 < CLOSE_RETRY_MAX_ATTEMPTS {
                        self.metrics
                            .close_retries_total
                            .fetch_add(remaining.len() as u64, Ordering::Relaxed);
                        tokio::time::sleep(close_retry_backoff(attempt)).await;
                    } else {
                        self.metrics
                            .close_errors_total
                            .fetch_add(remaining.len() as u64, Ordering::Relaxed);
                        return;
                    }
                }
                Err(_) => {
                    fallback_single = true;
                    break;
                }
            }
        }

        if fallback_single {
            for fh in remaining {
                close_single_with_retry(&self.meta, &self.metrics, fh).await;
            }
        }
    }
}

/// Intrusive oldest-first links avoid collecting and sorting every inode when
/// an auxiliary map fills. Endpoints link to themselves, including inode zero.
#[derive(Default)]
struct BoundedInodeHistory<V> {
    entries: HashMap<u64, (u64, u64, V)>,
    first: Option<u64>,
    last: Option<u64>,
}

type BoundedDirSetShard = BoundedInodeHistory<()>;
type BoundedParentMapShard = BoundedInodeHistory<u64>;

impl<V> BoundedInodeHistory<V> {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn remove(&mut self, &ino: &u64) {
        let Some((prev, next, _)) = self.entries.remove(&ino) else {
            return;
        };
        if prev == ino {
            self.first = (next != ino).then_some(next);
        } else if let Some(entry) = self.entries.get_mut(&prev) {
            entry.1 = if next == ino { prev } else { next };
        }
        if next == ino {
            self.last = (prev != ino).then_some(prev);
        } else if let Some(entry) = self.entries.get_mut(&next) {
            entry.0 = if prev == ino { next } else { prev };
        }
    }

    fn push(&mut self, ino: u64, value: V, cap: usize) {
        if cap == 0 {
            return;
        }
        self.remove(&ino);
        if self.len() >= cap {
            // Preserve quarter-batch eviction for small shards. On a large
            // shard each admission needs just one slot, with no eviction list.
            for _ in 0..cap.div_ceil(4).min(256) {
                if let Some(oldest) = self.first {
                    self.remove(&oldest);
                }
            }
        }
        if let Some(prev) = self.last {
            self.entries.get_mut(&prev).expect("history tail").1 = ino;
        } else {
            self.first = Some(ino);
        }
        self.entries.insert(ino, (self.last.unwrap_or(ino), ino, value));
        self.last = Some(ino);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.first = None;
        self.last = None;
    }

    fn shrink_if_sparse(&mut self, cap: usize) {
        let floor = cap.clamp(32, 256);
        if self.entries.capacity() > floor * 2 && self.entries.len() * 4 < self.entries.capacity() {
            self.entries.shrink_to(self.entries.len().max(floor));
        }
    }
}

impl BoundedDirSetShard {
    fn contains(&self, ino: &u64) -> bool {
        self.entries.contains_key(ino)
    }

    fn insert_bounded(&mut self, ino: u64, cap: usize) {
        self.push(ino, (), cap);
    }
}

impl BoundedParentMapShard {
    fn get(&self, ino: &u64) -> Option<u64> {
        self.entries.get(ino).map(|&(_, _, parent)| parent)
    }

    fn insert_bounded(&mut self, child_ino: u64, parent_ino: u64, cap: usize) {
        self.push(child_ino, parent_ino, cap);
    }
}

/// Commands executed sequentially by the single dedicated `dtfs-fuse-notify` OS thread.
enum NotifyCmd {
    InvalInode {
        notifier: FuseNotifier,
        fuse_ino: u64,
        off: i64,
        len: i64,
    },
    InvalEntry {
        notifier: FuseNotifier,
        parent_fuse_ino: u64,
        name: Vec<u8>,
        force_unhash: bool,
    },
    InvalInodeBatch {
        notifier: FuseNotifier,
        fuse_inos: Vec<u64>,
    },
    InvalEntryBatch {
        notifier: FuseNotifier,
        entries: Vec<(u64, Vec<u8>, bool)>,
        continue_drain: Option<Arc<Notify>>,
    },
}

#[derive(Default)]
struct NotifyWorkerState {
    tx: Option<mpsc::Sender<NotifyCmd>>,
    // One scan at a time. Keep the strong sender here, so shutdown can
    // release it even while a producer is waiting on a metadata shard.
    reservation: Option<mpsc::OwnedPermit<NotifyCmd>>,
    last_scan: Option<Instant>,
    join: Option<std::thread::JoinHandle<()>>,
    stopped: bool,
}

/// Bounded, non-blocking dispatcher backed by ONE dedicated `dtfs-fuse-notify` OS thread
/// (4,096 bounded commands). Eliminates Tokio `spawn_blocking` thread storms during coherence
/// invalidation bursts while guaranteeing coherence event consumption never deadlocks.
#[derive(Default)]
struct NotifyDispatcher {
    state: Mutex<NotifyWorkerState>,
    queued: Arc<AtomicUsize>,
    drop_active: Arc<AtomicBool>,
}

/// A scan borrows the dispatcher but never holds its mutex or a strong
/// sender. Empty scans and unwinding return the permit without sending.
struct ReclaimScan<'a> {
    dispatcher: &'a NotifyDispatcher,
    armed: bool,
}

impl Drop for ReclaimScan<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut st = self.dispatcher.state.lock().unwrap_or_else(|p| p.into_inner());
            st.reservation.take();
        }
    }
}

impl ReclaimScan<'_> {
    fn submit(mut self, cmd: NotifyCmd, metrics: &FuseV2Metrics) -> bool {
        let owner = self.dispatcher;
        let mut st = owner.state.lock().unwrap_or_else(|p| p.into_inner());
        self.armed = false;
        let Some(permit) = st.reservation.take() else {
            // The only revocation is final shutdown.
            debug_assert!(st.stopped);
            return false;
        };
        let depth = owner.queued.fetch_add(1, Ordering::AcqRel) + 1;
        let tx = permit.send(cmd);
        if tx.is_closed() {
            owner.queued.fetch_sub(1, Ordering::AcqRel);
            st.tx = None;
            owner.drop_active.store(true, Ordering::Release);
            metrics.notify_inval_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        metrics.notify_queue_peak.fetch_max(depth as u64, Ordering::Relaxed);
        true
    }
}

impl NotifyDispatcher {
    #[inline]
    fn is_drop_active(&self) -> bool {
        self.drop_active.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn set_drop_active_for_test(&self, active: bool) {
        self.drop_active.store(active, Ordering::Release);
    }

    fn ensure_worker(&self, st: &mut NotifyWorkerState, metrics: &FuseV2Metrics) {
        if st.tx.is_none() {
            let (tx, mut rx) = mpsc::channel::<NotifyCmd>(NOTIFY_QUEUE_CAP);
            let queued_worker = Arc::clone(&self.queued);
            let drop_active_worker = Arc::clone(&self.drop_active);
            match std::thread::Builder::new()
                .name("dtfs-fuse-notify".to_owned())
                .spawn(move || {
                    // This is a dedicated std thread, never a runtime worker.
                    while let Some(cmd) = rx.blocking_recv() {
                        match cmd {
                            NotifyCmd::InvalInode {
                                notifier,
                                fuse_ino,
                                off,
                                len,
                            } => {
                                let _ = notifier.inval_inode(fuse_ino, off, len);
                            }
                            NotifyCmd::InvalEntry {
                                notifier,
                                parent_fuse_ino,
                                name,
                                force_unhash,
                            } => {
                                let _ = notifier.inval_entry(parent_fuse_ino, &name, force_unhash);
                            }
                            NotifyCmd::InvalInodeBatch {
                                notifier,
                                fuse_inos,
                            } => {
                                for fuse_ino in fuse_inos {
                                    if let Err(e) = notifier.inval_inode(fuse_ino, 0, 0) {
                                        if matches!(
                                            e.raw_os_error(),
                                            Some(libc::ENODEV | libc::ESHUTDOWN)
                                        ) {
                                            break;
                                        }
                                    }
                                }
                            }
                            NotifyCmd::InvalEntryBatch {
                                notifier,
                                entries,
                                continue_drain,
                            } => {
                                let mut connected = true;
                                for (parent_fuse_ino, name, force_unhash) in entries {
                                    if let Err(e) =
                                        notifier.inval_entry(parent_fuse_ino, &name, force_unhash)
                                    {
                                        if matches!(
                                            e.raw_os_error(),
                                            Some(libc::ENODEV | libc::ESHUTDOWN)
                                        ) {
                                            connected = false;
                                            break;
                                        }
                                    }
                                }
                                // Continue a productive drain even when new lookups
                                // stop. Dispatch completion paces the next scan.
                                if connected && queued_worker.load(Ordering::Acquire) <= PROACTIVE_NOTIFY_WINDOW {
                                    if let Some(wake) = continue_drain {
                                        wake.notify_one();
                                    }
                                }
                            }
                        }
                        if queued_worker.fetch_sub(1, Ordering::AcqRel) == 1 {
                            drop_active_worker.store(false, Ordering::Release);
                        }
                    }
                }) {
                Ok(jh) => {
                    st.tx = Some(tx);
                    st.join = Some(jh);
                }
                Err(_) => {
                    self.drop_active.store(true, Ordering::Release);
                    metrics.notify_inval_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn reserve_reclaim(&self, metrics: &FuseV2Metrics) -> Option<ReclaimScan<'_>> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.stopped || st.reservation.is_some()
            || self.queued.load(Ordering::Acquire) >= PROACTIVE_NOTIFY_WINDOW
            || st.last_scan.is_some_and(|last| last.elapsed() < PROACTIVE_INLINE_INTERVAL)
        {
            return None;
        }
        self.ensure_worker(&mut st, metrics);
        let permit = match st.tx.as_ref()?.clone().try_reserve_owned() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => return None,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                st.tx = None;
                self.drop_active.store(true, Ordering::Release);
                metrics.notify_inval_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        st.reservation = Some(permit);
        st.last_scan = Some(Instant::now());
        Some(ReclaimScan { dispatcher: self, armed: true })
    }

    fn send(&self, cmd: NotifyCmd, metrics: &FuseV2Metrics) {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if st.stopped {
            return;
        }
        self.ensure_worker(&mut st, metrics);
        if let Some(ref tx) = st.tx {
            let depth = self.queued.fetch_add(1, Ordering::AcqRel) + 1;
            match tx.try_send(cmd) {
                Ok(()) => {
                    metrics.notify_queue_peak.fetch_max(depth as u64, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.queued.fetch_sub(1, Ordering::AcqRel);
                    self.drop_active.store(true, Ordering::Release);
                    metrics.notify_queue_full_total.fetch_add(1, Ordering::Relaxed);
                    metrics.notify_inval_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.queued.fetch_sub(1, Ordering::AcqRel);
                    self.drop_active.store(true, Ordering::Release);
                    st.tx = None;
                    metrics.notify_inval_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn take_for_shutdown(&self) -> Option<std::thread::JoinHandle<()>> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.stopped = true;
        st.reservation.take();
        // Dropping `tx` closes the bounded channel so `dtfs-fuse-notify` exits cleanly.
        st.tx = None;
        st.join.take()
    }

    fn stop_blocking(&self) {
        if let Some(jh) = self.take_for_shutdown() {
            let _ = jh.join();
        }
    }

    async fn stop_async(&self) {
        if let Some(jh) = self.take_for_shutdown() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            })
            .await;
        }
    }

    #[cfg(test)]
    fn is_running(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        st.tx.is_some() && st.join.is_some()
    }
}

enum SyncReleaseTake {
    NotFound,
    FallbackAsync,
    Committed(OpenHandle, u32, u32),
}

/// High-performance Linux 6.0–6.18+ Direct-BOS FUSE v2 filesystem handler.
pub struct DtfsFuseV2 {
    cfg: FuseV2Config,
    rss_governor: Arc<RssGovernor>,
    meta: Arc<FuseClient>,
    meta_batcher: AsyncMetaBatcher,
    data_plane: Arc<DirectDataPlane>,
    meta_cache: Arc<MetaCache>,
    passthrough: Arc<PassthroughManager>,
    metrics: Arc<FuseV2Metrics>,
    remote_root_ino: u64,
    mount_id: u64,
    coherence_mode: AtomicU8,
    coherence_lease_epoch: AtomicU64,
    positive_lease: std::sync::OnceLock<Arc<PositiveLease>>,
    coherence_endpoint: RwLock<Option<String>>,
    coherence_epoch_cb: RwLock<Option<Arc<dyn Fn(u64) + Send + Sync>>>,
    inflight_writes: AtomicU64,
    inflight_writes_seq: AtomicU64,
    inflight_writes_zero: Notify,
    claim_degraded: Arc<AtomicBool>,
    claim_renew_notify: Arc<Notify>,
    caps: RwLock<Option<NegotiatedCaps>>,
    notifier: RwLock<Option<FuseNotifier>>,
    notify_worker: NotifyDispatcher,
    endmount_done: AtomicBool,
    init_tx: Mutex<Option<oneshot::Sender<NegotiatedCaps>>>,
    next_fh: AtomicU64,
    open_handle_count: AtomicUsize,
    open_dir_handle_count: AtomicUsize,
    handles: [RwLock<HashMap<u64, OpenHandle>>; META_CACHE_SHARDS],
    dir_handles: [RwLock<HashMap<u64, DirHandle>>; META_CACHE_SHARDS],
    /// Immediate wakeup for the background proactive dentry reclaim task when pinned >= 100% soft.
    reclaim_wake: Arc<Notify>,
    /// Shared lock-free 5-dimensional client QoS controller (reuses embedded `DataEngine::qos()`).
    qos: Arc<ClientQosController>,
    /// Quota headroom & low-headroom synchronous pre-commit tracker (`EDQUOT` parity).
    quota_tracker: QuotaHeadroomTracker,
    /// Set by `CoherenceEventKind::AuthRevoked` or HTTP 401/403 heartbeat -> forces `EACCES`.
    auth_revoked: AtomicBool,
    /// Optional shutdown sender triggered on `AuthRevoked` to unmount cleanly.
    auth_revoked_shutdown: Mutex<Option<watch::Sender<bool>>>,
    aux_cap_per_shard: usize,
    known_dirs: [RwLock<BoundedDirSetShard>; META_CACHE_SHARDS],
    parent_map: [RwLock<BoundedParentMapShard>; META_CACHE_SHARDS],
    /// Lazily opened server pin handles (`remote_ino -> pin_remote_fh`) for files opened
    /// via zero-RPC `try_open_sync` that are unlinked/overwritten or recalled to `SharedCoherent`.
    pinned_remote_fhs: [RwLock<HashMap<u64, u64>>; META_CACHE_SHARDS],
    /// Background coalescing close batcher (`MetadataBatch(Close)`).
    close_batcher: Arc<CloseBatcher>,
    /// Staged `O_TMPFILE` inodes not yet published via `FUSE_LINK`.
    unlinked_tmpfiles: RwLock<HashSet<u64>>,
    /// Exact count of `unlinked_tmpfiles` enabling zero-lock skip on normal `link`/`release`.
    unlinked_tmpfiles_count: AtomicUsize,
    /// Number of in-flight unresolved `unlink`/`rename` RPCs (where child/victim ino was not
    /// resolved in `MetaCache`); gates zero-RPC unpinned `try_open_sync` (`R2-P1-7`).
    unresolved_unlink_inflight: AtomicUsize,
    /// Monotonic logical happens-before sequence counter bumped on every local inode mutation
    /// (immune to client/server clock skew). Paired with `MetaCache::recent_local_mutations`
    /// to reject stale in-flight read-only metadata RPCs (`ListCookie`, `Stat`, `Lookup`).
    local_mutation_seq: AtomicU64,
    /// Monotonic microsecond timestamp of the last `libc::malloc_trim(0)` invocation.
    last_heap_trim_us: AtomicU64,
}

/// Cancel-safe RAII guard covering an async local inode mutation or flush barrier.
/// Bumps `local_mutation_seq` both before AND after the mutation while marking the inode
/// as having an in-flight local mutation in between so no concurrent read-only metadata RPC
/// can ever clobber `MetaCache` across the dirty->clean transition window.
struct LocalInodeMutationGuard<'a> {
    fs: &'a DtfsFuseV2,
    remote_ino: u64,
}

impl Drop for LocalInodeMutationGuard<'_> {
    fn drop(&mut self) {
        let _ = self.fs.note_local_inode_mutation(self.remote_ino);
        self.fs
            .meta_cache
            .end_inflight_local_mutation(self.remote_ino);
    }
}

impl Drop for DtfsFuseV2 {
    fn drop(&mut self) {
        self.notify_worker.stop_blocking();
    }
}

impl DtfsFuseV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: FuseV2Config,
        meta: Arc<FuseClient>,
        data_plane: Arc<DirectDataPlane>,
        passthrough: Arc<PassthroughManager>,
        metrics: Arc<FuseV2Metrics>,
        remote_root_ino: u64,
        mount_id: u64,
        claim_degraded: Arc<AtomicBool>,
        init_tx: Option<oneshot::Sender<NegotiatedCaps>>,
    ) -> Self {
        let max_inodes = cfg.max_inodes.max(256);
        let aux_cap_per_shard = max_inodes.div_ceil(META_CACHE_SHARDS).max(16);
        let cache_cfg = MetaCacheConfig {
            max_inodes,
            max_dir_entries: cfg.max_dir_entries.max(512),
            default_ttl: cfg.metadata_ttl,
            ..MetaCacheConfig::default()
        };
        let meta_cache = Arc::new(if cfg.exclusive && cfg.exclusive_positive_cache
            && cfg.max_pinned_inodes > 0
        {
            MetaCache::with_name_sharing(cache_cfg, true)
        } else {
            MetaCache::new(cache_cfg)
        });
        metrics.attach_cache(&meta_cache);
        let initial_mode = cfg.initial_coherence_mode;
        metrics.coherence_mode_shared.store(
            u64::from(initial_mode == CoherenceMode::SharedCoherent),
            Ordering::Relaxed,
        );
        let close_batcher = CloseBatcher::new(Arc::clone(&meta), Arc::clone(&metrics));
        let meta_batcher = AsyncMetaBatcher::with_default_inflight(Arc::clone(&meta));
        let qos = match data_plane.embedded_engine() {
            Some(eng) => Arc::clone(eng.qos()),
            None => Arc::new(ClientQosController::new(LocalQosLimits {
                read_iops: cfg.max_read_iops,
                write_iops: cfg.max_write_iops,
                meta_iops: cfg.max_meta_iops,
                read_bps: cfg.max_read_bps,
                write_bps: cfg.max_write_bps,
            })),
        };
        let quota_tracker = QuotaHeadroomTracker::new(cfg.quota_bytes, cfg.quota_files);
        Self {
            rss_governor: RssGovernor::new(resolve_max_rss_bytes(
                (cfg.max_rss_bytes > 0).then_some(cfg.max_rss_bytes),
                DEFAULT_FUSE_MAX_RSS_BYTES,
            )),
            cfg,
            meta,
            meta_batcher,
            data_plane,
            meta_cache,
            passthrough,
            metrics,
            remote_root_ino,
            mount_id,
            coherence_mode: AtomicU8::new(initial_mode as u8),
            coherence_lease_epoch: AtomicU64::new(0),
            positive_lease: std::sync::OnceLock::new(),
            coherence_endpoint: RwLock::new(None),
            coherence_epoch_cb: RwLock::new(None),
            inflight_writes: AtomicU64::new(0),
            inflight_writes_seq: AtomicU64::new(0),
            inflight_writes_zero: Notify::new(),
            claim_degraded,
            claim_renew_notify: Arc::new(Notify::new()),
            caps: RwLock::new(None),
            notifier: RwLock::new(None),
            notify_worker: NotifyDispatcher::default(),
            endmount_done: AtomicBool::new(false),
            init_tx: Mutex::new(init_tx),
            next_fh: AtomicU64::new(1),
            open_handle_count: AtomicUsize::new(0),
            open_dir_handle_count: AtomicUsize::new(0),
            handles: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            dir_handles: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            reclaim_wake: Arc::new(Notify::new()),
            qos,
            quota_tracker,
            auth_revoked: AtomicBool::new(false),
            auth_revoked_shutdown: Mutex::new(None),
            aux_cap_per_shard,
            known_dirs: std::array::from_fn(|_| RwLock::new(BoundedDirSetShard::default())),
            parent_map: std::array::from_fn(|_| RwLock::new(BoundedParentMapShard::default())),
            pinned_remote_fhs: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            close_batcher,
            unlinked_tmpfiles: RwLock::new(HashSet::new()),
            unlinked_tmpfiles_count: AtomicUsize::new(0),
            unresolved_unlink_inflight: AtomicUsize::new(0),
            local_mutation_seq: AtomicU64::new(1),
            last_heap_trim_us: AtomicU64::new(monotonic_now_us()),
        }
    }

    fn install_positive_lease(&self, lease: PositiveLease) {
        let lease = Arc::new(lease);
        if self.positive_lease.set(Arc::clone(&lease)).is_ok() {
            let _ = self.metrics.positive_lease.set(Arc::downgrade(&lease));
        }
    }

    fn positive_authority(&self, lease: &PositiveLease) -> bool {
        if self.check_claim_healthy().is_err() || self.endmount_done()
            || self.coherence_mode() != CoherenceMode::SingleWriter
            || self.notify_worker.is_drop_active()
            || self.metrics.notify_inval_dropped.load(Ordering::Acquire) != 0
            || self.meta_cache.resync_epoch() != lease.cache_epoch
        {
            lease.fence();
            return false;
        }
        self.is_coherence_stream_connected() && lease.active(lease_now(), self.coherence_lease_epoch())
    }

    /// Called only for read-only metadata requests that missed ordinary TTL
    /// checks. The original name, parent, and file must all remain resident.
    /// Hold no async guard or data-plane lock while pinning the lookup.
    fn leased_regular(
        &self,
        ctx: RequestContext,
        ino_or_parent: u64,
        name: Option<&str>,
    ) -> Option<CompactStat> {
        let lease = self.positive_lease.get()?;
        let result = (|| {
            if !self.positive_authority(lease) {
                return None;
            }
            let mutation = self.local_mutation_seq.load(Ordering::Acquire);
            let ino = if let Some(name) = name {
                let child = self.meta_cache.lease_child(ino_or_parent, name)?;
                if self.meta_cache.has_inflight_local_mutation(ino_or_parent) {
                    return None;
                }
                self.meta_cache.lease_stat(ino_or_parent, lease.cache_epoch, false, |parent| {
                    parent.is_dir() && parent.nlink != 0
                        && posix_access_check_compact(ctx.uid, ctx.gid, parent, libc::X_OK).is_ok()
                })?;
                child
            } else {
                ino_or_parent
            };
            if self.meta_cache.has_inflight_local_mutation(ino) || self.data_plane.has_dirty_inode(ino) {
                return None;
            }
            self.meta_cache.lease_stat(ino, lease.cache_epoch, name.is_some(), |stat| {
                stat.is_reg() && stat.nlink == 1 && (ctx.uid == 0 || ctx.uid == stat.uid)
                    && self.local_mutation_seq.load(Ordering::Acquire) == mutation
                    && self.positive_authority(lease)
            })
        })();
        if result.is_none() {
            lease.fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn leased_entry(&self, ctx: RequestContext, parent: u64, name: &str) -> Option<std::result::Result<FuseEntryOut, i32>> {
        let lease = self.positive_lease.get()?;
        if self.lookup_pin_pressure() {
            return None;
        }
        let stat = self.leased_regular(ctx, parent, Some(name))?;
        lease.lookup_hits.fetch_add(1, Ordering::Relaxed);
        let mut result = self.make_entry_out_from_compact(&stat);
        result.entry_valid = 0;
        result.entry_valid_nsec = 0;
        result.attr_valid = 0;
        result.attr_valid_nsec = 0;
        Some(Ok(result))
    }

    /// Start the background `CloseBatcher` task on `handle` (idempotent).
    pub fn start_close_batcher(&self, handle: &tokio::runtime::Handle) {
        self.close_batcher.start(handle);
    }

    pub fn meta_batcher(&self) -> &AsyncMetaBatcher {
        &self.meta_batcher
    }

    #[inline]
    fn endmount_done(&self) -> bool {
        self.endmount_done.load(Ordering::Acquire)
    }

    pub fn metrics(&self) -> &Arc<FuseV2Metrics> {
        &self.metrics
    }

    pub fn data_plane(&self) -> &Arc<DirectDataPlane> {
        &self.data_plane
    }

    pub fn meta_cache(&self) -> &Arc<MetaCache> {
        &self.meta_cache
    }

    pub fn remote_root_ino(&self) -> u64 {
        self.remote_root_ino
    }

    pub fn mount_id(&self) -> u64 {
        self.mount_id
    }

    /// Current runtime coherence mode (`SingleWriter` or `SharedCoherent`).
    #[inline]
    pub fn coherence_mode(&self) -> CoherenceMode {
        CoherenceMode::from_u8(self.coherence_mode.load(Ordering::Acquire))
    }

    pub fn set_coherence_endpoint(&self, endpoint: Option<String>) {
        *self
            .coherence_endpoint
            .write()
            .unwrap_or_else(|p| p.into_inner()) = endpoint;
    }

    pub fn set_coherence_epoch_cb(&self, cb: Arc<dyn Fn(u64) + Send + Sync>) {
        *self
            .coherence_epoch_cb
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(cb);
    }

    pub fn set_coherence_epoch(&self, epoch: u64) {
        if let Some(lease) = self.positive_lease.get() {
            lease.observe_epoch(epoch);
        }
        self.coherence_lease_epoch.store(epoch, Ordering::Release);
        self.metrics
            .coherence_lease_epoch
            .store(epoch, Ordering::Release);
        let cb = self
            .coherence_epoch_cb
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(f) = cb {
            f(epoch);
        }
    }

    pub fn coherence_lease_epoch(&self) -> u64 {
        self.coherence_lease_epoch.load(Ordering::Acquire)
    }

    async fn drain_inflight_writes(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.inflight_writes_zero.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inflight_writes.load(Ordering::Acquire) == 0 {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// Spawn `data_plane.flush(0, true)` on a dedicated Tokio task and await its completion
    /// up to `deadline`. If the recall budget expires first, the spawned task is detached so
    /// it continues safely to completion in the background without ever dropping popped dirty
    /// buffers or leaving `DataEngine::state.inflight` stuck.
    async fn flush_data_plane_bounded(&self, deadline: Instant) -> Result<()> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
        }
        let dp = Arc::clone(&self.data_plane);
        let (done_tx, mut done_rx) = oneshot::channel::<Result<()>>();
        tokio::spawn(async move {
            let res = dp.flush(0, true).await;
            if let Err(Err(e)) = done_tx.send(res) {
                eprintln!(
                    "dtfs-fuse v2 detached recall flush error (errno {}): {}",
                    e.code, e.message
                );
            }
        });
        match tokio::time::timeout(rem, &mut done_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::new(libc::EIO, "recall flush task aborted")),
            Err(_) => Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget")),
        }
    }

    /// Demote to `SharedCoherent`, clear `complete_dirs` / `no_security_xattrs` / negative
    /// dentries, lazily pin open unpinned FDs, drain `CloseBatcher`, trigger a bounded
    /// best-effort `syncfs(2)` on the mountpoint so kernel `FUSE_WRITEBACK_CACHE` dirty pages
    /// flush down to userspace, drain in-flight `FUSE_WRITE` handlers, and run a bounded
    /// cancel-safe `data_plane.flush(0, true)` barrier within [`RECALL_TOTAL_BUDGET`].
    pub async fn recall_to_shared(&self) -> Result<()> {
        self.fence_positive_lease();
        let deadline = Instant::now() + RECALL_TOTAL_BUDGET;
        let remaining = || deadline.saturating_duration_since(Instant::now());

        self.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        self.metrics
            .coherence_mode_shared
            .store(1, Ordering::Release);
        self.passthrough.set_enabled(false);
        self.meta_cache.clear_all_complete_dirs();
        self.meta_cache.clear_all_no_security_xattrs();
        self.meta_cache.clear_all_negatives();

        // Pin any zero-RPC `try_open_sync` handles so server open-unlink / lease tracking
        // observes every live descriptor before transitioning to SharedCoherent.
        for ino in self.meta_cache.unpinned_open_inodes() {
            let rem = remaining();
            if rem.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
            if tokio::time::timeout(rem, self.ensure_open_inode_pinned(ino))
                .await
                .is_err()
            {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
        }

        // Drain queued batched closes before flushing data (spawned for cancel-safety).
        if !self.close_batcher.is_drained() {
            let rem = remaining();
            if rem.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
            let cb = Arc::clone(&self.close_batcher);
            let mut drain_task = tokio::spawn(async move { cb.drain().await });
            if tokio::time::timeout(rem, &mut drain_task).await.is_err() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
        }

        // Best-effort bounded kernel syncfs so FUSE_WRITEBACK_CACHE dirty pages
        // reach our userspace DataEngine before the durable flush barrier runs.
        let mut syncfs_timed_out = false;
        let mp = self.cfg.mountpoint.clone();
        if !mp.as_os_str().is_empty() {
            let rem = remaining();
            if rem.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
            let sync_budget = RECALL_SYNCFS_TIMEOUT.min(rem);
            let sync_task = tokio::task::spawn_blocking(move || {
                if let Ok(file) = std::fs::File::open(&mp) {
                    unsafe {
                        let _ = libc::syncfs(file.as_raw_fd());
                    }
                }
            });
            if tokio::time::timeout(sync_budget, sync_task).await.is_err() {
                syncfs_timed_out = true;
            }
        }

        // Wait for bounce-copied FUSE_WRITE handlers dispatched by syncfs to enter DataEngine.
        let rem = remaining();
        if rem.is_zero() {
            return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
        }
        self.drain_inflight_writes(RECALL_INFLIGHT_DRAIN_TIMEOUT.min(rem))
            .await;

        let seq_before = self.inflight_writes_seq.load(Ordering::Acquire);
        self.flush_data_plane_bounded(deadline).await?;
        if self.inflight_writes_seq.load(Ordering::Acquire) != seq_before {
            let rem = remaining();
            if rem.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
            self.drain_inflight_writes(Duration::from_millis(50).min(rem))
                .await;
            self.flush_data_plane_bounded(deadline).await?;
        }

        // Final fast drain catches any racing `try_release_sync` that entered just before recall.
        if !self.close_batcher.is_drained() {
            let rem = remaining();
            if rem.is_zero() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
            let cb = Arc::clone(&self.close_batcher);
            let mut final_drain = tokio::spawn(async move { cb.drain().await });
            if tokio::time::timeout(rem, &mut final_drain).await.is_err() {
                return Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"));
            }
        }
        if syncfs_timed_out {
            // Do not falsely ACK `flushed: true` to the server when kernel syncfs timed out.
            return Err(Error::new(libc::ETIMEDOUT, "recall syncfs timed out"));
        }
        Ok(())
    }

    /// Promote back to `SingleWriter` fast mode (restoring negotiated `FUSE_PASSTHROUGH`
    /// only on read-only mounts where writeback cache is inactive).
    pub fn promote_single_writer(&self) {
        self.coherence_mode
            .store(CoherenceMode::SingleWriter as u8, Ordering::Release);
        self.metrics
            .coherence_mode_shared
            .store(0, Ordering::Release);
        let enable_pt = self.caps_snapshot_raw().is_some_and(|c| {
            c.passthrough
                && self.cfg.passthrough
                && self.cfg.read_only
                && !c.writeback_cache
                && matches!(self.cfg.data_plane_mode, DataPlaneMode::Embedded)
        });
        self.passthrough.set_enabled(enable_pt);
    }

    /// Apply a targeted remote invalidation for `ino` (and optional `(parent_ino, name)`):
    /// skips foreign / untracked inodes and directories (eliminating multi-tenant foreign-PVC
    /// `FUSE_NOTIFY_INVAL_*` storms), and for tracked entries invalidates `MetaCache` (including
    /// negative dentries & parent dir snapshots), drops `ReadPlanCache` via
    /// `data_plane.invalidate`, and notifies the Linux kernel via `FUSE_NOTIFY_INVAL_INODE` +
    /// optional `FUSE_NOTIFY_INVAL_ENTRY`.
    pub fn apply_remote_invalidation(
        &self,
        ino: u64,
        parent_ino: Option<u64>,
        name: Option<&str>,
    ) {
        self.fence_positive_lease();
        if ino != 0 {
            let is_dirty = self.data_plane.has_dirty_inode(ino);
            let tracked = ino == self.remote_root_ino
                || self.meta_cache.has_inode(ino)
                || self.is_known_dir(ino)
                || is_dirty;
            if tracked {
                self.meta_cache.invalidate_inode(ino);
                if !is_dirty && !self.data_plane.has_dirty_inode(ino) {
                    self.meta_cache.clear_local_overrides(ino, None);
                }
                self.data_plane.invalidate(ino);
                if let Some(fuse_ino) = self.to_fuse_ino(ino) {
                    self.notify_inval_inode_async(fuse_ino, 0, 0);
                }
            } else {
                // F-P0-10: Clear `fresh_inodes` (`known_zero_from`) and `ReadPlanCache` even for
                // cold/forgotten inodes: unconditional O(1) in Embedded mode, and targeted
                // `BARRIER_INVALIDATE` in ExternalClientd mode only for truncated/written inodes.
                self.data_plane.invalidate_cold_or_forgotten(ino);
            }
        }
        if let Some(p) = parent_ino {
            if p != 0 {
                let parent_tracked = p == self.remote_root_ino
                    || self.is_known_dir(p)
                    || self.meta_cache.has_inode(p)
                    || self.meta_cache.is_dir_complete(p)
                    || self.meta_cache.get_dir_snapshot(p).is_some()
                    || name.is_some_and(|n| {
                        self.meta_cache.lookup_child_any(p, n).is_some()
                            || matches!(
                                self.meta_cache.lookup_child(p, n),
                                DirLookupResult::Negative
                            )
                    });
                if parent_tracked {
                    self.meta_cache.invalidate_inode(p);
                    if let Some(n) = name {
                        self.meta_cache.remove_child(p, n, false);
                    } else {
                        self.meta_cache.invalidate_dir(p);
                    }
                    // Evict Linux FOPEN_CACHE_DIR readdir cache and refresh dir mtime/nlink.
                    if let Some(parent_fuse) = self.to_fuse_ino(p) {
                        self.notify_inval_inode_async(parent_fuse, 0, 0);
                        if let Some(raw) = name.and_then(|n| linux_name(n).ok()) {
                            self.notify_inval_entry_async(
                                parent_fuse,
                                raw.into_owned(),
                                false,
                            );
                        }
                    }
                }
            }
        }
    }

    /// Full clean cache resynchronization: notifies active directories FIRST (before
    /// clearing `known_dirs`), bumps `MetaCache::resync_epoch` so pinned inodes beyond
    /// `FULL_RESYNC_KERNEL_INVAL_CAP` (4,096) never retain stale attributes, invalidates all
    /// clean `MetaCache` inodes and cached directories while preserving open handles/barriers/
    /// dirty writes, clears `ReadPlanCache` via `data_plane.invalidate(0)`, and pushes bounded
    /// `FUSE_NOTIFY_INVAL_INODE` notifications to drop kernel page/attr/dir caches.
    pub fn apply_full_resync(&self) {
        self.fence_positive_lease();
        let mut to_notify: Vec<u64> = Vec::new();
        // P1-10: Always prioritize active directories (including root) BEFORE files and
        // BEFORE `clear_clean_meta()` clears `known_dirs`!
        if let Some(root_fuse) = self.to_fuse_ino(self.remote_root_ino) {
            to_notify.push(root_fuse);
        }
        for shard in &self.known_dirs {
            if to_notify.len() >= FULL_RESYNC_KERNEL_INVAL_CAP {
                break;
            }
            let g = shard.read().unwrap_or_else(|p| p.into_inner());
            for &dir_ino in g.entries.keys() {
                if to_notify.len() >= FULL_RESYNC_KERNEL_INVAL_CAP {
                    break;
                }
                if let Some(fuse_ino) = self.to_fuse_ino(dir_ino) {
                    to_notify.push(fuse_ino);
                }
            }
        }
        if to_notify.len() < FULL_RESYNC_KERNEL_INVAL_CAP {
            let remaining = FULL_RESYNC_KERNEL_INVAL_CAP - to_notify.len();
            for ino in self.meta_cache.collect_inodes_up_to(remaining, |ino| {
                !self.data_plane.has_dirty_inode(ino)
            }) {
                if to_notify.len() >= FULL_RESYNC_KERNEL_INVAL_CAP {
                    break;
                }
                if let Some(fuse_ino) = self.to_fuse_ino(ino) {
                    to_notify.push(fuse_ino);
                }
            }
        }
        to_notify.sort_unstable();
        to_notify.dedup();

        self.clear_clean_meta();
        self.data_plane.invalidate(0);

        if !to_notify.is_empty() {
            if let Some(notifier) = self.notifier() {
                self.notify_worker.send(
                    NotifyCmd::InvalInodeBatch {
                        notifier,
                        fuse_inos: to_notify,
                    },
                    &self.metrics,
                );
            }
        }
    }

    /// Invalidate all clean cached inode metadata and directory caches without
    /// disturbing open file handles, per-inode barriers, or dirty writeback state.
    pub fn clear_clean_meta(&self) {
        // P1-10: Bump `resync_epoch` so pinned inodes beyond the kernel notification cap
        // (and any racing dirty-during-resync inodes) are immediately treated as stale on hit.
        self.meta_cache.bump_resync_epoch();
        self.meta_cache.clear_all_dirs();
        self.meta_cache.clear_all_no_security_xattrs();
        self.meta_cache
            .invalidate_clean_inodes(|ino| !self.data_plane.has_dirty_inode(ino));
        for shard in &self.known_dirs {
            shard
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
        }
    }

    /// Throttled Linux-glibc `malloc_trim(0)` returning freed heap arena pages back to the OS
    /// at most once every 30s. MUST be called strictly outside all mutex/RwLock guards.
    fn maybe_trim_heap(&self) {
        let now_us = monotonic_now_us();
        let interval_us = HEAP_TRIM_INTERVAL.as_micros() as u64;
        let last = self.last_heap_trim_us.load(Ordering::Relaxed);
        if now_us.saturating_sub(last) < interval_us {
            return;
        }
        if self
            .last_heap_trim_us
            .compare_exchange(last, now_us, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            trim_glibc_heap_now();
        }
    }

    /// Proactively ask the Linux kernel to unhash & `FUSE_FORGET` cold, closed, clean,
    /// single-link regular-file dentries whenever `pinned_inodes > cfg.max_pinned_inodes`.
    /// Uses `force_unhash = true` ONLY when `dir_shards` confirmed the exact `child_ino`;
    /// otherwise emits safe `FUSE_NOTIFY_INVAL_ENTRY` (`force_unhash = false`, `P1-10`).
    pub fn maybe_reclaim_cold_dentries(&self, max_batch: usize) -> usize {
        if self.cfg.max_pinned_inodes == 0 || max_batch == 0 {
            return 0;
        }
        if self.meta_cache.pinned_inode_count() <= self.cfg.max_pinned_inodes {
            return 0;
        }
        let Some(notifier) = self.notifier() else {
            return 0;
        };
        // Collection invalidates cached names. Reserve one real slot first
        // so a concurrent burst of mandatory notifications cannot take it.
        let Some(scan) = self.notify_worker.reserve_reclaim(&self.metrics) else {
            self.metrics.proactive_reclaim_deferred_total.fetch_add(1, Ordering::Relaxed);
            return 0;
        };
        self.metrics.proactive_reclaim_scans_total.fetch_add(1, Ordering::Relaxed);
        let candidates = self.meta_cache.collect_proactive_dentry_reclaims(
            self.remote_root_ino,
            self.cfg.max_pinned_inodes,
            self.cfg.proactive_reclaim_min_age,
            max_batch.min(PROACTIVE_RECLAIM_MAX_PER_TICK),
            |ino| self.data_plane.has_dirty_inode(ino),
        );
        let entries: Vec<_> = candidates.into_iter().filter_map(|cand| {
            let parent = self.to_fuse_ino(cand.parent_ino)?;
            let raw = if cand.name.len() > 255 {
                linux_name(&cand.name).ok()?.into_owned()
            } else {
                cand.name.into_string().into_bytes()
            };
            Some((parent, raw, cand.confirmed_in_dir))
        }).collect();
        let dispatched = entries.len();
        let confirmed = entries.iter().filter(|e| e.2).count();
        let continue_drain = (dispatched == PROACTIVE_RECLAIM_MAX_PER_TICK)
            .then(|| Arc::clone(&self.reclaim_wake));
        if dispatched == 0 || !scan.submit(
            NotifyCmd::InvalEntryBatch { notifier, entries, continue_drain },
            &self.metrics,
        ) {
            return 0;
        }
        self.metrics.proactive_dentry_expires.fetch_add(dispatched as u64, Ordering::Relaxed);
        self.metrics.proactive_confirmed.fetch_add(confirmed as u64, Ordering::Relaxed);
        self.metrics.proactive_unconfirmed.fetch_add((dispatched - confirmed) as u64, Ordering::Relaxed);
        dispatched
    }

    /// Lightweight 2s background proactive reclaim tick: refreshes the
    /// `meta_cache_pinned_inodes` gauge and, when `pinned_inodes` exceeds
    /// `cfg.max_pinned_inodes`, proactively unhashes cold regular-file dentries without running
    /// full cache maintenance.
    pub fn run_fast_proactive_reclaim_tick(&self) -> usize {
        let pinned = self.meta_cache.pinned_inode_count();
        self.metrics
            .meta_cache_pinned_inodes
            .store(pinned as u64, Ordering::Relaxed);
        if self.cfg.max_pinned_inodes == 0 || pinned <= self.cfg.max_pinned_inodes {
            return 0;
        }
        let reclaimed = self.maybe_reclaim_cold_dentries(PROACTIVE_RECLAIM_MAX_PER_TICK);
        self.metrics.meta_cache_pinned_inodes.store(
            self.meta_cache.pinned_inode_count() as u64,
            Ordering::Relaxed,
        );
        reclaimed
    }

    /// Periodic maintenance pass: compacts flushed `InodeCold` allocations, prunes dead
    /// weak barriers, sweeps expired directory caches, shrinks sparse shard hash maps,
    /// runs embedded/external data-plane maintenance, triggers proactive cold-file dentry
    /// reclaim above `cfg.max_pinned_inodes`, refreshes Prometheus cache-size gauges, and
    /// performs a throttled Linux-glibc `malloc_trim(0)` strictly outside all locks.
    pub fn run_maintenance(&self) {
        if self.positive_lease.get().is_some_and(|lease| !self.positive_authority(lease)) {
            self.meta_cache.drain_forgotten_pass();
        }
        let report = self
            .meta_cache
            .run_maintenance(|ino| self.data_plane.has_dirty_inode(ino));
        for ev_ino in report.evicted_inodes {
            self.prune_forgotten_inode(ev_ino);
        }

        let mut known_dirs_entries = 0usize;
        for shard in &self.known_dirs {
            let mut g = shard.write().unwrap_or_else(|p| p.into_inner());
            g.shrink_if_sparse(self.aux_cap_per_shard);
            known_dirs_entries += g.len();
        }

        let mut parent_map_entries = 0usize;
        for shard in &self.parent_map {
            let mut g = shard.write().unwrap_or_else(|p| p.into_inner());
            g.shrink_if_sparse(self.aux_cap_per_shard);
            parent_map_entries += g.len();
        }

        for shard in &self.handles {
            let mut g = shard.write().unwrap_or_else(|p| p.into_inner());
            if g.capacity() > 256 && g.len() * 4 < g.capacity() {
                let target = g.len().max(64);
                g.shrink_to(target);
            }
        }
        for shard in &self.dir_handles {
            let mut g = shard.write().unwrap_or_else(|p| p.into_inner());
            if g.capacity() > 256 && g.len() * 4 < g.capacity() {
                let target = g.len().max(64);
                g.shrink_to(target);
            }
        }
        for shard in &self.pinned_remote_fhs {
            let mut g = shard.write().unwrap_or_else(|p| p.into_inner());
            if g.capacity() > 256 && g.len() * 4 < g.capacity() {
                let target = g.len().max(64);
                g.shrink_to(target);
            }
        }
        {
            let mut g = self
                .unlinked_tmpfiles
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if g.capacity() > 256 && g.len() * 4 < g.capacity() {
                let target = g.len().max(64);
                g.shrink_to(target);
            }
        }

        // Compact data-plane queues/caches (ReadPlanCache, ram_spill_queue, recent_commits, etc.).
        self.data_plane.run_maintenance();

        // Proactively unhash cold regular-file dentries when pinned_inodes > soft cap.
        let reclaimed = self.maybe_reclaim_cold_dentries(PROACTIVE_RECLAIM_MAX_PER_TICK);
        let dir_entries_after = report.dir_entries.saturating_sub(reclaimed);

        self.metrics
            .meta_cache_inodes
            .store(report.total_inodes as u64, Ordering::Relaxed);
        self.metrics.meta_cache_pinned_inodes.store(
            self.meta_cache.pinned_inode_count() as u64,
            Ordering::Relaxed,
        );
        self.metrics
            .meta_cache_cold_inodes
            .store(report.cold_inodes as u64, Ordering::Relaxed);
        self.metrics
            .meta_cache_barriers
            .store(report.barrier_entries as u64, Ordering::Relaxed);
        self.metrics
            .meta_cache_complete_dirs
            .store(report.complete_dirs as u64, Ordering::Relaxed);
        self.metrics
            .meta_cache_dir_entries
            .store(dir_entries_after as u64, Ordering::Relaxed);
        self.metrics
            .parent_map_entries
            .store(parent_map_entries as u64, Ordering::Relaxed);
        self.metrics
            .known_dirs_entries
            .store(known_dirs_entries as u64, Ordering::Relaxed);

        // Strictly outside all locks: return freed glibc heap arenas to the OS (throttled 30s).
        self.maybe_trim_heap();
    }

    /// Synchronous inline `FUSE_WRITE` fast path (zero `BufPool` swap, zero `rt.spawn`,
    /// zero `Box::pin`).
    ///
    /// Executes ONLY when all durability, coherence, privilege-clearing, and ordering
    /// invariants hold without blocking:
    /// - writable mount & healthy claim lease,
    /// - `FUSE_WRITEBACK_CACHE` active (kernel resolves `O_APPEND` offsets locally and buffered
    ///   writes do not require immediate BOS flush),
    /// - `CoherenceMode::SingleWriter` (re-checked after entering `InflightWriteGuard` so
    ///   `recall_to_shared` strictly drains & flushes any concurrent inline write),
    /// - non-`O_DIRECT`, non-`O_SYNC`, non-`O_DSYNC` (both `req.flags` and open-time `handle.flags`),
    /// - `(req.write_flags & FUSE_WRITE_KILL_SUIDGID) == 0`,
    /// - if `FUSE_HANDLE_KILLPRIV_V2` is active and `!data.is_empty()`, `security.capability`
    ///   is already proven absent in `SingleWriter` `MetaCache`,
    /// - non-blocking per-inode `inode_barrier(remote_ino).try_read()` succeeds,
    /// - `DirectDataPlane::try_write_sync` completes synchronously (`Some(...)`).
    pub fn try_write_sync(
        &self,
        ctx: RequestContext,
        req: FuseWriteIn,
        data: &[u8],
    ) -> Option<std::result::Result<u32, i32>> {
        if let Err(errno) = self.check_writable() {
            return Some(Err(errno));
        }
        if self.quota_tracker.needs_sync_barrier(data.len() as u64, 0) {
            return None;
        }
        if let Err(errno) = self.quota_tracker.check_local_quota(data.len() as u64, 0) {
            return Some(Err(errno));
        }
        if !self.is_writeback_active() || self.coherence_mode() != CoherenceMode::SingleWriter {
            return None;
        }
        if (req.write_flags & FUSE_WRITE_KILL_SUIDGID) != 0 {
            return None;
        }
        let handle = self.get_handle(req.fh);
        let effective_flags = if req.flags != 0 {
            req.flags as i32
        } else {
            handle.as_ref().map_or(0, |h| h.flags) as i32
        };
        let direct_io = handle.as_ref().is_some_and(|h| h.direct_io)
            || (effective_flags & libc::O_DIRECT) != 0;
        let sync_flags = (effective_flags & (libc::O_SYNC | libc::O_DSYNC)) != 0
            || handle
                .as_ref()
                .is_some_and(|h| (h.flags as i32 & (libc::O_SYNC | libc::O_DSYNC)) != 0);
        if direct_io || sync_flags {
            return None;
        }

        let remote_ino = self.to_remote_ino(ctx.nodeid);
        if !data.is_empty()
            && self.is_handle_killpriv_v2_active()
            && !self.has_cached_no_security_capability(remote_ino)
        {
            return None;
        }

        // Linearize against `recall_to_shared`: enter `InflightWriteGuard` (bumping both
        // `inflight_writes` and `inflight_writes_seq`) BEFORE re-checking `SingleWriter` so
        // recall either waits for this write or we observe `SharedCoherent` and bail cleanly.
        let _inflight_write = InflightWriteGuard::enter(self);
        if self.coherence_mode() != CoherenceMode::SingleWriter {
            return None;
        }

        let barrier = self.meta_cache.inode_barrier(remote_ino);
        let _write_shared_guard = barrier.try_read().ok()?;

        let now = now_ns();
        let res = self.data_plane.try_write_sync(
            remote_ino,
            req.offset,
            data,
            DirectMtimeMode::Set,
            now,
            self.mount_id,
        )?;
        match res {
            Ok(written) => {
                if let Some(h) = &handle {
                    h.dirty_written.store(true, Ordering::Release);
                }
                self.meta_cache.note_local_write(
                    remote_ino,
                    req.offset.saturating_add(written as u64),
                    now,
                );
                self.quota_tracker.note_local_bytes_delta(written as i64);
                self.note_local_inode_mutation(remote_ino);
                Some(Ok(written as u32))
            }
            Err(e) => Some(Err(errno_from_core(&e))),
        }
    }

    /// Async counterpart to `try_setattr_sync`'s dirty writeback coalescing path, invoked
    /// inside `setattr()` AFTER acquiring `inode_barrier(remote_ino).write_owned().await`.
    /// Handles the multi-queue race where `fuse_flush_times` arrived microseconds ahead of
    /// a concurrent `FUSE_WRITE` on another `/dev/fuse` worker queue. Never drops explicit
    /// `utimensat`/`futimens` updates on clean inodes or out-of-bounds timestamps.
    async fn try_coalesce_dirty_writeback_setattr_async(
        &self,
        remote_ino: u64,
        req: FuseSetattrIn,
    ) -> Option<FuseAttrOut> {
        const SYNC_ALLOWED: u32 = FATTR_SIZE
            | FATTR_ATIME
            | FATTR_MTIME
            | FATTR_MTIME_NOW
            | FATTR_CTIME
            | FATTR_FH
            | FATTR_LOCKOWNER;
        const SYNC_ACTIONABLE: u32 =
            FATTR_SIZE | FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME;
        const COARSE_CLOCK_TOLERANCE_NS: u64 = 50_000_000;

        let valid = req.valid;
        if (valid & !SYNC_ALLOWED) != 0 || (valid & SYNC_ACTIONABLE) == 0 {
            return None;
        }
        let has_size = (valid & FATTR_SIZE) != 0;
        let has_atime = (valid & FATTR_ATIME) != 0;
        let has_mtime = (valid & FATTR_MTIME) != 0;
        let has_mtime_now = (valid & FATTR_MTIME_NOW) != 0;
        let has_ctime = (valid & FATTR_CTIME) != 0;
        if !has_size && !has_mtime && !has_mtime_now {
            return None;
        }
        if has_size && !self.has_cached_no_security_capability(remote_ino) {
            return None;
        }

        let eng = self.data_plane.embedded_engine()?;
        if !eng.has_dirty_inode(remote_ino) {
            return None;
        }
        let meta = self.meta_cache.get_inode_any(remote_ino)?;
        let eff = meta.effective_compact_stat();
        let (pending_sz, _) = eng.pending_size(remote_ino);

        let new_size = if has_size {
            let current_size = eff.size.max(pending_sz);
            let known_max = meta.stat.size.max(pending_sz);
            if req.size < current_size || req.size > known_max {
                return None;
            }
            Some(req.size)
        } else {
            None
        };

        let req_atime_ns = if has_atime {
            Some(
                req.atime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.atimensec as u64),
            )
        } else {
            None
        };
        let req_mtime_ns = if has_mtime {
            Some(
                req.mtime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.mtimensec as u64),
            )
        } else {
            None
        };
        let req_ctime_ns = if has_ctime {
            Some(
                req.ctime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.ctimensec as u64),
            )
        } else {
            None
        };

        let dirty_req_mtime_ns = if has_mtime_now {
            req_mtime_ns.filter(|&ns| ns != 0).or_else(|| Some(now_ns()))
        } else {
            req_mtime_ns
        };
        let new_mtime = if let Some(mtime_ns) = dirty_req_mtime_ns {
            if mtime_ns == 0 {
                return None;
            }
            if mtime_ns < meta.stat.mtime_ns.saturating_sub(COARSE_CLOCK_TOLERANCE_NS) {
                return None;
            }
            if has_atime && has_ctime && !has_size {
                if mtime_ns > eff.mtime_ns.saturating_add(COARSE_CLOCK_TOLERANCE_NS) {
                    return None;
                }
                let atime_ns = req_atime_ns?;
                let max_local_ts = eff.atime_ns.max(eff.mtime_ns);
                if atime_ns < meta.stat.atime_ns.saturating_sub(COARSE_CLOCK_TOLERANCE_NS)
                    || atime_ns > max_local_ts.saturating_add(COARSE_CLOCK_TOLERANCE_NS)
                {
                    return None;
                }
            }
            Some(mtime_ns.max(meta.stat.mtime_ns))
        } else {
            None
        };

        if let Some(commit_mtime) = new_mtime {
            if eng
                .set_dirty_mtime(remote_ino, DirectMtimeMode::Set, commit_mtime)
                .await
                .is_err()
            {
                return None;
            }
        }
        if !eng.has_dirty_inode(remote_ino) {
            return None;
        }

        let updated = self.meta_cache.note_local_setattr_dirty(
            remote_ino,
            new_size,
            new_mtime,
            req_atime_ns,
            req_ctime_ns,
        )?;
        self.note_local_inode_mutation(remote_ino);
        Some(self.make_attr_out(&updated))
    }

    /// Build a JSON-serializable snapshot of negotiated Linux 6.x capabilities for `/debug/caps`.
    pub fn caps_snapshot(&self) -> CapsSnapshot {
        let caps_opt = self.caps_snapshot_raw();
        let cloned_queues = self.metrics.fuse_cloned_queues.load(Ordering::Relaxed);
        let dev_fuse_uring_workers = self.metrics.dev_fuse_uring_workers.load(Ordering::Relaxed);
        let dev_fuse_blocking_workers = self.metrics.dev_fuse_blocking_workers.load(Ordering::Relaxed);
        let coherence_mode = self.coherence_mode().as_str().to_owned();
        let coherence_lease_epoch = self.coherence_lease_epoch.load(Ordering::Acquire);
        let coherence_stream_connected = self
            .metrics
            .coherence_stream_connected
            .load(Ordering::Acquire)
            != 0;
        let coherence_endpoint = self
            .coherence_endpoint
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let data_plane_mode = self.data_plane.mode_name().to_owned();
        match caps_opt {
            Some(c) => {
                let flags = (c.negotiated_flags & 0xFFFF_FFFF) as u32;
                let flags2 = (c.negotiated_flags >> 32) as u32;
                let transport = if c.over_io_uring
                    && self.cfg.io_uring
                    && self.metrics.fuse_cap_io_uring.load(Ordering::Relaxed) != 0
                {
                    "io_uring"
                } else {
                    "cloned_dev_fuse"
                };
                CapsSnapshot {
                    abi_major: c.kernel_major,
                    abi_minor: c.negotiated_minor,
                    kernel_minor: c.kernel_minor,
                    flags,
                    flags2,
                    negotiated_flags_hex: format!("0x{:016x}", c.negotiated_flags),
                    init_ext: c.init_ext,
                    max_pages: c.max_pages,
                    max_write: c.max_write,
                    max_readahead: c.max_readahead,
                    max_background: c.max_background,
                    congestion_threshold: c.congestion_threshold,
                    transport: transport.to_owned(),
                    splice: c.splice_read || c.splice_write,
                    passthrough: c.passthrough && self.passthrough.is_enabled(),
                    io_uring: transport == "io_uring",
                    writeback: c.writeback_cache,
                    readdirplus: c.do_readdirplus,
                    parallel_dirops: c.parallel_dirops,
                    cache_symlinks: c.cache_symlinks,
                    explicit_inval: c.explicit_inval_data,
                    handle_killpriv_v2: c.handle_killpriv_v2,
                    expire_only: c.has_expire_only,
                    direct_io_allow_mmap: c.direct_io_allow_mmap,
                    atomic_o_trunc: c.atomic_o_trunc,
                    statx: c.supports_statx,
                    tmpfile: c.supports_tmpfile,
                    syncfs: c.supports_syncfs,
                    request_timeout: c.request_timeout,
                    coherence_mode,
                    coherence_lease_epoch,
                    coherence_stream_connected,
                    coherence_endpoint,
                    data_plane_mode,
                    cloned_queues,
                    dev_fuse_uring_workers,
                    dev_fuse_blocking_workers,
                }
            }
            None => CapsSnapshot {
                abi_major: 7,
                abi_minor: 0,
                kernel_minor: 0,
                flags: 0,
                flags2: 0,
                negotiated_flags_hex: "0x0000000000000000".to_owned(),
                init_ext: false,
                max_pages: 0,
                max_write: 0,
                max_readahead: 0,
                max_background: 0,
                congestion_threshold: 0,
                transport: "uninitialized".to_owned(),
                splice: false,
                passthrough: false,
                io_uring: false,
                writeback: false,
                readdirplus: false,
                parallel_dirops: false,
                cache_symlinks: false,
                explicit_inval: false,
                handle_killpriv_v2: false,
                expire_only: false,
                direct_io_allow_mmap: false,
                atomic_o_trunc: false,
                statx: false,
                tmpfile: false,
                syncfs: false,
                request_timeout: 0,
                coherence_mode,
                coherence_lease_epoch,
                coherence_stream_connected,
                coherence_endpoint,
                data_plane_mode,
                cloned_queues,
                dev_fuse_uring_workers,
                dev_fuse_blocking_workers,
            },
        }
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn shard_idx(id: u64) -> usize {
        (id as usize) & (META_CACHE_SHARDS - 1)
    }

    #[inline]
    fn to_remote_ino(&self, fuse_ino: u64) -> u64 {
        if fuse_ino == FUSE_ROOT_ID {
            self.remote_root_ino
        } else {
            fuse_ino
        }
    }

    #[inline]
    fn to_fuse_ino(&self, remote_ino: u64) -> Option<u64> {
        if remote_ino == self.remote_root_ino {
            Some(FUSE_ROOT_ID)
        } else if remote_ino == FUSE_ROOT_ID {
            // Global `/` lies outside a `--root /subdir` mount; never alias it to FUSE_ROOT_ID.
            None
        } else {
            Some(remote_ino)
        }
    }

    #[inline]
    fn check_claim_healthy(&self) -> std::result::Result<(), i32> {
        if self.auth_revoked.load(Ordering::Acquire) {
            return Err(libc::EACCES);
        }
        if self.claim_degraded.load(Ordering::Acquire) {
            Err(libc::ESTALE)
        } else {
            Ok(())
        }
    }

    /// Return the notifier used to trigger an immediate exclusive claim renewal
    /// (e.g. right after coherence detects a server restart).
    pub(crate) fn claim_renew_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.claim_renew_notify)
    }

    #[inline]
    fn check_writable(&self) -> std::result::Result<(), i32> {
        self.check_claim_healthy()?;
        if self.cfg.read_only || self.qos.is_policy_read_only() {
            Err(libc::EROFS)
        } else {
            Ok(())
        }
    }

    /// Hot-reload server-pushed `EffectiveMountPolicy` into the lock-free `ClientQosController`
    /// and local quota tracker.
    pub fn apply_effective_policy(&self, policy: &EffectiveMountPolicy) {
        self.qos.apply_policy(policy);
        self.quota_tracker
            .update_policy_limits(policy.quota_bytes, policy.quota_inodes);
    }

    /// Update quota headroom snapshot pushed by `dtfs-server`.
    pub fn update_quota_headroom(&self, headroom: &QuotaHeadroom) {
        self.quota_tracker.update_from_server(headroom);
    }

    /// Fence mount immediately with `EACCES` and initiate unmount on `AuthRevoked`.
    pub fn on_auth_revoked(&self) {
        self.fence_positive_lease();
        let was_revoked = self.auth_revoked.swap(true, Ordering::AcqRel);
        self.metrics.auth_revoked.store(1, Ordering::Relaxed);
        if !was_revoked {
            if let Some(tx) = self
                .auth_revoked_shutdown
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
            {
                let _ = tx.send(true);
            }
        }
    }

    pub fn set_auth_revoked_shutdown(&self, tx: watch::Sender<bool>) {
        *self
            .auth_revoked_shutdown
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(tx);
    }

    pub fn is_auth_revoked(&self) -> bool {
        self.auth_revoked.load(Ordering::Acquire)
    }

    pub fn qos(&self) -> &Arc<ClientQosController> {
        &self.qos
    }

    pub fn quota_tracker(&self) -> &QuotaHeadroomTracker {
        &self.quota_tracker
    }

    #[inline]
    async fn charge_meta_qos(&self) -> std::result::Result<(), i32> {
        if !self.qos.has_meta_limits() {
            return Ok(());
        }
        match self.qos.charge_meta().await {
            Ok(waited_ns) => {
                if waited_ns > 0 {
                    self.metrics
                        .qos_throttled_ns_total
                        .fetch_add(waited_ns, Ordering::Relaxed);
                }
                Ok(())
            }
            Err(e) => Err(errno_from_core(&e)),
        }
    }

    #[inline]
    fn effective_hard_max_pinned_inodes(&self) -> usize {
        if self.cfg.hard_max_pinned_inodes > 0 {
            self.cfg.hard_max_pinned_inodes
        } else {
            self.cfg.max_pinned_inodes.saturating_mul(2)
        }
    }

    /// A count spike alone should trigger reclaim. Under simultaneous hard
    /// RSS pressure route LOOKUP through the authoritative response before
    /// admitting another inode. This is sampled backpressure, not a quota
    /// on the namespace or an exact limit on concurrent requests.
    #[inline]
    fn lookup_pin_pressure(&self) -> bool {
        if !self.rss_governor.is_hard_backpressure() {
            return false;
        }
        let hard = self.effective_hard_max_pinned_inodes();
        hard != 0 && self.meta_cache.pinned_inode_count() >= hard
    }

    /// Returns `true` when non-dir `LOOKUP`/`READDIRPLUS` must clamp `entry_valid = 0`
    /// (`pinned_inodes >= 125% * max_pinned_inodes` OR `NotifyDispatcher` dropped an invalidation
    /// and has not yet drained).
    #[inline]
    fn should_clamp_non_dir_entry_valid(&self) -> bool {
        if self.notify_worker.is_drop_active() {
            return true;
        }
        let soft = self.cfg.max_pinned_inodes;
        if soft == 0 {
            return false;
        }
        let clamp_threshold = soft.saturating_add((soft / 4).max(1));
        self.meta_cache.pinned_inode_count() >= clamp_threshold
    }

    fn run_hard_cap_inline_reclaim(&self) {
        let evicted = self.meta_cache.reclaim_inline_unpinned_for_hard_cap(64);
        let expired = self.maybe_reclaim_cold_dentries(64);
        self.metrics
            .hard_reclaims_total
            .fetch_add(1, Ordering::Relaxed);
        if evicted > 0 || expired > 0 {
            self.metrics.meta_cache_pinned_inodes.store(
                self.meta_cache.pinned_inode_count() as u64,
                Ordering::Relaxed,
            );
        }
        self.reclaim_wake.notify_one();
    }

    fn try_reserve_open_handle(&self) -> std::result::Result<(), i32> {
        let cap = self.cfg.max_open_handles;
        if cap == 0 {
            return Ok(());
        }
        let mut cur = self.open_handle_count.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                self.metrics
                    .emfile_rejects_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(libc::EMFILE);
            }
            match self.open_handle_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.metrics
                        .open_handles
                        .store((cur + 1) as u64, Ordering::Relaxed);
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_open_handle_slot(&self) {
        if self.cfg.max_open_handles == 0 {
            return;
        }
        let prev = self.open_handle_count.fetch_sub(1, Ordering::AcqRel);
        self.metrics
            .open_handles
            .store(prev.saturating_sub(1) as u64, Ordering::Relaxed);
    }

    fn try_reserve_dir_handle(&self) -> std::result::Result<(), i32> {
        let cap = self.cfg.max_open_dir_handles;
        if cap == 0 {
            return Ok(());
        }
        let mut cur = self.open_dir_handle_count.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                self.metrics
                    .emfile_rejects_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(libc::EMFILE);
            }
            match self.open_dir_handle_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // Publish deltas, not snapshots that another worker may
                    // already have superseded before this thread runs.
                    self.metrics.open_dir_handles.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_dir_handle_slot(&self) {
        if self.cfg.max_open_dir_handles == 0 {
            return;
        }
        let previous = self.open_dir_handle_count.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "released an unreserved directory handle");
        self.metrics.open_dir_handles.fetch_sub(1, Ordering::Relaxed);
    }

    fn check_tmpfile_cap(&self) -> std::result::Result<(), i32> {
        let cap = self.cfg.max_unlinked_tmpfiles;
        if cap > 0 && self.unlinked_tmpfiles_count.load(Ordering::Acquire) >= cap {
            self.metrics
                .emfile_rejects_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(libc::EMFILE);
        }
        Ok(())
    }

    #[inline]
    fn effective_ttl(&self) -> Duration {
        match self.coherence_mode() {
            CoherenceMode::SingleWriter => self.cfg.metadata_ttl.min(SINGLE_WRITER_MAX_TTL),
            CoherenceMode::SharedCoherent => self.cfg.metadata_ttl.min(SHARED_COHERENT_MAX_TTL),
        }
    }

    #[inline]
    fn negative_ttl(&self) -> Duration {
        match self.coherence_mode() {
            CoherenceMode::SingleWriter => (self.effective_ttl() / 2).min(Duration::from_secs(2)),
            CoherenceMode::SharedCoherent => Duration::ZERO,
        }
    }

    #[inline]
    fn caps_snapshot_raw(&self) -> Option<NegotiatedCaps> {
        self.caps.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    #[inline]
    fn notifier(&self) -> Option<FuseNotifier> {
        self.notifier
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Dispatch `FUSE_NOTIFY_INVAL_INODE` to the single dedicated `dtfs-fuse-notify` OS thread
    /// via the bounded non-blocking notification queue so kernel notifications NEVER spawn
    /// Tokio blocking threads or deadlock against `inode_lock` / coherence consumption.
    fn notify_inval_inode_async(&self, fuse_ino: u64, off: i64, len: i64) {
        if let Some(notifier) = self.notifier() {
            self.notify_worker.send(
                NotifyCmd::InvalInode {
                    notifier,
                    fuse_ino,
                    off,
                    len,
                },
                &self.metrics,
            );
        }
    }

    /// Dispatch `FUSE_NOTIFY_INVAL_ENTRY` to the single dedicated `dtfs-fuse-notify` OS thread
    /// via the bounded non-blocking notification queue.
    fn notify_inval_entry_async(&self, parent_fuse_ino: u64, name: Vec<u8>, force_unhash: bool) {
        if let Some(notifier) = self.notifier() {
            self.notify_worker.send(
                NotifyCmd::InvalEntry {
                    notifier,
                    parent_fuse_ino,
                    name,
                    force_unhash,
                },
                &self.metrics,
            );
        }
    }

    #[inline]
    fn meta_batch_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            std::env::var_os("DTFS_META_BATCH").as_deref() != Some(std::ffi::OsStr::new("0"))
        })
    }

    /// Submit one metadata mutation via `AsyncMetaBatcher`, falling back to `single` ONLY
    /// when the op provably did not execute (`ENOSYS` unsupported server/op or per-item
    /// admission `EAGAIN`/`EBUSY`). Ambiguous transport failures are NEVER replayed.
    async fn batch_or_single_with_gen<T, F, Fut>(
        &self,
        op: MetaOp,
        map: impl FnOnce(MetaOutcome, u64) -> std::result::Result<T, i32>,
        single: F,
    ) -> std::result::Result<T, i32>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::result::Result<T, i32>>,
    {
        if !Self::meta_batch_enabled() {
            return single().await;
        }
        match self.meta_batcher.submit_with_gen(op).await {
            Ok((item, sgen)) if item.errno == 0 => map(item, sgen),
            Ok((item, _)) if matches!(item.errno, libc::ENOSYS | libc::EAGAIN | libc::EBUSY) => {
                single().await
            }
            Ok((item, _)) => Err(if (1..=4095).contains(&item.errno) {
                item.errno
            } else {
                libc::EIO
            }),
            Err(e) if e.code == libc::ENOSYS => single().await,
            Err(e) => Err(errno_from_client(&e)),
        }
    }

    async fn batch_stat_or_single_with_gen<F, Fut>(
        &self,
        op: MetaOp,
        single: F,
    ) -> std::result::Result<(FileStat, u64), i32>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::result::Result<(FileStat, u64), i32>>,
    {
        self.batch_or_single_with_gen(
            op,
            |item, sgen| item.stat.map(|st| (st, sgen)).ok_or(libc::EPROTO),
            single,
        )
        .await
    }

    async fn batch_ok_or_single<F, Fut>(
        &self,
        op: MetaOp,
        single: F,
    ) -> std::result::Result<(), i32>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = std::result::Result<(), i32>>,
    {
        self.batch_or_single_with_gen(op, |_, _| Ok(()), single)
            .await
    }

    /// Close a server file handle through `AsyncMetaBatcher` (`MetaOp::Close`) so concurrent
    /// `SharedCoherent` `FUSE_RELEASE` calls coalesce into shared `MetadataBatch` RPCs, with
    /// retry & `close_single_with_retry` fallback matching `close_single_with_retry`.
    async fn close_batched_with_retry(&self, fh: u64) {
        if fh == 0 {
            return;
        }
        if !Self::meta_batch_enabled() {
            close_single_with_retry(&self.meta, &self.metrics, fh).await;
            return;
        }
        for attempt in 0..CLOSE_RETRY_MAX_ATTEMPTS {
            match self.meta_batcher.submit(MetaOp::Close { fh }).await {
                Ok(item) if item.errno == 0 || is_close_already_gone(item.errno) => return,
                Ok(item) if item.errno == libc::ENOSYS => {
                    close_single_with_retry(&self.meta, &self.metrics, fh).await;
                    return;
                }
                Ok(item)
                    if is_close_errno_retryable(item.errno)
                        && attempt + 1 < CLOSE_RETRY_MAX_ATTEMPTS =>
                {
                    self.metrics
                        .close_retries_total
                        .fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(close_retry_backoff(attempt)).await;
                }
                Ok(_) => {
                    self.metrics
                        .close_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(e) if is_close_already_gone(e.code) => return,
                Err(e) if e.code == libc::ENOSYS => {
                    close_single_with_retry(&self.meta, &self.metrics, fh).await;
                    return;
                }
                Err(e)
                    if is_close_errno_retryable(e.code)
                        && attempt + 1 < CLOSE_RETRY_MAX_ATTEMPTS =>
                {
                    self.metrics
                        .close_retries_total
                        .fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(close_retry_backoff(attempt)).await;
                }
                Err(_) => {
                    // R2-P2-6: Fall back to direct `close_single_with_retry` when batched close
                    // exhausts retryable `EAGAIN` attempts (or encounters any non-retryable error)
                    // so server file handles are never leaked under batcher saturation!
                    close_single_with_retry(&self.meta, &self.metrics, fh).await;
                    return;
                }
            }
        }
    }

    #[inline]
    fn is_writeback_active(&self) -> bool {
        self.caps_snapshot_raw()
            .map_or(self.cfg.writeback_cache, |c| c.writeback_cache)
    }

    #[inline]
    fn is_dont_mask_active(&self) -> bool {
        self.caps_snapshot_raw().is_some_and(|c| c.dont_mask)
    }

    #[inline]
    fn is_posix_acl_active(&self) -> bool {
        self.caps_snapshot_raw().is_some_and(|c| c.posix_acl)
    }

    #[inline]
    fn is_handle_killpriv_v2_active(&self) -> bool {
        self.caps_snapshot_raw()
            .map_or(true, |c| c.handle_killpriv_v2)
    }

    #[inline]
    fn is_coherence_stream_connected(&self) -> bool {
        self.metrics
            .coherence_stream_connected
            .load(Ordering::Acquire)
            != 0
    }

    /// True if cached metadata proves `remote_ino` has no `security.capability` xattr:
    /// - In `SingleWriter` mode: `no_security_xattrs` or cached negative `"security.capability"`.
    /// - In `SharedCoherent` mode: ONLY when `coherence_stream_connected == 1` AND the
    ///   `InodeMeta` is fresh within `effective_ttl()` (<= 200ms) or locally created and
    ///   uninvalidated (any remote `InodeAttrChanged` calls `invalidate_inode`, clearing both!).
    #[inline]
    fn has_cached_no_security_capability(&self, remote_ino: u64) -> bool {
        match self.coherence_mode() {
            CoherenceMode::SingleWriter => {
                self.meta_cache.has_no_security_xattrs(remote_ino)
                    || matches!(
                        self.meta_cache.get_xattr(remote_ino, "security.capability"),
                        Some(None)
                    )
            }
            CoherenceMode::SharedCoherent => {
                if !self.is_coherence_stream_connected() {
                    return false;
                }
                let ttl = self.effective_ttl();
                self.meta_cache
                    .has_fresh_or_created_no_security_xattrs(remote_ino, ttl)
                    || matches!(
                        self.meta_cache.get_xattr_if_fresh_or_created(
                            remote_ino,
                            "security.capability",
                            ttl
                        ),
                        Some(None)
                    )
            }
        }
    }

    /// Best-effort clear of `security.capability` xattr for `FUSE_HANDLE_KILLPRIV_V2`.
    ///
    /// Fast path (~10 ns, 0 RPCs): in `SingleWriter` mode, or in `SharedCoherent` when
    /// `coherence_stream_connected == 1` and `InodeMeta` is fresh within `effective_ttl()`
    /// or locally created & uninvalidated, returns immediately with zero RPCs whenever
    /// `no_security_xattrs` / `no_xattrs` / negative `"security.capability"` is cached.
    async fn kill_security_capability_if_present(&self, remote_ino: u64) {
        if !self.is_handle_killpriv_v2_active() {
            return;
        }
        if self.has_cached_no_security_capability(remote_ino) {
            return;
        }
        // R2-P1-6: Capture `(rpc_start_epoch, rpc_start_gen, rpc_start_seq)` BEFORE the server
        // RPC so any concurrent `FullResync`, invalidation, or local/remote xattr mutation
        // prevents writing stale negative capability / `no_security_xattrs` flags!
        let rpc_start_epoch = self.meta_cache.resync_epoch();
        let rpc_start_gen = self.meta_cache.get_inode_generation(remote_ino);
        let rpc_start_seq = self.meta_cache.last_local_mutation_seq(remote_ino);
        let can_cache_neg = || {
            (self.coherence_mode() == CoherenceMode::SingleWriter
                || self.is_coherence_stream_connected())
                && self.meta_cache.last_local_mutation_seq(remote_ino) == rpc_start_seq
        };
        let cache_negative_cap = || {
            if can_cache_neg() {
                if let Some(start_gen) = rpc_start_gen {
                    let _ = self.meta_cache.put_xattr_if_unchanged(
                        remote_ino,
                        "security.capability".to_owned(),
                        None,
                        rpc_start_epoch,
                        start_gen,
                    );
                }
            }
        };
        match self
            .meta
            .async_removexattr(remote_ino, b"security.capability")
            .await
        {
            Ok(()) => {
                // Atomically invalidate cached xattrs and (if nothing raced) cache negative
                // `"security.capability"` at the new bumped generation.
                let neg = can_cache_neg().then_some("security.capability");
                self.meta_cache.invalidate_xattrs_and_maybe_cache_neg(
                    remote_ino,
                    neg,
                    rpc_start_epoch,
                    rpc_start_gen,
                );
            }
            Err(e) if matches!(e.code, libc::ENODATA | libc::ENOSYS | libc::ENOTSUP) => {
                cache_negative_cap();
                if can_cache_neg() {
                    if let Some(start_gen) = rpc_start_gen {
                        let _ = self.meta_cache.mark_no_security_xattrs_if_absent_and_unchanged(
                            remote_ino,
                            rpc_start_epoch,
                            start_gen,
                        );
                    }
                }
            }
            Err(e) if e.code == libc::EPERM => {
                // Non-root DTFS tokens cannot remove `security.*` xattrs; probe once with
                // `getxattr` so absent capability is cached (0 RPCs after) if nothing raced.
                if can_cache_neg()
                    && matches!(
                        self.meta
                            .async_getxattr(remote_ino, b"security.capability")
                            .await,
                        Err(ge) if matches!(ge.code, libc::ENODATA | libc::ENOSYS | libc::ENOTSUP)
                    )
                {
                    cache_negative_cap();
                    if can_cache_neg() {
                        if let Some(start_gen) = rpc_start_gen {
                            let _ = self.meta_cache.mark_no_security_xattrs_if_absent_and_unchanged(
                                remote_ino,
                                rpc_start_epoch,
                                start_gen,
                            );
                        }
                    }
                }
            }
            Err(_) => {}
        }
    }

    /// Clear `S_ISUID` (and `S_ISGID` when `S_IXGRP` is set) on `remote_ino` when requested
    /// by `FUSE_WRITE_KILL_SUIDGID` or `FUSE_OPEN_KILL_SUIDGID`.
    async fn kill_suidgid_if_set(&self, remote_ino: u64) -> Option<FileStat> {
        let cur_mode = match self.meta_cache.get_inode_mode(remote_ino) {
            Some(m) => m,
            None => self.fetch_or_get_inode(remote_ino).await.ok()?.stat.mode,
        };
        let clear_mask = kill_suidgid_mask(cur_mode);
        if clear_mask == 0 {
            return None;
        }
        let new_mode = cur_mode & !clear_mask;
        if let Ok((st, sgen)) = self
            .meta
            .async_setattr_with_gen(remote_ino, 0, 1, new_mode, 0, 0, 0, 0, 0)
            .await
        {
            self.record_server_stat_with_gen(st.clone(), sgen, true);
            self.note_local_inode_mutation(remote_ino);
            Some(st)
        } else {
            None
        }
    }

    /// Unified Linux `FUSE_HANDLE_KILLPRIV_V2` privilege-clearing helper for `FUSE_WRITE`
    /// and `FUSE_OPEN(O_TRUNC)`: clears `security.capability` (zero-RPC fast path when absent)
    /// and strips SUID/SGID when `kill_suidgid` is set.
    async fn kill_priv_if_needed(&self, remote_ino: u64, kill_suidgid: bool) {
        self.kill_security_capability_if_present(remote_ino).await;
        if kill_suidgid {
            let _ = self.kill_suidgid_if_set(remote_ino).await;
        }
    }

    fn create_mode(&self, mode: u32, umask: u32) -> u32 {
        if !self.is_dont_mask_active() {
            return mode;
        }
        if self.is_posix_acl_active() {
            // Pass the effective mask through both single and batched calls.
            // Only the server can inspect the default ACL atomically at create.
            dtfs_proto_types::fuse_create_mode::encode(mode, umask)
        } else {
            mode & !(umask & 0o777)
        }
    }

    #[cfg(test)]
    #[inline]
    fn is_known_inode(&self, remote_ino: u64) -> bool {
        self.meta_cache.is_pinned_inode(remote_ino)
    }

    #[inline]
    fn is_known_dir(&self, remote_dir_ino: u64) -> bool {
        let idx = Self::shard_idx(remote_dir_ino);
        self.known_dirs[idx]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&remote_dir_ino)
    }

    fn track_known_dir(&self, remote_dir_ino: u64) {
        let idx = Self::shard_idx(remote_dir_ino);
        {
            let r = self.known_dirs[idx]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if r.contains(&remote_dir_ino) {
                return;
            }
        }
        let mut w = self.known_dirs[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        w.insert_bounded(remote_dir_ino, self.aux_cap_per_shard);
    }

    fn record_parent(&self, child_remote_ino: u64, parent_remote_ino: u64) {
        let idx = Self::shard_idx(child_remote_ino);
        {
            let r = self.parent_map[idx]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if r.get(&child_remote_ino) == Some(parent_remote_ino) {
                return;
            }
        }
        let mut w = self.parent_map[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        w.insert_bounded(child_remote_ino, parent_remote_ino, self.aux_cap_per_shard);
    }

    #[cfg(test)]
    fn known_dirs_len(&self) -> usize {
        self.known_dirs
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).len())
            .sum()
    }

    #[cfg(test)]
    fn parent_map_len(&self) -> usize {
        self.parent_map
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).len())
            .sum()
    }

    /// Kernel lookup references are always released. An independent bounded
    /// retained tier is permitted only while the original proof is continuous.
    fn finish_lookup_release(&self, ino: u64, nlookup: Option<u64>) {
        let forgotten = if let Some(lease) = self.positive_lease.get() {
            self.meta_cache.finish_forget(ino, nlookup, || {
                self.positive_authority(lease).then_some(lease.cache_epoch)
            })
        } else {
            nlookup.is_some_and(|count| self.meta_cache.dec_lookup(ino, count))
        };
        if forgotten {
            self.prune_forgotten_inode(ino);
        }
    }

    fn prune_forgotten_inode(&self, remote_ino: u64) {
        let idx = Self::shard_idx(remote_ino);
        self.known_dirs[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&remote_ino);
        self.parent_map[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&remote_ino);
        // F-P0-10: Clear `fresh_inodes` (`known_zero_from`) and `ReadPlanCache` when a
        // forgotten inode is evicted from `MetaCache` (unconditional in Embedded mode;
        // targeted to truncated/written inodes in ExternalClientd mode) so stale zero
        // watermarks cannot survive across forget + re-lookup after remote modifications.
        self.data_plane.invalidate_cold_or_forgotten(remote_ino);
    }

    fn parent_fuse_ino(&self, remote_ino: u64) -> u64 {
        if remote_ino == self.remote_root_ino {
            return FUSE_ROOT_ID;
        }
        let idx = Self::shard_idx(remote_ino);
        let r = self.parent_map[idx]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        match r.get(&remote_ino) {
            Some(p) => self.to_fuse_ino(p).unwrap_or(FUSE_ROOT_ID),
            None => FUSE_ROOT_ID,
        }
    }

    fn put_child_cached(&self, parent_remote_ino: u64, name: String, child_remote_ino: u64) {
        let ttl = self.effective_ttl();
        if !ttl.is_zero() {
            self.meta_cache
                .put_child(parent_remote_ino, name, child_remote_ino, ttl);
            self.track_known_dir(parent_remote_ino);
        } else {
            self.meta_cache.clear_dir_complete(parent_remote_ino);
            if self.cfg.max_pinned_inodes > 0 {
                self.meta_cache.record_file_dentry_for_reclaim(
                    parent_remote_ino,
                    child_remote_ino,
                    &name,
                );
            }
        }
    }

    fn put_child_replace_snapshot_cached(
        &self,
        parent_remote_ino: u64,
        name: String,
        child_remote_ino: u64,
    ) {
        let ttl = self.effective_ttl();
        if ttl.is_zero() && self.cfg.max_pinned_inodes > 0 {
            self.meta_cache.record_file_dentry_for_reclaim(
                parent_remote_ino,
                child_remote_ino,
                &name,
            );
        }
        self.meta_cache.put_child_update_snapshot(
            parent_remote_ino,
            name,
            child_remote_ino,
            0,
            ttl,
            false,
        );
        if !ttl.is_zero() {
            self.track_known_dir(parent_remote_ino);
        }
    }

    fn put_child_update_snapshot_cached(
        &self,
        parent_remote_ino: u64,
        name: String,
        child_remote_ino: u64,
        dtype: u8,
    ) {
        let ttl = self.effective_ttl();
        if ttl.is_zero() && self.cfg.max_pinned_inodes > 0 {
            self.meta_cache.record_file_dentry_for_reclaim(
                parent_remote_ino,
                child_remote_ino,
                &name,
            );
        }
        let incremental = self.coherence_mode() == CoherenceMode::SingleWriter && !ttl.is_zero();
        self.meta_cache.put_child_update_snapshot(
            parent_remote_ino,
            name,
            child_remote_ino,
            dtype,
            ttl,
            incremental,
        );
        if !ttl.is_zero() {
            self.track_known_dir(parent_remote_ino);
        }
    }

    fn put_negative_cached(&self, parent_remote_ino: u64, name: String) {
        let ttl = self.negative_ttl();
        if !ttl.is_zero() {
            self.meta_cache.put_negative(parent_remote_ino, name, ttl);
            self.track_known_dir(parent_remote_ino);
        }
    }

    /// Advance the logical happens-before counter for `remote_ino` so any read-only metadata
    /// RPC (`ListCookie`, `Stat`, `Lookup`) started earlier cannot overwrite fresher local state.
    #[inline]
    fn note_local_inode_mutation(&self, remote_ino: u64) -> u64 {
        let seq = self.local_mutation_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.meta_cache.record_local_mutation_seq(remote_ino, seq);
        seq
    }

    /// Enter a cancel-safe RAII mutation guard for an async local mutation/flush on `remote_ino`.
    #[inline]
    fn enter_local_inode_mutation(&self, remote_ino: u64) -> LocalInodeMutationGuard<'_> {
        let _ = self.note_local_inode_mutation(remote_ino);
        self.meta_cache.begin_inflight_local_mutation(remote_ino);
        LocalInodeMutationGuard {
            fs: self,
            remote_ino,
        }
    }

    /// True if a read-only metadata RPC started at `rpc_start_seq` raced with a local mutation
    /// or flush on `ino`. Checks `has_inflight_local_mutation` FIRST so observing `false`
    /// synchronizes-with `end_inflight_local_mutation` (which happens AFTER the post-mutation
    /// `record_local_mutation_seq`).
    #[inline]
    fn is_rpc_stale_for_inode(&self, ino: u64, rpc_start_seq: Option<u64>) -> bool {
        self.meta_cache.has_inflight_local_mutation(ino)
            || rpc_start_seq
                .is_some_and(|start_seq| self.meta_cache.last_local_mutation_seq(ino) > start_seq)
    }

    /// Record fresh attributes received from `dtfs-server`, detecting remote content
    /// changes (`mtime_ns`/`size`/`ctime_ns`) and invalidating `DirectDataPlane` +
    /// kernel page cache when another client mutated a clean inode (strictly gated to
    /// `SharedCoherent` mode so `SingleWriter` never self-evicts kernel page cache or
    /// wipes `ReadPlanCache` on writeback mtime jitter / `O_TRUNC` / `unlink` / `rename`).
    ///
    /// Preserves the F-1 invariant: never lets a stale server `stat.size` hide a
    /// larger local writeback `local_size` while `data_plane.has_dirty_inode(ino)`.
    #[cfg(test)]
    fn record_server_stat(&self, stat: FileStat, from_local_mutation: bool) -> InodeMeta {
        self.record_server_stat_inner(stat, 0, from_local_mutation, 0, None, None, false)
    }

    fn record_server_stat_with_gen(
        &self,
        stat: FileStat,
        server_gen: u64,
        from_local_mutation: bool,
    ) -> InodeMeta {
        self.record_server_stat_inner(stat, server_gen, from_local_mutation, 0, None, None, false)
    }

    fn record_server_stat_with_lookup(
        &self,
        stat: FileStat,
        from_local_mutation: bool,
        lookup_delta: u64,
    ) -> InodeMeta {
        self.record_server_stat_inner(stat, 0, from_local_mutation, lookup_delta, None, None, false)
    }

    fn record_server_stat_with_gen_and_lookup(
        &self,
        stat: FileStat,
        server_gen: u64,
        from_local_mutation: bool,
        lookup_delta: u64,
    ) -> InodeMeta {
        self.record_server_stat_inner(
            stat,
            server_gen,
            from_local_mutation,
            lookup_delta,
            None,
            None,
            false,
        )
    }

    /// Variant for `readdir` / `ListCookie` children that caches unpinned `InodeMeta` in `MetaCache`.
    #[cfg_attr(not(test), allow(dead_code))]
    fn record_server_stat_for_readdir(&self, stat: FileStat) -> InodeMeta {
        self.record_server_stat_inner(stat, 0, false, 0, None, None, false)
    }

    /// Variant for `readdir` / `ListCookie` children tagged with `rpc_start_seq` & `rpc_start_epoch`
    /// captured before issuing `async_list_cookie`.
    fn record_server_stat_for_readdir_at(
        &self,
        stat: FileStat,
        server_gen: u64,
        rpc_start_seq: u64,
        rpc_start_epoch: u64,
    ) -> InodeMeta {
        self.record_server_stat_inner(
            stat,
            server_gen,
            false,
            0,
            Some(rpc_start_seq),
            Some(rpc_start_epoch),
            true,
        )
    }

    fn record_server_stat_with_rpc_seq_and_gen(
        &self,
        stat: FileStat,
        server_gen: u64,
        from_local_mutation: bool,
        lookup_delta: u64,
        rpc_start_seq: Option<u64>,
        rpc_start_epoch: Option<u64>,
    ) -> InodeMeta {
        self.record_server_stat_inner(
            stat,
            server_gen,
            from_local_mutation,
            lookup_delta,
            rpc_start_seq,
            rpc_start_epoch,
            false,
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn record_server_stat_with_rpc_seq(
        &self,
        stat: FileStat,
        from_local_mutation: bool,
        lookup_delta: u64,
        rpc_start_seq: Option<u64>,
    ) -> InodeMeta {
        self.record_server_stat_inner(stat, 0, from_local_mutation, lookup_delta, rpc_start_seq, None, false)
    }

    fn record_server_stat_inner(
        &self,
        mut stat: FileStat,
        server_gen: u64,
        from_local_mutation: bool,
        lookup_delta: u64,
        rpc_start_seq: Option<u64>,
        rpc_start_epoch: Option<u64>,
        list_cookie: bool,
    ) -> InodeMeta {
        let ino = stat.ino;
        let is_reg = is_reg_stat(&stat);

        // 1. Stale-across-local-mutation guard (100% immune to client/server clock skew):
        //    if a local mutation/flush completed on `ino` after `rpc_start_seq` (or is actively
        //    in flight), NEVER treat `stat` as `remote_data_changed`, clear local overrides, or
        //    overwrite a cached `MetaCache` entry. If `ino` is uncached, insert with `ZERO` TTL
        //    so Linux does not cache a potentially stale attribute.
        if !from_local_mutation && self.is_rpc_stale_for_inode(ino, rpc_start_seq) {
            if is_reg {
                let (pending_sz, _) = self.data_plane.pending_size_sync(ino);
                if pending_sz > stat.size {
                    stat.size = pending_sz;
                }
            }
            let (mut meta, evicted) = self
                .meta_cache
                .insert_inode_if_absent_or_inc_lookup_returning_evicted(
                    stat,
                    1,
                    Duration::ZERO,
                    lookup_delta,
                );
            for ev_ino in evicted {
                self.prune_forgotten_inode(ev_ino);
            }
            meta.ttl_ms = 0;
            return meta;
        }

        let prev = self.meta_cache.get_inode_any(ino);
        if prev.is_none() {
            let pinned = self.meta_cache.pinned_inode_count();
            let soft = self.cfg.max_pinned_inodes;
            let hard = self.effective_hard_max_pinned_inodes();
            if hard > 0 && pinned >= hard {
                self.run_hard_cap_inline_reclaim();
            } else if soft > 0 && pinned >= soft {
                self.reclaim_wake.notify_one();
            }
        }

        // 2. P2-05 monotonicity guard: compare monotonic `stat.generation` (`server_gen`)
        //    FIRST — accept whenever `incoming.generation > cached.generation` (immune to
        //    backward NTP clock steps!), reject whenever `incoming.generation < cached.generation`,
        //    and only use `ctime_ns` as tiebreaker when generations match (or are unset/0).
        if !from_local_mutation {
            if let Some(p) = &prev {
                let is_regressed = if server_gen > 0 && p.server_generation > 0 {
                    if server_gen > p.server_generation {
                        false
                    } else if server_gen < p.server_generation {
                        true
                    } else {
                        !p.client_ctime()
                            && stat.ctime_ns > 0
                            && p.stat.ctime_ns > 0
                            && stat.ctime_ns < p.stat.ctime_ns
                    }
                } else {
                    !p.client_ctime()
                        && stat.ctime_ns > 0
                        && p.stat.ctime_ns > 0
                        && stat.ctime_ns < p.stat.ctime_ns
                };
                if is_regressed {
                    let mut out = if lookup_delta > 0 {
                        let (m, evicted) = self
                            .meta_cache
                            .insert_inode_if_absent_or_inc_lookup_returning_evicted(
                                p.stat.to_file_stat(),
                                p.generation,
                                Duration::from_millis(p.ttl_ms as u64),
                                lookup_delta,
                            );
                        for ev_ino in evicted {
                            self.prune_forgotten_inode(ev_ino);
                        }
                        m
                    } else {
                        self.meta_cache
                            .get_inode_any(ino)
                            .unwrap_or_else(|| p.clone())
                    };
                    out.ttl_ms = 0;
                    return out;
                }
            }
        }

        // Non-regular files (symlinks, directories, fifos, devices) never hold dirty data in DataEngine.
        let (pending_sz, is_dirty) = if is_reg {
            let (psz, _pending_flags) = self.data_plane.pending_size_sync(ino);
            let dirty = psz > 0 || self.data_plane.has_dirty_inode(ino);
            (psz, dirty)
        } else {
            (0, false)
        };
        // Reconcile cold lookup/getattr against uncommitted DataEngine bytes
        // (mirrors kernel `BARRIER_PENDING_SIZE(5)` invariant) so icache eviction
        // before `commit_data_batch` never poisons `stat.size = 0`.
        if pending_sz > stat.size {
            stat.size = pending_sz;
        }

        let (gen, raw_remote_data_changed) = match &prev {
            None => (1u64, false),
            Some(p) => {
                classify_server_stat_change(p, &stat, server_gen, is_dirty, from_local_mutation)
            }
        };
        // In `SingleWriter` mode, the exclusive server lease guarantees zero remote writers
        // without a `RecallToShared` event: only fire remote invalidations in `SharedCoherent`.
        let remote_data_changed =
            raw_remote_data_changed && self.coherence_mode() == CoherenceMode::SharedCoherent;

        // Re-verify before applying invalidations / overrides in case a local mutation raced
        // between the initial guard check and cache commit.
        if !from_local_mutation && self.is_rpc_stale_for_inode(ino, rpc_start_seq) {
            let (mut meta, evicted) = self
                .meta_cache
                .insert_inode_if_absent_or_inc_lookup_returning_evicted(
                    stat,
                    1,
                    Duration::ZERO,
                    lookup_delta,
                );
            for ev_ino in evicted {
                self.prune_forgotten_inode(ev_ino);
            }
            meta.ttl_ms = 0;
            return meta;
        }

        if remote_data_changed {
            if is_reg {
                self.data_plane.invalidate(ino);
            }
            // Safe to clear any old local overrides because `!is_dirty` and a remote
            // writer updated this inode.
            self.meta_cache.clear_local_overrides(ino, None);
            if let Some(fuse_ino) = self.to_fuse_ino(ino) {
                self.notify_inval_inode_async(fuse_ino, 0, 0);
            }
        } else if !is_dirty {
            // Once server has caught up to our flushed write (or file is clean), drop
            // redundant local overrides so a subsequent remote truncate is visible.
            if let Some(p) = &prev {
                if (p.local_size().is_some() || p.local_mtime_ns().is_some())
                    && stat.size >= p.local_size().unwrap_or(0)
                    && (!is_reg || !self.data_plane.has_dirty_inode(ino))
                {
                    self.meta_cache.clear_local_overrides(ino, None);
                }
            }
        }

        // P1-10: If a `FullResync` bumped `resync_epoch` while this read-only RPC was in flight,
        // stamp the old epoch and `ttl = 0` so a racing pre-resync response cannot poison the cache.
        let (eff_ttl, epoch_override) = match rpc_start_epoch {
            Some(ep) if !from_local_mutation && ep < self.meta_cache.resync_epoch() => {
                (Duration::ZERO, Some(ep))
            }
            _ => (self.effective_ttl(), None),
        };

        let prefetch = list_cookie && !is_dirty && self.cfg.exclusive_positive_cache
            && self.cfg.exclusive && self.cfg.max_pinned_inodes != 0;
        let authorize = || {
            // Allow for small FORGET batches around the pinned soft limit.
            // This predicate runs only on a full shard, under its lock.
            let soft = self.cfg.max_pinned_inodes;
            self.meta_cache.pinned_inode_count() >= soft - soft / 100
                && self.positive_lease.get().is_some_and(|lease| {
                    rpc_start_epoch == Some(lease.cache_epoch) && self.positive_authority(lease)
                })
        };
        let (meta, evicted) = self.meta_cache.upsert_inode_with_pressure_guard(
            stat,
            gen,
            server_gen,
            eff_ttl,
            lookup_delta,
            epoch_override,
            !from_local_mutation,
            if prefetch { Some(&authorize) } else { None },
        );
        for ev_ino in evicted {
            self.prune_forgotten_inode(ev_ino);
        }
        meta
    }

    #[inline]
    fn make_fuse_attr_compact(&self, stat: &CompactStat) -> FuseAttr {
        let mut eff = *stat;
        eff.ino = self.to_fuse_ino(eff.ino).unwrap_or(eff.ino);
        compact_stat_to_fuse_attr(&eff, DEFAULT_BLKSIZE)
    }

    #[inline]
    fn make_fuse_statx_compact(&self, stat: &CompactStat) -> FuseStatx {
        let mut eff = *stat;
        eff.ino = self.to_fuse_ino(eff.ino).unwrap_or(eff.ino);
        compact_stat_to_fuse_statx(&eff, DEFAULT_BLKSIZE)
    }

    #[inline]
    fn make_entry_out_from_compact(&self, stat: &CompactStat) -> FuseEntryOut {
        let ttl = self.effective_ttl();
        let entry_ttl = if !stat.is_dir() && self.should_clamp_non_dir_entry_valid() {
            Duration::ZERO
        } else {
            ttl
        };
        let attr = self.make_fuse_attr_compact(stat);
        FuseEntryOut {
            nodeid: attr.ino,
            generation: FUSE_INODE_INCARNATION,
            entry_valid: entry_ttl.as_secs(),
            attr_valid: ttl.as_secs(),
            entry_valid_nsec: entry_ttl.subsec_nanos(),
            attr_valid_nsec: ttl.subsec_nanos(),
            attr,
        }
    }

    #[inline]
    fn make_attr_out_from_compact(&self, stat: &CompactStat) -> FuseAttrOut {
        let ttl = self.effective_ttl();
        FuseAttrOut {
            attr_valid: ttl.as_secs(),
            attr_valid_nsec: ttl.subsec_nanos(),
            dummy: 0,
            attr: self.make_fuse_attr_compact(stat),
        }
    }

    #[inline]
    fn make_statx_out_from_compact(&self, stat: &CompactStat) -> FuseStatxOut {
        let ttl = self.effective_ttl();
        FuseStatxOut {
            attr_valid: ttl.as_secs(),
            attr_valid_nsec: ttl.subsec_nanos(),
            flags: 0,
            spare: [0; 2],
            stat: self.make_fuse_statx_compact(stat),
        }
    }

    #[inline]
    fn make_entry_out(&self, meta: &InodeMeta) -> FuseEntryOut {
        let eff = meta.effective_compact_stat();
        self.make_entry_out_from_compact(&eff)
    }

    fn finish_lookup_rpc(
        &self,
        parent: u64,
        name: &str,
        meta: &InodeMeta,
        rpc_start_seq: u64,
    ) -> FuseEntryOut {
        let mut out = self.make_entry_out(meta);
        let child = meta.stat.ino;
        // A rejected stat cannot publish a fresh name in userspace or
        // extend the kernel dentry TTL over a concurrent replacement.
        // With caching disabled keep the usual parent/reclaim accounting.
        if !self.cfg.metadata_ttl.is_zero()
            && (meta.ttl_ms == 0 || self.is_rpc_stale_for_inode(child, Some(rpc_start_seq)))
        {
            out.entry_valid = 0;
            out.entry_valid_nsec = 0;
            out.attr_valid = 0;
            out.attr_valid_nsec = 0;
            return out;
        }
        self.put_child_cached(parent, name.to_owned(), child);
        if meta.stat.is_dir() {
            self.record_parent(child, parent);
        }
        out
    }

    #[inline]
    fn make_attr_out(&self, meta: &InodeMeta) -> FuseAttrOut {
        let eff = meta.effective_compact_stat();
        self.make_attr_out_from_compact(&eff)
    }

    #[inline]
    fn make_statx_out(&self, meta: &InodeMeta) -> FuseStatxOut {
        let eff = meta.effective_compact_stat();
        self.make_statx_out_from_compact(&eff)
    }

    fn insert_handle(&self, fh: u64, handle: OpenHandle) {
        let idx = Self::shard_idx(fh);
        self.handles[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(fh, handle);
    }

    fn get_handle(&self, fh: u64) -> Option<OpenHandle> {
        if fh == 0 {
            return None;
        }
        let idx = Self::shard_idx(fh);
        self.handles[idx]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&fh)
            .cloned()
    }

    fn take_handle_raw(&self, fh: u64) -> Option<OpenHandle> {
        if fh == 0 {
            return None;
        }
        let idx = Self::shard_idx(fh);
        self.handles[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&fh)
    }

    fn remove_handle(&self, fh: u64) -> Option<OpenHandle> {
        let removed = self.take_handle_raw(fh);
        if removed.is_some() {
            self.release_open_handle_slot();
        }
        removed
    }

    /// Atomically remove `fh` and update `MetaCache` release accounting for `try_release_sync()`.
    ///
    /// Releases `open_handle_count` ONLY when the synchronous release commits; in
    /// `ExternalClientd` mode, if `try_note_release_mode_with_fh_unless_discard` returns `None`,
    /// the handle is restored WITHOUT touching `open_handle_count` so async `release()` never
    /// double-decrements the slot counter (`F-P0-9`).
    fn try_commit_sync_release_handle(&self, fh: u64) -> SyncReleaseTake {
        let Some(h) = self.take_handle_raw(fh) else {
            return SyncReleaseTake::NotFound;
        };
        if let Some(eng) = self.data_plane.embedded_engine() {
            let (open_readers, open_writers, meta_discard, _) =
                self.meta_cache.note_release_mode_with_fh(
                    h.remote_ino,
                    h.write_opened,
                    h.io_mode,
                    h.remote_fh != 0,
                );
            if meta_discard {
                eng.discard(h.remote_ino);
            }
            self.release_open_handle_slot();
            SyncReleaseTake::Committed(h, open_readers, open_writers)
        } else {
            // ExternalClientd mode: `meta_discard` requires an async DTF1 `DISCARD` RPC.
            // Atomically check under the inode shard lock; if an unlink raced and this release
            // would trigger `meta_discard`, restore the handle without mutating `MetaCache` or
            // `open_handle_count` and return `FallbackAsync` so async `release()` sends proper
            // `DISCARD` to `dtfs-clientd` and releases the handle slot exactly once.
            match self
                .meta_cache
                .try_note_release_mode_with_fh_unless_discard(
                    h.remote_ino,
                    h.write_opened,
                    h.io_mode,
                    h.remote_fh != 0,
                ) {
                Some((open_readers, open_writers, _)) => {
                    self.release_open_handle_slot();
                    SyncReleaseTake::Committed(h, open_readers, open_writers)
                }
                None => {
                    self.insert_handle(fh, h);
                    SyncReleaseTake::FallbackAsync
                }
            }
        }
    }

    fn lookup_remote_fh(&self, fh: u64) -> u64 {
        self.get_handle(fh).map_or(0, |h| h.remote_fh)
    }

    #[inline]
    fn insert_unlinked_tmpfile(&self, remote_ino: u64) {
        let inserted = self
            .unlinked_tmpfiles
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(remote_ino);
        if inserted {
            let prev = self.unlinked_tmpfiles_count.fetch_add(1, Ordering::Release);
            self.metrics
                .unlinked_tmpfiles
                .store((prev + 1) as u64, Ordering::Relaxed);
        }
    }

    #[inline]
    fn is_unlinked_tmpfile(&self, remote_ino: u64) -> bool {
        if self.unlinked_tmpfiles_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.unlinked_tmpfiles
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&remote_ino)
    }

    #[inline]
    fn remove_unlinked_tmpfile(&self, remote_ino: u64) -> bool {
        if self.unlinked_tmpfiles_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let removed = self
            .unlinked_tmpfiles
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&remote_ino);
        if removed {
            let prev = self.unlinked_tmpfiles_count.fetch_sub(1, Ordering::AcqRel);
            self.metrics
                .unlinked_tmpfiles
                .store(prev.saturating_sub(1) as u64, Ordering::Relaxed);
        }
        removed
    }

    fn has_pinned_remote_fh(&self, remote_ino: u64) -> bool {
        let idx = Self::shard_idx(remote_ino);
        self.pinned_remote_fhs[idx]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&remote_ino)
    }

    fn take_pinned_remote_fh(&self, remote_ino: u64) -> Option<u64> {
        let idx = Self::shard_idx(remote_ino);
        self.pinned_remote_fhs[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&remote_ino)
    }

    fn take_all_pinned_remote_fhs(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for shard in &self.pinned_remote_fhs {
            let mut map = shard.write().unwrap_or_else(|p| p.into_inner());
            out.extend(map.drain().map(|(_, fh)| fh));
        }
        out
    }

    fn enqueue_or_spawn_close(&self, remote_fh: u64) {
        if remote_fh == 0 {
            return;
        }
        if !self.close_batcher.enqueue(remote_fh) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let meta = Arc::clone(&self.meta);
                let metrics = Arc::clone(&self.metrics);
                handle.spawn(async move {
                    close_single_with_retry(&meta, &metrics, remote_fh).await;
                });
            }
        }
    }

    /// Lazily open a server-side pin handle for an inode that has unpinned zero-RPC
    /// `try_open_sync` open handles (`total_open > open_server_fhs`), preserving POSIX
    /// `open-unlink` and cross-client lease visibility.
    async fn ensure_open_inode_pinned(&self, remote_ino: u64) -> std::result::Result<(), i32> {
        if !self.meta_cache.has_unpinned_open_handles(remote_ino)
            || self.has_pinned_remote_fh(remote_ino)
        {
            return Ok(());
        }
        let writeback = self.is_writeback_active();
        let pin_fh = match self
            .meta
            .async_open(remote_ino, libc::O_RDONLY as u32, writeback)
            .await
        {
            Ok(fh) => fh,
            Err(e) if e.code == libc::ENOENT => return Ok(()),
            Err(e) => return Err(errno_from_client(&e)),
        };
        let duplicate = {
            let idx = Self::shard_idx(remote_ino);
            let mut map = self.pinned_remote_fhs[idx]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if map.contains_key(&remote_ino) {
                true
            } else {
                map.insert(remote_ino, pin_fh);
                false
            }
        };
        if duplicate {
            close_single_with_retry(&self.meta, &self.metrics, pin_fh).await;
            return Ok(());
        }
        // Re-check after publishing `pin_fh`: if all open handles closed while `async_open`
        // was in flight, reclaim and close `pin_fh` immediately so it never leaks.
        if !self.meta_cache.has_open_handles(remote_ino) {
            if let Some(leaked_fh) = self.take_pinned_remote_fh(remote_ino) {
                close_single_with_retry(&self.meta, &self.metrics, leaked_fh).await;
            }
        }
        Ok(())
    }

    /// Both the inline and async OPENDIR paths must reserve exactly one slot.
    /// Removal returns it only if the map still contains this handle.
    fn open_directory(&self, nodeid: u64) -> std::result::Result<FuseOpenOut, i32> {
        self.try_reserve_dir_handle()?;
        let remote_ino = self.to_remote_ino(nodeid);
        let dh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        let handle = DirHandle {
            remote_ino,
            cached_page: Arc::new(Mutex::new(None)),
        };
        let idx = Self::shard_idx(dh);
        self.dir_handles[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(dh, handle);
        let open_flags = match self.coherence_mode() {
            CoherenceMode::SingleWriter => FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE,
            CoherenceMode::SharedCoherent => 0,
        };
        Ok(FuseOpenOut {
            fh: dh,
            open_flags,
            backing_id: 0,
        })
    }

    fn get_dir_handle(&self, dh: u64) -> Option<DirHandle> {
        if dh == 0 {
            return None;
        }
        let idx = Self::shard_idx(dh);
        self.dir_handles[idx]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&dh)
            .cloned()
    }

    fn remove_dir_handle(&self, dh: u64) -> Option<DirHandle> {
        if dh == 0 {
            return None;
        }
        let idx = Self::shard_idx(dh);
        let removed = self.dir_handles[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&dh);
        if removed.is_some() {
            self.release_dir_handle_slot();
        }
        removed
    }

    async fn fetch_or_get_inode(&self, remote_ino: u64) -> std::result::Result<InodeMeta, i32> {
        if let Some(meta) = self
            .meta_cache
            .get_fresh_inode_within(remote_ino, self.effective_ttl())
        {
            self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(meta);
        }
        self.metrics
            .meta_cache_misses
            .fetch_add(1, Ordering::Relaxed);
        let rpc_start_seq = self.local_mutation_seq.load(Ordering::Acquire);
        let rpc_start_epoch = self.meta_cache.resync_epoch();
        let (stat, server_gen) = self
            .meta
            .async_stat_with_gen(remote_ino, false)
            .await
            .map_err(|e| errno_from_client(&e))?;
        Ok(self.record_server_stat_with_rpc_seq_and_gen(
            stat,
            server_gen,
            false,
            0,
            Some(rpc_start_seq),
            Some(rpc_start_epoch),
        ))
    }

    fn sync_passthrough_metrics(&self) {
        let s = self.passthrough.stats();
        // Use monotonic `fetch_max` on counters so concurrent open/close threads can never
        // regress Prometheus counters out of order.
        self.metrics
            .passthrough_opens
            .fetch_max(s.opens, Ordering::Relaxed);
        self.metrics
            .passthrough_closes
            .fetch_max(s.closes, Ordering::Relaxed);
        self.metrics
            .passthrough_open_errors
            .fetch_max(s.open_errors, Ordering::Relaxed);
        self.metrics
            .passthrough_active
            .store(s.active, Ordering::Relaxed);
    }

    /// Zero-copy lookup of cached directory entries from `MetaCache::DirSnapshot`
    /// (`SingleWriter`) or per-`DIR*` `BufferedDirPage` (`after_cookie > 0`).
    /// Returns `(entries, start_index)` where every element in `entries[start_index..]`
    /// has `cookie > after_cookie`.
    fn try_get_cached_dir_entries(
        &self,
        remote_dir_ino: u64,
        dir_handle: Option<&DirHandle>,
        after_cookie: u64,
    ) -> Option<(Arc<Vec<CompactDirEntry>>, usize)> {
        let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
        if is_single_writer {
            if let Some(snap) = self.meta_cache.get_dir_snapshot(remote_dir_ino) {
                let start = snap
                    .iter()
                    .position(|e| e.cookie > after_cookie)
                    .unwrap_or(snap.len());
                return Some((snap, start));
            }
        }

        // Buffer the last fetched `ListCookie` page on `DirHandle` across sequential
        // offsets (`after_cookie > 0`) for this `DIR*` stream, eliminating O(N * 1024)
        // gRPC amplification on >1024-entry directories while keeping `rewinddir()` fresh.
        if after_cookie > 0 {
            if let Some(dh) = dir_handle {
                let guard = dh.cached_page.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(ref page) = *guard {
                    if after_cookie >= page.after_cookie {
                        if let Some(pos) = page.entries.iter().position(|e| e.cookie > after_cookie)
                        {
                            return Some((Arc::clone(&page.entries), pos));
                        }
                        if page.eof && (page.entries.is_empty() || after_cookie >= page.next_cookie)
                        {
                            return Some((Arc::clone(&page.entries), page.entries.len()));
                        }
                    }
                }
            }
        }
        None
    }

    /// Returns `(entries, start_index, from_cache, list_rpc_start_seq)`.
    async fn fetch_dir_entries(
        &self,
        remote_dir_ino: u64,
        dir_handle: Option<&DirHandle>,
        after_cookie: u64,
    ) -> std::result::Result<(Arc<Vec<CompactDirEntry>>, usize, bool, Option<u64>), i32> {
        if let Some((entries, start)) =
            self.try_get_cached_dir_entries(remote_dir_ino, dir_handle, after_cookie)
        {
            self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok((entries, start, true, None));
        }

        self.metrics
            .dir_cache_misses
            .fetch_add(1, Ordering::Relaxed);
        // Capture per-directory mutation generation AND logical local-mutation seq BEFORE
        // issuing `ListCookie` so any concurrent local mutation/flush rejects stale entries.
        let dir_gen_before = self.meta_cache.dir_mutation_gen(remote_dir_ino);
        let rpc_start_seq = self.local_mutation_seq.load(Ordering::Acquire);
        let rpc_start_epoch = self.meta_cache.resync_epoch();
        let page = self
            .meta
            .async_list_cookie(remote_dir_ino, after_cookie, LIST_COOKIE_PAGE_LIMIT)
            .await
            .map_err(|e| errno_from_client(&e))?;

        let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
        let ttl = self.effective_ttl();
        let atomic_complete = is_single_writer && after_cookie == 0 && page.eof && !ttl.is_zero();

        let mut entries: Vec<CompactDirEntry> = Vec::with_capacity(page.entries.len());
        let mut child_pairs: Vec<(String, u64)> = if atomic_complete {
            Vec::with_capacity(page.entries.len())
        } else {
            Vec::new()
        };
        for CookieEntry {
            cookie,
            name,
            stat,
            generation,
        } in page.entries
        {
            let meta = self.record_server_stat_for_readdir_at(
                stat,
                generation,
                rpc_start_seq,
                rpc_start_epoch,
            );
            let child_ino = meta.stat.ino;
            if meta.stat.is_dir() {
                self.record_parent(child_ino, remote_dir_ino);
            }
            let dtype = mode_to_dtype(meta.stat.effective_mode()) as u8;
            if atomic_complete {
                child_pairs.push((name.clone(), child_ino));
            }
            entries.push(CompactDirEntry {
                cookie,
                ino: child_ino,
                name: name.into_boxed_str(),
                dtype,
            });
        }

        let entries_arc = Arc::new(entries);

        if atomic_complete {
            // Atomically evict OTHER parents first, install ALL children + `DirSnapshot` +
            // `complete_dirs` under ONE shard write lock (fixes live `#89761` false ENOENT race).
            if self.meta_cache.populate_complete_dir_atomic(
                remote_dir_ino,
                &child_pairs,
                Some(Arc::clone(&entries_arc)),
                dir_gen_before,
                ttl,
            ) {
                self.track_known_dir(remote_dir_ino);
            }
        } else if !ttl.is_zero() && self.meta_cache.dir_mutation_gen(remote_dir_ino) == dir_gen_before
        {
            for item in entries_arc.iter() {
                self.put_child_cached(remote_dir_ino, item.name.to_string(), item.ino);
            }
        }

        if let Some(dh) = dir_handle {
            let mut guard = dh.cached_page.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Some(BufferedDirPage {
                after_cookie,
                next_cookie: page.next_cookie,
                eof: page.eof,
                entries: Arc::clone(&entries_arc),
            });
        }

        Ok((entries_arc, 0, false, Some(rpc_start_seq)))
    }

    /// Returns `true` when `pinned_inodes` has reached `cfg.max_pinned_inodes` so
    /// `FUSE_READDIRPLUS` emits dirent-only entries (`FuseEntryOut::default()`, `nodeid == 0`)
    /// instead of populating `FuseEntryOut` and incrementing kernel `nlookup`.
    /// Under Linux FUSE ABI (`fs/fuse/readdir.c::fuse_direntplus_link`), `entry_out.nodeid == 0`
    /// returns `d_ino`/`d_off`/`d_type`/`d_name` to userspace without calling `fuse_iget`,
    /// allocating a dentry, or incrementing `nlookup` — breaking the proactive-reclaim <->
    /// `readdirplus` re-pinning feedback loop.
    #[inline]
    fn should_skip_readdirplus_pin(&self) -> bool {
        self.rss_governor.is_hard_backpressure()
            || (self.cfg.max_pinned_inodes > 0
                && self.meta_cache.pinned_inode_count() >= self.cfg.max_pinned_inodes)
    }

    /// Synchronous inline `FUSE_READDIR` / `FUSE_READDIRPLUS` fast path (zero `rt.spawn`,
    /// zero gRPC RPCs) when `DirSnapshot` or `BufferedDirPage` hits AND (for `plus == true`)
    /// either `should_skip_readdirplus_pin()` is active or every emitted child's fresh
    /// `InodeMeta` hits cleanly in `MetaCache`.
    fn try_do_readdir_sync(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
        plus: bool,
    ) -> Option<std::result::Result<Vec<u8>, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let dir_handle = self.get_dir_handle(req.fh);
        let remote_ino = dir_handle
            .as_ref()
            .map_or_else(|| self.to_remote_ino(ctx.nodeid), |h| h.remote_ino);
        let after_cookie = if req.offset >= 3 { req.offset - 3 } else { 0 };
        let readdir_start_epoch = self.meta_cache.resync_epoch();
        let (entries, start) =
            self.try_get_cached_dir_entries(remote_ino, dir_handle.as_ref(), after_cookie)?;

        let fuse_ino = ctx.nodeid;
        let parent_fuse = self.parent_fuse_ino(remote_ino);
        let mut db = DirentBuf::new(req.size as usize);

        if req.offset == 0 {
            let pushed = if plus {
                db.push_dirent_plus(
                    FuseEntryOut::default(),
                    fuse_ino,
                    1,
                    libc::DT_DIR as u32,
                    b".",
                )
            } else {
                db.push_dirent(fuse_ino, 1, libc::DT_DIR as u32, b".")
            };
            if !pushed {
                if db.is_empty() {
                    return Some(Err(libc::EINVAL));
                }
                self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(Ok(db.into_bytes()));
            }
        }
        if req.offset <= 1 {
            let pushed = if plus {
                db.push_dirent_plus(
                    FuseEntryOut::default(),
                    parent_fuse,
                    2,
                    libc::DT_DIR as u32,
                    b"..",
                )
            } else {
                db.push_dirent(parent_fuse, 2, libc::DT_DIR as u32, b"..")
            };
            if !pushed {
                if db.is_empty() {
                    return Some(Err(libc::EINVAL));
                }
                self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(Ok(db.into_bytes()));
            }
        }

        if !plus {
            for item in &entries[start..] {
                let raw = linux_name(&item.name).ok()?;
                let next_off = item.cookie.saturating_add(3);
                let child_fuse_ino = self.to_fuse_ino(item.ino).unwrap_or(item.ino);
                if !db.push_dirent(
                    child_fuse_ino,
                    next_off,
                    item.dtype as u32,
                    &raw,
                ) {
                    if db.is_empty() {
                        return Some(Err(libc::EINVAL));
                    }
                    break;
                }
            }
            self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Ok(db.into_bytes()));
        }

        // `FUSE_READDIRPLUS` inline sync under pinned-inode pressure: emit dirent-only entries
        // (`FuseEntryOut::default()`, `nodeid == 0`) directly from the cached snapshot without
        // fetching attrs or bumping `lookup_count` (100% inline sync, 0 RPCs, 0 pinning).
        if self.should_skip_readdirplus_pin() {
            for item in &entries[start..] {
                let raw = linux_name(&item.name).ok()?;
                let next_off = item.cookie.saturating_add(3);
                let child_fuse_ino = self.to_fuse_ino(item.ino).unwrap_or(item.ino);
                if !db.push_dirent_plus(
                    FuseEntryOut::default(),
                    child_fuse_ino,
                    next_off,
                    item.dtype as u32,
                    &raw,
                ) {
                    if db.is_empty() {
                        return Some(Err(libc::EINVAL));
                    }
                    break;
                }
            }
            self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Ok(db.into_bytes()));
        }

        // `FUSE_READDIRPLUS` inline sync: resolve EVERY child that fits in `db` BEFORE
        // incrementing any `lookup_count` so any cold/evicted child falls back to async
        // `do_readdir` cleanly with zero rollback needed!
        let eff_ttl = self.effective_ttl();
        let mut to_pin: Vec<(CompactStat, u64, u32)> = Vec::new();
        for item in &entries[start..] {
            let raw = linux_name(&item.name).ok()?;
            let need = dirent_plus_entry_len(raw.len());
            if db.remaining() < need {
                if db.is_empty() {
                    return Some(Err(libc::EINVAL));
                }
                break;
            }
            let (raw_stat, eff_stat, gen, ttl_ms) = self
                .meta_cache
                .get_fresh_stat_for_readdirplus(item.ino, eff_ttl)?;
            let next_off = item.cookie.saturating_add(3);
            let child_fuse_ino = self.to_fuse_ino(item.ino).unwrap_or(item.ino);
            let entry_out = self.make_entry_out_from_compact(&eff_stat);
            if !db.push_dirent_plus(
                entry_out,
                child_fuse_ino,
                next_off,
                item.dtype as u32,
                &raw,
            ) {
                if db.is_empty() {
                    return Some(Err(libc::EINVAL));
                }
                break;
            }
            to_pin.push((raw_stat, gen, ttl_ms));
        }

        for (raw_stat, gen, ttl_ms) in to_pin {
            self.meta_cache.inc_lookup_or_reinsert_at_epoch(
                raw_stat,
                gen,
                ttl_ms,
                1,
                Some(readdir_start_epoch),
            );
        }
        self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(Ok(db.into_bytes()))
    }

    async fn do_readdir(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
        plus: bool,
    ) -> std::result::Result<Vec<u8>, i32> {
        self.check_claim_healthy()?;
        let dir_handle = self.get_dir_handle(req.fh);
        let remote_ino = dir_handle
            .as_ref()
            .map_or_else(|| self.to_remote_ino(ctx.nodeid), |h| h.remote_ino);
        let fuse_ino = ctx.nodeid;
        let parent_fuse = self.parent_fuse_ino(remote_ino);
        let mut db = DirentBuf::new(req.size as usize);

        if req.offset == 0 {
            let pushed = if plus {
                db.push_dirent_plus(
                    FuseEntryOut::default(),
                    fuse_ino,
                    1,
                    libc::DT_DIR as u32,
                    b".",
                )
            } else {
                db.push_dirent(fuse_ino, 1, libc::DT_DIR as u32, b".")
            };
            if !pushed {
                if db.is_empty() {
                    return Err(libc::EINVAL);
                }
                return Ok(db.into_bytes());
            }
        }
        if req.offset <= 1 {
            let pushed = if plus {
                db.push_dirent_plus(
                    FuseEntryOut::default(),
                    parent_fuse,
                    2,
                    libc::DT_DIR as u32,
                    b"..",
                )
            } else {
                db.push_dirent(parent_fuse, 2, libc::DT_DIR as u32, b"..")
            };
            if !pushed {
                if db.is_empty() {
                    return Err(libc::EINVAL);
                }
                return Ok(db.into_bytes());
            }
        }

        // Stable non-colliding cookie encoding:
        // offset 0 -> ".", offset 1 -> "..", offset 2 -> after=0, offset >= 3 -> after = offset - 3.
        // Each server entry with cookie `c >= 1` is encoded as `d_off = c + 3`.
        let after_cookie = if req.offset >= 3 { req.offset - 3 } else { 0 };
        let readdir_start_epoch = self.meta_cache.resync_epoch();
        let (entries, start, from_cache, list_rpc_start_seq) = self
            .fetch_dir_entries(remote_ino, dir_handle.as_ref(), after_cookie)
            .await?;

        let eff_ttl = self.effective_ttl();
        let skip_plus_pin = plus && self.should_skip_readdirplus_pin();
        // P1-04: Collect lookup count bumps during the loop and commit ONLY right before
        // returning `Ok(entries)` so a mid-loop error never leaks pinned `lookup_count`s!
        let mut pending_lookups: Vec<(CompactStat, u64, u32)> = Vec::new();
        for item in &entries[start..] {
            let raw = linux_name(&item.name)?;
            let next_off = item.cookie.saturating_add(3);
            let child_remote_ino = item.ino;
            let child_fuse_ino = self.to_fuse_ino(child_remote_ino).unwrap_or(child_remote_ino);
            let dtype = item.dtype as u32;
            if plus {
                if skip_plus_pin {
                    if !db.push_dirent_plus(
                        FuseEntryOut::default(),
                        child_fuse_ino,
                        next_off,
                        dtype,
                        &raw,
                    ) {
                        if db.is_empty() {
                            return Err(libc::EINVAL);
                        }
                        break;
                    }
                    continue;
                }
                let need = dirent_plus_entry_len(raw.len());
                if db.remaining() < need {
                    if db.is_empty() {
                        return Err(libc::EINVAL);
                    }
                    break;
                }
                let mut child_zero_ttl = false;
                let (eff_stat, pin_tuple) = if !from_cache {
                    if let Some(meta) = self.meta_cache.get_inode_any(child_remote_ino) {
                        child_zero_ttl = meta.ttl_ms == 0;
                        let eff = meta.effective_compact_stat();
                        (eff, (meta.stat, meta.generation, meta.ttl_ms))
                    } else {
                        match self.fetch_or_get_inode(child_remote_ino).await {
                            Ok(meta) => {
                                child_zero_ttl = meta.ttl_ms == 0;
                                let eff = meta.effective_compact_stat();
                                (eff, (meta.stat, meta.generation, meta.ttl_ms))
                            }
                            Err(libc::ENOENT) => {
                                self.meta_cache
                                    .invalidate_dir_snapshot_and_complete(remote_ino);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                } else if let Some((raw_stat, eff_stat, gen, ttl_ms)) = self
                    .meta_cache
                    .get_fresh_stat_for_readdirplus(child_remote_ino, eff_ttl)
                {
                    (eff_stat, (raw_stat, gen, ttl_ms))
                } else {
                    match self.fetch_or_get_inode(child_remote_ino).await {
                        Ok(meta) => {
                            child_zero_ttl = meta.ttl_ms == 0;
                            let eff = meta.effective_compact_stat();
                            (eff, (meta.stat, meta.generation, meta.ttl_ms))
                        }
                        Err(libc::ENOENT) => {
                            self.meta_cache
                                .invalidate_dir_snapshot_and_complete(remote_ino);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                };
                let mut entry_out = self.make_entry_out_from_compact(&eff_stat);
                let resync_raced = self.meta_cache.resync_epoch() != readdir_start_epoch;
                if child_zero_ttl
                    || resync_raced
                    || list_rpc_start_seq.is_some_and(|start_seq| {
                        self.is_rpc_stale_for_inode(child_remote_ino, Some(start_seq))
                    })
                {
                    entry_out.attr_valid = 0;
                    entry_out.attr_valid_nsec = 0;
                    if resync_raced {
                        entry_out.entry_valid = 0;
                        entry_out.entry_valid_nsec = 0;
                    }
                }
                let pushed = db.push_dirent_plus(
                    entry_out,
                    child_fuse_ino,
                    next_off,
                    dtype,
                    &raw,
                );
                debug_assert!(pushed, "dirent_plus_entry_len precheck must guarantee fit");
                pending_lookups.push(pin_tuple);
            } else if !db.push_dirent(child_fuse_ino, next_off, dtype, &raw) {
                if db.is_empty() {
                    return Err(libc::EINVAL);
                }
                break;
            }
        }

        for (raw_stat, gen, ttl_ms) in pending_lookups {
            self.meta_cache.inc_lookup_or_reinsert_at_epoch(
                raw_stat,
                gen,
                ttl_ms,
                1,
                Some(readdir_start_epoch),
            );
        }

        Ok(db.into_bytes())
    }
}

impl FuseHandler for DtfsFuseV2 {
    fn init_done(&self, caps: &NegotiatedCaps, notifier: FuseNotifier) {
        *self.caps.write().unwrap_or_else(|p| p.into_inner()) = Some(caps.clone());
        *self.notifier.write().unwrap_or_else(|p| p.into_inner()) = Some(notifier);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            self.close_batcher.start(&handle);
        }
        let enable_pt = caps.passthrough
            && self.cfg.passthrough
            && self.cfg.read_only
            && !caps.writeback_cache
            && self.coherence_mode() == CoherenceMode::SingleWriter
            && matches!(self.cfg.data_plane_mode, DataPlaneMode::Embedded);
        self.passthrough.set_enabled(enable_pt);
        if let Some(tx) = self.init_tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = tx.send(caps.clone());
        }
        eprintln!("dtfs-fuse v2 initialized: {}", caps.summary_string());
    }

    fn destroy(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            *self.notifier.write().unwrap_or_else(|p| p.into_inner()) = None;
            self.notify_worker.stop_async().await;
            self.close_batcher.stop_and_drain().await;
            for pin_fh in self.take_all_pinned_remote_fhs() {
                close_single_with_retry(&self.meta, &self.metrics, pin_fh).await;
            }
            let _ = self.data_plane.endmount().await;
            self.endmount_done.store(true, Ordering::Release);
            self.passthrough.close_all();
            self.sync_passthrough_metrics();
        })
    }

    fn forget(&self, nodeid: u64, nlookup: u64) {
        let remote_ino = self.to_remote_ino(nodeid);
        self.finish_lookup_release(remote_ino, Some(nlookup));
    }

    fn batch_forget(&self, items: &[FuseForgetOne]) {
        for item in items {
            let remote_ino = self.to_remote_ino(item.nodeid);
            self.finish_lookup_release(remote_ino, Some(item.nlookup));
        }
    }

    fn lookup(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, std::result::Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            self.charge_meta_qos().await?;
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;

            let (lookup_res, used_complete) = if is_single_writer {
                self.meta_cache.lookup_child_complete(remote_parent, name_str)
            } else {
                (self.meta_cache.lookup_child(remote_parent, name_str), false)
            };

            let revalidate = matches!(lookup_res, DirLookupResult::Hit(child)
                if self.lookup_pin_pressure() && !self.meta_cache.is_pinned_inode(child));
            match lookup_res {
                DirLookupResult::Hit(child) if revalidate => {
                    self.meta_cache.discard_lookup_hit(remote_parent, name_str, child);
                }
                DirLookupResult::Hit(child_ino) => {
                    if let Some(eff_stat) = self
                        .meta_cache
                        .get_fresh_effective_stat_and_inc_lookup_within(
                            child_ino,
                            self.effective_ttl(),
                            1,
                        )
                    {
                        self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(self.make_entry_out_from_compact(&eff_stat));
                    }
                    self.metrics
                        .meta_cache_misses
                        .fetch_add(1, Ordering::Relaxed);
                }
                DirLookupResult::Negative if is_single_writer => {
                    if !used_complete || self.meta_cache.get_fresh_inode(remote_parent).is_some() {
                        self.metrics.neg_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Err(libc::ENOENT);
                    }
                    self.metrics
                        .dir_cache_misses
                        .fetch_add(1, Ordering::Relaxed);
                }
                DirLookupResult::Negative | DirLookupResult::Miss => {
                    self.metrics
                        .dir_cache_misses
                        .fetch_add(1, Ordering::Relaxed);
                }
            }

            let rpc_start_seq = self.local_mutation_seq.load(Ordering::Acquire);
            let rpc_start_epoch = self.meta_cache.resync_epoch();
            match self.meta.async_lookup_with_gen(remote_parent, &name).await {
                Ok((stat, server_gen)) => {
                    if self.lookup_pin_pressure() && !self.meta_cache.is_pinned_inode(stat.ino) {
                        self.reclaim_wake.notify_one();
                        self.metrics.rss_lookup_rejects_total.fetch_add(1, Ordering::Relaxed);
                        return Err(libc::ENOMEM);
                    }
                    let meta = self.record_server_stat_with_rpc_seq_and_gen(
                        stat,
                        server_gen,
                        false,
                        1,
                        Some(rpc_start_seq),
                        Some(rpc_start_epoch),
                    );
                    Ok(self.finish_lookup_rpc(remote_parent, name_str, &meta, rpc_start_seq))
                }
                Err(e) if e.code == libc::ENOENT => {
                    if !revalidate {
                        self.put_negative_cached(remote_parent, name_str.to_owned());
                    }
                    Err(libc::ENOENT)
                }
                Err(e) => Err(errno_from_client(&e)),
            }
        })
    }

    fn getattr(
        &self,
        ctx: RequestContext,
        _req: FuseGetattrIn,
    ) -> BoxFuture<'_, std::result::Result<FuseAttrOut, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            self.charge_meta_qos().await?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let meta = self.fetch_or_get_inode(remote_ino).await?;
            let mut out = self.make_attr_out(&meta);
            if meta.ttl_ms == 0 {
                out.attr_valid = 0;
                out.attr_valid_nsec = 0;
            }
            Ok(out)
        })
    }

    fn statx(
        &self,
        ctx: RequestContext,
        req: FuseStatxIn,
    ) -> BoxFuture<'_, std::result::Result<FuseStatxOut, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let (meta, rpc_start_seq) = if (req.sx_flags & (libc::AT_STATX_FORCE_SYNC as u32)) != 0
            {
                self.metrics
                    .meta_cache_misses
                    .fetch_add(1, Ordering::Relaxed);
                let rpc_start_seq = self.local_mutation_seq.load(Ordering::Acquire);
                let rpc_start_epoch = self.meta_cache.resync_epoch();
                let (stat, server_gen) = self
                    .meta
                    .async_stat_with_gen(remote_ino, false)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
                (
                    self.record_server_stat_with_rpc_seq_and_gen(
                        stat,
                        server_gen,
                        false,
                        0,
                        Some(rpc_start_seq),
                        Some(rpc_start_epoch),
                    ),
                    Some(rpc_start_seq),
                )
            } else {
                (self.fetch_or_get_inode(remote_ino).await?, None)
            };
            let mut out = self.make_statx_out(&meta);
            if meta.ttl_ms == 0
                || rpc_start_seq
                    .is_some_and(|seq| self.is_rpc_stale_for_inode(remote_ino, Some(seq)))
            {
                out.attr_valid = 0;
                out.attr_valid_nsec = 0;
            }
            Ok(out)
        })
    }

    fn setattr(
        &self,
        ctx: RequestContext,
        req: FuseSetattrIn,
    ) -> BoxFuture<'_, std::result::Result<FuseAttrOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            if self.positive_lease.get().is_some() {
                self.meta_cache.revoke_lease_attr(remote_ino);
            }
            let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;

            // Multi-queue Linux 6.8 `FUSE_WRITEBACK_CACHE` race guard: when `fuse_flush()`
            // queues async `FUSE_WRITE` on worker q0 and `fuse_flush_times()` `FUSE_SETATTR`
            // on worker q1 concurrently, q1's lock-free `try_setattr_sync` can observe
            // `has_dirty_inode == false` microseconds before q0 commits to `DataEngine`.
            // Once `_barrier` (`write_owned()`) serializes behind q0's `FUSE_WRITE`, re-check
            // the dirty writeback coalescing path so `mtime` is persisted into `DataEngine`
            // with 0 server `SetAttr` RPCs (while clean-inode explicit `utimensat` NEVER drops!).
            if self.coherence_mode() == CoherenceMode::SingleWriter && self.is_writeback_active() {
                if let Some(out) = self
                    .try_coalesce_dirty_writeback_setattr_async(remote_ino, req)
                    .await
                {
                    return Ok(out);
                }
            }

            let remote_fh = if (req.valid & super::abi::FATTR_FH) != 0 {
                self.lookup_remote_fh(req.fh)
            } else {
                0
            };

            // P0-10 + Red-Line #2 + metadata_only zero-server-data invariant:
            // - NEVER skip `data_plane.truncate(ino, new_size)` based on stale expired `stat.size == 0`
            //   (check `get_fresh_inode_within`, NOT `get_inode_any`!).
            // - Execute server `SetAttr` RPC BEFORE destroying local uncommitted dirty buffers
            //   so `EACCES`/`EROFS` never destroys local dirty data!
            // - Under `FUSE_WRITEBACK_CACHE`, skip truncate on fresh non-shrinking growth updates
            //   so 4-16 MiB pack coalescing stays intact.
            let mut is_shrinking = false;
            let mut trimmed_tail: Option<Vec<u8>> = None;
            if (req.valid & FATTR_SIZE) != 0 {
                let pending_sz = self.data_plane.pending_size(remote_ino).await.0;
                let fresh_current_size = self
                    .meta_cache
                    .get_fresh_inode_within(remote_ino, self.effective_ttl())
                    .map(|m| m.effective_stat().size.max(pending_sz));
                let grow_bytes = fresh_current_size.map_or(req.size, |cur| req.size.saturating_sub(cur));
                if grow_bytes > 0 {
                    self.quota_tracker.check_local_quota(grow_bytes, 0)?;
                    if self.quota_tracker.needs_sync_barrier(grow_bytes, 0) {
                        self.metrics
                            .edquot_sync_barriers_total
                            .fetch_add(1, Ordering::Relaxed);
                        if self.data_plane.has_dirty_inode(remote_ino) {
                            let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                            self.data_plane
                                .flush(remote_ino, true)
                                .await
                                .map_err(|e| errno_from_core(&e))?;
                        }
                    }
                }
                is_shrinking = fresh_current_size.is_none_or(|cur| {
                    req.size < cur
                        || (req.size == 0 && self.coherence_mode() == CoherenceMode::SharedCoherent)
                });
                // If growing an inode that still has uncommitted dirty data, flush those dirty
                // bytes BEFORE server `SetAttr(FATTR_SIZE)` so delayed writeback can never race
                // behind the grow with an older smaller size or leave a stale cached ReadPlan.
                if !is_shrinking && grow_bytes > 0 && self.data_plane.has_dirty_inode(remote_ino) {
                    let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                    self.data_plane
                        .flush(remote_ino, true)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                }
                if is_shrinking {
                    // Non-destructive read-only probe of partial tail chunk BEFORE server `SetAttr`.
                    let tail_rem = (req.size % CHUNK as u64) as usize;
                    if req.size > 0 && tail_rem != 0 {
                        let tail_start = req.size - tail_rem as u64;
                        match self
                            .data_plane
                            .read(remote_ino, tail_start, tail_rem + 1, Some(u64::MAX))
                            .await
                        {
                            Ok(mut probe) => {
                                if probe.len() > tail_rem {
                                    probe.truncate(tail_rem);
                                    trimmed_tail = Some(probe);
                                }
                            }
                            Err(e) if e.code == libc::ENOENT => {}
                            Err(e) => return Err(errno_from_core(&e)),
                        }
                    }
                }
            }

            // Red-Line #2 (zero-flush fast path): mark uncommitted dirty writes for `remote_ino`
            // as `DirectMtimeMode::Preserve` (waiting only if an upload wave is actively in flight)
            // so late background writeback NEVER clobbers `utimensat(2)` timestamps, WITHOUT
            // forcing a synchronous BOS PUT on every writeback `SETATTR(FATTR_MTIME)`!
            if (req.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0
                && self.data_plane.has_dirty_inode(remote_ino)
            {
                self.data_plane
                    .set_dirty_mtime(remote_ino, DirectMtimeMode::Preserve, 0)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }

            let now = now_ns();
            let mut proto_valid = 0u32;
            let mut mode = req.mode;
            if (req.valid & FATTR_MODE) != 0 {
                proto_valid |= 1;
            } else if (req.valid & FATTR_KILL_SUIDGID) != 0 {
                let existing_mode = match self.meta_cache.get_inode_mode(remote_ino) {
                    Some(m) => Some(m),
                    None => self
                        .fetch_or_get_inode(remote_ino)
                        .await
                        .ok()
                        .map(|m| m.stat.mode),
                };
                if let Some(cur_mode) = existing_mode {
                    let clear_mask = kill_suidgid_mask(cur_mode);
                    if clear_mask != 0 {
                        mode = cur_mode & !clear_mask;
                        proto_valid |= 1;
                    }
                }
            }
            if (req.valid & FATTR_UID) != 0 {
                proto_valid |= 2;
            }
            if (req.valid & FATTR_GID) != 0 {
                proto_valid |= 4;
            }
            if (req.valid & FATTR_SIZE) != 0 {
                proto_valid |= 8;
            }
            let atime_ns = if (req.valid & FATTR_ATIME_NOW) != 0 {
                proto_valid |= 16;
                now
            } else if (req.valid & FATTR_ATIME) != 0 {
                proto_valid |= 16;
                req.atime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.atimensec as u64)
            } else {
                0
            };
            let mtime_ns = if (req.valid & FATTR_MTIME_NOW) != 0 {
                proto_valid |= 32;
                now
            } else if (req.valid & FATTR_MTIME) != 0 {
                proto_valid |= 32;
                req.mtime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.mtimensec as u64)
            } else {
                0
            };

            if proto_valid == 0 {
                let meta = self.fetch_or_get_inode(remote_ino).await?;
                return Ok(self.make_attr_out(&meta));
            }

            let _mut_guard = self.enter_local_inode_mutation(remote_ino);
            // P0-10 + R2-P0-3: For shrinking `SetAttr`, acquire BOTH `InflightWriteGuard` AND
            // non-destructive per-inode `flush_hold` BEFORE the server RPC so neither
            // `background_flusher` nor `recall_to_shared` can flush pre-truncate data across
            // the RPC, while RPC failure (`EACCES`/`EROFS`) drops the hold with ZERO data loss!
            let _inflight_write = if is_shrinking {
                Some(InflightWriteGuard::enter(self))
            } else {
                None
            };
            let flush_hold = if is_shrinking {
                self.data_plane.hold_inode_flush(remote_ino).await
            } else {
                None
            };
            let (stat, server_gen) = if is_shrinking {
                self.meta
                    .async_setattr_with_gen(
                        remote_ino,
                        remote_fh,
                        proto_valid,
                        mode,
                        req.uid,
                        req.gid,
                        req.size,
                        atime_ns,
                        mtime_ns,
                    )
                    .await
                    .map_err(|e| errno_from_client(&e))?
            } else {
                self.batch_stat_or_single_with_gen(
                    MetaOp::SetAttr {
                        ino: remote_ino,
                        fh: remote_fh,
                        valid: proto_valid,
                        mode,
                        uid: req.uid,
                        gid: req.gid,
                        size: req.size,
                        atime_ns,
                        mtime_ns,
                    },
                    || async {
                        self.meta
                            .async_setattr_with_gen(
                                remote_ino,
                                remote_fh,
                                proto_valid,
                                mode,
                                req.uid,
                                req.gid,
                                req.size,
                                atime_ns,
                                mtime_ns,
                            )
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?
            };

            // P0-10 + P0-13 + R2-P0-3: Server accepted `SetAttr`; trim/stage local dirty buffers
            // WHILE `flush_hold` is still held, THEN release `flush_hold` (and flush the staged
            // trimmed tail chunk while `_inflight_write` remains held for `recall_to_shared`).
            if is_shrinking {
                if let Some(prefix) = trimmed_tail {
                    self.data_plane
                        .stage_truncate_tail_chunk(remote_ino, req.size, &prefix, self.mount_id)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                    drop(flush_hold);
                    self.data_plane
                        .flush(remote_ino, true)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                } else {
                    self.data_plane
                        .truncate(remote_ino, req.size)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                    drop(flush_hold);
                }
            }

            // FUSE_HANDLE_KILLPRIV_V2: clear `security.capability` on truncate or chown
            // after server authorization succeeds (zero-RPC fast path when absent).
            if (req.valid & (FATTR_SIZE | FATTR_UID | FATTR_GID)) != 0 {
                self.kill_security_capability_if_present(remote_ino).await;
            }

            if (req.valid & FATTR_SIZE) != 0 {
                self.meta_cache
                    .clear_local_overrides(remote_ino, Some(stat.size));
                if !is_shrinking && !self.data_plane.has_dirty_inode(remote_ino) {
                    // Drop any cached ReadPlan with the pre-grow smaller file_size so subsequent
                    // reads observe the full zero-filled range immediately.
                    self.data_plane.invalidate(remote_ino);
                }
                if stat.size == 0 && !self.data_plane.has_dirty_inode(remote_ino) {
                    self.data_plane.mark_fresh_inode(remote_ino);
                }
            } else if (req.valid & (FATTR_MTIME | FATTR_MTIME_NOW)) != 0 {
                // Preserve any uncommitted `local_size` on `utimensat` without `FATTR_SIZE`.
                self.meta_cache.clear_local_mtime_only(remote_ino);
            }
            if (req.valid & FATTR_MODE) != 0 {
                self.meta_cache.invalidate_xattrs(remote_ino);
            }

            let meta = self.record_server_stat_with_gen(stat, server_gen, true);
            Ok(self.make_attr_out(&meta))
        })
    }

    fn readlink(&self, ctx: RequestContext) -> BoxFuture<'_, std::result::Result<Vec<u8>, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            if let Some(target) = self.meta_cache.get_symlink(remote_ino) {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(target.into_bytes());
            }
            self.metrics
                .meta_cache_misses
                .fetch_add(1, Ordering::Relaxed);
            let target = self
                .meta
                .async_readlink(remote_ino)
                .await
                .map_err(|e| errno_from_client(&e))?;
            if let Ok(s) = std::str::from_utf8(&target) {
                self.meta_cache.put_symlink(remote_ino, s.to_owned());
            }
            Ok(target)
        })
    }

    fn mknod(
        &self,
        ctx: RequestContext,
        req: FuseMknodIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            self.charge_meta_qos().await?;
            self.quota_tracker.check_local_quota(0, 1)?;
            if self.quota_tracker.needs_sync_barrier(0, 1) {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.data_plane.flush(0, true).await;
            }
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let eff_mode = self.create_mode(req.mode, req.umask);
            let (stat, server_gen) = self
                .batch_stat_or_single_with_gen(
                    MetaOp::Mknod {
                        parent: remote_parent,
                        name: name.clone(),
                        mode: eff_mode,
                        rdev: req.rdev as u64,
                        uid: Some(ctx.uid),
                        gid: Some(ctx.gid),
                    },
                    || async {
                        self.meta
                            .async_mknod_as_with_gen(
                                remote_parent,
                                &name,
                                eff_mode,
                                req.rdev as u64,
                                ctx.uid,
                                ctx.gid,
                            )
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?;
            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            self.note_local_inode_mutation(remote_parent);
            let dtype = mode_to_dtype(meta.stat.effective_mode()) as u8;
            if meta.stat.xattr_hint == dtfs_client::XATTR_HINT_PRESENT {
                self.meta_cache.set_no_xattrs(child_ino, false);
                self.meta_cache.set_has_posix_acl(child_ino, true);
            } else {
                self.meta_cache.set_no_xattrs(child_ino, true);
            }
            self.meta_cache.set_locally_created(child_ino, true);
            self.meta_cache
                .note_local_dir_mutation(remote_parent, 0, now_ns());
            self.put_child_update_snapshot_cached(
                remote_parent,
                name_str.to_owned(),
                child_ino,
                dtype,
            );
            Ok(self.make_entry_out(&meta))
        })
    }

    fn mkdir(
        &self,
        ctx: RequestContext,
        req: FuseMkdirIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            self.charge_meta_qos().await?;
            self.quota_tracker.check_local_quota(0, 1)?;
            if self.quota_tracker.needs_sync_barrier(0, 1) {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.data_plane.flush(0, true).await;
            }
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let eff_mode = self.create_mode(req.mode, req.umask);
            let (stat, server_gen) = self
                .batch_stat_or_single_with_gen(
                    MetaOp::Mkdir {
                        parent: remote_parent,
                        name: name.clone(),
                        mode: eff_mode,
                        uid: ctx.uid,
                        gid: ctx.gid,
                    },
                    || async {
                        self.meta
                            .async_mkdir_with_gen(remote_parent, &name, eff_mode, ctx.uid, ctx.gid)
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?;
            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            self.note_local_inode_mutation(remote_parent);
            if meta.stat.xattr_hint == dtfs_client::XATTR_HINT_PRESENT {
                self.meta_cache.set_no_xattrs(child_ino, false);
                self.meta_cache.set_has_posix_acl(child_ino, true);
            } else {
                self.meta_cache.set_no_xattrs(child_ino, true);
            }
            self.meta_cache.set_locally_created(child_ino, true);
            if self.coherence_mode() == CoherenceMode::SingleWriter {
                let ttl = self.effective_ttl();
                if !ttl.is_zero() {
                    self.meta_cache.seed_empty_complete_dir(child_ino, ttl);
                    self.track_known_dir(child_ino);
                }
            }
            self.meta_cache
                .note_local_dir_mutation(remote_parent, 1, now_ns());
            self.put_child_update_snapshot_cached(
                remote_parent,
                name_str.to_owned(),
                child_ino,
                libc::DT_DIR,
            );
            self.record_parent(child_ino, remote_parent);
            Ok(self.make_entry_out(&meta))
        })
    }

    fn unlink(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            // The response may be lost after a destructive namespace mutation.
            // No old name binding may survive an ambiguous result.
            self.fence_positive_lease();
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let mut cached_child = self.meta_cache.lookup_child_any(remote_parent, name_str);
            // R2-P1-7: Enter `UnresolvedUnlinkGuard` BEFORE reading `open_unpinned_count()`
            // whenever `cached_child` is `None` (SeqCst Dekker order with `try_open_sync`),
            // and keep it held across the `Unlink` RPC if `cached_child` remains unresolved!
            let mut _unresolved_guard = if cached_child.is_none() {
                Some(UnresolvedUnlinkGuard::enter(&self.unresolved_unlink_inflight))
            } else {
                None
            };
            // P0-14: If `lookup_child_any` missed while unpinned local opens exist, resolve
            // `child_ino` via `Lookup` BEFORE `Unlink` so open-unlinked inodes are ALWAYS pinned!
            if cached_child.is_none() && self.meta_cache.open_unpinned_count() > 0 {
                if let Ok(st) = self.meta.async_lookup(remote_parent, &name).await {
                    cached_child = Some(st.ino);
                }
            }

            // P0-14 + P0-09: Hold exclusive per-inode barrier across `ensure_open_inode_pinned`,
            // `Unlink` RPC, and post-unlink freshness/discard check so `try_open_sync` cannot
            // race between pinning and unlinking and no concurrent open/write races with discard.
            let _child_barrier = match cached_child {
                Some(child_ino) => {
                    let b = self.meta_cache.inode_barrier(child_ino).write_owned().await;
                    // Per-inode exclusive barrier is now held; global unresolved guard is no longer needed.
                    _unresolved_guard = None;
                    Some(b)
                }
                None => None,
            };

            // Lazy POSIX open-unlink pinning: if this inode has zero-RPC `try_open_sync`
            // handles (`remote_fh == 0`), pin it on the server BEFORE unlinking.
            if let Some(child_ino) = cached_child {
                self.ensure_open_inode_pinned(child_ino).await?;
            }

            self.batch_ok_or_single(
                MetaOp::Unlink {
                    parent: remote_parent,
                    name: name.clone(),
                    directory: false,
                },
                || async {
                    self.meta
                        .async_unlink(remote_parent, &name, false)
                        .await
                        .map_err(|e| errno_from_client(&e))
                },
            )
            .await?;

            let is_sw = self.coherence_mode() == CoherenceMode::SingleWriter;
            self.meta_cache
                .note_local_dir_mutation(remote_parent, 0, now_ns());
            self.note_local_inode_mutation(remote_parent);
            self.meta_cache
                .remove_child_update_snapshot(remote_parent, name_str, is_sw, is_sw);

            if let Some(child_ino) = cached_child {
                self.note_local_inode_mutation(child_ino);
                // P0-09: NEVER discard based on stale/expired `MetaCache` `nlink <= 1`!
                // Only discard locally when `!expired && nlink <= 1 && !still_open` under
                // `inode_barrier(child_ino).write_owned()`; otherwise let background flush
                // cleanly observe server `ENOENT`/unlinked so surviving hardlinks are safe.
                let eff_ttl = self.effective_ttl();
                if let Some(child_meta) = self.meta_cache.get_fresh_inode_within(child_ino, eff_ttl)
                {
                    if child_meta.stat.nlink <= 1 {
                        let still_open = self.meta_cache.mark_unlinked(child_ino);
                        if still_open {
                            if let Some(child_fuse_ino) = self.to_fuse_ino(child_ino) {
                                // Invalidate kernel inode attrs (off=-1 keeps page cache intact)
                                // so `fstat(fd)` observes `st_nlink == 0` immediately.
                                self.notify_inval_inode_async(child_fuse_ino, -1, 0);
                            }
                        } else if child_meta.stat.is_reg() {
                            if self.data_plane.has_dirty_inode(child_ino) {
                                let _ = self.data_plane.discard(child_ino).await;
                            } else {
                                self.data_plane.invalidate(child_ino);
                            }
                        }
                    } else {
                        // Other hard links still exist: only refresh nlink on next stat.
                        self.meta_cache.invalidate_inode(child_ino);
                    }
                } else {
                    self.meta_cache.invalidate_inode(child_ino);
                    if !self.data_plane.has_dirty_inode(child_ino) {
                        self.data_plane.invalidate(child_ino);
                    }
                }
            }
            Ok(())
        })
    }

    fn rmdir(&self, ctx: RequestContext, name: Vec<u8>) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            // The response may be lost after a destructive namespace mutation.
            // No old name binding may survive an ambiguous result.
            self.fence_positive_lease();
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let cached_child = self.meta_cache.lookup_child_any(remote_parent, name_str);

            self.batch_ok_or_single(
                MetaOp::Unlink {
                    parent: remote_parent,
                    name: name.clone(),
                    directory: true,
                },
                || async {
                    self.meta
                        .async_rmdir(remote_parent, &name)
                        .await
                        .map_err(|e| errno_from_client(&e))
                },
            )
            .await?;

            let is_sw = self.coherence_mode() == CoherenceMode::SingleWriter;
            self.meta_cache
                .note_local_dir_mutation(remote_parent, -1, now_ns());
            self.note_local_inode_mutation(remote_parent);
            self.meta_cache
                .remove_child_update_snapshot(remote_parent, name_str, is_sw, is_sw);

            if let Some(child_ino) = cached_child {
                self.note_local_inode_mutation(child_ino);
                self.meta_cache.invalidate_dir(child_ino);
                self.meta_cache.invalidate_inode(child_ino);
                let cidx = Self::shard_idx(child_ino);
                self.known_dirs[cidx]
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&child_ino);
                self.parent_map[cidx]
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&child_ino);
            }
            Ok(())
        })
    }

    fn symlink(
        &self,
        ctx: RequestContext,
        name: Vec<u8>,
        target: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            self.charge_meta_qos().await?;
            self.quota_tracker.check_local_quota(0, 1)?;
            if self.quota_tracker.needs_sync_barrier(0, 1) {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.data_plane.flush(0, true).await;
            }
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let (stat, server_gen) = self
                .batch_stat_or_single_with_gen(
                    MetaOp::Symlink {
                        parent: remote_parent,
                        name: name.clone(),
                        target: target.clone(),
                        uid: Some(ctx.uid),
                        gid: Some(ctx.gid),
                    },
                    || async {
                        self.meta
                            .async_symlink_as_with_gen(
                                remote_parent,
                                &name,
                                &target,
                                ctx.uid,
                                ctx.gid,
                            )
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?;
            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            self.note_local_inode_mutation(remote_parent);
            self.meta_cache.set_no_xattrs(child_ino, true);
            self.meta_cache.set_locally_created(child_ino, true);
            if let Ok(t) = std::str::from_utf8(&target) {
                self.meta_cache.put_symlink(child_ino, t.to_owned());
            }
            self.meta_cache
                .note_local_dir_mutation(remote_parent, 0, now_ns());
            self.put_child_update_snapshot_cached(
                remote_parent,
                name_str.to_owned(),
                child_ino,
                libc::DT_LNK,
            );
            Ok(self.make_entry_out(&meta))
        })
    }

    fn rename(
        &self,
        ctx: RequestContext,
        newdir: u64,
        flags: u32,
        oldname: Vec<u8>,
        newname: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let old_key = dentry_name(&oldname)?;
            let old_str = old_key.as_ref();
            let new_key = dentry_name(&newname)?;
            let new_str = new_key.as_ref();
            // The response may be lost after a destructive namespace mutation.
            // No old name binding may survive an ambiguous result.
            self.fence_positive_lease();
            self.charge_meta_qos().await?;
            let is_exchange = (flags & FUSE_RENAME_EXCHANGE) != 0;
            let is_whiteout = (flags & FUSE_RENAME_WHITEOUT) != 0;
            if is_exchange && is_whiteout {
                return Err(libc::EINVAL);
            }
            let old_parent = self.to_remote_ino(ctx.nodeid);
            let new_parent = self.to_remote_ino(newdir);

            let mut cached_src = self.meta_cache.lookup_child_any(old_parent, old_str);
            let mut cached_victim = self.meta_cache.lookup_child_any(new_parent, new_str);
            let is_shared = self.coherence_mode() == CoherenceMode::SharedCoherent;
            // R2-P1-7: Enter `UnresolvedUnlinkGuard` BEFORE reading `open_unpinned_count()`
            // whenever an overwriting rename has an unresolved destination victim (SeqCst Dekker
            // order with `try_open_sync`), keeping it held across `Rename` if victim stays `None`.
            let mut _unresolved_victim_guard = if !is_exchange && cached_victim.is_none() {
                Some(UnresolvedUnlinkGuard::enter(&self.unresolved_unlink_inflight))
            } else {
                None
            };
            let has_unpinned_opens = self.meta_cache.open_unpinned_count() > 0;

            // P0-14: On `lookup_child_any` miss, resolve `src` (for SharedCoherent pre-rename
            // flush) and/or `victim` (when unpinned open handles exist or SharedCoherent exchange)
            // via `Lookup` BEFORE `Rename` so open-unlinked victims are always pinned and dirty
            // rename sources are always flushed!
            if cached_src.is_none() && is_shared {
                if let Ok(st) = self.meta.async_lookup(old_parent, &oldname).await {
                    cached_src = Some(st.ino);
                }
            }
            if cached_victim.is_none()
                && ((!is_exchange && has_unpinned_opens) || (is_exchange && is_shared))
            {
                if let Ok(st) = self.meta.async_lookup(new_parent, &newname).await {
                    cached_victim = Some(st.ino);
                }
            }

            let src_meta_opt = cached_src.and_then(|ino| self.meta_cache.get_inode_any(ino));
            let victim_meta_opt = cached_victim.and_then(|ino| self.meta_cache.get_inode_any(ino));
            let new_parent_was_complete = self.meta_cache.is_dir_complete(new_parent);

            // P0-14 + P0-09: Acquire per-inode write barriers in canonical ascending order
            // (deadlock-free) across `ensure_open_inode_pinned`, SharedCoherent flush, `Rename`
            // RPC, and post-rename freshness/discard check.
            let mut barrier_inos: Vec<u64> = Vec::with_capacity(2);
            if is_shared {
                if let Some(s) = cached_src {
                    barrier_inos.push(s);
                }
                if is_exchange {
                    if let Some(v) = cached_victim {
                        barrier_inos.push(v);
                    }
                }
            }
            if !is_exchange {
                if let Some(v) = cached_victim {
                    if cached_src != Some(v) {
                        barrier_inos.push(v);
                    }
                }
            }
            barrier_inos.sort_unstable();
            barrier_inos.dedup();
            let mut _inode_barriers = Vec::with_capacity(barrier_inos.len());
            for ino in &barrier_inos {
                _inode_barriers.push(self.meta_cache.inode_barrier(*ino).write_owned().await);
            }
            if cached_victim.is_some() {
                _unresolved_victim_guard = None;
            }

            // Lazy POSIX open-unlink pinning for an overwritten destination target.
            if !is_exchange {
                if let Some(victim_ino) = cached_victim {
                    if cached_src != Some(victim_ino) {
                        self.ensure_open_inode_pinned(victim_ino).await?;
                    }
                }
            }

            // In SharedCoherent mode, flush dirty data before rename so peers observing the
            // newly published destination name never read pre-rename stale/empty contents.
            if is_shared {
                let mut flush_inos: Vec<u64> = Vec::new();
                if let Some(s) = cached_src {
                    flush_inos.push(s);
                }
                if is_exchange {
                    if let Some(v) = cached_victim {
                        flush_inos.push(v);
                    }
                }
                flush_inos.sort_unstable();
                flush_inos.dedup();
                for ino in flush_inos {
                    if self.data_plane.has_dirty_inode(ino) {
                        let _mut_guard = self.enter_local_inode_mutation(ino);
                        self.data_plane
                            .flush(ino, true)
                            .await
                            .map_err(|e| errno_from_core(&e))?;
                    }
                }
            }

            let rename_res = self
                .batch_ok_or_single(
                    MetaOp::Rename {
                        old_parent,
                        old_name: oldname.clone(),
                        new_parent,
                        new_name: newname.clone(),
                        flags,
                    },
                    || async {
                        self.meta
                            .async_rename(old_parent, &oldname, new_parent, &newname, flags)
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await;
            if let Err(errno) = rename_res {
                if is_whiteout && errno == libc::ENOSYS {
                    // Fallback emulation for older servers lacking atomic RENAME_WHITEOUT:
                    // rename without WHITEOUT then create a 0:0 char device whiteout at old_name.
                    let base_flags = flags & !FUSE_RENAME_WHITEOUT;
                    self.meta
                        .async_rename(old_parent, &oldname, new_parent, &newname, base_flags)
                        .await
                        .map_err(|e| errno_from_client(&e))?;
                    let _ = self
                        .meta
                        .async_mknod_as_with_gen(
                            old_parent,
                            &oldname,
                            libc::S_IFCHR,
                            0,
                            ctx.uid,
                            ctx.gid,
                        )
                        .await;
                } else {
                    return Err(errno);
                }
            }

            self.note_local_inode_mutation(old_parent);
            if new_parent != old_parent {
                self.note_local_inode_mutation(new_parent);
            }
            if let Some(s) = cached_src {
                self.note_local_inode_mutation(s);
            }
            if let Some(v) = cached_victim {
                self.note_local_inode_mutation(v);
            }

            let now = now_ns();
            let is_exchange = (flags & FUSE_RENAME_EXCHANGE) != 0;
            if old_parent == new_parent {
                if is_exchange {
                    self.meta_cache.note_local_dir_mutation(old_parent, 0, now);
                } else if let Some(victim_ino) = cached_victim {
                    if cached_src == Some(victim_ino) {
                        self.meta_cache.note_local_dir_mutation(old_parent, 0, now);
                    } else if let Some(ref vm) = victim_meta_opt {
                        let delta = if vm.stat.is_dir() { -1 } else { 0 };
                        self.meta_cache
                            .note_local_dir_mutation(old_parent, delta, now);
                    } else {
                        self.meta_cache.invalidate_inode(old_parent);
                    }
                } else if src_meta_opt.as_ref().is_some_and(|sm| !sm.stat.is_dir())
                    || new_parent_was_complete
                {
                    // Non-dir rename can never overwrite a subdir (EISDIR); complete dir had no victim.
                    self.meta_cache.note_local_dir_mutation(old_parent, 0, now);
                } else {
                    self.meta_cache.invalidate_inode(old_parent);
                }
            } else if is_exchange {
                match (&src_meta_opt, &victim_meta_opt) {
                    (Some(sm), Some(vm)) => {
                        let src_is_dir = i64::from(sm.stat.is_dir());
                        let dst_is_dir = i64::from(vm.stat.is_dir());
                        self.meta_cache.note_local_dir_mutation(
                            old_parent,
                            dst_is_dir - src_is_dir,
                            now,
                        );
                        self.meta_cache.note_local_dir_mutation(
                            new_parent,
                            src_is_dir - dst_is_dir,
                            now,
                        );
                    }
                    _ => {
                        self.meta_cache.invalidate_inode(old_parent);
                        self.meta_cache.invalidate_inode(new_parent);
                    }
                }
            } else if let Some(ref sm) = src_meta_opt {
                let was_dir = sm.stat.is_dir();
                if !was_dir {
                    self.meta_cache.note_local_dir_mutation(old_parent, 0, now);
                    self.meta_cache.note_local_dir_mutation(new_parent, 0, now);
                } else {
                    self.meta_cache.note_local_dir_mutation(old_parent, -1, now);
                    if let Some(ref vm) = victim_meta_opt {
                        let dst_was_dir = vm.stat.is_dir();
                        let new_delta = 1 - i64::from(dst_was_dir);
                        self.meta_cache
                            .note_local_dir_mutation(new_parent, new_delta, now);
                    } else if cached_victim.is_none() && new_parent_was_complete {
                        self.meta_cache.note_local_dir_mutation(new_parent, 1, now);
                    } else {
                        self.meta_cache.invalidate_inode(new_parent);
                    }
                }
            } else {
                self.meta_cache.invalidate_inode(old_parent);
                self.meta_cache.invalidate_inode(new_parent);
            }

            let is_sw = self.coherence_mode() == CoherenceMode::SingleWriter;
            self.meta_cache
                .remove_child_update_snapshot(old_parent, old_str, false, is_sw);
            if is_whiteout {
                // A whiteout char(0,0) entry now occupies `(old_parent, old_str)`: never leave
                // a stale negative dentry or complete-dir snapshot hiding the whiteout!
                self.meta_cache.clear_dir_complete(old_parent);
                self.meta_cache.invalidate_inode(old_parent);
            }
            self.meta_cache
                .remove_child_update_snapshot(new_parent, new_str, false, is_sw);

            if is_exchange {
                if let Some(src_ino) = cached_src {
                    if let Some(ref sm) = src_meta_opt {
                        let dtype = mode_to_dtype(sm.stat.effective_mode()) as u8;
                        self.put_child_update_snapshot_cached(
                            new_parent,
                            new_str.to_owned(),
                            src_ino,
                            dtype,
                        );
                    } else {
                        self.put_child_replace_snapshot_cached(
                            new_parent,
                            new_str.to_owned(),
                            src_ino,
                        );
                    }
                    if src_meta_opt.as_ref().is_none_or(|m| m.stat.is_dir()) {
                        self.record_parent(src_ino, new_parent);
                    }
                } else {
                    self.meta_cache
                        .invalidate_dir_snapshot_and_complete(new_parent);
                }
                if let Some(dst_ino) = cached_victim {
                    if let Some(ref vm) = victim_meta_opt {
                        let dtype = mode_to_dtype(vm.stat.effective_mode()) as u8;
                        self.put_child_update_snapshot_cached(
                            old_parent,
                            old_str.to_owned(),
                            dst_ino,
                            dtype,
                        );
                    } else {
                        self.put_child_replace_snapshot_cached(
                            old_parent,
                            old_str.to_owned(),
                            dst_ino,
                        );
                    }
                    if victim_meta_opt
                        .as_ref()
                        .is_none_or(|m| m.stat.is_dir())
                    {
                        self.record_parent(dst_ino, old_parent);
                    }
                } else {
                    self.meta_cache
                        .invalidate_dir_snapshot_and_complete(old_parent);
                }
            } else {
                if let Some(s) = cached_src {
                    if let Some(ref sm) = src_meta_opt {
                        let dtype = mode_to_dtype(sm.stat.effective_mode()) as u8;
                        self.put_child_update_snapshot_cached(
                            new_parent,
                            new_str.to_owned(),
                            s,
                            dtype,
                        );
                    } else {
                        self.put_child_replace_snapshot_cached(new_parent, new_str.to_owned(), s);
                    }
                    if src_meta_opt.as_ref().is_none_or(|m| m.stat.is_dir()) {
                        self.record_parent(s, new_parent);
                    }
                } else {
                    self.meta_cache
                        .invalidate_dir_snapshot_and_complete(new_parent);
                }
                if let Some(victim_ino) = cached_victim {
                    if cached_src != Some(victim_ino) {
                        self.meta_cache.invalidate_dir(victim_ino);
                        // P0-09: NEVER discard based on stale/expired `MetaCache` `nlink <= 1`!
                        // `_inode_barriers` already holds `inode_barrier(victim_ino).write_owned()`.
                        let eff_ttl = self.effective_ttl();
                        if let Some(vm) = self.meta_cache.get_fresh_inode_within(victim_ino, eff_ttl)
                        {
                            if vm.stat.nlink <= 1 {
                                let still_open = self.meta_cache.mark_unlinked(victim_ino);
                                if !still_open && vm.stat.is_reg() {
                                    if self.data_plane.has_dirty_inode(victim_ino) {
                                        let _ = self.data_plane.discard(victim_ino).await;
                                    } else {
                                        self.data_plane.invalidate(victim_ino);
                                    }
                                }
                            } else {
                                self.meta_cache.invalidate_inode(victim_ino);
                            }
                        } else {
                            self.meta_cache.invalidate_inode(victim_ino);
                            if !self.data_plane.has_dirty_inode(victim_ino) {
                                self.data_plane.invalidate(victim_ino);
                            }
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn link(
        &self,
        ctx: RequestContext,
        oldnodeid: u64,
        newname: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<FuseEntryOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&newname)?;
            let name_str = name_key.as_ref();
            // The response may be lost after a destructive namespace mutation.
            // No old name binding may survive an ambiguous result.
            self.fence_positive_lease();
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let remote_old = self.to_remote_ino(oldnodeid);

            let is_tmpfile = self.is_unlinked_tmpfile(remote_old);
            if self.coherence_mode() == CoherenceMode::SharedCoherent || is_tmpfile {
                let _barrier = self.meta_cache.inode_barrier(remote_old).write_owned().await;
                if self.data_plane.has_dirty_inode(remote_old) {
                    let _mut_guard = self.enter_local_inode_mutation(remote_old);
                    self.data_plane
                        .flush(remote_old, true)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                }
            }

            let (stat, server_gen) = self
                .batch_stat_or_single_with_gen(
                    MetaOp::Link {
                        ino: remote_old,
                        new_parent: remote_parent,
                        new_name: newname.clone(),
                    },
                    || async {
                        self.meta
                            .async_link_with_gen(remote_old, remote_parent, &newname)
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?;

            // Publishing an unlinked O_TMPFILE (or unlinked-while-open inode) clears
            // pending discard-on-release directly in MetaCache.
            self.remove_unlinked_tmpfile(remote_old);
            self.meta_cache.clear_unlinked_open(remote_old);

            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            self.note_local_inode_mutation(remote_parent);
            let dtype = mode_to_dtype(meta.stat.effective_mode()) as u8;
            self.meta_cache
                .note_local_dir_mutation(remote_parent, 0, now_ns());
            self.put_child_update_snapshot_cached(
                remote_parent,
                name_str.to_owned(),
                child_ino,
                dtype,
            );
            Ok(self.make_entry_out(&meta))
        })
    }

    fn open(
        &self,
        ctx: RequestContext,
        req: FuseOpenIn,
    ) -> BoxFuture<'_, std::result::Result<FuseOpenOut, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            self.charge_meta_qos().await?;
            let flags_i32 = req.flags as i32;
            let accmode = flags_i32 & libc::O_ACCMODE;
            let write_opened = accmode == libc::O_WRONLY || accmode == libc::O_RDWR;
            let is_trunc = (flags_i32 & libc::O_TRUNC) != 0 && write_opened;
            if (self.cfg.read_only || self.qos.is_policy_read_only()) && (write_opened || is_trunc) {
                return Err(libc::EROFS);
            }
            self.try_reserve_open_handle()?;
            struct OpenSlotGuard<'a>(&'a DtfsFuseV2, bool);
            impl Drop for OpenSlotGuard<'_> {
                fn drop(&mut self) {
                    if !self.1 {
                        self.0.release_open_handle_slot();
                    }
                }
            }
            let mut open_slot = OpenSlotGuard(self, false);

            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let writeback = self.is_writeback_active();
            let is_direct = (flags_i32 & libc::O_DIRECT) != 0;
            let is_append = (flags_i32 & libc::O_APPEND) != 0;
            let remote_flags = if writeback && !is_direct {
                (flags_i32 & !libc::O_APPEND) as u32
            } else {
                req.flags
            };

            let remote_fh = if is_trunc {
                let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;
                let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                // P0-10 + R2-P0-3: Acquire BOTH `InflightWriteGuard` and non-destructive
                // `flush_hold` BEFORE server `Open(O_TRUNC)` RPC so background/recall flushes
                // cannot resurrect pre-truncate bytes AND `EACCES`/`EROFS` loses 0 dirty bytes!
                let _inflight_write = InflightWriteGuard::enter(self);
                let flush_hold = self.data_plane.hold_inode_flush(remote_ino).await;
                let fh = self
                    .meta
                    .async_open(remote_ino, remote_flags, writeback)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
                if let Err(e) = self.data_plane.truncate(remote_ino, 0).await {
                    drop(flush_hold);
                    close_single_with_retry(&self.meta, &self.metrics, fh).await;
                    return Err(errno_from_core(&e));
                }
                drop(flush_hold);
                self.data_plane.mark_fresh_inode(remote_ino);
                // FUSE_HANDLE_KILLPRIV_V2: clear security.capability and SUID/SGID on O_TRUNC.
                let is_sw = self.coherence_mode() == CoherenceMode::SingleWriter;
                let had_no_sec = is_sw && self.meta_cache.has_no_security_xattrs(remote_ino);
                let had_no_xattrs = is_sw && self.meta_cache.has_no_xattrs(remote_ino);
                self.kill_priv_if_needed(
                    remote_ino,
                    (req.open_flags & FUSE_OPEN_KILL_SUIDGID) != 0,
                )
                .await;
                let no_sec_after = had_no_sec
                    || (self.coherence_mode() == CoherenceMode::SingleWriter
                        && self.meta_cache.has_no_security_xattrs(remote_ino));
                self.meta_cache.clear_local_overrides(remote_ino, Some(0));
                // Expire cached attrs so truncated mtime/ctime refresh on next getattr.
                self.meta_cache.invalidate_inode(remote_ino);
                if self.coherence_mode() == CoherenceMode::SingleWriter {
                    if had_no_xattrs {
                        self.meta_cache.set_no_xattrs(remote_ino, true);
                    } else if no_sec_after {
                        self.meta_cache.set_no_security_xattrs(remote_ino, true);
                    }
                }
                fh
            } else {
                self.meta
                    .async_open(remote_ino, remote_flags, writeback)
                    .await
                    .map_err(|e| errno_from_client(&e))?
            };

            // Ensure inode is cached so open_readers / open_writers accounting is exact.
            // Close `remote_fh` on any error after `async_open` to avoid leaking server handles.
            let inode_meta = match self.meta_cache.get_inode_any(remote_ino) {
                Some(m) => m,
                None => match self.fetch_or_get_inode(remote_ino).await {
                    Ok(m) => m,
                    Err(errno) => {
                        if remote_fh != 0 {
                            close_single_with_retry(&self.meta, &self.metrics, remote_fh).await;
                        }
                        return Err(errno);
                    }
                },
            };

            let local_fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            let mut direct_io = is_direct;
            let caps = self.caps_snapshot_raw();
            let mode = self.coherence_mode();

            let mut open_flags = 0u32;
            let mut backing_id = 0i32;
            let mut passthrough_backing_id = None;
            let io_mode;

            let has_server_fh = remote_fh != 0;
            if direct_io {
                open_flags |= FOPEN_DIRECT_IO;
                // P1-11: Never enable `FOPEN_PARALLEL_DIRECT_WRITES` on `O_APPEND` handles!
                if !is_append && caps.as_ref().is_some_and(|c| c.supports_parallel_direct_writes) {
                    open_flags |= FOPEN_PARALLEL_DIRECT_WRITES;
                }
                io_mode = OpenIoMode::Direct;
                self.meta_cache.note_open_mode_with_fh(
                    remote_ino,
                    write_opened,
                    io_mode,
                    None,
                    has_server_fh,
                );
            } else if !write_opened {
                // Strictly O_RDONLY, non-O_DIRECT: Linux 6.9+ FUSE_PASSTHROUGH mutual-exclusion
                // rules (`fs/fuse/iomode.c`):
                // - Never mix cached and passthrough opens on the same inode.
                // - Share one refcounted `backing_id` across concurrent O_RDONLY opens.
                // - Only enable passthrough on read-only mounts when writeback is inactive.
                let pt_enabled = self.cfg.read_only
                    && !writeback
                    && mode == CoherenceMode::SingleWriter
                    && self.passthrough.is_enabled();

                if pt_enabled {
                    if let Some(reused_bid) = self
                        .meta_cache
                        .try_reuse_passthrough_with_fh(remote_ino, has_server_fh)
                    {
                        backing_id = reused_bid;
                        passthrough_backing_id = Some(reused_bid);
                        open_flags |= FOPEN_PASSTHROUGH | FOPEN_NOFLUSH;
                    } else if self.meta_cache.can_start_new_passthrough(remote_ino) {
                        let cached_size = inode_meta.effective_stat().size;
                        let has_dirty = self.data_plane.has_dirty_inode(remote_ino);
                        if can_use_passthrough(true, req.flags, 0, has_dirty, cached_size) {
                            // Serialize concurrent first-opens so the second open reuses `bid`.
                            let _barrier =
                                self.meta_cache.inode_barrier(remote_ino).write_owned().await;
                            if let Some(reused_bid) = self
                                .meta_cache
                                .try_reuse_passthrough_with_fh(remote_ino, has_server_fh)
                            {
                                backing_id = reused_bid;
                                passthrough_backing_id = Some(reused_bid);
                                open_flags |= FOPEN_PASSTHROUGH | FOPEN_NOFLUSH;
                            } else if self.meta_cache.can_start_new_passthrough(remote_ino)
                                && !self.data_plane.has_dirty_inode(remote_ino)
                            {
                                if let Some(cas) = self
                                    .data_plane
                                    .try_open_passthrough_cas_fd(remote_ino, cached_size)
                                    .await
                                {
                                    if self.meta_cache.can_start_new_passthrough(remote_ino)
                                        && !self.data_plane.has_dirty_inode(remote_ino)
                                    {
                                        if let Ok(bid) = self
                                            .passthrough
                                            .open_backing(local_fh, cas.file.as_raw_fd())
                                        {
                                            backing_id = bid;
                                            passthrough_backing_id = Some(bid);
                                            open_flags |= FOPEN_PASSTHROUGH | FOPEN_NOFLUSH;
                                            self.meta_cache.note_open_mode_with_fh(
                                                remote_ino,
                                                false,
                                                OpenIoMode::Passthrough,
                                                Some((local_fh, bid)),
                                                has_server_fh,
                                            );
                                        }
                                        self.sync_passthrough_metrics();
                                    }
                                }
                            }
                        }
                    }
                }

                if passthrough_backing_id.is_some() {
                    io_mode = OpenIoMode::Passthrough;
                } else if self.meta_cache.has_active_passthrough(remote_ino) {
                    // Active passthrough handles exist on this inode: use uncached direct I/O
                    // so we never violate Linux 6.9+ cached/passthrough mutual exclusion.
                    direct_io = true;
                    open_flags |= FOPEN_DIRECT_IO | FOPEN_NOFLUSH;
                    io_mode = OpenIoMode::Direct;
                    self.meta_cache.note_open_mode_with_fh(
                        remote_ino,
                        false,
                        io_mode,
                        None,
                        has_server_fh,
                    );
                } else {
                    open_flags |= FOPEN_NOFLUSH;
                    if mode == CoherenceMode::SingleWriter {
                        open_flags |= FOPEN_KEEP_CACHE;
                    }
                    io_mode = OpenIoMode::Cached;
                    self.meta_cache.note_open_mode_with_fh(
                        remote_ino,
                        false,
                        io_mode,
                        None,
                        has_server_fh,
                    );
                }
            } else if self.meta_cache.has_active_passthrough(remote_ino) {
                direct_io = true;
                open_flags |= FOPEN_DIRECT_IO;
                if !is_append && caps.as_ref().is_some_and(|c| c.supports_parallel_direct_writes) {
                    open_flags |= FOPEN_PARALLEL_DIRECT_WRITES;
                }
                io_mode = OpenIoMode::Direct;
                self.meta_cache.note_open_mode_with_fh(
                    remote_ino,
                    true,
                    io_mode,
                    None,
                    has_server_fh,
                );
            } else {
                if !is_trunc && mode == CoherenceMode::SingleWriter && writeback {
                    open_flags |= FOPEN_KEEP_CACHE;
                }
                io_mode = OpenIoMode::Cached;
                self.meta_cache.note_open_mode_with_fh(
                    remote_ino,
                    true,
                    io_mode,
                    None,
                    has_server_fh,
                );
            }

            self.insert_handle(
                local_fh,
                OpenHandle {
                    remote_ino,
                    remote_fh,
                    flags: req.flags,
                    write_opened,
                    direct_io,
                    io_mode,
                    dirty_written: Arc::new(AtomicBool::new(false)),
                },
            );
            open_slot.1 = true;
            if !write_opened {
                self.meta_cache
                    .mark_inode_touched_if_relatime(remote_ino, now_ns());
            }

            Ok(FuseOpenOut {
                fh: local_fh,
                open_flags,
                backing_id,
            })
        })
    }

    fn create(
        &self,
        ctx: RequestContext,
        req: FuseCreateIn,
        name: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<FuseCreateOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let name_key = dentry_name(&name)?;
            let name_str = name_key.as_ref();
            self.charge_meta_qos().await?;
            self.quota_tracker.check_local_quota(0, 1)?;
            self.try_reserve_open_handle()?;
            struct CreateSlotGuard<'a>(&'a DtfsFuseV2, bool);
            impl Drop for CreateSlotGuard<'_> {
                fn drop(&mut self) {
                    if !self.1 {
                        self.0.release_open_handle_slot();
                    }
                }
            }
            let mut create_slot = CreateSlotGuard(self, false);
            if self.quota_tracker.needs_sync_barrier(0, 1) {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.data_plane.flush(0, true).await;
            }
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let writeback = self.is_writeback_active();
            let flags_i32 = req.flags as i32;
            let accmode = flags_i32 & libc::O_ACCMODE;
            let write_opened = accmode == libc::O_WRONLY || accmode == libc::O_RDWR;
            let is_direct = (flags_i32 & libc::O_DIRECT) != 0;
            let is_append = (flags_i32 & libc::O_APPEND) != 0;
            let remote_flags = if writeback && !is_direct {
                (flags_i32 & !libc::O_APPEND) as u32
            } else {
                req.flags
            };
            let eff_mode = self.create_mode(req.mode, req.umask);

            let (mut stat, mut server_gen, remote_fh, created) = self
                .batch_or_single_with_gen(
                    MetaOp::CreateOpen {
                        parent: remote_parent,
                        name: name.clone(),
                        mode: eff_mode,
                        flags: remote_flags,
                        uid: ctx.uid,
                        gid: ctx.gid,
                    },
                    |item, sgen| {
                        let stat = item.stat.ok_or(libc::EPROTO)?;
                        Ok((stat, sgen, item.fh, item.created))
                    },
                    || async {
                        self.meta
                            .async_create_open_with_gen(
                                remote_parent,
                                &name,
                                eff_mode,
                                remote_flags,
                                ctx.uid,
                                ctx.gid,
                            )
                            .await
                            .map_err(|e| errno_from_client(&e))
                    },
                )
                .await?;

            // FUSE_ATOMIC_O_TRUNC: `rpc::create_open_at` strips O_TRUNC when opening an
            // existing file (`created == false`), so execute an ordered truncate barrier here.
            // P0-10 + R2-P0-3: Acquire `InflightWriteGuard` + `flush_hold` BEFORE server
            // `Truncate` RPC so pre-truncate data can neither resurrect nor be lost on RPC Err!
            if !created && (flags_i32 & libc::O_TRUNC) != 0 && write_opened {
                let child_ino = stat.ino;
                let _barrier = self.meta_cache.inode_barrier(child_ino).write_owned().await;
                let _mut_guard = self.enter_local_inode_mutation(child_ino);
                let _inflight_write = InflightWriteGuard::enter(self);
                let flush_hold = self.data_plane.hold_inode_flush(child_ino).await;
                match self
                    .meta
                    .async_truncate_with_gen(child_ino, 0, remote_fh)
                    .await
                {
                    Ok((trunc_stat, trunc_gen)) => {
                        if let Err(e) = self.data_plane.truncate(child_ino, 0).await {
                            drop(flush_hold);
                            close_single_with_retry(&self.meta, &self.metrics, remote_fh).await;
                            return Err(errno_from_core(&e));
                        }
                        drop(flush_hold);
                        stat = trunc_stat;
                        server_gen = trunc_gen;
                        self.meta_cache.clear_local_overrides(child_ino, Some(0));
                        self.data_plane.mark_fresh_inode(child_ino);
                    }
                    Err(e) => {
                        drop(flush_hold);
                        close_single_with_retry(&self.meta, &self.metrics, remote_fh).await;
                        return Err(errno_from_client(&e));
                    }
                }
                // FUSE_HANDLE_KILLPRIV_V2: clear security.capability and SUID/SGID on O_TRUNC
                // of an existing file via FUSE_CREATE.
                self.kill_security_capability_if_present(child_ino).await;
                if (req.open_flags & FUSE_OPEN_KILL_SUIDGID) != 0 {
                    let clear_mask = kill_suidgid_mask(stat.mode);
                    if clear_mask != 0 {
                        let new_mode = stat.mode & !clear_mask;
                        if let Ok((st, sg)) = self
                            .meta
                            .async_setattr_with_gen(child_ino, 0, 1, new_mode, 0, 0, 0, 0, 0)
                            .await
                        {
                            stat = st;
                            server_gen = sg;
                        }
                    }
                }
            }

            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            let dtype = mode_to_dtype(meta.stat.effective_mode()) as u8;
            if created {
                self.note_local_inode_mutation(remote_parent);
                if meta.stat.xattr_hint == dtfs_client::XATTR_HINT_PRESENT {
                    self.meta_cache.set_no_xattrs(child_ino, false);
                    self.meta_cache.set_has_posix_acl(child_ino, true);
                } else {
                    self.meta_cache.set_no_xattrs(child_ino, true);
                }
                self.meta_cache.set_locally_created(child_ino, true);
                self.data_plane.mark_fresh_inode(child_ino);
                self.meta_cache
                    .note_local_dir_mutation(remote_parent, 0, now_ns());
            }
            self.put_child_update_snapshot_cached(
                remote_parent,
                name_str.to_owned(),
                child_ino,
                dtype,
            );

            let local_fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            let mut direct_io = is_direct;
            if !direct_io && self.meta_cache.has_active_passthrough(child_ino) {
                direct_io = true;
            }
            let io_mode = if direct_io {
                OpenIoMode::Direct
            } else {
                OpenIoMode::Cached
            };
            self.meta_cache.note_open_mode_with_fh(
                child_ino,
                write_opened,
                io_mode,
                None,
                remote_fh != 0,
            );

            let caps = self.caps_snapshot_raw();
            let mut open_flags = 0u32;
            if direct_io {
                open_flags |= FOPEN_DIRECT_IO;
                if !is_append && caps.as_ref().is_some_and(|c| c.supports_parallel_direct_writes) {
                    open_flags |= FOPEN_PARALLEL_DIRECT_WRITES;
                }
            } else if self.coherence_mode() == CoherenceMode::SingleWriter && writeback {
                open_flags |= FOPEN_KEEP_CACHE;
            }

            self.insert_handle(
                local_fh,
                OpenHandle {
                    remote_ino: child_ino,
                    remote_fh,
                    flags: req.flags,
                    write_opened,
                    direct_io,
                    io_mode,
                    dirty_written: Arc::new(AtomicBool::new(false)),
                },
            );
            create_slot.1 = true;
            if created {
                self.quota_tracker.note_local_inodes_delta(1);
            }

            Ok(FuseCreateOut {
                entry: self.make_entry_out(&meta),
                open: FuseOpenOut {
                    fh: local_fh,
                    open_flags,
                    backing_id: 0,
                },
            })
        })
    }

    fn tmpfile(
        &self,
        ctx: RequestContext,
        req: FuseCreateIn,
    ) -> BoxFuture<'_, std::result::Result<FuseCreateOut, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            self.charge_meta_qos().await?;
            self.quota_tracker.check_local_quota(0, 1)?;
            self.check_tmpfile_cap()?;
            self.try_reserve_open_handle()?;
            struct TmpSlotGuard<'a>(&'a DtfsFuseV2, bool);
            impl Drop for TmpSlotGuard<'_> {
                fn drop(&mut self) {
                    if !self.1 {
                        self.0.release_open_handle_slot();
                    }
                }
            }
            let mut tmp_slot = TmpSlotGuard(self, false);
            if self.quota_tracker.needs_sync_barrier(0, 1) {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.data_plane.flush(0, true).await;
            }
            let remote_parent = self.to_remote_ino(ctx.nodeid);
            let (stat, server_gen, remote_fh) = self
                .meta
                .async_tmpfile_as_with_gen(remote_parent, req.mode, req.umask, ctx.uid, ctx.gid)
                .await
                .map_err(|e| errno_from_client(&e))?;

            let meta = self.record_server_stat_with_gen_and_lookup(stat, server_gen, true, 1);
            let child_ino = meta.stat.ino;
            self.note_local_inode_mutation(child_ino);
            if meta.stat.xattr_hint == dtfs_client::XATTR_HINT_PRESENT {
                self.meta_cache.set_no_xattrs(child_ino, false);
                self.meta_cache.set_has_posix_acl(child_ino, true);
            } else {
                self.meta_cache.set_no_xattrs(child_ino, true);
            }
            self.meta_cache.set_locally_created(child_ino, true);
            self.data_plane.mark_fresh_inode(child_ino);
            let flags_i32 = req.flags as i32;
            let direct_io = (flags_i32 & libc::O_DIRECT) != 0;
            let is_append = (flags_i32 & libc::O_APPEND) != 0;
            let io_mode = if direct_io {
                OpenIoMode::Direct
            } else {
                OpenIoMode::Cached
            };
            self.meta_cache.note_open_mode_with_fh(
                child_ino,
                true,
                io_mode,
                None,
                remote_fh != 0,
            );
            self.insert_unlinked_tmpfile(child_ino);

            let local_fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            let caps = self.caps_snapshot_raw();
            let mut open_flags = 0u32;
            if direct_io {
                open_flags |= FOPEN_DIRECT_IO;
                if !is_append && caps.as_ref().is_some_and(|c| c.supports_parallel_direct_writes) {
                    open_flags |= FOPEN_PARALLEL_DIRECT_WRITES;
                }
            } else if self.is_writeback_active() {
                open_flags |= FOPEN_KEEP_CACHE;
            }

            self.insert_handle(
                local_fh,
                OpenHandle {
                    remote_ino: child_ino,
                    remote_fh,
                    flags: req.flags,
                    write_opened: true,
                    direct_io,
                    io_mode,
                    dirty_written: Arc::new(AtomicBool::new(false)),
                },
            );
            tmp_slot.1 = true;
            self.quota_tracker.note_local_inodes_delta(1);

            Ok(FuseCreateOut {
                entry: self.make_entry_out(&meta),
                open: FuseOpenOut {
                    fh: local_fh,
                    open_flags,
                    backing_id: 0,
                },
            })
        })
    }

    fn read(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, std::result::Result<ReadReply, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            if req.size == 0 {
                return Ok(ReadReply::Bytes(Vec::new()));
            }
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            self.meta_cache
                .mark_inode_touched_if_relatime(remote_ino, now_ns());
            // P1-11: serialize reads against exclusive truncates, fallocates,
            // O_DIRECT|O_APPEND writes, unlinks, and releases on this inode.
            let _barrier = self.meta_cache.inode_barrier(remote_ino).read_owned().await;
            let handle = self.get_handle(req.fh);
            let direct_io = handle.as_ref().is_some_and(|h| h.direct_io);
            let mode = self.coherence_mode();

            // O_DIRECT and SharedCoherent force generation-verified ReadPlan refresh
            // (`Some(u64::MAX)`) while preserving content-addressed RAM + NVMe CAS hits.
            let min_generation = if direct_io || mode == CoherenceMode::SharedCoherent {
                Some(u64::MAX)
            } else {
                None
            };

            let is_dirty = self.data_plane.has_dirty_inode(remote_ino);
            // Wave 4 Tier-1 RAM fast path: for clean reads in Embedded mode, check
            // `try_read_from_ram_sync_verified` FIRST (microseconds, zero `get_read_plan_batch`,
            // zero NVMe `open`/`fstat`/`splice` setup, zero BOS GET!).
            if !is_dirty {
                if let Some(eng) = self.data_plane.embedded_engine() {
                    if let Some(bytes) = eng.try_read_from_ram_sync_verified(
                        remote_ino,
                        req.offset,
                        req.size as usize,
                        min_generation,
                    ) {
                        return Ok(ReadReply::Bytes(bytes));
                    }
                }
            }

            let caps = self.caps_snapshot_raw();
            let splice_ok = caps.as_ref().is_some_and(|c| c.splice_write)
                && !direct_io
                && mode == CoherenceMode::SingleWriter
                && req.size >= SPLICE_MIN_READ_BYTES
                && !is_dirty;

            if splice_ok {
                if let Some(meta) = self.meta_cache.get_inode_any(remote_ino) {
                    let cached_size = meta.effective_compact_stat().size;
                    if cached_size > 0
                        && cached_size <= CHUNK as u64
                        && req.offset < cached_size
                    {
                        if let Some(cas) = self
                            .data_plane
                            .try_open_passthrough_cas_fd(remote_ino, cached_size)
                            .await
                        {
                            if req.offset < cas.size {
                                let read_len =
                                    (req.size as usize).min((cas.size - req.offset) as usize);
                                if read_len > 0
                                    && req.offset.saturating_add(read_len as u64) <= cas.size
                                {
                                    return Ok(ReadReply::SpliceFd {
                                        fd: cas.file.into(),
                                        offset: req.offset,
                                        len: read_len,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            let data = self
                .data_plane
                .read(remote_ino, req.offset, req.size as usize, min_generation)
                .await
                .map_err(|e| errno_from_core(&e))?;
            Ok(ReadReply::Bytes(data))
        })
    }

    fn write(
        &self,
        ctx: RequestContext,
        req: FuseWriteIn,
        data: Bytes,
    ) -> BoxFuture<'_, std::result::Result<u32, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            self.quota_tracker.check_local_quota(data.len() as u64, 0)?;
            let quota_sync_barrier = self.quota_tracker.needs_sync_barrier(data.len() as u64, 0);
            if quota_sync_barrier {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            let _inflight_write = InflightWriteGuard::enter(self);
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let handle = self.get_handle(req.fh);
            // Honor dynamic per-request `req.flags` (e.g. `fcntl(F_SETFL, O_APPEND|O_SYNC|O_DSYNC|O_DIRECT)`)
            // falling back to open-time `handle.flags` only when `req.flags == 0`.
            let effective_flags = if req.flags != 0 {
                req.flags as i32
            } else {
                handle.as_ref().map_or(0, |h| h.flags) as i32
            };
            let direct_io = handle.as_ref().is_some_and(|h| h.direct_io)
                || (effective_flags & libc::O_DIRECT) != 0;
            let writeback = self.is_writeback_active();

            // P1-11: serialize O_APPEND writes under `write_owned()` whenever writeback
            // is disabled OR `O_DIRECT` bypasses the kernel page cache.
            let is_append_serialized =
                (!writeback || direct_io) && (effective_flags & libc::O_APPEND) != 0;
            let (_write_shared_guard, _append_write_guard) = if is_append_serialized {
                (
                    None,
                    Some(self.meta_cache.inode_barrier(remote_ino).write_owned().await),
                )
            } else {
                (
                    Some(self.meta_cache.inode_barrier(remote_ino).read_owned().await),
                    None,
                )
            };
            let offset = if is_append_serialized {
                let meta = if self.coherence_mode() == CoherenceMode::SharedCoherent {
                    let rpc_start_seq = self.local_mutation_seq.load(Ordering::Acquire);
                    let rpc_start_epoch = self.meta_cache.resync_epoch();
                    let (stat, server_gen) = self
                        .meta
                        .async_stat_with_gen(remote_ino, false)
                        .await
                        .map_err(|e| errno_from_client(&e))?;
                    self.record_server_stat_with_rpc_seq_and_gen(
                        stat,
                        server_gen,
                        false,
                        0,
                        Some(rpc_start_seq),
                        Some(rpc_start_epoch),
                    )
                } else {
                    self.fetch_or_get_inode(remote_ino).await?
                };
                meta.effective_stat().size
            } else {
                req.offset
            };

            // FUSE_HANDLE_KILLPRIV_V2: clear security.capability (0-RPC fast path when absent)
            // and strip SUID/SGID when FUSE_WRITE_KILL_SUIDGID is set on non-empty writes.
            if !data.is_empty() {
                self.kill_priv_if_needed(
                    remote_ino,
                    (req.write_flags & FUSE_WRITE_KILL_SUIDGID) != 0,
                )
                .await;
            }

            let now = now_ns();
            let written = self
                .data_plane
                .write(
                    remote_ino,
                    offset,
                    &data,
                    DirectMtimeMode::Set,
                    now,
                    self.mount_id,
                )
                .await
                .map_err(|e| errno_from_core(&e))?;

            if let Some(h) = &handle {
                h.dirty_written.store(true, Ordering::Release);
            }
            self.meta_cache
                .note_local_write(remote_ino, offset.saturating_add(written as u64), now);
            self.quota_tracker.note_local_bytes_delta(written as i64);
            self.note_local_inode_mutation(remote_ino);

            // Sync immediately for O_DIRECT / O_SYNC / O_DSYNC, low-quota headroom barrier
            // (<= 16 MiB / <= 64 files for exact synchronous EDQUOT/ENOSPC parity with dtfs.ko),
            // and SharedCoherent O_APPEND.
            let sync_write = direct_io
                || quota_sync_barrier
                || (effective_flags & (libc::O_SYNC | libc::O_DSYNC)) != 0
                || (is_append_serialized && self.coherence_mode() == CoherenceMode::SharedCoherent);
            if sync_write {
                let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                self.data_plane
                    .flush(remote_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }

            if is_append_serialized && offset != req.offset {
                self.notify_inval_inode_async(ctx.nodeid, 0, 0);
            }

            Ok(written as u32)
        })
    }

    fn flush(
        &self,
        ctx: RequestContext,
        req: FuseFlushIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let must_flush = self.coherence_mode() == CoherenceMode::SharedCoherent
                || !self.is_writeback_active();
            if must_flush {
                // Serialize behind any bounce-copied in-flight FUSE_WRITE on another
                // cloned queue before checking dirty state and running the flush barrier.
                let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;
                let dirty = self
                    .get_handle(req.fh)
                    .is_some_and(|h| h.dirty_written.load(Ordering::Acquire))
                    || self.data_plane.has_dirty_inode(remote_ino);
                if dirty {
                    let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                    self.data_plane
                        .flush(remote_ino, true)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                }
            }
            Ok(())
        })
    }

    fn release(
        &self,
        _ctx: RequestContext,
        req: FuseReleaseIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            let Some(h) = self.remove_handle(req.fh) else {
                return Ok(());
            };
            // Serialize release teardown behind any in-flight `write`/`truncate`/`open` on this inode.
            let _barrier = self.meta_cache.inode_barrier(h.remote_ino).write_owned().await;

            let (open_readers, open_writers, meta_discard, close_pt_owner) = self
                .meta_cache
                .note_release_mode_with_fh(
                    h.remote_ino,
                    h.write_opened,
                    h.io_mode,
                    h.remote_fh != 0,
                );
            if let Some(owner_fh) = close_pt_owner {
                if self.passthrough.close_backing(owner_fh).is_some() {
                    self.sync_passthrough_metrics();
                }
            }

            let total_open = open_readers + open_writers;
            let pin_fh = if total_open == 0 {
                self.take_pinned_remote_fh(h.remote_ino)
            } else {
                None
            };
            let was_dirty = h.dirty_written.load(Ordering::Acquire)
                || self.data_plane.has_dirty_inode(h.remote_ino);

            // Do not gate on `is_tmpfile`: a tmpfile reopened via `/proc/self/fd/N` may close
            // after the original tmpfile handle, and must still clean up `unlinked_tmpfiles`!
            let discard_tmpfile = total_open == 0 && self.remove_unlinked_tmpfile(h.remote_ino);

            if discard_tmpfile || meta_discard {
                let _mut_guard = self.enter_local_inode_mutation(h.remote_ino);
                let _ = self.data_plane.discard(h.remote_ino).await;
            } else if was_dirty
                && (self.coherence_mode() == CoherenceMode::SharedCoherent
                    || !self.is_writeback_active())
            {
                let _mut_guard = self.enter_local_inode_mutation(h.remote_ino);
                let _ = self.data_plane.flush(h.remote_ino, true).await;
            }

            // Batch server handle closes through `meta_batcher` (`MetaOp::Close`) AFTER
            // data flush completes, avoiding 1-by-1 `async_close` storms in `SharedCoherent`.
            if h.remote_fh != 0 {
                self.close_batched_with_retry(h.remote_fh).await;
            }
            if let Some(pfh) = pin_fh {
                self.close_batched_with_retry(pfh).await;
            }
            if total_open == 0 && self.positive_lease.get().is_some() {
                self.finish_lookup_release(h.remote_ino, None);
            }
            Ok(())
        })
    }

    fn fsync(
        &self,
        ctx: RequestContext,
        req: FuseFsyncIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;
            {
                let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                self.data_plane
                    .flush(remote_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }
            if !self.cfg.fsync_memory {
                let remote_fh = self.lookup_remote_fh(req.fh);
                let data_only = (req.fsync_flags & FUSE_FSYNC_FDATASYNC) != 0;
                self.meta
                    .async_fsync(remote_ino, remote_fh, data_only)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
            }
            Ok(())
        })
    }

    fn syncfs(&self, _ctx: RequestContext) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            self.close_batcher.drain().await;
            self.data_plane
                .flush(0, true)
                .await
                .map_err(|e| errno_from_core(&e))?;
            if !self.cfg.fsync_memory {
                self.meta
                    .async_fsync(self.remote_root_ino, 0, false)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
            }
            Ok(())
        })
    }

    fn opendir(
        &self,
        ctx: RequestContext,
        _req: FuseOpenIn,
    ) -> BoxFuture<'_, std::result::Result<FuseOpenOut, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            self.charge_meta_qos().await?;
            self.open_directory(ctx.nodeid)
        })
    }

    fn readdir(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, std::result::Result<Vec<u8>, i32>> {
        Box::pin(async move { self.do_readdir(ctx, req, false).await })
    }

    fn readdirplus(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> BoxFuture<'_, std::result::Result<Vec<u8>, i32>> {
        Box::pin(async move { self.do_readdir(ctx, req, true).await })
    }

    fn releasedir(
        &self,
        _ctx: RequestContext,
        req: FuseReleaseIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            let _ = self.remove_dir_handle(req.fh);
            Ok(())
        })
    }

    fn fsyncdir(
        &self,
        ctx: RequestContext,
        req: FuseFsyncIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            if !self.cfg.fsync_memory {
                let remote_ino = self.to_remote_ino(ctx.nodeid);
                let data_only = (req.fsync_flags & FUSE_FSYNC_FDATASYNC) != 0;
                self.meta
                    .async_fsync(remote_ino, 0, data_only)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
            }
            Ok(())
        })
    }

    fn statfs(&self, _ctx: RequestContext) -> BoxFuture<'_, std::result::Result<FuseKstatfs, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            self.charge_meta_qos().await?;
            let target_ino = match self.cfg.statfs_usage {
                StatfsUsageMode::MountRoot => self.remote_root_ino,
                StatfsUsageMode::Global => 1,
            };
            let rep = self
                .meta
                .async_statfs_for_ino(target_ino)
                .await
                .map_err(|e| errno_from_client(&e))?;
            let bsize = rep.bsize.max(4096);
            Ok(FuseKstatfs {
                blocks: rep.blocks,
                bfree: rep.bfree,
                bavail: rep.bavail,
                files: rep.files,
                ffree: rep.ffree,
                bsize,
                namelen: rep.namelen.max(255),
                frsize: bsize,
                padding: 0,
                spare: [0; 6],
            })
        })
    }

    fn access(
        &self,
        ctx: RequestContext,
        req: FuseAccessIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let mask = req.mask as i32;
            let allowed_mask = libc::R_OK | libc::W_OK | libc::X_OK;
            if (mask & !allowed_mask) != 0 {
                return Err(libc::EINVAL);
            }
            if (mask & libc::W_OK) != 0 && self.cfg.read_only {
                return Err(libc::EROFS);
            }
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let meta = self.fetch_or_get_inode(remote_ino).await?;
            let stat = meta.effective_stat();
            posix_access_check(ctx.uid, ctx.gid, &stat, mask)?;
            self.meta
                .async_access(remote_ino, mask)
                .await
                .map_err(|e| errno_from_client(&e))
        })
    }

    fn fallocate(
        &self,
        ctx: RequestContext,
        req: FuseFallocateIn,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let mode = req.mode as i32;
            let allowed =
                libc::FALLOC_FL_KEEP_SIZE | libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE;
            if (mode & !allowed) != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            if req.length == 0 {
                return Err(libc::EINVAL);
            }
            let Some(end) = req.offset.checked_add(req.length) else {
                return Err(libc::EFBIG);
            };
            if (mode & libc::FALLOC_FL_PUNCH_HOLE) != 0 && (mode & libc::FALLOC_FL_ZERO_RANGE) != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            if (mode & libc::FALLOC_FL_PUNCH_HOLE) != 0 && (mode & libc::FALLOC_FL_KEEP_SIZE) == 0 {
                return Err(libc::EINVAL);
            }
            // `fallocate(fd, FALLOC_FL_KEEP_SIZE, off, len)` preallocates blocks without
            // changing `st_size`; on sparse object-backed DTFS this is a valid no-op.
            if mode == libc::FALLOC_FL_KEEP_SIZE {
                return Ok(());
            }
            if mode != 0 && (mode & (libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_ZERO_RANGE)) == 0
            {
                return Err(libc::EOPNOTSUPP);
            }

            let remote_ino = self.to_remote_ino(ctx.nodeid);
            // P0-13: keep `InflightWriteGuard` active so `recall_to_shared` drains
            // sub-chunk zeroing writes and flushes before acknowledging recall.
            let _inflight_write = InflightWriteGuard::enter(self);
            let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;
            {
                let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                self.data_plane
                    .flush(remote_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }
            let remote_fh = self.lookup_remote_fh(req.fh);
            let stat = self
                .meta
                .async_stat(remote_ino, false)
                .await
                .map_err(|e| errno_from_client(&e))?;
            let size = stat.size;
            let grow_bytes = if (mode & libc::FALLOC_FL_KEEP_SIZE) == 0 && end > size {
                end - size
            } else {
                0
            };
            if grow_bytes > 0 {
                self.quota_tracker.check_local_quota(grow_bytes, 0)?;
            }

            // Standard `fallocate(fd, 0, off, len)`: extend file size if `offset + len > size`,
            // otherwise succeed as a no-op.
            if mode == 0 {
                if end > size {
                    let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                    let (st, server_gen) = self
                        .meta
                        .async_setattr_with_gen(remote_ino, remote_fh, 8, 0, 0, 0, end, 0, 0)
                        .await
                        .map_err(|e| errno_from_client(&e))?;
                    let extended = st.size.saturating_sub(size);
                    if extended > 0 {
                        self.quota_tracker
                            .note_local_bytes_delta(extended.min(i64::MAX as u64) as i64);
                    }
                    self.meta_cache
                        .clear_local_overrides(remote_ino, Some(st.size));
                    self.data_plane.invalidate(remote_ino);
                    self.record_server_stat_with_gen(st, server_gen, true);
                    self.notify_inval_inode_async(ctx.nodeid, 0, 0);
                }
                return Ok(());
            }

            let _mut_guard = self.enter_local_inode_mutation(remote_ino);
            let stop = end.min(size);
            let chunk_u64 = CHUNK as u64;
            let now = now_ns();
            let mut client_zeroed = false;

            // Execute sub-chunk zeroing strictly on the Direct-BOS client side so `dtfs-server`
            // NEVER reads or stores chunk payloads in `metadata_only` mode; delegate only
            // full 1 MiB chunk hole removals (`low == 0 && high == CHUNK`) as pure metadata!
            let mut cursor = req.offset;
            while cursor < stop {
                let cidx = cursor / chunk_u64;
                let cstart = cidx * chunk_u64;
                let cend = cstart + chunk_u64;
                let seg_end = stop.min(cend);
                let low = (cursor - cstart) as usize;
                let high = (seg_end - cstart) as usize;
                if low == 0 && high == CHUNK {
                    // Coalesce contiguous full 1 MiB chunks into one pure-metadata PUNCH_HOLE RPC.
                    let full_end = (stop / chunk_u64) * chunk_u64;
                    let full_len = full_end - cursor;
                    self.meta
                        .async_fallocate(
                            remote_ino,
                            remote_fh,
                            cursor,
                            full_len,
                            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        )
                        .await
                        .map_err(|e| errno_from_client(&e))?;
                    cursor = full_end;
                } else {
                    // Publish the zeroed bytes and any freed pages together.
                    // A delayed second metadata RPC could hide a newer write.
                    let allocation = if mode & libc::FALLOC_FL_PUNCH_HOLE == 0 {
                        DirectMtimeMode::Set
                    } else if seg_end == size && size % 4096 != 0 && end / 4096 > size / 4096 {
                        DirectMtimeMode::PunchTail
                    } else {
                        DirectMtimeMode::Punch
                    };
                    let zeros = vec![0u8; high - low];
                    self.data_plane
                        .write(
                            remote_ino,
                            cursor,
                            &zeros,
                            allocation,
                            now,
                            self.mount_id,
                        )
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                    client_zeroed = true;
                    cursor = seg_end;
                }
            }
            if client_zeroed {
                self.data_plane
                    .flush(remote_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }
            if (mode & libc::FALLOC_FL_KEEP_SIZE) == 0 && end > size {
                let (st, server_gen) = self
                    .meta
                    .async_setattr_with_gen(remote_ino, remote_fh, 8, 0, 0, 0, end, 0, 0)
                    .await
                    .map_err(|e| errno_from_client(&e))?;
                let extended = st.size.saturating_sub(size);
                if extended > 0 {
                    self.quota_tracker
                        .note_local_bytes_delta(extended.min(i64::MAX as u64) as i64);
                }
                self.record_server_stat_with_gen(st, server_gen, true);
            }
            self.data_plane.invalidate(remote_ino);
            self.meta_cache.clear_local_overrides(remote_ino, None);
            self.meta_cache.invalidate_inode(remote_ino);
            self.notify_inval_inode_async(ctx.nodeid, 0, 0);
            Ok(())
        })
    }

    fn lseek(
        &self,
        ctx: RequestContext,
        req: FuseLseekIn,
    ) -> BoxFuture<'_, std::result::Result<u64, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            if self.data_plane.has_dirty_inode(remote_ino) {
                let _barrier = self.meta_cache.inode_barrier(remote_ino).write_owned().await;
                let _mut_guard = self.enter_local_inode_mutation(remote_ino);
                self.data_plane
                    .flush(remote_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }
            // On O_WRONLY handles without writeback, pass remote_fh = 0 so older servers
            // enforcing read-mode handle checks do not spuriously fail lseek with EBADF.
            let remote_fh = match self.get_handle(req.fh) {
                Some(h)
                    if !self.is_writeback_active()
                        && (h.flags as i32 & libc::O_ACCMODE) == libc::O_WRONLY =>
                {
                    0
                }
                Some(h) => h.remote_fh,
                None => 0,
            };
            self.meta
                .async_lseek(remote_ino, remote_fh, req.offset, req.whence as i32)
                .await
                .map_err(|e| errno_from_client(&e))
        })
    }

    fn copy_file_range(
        &self,
        ctx: RequestContext,
        req: FuseCopyFileRangeIn,
    ) -> BoxFuture<'_, std::result::Result<u64, i32>> {
        Box::pin(async move {
            self.check_writable()?;
            if req.len == 0 {
                return Ok(0);
            }
            // P0-13: keep `InflightWriteGuard` active across `copy_file_range` so
            // `recall_to_shared` waits for streaming writes + SharedCoherent flush.
            let _inflight_write = InflightWriteGuard::enter(self);
            let src_ino = self.to_remote_ino(ctx.nodeid);
            let dst_ino = self.to_remote_ino(req.nodeid_out);

            // Acquire per-inode barriers in canonical ascending order (deadlock-free).
            let (_b1, _b2) = if src_ino == dst_ino {
                let b = self.meta_cache.inode_barrier(src_ino).write_owned().await;
                (b, None)
            } else {
                let lo = src_ino.min(dst_ino);
                let hi = src_ino.max(dst_ino);
                let b1 = self.meta_cache.inode_barrier(lo).write_owned().await;
                let b2 = self.meta_cache.inode_barrier(hi).write_owned().await;
                (b1, Some(b2))
            };

            let src_meta = self.fetch_or_get_inode(src_ino).await?;
            let dst_meta = if dst_ino == src_ino {
                src_meta.clone()
            } else {
                self.fetch_or_get_inode(dst_ino).await?
            };
            let src_size = src_meta.effective_stat().size;
            let dst_size = dst_meta.effective_stat().size;

            if req.off_in >= src_size {
                return Ok(0);
            }

            let to_copy = clamped_copy_len(req.len, src_size, req.off_in);
            if to_copy == 0 {
                return Ok(0);
            }

            // Reject overlapping same-file ranges using the clamped copy length
            // (`req.len.min(src_size - req.off_in)`) per Linux copy_file_range(2) semantics.
            if src_ino == dst_ino && copy_ranges_overlap(req.off_in, req.off_out, to_copy) {
                return Err(libc::EINVAL);
            }

            let copy_grow_bytes = req.off_out.saturating_add(to_copy).saturating_sub(dst_size);
            if copy_grow_bytes > 0 {
                self.quota_tracker.check_local_quota(copy_grow_bytes, 0)?;
            }
            let quota_sync_barrier =
                copy_grow_bytes > 0 && self.quota_tracker.needs_sync_barrier(copy_grow_bytes, 0);
            if quota_sync_barrier {
                self.metrics
                    .edquot_sync_barriers_total
                    .fetch_add(1, Ordering::Relaxed);
            }

            // First-class O(1) COW reflink fast path strictly for empty, clean destination
            // files (`dst_size == 0 && !has_dirty_inode(dst_ino)`), falling back cleanly
            // to streaming copy if the server returns `EBUSY`.
            let full_file_cow = src_ino != dst_ino
                && req.off_in == 0
                && req.off_out == 0
                && src_size > 0
                && req.len >= src_size
                && dst_size == 0
                && !self.data_plane.has_dirty_inode(dst_ino);

            if full_file_cow {
                {
                    let _src_mut_guard = self.enter_local_inode_mutation(src_ino);
                    self.data_plane
                        .flush(src_ino, true)
                        .await
                        .map_err(|e| errno_from_core(&e))?;
                }
                let src_remote_fh = self.lookup_remote_fh(req.fh_in);
                let dst_remote_fh = self.lookup_remote_fh(req.fh_out);
                let _dst_mut_guard = self.enter_local_inode_mutation(dst_ino);
                match self
                    .meta
                    .async_clone_file_with_gen(src_ino, src_remote_fh, dst_ino, dst_remote_fh)
                    .await
                {
                    Ok((new_stat, server_gen)) => {
                        let copied_bytes = new_stat.size;
                        let extended = copied_bytes.saturating_sub(dst_size);
                        if extended > 0 {
                            self.quota_tracker
                                .note_local_bytes_delta(extended.min(i64::MAX as u64) as i64);
                        }
                        self.data_plane.invalidate(dst_ino);
                        self.meta_cache
                            .clear_local_overrides(dst_ino, Some(copied_bytes));
                        self.record_server_stat_with_gen(new_stat, server_gen, true);
                        self.notify_inval_inode_async(req.nodeid_out, 0, 0);
                        return Ok(copied_bytes);
                    }
                    Err(e) if e.code == libc::EBUSY => {
                        // Fall through cleanly to streaming Direct-BOS copy loop below.
                    }
                    Err(e) => return Err(errno_from_client(&e)),
                }
            }

            // Sub-file / fallback range copy strictly via Direct-BOS (0 bytes through dtfs-server!).
            let dst_handle = self.get_handle(req.fh_out);
            let min_generation = if self.coherence_mode() == CoherenceMode::SharedCoherent {
                Some(u64::MAX)
            } else {
                None
            };
            let mut copied = 0u64;
            let mut cur_dst_size = dst_size;
            while copied < to_copy {
                let step = (to_copy - copied).min(CHUNK as u64) as usize;
                let buf = self
                    .data_plane
                    .read(src_ino, req.off_in + copied, step, min_generation)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
                if buf.is_empty() {
                    break;
                }
                let now = now_ns();
                let written = self
                    .data_plane
                    .write(
                        dst_ino,
                        req.off_out + copied,
                        &buf,
                        DirectMtimeMode::Set,
                        now,
                        self.mount_id,
                    )
                    .await
                    .map_err(|e| errno_from_core(&e))?;
                copied += written as u64;
                let new_end = req.off_out.saturating_add(copied);
                if new_end > cur_dst_size {
                    self.quota_tracker.note_local_bytes_delta(
                        (new_end - cur_dst_size).min(i64::MAX as u64) as i64,
                    );
                    cur_dst_size = new_end;
                }
                if let Some(h) = &dst_handle {
                    h.dirty_written.store(true, Ordering::Release);
                }
                self.meta_cache
                    .note_local_write(dst_ino, req.off_out + copied, now);
                self.note_local_inode_mutation(dst_ino);
                if written < buf.len() {
                    break;
                }
            }

            if copied > 0
                && (quota_sync_barrier
                    || self.coherence_mode() == CoherenceMode::SharedCoherent
                    || !self.is_writeback_active())
            {
                let _mut_guard = self.enter_local_inode_mutation(dst_ino);
                self.data_plane
                    .flush(dst_ino, true)
                    .await
                    .map_err(|e| errno_from_core(&e))?;
            }
            Ok(copied)
        })
    }

    fn ioctl(
        &self,
        _ctx: RequestContext,
        req: FuseIoctlIn,
        _in_data: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<IoctlReply, i32>> {
        Box::pin(async move {
            let cmd = req.cmd as libc::Ioctl;
            if cmd == FICLONE || cmd == FICLONERANGE {
                // Linux userspace `cp --reflink=auto` retries `copy_file_range(2)` on
                // `EOPNOTSUPP`, which routes into our O(1) COW `CloneFile` fast path.
                return Err(libc::EOPNOTSUPP);
            }
            Err(libc::ENOTTY)
        })
    }

    fn getxattr(
        &self,
        ctx: RequestContext,
        name: Vec<u8>,
        size: u32,
    ) -> BoxFuture<'_, std::result::Result<XattrReply, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let name_str = std::str::from_utf8(&name).map_err(|_| libc::EILSEQ)?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
            let shared_xattr_fast = !is_single_writer && self.is_coherence_stream_connected();

            // Fast negative/positive cache for kernel hot-path capability & ACL probes:
            // - In `SingleWriter` mode: trusted across full metadata TTL.
            // - In `SharedCoherent` mode: trusted ONLY when `coherence_stream_connected == 1`
            //   AND the `InodeMeta` is fresh within `effective_ttl()` (<= 200ms) or locally
            //   created & uninvalidated (any remote `InodeAttrChanged` clears both flags).
            if is_single_writer {
                if name_str != DIGEST_XATTR
                    && !name_str.starts_with("dtfs.")
                    && self.meta_cache.has_no_xattrs(remote_ino)
                {
                    self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Err(libc::ENODATA);
                }
                if name.starts_with(b"security.")
                    && self.meta_cache.has_no_security_xattrs(remote_ino)
                {
                    self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Err(libc::ENODATA);
                }
                if is_fast_negative_xattr(name_str) {
                    if let Some(cached) = self.meta_cache.get_xattr(remote_ino, name_str) {
                        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return match cached {
                            Some(val) => format_xattr_reply(val, size),
                            None => Err(libc::ENODATA),
                        };
                    }
                }
            } else if shared_xattr_fast {
                let ttl = self.effective_ttl();
                if name_str != DIGEST_XATTR
                    && !name_str.starts_with("dtfs.")
                    && self.meta_cache.has_fresh_or_created_no_xattrs(remote_ino, ttl)
                {
                    self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Err(libc::ENODATA);
                }
                if name.starts_with(b"security.")
                    && self
                        .meta_cache
                        .has_fresh_or_created_no_security_xattrs(remote_ino, ttl)
                {
                    self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                    return Err(libc::ENODATA);
                }
                if is_fast_negative_xattr(name_str) {
                    if let Some(cached) = self
                        .meta_cache
                        .get_xattr_if_fresh_or_created(remote_ino, name_str, ttl)
                    {
                        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                        return match cached {
                            Some(val) => format_xattr_reply(val, size),
                            None => Err(libc::ENODATA),
                        };
                    }
                }
            }

            // Zero-server-BOS `user.sha256` digest computation.
            if name_str == DIGEST_XATTR {
                let meta = self.fetch_or_get_inode(remote_ino).await?;
                let eff = meta.effective_stat();
                if eff.kind != "file" {
                    return Err(libc::ENODATA);
                }
                let is_dirty = self.data_plane.has_dirty_inode(remote_ino);
                if !is_dirty {
                    if let Some(Some(cached_val)) = self.meta_cache.get_xattr(remote_ino, DIGEST_XATTR) {
                        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                        self.metrics
                            .xattr_sha256_zero_bos_hits
                            .fetch_add(1, Ordering::Relaxed);
                        return format_xattr_reply(cached_val, size);
                    }
                    match self.meta.async_getxattr(remote_ino, &name).await {
                        Ok(val) => {
                            let val = normalize_sha256_xattr(val);
                            self.meta_cache.put_xattr(
                                remote_ino,
                                DIGEST_XATTR.to_owned(),
                                Some(val.clone()),
                                meta.generation,
                            );
                            self.metrics
                                .xattr_sha256_zero_bos_hits
                                .fetch_add(1, Ordering::Relaxed);
                            return format_xattr_reply(val, size);
                        }
                        Err(e) if e.code == libc::ENODATA => {}
                        Err(e) => return Err(errno_from_client(&e)),
                    }
                }

                let bos_gets_before = self
                    .data_plane
                    .embedded_engine()
                    .map(|eng| eng.metrics().bos_get_requests_total.load(Ordering::Relaxed));

                let digest_opt = self
                    .data_plane
                    .compute_file_sha256(remote_ino, eff.size)
                    .await
                    .map_err(|e| errno_from_core(&e))?;

                let Some(hex_digest) = digest_opt else {
                    return Err(libc::ENODATA);
                };

                let bos_gets_after = self
                    .data_plane
                    .embedded_engine()
                    .map(|eng| eng.metrics().bos_get_requests_total.load(Ordering::Relaxed));

                let zero_bos = eff.size == 0
                    || (!is_dirty
                        && bos_gets_before.is_some()
                        && bos_gets_before == bos_gets_after);
                if zero_bos {
                    self.metrics
                        .xattr_sha256_zero_bos_hits
                        .fetch_add(1, Ordering::Relaxed);
                }

                let bytes = hex_digest.into_bytes();
                if !self.data_plane.has_dirty_inode(remote_ino) {
                    let cur_gen = self
                        .meta_cache
                        .get_inode_any(remote_ino)
                        .map_or(meta.generation, |m| m.generation);
                    self.meta_cache.put_xattr(
                        remote_ino,
                        DIGEST_XATTR.to_owned(),
                        Some(bytes.clone()),
                        cur_gen,
                    );
                }
                return format_xattr_reply(bytes, size);
            }

            // Standard xattr lookup (R2-P1-6: capture `(rpc_start_epoch, rpc_start_gen, rpc_start_seq)`
            // BEFORE RPC and refuse to cache negative/positive xattr or `no_security_xattrs` if
            // any changed during the RPC!).
            let rpc_start_epoch = self.meta_cache.resync_epoch();
            let rpc_start_gen = self.meta_cache.get_inode_generation(remote_ino);
            let rpc_start_seq = self.meta_cache.last_local_mutation_seq(remote_ino);
            match self.meta.async_getxattr(remote_ino, &name).await {
                Ok(val) => {
                    if is_fast_negative_xattr(name_str)
                        && !self.is_rpc_stale_for_inode(remote_ino, Some(rpc_start_seq))
                    {
                        if let Some(start_gen) = rpc_start_gen {
                            let _ = self.meta_cache.put_xattr_if_unchanged(
                                remote_ino,
                                name_str.to_owned(),
                                Some(val.clone()),
                                rpc_start_epoch,
                                start_gen,
                            );
                        }
                    }
                    format_xattr_reply(val, size)
                }
                Err(e) if e.code == libc::ENODATA => {
                    if (is_single_writer || shared_xattr_fast)
                        && is_fast_negative_xattr(name_str)
                        && !self.is_rpc_stale_for_inode(remote_ino, Some(rpc_start_seq))
                    {
                        if let Some(start_gen) = rpc_start_gen {
                            let _ = self.meta_cache.put_xattr_if_unchanged(
                                remote_ino,
                                name_str.to_owned(),
                                None,
                                rpc_start_epoch,
                                start_gen,
                            );
                            if name.starts_with(b"security.") {
                                let _ = self
                                    .meta_cache
                                    .mark_no_security_xattrs_if_absent_and_unchanged(
                                        remote_ino,
                                        rpc_start_epoch,
                                        start_gen,
                                    );
                            }
                        }
                    }
                    Err(libc::ENODATA)
                }
                Err(e) => Err(errno_from_client(&e)),
            }
        })
    }

    fn setxattr(
        &self,
        ctx: RequestContext,
        req: FuseSetxattrIn,
        name: Vec<u8>,
        value: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            if self.positive_lease.get().is_some() {
                self.meta_cache.revoke_lease_attr(remote_ino);
            }
            let _mut_guard = self.enter_local_inode_mutation(remote_ino);
            self.meta
                .async_setxattr(remote_ino, &name, &value, req.flags)
                .await
                .map_err(|e| errno_from_client(&e))?;
            if name == b"system.posix_acl_access" {
                self.meta_cache.invalidate_inode(remote_ino);
                self.meta_cache.set_has_posix_acl(remote_ino, true);
            } else {
                self.meta_cache.invalidate_xattrs(remote_ino);
            }
            Ok(())
        })
    }

    fn listxattr(
        &self,
        ctx: RequestContext,
        size: u32,
    ) -> BoxFuture<'_, std::result::Result<XattrReply, i32>> {
        Box::pin(async move {
            self.check_claim_healthy()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
            let shared_xattr_fast = !is_single_writer && self.is_coherence_stream_connected();
            let cached_no_xattrs = if is_single_writer {
                self.meta_cache.has_no_xattrs(remote_ino)
            } else if shared_xattr_fast {
                self.meta_cache
                    .has_fresh_or_created_no_xattrs(remote_ino, self.effective_ttl())
            } else {
                false
            };
            if cached_no_xattrs {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return if size == 0 {
                    Ok(XattrReply::Size(0))
                } else {
                    Ok(XattrReply::Data(Vec::new()))
                };
            }
            let rpc_start_epoch = self.meta_cache.resync_epoch();
            let rpc_start_gen = self.meta_cache.get_inode_generation(remote_ino);
            let rpc_start_seq = self.meta_cache.last_local_mutation_seq(remote_ino);
            let names = self
                .meta
                .async_listxattr(remote_ino)
                .await
                .map_err(|e| errno_from_client(&e))?;
            if (is_single_writer || shared_xattr_fast)
                && names.is_empty()
                && !self.is_rpc_stale_for_inode(remote_ino, Some(rpc_start_seq))
            {
                if let Some(start_gen) = rpc_start_gen {
                    let _ = self.meta_cache.set_no_xattrs_if_unchanged(
                        remote_ino,
                        rpc_start_epoch,
                        start_gen,
                    );
                }
            }
            let total_len: usize = names.iter().map(|n| n.len() + 1).sum();
            if size == 0 {
                return Ok(XattrReply::Size(total_len as u32));
            }
            if (size as usize) < total_len {
                return Err(libc::ERANGE);
            }
            let mut out = Vec::with_capacity(total_len);
            for n in names {
                out.extend_from_slice(&n);
                out.push(0);
            }
            Ok(XattrReply::Data(out))
        })
    }

    fn removexattr(
        &self,
        ctx: RequestContext,
        name: Vec<u8>,
    ) -> BoxFuture<'_, std::result::Result<(), i32>> {
        Box::pin(async move {
            self.check_writable()?;
            let remote_ino = self.to_remote_ino(ctx.nodeid);
            if self.positive_lease.get().is_some() {
                self.meta_cache.revoke_lease_attr(remote_ino);
            }
            let _mut_guard = self.enter_local_inode_mutation(remote_ino);
            self.meta
                .async_removexattr(remote_ino, &name)
                .await
                .map_err(|e| errno_from_client(&e))?;
            if name == b"system.posix_acl_access" {
                self.meta_cache.invalidate_inode(remote_ino);
                self.meta_cache.set_has_posix_acl(remote_ino, false);
            } else {
                self.meta_cache.invalidate_xattrs(remote_ino);
            }
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // Synchronous Inline Fast Paths (zero Tokio spawn, zero gRPC on cache hit)
    // -----------------------------------------------------------------------

    fn try_getattr_sync(
        &self,
        ctx: RequestContext,
        _req: FuseGetattrIn,
    ) -> Option<std::result::Result<FuseAttrOut, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        if let Some(eff) = self.meta_cache.get_fresh_effective_stat_within(remote_ino, self.effective_ttl()) {
            self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Ok(self.make_attr_out_from_compact(&eff)));
        }
        let lease = self.positive_lease.get()?;
        let stat = self.leased_regular(ctx, remote_ino, None)?;
        lease.getattr_hits.fetch_add(1, Ordering::Relaxed);
        let mut out = self.make_attr_out_from_compact(&stat);
        out.attr_valid = 0;
        out.attr_valid_nsec = 0;
        Some(Ok(out))
    }

    fn try_statx_sync(
        &self,
        ctx: RequestContext,
        req: FuseStatxIn,
    ) -> Option<std::result::Result<FuseStatxOut, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        if (req.sx_flags & (libc::AT_STATX_FORCE_SYNC as u32)) != 0 {
            return None;
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        if let Some(eff) = self.meta_cache.get_fresh_effective_stat_within(remote_ino, self.effective_ttl()) {
            self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Ok(self.make_statx_out_from_compact(&eff)));
        }
        let lease = self.positive_lease.get()?;
        let stat = self.leased_regular(ctx, remote_ino, None)?;
        lease.statx_hits.fetch_add(1, Ordering::Relaxed);
        let mut out = self.make_statx_out_from_compact(&stat);
        out.attr_valid = 0;
        out.attr_valid_nsec = 0;
        Some(Ok(out))
    }

    fn try_lookup_sync(
        &self,
        ctx: RequestContext,
        name: &[u8],
    ) -> Option<std::result::Result<FuseEntryOut, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        if self.coherence_mode() != CoherenceMode::SingleWriter {
            return None;
        }
        let key = match dentry_name(name) {
            Ok(name) => name,
            Err(errno) => return Some(Err(errno)),
        };
        let name_str = key.as_ref();
        let remote_parent = self.to_remote_ino(ctx.nodeid);
        let (res, used_complete) = self.meta_cache.lookup_child_complete(remote_parent, name_str);
        match res {
            DirLookupResult::Hit(child_ino) => {
                if self.lookup_pin_pressure() && !self.meta_cache.is_pinned_inode(child_ino) {
                    return None;
                }
                let Some(eff) = self
                    .meta_cache
                    .get_fresh_effective_stat_and_inc_lookup_within(
                        child_ino,
                        self.effective_ttl(),
                        1,
                    ) else {
                    return self.leased_entry(ctx, remote_parent, name_str);
                };
                self.metrics.dir_cache_hits.fetch_add(1, Ordering::Relaxed);
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                Some(Ok(self.make_entry_out_from_compact(&eff)))
            }
            DirLookupResult::Negative => {
                if used_complete
                    && self
                        .meta_cache
                        .get_fresh_effective_stat_within(remote_parent, self.effective_ttl())
                        .is_none()
                {
                    return None;
                }
                self.metrics.neg_cache_hits.fetch_add(1, Ordering::Relaxed);
                Some(Err(libc::ENOENT))
            }
            DirLookupResult::Miss => self.leased_entry(ctx, remote_parent, name_str),
        }
    }

    fn try_open_sync(
        &self,
        ctx: RequestContext,
        req: FuseOpenIn,
    ) -> Option<std::result::Result<FuseOpenOut, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let flags_i32 = req.flags as i32;
        let accmode = flags_i32 & libc::O_ACCMODE;
        let write_opened = accmode == libc::O_WRONLY || accmode == libc::O_RDWR;
        let is_trunc = (flags_i32 & libc::O_TRUNC) != 0 && write_opened;
        if self.cfg.read_only && (write_opened || is_trunc) {
            return Some(Err(libc::EROFS));
        }
        if self.qos.has_meta_limits() {
            return None;
        }
        if self.coherence_mode() != CoherenceMode::SingleWriter {
            return None;
        }
        if accmode != libc::O_RDONLY || (flags_i32 & (libc::O_TRUNC | libc::O_DIRECT)) != 0 {
            return None;
        }
        // Preserve Linux 6.9+ FUSE_PASSTHROUGH fast path on read-only mounts.
        if self.cfg.read_only && !self.is_writeback_active() && self.passthrough.is_enabled() {
            return None;
        }
        if let Err(errno) = self.try_reserve_open_handle() {
            return Some(Err(errno));
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        // R2-P1-7: Bail out of zero-RPC unpinned open whenever an unresolved `unlink`/`rename`
        // RPC is in flight (Dekker-ordered with `UnresolvedUnlinkGuard` + `open_unpinned_count`).
        if self.unresolved_unlink_inflight.load(Ordering::SeqCst) > 0 {
            self.release_open_handle_slot();
            return None;
        }
        // P0-14: serialize zero-RPC open against concurrent `unlink`/`rename` holding
        // `inode_barrier(remote_ino).write_owned()` so an unlinked open inode can never
        // miss lazy POSIX server pinning.
        let Ok(_barrier) = self
            .meta_cache
            .inode_barrier(remote_ino)
            .try_read_owned()
        else {
            self.release_open_handle_slot();
            return None;
        };
        let atime = now_ns();
        let Some(touch_due) = self.meta_cache.try_open_cached_ro_relatime(remote_ino, atime) else {
            self.release_open_handle_slot();
            return None;
        };
        // Re-check coherence mode AND `unresolved_unlink_inflight` AFTER incrementing open count
        // (linearizes against `recall_to_shared` scanning `unpinned_open_inodes` AND against
        // unresolved `unlink`/`rename` checking `open_unpinned_count()`!).
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.coherence_mode() != CoherenceMode::SingleWriter
            || self.unresolved_unlink_inflight.load(Ordering::SeqCst) > 0
        {
            self.meta_cache
                .note_release_mode_with_fh(remote_ino, false, OpenIoMode::Cached, false);
            self.release_open_handle_slot();
            return None;
        }

        let local_fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        self.insert_handle(
            local_fh,
            OpenHandle {
                remote_ino,
                remote_fh: 0,
                flags: req.flags,
                write_opened: false,
                direct_io: false,
                io_mode: OpenIoMode::Cached,
                dirty_written: Arc::new(AtomicBool::new(false)),
            },
        );
        if touch_due {
            self.meta_cache.mark_inode_touched_if_relatime(remote_ino, atime);
        }
        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(Ok(FuseOpenOut {
            fh: local_fh,
            open_flags: FOPEN_NOFLUSH | FOPEN_KEEP_CACHE,
            backing_id: 0,
        }))
    }

    fn try_flush_sync(
        &self,
        _ctx: RequestContext,
        req: FuseFlushIn,
    ) -> Option<std::result::Result<(), i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        if self.coherence_mode() == CoherenceMode::SingleWriter && self.is_writeback_active() {
            // Linux 5.15 can flush every read-only close. Inspect the two
            // flags under the shard lock without cloning dirty_written.
            if req.fh != 0 {
                let handles = self.handles[Self::shard_idx(req.fh)]
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                if handles.get(&req.fh).is_some_and(|h|
                    h.direct_io || (h.flags as i32 & (libc::O_SYNC | libc::O_DSYNC)) != 0
                ) {
                    return None;
                }
            }
            return Some(Ok(()));
        }
        None
    }

    fn try_release_sync(
        &self,
        _ctx: RequestContext,
        req: FuseReleaseIn,
    ) -> Option<std::result::Result<(), i32>> {
        if self.coherence_mode() != CoherenceMode::SingleWriter
            || !self.close_batcher.is_active()
            || !self.close_batcher.has_capacity(2)
        {
            return None;
        }
        let Some(peek) = self.get_handle(req.fh) else {
            return Some(Ok(()));
        };
        if peek.direct_io
            || peek.io_mode == OpenIoMode::Passthrough
            || (peek.flags as i32 & (libc::O_SYNC | libc::O_DSYNC)) != 0
            || self.is_unlinked_tmpfile(peek.remote_ino)
            || self.meta_cache.is_unlinked_open(peek.remote_ino)
        {
            return None;
        }
        if !self.is_writeback_active()
            && (peek.dirty_written.load(Ordering::Acquire)
                || self.data_plane.has_dirty_inode(peek.remote_ino))
        {
            return None;
        }

        let barrier = if peek.write_opened || self.data_plane.has_dirty_inode(peek.remote_ino) {
            Some(self.meta_cache.inode_barrier(peek.remote_ino))
        } else {
            self.meta_cache.try_get_inode_barrier(peek.remote_ino)
        };
        let _guard = match &barrier {
            Some(b) => Some(Arc::clone(b).try_write_owned().ok()?),
            None => None,
        };

        // Re-verify invariants under per-inode barrier before removing the handle.
        if self.coherence_mode() != CoherenceMode::SingleWriter
            || !self.close_batcher.is_active()
            || !self.close_batcher.has_capacity(2)
            || self.is_unlinked_tmpfile(peek.remote_ino)
            || self.meta_cache.is_unlinked_open(peek.remote_ino)
        {
            return None;
        }
        if !self.is_writeback_active()
            && (peek.dirty_written.load(Ordering::Acquire)
                || self.data_plane.has_dirty_inode(peek.remote_ino))
        {
            return None;
        }

        let (h, open_readers, open_writers) = match self.try_commit_sync_release_handle(req.fh) {
            SyncReleaseTake::NotFound => return Some(Ok(())),
            SyncReleaseTake::FallbackAsync => return None,
            SyncReleaseTake::Committed(h, open_readers, open_writers) => {
                (h, open_readers, open_writers)
            }
        };
        let pin_fh = if open_readers + open_writers == 0 {
            self.take_pinned_remote_fh(h.remote_ino)
        } else {
            None
        };
        if h.remote_fh != 0 {
            self.enqueue_or_spawn_close(h.remote_fh);
        }
        if let Some(pfh) = pin_fh {
            self.enqueue_or_spawn_close(pfh);
        }
        if open_readers + open_writers == 0 && self.positive_lease.get().is_some() {
            self.finish_lookup_release(h.remote_ino, None);
        }
        Some(Ok(()))
    }

    fn try_getxattr_sync(
        &self,
        ctx: RequestContext,
        name: &[u8],
        size: u32,
    ) -> Option<std::result::Result<XattrReply, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
        if !is_single_writer && !self.is_coherence_stream_connected() {
            return None;
        }
        let Ok(name_str) = std::str::from_utf8(name) else {
            return Some(Err(libc::EILSEQ));
        };
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        if is_single_writer {
            if name_str != DIGEST_XATTR
                && !name_str.starts_with("dtfs.")
                && self.meta_cache.has_no_xattrs(remote_ino)
            {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(Err(libc::ENODATA));
            }
            if name.starts_with(b"security.") && self.meta_cache.has_no_security_xattrs(remote_ino)
            {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(Err(libc::ENODATA));
            }
            if name_str == DIGEST_XATTR {
                if self.data_plane.has_dirty_inode(remote_ino) {
                    return None;
                }
                if let Some(Some(cached_val)) = self.meta_cache.get_xattr(remote_ino, DIGEST_XATTR)
                {
                    self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .xattr_sha256_zero_bos_hits
                        .fetch_add(1, Ordering::Relaxed);
                    return Some(format_xattr_reply(cached_val, size));
                }
                return None;
            }
            if let Some(cached) = self.meta_cache.get_xattr(remote_ino, name_str) {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(match cached {
                    Some(val) => format_xattr_reply(val, size),
                    None => Err(libc::ENODATA),
                });
            }
            return None;
        }

        // SharedCoherent + live coherence push stream: trust `xattr_hint` / cached
        // negative probes strictly while fresh within `effective_ttl()` or locally created.
        let ttl = self.effective_ttl();
        if name_str != DIGEST_XATTR
            && !name_str.starts_with("dtfs.")
            && self.meta_cache.has_fresh_or_created_no_xattrs(remote_ino, ttl)
        {
            self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Err(libc::ENODATA));
        }
        if name.starts_with(b"security.")
            && self
                .meta_cache
                .has_fresh_or_created_no_security_xattrs(remote_ino, ttl)
        {
            self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Err(libc::ENODATA));
        }
        if is_fast_negative_xattr(name_str) {
            if let Some(cached) = self
                .meta_cache
                .get_xattr_if_fresh_or_created(remote_ino, name_str, ttl)
            {
                self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(match cached {
                    Some(val) => format_xattr_reply(val, size),
                    None => Err(libc::ENODATA),
                });
            }
        }
        None
    }

    fn try_listxattr_sync(
        &self,
        ctx: RequestContext,
        size: u32,
    ) -> Option<std::result::Result<XattrReply, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let is_single_writer = self.coherence_mode() == CoherenceMode::SingleWriter;
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        let cached_no_xattrs = if is_single_writer {
            self.meta_cache.has_no_xattrs(remote_ino)
        } else if self.is_coherence_stream_connected() {
            self.meta_cache
                .has_fresh_or_created_no_xattrs(remote_ino, self.effective_ttl())
        } else {
            false
        };
        if !cached_no_xattrs {
            return None;
        }
        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
        if size == 0 {
            Some(Ok(XattrReply::Size(0)))
        } else {
            Some(Ok(XattrReply::Data(Vec::new())))
        }
    }

    fn try_access_sync(
        &self,
        ctx: RequestContext,
        req: FuseAccessIn,
    ) -> Option<std::result::Result<(), i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let mask = req.mask as i32;
        let allowed_mask = libc::R_OK | libc::W_OK | libc::X_OK;
        if (mask & !allowed_mask) != 0 {
            return Some(Err(libc::EINVAL));
        }
        if (mask & libc::W_OK) != 0 && self.cfg.read_only {
            return Some(Err(libc::EROFS));
        }
        if self.coherence_mode() != CoherenceMode::SingleWriter || self.is_posix_acl_active() {
            return None;
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        let (stat, has_posix_acl) = self.meta_cache.get_fresh_effective_stat_and_acl(remote_ino)?;
        if has_posix_acl {
            return None;
        }
        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(posix_access_check_compact(ctx.uid, ctx.gid, &stat, mask))
    }

    fn try_readlink_sync(
        &self,
        ctx: RequestContext,
    ) -> Option<std::result::Result<Vec<u8>, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        if self.coherence_mode() != CoherenceMode::SingleWriter {
            return None;
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        let target = self.meta_cache.get_symlink(remote_ino)?;
        self.metrics.meta_cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(Ok(target.into_bytes()))
    }

    fn try_ioctl_sync(
        &self,
        _ctx: RequestContext,
        req: FuseIoctlIn,
    ) -> Option<std::result::Result<IoctlReply, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        let cmd = req.cmd as libc::Ioctl;
        if cmd == FICLONE || cmd == FICLONERANGE {
            return Some(Err(libc::EOPNOTSUPP));
        }
        Some(Err(libc::ENOTTY))
    }

    fn try_setattr_sync(
        &self,
        ctx: RequestContext,
        req: FuseSetattrIn,
    ) -> Option<std::result::Result<FuseAttrOut, i32>> {
        if let Err(errno) = self.check_writable() {
            return Some(Err(errno));
        }
        if (req.valid & FATTR_SIZE) != 0 && self.quota_tracker.needs_sync_barrier(req.size, 0) {
            return None;
        }
        if self.coherence_mode() != CoherenceMode::SingleWriter || !self.is_writeback_active() {
            return None;
        }
        let remote_ino = self.to_remote_ino(ctx.nodeid);
        let valid = req.valid;

        // Strictly forbid MODE, UID, GID, ATIME_NOW, KILL_SUIDGID, or unknown bits.
        // P2-01: `FATTR_MTIME_NOW` is allowed so clean-inode coalescing can distinguish
        // kernel `NOW` updates from explicit caller `FATTR_MTIME` / `utimensat` updates.
        const SYNC_ALLOWED: u32 = FATTR_SIZE
            | FATTR_ATIME
            | FATTR_MTIME
            | FATTR_MTIME_NOW
            | FATTR_CTIME
            | FATTR_FH
            | FATTR_LOCKOWNER;
        const SYNC_ACTIONABLE: u32 =
            FATTR_SIZE | FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME;
        if (valid & !SYNC_ALLOWED) != 0 || (valid & SYNC_ACTIONABLE) == 0 {
            return None;
        }

        let has_size = (valid & FATTR_SIZE) != 0;
        let has_atime = (valid & FATTR_ATIME) != 0;
        let has_mtime = (valid & FATTR_MTIME) != 0;
        let has_mtime_now = (valid & FATTR_MTIME_NOW) != 0;
        let has_ctime = (valid & FATTR_CTIME) != 0;

        // FUSE_HANDLE_KILLPRIV_V2: if FATTR_SIZE is set and `security.capability` is not yet
        // proven absent in SingleWriter cache, fall back to async `setattr` to clear it.
        if has_size && !self.has_cached_no_security_capability(remote_ino) {
            return None;
        }

        let req_atime_ns = if has_atime {
            Some(
                req.atime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.atimensec as u64),
            )
        } else {
            None
        };
        let req_mtime_ns = if has_mtime {
            Some(
                req.mtime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.mtimensec as u64),
            )
        } else {
            None
        };
        let req_ctime_ns = if has_ctime {
            Some(
                req.ctime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(req.ctimensec as u64),
            )
        } else {
            None
        };

        // Case B1: Kernel relatime pure `FATTR_ATIME` flush (optionally `FATTR_FH | FATTR_LOCKOWNER`,
        // strictly NO `FATTR_CTIME`, NO `FATTR_MTIME`, NO `FATTR_SIZE`, NO `*_NOW`).
        // Explicit `utimensat(path, [atime, UTIME_OMIT])` sets `FATTR_ATIME | FATTR_CTIME`
        // and therefore falls through to async `setattr`.
        if has_atime && !has_size && !has_mtime && !has_mtime_now && !has_ctime {
            let updated = self.meta_cache.note_local_atime(remote_ino, req_atime_ns?)?;
            self.note_local_inode_mutation(remote_ino);
            return Some(Ok(self.make_attr_out(&updated)));
        }

        // Reject explicit `utimensat(path, [atime, UTIME_OMIT])` (`FATTR_ATIME | FATTR_CTIME`
        // without `FATTR_MTIME`, `FATTR_MTIME_NOW`, or `FATTR_SIZE`) and bare `FATTR_CTIME`-only updates.
        if !has_size && !has_mtime && !has_mtime_now {
            return None;
        }

        // Tolerance window (50 ms) covering Linux `CLOCK_REALTIME_COARSE` (~1-4 ms tick)
        // lagging behind `dtfs-server`'s exact `CLOCK_REALTIME` (`SystemTime::now()`).
        const COARSE_CLOCK_TOLERANCE_NS: u64 = 50_000_000;

        // Read-only probe: clean inodes without an existing barrier allocate ZERO `InodeCold` /
        // `tokio::sync::RwLock` barriers!
        let barrier = self.meta_cache.try_get_inode_barrier(remote_ino);
        // Timestamp-only `fuse_flush_times` (no `FATTR_SIZE`) runs concurrently with
        // Linux 6.8 `fuse_flush()`'s async `FUSE_WRITE` (which holds `barrier.read_owned()`).
        // Taking a shared `try_read_owned()` guard still strictly excludes `truncate` / `fallocate` /
        // `fsync` / `release` / async `setattr` (which all hold `write_owned()`) while allowing
        // timestamp coalescing to succeed inline instead of stalling on in-flight writes!
        let (_read_guard, _write_guard) = match &barrier {
            Some(b) => {
                if has_size {
                    (None, Some(Arc::clone(b).try_write_owned().ok()?))
                } else {
                    (Some(Arc::clone(b).try_read_owned().ok()?), None)
                }
            }
            None => (None, None),
        };
        let meta = self.meta_cache.get_inode_any(remote_ino)?;
        let eff = meta.effective_compact_stat();

        if let Some(eng) = self.data_plane.embedded_engine() {
            if eng.has_dirty_inode(remote_ino) {
                let (_dirty_read_guard, _dirty_write_guard) = if barrier.is_none() {
                    let b = self.meta_cache.inode_barrier(remote_ino);
                    if has_size {
                        (None, Some(b.try_write_owned().ok()?))
                    } else {
                        (Some(b.try_read_owned().ok()?), None)
                    }
                } else {
                    (None, None)
                };
                // Dirty writeback inode path (Case A & dirty Case B2):
                // Coalesce kernel writeback `FUSE_SETATTR` (`fuse_flush_times` / `fuse_write_inode`
                // / `fuse_do_setattr`) directly into `DataEngine` without a synchronous gRPC RPC.
                let (pending_sz, _) = eng.pending_size(remote_ino);

                let new_size = if has_size {
                    let current_size = eff.size.max(pending_sz);
                    let known_max = meta.stat.size.max(pending_sz);
                    if req.size < current_size || req.size > known_max {
                        return None;
                    }
                    Some(req.size)
                } else {
                    None
                };

                let dirty_req_mtime_ns = if has_mtime_now {
                    req_mtime_ns.filter(|&ns| ns != 0).or_else(|| Some(now_ns()))
                } else {
                    req_mtime_ns
                };
                let new_mtime = if let Some(mtime_ns) = dirty_req_mtime_ns {
                    if mtime_ns == 0 {
                        return None;
                    }
                    // Allow up to 50 ms lag behind `meta.stat.mtime_ns` for Linux
                    // `CLOCK_REALTIME_COARSE` vs server `CLOCK_REALTIME`, while still
                    // rejecting explicit backwards `utimensat(2)` (Red-Line #2).
                    if mtime_ns < meta.stat.mtime_ns.saturating_sub(COARSE_CLOCK_TOLERANCE_NS) {
                        return None;
                    }
                    // Linux 6.8 `fuse_flush_times` (minor >= 23) sends `FATTR_ATIME | FATTR_MTIME
                    // | FATTR_CTIME [| FATTR_FH]`, the same `valid` mask as explicit
                    // `os.utime(path, (atime, mtime))`. Distinguish them strictly via timestamp
                    // bounds: kernel writeback `mtime`/`atime` cannot jump > 50 ms ahead of
                    // local writeback timestamps (nor rewind `atime` > 50 ms before server atime).
                    if has_atime && has_ctime && !has_size {
                        if mtime_ns > eff.mtime_ns.saturating_add(COARSE_CLOCK_TOLERANCE_NS) {
                            return None;
                        }
                        let atime_ns = req_atime_ns?;
                        let max_local_ts = eff.atime_ns.max(eff.mtime_ns);
                        if atime_ns < meta.stat.atime_ns.saturating_sub(COARSE_CLOCK_TOLERANCE_NS)
                            || atime_ns > max_local_ts.saturating_add(COARSE_CLOCK_TOLERANCE_NS)
                        {
                            return None;
                        }
                    }
                    // Keep mtime monotonic across the 1-4 ms coarse-clock skew so
                    // `DataEngine`, `MetaCache::effective_stat()`, and `FuseAttrOut` match
                    // bit-for-bit and never fire false `remote_data_changed` invalidations.
                    Some(mtime_ns.max(meta.stat.mtime_ns))
                } else {
                    None
                };

                if let Some(commit_mtime) = new_mtime {
                    if !try_set_dirty_mtime_nowait(
                        eng,
                        remote_ino,
                        DirectMtimeMode::Set,
                        commit_mtime,
                    ) {
                        return None;
                    }
                }
                // Re-check dirty state after setting mtime so a racing background flush never
                // loses the requested timestamp (Red-Line #2).
                if !eng.has_dirty_inode(remote_ino) {
                    return None;
                }

                let updated = self.meta_cache.note_local_setattr_dirty(
                    remote_ino,
                    new_size,
                    new_mtime,
                    req_atime_ns,
                    req_ctime_ns,
                )?;
                self.note_local_inode_mutation(remote_ino);
                return Some(Ok(self.make_attr_out(&updated)));
            }
        }

        // Clean inode path (`P2-01`): NEVER drop explicit caller `FATTR_MTIME` / `utimensat` /
        // `futimens` updates! Clean live inodes have no dirty `DataEngine` entry to piggyback an
        // mtime onto, so only coalesce:
        //   (a) kernel `fuse_evict_inode()` -> `fuse_flush_times(inode, NULL)` on an already
        //       unlinked & closed inode (`nlink == 0 && open == 0 && !has_size`), where no path
        //       or open fd exists so explicit `utimensat`/`futimens` is impossible, OR
        //   (b) `FATTR_MTIME_NOW` when cached `eff.mtime_ns` already matches `now` within
        //       coarse-clock jitter (and `req.size == eff.size` if `FATTR_SIZE` is set), OR
        //   (c) Linux 6.x `FUSE_WRITEBACK_CACHE` internal `fuse_flush_times(inode, ff)` racing
        //       ahead of a concurrent bounce-copied `FUSE_WRITE` on another worker queue
        //       (`!has_size && has_mtime && has_ctime && FATTR_FH` on an open writable handle
        //       with `mtime` within coarse-clock tolerance — Linux `fs/utimes.c:utimes_common`
        //       never sets `ATTR_FILE`/`FATTR_FH` on `utimensat` or `futimens`).
        let dead_unlinked_evict = !has_size
            && meta.stat.nlink == 0
            && meta.open_readers() + meta.open_writers() == 0;
        if dead_unlinked_evict {
            return Some(Ok(self.make_attr_out(&meta)));
        }
        let is_kernel_wb_flush_times = !has_size
            && has_mtime
            && has_ctime
            && (valid & FATTR_FH) != 0
            && self.get_handle(req.fh).is_some_and(|h| h.write_opened);
        if !has_mtime_now && !is_kernel_wb_flush_times {
            return None;
        }
        if self.data_plane.has_dirty_inode(remote_ino)
            || (has_size
                && barrier.is_none()
                && self.meta_cache.try_get_inode_barrier(remote_ino).is_some())
        {
            return None;
        }
        let now = now_ns();
        let mtime_ns = req_mtime_ns.filter(|&ns| ns != 0).unwrap_or(now);
        if eff.mtime_ns.abs_diff(mtime_ns) > COARSE_CLOCK_TOLERANCE_NS {
            return None;
        }
        if has_size && req.size != eff.size {
            return None;
        }
        if let Some(atime_ns) = req_atime_ns {
            // Kernel `relatime` only advances `atime` up to `now` (modulo coarse clock);
            // explicit `utimensat` rewinding `atime` into the past or setting a future `atime`
            // falls through to async `setattr`.
            if atime_ns < eff.atime_ns.saturating_sub(COARSE_CLOCK_TOLERANCE_NS)
                || atime_ns > now.saturating_add(COARSE_CLOCK_TOLERANCE_NS)
            {
                return None;
            }
            let updated = self.meta_cache.note_local_atime(remote_ino, atime_ns)?;
            self.note_local_inode_mutation(remote_ino);
            return Some(Ok(self.make_attr_out(&updated)));
        }
        Some(Ok(self.make_attr_out(&meta)))
    }

    fn try_opendir_sync(
        &self,
        ctx: RequestContext,
        _req: FuseOpenIn,
    ) -> Option<std::result::Result<FuseOpenOut, i32>> {
        if let Err(errno) = self.check_claim_healthy() {
            return Some(Err(errno));
        }
        if self.qos.has_meta_limits() {
            return None;
        }
        Some(self.open_directory(ctx.nodeid))
    }

    fn try_readdir_sync(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> Option<std::result::Result<Vec<u8>, i32>> {
        self.try_do_readdir_sync(ctx, req, false)
    }

    fn try_readdirplus_sync(
        &self,
        ctx: RequestContext,
        req: FuseReadIn,
    ) -> Option<std::result::Result<Vec<u8>, i32>> {
        self.try_do_readdir_sync(ctx, req, true)
    }

    fn try_releasedir_sync(
        &self,
        _ctx: RequestContext,
        req: FuseReleaseIn,
    ) -> Option<std::result::Result<(), i32>> {
        let _ = self.remove_dir_handle(req.fh);
        Some(Ok(()))
    }

    fn try_write_sync(
        &self,
        ctx: RequestContext,
        req: FuseWriteIn,
        data: &[u8],
    ) -> Option<std::result::Result<u32, i32>> {
        DtfsFuseV2::try_write_sync(self, ctx, req, data)
    }
}

// ---------------------------------------------------------------------------
// Mount Entrypoints (`mount_v2` & `run_v2_async`)
// ---------------------------------------------------------------------------

/// Blocking production mount entrypoint for `dtfs-fuse` v2.
///
/// Installs glibc arena tuning before starting the Tokio runtime, listens for
/// `SIGINT`/`SIGTERM` for graceful flush + unmount + claim release, and runs
/// [`run_v2_async`] until unmounted.
pub fn mount_v2(cfg: FuseV2Config) -> Result<()> {
    mount_v2_scoped(cfg, false)
}

/// Run one mount in a dedicated process. An unconfirmed kernel buffer
/// retirement can terminate this process. Embedded callers use mount_v2.
pub fn mount_v2_daemon(cfg: FuseV2Config) -> Result<()> {
    mount_v2_scoped(cfg, true)
}

fn mount_v2_scoped(cfg: FuseV2Config, dedicated_mount_process: bool) -> Result<()> {
    dtfs_clientd::install_glibc_arena_tuning();
    tune_glibc_allocator_for_fuse_mount();

    let worker_threads = std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .map(|n| n.clamp(1, 64))
        .unwrap_or_else(|| cfg.fuse_workers.clamp(4, 16));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .max_blocking_threads(64)
        .thread_keep_alive(Duration::from_secs(5))
        .thread_name("dtfs-fuse-v2")
        .enable_all()
        .build()
        .map_err(|e| Error::new(libc::EIO, format!("build tokio runtime: {e}")))?;

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sig_tx = shutdown_tx.clone();
        let sig_handle = tokio::spawn(async move {
            drive_shutdown_signals(sig_tx).await;
        });
        let res = run_v2_scoped(cfg, shutdown_rx, None, dedicated_mount_process).await;
        sig_handle.abort();
        res
    })
}

/// Async mount entrypoint suitable for embedding and live integration tests.
/// Runs until the filesystem is unmounted externally or `shutdown` becomes `true`.
pub async fn run_v2_async(
    cfg: FuseV2Config,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    run_v2_async_with_ready(cfg, shutdown, None).await
}

/// RAII fallback guard ensuring an acquired exclusive claim is always released even if
/// `run_v2_async_with_ready` is cancelled/dropped before its async teardown runs.
struct ClaimReleaseGuard {
    rt: tokio::runtime::Handle,
    meta: Arc<FuseClient>,
    root_ino: u64,
    mount_id: u64,
    armed: bool,
}

impl ClaimReleaseGuard {
    fn new(
        rt: tokio::runtime::Handle,
        meta: Arc<FuseClient>,
        root_ino: u64,
        mount_id: u64,
    ) -> Self {
        Self {
            rt,
            meta,
            root_ino,
            mount_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ClaimReleaseGuard {
    fn drop(&mut self) {
        if self.armed {
            let meta = Arc::clone(&self.meta);
            let root_ino = self.root_ino;
            let mount_id = self.mount_id;
            self.rt.spawn(async move {
                let _ = tokio::time::timeout(
                    CLAIM_RELEASE_TIMEOUT,
                    meta.async_claim_release(root_ino, mount_id),
                )
                .await;
            });
        }
    }
}

/// Return `true` for deterministic exclusive-claim fencing errors where another
/// writer owns an intersecting root (`EBUSY`) or the mount root / authorization
/// is permanently invalid. Transient transport/outage errors (`EHOSTUNREACH`,
/// `ECONNREFUSED`, `ETIMEDOUT`, `EAGAIN`, `EIO`, etc.) return `false` so the
/// renewal loop degrades fail-closed only while the lease is lapsed and
/// automatically self-heals once `dtfs-server` comes back online.
fn is_permanent_claim_fence(errno: i32) -> bool {
    matches!(
        errno,
        libc::EBUSY | libc::EACCES | libc::EPERM | libc::ENOSYS | libc::ENOENT | libc::EINVAL
    )
}

/// Background exclusive claim renewal & server-restart recovery loop (`dtfs.ko`
/// parity, `kernel/dtfs.c:2475-2526` + `crates/server/src/claim.rs` W7).
///
/// Key invariants:
/// - **Same-epoch renewal**: keeps mount healthy and refreshes `last_ok`.
/// - **Server restart / epoch move (`grant.epoch != prev_epoch`)**: the server
///   clears its in-memory claim table on restart and issues strictly higher
///   `(unix_ms << 10)` epochs to the first reconnecting client. When the server
///   grants our exclusive claim with a new epoch, advance `claim_epoch` (also
///   updating `clientd`'s `claim_epoch_provider`), purge stale clean caches via
///   `on_epoch_move`, clear any transient `claim_degraded` flag, and keep the
///   mount live instead of permanently bricking with `ESTALE`.
/// - **Transient outage > `lease_dur`**: set `claim_degraded = true` fail-closed
///   while the lease is lapsed so no split-brain mutations proceed, but KEEP
///   retrying until the server returns or definitively fences with `EBUSY`.
/// - **Genuine conflict (`EBUSY` or permanent auth/root error)**: permanently
///   set `claim_degraded = true` and exit the loop.
#[allow(clippy::too_many_arguments)]
async fn run_claim_renewal_loop<F, Fut, M>(
    mut claim_fn: F,
    claim_epoch: Arc<AtomicU64>,
    claim_degraded: Arc<AtomicBool>,
    initial_lease: Duration,
    max_interval: Duration,
    retry_floor: Duration,
    renew_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    metrics: Arc<FuseV2Metrics>,
    mut on_epoch_move: M,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<ClaimGrant, dtfs_proto_types::Error>>,
    M: FnMut(u64, u64),
{
    let mut lease_dur = initial_lease.max(retry_floor);
    let mut interval = max_interval.min(lease_dur / 4).max(retry_floor);
    let retry_cap = retry_floor.saturating_mul(2).max(Duration::from_millis(20));
    let mut last_ok = Instant::now();
    let mut sleep_dur = interval;
    let mut last_degraded_log: Option<Instant> = None;

    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = renew_notify.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
        if *shutdown_rx.borrow() {
            break;
        }
        match claim_fn().await {
            Ok(grant) => {
                let prev_epoch = claim_epoch.load(Ordering::Acquire);
                let new_epoch = grant.epoch;
                let was_degraded = claim_degraded.load(Ordering::Acquire);
                if new_epoch != prev_epoch {
                    claim_epoch.store(new_epoch, Ordering::Release);
                    metrics.claim_epoch_moves.fetch_add(1, Ordering::Relaxed);
                    on_epoch_move(prev_epoch, new_epoch);
                    claim_degraded.store(false, Ordering::Release);
                    metrics.claim_degraded.store(0, Ordering::Relaxed);
                    eprintln!(
                        "dtfs-fuse v2 claim epoch moved {prev_epoch} -> {new_epoch} \
                         (server restart / re-claim, recovered_from_degraded={was_degraded}); \
                         invalidated caches and resumed mount"
                    );
                } else if was_degraded {
                    on_epoch_move(prev_epoch, new_epoch);
                    claim_degraded.store(false, Ordering::Release);
                    metrics.claim_degraded.store(0, Ordering::Relaxed);
                    eprintln!(
                        "dtfs-fuse v2 claim lease recovered at epoch {new_epoch} \
                         after transient outage; invalidated caches and resumed mount"
                    );
                }
                if grant.lease_seconds > 0 {
                    lease_dur = Duration::from_secs(grant.lease_seconds as u64).max(retry_floor);
                    interval = max_interval.min(lease_dur / 4).max(retry_floor);
                }
                last_ok = Instant::now();
                sleep_dur = interval;
                last_degraded_log = None;
            }
            Err(e) if is_permanent_claim_fence(e.code) => {
                eprintln!(
                    "dtfs-fuse v2 claim fenced (errno {}): {}; degrading mount",
                    e.code, e.message
                );
                claim_degraded.store(true, Ordering::Release);
                metrics.claim_degraded.store(1, Ordering::Relaxed);
                break;
            }
            Err(e) => {
                let elapsed = Instant::now().saturating_duration_since(last_ok);
                if elapsed > lease_dur {
                    claim_degraded.store(true, Ordering::Release);
                    metrics.claim_degraded.store(1, Ordering::Relaxed);
                    let should_log = last_degraded_log
                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
                    if should_log {
                        last_degraded_log = Some(Instant::now());
                        eprintln!(
                            "dtfs-fuse v2 claim lease expired during server outage (errno {}): {}; \
                             temporarily degrading mount and continuing re-claim retries",
                            e.code, e.message
                        );
                    }
                    sleep_dur = retry_cap.min(interval).max(retry_floor);
                } else {
                    // Retry promptly while lease still has headroom instead of
                    // sleeping the full renewal interval (up to 30s).
                    let remaining = lease_dur.saturating_sub(elapsed);
                    sleep_dur = retry_floor
                        .max(remaining / 4)
                        .min(retry_cap)
                        .min(interval);
                }
            }
        }
    }
}

/// Variant of [`run_v2_async`] that delivers the live `Arc<DtfsFuseV2>` and
/// negotiated `NegotiatedCaps` once `FUSE_INIT` completes.
pub async fn run_v2_async_with_ready(
    cfg: FuseV2Config,
    shutdown: watch::Receiver<bool>,
    ready_tx: Option<oneshot::Sender<(Arc<DtfsFuseV2>, NegotiatedCaps)>>,
) -> Result<()> {
    run_v2_scoped(cfg, shutdown, ready_tx, false).await
}

async fn run_v2_scoped(
    mut cfg: FuseV2Config,
    shutdown: watch::Receiver<bool>,
    ready_tx: Option<oneshot::Sender<(Arc<DtfsFuseV2>, NegotiatedCaps)>>,
    dedicated_mount_process: bool,
) -> Result<()> {
    cfg.validate_exclusive_positive_cache().map_err(|reason| Error::new(libc::EINVAL, reason))?;
    tune_glibc_allocator_for_fuse_mount();
    let rt_handle = tokio::runtime::Handle::current();

    // 1. Connect metadata client: either zero-copy in-process `libdtfs_local_server.so`
    //    (`FuseTransport::LocalFfi`, zero TCP/HTTP2/JSON) or async HTTP/2 gRPC.
    let local_ffi_opt: Option<Arc<LocalServerFfi>> = if let Some(ref lib_path) = cfg.local_server_lib
    {
        let cfg_json = cfg
            .local_server_config_json
            .as_deref()
            .unwrap_or("{}");
        let load_opts = dtfs_client::LocalServerLoadOptions {
            expected_sha256: cfg.local_server_sha256.clone(),
            manifest_path: None,
            allow_unverified_local_lib: cfg.allow_unverified_local_lib,
        };
        let ffi = LocalServerFfi::load(lib_path, cfg_json, &load_opts)
            .map_err(client_to_core_err)?;
        Some(Arc::new(ffi))
    } else {
        None
    };

    let meta = if let Some(ref ffi) = local_ffi_opt {
        Arc::new(FuseClient::from_local_ffi(Arc::clone(ffi)))
    } else {
        Arc::new(
            FuseClient::connect_with_handle(
                &cfg.meta_grpc_endpoint,
                cfg.token.clone(),
                cfg.rpc_timeout,
                cfg.rpc_max_connections.clamp(1, 64),
                cfg.rpc_concurrency.clamp(1, 1024),
                rt_handle.clone(),
            )
            .map_err(client_to_core_err)?,
        )
    };

    // 2. Resolve subtree root path via async lookup from global root ino 1.
    let remote_root_stat = resolve_root_path(&meta, &cfg.root_path).await?;
    if remote_root_stat.kind != "dir" {
        return Err(Error::new(
            libc::ENOTDIR,
            format!("root_path '{}' is not a directory", cfg.root_path),
        ));
    }
    let remote_root_ino = remote_root_stat.ino;

    // 3. Generate unique non-zero mount identity, attach `x-dtfs-mount` unconditionally
    //    (so server CoherenceHub skips self-recall and self-origin invalidations even on
    //    non-exclusive mounts), and optionally acquire exclusive claim lease.
    let mount_id = generate_mount_id();
    meta.set_claim_mount(mount_id);
    let claim_epoch = Arc::new(AtomicU64::new(0));
    let claim_degraded = Arc::new(AtomicBool::new(false));
    let mut claim_lease_secs = 0u32;

    let mut verified_claim = None;
    let mut claim_guard = if cfg.exclusive {
        let sent = lease_now();
        let grant = meta
            .async_claim(remote_root_ino, true, mount_id)
            .await
            .map_err(client_to_core_err)?;
        claim_epoch.store(grant.epoch, Ordering::Release);
        claim_lease_secs = grant.lease_seconds;
        if cfg.exclusive_positive_cache {
            verified_claim = Some((sent, grant));
        }
        Some(ClaimReleaseGuard::new(
            rt_handle.clone(),
            Arc::clone(&meta),
            remote_root_ino,
            mount_id,
        ))
    } else {
        None
    };

    // 4. Construct DirectDataPlane, coherence tasks, and run the FUSE session inside a
    //    scoped async block so ANY early setup failure still executes clean teardown
    //    (stop background tasks, endmount, release coherence lease & exclusive claim).
    let (internal_shutdown_tx, internal_shutdown_rx) = watch::channel(false);
    struct ShutdownOnDrop(watch::Sender<bool>);
    impl Drop for ShutdownOnDrop {
        fn drop(&mut self) {
            let _ = self.0.send(true);
        }
    }
    let _shutdown_guard = ShutdownOnDrop(internal_shutdown_tx.clone());
    let mut bg_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut data_plane_opt: Option<Arc<DirectDataPlane>> = None;
    let mut handler_opt: Option<Arc<DtfsFuseV2>> = None;
    let mut coherence_release_client: Option<Arc<CoherenceClient>> = None;

    let session_res: Result<()> = async {
        // 4a. Discover `coherence_listen` from gRPC `Status` BEFORE constructing the
        //     embedded `MetaClient` so `/api/v1/direct/*` automatically routes to the async
        //     Tokio+hyper `coherence_listen` endpoint (192 permits + HTTP/2) instead of the
        //     legacy sync HTTP/1.1 port 7940 (8-32 threads), with graceful fallback to
        //     `cfg.meta_http_endpoint` if discovery returns `None` or layout fetch fails.
        // R2-P2-3: Resolve `fallback_http` BEFORE `resolve_coherence_endpoints` so mounts that
        // specify `clientd_config.server_http` without `meta_http_endpoint` still discover the
        // async Tokio+hyper `coherence_listen` endpoint!
        let fallback_http = if !cfg.meta_http_endpoint.trim().is_empty() {
            cfg.meta_http_endpoint.trim_end_matches('/').to_owned()
        } else {
            cfg.clientd_config
                .server_http
                .trim_end_matches('/')
                .to_owned()
        };
        let (discovered_direct_http, resolved_coherence) = if local_ffi_opt.is_some() {
            // In-process local server delivers invalidations directly via `LocalInvalCallback`
            // and direct storage layout via `MetaTransport::LocalFfi` — zero HTTP coherence needed.
            (None, None)
        } else {
            let status_coherence_listen = meta
                .async_status()
                .await
                .ok()
                .and_then(|st| extract_coherence_listen_from_status(&st.extras_json));
            let discovered = status_coherence_listen.as_deref().and_then(|listen| {
                resolve_coherence_endpoints(None, &fallback_http, Some(listen))
                    .map(|(control_url, _)| control_url)
            });
            let resolved = resolve_coherence_endpoints(
                cfg.coherence_endpoint.as_deref(),
                &fallback_http,
                status_coherence_listen.as_deref(),
            );
            (discovered, resolved)
        };

        let mut embedded_meta_http: Option<Arc<MetaClient>> = None;
        let mut initial_layout_policy: Option<EffectiveMountPolicy> = None;
        let mut initial_layout_quota: Option<QuotaHeadroom> = None;

        let data_plane = match cfg.data_plane_mode {
            DataPlaneMode::Embedded => {
                // Propagate CLI QoS / RSS limits into embedded `ClientdConfig`.
                if cfg.max_read_iops > 0 {
                    cfg.clientd_config.max_read_iops = cfg.max_read_iops;
                }
                if cfg.max_write_iops > 0 {
                    cfg.clientd_config.max_write_iops = cfg.max_write_iops;
                }
                if cfg.max_meta_iops > 0 {
                    cfg.clientd_config.max_meta_iops = cfg.max_meta_iops;
                }
                if cfg.max_read_bps > 0 {
                    cfg.clientd_config.max_read_bytes_per_sec = cfg.max_read_bps;
                }
                if cfg.max_write_bps > 0 {
                    cfg.clientd_config.max_write_bytes_per_sec = cfg.max_write_bps;
                }
                let primary_http = discovered_direct_http
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim_end_matches('/').to_owned())
                    .unwrap_or_else(|| fallback_http.clone());
                if !primary_http.is_empty() {
                    cfg.clientd_config.server_http = primary_http.clone();
                }
                if !cfg.token.trim().is_empty() {
                    cfg.clientd_config.token = Some(cfg.token.clone());
                } else if local_ffi_opt.is_some() && cfg.clientd_config.token.is_none() {
                    cfg.clientd_config.token = Some("local-ffi".to_owned());
                }
                cfg.clientd_config.normalize_embedded()?;
                let cd_cfg = Arc::new(cfg.clientd_config.clone());
                let cd_token = cd_cfg.resolve_token()?;
                let cd_metrics = Arc::new(ClientdMetrics::default());

                let cache = CacheManager::open(
                    std::path::Path::new(&cd_cfg.cache_dir),
                    cd_cfg.ram_read_bytes,
                    cd_cfg.disk_cache_bytes,
                    Arc::clone(&cd_metrics),
                )?;
                let (meta_http, layout) = if let Some(ref ffi) = local_ffi_opt {
                    let bridge = Arc::new(ClientdLocalServerFfi::new(Arc::new(
                        LocalFfiDirectBridge(Arc::clone(ffi)),
                    )));
                    let mh = Arc::new(MetaClient::new_local_ffi(
                        bridge,
                        cd_cfg.read_plan_ttl_ms,
                        Arc::clone(&cd_metrics),
                    ));
                    mh.set_mount_id(mount_id);
                    let layout = mh.get_layout().await?;
                    (mh, layout)
                } else if let Some(ref discovered) = discovered_direct_http {
                    let primary = MetaClient::new(
                        discovered.clone(),
                        cd_token.clone(),
                        cd_cfg.read_plan_ttl_ms,
                        Arc::clone(&cd_metrics),
                    )?;
                    // Always tag direct HTTP requests with `X-DTFS-Mount: <mount_id>` so
                    // `read-plan-batch` & `commit-batch` never trigger SingleWriter self-recall.
                    primary.set_mount_id(mount_id);
                    match primary.get_layout().await {
                        Ok(layout) => (Arc::new(primary), layout),
                        Err(_) if !fallback_http.is_empty() && fallback_http != *discovered => {
                            let fb = Arc::new(MetaClient::new(
                                fallback_http.clone(),
                                cd_token.clone(),
                                cd_cfg.read_plan_ttl_ms,
                                Arc::clone(&cd_metrics),
                            )?);
                            fb.set_mount_id(mount_id);
                            let layout = fetch_layout_with_retries(&fb).await?;
                            (fb, layout)
                        }
                        Err(_) => {
                            let primary = Arc::new(primary);
                            let layout = fetch_layout_with_retries(&primary).await?;
                            (primary, layout)
                        }
                    }
                } else {
                    let mh = Arc::new(MetaClient::new(
                        cd_cfg.server_http.clone(),
                        cd_token,
                        cd_cfg.read_plan_ttl_ms,
                        Arc::clone(&cd_metrics),
                    )?);
                    mh.set_mount_id(mount_id);
                    let layout = fetch_layout_with_retries(&mh).await?;
                    (mh, layout)
                };
                initial_layout_policy = layout.policy.clone();
                initial_layout_quota = layout.quota_headroom.clone();
                let bos = Arc::new(BosPool::from_config_and_layout(
                    &cd_cfg,
                    &layout,
                    Arc::clone(&cd_metrics),
                )?);
                let engine = DataEngine::new(
                    Arc::clone(&cd_cfg),
                    Arc::clone(&meta_http),
                    bos,
                    cache,
                    Arc::clone(&cd_metrics),
                    layout.max_pack_bytes,
                )?;
                if let Some(ref pol) = initial_layout_policy {
                    engine.apply_effective_policy(pol);
                }

                if cfg.exclusive {
                    let ep = Arc::clone(&claim_epoch);
                    engine.set_claim_epoch_provider(Arc::new(move || {
                        (mount_id, ep.load(Ordering::Acquire))
                    }));
                } else {
                    // Non-exclusive mounts carry `mount_id` in `DirectCommitBatchRequest`
                    // with `claim_epoch = 0` (fencing travels via `X-DTFS-Coherence-Epoch`).
                    engine.set_claim_epoch_provider(Arc::new(move || (mount_id, 0)));
                }
                embedded_meta_http = Some(meta_http);

                let flusher = dtfs_clientd::spawn_background_flusher(
                    Arc::clone(&engine),
                    Arc::clone(&cd_metrics),
                    cd_cfg.flush_interval_ms,
                    internal_shutdown_rx.clone(),
                );
                bg_tasks.push(flusher);
                Arc::new(DirectDataPlane::embedded(engine))
            }
            DataPlaneMode::ExternalClientd(addr) => {
                let cli = Arc::new(Dtf1DataClient::new(addr, cfg.token.clone(), mount_id));
                cli.connect_and_verify().await?;
                Arc::new(DirectDataPlane::external(cli))
            }
        };
        data_plane_opt = Some(Arc::clone(&data_plane));

        // 4b. Register our adaptive cross-client coherence lease (gracefully skipping on
        //     legacy v0.2 servers returning 404/405/501).

        let mut active_coherence: Option<(Arc<CoherenceClient>, String, u64, u64, bool)> = None;
        let mut verified_coherence = None;
        let mut initial_coh_policy: Option<EffectiveMountPolicy> = None;
        let mut initial_coh_quota: Option<QuotaHeadroom> = None;
        if let Some((control_url, stream_url)) = resolved_coherence {
            let coh_cfg = CoherenceClientConfig {
                control_base_url: control_url.clone(),
                stream_base_url: stream_url.clone(),
                token: cfg.token.clone(),
                mount_id,
                root_ino: remote_root_ino,
                wants_single_writer: true,
                lease_ttl_secs: cfg.coherence_lease_ttl_secs.clamp(15, 300),
                heartbeat_interval_override: None,
            };
            if let Ok(coh_client) = CoherenceClient::new(coh_cfg).map(Arc::new) {
                let sent = lease_now();
                match coh_client.register_initial_lease().await {
                    RegisterLeaseOutcome::Active(reply) => {
                        if cfg.exclusive_positive_cache {
                            verified_coherence = Some((sent, reply.clone()));
                        }
                        cfg.initial_coherence_mode = wire_to_local_mode(reply.mode);
                        initial_coh_policy = reply.policy.clone();
                        initial_coh_quota = reply.quota_headroom.clone();
                        if let Some(ref mh) = embedded_meta_http {
                            mh.set_coherence_epoch(reply.lease_epoch);
                        }
                        coherence_release_client = Some(Arc::clone(&coh_client));
                        active_coherence = Some((
                            coh_client,
                            stream_url,
                            reply.coherence_seq,
                            reply.lease_epoch,
                            reply.recall_pending,
                        ));
                    }
                    RegisterLeaseOutcome::Unsupported => {}
                    RegisterLeaseOutcome::Unavailable(_) => {
                        coherence_release_client = Some(Arc::clone(&coh_client));
                        active_coherence = Some((coh_client, stream_url, 0, 0, false));
                    }
                }
            }
        }

        // 6. Mount `fuse.dtfs` via mount(2) (root) or fusermount3 + SCM_RIGHTS (non-root).
        let mut mount_cfg = MountConfig::new(&cfg.mountpoint);
        mount_cfg.allow_other = cfg.allow_other;
        mount_cfg.read_only = cfg.read_only;
        let mount = Arc::new(FuseMount::mount(&mount_cfg).map_err(|e| {
            Error::new(
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("mount fuse.dtfs at {:?}: {e}", cfg.mountpoint),
            )
        })?);

        // 7. Create PassthroughManager, Metrics, and DtfsFuseV2 handler.
        let pt_fd = mount
            .dup_dev_fd()
            .map_err(|e| Error::new(e.raw_os_error().unwrap_or(libc::EIO), e.to_string()))?;
        let passthrough = Arc::new(PassthroughManager::new(
            pt_fd,
            false,
            DEFAULT_MAX_PASSTHROUGH_FDS,
        ));
        let fuse_metrics = Arc::new(FuseV2Metrics::new());

        let (init_done_tx, init_done_rx) = oneshot::channel();
        let handler = Arc::new(DtfsFuseV2::new(
            cfg.clone(),
            Arc::clone(&meta),
            Arc::clone(&data_plane),
            passthrough,
            Arc::clone(&fuse_metrics),
            remote_root_ino,
            mount_id,
            Arc::clone(&claim_degraded),
            Some(init_done_tx),
        ));
        if let (Some((claim_sent, grant)), Some((coherence_sent, lease))) =
            (verified_claim.as_ref(), verified_coherence.as_ref())
        {
            if let Some(window) = PositiveLease::new(
                mount_id, remote_root_ino, handler.meta_cache.resync_epoch(),
                *claim_sent, grant, *coherence_sent, lease,
            ) {
                handler.install_positive_lease(window);
            }
        }
        handler_opt = Some(Arc::clone(&handler));
        // Apply initial server-pushed policy & quota headroom from layout / coherence lease.
        if let Some(ref pol) = initial_layout_policy {
            handler.apply_effective_policy(pol);
        }
        if let Some(ref qh) = initial_layout_quota {
            handler.update_quota_headroom(qh);
        }
        if let Some(ref pol) = initial_coh_policy {
            handler.apply_effective_policy(pol);
        }
        if let Some(ref qh) = initial_coh_quota {
            handler.update_quota_headroom(qh);
        }
        // In-process LocalServerFfi invalidation hook (zero HTTP coherence needed).
        if let Some(ref ffi) = local_ffi_opt {
            let h_inval = Arc::clone(&handler);
            let _ = ffi.register_inval_callback(move |ev| match ev.kind {
                dtfs_client::LocalInvalEventKind::FullResync => {
                    h_inval.apply_full_resync();
                }
                dtfs_client::LocalInvalEventKind::PolicyChanged => {
                    // Local policy reload hook; no inode eviction needed.
                }
                _ => {
                    let parent = (ev.parent_ino != 0).then_some(ev.parent_ino);
                    h_inval.apply_remote_invalidation(ev.ino, parent, ev.name.as_deref());
                }
            });
        }
        // Bridge caller shutdown + `AuthRevoked` shutdown into a unified session shutdown channel.
        let (session_shutdown_tx, session_shutdown_rx) = watch::channel(*shutdown.borrow());
        handler.set_auth_revoked_shutdown(session_shutdown_tx.clone());
        {
            let mut ext_shutdown = shutdown.clone();
            let fwd_tx = session_shutdown_tx.clone();
            let mut int_stop = internal_shutdown_rx.clone();
            bg_tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = ext_shutdown.changed() => {
                            if res.is_err() || *ext_shutdown.borrow() {
                                let _ = fwd_tx.send(true);
                                break;
                            }
                        }
                        res = int_stop.changed() => {
                            if res.is_err() || *int_stop.borrow() {
                                break;
                            }
                        }
                    }
                }
            }));
        }
        // Spawn unified 500ms RSS governor (`min(cgroup * 75%, 2 GiB)` or `--max-rss-bytes`).
        {
            let rss_hooks = Arc::new(FuseRssHooks {
                handler: Arc::clone(&handler),
            });
            bg_tasks.push(handler.rss_governor.spawn(rss_hooks, internal_shutdown_rx.clone()));
        }
        // Pre-seed root inode metadata in MetaCache with initial kernel lookup_count = 1
        // and start the background coalescing CloseBatcher on the Tokio runtime.
        handler.record_server_stat_with_lookup(remote_root_stat, false, 1);
        handler.start_close_batcher(&rt_handle);

        // 7a. Spawn periodic low-overhead cache maintenance & 2s fast proactive reclaim task
        //     (also immediately woken via `reclaim_wake` whenever pinned >= 100% soft cap or RSS soft).
        {
            let maint_handler = Arc::clone(&handler);
            let wake = Arc::clone(&handler.reclaim_wake);
            let mut maint_shutdown = internal_shutdown_rx.clone();
            bg_tasks.push(tokio::spawn(async move {
                maint_handler.run_maintenance();
                let mut last_full_maint = Instant::now();
                let mut tick = tokio::time::interval(PROACTIVE_RECLAIM_FAST_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await; // consume immediate tick
                loop {
                    tokio::select! {
                        res = maint_shutdown.changed() => {
                            if res.is_err() || *maint_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = wake.notified() => {
                            // Notify retains at most one additional wake while
                            // a burst of lookups is coalesced into this scan.
                            tokio::time::sleep(PROACTIVE_RECLAIM_COALESCE).await;
                            if *maint_shutdown.borrow() {
                                break;
                            }
                            let _ = maint_handler.run_fast_proactive_reclaim_tick();
                        }
                        _ = tick.tick() => {
                            if last_full_maint.elapsed() >= MAINTENANCE_INTERVAL {
                                maint_handler.run_maintenance();
                                last_full_maint = Instant::now();
                            } else {
                                let _ = maint_handler.run_fast_proactive_reclaim_tick();
                            }
                        }
                    }
                }
            }));
        }

        // 7b. Start adaptive coherence heartbeat + NDJSON push-stream tasks if active.
        if let Some(ref mh) = embedded_meta_http {
            let mh_cb = Arc::clone(mh);
            handler.set_coherence_epoch_cb(Arc::new(move |ep| {
                mh_cb.set_coherence_epoch(ep);
            }));
        }
        if let Some((coh_client, stream_url, init_seq, init_epoch, init_recall_pending)) =
            active_coherence
        {
            handler.set_coherence_endpoint(Some(stream_url));
            handler.set_coherence_epoch(init_epoch);
            let coh_tasks = spawn_coherence_tasks(
                Arc::clone(&coh_client),
                Arc::clone(&handler),
                init_seq,
                init_epoch,
                init_recall_pending,
                internal_shutdown_rx.clone(),
            );
            bg_tasks.extend(coh_tasks);
        }

        // 7c. Spawn background exclusive claim renewal & server-restart recovery task.
        //     Placed after `handler` creation so epoch moves on server restart can
        //     immediately update `claim_epoch` (propagating to `clientd`), invalidate
        //     stale clean caches via `handler.apply_full_resync()`, and wake promptly
        //     when coherence detects a restart.
        if cfg.exclusive && claim_lease_secs > 0 {
            let renew_meta = Arc::clone(&meta);
            let renew_epoch = Arc::clone(&claim_epoch);
            let renew_degraded = Arc::clone(&claim_degraded);
            let renew_handler = Arc::clone(&handler);
            let renew_proof = handler.positive_lease.get().cloned();
            let renew_notify = handler.claim_renew_notify();
            let renew_metrics = Arc::clone(&fuse_metrics);
            let renew_shutdown = internal_shutdown_rx.clone();
            let initial_lease = Duration::from_secs(claim_lease_secs as u64);
            bg_tasks.push(tokio::spawn(async move {
                run_claim_renewal_loop(
                    move || {
                        let m = Arc::clone(&renew_meta);
                        let proof = renew_proof.clone();
                        async move {
                            let sent = lease_now();
                            let result = m.async_claim(remote_root_ino, true, mount_id)
                                .await
                                .map_err(client_to_core_err);
                            if let Some(window) = proof {
                                match &result {
                                    Ok(grant) => window.claim(sent, lease_now(), grant),
                                    Err(_) => window.fence(),
                                }
                            }
                            result
                        }
                    },
                    renew_epoch,
                    renew_degraded,
                    initial_lease,
                    CLAIM_RENEW_INTERVAL,
                    Duration::from_secs(1),
                    renew_notify,
                    renew_shutdown,
                    renew_metrics,
                    move |_old_epoch, _new_epoch| {
                        renew_handler.apply_full_resync();
                    },
                )
                .await;
            }));
        }

        // Deliver `(Arc<DtfsFuseV2>, NegotiatedCaps)` once FUSE_INIT finishes.
        if let Some(caller_ready_tx) = ready_tx {
            let handler_ready = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Ok(caps) = init_done_rx.await {
                    let _ = caller_ready_tx.send((handler_ready, caps));
                }
            });
        }

        // 8. Optionally start embedded HTTP observability & debug server.
        if let Some(listen_addr) = cfg.metrics_listen {
            let listener = TcpListener::bind(listen_addr).await.map_err(|e| {
                Error::new(
                    e.raw_os_error().unwrap_or(libc::EIO),
                    format!("bind metrics listener {listen_addr}: {e}"),
                )
            })?;
            let h_drop = Arc::clone(&handler);
            let h_caps = Arc::clone(&handler);
            let obs_state = Arc::new(HttpObsState {
                fuse_metrics: Arc::clone(&fuse_metrics),
                data_plane: Arc::clone(&data_plane),
                on_drop_meta_cache: Arc::new(move || h_drop.clear_clean_meta()),
                caps_provider: Arc::new(move || h_caps.caps_snapshot()),
            });
            let obs_shutdown = internal_shutdown_rx.clone();
            bg_tasks.push(tokio::spawn(async move {
                let _ = serve_http_obs(listener, obs_state, obs_shutdown).await;
            }));
        }

        // 9. Run native multi-queue Linux 6.x FUSE session on a blocking thread.
        let mut init_cfg = FuseInitConfig::default();
        init_cfg.writeback_cache = cfg.writeback_cache && !cfg.read_only;
        init_cfg.splice = cfg.splice;
        init_cfg.passthrough = cfg.passthrough
            && cfg.read_only
            && !init_cfg.writeback_cache
            && matches!(cfg.data_plane_mode, DataPlaneMode::Embedded);
        // `--fuse-io-uring auto|on` accelerates the classic /dev/fuse transport.
        // Do not advertise native FUSE_OVER_IO_URING yet: its per-CPU queues
        // still need a parallel classic INTERRUPT reader and an aggregate
        // registered-payload budget before production capability negotiation.
        init_cfg.over_io_uring = false;
        init_cfg.request_timeout_secs = cfg.request_timeout_secs;
        init_cfg.max_background = cfg.max_background.max(1);
        init_cfg.congestion_threshold = cfg.congestion_threshold.max(1);

        let session_cfg = FuseSessionConfig {
            init: init_cfg,
            num_workers: cfg.fuse_workers.clamp(1, 32),
            io_uring_enabled: cfg.io_uring,
            splice_read_enabled: cfg.splice,
            ..FuseSessionConfig::default()
        };

        let session = if dedicated_mount_process {
            FuseSession::for_mount_daemon(session_cfg, fuse_metrics)
        } else {
            FuseSession::new(session_cfg, fuse_metrics)
        };
        let session_mount = Arc::clone(&mount);
        let session_handler = Arc::clone(&handler);
        let session_rt = rt_handle.clone();
        tokio::task::spawn_blocking(move || {
            session.run(session_mount, session_handler, session_rt, session_shutdown_rx)
        })
        .await
        .map_err(|e| Error::new(libc::EIO, format!("fuse session task join: {e}")))?
        .map_err(|e| Error::new(e.raw_os_error().unwrap_or(libc::EIO), format!("fuse session: {e}")))
        .map(|_| ())
    }
    .await;

    // 10. Clean teardown: stop background tasks (bounded so unmount never stalls on dead server),
    //     final flush (if not already run by `destroy()`), and release coherence lease + exclusive
    //     claim concurrently with bounded timeouts so CSI pod restarts never wait for lease expiry.
    let _ = internal_shutdown_tx.send(true);
    let join_deadline = tokio::time::Instant::now() + BG_TASK_SHUTDOWN_TIMEOUT;
    for mut t in bg_tasks {
        if tokio::time::timeout_at(join_deadline, &mut t).await.is_err() {
            t.abort();
        }
    }
    if let Some(ref handler) = handler_opt {
        handler.notify_worker.stop_async().await;
    }
    if let Some(ref dp) = data_plane_opt {
        if handler_opt.as_ref().is_none_or(|h| !h.endmount_done()) {
            let _ = dp.endmount().await;
        }
    }
    let release_coh = async {
        if let Some(coh_client) = coherence_release_client {
            coh_client.release_lease_bounded().await;
        }
    };
    let release_claim = async {
        if cfg.exclusive {
            let _ = tokio::time::timeout(
                CLAIM_RELEASE_TIMEOUT,
                meta.async_claim_release(remote_root_ino, mount_id),
            )
            .await;
        }
    };
    tokio::join!(release_coh, release_claim);
    if let Some(ref mut g) = claim_guard {
        g.disarm();
    }

    session_res
}

async fn resolve_root_path(meta: &FuseClient, root_path: &str) -> Result<FileStat> {
    let mut stat = meta
        .async_stat(1, false)
        .await
        .map_err(client_to_core_err)?;
    for comp in root_path.split('/').filter(|p| !p.is_empty()) {
        stat = meta
            .async_lookup(stat.ino, comp.as_bytes())
            .await
            .map_err(client_to_core_err)?;
    }
    Ok(stat)
}

async fn fetch_layout_with_retries(
    meta_http: &MetaClient,
) -> Result<dtfs_proto_types::direct::DirectStorageLayout> {
    let mut last_err = None;
    for attempt in 0..10 {
        match meta_http.get_layout().await {
            Ok(layout) => return Ok(layout),
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(100 * (attempt + 1) as u64)).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        Error::new(libc::EHOSTUNREACH, "failed to fetch direct storage layout")
    }))
}

fn generate_mount_id() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let pid = std::process::id() as u64;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ pid.rotate_left(17)
        ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    if mixed == 0 {
        1
    } else {
        mixed
    }
}

fn is_fast_negative_xattr(name: &str) -> bool {
    name.starts_with("security.") || name.starts_with("system.posix_acl_")
}

/// Linux VFS SUID/SGID drop mask for `FUSE_HANDLE_KILLPRIV_V2`:
/// always strips `S_ISUID`; strips `S_ISGID` only when `S_IXGRP` is set.
#[inline]
fn kill_suidgid_mask(mode: u32) -> u32 {
    let mut mask = 0u32;
    if (mode & libc::S_ISUID) != 0 {
        mask |= libc::S_ISUID;
    }
    if (mode & (libc::S_ISGID | libc::S_IXGRP)) == (libc::S_ISGID | libc::S_IXGRP) {
        mask |= libc::S_ISGID;
    }
    mask
}

#[inline]
fn is_dir_stat(stat: &FileStat) -> bool {
    (stat.mode & libc::S_IFMT) == libc::S_IFDIR || stat.kind == "dir"
}

#[inline]
fn is_reg_stat(stat: &FileStat) -> bool {
    let ifmt = stat.mode & libc::S_IFMT;
    ifmt == libc::S_IFREG || (ifmt == 0 && stat.kind == "file")
}

#[inline]
fn dirent_plus_entry_len(name_len: usize) -> usize {
    let raw = std::mem::size_of::<FuseDirentPlus>() + name_len;
    (raw + 7) & !7
}

#[inline]
fn compact_stat_to_fuse_attr(stat: &CompactStat, blksize: u32) -> FuseAttr {
    let mode = stat.effective_mode();
    let blocks = stat.size.div_ceil(512);
    FuseAttr {
        ino: stat.ino,
        size: stat.size,
        blocks,
        atime: stat.atime_ns / 1_000_000_000,
        mtime: stat.mtime_ns / 1_000_000_000,
        ctime: stat.ctime_ns / 1_000_000_000,
        atimensec: (stat.atime_ns % 1_000_000_000) as u32,
        mtimensec: (stat.mtime_ns % 1_000_000_000) as u32,
        ctimensec: (stat.ctime_ns % 1_000_000_000) as u32,
        mode,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        rdev: stat.rdev,
        blksize,
        flags: 0,
    }
}

#[inline]
fn compact_stat_to_fuse_statx(stat: &CompactStat, blksize: u32) -> FuseStatx {
    let attr = compact_stat_to_fuse_attr(stat, blksize);
    let rdev_major = libc::major(attr.rdev as libc::dev_t);
    let rdev_minor = libc::minor(attr.rdev as libc::dev_t);
    FuseStatx {
        mask: STATX_BASIC_STATS,
        blksize,
        attributes: 0,
        nlink: attr.nlink,
        uid: attr.uid,
        gid: attr.gid,
        mode: attr.mode as u16,
        spare0: [0],
        ino: attr.ino,
        size: attr.size,
        blocks: attr.blocks,
        attributes_mask: 0,
        atime: FuseSxTime {
            tv_sec: attr.atime as i64,
            tv_nsec: attr.atimensec,
            reserved: 0,
        },
        btime: FuseSxTime::default(),
        ctime: FuseSxTime {
            tv_sec: attr.ctime as i64,
            tv_nsec: attr.ctimensec,
            reserved: 0,
        },
        mtime: FuseSxTime {
            tv_sec: attr.mtime as i64,
            tv_nsec: attr.mtimensec,
            reserved: 0,
        },
        rdev_major,
        rdev_minor,
        dev_major: 0,
        dev_minor: 0,
        spare2: [0; 14],
    }
}

fn noop_waker() -> std::task::Waker {
    unsafe fn clone(_: *const ()) -> std::task::RawWaker {
        std::task::RawWaker::new(std::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {}
    unsafe fn wake_by_ref(_: *const ()) {}
    unsafe fn drop(_: *const ()) {}
    static VTABLE: std::task::RawWakerVTable =
        std::task::RawWakerVTable::new(clone, wake, wake_by_ref, drop);
    unsafe { std::task::Waker::from_raw(std::task::RawWaker::new(std::ptr::null(), &VTABLE)) }
}

/// Poll `DataEngine::set_dirty_mtime` once without blocking. Returns `true` only when the
/// call completed synchronously (`Poll::Ready(Ok(()))`, meaning no upload wave was actively
/// in flight for `ino`); returns `false` if an upload wave is in flight or an error occurred.
fn try_set_dirty_mtime_nowait(
    eng: &DataEngine,
    ino: u64,
    mtime_mode: DirectMtimeMode,
    mtime_ns: u64,
) -> bool {
    let waker = noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let fut = eng.set_dirty_mtime(ino, mtime_mode, mtime_ns);
    tokio::pin!(fut);
    matches!(fut.poll(&mut cx), std::task::Poll::Ready(Ok(())))
}

/// Classify an incoming server `FileStat` against cached `prev`, returning
/// `(next_generation, remote_data_changed)`. Compares against `prev.effective_stat()`
/// so our own background flush catching up on the server does not fire false invalidations,
/// and absorbs server catchup for locally mutated directories (`prev.local_dir_mutated`).
fn classify_server_stat_change(
    prev: &InodeMeta,
    stat: &FileStat,
    server_gen: u64,
    is_dirty: bool,
    from_local_mutation: bool,
) -> (u64, bool) {
    let eff = prev.effective_compact_stat();
    let server_gen_changed =
        server_gen > 0 && prev.server_generation > 0 && server_gen != prev.server_generation;
    let self_flush_catchup = (prev.local_size().is_some() || prev.local_mtime_ns().is_some())
        && eff.size == stat.size
        && eff.mtime_ns == stat.mtime_ns;
    let server_changed =
        prev.stat.size != stat.size || prev.stat.mtime_ns != stat.mtime_ns || server_gen_changed;
    let remote_changed = eff.size != stat.size
        || eff.mtime_ns != stat.mtime_ns
        || (server_gen_changed && !self_flush_catchup);
    let any_changed = server_changed
        || prev.stat.ctime_ns != stat.ctime_ns
        || prev.stat.mode != stat.mode
        || prev.stat.nlink != stat.nlink;
    let local_dir_catchup = prev.local_dir_mutated() && is_dir_stat(stat);
    if any_changed {
        (
            prev.generation.saturating_add(1),
            remote_changed && !is_dirty && !from_local_mutation && !local_dir_catchup,
        )
    } else {
        (prev.generation, false)
    }
}

/// Normalize `user.sha256` xattr values into consistent 64-byte lowercase ASCII hex so
/// server-returned 32-byte raw digests and client-computed 64-byte hex digests always match.
fn normalize_sha256_xattr(raw: Vec<u8>) -> Vec<u8> {
    if raw.len() == 32 {
        hex::encode(&raw).into_bytes()
    } else if raw.len() == 64 && raw.iter().all(|b| b.is_ascii_hexdigit()) {
        raw.into_iter().map(|b| b.to_ascii_lowercase()).collect()
    } else {
        raw
    }
}

/// Clamp `copy_file_range(2)` copy length to available source bytes `[off_in, src_size)`.
#[inline]
fn clamped_copy_len(req_len: u64, src_size: u64, off_in: u64) -> u64 {
    req_len.min(src_size.saturating_sub(off_in))
}

/// Return `true` if two ranges `[off_in, off_in + len)` and `[off_out, off_out + len)` overlap.
#[inline]
fn copy_ranges_overlap(off_in: u64, off_out: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let src_end = off_in.saturating_add(len);
    let dst_end = off_out.saturating_add(len);
    off_in < dst_end && off_out < src_end
}

/// Evaluate POSIX `access(2)` permission bits for caller `(uid, gid)` against `CompactStat`.
fn posix_access_check_compact(
    uid: u32,
    gid: u32,
    stat: &CompactStat,
    mask: i32,
) -> std::result::Result<(), i32> {
    let mut need = 0u32;
    if (mask & libc::R_OK) != 0 {
        need |= 4;
    }
    if (mask & libc::W_OK) != 0 {
        need |= 2;
    }
    if (mask & libc::X_OK) != 0 {
        need |= 1;
    }
    if need == 0 {
        return Ok(());
    }
    if uid == 0 {
        if (need & 1) != 0 && !stat.is_dir() && (stat.mode & 0o111) == 0 {
            return Err(libc::EACCES);
        }
        return Ok(());
    }
    let perm = if uid == stat.uid {
        (stat.mode >> 6) & 0o7
    } else if gid == stat.gid {
        (stat.mode >> 3) & 0o7
    } else {
        stat.mode & 0o7
    };
    if (perm & need) == need {
        Ok(())
    } else {
        Err(libc::EACCES)
    }
}

/// Evaluate POSIX `access(2)` permission bits for caller `(uid, gid)` against `stat`.
fn posix_access_check(
    uid: u32,
    gid: u32,
    stat: &FileStat,
    mask: i32,
) -> std::result::Result<(), i32> {
    posix_access_check_compact(uid, gid, &CompactStat::from_file_stat(stat), mask)
}

fn format_xattr_reply(val: Vec<u8>, size: u32) -> std::result::Result<XattrReply, i32> {
    if size == 0 {
        Ok(XattrReply::Size(val.len() as u32))
    } else if (size as usize) < val.len() {
        Err(libc::ERANGE)
    } else {
        Ok(XattrReply::Data(val))
    }
}

#[inline]
fn errno_from_client(err: &dtfs_client::Error) -> i32 {
    if (1..=4095).contains(&err.code) {
        err.code
    } else {
        libc::EIO
    }
}

#[inline]
fn errno_from_core(err: &dtfs_proto_types::Error) -> i32 {
    if (1..=4095).contains(&err.code) {
        err.code
    } else {
        libc::EIO
    }
}

#[inline]
fn client_to_core_err(err: dtfs_client::Error) -> Error {
    Error::new(errno_from_client(&err), err.message)
}

async fn drive_shutdown_signals(shutdown_tx: watch::Sender<bool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        // Keep signal streams alive across drain & `claim_release` so a second SIGTERM/SIGINT
        // never aborts teardown before the exclusive lease is cleanly released.
        loop {
            tokio::select! {
                _ = sigint.recv() => { let _ = shutdown_tx.send(true); }
                _ = sigterm.recv() => { let _ = shutdown_tx.send(true); }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stat(ino: u64, size: u64, mtime_ns: u64) -> FileStat {
        FileStat {
            ino,
            kind: "file".to_owned(),
            size,
            mode: libc::S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            atime_ns: mtime_ns,
            mtime_ns,
            ctime_ns: mtime_ns,
            blocks: Some(size.div_ceil(512)),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    fn build_test_handler(remote_root_ino: u64) -> DtfsFuseV2 {
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                rt_handle,
            )
            .expect("lazy client"),
        );
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let data_plane = Arc::new(DirectDataPlane::external(Arc::new(Dtf1DataClient::new(
            addr,
            String::new(),
            1,
        ))));
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let cfg = FuseV2Config::default();
        DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            remote_root_ino,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    #[tokio::test]
    async fn to_fuse_ino_prevents_global_root_aliasing_on_subtree_mounts() {
        let root_fs = build_test_handler(FUSE_ROOT_ID);
        assert_eq!(root_fs.to_fuse_ino(FUSE_ROOT_ID), Some(FUSE_ROOT_ID));
        assert_eq!(root_fs.to_fuse_ino(42), Some(42));

        let sub_fs = build_test_handler(42);
        assert_eq!(sub_fs.to_fuse_ino(42), Some(FUSE_ROOT_ID));
        assert_eq!(
            sub_fs.to_fuse_ino(FUSE_ROOT_ID),
            None,
            "global root 1 must NOT alias to subtree FUSE_ROOT_ID"
        );
        assert_eq!(sub_fs.to_fuse_ino(99), Some(99));
    }

    #[tokio::test]
    async fn record_server_stat_does_not_thrash_cache_on_self_flush_catchup() {
        let fs = build_test_handler(FUSE_ROOT_ID);
        // Initial clean file of size 0, mtime 100.
        fs.record_server_stat(sample_stat(50, 0, 100), false);
        fs.meta_cache
            .put_xattr(50, "user.custom".into(), Some(b"ok".to_vec()), 1);

        // Local buffered write advances local_size=4096, local_mtime=500.
        fs.meta_cache.note_local_write(50, 4096, 500);

        // Background flush commits (4096, 500) to server; subsequent getattr refreshes
        // server stat with `from_local_mutation = false`. Because effective_stat() matches
        // incoming stat (4096, 500), it must NOT treat this as a remote change!
        let prev_before_catchup = fs.meta_cache.get_inode_any(50).unwrap();
        let (_, self_flush_remote_changed) = classify_server_stat_change(
            &prev_before_catchup,
            &sample_stat(50, 4096, 500),
            0,
            false,
            false,
        );
        assert!(
            !self_flush_remote_changed,
            "self-flush catchup must not trigger remote invalidation"
        );
        let after_self = fs.record_server_stat(sample_stat(50, 4096, 500), false);
        assert_eq!(after_self.stat.size, 4096);
        assert_eq!(after_self.stat.mtime_ns, 500);
        // Local overrides should be cleared now that server caught up.
        assert_eq!(after_self.local_size(), None);
        assert_eq!(after_self.local_mtime_ns(), None);

        // Now a genuine remote change (size=8192, mtime=900) MUST classify as remote_data_changed!
        let (_, genuine_remote_changed) = classify_server_stat_change(
            &after_self,
            &sample_stat(50, 8192, 900),
            0,
            false,
            false,
        );
        assert!(
            genuine_remote_changed,
            "genuine remote change must trigger invalidation"
        );
        let after_remote = fs.record_server_stat(sample_stat(50, 8192, 900), false);
        assert_eq!(after_remote.stat.size, 8192);
        assert!(after_remote.generation > after_self.generation);
    }

    #[test]
    fn user_sha256_encoding_is_uniform_64_byte_lowercase_hex() {
        let raw_32 = vec![0xab; 32];
        let expected_hex = "ab".repeat(32);
        assert_eq!(normalize_sha256_xattr(raw_32), expected_hex.as_bytes());

        let upper_64 = "AB".repeat(32).into_bytes();
        assert_eq!(normalize_sha256_xattr(upper_64), expected_hex.as_bytes());

        let lower_64 = expected_hex.as_bytes().to_vec();
        assert_eq!(normalize_sha256_xattr(lower_64), expected_hex.as_bytes());
    }

    #[test]
    fn copy_file_range_overlap_uses_clamped_length() {
        // File size 50, copy from off_in=0 to off_out=100 with req.len = u64::MAX:
        // clamped length is 50 -> [0, 50) vs [100, 150) do NOT overlap!
        let clamped = clamped_copy_len(u64::MAX, 50, 0);
        assert_eq!(clamped, 50);
        assert!(!copy_ranges_overlap(0, 100, clamped));

        // [0, 50) vs [25, 75) DO overlap.
        assert!(copy_ranges_overlap(0, 25, clamped));
        // Adjacent ranges [0, 50) vs [50, 100) do NOT overlap.
        assert!(!copy_ranges_overlap(0, 50, clamped));
    }

    #[test]
    fn posix_access_check_enforces_uid_gid_and_root_exec() {
        let mut st = sample_stat(10, 100, 1);
        st.uid = 1000;
        st.gid = 2000;
        st.mode = libc::S_IFREG | 0o640;

        // Owner can read+write, cannot exec.
        assert_eq!(posix_access_check(1000, 9999, &st, libc::R_OK | libc::W_OK), Ok(()));
        assert_eq!(posix_access_check(1000, 9999, &st, libc::X_OK), Err(libc::EACCES));

        // Group can read, cannot write.
        assert_eq!(posix_access_check(1001, 2000, &st, libc::R_OK), Ok(()));
        assert_eq!(posix_access_check(1001, 2000, &st, libc::W_OK), Err(libc::EACCES));

        // Other cannot read.
        assert_eq!(posix_access_check(1001, 2001, &st, libc::R_OK), Err(libc::EACCES));

        // Root can read+write, but X_OK on non-exec regular file returns EACCES.
        assert_eq!(posix_access_check(0, 0, &st, libc::R_OK | libc::W_OK), Ok(()));
        assert_eq!(posix_access_check(0, 0, &st, libc::X_OK), Err(libc::EACCES));

        // Root X_OK on directory succeeds even without exec bits.
        st.kind = "dir".to_owned();
        st.mode = libc::S_IFDIR | 0o600;
        assert_eq!(posix_access_check(0, 0, &st, libc::X_OK), Ok(()));
    }

    #[test]
    fn fuse_v2_config_defaults_are_coherent_and_safe() {
        let cfg = FuseV2Config::default();
        assert_eq!(cfg.initial_coherence_mode, CoherenceMode::SharedCoherent);
        assert!(!cfg.writeback_cache);
        assert!(!cfg.passthrough);
        assert!(!cfg.io_uring);
    }

    fn sample_dir_stat(ino: u64, nlink: u32, mtime_ns: u64) -> FileStat {
        FileStat {
            ino,
            kind: "dir".to_owned(),
            size: 0,
            mode: libc::S_IFDIR | 0o755,
            uid: 1000,
            gid: 1000,
            nlink,
            atime_ns: mtime_ns,
            mtime_ns,
            ctime_ns: mtime_ns,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    fn make_ctx(nodeid: u64) -> RequestContext {
        RequestContext {
            unique: 1,
            nodeid,
            uid: 1000,
            gid: 1000,
            pid: 42,
            opcode: 0,
        }
    }

    #[test]
    fn dentry_name_counts_utf8_bytes_without_normalizing() {
        let stem = "路".repeat(84) + "x";
        let nfc = format!("{stem}é");
        let nfd = format!("{stem}e\u{301}");
        assert_eq!(dentry_name(nfc.as_bytes()).unwrap(), nfc.as_str());
        assert_eq!(dentry_name(nfd.as_bytes()), Err(libc::ENAMETOOLONG));
        assert_eq!(dentry_name("e\u{301}".as_bytes()).unwrap(), "e\u{301}");
        let invalid = dentry_name(b"raw-\xff").unwrap();
        assert_eq!(linux_name(&invalid).unwrap().as_ref(), b"raw-\xff");
    }

    #[tokio::test]
    async fn raw_dentry_lookup_and_readdir_use_original_bytes_and_record_sizes() {
        let fs = build_test_handler_with_endpoint("127.0.0.1:1", true);
        let ctx = make_ctx(22);
        fs.record_server_stat(sample_dir_stat(22, 2, 100), false);
        let raw = b"raw-\xff";
        let key = dentry_name(raw).unwrap().into_owned();
        for (name, ino) in [
            (key.clone(), 23),
            ("raw-%FF".to_owned(), 24),
            ("raw-�".to_owned(), 25),
        ] {
            fs.record_server_stat(sample_stat(ino, 1, 100), false);
            fs.put_child_cached(22, name, ino);
        }
        for (name, ino) in [(raw.as_slice(), 23), (b"raw-%FF", 24), ("raw-�".as_bytes(), 25)] {
            assert_eq!(fs.try_lookup_sync(ctx, name).unwrap().unwrap().nodeid, ino);
        }
        fs.meta_cache.put_dir_snapshot(
            22,
            vec![CompactDirEntry {
                cookie: 1,
                ino: 23,
                dtype: libc::DT_REG,
                name: key.into_boxed_str(),
            }],
            Duration::from_secs(30),
        );
        for plus in [false, true] {
            let header = if plus {
                std::mem::size_of::<FuseDirentPlus>()
            } else {
                std::mem::size_of::<crate::v2::abi::FuseDirent>()
            };
            // Only the real Linux dirent fits. Its internal UTF-8 key would not.
            let req = FuseReadIn {
                size: ((header + raw.len() + 7) & !7) as u32,
                offset: 2,
                ..Default::default()
            };
            for bytes in [
                fs.try_do_readdir_sync(ctx, req, plus).unwrap().unwrap(),
                fs.do_readdir(ctx, req, plus).await.unwrap(),
            ] {
                assert_eq!(bytes.len(), req.size as usize);
                assert_eq!(&bytes[header..header + raw.len()], raw);
            }
        }
    }

    #[tokio::test]
    async fn overlong_dentries_fail_before_lookup_or_namespace_mutation() {
        let fs = build_test_handler_with_endpoint("127.0.0.1:1", true);
        let ctx = make_ctx(FUSE_ROOT_ID);
        let long = vec![b'x'; 256];
        let valid = b"file".to_vec();
        let err = libc::ENAMETOOLONG;
        assert_eq!(fs.try_lookup_sync(ctx, &long), Some(Err(err)));
        assert_eq!(fs.lookup(ctx, long.clone()).await, Err(err));
        assert_eq!(fs.create(ctx, FuseCreateIn::default(), long.clone()).await, Err(err));
        assert_eq!(fs.mkdir(ctx, FuseMkdirIn::default(), long.clone()).await, Err(err));
        assert_eq!(fs.mknod(ctx, FuseMknodIn::default(), long.clone()).await, Err(err));
        assert_eq!(fs.unlink(ctx, long.clone()).await, Err(err));
        assert_eq!(fs.rmdir(ctx, long.clone()).await, Err(err));
        assert_eq!(fs.symlink(ctx, long.clone(), valid.clone()).await, Err(err));
        assert_eq!(fs.link(ctx, 2, long.clone()).await, Err(err));
        assert_eq!(fs.rename(ctx, 1, 0, long.clone(), valid.clone()).await, Err(err));
        assert_eq!(fs.rename(ctx, 1, 0, valid, long).await, Err(err));
    }

    #[tokio::test]
    async fn late_lookup_after_forget_never_renews_or_replaces_a_fresh_name() {
        let fs = build_test_handler(1);
        let cache = fs.meta_cache();
        let ttl = Duration::from_secs(30);
        let refill = |version, size| {
            cache.upsert_inode_with_server_gen_guarded(
                sample_stat(42, size, 100), 1, version, ttl, 1, None, true,
            ).0
        };
        refill(10, 100);
        assert!(cache.finish_forget(42, Some(1), || Some(1)));
        cache.put_child(1, "renamed".into(), 43, ttl);
        let late = refill(9, 19);
        let out = fs.finish_lookup_rpc(1, "renamed", &late, 0);
        assert_eq!((out.nodeid, out.attr.size), (42, 100));
        assert_eq!((out.entry_valid, out.entry_valid_nsec), (0, 0));
        assert_eq!((out.attr_valid, out.attr_valid_nsec), (0, 0));
        assert_eq!(cache.lookup_child(1, "renamed"), DirLookupResult::Hit(43));
        assert_eq!(cache.get_inode_any(42).unwrap().lookup_count, 1);
        let fresh = refill(11, 101);
        let out = fs.finish_lookup_rpc(1, "fresh", &fresh, 0);
        assert!(out.entry_valid != 0 || out.entry_valid_nsec != 0);
        assert_eq!(cache.lookup_child(1, "fresh"), DirLookupResult::Hit(42));
    }

    fn activate_test_positive_cache(fs: &mut DtfsFuseV2) {
        use dtfs_proto_types::direct::{CoherenceLeaseReply, CoherenceMode as WireMode};
        fs.cfg.exclusive_positive_cache = true;
        fs.cfg.exclusive = true;
        fs.promote_single_writer();
        fs.set_coherence_epoch(9);
        let now = lease_now();
        let claim = ClaimGrant { epoch: 27, granted: true, granted_flags: 1, lease_seconds: 120 };
        let reply = CoherenceLeaseReply {
            mount_id: 1, root_ino: 1, mode: WireMode::SingleWriter, lease_epoch: 9,
            coherence_seq: 300, lease_ttl_secs: 60, ..Default::default()
        };
        fs.install_positive_lease(PositiveLease::new(1, 1, 1, now, &claim, now, &reply).unwrap());
        fs.metrics.coherence_stream_connected.store(1, Ordering::Release);
        fs.note_stream_activity(Duration::from_secs(45));
        fs.note_heartbeat(now, &reply);
    }

    #[tokio::test]
    async fn proactive_pressure_defers_before_invalidation_and_drains_on_shutdown() {
        let mut fs = build_test_handler(FUSE_ROOT_ID);
        fs.cfg.max_pinned_inodes = 32;
        activate_test_positive_cache(&mut fs);
        let lease = fs.positive_lease.get().unwrap();
        let sink = std::fs::File::options().write(true).open("/dev/null").unwrap();
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::new(sink.into()), true, Arc::clone(&fs.metrics),
        ));
        let ttl = Duration::from_secs(30);
        fs.meta_cache.upsert_inode_and_inc_lookup(sample_dir_stat(10, 2, 100), 1, ttl, 1);
        for i in 0..1100 {
            let ino = 20_000 + i;
            fs.meta_cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64, 100), 1, ttl, 1);
            fs.meta_cache.put_child(10, format!("cold{i}"), ino, ttl);
            fs.meta_cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        // A paused receiver lets us exercise both the optional watermark
        // and a true mandatory queue overflow without timing races.
        let worker = &fs.notify_worker;
        let (tx, mut rx) = mpsc::channel(PROACTIVE_NOTIFY_WINDOW + 1);
        worker.state.lock().unwrap().tx = Some(tx);
        for _ in 0..PROACTIVE_NOTIFY_WINDOW {
            fs.notify_inval_inode_async(10, 0, 0);
        }
        for _ in 0..128 {
            assert_eq!(fs.run_fast_proactive_reclaim_tick(), 0);
        }
        assert_eq!(fs.meta_cache.lookup_child_any(10, "cold0"), Some(20_000));
        assert_eq!(fs.metrics.proactive_reclaim_scans_total.load(Ordering::Relaxed), 0);
        assert_eq!(fs.metrics.proactive_reclaim_deferred_total.load(Ordering::Relaxed), 128);
        fs.notify_inval_entry_async(10, b"changed".to_vec(), false);
        assert_eq!(fs.metrics.notify_inval_dropped.load(Ordering::Relaxed), 0);
        assert!(fs.positive_authority(lease));
        fs.notify_inval_inode_async(10, 0, 0);
        assert_eq!(fs.metrics.notify_queue_full_total.load(Ordering::Relaxed), 1);
        assert_eq!(fs.metrics.notify_inval_dropped.load(Ordering::Relaxed), 1);
        assert!(worker.is_drop_active());
        assert!(!fs.positive_authority(lease));
        while rx.try_recv().is_ok() {
            worker.queued.fetch_sub(1, Ordering::AcqRel);
        }
        worker.state.lock().unwrap().tx = None;
        drop(rx);

        // A full batch on the real OS worker must re-arm the coalescer
        // without relying on any additional lookup.
        let first = fs.run_fast_proactive_reclaim_tick();
        assert_eq!(first, PROACTIVE_RECLAIM_MAX_PER_TICK);
        tokio::time::timeout(Duration::from_secs(2), fs.reclaim_wake.notified())
            .await.expect("no follow-up after full batch");
        tokio::time::sleep(PROACTIVE_RECLAIM_COALESCE).await;
        assert!(fs.run_fast_proactive_reclaim_tick() > 0);
        assert!(!fs.positive_authority(lease), "a real drop remains fenced");
        tokio::time::sleep(PROACTIVE_RECLAIM_COALESCE).await;
        let outstanding = worker.reserve_reclaim(&fs.metrics).unwrap();
        assert!(worker.reserve_reclaim(&fs.metrics).is_none());
        tokio::time::timeout(Duration::from_secs(2), worker.stop_async())
            .await.expect("a reserved sender prevented shutdown");
        drop(outstanding);
        assert_eq!(worker.queued.load(Ordering::Acquire), 0);
        assert!(!worker.is_running());
        let report = fs.metrics.render_prometheus();
        assert!(report.contains("dtfs_fuse_notify_queue_full_total 1\n"));
        assert!(report.contains("dtfs_fuse_proactive_reclaim_scans_total 2\n"));
        assert!(report.contains("dtfs_fuse_proactive_reclaim_deferred_total 128\n"));
    }

    #[tokio::test]
    async fn exclusive_list_pressure_replaces_one_slot_and_counts_demand_readback() {
        let mut fs = build_test_handler(1);
        fs.cfg.max_pinned_inodes = 100;
        fs.cfg.metadata_ttl = Duration::from_secs(30);
        fs.meta_cache = Arc::new(MetaCache::new(MetaCacheConfig {
            max_inodes: META_CACHE_SHARDS * 128,
            ..Default::default()
        }));
        fs.metrics.attach_cache(&fs.meta_cache);
        activate_test_positive_cache(&mut fs);
        let cache = fs.meta_cache();
        let ttl = fs.effective_ttl();
        let fill = |ino, references| {
            cache.upsert_inode_with_server_gen_returning_evicted(
                sample_stat(ino, 8, 1), 1, 2, ttl, references, None,
            );
        };
        let list = |ino| {
            fs.record_server_stat_for_readdir_at(sample_stat(ino, 9, 2), 3, 1, 1)
        };
        let id = |n: u64| n * META_CACHE_SHARDS as u64;
        for n in 1..128 {
            fill(id(n), u64::from(n <= 99));
        }
        // One free slot, then a refresh: neither is a replacement.
        list(id(128));
        list(id(128));
        assert_eq!(cache.snapshot().list_pressure_admitted, 0);
        assert_eq!(cache.pinned_inode_count(), 99);
        cache.note_local_write(id(100), 17, 3);
        cache.backdate_inode_activity_for_test(id(101), Duration::from_secs(2));
        for n in 129..=136 {
            let meta = list(id(n));
            assert_eq!((meta.lookup_count, meta.server_generation, meta.ttl_ms), (0, 3, 30_000));
            assert_eq!(cache.cached_inode_count(), 128);
        }
        assert!(cache.is_pinned_inode(id(1)));
        assert_eq!(cache.get_inode_any(id(100)).unwrap().local_size(), Some(17));
        assert!(!cache.has_inode(id(101)));
        let snap = cache.snapshot();
        assert_eq!((snap.list_pressure_admitted, snap.list_pressure_evictions), (8, 8));
        assert_eq!((snap.evicted_inodes, snap.list_pressure_skipped), (8, 0));
        for n in 129..=136 {
            assert!(cache.get_fresh_inode(id(n)).is_some());
        }

        // A positive LOOKUP following readdir consumes the marker just once.
        cache.put_child(1, "found".into(), id(129), ttl);
        for _ in 0..2 {
            let entry = fs.try_lookup_sync(make_ctx(1), b"found").unwrap().unwrap();
            assert_eq!(entry.nodeid, id(129));
        }
        assert_eq!(cache.get_inode_any(id(129)).unwrap().lookup_count, 2);
        assert!(fs.should_skip_readdirplus_pin());
        assert_eq!(cache.snapshot().list_pressure_readbacks, 1);
        // A fresh RPC refresh or PLUS reference alone is not a demand readback.
        list(id(130));
        cache.inc_lookup(id(131), 1);
        cache.put_child(1, "refreshed".into(), id(130), ttl);
        assert!(fs.try_lookup_sync(make_ctx(1), b"refreshed").unwrap().is_ok());
        assert_eq!(cache.snapshot().list_pressure_readbacks, 1);

        // No unpinned victim. Keep the dirent but miss the stat. A later
        // READDIRPLUS commitment must still create its real kernel reference.
        for n in 1..=136 {
            if cache.has_inode(id(n)) && !cache.is_pinned_inode(id(n)) {
                cache.inc_lookup(id(n), 1);
            }
        }
        let skipped = list(id(137));
        assert_eq!((skipped.stat.ino, skipped.stat.size), (id(137), 9));
        assert_eq!(cache.cached_inode_count(), 128);
        assert!(!cache.has_inode(id(137)));
        cache.put_child(1, "cold".into(), id(137), ttl);
        assert!(fs.try_lookup_sync(make_ctx(1), b"cold").is_none());
        cache.inc_lookup_or_reinsert_at_epoch(
            skipped.stat, skipped.generation, skipped.ttl_ms, 1, Some(1),
        );
        assert_eq!(cache.get_inode_any(id(137)).unwrap().lookup_count, 1);
        list(id(138));
        assert!(!cache.has_inode(id(138)));
        assert_eq!(cache.cached_inode_count(), 129);
        assert_eq!(cache.snapshot().list_pressure_skipped, 2);

        // The existing retained LRU is part of the same 128-slot budget.
        for n in 1..=128 {
            fill(id(n) + 3, u64::from(n == 1));
        }
        fs.forget(id(1) + 3, 1);
        assert_eq!(cache.snapshot().forgotten_resident, 1);
        list(id(129) + 3);
        let snap = cache.snapshot();
        assert_eq!((snap.forgotten_resident, snap.forgotten_evictions), (0, 1));
        assert_eq!((snap.inodes, snap.evicted_inodes), (129 + 128, 9));

        // Fenced leases and ordinary requests keep the original 75% policy.
        for offset in [1, 2] {
            for n in 1..=128 {
                fill(id(n) + offset, 0);
            }
        }
        fs.record_server_stat(sample_stat(id(129) + 1, 3, 1), false);
        assert_eq!(cache.snapshot().evicted_inodes, 9 + 32);
        fs.fence_positive_lease();
        list(id(129) + 2);
        assert_eq!(cache.snapshot().evicted_inodes, 9 + 64);
        let metrics = fs.metrics.render_prometheus();
        for (name, value) in [
            ("admitted", 9), ("evictions", 9), ("skipped", 2), ("readbacks", 1),
        ] {
            assert!(metrics.contains(&format!("dtfs_fuse_meta_cache_list_pressure_{name}_total {value}\n")));
        }
    }

    #[tokio::test]
    async fn exclusive_forget_retains_only_bounded_verified_metadata_and_reclaims_it() {
        let mut fs = build_test_handler(1);
        activate_test_positive_cache(&mut fs);
        let ttl = Duration::from_secs(30);
        let insert = |cache: &MetaCache, mut stat: FileStat| {
            stat.xattr_hint = dtfs_client::XATTR_HINT_NONE;
            let ino = stat.ino;
            cache.upsert_inode_with_server_gen_returning_evicted(stat, 1, 2, ttl, 1, None);
            cache.backdate_inode_activity_for_test(ino, Duration::from_secs(31));
        };
        let cache = fs.meta_cache();
        insert(cache, sample_dir_stat(64, 2, 10));
        insert(cache, sample_stat(128, 7, 10));
        insert(cache, sample_stat(192, 8, 10));
        cache.put_child(64, "old".into(), 128, ttl);
        cache.put_child(64, "written".into(), 192, ttl);
        cache.put_negative(64, "absent".into(), ttl);
        cache.mark_dir_complete_with_ttl(64, ttl);
        cache.note_local_write(192, 9, 20);
        fs.forget(64, 1);
        fs.batch_forget(&[
            FuseForgetOne { nodeid: 128, nlookup: 1 },
            FuseForgetOne { nodeid: 192, nlookup: 1 },
        ]);
        let snap = cache.snapshot();
        assert_eq!((snap.inodes, snap.pinned, snap.forgotten_resident, snap.forgotten_dirs), (3, 0, 3, 1));
        assert_eq!(cache.pinned_inode_count(), 0);
        assert_eq!((snap.positive_names, snap.negative_names, snap.complete_dirs), (2, 0, 0));
        assert_eq!(cache.lookup_child(64, "old"), DirLookupResult::Miss);
        assert!(cache.get_fresh_inode(128).is_none());
        assert!(fs.try_lookup_sync(make_ctx(64), b"absent").is_none());
        assert!(fs.try_lookup_sync(make_ctx(64), b"written").is_none());
        let mut foreign = make_ctx(64);
        foreign.uid = 12345;
        assert!(fs.try_lookup_sync(foreign, b"old").is_none());
        let entry = fs.try_lookup_sync(make_ctx(64), b"old").unwrap().unwrap();
        assert_eq!((entry.nodeid, entry.entry_valid, entry.attr_valid), (128, 0, 0));
        assert_eq!(cache.get_inode_any(128).unwrap().lookup_count, 1);
        let snap = cache.snapshot();
        assert_eq!((snap.inodes, snap.pinned, snap.forgotten_resident, snap.repinned_total), (3, 1, 2, 1));
        cache.note_open(128, false);
        fs.forget(128, 1);
        assert!(cache.is_pinned_inode(128));
        cache.note_release(128, false);
        fs.finish_lookup_release(128, None);
        assert_eq!(cache.snapshot().forgotten_resident, 3);
        assert_eq!(cache.pinned_inode_count(), 0);
        fs.fence_positive_lease();
        assert!(fs.try_lookup_sync(make_ctx(64), b"old").is_none());
        fs.run_maintenance();
        let snap = cache.snapshot();
        assert_eq!((snap.inodes, snap.positive_names, snap.forgotten_evictions), (0, 0, 3));
        let metrics = fs.metrics.render_prometheus();
        assert!(metrics.contains("dtfs_fuse_meta_cache_forget_retained_total 4\n"));
        assert!(metrics.contains("dtfs_fuse_meta_cache_forget_repinned_total 1\n"));
        assert!(metrics.contains("dtfs_fuse_meta_cache_forget_evictions_total 3\n"));
        insert(cache, sample_stat(256, 1, 10));
        fs.forget(256, 1);
        assert_eq!(cache.cached_inode_count(), 0, "no retention after lease loss");

        let limited = MetaCache::new(MetaCacheConfig { max_inodes: 128, ..Default::default() });
        insert(&limited, sample_stat(64, 1, 1));
        insert(&limited, sample_dir_stat(128, 2, 1));
        limited.put_child(128, "remember".into(), 64, ttl);
        for ino in [64, 128] {
            assert!(limited.finish_forget(ino, Some(1), || Some(1)));
        }
        // Access the oldest entry, then admit a third inode. The directory
        // now has to be the victim, including its complete name side index.
        assert!(limited.lease_stat(64, 1, false, |_| true).is_some());
        insert(&limited, sample_stat(192, 1, 1));
        assert!(!limited.has_inode(128));
        assert!(limited.has_inode(64));
        assert!(limited.lease_child(128, "remember").is_none());
        assert_eq!(limited.cached_inode_count(), 2);
        for n in 4..=20 {
            insert(&limited, sample_stat(n * 64, 1, 1));
            assert!(limited.is_pinned_inode(n * 64), "must not reject new cold files");
        }
        assert_eq!(limited.snapshot().forgotten_resident, 0);
        assert_eq!(limited.pinned_inode_count(), 18);
        let full = MetaCache::new(MetaCacheConfig { max_inodes: 100_024_514, ..Default::default() });
        assert_eq!((1..=64).map(|i| full.retention_cap(i)).sum::<usize>(), 100_024_514);
        assert_eq!(full.retention_cap(2), full.retention_cap(64) + 1);
        assert_eq!(full.retention_cap(3), full.retention_cap(64));
    }

    #[tokio::test]
    async fn exclusive_positive_reuse_needs_continuous_authority_and_returns_zero_ttl() {
        use dtfs_proto_types::direct::{CoherenceLeaseReply, CoherenceMode as WireMode};
        let mut fs = build_test_handler(1);
        fs.cfg.exclusive_positive_cache = true;
        assert!(fs.cfg.validate_exclusive_positive_cache().is_err());
        fs.cfg.token = "test".to_owned();
        fs.cfg.exclusive = true;
        fs.cfg.clientd_config.local_backend = Some("/tmp/fixture".into());
        fs.cfg.coherence_endpoint = Some("http://127.0.0.1:1234".into());
        fs.cfg.validate_exclusive_positive_cache().unwrap();
        fs.promote_single_writer();
        fs.set_coherence_epoch(9);
        let now = lease_now();
        let claim = ClaimGrant { epoch: 27, granted: true, granted_flags: 1, lease_seconds: 120 };
        let reply = CoherenceLeaseReply {
            mount_id: 1, root_ino: 1, mode: WireMode::SingleWriter, lease_epoch: 9,
            coherence_seq: 300, lease_ttl_secs: 60, ..Default::default()
        };
        let new_window = || PositiveLease::new(1, 1, 1, now, &claim, now, &reply).unwrap();
        let cache = fs.meta_cache();
        for mut stat in [sample_dir_stat(1, 2, 1), sample_stat(42, 7, 10)] {
            stat.xattr_hint = dtfs_client::XATTR_HINT_NONE;
            let ino = stat.ino;
            cache.upsert_inode_with_server_gen_returning_evicted(
                stat, 1, 2, Duration::from_secs(30), 1, None,
            );
            cache.backdate_inode_activity_for_test(ino, Duration::from_secs(31));
        }
        cache.put_child(1, "old".into(), 42, Duration::from_nanos(1));
        let get = || fs.try_getattr_sync(make_ctx(42), FuseGetattrIn::default());
        assert!(get().is_none()); // No proof.
        fs.install_positive_lease(new_window());
        fs.metrics.coherence_stream_connected.store(1, Ordering::Release);
        fs.note_stream_activity(Duration::from_secs(45));
        assert!(get().is_none()); // Registration is not a heartbeat.
        fs.note_heartbeat(now, &reply);
        let out = get().unwrap().unwrap();
        assert_eq!((out.attr_valid, out.attr_valid_nsec, out.attr.size), (0, 0, 7));
        let sx = fs.try_statx_sync(make_ctx(42), FuseStatxIn::default()).unwrap().unwrap();
        assert_eq!((sx.attr_valid, sx.attr_valid_nsec), (0, 0));
        let force = FuseStatxIn { sx_flags: libc::AT_STATX_FORCE_SYNC as u32, ..Default::default() };
        assert!(fs.try_statx_sync(make_ctx(42), force).is_none());
        let entry = fs.try_lookup_sync(make_ctx(1), b"old").unwrap().unwrap();
        assert_eq!((entry.nodeid, entry.attr_valid, entry.entry_valid), (42, 0, 0));
        assert_eq!((entry.attr_valid_nsec, entry.entry_valid_nsec), (0, 0));
        assert_eq!(cache.get_inode_any(42).unwrap().lookup_count, 2);
        assert!(cache.get_fresh_inode(42).is_none(), "proof must not restamp TTL");
        let mut foreign = make_ctx(1);
        foreign.uid = 2000;
        assert!(fs.try_lookup_sync(foreign, b"old").is_none());
        cache.set_has_posix_acl(42, true);
        assert!(get().is_none());
        cache.set_has_posix_acl(42, false);
        cache.begin_inflight_local_mutation(42);
        assert!(get().is_none());
        cache.end_inflight_local_mutation(42);
        cache.remove_child(1, "old", false);
        assert!(fs.try_lookup_sync(make_ctx(1), b"old").is_none());
        assert_eq!(cache.get_inode_any(42).unwrap().lookup_count, 2);
        assert!(fs.metrics.render_prometheus().contains("dtfs_fuse_exclusive_positive_lookup_hits_total 1\n"));
        fs.fence_positive_lease();
        fs.note_stream_activity(Duration::from_secs(45));
        fs.note_heartbeat(lease_now(), &reply);
        assert!(get().is_none(), "reconnecting cannot restore the old proof");

        let second = 1_000_000_000;
        for fault in 0..6 {
            let window = new_window();
            window.stream_activity(now, 45);
            window.heartbeat(now, now, &reply);
            assert!(window.active(now, 9));
            match fault {
                0 => window.heartbeat(now, now, &CoherenceLeaseReply {
                    recall_pending: true, ..reply.clone()
                }),
                1 => window.claim(now, now, &ClaimGrant { epoch: 28, ..claim.clone() }),
                2 => window.observe_epoch(10),
                3 => window.stream_activity(now + 45*second, 45),
                4 => window.heartbeat(now, now, &CoherenceLeaseReply {
                    coherence_seq: 42, ..reply.clone()
                }),
                _ => window.heartbeat(now, now, &CoherenceLeaseReply {
                    mode: WireMode::SharedCoherent, ..reply.clone()
                }),
            }
            window.heartbeat(now, now, &reply);
            assert!(!window.active(now, 9));
        }
        let short = ClaimGrant { lease_seconds: 5, ..claim.clone() };
        let window = PositiveLease::new(1, 1, 1, now, &short, now, &reply).unwrap();
        window.stream_activity(now, 45);
        window.heartbeat(now, now, &reply);
        window.claim(now + 2*second, now + 5*second, &claim);
        assert!(!window.active(now + 5*second, 9), "late renewal crossed the old deadline");
    }

    #[tokio::test]
    async fn local_dir_mutated_absorbs_server_catchup_without_false_invalidation() {
        let fs = build_test_handler(FUSE_ROOT_ID);
        fs.promote_single_writer();
        fs.record_server_stat(sample_dir_stat(10, 2, 1000), false);

        // Local dir mutation advances mtime/ctime/nlink in-place and sets `local_dir_mutated`.
        fs.meta_cache.note_local_dir_mutation(10, 1, 2000);
        let prev = fs.meta_cache.get_fresh_inode(10).expect("dir stays fresh");
        assert!(prev.local_dir_mutated());
        assert_eq!(prev.stat.nlink, 3);

        // Authoritative server stat has slightly different timestamp (e.g. server clock 2050):
        // must be absorbed WITHOUT triggering `remote_data_changed` (no NOTIFY_INVAL_INODE!).
        let (_, remote_changed) =
            classify_server_stat_change(&prev, &sample_dir_stat(10, 3, 2050), 0, false, false);
        assert!(
            !remote_changed,
            "local_dir_mutated directory catchup must not fire NOTIFY_INVAL_INODE"
        );
        let absorbed = fs.record_server_stat(sample_dir_stat(10, 3, 2050), false);
        assert!(!absorbed.local_dir_mutated());
        assert_eq!(absorbed.stat.mtime_ns, 2050);

        // Subsequent remote mutation (when `local_dir_mutated == false`) MUST trigger invalidation.
        let (_, genuine_remote) =
            classify_server_stat_change(&absorbed, &sample_dir_stat(10, 4, 3000), 0, false, false);
        assert!(
            genuine_remote,
            "unmutated directory changed remotely must fire invalidation"
        );

        // If `invalidate_dir` explicitly invalidated the dir (remote coherence event),
        // `local_dir_mutated` is cleared so the next server stat also detects remote change.
        fs.meta_cache.note_local_dir_mutation(10, 0, 3500);
        fs.meta_cache.invalidate_dir(10);
        let after_inval = fs.meta_cache.get_inode_any(10).unwrap();
        assert!(!after_inval.local_dir_mutated());
        let (_, post_inval_remote) = classify_server_stat_change(
            &after_inval,
            &sample_dir_stat(10, 4, 4000),
            0,
            false,
            false,
        );
        assert!(post_inval_remote);
    }

    struct MiniMockFuse {
        open_calls: Arc<Mutex<Vec<u64>>>,
        unlink_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        batch_sizes: Arc<Mutex<Vec<usize>>>,
        closed_fhs: Arc<Mutex<Vec<u64>>>,
        setattr_calls: Arc<Mutex<Vec<(u64, u32, u32, u64, u64, u64)>>>,
        removexattr_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        getxattr_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        claim_release_calls: Arc<Mutex<Vec<(u64, u64)>>>,
        list_cookie_calls: Arc<Mutex<Vec<u64>>>,
        listxattr_calls: Arc<Mutex<Vec<u64>>>,
        lookup_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        inodes: Arc<Mutex<HashMap<u64, dtfs_client::pb::Stat>>>,
        children: Arc<Mutex<HashMap<(u64, Vec<u8>), u64>>>,
        xattrs: Arc<Mutex<HashMap<(u64, Vec<u8>), Vec<u8>>>>,
        next_ino: AtomicU64,
        next_fh: AtomicU64,
        batch_close_faults: Arc<Mutex<VecDeque<tonic::Status>>>,
        item_close_errnos: Arc<Mutex<HashMap<u64, VecDeque<i32>>>>,
        single_close_faults: Arc<Mutex<HashMap<u64, VecDeque<std::result::Result<i32, tonic::Status>>>>>,
        batch_inflight_now: Arc<AtomicUsize>,
        batch_inflight_peak: Arc<AtomicUsize>,
        batch_delay_ms: Arc<AtomicU64>,
        force_setattr_errno: Arc<std::sync::atomic::AtomicI32>,
        force_open_errno: Arc<std::sync::atomic::AtomicI32>,
        force_stat_errno: Arc<Mutex<HashMap<u64, i32>>>,
        setattr_delay_ms: Arc<AtomicU64>,
        xattr_delay_ms: Arc<AtomicU64>,
    }

    #[tonic::async_trait]
    impl dtfs_client::pb::fuse_server::Fuse for MiniMockFuse {
        async fn stat(
            &self,
            req: tonic::Request<dtfs_client::pb::StatRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::StatReply>, tonic::Status>
        {
            let ino = req.into_inner().ino;
            if let Some(&forced) = self.force_stat_errno.lock().unwrap().get(&ino) {
                return Ok(tonic::Response::new(dtfs_client::pb::StatReply {
                    errno: forced,
                    message: format!("forced stat errno {forced}"),
                    stat: None,
                }));
            }
            let inodes = self.inodes.lock().unwrap();
            let reply = match inodes.get(&ino).cloned() {
                Some(stat) => dtfs_client::pb::StatReply {
                    errno: 0,
                    message: String::new(),
                    stat: Some(stat),
                },
                None => dtfs_client::pb::StatReply {
                    errno: libc::ENOENT,
                    message: "not found".to_owned(),
                    stat: None,
                },
            };
            Ok(tonic::Response::new(reply))
        }
        async fn lookup(
            &self,
            req: tonic::Request<dtfs_client::pb::LookupRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::LookupReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.lookup_calls
                .lock()
                .unwrap()
                .push((inner.parent, inner.name.clone()));
            let child = self
                .children
                .lock()
                .unwrap()
                .get(&(inner.parent, inner.name))
                .copied();
            let reply = match child.and_then(|ino| self.inodes.lock().unwrap().get(&ino).cloned()) {
                Some(stat) => dtfs_client::pb::LookupReply {
                    errno: 0,
                    message: String::new(),
                    stat: Some(stat),
                },
                None => dtfs_client::pb::LookupReply {
                    errno: libc::ENOENT,
                    message: "not found".to_owned(),
                    stat: None,
                },
            };
            Ok(tonic::Response::new(reply))
        }
        async fn list(
            &self,
            _: tonic::Request<dtfs_client::pb::ListRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::ListReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn create_open(
            &self,
            req: tonic::Request<dtfs_client::pb::CreateOpenRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::CreateOpenReply>, tonic::Status>
        {
            let inner = req.into_inner();
            let existing = self
                .children
                .lock()
                .unwrap()
                .get(&(inner.parent, inner.name.clone()))
                .copied();
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            if let Some(ino) = existing {
                let stat = self.inodes.lock().unwrap().get(&ino).cloned();
                return Ok(tonic::Response::new(dtfs_client::pb::CreateOpenReply {
                    errno: 0,
                    message: String::new(),
                    stat,
                    fh,
                    created: false,
                }));
            }
            let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
            let ts = now_ns();
            let stat = dtfs_client::pb::Stat {
                ino,
                size: 0,
                mode: libc::S_IFREG | (inner.mode & 0o7777),
                uid: inner.uid as u32,
                gid: inner.gid as u32,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 1,
            };
            self.inodes.lock().unwrap().insert(ino, stat.clone());
            self.children
                .lock()
                .unwrap()
                .insert((inner.parent, inner.name), ino);
            Ok(tonic::Response::new(dtfs_client::pb::CreateOpenReply {
                errno: 0,
                message: String::new(),
                stat: Some(stat),
                fh,
                created: true,
            }))
        }
        async fn mkdir(
            &self,
            _: tonic::Request<dtfs_client::pb::MkdirRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::MkdirReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn mknod(
            &self,
            _: tonic::Request<dtfs_client::pb::MknodRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::MknodReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn symlink(
            &self,
            _: tonic::Request<dtfs_client::pb::SymlinkRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::SymlinkReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn readlink(
            &self,
            _: tonic::Request<dtfs_client::pb::ReadlinkRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::ReadlinkReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn open(
            &self,
            req: tonic::Request<dtfs_client::pb::OpenRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::OpenReply>, tonic::Status>
        {
            let ino = req.into_inner().ino;
            self.open_calls.lock().unwrap().push(ino);
            let forced = self.force_open_errno.load(Ordering::Acquire);
            if forced != 0 {
                return Ok(tonic::Response::new(dtfs_client::pb::OpenReply {
                    errno: forced,
                    message: format!("forced open errno {forced}"),
                    fh: 0,
                }));
            }
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            Ok(tonic::Response::new(dtfs_client::pb::OpenReply {
                errno: 0,
                message: String::new(),
                fh,
            }))
        }
        async fn close(
            &self,
            req: tonic::Request<dtfs_client::pb::CloseRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::CloseReply>, tonic::Status>
        {
            let fh = req.into_inner().fh;
            if let Some(fault) = self
                .single_close_faults
                .lock()
                .unwrap()
                .get_mut(&fh)
                .and_then(VecDeque::pop_front)
            {
                match fault {
                    Ok(errno) => {
                        return Ok(tonic::Response::new(dtfs_client::pb::CloseReply {
                            errno,
                            message: format!("injected close errno {errno}"),
                        }));
                    }
                    Err(status) => return Err(status),
                }
            }
            self.closed_fhs.lock().unwrap().push(fh);
            Ok(tonic::Response::new(dtfs_client::pb::CloseReply {
                errno: 0,
                message: String::new(),
            }))
        }
        async fn truncate(
            &self,
            req: tonic::Request<dtfs_client::pb::TruncateRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::TruncateReply>, tonic::Status>
        {
            let inner = req.into_inner();
            let mut inodes = self.inodes.lock().unwrap();
            let stat = if let Some(st) = inodes.get_mut(&inner.ino) {
                st.size = inner.size;
                let ts = now_ns();
                st.mtime_ns = ts;
                st.ctime_ns = ts;
                Some(st.clone())
            } else {
                None
            };
            Ok(tonic::Response::new(dtfs_client::pb::TruncateReply {
                errno: if stat.is_some() { 0 } else { libc::ENOENT },
                message: String::new(),
                stat,
            }))
        }
        async fn set_attr(
            &self,
            req: tonic::Request<dtfs_client::pb::SetAttrRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::SetAttrReply>, tonic::Status>
        {
            let inner = req.into_inner();
            let delay = self.setattr_delay_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.setattr_calls.lock().unwrap().push((
                inner.ino,
                inner.valid,
                inner.mode,
                inner.size,
                inner.atime_ns,
                inner.mtime_ns,
            ));
            let forced = self.force_setattr_errno.load(Ordering::Acquire);
            if forced != 0 {
                return Ok(tonic::Response::new(dtfs_client::pb::SetAttrReply {
                    errno: forced,
                    message: format!("forced setattr errno {forced}"),
                    stat: None,
                }));
            }
            let mut inodes = self.inodes.lock().unwrap();
            let stat = if let Some(st) = inodes.get_mut(&inner.ino) {
                if (inner.valid & 1) != 0 {
                    st.mode = (st.mode & libc::S_IFMT) | (inner.mode & 0o7777);
                }
                if (inner.valid & 2) != 0 {
                    st.uid = inner.uid;
                }
                if (inner.valid & 4) != 0 {
                    st.gid = inner.gid;
                }
                if (inner.valid & 8) != 0 {
                    st.size = inner.size;
                }
                if (inner.valid & 16) != 0 {
                    st.atime_ns = inner.atime_ns;
                }
                if (inner.valid & 32) != 0 {
                    st.mtime_ns = inner.mtime_ns;
                }
                st.ctime_ns = now_ns();
                Some(st.clone())
            } else {
                None
            };
            Ok(tonic::Response::new(dtfs_client::pb::SetAttrReply {
                errno: if stat.is_some() { 0 } else { libc::ENOENT },
                message: String::new(),
                stat,
            }))
        }
        async fn unlink(
            &self,
            req: tonic::Request<dtfs_client::pb::UnlinkRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::UnlinkReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.unlink_calls
                .lock()
                .unwrap()
                .push((inner.parent, inner.name.clone()));
            if let Some(ino) = self
                .children
                .lock()
                .unwrap()
                .remove(&(inner.parent, inner.name))
            {
                if let Some(st) = self.inodes.lock().unwrap().get_mut(&ino) {
                    st.nlink = st.nlink.saturating_sub(1);
                }
            }
            Ok(tonic::Response::new(dtfs_client::pb::UnlinkReply {
                errno: 0,
                message: String::new(),
            }))
        }
        async fn rename(
            &self,
            _: tonic::Request<dtfs_client::pb::RenameRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::RenameReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn link(
            &self,
            _: tonic::Request<dtfs_client::pb::LinkRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::LinkReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn flush(
            &self,
            _: tonic::Request<dtfs_client::pb::FlushRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::FlushReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn fsync(
            &self,
            _: tonic::Request<dtfs_client::pb::FsyncRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::FsyncReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn fallocate(
            &self,
            _: tonic::Request<dtfs_client::pb::FallocateRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::FallocateReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn lseek(
            &self,
            _: tonic::Request<dtfs_client::pb::LseekRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::LseekReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn access(
            &self,
            _: tonic::Request<dtfs_client::pb::AccessRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::AccessReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn stat_fs(
            &self,
            _: tonic::Request<dtfs_client::pb::StatFsRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::StatFsReply>, tonic::Status>
        {
            Ok(tonic::Response::new(dtfs_client::pb::StatFsReply {
                errno: 0,
                message: String::new(),
                blocks: 1_048_576,
                bfree: 524_288,
                bavail: 524_288,
                files: 1_000_000,
                ffree: 999_000,
                bsize: 4096,
                namelen: 255,
            }))
        }
        async fn get_xattr(
            &self,
            req: tonic::Request<dtfs_client::pb::XattrRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::XattrReply>, tonic::Status>
        {
            let inner = req.into_inner();
            let delay = self.xattr_delay_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.getxattr_calls
                .lock()
                .unwrap()
                .push((inner.ino, inner.name.clone()));
            let val = self
                .xattrs
                .lock()
                .unwrap()
                .get(&(inner.ino, inner.name))
                .cloned();
            let reply = match val {
                Some(v) => dtfs_client::pb::XattrReply {
                    errno: 0,
                    message: String::new(),
                    value: v,
                },
                None => dtfs_client::pb::XattrReply {
                    errno: libc::ENODATA,
                    message: "missing".to_owned(),
                    value: Vec::new(),
                },
            };
            Ok(tonic::Response::new(reply))
        }
        async fn set_xattr(
            &self,
            req: tonic::Request<dtfs_client::pb::XattrSetRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::XattrOpReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.xattrs
                .lock()
                .unwrap()
                .insert((inner.ino, inner.name), inner.value);
            Ok(tonic::Response::new(dtfs_client::pb::XattrOpReply {
                errno: 0,
                message: String::new(),
            }))
        }
        async fn list_xattr(
            &self,
            req: tonic::Request<dtfs_client::pb::XattrRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::XattrListReply>, tonic::Status>
        {
            let ino = req.into_inner().ino;
            let delay = self.xattr_delay_ms.load(Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            self.listxattr_calls.lock().unwrap().push(ino);
            let names: Vec<Vec<u8>> = self
                .xattrs
                .lock()
                .unwrap()
                .keys()
                .filter(|(k_ino, _)| *k_ino == ino)
                .map(|(_, name)| name.clone())
                .collect();
            Ok(tonic::Response::new(dtfs_client::pb::XattrListReply {
                errno: 0,
                message: String::new(),
                names,
            }))
        }
        async fn remove_xattr(
            &self,
            req: tonic::Request<dtfs_client::pb::XattrRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::XattrOpReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.removexattr_calls
                .lock()
                .unwrap()
                .push((inner.ino, inner.name.clone()));
            let removed = self
                .xattrs
                .lock()
                .unwrap()
                .remove(&(inner.ino, inner.name))
                .is_some();
            Ok(tonic::Response::new(dtfs_client::pb::XattrOpReply {
                errno: if removed { 0 } else { libc::ENODATA },
                message: String::new(),
            }))
        }
        async fn get_acl(
            &self,
            _: tonic::Request<dtfs_client::pb::AclRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::AclReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn set_acl(
            &self,
            _: tonic::Request<dtfs_client::pb::AclSetRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::AclReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn snapshot_create(
            &self,
            _: tonic::Request<dtfs_client::pb::SnapshotCreateRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::SnapshotOpReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn snapshot_list(
            &self,
            _: tonic::Request<dtfs_client::pb::SnapshotListRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::SnapshotListReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn snapshot_delete(
            &self,
            _: tonic::Request<dtfs_client::pb::SnapshotDeleteRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::SnapshotOpReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn clone(
            &self,
            _: tonic::Request<dtfs_client::pb::CloneRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::CloneReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn status(
            &self,
            _: tonic::Request<dtfs_client::pb::StatusRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::StatusReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn who_am_i(
            &self,
            _: tonic::Request<dtfs_client::pb::WhoAmIRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::WhoAmIReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn claim(
            &self,
            _: tonic::Request<dtfs_client::pb::ClaimRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::ClaimReply>, tonic::Status>
        {
            Ok(tonic::Response::new(dtfs_client::pb::ClaimReply {
                errno: 0,
                message: String::new(),
                epoch: 7,
                lease_seconds: 60,
                granted_flags: 1,
            }))
        }
        async fn claim_release(
            &self,
            req: tonic::Request<dtfs_client::pb::ClaimReleaseRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::ClaimReleaseReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.claim_release_calls
                .lock()
                .unwrap()
                .push((inner.ino, inner.mount));
            Ok(tonic::Response::new(dtfs_client::pb::ClaimReleaseReply {
                errno: 0,
                message: String::new(),
            }))
        }
        async fn metadata_batch(
            &self,
            req: tonic::Request<dtfs_client::pb::MetadataBatchRequest>,
        ) -> std::result::Result<
            tonic::Response<dtfs_client::pb::MetadataBatchReply>,
            tonic::Status,
        > {
            use dtfs_client::pb::metadata_op::Op;
            let ops = req.into_inner().ops;
            let is_close_only = !ops.is_empty()
                && ops.iter().all(|o| matches!(o.op, Some(Op::Close(_))));
            if is_close_only {
                let now_in = self.batch_inflight_now.fetch_add(1, Ordering::AcqRel) + 1;
                self.batch_inflight_peak.fetch_max(now_in, Ordering::AcqRel);
                let delay = self.batch_delay_ms.load(Ordering::Relaxed);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if let Some(status) = self.batch_close_faults.lock().unwrap().pop_front() {
                    self.batch_inflight_now.fetch_sub(1, Ordering::AcqRel);
                    return Err(status);
                }
            }
            self.batch_sizes.lock().unwrap().push(ops.len());
            let mut results = Vec::with_capacity(ops.len());
            for op in ops {
                let res = match op.op {
                    Some(Op::Close(c)) => {
                        let injected = self
                            .item_close_errnos
                            .lock()
                            .unwrap()
                            .get_mut(&c.fh)
                            .and_then(VecDeque::pop_front);
                        if let Some(errno) = injected {
                            dtfs_client::pb::MetadataOpResult {
                                errno,
                                message: format!("injected errno {errno}"),
                                stat: None,
                                fh: 0,
                                created: false,
                            }
                        } else {
                            self.closed_fhs.lock().unwrap().push(c.fh);
                            dtfs_client::pb::MetadataOpResult::default()
                        }
                    }
                    Some(Op::CreateOpen(inner)) => {
                        let existing = self
                            .children
                            .lock()
                            .unwrap()
                            .get(&(inner.parent, inner.name.clone()))
                            .copied();
                        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                        if let Some(ino) = existing {
                            let stat = self.inodes.lock().unwrap().get(&ino).cloned();
                            dtfs_client::pb::MetadataOpResult {
                                errno: 0,
                                message: String::new(),
                                stat,
                                fh,
                                created: false,
                            }
                        } else {
                            let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
                            let ts = now_ns();
                            let stat = dtfs_client::pb::Stat {
                                ino,
                                size: 0,
                                mode: libc::S_IFREG | (inner.mode & 0o7777),
                                uid: inner.uid as u32,
                                gid: inner.gid as u32,
                                nlink: 1,
                                kind: 1,
                                rdev: 0,
                                atime_ns: ts,
                                mtime_ns: ts,
                                ctime_ns: ts,
                                generation: 1,
                                xattr_hint: 1,
                            };
                            self.inodes.lock().unwrap().insert(ino, stat.clone());
                            self.children
                                .lock()
                                .unwrap()
                                .insert((inner.parent, inner.name), ino);
                            dtfs_client::pb::MetadataOpResult {
                                errno: 0,
                                message: String::new(),
                                stat: Some(stat),
                                fh,
                                created: true,
                            }
                        }
                    }
                    Some(Op::Mkdir(inner)) => {
                        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
                        let ts = now_ns();
                        let stat = dtfs_client::pb::Stat {
                            ino,
                            size: 0,
                            mode: libc::S_IFDIR | (inner.mode & 0o7777),
                            uid: inner.uid as u32,
                            gid: inner.gid as u32,
                            nlink: 2,
                            kind: 2,
                            rdev: 0,
                            atime_ns: ts,
                            mtime_ns: ts,
                            ctime_ns: ts,
                            generation: 1,
                            xattr_hint: 1,
                        };
                        self.inodes.lock().unwrap().insert(ino, stat.clone());
                        self.children
                            .lock()
                            .unwrap()
                            .insert((inner.parent, inner.name), ino);
                        dtfs_client::pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(stat),
                            fh: 0,
                            created: false,
                        }
                    }
                    Some(Op::Mknod(inner)) => {
                        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
                        let ts = now_ns();
                        let stat = dtfs_client::pb::Stat {
                            ino,
                            size: 0,
                            mode: inner.mode,
                            uid: if inner.set_owner { inner.uid as u32 } else { 0 },
                            gid: if inner.set_owner { inner.gid as u32 } else { 0 },
                            nlink: 1,
                            kind: 1,
                            rdev: inner.rdev,
                            atime_ns: ts,
                            mtime_ns: ts,
                            ctime_ns: ts,
                            generation: 1,
                            xattr_hint: 1,
                        };
                        self.inodes.lock().unwrap().insert(ino, stat.clone());
                        self.children
                            .lock()
                            .unwrap()
                            .insert((inner.parent, inner.name), ino);
                        dtfs_client::pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(stat),
                            fh: 0,
                            created: false,
                        }
                    }
                    Some(Op::Symlink(inner)) => {
                        let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
                        let ts = now_ns();
                        let stat = dtfs_client::pb::Stat {
                            ino,
                            size: inner.target.len() as u64,
                            mode: libc::S_IFLNK | 0o777,
                            uid: if inner.set_owner { inner.uid as u32 } else { 0 },
                            gid: if inner.set_owner { inner.gid as u32 } else { 0 },
                            nlink: 1,
                            kind: 3,
                            rdev: 0,
                            atime_ns: ts,
                            mtime_ns: ts,
                            ctime_ns: ts,
                            generation: 1,
                            xattr_hint: 1,
                        };
                        self.inodes.lock().unwrap().insert(ino, stat.clone());
                        self.children
                            .lock()
                            .unwrap()
                            .insert((inner.parent, inner.name), ino);
                        dtfs_client::pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(stat),
                            fh: 0,
                            created: false,
                        }
                    }
                    Some(Op::Unlink(inner)) => {
                        self.unlink_calls
                            .lock()
                            .unwrap()
                            .push((inner.parent, inner.name.clone()));
                        if let Some(ino) = self
                            .children
                            .lock()
                            .unwrap()
                            .remove(&(inner.parent, inner.name))
                        {
                            if let Some(st) = self.inodes.lock().unwrap().get_mut(&ino) {
                                st.nlink = st.nlink.saturating_sub(1);
                            }
                        }
                        dtfs_client::pb::MetadataOpResult::default()
                    }
                    Some(Op::Rename(inner)) => {
                        let mut children = self.children.lock().unwrap();
                        if let Some(ino) = children.remove(&(inner.old_parent, inner.old_name)) {
                            children.insert((inner.new_parent, inner.new_name), ino);
                            dtfs_client::pb::MetadataOpResult::default()
                        } else {
                            dtfs_client::pb::MetadataOpResult {
                                errno: libc::ENOENT,
                                message: "missing".to_owned(),
                                ..Default::default()
                            }
                        }
                    }
                    Some(Op::Link(inner)) => {
                        let mut inodes = self.inodes.lock().unwrap();
                        if let Some(st) = inodes.get_mut(&inner.ino) {
                            st.nlink = st.nlink.saturating_add(1);
                            let cloned = st.clone();
                            drop(inodes);
                            self.children
                                .lock()
                                .unwrap()
                                .insert((inner.new_parent, inner.new_name), inner.ino);
                            dtfs_client::pb::MetadataOpResult {
                                errno: 0,
                                message: String::new(),
                                stat: Some(cloned),
                                fh: 0,
                                created: false,
                            }
                        } else {
                            dtfs_client::pb::MetadataOpResult {
                                errno: libc::ENOENT,
                                message: "missing".to_owned(),
                                ..Default::default()
                            }
                        }
                    }
                    Some(Op::SetAttr(inner)) => {
                        self.setattr_calls.lock().unwrap().push((
                            inner.ino,
                            inner.valid,
                            inner.mode,
                            inner.size,
                            inner.atime_ns,
                            inner.mtime_ns,
                        ));
                        let forced = self.force_setattr_errno.load(Ordering::Acquire);
                        if forced != 0 {
                            dtfs_client::pb::MetadataOpResult {
                                errno: forced,
                                message: format!("forced setattr errno {forced}"),
                                ..Default::default()
                            }
                        } else {
                            let mut inodes = self.inodes.lock().unwrap();
                            let stat = if let Some(st) = inodes.get_mut(&inner.ino) {
                                if (inner.valid & 1) != 0 {
                                    st.mode = (st.mode & libc::S_IFMT) | (inner.mode & 0o7777);
                                }
                                if (inner.valid & 2) != 0 {
                                    st.uid = inner.uid;
                                }
                                if (inner.valid & 4) != 0 {
                                    st.gid = inner.gid;
                                }
                                if (inner.valid & 8) != 0 {
                                    st.size = inner.size;
                                }
                                if (inner.valid & 16) != 0 {
                                    st.atime_ns = inner.atime_ns;
                                }
                                if (inner.valid & 32) != 0 {
                                    st.mtime_ns = inner.mtime_ns;
                                }
                                st.ctime_ns = now_ns();
                                Some(st.clone())
                            } else {
                                None
                            };
                            dtfs_client::pb::MetadataOpResult {
                                errno: if stat.is_some() { 0 } else { libc::ENOENT },
                                message: String::new(),
                                stat,
                                fh: 0,
                                created: false,
                            }
                        }
                    }
                    None => dtfs_client::pb::MetadataOpResult {
                        errno: libc::EINVAL,
                        message: "empty op".to_owned(),
                        ..Default::default()
                    },
                };
                results.push(res);
            }
            if is_close_only {
                self.batch_inflight_now.fetch_sub(1, Ordering::AcqRel);
            }
            Ok(tonic::Response::new(dtfs_client::pb::MetadataBatchReply {
                errno: 0,
                message: String::new(),
                results,
            }))
        }
        async fn admin_rpc(
            &self,
            _: tonic::Request<dtfs_client::pb::AdminRpcRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::AdminRpcReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        type MountPrefetchStream = Pin<
            Box<
                dyn tokio_stream::Stream<
                        Item = std::result::Result<
                            dtfs_client::pb::MountPrefetchItem,
                            tonic::Status,
                        >,
                    > + Send
                    + 'static,
            >,
        >;
        async fn mount_prefetch(
            &self,
            _: tonic::Request<dtfs_client::pb::MountPrefetchRequest>,
        ) -> std::result::Result<tonic::Response<Self::MountPrefetchStream>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn tmpfile(
            &self,
            req: tonic::Request<dtfs_client::pb::TmpfileRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::CreateOpenReply>, tonic::Status>
        {
            let inner = req.into_inner();
            let ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
            let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
            let ts = now_ns();
            let stat = dtfs_client::pb::Stat {
                ino,
                size: 0,
                mode: libc::S_IFREG | (inner.mode & 0o7777),
                uid: 1000,
                gid: 1000,
                nlink: 0,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 1,
            };
            self.inodes.lock().unwrap().insert(ino, stat.clone());
            Ok(tonic::Response::new(dtfs_client::pb::CreateOpenReply {
                errno: 0,
                message: String::new(),
                stat: Some(stat),
                fh,
                created: true,
            }))
        }
        async fn clone_file(
            &self,
            _: tonic::Request<dtfs_client::pb::CloneFileRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::StatReply>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn list_cookie(
            &self,
            req: tonic::Request<dtfs_client::pb::ListCookieRequest>,
        ) -> std::result::Result<tonic::Response<dtfs_client::pb::ListCookieReply>, tonic::Status>
        {
            let inner = req.into_inner();
            self.list_cookie_calls.lock().unwrap().push(inner.ino);
            let children = self.children.lock().unwrap();
            let inodes = self.inodes.lock().unwrap();
            let mut rows: Vec<(String, dtfs_client::pb::Stat)> = children
                .iter()
                .filter(|&((p, _), _)| *p == inner.ino)
                .filter_map(|((_, name), child_ino)| {
                    let st = inodes.get(child_ino)?.clone();
                    Some((String::from_utf8_lossy(name).into_owned(), st))
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            let mut entries = Vec::new();
            let mut next_cookie = inner.cookie;
            for (idx, (name, st)) in rows.into_iter().enumerate() {
                let cookie = (idx as u64) + 1;
                if cookie <= inner.cookie {
                    continue;
                }
                next_cookie = cookie;
                entries.push(dtfs_client::pb::ListCookieEntry {
                    cookie,
                    name,
                    stat: Some(st),
                });
            }
            Ok(tonic::Response::new(dtfs_client::pb::ListCookieReply {
                errno: 0,
                message: String::new(),
                entries,
                next_cookie,
                eof: true,
            }))
        }
    }

    struct RichMockState {
        endpoint: String,
        open_calls: Arc<Mutex<Vec<u64>>>,
        closed_fhs: Arc<Mutex<Vec<u64>>>,
        batch_sizes: Arc<Mutex<Vec<usize>>>,
        setattr_calls: Arc<Mutex<Vec<(u64, u32, u32, u64, u64, u64)>>>,
        removexattr_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        getxattr_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        listxattr_calls: Arc<Mutex<Vec<u64>>>,
        lookup_calls: Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        claim_release_calls: Arc<Mutex<Vec<(u64, u64)>>>,
        list_cookie_calls: Arc<Mutex<Vec<u64>>>,
        inodes: Arc<Mutex<HashMap<u64, dtfs_client::pb::Stat>>>,
        children: Arc<Mutex<HashMap<(u64, Vec<u8>), u64>>>,
        xattrs: Arc<Mutex<HashMap<(u64, Vec<u8>), Vec<u8>>>>,
        force_setattr_errno: Arc<std::sync::atomic::AtomicI32>,
        force_open_errno: Arc<std::sync::atomic::AtomicI32>,
        force_stat_errno: Arc<Mutex<HashMap<u64, i32>>>,
        setattr_delay_ms: Arc<AtomicU64>,
        xattr_delay_ms: Arc<AtomicU64>,
        batch_close_faults: Arc<Mutex<VecDeque<tonic::Status>>>,
        _stop: oneshot::Sender<()>,
    }

    async fn spawn_rich_mock() -> RichMockState {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open_calls = Arc::new(Mutex::new(Vec::new()));
        let closed_fhs = Arc::new(Mutex::new(Vec::new()));
        let batch_sizes = Arc::new(Mutex::new(Vec::new()));
        let setattr_calls = Arc::new(Mutex::new(Vec::new()));
        let removexattr_calls = Arc::new(Mutex::new(Vec::new()));
        let getxattr_calls = Arc::new(Mutex::new(Vec::new()));
        let listxattr_calls = Arc::new(Mutex::new(Vec::new()));
        let lookup_calls = Arc::new(Mutex::new(Vec::new()));
        let claim_release_calls = Arc::new(Mutex::new(Vec::new()));
        let list_cookie_calls = Arc::new(Mutex::new(Vec::new()));
        let inodes = Arc::new(Mutex::new(HashMap::new()));
        let children = Arc::new(Mutex::new(HashMap::new()));
        let xattrs = Arc::new(Mutex::new(HashMap::new()));
        let force_setattr_errno = Arc::new(std::sync::atomic::AtomicI32::new(0));
        let force_open_errno = Arc::new(std::sync::atomic::AtomicI32::new(0));
        let force_stat_errno = Arc::new(Mutex::new(HashMap::new()));
        let setattr_delay_ms = Arc::new(AtomicU64::new(0));
        let xattr_delay_ms = Arc::new(AtomicU64::new(0));
        let batch_close_faults = Arc::new(Mutex::new(VecDeque::new()));
        let ts = now_ns();
        inodes.lock().unwrap().insert(
            1,
            dtfs_client::pb::Stat {
                ino: 1,
                size: 0,
                mode: libc::S_IFDIR | 0o755,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
                nlink: 2,
                kind: 2,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 0,
            },
        );
        let svc = MiniMockFuse {
            open_calls: Arc::clone(&open_calls),
            unlink_calls: Arc::new(Mutex::new(Vec::new())),
            batch_sizes: Arc::clone(&batch_sizes),
            closed_fhs: Arc::clone(&closed_fhs),
            setattr_calls: Arc::clone(&setattr_calls),
            removexattr_calls: Arc::clone(&removexattr_calls),
            getxattr_calls: Arc::clone(&getxattr_calls),
            claim_release_calls: Arc::clone(&claim_release_calls),
            list_cookie_calls: Arc::clone(&list_cookie_calls),
            listxattr_calls: Arc::clone(&listxattr_calls),
            lookup_calls: Arc::clone(&lookup_calls),
            inodes: Arc::clone(&inodes),
            children: Arc::clone(&children),
            xattrs: Arc::clone(&xattrs),
            next_ino: AtomicU64::new(100),
            next_fh: AtomicU64::new(500),
            batch_close_faults: Arc::clone(&batch_close_faults),
            item_close_errnos: Arc::new(Mutex::new(HashMap::new())),
            single_close_faults: Arc::new(Mutex::new(HashMap::new())),
            batch_inflight_now: Arc::new(AtomicUsize::new(0)),
            batch_inflight_peak: Arc::new(AtomicUsize::new(0)),
            batch_delay_ms: Arc::new(AtomicU64::new(0)),
            force_setattr_errno: Arc::clone(&force_setattr_errno),
            force_open_errno: Arc::clone(&force_open_errno),
            force_stat_errno: Arc::clone(&force_stat_errno),
            setattr_delay_ms: Arc::clone(&setattr_delay_ms),
            xattr_delay_ms: Arc::clone(&xattr_delay_ms),
        };
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = tonic::transport::Server::builder()
                .add_service(dtfs_client::pb::fuse_server::FuseServer::new(svc))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = rx.await;
                })
                .await;
        });
        RichMockState {
            endpoint: format!("http://{addr}"),
            open_calls,
            closed_fhs,
            batch_sizes,
            setattr_calls,
            removexattr_calls,
            getxattr_calls,
            listxattr_calls,
            lookup_calls,
            claim_release_calls,
            list_cookie_calls,
            inodes,
            children,
            xattrs,
            force_setattr_errno,
            force_open_errno,
            force_stat_errno,
            setattr_delay_ms,
            xattr_delay_ms,
            batch_close_faults,
            _stop: tx,
        }
    }

    async fn spawn_mini_mock() -> (
        String,
        Arc<Mutex<Vec<u64>>>,
        Arc<Mutex<Vec<(u64, Vec<u8>)>>>,
        Arc<Mutex<Vec<usize>>>,
        Arc<Mutex<Vec<u64>>>,
        oneshot::Sender<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open_calls = Arc::new(Mutex::new(Vec::new()));
        let unlink_calls = Arc::new(Mutex::new(Vec::new()));
        let batch_sizes = Arc::new(Mutex::new(Vec::new()));
        let closed_fhs = Arc::new(Mutex::new(Vec::new()));
        let svc = MiniMockFuse {
            open_calls: Arc::clone(&open_calls),
            unlink_calls: Arc::clone(&unlink_calls),
            batch_sizes: Arc::clone(&batch_sizes),
            closed_fhs: Arc::clone(&closed_fhs),
            setattr_calls: Arc::new(Mutex::new(Vec::new())),
            removexattr_calls: Arc::new(Mutex::new(Vec::new())),
            getxattr_calls: Arc::new(Mutex::new(Vec::new())),
            claim_release_calls: Arc::new(Mutex::new(Vec::new())),
            list_cookie_calls: Arc::new(Mutex::new(Vec::new())),
            listxattr_calls: Arc::new(Mutex::new(Vec::new())),
            lookup_calls: Arc::new(Mutex::new(Vec::new())),
            inodes: Arc::new(Mutex::new(HashMap::new())),
            children: Arc::new(Mutex::new(HashMap::new())),
            xattrs: Arc::new(Mutex::new(HashMap::new())),
            next_ino: AtomicU64::new(100),
            next_fh: AtomicU64::new(500),
            batch_close_faults: Arc::new(Mutex::new(VecDeque::new())),
            item_close_errnos: Arc::new(Mutex::new(HashMap::new())),
            single_close_faults: Arc::new(Mutex::new(HashMap::new())),
            batch_inflight_now: Arc::new(AtomicUsize::new(0)),
            batch_inflight_peak: Arc::new(AtomicUsize::new(0)),
            batch_delay_ms: Arc::new(AtomicU64::new(0)),
            force_setattr_errno: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            force_open_errno: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            force_stat_errno: Arc::new(Mutex::new(HashMap::new())),
            setattr_delay_ms: Arc::new(AtomicU64::new(0)),
            xattr_delay_ms: Arc::new(AtomicU64::new(0)),
        };
        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = tonic::transport::Server::builder()
                .add_service(dtfs_client::pb::fuse_server::FuseServer::new(svc))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = rx.await;
                })
                .await;
        });
        (
            format!("http://{addr}"),
            open_calls,
            unlink_calls,
            batch_sizes,
            closed_fhs,
            tx,
        )
    }

    fn build_test_handler_with_endpoint(endpoint: &str, writeback_cache: bool) -> DtfsFuseV2 {
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                endpoint,
                String::new(),
                Duration::from_secs(5),
                1,
                8,
                rt_handle,
            )
            .expect("client"),
        );
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let data_plane = Arc::new(DirectDataPlane::external(Arc::new(Dtf1DataClient::new(
            addr,
            String::new(),
            1,
        ))));
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = writeback_cache;
        DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    #[tokio::test]
    async fn close_batcher_coalesces_batches_and_drain_waits_for_completion() {
        let (endpoint, _opens, _unlinks, batch_sizes, closed_fhs, _stop) = spawn_mini_mock().await;
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &endpoint,
                String::new(),
                Duration::from_secs(5),
                1,
                8,
                rt_handle.clone(),
            )
            .expect("client"),
        );
        let metrics = Arc::new(FuseV2Metrics::new());
        let batcher = CloseBatcher::new(meta, metrics);
        assert!(!batcher.is_active());
        assert!(!batcher.enqueue(1));

        batcher.start(&rt_handle);
        assert!(batcher.is_active());

        // Enqueue 100 handles -> should coalesce into <= 3 MetadataBatch RPCs (max 64 per batch).
        for fh in 1..=100u64 {
            assert!(batcher.enqueue(fh));
        }
        batcher.drain().await;

        let mut got = closed_fhs.lock().unwrap().clone();
        got.sort_unstable();
        let expected: Vec<u64> = (1..=100u64).collect();
        assert_eq!(got, expected, "all 100 handles must be closed after drain()");

        let sizes = batch_sizes.lock().unwrap().clone();
        assert!(
            !sizes.is_empty() && sizes.len() <= 3,
            "expected coalesced MetadataBatch RPCs, got batch sizes {:?}",
            sizes
        );
        assert!(sizes.iter().all(|&n| n <= CLOSE_BATCH_MAX_ITEMS));

        batcher.stop_and_drain().await;
        assert!(!batcher.enqueue(999));
    }

    #[tokio::test]
    async fn try_open_sync_lazy_open_unlink_pinning_and_recall() {
        let (endpoint, open_calls, unlink_calls, _batch_sizes, closed_fhs, _stop) =
            spawn_mini_mock().await;
        let fs = build_test_handler_with_endpoint(&endpoint, true);
        fs.start_close_batcher(&tokio::runtime::Handle::current());

        // Seed parent root dir and two regular files.
        fs.record_server_stat(sample_dir_stat(1, 2, 100), false);
        fs.record_server_stat(sample_stat(50, 4096, 100), false);
        fs.record_server_stat(sample_stat(51, 2048, 100), false);
        fs.put_child_cached(1, "victim.txt".to_owned(), 50);
        fs.put_child_cached(1, "pinned_on_recall.txt".to_owned(), 51);
        fs.meta_cache.mark_dir_complete(1);
        fs.meta_cache.set_no_security_xattrs(50, true);

        // 1. Zero-RPC O_RDONLY open via try_open_sync -> 0 server Open RPCs!
        let open_res = fs
            .try_open_sync(
                make_ctx(50),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .expect("O_RDONLY SingleWriter fresh file must hit try_open_sync")
            .expect("open ok");
        assert_eq!(open_res.open_flags, FOPEN_NOFLUSH | FOPEN_KEEP_CACHE);
        assert!(open_calls.lock().unwrap().is_empty());
        assert_eq!(fs.lookup_remote_fh(open_res.fh), 0);

        // O_WRONLY and O_DIRECT must NOT hit try_open_sync.
        assert!(fs
            .try_open_sync(
                make_ctx(50),
                FuseOpenIn {
                    flags: libc::O_WRONLY as u32,
                    open_flags: 0,
                },
            )
            .is_none());
        assert!(fs
            .try_open_sync(
                make_ctx(50),
                FuseOpenIn {
                    flags: (libc::O_RDONLY | libc::O_DIRECT) as u32,
                    open_flags: 0,
                },
            )
            .is_none());

        // 2. Unlink while open: MUST lazily pin inode 50 on server BEFORE calling Unlink!
        fs.unlink(make_ctx(1), b"victim.txt".to_vec())
            .await
            .expect("unlink ok");
        assert_eq!(open_calls.lock().unwrap().as_slice(), &[50]);
        assert_eq!(unlink_calls.lock().unwrap().len(), 1);
        assert!(fs.has_pinned_remote_fh(50));
        assert!(fs.meta_cache.is_unlinked_open(50));

        // 3. Releasing an unlinked-open inode falls back from try_release_sync -> async release,
        //    which closes the lazy pin_fh (500) on server!
        let rel_req = FuseReleaseIn {
            fh: open_res.fh,
            flags: 0,
            release_flags: 0,
            lock_owner: 0,
        };
        assert!(
            fs.try_release_sync(make_ctx(50), rel_req).is_none(),
            "unlinked_open release must use async path to discard & close pin_fh"
        );
        fs.release(make_ctx(50), rel_req)
            .await
            .expect("release ok");
        assert!(!fs.has_pinned_remote_fh(50));
        assert!(closed_fhs.lock().unwrap().contains(&500));

        // 4. Open inode 51 via try_open_sync, also enqueue a batched close (fh=777),
        //    then verify RecallToShared pins inode 51, drains CloseBatcher, and clears
        //    complete_dirs / no_security_xattrs!
        let open51 = fs
            .try_open_sync(
                make_ctx(51),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .unwrap()
            .unwrap();
        assert!(fs.close_batcher.enqueue(777));

        // RecallToShared (with empty mountpoint so syncfs is skipped; flush on external 127.0.0.1:1
        // returns error after pinning + draining, so check side effects directly).
        let _ = fs.recall_to_shared().await;
        assert_eq!(fs.coherence_mode(), CoherenceMode::SharedCoherent);
        assert!(!fs.meta_cache.is_dir_complete(1));
        assert!(!fs.meta_cache.has_no_security_xattrs(50));
        assert!(
            fs.has_pinned_remote_fh(51),
            "recall_to_shared must pin open unpinned FDs"
        );
        assert!(
            closed_fhs.lock().unwrap().contains(&777),
            "recall_to_shared must drain CloseBatcher"
        );

        // Clean up handle 51.
        fs.release(
            make_ctx(51),
            FuseReleaseIn {
                fh: open51.fh,
                flags: 0,
                release_flags: 0,
                lock_owner: 0,
            },
        )
        .await
        .unwrap();
        assert!(!fs.has_pinned_remote_fh(51));
    }

    #[tokio::test]
    async fn sync_fast_paths_respect_single_writer_and_redline_invariants() {
        let fs = build_test_handler_with_endpoint("http://127.0.0.1:1", true);

        fs.record_server_stat(sample_dir_stat(1, 2, 100), false);
        fs.record_server_stat(sample_stat(42, 4096, 1_000_000_000), false);
        fs.put_child_cached(1, "hello.txt".to_owned(), 42);
        fs.meta_cache.mark_dir_complete(1);
        fs.meta_cache.set_no_security_xattrs(42, true);
        fs.meta_cache
            .put_xattr(42, "user.tag".into(), Some(b"abc".to_vec()), 1);
        fs.meta_cache.put_symlink(42, "/target/path".into());

        // try_getattr_sync & try_statx_sync
        let attr = fs
            .try_getattr_sync(make_ctx(42), FuseGetattrIn::default())
            .unwrap()
            .unwrap();
        assert_eq!(attr.attr.size, 4096);
        let sx = fs
            .try_statx_sync(make_ctx(42), FuseStatxIn::default())
            .unwrap()
            .unwrap();
        assert_eq!(sx.stat.size, 4096);
        // AT_STATX_FORCE_SYNC must bypass sync cache.
        assert!(fs
            .try_statx_sync(
                make_ctx(42),
                FuseStatxIn {
                    sx_flags: libc::AT_STATX_FORCE_SYNC as u32,
                    ..FuseStatxIn::default()
                },
            )
            .is_none());

        // try_lookup_sync: positive hit & complete_dirs negative hit
        let entry = fs
            .try_lookup_sync(make_ctx(1), b"hello.txt")
            .unwrap()
            .unwrap();
        assert_eq!(entry.nodeid, 42);
        assert_eq!(
            fs.try_lookup_sync(make_ctx(1), b"absent.txt"),
            Some(Err(libc::ENOENT))
        );

        // try_getxattr_sync: security.* fast negative & cached positive (Size, Data, ERANGE)
        assert_eq!(
            fs.try_getxattr_sync(make_ctx(42), b"security.capability", 0)
                .map(|r| r.unwrap_err()),
            Some(libc::ENODATA)
        );
        match fs
            .try_getxattr_sync(make_ctx(42), b"user.tag", 0)
            .unwrap()
            .unwrap()
        {
            XattrReply::Size(n) => assert_eq!(n, 3),
            _ => panic!("expected Size(3)"),
        }
        assert_eq!(
            fs.try_getxattr_sync(make_ctx(42), b"user.tag", 2)
                .map(|r| r.unwrap_err()),
            Some(libc::ERANGE)
        );
        match fs
            .try_getxattr_sync(make_ctx(42), b"user.tag", 16)
            .unwrap()
            .unwrap()
        {
            XattrReply::Data(d) => assert_eq!(d, b"abc"),
            _ => panic!("expected Data"),
        }

        // try_access_sync, try_readlink_sync, try_ioctl_sync, try_opendir/releasedir, try_flush
        assert_eq!(
            fs.try_access_sync(
                make_ctx(42),
                FuseAccessIn {
                    mask: (libc::R_OK | libc::W_OK) as u32,
                    padding: 0,
                },
            ),
            Some(Ok(()))
        );
        fs.meta_cache.set_has_posix_acl(42, true);
        assert!(fs
            .try_access_sync(
                make_ctx(42),
                FuseAccessIn {
                    mask: libc::R_OK as u32,
                    padding: 0,
                },
            )
            .is_none());

        assert_eq!(
            fs.try_readlink_sync(make_ctx(42)),
            Some(Ok(b"/target/path".to_vec()))
        );
        assert_eq!(
            fs.try_ioctl_sync(
                make_ctx(42),
                FuseIoctlIn {
                    cmd: FICLONE as u32,
                    ..FuseIoctlIn::default()
                },
            )
            .map(|r| r.unwrap_err()),
            Some(libc::EOPNOTSUPP)
        );
        assert_eq!(
            fs.try_ioctl_sync(
                make_ctx(42),
                FuseIoctlIn {
                    cmd: 0x1234,
                    ..FuseIoctlIn::default()
                },
            )
            .map(|r| r.unwrap_err()),
            Some(libc::ENOTTY)
        );

        let dir_out = fs
            .try_opendir_sync(make_ctx(1), FuseOpenIn::default())
            .unwrap()
            .unwrap();
        assert_eq!(dir_out.open_flags, FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE);
        assert_eq!(
            fs.try_releasedir_sync(
                make_ctx(1),
                FuseReleaseIn {
                    fh: dir_out.fh,
                    flags: 0,
                    release_flags: 0,
                    lock_owner: 0,
                },
            ),
            Some(Ok(()))
        );
        assert_eq!(
            fs.try_flush_sync(make_ctx(42), FuseFlushIn::default()),
            Some(Ok(()))
        );

        // try_setattr_sync: pure kernel relatime FATTR_ATIME succeeds locally,
        // while explicit utimensat (FATTR_ATIME | FATTR_CTIME), FATTR_MODE, and shrink fallback!
        let atime_out = fs
            .try_setattr_sync(
                make_ctx(42),
                FuseSetattrIn {
                    valid: FATTR_ATIME,
                    atime: 99,
                    atimensec: 5,
                    ..FuseSetattrIn::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(atime_out.attr.atime, 99);
        assert_eq!(atime_out.attr.atimensec, 5);

        // Explicit utimensat sets FATTR_CTIME -> MUST NOT hit pure-ATIME fast path.
        assert!(fs
            .try_setattr_sync(
                make_ctx(42),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_CTIME,
                    atime: 100,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());
        // Shrink / MODE / UID / GID MUST always fall back to async setattr.
        assert!(fs
            .try_setattr_sync(
                make_ctx(42),
                FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size: 10,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());
        assert!(fs
            .try_setattr_sync(
                make_ctx(42),
                FuseSetattrIn {
                    valid: FATTR_MODE,
                    mode: 0o600,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Switching to SharedCoherent keeps fresh try_getattr_sync/try_statx_sync hits
        // within SharedCoherent's short TTL cap while disabling SingleWriter-only fast paths.
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        assert!(fs
            .try_getattr_sync(make_ctx(42), FuseGetattrIn::default())
            .is_some());
        assert!(fs
            .try_statx_sync(make_ctx(42), FuseStatxIn::default())
            .is_some());
        assert!(fs.try_lookup_sync(make_ctx(1), b"absent.txt").is_none());
        assert!(fs
            .try_getxattr_sync(make_ctx(42), b"security.capability", 0)
            .is_none());
        assert!(fs.try_flush_sync(make_ctx(42), FuseFlushIn::default()).is_none());
    }

    #[tokio::test]
    async fn try_setattr_sync_coalesces_dirty_writeback_and_guards_redline2() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-setattr-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(&cache_dir, 8 * 1024 * 1024, 16 * 1024 * 1024, Arc::clone(&cd_metrics)).unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap());
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));

        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                rt_handle,
            )
            .expect("client"),
        );
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        // File created at t=10s, size=0.
        fs.record_server_stat(sample_stat(60, 0, 10_000_000_000), false);
        fs.meta_cache.set_no_security_xattrs(60, true);

        // Clean file: writeback setattr(SIZE|MTIME|CTIME) with mtime shifted >50 ms MUST fallback.
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_CTIME,
                    size: 0,
                    mtime: 11,
                    mtimensec: 0,
                    ctime: 11,
                    ctimensec: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Clean file (`P2-01`): explicit caller `FATTR_MTIME` / `utimensat` WITHOUT
        // `FATTR_MTIME_NOW` MUST NEVER be dropped even when within 50 ms coarse tolerance!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_CTIME,
                    atime: 15,
                    atimensec: 0,
                    mtime: 9,
                    mtimensec: 997_000_000,
                    ctime: 25,
                    ctimensec: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME,
                    atime: 16,
                    mtime: 10,
                    mtimensec: 2_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Clean file: `FATTR_MTIME_NOW` with mtime within 50 ms coarse-clock tolerance
        // coalesces inline with 0 gRPC!
        let clean_evict = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME,
                    atime: 15,
                    atimensec: 0,
                    mtime: 9,
                    mtimensec: 997_000_000, // 3 ms behind stat.mtime_ns = 10s (CLOCK_REALTIME_COARSE)
                    ctime: 25,
                    ctimensec: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("clean FATTR_MTIME_NOW within 50 ms must coalesce inline")
            .expect("ok");
        assert_eq!(clean_evict.attr.atime, 15);
        assert_eq!(clean_evict.attr.mtime, 10);

        // Clean file: `FATTR_ATIME | FATTR_MTIME_NOW` (no CTIME) also coalesces inline.
        let clean_no_ct = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW,
                    atime: 16,
                    mtime: 10,
                    mtimensec: 2_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("clean FATTR_ATIME|FATTR_MTIME_NOW within 50 ms must coalesce inline")
            .expect("ok");
        assert_eq!(clean_no_ct.attr.atime, 16);

        // Clean file: `utimensat` rewinding `atime` into the past (>50 ms behind eff.atime_ns)
        // MUST fallback (Red-Line #2)!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME,
                    atime: 5,
                    mtime: 10,
                    ctime: 16,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Clean file: `FATTR_ATIME_NOW | FATTR_MTIME_NOW` MUST ALWAYS fallback!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME_NOW | FATTR_MTIME_NOW | FATTR_CTIME,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Clean file: `FATTR_SIZE | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME` with exact
        // size match and mtime within 50 ms coalesces when `no_security_xattrs == true`,
        // but falls back when `no_security_xattrs == false` (KILLPRIV_V2 safety!).
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME,
                    size: 0,
                    mtime: 10,
                    mtimensec: 1_000_000,
                    ctime: 10,
                    ..FuseSetattrIn::default()
                },
            )
            .is_some());
        fs.meta_cache.set_no_security_xattrs(60, false);
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME,
                    size: 0,
                    mtime: 10,
                    mtimensec: 1_000_000,
                    ctime: 10,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());
        fs.meta_cache.set_no_security_xattrs(60, true);

        // Buffer 4096 dirty bytes in embedded DataEngine.
        eng.write(60, 0, &vec![0x5Au8; 4096], DirectMtimeMode::Set, 12_000_000_000, 1)
            .unwrap();
        fs.meta_cache.note_local_write(60, 4096, 12_000_000_000);

        // Case A: Non-shrinking dirty writeback `FATTR_SIZE | FATTR_MTIME | FATTR_CTIME`
        // matching pending dirty size (4096) coalesces inline with 0 gRPC!
        let out = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_CTIME,
                    size: 4096,
                    mtime: 11,
                    mtimensec: 500,
                    ctime: 11,
                    ctimensec: 500,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("dirty writeback setattr must coalesce")
            .expect("ok");
        assert_eq!(out.attr.size, 4096);
        assert_eq!(out.attr.mtime, 11);
        assert_eq!(out.attr.mtimensec, 500);

        // Coarse-clock dirty writeback (`mtime` 3 ms behind `meta.stat.mtime_ns = 10s`)
        // with Linux 6.8 `FATTR_MTIME | FATTR_CTIME | FATTR_FH` AND `FATTR_ATIME | FATTR_MTIME
        // | FATTR_CTIME` MUST coalesce inline without regressing mtime below `stat.mtime_ns`!
        let out_coarse_fh = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_MTIME | FATTR_CTIME | FATTR_FH,
                    fh: 1,
                    mtime: 9,
                    mtimensec: 997_000_000,
                    ctime: 9,
                    ctimensec: 997_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("coarse-clock dirty FATTR_MTIME|FATTR_CTIME|FATTR_FH must coalesce")
            .expect("ok");
        assert_eq!(out_coarse_fh.attr.mtime, 10);
        assert_eq!(out_coarse_fh.attr.mtimensec, 0);

        // Note: `meta.stat.atime_ns` was advanced to 16s by the clean-inode relatime test above;
        // send both `atime` and `mtime` 3 ms behind `meta.stat` (CLOCK_REALTIME_COARSE lag).
        let out_coarse_all = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_CTIME,
                    atime: 15,
                    atimensec: 997_000_000,
                    mtime: 9,
                    mtimensec: 997_000_000,
                    ctime: 10,
                    ctimensec: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("coarse-clock dirty FATTR_ATIME|FATTR_MTIME|FATTR_CTIME must coalesce")
            .expect("ok");
        assert_eq!(out_coarse_all.attr.mtime, 10);

        // Case B2: Pure kernel `fuse_flush_times` (`FATTR_ATIME | FATTR_MTIME`, no CTIME) coalesces!
        let out_b2 = fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME,
                    atime: 15,
                    atimensec: 7,
                    mtime: 14,
                    mtimensec: 9,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("pure fuse_flush_times on dirty inode must coalesce")
            .expect("ok");
        assert_eq!(out_b2.attr.atime, 15);
        assert_eq!(out_b2.attr.mtime, 14);
        assert_eq!(out_b2.attr.mtimensec, 9);

        // Shrink (req.size < 4096) MUST fallback!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_CTIME,
                    size: 1024,
                    mtime: 15,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Sparse growth beyond dirty data (req.size > 4096) MUST fallback!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_MTIME | FATTR_CTIME,
                    size: 8192,
                    mtime: 15,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Backwards explicit mtime (< stat.mtime_ns - 50 ms) MUST fallback (Red-Line #2)!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_MTIME | FATTR_CTIME,
                    mtime: 5,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        // Explicit `os.utime(path, (atime, mtime))` shifting mtime by 6s -> MUST fallback!
        assert!(fs
            .try_setattr_sync(
                make_ctx(60),
                FuseSetattrIn {
                    valid: FATTR_ATIME | FATTR_MTIME | FATTR_CTIME,
                    atime: 20,
                    mtime: 20,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn kill_priv_v2_fast_path_and_contract_points() {
        // 1. Pure Linux VFS SUID/SGID mask semantics.
        assert_eq!(kill_suidgid_mask(libc::S_IFREG | 0o0644), 0);
        assert_eq!(kill_suidgid_mask(libc::S_IFREG | 0o4644), libc::S_ISUID);
        assert_eq!(kill_suidgid_mask(libc::S_IFREG | 0o2755), libc::S_ISGID);
        assert_eq!(
            kill_suidgid_mask(libc::S_IFREG | 0o2644),
            0,
            "SGID without S_IXGRP (mandatory locking) must NOT be stripped"
        );
        assert_eq!(
            kill_suidgid_mask(libc::S_IFREG | 0o6755),
            libc::S_ISUID | libc::S_ISGID
        );

        let mock = spawn_rich_mock().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-killpriv-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos =
            Arc::new(BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap());
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &mock.endpoint,
                String::new(),
                Duration::from_secs(5),
                1,
                8,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        let seed_mock_file = |ino: u64, name: &[u8], mode: u32, with_cap: bool| {
            let ts = now_ns();
            let pb_stat = dtfs_client::pb::Stat {
                ino,
                size: 4096,
                mode,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 0,
            };
            mock.inodes.lock().unwrap().insert(ino, pb_stat);
            mock.children
                .lock()
                .unwrap()
                .insert((1, name.to_vec()), ino);
            if with_cap {
                mock.xattrs
                    .lock()
                    .unwrap()
                    .insert((ino, b"security.capability".to_vec()), vec![1, 2, 3, 4]);
            }
            let mut st = sample_stat(ino, 4096, ts);
            st.mode = mode;
            fs.record_server_stat(st, false);
        };

        // 2. Zero-RPC fast path when `no_security_xattrs == true` in SingleWriter.
        seed_mock_file(200, b"fast.bin", libc::S_IFREG | 0o644, false);
        fs.meta_cache.set_no_security_xattrs(200, true);
        fs.kill_security_capability_if_present(200).await;
        assert!(
            mock.removexattr_calls.lock().unwrap().is_empty(),
            "no_security_xattrs == true must skip removexattr RPC"
        );

        // 3. Pre-existing file without cap: first call sends 1 removexattr -> ENODATA -> sets
        //    no_security_xattrs == true -> second call sends 0 RPCs!
        seed_mock_file(201, b"preexist.bin", libc::S_IFREG | 0o644, false);
        fs.kill_security_capability_if_present(201).await;
        assert_eq!(mock.removexattr_calls.lock().unwrap().len(), 1);
        assert!(fs.meta_cache.has_no_security_xattrs(201));
        fs.kill_security_capability_if_present(201).await;
        assert_eq!(
            mock.removexattr_calls.lock().unwrap().len(),
            1,
            "second kill_security_capability_if_present must hit zero-RPC cache"
        );

        // 4. Contract A (FUSE_WRITE): empty write is a no-op; non-empty write with
        //    FUSE_WRITE_KILL_SUIDGID clears BOTH security.capability and SUID/SGID!
        seed_mock_file(202, b"suid_write.bin", libc::S_IFREG | 0o6755, true);
        let empty_n = fs
            .write(
                make_ctx(202),
                FuseWriteIn {
                    fh: 0,
                    offset: 0,
                    size: 0,
                    write_flags: FUSE_WRITE_KILL_SUIDGID,
                    lock_owner: 0,
                    flags: libc::O_RDWR as u32,
                    padding: 0,
                },
                Bytes::new(),
            )
            .await
            .unwrap();
        assert_eq!(empty_n, 0);
        assert!(
            mock.xattrs
                .lock()
                .unwrap()
                .contains_key(&(202, b"security.capability".to_vec())),
            "empty write must not strip privileges"
        );
        let n = fs
            .write(
                make_ctx(202),
                FuseWriteIn {
                    fh: 0,
                    offset: 0,
                    size: 4,
                    write_flags: FUSE_WRITE_KILL_SUIDGID,
                    lock_owner: 0,
                    flags: libc::O_RDWR as u32,
                    padding: 0,
                },
                Bytes::from_static(b"abcd"),
            )
            .await
            .unwrap();
        assert_eq!(n, 4);
        assert!(
            !mock
                .xattrs
                .lock()
                .unwrap()
                .contains_key(&(202, b"security.capability".to_vec())),
            "FUSE_WRITE must remove security.capability"
        );
        let mode_202 = mock.inodes.lock().unwrap().get(&202).unwrap().mode;
        assert_eq!(
            mode_202 & (libc::S_ISUID | libc::S_ISGID),
            0,
            "FUSE_WRITE_KILL_SUIDGID must clear SUID+SGID"
        );

        // 5. Contract B (FUSE_SETATTR with FATTR_SIZE | FATTR_KILL_SUIDGID):
        seed_mock_file(203, b"suid_trunc.bin", libc::S_IFREG | 0o4755, true);
        let st_203 = fs
            .setattr(
                make_ctx(203),
                FuseSetattrIn {
                    valid: FATTR_SIZE | FATTR_KILL_SUIDGID,
                    size: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(st_203.attr.mode & libc::S_ISUID, 0);
        assert!(!mock
            .xattrs
            .lock()
            .unwrap()
            .contains_key(&(203, b"security.capability".to_vec())));

        // 6. Contract C (FUSE_OPEN with O_TRUNC + FUSE_OPEN_KILL_SUIDGID):
        seed_mock_file(204, b"suid_open_trunc.bin", libc::S_IFREG | 0o4755, true);
        let _open_204 = fs
            .open(
                make_ctx(204),
                FuseOpenIn {
                    flags: (libc::O_WRONLY | libc::O_TRUNC) as u32,
                    open_flags: FUSE_OPEN_KILL_SUIDGID,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            mock.inodes.lock().unwrap().get(&204).unwrap().mode & libc::S_ISUID,
            0,
            "FUSE_OPEN(O_TRUNC | FUSE_OPEN_KILL_SUIDGID) must clear SUID"
        );
        assert!(!mock
            .xattrs
            .lock()
            .unwrap()
            .contains_key(&(204, b"security.capability".to_vec())));

        // 7. Contract D (FUSE_CREATE with O_TRUNC + FUSE_OPEN_KILL_SUIDGID on existing file):
        seed_mock_file(205, b"suid_create_trunc.bin", libc::S_IFREG | 0o4755, true);
        let create_205 = fs
            .create(
                make_ctx(1),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u32,
                    mode: 0o644,
                    umask: 0,
                    open_flags: FUSE_OPEN_KILL_SUIDGID,
                },
                b"suid_create_trunc.bin".to_vec(),
            )
            .await
            .unwrap();
        assert_eq!(create_205.entry.attr.mode & libc::S_ISUID, 0);
        assert!(!mock
            .xattrs
            .lock()
            .unwrap()
            .contains_key(&(205, b"security.capability".to_vec())));

        // 8. SharedCoherent must NOT skip on cached `no_security_xattrs`.
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        let before_shared = mock.removexattr_calls.lock().unwrap().len();
        fs.kill_security_capability_if_present(200).await;
        assert_eq!(
            mock.removexattr_calls.lock().unwrap().len(),
            before_shared + 1,
            "SharedCoherent must never trust SingleWriter no_security_xattrs"
        );

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn live_linux6_writeback_setattr_coalescing_and_killpriv_v2() {
        if !std::path::Path::new("/dev/fuse").exists() {
            return;
        }
        let mock = spawn_rich_mock().await;
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-wb-live-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let mp = workdir.join("mnt");
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&mp).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos =
            Arc::new(BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap());
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));

        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &mock.endpoint,
                String::new(),
                Duration::from_secs(5),
                1,
                8,
                rt_handle.clone(),
            )
            .unwrap(),
        );
        let mount = Arc::new(FuseMount::mount(&MountConfig::new(&mp)).unwrap());
        let pt_fd = mount.dup_dev_fd().unwrap();
        let passthrough = Arc::new(PassthroughManager::new(pt_fd, false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        cfg.fsync_memory = true;
        let (init_tx, init_rx) = oneshot::channel();
        let handler = Arc::new(DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            Arc::clone(&metrics),
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            Some(init_tx),
        ));
        handler.record_server_stat_with_lookup(sample_dir_stat(1, 2, now_ns()), false, 1);
        handler.start_close_batcher(&rt_handle);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut init_cfg = FuseInitConfig::default();
        init_cfg.writeback_cache = true;
        let session_cfg = FuseSessionConfig {
            init: init_cfg,
            num_workers: 2,
            ..FuseSessionConfig::default()
        };
        let session = FuseSession::new(session_cfg, Arc::clone(&metrics));
        let m_clone = Arc::clone(&mount);
        let h_clone = Arc::clone(&handler);
        let s_rt = rt_handle.clone();
        let sess_task = tokio::task::spawn_blocking(move || {
            session.run(m_clone, h_clone, s_rt, shutdown_rx)
        });
        struct TestMountCleanup {
            shutdown_tx: watch::Sender<bool>,
            mount: Arc<FuseMount>,
        }
        impl Drop for TestMountCleanup {
            fn drop(&mut self) {
                let _ = self.shutdown_tx.send(true);
                let _ = self.mount.unmount(true);
            }
        }
        let _mount_cleanup = TestMountCleanup {
            shutdown_tx: shutdown_tx.clone(),
            mount: Arc::clone(&mount),
        };

        let caps = tokio::time::timeout(Duration::from_secs(5), init_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(caps.writeback_cache, "writeback_cache must negotiate");
        assert!(
            caps.handle_killpriv_v2,
            "FUSE_HANDLE_KILLPRIV_V2 must negotiate on Linux 6.x"
        );

        let mp_ops = mp.clone();
        let eng_clone = Arc::clone(&eng);
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek, SeekFrom, Write};
            // 1. WRITE 10x8K (create + write + close) -> 0 server SetAttr RPCs!
            for i in 0..10 {
                let p = mp_ops.join(format!("w_{i}.bin"));
                let mut f = std::fs::File::create(&p).unwrap();
                f.write_all(&vec![0xABu8; 8192]).unwrap();
            }
            // 2. READ + UNLINK (5 dirty + 5 clean) -> 0 server SetAttr RPCs!
            for i in 0..5 {
                let p = mp_ops.join(format!("w_{i}.bin"));
                let mut buf = Vec::new();
                std::fs::File::open(&p).unwrap().read_to_end(&mut buf).unwrap();
                std::fs::remove_file(&p).unwrap();
            }
            for i in 5..10 {
                let p = mp_ops.join(format!("w_{i}.bin"));
                std::thread::sleep(Duration::from_millis(2));
                let mut buf = Vec::new();
                std::fs::File::open(&p).unwrap().read_to_end(&mut buf).unwrap();
                for ino in 100..120 {
                    eng_clone.discard(ino);
                }
                std::fs::remove_file(&p).unwrap();
            }
            // 3. 200x 4K RandWrite -> ZERO per-write FUSE_GETXATTR("security.capability")!
            let rw = mp_ops.join("randwrite.bin");
            {
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .open(&rw)
                    .unwrap();
                let blk = [0xCDu8; 4096];
                for i in 0..200u64 {
                    f.seek(SeekFrom::Start((i % 16) * 4096)).unwrap();
                    f.write_all(&blk).unwrap();
                }
            }
        })
        .await
        .unwrap();

        let setattr_calls_snapshot = mock.setattr_calls.lock().unwrap().clone();
        assert_eq!(
            setattr_calls_snapshot.len(),
            0,
            "WRITE 10x8K + UNLINK 10 + 200x 4K RandWrite must trigger 0 server SetAttr RPCs, got {:?}",
            setattr_calls_snapshot
        );
        assert_eq!(
            mock.getxattr_calls.lock().unwrap().len(),
            0,
            "must trigger 0 server getxattr RPCs"
        );
        assert_eq!(
            mock.removexattr_calls.lock().unwrap().len(),
            0,
            "newly created files must trigger 0 server removexattr RPCs"
        );
        let total_getxattr_ops = metrics.op_count(crate::v2::abi::FUSE_GETXATTR);
        assert!(
            total_getxattr_ops < 25,
            "FUSE_HANDLE_KILLPRIV_V2 must eliminate per-write FUSE_GETXATTR storm (got {total_getxattr_ops} across 200+ writes)"
        );

        // 4. Red-Line #2: explicit futimens (past, UTIME_NOW, mtime-only, atime-only) MUST all
        //    bypass `try_setattr_sync` and persist on server!
        let mp_ut = mp.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let ut = mp_ut.join("utime.bin");
            let mut f = std::fs::File::create(&ut).unwrap();
            f.write_all(&[1u8; 4096]).unwrap();
            let ts_past = [
                libc::timespec { tv_sec: 1_700_000_000, tv_nsec: 123 },
                libc::timespec { tv_sec: 1_700_000_100, tv_nsec: 456 },
            ];
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts_past.as_ptr()) }, 0);
            let ts_now = [
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW },
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW },
            ];
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts_now.as_ptr()) }, 0);
            let ts_mtime_only = [
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
                libc::timespec { tv_sec: 1_600_000_000, tv_nsec: 789 },
            ];
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts_mtime_only.as_ptr()) }, 0);
            let ts_atime_only = [
                libc::timespec { tv_sec: 1_650_000_000, tv_nsec: 321 },
                libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
            ];
            assert_eq!(unsafe { libc::futimens(f.as_raw_fd(), ts_atime_only.as_ptr()) }, 0);
        })
        .await
        .unwrap();

        let calls = mock.setattr_calls.lock().unwrap().clone();
        assert_eq!(
            calls.len(),
            4,
            "all 4 explicit futimens calls must persist via server SetAttr, got {:?}",
            calls
        );
        assert_eq!(calls[0].4, 1_700_000_000_000_000_123);
        assert_eq!(calls[0].5, 1_700_000_100_000_000_456);
        assert_eq!(calls[2].5, 1_600_000_000_000_000_789);
        assert_eq!(calls[3].4, 1_650_000_000_000_000_321);

        let _ = shutdown_tx.send(true);
        let _ = mount.unmount(true);
        let _ = sess_task.await;
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn recall_to_shared_bounds_slow_flush_to_budget_and_completes_detached_flush() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let commits_completed = Arc::new(AtomicU64::new(0));
        let commits_srv = Arc::clone(&commits_completed);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let commits = Arc::clone(&commits_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut tmp = [0u8; 2048];
                    let header_end;
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = hdr.lines();
                    let req_line = lines.next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = buf[header_end..].to_vec();
                    while body.len() < content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    let resp_body = match path {
                        dtfs_proto_types::direct::DIRECT_CHECK_DIGESTS_PATH => {
                            serde_json::to_string(&dtfs_proto_types::direct::DirectCheckDigestsReply {
                                durable: Vec::new(),
                            })
                            .unwrap()
                        }
                        dtfs_proto_types::direct::DIRECT_UPLOAD_LEASE_PATH => {
                            serde_json::to_string(&dtfs_proto_types::direct::DirectUploadLeaseReply {
                                lease_id: "recall-test-lease".to_owned(),
                                expires_at_ns: now_ns() + 300_000_000_000,
                                pinned_keys: 1,
                            })
                            .unwrap()
                        }
                        dtfs_proto_types::direct::DIRECT_COMMIT_BATCH_PATH => {
                            let req: dtfs_proto_types::direct::DirectCommitBatchRequest =
                                serde_json::from_slice(&body).unwrap();
                            // Simulate a slow commit/checkpoint stall exceeding RECALL_TOTAL_BUDGET (1100ms).
                            tokio::time::sleep(Duration::from_millis(1_600)).await;
                            let results: Vec<dtfs_proto_types::direct::DirectWriteCommitResult> = req
                                .writes
                                .iter()
                                .map(|w| dtfs_proto_types::direct::DirectWriteCommitResult {
                                    ino: w.ino,
                                    chunk_index: w.chunk_index,
                                    errno: 0,
                                    generation: 2,
                                    file_size: w.chunk_len as u64,
                                    unlinked: false,
                                })
                                .collect();
                            commits.fetch_add(results.len() as u64, Ordering::AcqRel);
                            serde_json::to_string(&dtfs_proto_types::direct::DirectCommitBatchReply {
                                packs_registered: req.packs.len(),
                                durable_marked: results.len(),
                                committed: results.len(),
                                failed: 0,
                                results,
                            })
                            .unwrap()
                        }
                        _ => {
                            let r = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                            let _ = sock.write_all(r.as_bytes()).await;
                            return;
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-recall-budget-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let meta_url = format!("http://{addr}");
        let mut cd_cfg = ClientdConfig::for_embedded(
            meta_url.clone(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(meta_url, "test-token".to_owned(), 1000, Arc::clone(&cd_metrics))
                .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        eng.mark_fresh_inode(42);
        eng.write_async(42, 0, &[0x5Au8; 4096], DirectMtimeMode::Now, 0, 1)
            .await
            .unwrap();
        assert!(eng.has_dirty_inode(42));

        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(5),
                1,
                8,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        // recall_to_shared MUST return ETIMEDOUT at ~1.1s (well before server's 1.5s fence).
        let started = Instant::now();
        let err = fs
            .recall_to_shared()
            .await
            .expect_err("slow flush must hit RECALL_TOTAL_BUDGET");
        let elapsed = started.elapsed();
        assert_eq!(err.code, libc::ETIMEDOUT);
        assert_eq!(fs.coherence_mode(), CoherenceMode::SharedCoherent);
        assert!(
            elapsed >= Duration::from_millis(950) && elapsed < Duration::from_millis(1_400),
            "recall_to_shared must return near 1.1s budget, took {elapsed:?}"
        );

        // Detached background flush task MUST still finish committing cleanly with zero data loss
        // and leave DataEngine.state.inflight completely drained!
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < wait_deadline {
            if commits_completed.load(Ordering::Acquire) >= 1 && !eng.has_dirty_inode(42) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            commits_completed.load(Ordering::Acquire),
            1,
            "detached recall flush must complete commit cleanly"
        );
        assert!(
            !eng.has_dirty_inode(42),
            "detached recall flush must clear dirty/inflight state"
        );
        tokio::time::timeout(Duration::from_secs(2), eng.flush(0, true))
            .await
            .expect("subsequent flush must not deadlock on stuck inflight batch")
            .expect("subsequent flush must succeed");

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_remote_invalidation_skips_foreign_unknown_inodes_and_invalidates_known() {
        use std::os::fd::FromRawFd;

        // Create a writable sink fd so FuseNotifier::send_notify succeeds and increments
        // `metrics.notify_inval_total` cleanly without needing a real /dev/fuse mount.
        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null rw");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let fs = build_test_handler(500); // Subtree mount rooted at remote_root_ino = 500
        fs.promote_single_writer();
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        // 1. Foreign PVC inodes (and global root 1 outside subtree 500) MUST produce 0 kernel notifies.
        for i in 0..16u64 {
            fs.apply_remote_invalidation(900_000 + i, Some(800_000 + i), Some("foreign.bin"));
        }
        fs.apply_remote_invalidation(1, None, None);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            0,
            "foreign unknown PVC inodes must never trigger FUSE_NOTIFY_INVAL kernel calls"
        );
        assert_eq!(fs.metrics.notify_inval_errors.load(Ordering::Acquire), 0);

        // 2. Tracked inode + parent dir MUST invalidate meta_cache and notify kernel.
        fs.record_server_stat(sample_dir_stat(510, 2, 1000), false);
        fs.record_server_stat(sample_stat(520, 4096, 1000), false);
        fs.put_child_cached(510, "known.bin".to_owned(), 520);
        assert!(fs.meta_cache.get_fresh_inode(520).is_some());
        assert_eq!(
            fs.meta_cache.lookup_child(510, "known.bin"),
            DirLookupResult::Hit(520)
        );

        fs.apply_remote_invalidation(520, Some(510), Some("known.bin"));
        assert!(
            fs.meta_cache.get_fresh_inode(520).is_none(),
            "known inode must be invalidated in MetaCache"
        );
        assert_eq!(
            fs.meta_cache.lookup_child(510, "known.bin"),
            DirLookupResult::Miss,
            "known parent dentry must be removed from MetaCache"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 3 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            3,
            "known (ino, parent, name) must send inval_inode(ino) + inval_inode(parent) + inval_entry"
        );

        // 3. New unknown child created remotely inside a KNOWN parent dir: skips unknown child,
        //    still invalidates known parent dir + entry (+2 notifies).
        fs.apply_remote_invalidation(777_777, Some(510), Some("created_remotely.bin"));
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 5 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fs.metrics.notify_inval_total.load(Ordering::Acquire), 5);

        // 4. Subtree root (500) and MetaCache-only inode (555, inserted directly without track_known_inode)
        //    MUST still invalidate & notify (+1 each -> 7 total).
        fs.apply_remote_invalidation(500, None, None);
        fs.meta_cache
            .upsert_inode(sample_stat(555, 128, 1000), 1, Duration::from_secs(30));
        fs.apply_remote_invalidation(555, None, None);
        assert!(fs.meta_cache.get_fresh_inode(555).is_none());
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 7 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fs.metrics.notify_inval_total.load(Ordering::Acquire), 7);
    }

    #[tokio::test]
    async fn create_mode_respects_umask_unless_parent_has_a_default_acl() {
        use crate::v2::abi::{negotiate_init, FuseInitIn, FUSE_DONT_MASK, FUSE_POSIX_ACL};

        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        let (_, _, caps) = negotiate_init(
            &FuseInitIn {
                major: 7,
                minor: 39,
                max_readahead: 131_072,
                flags: (FUSE_DONT_MASK | FUSE_POSIX_ACL) as u32,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        assert!(caps.dont_mask && caps.posix_acl);
        *fs.caps.write().unwrap() = Some(caps);
        let fifo = libc::S_IFIFO | 0o666;
        let wire = fs.create_mode(fifo, 0o027);
        assert_eq!(wire & 0xffff, libc::S_IFIFO | 0o640);
        assert_eq!(dtfs_proto_types::fuse_create_mode::resolve(wire, true), fifo);
        assert_eq!(fs.create_mode(0o750, 0o027), 0o750);

        fs.caps.write().unwrap().as_mut().unwrap().posix_acl = false;
        assert_eq!(fs.create_mode(0o2777, 0o027), 0o2750);
        fs.caps.write().unwrap().as_mut().unwrap().dont_mask = false;
        assert_eq!(fs.create_mode(0o666, 0o027), 0o666);
        assert!(mock.getxattr_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn is_fast_negative_xattr_and_single_writer_enodata_caching() {
        for name in [
            "security.capability",
            "security.selinux",
            "security.ima",
            "system.posix_acl_access",
            "system.posix_acl_default",
        ] {
            assert!(
                is_fast_negative_xattr(name),
                "is_fast_negative_xattr must cover {name}"
            );
        }
        assert!(!is_fast_negative_xattr("user.sha256"));
        assert!(!is_fast_negative_xattr("user.custom"));

        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.record_server_stat(sample_stat(77, 100, 1000), false);

        // First getxattr("system.posix_acl_access") hits server, receives ENODATA, and caches None.
        let err = fs
            .getxattr(make_ctx(77), b"system.posix_acl_access".to_vec(), 0)
            .await
            .unwrap_err();
        assert_eq!(err, libc::ENODATA);
        assert_eq!(mock.getxattr_calls.lock().unwrap().len(), 1);
        assert_eq!(
            fs.meta_cache.get_xattr(77, "system.posix_acl_access"),
            Some(None),
            "ENODATA in SingleWriter must cache negative None entry in MetaCache"
        );

        // Subsequent try_getxattr_sync returns Some(Err(ENODATA)) with 0 extra RPCs!
        assert_eq!(
            fs.try_getxattr_sync(make_ctx(77), b"system.posix_acl_access", 0)
                .map(|r| r.unwrap_err()),
            Some(libc::ENODATA)
        );
        assert_eq!(mock.getxattr_calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn try_write_sync_fast_path_and_safety_fallbacks() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-try-write-sync-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));

        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        let ino = 88u64;
        fs.record_server_stat(sample_stat(ino, 0, 1_000_000_000), false);
        fs.meta_cache.set_no_security_xattrs(ino, true);
        eng.mark_fresh_inode(ino);

        let dirty_flag = Arc::new(AtomicBool::new(false));
        let fh = 5001u64;
        fs.insert_handle(
            fh,
            OpenHandle {
                remote_ino: ino,
                remote_fh: 1,
                flags: libc::O_WRONLY as u32,
                write_opened: true,
                direct_io: false,
                io_mode: OpenIoMode::Cached,
                dirty_written: Arc::clone(&dirty_flag),
            },
        );

        let payload = vec![0x5Bu8; 4096];
        let base_req = FuseWriteIn {
            fh,
            offset: 0,
            size: payload.len() as u32,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };

        // 1. Happy path: SingleWriter + writeback + no_security_xattrs + clean flags -> inline Hit!
        let seq_before = fs.inflight_writes_seq.load(Ordering::Acquire);
        let written = fs
            .try_write_sync(make_ctx(ino), base_req, &payload)
            .expect("expected inline try_write_sync hit")
            .expect("expected Ok(4096)");
        assert_eq!(written, 4096);
        assert!(dirty_flag.load(Ordering::Acquire));
        assert!(fs.inflight_writes_seq.load(Ordering::Acquire) > seq_before);
        assert_eq!(
            fs.meta_cache.get_inode_any(ino).unwrap().effective_stat().size,
            4096
        );
        assert!(eng.has_dirty_inode(ino));

        // 2. Fallback on O_SYNC and O_DSYNC (per-request flags).
        for flag in [libc::O_SYNC as u32, libc::O_DSYNC as u32, libc::O_DIRECT as u32] {
            let mut r = base_req;
            r.flags = flag;
            assert!(
                fs.try_write_sync(make_ctx(ino), r, &payload).is_none(),
                "flag 0x{flag:x} must bypass try_write_sync"
            );
        }

        // 3. Fallback on FUSE_WRITE_KILL_SUIDGID.
        let mut kill_req = base_req;
        kill_req.write_flags = FUSE_WRITE_KILL_SUIDGID;
        assert!(
            fs.try_write_sync(make_ctx(ino), kill_req, &payload).is_none(),
            "FUSE_WRITE_KILL_SUIDGID must bypass try_write_sync"
        );

        // 4. Fallback when security.capability absence is NOT proven in SingleWriter cache.
        fs.meta_cache.set_no_security_xattrs(ino, false);
        assert!(
            fs.try_write_sync(make_ctx(ino), base_req, &payload).is_none(),
            "unknown security.capability state must bypass try_write_sync"
        );
        fs.meta_cache.set_no_security_xattrs(ino, true);

        // 5. Fallback when per-inode ordering barrier is write-locked (truncate/fsync/release).
        {
            let barrier = fs.meta_cache.inode_barrier(ino);
            let _wguard = barrier.write_owned().await;
            assert!(
                fs.try_write_sync(make_ctx(ino), base_req, &payload).is_none(),
                "contended inode_barrier must bypass try_write_sync without blocking"
            );
        }

        // 6. Fallback in SharedCoherent mode.
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        assert!(
            fs.try_write_sync(make_ctx(ino), base_req, &payload).is_none(),
            "SharedCoherent must bypass try_write_sync"
        );
        fs.coherence_mode
            .store(CoherenceMode::SingleWriter as u8, Ordering::Release);

        // 7. Fallback when writeback_cache is disabled.
        let (_, _, mut no_wb_caps) = crate::v2::abi::negotiate_init(
            &crate::v2::abi::FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        no_wb_caps.writeback_cache = false;
        *fs.caps.write().unwrap() = Some(no_wb_caps);
        assert!(
            fs.try_write_sync(make_ctx(ino), base_req, &payload).is_none(),
            "inactive writeback_cache must bypass try_write_sync"
        );

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn inline_sync_no_xattrs_listxattr_and_shared_coherent_getattr_statx() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);

        // 1. Seed inode with `XATTR_HINT_NONE` -> `no_xattrs = true`.
        let mut st = sample_stat(91, 512, 10_000);
        st.xattr_hint = dtfs_client::XATTR_HINT_NONE;
        fs.record_server_stat(st, false);
        assert!(fs.meta_cache.has_no_xattrs(91));

        // All non-virtual xattrs short-circuit to -ENODATA inline with 0 RPCs!
        for name in [
            b"security.capability".as_slice(),
            b"security.selinux".as_slice(),
            b"system.posix_acl_access".as_slice(),
            b"system.posix_acl_default".as_slice(),
            b"user.custom".as_slice(),
        ] {
            assert_eq!(
                fs.try_getxattr_sync(make_ctx(91), name, 0)
                    .map(|r| r.unwrap_err()),
                Some(libc::ENODATA),
                "no_xattrs must fast-negative {name:?}"
            );
        }
        // Virtual `user.sha256` and `dtfs.*` must NOT be falsely rejected as -ENODATA.
        assert!(fs.try_getxattr_sync(make_ctx(91), b"user.sha256", 0).is_none());
        assert!(fs.try_getxattr_sync(make_ctx(91), b"dtfs.virtual", 0).is_none());

        // `try_listxattr_sync` returns empty reply for both `size == 0` and `size > 0`.
        assert!(matches!(
            fs.try_listxattr_sync(make_ctx(91), 0),
            Some(Ok(XattrReply::Size(0)))
        ));
        assert!(matches!(
            fs.try_listxattr_sync(make_ctx(91), 64),
            Some(Ok(XattrReply::Data(ref d))) if d.is_empty()
        ));
        assert!(mock.getxattr_calls.lock().unwrap().is_empty());

        // `setxattr` clears `no_xattrs`, so inline `try_listxattr_sync` / `try_getxattr_sync` miss.
        fs.setxattr(
            make_ctx(91),
            FuseSetxattrIn::default(),
            b"user.tag".to_vec(),
            b"hello".to_vec(),
        )
        .await
        .unwrap();
        assert!(!fs.meta_cache.has_no_xattrs(91));
        assert!(fs.try_listxattr_sync(make_ctx(91), 0).is_none());
        assert!(fs.try_getxattr_sync(make_ctx(91), b"user.tag", 0).is_none());

        // `XATTR_HINT_PRESENT` also ensures `no_xattrs = false`.
        let mut st_present = sample_stat(92, 128, 10_000);
        st_present.xattr_hint = dtfs_client::XATTR_HINT_PRESENT;
        fs.record_server_stat(st_present, false);
        assert!(!fs.meta_cache.has_no_xattrs(92));
        assert!(fs.try_listxattr_sync(make_ctx(92), 0).is_none());

        // 2. SharedCoherent `try_getattr_sync` / `try_statx_sync` serve fresh cache hits
        //    respecting dirty writeback `local_size`/`local_mtime_ns`, and expire after 50ms.
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        fs.record_server_stat(sample_stat(93, 100, 1_000), false);
        fs.meta_cache.note_local_write(93, 2048, 9_999);
        let ga = fs
            .try_getattr_sync(make_ctx(93), FuseGetattrIn::default())
            .expect("SharedCoherent fresh getattr hit")
            .unwrap();
        assert_eq!(ga.attr.size, 2048);
        assert_eq!(ga.attr.mtimensec, 9_999);
        let sx = fs
            .try_statx_sync(make_ctx(93), FuseStatxIn::default())
            .expect("SharedCoherent fresh statx hit")
            .unwrap();
        assert_eq!(sx.stat.size, 2048);
        assert!(fs
            .try_statx_sync(
                make_ctx(93),
                FuseStatxIn {
                    sx_flags: libc::AT_STATX_FORCE_SYNC as u32,
                    ..FuseStatxIn::default()
                },
            )
            .is_none());

        // After SharedCoherent TTL (50ms) elapses, both return None.
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert!(fs.try_getattr_sync(make_ctx(93), FuseGetattrIn::default()).is_none());
        assert!(fs.try_statx_sync(make_ctx(93), FuseStatxIn::default()).is_none());
    }

    #[tokio::test]
    async fn notify_worker_delivers_on_single_dedicated_thread_and_shuts_down_cleanly() {
        use std::os::fd::FromRawFd;

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let fs = build_test_handler(1);
        assert!(
            !fs.notify_worker.is_running(),
            "notify worker must start lazily only on first kernel notification"
        );
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        fs.notify_inval_inode_async(10, 0, 0);
        fs.notify_inval_entry_async(1, b"child.txt".to_vec(), false);
        assert!(
            fs.notify_worker.is_running(),
            "dedicated dtfs-fuse-notify OS thread must be active after enqueue"
        );

        // Also test full-resync batch dispatch through the same dedicated thread.
        fs.record_server_stat(sample_stat(11, 64, 100), false);
        fs.record_server_stat(sample_stat(12, 64, 100), false);
        fs.apply_full_resync();

        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 4 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire) >= 4,
            "dedicated dtfs-fuse-notify thread must deliver inode, entry, and batch notifies"
        );
        assert_eq!(fs.metrics.notify_inval_dropped.load(Ordering::Acquire), 0);

        // `destroy()` cleanly drops channel and joins `dtfs-fuse-notify` thread.
        fs.destroy().await;
        assert!(
            !fs.notify_worker.is_running(),
            "destroy() must cleanly shut down and join dtfs-fuse-notify"
        );
    }

    #[tokio::test]
    async fn async_meta_batcher_wires_mutations_fresh_inode_and_bounded_tracking() {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-batcher-test-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mock = spawn_rich_mock().await;

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));

        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &mock.endpoint,
                String::new(),
                Duration::from_secs(5),
                2,
                32,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        let fs = Arc::new(DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        ));
        fs.record_server_stat_with_lookup(sample_dir_stat(1, 2, 1000), false, 1);

        // 1. `mkdir` through AsyncMetaBatcher sets `no_xattrs = true` and tracks dir parent.
        let dir_out = fs
            .mkdir(
                make_ctx(1),
                FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                },
                b"sub".to_vec(),
            )
            .await
            .unwrap();
        let dir_ino = dir_out.nodeid;
        assert!(fs.meta_cache.has_no_xattrs(dir_ino));
        assert_eq!(fs.parent_fuse_ino(dir_ino), 1);

        // 2. `create` (new file -> `created == true`) sets `no_xattrs = true` AND calls
        //    `data_plane.mark_fresh_inode` (so inline `try_write_sync` succeeds with 0 HTTP reads!).
        let created_out = fs
            .create(
                make_ctx(dir_ino),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    mode: libc::S_IFREG | 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"fresh.bin".to_vec(),
            )
            .await
            .unwrap();
        let file_ino = created_out.entry.nodeid;
        assert!(fs.meta_cache.has_no_xattrs(file_ino));
        assert_eq!(
            fs.try_getxattr_sync(make_ctx(file_ino), b"system.posix_acl_access", 0)
                .map(|r| r.unwrap_err()),
            Some(libc::ENODATA)
        );
        // Fresh inode allows immediate partial-chunk write via DataEngine without hitting
        // unreachable `http://127.0.0.1:1` for a ReadPlan!
        let written = fs
            .try_write_sync(
                make_ctx(file_ino),
                FuseWriteIn {
                    fh: created_out.open.fh,
                    offset: 0,
                    size: 16,
                    write_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
                b"0123456789abcdef",
            )
            .expect("fresh inode from batched create must allow inline write")
            .unwrap();
        assert_eq!(written, 16);

        // 3. `symlink` and `mknod` route through AsyncMetaBatcher with caller uid/gid & `no_xattrs=true`.
        let mut sym_ctx = make_ctx(dir_ino);
        sym_ctx.uid = 2026;
        sym_ctx.gid = 3036;
        let sym_out = fs
            .symlink(sym_ctx, b"lnk".to_vec(), b"fresh.bin".to_vec())
            .await
            .unwrap();
        assert!(fs.meta_cache.has_no_xattrs(sym_out.nodeid));
        assert_eq!(sym_out.attr.uid, 2026);
        assert_eq!(sym_out.attr.gid, 3036);

        let mknod_out = fs
            .mknod(
                sym_ctx,
                FuseMknodIn {
                    mode: libc::S_IFREG | 0o600,
                    rdev: 0,
                    umask: 0,
                    padding: 0,
                },
                b"nod".to_vec(),
            )
            .await
            .unwrap();
        assert!(fs.meta_cache.has_no_xattrs(mknod_out.nodeid));
        assert_eq!(mknod_out.attr.uid, 2026);
        assert_eq!(mknod_out.attr.gid, 3036);

        // 4. `link`, metadata-only `setattr`, `rename`, `unlink`, `rmdir` all traverse AsyncMetaBatcher.
        let link_out = fs
            .link(make_ctx(dir_ino), mknod_out.nodeid, b"nod_hard".to_vec())
            .await
            .unwrap();
        assert_eq!(link_out.nodeid, mknod_out.nodeid);

        let chmod_out = fs
            .setattr(
                make_ctx(mknod_out.nodeid),
                FuseSetattrIn {
                    valid: FATTR_MODE,
                    mode: 0o640,
                    ..FuseSetattrIn::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(chmod_out.attr.mode & 0o777, 0o640);

        fs.rename(
            make_ctx(dir_ino),
            dir_ino,
            0,
            b"nod_hard".to_vec(),
            b"nod_moved".to_vec(),
        )
        .await
        .unwrap();
        fs.unlink(make_ctx(dir_ino), b"nod_moved".to_vec())
            .await
            .unwrap();
        fs.unlink(make_ctx(dir_ino), b"nod".to_vec())
            .await
            .unwrap();
        fs.unlink(make_ctx(dir_ino), b"lnk".to_vec())
            .await
            .unwrap();

        // 5. Concurrent symlink burst coalesces multiple items into shared MetadataBatch RPCs!
        let mut futs = Vec::new();
        for i in 0..24usize {
            let fs_c = Arc::clone(&fs);
            futs.push(tokio::spawn(async move {
                fs_c.symlink(
                    make_ctx(dir_ino),
                    format!("burst_{i}").into_bytes(),
                    b"fresh.bin".to_vec(),
                )
                .await
                .unwrap()
            }));
        }
        for f in futs {
            let _ = f.await.unwrap();
        }
        let stats = fs.meta_batcher().stats();
        assert!(
            stats.items_submitted >= 33,
            "expected >= 33 batched metadata ops, got {stats:?}"
        );
        assert!(
            stats.batches_sent > 0 && stats.batches_sent < stats.items_submitted,
            "concurrent symlink burst must coalesce into fewer MetadataBatch RPCs: {stats:?}"
        );
        assert!(
            !mock.batch_sizes.lock().unwrap().is_empty(),
            "mock server must receive MetadataBatch RPCs"
        );

        // 6. `rmdir` prunes `known_dirs` & `parent_map`; `record_server_stat_for_readdir`
        //    does NOT insert untracked non-looked-up files into `known_inodes`!
        let empty_dir = fs
            .mkdir(
                make_ctx(1),
                FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                },
                b"tmp_empty".to_vec(),
            )
            .await
            .unwrap()
            .nodeid;
        assert!(fs.is_known_dir(empty_dir));
        fs.rmdir(make_ctx(1), b"tmp_empty".to_vec()).await.unwrap();
        assert!(!fs.is_known_dir(empty_dir));

        let untracked_file = 99_123u64;
        fs.record_server_stat_for_readdir(sample_stat(untracked_file, 10, 100));
        assert!(
            !fs.is_known_inode(untracked_file),
            "non-looked-up readdir child must not bloat known_inodes"
        );

        // `forget` prunes pinned inode from `known_inodes`.
        assert!(fs.is_known_inode(sym_out.nodeid));
        fs.forget(sym_out.nodeid, 1);
        assert!(!fs.is_known_inode(sym_out.nodeid));

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn claim_release_runs_on_early_setup_error_and_guard_drop() {
        let mock = spawn_rich_mock().await;
        let rt_handle = tokio::runtime::Handle::current();

        // 1. `ClaimReleaseGuard` releases claim automatically if dropped while armed.
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &mock.endpoint,
                String::new(),
                Duration::from_secs(5),
                1,
                4,
                rt_handle.clone(),
            )
            .unwrap(),
        );
        {
            let _guard = ClaimReleaseGuard::new(rt_handle.clone(), Arc::clone(&meta), 1, 7777);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while mock.claim_release_calls.lock().unwrap().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(*mock.claim_release_calls.lock().unwrap(), vec![(1, 7777)]);

        // 2. `run_v2_async_with_ready` acquires exclusive claim and MUST release it cleanly
        //    even when a subsequent step (ExternalClientd connect on unreachable port) fails!
        mock.claim_release_calls.lock().unwrap().clear();
        let (_tx, rx) = watch::channel(false);
        let mut cfg = FuseV2Config::default();
        cfg.meta_grpc_endpoint = mock.endpoint.clone();
        cfg.exclusive = true;
        cfg.coherence_endpoint = Some("off".to_owned());
        cfg.data_plane_mode = DataPlaneMode::ExternalClientd("127.0.0.1:1".parse().unwrap());
        let res = run_v2_async_with_ready(cfg, rx, None).await;
        assert!(res.is_err(), "unreachable external clientd must fail setup");
        let calls = mock.claim_release_calls.lock().unwrap().clone();
        assert_eq!(
            calls.len(),
            1,
            "run_v2_async_with_ready must release acquired exclusive claim on early failure"
        );
        assert_eq!(calls[0].0, 1);
        assert_ne!(calls[0].1, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_writer_suppresses_false_notify_inval_while_shared_coherent_invalidates() {
        use std::os::fd::FromRawFd;

        // Also verify `FuseV2Config::new` wires compact embedded RAM defaults (Goal 2).
        let compact_cfg = FuseV2Config::new(
            "http://127.0.0.1:7940",
            "http://127.0.0.1:7941",
            "tok",
            "/mnt/dtfs",
            "/tmp/dtfs-cache",
        );
        assert_eq!(compact_cfg.clientd_config.ram_write_bytes, 128 * 1024 * 1024);
        assert_eq!(compact_cfg.clientd_config.ram_read_bytes, 256 * 1024 * 1024);
        assert_eq!(
            compact_cfg.clientd_config.pack_buf_pool_max_bytes,
            128 * 1024 * 1024
        );
        assert_eq!(
            compact_cfg.clientd_config.pack_blob_cache_max_bytes,
            32 * 1024 * 1024
        );
        assert_eq!(compact_cfg.clientd_config.durable_lru_max_digests, 128_000);

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let fs = build_test_handler(FUSE_ROOT_ID);
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        // 1. In `SingleWriter`, writeback mtime jitter / O_TRUNC / size drift in
        //    `record_server_stat` MUST NOT emit `notify_inval_inode_async`!
        fs.promote_single_writer();
        let ino = 701u64;
        fs.record_server_stat(sample_stat(ino, 4096, 10_000_000_000), false);
        // Simulate writeback mtime skew (server mtime differs by 5ms) and O_TRUNC (size -> 0).
        fs.record_server_stat(sample_stat(ino, 4096, 10_005_000_000), false);
        fs.record_server_stat(sample_stat(ino, 0, 10_010_000_000), false);
        // Simulate clean `try_setattr_sync` (must NOT allocate `InodeCold` / `barrier`!).
        let clean_ino = 702u64;
        fs.record_server_stat(sample_stat(clean_ino, 1024, 20_000_000_000), false);
        let (_, _, mut wb_caps) = crate::v2::abi::negotiate_init(
            &crate::v2::abi::FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        wb_caps.writeback_cache = true;
        *fs.caps.write().unwrap() = Some(wb_caps);
        // Explicit `FATTR_MTIME` on clean inode MUST NOT be dropped (`P2-01`).
        assert!(fs
            .try_setattr_sync(
                make_ctx(clean_ino),
                FuseSetattrIn {
                    valid: FATTR_MTIME,
                    mtime: 20,
                    mtimensec: 1_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none());
        // `FATTR_MTIME_NOW` within coarse tolerance succeeds inline with zero `InodeCold` / barrier allocation!
        let attr_out = fs
            .try_setattr_sync(
                make_ctx(clean_ino),
                FuseSetattrIn {
                    valid: FATTR_MTIME | FATTR_MTIME_NOW,
                    mtime: 20,
                    mtimensec: 1_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .expect("clean inode FATTR_MTIME_NOW within coarse tolerance must succeed inline")
            .unwrap();
        assert_eq!(attr_out.attr.size, 1024);
        assert!(
            fs.meta_cache.try_get_inode_barrier(clean_ino).is_none(),
            "try_setattr_sync on clean inode must NOT allocate a barrier"
        );
        assert!(
            !fs.meta_cache.get_inode_any(clean_ino).unwrap().has_cold(),
            "try_setattr_sync on clean inode must keep cold = None"
        );

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            0,
            "SingleWriter must emit ZERO self-inflicted notify_inval calls on stat refresh"
        );

        // 2. In `SharedCoherent`, a remote size/mtime change MUST STILL emit `notify_inval_inode_async`!
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        fs.record_server_stat(sample_stat(ino, 8192, 11_000_000_000), false);
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 1 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            1,
            "SharedCoherent MUST emit notify_inval_inode on remote size/mtime change"
        );
        fs.destroy().await;
    }

    fn parse_dirent_names(buf: &[u8], plus: bool) -> Vec<(u64, u64, u32, String)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < buf.len() {
            let (dirent, hdr_sz) = if plus {
                let (dp, _) =
                    crate::v2::abi::read_struct::<FuseDirentPlus>(&buf[off..]).unwrap();
                (dp.dirent, std::mem::size_of::<FuseDirentPlus>())
            } else {
                let (d, _) =
                    crate::v2::abi::read_struct::<crate::v2::abi::FuseDirent>(&buf[off..]).unwrap();
                (d, std::mem::size_of::<crate::v2::abi::FuseDirent>())
            };
            let nlen = dirent.namelen as usize;
            let name = String::from_utf8(buf[off + hdr_sz..off + hdr_sz + nlen].to_vec()).unwrap();
            out.push((dirent.ino, dirent.off, dirent.typ, name));
            let rec = ((hdr_sz + nlen) + 7) & !7;
            off += rec;
        }
        out
    }

    #[tokio::test]
    async fn incremental_dir_snapshot_mkdir_empty_seed_and_inline_sync_readdirplus() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.record_server_stat_with_lookup(sample_dir_stat(1, 2, 1000), false, 1);

        // 1. `mkdir` seeds empty `DirSnapshot` + `complete_dirs` -> `try_readdirplus_sync`
        //    hits inline sync with 0 `ListCookie` RPCs!
        let dir_ino = fs
            .mkdir(
                make_ctx(1),
                FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                },
                b"work".to_vec(),
            )
            .await
            .unwrap()
            .nodeid;
        assert!(fs.meta_cache.get_dir_snapshot(dir_ino).is_some());
        assert!(fs.meta_cache.is_dir_complete(dir_ino));

        let dh = fs
            .try_opendir_sync(make_ctx(dir_ino), FuseOpenIn::default())
            .unwrap()
            .unwrap()
            .fh;
        let rd_empty = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 8192,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("mkdir-seeded empty dir must hit try_readdirplus_sync inline")
            .unwrap();
        let names = parse_dirent_names(&rd_empty, true);
        assert_eq!(
            names.iter().map(|e| e.3.as_str()).collect::<Vec<_>>(),
            vec![".", ".."]
        );
        // Second call at offset=2 hits EOF inline sync with 0 RPCs!
        let rd_eof = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 2,
                    size: 8192,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("EOF follow-up must hit try_readdirplus_sync inline")
            .unwrap();
        assert!(rd_eof.is_empty());
        assert!(
            mock.list_cookie_calls.lock().unwrap().is_empty(),
            "empty mkdir dir must serve readdirplus with 0 ListCookie RPCs"
        );

        // 2. Add symlinks, regular file, and subdir -> incremental `DirSnapshot` updates
        //    in-place so `try_readdirplus_sync` STILL serves inline sync with 0 RPCs!
        let sym1 = fs
            .symlink(make_ctx(dir_ino), b"s1".to_vec(), b"/dst/1".to_vec())
            .await
            .unwrap()
            .nodeid;
        let f1 = fs
            .create(
                make_ctx(dir_ino),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    mode: libc::S_IFREG | 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"f1.txt".to_vec(),
            )
            .await
            .unwrap()
            .entry
            .nodeid;
        let sub1 = fs
            .mkdir(
                make_ctx(dir_ino),
                FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                },
                b"sub".to_vec(),
            )
            .await
            .unwrap()
            .nodeid;

        let rd_plus = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("incrementally updated dir must hit try_readdirplus_sync inline")
            .unwrap();
        let parsed = parse_dirent_names(&rd_plus, true);
        assert_eq!(
            parsed
                .iter()
                .map(|(ino, _, typ, name)| (*ino, *typ, name.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (dir_ino, libc::DT_DIR as u32, "."),
                (1, libc::DT_DIR as u32, ".."),
                (sym1, libc::DT_LNK as u32, "s1"),
                (f1, libc::DT_REG as u32, "f1.txt"),
                (sub1, libc::DT_DIR as u32, "sub"),
            ]
        );
        // Cookies must be strictly increasing.
        assert!(parsed.windows(2).all(|w| w[0].1 < w[1].1));
        assert!(
            mock.list_cookie_calls.lock().unwrap().is_empty(),
            "local symlink/create/mkdir + readdirplus must issue 0 ListCookie RPCs"
        );

        // 3. Remove `f1.txt` via `unlink` -> incremental removal preserves `DirSnapshot`
        //    and ascending cookies, serving exact remaining entries inline sync with 0 RPCs!
        fs.unlink(make_ctx(dir_ino), b"f1.txt".to_vec())
            .await
            .unwrap();
        let rd_after_unlink = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("unlink must keep DirSnapshot warm for inline readdirplus")
            .unwrap();
        let parsed_after = parse_dirent_names(&rd_after_unlink, true);
        assert_eq!(
            parsed_after.iter().map(|e| e.3.as_str()).collect::<Vec<_>>(),
            vec![".", "..", "s1", "sub"]
        );
        assert!(parsed_after.windows(2).all(|w| w[0].1 < w[1].1));
        assert!(mock.list_cookie_calls.lock().unwrap().is_empty());

        // 4. Invalidate `sym1`'s `InodeMeta`: `try_readdirplus_sync` MUST fall back (`None`)
        //    WITHOUT leaking `lookup_count` on `sub1`, while `try_readdir_sync` STILL hits inline!
        let sub1_nlookup_before = fs.meta_cache.get_inode_any(sub1).unwrap().lookup_count;
        fs.meta_cache.invalidate_inode(sym1);
        assert!(
            fs.try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .is_none(),
            "stale child meta must cause try_readdirplus_sync to fall back cleanly"
        );
        assert_eq!(
            fs.meta_cache.get_inode_any(sub1).unwrap().lookup_count,
            sub1_nlookup_before,
            "fallback must NOT leak nlookup on sibling entries"
        );
        // `try_readdir_sync` (no attrs needed) still succeeds inline!
        let rd_plain = fs
            .try_readdir_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("try_readdir_sync must hit inline from DirSnapshot")
            .unwrap();
        assert_eq!(
            parse_dirent_names(&rd_plain, false)
                .iter()
                .map(|e| e.3.as_str())
                .collect::<Vec<_>>(),
            vec![".", "..", "s1", "sub"]
        );

        // 5. Cold dir fallback via `do_readdir` -> fetches 1 `ListCookie`, populates atomically,
        //    and subsequent `try_readdirplus_sync` hits inline with 0 extra RPCs!
        fs.meta_cache.invalidate_dir(dir_ino);
        let cold_bytes = fs
            .readdirplus(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .await
            .unwrap();
        assert_eq!(mock.list_cookie_calls.lock().unwrap().len(), 1);
        assert_eq!(
            parse_dirent_names(&cold_bytes, true)
                .iter()
                .map(|e| e.3.as_str())
                .collect::<Vec<_>>(),
            vec![".", "..", "s1", "sub"]
        );
        let warm_bytes = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16_384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .expect("post-ListCookie dir must hit try_readdirplus_sync inline")
            .unwrap();
        assert_eq!(mock.list_cookie_calls.lock().unwrap().len(), 1);
        assert_eq!(
            parse_dirent_names(&warm_bytes, true)
                .iter()
                .map(|e| e.3.as_str())
                .collect::<Vec<_>>(),
            vec![".", "..", "s1", "sub"]
        );
    }

    #[tokio::test]
    async fn read_serves_ram_hot_clean_bytes_before_splice_fd_and_respects_coherence() {
        use dtfs_proto_types::direct::{
            DirectCheckDigestsReply, DirectCommitBatchReply, DirectCommitBatchRequest,
            DirectObjectLoc, DirectReadExtent, DirectReadPlan, DirectReadPlanBatchReply,
            DirectReadPlanBatchRequest, DirectStorageLayout, DirectUploadLeaseReply,
            DirectWriteCommitResult, DIRECT_CHECK_DIGESTS_PATH, DIRECT_COMMIT_BATCH_PATH,
            DIRECT_READ_PLAN_BATCH_PATH, DIRECT_UPLOAD_LEASE_PATH,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Default)]
        struct DirectMockState {
            read_plan_calls: usize,
            files: HashMap<u64, (u64, u64, DirectObjectLoc)>,
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(DirectMockState::default()));
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st_arc = Arc::clone(&srv_state);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let path = hdr_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_owned();
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + content_len {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = &buf[hdr_end..hdr_end + content_len];
                    let resp_json = match path.as_str() {
                        DIRECT_CHECK_DIGESTS_PATH => serde_json::to_string(
                            &DirectCheckDigestsReply {
                                durable: Vec::new(),
                            },
                        )
                        .unwrap(),
                        DIRECT_UPLOAD_LEASE_PATH => serde_json::to_string(
                            &DirectUploadLeaseReply {
                                lease_id: "lease-ram-fast".to_owned(),
                                expires_at_ns: 9_000_000_000_000_000_000,
                                pinned_keys: 1,
                            },
                        )
                        .unwrap(),
                        DIRECT_COMMIT_BATCH_PATH => {
                            let req: DirectCommitBatchRequest =
                                serde_json::from_slice(body).unwrap();
                            let mut st = st_arc.lock().unwrap();
                            let mut pack_locs = HashMap::new();
                            for p in &req.packs {
                                for m in &p.members {
                                    pack_locs.insert(
                                        m.id.clone(),
                                        DirectObjectLoc::Packed {
                                            digest: m.id.clone(),
                                            pack: p.pack.clone(),
                                            pack_offset: m.offset,
                                            pack_len: m.len,
                                        },
                                    );
                                }
                            }
                            let mut results = Vec::new();
                            for w in &req.writes {
                                let loc = pack_locs.get(&w.digest).cloned().unwrap_or_else(|| {
                                    DirectObjectLoc::Chunk {
                                        digest: w.digest.clone(),
                                    }
                                });
                                st.files.insert(w.ino, (w.file_size, 2, loc));
                                results.push(DirectWriteCommitResult {
                                    ino: w.ino,
                                    chunk_index: w.chunk_index,
                                    errno: 0,
                                    generation: 2,
                                    file_size: w.file_size,
                                    unlinked: false,
                                });
                            }
                            serde_json::to_string(&DirectCommitBatchReply {
                                packs_registered: req.packs.len(),
                                durable_marked: results.len(),
                                committed: results.len(),
                                failed: 0,
                                results,
                            })
                            .unwrap()
                        }
                        DIRECT_READ_PLAN_BATCH_PATH => {
                            let req: DirectReadPlanBatchRequest =
                                serde_json::from_slice(body).unwrap();
                            let mut st = st_arc.lock().unwrap();
                            st.read_plan_calls += 1;
                            let plans = req
                                .reads
                                .into_iter()
                                .map(|r| {
                                    if let Some((fsize, gen, loc)) = st.files.get(&r.ino).cloned() {
                                        let len =
                                            r.size.min(fsize.saturating_sub(r.offset) as usize);
                                        DirectReadPlan {
                                            ino: r.ino,
                                            errno: 0,
                                            file_size: fsize,
                                            generation: gen,
                                            read_size: len,
                                            extents: vec![DirectReadExtent {
                                                chunk_index: 0,
                                                inside_offset: r.offset as usize,
                                                len,
                                                extent_size: fsize as usize,
                                                base: Some(loc),
                                                overlay: None,
                                                overlay_pages: Vec::new(),
                                            }],
                                        }
                                    } else {
                                        DirectReadPlan {
                                            ino: r.ino,
                                            errno: libc::ENOENT,
                                            file_size: 0,
                                            generation: 0,
                                            read_size: 0,
                                            extents: Vec::new(),
                                        }
                                    }
                                })
                                .collect();
                            serde_json::to_string(&DirectReadPlanBatchReply { plans }).unwrap()
                        }
                        _ => "{}".to_owned(),
                    };
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    let _ = sock.write_all(wire.as_bytes()).await;
                });
            }
        });

        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-ram-read-fast-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let http_url = format!("http://{http_addr}");
        let mut cd_cfg = ClientdConfig::for_embedded_compact(
            http_url.clone(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                http_url,
                "test-token".to_owned(),
                30_000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap(),
        );
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            Arc::clone(&cd_metrics),
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));

        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        // Explicitly enable `splice_write` so a >= 32 KiB read WOULD take `SpliceFd` if
        // the Tier-1 RAM fast path did not run first!
        let (_, _, mut caps) = crate::v2::abi::negotiate_init(
            &crate::v2::abi::FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        caps.splice_write = true;
        *fs.caps.write().unwrap() = Some(caps);

        // Write 64 KiB (`>= SPLICE_MIN_READ_BYTES`) and flush -> populates Tier-1 RAM LRU,
        // Tier-3 NVMe CAS, and `ReadPlanCache`.
        let ino = 4242u64;
        let payload: Vec<u8> = (0..65_536usize)
            .map(|i| ((i.wrapping_mul(17).wrapping_add(3)) & 0xFF) as u8)
            .collect();
        fs.record_server_stat(sample_stat(ino, payload.len() as u64, 1000), false);
        eng.mark_fresh_inode(ino);
        eng.write_async(ino, 0, &payload, DirectMtimeMode::Set, 1000, 1)
            .await
            .unwrap();
        eng.flush(ino, true).await.unwrap();
        assert!(!eng.has_dirty_inode(ino));

        let rp_before = state.lock().unwrap().read_plan_calls;
        let bos_gets_before = cd_metrics.bos_get_requests_total.load(Ordering::Relaxed);

        // 1. Clean SingleWriter 64 KiB read MUST serve `ReadReply::Bytes` directly from
        //    Tier-1 RAM (`try_read_from_ram_sync_verified`) WITHOUT invoking `SpliceFd`,
        //    `get_read_plan_batch`, or BOS!
        let reply = fs
            .read(
                make_ctx(ino),
                FuseReadIn {
                    fh: 0,
                    offset: 0,
                    size: payload.len() as u32,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .await
            .unwrap();
        match reply {
            ReadReply::Bytes(got) => assert_eq!(got, payload),
            ReadReply::SpliceFd { .. } => {
                panic!("RAM-hot read must hit Tier-1 RAM fast path before SpliceFd!")
            }
            ReadReply::Shared(_) => panic!("unexpected Shared reply"),
        }
        assert_eq!(
            state.lock().unwrap().read_plan_calls,
            rp_before,
            "RAM-hot clean read must issue 0 ReadPlan RPCs"
        );
        assert_eq!(
            cd_metrics.bos_get_requests_total.load(Ordering::Relaxed),
            bos_gets_before,
            "RAM-hot clean read must issue 0 BOS GETs"
        );

        // 2. In `SharedCoherent` mode, `min_generation = Some(u64::MAX)` bypasses unverified
        //    RAM fast path and verifies generation via `read-plan-batch` while keeping bytes exact!
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        let shared_reply = fs
            .read(
                make_ctx(ino),
                FuseReadIn {
                    fh: 0,
                    offset: 0,
                    size: payload.len() as u32,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
            )
            .await
            .unwrap();
        match shared_reply {
            ReadReply::Bytes(got) => assert_eq!(got, payload),
            _ => panic!("expected ReadReply::Bytes in SharedCoherent"),
        }
        assert_eq!(
            state.lock().unwrap().read_plan_calls,
            rp_before + 1,
            "SharedCoherent must still verify generation via ReadPlan RPC"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn wave6_claim_renewal_survives_server_restart_epoch_move_and_extended_outage() {
        use std::collections::VecDeque;

        let script: Arc<Mutex<VecDeque<std::result::Result<ClaimGrant, Error>>>> =
            Arc::new(Mutex::new(VecDeque::from([
                // 1. Normal same-epoch renewal -> healthy, 0 epoch moves.
                Ok(ClaimGrant {
                    epoch: 100,
                    lease_seconds: 0,
                    granted: true,
                    granted_flags: 1,
                }),
                // 2. Brief server restart (EHOSTUNREACH) then re-grant at strictly newer epoch 200.
                Err(Error::new(libc::EHOSTUNREACH, "server restarting")),
                Ok(ClaimGrant {
                    epoch: 200,
                    lease_seconds: 0,
                    granted: true,
                    granted_flags: 1,
                }),
                // 3. Extended outage exceeding 35ms lease_dur -> fail-closed degraded, then self-heals at epoch 300!
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Err(Error::new(libc::ECONNREFUSED, "server reloading checkpoint")),
                Ok(ClaimGrant {
                    epoch: 300,
                    lease_seconds: 60,
                    granted: true,
                    granted_flags: 1,
                }),
            ])));
        let claim_epoch = Arc::new(AtomicU64::new(100));
        let claim_degraded = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(FuseV2Metrics::new());
        let renew_notify = Arc::new(Notify::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let epoch_moves: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let observed_degraded_during_outage = Arc::new(AtomicBool::new(false));

        let script_cl = Arc::clone(&script);
        let deg_obs = Arc::clone(&observed_degraded_during_outage);
        let deg_chk = Arc::clone(&claim_degraded);
        let ep_moves_cb = Arc::clone(&epoch_moves);
        let task = tokio::spawn(run_claim_renewal_loop(
            move || {
                let s = Arc::clone(&script_cl);
                let deg_obs = Arc::clone(&deg_obs);
                let deg_chk = Arc::clone(&deg_chk);
                async move {
                    if deg_chk.load(Ordering::Acquire) {
                        deg_obs.store(true, Ordering::Release);
                    }
                    s.lock().unwrap().pop_front().unwrap_or(Ok(ClaimGrant {
                        epoch: 300,
                        lease_seconds: 60,
                        granted: true,
                        granted_flags: 1,
                    }))
                }
            },
            Arc::clone(&claim_epoch),
            Arc::clone(&claim_degraded),
            Duration::from_millis(35),
            Duration::from_millis(25),
            Duration::from_millis(12),
            Arc::clone(&renew_notify),
            shutdown_rx,
            Arc::clone(&metrics),
            move |old_ep, new_ep| {
                ep_moves_cb.lock().unwrap().push((old_ep, new_ep));
            },
        ));

        // Phase 1+2: wake promptly via `renew_notify`; Phase 3: let natural retry backoff cross `lease_dur`.
        renew_notify.notify_one();
        let deadline = Instant::now() + Duration::from_secs(5);
        while claim_epoch.load(Ordering::Acquire) < 300 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = shutdown_tx.send(true);
        task.await.unwrap();

        assert_eq!(claim_epoch.load(Ordering::Acquire), 300);
        assert!(
            observed_degraded_during_outage.load(Ordering::Acquire),
            "mount must fail-closed (degraded=true) once extended outage exceeds lease_dur"
        );
        assert!(
            !claim_degraded.load(Ordering::Acquire),
            "mount must self-heal after server returns and re-grants exclusive claim"
        );
        assert_eq!(metrics.claim_degraded.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.claim_epoch_moves.load(Ordering::Relaxed), 2);
        assert_eq!(*epoch_moves.lock().unwrap(), vec![(100, 200), (200, 300)]);
    }

    #[tokio::test]
    async fn wave6_claim_renewal_permanently_fences_on_ebusy_conflict() {
        let claim_epoch = Arc::new(AtomicU64::new(50));
        let claim_degraded = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(FuseV2Metrics::new());
        let renew_notify = Arc::new(Notify::new());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicU64::new(0));
        let calls_cl = Arc::clone(&calls);

        let task = tokio::spawn(run_claim_renewal_loop(
            move || {
                let c = Arc::clone(&calls_cl);
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    Err(Error::new(
                        libc::EBUSY,
                        "claim denied: an intersecting root is already claimed",
                    ))
                }
            },
            Arc::clone(&claim_epoch),
            Arc::clone(&claim_degraded),
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_millis(10),
            Arc::clone(&renew_notify),
            shutdown_rx,
            Arc::clone(&metrics),
            |_, _| panic!("EBUSY conflict must never invoke on_epoch_move"),
        ));

        renew_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("renewal loop must terminate immediately on EBUSY fence")
            .unwrap();

        assert!(claim_degraded.load(Ordering::Acquire));
        assert_eq!(metrics.claim_degraded.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.claim_epoch_moves.load(Ordering::Relaxed), 0);
        assert_eq!(claim_epoch.load(Ordering::Acquire), 50);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn bounded_parent_map_and_known_dirs_stay_under_cap_and_refresh_metrics() {
        let mut cfg = FuseV2Config::default();
        cfg.max_inodes = 1024; // 16 per shard * 64 shards = 1024 total cap
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                tokio::runtime::Handle::current(),
            )
            .expect("client"),
        );
        let data_plane = Arc::new(DirectDataPlane::external(Arc::new(Dtf1DataClient::new(
            "127.0.0.1:1".parse().unwrap(),
            String::new(),
            1,
        ))));
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 4));
        let metrics = Arc::new(FuseV2Metrics::new());
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            Arc::clone(&metrics),
            1,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        let total_cap = fs.aux_cap_per_shard * META_CACHE_SHARDS;
        // Insert 2× cap entries across all shards into both `known_dirs` and `parent_map`.
        for i in 1..=(total_cap * 2) as u64 {
            let ino = 10_000 + i;
            fs.track_known_dir(ino);
            fs.record_parent(ino, 1);
        }
        assert!(
            fs.known_dirs_len() <= total_cap,
            "known_dirs {} exceeded total cap {total_cap}",
            fs.known_dirs_len()
        );
        assert!(
            fs.parent_map_len() <= total_cap,
            "parent_map {} exceeded total cap {total_cap}",
            fs.parent_map_len()
        );
        // Single-shard flood (multiples of 64 all hash to shard 0) also stays strictly <= shard cap.
        for i in 1..=(fs.aux_cap_per_shard * 4) as u64 {
            let ino = (100_000 + i) * 64;
            fs.track_known_dir(ino);
            fs.record_parent(ino, 64);
        }
        assert!(
            fs.known_dirs[0].read().unwrap().len() <= fs.aux_cap_per_shard,
            "shard 0 known_dirs exceeded shard cap"
        );
        assert!(
            fs.parent_map[0].read().unwrap().len() <= fs.aux_cap_per_shard,
            "shard 0 parent_map exceeded shard cap"
        );

        // Most recently inserted entry is retained (oldest-first eviction), and missing entries
        // safely fall back to root without error.
        let latest = (100_000 + (fs.aux_cap_per_shard * 4) as u64) * 64;
        assert!(fs.is_known_dir(latest));
        assert_eq!(fs.parent_fuse_ino(latest), 64);
        assert_eq!(fs.parent_fuse_ino(999_999_999), FUSE_ROOT_ID);

        // `run_maintenance` populates cache gauges in Prometheus output.
        fs.run_maintenance();
        assert_eq!(
            metrics.known_dirs_entries.load(Ordering::Relaxed) as usize,
            fs.known_dirs_len()
        );
        assert_eq!(
            metrics.parent_map_entries.load(Ordering::Relaxed) as usize,
            fs.parent_map_len()
        );
        let prom = metrics.render_prometheus();
        assert!(prom.contains("dtfs_fuse_meta_cache_inodes "));
        assert!(prom.contains("dtfs_fuse_meta_cache_pinned_inodes "));
        assert!(prom.contains("dtfs_fuse_close_errors_total 0"));
    }

    #[tokio::test]
    async fn close_batcher_retries_transient_errors_drops_gone_and_tracks_exhausted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let closed_fhs = Arc::new(Mutex::new(Vec::new()));
        let batch_sizes = Arc::new(Mutex::new(Vec::new()));
        let batch_close_faults = Arc::new(Mutex::new(VecDeque::new()));
        let item_close_errnos: Arc<Mutex<HashMap<u64, VecDeque<i32>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let single_close_faults: Arc<
            Mutex<HashMap<u64, VecDeque<std::result::Result<i32, tonic::Status>>>>,
        > = Arc::new(Mutex::new(HashMap::new()));
        let batch_inflight_now = Arc::new(AtomicUsize::new(0));
        let batch_inflight_peak = Arc::new(AtomicUsize::new(0));
        let batch_delay_ms = Arc::new(AtomicU64::new(0));

        let svc = MiniMockFuse {
            open_calls: Arc::new(Mutex::new(Vec::new())),
            unlink_calls: Arc::new(Mutex::new(Vec::new())),
            batch_sizes: Arc::clone(&batch_sizes),
            closed_fhs: Arc::clone(&closed_fhs),
            setattr_calls: Arc::new(Mutex::new(Vec::new())),
            removexattr_calls: Arc::new(Mutex::new(Vec::new())),
            getxattr_calls: Arc::new(Mutex::new(Vec::new())),
            claim_release_calls: Arc::new(Mutex::new(Vec::new())),
            list_cookie_calls: Arc::new(Mutex::new(Vec::new())),
            listxattr_calls: Arc::new(Mutex::new(Vec::new())),
            lookup_calls: Arc::new(Mutex::new(Vec::new())),
            inodes: Arc::new(Mutex::new(HashMap::new())),
            children: Arc::new(Mutex::new(HashMap::new())),
            xattrs: Arc::new(Mutex::new(HashMap::new())),
            next_ino: AtomicU64::new(100),
            next_fh: AtomicU64::new(500),
            batch_close_faults: Arc::clone(&batch_close_faults),
            item_close_errnos: Arc::clone(&item_close_errnos),
            single_close_faults: Arc::clone(&single_close_faults),
            batch_inflight_now: Arc::clone(&batch_inflight_now),
            batch_inflight_peak: Arc::clone(&batch_inflight_peak),
            batch_delay_ms: Arc::clone(&batch_delay_ms),
            force_setattr_errno: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            force_open_errno: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            force_stat_errno: Arc::new(Mutex::new(HashMap::new())),
            setattr_delay_ms: Arc::new(AtomicU64::new(0)),
            xattr_delay_ms: Arc::new(AtomicU64::new(0)),
        };
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let _ = tonic::transport::Server::builder()
                .add_service(dtfs_client::pb::fuse_server::FuseServer::new(svc))
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let endpoint = format!("http://{addr}");
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &endpoint,
                String::new(),
                Duration::from_secs(5),
                4,
                16,
                rt_handle.clone(),
            )
            .expect("client"),
        );
        let metrics = Arc::new(FuseV2Metrics::new());
        let batcher = CloseBatcher::new(Arc::clone(&meta), Arc::clone(&metrics));
        batcher.start(&rt_handle);

        // 1. Two transient gRPC Unavailable errors followed by success on attempt 3.
        {
            let mut faults = batch_close_faults.lock().unwrap();
            faults.push_back(tonic::Status::unavailable("server restarting"));
            faults.push_back(tonic::Status::deadline_exceeded("slow commit"));
        }
        assert!(batcher.enqueue(101));
        assert!(batcher.enqueue(102));
        batcher.drain().await;

        let mut got = closed_fhs.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![101, 102], "transient gRPC close failures must retry and succeed");
        assert!(metrics.close_retries_total.load(Ordering::Relaxed) >= 4);
        assert_eq!(metrics.close_errors_total.load(Ordering::Relaxed), 0);

        // 2. Per-item behavior:
        //    - fh 201: EAGAIN once -> retries and succeeds!
        //    - fh 202: ENOENT -> dropped cleanly (0 errors, no retry)!
        //    - fh 203: EBADF -> dropped cleanly (0 errors, no retry)!
        //    - fh 204: ESTALE -> dropped cleanly (0 errors, no retry)!
        //    - fh 205: EBUSY 3 times -> exhausts retries and increments close_errors_total by 1!
        {
            let mut m = item_close_errnos.lock().unwrap();
            m.insert(201, VecDeque::from([libc::EAGAIN]));
            m.insert(202, VecDeque::from([libc::ENOENT]));
            m.insert(203, VecDeque::from([libc::EBADF]));
            m.insert(204, VecDeque::from([libc::ESTALE]));
            m.insert(205, VecDeque::from([libc::EBUSY, libc::EBUSY, libc::EBUSY]));
        }
        for fh in 201..=205u64 {
            assert!(batcher.enqueue(fh));
        }
        batcher.drain().await;

        assert!(
            closed_fhs.lock().unwrap().contains(&201),
            "per-item EAGAIN close must retry and succeed"
        );
        assert_eq!(
            metrics.close_errors_total.load(Ordering::Relaxed),
            1,
            "only exhausted fh 205 must increment close_errors_total (ENOENT/EBADF/ESTALE dropped cleanly)"
        );

        // 3. Direct `close_single_with_retry` (used by `DtfsFuseV2::release`) retries transient
        //    gRPC Unavailable and succeeds without incrementing `close_errors_total`.
        single_close_faults.lock().unwrap().insert(
            301,
            VecDeque::from([
                Err(tonic::Status::unavailable("blip 1")),
                Err(tonic::Status::resource_exhausted("calm 2")),
            ]),
        );
        close_single_with_retry(&meta, &metrics, 301).await;
        assert!(closed_fhs.lock().unwrap().contains(&301));
        assert_eq!(metrics.close_errors_total.load(Ordering::Relaxed), 1);

        // 4. Concurrency: enqueue 256 handles with 30ms mock RPC delay -> runs > 1 batch in parallel
        //    (up to CLOSE_BATCH_MAX_CONCURRENCY = 4) with every RPC <= CLOSE_BATCH_MAX_ITEMS (64).
        batch_delay_ms.store(30, Ordering::Relaxed);
        batch_inflight_peak.store(0, Ordering::Relaxed);
        batch_sizes.lock().unwrap().clear();
        for fh in 1000..1256u64 {
            assert!(batcher.enqueue(fh));
        }
        batcher.drain().await;
        assert!(
            batch_inflight_peak.load(Ordering::Acquire) >= 2,
            "expected concurrent close RPCs, peak inflight={}",
            batch_inflight_peak.load(Ordering::Acquire)
        );
        assert!(
            batch_inflight_peak.load(Ordering::Acquire) <= CLOSE_BATCH_MAX_CONCURRENCY,
            "peak inflight exceeded CLOSE_BATCH_MAX_CONCURRENCY"
        );
        assert!(
            batch_sizes
                .lock()
                .unwrap()
                .iter()
                .all(|&sz| sz <= CLOSE_BATCH_MAX_ITEMS),
            "every MetadataBatch RPC must stay <= server ceiling {CLOSE_BATCH_MAX_ITEMS}"
        );

        // 5. Queue cap backpressure: artificially fill queue to CLOSE_BATCH_QUEUE_CAP and verify
        //    enqueue returns false and has_capacity(1) is false (never grows unboundedly).
        {
            let mut st = batcher.state.lock().unwrap();
            for fh in 1..=(CLOSE_BATCH_QUEUE_CAP as u64) {
                st.queue.push_back(fh);
            }
        }
        assert_eq!(batcher.queue_len(), CLOSE_BATCH_QUEUE_CAP);
        assert!(!batcher.has_capacity(1));
        assert!(
            !batcher.enqueue(999_999),
            "enqueue must reject once CloseBatchState::queue hits CLOSE_BATCH_QUEUE_CAP"
        );
        {
            batcher.state.lock().unwrap().queue.clear();
        }
        assert!(batcher.has_capacity(2));

        batcher.stop_and_drain().await;
        drop(stop_tx);
    }

    #[tokio::test]
    async fn try_release_sync_external_clientd_falls_back_on_meta_discard() {
        let (endpoint, _opens, _unlinks, _batch_sizes, _closed_fhs, _stop) =
            spawn_mini_mock().await;
        // `build_test_handler_with_endpoint` constructs ExternalClientd mode (`embedded_engine() == None`).
        let fs = build_test_handler_with_endpoint(&endpoint, true);
        fs.start_close_batcher(&tokio::runtime::Handle::current());
        assert!(
            fs.data_plane.embedded_engine().is_none(),
            "test must exercise ExternalClientd data plane mode"
        );

        let ino = 777u64;
        fs.record_server_stat(sample_stat(ino, 1024, 100), false);
        let open_res = fs
            .try_open_sync(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .expect("ro open hit")
            .expect("ok");

        // Mark inode unlinked while open -> `try_release_sync` MUST return `None` in ExternalClientd
        // mode (preserving the handle & `unlinked_open` flag so async `release()` sends DISCARD!).
        assert!(fs.meta_cache.mark_unlinked(ino));
        let rel = FuseReleaseIn {
            fh: open_res.fh,
            flags: 0,
            release_flags: 0,
            lock_owner: 0,
        };
        assert!(
            fs.try_release_sync(make_ctx(ino), rel).is_none(),
            "ExternalClientd release with pending meta_discard must fall through to async release"
        );
        assert!(
            fs.get_handle(open_res.fh).is_some(),
            "fallback must preserve OpenHandle for async release()"
        );
        assert!(fs.meta_cache.is_unlinked_open(ino));
        assert!(fs.meta_cache.has_open_handles(ino));

        // Direct atomic check: `try_note_release_mode_with_fh_unless_discard` refuses mutation too.
        assert!(fs
            .meta_cache
            .try_note_release_mode_with_fh_unless_discard(ino, false, OpenIoMode::Cached, false)
            .is_none());
        assert!(fs.meta_cache.is_unlinked_open(ino));

        fs.destroy().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shared_coherent_stale_readdir_after_local_write_flush_does_not_clobber_size() {
        use std::os::fd::FromRawFd;

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let fs = build_test_handler(FUSE_ROOT_ID);
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        // --- Scenario A: Exact build1-shared repro (`ino = 8197`, size 1876) ---
        // 1. Cache ino = 8197 with size = 1876, mtime_ns = 2000, ctime_ns = 2000.
        let ino = 8197u64;
        fs.record_server_stat(sample_stat(ino, 1876, 2000), false);

        // 2. Capture `rpc_start_seq` BEFORE local write + flush (simulating concurrent
        //    `ListCookie` started before Thread 1 wrote & flushed).
        let rpc_start_seq = fs.local_mutation_seq.load(Ordering::Acquire);
        fs.meta_cache.note_local_write(ino, 1876, 2000);
        fs.note_local_inode_mutation(ino); // simulates FUSE_FLUSH completion (`!is_dirty`)

        // 3. Stale ListCookie snapshot (`size = 0, mtime_ns = 1000, ctime_ns = 1000`) arrives
        //    AFTER flush completed (`!is_dirty`).
        let stale_stat = sample_stat(ino, 0, 1000);
        let after_stale =
            fs.record_server_stat_with_rpc_seq(stale_stat, false, 0, Some(rpc_start_seq));
        assert_eq!(after_stale.effective_compact_stat().size, 1876);
        assert_eq!(
            after_stale.ttl_ms, 0,
            "raced RPC response must return zero TTL to avoid kernel caching"
        );
        let cached = fs.meta_cache.get_inode_any(ino).unwrap();
        assert_eq!(
            cached.effective_compact_stat().size,
            1876,
            "stale ListCookie MUST NOT clobber MetaCache size to 0"
        );

        // --- Scenario B: Guard 1 isolated when stale `stat.ctime_ns > prev.stat.ctime_ns` ---
        // Models `open(O_TRUNC)` (leaving `prev.stat` at old ctime=900) -> `write(1876)` -> `flush()`
        // raced by `ListCookie` that saw the server's intermediate `O_TRUNC` (`size=0, ctime=1000`).
        let ino_b = 8200u64;
        fs.record_server_stat(sample_stat(ino_b, 0, 900), false);
        let rpc_start_b = fs.local_mutation_seq.load(Ordering::Acquire);
        fs.meta_cache.note_local_write(ino_b, 1876, 2000);
        fs.note_local_inode_mutation(ino_b);
        let after_stale_b = fs.record_server_stat_with_rpc_seq(
            sample_stat(ino_b, 0, 1000),
            false,
            0,
            Some(rpc_start_b),
        );
        assert_eq!(after_stale_b.effective_compact_stat().size, 1876);
        assert_eq!(
            fs.meta_cache
                .get_inode_any(ino_b)
                .unwrap()
                .effective_compact_stat()
                .size,
            1876,
            "Guard 1 must reject stale O_TRUNC snapshot even when server ctime advanced 900 -> 1000"
        );

        // --- Scenario C: Guard 1 with cold/uncached `prev == None` inserts with ZERO TTL ---
        let cold_ino = 8198u64;
        let cold_rpc_start = fs.local_mutation_seq.load(Ordering::Acquire);
        fs.note_local_inode_mutation(cold_ino);
        let cold_meta = fs.record_server_stat_with_rpc_seq(
            sample_stat(cold_ino, 0, 1000),
            false,
            1,
            Some(cold_rpc_start),
        );
        assert_eq!(cold_meta.ttl_ms, 0);
        assert_eq!(cold_meta.lookup_count, 1);
        assert!(
            fs.meta_cache
                .get_fresh_inode_within(cold_ino, Duration::from_millis(50))
                .is_none(),
            "stale cold insert must have ZERO TTL in MetaCache"
        );

        // --- Scenario D: Guard 2 (`ctime_ns` monotonicity) without any local mutation ---
        let ino_d = 8199u64;
        fs.record_server_stat(sample_stat(ino_d, 1876, 2000), false);
        let fresh_seq_d = fs.local_mutation_seq.load(Ordering::Acquire);
        let after_reordered = fs.record_server_stat_with_rpc_seq(
            sample_stat(ino_d, 0, 1000),
            false,
            1,
            Some(fresh_seq_d),
        );
        assert_eq!(after_reordered.effective_compact_stat().size, 1876);
        assert_eq!(after_reordered.lookup_count, 1);
        assert_eq!(
            fs.meta_cache
                .get_inode_any(ino_d)
                .unwrap()
                .effective_compact_stat()
                .size,
            1876,
            "Guard 2 must reject reordered server response with strictly smaller ctime_ns"
        );

        // --- Scenario E: In-flight `enter_local_inode_mutation` closes mid-flush window ---
        let mid_flush_seq;
        {
            let _guard = fs.enter_local_inode_mutation(ino);
            mid_flush_seq = fs.local_mutation_seq.load(Ordering::Acquire);
            // Even with `mid_flush_seq == current_seq` and newer `ctime_ns = 2500`, the
            // active flush guard MUST reject a racing stale read-only stat!
            let during = fs.record_server_stat_with_rpc_seq(
                sample_stat(ino, 0, 2500),
                false,
                0,
                Some(mid_flush_seq),
            );
            assert_eq!(during.effective_compact_stat().size, 1876);
            assert_eq!(during.ttl_ms, 0);
        }
        // After guard drop, `last_local_mutation_seq(ino) > mid_flush_seq`, so an RPC that
        // started mid-flush and returns post-flush is STILL rejected!
        let post_drop = fs.record_server_stat_with_rpc_seq(
            sample_stat(ino, 0, 2500),
            false,
            0,
            Some(mid_flush_seq),
        );
        assert_eq!(post_drop.effective_compact_stat().size, 1876);

        // Confirm ZERO false invalidations were emitted across Scenarios A..E.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            0,
            "stale ListCookie/Stat responses MUST emit 0 remote invalidations"
        );

        // --- Scenario F: Genuine NEW remote truncate AFTER flush MUST update & invalidate ---
        let post_flush_seq = fs.local_mutation_seq.load(Ordering::Acquire);
        let after_remote_trunc = fs.record_server_stat_with_rpc_seq(
            sample_stat(ino, 0, 3000),
            false,
            0,
            Some(post_flush_seq),
        );
        assert_eq!(after_remote_trunc.effective_compact_stat().size, 0);
        assert_eq!(after_remote_trunc.local_size(), None);
        assert_eq!(
            fs.meta_cache
                .get_inode_any(ino)
                .unwrap()
                .effective_compact_stat()
                .size,
            0,
            "genuine post-flush remote truncate MUST update MetaCache size to 0"
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 1 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire),
            1,
            "genuine post-flush remote truncate MUST emit notify_inval_inode"
        );

        fs.destroy().await;
    }

    #[tokio::test]
    async fn shared_coherent_readdirplus_zeroes_attr_valid_for_raced_child() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        fs.record_server_stat_with_lookup(sample_dir_stat(1, 2, 1000), false, 1);

        // Create directory `s_00` and two files `f_raced` + `f_clean` (server size = 0).
        let dir_ino = fs
            .mkdir(
                make_ctx(1),
                FuseMkdirIn {
                    mode: 0o755,
                    umask: 0,
                },
                b"s_00".to_vec(),
            )
            .await
            .unwrap()
            .nodeid;
        let raced_ino = fs
            .create(
                make_ctx(dir_ino),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_WRONLY) as u32,
                    mode: libc::S_IFREG | 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"f_raced".to_vec(),
            )
            .await
            .unwrap()
            .entry
            .nodeid;
        let clean_ino = fs
            .create(
                make_ctx(dir_ino),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_WRONLY) as u32,
                    mode: libc::S_IFREG | 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"f_clean".to_vec(),
            )
            .await
            .unwrap()
            .entry
            .nodeid;

        // Simulate local write (size = 1876) on `f_raced` + active local flush guard while
        // `ListCookie` returns the server's pre-flush `size = 0` snapshot for `f_raced`.
        fs.meta_cache.note_local_write(raced_ino, 1876, now_ns());
        let _active_flush = fs.enter_local_inode_mutation(raced_ino);

        let dh = fs
            .opendir(make_ctx(dir_ino), FuseOpenIn { flags: 0, open_flags: 0 })
            .await
            .unwrap()
            .fh;
        let buf = fs
            .do_readdir(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 16384,
                    read_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
                true,
            )
            .await
            .unwrap();

        let mut off = 0usize;
        let mut saw_raced = false;
        let mut saw_clean = false;
        while off < buf.len() {
            let (dp, _) = crate::v2::abi::read_struct::<FuseDirentPlus>(&buf[off..]).unwrap();
            let hdr_sz = std::mem::size_of::<FuseDirentPlus>();
            let nlen = dp.dirent.namelen as usize;
            let name = std::str::from_utf8(&buf[off + hdr_sz..off + hdr_sz + nlen]).unwrap();
            if name == "f_raced" {
                saw_raced = true;
                assert_eq!(dp.entry_out.nodeid, raced_ino);
                assert_eq!(
                    dp.entry_out.attr.size, 1876,
                    "READDIRPLUS must serve fresher MetaCache size 1876, not stale 0"
                );
                assert_eq!(dp.entry_out.attr_valid, 0);
                assert_eq!(dp.entry_out.attr_valid_nsec, 0);
            } else if name == "f_clean" {
                saw_clean = true;
                assert_eq!(dp.entry_out.nodeid, clean_ino);
                assert!(
                    dp.entry_out.attr_valid > 0 || dp.entry_out.attr_valid_nsec > 0,
                    "unmutated sibling in SharedCoherent must retain normal attr_valid TTL"
                );
            }
            off += ((hdr_sz + nlen) + 7) & !7;
        }
        assert!(saw_raced && saw_clean);
        drop(_active_flush);
        fs.destroy().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proactive_dentry_reclaim_in_maintenance_updates_prometheus_and_dispatches_batch() {
        use std::os::fd::FromRawFd;

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let mut fs = build_test_handler(FUSE_ROOT_ID);
        fs.cfg.max_pinned_inodes = 64;
        fs.cfg.proactive_reclaim_min_age = Duration::from_secs(30);
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        let parent = 10u64;
        fs.meta_cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(FUSE_ROOT_ID, 3, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        fs.meta_cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(parent, 2, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        fs.meta_cache
            .put_child(FUSE_ROOT_ID, "work".to_owned(), parent, Duration::from_secs(30));

        // Populate 200 cold regular files under `parent` (pinned = 202 > max_pinned_inodes=64).
        for i in 0..200u64 {
            let ino = 1_000 + i;
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 512, 100),
                1,
                Duration::from_secs(30),
                1,
            );
            let name = format!("cold_{i:04}");
            fs.meta_cache
                .put_child(parent, name, ino, Duration::from_secs(30));
            fs.meta_cache
                .backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }

        // Run maintenance: must collect ~138 excess cold files, enqueue InvalEntryBatch on
        // `dtfs-fuse-notify`, increment `proactive_dentry_expires`, and update `meta_cache_dir_entries`.
        fs.run_maintenance();

        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.proactive_dentry_expires.load(Ordering::Acquire) < 130
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let expired = fs.metrics.proactive_dentry_expires.load(Ordering::Acquire);
        assert!(
            expired >= 130,
            "expected >= 130 proactive dentry expires dispatched, got {expired}"
        );

        let prom = fs.metrics.render_prometheus();
        assert!(
            prom.contains(&format!("dtfs_fuse_proactive_dentry_expires_total {expired}")),
            "Prometheus output missing dtfs_fuse_proactive_dentry_expires_total: {prom}"
        );
        assert!(
            prom.contains("dtfs_fuse_meta_cache_dir_entries "),
            "Prometheus output missing dtfs_fuse_meta_cache_dir_entries: {prom}"
        );

        fs.destroy().await;
    }

    fn build_embedded_handler_with_endpoint(
        endpoint: &str,
        single_writer: bool,
    ) -> (DtfsFuseV2, Arc<DataEngine>, std::path::PathBuf) {
        let workdir = std::env::temp_dir().join(format!(
            "dtfs-fuse-v2-reg-{}-{}",
            std::process::id(),
            now_ns()
        ));
        let cache_dir = workdir.join("cache");
        let bos_dir = workdir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = ClientdConfig::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "test-token".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(ClientdMetrics::default());
        let cache = CacheManager::open(
            &cache_dir,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_http = Arc::new(
            MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "test-token".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos =
            Arc::new(BosPool::from_config_and_layout(&cd_cfg, &layout, Arc::clone(&cd_metrics)).unwrap());
        let eng = DataEngine::new(
            Arc::clone(&cd_cfg),
            meta_http,
            bos,
            cache,
            cd_metrics,
            layout.max_pack_bytes,
        )
        .unwrap();
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));
        let rt_handle = tokio::runtime::Handle::current();
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                endpoint,
                String::new(),
                Duration::from_secs(2),
                1,
                8,
                rt_handle,
            )
            .unwrap(),
        );
        let dev_null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let metrics = Arc::new(FuseV2Metrics::new());
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = if single_writer {
            CoherenceMode::SingleWriter
        } else {
            CoherenceMode::SharedCoherent
        };
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = single_writer;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );
        (fs, eng, workdir)
    }

    #[tokio::test]
    async fn shared_coherent_xattr_hint_stream_guarded_fast_path_and_batched_release_close() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, false);
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        assert_eq!(fs.coherence_mode(), CoherenceMode::SharedCoherent);

        // Seed inode 200 with XATTR_HINT_NONE (no xattrs) and inode 201 as locally created.
        let mut st200 = sample_stat(200, 128, now_ns());
        st200.xattr_hint = dtfs_client::XATTR_HINT_NONE;
        fs.record_server_stat_with_gen(st200, 1, false);
        mock.inodes.lock().unwrap().insert(
            200,
            dtfs_client::pb::Stat {
                ino: 200,
                size: 128,
                mode: libc::S_IFREG | 0o644,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: now_ns(),
                mtime_ns: now_ns(),
                ctime_ns: now_ns(),
                generation: 1,
                xattr_hint: dtfs_client::XATTR_HINT_NONE as u32,
            },
        );

        // 1. Coherence stream DISCONNECTED (0): SharedCoherent MUST NOT trust cached xattr hints!
        fs.metrics
            .coherence_stream_connected
            .store(0, Ordering::Release);
        assert!(!fs.has_cached_no_security_capability(200));
        assert!(fs
            .try_getxattr_sync(make_ctx(200), b"security.capability", 0)
            .is_none());
        assert!(fs.try_listxattr_sync(make_ctx(200), 0).is_none());

        fs.kill_security_capability_if_present(200).await;
        assert_eq!(
            mock.removexattr_calls.lock().unwrap().len(),
            1,
            "disconnected SharedCoherent must hit server removexattr"
        );
        assert_eq!(
            fs.getxattr(make_ctx(200), b"security.capability".to_vec(), 0)
                .await
                .unwrap_err(),
            libc::ENODATA
        );
        assert_eq!(mock.getxattr_calls.lock().unwrap().len(), 1);
        assert!(fs.listxattr(make_ctx(200), 0).await.is_ok());
        assert_eq!(mock.listxattr_calls.lock().unwrap().len(), 1);

        // 2. Coherence stream CONNECTED (1) + fresh within SharedCoherent TTL (<= 200ms):
        //    kill_security_capability, getxattr, listxattr, and sync hooks MUST skip RPCs!
        fs.metrics
            .coherence_stream_connected
            .store(1, Ordering::Release);
        let mut st200_fresh = sample_stat(200, 128, now_ns());
        st200_fresh.xattr_hint = dtfs_client::XATTR_HINT_NONE;
        fs.record_server_stat_with_gen(st200_fresh, 2, false);

        assert!(fs.has_cached_no_security_capability(200));
        assert!(matches!(
            fs.try_getxattr_sync(make_ctx(200), b"security.capability", 0),
            Some(Err(libc::ENODATA))
        ));
        assert!(matches!(
            fs.try_getxattr_sync(make_ctx(200), b"system.posix_acl_access", 0),
            Some(Err(libc::ENODATA))
        ));
        assert!(matches!(
            fs.try_listxattr_sync(make_ctx(200), 0),
            Some(Ok(XattrReply::Size(0)))
        ));
        fs.kill_security_capability_if_present(200).await;
        assert_eq!(
            fs.getxattr(make_ctx(200), b"security.capability".to_vec(), 0)
                .await
                .unwrap_err(),
            libc::ENODATA
        );
        assert!(matches!(
            fs.listxattr(make_ctx(200), 0).await,
            Ok(XattrReply::Size(0))
        ));
        // Zero new RPCs!
        assert_eq!(mock.removexattr_calls.lock().unwrap().len(), 1);
        assert_eq!(mock.getxattr_calls.lock().unwrap().len(), 1);
        assert_eq!(mock.listxattr_calls.lock().unwrap().len(), 1);

        // 3. Locally created inode (`CreateOpen(created=true)`) stays fast even past 200ms TTL,
        //    and remote `invalidate_inode` clears `locally_created` + `no_xattrs` + `no_security_xattrs`!
        let created = fs
            .create(
                make_ctx(1),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                    mode: 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"created_in_shared.bin".to_vec(),
            )
            .await
            .expect("create in SharedCoherent");
        let cino = created.entry.nodeid;
        assert!(fs.has_cached_no_security_capability(cino));
        fs.kill_security_capability_if_present(cino).await;
        assert_eq!(mock.removexattr_calls.lock().unwrap().len(), 1);

        // Remote InodeAttrChanged invalidates the inode -> clears flags!
        fs.meta_cache.invalidate_inode(cino);
        assert!(
            !fs.has_cached_no_security_capability(cino),
            "invalidate_inode must clear locally_created & no_security_xattrs"
        );

        // 4. Batched `FUSE_RELEASE` close in SharedCoherent submits via `meta_batcher`!
        let batches_before = mock.batch_sizes.lock().unwrap().len();
        fs.release(
            make_ctx(cino),
            FuseReleaseIn {
                fh: created.open.fh,
                flags: 0,
                release_flags: 0,
                lock_owner: 0,
            },
        )
        .await
        .expect("release");
        assert!(
            mock.batch_sizes.lock().unwrap().len() > batches_before,
            "SharedCoherent release must submit remote_fh through meta_batcher (MetadataBatch)"
        );
        assert!(!mock.closed_fhs.lock().unwrap().is_empty());

        fs.destroy().await;
    }

    #[tokio::test]
    async fn p0_09_stale_expired_hardlink_does_not_discard_dirty_writes_on_unlink_and_rename() {
        let mock = spawn_rich_mock().await;
        let (fs, eng, workdir) = build_embedded_handler_with_endpoint(&mock.endpoint, true);
        let ts = now_ns();
        let make_pb = |ino: u64| dtfs_client::pb::Stat {
            ino,
            size: 0,
            mode: libc::S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            kind: 1,
            rdev: 0,
            atime_ns: ts,
            mtime_ns: ts,
            ctime_ns: ts,
            generation: 1,
            xattr_hint: 1,
        };

        // 1. Stale/expired MetaCache entry with `nlink == 1` on `unlink`: MUST NOT discard dirty buffer!
        let stale_ino = 301u64;
        mock.inodes.lock().unwrap().insert(stale_ino, make_pb(stale_ino));
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"stale_link.bin".to_vec()), stale_ino);
        fs.meta_cache.upsert_inode_with_server_gen_returning_evicted(
            sample_stat(stale_ino, 0, ts),
            1,
            1,
            Duration::ZERO, // already expired!
            0,
            None,
        );
        fs.meta_cache
            .put_child(1, "stale_link.bin".to_owned(), stale_ino, Duration::from_secs(30));
        eng.write(stale_ino, 0, b"hardlink-surviving-data", DirectMtimeMode::Set, ts, 1)
            .unwrap();
        assert!(fs.data_plane.has_dirty_inode(stale_ino));

        fs.unlink(make_ctx(1), b"stale_link.bin".to_vec())
            .await
            .expect("unlink stale");
        assert!(
            fs.data_plane.has_dirty_inode(stale_ino),
            "P0-09: unlink MUST NOT discard dirty data when MetaCache nlink<=1 is expired/stale"
        );

        // 2. Stale/expired MetaCache entry on `rename` overwrite victim: MUST NOT discard victim dirty buffer!
        let src_ino = 302u64;
        let victim_ino = 303u64;
        mock.inodes.lock().unwrap().insert(src_ino, make_pb(src_ino));
        mock.inodes.lock().unwrap().insert(victim_ino, make_pb(victim_ino));
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"src.bin".to_vec()), src_ino);
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"victim.bin".to_vec()), victim_ino);
        fs.meta_cache.upsert_inode_with_server_gen_returning_evicted(
            sample_stat(src_ino, 0, ts),
            1,
            1,
            Duration::from_secs(30),
            0,
            None,
        );
        fs.meta_cache.upsert_inode_with_server_gen_returning_evicted(
            sample_stat(victim_ino, 0, ts),
            1,
            1,
            Duration::ZERO, // expired victim!
            0,
            None,
        );
        fs.meta_cache
            .put_child(1, "src.bin".to_owned(), src_ino, Duration::from_secs(30));
        fs.meta_cache
            .put_child(1, "victim.bin".to_owned(), victim_ino, Duration::from_secs(30));
        eng.write(victim_ino, 0, b"victim-hardlink-data", DirectMtimeMode::Set, ts, 1)
            .unwrap();

        fs.rename(
            make_ctx(1),
            1,
            0,
            b"src.bin".to_vec(),
            b"victim.bin".to_vec(),
        )
        .await
        .expect("rename over stale victim");
        assert!(
            fs.data_plane.has_dirty_inode(victim_ino),
            "P0-09: rename-overwrite MUST NOT discard dirty data when victim MetaCache is expired/stale"
        );

        // 3. Contrast: FRESH `!expired && nlink <= 1 && !still_open` DOES discard locally on unlink.
        let fresh_ino = 304u64;
        mock.inodes.lock().unwrap().insert(fresh_ino, make_pb(fresh_ino));
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"fresh.bin".to_vec()), fresh_ino);
        fs.record_server_stat_with_gen(sample_stat(fresh_ino, 0, ts), 1, false);
        fs.meta_cache
            .put_child(1, "fresh.bin".to_owned(), fresh_ino, Duration::from_secs(30));
        eng.write(fresh_ino, 0, b"ephemeral", DirectMtimeMode::Set, ts, 1)
            .unwrap();
        fs.unlink(make_ctx(1), b"fresh.bin".to_vec())
            .await
            .expect("unlink fresh");
        assert!(
            !fs.data_plane.has_dirty_inode(fresh_ino),
            "fresh unlinked closed file with nlink<=1 should discard local dirty buffer"
        );

        fs.destroy().await;
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn shared_flush_and_fsync_wait_for_writes_and_cancel_without_leaking_the_barrier() {
        let mock = spawn_rich_mock().await;
        let (mut fs, _eng, workdir) = build_embedded_handler_with_endpoint(&mock.endpoint, false);
        fs.cfg.fsync_memory = true;
        let ino = 402;
        let barrier = fs.meta_cache.inode_barrier(ino);
        let writer = barrier.read().await;
        for mut op in [
            fs.flush(make_ctx(ino), FuseFlushIn::default()),
            fs.fsync(make_ctx(ino), FuseFsyncIn::default()),
        ] {
            // Poll exactly once while another queue owns the write-side data
            // operation. Even a clean inode must serialize before checking it.
            tokio::select! {
                biased;
                result = &mut op => panic!("barrier was bypassed: {result:?}"),
                _ = std::future::ready(()) => {}
            }
            assert!(barrier.try_read().is_err(), "exclusive waiter didn't queue");
            drop(op);
            assert!(
                barrier.try_read().is_ok(),
                "cancelled waiter blocked writers"
            );
        }
        drop(writer);
        fs.flush(make_ctx(ino), FuseFlushIn::default())
            .await
            .unwrap();
        fs.fsync(make_ctx(ino), FuseFsyncIn::default())
            .await
            .unwrap();
        assert!(barrier.try_write().is_ok());
        fs.destroy().await;
        let _ = std::fs::remove_dir_all(workdir);
    }

    #[tokio::test]
    async fn denied_partial_truncate_keeps_cross_chunk_overwrite_until_aligned_retry() {
        let mock = spawn_rich_mock().await;
        let (fs, eng, workdir) = build_embedded_handler_with_endpoint(&mock.endpoint, true);
        let ino = 403;
        let ts = now_ns();
        let size = (CHUNK + 8) as u64;
        mock.inodes.lock().unwrap().insert(
            ino,
            dtfs_client::pb::Stat {
                ino,
                size,
                mode: libc::S_IFREG | 0o644,
                nlink: 1,
                kind: 1,
                generation: 1,
                xattr_hint: 1,
                ..Default::default()
            },
        );
        fs.record_server_stat_with_gen(sample_stat(ino, size, ts), 1, false);
        let mut model = vec![0x37; CHUNK + 8];
        eng.write(ino, 0, &model, DirectMtimeMode::Set, ts, 1)
            .unwrap();
        eng.write(
            ino,
            (CHUNK - 2) as u64,
            b"ABCD",
            DirectMtimeMode::Set,
            ts,
            1,
        )
        .unwrap();
        model[CHUNK - 2..CHUNK + 2].copy_from_slice(b"ABCD");

        // The partial-tail probe precedes authorization and must be read-only.
        let shrink = |size| {
            fs.setattr(
                make_ctx(ino),
                FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size,
                    ..Default::default()
                },
            )
        };
        mock.force_setattr_errno
            .store(libc::EACCES, Ordering::Release);
        assert_eq!(shrink(CHUNK as u64 + 1).await.unwrap_err(), libc::EACCES);
        assert_eq!(mock.inodes.lock().unwrap()[&ino].size, size);
        assert_eq!(eng.pending_size(ino).0, size);
        assert_eq!(
            fs.data_plane.read(ino, 0, model.len(), None).await.unwrap(),
            model
        );

        mock.force_setattr_errno.store(0, Ordering::Release);
        let out = shrink(CHUNK as u64).await.unwrap();
        assert_eq!(out.attr.size, CHUNK as u64);
        assert_eq!(mock.inodes.lock().unwrap()[&ino].size, CHUNK as u64);
        assert_eq!(eng.pending_size(ino).0, CHUNK as u64);
        assert_eq!(
            fs.data_plane.read(ino, 0, CHUNK, None).await.unwrap(),
            &model[..CHUNK]
        );
        fs.data_plane.discard(ino).await.unwrap();
        fs.destroy().await;
        let _ = std::fs::remove_dir_all(workdir);
    }

    #[tokio::test]
    async fn p0_10_failed_truncate_preserves_dirty_buffer_and_stale_zero_size_still_truncates() {
        let mock = spawn_rich_mock().await;
        let (fs, eng, workdir) = build_embedded_handler_with_endpoint(&mock.endpoint, true);
        let ts = now_ns();
        let ino = 401u64;
        mock.inodes.lock().unwrap().insert(
            ino,
            dtfs_client::pb::Stat {
                ino,
                size: 0,
                mode: libc::S_IFREG | 0o644,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 1,
            },
        );

        // Buffer 4096 dirty bytes locally.
        let payload = vec![0xABu8; 4096];
        eng.write(ino, 0, &payload, DirectMtimeMode::Set, ts, 1).unwrap();
        fs.record_server_stat_with_gen(sample_stat(ino, 0, ts), 1, false);
        fs.meta_cache.note_local_write(ino, 4096, ts);

        // 1. Server denies `SetAttr(FATTR_SIZE, size=0)` with EACCES -> dirty buffer MUST survive!
        mock.force_setattr_errno.store(libc::EACCES, Ordering::Release);
        let err = fs
            .setattr(
                make_ctx(ino),
                FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, libc::EACCES);
        assert!(
            fs.data_plane.has_dirty_inode(ino),
            "P0-10: failed setattr(FATTR_SIZE) must NEVER destroy local dirty buffer"
        );
        let read_back = fs.data_plane.read(ino, 0, 4096, None).await.unwrap();
        assert_eq!(read_back, payload);

        // 2. Server denies `open(O_WRONLY | O_TRUNC)` with EACCES -> dirty buffer MUST survive!
        mock.force_setattr_errno.store(0, Ordering::Release);
        mock.force_open_errno.store(libc::EACCES, Ordering::Release);
        let err = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: (libc::O_WRONLY | libc::O_TRUNC) as u32,
                    open_flags: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, libc::EACCES);
        assert!(
            fs.data_plane.has_dirty_inode(ino),
            "P0-10: failed open(O_TRUNC) must NEVER destroy local dirty buffer"
        );
        assert_eq!(fs.data_plane.read(ino, 0, 4096, None).await.unwrap(), payload);

        // 3. Stale/expired MetaCache `stat.size == 0` MUST NOT skip `data_plane.truncate(ino, 0)`!
        mock.force_open_errno.store(0, Ordering::Release);
        fs.meta_cache.upsert_inode_with_server_gen_returning_evicted(
            sample_stat(ino, 0, ts),
            2,
            1,
            Duration::ZERO, // expired stat with size=0!
            0,
            None,
        );
        let out = fs
            .setattr(
                make_ctx(ino),
                FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .await
            .expect("setattr truncate to 0");
        assert_eq!(out.attr.size, 0);
        let (pending_sz, _) = eng.pending_size(ino);
        assert_eq!(
            pending_sz, 0,
            "P0-10: setattr(FATTR_SIZE=0) must NOT skip data_plane.truncate on stale expired stat.size==0"
        );

        fs.destroy().await;
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn p0_14_open_unpinned_count_resolves_missing_dentry_before_unlink_to_pin_open_inode() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        let ts = now_ns();
        let ino = 450u64;
        mock.inodes.lock().unwrap().insert(
            ino,
            dtfs_client::pb::Stat {
                ino,
                size: 64,
                mode: libc::S_IFREG | 0o644,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 1,
            },
        );
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"evicted_dentry.txt".to_vec()), ino);
        fs.record_server_stat_with_gen(sample_stat(ino, 64, ts), 1, false);

        // Open inode via zero-RPC `try_open_sync` -> `open_unpinned_count` becomes 1,
        // and intentionally do NOT populate `dir_shards` for `"evicted_dentry.txt"` (cache miss!).
        let open_out = fs
            .try_open_sync(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .expect("zero-RPC RO open")
            .expect("ok");
        assert_eq!(fs.meta_cache.open_unpinned_count(), 1);
        assert_eq!(mock.open_calls.lock().unwrap().len(), 0);

        // Unlink `"evicted_dentry.txt"`: because `lookup_child_any` misses AND
        // `open_unpinned_count > 0`, `unlink` MUST resolve via `Lookup` and pin `ino` via `Open`!
        fs.unlink(make_ctx(1), b"evicted_dentry.txt".to_vec())
            .await
            .expect("unlink");
        assert_eq!(
            mock.lookup_calls.lock().unwrap().len(),
            1,
            "P0-14: unlink must resolve missing child via Lookup when open_unpinned_count > 0"
        );
        assert_eq!(
            *mock.open_calls.lock().unwrap(),
            vec![ino],
            "P0-14: open-unlinked inode must be pinned on server even when dentry was evicted"
        );

        // Closing the handle must release the server pin_fh cleanly and drop open_unpinned_count to 0.
        fs.release(
            make_ctx(ino),
            FuseReleaseIn {
                fh: open_out.fh,
                flags: 0,
                release_flags: 0,
                lock_owner: 0,
            },
        )
        .await
        .expect("release");
        assert_eq!(fs.meta_cache.open_unpinned_count(), 0);

        fs.destroy().await;
    }

    #[tokio::test]
    async fn p1_04_do_readdir_plus_mid_loop_error_leaks_zero_lookup_count() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        let ts = now_ns();
        let dir_ino = 500u64;
        let child_a = 501u64;
        let child_b = 502u64;

        fs.record_server_stat_with_gen(sample_dir_stat(dir_ino, 2, ts), 1, false);
        fs.record_server_stat_with_gen(sample_stat(child_a, 10, ts), 1, false);
        // `child_b` is NOT in MetaCache and server returns EIO on Stat(child_b)!
        mock.force_stat_errno
            .lock()
            .unwrap()
            .insert(child_b, libc::EIO);

        // Seed cached DirSnapshot containing `[child_a, child_b]` so `do_readdir(plus=true)`
        // processes `child_a` first and hits `Err(EIO)` on `child_b`.
        fs.meta_cache.put_dir_snapshot(
            dir_ino,
            vec![
                CompactDirEntry {
                    cookie: 1,
                    ino: child_a,
                    dtype: libc::DT_REG,
                    name: "a.txt".into(),
                },
                CompactDirEntry {
                    cookie: 2,
                    ino: child_b,
                    dtype: libc::DT_REG,
                    name: "b.txt".into(),
                },
            ],
            Duration::from_secs(30),
        );
        let dh = fs
            .opendir(make_ctx(dir_ino), FuseOpenIn::default())
            .await
            .unwrap()
            .fh;
        let pinned_before = fs.meta_cache.pinned_inode_count();
        let lookup_before = fs.meta_cache.get_inode_any(child_a).unwrap().lookup_count;

        let err = fs
            .readdirplus(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 4096,
                    ..FuseReadIn::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err, libc::EIO);
        assert_eq!(
            fs.meta_cache.get_inode_any(child_a).unwrap().lookup_count,
            lookup_before,
            "P1-04: mid-loop error in do_readdir(plus=true) must NOT leak lookup_count on earlier entries"
        );
        assert_eq!(fs.meta_cache.pinned_inode_count(), pinned_before);

        fs.destroy().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p1_10_full_resync_notifies_active_dirs_before_clear_and_invalidates_beyond_4096_pinned()
    {
        use std::os::fd::FromRawFd;

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });
        let fs = build_test_handler(FUSE_ROOT_ID);
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        // Seed 4,200 pinned regular files + 3 active known dirs!
        let ts = now_ns();
        for d in [10u64, 11, 12] {
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_dir_stat(d, 2, ts),
                1,
                Duration::from_secs(60),
                1,
            );
            fs.track_known_dir(d);
        }
        for i in 0..4_200u64 {
            let ino = 10_000 + i;
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 64, ts),
                1,
                Duration::from_secs(60),
                1,
            );
        }
        let epoch_before = fs.meta_cache.resync_epoch();

        // Trigger FullResync -> must notify active dirs BEFORE clearing known_dirs,
        // bump `resync_epoch`, and invalidate ALL 4,200+ pinned inodes!
        fs.apply_full_resync();
        assert_eq!(fs.meta_cache.resync_epoch(), epoch_before + 1);
        assert!(
            fs.meta_cache.get_fresh_inode(10_000 + 4_199).is_none(),
            "P1-10: pinned inode beyond 4096 must NOT return stale cached meta after FullResync"
        );
        assert_eq!(
            fs.known_dirs_len(),
            0,
            "FullResync must clear known_dirs after scheduling their notifications"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs.metrics.notify_inval_total.load(Ordering::Acquire) < 4
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            fs.metrics.notify_inval_total.load(Ordering::Acquire) >= 4,
            "FullResync must dispatch notifications for root + active known dirs"
        );

        fs.destroy().await;
    }

    #[tokio::test]
    async fn p1_11_o_append_disables_parallel_direct_writes_and_serializes_with_read_barrier() {
        let mock = spawn_rich_mock().await;
        let fs = build_test_handler_with_endpoint(&mock.endpoint, true);

        // Enable `supports_parallel_direct_writes = true` in negotiated caps.
        let (_, _, mut caps) = crate::v2::abi::negotiate_init(
            &crate::v2::abi::FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        caps.supports_parallel_direct_writes = true;
        *fs.caps.write().unwrap() = Some(caps);

        let ts = now_ns();
        let ino = 601u64;
        mock.inodes.lock().unwrap().insert(
            ino,
            dtfs_client::pb::Stat {
                ino,
                size: 0,
                mode: libc::S_IFREG | 0o644,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 1,
            },
        );
        fs.record_server_stat_with_gen(sample_stat(ino, 0, ts), 1, false);

        // 1. `open(O_WRONLY | O_DIRECT)` WITHOUT O_APPEND gets FOPEN_PARALLEL_DIRECT_WRITES.
        let direct_no_append = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: (libc::O_WRONLY | libc::O_DIRECT) as u32,
                    open_flags: 0,
                },
            )
            .await
            .unwrap();
        assert_ne!(direct_no_append.open_flags & FOPEN_DIRECT_IO, 0);
        assert_ne!(direct_no_append.open_flags & FOPEN_PARALLEL_DIRECT_WRITES, 0);

        // 2. `open(O_WRONLY | O_DIRECT | O_APPEND)` MUST NOT set FOPEN_PARALLEL_DIRECT_WRITES!
        let direct_append = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: (libc::O_WRONLY | libc::O_DIRECT | libc::O_APPEND) as u32,
                    open_flags: 0,
                },
            )
            .await
            .unwrap();
        assert_ne!(direct_append.open_flags & FOPEN_DIRECT_IO, 0);
        assert_eq!(
            direct_append.open_flags & FOPEN_PARALLEL_DIRECT_WRITES,
            0,
            "P1-11: O_APPEND handle from open() must NEVER set FOPEN_PARALLEL_DIRECT_WRITES"
        );

        // 3. `create(O_CREAT | O_WRONLY | O_DIRECT | O_APPEND)` MUST NOT set FOPEN_PARALLEL_DIRECT_WRITES!
        let create_append = fs
            .create(
                make_ctx(1),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_WRONLY | libc::O_DIRECT | libc::O_APPEND) as u32,
                    mode: 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"append_create.bin".to_vec(),
            )
            .await
            .unwrap();
        assert_ne!(create_append.open.open_flags & FOPEN_DIRECT_IO, 0);
        assert_eq!(
            create_append.open.open_flags & FOPEN_PARALLEL_DIRECT_WRITES,
            0,
            "P1-11: O_APPEND handle from create() must NEVER set FOPEN_PARALLEL_DIRECT_WRITES"
        );

        // 4. `tmpfile(O_RDWR | O_DIRECT | O_APPEND)` MUST NOT set FOPEN_PARALLEL_DIRECT_WRITES!
        let tmp_append = fs
            .tmpfile(
                make_ctx(1),
                FuseCreateIn {
                    flags: (libc::O_RDWR | libc::O_DIRECT | libc::O_APPEND) as u32,
                    mode: 0o644,
                    umask: 0,
                    open_flags: 0,
                },
            )
            .await
            .unwrap();
        assert_ne!(tmp_append.open.open_flags & FOPEN_DIRECT_IO, 0);
        assert_eq!(
            tmp_append.open.open_flags & FOPEN_PARALLEL_DIRECT_WRITES,
            0,
            "P1-11: O_APPEND handle from tmpfile() must NEVER set FOPEN_PARALLEL_DIRECT_WRITES"
        );

        // 5. `read()` acquires `inode_barrier(remote_ino).read_owned()` -> holding
        //    `write_owned()` blocks `read()` until the exclusive writer guard drops!
        let writer_guard = fs.meta_cache.inode_barrier(ino).write_owned().await;
        let read_fut = fs.read(
            make_ctx(ino),
            FuseReadIn {
                fh: direct_no_append.fh,
                offset: 0,
                size: 4096,
                ..FuseReadIn::default()
            },
        );
        tokio::pin!(read_fut);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), &mut read_fut)
                .await
                .is_err(),
            "P1-11: read() must wait on inode_barrier(remote_ino).read_owned() while write_owned() is held"
        );
        drop(writer_guard);

        fs.destroy().await;
    }

    #[tokio::test]
    async fn p2_01_and_p2_05_explicit_utimensat_preserved_and_server_generation_beats_backward_clock(
    ) {
        let fs = build_test_handler(FUSE_ROOT_ID);
        fs.promote_single_writer();
        let (_, _, mut wb_caps) = crate::v2::abi::negotiate_init(
            &crate::v2::abi::FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        wb_caps.writeback_cache = true;
        *fs.caps.write().unwrap() = Some(wb_caps);

        // 1. P2-01: On a clean live inode (nlink=1), explicit `utimensat` (`FATTR_MTIME`
        //    without `FATTR_MTIME_NOW`) MUST return `None` even when within 1ms of cached mtime!
        let ts = now_ns();
        let ino = 701u64;
        fs.record_server_stat_with_gen(sample_stat(ino, 512, ts), 10, false);
        assert!(
            fs.try_setattr_sync(
                make_ctx(ino),
                FuseSetattrIn {
                    valid: FATTR_MTIME | FATTR_CTIME,
                    mtime: ts / 1_000_000_000,
                    mtimensec: ((ts % 1_000_000_000) as u32).saturating_add(1_000_000) % 1_000_000_000,
                    ctime: ts / 1_000_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .is_none(),
            "P2-01: explicit caller FATTR_MTIME/utimensat on clean live inode must NEVER be dropped"
        );
        // Only `FATTR_MTIME_NOW` within coarse clock tolerance coalesces inline.
        assert!(
            fs.try_setattr_sync(
                make_ctx(ino),
                FuseSetattrIn {
                    valid: FATTR_MTIME | FATTR_MTIME_NOW | FATTR_CTIME,
                    mtime: ts / 1_000_000_000,
                    mtimensec: (ts % 1_000_000_000) as u32,
                    ctime: ts / 1_000_000_000,
                    ..FuseSetattrIn::default()
                },
            )
            .is_some(),
            "P2-01: FATTR_MTIME_NOW within coarse tolerance should coalesce inline"
        );

        // 2. P2-05: Monotonic `stat.generation` beats backward `ctime_ns` clock steps,
        //    lower `stat.generation` is rejected even with higher `ctime_ns`, and equal
        //    `stat.generation` falls back to `ctime_ns` tiebreaker!
        let ino2 = 702u64;
        let initial = fs.record_server_stat_with_gen(sample_stat(ino2, 100, 5_000_000_000), 10, false);
        assert_eq!(initial.stat.size, 100);
        assert_eq!(initial.server_generation, 10);

        // Higher generation (11 > 10) with BACKWARD ctime (4s < 5s) -> MUST BE ACCEPTED!
        let after_clock_step =
            fs.record_server_stat_with_gen(sample_stat(ino2, 200, 4_000_000_000), 11, false);
        assert_eq!(
            after_clock_step.stat.size, 200,
            "P2-05: higher server generation MUST beat backward NTP ctime step"
        );
        assert_eq!(after_clock_step.server_generation, 11);

        // Lower generation (10 < 11) with FORWARD ctime (9s > 4s) -> MUST BE REJECTED!
        let stale_gen =
            fs.record_server_stat_with_gen(sample_stat(ino2, 999, 9_000_000_000), 10, false);
        assert_eq!(
            stale_gen.stat.size, 200,
            "P2-05: lower server generation MUST be rejected even with higher ctime"
        );
        assert_eq!(stale_gen.ttl_ms, 0);

        // Equal generation (11 == 11) with LOWER ctime (3s < 4s) -> MUST BE REJECTED via tiebreaker!
        let stale_ctime =
            fs.record_server_stat_with_gen(sample_stat(ino2, 888, 3_000_000_000), 11, false);
        assert_eq!(
            stale_ctime.stat.size, 200,
            "P2-05: equal generation must fall back to ctime_ns monotonicity tiebreaker"
        );
        assert_eq!(stale_ctime.ttl_ms, 0);

        fs.destroy().await;
    }

    #[tokio::test]
    async fn r2_p0_3_fuse_truncate_hold_prevents_resurrection_and_preserves_dirty_on_eacces() {
        let mock = spawn_rich_mock().await;
        let (fs, eng, workdir) = build_embedded_handler_with_endpoint(&mock.endpoint, true);
        let fs = Arc::new(fs);
        let ts = now_ns();
        let make_pb = |ino: u64, size: u64| dtfs_client::pb::Stat {
            ino,
            size,
            mode: libc::S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            kind: 1,
            rdev: 0,
            atime_ns: ts,
            mtime_ns: ts,
            ctime_ns: ts,
            generation: 1,
            xattr_hint: 1,
        };

        // 1. Concurrent background flush & `recall_to_shared` during a slow shrinking `setattr(size=0)`:
        //    `InflightWriteGuard` + `hold_inode_flush` MUST block pre-truncate flushes across the RPC!
        let ino = 801u64;
        let pre_trunc = vec![0x99u8; dtfs_proto_types::constants::CHUNK];
        mock.inodes.lock().unwrap().insert(ino, make_pb(ino, pre_trunc.len() as u64));
        fs.record_server_stat_with_gen(sample_stat(ino, pre_trunc.len() as u64, ts), 1, false);
        eng.write(ino, 0, &pre_trunc, DirectMtimeMode::Now, 0, 1).unwrap();
        assert!(eng.has_dirty_inode(ino));

        mock.setattr_delay_ms.store(150, Ordering::Release);
        let fs_trunc = Arc::clone(&fs);
        let trunc_task = tokio::spawn(async move {
            fs_trunc
                .setattr(
                    make_ctx(ino),
                    FuseSetattrIn {
                        valid: FATTR_SIZE,
                        size: 0,
                        ..FuseSetattrIn::default()
                    },
                )
                .await
        });

        // Wait until `setattr` enters the delayed RPC while holding `InflightWriteGuard` + `flush_hold`.
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Background flush attempt MUST NOT flush `ino` (and must not return an error from touching dead meta_http)!
        assert!(
            fs.data_plane.flush(0, false).await.is_ok(),
            "R2-P0-3: bg flush must skip flush-held inode without attempting BOS/commit"
        );
        assert!(eng.has_dirty_inode(ino));

        // Concurrent `recall_to_shared` MUST wait for `InflightWriteGuard` + `flush_hold` to finish!
        let fs_recall = Arc::clone(&fs);
        let recall_task = tokio::spawn(async move { fs_recall.recall_to_shared().await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !recall_task.is_finished(),
            "R2-P0-3: recall_to_shared must wait for shrinking setattr's InflightWriteGuard + flush_hold"
        );

        let attr = trunc_task.await.unwrap().expect("shrinking setattr ok");
        assert_eq!(attr.attr.size, 0);
        assert!(!eng.has_dirty_inode(ino));
        tokio::time::timeout(Duration::from_secs(3), recall_task)
            .await
            .expect("recall_to_shared must finish once setattr completes")
            .expect("join ok")
            .expect("recall_to_shared ok with zero pre-truncate resurrection");
        mock.setattr_delay_ms.store(0, Ordering::Release);

        // 2. EACCES RPC failure on shrinking `setattr` AND `open(O_TRUNC)` MUST preserve 100% of dirty bytes!
        fs.promote_single_writer();
        let ino_err = 802u64;
        let payload = b"must-survive-eacces-truncate-bytes".to_vec();
        mock.inodes
            .lock()
            .unwrap()
            .insert(ino_err, make_pb(ino_err, payload.len() as u64));
        fs.record_server_stat_with_gen(sample_stat(ino_err, payload.len() as u64, ts), 1, false);
        eng.write(ino_err, 0, &payload, DirectMtimeMode::Now, 0, 1)
            .unwrap();

        mock.force_setattr_errno.store(libc::EACCES, Ordering::Release);
        let se = fs
            .setattr(
                make_ctx(ino_err),
                FuseSetattrIn {
                    valid: FATTR_SIZE,
                    size: 0,
                    ..FuseSetattrIn::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(se, libc::EACCES);
        mock.force_setattr_errno.store(0, Ordering::Release);

        mock.force_open_errno.store(libc::EACCES, Ordering::Release);
        let oe = fs
            .open(
                make_ctx(ino_err),
                FuseOpenIn {
                    flags: (libc::O_WRONLY | libc::O_TRUNC) as u32,
                    open_flags: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(oe, libc::EACCES);
        mock.force_open_errno.store(0, Ordering::Release);

        assert!(
            eng.has_dirty_inode(ino_err),
            "R2-P0-3: EACCES on shrinking setattr / open(O_TRUNC) must preserve dirty inode"
        );
        let got = eng
            .read_batch(&[dtfs_clientd::write_buf::ReadRequest {
                ino: ino_err,
                offset: 0,
                size: payload.len(),
            }])
            .await
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(
            got, payload,
            "R2-P0-3: 100% of dirty bytes must survive EACCES truncate RPCs intact"
        );

        fs.destroy().await;
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[tokio::test]
    async fn r2_p1_6_r2_p1_7_r2_p2_1_r2_p2_5_r2_p2_6_fuse_review_hardening() {
        let mock = spawn_rich_mock().await;
        let fs = Arc::new(build_test_handler_with_endpoint(&mock.endpoint, true));
        let ts = now_ns();
        let make_pb = |ino: u64| dtfs_client::pb::Stat {
            ino,
            size: 128,
            mode: libc::S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            kind: 1,
            rdev: 0,
            atime_ns: ts,
            mtime_ns: ts,
            ctime_ns: ts,
            generation: 1,
            xattr_hint: 0,
        };

        // 1. R2-P1-6: `locally_created` MUST be bounded by `effective_ttl()` in SharedCoherent!
        let ino_lc = 850u64;
        fs.coherence_mode
            .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
        fs.metrics
            .coherence_stream_connected
            .store(1, Ordering::Release);
        fs.record_server_stat_with_gen(sample_stat(ino_lc, 128, ts), 1, false);
        fs.meta_cache.set_no_xattrs(ino_lc, true);
        fs.meta_cache.set_locally_created(ino_lc, true);
        assert!(
            !fs.meta_cache
                .has_fresh_or_created_no_xattrs(ino_lc, Duration::ZERO),
            "R2-P1-6: locally_created must NOT bypass zero TTL in SharedCoherent"
        );
        assert!(
            !fs.meta_cache
                .has_fresh_or_created_no_security_xattrs(ino_lc, Duration::ZERO),
            "R2-P1-6: locally_created must NOT bypass zero TTL for security xattrs"
        );
        assert!(
            fs.meta_cache
                .get_xattr_if_fresh_or_created(ino_lc, "security.capability", Duration::ZERO)
                .is_none(),
            "R2-P1-6: get_xattr_if_fresh_or_created must respect zero TTL even when locally_created"
        );

        // 2. R2-P1-6: Concurrent `setxattr` / `FullResync` during delayed `getxattr` & `listxattr`
        //    MUST prevent stale `ENODATA` / empty list from poisoning negative xattr caches!
        fs.promote_single_writer();
        let ino_x = 851u64;
        mock.inodes.lock().unwrap().insert(ino_x, make_pb(ino_x));
        fs.record_server_stat_with_gen(sample_stat(ino_x, 128, ts), 1, false);
        mock.xattr_delay_ms.store(80, Ordering::Release);

        let fs_gx = Arc::clone(&fs);
        let gx_task = tokio::spawn(async move {
            fs_gx
                .getxattr(make_ctx(ino_x), b"security.capability".to_vec(), 0)
                .await
        });
        let fs_lx = Arc::clone(&fs);
        let lx_task = tokio::spawn(async move { fs_lx.listxattr(make_ctx(ino_x), 0).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Concurrent `setxattr` runs while delayed `getxattr`/`listxattr` are in flight!
        fs.setxattr(
            make_ctx(ino_x),
            FuseSetxattrIn {
                size: 4,
                flags: 0,
                setxattr_flags: 0,
                padding: 0,
            },
            b"security.capability".to_vec(),
            b"caps".to_vec(),
        )
        .await
        .unwrap();
        let _ = gx_task.await.unwrap();
        let _ = lx_task.await.unwrap();
        mock.xattr_delay_ms.store(0, Ordering::Release);
        assert!(
            !fs.meta_cache.has_no_xattrs(ino_x),
            "R2-P1-6: stale listxattr racing with setxattr must NOT set no_xattrs=true"
        );
        assert!(
            !fs.meta_cache.has_no_security_xattrs(ino_x),
            "R2-P1-6: stale getxattr racing with setxattr must NOT set no_security_xattrs=true"
        );
        assert!(
            fs.meta_cache.get_xattr(ino_x, "security.capability").is_none(),
            "R2-P1-6: stale getxattr(ENODATA) racing with setxattr must NOT cache negative entry"
        );

        // 3. R2-P1-7: Active `UnresolvedUnlinkGuard` (`unresolved_unlink_inflight > 0`) MUST
        //    force `try_open_sync` to return `None` (no unpinned open)!
        let ino_u = 852u64;
        fs.record_server_stat_with_gen(sample_stat(ino_u, 128, ts), 1, false);
        {
            let _guard = UnresolvedUnlinkGuard::enter(&fs.unresolved_unlink_inflight);
            assert!(
                fs.try_open_sync(
                    make_ctx(ino_u),
                    FuseOpenIn {
                        flags: libc::O_RDONLY as u32,
                        open_flags: 0,
                    },
                )
                .is_none(),
                "R2-P1-7: unresolved unlink/rename in flight must disable zero-RPC try_open_sync"
            );
        }
        assert!(
            fs.try_open_sync(
                make_ctx(ino_u),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .is_some(),
            "R2-P1-7: try_open_sync resumes cleanly after UnresolvedUnlinkGuard drops"
        );

        // 4. R2-P2-1: Atomic `server_generation` regression guard INSIDE `inode_shards.write()`
        //    AND `gen_changed && xattr_hint == 0` clears `no_xattrs`/`no_security_xattrs`/`locally_created`!
        let ino_g = 853u64;
        fs.record_server_stat_with_gen(sample_stat(ino_g, 100, ts), 10, false);
        fs.meta_cache.set_no_xattrs(ino_g, true);
        fs.meta_cache.set_locally_created(ino_g, true);
        // Direct lower server_generation (9 < 10) with `reject_regression = true` is rejected INSIDE shard write lock!
        let (regressed, _) = fs.meta_cache.upsert_inode_with_server_gen_guarded(
            sample_stat(ino_g, 999, ts + 10_000_000_000),
            2,
            9,
            Duration::from_secs(30),
            0,
            None,
            true,
        );
        assert_eq!(regressed.stat.size, 100);
        assert_eq!(regressed.server_generation, 10);
        assert_eq!(regressed.ttl_ms, 0);
        // Higher server_generation (11 > 10) with `xattr_hint == 0` clears negative xattr flags & locally_created!
        let mut st_11 = sample_stat(ino_g, 200, ts + 1_000_000_000);
        st_11.xattr_hint = 0;
        let updated = fs.record_server_stat_with_gen(st_11, 11, false);
        assert_eq!(updated.server_generation, 11);
        assert!(!updated.no_xattrs());
        assert!(!updated.no_security_xattrs());
        assert!(!updated.locally_created());

        // 5. R2-P2-5: `inc_lookup_or_reinsert_at_epoch` stamps `ttl_ms = 0` & old epoch when
        //    `FullResync` bumped epoch during `do_readdir(plus=true)`!
        let ino_rd = 854u64;
        let start_ep = fs.meta_cache.resync_epoch();
        fs.meta_cache.bump_resync_epoch();
        let compact = CompactStat::from_file_stat(&sample_stat(ino_rd, 64, ts));
        fs.meta_cache
            .inc_lookup_or_reinsert_at_epoch(compact, 1, 30_000, 1, Some(start_ep));
        let reinserted = fs.meta_cache.get_inode_any(ino_rd).unwrap();
        assert_eq!(reinserted.ttl_ms, 0, "R2-P2-5: stale reinsert after FullResync must use ttl_ms=0");
        assert_eq!(reinserted.resync_epoch, start_ep);
        assert_eq!(reinserted.lookup_count, 1);

        // 6. R2-P2-6: `close_batched_with_retry` falls back to `close_single_with_retry` when
        //    batched close exhausts retryable `EAGAIN` (Unavailable) retries!
        {
            let mut faults = mock.batch_close_faults.lock().unwrap();
            for _ in 0..CLOSE_RETRY_MAX_ATTEMPTS {
                faults.push_back(tonic::Status::unavailable("batcher saturated"));
            }
        }
        fs.close_batched_with_retry(7777).await;
        assert!(
            mock.closed_fhs.lock().unwrap().contains(&7777),
            "R2-P2-6: exhausted retryable batch close must fall back to close_single_with_retry"
        );

        fs.destroy().await;
    }

    #[tokio::test]
    async fn v7_non_pinning_readdirplus_sync_and_async_skip_pinning_and_stat_rpcs_at_cap() {
        let mock = spawn_rich_mock().await;
        let mut fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        let ts = now_ns();
        let dir_ino = 600u64;
        let child_a = 601u64;
        let child_b = 602u64;
        let child_c = 603u64;

        fs.record_server_stat_with_lookup(sample_dir_stat(1, 3, ts), false, 1);
        fs.record_server_stat_with_lookup(sample_dir_stat(dir_ino, 2, ts), false, 1);
        // Pin 3 extra unrelated inodes -> pinned_inodes = 5, set cap = 4 so over cap!
        for extra in 610..613u64 {
            fs.record_server_stat_with_lookup(sample_stat(extra, 64, ts), false, 1);
        }
        fs.cfg.max_pinned_inodes = 4;
        assert!(fs.should_skip_readdirplus_pin());

        // Seed server directory entries AND intentionally poison `Stat` with EIO for `child_a`/`child_b`
        // (and do NOT cache `child_a`/`child_b` in MetaCache!) to prove ZERO `fetch_or_get_inode` RPCs!
        {
            let mut inodes = mock.inodes.lock().unwrap();
            let mut children = mock.children.lock().unwrap();
            inodes.insert(
                dir_ino,
                dtfs_client::pb::Stat {
                    ino: dir_ino,
                    kind: 2,
                    mode: libc::S_IFDIR | 0o755,
                    nlink: 2,
                    mtime_ns: ts,
                    ctime_ns: ts,
                    atime_ns: ts,
                    ..Default::default()
                },
            );
            for (cino, name) in [(child_a, "a.bin"), (child_b, "b.bin"), (child_c, "c.bin")] {
                inodes.insert(
                    cino,
                    dtfs_client::pb::Stat {
                        ino: cino,
                        kind: 1,
                        size: 128,
                        mode: libc::S_IFREG | 0o644,
                        nlink: 1,
                        mtime_ns: ts,
                        ctime_ns: ts,
                        atime_ns: ts,
                        ..Default::default()
                    },
                );
                children.insert((dir_ino, name.as_bytes().to_vec()), cino);
            }
        }
        mock.force_stat_errno.lock().unwrap().insert(child_a, libc::EIO);
        mock.force_stat_errno.lock().unwrap().insert(child_b, libc::EIO);

        // 1. Cached `DirSnapshot` with cold/evicted children: `try_readdirplus_sync` MUST hit
        //    100% inline sync (0 RPCs!), return `entry_out.nodeid == 0` for EVERY entry, and
        //    keep `pinned_inodes` unchanged!
        fs.meta_cache.put_dir_snapshot(
            dir_ino,
            vec![
                CompactDirEntry {
                    cookie: 1,
                    ino: child_a,
                    dtype: libc::DT_REG,
                    name: "a.bin".into(),
                },
                CompactDirEntry {
                    cookie: 2,
                    ino: child_b,
                    dtype: libc::DT_REG,
                    name: "b.bin".into(),
                },
                CompactDirEntry {
                    cookie: 3,
                    ino: child_c,
                    dtype: libc::DT_REG,
                    name: "c.bin".into(),
                },
            ],
            Duration::from_secs(30),
        );
        let dh = fs
            .try_opendir_sync(make_ctx(dir_ino), FuseOpenIn::default())
            .unwrap()
            .unwrap()
            .fh;
        let pinned_before = fs.meta_cache.pinned_inode_count();
        let sync_bytes = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 8192,
                    ..FuseReadIn::default()
                },
            )
            .expect("non-pinning READDIRPLUS must hit try_do_readdir_sync inline even with evicted children")
            .unwrap();
        assert_eq!(
            fs.meta_cache.pinned_inode_count(),
            pinned_before,
            "non-pinning try_readdirplus_sync must NOT grow pinned_inodes"
        );
        assert!(
            mock.list_cookie_calls.lock().unwrap().is_empty(),
            "inline sync non-pinning READDIRPLUS must issue 0 ListCookie RPCs"
        );
        let mut saw_sync = Vec::new();
        let mut off = 0usize;
        while off < sync_bytes.len() {
            let (dp, _) = crate::v2::abi::read_struct::<FuseDirentPlus>(&sync_bytes[off..]).unwrap();
            let hdr_sz = std::mem::size_of::<FuseDirentPlus>();
            let nlen = dp.dirent.namelen as usize;
            let name = std::str::from_utf8(&sync_bytes[off + hdr_sz..off + hdr_sz + nlen])
                .unwrap()
                .to_owned();
            assert_eq!(
                dp.entry_out.nodeid, 0,
                "sync non-pinning READDIRPLUS entry '{name}' must emit entry_out.nodeid == 0"
            );
            saw_sync.push((name, dp.dirent.ino, dp.dirent.typ));
            off += ((hdr_sz + nlen) + 7) & !7;
        }
        assert_eq!(
            saw_sync,
            vec![
                (".".to_owned(), dir_ino, libc::DT_DIR as u32),
                ("..".to_owned(), 1, libc::DT_DIR as u32),
                ("a.bin".to_owned(), child_a, libc::DT_REG as u32),
                ("b.bin".to_owned(), child_b, libc::DT_REG as u32),
                ("c.bin".to_owned(), child_c, libc::DT_REG as u32),
            ]
        );

        // 2. Async `do_readdir(..., plus = true)` with cached snapshot (evicted children with
        //    poisoned Stat EIO): succeeds with 0 Stat RPCs, `entry_out.nodeid == 0`, 0 pinning!
        let async_cached = fs
            .do_readdir(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 8192,
                    ..FuseReadIn::default()
                },
                true,
            )
            .await
            .expect("async cached non-pinning READDIRPLUS must succeed without Stat RPCs");
        assert_eq!(fs.meta_cache.pinned_inode_count(), pinned_before);
        let mut off = 0usize;
        let mut async_cached_names = Vec::new();
        while off < async_cached.len() {
            let (dp, _) =
                crate::v2::abi::read_struct::<FuseDirentPlus>(&async_cached[off..]).unwrap();
            let hdr_sz = std::mem::size_of::<FuseDirentPlus>();
            let nlen = dp.dirent.namelen as usize;
            let name = std::str::from_utf8(&async_cached[off + hdr_sz..off + hdr_sz + nlen])
                .unwrap()
                .to_owned();
            assert_eq!(dp.entry_out.nodeid, 0);
            async_cached_names.push(name);
            off += ((hdr_sz + nlen) + 7) & !7;
        }
        assert_eq!(async_cached_names, vec![".", "..", "a.bin", "b.bin", "c.bin"]);

        // 3. Async `do_readdir(..., plus = true)` on a snapshot MISS (fetches `ListCookie` from
        //    server): still emits `entry_out.nodeid == 0` for all entries and does NOT pin!
        fs.meta_cache.invalidate_dir_snapshot_and_complete(dir_ino);
        let async_uncached = fs
            .do_readdir(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 8192,
                    ..FuseReadIn::default()
                },
                true,
            )
            .await
            .expect("async ListCookie non-pinning READDIRPLUS must succeed without pinning");
        assert_eq!(
            fs.meta_cache.pinned_inode_count(),
            pinned_before,
            "async ListCookie non-pinning READDIRPLUS must NOT grow pinned_inodes"
        );
        assert_eq!(mock.list_cookie_calls.lock().unwrap().len(), 1);
        let mut off = 0usize;
        let mut uncached_count = 0usize;
        while off < async_uncached.len() {
            let (dp, _) =
                crate::v2::abi::read_struct::<FuseDirentPlus>(&async_uncached[off..]).unwrap();
            let hdr_sz = std::mem::size_of::<FuseDirentPlus>();
            let nlen = dp.dirent.namelen as usize;
            assert_eq!(dp.entry_out.nodeid, 0);
            uncached_count += 1;
            off += ((hdr_sz + nlen) + 7) & !7;
        }
        assert_eq!(uncached_count, 5);

        // 4. Below cap (`max_pinned_inodes = 100`): normal pinning resumes!
        fs.cfg.max_pinned_inodes = 100;
        assert!(!fs.should_skip_readdirplus_pin());
        let below_cap = fs
            .try_readdirplus_sync(
                make_ctx(dir_ino),
                FuseReadIn {
                    fh: dh,
                    offset: 0,
                    size: 8192,
                    ..FuseReadIn::default()
                },
            )
            .expect("below-cap cached READDIRPLUS must hit sync")
            .unwrap();
        assert_eq!(
            fs.meta_cache.pinned_inode_count(),
            pinned_before + 3,
            "below-cap READDIRPLUS must pin all 3 child inodes normally"
        );
        let mut pinned_nodeids = Vec::new();
        let mut off = 0usize;
        while off < below_cap.len() {
            let (dp, _) = crate::v2::abi::read_struct::<FuseDirentPlus>(&below_cap[off..]).unwrap();
            let hdr_sz = std::mem::size_of::<FuseDirentPlus>();
            let nlen = dp.dirent.namelen as usize;
            if dp.entry_out.nodeid != 0 {
                pinned_nodeids.push(dp.entry_out.nodeid);
            }
            off += ((hdr_sz + nlen) + 7) & !7;
        }
        pinned_nodeids.sort_unstable();
        assert_eq!(pinned_nodeids, vec![child_a, child_b, child_c]);

        fs.destroy().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v7_fast_proactive_reclaim_tick_and_off_hot_path_put_child() {
        use std::os::fd::FromRawFd;

        let dev_null_w = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let sink_fd = Arc::new(unsafe {
            std::os::fd::OwnedFd::from_raw_fd(libc::dup(dev_null_w.as_raw_fd()))
        });

        let mut fs = build_test_handler(FUSE_ROOT_ID);
        fs.cfg.max_pinned_inodes = 32;
        fs.cfg.proactive_reclaim_min_age = Duration::from_secs(30);
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::clone(&sink_fd),
            true,
            Arc::clone(&fs.metrics),
        ));

        let parent = 64u64;
        fs.meta_cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(FUSE_ROOT_ID, 3, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        fs.meta_cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(parent, 2, 100),
            1,
            Duration::from_secs(30),
            1,
        );

        // Insert 120 cold files via hot-path `put_child_cached` — MUST NOT run synchronous inline
        // proactive reclaim on hot-path `put_child_*`!
        for i in 0..120u64 {
            let ino = 2_000 + i;
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 128, 100),
                1,
                Duration::from_secs(30),
                1,
            );
            fs.put_child_cached(parent, format!("hotpath_{i:04}"), ino);
            fs.meta_cache
                .backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        assert_eq!(
            fs.metrics.proactive_dentry_expires.load(Ordering::Acquire),
            0,
            "hot-path put_child_cached must NEVER run synchronous proactive reclaim"
        );

        // Background 2s fast tick (`run_fast_proactive_reclaim_tick`) reclaims excess cold files
        // and updates `meta_cache_pinned_inodes` gauge!
        let dispatched = fs.run_fast_proactive_reclaim_tick();
        assert!(
            dispatched >= 80,
            "fast reclaim tick must dispatch >= 80 excess cold dentries, got {dispatched}"
        );
        assert_eq!(
            fs.metrics.meta_cache_pinned_inodes.load(Ordering::Acquire),
            fs.meta_cache.pinned_inode_count() as u64
        );

        // Simulate kernel FUSE_FORGET dropping `pinned_inodes` below `max_pinned_inodes` (32):
        // the next 2s fast tick returns 0 early, yet MUST refresh `meta_cache_pinned_inodes`
        // so Prometheus never stays stuck on the stale pre-forget peak for 15s.
        for i in 0..100u64 {
            fs.forget(2_000 + i, 1);
        }
        let pinned_after_forget = fs.meta_cache.pinned_inode_count();
        assert!(
            pinned_after_forget <= fs.cfg.max_pinned_inodes,
            "expected pinned_inodes ({pinned_after_forget}) <= cap ({})",
            fs.cfg.max_pinned_inodes
        );
        assert!(
            fs.metrics.meta_cache_pinned_inodes.load(Ordering::Acquire)
                > pinned_after_forget as u64,
            "gauge should still reflect pre-forget peak prior to the next fast tick"
        );
        assert_eq!(
            fs.run_fast_proactive_reclaim_tick(),
            0,
            "below-cap fast tick must not dispatch further reclaims"
        );
        assert_eq!(
            fs.metrics.meta_cache_pinned_inodes.load(Ordering::Acquire),
            pinned_after_forget as u64,
            "below-cap fast tick must refresh meta_cache_pinned_inodes gauge before returning early"
        );

        fs.destroy().await;
    }

    #[tokio::test]
    async fn v030_hard_handle_caps_return_emfile_and_recover_on_release() {
        let mock = spawn_rich_mock().await;
        let mut fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.cfg.max_open_handles = 2;
        fs.cfg.max_open_dir_handles = 1;
        fs.cfg.max_unlinked_tmpfiles = 1;

        let ts = now_ns();
        let ino = 7100u64;
        fs.record_server_stat_with_gen(sample_stat(ino, 16, ts), 1, false);
        mock.inodes.lock().unwrap().insert(
            ino,
            dtfs_client::pb::Stat {
                ino,
                size: 16,
                mode: libc::S_IFREG | 0o644,
                uid: 1000,
                gid: 1000,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: ts,
                mtime_ns: ts,
                ctime_ns: ts,
                generation: 1,
                xattr_hint: 0,
            },
        );

        // Open 2 file handles -> succeeds; 3rd open -> EMFILE!
        let o1 = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .await
            .expect("open 1");
        let o2 = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .await
            .expect("open 2");
        assert_eq!(fs.metrics.open_handles.load(Ordering::Relaxed), 2);
        let err3 = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err3, libc::EMFILE, "3rd open must hit max_open_handles EMFILE");
        assert!(fs.metrics.emfile_rejects_total.load(Ordering::Relaxed) >= 1);

        // Release 1 handle -> next open succeeds!
        fs.release(
            make_ctx(ino),
            FuseReleaseIn {
                fh: o1.fh,
                flags: 0,
                release_flags: 0,
                lock_owner: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(fs.metrics.open_handles.load(Ordering::Relaxed), 1);
        let o3 = fs
            .open(
                make_ctx(ino),
                FuseOpenIn {
                    flags: libc::O_RDONLY as u32,
                    open_flags: 0,
                },
            )
            .await
            .expect("open 3 after release");

        // Dir handle cap = 1: 2nd opendir -> EMFILE; releasedir -> recovers!
        let d1 = fs
            .opendir(make_ctx(1), FuseOpenIn::default())
            .await
            .expect("opendir 1");
        assert_eq!(fs.metrics.open_dir_handles.load(Ordering::Relaxed), 1);
        let d2_err = fs
            .opendir(make_ctx(1), FuseOpenIn::default())
            .await
            .unwrap_err();
        assert_eq!(d2_err, libc::EMFILE);
        fs.releasedir(
            make_ctx(1),
            FuseReleaseIn {
                fh: d1.fh,
                flags: 0,
                release_flags: 0,
                lock_owner: 0,
            },
        )
        .await
        .unwrap();
        assert_eq!(fs.metrics.open_dir_handles.load(Ordering::Relaxed), 0);

        // A directory scan on the real CLI takes the inline path. Repeated
        // scans must never bypass the cap or wrap the gauge at RELEASEDIR.
        for _ in 0..512 {
            let dh = fs.try_opendir_sync(make_ctx(1), FuseOpenIn::default()).unwrap().unwrap().fh;
            assert_eq!(fs.open_dir_handle_count.load(Ordering::Acquire), 1);
            assert_eq!(fs.metrics.open_dir_handles.load(Ordering::Relaxed), 1);
            assert_eq!(
                fs.opendir(make_ctx(1), FuseOpenIn::default()).await.unwrap_err(),
                libc::EMFILE,
            );
            for _ in 0..2 {
                assert_eq!(
                    fs.try_releasedir_sync(make_ctx(1), FuseReleaseIn { fh: dh, ..Default::default() }),
                    Some(Ok(()))
                );
            }
            assert_eq!(fs.open_dir_handle_count.load(Ordering::Acquire), 0);
            assert_eq!(fs.metrics.open_dir_handles.load(Ordering::Relaxed), 0);
        }

        // Unlinked tmpfile cap = 1: after 1 tmpfile tracked, next tmpfile -> EMFILE!
        fs.insert_unlinked_tmpfile(999_001);
        assert_eq!(fs.metrics.unlinked_tmpfiles.load(Ordering::Relaxed), 1);
        assert_eq!(fs.check_tmpfile_cap().unwrap_err(), libc::EMFILE);
        assert!(fs.remove_unlinked_tmpfile(999_001));
        assert_eq!(fs.metrics.unlinked_tmpfiles.load(Ordering::Relaxed), 0);

        // Clean up remaining handles.
        for fh in [o2.fh, o3.fh] {
            fs.release(
                make_ctx(ino),
                FuseReleaseIn {
                    fh,
                    flags: 0,
                    release_flags: 0,
                    lock_owner: 0,
                },
            )
            .await
            .unwrap();
        }
        assert_eq!(fs.metrics.open_handles.load(Ordering::Relaxed), 0);
        fs.destroy().await;
    }

    #[test]
    fn auxiliary_history_refresh_and_removal_preserve_bounded_oldest_first_order() {
        let mut parents = BoundedParentMapShard::default();
        for i in 0..8 {
            parents.insert_bounded(i, 42, 8);
        }
        parents.insert_bounded(0, 55, 8);
        parents.remove(&3);
        parents.insert_bounded(8, 80, 8);
        parents.insert_bounded(9, 90, 8);
        assert_eq!(parents.len(), 7);
        assert_eq!(parents.get(&0), Some(55));
        assert_eq!(parents.get(&1), None);
        assert_eq!(parents.get(&2), None);
        assert_eq!(parents.get(&3), None);
        assert_eq!(parents.first, Some(4));
        parents.remove(&9);
        assert_eq!(parents.last, Some(8));
        parents.clear();
        parents.insert_bounded(0, 0, 1);
        parents.insert_bounded(1, 0, 1);
        assert_eq!(parents.len(), 1);
        assert_eq!(parents.first, parents.last);
        assert_eq!(parents.get(&1), Some(0));
    }

    #[tokio::test]
    async fn hard_rss_and_pin_pressure_preserve_existing_lookups_and_recover() {
        let mock = spawn_rich_mock().await;
        let mut fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.cfg.max_pinned_inodes = 3;
        fs.cfg.hard_max_pinned_inodes = 6;
        let fs = Arc::new(fs);
        let hooks = FuseRssHooks { handler: Arc::clone(&fs) };
        let gov = &fs.rss_governor;
        let limit = gov.max_rss_bytes();
        let ts = now_ns();
        for (ino, name) in [(42, "held"), (43, "new")] {
            mock.inodes.lock().unwrap().insert(ino, dtfs_client::pb::Stat {
                ino, size: 64, mode: libc::S_IFREG | 0o644, uid: 1000, gid: 1000,
                nlink: 1, kind: 1, generation: 1, atime_ns: ts, mtime_ns: ts,
                ctime_ns: ts, ..Default::default()
            });
            mock.children.lock().unwrap().insert((1, name.as_bytes().to_vec()), ino);
        }
        let lookup = |name: &'static [u8]| fs.lookup(make_ctx(1), name.to_vec());
        assert_eq!(lookup(b"held").await.unwrap().nodeid, 42);
        assert!(!fs.should_skip_readdirplus_pin());
        gov.evaluate_sample(limit, &hooks);
        assert!(fs.should_skip_readdirplus_pin());
        assert!(!fs.lookup_pin_pressure());
        for ino in 50..55 {
            fs.record_server_stat_with_lookup(sample_stat(ino, 64, ts), false, 1);
        }
        assert!(fs.lookup_pin_pressure());
        // Preserve the inline path for existing references and negative hits.
        fs.put_child_cached(1, "held".to_string(), 42);
        assert_eq!(fs.try_lookup_sync(make_ctx(1), b"held").unwrap().unwrap().nodeid, 42);
        fs.forget(42, 1);
        fs.meta_cache.put_negative(1, "absent".to_string(), Duration::from_secs(30));
        assert_eq!(fs.try_lookup_sync(make_ctx(1), b"absent").unwrap().unwrap_err(), libc::ENOENT);
        // A rejected replacement must never expose the old child on recovery.
        fs.record_server_stat_with_gen(sample_stat(44, 64, ts), 1, false);
        fs.put_child_cached(1, "new".to_string(), 44);
        let old_gen = fs.meta_cache.dir_mutation_gen(1);
        assert!(fs.try_lookup_sync(make_ctx(1), b"new").is_none());
        assert_eq!(lookup(b"new").await.unwrap_err(), libc::ENOMEM);
        assert_eq!(fs.meta_cache.lookup_child_any(1, "new"), None);
        assert_ne!(fs.meta_cache.dir_mutation_gen(1), old_gen);
        fs.put_child_cached(1, "new".to_string(), 43);
        fs.meta_cache.discard_lookup_hit(1, "new", 44);
        assert_eq!(fs.meta_cache.lookup_child_any(1, "new"), Some(43));
        assert!(!fs.meta_cache.is_pinned_inode(43));
        assert_eq!(lookup(b"missing").await.unwrap_err(), libc::ENOENT);
        assert_eq!(lookup(b"held").await.unwrap().nodeid, 42);
        assert_eq!(fs.meta_cache.pinned_inode_count(), 6);
        gov.evaluate_sample(limit * 90 / 100, &hooks);
        assert!(fs.lookup_pin_pressure());
        fs.forget(50, 1);
        assert!(!fs.lookup_pin_pressure());
        assert_eq!(lookup(b"new").await.unwrap().nodeid, 43);
        assert!(fs.lookup_pin_pressure());
        gov.evaluate_sample(limit * 85 / 100, &hooks);
        assert!(!fs.lookup_pin_pressure());
        assert_eq!(fs.metrics.rss_lookup_rejects_total.load(Ordering::Relaxed), 1);
        fs.forget(42, 2);
        fs.forget(43, 1);
        for ino in 51..55 {
            fs.forget(ino, 1);
        }
        assert_eq!(fs.meta_cache.pinned_inode_count(), 0);
        assert!(!fs.should_skip_readdirplus_pin());
        fs.destroy().await;
    }

    #[tokio::test]
    async fn hard_rss_dispatches_a_bounded_reclaim_before_clean_cache_drop() {
        let mut fs = build_test_handler(FUSE_ROOT_ID);
        fs.cfg.max_pinned_inodes = 32;
        fs.cfg.proactive_reclaim_min_age = Duration::ZERO;
        let sink = std::fs::File::options().write(true).open("/dev/null").unwrap();
        *fs.notifier.write().unwrap() = Some(FuseNotifier::new(
            Arc::new(sink.into()), true, Arc::clone(&fs.metrics),
        ));
        let fs = Arc::new(fs);
        let ttl = Duration::from_secs(30);
        for ino in 4_000..5_100 {
            fs.meta_cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64, 100), 1, ttl, 1);
            fs.meta_cache.put_child(10, format!("file{ino}"), ino, ttl);
        }
        FuseRssHooks { handler: Arc::clone(&fs) }.on_hard_pressure(true);
        assert_eq!(fs.metrics.proactive_confirmed.load(Ordering::Relaxed), PROACTIVE_RECLAIM_MAX_PER_TICK as u64);
        assert_eq!(fs.metrics.proactive_unconfirmed.load(Ordering::Relaxed), 0);
        assert_eq!(fs.meta_cache.total_dir_entry_count(), 0);
        // Submission is not a kernel acknowledgement.
        assert_eq!(fs.meta_cache.pinned_inode_count(), 1_100);
        fs.notify_worker.stop_async().await;
    }

    #[tokio::test]
    async fn v030_pinned_inode_hard_clamp_notify_drop_and_inline_reclaim() {
        let mut fs = build_test_handler(1);
        fs.cfg.metadata_ttl = Duration::from_secs(30);
        fs.cfg.max_pinned_inodes = 8;
        fs.cfg.hard_max_pinned_inodes = 16;
        fs.coherence_mode
            .store(CoherenceMode::SingleWriter as u8, Ordering::Release);

        let reg = CompactStat::from_file_stat(&sample_stat(8001, 64, 100));
        let dir = CompactStat::from_file_stat(&sample_dir_stat(8002, 2, 100));

        // Below 125% soft cap (10): normal entry_valid > 0 for both files and dirs.
        assert!(fs.make_entry_out_from_compact(&reg).entry_valid > 0);
        assert!(fs.make_entry_out_from_compact(&dir).entry_valid > 0);

        // When NotifyDispatcher reports dropped invalidation: non-dir clamps entry_valid = 0!
        fs.notify_worker.set_drop_active_for_test(true);
        assert_eq!(fs.make_entry_out_from_compact(&reg).entry_valid, 0);
        assert_eq!(fs.make_entry_out_from_compact(&reg).entry_valid_nsec, 0);
        assert!(fs.make_entry_out_from_compact(&dir).entry_valid > 0);
        fs.notify_worker.set_drop_active_for_test(false);
        assert!(fs.make_entry_out_from_compact(&reg).entry_valid > 0);

        // Push pinned inodes to 10 (= 125% of soft cap 8) -> non-dir entry_valid clamps to 0!
        for i in 0..10u64 {
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_stat(8100 + i, 32, 100),
                1,
                Duration::from_secs(30),
                1,
            );
        }
        assert_eq!(fs.make_entry_out_from_compact(&reg).entry_valid, 0);
        assert!(fs.make_entry_out_from_compact(&dir).entry_valid > 0);

        // Push pinned inodes to 16 (= 100% of hard_max_pinned_inodes) and add an unpinned entry:
        // inserting a new InodeMeta via `record_server_stat_inner` triggers bounded inline reclaim!
        for i in 10..16u64 {
            fs.meta_cache.upsert_inode_and_inc_lookup(
                sample_stat(8100 + i, 32, 100),
                1,
                Duration::from_secs(30),
                1,
            );
        }
        fs.meta_cache
            .upsert_inode(sample_stat(8200, 32, 100), 1, Duration::from_secs(30));
        assert!(fs.meta_cache.get_inode_any(8200).is_some());
        let before_hard = fs.metrics.hard_reclaims_total.load(Ordering::Relaxed);
        let _ = fs.record_server_stat_with_lookup(sample_stat(8300, 32, 100), false, 1);
        assert_eq!(
            fs.metrics.hard_reclaims_total.load(Ordering::Relaxed),
            before_hard + 1,
            "hard pinned-inode ceiling must trigger bounded inline reclaim"
        );
        assert!(
            fs.meta_cache.get_inode_any(8200).is_none(),
            "inline hard reclaim must evict unpinned entries before inserting new InodeMeta"
        );
        fs.destroy().await;
    }

    #[tokio::test]
    async fn v030_quota_low_headroom_switches_to_sync_edquot_barrier() {
        let mut fs = build_test_handler(1);
        fs.cfg.quota_bytes = 64 * 1024;
        fs.cfg.quota_files = 10;
        fs.quota_tracker = QuotaHeadroomTracker::new(64 * 1024, 10);

        // Server pushes high headroom (1 GiB / 10,000 files) -> no sync barrier when no local cap.
        let t_high = QuotaHeadroomTracker::new(0, 0);
        t_high.update_from_server(&QuotaHeadroom {
            bytes_used: 0,
            bytes_limit: 1024 * 1024 * 1024,
            bytes_remaining: 1024 * 1024 * 1024,
            inodes_used: 0,
            inodes_limit: 10_000,
            inodes_remaining: 10_000,
            low_headroom: false,
        });
        assert!(!t_high.needs_sync_barrier(4096, 0));

        // Server pushes remaining = 16 MiB (at threshold) -> auto-switches to sync barrier!
        t_high.update_from_server(&QuotaHeadroom {
            bytes_used: 1008 * 1024 * 1024,
            bytes_limit: 1024 * 1024 * 1024,
            bytes_remaining: QUOTA_LOW_HEADROOM_BYTES,
            inodes_used: 100,
            inodes_limit: 10_000,
            inodes_remaining: 9_900,
            low_headroom: false,
        });
        assert!(t_high.needs_sync_barrier(1, 0));

        // Remaining files <= 64 -> auto-switches to sync barrier!
        t_high.update_from_server(&QuotaHeadroom {
            bytes_used: 0,
            bytes_limit: 1024 * 1024 * 1024,
            bytes_remaining: 1024 * 1024 * 1024,
            inodes_used: 9_936,
            inodes_limit: 10_000,
            inodes_remaining: QUOTA_LOW_HEADROOM_INODES,
            low_headroom: false,
        });
        assert!(t_high.needs_sync_barrier(0, 1));

        // Exceeding local quota synchronously returns exact EDQUOT on write and create!
        let w_err = fs
            .write(
                make_ctx(42),
                FuseWriteIn {
                    fh: 0,
                    offset: 0,
                    size: 128 * 1024,
                    write_flags: 0,
                    lock_owner: 0,
                    flags: 0,
                    padding: 0,
                },
                Bytes::from(vec![0u8; 128 * 1024]),
            )
            .await
            .unwrap_err();
        assert_eq!(w_err, libc::EDQUOT);
        fs.quota_tracker.note_local_inodes_delta(10);
        let c_err = fs
            .create(
                make_ctx(1),
                FuseCreateIn {
                    flags: (libc::O_CREAT | libc::O_WRONLY) as u32,
                    mode: 0o644,
                    umask: 0,
                    open_flags: 0,
                },
                b"over_quota.txt".to_vec(),
            )
            .await
            .unwrap_err();
        assert_eq!(c_err, libc::EDQUOT);
        fs.destroy().await;
    }

    #[tokio::test]
    async fn v030_rename_whiteout_auth_revoked_and_statfs_mount_root_parity() {
        let mock = spawn_rich_mock().await;
        let mut fs = build_test_handler_with_endpoint(&mock.endpoint, true);
        fs.cfg.statfs_usage = StatfsUsageMode::MountRoot;

        // 1. RENAME_EXCHANGE | RENAME_WHITEOUT is rejected with EINVAL.
        let invalid = fs
            .rename(
                make_ctx(1),
                1,
                FUSE_RENAME_EXCHANGE | FUSE_RENAME_WHITEOUT,
                b"src".to_vec(),
                b"dst".to_vec(),
            )
            .await
            .unwrap_err();
        assert_eq!(invalid, libc::EINVAL);

        // 2. RENAME_WHITEOUT clears `complete_dirs(old_parent)` so newly created char(0,0)
        //    whiteout entry at `old_name` is never masked by a cached negative dentry.
        mock.children
            .lock()
            .unwrap()
            .insert((1, b"old.txt".to_vec()), 9100);
        fs.meta_cache.seed_empty_complete_dir(1, Duration::from_secs(30));
        fs.put_child_cached(1, "old.txt".to_owned(), 9100);
        assert!(fs.meta_cache.is_dir_complete(1));
        fs.rename(
            make_ctx(1),
            1,
            FUSE_RENAME_WHITEOUT,
            b"old.txt".to_vec(),
            b"new.txt".to_vec(),
        )
        .await
        .expect("RENAME_WHITEOUT rename");
        assert!(
            !fs.meta_cache.is_dir_complete(1),
            "RENAME_WHITEOUT must clear complete_dirs(old_parent) so whiteout entry is visible"
        );

        // 3. `statfs` succeeds under StatfsUsageMode::MountRoot.
        let stfs = fs.statfs(make_ctx(1)).await.expect("statfs mount_root");
        assert!(stfs.bsize >= 4096);

        // 4. `AuthRevoked` immediately fences ops with EACCES and signals unmount shutdown!
        let (tx, rx) = watch::channel(false);
        fs.set_auth_revoked_shutdown(tx);
        fs.on_auth_revoked();
        assert!(fs.is_auth_revoked());
        assert!(*rx.borrow(), "AuthRevoked must trigger unmount shutdown watch");
        assert_eq!(fs.metrics.auth_revoked.load(Ordering::Relaxed), 1);
        assert_eq!(
            fs.statfs(make_ctx(1)).await.unwrap_err(),
            libc::EACCES,
            "AuthRevoked must immediately fail FUSE ops with EACCES"
        );
        assert_eq!(
            fs.lookup(make_ctx(1), b"any".to_vec()).await.unwrap_err(),
            libc::EACCES
        );

        fs.destroy().await;
    }

    #[tokio::test]
    async fn f_p0_9_try_release_sync_external_fallback_preserves_open_handle_count() {
        let mut fs = build_test_handler(1);
        fs.cfg.max_open_handles = 1;
        let ino = 9501u64;
        fs.record_server_stat(sample_stat(ino, 16, 1_000_000_000), false);
        fs.meta_cache
            .note_open_mode_with_fh(ino, false, OpenIoMode::Cached, None, false);
        fs.meta_cache.mark_unlinked(ino);

        fs.try_reserve_open_handle()
            .expect("initial handle slot reservation must succeed");
        assert_eq!(fs.open_handle_count.load(Ordering::Acquire), 1);

        let fh = 7777u64;
        fs.insert_handle(
            fh,
            OpenHandle {
                remote_ino: ino,
                remote_fh: 0,
                flags: libc::O_RDONLY as u32,
                write_opened: false,
                direct_io: false,
                io_mode: OpenIoMode::Cached,
                dirty_written: Arc::new(AtomicBool::new(false)),
            },
        );

        // Simulate the ExternalClientd fallback path where `try_note_release_mode_with_fh_unless_discard`
        // returns `None` after an unlink raced: handle must be restored and `open_handle_count` must
        // remain exact (1), NOT decremented to 0.
        assert!(matches!(
            fs.try_commit_sync_release_handle(fh),
            SyncReleaseTake::FallbackAsync
        ));
        assert_eq!(
            fs.open_handle_count.load(Ordering::Acquire),
            1,
            "F-P0-9: fallback to async release must NOT decrement open_handle_count"
        );
        assert!(
            fs.get_handle(fh).is_some(),
            "handle must remain present for async release()"
        );

        // Async release path now removes the handle once: `open_handle_count` drops 1 -> 0
        // (never underflowing to usize::MAX) and subsequent opens succeed instead of EMFILE.
        assert!(fs.remove_handle(fh).is_some());
        assert_eq!(fs.open_handle_count.load(Ordering::Acquire), 0);
        assert!(
            fs.try_reserve_open_handle().is_ok(),
            "F-P0-9: subsequent open must not fail with EMFILE after fallback + async release"
        );
        fs.release_open_handle_slot();
        assert_eq!(fs.open_handle_count.load(Ordering::Acquire), 0);
        fs.destroy().await;
    }

    #[tokio::test]
    async fn f_p0_10_forget_and_cold_remote_invalidation_clear_known_zero_from() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-fp0-10-known-zero-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_dir = dir.join("cache");
        let bos_dir = dir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mut cd_cfg = dtfs_clientd::config::Config::for_embedded(
            "http://127.0.0.1:1".to_owned(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(dtfs_clientd::metrics::Metrics::default());
        let cache = dtfs_clientd::cache::CacheManager::open(
            &cache_dir,
            4 * 1024 * 1024,
            4 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_client = Arc::new(
            dtfs_clientd::meta_client::MetaClient::new(
                "http://127.0.0.1:1".to_owned(),
                "tok".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            dtfs_clientd::bos_pool::BosPool::from_config_and_layout(
                &cd_cfg,
                &layout,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let eng = dtfs_clientd::write_buf::DataEngine::new(
            cd_cfg,
            meta_client,
            bos,
            cache,
            cd_metrics,
            dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
        )
        .unwrap();

        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                tokio::runtime::Handle::current(),
            )
            .unwrap(),
        );
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));
        let metrics = Arc::new(FuseV2Metrics::new());
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        // 1. Forgetting an inode (`forget` -> `prune_forgotten_inode`) must clear `known_zero_from`.
        let ino_forget = 9601u64;
        fs.record_server_stat(sample_stat(ino_forget, 0, 1_000_000_000), false);
        fs.meta_cache.inc_lookup(ino_forget, 1);
        eng.mark_fresh_inode(ino_forget);
        assert_eq!(eng.known_zero_from(ino_forget), Some(0));

        fs.forget(ino_forget, 1);
        assert_eq!(
            eng.known_zero_from(ino_forget),
            None,
            "F-P0-10: prune_forgotten_inode must clear embedded fresh_inodes.known_zero_from"
        );

        // 2. Cold/untracked inode (not in MetaCache, not dirty) receiving `apply_remote_invalidation`
        //    must STILL clear embedded `known_zero_from`.
        let ino_cold = 9602u64;
        assert!(!fs.meta_cache.has_inode(ino_cold));
        eng.mark_fresh_inode(ino_cold);
        assert_eq!(eng.known_zero_from(ino_cold), Some(0));

        fs.apply_remote_invalidation(ino_cold, None, None);
        assert_eq!(
            eng.known_zero_from(ino_cold),
            None,
            "F-P0-10: apply_remote_invalidation must clear embedded known_zero_from even when tracked==false"
        );

        fs.destroy().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f_p1_18_try_write_sync_fallocate_and_copy_file_range_account_quota() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-fp1-18-quota-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_dir = dir.join("cache");
        let bos_dir = dir.join("bos");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&bos_dir).unwrap();

        let mock = spawn_rich_mock().await;
        let mut cd_cfg = dtfs_clientd::config::Config::for_embedded(
            mock.endpoint.clone(),
            "tok".to_owned(),
            cache_dir.to_string_lossy().to_string(),
        );
        cd_cfg.normalize_embedded().unwrap();
        let cd_cfg = Arc::new(cd_cfg);
        let cd_metrics = Arc::new(dtfs_clientd::metrics::Metrics::default());
        let cache = dtfs_clientd::cache::CacheManager::open(
            &cache_dir,
            4 * 1024 * 1024,
            4 * 1024 * 1024,
            Arc::clone(&cd_metrics),
        )
        .unwrap();
        let meta_client = Arc::new(
            dtfs_clientd::meta_client::MetaClient::new(
                mock.endpoint.clone(),
                "tok".to_owned(),
                1000,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let layout = dtfs_proto_types::direct::DirectStorageLayout {
            layout_epoch: 1,
            chunk_bytes: CHUNK,
            max_pack_bytes: dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some(bos_dir.to_string_lossy().to_string()),
            policy: None,
            quota_headroom: None,
        };
        let bos = Arc::new(
            dtfs_clientd::bos_pool::BosPool::from_config_and_layout(
                &cd_cfg,
                &layout,
                Arc::clone(&cd_metrics),
            )
            .unwrap(),
        );
        let eng = dtfs_clientd::write_buf::DataEngine::new(
            cd_cfg,
            meta_client,
            bos,
            cache,
            cd_metrics,
            dtfs_proto_types::direct::DIRECT_MAX_PACK_BYTES,
        )
        .unwrap();

        let meta = Arc::new(
            FuseClient::connect_with_handle(
                &mock.endpoint,
                String::new(),
                Duration::from_secs(2),
                1,
                4,
                tokio::runtime::Handle::current(),
            )
            .unwrap(),
        );
        let data_plane = Arc::new(DirectDataPlane::embedded(Arc::clone(&eng)));
        let metrics = Arc::new(FuseV2Metrics::new());
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let mut cfg = FuseV2Config::default();
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        cfg.metadata_ttl = Duration::from_secs(30);
        cfg.writeback_cache = true;
        // Set quota just above `QUOTA_LOW_HEADROOM_BYTES` (16 MiB + 10_000) so the first two
        // 4 KiB inline writes execute `try_write_sync()` and accumulate into `quota_tracker`,
        // flipping `needs_sync_barrier` on the 3rd inline write instead of bypassing quota forever.
        cfg.quota_bytes = QUOTA_LOW_HEADROOM_BYTES + 10_000;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        let ino = 9701u64;
        fs.record_server_stat(sample_stat(ino, 0, 1_000_000_000), false);
        fs.meta_cache.set_no_security_xattrs(ino, true);
        eng.mark_fresh_inode(ino);
        let fh = 9701u64;
        fs.insert_handle(
            fh,
            OpenHandle {
                remote_ino: ino,
                remote_fh: 1,
                flags: libc::O_WRONLY as u32,
                write_opened: true,
                direct_io: false,
                io_mode: OpenIoMode::Cached,
                dirty_written: Arc::new(AtomicBool::new(false)),
            },
        );

        // 1. `try_write_sync` must record written bytes in `quota_tracker` so crossing the
        //    low-headroom threshold triggers sync barrier fallback (`None`) and tight caps return EDQUOT.
        let payload = vec![0x42u8; 4096];
        let req = FuseWriteIn {
            fh,
            offset: 0,
            size: payload.len() as u32,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        assert_eq!(fs.try_write_sync(make_ctx(ino), req, &payload), Some(Ok(4096)));
        assert_eq!(fs.quota_tracker.uncommitted_bytes.load(Ordering::Relaxed), 4096);
        let req2 = FuseWriteIn { offset: 4096, ..req };
        assert_eq!(fs.try_write_sync(make_ctx(ino), req2, &payload), Some(Ok(4096)));
        assert_eq!(fs.quota_tracker.uncommitted_bytes.load(Ordering::Relaxed), 8192);
        let req3 = FuseWriteIn { offset: 8192, ..req };
        assert_eq!(
            fs.try_write_sync(make_ctx(ino), req3, &payload),
            None,
            "F-P1-18: after try_write_sync accumulates 8192 bytes, crossing low-headroom must fall back to sync barrier"
        );

        // Tighten local quota to 10_000 bytes (leaving 1808 bytes headroom after the 8192 written).
        fs.quota_tracker.update_policy_limits(10_000, 0);

        // 2. `fallocate(mode=0)` extending beyond quota fails with EDQUOT, and within quota
        //    tracks extending bytes in `quota_tracker`.
        let ino_falloc = 9702u64;
        mock.inodes.lock().unwrap().insert(
            ino_falloc,
            dtfs_client::pb::Stat {
                ino: ino_falloc,
                size: 0,
                mode: libc::S_IFREG | 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: 1_000_000_000,
                mtime_ns: 1_000_000_000,
                ctime_ns: 1_000_000_000,
                generation: 1,
                xattr_hint: 0,
            },
        );
        let falloc_over = fs
            .fallocate(
                make_ctx(ino_falloc),
                FuseFallocateIn {
                    fh: 0,
                    offset: 0,
                    length: 4096,
                    mode: 0,
                    padding: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(falloc_over, libc::EDQUOT);

        fs.fallocate(
            make_ctx(ino_falloc),
            FuseFallocateIn {
                fh: 0,
                offset: 0,
                length: 1000,
                mode: 0,
                padding: 0,
            },
        )
        .await
        .expect("fallocate within remaining quota must succeed");
        assert_eq!(
            fs.quota_tracker.uncommitted_bytes.load(Ordering::Relaxed),
            8192 + 1000
        );

        // 3. `copy_file_range` extending beyond remaining quota (808 bytes left) fails with EDQUOT!
        let ino_src = 9703u64;
        let ino_dst = 9704u64;
        fs.record_server_stat(sample_stat(ino_src, 2048, 1_000_000_000), false);
        fs.record_server_stat(sample_stat(ino_dst, 0, 1_000_000_000), false);
        let cfr_err = fs
            .copy_file_range(
                make_ctx(ino_src),
                FuseCopyFileRangeIn {
                    fh_in: 0,
                    off_in: 0,
                    nodeid_out: ino_dst,
                    fh_out: 0,
                    off_out: 0,
                    len: 2048,
                    flags: 0,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            cfr_err,
            libc::EDQUOT,
            "F-P1-18: copy_file_range extending dst beyond quota must return EDQUOT"
        );

        fs.destroy().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f_p0_10_external_clientd_invalidates_only_truncated_or_written_cold_inodes() {
        use dtfs_clientd::dtf1::{
            BARRIER_INVALIDATE, BARRIER_TRUNCATE, DTFS_MAGIC, DTFS_VERSION, HEADER_LEN, OP_AUTH,
            OP_CAPS, OP_DATA_BARRIER, REPLY_LEN, SUPPORTED_DATA_CAPS,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let invalidated_inos = Arc::new(Mutex::new(Vec::<u64>::new()));
        let inv_srv = Arc::clone(&invalidated_inos);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let inv = Arc::clone(&inv_srv);
                tokio::spawn(async move {
                    let mut hdr = [0u8; HEADER_LEN];
                    while sock.read_exact(&mut hdr).await.is_ok() {
                        let op = u16::from_be_bytes(hdr[6..8].try_into().unwrap());
                        let req_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                        let ino = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
                        let flags = u32::from_be_bytes(hdr[48..52].try_into().unwrap());
                        let plen = u32::from_be_bytes(hdr[52..56].try_into().unwrap()) as usize;
                        if plen > 0 {
                            let mut body = vec![0u8; plen];
                            if sock.read_exact(&mut body).await.is_err() {
                                break;
                            }
                        }
                        let mut reply_payload = Vec::new();
                        match op {
                            OP_AUTH => {}
                            OP_CAPS => {
                                reply_payload.extend_from_slice(&SUPPORTED_DATA_CAPS.to_be_bytes());
                            }
                            OP_DATA_BARRIER if flags == BARRIER_TRUNCATE => {}
                            OP_DATA_BARRIER if flags == BARRIER_INVALIDATE => {
                                inv.lock().unwrap().push(ino);
                            }
                            _ => {}
                        }
                        let mut rep = [0u8; REPLY_LEN];
                        rep[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
                        rep[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
                        rep[6..8].copy_from_slice(&op.to_be_bytes());
                        rep[8..16].copy_from_slice(&req_id.to_be_bytes());
                        rep[16..20].copy_from_slice(&0i32.to_be_bytes());
                        rep[20..24]
                            .copy_from_slice(&(reply_payload.len() as u32).to_be_bytes());
                        if sock.write_all(&rep).await.is_err() {
                            break;
                        }
                        if !reply_payload.is_empty()
                            && sock.write_all(&reply_payload).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let cli = Arc::new(Dtf1DataClient::new(addr, "tok".to_owned(), 1));
        let data_plane = Arc::new(DirectDataPlane::external(Arc::clone(&cli)));
        let meta = Arc::new(
            FuseClient::connect_with_handle(
                "http://127.0.0.1:1",
                String::new(),
                Duration::from_secs(1),
                1,
                4,
                tokio::runtime::Handle::current(),
            )
            .unwrap(),
        );
        let metrics = Arc::new(FuseV2Metrics::new());
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        let passthrough = Arc::new(PassthroughManager::new(dev_null.into(), false, 16));
        let mut cfg = FuseV2Config::default();
        cfg.data_plane_mode = DataPlaneMode::ExternalClientd(addr);
        cfg.initial_coherence_mode = CoherenceMode::SingleWriter;
        let fs = DtfsFuseV2::new(
            cfg,
            meta,
            data_plane,
            passthrough,
            metrics,
            FUSE_ROOT_ID,
            1,
            Arc::new(AtomicBool::new(false)),
            None,
        );

        // 1. Clean read-only inode (never truncated/written) sends ZERO DTF1 BARRIER_INVALIDATE RPCs.
        let clean_ino = 9801u64;
        fs.record_server_stat(sample_stat(clean_ino, 64, 1_000_000_000), false);
        fs.meta_cache.inc_lookup(clean_ino, 1);
        fs.forget(clean_ino, 1);
        fs.apply_remote_invalidation(clean_ino, None, None);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            invalidated_inos.lock().unwrap().is_empty(),
            "clean read-only inodes in ExternalClientd mode must incur zero BARRIER_INVALIDATE RPCs"
        );

        // 2. Truncated inode forgotten -> MUST fire BARRIER_INVALIDATE to external dtfs-clientd!
        let trunc_forget_ino = 9802u64;
        cli.truncate(trunc_forget_ino, 0).await.unwrap();
        fs.record_server_stat(sample_stat(trunc_forget_ino, 0, 1_000_000_000), false);
        fs.meta_cache.inc_lookup(trunc_forget_ino, 1);
        fs.forget(trunc_forget_ino, 1);

        // 3. Truncated cold/untracked inode receiving remote invalidation -> MUST fire BARRIER_INVALIDATE!
        let trunc_cold_ino = 9803u64;
        cli.truncate(trunc_cold_ino, 0).await.unwrap();
        assert!(!fs.meta_cache.has_inode(trunc_cold_ino));
        fs.apply_remote_invalidation(trunc_cold_ino, None, None);

        for _ in 0..50 {
            let got = invalidated_inos.lock().unwrap();
            if got.contains(&trunc_forget_ino) && got.contains(&trunc_cold_ino) {
                break;
            }
            drop(got);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let got = invalidated_inos.lock().unwrap().clone();
        assert!(
            got.contains(&trunc_forget_ino),
            "F-P0-10 ExternalClientd: forget of truncated inode must send BARRIER_INVALIDATE, got {got:?}"
        );
        assert!(
            got.contains(&trunc_cold_ino),
            "F-P0-10 ExternalClientd: cold remote invalidation of truncated inode must send BARRIER_INVALIDATE, got {got:?}"
        );

        fs.destroy().await;
        srv.abort();
    }
}
