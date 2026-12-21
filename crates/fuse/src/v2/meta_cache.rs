//! 64-shard high-concurrency metadata cache & per-inode async barrier table.
//!
//! Design invariants:
//! - 64 independent `std::sync::RwLock` shards (`ino & 63` / `parent_ino & 63`):
//!   eliminates the legacy global `Arc<Mutex<Core>>` bottleneck.
//! - No `std::sync::RwLock` guard is EVER held across an `.await` point.
//! - Per-inode async barrier (`Arc<tokio::sync::Mutex<()>>`) is cloned under a
//!   brief sync read/write lock and awaited OUTSIDE the shard lock — acquired
//!   ONLY on ordering barriers (`truncate`, `fallocate`, `clone`, `fsync`),
//!   never on hot `read`/`write`/`getattr`.
//! - Bounded entry caps per shard prevent unbounded RSS growth under millions
//!   of files.

use dtfs_client::{FileStat, XATTR_HINT_NONE, XATTR_HINT_PRESENT};
use dtfs_proto_types::constants::DIGEST_XATTR;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

/// Number of independent shards for both inode and directory caches.
pub const META_CACHE_SHARDS: usize = 64;

/// One shard may hold millions of pinned entries. Cap scratch and lock work
/// independently of the configured population and rotate through candidates.
const INODE_SWEEP_BATCH: usize = 4096;
const DIRECTORY_SWEEP_BATCH: usize = 4096;

fn next_candidates(index: &BTreeSet<u64>, cursor: u64, output: &mut Vec<u64>) {
    output.clear();
    let limit = index.len().min(INODE_SWEEP_BATCH);
    output.extend(index.range((Excluded(cursor), Unbounded)).take(limit).copied());
    if output.len() < limit {
        output.extend(index.iter().take(limit - output.len()).copied());
    }
}

/// Maximum cached symlink targets across all 64 shards (`512` per shard, ~5 MiB cap).
/// The Linux kernel already caches symlink targets in dcache/icache via `FUSE_CACHE_SYMLINKS`.
pub const MAX_SYMLINK_CACHE_ENTRIES: usize = 32_768;
pub const MAX_SYMLINK_CACHE_PER_SHARD: usize = MAX_SYMLINK_CACHE_ENTRIES / META_CACHE_SHARDS;

/// Maximum tracked per-directory mutation generation entries per shard before epoch rollover.
const DIR_MUTATION_GEN_CAP_PER_SHARD: usize = 2048;

/// Maximum tracked recent local-inode mutation sequence entries per shard (2048 * 64 = 131k).
const RECENT_LOCAL_MUTATION_CAP_PER_SHARD: usize = 2048;

/// Retention window for `recent_local_mutations` entries before `run_maintenance` prunes them.
const RECENT_LOCAL_MUTATION_TTL: Duration = Duration::from_secs(30);

/// Amortized sweep thresholds for the 64-sharded weak active-barrier table.
const BARRIER_PRUNE_MIN_OPS: u32 = 32;
const BARRIER_PRUNE_MAX_OPS: u32 = 256;
const BARRIER_SHRINK_MIN_CAP: usize = 64;

/// Minimum excess pinned inodes above `soft_cap` before pressure-scaling tightens
/// proactive reclaim `min_age` (preserves strict `min_age` semantics in small unit tests
/// while accelerating reclaim under genuine high-inode production pressure).
const PROACTIVE_RECLAIM_PRESSURE_SCALE_MIN_EXCESS: usize = 4096;

static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();
/// Fixed 1-day bias in microseconds so `monotonic_now_us()` is never near 0 (keeps relative
/// deltas identical while allowing deterministic backdating in tests without saturating at 0).
const MONOTONIC_BASE_US: u64 = 86_400_000_000;

#[inline]
pub(crate) fn monotonic_now_us() -> u64 {
    let epoch = MONOTONIC_EPOCH.get_or_init(Instant::now);
    MONOTONIC_BASE_US.saturating_add(Instant::now().saturating_duration_since(*epoch).as_micros() as u64)
}

#[inline]
pub(crate) fn instant_to_epoch_us(t: Instant) -> u64 {
    let epoch = MONOTONIC_EPOCH.get_or_init(Instant::now);
    MONOTONIC_BASE_US.saturating_add(t.saturating_duration_since(*epoch).as_micros() as u64)
}

#[inline]
pub(crate) fn duration_to_ttl_ms(ttl: Duration) -> u32 {
    if ttl.is_zero() {
        0
    } else {
        (ttl.as_millis() as u64).clamp(1, u32::MAX as u64) as u32
    }
}

/// Compact `CompactStat::kind` discriminator values (zero heap `String` allocation).
pub const STAT_KIND_UNKNOWN: u8 = 0;
pub const STAT_KIND_FILE: u8 = 1;
pub const STAT_KIND_DIR: u8 = 2;
pub const STAT_KIND_SYMLINK: u8 = 3;
pub const STAT_KIND_FIFO: u8 = 4;
pub const STAT_KIND_SOCKET: u8 = 5;
pub const STAT_KIND_CHAR: u8 = 6;
pub const STAT_KIND_BLOCK: u8 = 7;

#[inline]
pub fn stat_kind_from_str(kind: &str) -> u8 {
    match kind {
        "file" => STAT_KIND_FILE,
        "dir" => STAT_KIND_DIR,
        "symlink" => STAT_KIND_SYMLINK,
        "fifo" => STAT_KIND_FIFO,
        "socket" => STAT_KIND_SOCKET,
        "char" => STAT_KIND_CHAR,
        "block" => STAT_KIND_BLOCK,
        _ => STAT_KIND_UNKNOWN,
    }
}

#[inline]
pub fn stat_kind_to_str(kind: u8) -> &'static str {
    match kind {
        STAT_KIND_FILE => "file",
        STAT_KIND_DIR => "dir",
        STAT_KIND_SYMLINK => "symlink",
        STAT_KIND_FIFO => "fifo",
        STAT_KIND_SOCKET => "socket",
        STAT_KIND_CHAR => "char",
        STAT_KIND_BLOCK => "block",
        _ => "",
    }
}

#[inline]
pub fn stat_kind_to_ifmt(kind: u8) -> u32 {
    match kind {
        STAT_KIND_FILE => libc::S_IFREG,
        STAT_KIND_DIR => libc::S_IFDIR,
        STAT_KIND_SYMLINK => libc::S_IFLNK,
        STAT_KIND_FIFO => libc::S_IFIFO,
        STAT_KIND_SOCKET => libc::S_IFSOCK,
        STAT_KIND_CHAR => libc::S_IFCHR,
        STAT_KIND_BLOCK => libc::S_IFBLK,
        _ => libc::S_IFREG,
    }
}

#[inline]
pub fn stat_kind_from_mode(mode: u32) -> u8 {
    match mode & libc::S_IFMT {
        libc::S_IFREG => STAT_KIND_FILE,
        libc::S_IFDIR => STAT_KIND_DIR,
        libc::S_IFLNK => STAT_KIND_SYMLINK,
        libc::S_IFIFO => STAT_KIND_FIFO,
        libc::S_IFSOCK => STAT_KIND_SOCKET,
        libc::S_IFCHR => STAT_KIND_CHAR,
        libc::S_IFBLK => STAT_KIND_BLOCK,
        _ => STAT_KIND_UNKNOWN,
    }
}

/// Copyable, zero-heap-allocation representation of `dtfs_client::FileStat` (64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactStat {
    pub ino: u64,
    pub size: u64,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: u32,
    pub kind: u8,
    pub xattr_hint: u8,
}

impl CompactStat {
    #[inline]
    pub fn from_file_stat(st: &FileStat) -> Self {
        let mut kind = stat_kind_from_str(&st.kind);
        if kind == STAT_KIND_UNKNOWN {
            kind = stat_kind_from_mode(st.mode);
        }
        Self {
            ino: st.ino,
            size: st.size,
            atime_ns: st.atime_ns,
            mtime_ns: st.mtime_ns,
            ctime_ns: st.ctime_ns,
            mode: st.mode,
            uid: st.uid,
            gid: st.gid,
            nlink: st.nlink,
            rdev: st.rdev,
            kind,
            xattr_hint: st.xattr_hint,
        }
    }

    #[inline]
    pub fn to_file_stat(&self) -> FileStat {
        FileStat {
            ino: self.ino,
            kind: stat_kind_to_str(self.kind).to_owned(),
            size: self.size,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            nlink: self.nlink,
            atime_ns: self.atime_ns,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
            blocks: Some(self.size.div_ceil(512)),
            rdev: self.rdev,
            xattr_hint: self.xattr_hint,
        }
    }

    #[inline]
    pub fn effective_mode(&self) -> u32 {
        if (self.mode & libc::S_IFMT) != 0 {
            self.mode
        } else {
            stat_kind_to_ifmt(self.kind) | (self.mode & 0o7777)
        }
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.mode & libc::S_IFMT) == libc::S_IFDIR || self.kind == STAT_KIND_DIR
    }

    #[inline]
    pub fn is_reg(&self) -> bool {
        let ifmt = self.mode & libc::S_IFMT;
        ifmt == libc::S_IFREG || (ifmt == 0 && self.kind == STAT_KIND_FILE)
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        let ifmt = self.mode & libc::S_IFMT;
        ifmt == libc::S_IFLNK || (ifmt == 0 && self.kind == STAT_KIND_SYMLINK)
    }
}

/// Cached xattr value (or negative entry when `value == None`), bound to `generation`.
#[derive(Debug, Clone)]
pub struct CachedXattr {
    pub value: Option<Vec<u8>>,
    pub generation: u64,
    pub cached_at: Instant,
}

/// I/O caching mode of an open file handle for Linux 6.9+ `FUSE_PASSTHROUGH`
/// mutual-exclusion accounting (`fs/fuse/iomode.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenIoMode {
    /// Standard FUSE page-cache backed open (`!FOPEN_DIRECT_IO && !FOPEN_PASSTHROUGH`).
    Cached,
    /// Uncached direct I/O open (`FOPEN_DIRECT_IO`).
    Direct,
    /// Kernel backing-file passthrough open (`FOPEN_PASSTHROUGH`).
    Passthrough,
}

/// Rarely-populated per-inode fields stored out-of-line behind `Option<Box<InodeCold>>`.
/// Symlinks, directories, and clean read-only files stay `cold: None` (8 bytes inline, 0 heap!).
#[derive(Debug, Clone, Default)]
pub struct InodeCold {
    pub local_size: Option<u64>,
    pub local_mtime_ns: Option<u64>,
    pub open_readers: u32,
    pub open_writers: u32,
    /// Active open handles backed by a real server `remote_fh != 0`.
    pub open_server_fhs: u32,
    /// Active Linux 6.9+ `FOPEN_PASSTHROUGH` handles on this inode.
    pub open_passthrough: u32,
    /// Active cached (`!FOPEN_DIRECT_IO && !FOPEN_PASSTHROUGH`) handles on this inode.
    pub open_cached: u32,
    /// Shared `(owner_local_fh, kernel_backing_id)` for concurrent `O_RDONLY` passthrough opens.
    pub passthrough_backing: Option<(u64, i32)>,
    pub xattrs: HashMap<String, CachedXattr>,
}

impl InodeCold {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.local_size.is_none()
            && self.local_mtime_ns.is_none()
            && self.open_readers == 0
            && self.open_writers == 0
            && self.open_server_fhs == 0
            && self.open_passthrough == 0
            && self.open_cached == 0
            && self.passthrough_backing.is_none()
            && self.xattrs.is_empty()
    }
}

const FLAG_UNLINKED_OPEN: u8 = 1 << 0;
const FLAG_LOCAL_DIR_MUTATED: u8 = 1 << 1;
const FLAG_NO_SECURITY_XATTRS: u8 = 1 << 2;
const FLAG_NO_XATTRS: u8 = 1 << 3;
const FLAG_HAS_POSIX_ACL: u8 = 1 << 4;
const FLAG_CLIENT_CTIME: u8 = 1 << 5;
const FLAG_LOCALLY_CREATED: u8 = 1 << 6;
/// Bit 7 (free bit in `InodeMeta::flags`, preserving exact 120B struct size):
/// tracks lazy-relatime local read touch pending coherence heartbeat piggyback.
pub const FLAG_TOUCHED_LOCAL: u8 = 1 << 7;
/// Lazy-relatime threshold: record an inode touch when `now - atime >= 3600s`.
pub const LAZY_RELATIME_INTERVAL_NS: u64 = 3_600_000_000_000;
/// Maximum deduplicated `touched_inos` piggybacked per coherence heartbeat.
pub const MAX_TOUCHED_INOS_PER_HEARTBEAT: usize = 512;
const MAX_QUEUED_TOUCHED_INOS: usize = 65_536;

/// Occupies the existing lease byte. LeaseDirty is sticky: a later
/// ListCookie refresh must never authorize locally overwritten attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOrigin {
    Ordinary,
    ListPressure,
    LeaseDirty,
}

/// Compact hot per-inode cached metadata (120 bytes inline, zero heap allocations for
/// symlinks, directories, and clean read-only files).
#[derive(Debug, Clone)]
pub struct InodeMeta {
    pub stat: CompactStat,
    pub generation: u64,
    /// Server-authoritative monotonic inode generation from `pb::Stat.generation`
    /// (`0` when unset by legacy server or synthetic tests).
    pub server_generation: u64,
    /// `MetaCache::resync_epoch` stamped when this entry was last refreshed from server.
    pub resync_epoch: u64,
    /// Monotonic microseconds since `MONOTONIC_EPOCH` when `stat` was fetched.
    pub fetched_at_us: u64,
    pub lookup_count: u64,
    pub cold: Option<Box<InodeCold>>,
    /// Attribute TTL in milliseconds (`0` = expired / uncached).
    pub ttl_ms: u32,
    /// Last activity offset from `fetched_at_us` in deciseconds (100 ms units; packs into
    /// existing alignment padding).
    pub last_active_delta_ds: u16,
    /// Bitpacked flags (`unlinked_open`, `local_dir_mutated`, `no_security_xattrs`,
    /// `no_xattrs`, `has_posix_acl`, `client_ctime`, `locally_created`, `touched_local`).
    pub flags: u8,
    origin: AttrOrigin,
}

const _: () = assert!(std::mem::size_of::<InodeMeta>() == 120);

impl InodeMeta {
    pub fn new(stat: FileStat, generation: u64, ttl: Duration) -> Self {
        Self::from_compact(CompactStat::from_file_stat(&stat), generation, ttl)
    }

    pub fn from_compact(stat: CompactStat, generation: u64, ttl: Duration) -> Self {
        let mut flags = 0u8;
        if stat.xattr_hint == XATTR_HINT_NONE {
            flags |= FLAG_NO_XATTRS | FLAG_NO_SECURITY_XATTRS;
        }
        Self {
            stat,
            generation,
            server_generation: 0,
            resync_epoch: 1,
            fetched_at_us: monotonic_now_us(),
            lookup_count: 0,
            cold: None,
            ttl_ms: duration_to_ttl_ms(ttl),
            last_active_delta_ds: 0,
            origin: AttrOrigin::Ordinary,
            flags,
        }
    }

    fn take_list_pressure(&mut self) -> bool {
        if self.origin != AttrOrigin::ListPressure {
            return false;
        }
        self.origin = AttrOrigin::Ordinary;
        true
    }

    #[inline]
    pub fn touch_activity(&mut self, now_us: u64) {
        let delta_ds = now_us.saturating_sub(self.fetched_at_us) / 100_000;
        let clamped = delta_ds.min(u16::MAX as u64) as u16;
        if clamped > self.last_active_delta_ds {
            self.last_active_delta_ds = clamped;
        }
    }

    #[inline]
    pub fn last_active_us(&self) -> u64 {
        self.fetched_at_us
            .saturating_add((self.last_active_delta_ds as u64).saturating_mul(100_000))
    }

    #[inline]
    pub fn has_any_open_handles(&self) -> bool {
        self.cold.as_deref().is_some_and(|c| {
            c.open_readers > 0
                || c.open_writers > 0
                || c.open_server_fhs > 0
                || c.open_passthrough > 0
                || c.open_cached > 0
        })
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms as u64)
    }

    fn server_stat_regresses(&self, incoming: &CompactStat, server_generation: u64) -> bool {
        if self.server_generation != 0 && server_generation != 0
            && self.server_generation != server_generation
        {
            return server_generation < self.server_generation;
        }
        !self.client_ctime() && incoming.ctime_ns > 0 && incoming.ctime_ns < self.stat.ctime_ns
    }

    #[inline]
    pub fn unlinked_open(&self) -> bool {
        (self.flags & FLAG_UNLINKED_OPEN) != 0
    }

    #[inline]
    pub fn set_unlinked_open(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_UNLINKED_OPEN;
        } else {
            self.flags &= !FLAG_UNLINKED_OPEN;
        }
    }

    #[inline]
    pub fn local_dir_mutated(&self) -> bool {
        (self.flags & FLAG_LOCAL_DIR_MUTATED) != 0
    }

    #[inline]
    pub fn set_local_dir_mutated(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_LOCAL_DIR_MUTATED;
        } else {
            self.flags &= !FLAG_LOCAL_DIR_MUTATED;
        }
    }

    #[inline]
    pub fn no_security_xattrs(&self) -> bool {
        (self.flags & FLAG_NO_SECURITY_XATTRS) != 0
    }

    #[inline]
    pub fn set_no_security_xattrs(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_NO_SECURITY_XATTRS;
        } else {
            self.flags &= !FLAG_NO_SECURITY_XATTRS;
        }
    }

    #[inline]
    pub fn no_xattrs(&self) -> bool {
        (self.flags & FLAG_NO_XATTRS) != 0
    }

    #[inline]
    pub fn set_no_xattrs(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_NO_XATTRS;
        } else {
            self.flags &= !FLAG_NO_XATTRS;
        }
    }

    #[inline]
    pub fn has_posix_acl(&self) -> bool {
        (self.flags & FLAG_HAS_POSIX_ACL) != 0
    }

    #[inline]
    pub fn set_has_posix_acl(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_HAS_POSIX_ACL;
        } else {
            self.flags &= !FLAG_HAS_POSIX_ACL;
        }
    }

    #[inline]
    pub fn client_ctime(&self) -> bool {
        (self.flags & FLAG_CLIENT_CTIME) != 0
    }

    #[inline]
    pub fn set_client_ctime(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_CLIENT_CTIME;
        } else {
            self.flags &= !FLAG_CLIENT_CTIME;
        }
    }

    #[inline]
    pub fn locally_created(&self) -> bool {
        (self.flags & FLAG_LOCALLY_CREATED) != 0
    }

    #[inline]
    pub fn set_locally_created(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_LOCALLY_CREATED;
        } else {
            self.flags &= !FLAG_LOCALLY_CREATED;
        }
    }

    #[inline]
    pub fn touched_local(&self) -> bool {
        (self.flags & FLAG_TOUCHED_LOCAL) != 0
    }

    #[inline]
    pub fn set_touched_local(&mut self, v: bool) {
        if v {
            self.flags |= FLAG_TOUCHED_LOCAL;
        } else {
            self.flags &= !FLAG_TOUCHED_LOCAL;
        }
    }

    #[inline]
    pub fn has_unpinned_open(&self) -> bool {
        self.cold
            .as_deref()
            .is_some_and(|c| (c.open_readers + c.open_writers) > c.open_server_fhs)
    }

    #[inline]
    pub fn has_cold(&self) -> bool {
        self.cold.is_some()
    }

    #[inline]
    pub fn local_size(&self) -> Option<u64> {
        self.cold.as_deref().and_then(|c| c.local_size)
    }

    #[inline]
    pub fn local_mtime_ns(&self) -> Option<u64> {
        self.cold.as_deref().and_then(|c| c.local_mtime_ns)
    }

    #[inline]
    pub fn open_readers(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_readers)
    }

    #[inline]
    pub fn open_writers(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_writers)
    }

    #[inline]
    pub fn open_server_fhs(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_server_fhs)
    }

    #[inline]
    pub fn open_passthrough(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_passthrough)
    }

    #[inline]
    pub fn open_cached(&self) -> u32 {
        self.cold.as_deref().map_or(0, |c| c.open_cached)
    }

    #[inline]
    fn cold_mut(&mut self, index: &mut BTreeSet<u64>) -> &mut InodeCold {
        let ino = self.stat.ino;
        self.cold.get_or_insert_with(|| {
            index.insert(ino);
            Box::new(InodeCold::default())
        })
    }

    #[inline]
    fn maybe_drop_empty_cold(&mut self, index: &mut BTreeSet<u64>) {
        if self.cold.as_deref().is_some_and(InodeCold::is_empty) {
            self.cold = None;
            index.remove(&self.stat.ino);
        }
    }

    /// True if this inode's cached attributes are still within `ttl`.
    #[inline]
    pub fn is_fresh(&self, now: Instant) -> bool {
        self.is_fresh_at_us(instant_to_epoch_us(now))
    }

    #[inline]
    pub fn is_fresh_at_us(&self, now_us: u64) -> bool {
        self.ttl_ms != 0
            && now_us.saturating_sub(self.fetched_at_us) < (self.ttl_ms as u64).saturating_mul(1000)
    }

    #[inline]
    pub fn is_fresh_within_us(&self, now_us: u64, max_ttl: Duration) -> bool {
        if self.ttl_ms == 0 || max_ttl.is_zero() {
            return false;
        }
        let ttl_us = (self.ttl_ms as u64).saturating_mul(1000);
        let max_us = (max_ttl.as_micros().min(u64::MAX as u128)) as u64;
        let eff_us = ttl_us.min(max_us);
        eff_us != 0 && now_us.saturating_sub(self.fetched_at_us) < eff_us
    }

    /// Zero-allocation effective `CompactStat` overlaying local writeback size/mtime when present.
    #[inline]
    pub fn effective_compact_stat(&self) -> CompactStat {
        let mut s = self.stat;
        if let Some(c) = self.cold.as_deref() {
            if let Some(sz) = c.local_size {
                if sz > s.size {
                    s.size = sz;
                }
            }
            if let Some(mt) = c.local_mtime_ns {
                if mt > s.mtime_ns {
                    s.mtime_ns = mt;
                }
            }
        }
        s
    }

    /// Effective `FileStat` overlaying local writeback size/mtime when present.
    pub fn effective_stat(&self) -> FileStat {
        self.effective_compact_stat().to_file_stat()
    }

    /// Whether this inode is pinned by live kernel references or open file handles.
    #[inline]
    pub fn is_pinned(&self) -> bool {
        self.lookup_count > 0 || self.unlinked_open() || self.has_any_open_handles()
    }
}

/// Compact directory listing entry stored in `DirSnapshot` and `BufferedDirPage`
/// (zero `FileStat` duplication; attributes are resolved live from `MetaCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactDirEntry {
    pub cookie: u64,
    pub ino: u64,
    pub name: Box<str>,
    pub dtype: u8,
}

/// Materialized directory listing snapshot for `READDIR` / `READDIRPLUS`.
#[derive(Debug, Clone)]
pub struct DirSnapshot {
    pub entries: Arc<Vec<CompactDirEntry>>,
    pub fetched_at: Instant,
    pub ttl: Duration,
    /// Next strictly increasing synthetic cookie for incremental `SingleWriter` appends.
    pub next_cookie: u64,
}

impl DirSnapshot {
    #[inline]
    pub fn is_fresh(&self, now: Instant) -> bool {
        !self.ttl.is_zero() && now.saturating_duration_since(self.fetched_at) < self.ttl
    }
}

/// Lookup result from the directory shard cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirLookupResult {
    /// Fresh positive mapping to `child_ino`.
    Hit(u64),
    /// Fresh negative lookup (ENOENT).
    Negative,
    /// Cache miss (absent or expired).
    Miss,
}

/// Capacity & TTL limits for [`MetaCache`].
#[derive(Debug, Clone, Copy)]
pub struct MetaCacheConfig {
    pub max_inodes: usize,
    pub max_dir_entries: usize,
    pub max_negatives: usize,
    pub default_ttl: Duration,
    pub negative_ttl: Duration,
    pub xattr_ttl: Duration,
    pub symlink_ttl: Duration,
}

impl Default for MetaCacheConfig {
    fn default() -> Self {
        Self {
            max_inodes: 262_144,
            max_dir_entries: 524_288,
            max_negatives: 65_536,
            default_ttl: Duration::from_secs(1),
            negative_ttl: Duration::from_millis(500),
            xattr_ttl: Duration::from_secs(30),
            symlink_ttl: Duration::from_secs(60),
        }
    }
}

/// Candidate regular-file dentry eligible for proactive kernel `FUSE_NOTIFY_INVAL_ENTRY` reclaim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimDentry {
    pub parent_ino: u64,
    pub child_ino: u64,
    pub name: Box<str>,
    /// `true` iff `dir_shards` confirmed `(parent_ino, name) -> child_ino` at reclaim time
    /// (safe for `force_unhash = true`); `false` when spilled from `reclaim_ring` without an
    /// active `dir_shards` mapping (must emit safe `FUSE_NOTIFY_INVAL_ENTRY`, `force_unhash = false`).
    pub confirmed_in_dir: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReclaimVerdict {
    Reclaim,
    DropCandidate,
    Defer,
}

/// Summary returned by [`MetaCache::run_maintenance`].
#[derive(Debug, Clone, Default)]
pub struct MetaCacheMaintenanceReport {
    pub total_inodes: usize,
    pub pinned_inodes: usize,
    pub cold_inodes: usize,
    pub barrier_entries: usize,
    pub complete_dirs: usize,
    pub dir_entries: usize,
    pub compacted_cold: usize,
    pub evicted_inodes: Vec<u64>,
}

#[derive(Default)]
struct ActiveBarrierShard {
    entries: HashMap<u64, Weak<tokio::sync::RwLock<()>>>,
    inserts_since_prune: u32,
}

/// Metadata kept after the kernel drops its final reference. This index is
/// intentionally invisible to ordinary TTL, OPEN, xattr and negative paths.
/// Only lease_stat may use it, with the same live proof and permission checks
/// as it uses for active entries. It shares the existing inode shard budget.
#[derive(Default)]
struct ForgottenLru {
    by_ino: BTreeMap<u64, (u64, InodeMeta)>,
    by_age: BTreeMap<u64, u64>,
    sequence: u64,
    directories: usize,
    retained: u64,
    evicted: u64,
    repinned: u64,
}

impl ForgottenLru {
    fn take(&mut self, ino: u64) -> Option<InodeMeta> {
        let (seq, meta) = self.by_ino.remove(&ino)?;
        self.by_age.remove(&seq);
        self.directories -= usize::from(meta.stat.is_dir());
        Some(meta)
    }

    fn retain(&mut self, ino: u64, mut meta: InodeMeta) {
        debug_assert!(!meta.is_pinned() && meta.lookup_count == 0);
        debug_assert!(!self.by_ino.contains_key(&ino));
        // No copied xattr values or local overlays in the retained tier.
        // Losing an unconfirmed override must not make the inode eligible.
        if meta.cold.take().is_some() {
            meta.origin = AttrOrigin::LeaseDirty;
        }
        self.sequence += 1;
        self.directories += usize::from(meta.stat.is_dir());
        self.by_age.insert(self.sequence, ino);
        self.by_ino.insert(ino, (self.sequence, meta));
        self.retained = self.retained.saturating_add(1);
    }

    fn touch(&mut self, ino: u64) {
        if let Some((seq, _)) = self.by_ino.get_mut(&ino) {
            if *seq != self.sequence && self.sequence < u64::MAX {
                self.by_age.remove(seq);
                self.sequence += 1;
                *seq = self.sequence;
                self.by_age.insert(*seq, ino);
            }
        }
    }

    fn evict(&mut self, ino: u64) -> Option<bool> {
        let meta = self.take(ino)?;
        self.evicted = self.evicted.saturating_add(1);
        Some(meta.stat.is_dir())
    }

    fn pop_oldest(&mut self) -> Option<(u64, bool)> {
        let ino = *self.by_age.first_key_value()?.1;
        Some((ino, self.evict(ino)?))
    }

    fn clear(&mut self) {
        self.evicted = self.evicted.saturating_add(self.by_ino.len() as u64);
        self.by_ino.clear();
        self.by_age.clear();
        self.directories = 0;
        self.sequence = 0;
    }
}

#[derive(Default)]
struct InodeShard {
    inodes: HashMap<u64, InodeMeta>,
    forgotten: ForgottenLru,
    final_forgets: u64,
    list_pressure_admitted: u64,
    list_pressure_evictions: u64,
    list_pressure_skipped: u64,
    list_pressure_readbacks: u64,
    /// No secondary index for ordinary pinned metadata. Both sets are
    /// updated inside the same write lock as their owning inode.
    unpinned: BTreeSet<u64>,
    cold_inodes: BTreeSet<u64>,
    cold_cursor: u64,
    eviction_cursor: u64,
    evictions: u64,
    invalidations: u64,
    maintenance_inspected: u64,
    /// Dedicated bounded symlink target cache (`<= MAX_SYMLINK_CACHE_PER_SHARD` entries/shard,
    /// `<= 32,768` total across all 64 shards; values store `(target, cached_at_us)`).
    symlinks: HashMap<u64, (Box<str>, u64)>,
}

impl InodeShard {
    fn resident_count(&self) -> usize {
        self.inodes.len() + self.forgotten.by_ino.len()
    }

    /// A stale RPC or a READDIRPLUS reference commit does not refresh an
    /// earlier FORGET. Preserve the version floor and account for nlookup
    /// without enabling ordinary TTL, xattr shortcuts or lease hits.
    fn reference_forgotten(
        &mut self,
        ino: u64,
        delta: u64,
        pinned: &AtomicUsize,
    ) -> Option<InodeMeta> {
        let mut expired = if delta == 0 {
            self.forgotten.by_ino.get(&ino)?.1.clone()
        } else {
            self.forgotten.take(ino)?
        };
        expired.ttl_ms = 0;
        expired.set_no_xattrs(false);
        expired.set_no_security_xattrs(false);
        expired.set_locally_created(false);
        expired.set_local_dir_mutated(false);
        expired.lookup_count = delta;
        if delta != 0 {
            self.insert_inode(ino, expired.clone(), pinned);
        }
        Some(expired)
    }

    /// Every insertion, including a READDIRPLUS reinsert, first displaces
    /// the LRU tail or replaces the same retained inode. Never reject an
    /// incoming kernel reference when all active records are pinned.
    fn displace_forgotten(&mut self, ino: u64, cap: usize) -> Option<u64> {
        if self.forgotten.by_ino.is_empty() || self.inodes.contains_key(&ino) {
            return None;
        }
        if self.forgotten.take(ino).is_some() || self.resident_count() < cap {
            return None;
        }
        self.forgotten.pop_oldest().and_then(|(id, dir)| dir.then_some(id))
    }


    #[inline]
    fn record_pin_transition(
        &mut self,
        ino: u64,
        was_pinned: bool,
        now_pinned: bool,
        global_pinned: &AtomicUsize,
    ) {
        if was_pinned && !now_pinned {
            self.unpinned.insert(ino);
            global_pinned.fetch_sub(1, Ordering::Relaxed);
        } else if !was_pinned && now_pinned {
            self.unpinned.remove(&ino);
            global_pinned.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn insert_inode(&mut self, ino: u64, meta: InodeMeta, global_pinned: &AtomicUsize) {
        let pinned = meta.is_pinned();
        let cold = meta.has_cold();
        let old = self.inodes.insert(ino, meta);
        if cold {
            self.cold_inodes.insert(ino);
        } else if old.as_ref().is_some_and(InodeMeta::has_cold) {
            self.cold_inodes.remove(&ino);
        }
        if let Some(old) = old {
            self.record_pin_transition(ino, old.is_pinned(), pinned, global_pinned);
        } else if pinned {
            global_pinned.fetch_add(1, Ordering::Relaxed);
        } else {
            self.unpinned.insert(ino);
        }
    }

    #[inline]
    fn remove_inode(&mut self, ino: u64, global_pinned: &AtomicUsize) -> Option<InodeMeta> {
        let old = self.inodes.remove(&ino)?;
        if old.has_cold() {
            self.cold_inodes.remove(&ino);
        }
        if old.is_pinned() {
            global_pinned.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.unpinned.remove(&ino);
        }
        Some(old)
    }

    /// Find one replaceable slot without sorting or walking the pinned population.
    /// Keep the ordinary small-batch protection for non-speculative entries.
    fn list_pressure_victim(&mut self, now_us: u64, min_unpinned: usize) -> Option<u64> {
        const SAMPLE: usize = 64;
        let index = &self.unpinned;
        let mut oldest = None;
        for &ino in index.range((Excluded(self.eviction_cursor), Unbounded))
            .chain(index.iter()).take(index.len().min(SAMPLE))
        {
            self.eviction_cursor = ino;
            let Some(meta) = self.inodes.get(&ino) else { continue };
            if !meta.stat.is_reg() || meta.is_pinned() || meta.has_cold()
                || meta.origin == AttrOrigin::LeaseDirty || meta.touched_local()
                || meta.locally_created() || meta.client_ctime()
                || (index.len() < min_unpinned && meta.origin != AttrOrigin::ListPressure)
            {
                continue;
            }
            let key = (meta.is_fresh_at_us(now_us), meta.last_active_us(), ino);
            oldest = Some(oldest.map_or(key, |prev| std::cmp::min(prev, key)));
        }
        oldest.map(|(_, _, ino)| ino)
    }

    fn evict_unpinned(&mut self, ino: u64, global_pinned: &AtomicUsize) -> bool {
        if self.inodes.get(&ino).is_some_and(|meta| !meta.is_pinned()) {
            self.remove_inode(ino, global_pinned);
            self.evictions = self.evictions.saturating_add(1);
            return true;
        }
        // Fail closed if a future mutation ever leaves a stale candidate.
        self.unpinned.remove(&ino);
        false
    }

}

#[derive(Default)]
struct DirCacheShard {
    // Ordered keys let the reclaim cursor seek directly to the next name.
    // No capacity-sized rehash when a single large directory grows.
    children: BTreeMap<u64, BTreeMap<String, (u64, Instant, Duration)>>,
    negatives: HashMap<u64, HashMap<String, Instant>>,
    snapshots: HashMap<u64, DirSnapshot>,
    /// Directories whose complete child set is cached in `children` (bounded by expiration `Instant`).
    complete_dirs: BTreeMap<u64, Instant>,
    complete_cursor: u64,
    /// Existing positive names from a forgotten folder may be consulted
    /// only via lease_child. New authoritative entries have a later stamp.
    forgotten_before: BTreeMap<u64, Instant>,
    /// Last fresh name skipped by the bounded post-lease cleanup.
    forgotten_after: Option<(u64, Instant, String)>,
    /// Per-directory monotonic mutation generation used by `populate_complete_dir_atomic`
    /// to reject stale `ListCookie` results raced by concurrent local mutations.
    dir_mutation_gen: HashMap<u64, u64>,
    next_mutation_gen: u64,
    evict_epoch: u64,
    child_count: usize,
    // Positive-name slots only. Other per-shard limits stay independent.
    child_limit: usize,
    transferred_in: u64,
    evictions: u64,
    invalidations: u64,
    neg_count: usize,
    snapshot_entry_count: usize,
}

impl DirCacheShard {
    /// Stamp while holding the directory lock, including when an authoritative
    /// refill and a FORGET on the same folder fall on one clock tick.
    fn positive_stamp(&self, parent: u64) -> Instant {
        let now = Instant::now();
        match self.forgotten_before.get(&parent) {
            Some(&cutoff) if now <= cutoff => cutoff + Duration::from_nanos(1),
            _ => now,
        }
    }

    /// An ordinary inode refill can remove the retained parent before its
    /// names are drained. The cutoff map owns this work independently. Never
    /// drop a post-FORGET refill, even a replacement with the same name.
    fn drain_forgotten_names(&mut self, mut budget: usize) {
        while budget > 0 {
            let Some((&parent, &cutoff)) = self.forgotten_before.first_key_value() else {
                self.forgotten_after = None;
                break;
            };
            let mut after = self.forgotten_after.take()
                .filter(|(p, stamp, _)| (*p, *stamp) == (parent, cutoff))
                .map(|(_, _, name)| name);
            let Some(children) = self.children.get_mut(&parent) else {
                self.forgotten_before.remove(&parent);
                budget -= 1;
                continue;
            };
            let initial = children.len();
            let mut complete = false;
            while budget > 0 {
                budget -= 1;
                let next = match after.as_deref() {
                    Some(key) => children.range::<str, _>((Excluded(key), Unbounded)).next(),
                    None => children.first_key_value(),
                };
                let Some((name, (_, stamp, _))) = next else {
                    complete = true;
                    break;
                };
                if *stamp > cutoff {
                    after = Some(name.clone());
                } else if after.is_none() {
                    children.pop_first();
                } else {
                    let key = name.clone();
                    children.remove(&key);
                }
            }
            let removed = initial - children.len();
            if removed != 0 {
                self.child_count -= removed;
                self.invalidations = self.invalidations.saturating_add(removed as u64);
                self.complete_dirs.remove(&parent);
            }
            if children.is_empty() {
                self.children.remove(&parent);
                complete = true;
            }
            if complete {
                self.forgotten_before.remove(&parent);
            } else {
                self.forgotten_after = after.map(|key| (parent, cutoff, key));
            }
        }
    }

    #[inline]
    fn dir_gen(&self, parent_ino: u64) -> u64 {
        self.dir_mutation_gen
            .get(&parent_ino)
            .copied()
            .unwrap_or(self.evict_epoch)
    }

    #[inline]
    fn bump_dir_gen(&mut self, parent_ino: u64) -> u64 {
        if self.dir_mutation_gen.len() >= DIR_MUTATION_GEN_CAP_PER_SHARD
            && !self.dir_mutation_gen.contains_key(&parent_ino)
        {
            self.bump_all_dir_gens();
        }
        self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        if self.next_mutation_gen == self.evict_epoch {
            self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        }
        let g = self.next_mutation_gen;
        self.dir_mutation_gen.insert(parent_ino, g);
        g
    }

    #[inline]
    fn bump_all_dir_gens(&mut self) {
        self.next_mutation_gen = self.next_mutation_gen.wrapping_add(1);
        self.evict_epoch = self.next_mutation_gen;
        self.dir_mutation_gen.clear();
    }
}

#[derive(Default)]
struct ProbeCounts {
    attr_hits: AtomicU64,
    attr_misses: AtomicU64,
    name_hits: AtomicU64,
    negative_hits: AtomicU64,
    name_misses: AtomicU64,
}

/// Resident counts include expired entries until reclaimed. Hits require a
/// successful freshness check; two independent probes are two observations.
#[derive(Default)]
pub(super) struct CacheSnapshot {
    pub inodes: u64,
    pub pinned: u64,
    pub forgotten_resident: u64,
    pub forgotten_dirs: u64,
    pub final_forgets: u64,
    pub retained_total: u64,
    pub repinned_total: u64,
    pub forgotten_evictions: u64,
    pub list_pressure_admitted: u64,
    pub list_pressure_evictions: u64,
    pub list_pressure_skipped: u64,
    pub list_pressure_readbacks: u64,
    pub cold: u64,
    pub positive_names: u64,
    pub negative_names: u64,
    pub complete_dirs: u64,
    pub evicted_inodes: u64,
    pub evicted_names: u64,
    pub transferred_name_slots: u64,
    pub invalidated_inodes: u64,
    pub invalidated_names: u64,
    pub maintenance_inspected: u64,
    pub reclaim_inspected: u64,
    pub attr_hits: u64,
    pub attr_misses: u64,
    pub name_hits: u64,
    pub negative_hits: u64,
    pub name_misses: u64,
}

/// 64-shard metadata & directory cache with bounded memory and per-inode async barriers.
pub struct MetaCache {
    probes: [ProbeCounts; META_CACHE_SHARDS],
    cfg: MetaCacheConfig,
    inode_cap_per_shard: usize,
    dir_cap_per_shard: usize,
    share_name_slots: bool,
    donor_cursor: AtomicUsize,
    neg_cap_per_shard: usize,
    complete_dirs_cap_per_shard: usize,
    snapshot_cap_per_shard: usize,
    snapshot_entries_cap_per_shard: usize,
    reclaim_ring_cap_per_shard: usize,
    /// Exact global count of currently pinned inodes across all 64 `inode_shards`.
    pinned_inodes: AtomicUsize,
    /// Exact global count of inodes currently holding unpinned zero-RPC `try_open_sync`
    /// handles (`(open_readers + open_writers) > open_server_fhs`), enabling O(1) skip
    /// on `unlink`/`rename` dir-cache misses when zero unpinned handles exist.
    open_unpinned_inodes: AtomicUsize,
    /// Monotonic epoch bumped on every `FullResync` so pinned inodes beyond the kernel
    /// notification cap (4,096) are invalidated in O(1) on cache hit without retaining stale attrs.
    resync_epoch: AtomicU64,
    inode_shards: [RwLock<InodeShard>; META_CACHE_SHARDS],
    barrier_shards: [RwLock<ActiveBarrierShard>; META_CACHE_SHARDS],
    dir_shards: [RwLock<DirCacheShard>; META_CACHE_SHARDS],
    /// Bounded 64-sharded FIFO ring (sharded by `child_ino & 63`) holding regular-file
    /// `(parent_ino, child_ino, name)` candidates spilled from `DirCacheShard::children`
    /// eviction or zero-TTL lookups so single-huge-dir and `ttl=0` workloads can still
    /// proactively reclaim cold kernel dentries without unbounded memory growth.
    reclaim_ring: [Mutex<VecDeque<ReclaimDentry>>; META_CACHE_SHARDS],
    reclaim_scan_cursor: AtomicUsize,
    // Cumulative inspected entries are observable independently of seek keys.
    reclaim_pass2_entry_cursor: [AtomicUsize; META_CACHE_SHARDS],
    reclaim_after: [Mutex<Option<(u64, Box<str>)>>; META_CACHE_SHARDS],
    /// 64-sharded bounded table of recent local-inode mutation sequence numbers
    /// (`ino -> (local_mutation_seq, recorded_at)`), costing 0 bytes per cold inode.
    recent_local_mutations: [Mutex<HashMap<u64, (u64, Instant)>>; META_CACHE_SHARDS],
    /// 64-sharded refcount map of inodes with an actively executing local mutation/flush
    /// barrier (empty whenever no local flush/truncate/setattr is mid-flight).
    inflight_local_mutations: [Mutex<HashMap<u64, u32>>; META_CACHE_SHARDS],
    /// Global count of active inflight local inode mutations for zero-lock fast-path skips.
    inflight_local_mutations_count: AtomicUsize,
    /// Bounded deduplicated FIFO of lazy-relatime touched inodes awaiting coherence heartbeat
    /// piggyback (deduplicated O(1) via `FLAG_TOUCHED_LOCAL` bit 7 on `InodeMeta`).
    touched_inos_queue: Mutex<VecDeque<u64>>,
}

impl MetaCache {
    pub fn new(cfg: MetaCacheConfig) -> Self {
        Self::with_name_sharing(cfg, false)
    }

    pub(super) fn with_name_sharing(cfg: MetaCacheConfig, share: bool) -> Self {
        let _ = MONOTONIC_EPOCH.get_or_init(Instant::now);
        let inode_cap_per_shard = cfg.max_inodes.div_ceil(META_CACHE_SHARDS).max(16);
        let dir_cap_per_shard = cfg.max_dir_entries.div_ceil(META_CACHE_SHARDS).max(32);
        let share_name_slots = share && cfg.max_dir_entries >= 32 * META_CACHE_SHARDS;
        let neg_cap_per_shard = cfg.max_negatives.div_ceil(META_CACHE_SHARDS).max(16);
        let complete_dirs_cap_per_shard = (cfg.max_inodes / 4)
            .div_ceil(META_CACHE_SHARDS)
            .min(dir_cap_per_shard)
            .max(16);
        let snapshot_cap_per_shard = (dir_cap_per_shard / 64).clamp(4, 64);
        let snapshot_entries_cap_per_shard = dir_cap_per_shard.max(1024);
        let reclaim_ring_cap_per_shard = cfg.max_inodes.div_ceil(META_CACHE_SHARDS).clamp(64, 4096);
        Self {
            cfg,
            probes: std::array::from_fn(|_| ProbeCounts::default()),
            inode_cap_per_shard,
            dir_cap_per_shard,
            share_name_slots,
            donor_cursor: AtomicUsize::new(0),
            neg_cap_per_shard,
            complete_dirs_cap_per_shard,
            snapshot_cap_per_shard,
            snapshot_entries_cap_per_shard,
            reclaim_ring_cap_per_shard,
            pinned_inodes: AtomicUsize::new(0),
            open_unpinned_inodes: AtomicUsize::new(0),
            resync_epoch: AtomicU64::new(1),
            inode_shards: std::array::from_fn(|_| RwLock::new(InodeShard::default())),
            barrier_shards: std::array::from_fn(|_| RwLock::new(ActiveBarrierShard::default())),
            dir_shards: std::array::from_fn(|index| {
                let child_limit = if share_name_slots {
                    cfg.max_dir_entries / META_CACHE_SHARDS
                        + usize::from(index < cfg.max_dir_entries % META_CACHE_SHARDS)
                } else {
                    dir_cap_per_shard
                };
                RwLock::new(DirCacheShard { child_limit, ..Default::default() })
            }),
            reclaim_ring: std::array::from_fn(|_| Mutex::new(VecDeque::new())),
            reclaim_scan_cursor: AtomicUsize::new(0),
            reclaim_pass2_entry_cursor: std::array::from_fn(|_| AtomicUsize::new(0)),
            reclaim_after: std::array::from_fn(|_| Mutex::new(None)),
            recent_local_mutations: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            inflight_local_mutations: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            inflight_local_mutations_count: AtomicUsize::new(0),
            touched_inos_queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Record a lazy-relatime touch on `ino` when `now_ns - atime_ns >= 3600s` (bit 7
    /// `FLAG_TOUCHED_LOCAL` acts as an O(1) dedup guard so each inode enters the heartbeat
    /// piggyback queue at most once until drained).
    pub fn mark_inode_touched_if_relatime(&self, ino: u64, now_ns: u64) -> bool {
        if ino == 0 {
            return false;
        }
        let shard_idx = Self::shard_idx(ino);
        // Fast read-only check: skip write lock if already touched or atime is recent (< 3600s).
        {
            let shard = self.inode_shards[shard_idx]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let Some(meta) = shard.inodes.get(&ino) else {
                return false;
            };
            if meta.touched_local()
                || now_ns.saturating_sub(meta.stat.atime_ns) < LAZY_RELATIME_INTERVAL_NS
            {
                return false;
            }
        }
        {
            let mut shard = self.inode_shards[shard_idx]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let Some(meta) = shard.inodes.get_mut(&ino) else {
                return false;
            };
            if meta.touched_local()
                || now_ns.saturating_sub(meta.stat.atime_ns) < LAZY_RELATIME_INTERVAL_NS
            {
                return false;
            }
            // Drain releases the queue lock before taking any inode shard.
            // Never leave a dedup bit set for an inode the heartbeat cannot
            // drain. A later access retries once capacity becomes available.
            let mut q = self
                .touched_inos_queue
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if q.len() >= MAX_QUEUED_TOUCHED_INOS {
                return false;
            }
            q.push_back(ino);
            meta.set_touched_local(true);
            meta.stat.atime_ns = now_ns;
        }
        true
    }

    /// Drain up to `max.min(MAX_TOUCHED_INOS_PER_HEARTBEAT)` deduplicated lazy-relatime touched
    /// inodes for coherence heartbeat piggyback, clearing `FLAG_TOUCHED_LOCAL` on each drained inode.
    pub fn drain_touched_inos(&self, max: usize) -> Vec<u64> {
        let cap = max.min(MAX_TOUCHED_INOS_PER_HEARTBEAT);
        if cap == 0 {
            return Vec::new();
        }
        let drained: Vec<u64> = {
            let mut q = self
                .touched_inos_queue
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let take = q.len().min(cap);
            if take == 0 {
                return Vec::new();
            }
            q.drain(..take).collect()
        };
        for &ino in &drained {
            let shard_idx = Self::shard_idx(ino);
            let mut shard = self.inode_shards[shard_idx]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get_mut(&ino) {
                meta.set_touched_local(false);
            } else if let Some((_, meta)) = shard.forgotten.by_ino.get_mut(&ino) {
                // A final FORGET can transfer this inode after enqueue but
                // before the heartbeat. Clear the flag without repinning.
                meta.set_touched_local(false);
            }
        }
        drained
    }

    /// Bounded inline eviction of unpinned, closed cached `InodeMeta` entries across shards
    /// when `pinned_inodes` hits `hard_max_pinned_inodes` (used before inserting a new entry).
    pub fn reclaim_inline_unpinned_for_hard_cap(&self, max_evict: usize) -> usize {
        if max_evict == 0 {
            return 0;
        }
        let start =
            self.reclaim_scan_cursor.fetch_add(1, Ordering::Relaxed) & (META_CACHE_SHARDS - 1);
        let mut evicted = 0usize;
        for offset in 0..META_CACHE_SHARDS {
            if evicted >= max_evict {
                break;
            }
            let shard_idx = (start + offset) & (META_CACHE_SHARDS - 1);
            let mut shard = self.inode_shards[shard_idx]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let mut directories = Vec::new();
            while evicted < max_evict {
                let Some((ino, dir)) = shard.forgotten.pop_oldest() else { break };
                if dir {
                    directories.push(ino);
                }
                evicted += 1;
            }
            let want = max_evict - evicted;
            let victims: Vec<u64> = shard.unpinned.iter().copied().take(want).collect();
            for ino in victims {
                if shard.evict_unpinned(ino, &self.pinned_inodes) {
                    evicted += 1;
                }
            }
            drop(shard);
            for parent in directories {
                self.invalidate_dir(parent);
            }
        }
        evicted
    }

    /// A failed lease immediately makes all retained metadata ineligible.
    /// Drain its storage outside the heartbeat/recall critical path.
    pub(super) fn drain_forgotten_pass(&self) {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            for _ in 0..INODE_SWEEP_BATCH {
                if shard.forgotten.pop_oldest().is_none() {
                    break;
                }
            }
        }
        for lock in &self.dir_shards {
            lock.write().unwrap_or_else(|p| p.into_inner())
                .drain_forgotten_names(DIRECTORY_SWEEP_BATCH);
        }
    }

    // The existing hot-map minimum and ceiling rounding must not grant
    // extra retention slots for small or non-divisible advertised budgets.
    pub(super) fn retention_cap(&self, ino: u64) -> usize {
        self.cfg.max_inodes / META_CACHE_SHARDS
            // Inodes are allocated from one, not zero. The remainder
            // belongs to shards 1 through max_inodes % META_CACHE_SHARDS.
            + usize::from(Self::shard_idx(ino.wrapping_sub(1)) < self.cfg.max_inodes % META_CACHE_SHARDS)
    }

    /// RSS Hard pressure (>= 92%): drop all clean directory caches, negative dentries,
    /// symlink caches, and unpinned (`lookup_count == 0`, closed) inode entries immediately.
    pub fn drop_all_clean_caches(&self) {
        self.clear_all_dirs();
        self.clear_all_negatives();
        for shard_lock in &self.inode_shards {
            let mut shard = shard_lock.write().unwrap_or_else(|p| p.into_inner());
            shard.forgotten.clear();
            shard.symlinks.clear();
            shard.symlinks.shrink_to(0);
            while let Some(&ino) = shard.unpinned.first() {
                shard.evict_unpinned(ino, &self.pinned_inodes);
            }
            if shard.inodes.capacity() > 256 && shard.inodes.len() * 4 < shard.inodes.capacity() {
                let target = shard.inodes.len().max(64);
                shard.inodes.shrink_to(target);
            }
        }
    }

    /// Exact O(1) lock-free count of currently pinned inodes across all 64 shards.
    #[inline]
    pub fn pinned_inode_count(&self) -> usize {
        self.pinned_inodes.load(Ordering::Relaxed)
    }

    /// Exact O(1) lock-free count of inodes currently holding unpinned zero-RPC open handles.
    #[inline]
    pub fn open_unpinned_count(&self) -> usize {
        self.open_unpinned_inodes.load(Ordering::SeqCst)
    }

    #[inline]
    fn record_unpinned_open_transition(&self, was_unpinned: bool, now_unpinned: bool) {
        if !was_unpinned && now_unpinned {
            self.open_unpinned_inodes.fetch_add(1, Ordering::SeqCst);
        } else if was_unpinned && !now_unpinned {
            self.open_unpinned_inodes.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Current `FullResync` invalidation epoch (starts at `1`).
    #[inline]
    pub fn resync_epoch(&self) -> u64 {
        self.resync_epoch.load(Ordering::Acquire)
    }

    /// Bump the `FullResync` epoch so any cached inode stamped at an older epoch is treated
    /// as stale immediately on cache hit.
    #[inline]
    pub fn bump_resync_epoch(&self) -> u64 {
        self.resync_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn config(&self) -> MetaCacheConfig {
        self.cfg
    }

    pub fn dir_cap_per_shard(&self) -> usize {
        self.dir_cap_per_shard
    }

    /// The shard is selected by parent, so one 4,096-entry directory can
    /// exceed its shard's share while most slots are idle. Preserve exact
    /// (parent, name, ino) evidence until reclaim can check it. Transfer only
    /// unused capacity, never entries or references. Never wait for another
    /// shard under the destination lock. Contention falls back to eviction.
    fn allow_child_insert(&self, parent: u64, name: &str, shard: &mut DirCacheShard) -> bool {
        if shard.child_count < shard.child_limit {
            return true;
        }
        if !self.share_name_slots {
            return false;
        }
        if shard.children.get(&parent).is_some_and(|dir| dir.contains_key(name)) {
            return true;
        }
        self.borrow_name_slots(parent, shard, shard.child_limit.saturating_add(1))
    }

    /// One bounded pass, even for an atomic listing that needs several grants.
    /// Partial grants remain available for the next insert on this shard.
    fn borrow_name_slots(&self, parent: u64, shard: &mut DirCacheShard, required: usize) -> bool {
        let ceiling = self.dir_cap_per_shard.saturating_mul(8);
        if !self.share_name_slots || required > ceiling {
            return false;
        }
        let current = Self::shard_idx(parent);
        let start = self.donor_cursor.fetch_add(1, Ordering::Relaxed);
        for step in 0..META_CACHE_SHARDS {
            let index = start.wrapping_add(step) % META_CACHE_SHARDS;
            if index == current {
                continue;
            }
            let Ok(mut donor) = self.dir_shards[index].try_write() else {
                continue;
            };
            let unused = donor.child_limit.saturating_sub(donor.child_count.max(32));
            let grant = unused.min((required - shard.child_limit).max(512))
                .min(ceiling - shard.child_limit);
            if grant != 0 {
                donor.child_limit -= grant;
                shard.child_limit += grant;
                shard.transferred_in = shard.transferred_in.saturating_add(grant as u64);
                if shard.child_limit >= required {
                    return true;
                }
            }
        }
        false
    }

    pub fn complete_dirs_cap_per_shard(&self) -> usize {
        self.complete_dirs_cap_per_shard
    }

    /// Amortized minimum unpinned-entry count before hot-path inode insertion triggers
    /// `evict_inode_shard` (`1` for tiny 16-cap test shards; `64` for default 4096-cap shards).
    #[inline]
    pub fn hot_path_evict_min_unpinned(&self) -> usize {
        (self.inode_cap_per_shard / 16).clamp(1, 64)
    }

    #[cfg(test)]
    pub fn inode_cap_per_shard(&self) -> usize {
        self.inode_cap_per_shard
    }

    #[inline]
    fn shard_idx(ino: u64) -> usize {
        (ino as usize) & (META_CACHE_SHARDS - 1)
    }

    /// Read-only probe for an actively held per-inode async ordering barrier.
    /// Acquires only a barrier shard `read()` lock and returns `None` when no live operation
    /// currently holds a barrier for `ino`, allocating zero `InodeCold` or `RwLock` memory.
    pub fn try_get_inode_barrier(&self, ino: u64) -> Option<Arc<tokio::sync::RwLock<()>>> {
        let shard = self.barrier_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.entries.get(&ino).and_then(Weak::upgrade)
    }

    /// Obtain the per-inode async ordering barrier without holding any sync lock across `.await`
    /// and without allocating `InodeCold` on cached inodes.
    ///
    /// Backed by a 64-sharded `Weak<tokio::sync::RwLock<()>>` table so the `RwLock` is freed
    /// immediately once the active operation drops its `Arc`, with amortized dead-`Weak` pruning
    /// keeping table memory bounded to currently in-flight operations even across 10M+ files.
    pub fn inode_barrier(&self, ino: u64) -> Arc<tokio::sync::RwLock<()>> {
        let idx = Self::shard_idx(ino);
        {
            let shard = self.barrier_shards[idx]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(arc) = shard.entries.get(&ino).and_then(Weak::upgrade) {
                return arc;
            }
        }
        let mut shard = self.barrier_shards[idx]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(arc) = shard.entries.get(&ino).and_then(Weak::upgrade) {
            return arc;
        }
        shard.inserts_since_prune = shard.inserts_since_prune.saturating_add(1);
        let prune_threshold = shard
            .entries
            .len()
            .clamp(BARRIER_PRUNE_MIN_OPS as usize, BARRIER_PRUNE_MAX_OPS as usize)
            as u32;
        if shard.inserts_since_prune >= prune_threshold {
            shard.inserts_since_prune = 0;
            shard.entries.retain(|_, w| w.strong_count() > 0);
            if shard.entries.capacity() > BARRIER_SHRINK_MIN_CAP * 4
                && shard.entries.len() * 4 < shard.entries.capacity()
            {
                let target = shard.entries.len().max(BARRIER_SHRINK_MIN_CAP);
                shard.entries.shrink_to(target);
            }
        }
        let arc = Arc::new(tokio::sync::RwLock::new(()));
        shard.entries.insert(ino, Arc::downgrade(&arc));
        arc
    }

    /// Prune all dead `Weak` barrier entries (`strong_count == 0`) across all 64 shards
    /// and shrink oversized sparse maps.
    pub fn prune_idle_barriers(&self) {
        for lock in &self.barrier_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.entries.retain(|_, w| w.strong_count() > 0);
            shard.inserts_since_prune = 0;
            if shard.entries.capacity() > BARRIER_SHRINK_MIN_CAP * 2
                && shard.entries.len() * 4 < shard.entries.capacity()
            {
                let target = shard.entries.len().max(BARRIER_SHRINK_MIN_CAP);
                shard.entries.shrink_to(target);
            }
        }
    }

    /// True if `ino` currently exists in `inode_shards` (O(1) shard read).
    pub fn has_inode(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.contains_key(&ino) || shard.forgotten.by_ino.contains_key(&ino)
    }

    /// True if `ino` is cached in `inode_shards` and currently pinned (`lookup_count > 0`,
    /// open handles, or `unlinked_open`).
    pub fn is_pinned_inode(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(InodeMeta::is_pinned)
    }

    /// Collect up to `limit` cached inode numbers across all 64 shards matching `predicate`.
    pub fn collect_inodes_up_to<F>(&self, limit: usize, mut predicate: F) -> Vec<u64>
    where
        F: FnMut(u64) -> bool,
    {
        let mut out = Vec::new();
        for lock in &self.inode_shards {
            if out.len() >= limit {
                break;
            }
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            for &ino in shard.inodes.keys() {
                if out.len() >= limit {
                    break;
                }
                if predicate(ino) {
                    out.push(ino);
                }
            }
        }
        out
    }

    /// Invalidate all clean cached inodes (and clean symlink targets) across all 64 shards
    /// without disturbing open handles, barriers, or dirty writeback state.
    pub fn invalidate_clean_inodes<F>(&self, mut is_clean: F)
    where
        F: FnMut(u64) -> bool,
    {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.forgotten.clear();
            let InodeShard { inodes, cold_inodes, invalidations, .. } = &mut *shard;
            for (&ino, meta) in inodes.iter_mut() {
                if is_clean(ino) {
                    *invalidations = invalidations.saturating_add(1);
                    meta.ttl_ms = 0;
                    meta.set_local_dir_mutated(false);
                    meta.set_no_security_xattrs(false);
                    meta.set_no_xattrs(false);
                    meta.set_locally_created(false);
                    if let Some(c) = meta.cold.as_deref_mut() {
                        c.xattrs.clear();
                        c.local_size = None;
                        c.local_mtime_ns = None;
                    }
                    meta.maybe_drop_empty_cold(cold_inodes);
                }
            }
            shard.symlinks.retain(|&ino, _| !is_clean(ino));
        }
    }

    pub(super) fn revoke_lease_attr(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write().unwrap_or_else(|p| p.into_inner());
        if let Some((_, meta)) = shard.forgotten.by_ino.get_mut(&ino) {
            meta.origin = AttrOrigin::LeaseDirty;
        }
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.origin = AttrOrigin::LeaseDirty;
        }
    }

    /// Positive names only: an evicted, invalidated or zero-TTL mapping
    /// cannot be reconstructed from the inode index or a directory snapshot.
    pub(super) fn lease_child(&self, parent: u64, name: &str) -> Option<u64> {
        let shard = self.dir_shards[Self::shard_idx(parent)]
            .read().unwrap_or_else(|p| p.into_inner());
        let &(ino, _, ttl) = shard.children.get(&parent)?.get(name)?;
        (!ttl.is_zero()).then_some(ino)
    }

    /// Only authoritative clean entries from the original coherence generation.
    /// Validate under the same shard lock as the lookup-count commit. No
    /// timestamp or TTL is renewed here. The predicate must not take locks.
    pub(super) fn lease_stat(
        &self,
        ino: u64,
        epoch: u64,
        lookup: bool,
        permit: impl Fn(&CompactStat) -> bool,
    ) -> Option<CompactStat> {
        let eligible = |m: &InodeMeta| {
            m.ttl_ms != 0 && m.resync_epoch == epoch && m.origin != AttrOrigin::LeaseDirty
                && (m.server_generation > 0 || m.locally_created())
                && m.no_xattrs() && !m.has_posix_acl() && !m.unlinked_open()
                && m.open_writers() == 0 && m.local_size().is_none() && m.local_mtime_ns().is_none()
                && self.resync_epoch() == epoch && permit(&m.stat)
        };
        let lock = &self.inode_shards[Self::shard_idx(ino)];
        if !lookup {
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get(&ino) {
                return eligible(meta).then_some(meta.stat);
            }
            if !shard.forgotten.by_ino.contains_key(&ino) {
                return None;
            }
        }
        let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
        if let Some((_, cached)) = shard.forgotten.by_ino.get(&ino) {
            if !eligible(cached) {
                return None;
            }
            let stat = cached.stat;
            if lookup {
                let mut meta = shard.forgotten.take(ino)?;
                meta.lookup_count = 1;
                meta.touch_activity(monotonic_now_us());
                if meta.take_list_pressure() {
                    shard.list_pressure_readbacks += 1;
                }
                shard.forgotten.repinned = shard.forgotten.repinned.saturating_add(1);
                shard.insert_inode(ino, meta, &self.pinned_inodes);
            } else {
                shard.forgotten.touch(ino);
            }
            return Some(stat);
        }
        if !lookup {
            return None;
        }
        let meta = shard.inodes.get_mut(&ino)?;
        if !eligible(meta) {
            return None;
        }
        let was_pinned = meta.is_pinned();
        meta.lookup_count = meta.lookup_count.checked_add(1)?;
        meta.touch_activity(monotonic_now_us());
        let stat = meta.stat;
        if meta.take_list_pressure() {
            shard.list_pressure_readbacks += 1;
        }
        shard.record_pin_transition(ino, was_pinned, true, &self.pinned_inodes);
        Some(stat)
    }

    /// Return fresh cached `InodeMeta` (or `None` if missing, expired, or pre-resync).
    pub fn get_fresh_inode(&self, ino: u64) -> Option<InodeMeta> {
        self.count_attr_probe(ino, || {
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let shard = self.inode_shards[Self::shard_idx(ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let meta = shard.inodes.get(&ino)?;
            if meta.resync_epoch == cur_epoch && meta.is_fresh_at_us(now_us) {
                Some(meta.clone())
            } else {
                None
            }
        })
    }

    /// Return fresh cached `InodeMeta` only if within both `meta.ttl` and `max_ttl`
    /// and stamped at the current `resync_epoch`.
    pub fn get_fresh_inode_within(&self, ino: u64, max_ttl: Duration) -> Option<InodeMeta> {
        self.count_attr_probe(ino, || {
            if max_ttl.is_zero() {
                return None;
            }
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let shard = self.inode_shards[Self::shard_idx(ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let meta = shard.inodes.get(&ino)?;
            if meta.resync_epoch == cur_epoch && meta.is_fresh_within_us(now_us, max_ttl) {
                Some(meta.clone())
            } else {
                None
            }
        })
    }

    /// Zero-allocation hot path for `getattr` / `statx`: returns effective `CompactStat`
    /// only if fresh within both `meta.ttl` and `max_ttl` and at the current `resync_epoch`.
    pub fn get_fresh_effective_stat_within(
        &self,
        ino: u64,
        max_ttl: Duration,
    ) -> Option<CompactStat> {
        self.count_attr_probe(ino, || {
            if max_ttl.is_zero() {
                return None;
            }
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let shard = self.inode_shards[Self::shard_idx(ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let meta = shard.inodes.get(&ino)?;
            if meta.resync_epoch == cur_epoch && meta.is_fresh_within_us(now_us, max_ttl) {
                Some(meta.effective_compact_stat())
            } else {
                None
            }
        })
    }

    /// Zero-allocation hot path for `try_access_sync`: returns `(effective_stat, has_posix_acl)`.
    pub fn get_fresh_effective_stat_and_acl(&self, ino: u64) -> Option<(CompactStat, bool)> {
        self.count_attr_probe(ino, || {
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let shard = self.inode_shards[Self::shard_idx(ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let meta = shard.inodes.get(&ino)?;
            if meta.resync_epoch == cur_epoch && meta.is_fresh_at_us(now_us) {
                Some((meta.effective_compact_stat(), meta.has_posix_acl()))
            } else {
                None
            }
        })
    }

    /// Zero-allocation single-lock hot path for `lookup` / `try_lookup_sync`: verifies freshness
    /// within `max_ttl`, increments `lookup_count` by `delta`, and returns effective `CompactStat`.
    pub fn get_fresh_effective_stat_and_inc_lookup_within(
        &self,
        ino: u64,
        max_ttl: Duration,
        delta: u64,
    ) -> Option<CompactStat> {
        self.count_attr_probe(ino, || {
            if max_ttl.is_zero() {
                return None;
            }
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let mut shard = self.inode_shards[Self::shard_idx(ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let transition = {
                let meta = shard.inodes.get_mut(&ino)?;
                if meta.resync_epoch != cur_epoch || !meta.is_fresh_within_us(now_us, max_ttl) {
                    return None;
                }
                let was_pinned = meta.is_pinned();
                if delta > 0 {
                    meta.lookup_count = meta.lookup_count.saturating_add(delta);
                    meta.touch_activity(now_us);
                }
                let readback = delta > 0 && meta.take_list_pressure();
                (was_pinned, meta.is_pinned(), meta.effective_compact_stat(), readback)
            };
            // Count the first demand LOOKUP only. READDIRPLUS commits use a separate path.
            if transition.3 {
                shard.list_pressure_readbacks += 1;
            }
            shard.record_pin_transition(ino, transition.0, transition.1, &self.pinned_inodes);
            Some(transition.2)
        })
    }

    /// Read-only zero-allocation lookup for `try_readdirplus_sync`: returns
    /// `(raw_stat, effective_stat, generation, ttl_ms)` when fresh within `max_ttl`.
    pub fn get_fresh_stat_for_readdirplus(
        &self,
        ino: u64,
        max_ttl: Duration,
    ) -> Option<(CompactStat, CompactStat, u64, u32)> {
        self.count_attr_probe(ino, || {
            if max_ttl.is_zero() {
                return None;
            }
            let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
            let now_us = monotonic_now_us();
            let shard = self.inode_shards[Self::shard_idx(ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            let meta = shard.inodes.get(&ino)?;
            if meta.resync_epoch == cur_epoch && meta.is_fresh_within_us(now_us, max_ttl) {
                Some((
                    meta.stat,
                    meta.effective_compact_stat(),
                    meta.generation,
                    meta.ttl_ms,
                ))
            } else {
                None
            }
        })
    }

    /// Single-lock lookup + `inc_lookup(delta)` ignoring TTL expiration (used by async
    /// `do_readdir(plus = true)` immediately after a fresh `ListCookie` RPC, including TTL=0).
    /// Returns `(effective_stat, cached_ttl_ms)`.
    pub fn get_inode_any_stat_and_inc_lookup(
        &self,
        ino: u64,
        delta: u64,
    ) -> Option<(CompactStat, u32)> {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = {
            let meta = shard.inodes.get_mut(&ino)?;
            let was_pinned = meta.is_pinned();
            if delta > 0 {
                meta.lookup_count = meta.lookup_count.saturating_add(delta);
                meta.touch_activity(now_us);
            }
            (
                was_pinned,
                meta.is_pinned(),
                meta.effective_compact_stat(),
                meta.ttl_ms,
            )
        };
        shard.record_pin_transition(ino, transition.0, transition.1, &self.pinned_inodes);
        Some((transition.2, transition.3))
    }

    /// Bump `lookup_count` by `delta` for `ino`, re-inserting `stat` if an unpinned entry was
    /// evicted concurrently before `nlookup` was committed.
    pub fn inc_lookup_or_reinsert(
        &self,
        stat: CompactStat,
        generation: u64,
        ttl_ms: u32,
        delta: u64,
    ) {
        self.inc_lookup_or_reinsert_at_epoch(stat, generation, ttl_ms, delta, None);
    }

    /// Epoch-aware variant of [`Self::inc_lookup_or_reinsert`] (`R2-P2-5`): if `FullResync`
    /// bumped `resync_epoch` after `rpc_start_epoch`, re-inserts with `ttl_ms = 0` and
    /// `resync_epoch = rpc_start_epoch` so stale pre-resync stats from `do_readdir(plus=true)`
    /// can never poison the post-resync cache!
    pub fn inc_lookup_or_reinsert_at_epoch(
        &self,
        stat: CompactStat,
        generation: u64,
        ttl_ms: u32,
        delta: u64,
        rpc_start_epoch: Option<u64>,
    ) {
        let ino = stat.ino;
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.lookup_count = meta.lookup_count.saturating_add(delta);
            meta.touch_activity(now_us);
            let now_pinned = meta.is_pinned();
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            return;
        }
        if shard.reference_forgotten(ino, delta, &self.pinned_inodes).is_some() {
            return;
        }
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let (stamp_epoch, eff_ttl_ms) = match rpc_start_epoch {
            Some(ep) if ep < cur_epoch => (ep, 0u32),
            _ => (cur_epoch, ttl_ms),
        };
        let mut meta = InodeMeta::from_compact(
            stat,
            generation,
            Duration::from_millis(eff_ttl_ms as u64),
        );
        meta.resync_epoch = stamp_epoch;
        meta.fetched_at_us = now_us;
        meta.last_active_delta_ds = 0;
        meta.ttl_ms = eff_ttl_ms;
        meta.lookup_count = delta;
        let displaced_dir = shard.displace_forgotten(ino, self.retention_cap(ino));
        shard.insert_inode(ino, meta, &self.pinned_inodes);
        drop(shard);
        if let Some(parent) = displaced_dir {
            self.invalidate_dir(parent);
        }
    }

    /// Return cached local invalidation `generation` for `ino` (used to guard in-flight xattr
    /// RPCs against concurrent invalidations or updates, `R2-P1-6`).
    pub fn get_inode_generation(&self, ino: u64) -> Option<u64> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).map(|m| m.generation)
    }

    /// Return cached `InodeMeta` regardless of TTL expiration (useful for local state/generation).
    pub fn get_inode_any(&self, ino: u64) -> Option<InodeMeta> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).cloned()
    }

    /// Return cached `stat.mode` for `ino` without cloning `InodeMeta` (zero-allocation hot path
    /// for `FUSE_HANDLE_KILLPRIV_V2` SUID/SGID checks on `FUSE_WRITE` / `FUSE_SETATTR`).
    pub fn get_inode_mode(&self, ino: u64) -> Option<u32> {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).map(|m| m.stat.mode)
    }

    /// Insert or refresh an inode's server attributes, preserving open handle counts,
    /// lookup counts, barrier lock, and generation-matched xattrs.
    pub fn upsert_inode(&self, stat: FileStat, generation: u64, ttl: Duration) -> InodeMeta {
        self.upsert_inode_and_inc_lookup(stat, generation, ttl, 0)
    }

    /// Atomically insert/refresh an inode AND bump `lookup_count` by `lookup_delta` under
    /// the same shard lock (prevents `--metadata-ttl-ms 0` eviction/forget races from losing
    /// `nlookup` between `upsert_inode` and `inc_lookup`).
    pub fn upsert_inode_and_inc_lookup(
        &self,
        stat: FileStat,
        generation: u64,
        ttl: Duration,
        lookup_delta: u64,
    ) -> InodeMeta {
        self.upsert_inode_and_inc_lookup_returning_evicted(stat, generation, ttl, lookup_delta)
            .0
    }

    /// Variant of [`Self::upsert_inode_and_inc_lookup`] that also returns any unpinned inodes
    /// evicted from the target shard so callers can prune auxiliary tracking maps in lockstep.
    pub fn upsert_inode_and_inc_lookup_returning_evicted(
        &self,
        stat: FileStat,
        generation: u64,
        ttl: Duration,
        lookup_delta: u64,
    ) -> (InodeMeta, Vec<u64>) {
        self.upsert_inode_with_server_gen_returning_evicted(
            stat,
            generation,
            0,
            ttl,
            lookup_delta,
            None,
        )
    }

    /// Full variant of [`Self::upsert_inode_and_inc_lookup_returning_evicted`] recording the
    /// server-authoritative monotonic `server_generation` (`pb::Stat.generation`), enforcing
    /// regression protection atomically inside `inode_shards.write()` when `reject_regression`
    /// is true (`R2-P2-1`), and stamping `resync_epoch`.
    pub fn upsert_inode_with_server_gen_returning_evicted(
        &self,
        stat: FileStat,
        generation: u64,
        server_generation: u64,
        ttl: Duration,
        lookup_delta: u64,
        epoch_override: Option<u64>,
    ) -> (InodeMeta, Vec<u64>) {
        self.upsert_inode_with_server_gen_guarded(
            stat,
            generation,
            server_generation,
            ttl,
            lookup_delta,
            epoch_override,
            false,
        )
    }

    pub fn upsert_inode_with_server_gen_guarded(
        &self,
        stat: FileStat,
        generation: u64,
        server_generation: u64,
        ttl: Duration,
        lookup_delta: u64,
        epoch_override: Option<u64>,
        reject_regression: bool,
    ) -> (InodeMeta, Vec<u64>) {
        self.upsert_inode_with_pressure_guard(
            stat, generation, server_generation, ttl, lookup_delta, epoch_override,
            reject_regression, None,
        )
    }

    /// Only ListCookie may opt into single-slot replacement. The caller's
    /// predicate runs under the shard write lock and must not take locks.
    pub(super) fn upsert_inode_with_pressure_guard(
        &self,
        stat: FileStat,
        generation: u64,
        server_generation: u64,
        ttl: Duration,
        lookup_delta: u64,
        epoch_override: Option<u64>,
        reject_regression: bool,
        list_pressure: Option<&dyn Fn() -> bool>,
    ) -> (InodeMeta, Vec<u64>) {
        let compact = CompactStat::from_file_stat(&stat);
        let ino = compact.ino;
        let now_us = monotonic_now_us();
        let ttl_ms = duration_to_ttl_ms(ttl);
        let stamp_epoch = epoch_override.unwrap_or_else(|| self.resync_epoch.load(Ordering::Acquire));
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        // Check the retained version under the same lock as replacement.
        // A missing generation uses ctime and never erases a known version.
        let mut insert_generation = server_generation;
        if !shard.forgotten.by_ino.is_empty() && !shard.inodes.contains_key(&ino) {
            if let Some((_, retained)) = shard.forgotten.by_ino.get(&ino) {
                if reject_regression && retained.server_stat_regresses(&compact, server_generation) {
                    let out = shard.reference_forgotten(ino, lookup_delta, &self.pinned_inodes)
                        .expect("retained under this shard lock");
                    return (out, Vec::new());
                }
                if insert_generation == 0 {
                    insert_generation = retained.server_generation;
                }
            }
        }
        let cap = self.retention_cap(ino);
        let pressure = list_pressure.is_some_and(|authorize| {
            lookup_delta == 0 && ttl_ms != 0 && compact.is_reg()
                && shard.resident_count() >= cap && !shard.inodes.contains_key(&ino)
                && !shard.forgotten.by_ino.contains_key(&ino) && authorize()
        });
        // Keep the existing retained LRU priority. Demand references can
        // exceed the soft cap, but prefetch must never borrow another slot.
        let displaced_dir = if pressure && shard.resident_count() > cap {
            None
        } else {
            shard.displace_forgotten(ino, cap)
        };
        let evicted = if pressure {
            let mut evicted = Vec::new();
            if shard.resident_count() == cap {
                if let Some(victim) = shard.list_pressure_victim(
                    now_us, self.hot_path_evict_min_unpinned(),
                ) {
                    if shard.evict_unpinned(victim, &self.pinned_inodes) {
                        evicted.push(victim);
                    }
                }
            }
            evicted
        } else if shard.inodes.len() >= self.inode_cap_per_shard && !shard.inodes.contains_key(&ino) {
            evict_inode_shard(
                &mut shard,
                self.inode_cap_per_shard,
                now_us,
                &self.pinned_inodes,
                self.hot_path_evict_min_unpinned(),
            )
        } else {
            Vec::new()
        };

        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(existing) = inodes.get_mut(&ino) {
            let was_pinned = existing.is_pinned();
            // R2-P2-1: Enforce server_generation / ctime_ns monotonicity ATOMICALLY inside
            // `inode_shards.write()` for `!from_local_mutation` so concurrent out-of-order
            // getattr/lookup replies can NEVER overwrite a newer server generation!
            if reject_regression && existing.server_stat_regresses(&compact, server_generation) {
                existing.lookup_count = existing.lookup_count.saturating_add(lookup_delta);
                let now_pinned = existing.is_pinned();
                let mut out = existing.clone();
                out.ttl_ms = 0;
                shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
                return (out, evicted);
            }
            let gen_changed = existing.generation != generation
                || existing.stat.mtime_ns != compact.mtime_ns
                || existing.stat.size != compact.size
                || (server_generation > 0
                    && existing.server_generation > 0
                    && existing.server_generation != server_generation);
            let xattr_hint = compact.xattr_hint;
            existing.take_list_pressure();
            existing.stat = compact;
            existing.generation = generation;
            if server_generation > 0 {
                existing.server_generation = server_generation;
            }
            existing.resync_epoch = stamp_epoch;
            existing.fetched_at_us = now_us;
            existing.last_active_delta_ds = 0;
            existing.ttl_ms = ttl_ms;
            existing.set_local_dir_mutated(false);
            existing.set_client_ctime(false);
            match xattr_hint {
                XATTR_HINT_NONE => {
                    existing.set_no_xattrs(true);
                    existing.set_no_security_xattrs(true);
                }
                XATTR_HINT_PRESENT => {
                    if existing.no_xattrs() || gen_changed {
                        existing.set_no_security_xattrs(false);
                    }
                    existing.set_no_xattrs(false);
                    existing.set_locally_created(false);
                }
                _ => {
                    // R2-P2-1: When `xattr_hint == 0` (unknown) and the inode changed,
                    // clear cached negative xattr flags & `locally_created` conservatively.
                    if gen_changed {
                        existing.set_no_xattrs(false);
                        existing.set_no_security_xattrs(false);
                        existing.set_locally_created(false);
                    }
                }
            }
            if lookup_delta > 0 {
                existing.lookup_count = existing.lookup_count.saturating_add(lookup_delta);
            }
            if gen_changed {
                if let Some(c) = existing.cold.as_deref_mut() {
                    c.xattrs.retain(|_, v| v.generation == generation);
                }
                existing.maybe_drop_empty_cold(cold_inodes);
            }
            let now_pinned = existing.is_pinned();
            let out = existing.clone();
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            return (out, evicted);
        }

        let mut meta = InodeMeta::from_compact(compact, generation, ttl);
        meta.server_generation = insert_generation;
        meta.resync_epoch = stamp_epoch;
        meta.fetched_at_us = now_us;
        meta.last_active_delta_ds = 0;
        meta.ttl_ms = ttl_ms;
        meta.lookup_count = lookup_delta;
        if pressure {
            if shard.resident_count() >= cap {
                // Return the dirent even if a later stat must fetch attributes.
                shard.list_pressure_skipped += 1;
                return (meta, evicted);
            }
            shard.list_pressure_evictions += 1;
            shard.list_pressure_admitted += 1;
            meta.origin = AttrOrigin::ListPressure;
        }
        shard.insert_inode(ino, meta.clone(), &self.pinned_inodes);
        drop(shard);
        if let Some(parent) = displaced_dir {
            self.invalidate_dir(parent);
        }
        (meta, evicted)
    }

    /// Atomically insert `stat` with `ttl` ONLY if `ino` is absent from `MetaCache`; if `ino`
    /// is already present, leave its cached attributes/overrides untouched and only increment
    /// `lookup_count` by `lookup_delta`.
    pub fn insert_inode_if_absent_or_inc_lookup_returning_evicted(
        &self,
        stat: FileStat,
        generation: u64,
        ttl: Duration,
        lookup_delta: u64,
    ) -> (InodeMeta, Vec<u64>) {
        let compact = CompactStat::from_file_stat(&stat);
        let ino = compact.ino;
        let now_us = monotonic_now_us();
        let ttl_ms = duration_to_ttl_ms(ttl);
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        if let Some(existing) = shard.inodes.get_mut(&ino) {
            let was_pinned = existing.is_pinned();
            if lookup_delta > 0 {
                existing.lookup_count = existing.lookup_count.saturating_add(lookup_delta);
                existing.touch_activity(now_us);
            }
            let now_pinned = existing.is_pinned();
            let out = existing.clone();
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            return (out, Vec::new());
        }

        if let Some(out) = shard.reference_forgotten(ino, lookup_delta, &self.pinned_inodes) {
            return (out, Vec::new());
        }
        let displaced_dir = shard.displace_forgotten(ino, self.retention_cap(ino));
        let evicted = if shard.inodes.len() >= self.inode_cap_per_shard {
            evict_inode_shard(
                &mut shard,
                self.inode_cap_per_shard,
                now_us,
                &self.pinned_inodes,
                self.hot_path_evict_min_unpinned(),
            )
        } else {
            Vec::new()
        };

        let mut meta = InodeMeta::from_compact(compact, generation, ttl);
        meta.resync_epoch = if ttl_ms == 0 {
            0
        } else {
            self.resync_epoch.load(Ordering::Acquire)
        };
        meta.fetched_at_us = now_us;
        meta.last_active_delta_ds = 0;
        meta.ttl_ms = ttl_ms;
        meta.lookup_count = lookup_delta;
        shard.insert_inode(ino, meta.clone(), &self.pinned_inodes);
        drop(shard);
        if let Some(parent) = displaced_dir {
            self.invalidate_dir(parent);
        }
        (meta, evicted)
    }

    /// Record a monotonic local-mutation sequence number for `ino` so read-only metadata RPCs
    /// (`ListCookie`, `Stat`, `Lookup`) started before `seq` can never overwrite fresher state.
    pub fn record_local_mutation_seq(&self, ino: u64, seq: u64) {
        let now = Instant::now();
        let mut map = self.recent_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get_mut(&ino) {
            if seq >= entry.0 {
                entry.0 = seq;
            }
            if now > entry.1 {
                entry.1 = now;
            }
            return;
        }
        if map.len() >= RECENT_LOCAL_MUTATION_CAP_PER_SHARD {
            map.retain(|_, &mut (_, ts)| {
                now.saturating_duration_since(ts) < RECENT_LOCAL_MUTATION_TTL
            });
            if map.len() >= RECENT_LOCAL_MUTATION_CAP_PER_SHARD {
                let target = (RECENT_LOCAL_MUTATION_CAP_PER_SHARD * 3) / 4;
                let drop_n = map.len().saturating_sub(target).max(1);
                let mut by_seq: Vec<(u64, u64)> =
                    map.iter().map(|(&k, &(s, _))| (s, k)).collect();
                by_seq.select_nth_unstable(drop_n.saturating_sub(1));
                for &(_, k) in &by_seq[..drop_n] {
                    map.remove(&k);
                }
            }
        }
        map.insert(ino, (seq, now));
    }

    /// Return the latest local-mutation sequence number recorded for `ino` (or `0` if none).
    #[inline]
    pub fn last_local_mutation_seq(&self, ino: u64) -> u64 {
        let map = self.recent_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.get(&ino).map_or(0, |&(seq, _)| seq)
    }

    /// Mark an active async local mutation/flush in progress for `ino`.
    #[inline]
    pub fn begin_inflight_local_mutation(&self, ino: u64) {
        self.inflight_local_mutations_count
            .fetch_add(1, Ordering::AcqRel);
        let mut map = self.inflight_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *map.entry(ino).or_insert(0) += 1;
    }

    /// Clear one active async local mutation/flush refcount for `ino`.
    /// Callers MUST invoke `record_local_mutation_seq` BEFORE calling this method so readers
    /// observing `has_inflight_local_mutation(ino) == false` are guaranteed to observe the
    /// bumped sequence number in `last_local_mutation_seq(ino)`.
    #[inline]
    pub fn end_inflight_local_mutation(&self, ino: u64) {
        {
            let mut map = self.inflight_local_mutations[Self::shard_idx(ino)]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(cnt) = map.get_mut(&ino) {
                if *cnt <= 1 {
                    map.remove(&ino);
                } else {
                    *cnt -= 1;
                }
            }
        }
        self.inflight_local_mutations_count
            .fetch_sub(1, Ordering::AcqRel);
    }

    /// True if a local mutation/flush barrier is actively executing on `ino`.
    /// Fast-paths to a single `Acquire` atomic load when no mutation is in flight.
    #[inline]
    pub fn has_inflight_local_mutation(&self, ino: u64) -> bool {
        if self.inflight_local_mutations_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let map = self.inflight_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.contains_key(&ino)
    }

    /// Update local writeback size and mtime after a buffered write.
    /// Automatically invalidates cached `user.sha256` xattr.
    pub fn note_local_write(&self, ino: u64, end_offset: u64, mtime_ns: u64) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            meta.origin = AttrOrigin::LeaseDirty;
            meta.touch_activity(now_us);
            let base_size = meta.stat.size;
            let base_mtime = meta.stat.mtime_ns;
            let c = meta.cold_mut(cold_inodes);
            c.local_size = Some(c.local_size.unwrap_or(base_size).max(end_offset));
            c.local_mtime_ns = Some(c.local_mtime_ns.unwrap_or(base_mtime).max(mtime_ns));
            c.xattrs.remove("user.sha256");
        }
    }

    /// Reset local writeback overrides (e.g., after `truncate` or `flush` + server refresh).
    pub fn clear_local_overrides(&self, ino: u64, new_size: Option<u64>) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            if let Some(sz) = new_size {
                meta.stat.size = sz;
            }
            if let Some(c) = meta.cold.as_deref_mut() {
                c.local_size = None;
                c.local_mtime_ns = None;
                c.xattrs.remove("user.sha256");
            }
            meta.maybe_drop_empty_cold(cold_inodes);
        }
    }

    /// Update local directory `mtime_ns`/`ctime_ns`/`nlink` in-place after a local mutation
    /// (`create`/`mkdir`/`mknod`/`symlink`/`link`/`unlink`/`rmdir`/`rename`) WITHOUT marking
    /// the cached parent directory stale, preventing spurious `async_stat(parent)` + false
    /// `FUSE_NOTIFY_INVAL_INODE(parent)` storms.
    pub fn note_local_dir_mutation(&self, ino: u64, nlink_delta: i64, now_ns: u64) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.stat.mtime_ns = meta.stat.mtime_ns.max(now_ns);
            if now_ns > meta.stat.ctime_ns {
                meta.stat.ctime_ns = now_ns;
                meta.set_client_ctime(true);
            }
            let new_nlink = (meta.stat.nlink as i64)
                .saturating_add(nlink_delta)
                .clamp(2, u32::MAX as i64) as u32;
            meta.stat.nlink = new_nlink;
            meta.set_local_dir_mutated(true);
            meta.fetched_at_us = now_us;
            meta.last_active_delta_ds = 0;
        }
    }

    /// Update cached `atime_ns` in-place (e.g., kernel `relatime` eviction flush in
    /// `SingleWriter + writeback_cache` mode) without touching `mtime`/`ctime`/`ttl`.
    pub fn note_local_atime(&self, ino: u64, atime_ns: u64) -> Option<InodeMeta> {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get_mut(&ino)?;
        meta.stat.atime_ns = atime_ns;
        Some(meta.clone())
    }

    /// Update local writeback size/mtime/atime/ctime after coalescing a dirty writeback
    /// `FUSE_SETATTR` into `DataEngine`.
    pub fn note_local_setattr_dirty(
        &self,
        ino: u64,
        size: Option<u64>,
        mtime_ns: Option<u64>,
        atime_ns: Option<u64>,
        ctime_ns: Option<u64>,
    ) -> Option<InodeMeta> {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        let meta = inodes.get_mut(&ino)?;
        meta.origin = AttrOrigin::LeaseDirty;
        meta.touch_activity(now_us);
        if let Some(at) = atime_ns {
            meta.stat.atime_ns = at;
        }
        if let Some(ct) = ctime_ns {
            if ct > meta.stat.ctime_ns {
                meta.stat.ctime_ns = ct;
                meta.set_client_ctime(true);
            }
        }
        if size.is_some() || mtime_ns.is_some() {
            let base_size = meta.stat.size;
            let c = meta.cold_mut(cold_inodes);
            if let Some(sz) = size {
                c.local_size = Some(c.local_size.unwrap_or(base_size).max(sz));
                c.xattrs.remove("user.sha256");
            }
            if let Some(mt) = mtime_ns {
                c.local_mtime_ns = Some(mt);
            }
        }
        Some(meta.clone())
    }

    /// Clear only `local_mtime_ns` (e.g., after `utimensat` without `FATTR_SIZE`), preserving
    /// any uncommitted `local_size` from pending dirty writes.
    pub fn clear_local_mtime_only(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            if let Some(c) = meta.cold.as_deref_mut() {
                c.local_mtime_ns = None;
            }
            meta.maybe_drop_empty_cold(cold_inodes);
        }
    }

    /// Increment open reader or writer count (cached mode); returns `(open_readers, open_writers)`.
    pub fn note_open(&self, ino: u64, is_writer: bool) -> (u32, u32) {
        self.note_open_mode(ino, is_writer, OpenIoMode::Cached, None)
    }

    /// Increment open handle accounting for `mode` (`Cached`, `Direct`, or `Passthrough`).
    /// For `Passthrough`, optionally records the shared `(owner_local_fh, backing_id)`.
    pub fn note_open_mode(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        backing: Option<(u64, i32)>,
    ) -> (u32, u32) {
        self.note_open_mode_with_fh(ino, is_writer, mode, backing, false)
    }

    /// Increment open handle accounting for `mode` and optional server-backed `remote_fh != 0`.
    pub fn note_open_mode_with_fh(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        backing: Option<(u64, i32)>,
        has_server_fh: bool,
    ) -> (u32, u32) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        let transition = if let Some(meta) = inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            let was_unpinned_open = meta.has_unpinned_open();
            meta.touch_activity(now_us);
            let (readers, writers) = {
                let c = meta.cold_mut(cold_inodes);
                if is_writer {
                    c.open_writers = c.open_writers.saturating_add(1);
                } else {
                    c.open_readers = c.open_readers.saturating_add(1);
                }
                if has_server_fh {
                    c.open_server_fhs = c.open_server_fhs.saturating_add(1);
                }
                match mode {
                    OpenIoMode::Cached => {
                        c.open_cached = c.open_cached.saturating_add(1);
                    }
                    OpenIoMode::Passthrough => {
                        c.open_passthrough = c.open_passthrough.saturating_add(1);
                        if let Some(b) = backing {
                            if c.passthrough_backing.is_none() {
                                c.passthrough_backing = Some(b);
                            }
                        }
                    }
                    OpenIoMode::Direct => {}
                }
                (c.open_readers, c.open_writers)
            };
            Some((
                was_pinned,
                meta.is_pinned(),
                was_unpinned_open,
                meta.has_unpinned_open(),
                (readers, writers),
            ))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, was_unpinned_open, now_unpinned_open, counts)) =
            transition
        {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            self.record_unpinned_open_transition(was_unpinned_open, now_unpinned_open);
            counts
        } else {
            (0, 0)
        }
    }

    /// Atomically verify `ino` is a fresh cached regular file with zero active passthrough
    /// handles and not unlinked-while-open, and increment cached `O_RDONLY` open accounting.
    /// Used by zero-RPC `SingleWriter` `try_open_sync`.
    pub fn try_open_cached_ro_sync(&self, ino: u64) -> bool {
        self.try_open_cached_ro_relatime(ino, 0).is_some()
    }

    /// Return the atime hint while the inode is already locked. The caller
    /// commits a due touch only after its unlink and coherence rechecks.
    pub(super) fn try_open_cached_ro_relatime(&self, ino: u64, now_ns: u64) -> Option<bool> {
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        let transition = {
            let meta = inodes.get_mut(&ino)?;
            if meta.resync_epoch != cur_epoch
                || !meta.is_fresh_at_us(now_us)
                || !meta.stat.is_reg()
                || meta.open_passthrough() > 0
                || meta.unlinked_open()
            {
                return None;
            }
            let was_pinned = meta.is_pinned();
            let was_unpinned_open = meta.has_unpinned_open();
            meta.touch_activity(now_us);
            {
                let c = meta.cold_mut(cold_inodes);
                c.open_readers = c.open_readers.saturating_add(1);
                c.open_cached = c.open_cached.saturating_add(1);
            }
            (
                was_pinned,
                meta.is_pinned(),
                was_unpinned_open,
                meta.has_unpinned_open(),
                !meta.touched_local()
                    && now_ns.saturating_sub(meta.stat.atime_ns) >= LAZY_RELATIME_INTERVAL_NS,
            )
        };
        shard.record_pin_transition(ino, transition.0, transition.1, &self.pinned_inodes);
        self.record_unpinned_open_transition(transition.2, transition.3);
        Some(transition.4)
    }

    /// Atomically reuse an active `FUSE_PASSTHROUGH` backing_id on `ino` for a concurrent
    /// `O_RDONLY` open, incrementing `open_readers` and `open_passthrough`.
    pub fn try_reuse_passthrough(&self, ino: u64) -> Option<i32> {
        self.try_reuse_passthrough_with_fh(ino, false)
    }

    /// Variant of [`Self::try_reuse_passthrough`] that also increments `open_server_fhs`
    /// atomically when `has_server_fh` is true.
    pub fn try_reuse_passthrough_with_fh(&self, ino: u64, has_server_fh: bool) -> Option<i32> {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let res = {
            let meta = shard.inodes.get_mut(&ino)?;
            let was_pinned = meta.is_pinned();
            let was_unpinned_open = meta.has_unpinned_open();
            let bid = {
                let c = meta.cold.as_deref_mut()?;
                if c.open_writers == 0 && c.open_cached == 0 && c.open_passthrough > 0 {
                    let (_, bid) = c.passthrough_backing?;
                    c.open_readers = c.open_readers.saturating_add(1);
                    c.open_passthrough = c.open_passthrough.saturating_add(1);
                    if has_server_fh {
                        c.open_server_fhs = c.open_server_fhs.saturating_add(1);
                    }
                    bid
                } else {
                    return None;
                }
            };
            meta.touch_activity(now_us);
            Some((
                was_pinned,
                meta.is_pinned(),
                was_unpinned_open,
                meta.has_unpinned_open(),
                bid,
            ))
        };
        if let Some((was_pinned, now_pinned, was_unpinned_open, now_unpinned_open, bid)) = res {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            self.record_unpinned_open_transition(was_unpinned_open, now_unpinned_open);
            Some(bid)
        } else {
            None
        }
    }

    /// True if `ino` has zero active opens (`open_readers == 0 && open_writers == 0 &&
    /// open_cached == 0 && open_passthrough == 0`) and may safely enter passthrough mode.
    pub fn can_start_new_passthrough(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| match m.cold.as_deref() {
            None => true,
            Some(c) => {
                c.open_readers == 0
                    && c.open_writers == 0
                    && c.open_cached == 0
                    && c.open_passthrough == 0
            }
        })
    }

    /// True if `ino` currently has one or more active passthrough opens.
    pub fn has_active_passthrough(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| m.open_passthrough() > 0)
    }

    /// Decrement open reader or writer count (cached mode); returns `(open_readers, open_writers, should_discard_unlinked)`.
    pub fn note_release(&self, ino: u64, is_writer: bool) -> (u32, u32, bool) {
        let (r, w, discard, _) = self.note_release_mode(ino, is_writer, OpenIoMode::Cached);
        (r, w, discard)
    }

    /// Decrement open handle accounting for `mode`; returns
    /// `(open_readers, open_writers, should_discard_unlinked, passthrough_owner_fh_to_close)`.
    pub fn note_release_mode(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
    ) -> (u32, u32, bool, Option<u64>) {
        self.note_release_mode_with_fh(ino, is_writer, mode, false)
    }

    /// Decrement open handle accounting for `mode` and optional server-backed `remote_fh != 0`.
    pub fn note_release_mode_with_fh(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        has_server_fh: bool,
    ) -> (u32, u32, bool, Option<u64>) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        let res = if let Some(meta) = inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            let was_unpinned_open = meta.has_unpinned_open();
            meta.touch_activity(now_us);
            let mut close_pt_owner = None;
            let (readers, writers) = if let Some(c) = meta.cold.as_deref_mut() {
                if is_writer {
                    c.open_writers = c.open_writers.saturating_sub(1);
                } else {
                    c.open_readers = c.open_readers.saturating_sub(1);
                }
                if has_server_fh {
                    c.open_server_fhs = c.open_server_fhs.saturating_sub(1);
                }
                match mode {
                    OpenIoMode::Cached => {
                        c.open_cached = c.open_cached.saturating_sub(1);
                    }
                    OpenIoMode::Passthrough => {
                        c.open_passthrough = c.open_passthrough.saturating_sub(1);
                        if c.open_passthrough == 0 {
                            close_pt_owner =
                                c.passthrough_backing.take().map(|(owner_fh, _)| owner_fh);
                        }
                    }
                    OpenIoMode::Direct => {}
                }
                (c.open_readers, c.open_writers)
            } else {
                (0, 0)
            };
            let total = readers + writers;
            let discard = meta.unlinked_open() && total == 0;
            if discard {
                meta.set_unlinked_open(false);
                meta.stat.nlink = 0;
            }
            meta.maybe_drop_empty_cold(cold_inodes);
            let now_pinned = meta.is_pinned();
            let now_unpinned_open = meta.has_unpinned_open();
            Some((
                was_pinned,
                now_pinned,
                was_unpinned_open,
                now_unpinned_open,
                (readers, writers, discard, close_pt_owner),
            ))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, was_unpinned_open, now_unpinned_open, out)) = res {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            self.record_unpinned_open_transition(was_unpinned_open, now_unpinned_open);
            out
        } else {
            (0, 0, false, None)
        }
    }

    /// Atomic variant of [`Self::note_release_mode_with_fh`] for synchronous `ExternalClientd`
    /// release fast paths: if decrementing this handle would trigger `meta_discard`
    /// (`unlinked_open && remaining_open == 0`), returns `None` WITHOUT mutating any handle
    /// counts or clearing `unlinked_open` so the caller can fall back cleanly to async `release()`
    /// and send `DISCARD` to external `dtfs-clientd`.
    pub fn try_note_release_mode_with_fh_unless_discard(
        &self,
        ino: u64,
        is_writer: bool,
        mode: OpenIoMode,
        has_server_fh: bool,
    ) -> Option<(u32, u32, Option<u64>)> {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        let res = if let Some(meta) = inodes.get_mut(&ino) {
            let cur_readers = meta.open_readers();
            let cur_writers = meta.open_writers();
            let next_readers = if is_writer {
                cur_readers
            } else {
                cur_readers.saturating_sub(1)
            };
            let next_writers = if is_writer {
                cur_writers.saturating_sub(1)
            } else {
                cur_writers
            };
            if meta.unlinked_open() && next_readers + next_writers == 0 {
                return None;
            }
            let was_pinned = meta.is_pinned();
            let was_unpinned_open = meta.has_unpinned_open();
            meta.touch_activity(now_us);
            let mut close_pt_owner = None;
            let (readers, writers) = if let Some(c) = meta.cold.as_deref_mut() {
                c.open_readers = next_readers;
                c.open_writers = next_writers;
                if has_server_fh {
                    c.open_server_fhs = c.open_server_fhs.saturating_sub(1);
                }
                match mode {
                    OpenIoMode::Cached => {
                        c.open_cached = c.open_cached.saturating_sub(1);
                    }
                    OpenIoMode::Passthrough => {
                        c.open_passthrough = c.open_passthrough.saturating_sub(1);
                        if c.open_passthrough == 0 {
                            close_pt_owner =
                                c.passthrough_backing.take().map(|(owner_fh, _)| owner_fh);
                        }
                    }
                    OpenIoMode::Direct => {}
                }
                (c.open_readers, c.open_writers)
            } else {
                (0, 0)
            };
            meta.maybe_drop_empty_cold(cold_inodes);
            let now_pinned = meta.is_pinned();
            let now_unpinned_open = meta.has_unpinned_open();
            Some((
                was_pinned,
                now_pinned,
                was_unpinned_open,
                now_unpinned_open,
                (readers, writers, close_pt_owner),
            ))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, was_unpinned_open, now_unpinned_open, out)) = res {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            self.record_unpinned_open_transition(was_unpinned_open, now_unpinned_open);
            Some(out)
        } else {
            Some((0, 0, None))
        }
    }

    /// True if `ino` currently has at least one open file handle.
    pub fn has_open_handles(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| (m.open_readers() + m.open_writers()) > 0)
    }

    /// True if `ino` has at least one open handle that does not have its own server `remote_fh`
    /// (i.e. opened via zero-RPC `try_open_sync`).
    pub fn has_unpinned_open_handles(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| {
            m.cold
                .as_deref()
                .is_some_and(|c| (c.open_readers + c.open_writers) > c.open_server_fhs)
        })
    }

    /// True if `ino` was unlinked while still open (`unlinked_open == true`).
    pub fn is_unlinked_open(&self, ino: u64) -> bool {
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(InodeMeta::unlinked_open)
    }

    /// Return all inodes that currently have unpinned zero-RPC open handles (`total_open > open_server_fhs`).
    pub fn unpinned_open_inodes(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for lock in &self.inode_shards {
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            for (&ino, meta) in &shard.inodes {
                if let Some(c) = meta.cold.as_deref() {
                    if (c.open_readers + c.open_writers) > c.open_server_fhs {
                        out.push(ino);
                    }
                }
            }
        }
        out
    }

    /// Mark an inode as unlinked. Returns `true` if there are still active open
    /// handles (meaning data discard must wait until last `RELEASE`), or `false`
    /// if it can be discarded immediately.
    pub fn mark_unlinked(&self, ino: u64) -> bool {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let res = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            if meta.open_readers() + meta.open_writers() > 0 {
                meta.stat.nlink = 0;
                meta.set_unlinked_open(true);
                Some((was_pinned, meta.is_pinned(), true))
            } else {
                meta.stat.nlink = 0;
                meta.ttl_ms = 0;
                Some((was_pinned, meta.is_pinned(), false))
            }
        } else {
            None
        };
        if let Some((was_pinned, now_pinned, ret)) = res {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
            ret
        } else {
            false
        }
    }

    /// Clear `unlinked_open` flag (e.g. when an unlinked-while-open inode is re-linked
    /// via `FUSE_LINK`), preventing discard on final `RELEASE`.
    pub fn clear_unlinked_open(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.set_unlinked_open(false);
            Some((was_pinned, meta.is_pinned()))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned)) = transition {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
        }
    }

    /// Bump kernel `lookup_count` for `ino` (on `LOOKUP`, `CREATE`, `MKDIR`, `READDIRPLUS`).
    pub fn inc_lookup(&self, ino: u64, delta: u64) {
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let transition = if let Some(meta) = shard.inodes.get_mut(&ino) {
            let was_pinned = meta.is_pinned();
            meta.lookup_count = meta.lookup_count.saturating_add(delta);
            if delta > 0 {
                meta.touch_activity(now_us);
            }
            Some((was_pinned, meta.is_pinned()))
        } else {
            None
        };
        if let Some((was_pinned, now_pinned)) = transition {
            shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
        }
    }

    /// Decrement kernel `lookup_count` on `FORGET` / `BATCH_FORGET`.
    ///
    /// Returns `true` when the inode is completely forgotten (`lookup_count == 0 && !is_pinned()`,
    /// or already absent), pruning `shard.inodes`, `shard.symlinks`, idle `shard.barriers`
    /// (`Arc::strong_count == 1`), and any directory caches (`snapshots`, `children`, `negatives`)
    /// owned by `ino`.
    pub fn dec_lookup(&self, ino: u64, nlookup: u64) -> bool {
        self.finish_forget(ino, Some(nlookup), || None)
    }

    /// None is a final close after FORGET raced an open handle. Never consume
    /// a second lookup reference in this case. The proof predicate only
    /// reads atomics, and is evaluated under the inode write lock.
    pub(super) fn finish_forget(
        &self,
        ino: u64,
        nlookup: Option<u64>,
        authority: impl FnOnce() -> Option<u64>,
    ) -> bool {
        let mut retain_names = None;
        let forgotten = {
            let mut shard = self.inode_shards[Self::shard_idx(ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let mut exact = false;
            let (transition, forgotten) = if let Some(meta) = shard.inodes.get_mut(&ino) {
                let was_pinned = meta.is_pinned();
                if let Some(n) = nlookup {
                    exact = n > 0 && n == meta.lookup_count;
                    meta.lookup_count = meta.lookup_count.saturating_sub(n);
                } else if !was_pinned && meta.lookup_count == 0 {
                    exact = true;
                } else {
                    return false;
                }
                let now_pinned = meta.is_pinned();
                (Some((was_pinned, now_pinned)), meta.lookup_count == 0 && !now_pinned)
            } else if nlookup.is_none() {
                return false;
            } else {
                (None, true)
            };
            if let Some((was_pinned, now_pinned)) = transition {
                if forgotten && was_pinned {
                    // This row leaves the active map. Its lookup count was
                    // already zeroed, so remove_inode cannot decrement again.
                    self.pinned_inodes.fetch_sub(1, Ordering::Relaxed);
                } else {
                    shard.record_pin_transition(ino, was_pinned, now_pinned, &self.pinned_inodes);
                }
            }
            if forgotten {
                let room = shard.resident_count() <= self.retention_cap(ino);
                if let Some(meta) = shard.remove_inode(ino, &self.pinned_inodes) {
                    shard.final_forgets = shard.final_forgets.saturating_add(1);
                    if exact && room && shard.forgotten.sequence < u64::MAX
                        && meta.stat.nlink > 0 && (meta.stat.is_dir() || meta.stat.is_reg())
                        && meta.resync_epoch == self.resync_epoch()
                        && authority() == Some(meta.resync_epoch)
                    {
                        // A refill can start as soon as we release this lock.
                        // Do not put its names behind a later directory cutoff.
                        retain_names = meta.stat.is_dir().then(Instant::now);
                        shard.forgotten.retain(ino, meta);
                    }
                } else {
                    shard.forgotten.evict(ino);
                }
                shard.symlinks.remove(&ino);
            }
            forgotten
        };
        if forgotten {
            let idx = Self::shard_idx(ino);
            let dead_barrier = {
                let bshard = self.barrier_shards[idx]
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                bshard
                    .entries
                    .get(&ino)
                    .is_some_and(|w| w.strong_count() == 0)
            };
            if dead_barrier {
                let mut bshard = self.barrier_shards[idx]
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                if bshard
                    .entries
                    .get(&ino)
                    .is_some_and(|w| w.strong_count() == 0)
                {
                    bshard.entries.remove(&ino);
                }
            }
            self.retire_directory(ino, retain_names);
        }
        forgotten
    }

    /// Expire cached attributes for `ino` without losing open handle / barrier state.
    pub fn invalidate_inode(&self, ino: u64) {
        {
            let mut shard = self.inode_shards[Self::shard_idx(ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some((_, held)) = shard.forgotten.by_ino.get_mut(&ino) {
                held.ttl_ms = 0;
                held.origin = AttrOrigin::LeaseDirty;
                shard.invalidations = shard.invalidations.saturating_add(1);
            }
            let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
            if let Some(meta) = inodes.get_mut(&ino) {
                meta.origin = AttrOrigin::LeaseDirty;
                meta.ttl_ms = 0;
                meta.generation = meta.generation.saturating_add(1);
                meta.set_local_dir_mutated(false);
                meta.set_no_security_xattrs(false);
                meta.set_no_xattrs(false);
                meta.set_locally_created(false);
                if let Some(c) = meta.cold.as_deref_mut() {
                    c.xattrs.clear();
                }
                meta.maybe_drop_empty_cold(cold_inodes);
                shard.invalidations = shard.invalidations.saturating_add(1);
            }
            shard.symlinks.remove(&ino);
        }
        // Maintain strict lock-ordering invariant (never hold inode_shard & dir_shard together).
        self.clear_dir_complete(ino);
    }

    /// Set or clear the `no_security_xattrs` fast-negative flag on `ino`.
    pub fn set_no_security_xattrs(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_no_security_xattrs(val);
            if !val {
                meta.set_no_xattrs(false);
            }
        }
    }

    /// Set or clear the `no_xattrs` flag on `ino` (all non-virtual xattrs known absent).
    /// Setting `val = true` also implies `no_security_xattrs = true`.
    pub fn set_no_xattrs(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_no_xattrs(val);
            if val {
                meta.set_no_security_xattrs(true);
            }
        }
    }

    /// Mark whether `ino` was freshly created locally by this mount and has not yet been
    /// invalidated (enables zero-RPC `xattr_hint` fast paths in `SharedCoherent` when the
    /// coherence stream is connected).
    pub fn set_locally_created(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_locally_created(val);
        }
    }

    /// True if `ino` is cached at the current `resync_epoch` and marked as having zero stored xattrs.
    pub fn has_no_xattrs(&self, ino: u64) -> bool {
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| m.resync_epoch == cur_epoch && m.no_xattrs())
    }

    /// Set `no_xattrs = true` (and `no_security_xattrs = true`) on `ino` ONLY if both
    /// `resync_epoch` and `meta.generation` still match `(expected_epoch, expected_gen)` (`R2-P1-6`).
    pub fn set_no_xattrs_if_unchanged(
        &self,
        ino: u64,
        expected_epoch: u64,
        expected_gen: u64,
    ) -> bool {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if self.resync_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if meta.resync_epoch == expected_epoch && meta.generation == expected_gen {
                meta.set_no_xattrs(true);
                meta.set_no_security_xattrs(true);
                return true;
            }
        }
        false
    }

    /// True if `ino` has `no_xattrs == true` at the current `resync_epoch` AND is fresh within
    /// `max_ttl` (`R2-P1-6`: bounds even `locally_created` inodes by `effective_ttl()` in
    /// `SharedCoherent` so `--metadata-ttl-ms 0` or expired TTL never serves stale negative xattrs).
    pub fn has_fresh_or_created_no_xattrs(&self, ino: u64, max_ttl: Duration) -> bool {
        if max_ttl.is_zero() {
            return false;
        }
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| {
            m.resync_epoch == cur_epoch && m.no_xattrs() && m.is_fresh_within_us(now_us, max_ttl)
        })
    }

    /// Set `no_security_xattrs = true` on `ino` unless a positive `security.*` xattr is
    /// already cached for this inode.
    pub fn mark_no_security_xattrs_if_absent(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            let has_pos_security = meta.cold.as_deref().is_some_and(|c| {
                c.xattrs
                    .iter()
                    .any(|(k, v)| k.starts_with("security.") && v.value.is_some())
            });
            if !has_pos_security {
                meta.set_no_security_xattrs(true);
            }
        }
    }

    /// Guarded variant of [`Self::mark_no_security_xattrs_if_absent`] (`R2-P1-6`): refuses to
    /// write if `resync_epoch` or `meta.generation` changed while the RPC was in flight.
    pub fn mark_no_security_xattrs_if_absent_and_unchanged(
        &self,
        ino: u64,
        expected_epoch: u64,
        expected_gen: u64,
    ) -> bool {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if self.resync_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            if meta.resync_epoch != expected_epoch || meta.generation != expected_gen {
                return false;
            }
            let has_pos_security = meta.cold.as_deref().is_some_and(|c| {
                c.xattrs
                    .iter()
                    .any(|(k, v)| k.starts_with("security.") && v.value.is_some())
            });
            if !has_pos_security {
                meta.set_no_security_xattrs(true);
                return true;
            }
        }
        false
    }

    /// True if `ino` is cached at the current `resync_epoch` and marked as having no `security.*`
    /// xattrs (including when `no_xattrs == true`).
    pub fn has_no_security_xattrs(&self, ino: u64) -> bool {
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .inodes
            .get(&ino)
            .is_some_and(|m| m.resync_epoch == cur_epoch && (m.no_security_xattrs() || m.no_xattrs()))
    }

    /// True if `ino` has `no_security_xattrs` (or `no_xattrs`) at the current `resync_epoch`
    /// AND is fresh within `max_ttl` (`R2-P1-6`: bounds even `locally_created` by `effective_ttl()`).
    pub fn has_fresh_or_created_no_security_xattrs(&self, ino: u64, max_ttl: Duration) -> bool {
        if max_ttl.is_zero() {
            return false;
        }
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.inodes.get(&ino).is_some_and(|m| {
            m.resync_epoch == cur_epoch
                && (m.no_security_xattrs() || m.no_xattrs())
                && m.is_fresh_within_us(now_us, max_ttl)
        })
    }

    /// Clear `no_security_xattrs`, `no_xattrs`, and `locally_created` across all cached inodes
    /// (called on `clear_clean_meta` / `RecallToShared`).
    pub fn clear_all_no_security_xattrs(&self) {
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            for meta in shard.inodes.values_mut() {
                meta.set_no_security_xattrs(false);
                meta.set_no_xattrs(false);
                meta.set_locally_created(false);
            }
        }
    }

    /// Record whether `ino` has an extended `system.posix_acl_access` xattr.
    pub fn set_has_posix_acl(&self, ino: u64, val: bool) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.set_has_posix_acl(val);
        }
    }

    /// Look up a cached xattr (returns `Some(Some(bytes))` for positive hit,
    /// `Some(None)` for cached negative hit such as `security.capability`, or
    /// `None` on miss/stale generation/stale resync epoch).
    pub fn get_xattr(&self, ino: u64, name: &str) -> Option<Option<Vec<u8>>> {
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let now = Instant::now();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.resync_epoch != cur_epoch {
            return None;
        }
        let entry = meta.cold.as_deref()?.xattrs.get(name)?;
        if entry.generation == meta.generation
            && now.saturating_duration_since(entry.cached_at) < self.cfg.xattr_ttl
        {
            Some(entry.value.clone())
        } else {
            None
        }
    }

    /// Variant of [`Self::get_xattr`] guarded by `max_ttl` for coherence-stream-connected
    /// `SharedCoherent` mounts (`R2-P1-6`: bounds even `locally_created` by `effective_ttl()`).
    pub fn get_xattr_if_fresh_or_created(
        &self,
        ino: u64,
        name: &str,
        max_ttl: Duration,
    ) -> Option<Option<Vec<u8>>> {
        if max_ttl.is_zero() {
            return None;
        }
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let now_us = monotonic_now_us();
        let now = Instant::now();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let meta = shard.inodes.get(&ino)?;
        if meta.resync_epoch != cur_epoch {
            return None;
        }
        if !meta.is_fresh_within_us(now_us, max_ttl) {
            return None;
        }
        let entry = meta.cold.as_deref()?.xattrs.get(name)?;
        if entry.generation == meta.generation
            && now.saturating_duration_since(entry.cached_at) < self.cfg.xattr_ttl
        {
            Some(entry.value.clone())
        } else {
            None
        }
    }

    /// Cache a positive or negative xattr value keyed by the inode's current `generation`.
    pub fn put_xattr(&self, ino: u64, name: String, value: Option<Vec<u8>>, generation: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            if value.is_some() {
                if name != DIGEST_XATTR && !name.starts_with("dtfs.") {
                    meta.set_no_xattrs(false);
                }
                if name.starts_with("security.") {
                    meta.set_no_security_xattrs(false);
                }
            }
            meta.cold_mut(cold_inodes).xattrs.insert(
                name,
                CachedXattr {
                    value,
                    generation,
                    cached_at: Instant::now(),
                },
            );
        }
    }

    /// Guarded variant of [`Self::put_xattr`] (`R2-P1-6`): refuses to write if `resync_epoch`
    /// or `meta.generation` changed during the RPC, stamping `expected_gen`.
    pub fn put_xattr_if_unchanged(
        &self,
        ino: u64,
        name: String,
        value: Option<Vec<u8>>,
        expected_epoch: u64,
        expected_gen: u64,
    ) -> bool {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if self.resync_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            if meta.resync_epoch != expected_epoch || meta.generation != expected_gen {
                return false;
            }
            if value.is_some() {
                if name != DIGEST_XATTR && !name.starts_with("dtfs.") {
                    meta.set_no_xattrs(false);
                }
                if name.starts_with("security.") {
                    meta.set_no_security_xattrs(false);
                }
            }
            meta.cold_mut(cold_inodes).xattrs.insert(
                name,
                CachedXattr {
                    value,
                    generation: expected_gen,
                    cached_at: Instant::now(),
                },
            );
            return true;
        }
        false
    }

    /// Atomically invalidate all cached xattrs on `ino` (bumping `meta.generation`), and if
    /// `cache_neg_name` is `Some` AND `(resync_epoch, old_gen)` still matched
    /// `(expected_epoch, expected_gen)`, immediately cache a negative entry for `cache_neg_name`
    /// at the new generation (`R2-P1-6`, used after `removexattr("security.capability")` succeeds).
    pub fn invalidate_xattrs_and_maybe_cache_neg(
        &self,
        ino: u64,
        cache_neg_name: Option<&str>,
        expected_epoch: u64,
        expected_gen: Option<u64>,
    ) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let cur_epoch = self.resync_epoch.load(Ordering::Acquire);
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            meta.origin = AttrOrigin::LeaseDirty;
            let unchanged = cur_epoch == expected_epoch
                && meta.resync_epoch == expected_epoch
                && expected_gen.is_some_and(|g| meta.generation == g);
            if let Some(c) = meta.cold.as_deref_mut() {
                c.xattrs.clear();
            }
            meta.generation = meta.generation.saturating_add(1);
            meta.set_no_security_xattrs(false);
            meta.set_no_xattrs(false);
            meta.set_locally_created(false);
            if unchanged {
                if let Some(name) = cache_neg_name {
                    let new_gen = meta.generation;
                    meta.cold_mut(cold_inodes).xattrs.insert(
                        name.to_owned(),
                        CachedXattr {
                            value: None,
                            generation: new_gen,
                            cached_at: Instant::now(),
                        },
                    );
                }
            }
            meta.maybe_drop_empty_cold(cold_inodes);
        }
    }

    /// Clear all cached xattrs (and `no_security_xattrs` / `no_xattrs`) on `ino`, bumping
    /// `meta.generation` so any concurrent in-flight xattr read cannot write stale negative results.
    pub fn invalidate_xattrs(&self, ino: u64) {
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let InodeShard { inodes, cold_inodes, .. } = &mut *shard;
        if let Some(meta) = inodes.get_mut(&ino) {
            meta.origin = AttrOrigin::LeaseDirty;
            if let Some(c) = meta.cold.as_deref_mut() {
                c.xattrs.clear();
            }
            meta.generation = meta.generation.saturating_add(1);
            meta.set_no_security_xattrs(false);
            meta.set_no_xattrs(false);
            meta.set_locally_created(false);
            meta.maybe_drop_empty_cold(cold_inodes);
        }
    }

    /// Get cached symlink target from the dedicated bounded symlink cache if within `symlink_ttl`.
    pub fn get_symlink(&self, ino: u64) -> Option<String> {
        let ttl_us = self.cfg.symlink_ttl.as_micros().min(u64::MAX as u128) as u64;
        if ttl_us == 0 {
            return None;
        }
        let now_us = monotonic_now_us();
        let shard = self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let (target, ts_us) = shard.symlinks.get(&ino)?;
        if now_us.saturating_sub(*ts_us) < ttl_us {
            Some(target.to_string())
        } else {
            None
        }
    }

    /// Cache symlink target for `ino` in the dedicated bounded per-shard symlink cache
    /// (`<= MAX_SYMLINK_CACHE_PER_SHARD` entries/shard = `<= 32,768` total across 64 shards).
    pub fn put_symlink(&self, ino: u64, target: String) {
        let ttl_us = self.cfg.symlink_ttl.as_micros().min(u64::MAX as u128) as u64;
        if ttl_us == 0 {
            return;
        }
        let now_us = monotonic_now_us();
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if shard.symlinks.len() >= MAX_SYMLINK_CACHE_PER_SHARD && !shard.symlinks.contains_key(&ino)
        {
            evict_symlink_shard(&mut shard, MAX_SYMLINK_CACHE_PER_SHARD, now_us, ttl_us);
        }
        shard.symlinks.insert(ino, (target.into_boxed_str(), now_us));
    }

    /// Total cached symlink targets across all 64 shards.
    pub fn cached_symlink_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).symlinks.len())
            .sum()
    }

    // -----------------------------------------------------------------------
    // 64-shard Directory / Negative / ReaddirPlus Snapshot Cache
    // -----------------------------------------------------------------------

    /// Current monotonic mutation generation for `parent_ino`.
    /// Capture this BEFORE sending an async `ListCookie` RPC and pass it as
    /// `expected_dir_gen` into [`Self::populate_complete_dir_atomic`] so any
    /// concurrent local mutation/invalidation rejects stale completeness/snapshots.
    pub fn dir_mutation_gen(&self, parent_ino: u64) -> u64 {
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard.dir_gen(parent_ino)
    }

    /// Look up `name` under `parent_ino`.
    pub fn lookup_child(&self, parent_ino: u64, name: &str) -> DirLookupResult {
        let result = self.lookup_child_untracked(parent_ino, name);
        self.count_name_probe(parent_ino, result);
        result
    }

    fn lookup_child_untracked(&self, parent_ino: u64, name: &str) -> DirLookupResult {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(children) = shard.children.get(&parent_ino) {
            if let Some(&(child_ino, fetched_at, ttl)) = children.get(name) {
                if !ttl.is_zero() && now.saturating_duration_since(fetched_at) < ttl
                    && shard.forgotten_before.get(&parent_ino).is_none_or(|cutoff| fetched_at > *cutoff)
                {
                    return DirLookupResult::Hit(child_ino);
                }
            }
        }
        if let Some(negs) = shard.negatives.get(&parent_ino) {
            if let Some(&expires_at) = negs.get(name) {
                if now < expires_at {
                    return DirLookupResult::Negative;
                }
            }
        }
        DirLookupResult::Miss
    }

    /// Look up `name` under `parent_ino`, also honoring fresh `complete_dirs` completeness
    /// atomically under the same shard read lock. Returns `(result, used_complete_dir)`.
    ///
    /// Never returns `DirLookupResult::Negative` for an existing (even expired) child entry.
    pub fn lookup_child_complete(&self, parent_ino: u64, name: &str) -> (DirLookupResult, bool) {
        let result = self.lookup_child_complete_untracked(parent_ino, name);
        self.count_name_probe(parent_ino, result.0);
        result
    }

    fn lookup_child_complete_untracked(&self, parent_ino: u64, name: &str) -> (DirLookupResult, bool) {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(children) = shard.children.get(&parent_ino) {
            if let Some(&(child_ino, fetched_at, ttl)) = children.get(name) {
                if !ttl.is_zero() && now.saturating_duration_since(fetched_at) < ttl
                    && shard.forgotten_before.get(&parent_ino).is_none_or(|cutoff| fetched_at > *cutoff)
                {
                    return (DirLookupResult::Hit(child_ino), false);
                }
                // Entry exists in `children` (just expired): never fabricate ENOENT!
                return (DirLookupResult::Miss, false);
            }
        }
        if let Some(negs) = shard.negatives.get(&parent_ino) {
            if let Some(&expires_at) = negs.get(name) {
                if now < expires_at {
                    return (DirLookupResult::Negative, false);
                }
            }
        }
        if let Some(&expires_at) = shard.complete_dirs.get(&parent_ino) {
            if now < expires_at {
                return (DirLookupResult::Negative, true);
            }
        }
        (DirLookupResult::Miss, false)
    }

    /// Atomically populate a directory's complete child map, optional `DirSnapshot`, and
    /// `complete_dirs` completeness bit under ONE `dir_shards[idx].write()` lock.
    ///
    /// Correctness invariants (prevents live `#89761` false `-ENOENT` race):
    /// 1. If `dir_mutation_gen(parent_ino) != expected_dir_gen` (a concurrent local mutation,
    ///    invalidation, or recall raced while `ListCookie` was in flight), does NOT install
    ///    stale `snapshot` and does NOT mark `complete_dirs` (returns `false`).
    /// 2. If `entries.len() >= self.dir_cap_per_shard`, clears `complete_dirs` for `parent_ino`
    ///    and returns `false` (cannot fit completely in the shard).
    /// 3. Evicts **OTHER** parents FIRST (explicitly skipping `parent_ino` and clearing
    ///    `complete_dirs` for every evicted parent) so `parent_ino`'s own entries are NEVER
    ///    partially evicted mid-population.
    /// 4. Inserts ALL `entries` into `shard.children[parent_ino]` under the SAME lock and ONLY
    ///    AFTER confirming `shard.children[parent_ino].len() >= entries.len()` (or `entries.is_empty()`),
    ///    marks `complete_dirs` and installs `snapshot`.
    pub fn populate_complete_dir_atomic(
        &self,
        parent_ino: u64,
        entries: &[(String, u64)],
        snapshot: Option<Arc<Vec<CompactDirEntry>>>,
        expected_dir_gen: u64,
        ttl: Duration,
    ) -> bool {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        if ttl.is_zero() {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }

        // 1. Reject stale `ListCookie` raced by a concurrent local mutation / invalidation.
        if shard.dir_gen(parent_ino) != expected_dir_gen {
            return false;
        }

        // A former donor may need to regain capacity even if it only sees
        // atomic listings. Preserve the original per-listing cutoff.
        if entries.len() >= self.dir_cap_per_shard
            || (entries.len() >= shard.child_limit
                && !self.borrow_name_slots(parent_ino, &mut shard, entries.len() + 1))
        {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }
        let limit = shard.child_limit;

        // 3. Remove any previous child/negative map for `parent_ino` before computing budget.
        if let Some(old_children) = shard.children.remove(&parent_ino) {
            shard.forgotten_before.remove(&parent_ino);
            shard.child_count = shard.child_count.saturating_sub(old_children.len());
        }
        if let Some(old_negs) = shard.negatives.remove(&parent_ino) {
            shard.neg_count = shard.neg_count.saturating_sub(old_negs.len());
        }

        // 4. Evict OTHER parents first (strictly skipping `parent_ino` and clearing their
        //    `complete_dirs`) so `parent_ino` can install all `entries` atomically without truncation.
        let mut evicted_for_reclaim = Vec::new();
        if shard.child_count.saturating_add(entries.len()) > limit {
            let before = shard.child_count;
            evict_other_dir_children_for_budget(
                &mut shard,
                limit,
                entries.len(),
                parent_ino,
                now,
                &mut evicted_for_reclaim,
            );
            shard.evictions = shard.evictions.saturating_add(before.saturating_sub(shard.child_count) as u64);
        }

        if !entries.is_empty() {
            let mut new_children = BTreeMap::new();
            for (name, child_ino) in entries {
                new_children.insert(name.clone(), (*child_ino, now, ttl));
            }
            let inserted = new_children.len();
            shard.children.insert(parent_ino, new_children);
            shard.child_count = shard.child_count.saturating_add(inserted);
        }

        // 5. Post-condition guard: ONLY mark `complete_dirs` and install `snapshot` once
        //    every entry is verified present in `shard.children[parent_ino]`.
        let present = shard.children.get(&parent_ino).map_or(0, BTreeMap::len);
        if !entries.is_empty() && present < entries.len() {
            shard.complete_dirs.remove(&parent_ino);
            return false;
        }

        insert_complete_dir(
            &mut shard,
            parent_ino,
            now + ttl,
            now,
            self.complete_dirs_cap_per_shard,
        );

        if let Some(snap_entries) = snapshot {
            if let Some(old) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old.entries.len());
            }
            if snap_entries.len() <= self.snapshot_entries_cap_per_shard {
                if !shard.snapshots.is_empty()
                    && (shard.snapshots.len() >= self.snapshot_cap_per_shard
                        || shard
                            .snapshot_entry_count
                            .saturating_add(snap_entries.len())
                            > self.snapshot_entries_cap_per_shard)
                {
                    evict_dir_snapshots(
                        &mut shard,
                        self.snapshot_cap_per_shard,
                        self.snapshot_entries_cap_per_shard
                            .saturating_sub(snap_entries.len()),
                        now,
                    );
                }
                let next_cookie = snap_entries
                    .iter()
                    .map(|e| e.cookie)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1)
                    .max(1);
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_add(snap_entries.len());
                shard.snapshots.insert(
                    parent_ino,
                    DirSnapshot {
                        entries: snap_entries,
                        fetched_at: now,
                        ttl,
                        next_cookie,
                    },
                );
            }
        }

        drop(shard);
        if !evicted_for_reclaim.is_empty() {
            self.record_evicted_file_dentries(evicted_for_reclaim);
        }

        true
    }

    /// Seed a brand-new empty directory (e.g., immediately after `mkdir` in `SingleWriter`)
    /// with both `complete_dirs` and an empty `DirSnapshot` under ONE shard write lock so
    /// subsequent `readdir` / `readdirplus` hits cache with 0 RPCs.
    pub fn seed_empty_complete_dir(&self, dir_ino: u64, ttl: Duration) {
        if ttl.is_zero() {
            self.clear_dir_complete(dir_ino);
            return;
        }
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(removed) = shard.children.remove(&dir_ino) {
            shard.forgotten_before.remove(&dir_ino);
            shard.child_count = shard.child_count.saturating_sub(removed.len());
        }
        if let Some(removed) = shard.negatives.remove(&dir_ino) {
            shard.neg_count = shard.neg_count.saturating_sub(removed.len());
        }
        if let Some(old) = shard.snapshots.remove(&dir_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old.entries.len());
        }
        if !shard.snapshots.is_empty() && shard.snapshots.len() >= self.snapshot_cap_per_shard {
            evict_dir_snapshots(
                &mut shard,
                self.snapshot_cap_per_shard,
                self.snapshot_entries_cap_per_shard,
                now,
            );
        }
        insert_complete_dir(
            &mut shard,
            dir_ino,
            now + ttl,
            now,
            self.complete_dirs_cap_per_shard,
        );
        shard.snapshots.insert(
            dir_ino,
            DirSnapshot {
                entries: Arc::new(Vec::new()),
                fetched_at: now,
                ttl,
                next_cookie: 1,
            },
        );
    }

    /// Mark `dir_ino` as having its complete child set cached using `self.cfg.default_ttl`.
    pub fn mark_dir_complete(&self, dir_ino: u64) {
        self.mark_dir_complete_with_ttl(dir_ino, self.cfg.default_ttl);
    }

    /// Mark `dir_ino` as having its complete child set cached until `Instant::now() + ttl`.
    pub fn mark_dir_complete_with_ttl(&self, dir_ino: u64, ttl: Duration) {
        if ttl.is_zero() {
            self.clear_dir_complete(dir_ino);
            return;
        }
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        insert_complete_dir(
            &mut shard,
            dir_ino,
            expires_at,
            now,
            self.complete_dirs_cap_per_shard,
        );
    }

    /// Clear completeness tracking for `dir_ino`.
    pub fn clear_dir_complete(&self, dir_ino: u64) {
        let mut shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        shard.complete_dirs.remove(&dir_ino);
    }

    /// Drop `parent_ino`'s materialized `DirSnapshot` and completeness tracking while bumping
    /// `dir_mutation_gen` (e.g., fallback on `rename` when source dentry was not cached locally).
    pub fn invalidate_dir_snapshot_and_complete(&self, parent_ino: u64) {
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        shard.bump_dir_gen(parent_ino);
        shard.complete_dirs.remove(&parent_ino);
        if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old_snap.entries.len());
        }
    }

    /// True if `dir_ino` is currently marked complete and within its completeness TTL.
    pub fn is_dir_complete(&self, dir_ino: u64) -> bool {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(dir_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .complete_dirs
            .get(&dir_ino)
            .is_some_and(|&exp| now < exp)
    }

    /// Clear completeness tracking for ALL directories across all 64 shards
    /// (called on `clear_clean_meta` and `RecallToShared`).
    /// Also rolls `evict_epoch` so any in-flight `ListCookie` from before recall cannot
    /// install a stale snapshot or completeness bit after demotion.
    pub fn clear_all_complete_dirs(&self) {
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.complete_dirs.clear();
            shard.bump_all_dir_gens();
        }
    }

    /// Clear ALL directory caches (`children`, `negatives`, `snapshots`, `complete_dirs`)
    /// across all 64 shards and advance `evict_epoch` (O(64) shard locks, safe even when
    /// cold directories have been evicted from auxiliary tracking maps).
    pub fn clear_all_dirs(&self) {
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.invalidations = shard.invalidations.saturating_add(shard.child_count as u64);
            shard.children.clear();
            shard.forgotten_before.clear();
            shard.forgotten_after = None;
            shard.negatives.clear();
            shard.snapshots.clear();
            shard.complete_dirs.clear();
            shard.child_count = 0;
            shard.neg_count = 0;
            shard.snapshot_entry_count = 0;
            shard.bump_all_dir_gens();
        }
    }

    /// Clear all cached negative dentries across all 64 shards
    /// (called on `clear_clean_meta` and `RecallToShared`).
    pub fn clear_all_negatives(&self) {
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.negatives.clear();
            shard.neg_count = 0;
        }
    }

    /// Look up `name` under `parent_ino` ignoring TTL expiration (for `unlink`/`rmdir`/`rename`
    /// cleanup & `parent_map` maintenance even after dentry TTL has elapsed).
    pub fn lookup_child_any(&self, parent_ino: u64, name: &str) -> Option<u64> {
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        shard
            .children
            .get(&parent_ino)?
            .get(name)
            .filter(|(_, ts, _)| shard.forgotten_before.get(&parent_ino).is_none_or(|cutoff| ts > cutoff))
            .map(|&(child_ino, _, _)| child_ino)
    }

    /// Insert a positive `(parent_ino, name) -> child_ino` entry and clear any negative entry.
    pub fn put_child(&self, parent_ino: u64, name: String, child_ino: u64, ttl: Duration) {
        let _ = self.put_child_tracking_eviction(parent_ino, name, child_ino, ttl);
    }

    /// Variant of [`Self::put_child`] that returns `true` if `DirCacheShard::children` hit its
    /// per-shard cap and evicted cold entries (spilling evicted regular-file dentries into
    /// `reclaim_ring` strictly outside the `dir_shards` lock).
    pub fn put_child_tracking_eviction(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        ttl: Duration,
    ) -> bool {
        let mut evicted_for_reclaim = Vec::new();
        let did_evict = {
            let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let now = shard.positive_stamp(parent_ino);

            let mut removed_neg = false;
            let mut empty_neg = false;
            if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
                removed_neg = negs.remove(&name).is_some();
                empty_neg = negs.is_empty();
            }
            if removed_neg {
                shard.neg_count = shard.neg_count.saturating_sub(1);
            }
            if empty_neg {
                shard.negatives.remove(&parent_ino);
            }

            let did_evict = if !self.allow_child_insert(parent_ino, &name, &mut shard) {
                let before = shard.child_count;
                let limit = shard.child_limit;
                evict_dir_children(
                    &mut shard,
                    limit,
                    now,
                    &mut evicted_for_reclaim,
                );
                shard.evictions = shard.evictions.saturating_add(before.saturating_sub(shard.child_count) as u64);
                true
            } else {
                false
            };

            if ttl.is_zero() {
                shard.complete_dirs.remove(&parent_ino);
            } else if let Some(exp) = shard.complete_dirs.get_mut(&parent_ino) {
                let child_exp = now + ttl;
                if child_exp < *exp {
                    *exp = child_exp;
                }
            }

            let dir = shard.children.entry(parent_ino).or_default();
            if dir.insert(name, (child_ino, now, ttl)).is_none() {
                shard.child_count += 1;
            }
            did_evict
        };
        if !evicted_for_reclaim.is_empty() {
            self.record_evicted_file_dentries(evicted_for_reclaim);
        }
        did_evict
    }

    /// Atomically invalidate `parent_ino`'s materialized `ReaddirPlus` snapshot, clear any
    /// negative entry for `name`, bump `dir_mutation_gen(parent_ino)`, and insert
    /// `(parent_ino, name) -> child_ino` (or remove any stale child and clear `complete_dirs`
    /// when `ttl.is_zero()`) under ONE shard write lock.
    pub fn put_child_replace_snapshot(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        ttl: Duration,
    ) {
        self.put_child_update_snapshot(parent_ino, name, child_ino, 0, ttl, false);
    }

    /// Atomically update `parent_ino`'s child entry + negative cache + `dir_mutation_gen`,
    /// and either:
    /// - when `incremental_snapshot == true && !ttl.is_zero()`: incrementally append/update
    ///   `(next_cookie, child_ino, name, dtype)` inside any fresh existing `DirSnapshot`
    ///   (copy-on-write, O(1) in-place append when unshared & under cap; drops snapshot on
    ///   expiry or cap pressure), or
    /// - otherwise: drop any existing `DirSnapshot` for `parent_ino`.
    pub fn put_child_update_snapshot(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        dtype: u8,
        ttl: Duration,
        incremental_snapshot: bool,
    ) {
        let _ = self.put_child_update_snapshot_tracking_eviction(
            parent_ino,
            name,
            child_ino,
            dtype,
            ttl,
            incremental_snapshot,
        );
    }

    /// Variant of [`Self::put_child_update_snapshot`] returning `true` when `dir_shards`
    /// evicted cold child entries (spilling evicted regular-file dentries into `reclaim_ring`
    /// strictly outside the `dir_shards` lock).
    pub fn put_child_update_snapshot_tracking_eviction(
        &self,
        parent_ino: u64,
        name: String,
        child_ino: u64,
        dtype: u8,
        ttl: Duration,
        incremental_snapshot: bool,
    ) -> bool {
        let mut evicted_for_reclaim = Vec::new();
        let did_evict = {
            let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let now = shard.positive_stamp(parent_ino);

            shard.bump_dir_gen(parent_ino);

            let mut removed_neg = false;
            let mut empty_neg = false;
            if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
                removed_neg = negs.remove(&name).is_some();
                empty_neg = negs.is_empty();
            }
            if removed_neg {
                shard.neg_count = shard.neg_count.saturating_sub(1);
            }
            if empty_neg {
                shard.negatives.remove(&parent_ino);
            }

            if ttl.is_zero() {
                if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                    shard.snapshot_entry_count = shard
                        .snapshot_entry_count
                        .saturating_sub(old_snap.entries.len());
                }
                let mut removed_child = false;
                let mut empty_children = false;
                if let Some(children) = shard.children.get_mut(&parent_ino) {
                    removed_child = children.remove(&name).is_some();
                    empty_children = children.is_empty();
                }
                if removed_child {
                    shard.child_count = shard.child_count.saturating_sub(1);
                    shard.invalidations = shard.invalidations.saturating_add(1);
                }
                if empty_children {
                    shard.children.remove(&parent_ino);
                    shard.forgotten_before.remove(&parent_ino);
                }
                shard.complete_dirs.remove(&parent_ino);
                return false;
            }

            let did_evict = if !self.allow_child_insert(parent_ino, &name, &mut shard) {
                let before = shard.child_count;
                let limit = shard.child_limit;
                evict_dir_children(
                    &mut shard,
                    limit,
                    now,
                    &mut evicted_for_reclaim,
                );
                shard.evictions = shard.evictions.saturating_add(before.saturating_sub(shard.child_count) as u64);
                true
            } else {
                false
            };

            let is_complete = if let Some(exp) = shard.complete_dirs.get_mut(&parent_ino) {
                let child_exp = now + ttl;
                if child_exp < *exp {
                    *exp = child_exp;
                }
                now < *exp
            } else {
                false
            };
            let prev_child = {
                let dir = shard.children.entry(parent_ino).or_default();
                dir.insert(name.clone(), (child_ino, now, ttl))
            };
            if prev_child.is_none() {
                shard.child_count += 1;
            }

            if !incremental_snapshot {
                if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                    shard.snapshot_entry_count = shard
                        .snapshot_entry_count
                        .saturating_sub(old_snap.entries.len());
                }
                did_evict
            } else {
                // Incremental DirSnapshot maintenance in `SingleWriter`:
                // preserve warm snapshots across local `create`/`mkdir`/`symlink`/`mknod`/`link`.
                let mut drop_snap = false;
                let mut added_entry = false;
                let snapshot_entry_count = shard.snapshot_entry_count;
                if let Some(snap) = shard.snapshots.get_mut(&parent_ino) {
                    if !snap.is_fresh(now) {
                        drop_snap = true;
                    } else {
                        // O(1) skip linear scan when directory is complete and `name` is brand new.
                        let existing_pos = if prev_child.is_none() && is_complete {
                            None
                        } else {
                            snap.entries
                                .iter()
                                .position(|e| e.name.as_ref() == name.as_str())
                        };
                        if let Some(pos) = existing_pos {
                            let existing = &snap.entries[pos];
                            if existing.ino != child_ino || existing.dtype != dtype {
                                let vec = Arc::make_mut(&mut snap.entries);
                                vec[pos].ino = child_ino;
                                vec[pos].dtype = dtype;
                            }
                        } else if snap.entries.len() < self.dir_cap_per_shard
                            && snapshot_entry_count < self.snapshot_entries_cap_per_shard
                        {
                            let cookie = snap.next_cookie.max(1);
                            snap.next_cookie = cookie.saturating_add(1);
                            Arc::make_mut(&mut snap.entries).push(CompactDirEntry {
                                cookie,
                                ino: child_ino,
                                name: name.into_boxed_str(),
                                dtype,
                            });
                            added_entry = true;
                        } else {
                            drop_snap = true;
                        }
                    }
                }
                if added_entry {
                    shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_add(1);
                }
                if drop_snap {
                    if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                        shard.snapshot_entry_count = shard
                            .snapshot_entry_count
                            .saturating_sub(old_snap.entries.len());
                    }
                }
                did_evict
            }
        };
        if !evicted_for_reclaim.is_empty() {
            self.record_evicted_file_dentries(evicted_for_reclaim);
        }
        did_evict
    }

    /// Record a negative lookup (`ENOENT`) for `(parent_ino, name)`.
    pub fn put_negative(&self, parent_ino: u64, name: String, ttl: Duration) {
        let now = Instant::now();
        let expires_at = now + ttl;
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        let mut removed_child = false;
        let mut empty_children = false;
        if let Some(children) = shard.children.get_mut(&parent_ino) {
            removed_child = children.remove(&name).is_some();
            empty_children = children.is_empty();
        }
        if removed_child {
            shard.child_count = shard.child_count.saturating_sub(1);
            shard.invalidations = shard.invalidations.saturating_add(1);
        }
        if empty_children {
            shard.children.remove(&parent_ino);
            shard.forgotten_before.remove(&parent_ino);
        }

        if shard.neg_count >= self.neg_cap_per_shard {
            evict_dir_negatives(&mut shard, self.neg_cap_per_shard, now);
        }

        let negs = shard.negatives.entry(parent_ino).or_default();
        if negs.insert(name, expires_at).is_none() {
            shard.neg_count += 1;
        }
    }

    /// Remove `name` from `parent_ino` and invalidate its materialized `ReaddirPlus` snapshot.
    pub fn remove_child(&self, parent_ino: u64, name: &str, record_negative: bool) {
        self.remove_child_update_snapshot(parent_ino, name, record_negative, false);
    }

    /// Remove `name` from `parent_ino`, bump `dir_mutation_gen(parent_ino)`, and either
    /// incrementally remove `name` from any fresh `DirSnapshot` (`incremental_snapshot == true`,
    /// preserving sorted cookie order) or drop the snapshot (`incremental_snapshot == false`).
    pub fn remove_child_update_snapshot(
        &self,
        parent_ino: u64,
        name: &str,
        record_negative: bool,
        incremental_snapshot: bool,
    ) {
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());

        shard.bump_dir_gen(parent_ino);

        let mut removed_child = false;
        let mut empty_children = false;
        if let Some(children) = shard.children.get_mut(&parent_ino) {
            removed_child = children.remove(name).is_some();
            empty_children = children.is_empty();
        }
        if removed_child {
            shard.child_count = shard.child_count.saturating_sub(1);
            shard.invalidations = shard.invalidations.saturating_add(1);
        }
        if empty_children {
            shard.children.remove(&parent_ino);
            shard.forgotten_before.remove(&parent_ino);
        }

        if incremental_snapshot {
            let mut drop_snap = false;
            let mut removed_snap_entry = false;
            if let Some(snap) = shard.snapshots.get_mut(&parent_ino) {
                if !snap.is_fresh(now) {
                    drop_snap = true;
                } else if let Some(pos) = snap.entries.iter().position(|e| e.name.as_ref() == name)
                {
                    // Must use `remove(pos)` (NOT `swap_remove`) to preserve ascending cookie order!
                    Arc::make_mut(&mut snap.entries).remove(pos);
                    removed_snap_entry = true;
                }
            }
            if removed_snap_entry {
                shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_sub(1);
            }
            if drop_snap {
                if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                    shard.snapshot_entry_count = shard
                        .snapshot_entry_count
                        .saturating_sub(old_snap.entries.len());
                }
            }
        } else if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old_snap.entries.len());
        }

        if record_negative && !self.cfg.negative_ttl.is_zero() {
            if shard.neg_count >= self.neg_cap_per_shard {
                evict_dir_negatives(&mut shard, self.neg_cap_per_shard, now);
            }
            let negs = shard.negatives.entry(parent_ino).or_default();
            if negs
                .insert(name.to_string(), now + self.cfg.negative_ttl)
                .is_none()
            {
                shard.neg_count += 1;
            }
        } else if let Some(negs) = shard.negatives.get_mut(&parent_ino) {
            let removed = negs.remove(name).is_some();
            let empty = negs.is_empty();
            if removed {
                shard.neg_count = shard.neg_count.saturating_sub(1);
            }
            if empty {
                shard.negatives.remove(&parent_ino);
            }
        }
    }

    /// Invalidate all directory caches (children, negatives, snapshots, completeness) for `parent_ino`.
    pub fn invalidate_dir(&self, parent_ino: u64) {
        self.retire_directory(parent_ino, None);
    }

    fn retire_directory(&self, parent_ino: u64, cutoff: Option<Instant>) {
        {
            let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            shard.bump_dir_gen(parent_ino);
            if let Some(stamp) = cutoff.filter(|_| shard.children.contains_key(&parent_ino)) {
                shard.forgotten_before.entry(parent_ino)
                    .and_modify(|existing| *existing = (*existing).max(stamp))
                    .or_insert(stamp);
            } else {
                shard.forgotten_before.remove(&parent_ino);
                if let Some(removed) = shard.children.remove(&parent_ino) {
                    shard.child_count = shard.child_count.saturating_sub(removed.len());
                    shard.invalidations = shard.invalidations.saturating_add(removed.len() as u64);
                }
            }
            if let Some(removed) = shard.negatives.remove(&parent_ino) {
                shard.neg_count = shard.neg_count.saturating_sub(removed.len());
            }
            if let Some(old_snap) = shard.snapshots.remove(&parent_ino) {
                shard.snapshot_entry_count = shard
                    .snapshot_entry_count
                    .saturating_sub(old_snap.entries.len());
            }
            shard.complete_dirs.remove(&parent_ino);
        }
        // Clear `local_dir_mutated` outside `dir_shards` lock (strict lock-ordering invariant)
        // so explicit remote directory invalidation is never absorbed as a local mutation.
        {
            let mut shard = self.inode_shards[Self::shard_idx(parent_ino)]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(meta) = shard.inodes.get_mut(&parent_ino) {
                meta.set_local_dir_mutated(false);
            }
        }
    }

    /// Store a full `ReaddirPlus` snapshot with stable `u64` cookies for `parent_ino`,
    /// enforcing bounded per-shard snapshot count & entry caps with expired sweeps.
    pub fn put_dir_snapshot(
        &self,
        parent_ino: u64,
        entries: Vec<CompactDirEntry>,
        ttl: Duration,
    ) -> Arc<Vec<CompactDirEntry>> {
        let next_cookie = entries
            .iter()
            .map(|e| e.cookie)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let entries = Arc::new(entries);
        let now = Instant::now();
        let mut shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(old) = shard.snapshots.remove(&parent_ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(old.entries.len());
        }
        if !shard.snapshots.is_empty()
            && (shard.snapshots.len() >= self.snapshot_cap_per_shard
                || shard.snapshot_entry_count.saturating_add(entries.len())
                    > self.snapshot_entries_cap_per_shard)
        {
            evict_dir_snapshots(
                &mut shard,
                self.snapshot_cap_per_shard,
                self.snapshot_entries_cap_per_shard
                    .saturating_sub(entries.len()),
                now,
            );
        }
        shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_add(entries.len());
        shard.snapshots.insert(
            parent_ino,
            DirSnapshot {
                entries: entries.clone(),
                fetched_at: now,
                ttl,
                next_cookie,
            },
        );
        entries
    }

    /// Retrieve a fresh `ReaddirPlus` snapshot for `parent_ino`, if still valid.
    pub fn get_dir_snapshot(&self, parent_ino: u64) -> Option<Arc<Vec<CompactDirEntry>>> {
        let now = Instant::now();
        let shard = self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let snap = shard.snapshots.get(&parent_ino)?;
        if snap.is_fresh(now) {
            Some(snap.entries.clone())
        } else {
            None
        }
    }

    /// Total cached inode entries across all 64 shards.
    pub fn cached_inode_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).resident_count())
            .sum()
    }

    /// A scrape reads fixed-size shard statistics under one read lock at a
    /// time. No entry traversal, cache refresh, allocation or nested lock.
    pub(super) fn snapshot(&self) -> CacheSnapshot {
        let mut snapshot = CacheSnapshot::default();
        for lock in &self.inode_shards {
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            snapshot.inodes += shard.resident_count() as u64;
            snapshot.forgotten_resident += shard.forgotten.by_ino.len() as u64;
            snapshot.forgotten_dirs += shard.forgotten.directories as u64;
            snapshot.final_forgets += shard.final_forgets;
            snapshot.retained_total += shard.forgotten.retained;
            snapshot.repinned_total += shard.forgotten.repinned;
            snapshot.forgotten_evictions += shard.forgotten.evicted;
            snapshot.list_pressure_admitted += shard.list_pressure_admitted;
            snapshot.list_pressure_evictions += shard.list_pressure_evictions;
            snapshot.list_pressure_skipped += shard.list_pressure_skipped;
            snapshot.list_pressure_readbacks += shard.list_pressure_readbacks;
            snapshot.pinned += shard.inodes.len().saturating_sub(shard.unpinned.len()) as u64;
            snapshot.cold += shard.cold_inodes.len() as u64;
            snapshot.evicted_inodes += shard.evictions.saturating_add(shard.forgotten.evicted);
            snapshot.invalidated_inodes += shard.invalidations;
            snapshot.maintenance_inspected += shard.maintenance_inspected;
        }
        for lock in &self.dir_shards {
            let shard = lock.read().unwrap_or_else(|p| p.into_inner());
            snapshot.positive_names += shard.child_count as u64;
            snapshot.negative_names += shard.neg_count as u64;
            snapshot.complete_dirs += shard.complete_dirs.len() as u64;
            snapshot.evicted_names += shard.evictions;
            snapshot.transferred_name_slots += shard.transferred_in;
            snapshot.invalidated_names += shard.invalidations;
        }
        for count in &self.reclaim_pass2_entry_cursor {
            snapshot.reclaim_inspected += count.load(Ordering::Relaxed) as u64;
        }
        for probe in &self.probes {
            snapshot.attr_hits += probe.attr_hits.load(Ordering::Relaxed);
            snapshot.attr_misses += probe.attr_misses.load(Ordering::Relaxed);
            snapshot.name_hits += probe.name_hits.load(Ordering::Relaxed);
            snapshot.negative_hits += probe.negative_hits.load(Ordering::Relaxed);
            snapshot.name_misses += probe.name_misses.load(Ordering::Relaxed);
        }
        snapshot
    }

    #[inline]
    fn count_attr_probe<T>(&self, ino: u64, probe: impl FnOnce() -> Option<T>) -> Option<T> {
        let result = probe();
        let counters = &self.probes[Self::shard_idx(ino)];
        let counter = if result.is_some() {
            &counters.attr_hits
        } else {
            &counters.attr_misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        result
    }

    #[inline]
    fn count_name_probe(&self, parent: u64, result: DirLookupResult) {
        let counters = &self.probes[Self::shard_idx(parent)];
        let counter = match result {
            DirLookupResult::Hit(_) => &counters.name_hits,
            DirLookupResult::Negative => &counters.negative_hits,
            DirLookupResult::Miss => &counters.name_misses,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Total cached inodes currently holding an out-of-line `Box<InodeCold>`.
    pub fn cached_cold_inode_count(&self) -> usize {
        self.inode_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).cold_inodes.len())
            .sum()
    }

    /// Total cached directory snapshots across all 64 shards.
    pub fn cached_snapshot_count(&self) -> usize {
        self.dir_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).snapshots.len())
            .sum()
    }

    /// Total `complete_dirs` entries across all 64 shards.
    pub fn complete_dir_count(&self) -> usize {
        self.dir_shards
            .iter()
            .map(|s| {
                s.read()
                    .unwrap_or_else(|p| p.into_inner())
                    .complete_dirs
                    .len()
            })
            .sum()
    }

    /// Total entries currently stored in the 64-sharded active barrier table.
    pub fn detached_barrier_count(&self) -> usize {
        self.barrier_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).entries.len())
            .sum()
    }

    /// Total currently live (`strong_count > 0`) per-inode ordering barriers across all 64 shards.
    pub fn live_barrier_count(&self) -> usize {
        self.barrier_shards
            .iter()
            .map(|s| {
                s.read()
                    .unwrap_or_else(|p| p.into_inner())
                    .entries
                    .values()
                    .filter(|w| w.strong_count() > 0)
                    .count()
            })
            .sum()
    }

    /// Periodic low-overhead maintenance sweep across all 64 shards (one shard lock at a time):
    /// 1. Prunes dead `Weak` barrier entries and shrinks sparse barrier maps.
    /// 2. Compacts flushed idle `Box<InodeCold>` allocations (sweeping expired xattrs, folding
    ///    already-flushed `local_size`/`local_mtime_ns` into `meta.stat`, and dropping empty cold
    ///    boxes back to `None`), evicts expired unpinned inodes when above shard cap, and shrinks
    ///    oversized sparse inode/symlink maps.
    /// 3. Sweeps expired `complete_dirs`, `negatives`, and `snapshots` and shrinks sparse dir maps.
    pub fn run_maintenance<F>(&self, mut is_dirty: F) -> MetaCacheMaintenanceReport
    where
        F: FnMut(u64) -> bool,
    {
        let now = Instant::now();
        let now_us = monotonic_now_us();
        let xattr_ttl = self.cfg.xattr_ttl;
        let symlink_ttl_us = self.cfg.symlink_ttl.as_micros().min(u64::MAX as u128) as u64;
        let mut report = MetaCacheMaintenanceReport::default();

        // 1. Prune dead Weak barrier entries.
        for lock in &self.barrier_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            shard.entries.retain(|_, w| w.strong_count() > 0);
            shard.inserts_since_prune = 0;
            if shard.entries.capacity() > BARRIER_SHRINK_MIN_CAP * 2
                && shard.entries.len() * 4 < shard.entries.capacity()
            {
                let target = shard.entries.len().max(BARRIER_SHRINK_MIN_CAP);
                shard.entries.shrink_to(target);
            }
            report.barrier_entries += shard.entries.len();
        }

        // 2. Walk only out-of-line metadata. One reusable, bounded cursor batch
        // per shard avoids visiting the pinned-only population every 15 seconds.
        let mut candidates = Vec::new();
        for lock in &self.inode_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            next_candidates(&shard.cold_inodes, shard.cold_cursor, &mut candidates);
            if let Some(&last) = candidates.last() {
                shard.cold_cursor = last;
            }
            shard.maintenance_inspected = shard.maintenance_inspected.saturating_add(candidates.len() as u64);
            for &ino in &candidates {
                let Some(meta) = shard.inodes.get_mut(&ino) else {
                    shard.cold_inodes.remove(&ino);
                    continue;
                };
                let mut dropped_cold = false;
                if let Some(c) = meta.cold.as_deref_mut() {
                    if !c.xattrs.is_empty() {
                        c.xattrs
                            .retain(|_, v| now.saturating_duration_since(v.cached_at) < xattr_ttl);
                    }
                    let no_open = c.open_readers == 0
                        && c.open_writers == 0
                        && c.open_server_fhs == 0
                        && c.open_passthrough == 0
                        && c.open_cached == 0;
                    if no_open
                        && (c.local_size.is_some() || c.local_mtime_ns.is_some())
                        && !is_dirty(ino)
                    {
                        if let Some(sz) = c.local_size.take() {
                            if sz > meta.stat.size {
                                meta.stat.size = sz;
                            }
                        }
                        if let Some(mt) = c.local_mtime_ns.take() {
                            if mt > meta.stat.mtime_ns {
                                meta.stat.mtime_ns = mt;
                            }
                        }
                    }
                    if c.is_empty() {
                        dropped_cold = true;
                    }
                }
                if dropped_cold {
                    meta.cold = None;
                    shard.cold_inodes.remove(&ino);
                    report.compacted_cold += 1;
                }
            }

            if shard.inodes.len() > self.inode_cap_per_shard && !shard.unpinned.is_empty() {
                let evicted = evict_inode_shard(
                    &mut shard,
                    self.inode_cap_per_shard,
                    now_us,
                    &self.pinned_inodes,
                    1,
                );
                report.evicted_inodes.extend(evicted);
            }

            if symlink_ttl_us > 0 && !shard.symlinks.is_empty() {
                shard
                    .symlinks
                    .retain(|_, (_, ts_us)| now_us.saturating_sub(*ts_us) < symlink_ttl_us);
            }

            let inode_shrink_floor = self.inode_cap_per_shard.clamp(64, 1024);
            if (shard.inodes.capacity() > 4096 || shard.inodes.capacity() > inode_shrink_floor * 2)
                && shard.inodes.len().saturating_mul(4) < shard.inodes.capacity()
            {
                let target = shard.inodes.len().max(inode_shrink_floor);
                shard.inodes.shrink_to(target);
            }
            if shard.symlinks.capacity() > 128 && shard.symlinks.len() * 4 < shard.symlinks.capacity()
            {
                let target = shard.symlinks.len().max(32);
                shard.symlinks.shrink_to(target);
            }

            report.total_inodes += shard.resident_count();
            report.cold_inodes += shard.cold_inodes.len();
        }

        // 3. Sweep expired directory metadata and shrink sparse outer & inner dir shard maps.
        for lock in &self.dir_shards {
            let mut shard = lock.write().unwrap_or_else(|p| p.into_inner());
            // Lookup checks expiry even when this bounded cleanup pass has
            // not yet reached that directory.
            candidates.clear();
            let limit = shard.complete_dirs.len().min(DIRECTORY_SWEEP_BATCH);
            candidates.extend(shard.complete_dirs.range((Excluded(shard.complete_cursor), Unbounded))
                .take(limit).map(|(&ino, _)| ino));
            candidates.extend(shard.complete_dirs.keys().take(limit - candidates.len()).copied());
            if let Some(&last) = candidates.last() {
                shard.complete_cursor = last;
            }
            for ino in &candidates {
                if shard.complete_dirs.get(ino).is_some_and(|&expiry| now >= expiry) {
                    shard.complete_dirs.remove(ino);
                }
            }

            let mut rem_neg = 0usize;
            shard.negatives.retain(|_, map| {
                map.retain(|_, exp| now < *exp);
                if map.capacity() > 256 && map.len().saturating_mul(4) < map.capacity() {
                    let target = map.len().max(64);
                    map.shrink_to(target);
                }
                rem_neg += map.len();
                !map.is_empty()
            });
            shard.neg_count = rem_neg;

            let mut rem_snap_entries = 0usize;
            shard.snapshots.retain(|_, snap| {
                if snap.is_fresh(now) {
                    rem_snap_entries = rem_snap_entries.saturating_add(snap.entries.len());
                    true
                } else {
                    false
                }
            });
            shard.snapshot_entry_count = rem_snap_entries;

            if shard.negatives.capacity() > 128
                && shard.negatives.len() * 4 < shard.negatives.capacity()
            {
                let target = shard.negatives.len().max(32);
                shard.negatives.shrink_to(target);
            }
            if shard.snapshots.capacity() > 128
                && shard.snapshots.len() * 4 < shard.snapshots.capacity()
            {
                let target = shard.snapshots.len().max(32);
                shard.snapshots.shrink_to(target);
            }
            if shard.dir_mutation_gen.capacity() > 256
                && shard.dir_mutation_gen.len() * 4 < shard.dir_mutation_gen.capacity()
            {
                let target = shard.dir_mutation_gen.len().max(64);
                shard.dir_mutation_gen.shrink_to(target);
            }

            report.complete_dirs += shard.complete_dirs.len();
            report.dir_entries += shard.child_count;
        }

        // 4. Prune expired `recent_local_mutations` (> 30s) and shrink sparse mutation maps.
        for lock in &self.recent_local_mutations {
            let mut map = lock.lock().unwrap_or_else(|p| p.into_inner());
            map.retain(|_, &mut (_, ts)| {
                now.saturating_duration_since(ts) < RECENT_LOCAL_MUTATION_TTL
            });
            if map.capacity() > 256 && map.len() * 4 < map.capacity() {
                let target = map.len().max(64);
                map.shrink_to(target);
            }
        }
        for lock in &self.inflight_local_mutations {
            let mut map = lock.lock().unwrap_or_else(|p| p.into_inner());
            if map.capacity() > 128 && map.len() * 4 < map.capacity() {
                let target = map.len().max(32);
                map.shrink_to(target);
            }
        }

        // 5. Prune dead (forgotten/non-regular) entries from bounded `reclaim_ring` shards
        //    and shrink sparse ring capacities (strictly acquiring one lock at a time).
        for shard_idx in 0..META_CACHE_SHARDS {
            let child_inos: Vec<u64> = {
                let ring = self.reclaim_ring[shard_idx]
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if ring.is_empty() {
                    drop(ring);
                    let mut ring_mut = self.reclaim_ring[shard_idx]
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    if ring_mut.capacity() > 256 && ring_mut.is_empty() {
                        ring_mut.shrink_to(0);
                    }
                    continue;
                }
                ring.iter().map(|c| c.child_ino).collect()
            };
            let dead: HashSet<u64> = {
                let ishard = self.inode_shards[shard_idx]
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                child_inos
                    .into_iter()
                    .filter(|ino| {
                        ishard.inodes.get(ino).is_none_or(|m| {
                            m.lookup_count == 0 || !m.stat.is_reg() || m.stat.nlink > 1
                        })
                    })
                    .collect()
            };
            let mut ring = self.reclaim_ring[shard_idx]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !dead.is_empty() {
                ring.retain(|c| !dead.contains(&c.child_ino));
            }
            if ring.capacity() > 256 && ring.len().saturating_mul(4) < ring.capacity() {
                let target = ring.len().max(64);
                ring.shrink_to(target);
            }
        }

        // Each pin transition is counted while holding its shard lock. A sweep
        // releases each shard before visiting the next one, so publishing its
        // sum would lose intervening LOOKUPs or FORGETs and risk underflow.
        report.pinned_inodes = self.pinned_inode_count();

        report
    }

    /// Record a regular-file dentry into the bounded sharded `reclaim_ring` (used when
    /// `metadata_ttl == 0` bypasses `DirCacheShard::children` so proactive reclaim can
    /// still expire cold kernel dentries cleanly).
    pub fn record_file_dentry_for_reclaim(&self, parent_ino: u64, child_ino: u64, name: &str) {
        if child_ino <= 1 || name.is_empty() {
            return;
        }
        let is_eligible_file = {
            let ishard = self.inode_shards[Self::shard_idx(child_ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            ishard.inodes.get(&child_ino).is_some_and(|m| {
                m.lookup_count > 0
                    && m.stat.is_reg()
                    && m.stat.nlink <= 1
                    && !m.unlinked_open()
            })
        };
        if !is_eligible_file {
            return;
        }
        let idx = Self::shard_idx(child_ino);
        let mut ring = self.reclaim_ring[idx]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if ring.len() >= self.reclaim_ring_cap_per_shard {
            ring.pop_front();
        }
        ring.push_back(ReclaimDentry {
            parent_ino,
            child_ino,
            name: name.into(),
            confirmed_in_dir: false,
        });
    }

    /// Spill evicted `DirCacheShard::children` entries into the bounded `reclaim_ring`
    /// strictly OUTSIDE `dir_shards` lock, filtering out non-regular files and forgotten inodes.
    fn record_evicted_file_dentries(&self, evicted: Vec<ReclaimDentry>) {
        if evicted.is_empty() || self.pinned_inode_count() == 0 {
            return;
        }
        let mut by_shard: [Vec<ReclaimDentry>; META_CACHE_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for cand in evicted {
            if cand.child_ino > 1 {
                by_shard[Self::shard_idx(cand.child_ino)].push(cand);
            }
        }
        for (idx, group) in by_shard.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let eligible: Vec<ReclaimDentry> = {
                let ishard = self.inode_shards[idx]
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                group
                    .into_iter()
                    .filter(|c| {
                        ishard.inodes.get(&c.child_ino).is_some_and(|m| {
                            m.lookup_count > 0
                                && m.stat.is_reg()
                                && m.stat.nlink <= 1
                                && !m.unlinked_open()
                        })
                    })
                    .collect()
            };
            if eligible.is_empty() {
                continue;
            }
            let mut ring = self.reclaim_ring[idx]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            for cand in eligible {
                if ring.len() >= self.reclaim_ring_cap_per_shard {
                    ring.pop_front();
                }
                ring.push_back(cand);
            }
        }
    }

    /// Evaluate ALL POSIX safety gates for proactive cold-file kernel dentry reclaim.
    /// Never holds more than one shard lock at a time.
    fn evaluate_reclaim_candidate<F>(
        &self,
        child_ino: u64,
        root_ino: u64,
        now_us: u64,
        min_age_us: u64,
        is_dirty: &mut F,
    ) -> ReclaimVerdict
    where
        F: FnMut(u64) -> bool,
    {
        if child_ino <= 1 || child_ino == root_ino {
            return ReclaimVerdict::DropCandidate;
        }
        let inode_verdict = {
            let ishard = self.inode_shards[Self::shard_idx(child_ino)]
                .read()
                .unwrap_or_else(|p| p.into_inner());
            match ishard.inodes.get(&child_ino) {
                None => ReclaimVerdict::DropCandidate,
                Some(meta) => {
                    if meta.lookup_count == 0 || !meta.stat.is_reg() || meta.stat.nlink > 1 {
                        ReclaimVerdict::DropCandidate
                    } else if meta.has_any_open_handles()
                        || meta.unlinked_open()
                        || now_us.saturating_sub(meta.last_active_us()) < min_age_us
                    {
                        ReclaimVerdict::Defer
                    } else {
                        ReclaimVerdict::Reclaim
                    }
                }
            }
        };
        if inode_verdict != ReclaimVerdict::Reclaim {
            return inode_verdict;
        }
        if self.has_inflight_local_mutation(child_ino) || is_dirty(child_ino) {
            return ReclaimVerdict::Defer;
        }
        ReclaimVerdict::Reclaim
    }

    /// Collect up to `min(pinned_inodes - soft_cap, max_batch)` cold, closed, clean,
    /// single-link regular-file dentries eligible for proactive kernel
    /// `FUSE_NOTIFY_INVAL_ENTRY(force_unhash = true)` reclaim.
    ///
    /// Safety invariants:
    /// - NEVER returns directories, symlinks, root, hardlinks (`nlink > 1`), open files,
    ///   unlinked-open files, dirty/inflight/`pending_enoent` files, or recently-active files
    ///   (`age < min_age`).
    /// - Clears `complete_dirs` for any parent whose cached child entry is removed so
    ///   `lookup_child_complete` can NEVER fabricate false `-ENOENT`.
    /// - Skips any `(parent, name)` whose cached mapping concurrently changed to a different
    ///   inode (preventing cross-generation invalidation of a recreated file or directory).
    pub fn collect_proactive_dentry_reclaims<F>(
        &self,
        root_ino: u64,
        soft_cap: usize,
        min_age: Duration,
        max_batch: usize,
        mut is_dirty: F,
    ) -> Vec<ReclaimDentry>
    where
        F: FnMut(u64) -> bool,
    {
        if soft_cap == 0 || max_batch == 0 {
            return Vec::new();
        }
        let pinned = self.pinned_inode_count();
        if pinned <= soft_cap {
            return Vec::new();
        }
        let excess = pinned - soft_cap;
        let budget = excess.min(max_batch);
        let now_us = monotonic_now_us();
        let effective_min_age = if excess >= PROACTIVE_RECLAIM_PRESSURE_SCALE_MIN_EXCESS {
            if pinned > soft_cap.saturating_add(soft_cap / 2) {
                min_age.min(Duration::from_secs(1))
            } else if pinned > soft_cap.saturating_add(soft_cap / 4) {
                min_age.min(Duration::from_secs(5))
            } else {
                min_age
            }
        } else {
            min_age
        };
        let min_age_us = effective_min_age.as_micros().min(u64::MAX as u128) as u64;
        let start_shard =
            self.reclaim_scan_cursor.fetch_add(1, Ordering::Relaxed) & (META_CACHE_SHARDS - 1);

        let mut out: Vec<ReclaimDentry> = Vec::with_capacity(budget.min(1024));
        let mut seen_children: HashSet<u64> = HashSet::new();

        // Pass 1: drain oldest cold regular-file candidates from `reclaim_ring` shards first
        // (covers evicted huge-directory children and `metadata_ttl == 0` workloads).
        let per_ring_inspect = ((budget.saturating_mul(2)) / META_CACHE_SHARDS).clamp(64, 1024);
        for offset in 0..META_CACHE_SHARDS {
            if out.len() >= budget {
                break;
            }
            let shard_idx = (start_shard + offset) & (META_CACHE_SHARDS - 1);
            let popped: Vec<ReclaimDentry> = {
                let mut ring = self.reclaim_ring[shard_idx]
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let take = ring.len().min(per_ring_inspect);
                ring.drain(..take).collect()
            };
            if popped.is_empty() {
                continue;
            }
            let mut deferred = Vec::new();
            for mut cand in popped {
                if out.len() >= budget {
                    deferred.push(cand);
                    continue;
                }
                if !seen_children.insert(cand.child_ino) {
                    continue;
                }
                match self.evaluate_reclaim_candidate(
                    cand.child_ino,
                    root_ino,
                    now_us,
                    min_age_us,
                    &mut is_dirty,
                ) {
                    ReclaimVerdict::Reclaim => {
                        // P1-10: Atomically check & remove from `dir_shards` under write lock:
                        // - `Some(true)`: exact `child_ino` confirmed & removed (`force_unhash = true` safe).
                        // - `Some(false)`: `(parent, name)` was replaced by a different inode -> skip!
                        // - `None`: `dir_shards` cannot confirm exact `child_ino` -> emit safe
                        //   `FUSE_NOTIFY_INVAL_ENTRY` (`confirmed_in_dir = false`, `force_unhash = false`)!
                        match self.remove_child_if_matches_ino(
                            cand.parent_ino,
                            &cand.name,
                            cand.child_ino,
                        ) {
                            Some(true) => {
                                cand.confirmed_in_dir = true;
                                out.push(cand);
                            }
                            Some(false) => continue,
                            None => {
                                cand.confirmed_in_dir = false;
                                out.push(cand);
                            }
                        }
                    }
                    ReclaimVerdict::DropCandidate => {}
                    ReclaimVerdict::Defer => {
                        deferred.push(cand);
                    }
                }
            }
            if !deferred.is_empty() {
                let mut ring = self.reclaim_ring[shard_idx]
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                for cand in deferred {
                    if ring.len() >= self.reclaim_ring_cap_per_shard {
                        break;
                    }
                    ring.push_back(cand);
                }
            }
        }

        // Pass 2: if still below budget, scan `dir_shards[s].children` round-robin across shards
        // with a per-shard rotating entry cursor and a cross-shard total inspection budget so
        // newly-created/hot files never shadow older cold files and unreclaimable workloads stay
        // strictly bounded per tick.
        let pass2_total_budget = budget.saturating_mul(4).clamp(4096, 65_536);
        let mut pass2_total_inspected = 0usize;
        let mut pass2_shards_visited = 0usize;
        for offset in 0..META_CACHE_SHARDS {
            if out.len() >= budget || pass2_total_inspected >= pass2_total_budget {
                break;
            }
            pass2_shards_visited += 1;
            let shard_idx = (start_shard + offset) & (META_CACHE_SHARDS - 1);
            let need = budget - out.len();
            let rem_inspect = pass2_total_budget - pass2_total_inspected;
            let inspect_limit = need.saturating_mul(4).clamp(128, 8192).min(rem_inspect);

            // A numeric iterator skip is O(position), even with a tiny
            // inspection budget. Seek after the last examined pair instead.
            let cursor = self.reclaim_after[shard_idx]
                .lock().unwrap_or_else(|p| p.into_inner()).clone();
            let snapshot = {
                let dshard = self.dir_shards[shard_idx]
                    .read()
                    .unwrap_or_else(|p| p.into_inner());
                let limit = inspect_limit.min(dshard.child_count);
                if limit == 0 {
                    continue;
                }
                let mut candidates = Vec::with_capacity(limit);
                let start = cursor.as_ref().map_or(0, |(parent, _)| *parent);
                'seek: for (&parent_ino, children) in dshard.children.range(start..) {
                    let lower = match &cursor {
                        Some((parent, name)) if *parent == parent_ino => Excluded(name.as_ref()),
                        _ => Unbounded,
                    };
                    for (name, &(child_ino, _, _)) in children.range::<str, _>((lower, Unbounded)) {
                        candidates.push(ReclaimDentry {
                            parent_ino,
                            child_ino,
                            name: name.as_str().into(),
                            confirmed_in_dir: true,
                        });
                        if candidates.len() == limit {
                            break 'seek;
                        }
                    }
                }
                // Under this same read lock the total is stable, so the
                // wraparound visits each remaining pair at most once.
                if candidates.len() < limit {
                    'wrap: for (&parent_ino, children) in &dshard.children {
                        for (name, &(child_ino, _, _)) in children {
                            candidates.push(ReclaimDentry {
                                parent_ino,
                                child_ino,
                                name: name.as_str().into(),
                                confirmed_in_dir: true,
                            });
                            if candidates.len() == limit {
                                break 'wrap;
                            }
                        }
                    }
                }
                candidates
            };
            pass2_total_inspected += snapshot.len();
            self.reclaim_pass2_entry_cursor[shard_idx].fetch_add(snapshot.len(), Ordering::Relaxed);
            let mut approved = Vec::new();
            let mut last = None;
            for cand in &snapshot {
                if approved.len() >= need {
                    break;
                }
                last = Some(cand);
                if cand.child_ino <= 1 || !seen_children.insert(cand.child_ino) {
                    continue;
                }
                if self.evaluate_reclaim_candidate(
                    cand.child_ino,
                    root_ino,
                    now_us,
                    min_age_us,
                    &mut is_dirty,
                ) == ReclaimVerdict::Reclaim
                {
                    approved.push(cand);
                }
            }
            if let Some(cand) = last {
                *self.reclaim_after[shard_idx].lock().unwrap_or_else(|p| p.into_inner()) =
                    Some((cand.parent_ino, cand.name.clone()));
            }
            if approved.is_empty() {
                continue;
            }

            // Re-verify `(parent_ino, name) -> child_ino` under `dir_shards[shard_idx].write()`,
            // removing matched entries and clearing `complete_dirs` so we never fabricate ENOENT
            // or re-reclaim the same entry on the next tick.
            let mut dshard = self.dir_shards[shard_idx]
                .write()
                .unwrap_or_else(|p| p.into_inner());
            for cand in approved {
                let matched = dshard
                    .children
                    .get(&cand.parent_ino)
                    .and_then(|m| m.get(cand.name.as_ref()))
                    .is_some_and(|&(cur_ino, _, _)| cur_ino == cand.child_ino);
                if !matched {
                    continue;
                }
                let mut removed_child = false;
                let mut empty_parent = false;
                if let Some(m) = dshard.children.get_mut(&cand.parent_ino) {
                    removed_child = m.remove(cand.name.as_ref()).is_some();
                    empty_parent = m.is_empty();
                }
                if removed_child {
                    dshard.child_count = dshard.child_count.saturating_sub(1);
                    dshard.evictions = dshard.evictions.saturating_add(1);
                }
                if empty_parent {
                    dshard.children.remove(&cand.parent_ino);
                    dshard.forgotten_before.remove(&cand.parent_ino);
                }
                dshard.complete_dirs.remove(&cand.parent_ino);
                out.push(cand.clone());
            }
        }
        if pass2_shards_visited > 1 && pass2_shards_visited < META_CACHE_SHARDS {
            self.reclaim_scan_cursor
                .fetch_add(pass2_shards_visited - 1, Ordering::Relaxed);
        }

        out
    }

    /// Check `(parent_ino, name)` in `dir_shards`:
    /// - `Some(true)`: present and matched `expected_child_ino` (removed atomically).
    /// - `Some(false)`: present with a different inode (replaced; do NOT reclaim).
    /// - `None`: absent from `dir_shards` (cannot confirm exact `child_ino`).
    fn remove_child_if_matches_ino(
        &self,
        parent_ino: u64,
        name: &str,
        expected_child_ino: u64,
    ) -> Option<bool> {
        let mut dshard = self.dir_shards[Self::shard_idx(parent_ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        Self::remove_matching_child(&mut dshard, parent_ino, name, expected_child_ino)
    }

    /// A pressure revalidation may end without installing the RPC result.
    /// Discard only the observed child and fence any prior in-flight listing.
    pub(super) fn discard_lookup_hit(&self, parent: u64, name: &str, child: u64) {
        let mut shard = self.dir_shards[Self::shard_idx(parent)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if Self::remove_matching_child(&mut shard, parent, name, child) == Some(true) {
            shard.bump_dir_gen(parent);
            if let Some(snap) = shard.snapshots.remove(&parent) {
                shard.snapshot_entry_count = shard.snapshot_entry_count.saturating_sub(snap.entries.len());
            }
        }
    }

    fn remove_matching_child(
        dshard: &mut DirCacheShard,
        parent_ino: u64,
        name: &str,
        expected_child_ino: u64,
    ) -> Option<bool> {
        let cur_ino = dshard
            .children
            .get(&parent_ino)
            .and_then(|m| m.get(name))
            .map(|&(ino, _, _)| ino)?;
        if cur_ino != expected_child_ino {
            return Some(false);
        }
        let mut removed_child = false;
        let mut empty_parent = false;
        if let Some(m) = dshard.children.get_mut(&parent_ino) {
            removed_child = m.remove(name).is_some();
            empty_parent = m.is_empty();
        }
        if removed_child {
            dshard.child_count = dshard.child_count.saturating_sub(1);
            dshard.evictions = dshard.evictions.saturating_add(1);
        }
        if empty_parent {
            dshard.children.remove(&parent_ino);
            dshard.forgotten_before.remove(&parent_ino);
        }
        dshard.complete_dirs.remove(&parent_ino);
        Some(true)
    }

    #[cfg(test)]
    pub fn backdate_inode_activity_for_test(&self, ino: u64, age: Duration) {
        let age_us = age.as_micros().min(u64::MAX as u128) as u64;
        let mut shard = self.inode_shards[Self::shard_idx(ino)]
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(meta) = shard.inodes.get_mut(&ino) {
            meta.fetched_at_us = meta.fetched_at_us.saturating_sub(age_us);
            meta.last_active_delta_ds = 0;
        }
    }

    #[cfg(test)]
    pub fn reclaim_ring_len(&self) -> usize {
        self.reclaim_ring
            .iter()
            .map(|r| r.lock().unwrap_or_else(|p| p.into_inner()).len())
            .sum()
    }

    #[cfg(test)]
    pub fn total_dir_entry_count(&self) -> usize {
        self.dir_shards
            .iter()
            .map(|s| s.read().unwrap_or_else(|p| p.into_inner()).child_count)
            .sum()
    }

    #[cfg(test)]
    pub fn recent_local_mutations_shard_len(&self, ino: u64) -> usize {
        self.recent_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    #[cfg(test)]
    pub fn backdate_local_mutation_for_test(&self, ino: u64, age: Duration) {
        let mut map = self.recent_local_mutations[Self::shard_idx(ino)]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get_mut(&ino) {
            if let Some(earlier) = Instant::now().checked_sub(age) {
                entry.1 = earlier;
            }
        }
    }

    #[cfg(test)]
    pub fn shard_unpinned_count(&self, ino: u64) -> usize {
        self.inode_shards[Self::shard_idx(ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .unpinned.len()
    }

    #[cfg(test)]
    pub fn dir_shard_child_count(&self, parent_ino: u64) -> usize {
        self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .child_count
    }

    #[cfg(test)]
    pub fn dir_children_len(&self, parent_ino: u64) -> usize {
        self.dir_shards[Self::shard_idx(parent_ino)]
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .children
            .get(&parent_ino)
            .map_or(0, BTreeMap::len)
    }
}

fn evict_inode_shard(
    shard: &mut InodeShard,
    cap: usize,
    now_us: u64,
    global_pinned: &AtomicUsize,
    min_unpinned: usize,
) -> Vec<u64> {
    // O(1) short-circuit when fewer than `min_unpinned` cached inodes in this shard are unpinned:
    // eliminates repeated O(N) scans + sorts across thousands of pinned inodes just to evict
    // 1–2 unpinned entries on the hot insert path.
    if shard.unpinned.len() < min_unpinned.max(1) {
        return Vec::new();
    }

    // Bound both work and scratch irrespective of the number of pinned
    // inodes in this shard. Keep expiry priority, then evict oldest fresh
    // candidates within the rotating sample. Always recheck pins on removal.
    let mut candidates = Vec::new();
    next_candidates(&shard.unpinned, shard.eviction_cursor, &mut candidates);
    if let Some(&last) = candidates.last() {
        shard.eviction_cursor = last;
    }
    let mut fresh = Vec::new();
    let mut evicted = Vec::new();
    for ino in candidates {
        if let Some(meta) = shard.inodes.get(&ino) {
            if meta.is_fresh_at_us(now_us) {
                fresh.push((ino, meta.fetched_at_us));
            } else if shard.evict_unpinned(ino, global_pinned) {
                evicted.push(ino);
            }
        }
    }
    if shard.inodes.len() < cap || fresh.is_empty() {
        return evicted;
    }
    let to_drop = shard.inodes.len().saturating_sub(cap * 3 / 4).min(fresh.len());
    if fresh.len() > to_drop {
        fresh.select_nth_unstable_by_key(to_drop, |&(_, ts)| ts);
    }
    for (ino, _) in fresh.into_iter().take(to_drop) {
        if shard.evict_unpinned(ino, global_pinned) {
            evicted.push(ino);
        }
    }
    evicted
}

fn insert_complete_dir(
    shard: &mut DirCacheShard,
    dir_ino: u64,
    expires_at: Instant,
    now: Instant,
    cap: usize,
) {
    if shard.complete_dirs.len() >= cap && !shard.complete_dirs.contains_key(&dir_ino) {
        let mut candidates: Vec<_> = shard.complete_dirs.iter()
            .take(DIRECTORY_SWEEP_BATCH)
            .map(|(&ino, &exp)| (ino, exp))
            .collect();
        let to_drop = (cap / 4).max(1).min(candidates.len());
        if candidates.len() > to_drop {
            candidates.select_nth_unstable_by_key(to_drop, |&(_, exp)| exp);
        }
        for (i, (ino, exp)) in candidates.into_iter().enumerate() {
            if i < to_drop || exp <= now {
                shard.complete_dirs.remove(&ino);
            }
        }
    }
    shard.complete_dirs.insert(dir_ino, expires_at);
}

fn evict_symlink_shard(shard: &mut InodeShard, cap: usize, now_us: u64, ttl_us: u64) {
    shard
        .symlinks
        .retain(|_, (_, ts_us)| now_us.saturating_sub(*ts_us) < ttl_us);
    if shard.symlinks.len() < cap {
        return;
    }
    let target = ((cap * 3) / 4).min(cap.saturating_sub(1));
    let mut candidates: Vec<(u64, u64)> = shard
        .symlinks
        .iter()
        .map(|(&ino, &(_, ts_us))| (ino, ts_us))
        .collect();
    candidates.sort_unstable_by_key(|&(_, ts_us)| ts_us);
    let to_drop = shard.symlinks.len().saturating_sub(target);
    for (ino, _) in candidates.into_iter().take(to_drop) {
        shard.symlinks.remove(&ino);
    }
}

fn evict_dir_snapshots(
    shard: &mut DirCacheShard,
    max_snaps: usize,
    max_entries: usize,
    now: Instant,
) {
    // First pass: sweep expired snapshots.
    let mut remaining_entries = 0usize;
    shard.snapshots.retain(|_, snap| {
        if snap.is_fresh(now) {
            remaining_entries = remaining_entries.saturating_add(snap.entries.len());
            true
        } else {
            false
        }
    });
    shard.snapshot_entry_count = remaining_entries;

    if shard.snapshots.len() < max_snaps && shard.snapshot_entry_count <= max_entries {
        return;
    }

    // Second pass: drop oldest snapshots until strictly below both count & entry limits.
    let mut candidates: Vec<(u64, Instant)> = shard
        .snapshots
        .iter()
        .map(|(&ino, s)| (ino, s.fetched_at))
        .collect();
    candidates.sort_unstable_by_key(|&(_, ts)| ts);

    let target_snaps = ((max_snaps * 3) / 4).min(max_snaps.saturating_sub(1));
    for (ino, _) in candidates {
        if shard.snapshots.len() <= target_snaps && shard.snapshot_entry_count <= max_entries {
            break;
        }
        if let Some(removed) = shard.snapshots.remove(&ino) {
            shard.snapshot_entry_count = shard
                .snapshot_entry_count
                .saturating_sub(removed.entries.len());
        }
    }
}

/// Maximum evicted child dentries harvested into `reclaim_ring` per single shard eviction call.
const MAX_HARVEST_PER_DIR_EVICT: usize = 8192;

/// Free at most one bounded batch for ordinary inserts. Bulk directory
/// replacement can require more entries, but never an all-parents scratch Vec.
fn evict_large_directory_batch(
    shard: &mut DirCacheShard,
    protected: Option<u64>,
    mut remaining: usize,
    evicted_out: &mut Vec<ReclaimDentry>,
) {
    while remaining > 0 {
        let Some(parent) = shard.children.keys().copied().find(|p| Some(*p) != protected) else {
            break;
        };
        let children = shard.children.get_mut(&parent).expect("selected parent");
        while remaining > 0 {
            let Some((name, (child_ino, _, _))) = children.pop_first() else { break };
            if evicted_out.len() < MAX_HARVEST_PER_DIR_EVICT {
                evicted_out.push(ReclaimDentry {
                    parent_ino: parent,
                    child_ino,
                    name: name.into_boxed_str(),
                    confirmed_in_dir: false,
                });
            }
            remaining -= 1;
            shard.child_count = shard.child_count.saturating_sub(1);
        }
        if children.is_empty() {
            shard.children.remove(&parent);
            shard.forgotten_before.remove(&parent);
        }
        shard.complete_dirs.remove(&parent);
    }
}

/// Evict children from **OTHER** parents (`p != protected_parent`) until
/// `shard.child_count + needed <= cap`, clearing `complete_dirs` for every evicted parent
/// and harvesting evicted `(parent_ino, child_ino, name)` entries for proactive dentry reclaim.
fn evict_other_dir_children_for_budget(
    shard: &mut DirCacheShard,
    cap: usize,
    needed: usize,
    protected_parent: u64,
    now: Instant,
    evicted_out: &mut Vec<ReclaimDentry>,
) {
    if shard.child_count.saturating_add(needed) <= cap {
        return;
    }
    if cap > DIRECTORY_SWEEP_BATCH {
        let excess = shard.child_count.saturating_add(needed).saturating_sub(cap);
        evict_large_directory_batch(shard, Some(protected_parent), excess, evicted_out);
        return;
    }
    // Pass 1: sweep expired entries from OTHER parents only.
    let mut remaining = 0usize;
    let mut invalidated_parents = Vec::new();
    shard.children.retain(|&p, map| {
        if p == protected_parent {
            remaining += map.len();
            return !map.is_empty();
        }
        let before = map.len();
        map.retain(|name, &mut (child_ino, ts, ttl)| {
            let keep = !ttl.is_zero() && now.saturating_duration_since(ts) < ttl;
            if !keep && evicted_out.len() < MAX_HARVEST_PER_DIR_EVICT {
                evicted_out.push(ReclaimDentry {
                    parent_ino: p,
                    child_ino,
                    name: name.as_str().into(),
                    confirmed_in_dir: false,
                });
            }
            keep
        });
        if map.len() < before {
            invalidated_parents.push(p);
        }
        remaining += map.len();
        !map.is_empty()
    });
    for p in invalidated_parents {
        shard.complete_dirs.remove(&p);
        if !shard.children.contains_key(&p) {
            shard.forgotten_before.remove(&p);
        }
    }
    shard.child_count = remaining;

    if shard.child_count.saturating_add(needed) <= cap {
        return;
    }

    // Pass 2: drop OTHER parents until budget fits, clearing `complete_dirs` for each evicted parent.
    let other_parents: Vec<u64> = shard
        .children
        .keys()
        .copied()
        .filter(|&p| p != protected_parent)
        .collect();
    for p in other_parents {
        if shard.child_count.saturating_add(needed) <= cap {
            break;
        }
        if let Some(m) = shard.children.remove(&p) {
            shard.forgotten_before.remove(&p);
            shard.child_count = shard.child_count.saturating_sub(m.len());
            shard.complete_dirs.remove(&p);
            for (name, (child_ino, _, _)) in m {
                if evicted_out.len() >= MAX_HARVEST_PER_DIR_EVICT {
                    break;
                }
                evicted_out.push(ReclaimDentry {
                    parent_ino: p,
                    child_ino,
                    name: name.into_boxed_str(),
                    confirmed_in_dir: false,
                });
            }
        }
    }
}

fn evict_dir_children(
    shard: &mut DirCacheShard,
    cap: usize,
    now: Instant,
    evicted_out: &mut Vec<ReclaimDentry>,
) {
    if cap > DIRECTORY_SWEEP_BATCH {
        evict_large_directory_batch(shard, None, DIRECTORY_SWEEP_BATCH, evicted_out);
        return;
    }
    let mut remaining = 0usize;
    let mut invalidated_parents = Vec::new();
    shard.children.retain(|&parent_ino, map| {
        let before = map.len();
        map.retain(|name, &mut (child_ino, ts, ttl)| {
            let keep = !ttl.is_zero() && now.saturating_duration_since(ts) < ttl;
            if !keep && evicted_out.len() < MAX_HARVEST_PER_DIR_EVICT {
                evicted_out.push(ReclaimDentry {
                    parent_ino,
                    child_ino,
                    name: name.as_str().into(),
                    confirmed_in_dir: false,
                });
            }
            keep
        });
        if map.len() < before {
            invalidated_parents.push(parent_ino);
        }
        remaining += map.len();
        !map.is_empty()
    });
    for p in invalidated_parents {
        shard.complete_dirs.remove(&p);
        if !shard.children.contains_key(&p) {
            shard.forgotten_before.remove(&p);
        }
    }
    shard.child_count = remaining;
    if shard.child_count >= cap {
        // Safety invariant: any capacity-driven dentry eviction clears `complete_dirs` in this shard.
        shard.complete_dirs.clear();
        // Amortized clear of half the parents in this shard to stay strictly bounded.
        let drop_parents: Vec<u64> = shard
            .children
            .keys()
            .take((shard.children.len() / 2).max(1))
            .copied()
            .collect();
        for p in drop_parents {
            if let Some(m) = shard.children.remove(&p) {
                shard.forgotten_before.remove(&p);
                shard.child_count = shard.child_count.saturating_sub(m.len());
                for (name, (child_ino, _, _)) in m {
                    if evicted_out.len() >= MAX_HARVEST_PER_DIR_EVICT {
                        break;
                    }
                    evicted_out.push(ReclaimDentry {
                        parent_ino: p,
                        child_ino,
                        name: name.into_boxed_str(),
                        confirmed_in_dir: false,
                    });
                }
            }
        }
    }
}

fn evict_dir_negatives(shard: &mut DirCacheShard, cap: usize, now: Instant) {
    let mut remaining = 0usize;
    shard.negatives.retain(|_, map| {
        map.retain(|_, &mut exp| now < exp);
        remaining += map.len();
        !map.is_empty()
    });
    shard.neg_count = remaining;
    if shard.neg_count >= cap {
        shard.negatives.clear();
        shard.neg_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stat(ino: u64, size: u64) -> FileStat {
        FileStat {
            ino,
            kind: "file".to_string(),
            size,
            mode: libc::S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 100,
            mtime_ns: 200,
            ctime_ns: 200,
            blocks: Some(size.div_ceil(512)),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    #[test]
    fn maintenance_preserves_pin_transitions_after_a_shard_was_visited() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let first = META_CACHE_SHARDS as u64;
        let last = first * 2 - 1;
        let ttl = Duration::from_secs(30);
        cache.upsert_inode_and_inc_lookup(sample_stat(last, 0), 1, ttl, 1);
        cache.note_local_write(last, 1, 201);
        // The dirty check for the last shard runs after releasing the first
        // shard. Inject the same interleaving as a racing LOOKUP or FORGET.
        for add in [true, false] {
            let mut visits = 0;
            let report = cache.run_maintenance(|ino| {
                assert_eq!(ino, last);
                visits += 1;
                if add {
                    cache.upsert_inode_and_inc_lookup(sample_stat(first, 0), 1, ttl, 1);
                } else {
                    cache.dec_lookup(first, 1);
                }
                true
            });
            assert_eq!(visits, 1);
            let expected = 1 + usize::from(add);
            assert_eq!(cache.is_pinned_inode(first), add);
            assert_eq!(cache.pinned_inode_count(), expected);
            assert_eq!(report.pinned_inodes, expected);
        }
        cache.dec_lookup(last, 1);
        assert_eq!(cache.pinned_inode_count(), 0);
    }

    #[test]
    fn large_cache_maintenance_rotates_without_scanning_pinned_inodes() {
        let cache = Arc::new(MetaCache::new(MetaCacheConfig {
            max_inodes: 100_000_000,
            max_dir_entries: 5000 * META_CACHE_SHARDS,
            ..Default::default()
        }));
        let metrics = crate::v2::metrics::FuseV2Metrics::new();
        metrics.attach_cache(&cache);
        let ttl = Duration::from_secs(300);
        // Stress one shard. The configured limit must not allocate 100M slots.
        for i in 1..=6000 {
            cache.upsert_inode_and_inc_lookup(sample_stat(i * 64, 1), 1, ttl, 1);
        }
        cache.run_maintenance(|_| panic!("plain pinned entries need no dirty probe"));
        assert_eq!(cache.snapshot().maintenance_inspected, 0);
        for i in 1..=4200 {
            cache.note_local_write(i * 64, 9, 777);
        }
        let report = cache.run_maintenance(|ino| ino == 64);
        assert_eq!(report.compacted_cold, INODE_SWEEP_BATCH - 1);
        assert_eq!(report.cold_inodes, 4200 - INODE_SWEEP_BATCH + 1);
        assert_eq!(cache.snapshot().maintenance_inspected, INODE_SWEEP_BATCH as u64);
        assert_eq!(cache.run_maintenance(|_| false).cold_inodes, 0);
        assert_eq!(cache.get_fresh_inode(64).unwrap().stat.size, 9);
        cache.invalidate_inode(64);
        assert!(cache.get_fresh_inode(64).is_none());
        cache.note_open(64, false);
        assert!(!cache.dec_lookup(64, 1));
        assert_eq!(cache.reclaim_inline_unpinned_for_hard_cap(64), 0);
        cache.note_release(64, false);
        assert_eq!(cache.reclaim_inline_unpinned_for_hard_cap(64), 1);
        assert!(!cache.has_inode(64));
        assert_eq!(cache.cached_cold_inode_count(), 0);
        for i in 0..5000 {
            cache.put_child(1, format!("private-{i}"), i+2, ttl);
        }
        cache.mark_dir_complete_with_ttl(1, ttl);
        cache.put_child(1, "new".to_owned(), 42, ttl);
        assert!(!cache.is_dir_complete(1));
        cache.put_negative(1, "missing".into(), ttl);
        assert_eq!(cache.lookup_child(1, "new"), DirLookupResult::Hit(42));
        assert_eq!(cache.lookup_child(1, "missing"), DirLookupResult::Negative);
        assert_eq!(cache.lookup_child_complete(1, "never").0, DirLookupResult::Miss);
        let text = metrics.render_prometheus();
        assert!(!text.contains("private-"));
        for (metric, expected) in [
            ("inodes", 5999),
            ("pinned_inodes", 5999),
            ("cold_inodes", 0),
            ("positive_names", 5001 - DIRECTORY_SWEEP_BATCH),
            ("negative_names", 1),
            ("name_evictions_total", DIRECTORY_SWEEP_BATCH),
            ("inode_evictions_total", 1),
            ("inode_invalidations_total", 1),
            ("fresh_attr_hits_total", 1),
            ("fresh_attr_misses_total", 1),
            ("fresh_name_hits_total", 1),
            ("fresh_negative_hits_total", 1),
            ("fresh_name_misses_total", 1),
        ] {
            let line = format!("dtfs_fuse_meta_cache_{metric} {expected}");
            assert!(text.lines().any(|v| v == line), "{line}");
        }
        cache.invalidate_dir(1);
        assert_eq!(cache.snapshot().invalidated_names, (5001 - DIRECTORY_SWEEP_BATCH) as u64);
        assert!(cache.dec_lookup(128, 1));
        assert_eq!(cache.pinned_inode_count(), 5998);
        assert_eq!(cache.snapshot().pinned, 5998);
        let unpinned = MetaCache::new(MetaCacheConfig {
            max_inodes: 5000 * META_CACHE_SHARDS,
            ..Default::default()
        });
        for i in 0..5000 {
            unpinned.upsert_inode(sample_stat((i + 1) * 64, 1), 1, Duration::ZERO);
        }
        let (_, removed) = unpinned.upsert_inode_and_inc_lookup_returning_evicted(
            sample_stat(5001 * 64, 1), 1, ttl, 1,
        );
        assert_eq!(removed.len(), INODE_SWEEP_BATCH);
        assert_eq!(unpinned.snapshot().pinned, 1);
        assert_eq!(unpinned.cached_inode_count(), 5001 - INODE_SWEEP_BATCH);
    }

    #[test]
    fn meta_cache_sharding_xattr_and_dir_negatives() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 1024,
            max_dir_entries: 1024,
            max_negatives: 256,
            ..Default::default()
        });

        let stat = sample_stat(77, 1024);
        cache.upsert_inode(stat, 5, Duration::from_secs(10));
        cache.put_xattr(77, "user.sha256".into(), Some(b"deadbeef".to_vec()), 5);
        cache.put_xattr(77, "security.capability".into(), None, 5);

        assert_eq!(
            cache.get_xattr(77, "user.sha256"),
            Some(Some(b"deadbeef".to_vec()))
        );
        assert_eq!(cache.get_xattr(77, "security.capability"), Some(None));

        // Local write invalidates user.sha256 and raises effective size
        cache.note_local_write(77, 4096, 999);
        assert_eq!(cache.get_xattr(77, "user.sha256"), None);
        let eff = cache.get_fresh_inode(77).unwrap().effective_stat();
        assert_eq!(eff.size, 4096);
        assert_eq!(eff.mtime_ns, 999);

        // Unlink while open defers discard until last release
        cache.note_open(77, false);
        assert!(cache.mark_unlinked(77));
        assert_eq!(cache.note_release(77, false), (0, 0, true));

        // Directory positive / negative cache
        cache.put_child(1, "hello.txt".into(), 77, Duration::from_secs(10));
        assert_eq!(cache.lookup_child(1, "hello.txt"), DirLookupResult::Hit(77));
        cache.remove_child(1, "hello.txt", true);
        assert_eq!(
            cache.lookup_child(1, "hello.txt"),
            DirLookupResult::Negative
        );
        // Remote creation invalidation (`record_negative = false`) must clear the negative cache entry
        cache.remove_child(1, "hello.txt", false);
        assert_eq!(cache.lookup_child(1, "hello.txt"), DirLookupResult::Miss);

        // Snapshot with stable u64 cookies
        let entries = vec![CompactDirEntry {
            cookie: 10,
            ino: 100,
            name: "a".into(),
            dtype: libc::DT_REG,
        }];
        cache.put_dir_snapshot(1, entries, Duration::from_secs(5));
        let snap = cache.get_dir_snapshot(1).unwrap();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].cookie, 10);
    }

    #[tokio::test]
    async fn meta_cache_per_inode_barrier_works_without_holding_shard_lock() {
        let cache = Arc::new(MetaCache::new(MetaCacheConfig::default()));
        let b1 = cache.inode_barrier(42);
        let b2 = cache.inode_barrier(42);
        assert!(Arc::ptr_eq(&b1, &b2));
        let _guard = b1.write().await;
        // Shard lock must NOT be held while barrier mutex is held
        cache.upsert_inode(sample_stat(42, 10), 1, Duration::from_secs(5));
        assert!(cache.get_fresh_inode(42).is_some());
    }

    #[test]
    fn meta_cache_eviction_bounds_unpinned_entries() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 128, // 16 per shard floor -> max 1024 across 64 shards
            ..Default::default()
        });
        // Insert 100 inodes into shard 0 (multiples of 64)
        for i in 0..100u64 {
            cache.upsert_inode(sample_stat(i * 64, 64), 1, Duration::from_secs(60));
        }
        assert!(cache.cached_inode_count() <= 32);
    }

    #[test]
    fn dec_lookup_returns_forgotten_and_prunes_dir_caches_and_idle_barriers() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let ino = 128u64;
        cache.upsert_inode_and_inc_lookup(sample_stat(ino, 0), 1, Duration::from_secs(30), 2);
        cache.put_child(ino, "child".into(), 999, Duration::from_secs(30));
        cache.put_negative(ino, "missing".into(), Duration::from_secs(30));
        cache.put_dir_snapshot(
            ino,
            vec![CompactDirEntry {
                cookie: 1,
                ino: 999,
                name: "child".into(),
                dtype: libc::DT_REG,
            }],
            Duration::from_secs(30),
        );

        // First forget drops lookup_count 2 -> 1: NOT forgotten yet.
        assert!(!cache.dec_lookup(ino, 1));
        assert!(cache.get_inode_any(ino).is_some());
        assert!(cache.get_dir_snapshot(ino).is_some());

        // Second forget drops lookup_count 1 -> 0: forgotten & pruned!
        assert!(cache.dec_lookup(ino, 1));
        assert!(cache.get_inode_any(ino).is_none());
        assert!(cache.get_dir_snapshot(ino).is_none());
        assert_eq!(cache.lookup_child_any(ino, "child"), None);
        assert_eq!(cache.lookup_child(ino, "missing"), DirLookupResult::Miss);
        assert_eq!(cache.detached_barrier_count(), 0);

        // Active detached barrier is preserved while held, then pruned once released.
        let b = cache.inode_barrier(256);
        assert_eq!(cache.detached_barrier_count(), 1);
        assert!(cache.dec_lookup(256, 1));
        assert_eq!(cache.detached_barrier_count(), 1, "in-use barrier must stay");
        drop(b);
        cache.prune_idle_barriers();
        assert_eq!(cache.detached_barrier_count(), 0, "idle barrier must be pruned");
    }

    #[test]
    fn dir_snapshots_are_strictly_bounded_per_shard() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 1024,
            ..Default::default()
        });
        // All multiples of 64 land on shard 0.
        for i in 1..=64u64 {
            let dir_ino = i * 64;
            cache.put_dir_snapshot(
                dir_ino,
                vec![CompactDirEntry {
                    cookie: 1,
                    ino: dir_ino + 1,
                    name: "f".into(),
                    dtype: libc::DT_REG,
                }],
                Duration::from_secs(60),
            );
        }
        assert!(
            cache.cached_snapshot_count() <= 4,
            "snapshot count {} exceeded shard cap",
            cache.cached_snapshot_count()
        );
    }

    #[test]
    fn lookup_child_any_atomic_upsert_and_local_mtime_only() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        // Zero-TTL child is Miss via lookup_child, but still visible via lookup_child_any!
        cache.put_child(1, "stale.txt".into(), 55, Duration::ZERO);
        assert_eq!(cache.lookup_child(1, "stale.txt"), DirLookupResult::Miss);
        assert_eq!(cache.lookup_child_any(1, "stale.txt"), Some(55));

        // Atomic upsert_inode_and_inc_lookup pins immediately even with Duration::ZERO TTL.
        let meta = cache.upsert_inode_and_inc_lookup(sample_stat(55, 100), 1, Duration::ZERO, 1);
        assert_eq!(meta.lookup_count, 1);
        assert!(meta.is_pinned());

        // clear_local_mtime_only preserves local_size.
        cache.note_local_write(55, 4096, 9999);
        cache.clear_local_mtime_only(55);
        let after = cache.get_inode_any(55).unwrap();
        assert_eq!(after.local_size(), Some(4096));
        assert_eq!(after.local_mtime_ns(), None);

        // clear_unlinked_open cancels deferred discard on release.
        cache.note_open(55, false);
        assert!(cache.mark_unlinked(55));
        cache.clear_unlinked_open(55);
        assert_eq!(cache.note_release(55, false), (0, 0, false));
    }

    #[test]
    fn passthrough_and_cached_open_accounting_enforces_mutual_exclusion() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(88, 4096), 1, Duration::from_secs(10));

        assert!(cache.can_start_new_passthrough(88));
        cache.note_open_mode(88, false, OpenIoMode::Passthrough, Some((1001, 7)));
        assert!(!cache.can_start_new_passthrough(88));
        assert!(cache.has_active_passthrough(88));

        // Second concurrent RO open reuses the exact same backing_id (7).
        assert_eq!(cache.try_reuse_passthrough(88), Some(7));

        // Releasing first handle keeps backing_id alive (returns None for close_pt_owner).
        let (r1, w1, _, close1) = cache.note_release_mode(88, false, OpenIoMode::Passthrough);
        assert_eq!((r1, w1, close1), (1, 0, None));
        assert!(cache.has_active_passthrough(88));

        // Releasing final passthrough handle returns owner_fh (1001) to close in kernel.
        let (r2, w2, _, close2) = cache.note_release_mode(88, false, OpenIoMode::Passthrough);
        assert_eq!((r2, w2, close2), (0, 0, Some(1001)));
        assert!(!cache.has_active_passthrough(88));
        assert!(cache.can_start_new_passthrough(88));

        // Once opened cached, passthrough cannot be entered until cached handle closes.
        cache.note_open_mode(88, false, OpenIoMode::Cached, None);
        assert!(!cache.can_start_new_passthrough(88));
        assert_eq!(cache.try_reuse_passthrough(88), None);
    }

    fn sample_dir_stat(ino: u64, nlink: u32, mtime_ns: u64) -> FileStat {
        FileStat {
            ino,
            kind: "dir".to_string(),
            size: 0,
            mode: libc::S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            nlink,
            atime_ns: mtime_ns,
            mtime_ns,
            ctime_ns: mtime_ns,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: 0,
        }
    }

    #[test]
    fn note_local_dir_mutation_updates_inplace_without_marking_stale() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_dir_stat(10, 2, 1000), 1, Duration::from_secs(30));

        // Create file inside dir: nlink stays 2, mtime/ctime advance, stays fresh, flag set.
        cache.note_local_dir_mutation(10, 0, 2000);
        let m = cache.get_fresh_inode(10).expect("dir must remain fresh");
        assert!(m.local_dir_mutated());
        assert_eq!(m.stat.nlink, 2);
        assert_eq!(m.stat.mtime_ns, 2000);
        assert_eq!(m.stat.ctime_ns, 2000);

        // mkdir increments nlink 2 -> 3.
        cache.note_local_dir_mutation(10, 1, 3000);
        let m = cache.get_fresh_inode(10).unwrap();
        assert_eq!(m.stat.nlink, 3);
        assert_eq!(m.stat.mtime_ns, 3000);

        // rmdir decrements nlink 3 -> 2, and never drops below 2.
        cache.note_local_dir_mutation(10, -1, 4000);
        assert_eq!(cache.get_fresh_inode(10).unwrap().stat.nlink, 2);
        cache.note_local_dir_mutation(10, -5, 5000);
        assert_eq!(cache.get_fresh_inode(10).unwrap().stat.nlink, 2);

        // Authoritative server upsert absorbs stats and clears `local_dir_mutated`.
        let absorbed = cache.upsert_inode(sample_dir_stat(10, 2, 5100), 2, Duration::from_secs(30));
        assert!(!absorbed.local_dir_mutated());
        assert_eq!(absorbed.stat.mtime_ns, 5100);

        // Explicit invalidate_dir / invalidate_inode clears `local_dir_mutated`.
        cache.note_local_dir_mutation(10, 0, 6000);
        assert!(cache.get_inode_any(10).unwrap().local_dir_mutated());
        cache.invalidate_dir(10);
        assert!(!cache.get_inode_any(10).unwrap().local_dir_mutated());

        cache.note_local_dir_mutation(10, 0, 7000);
        assert!(cache.get_inode_any(10).unwrap().local_dir_mutated());
        cache.invalidate_inode(10);
        assert!(!cache.get_inode_any(10).unwrap().local_dir_mutated());
        assert!(cache.get_fresh_inode(10).is_none());
    }

    #[test]
    fn complete_dirs_lifecycle_and_safety_invariants() {
        // Minimal max_dir_entries so shard cap is 32 entries.
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 64,
            default_ttl: Duration::from_secs(30),
            ..Default::default()
        });
        let dir = 64u64; // shard 0
        cache.upsert_inode(sample_dir_stat(dir, 2, 100), 1, Duration::from_secs(30));

        assert!(!cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "missing"),
            (DirLookupResult::Miss, false)
        );

        // Mark complete -> absent names resolve to negative hit without RPC.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Negative, true)
        );

        // Local insert preserves completeness and serves positive hit.
        cache.put_child(dir, "a.txt".into(), 101, Duration::from_secs(30));
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Hit(101), false)
        );
        assert_eq!(
            cache.lookup_child_complete(dir, "b.txt"),
            (DirLookupResult::Negative, true)
        );

        // Local remove preserves completeness and returns negative again.
        cache.remove_child(dir, "a.txt", false);
        assert!(cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Negative, true)
        );

        // invalidate_dir clears completeness.
        cache.invalidate_dir(dir);
        assert!(!cache.is_dir_complete(dir));
        assert_eq!(
            cache.lookup_child_complete(dir, "a.txt"),
            (DirLookupResult::Miss, false)
        );

        // invalidate_inode also clears completeness.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        cache.invalidate_inode(dir);
        assert!(!cache.is_dir_complete(dir));

        // clear_all_complete_dirs clears completeness across all shards.
        cache.mark_dir_complete(dir);
        cache.mark_dir_complete(dir + 1);
        cache.clear_all_complete_dirs();
        assert!(!cache.is_dir_complete(dir));
        assert!(!cache.is_dir_complete(dir + 1));

        // Capacity eviction in shard 0 clears completeness on shard 0.
        cache.mark_dir_complete(dir);
        assert!(cache.is_dir_complete(dir));
        for i in 0..40u64 {
            cache.put_child(dir, format!("f_{i}"), 1000 + i, Duration::from_secs(30));
        }
        assert!(
            !cache.is_dir_complete(dir),
            "dentry capacity eviction must clear complete_dirs"
        );
    }

    #[test]
    fn no_security_xattrs_set_hit_and_clear_invariants() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(55, 128), 1, Duration::from_secs(30));
        assert!(!cache.has_no_security_xattrs(55));

        cache.set_no_security_xattrs(55, true);
        assert!(cache.has_no_security_xattrs(55));

        // Positive security.* xattr clears flag; mark_no_security_xattrs_if_absent respects it.
        cache.put_xattr(55, "security.capability".into(), Some(vec![1, 2, 3]), 1);
        assert!(!cache.has_no_security_xattrs(55));
        cache.mark_no_security_xattrs_if_absent(55);
        assert!(!cache.has_no_security_xattrs(55));

        // invalidate_xattrs clears both xattrs and no_security_xattrs.
        cache.invalidate_xattrs(55);
        assert!(!cache.has_no_security_xattrs(55));
        cache.mark_no_security_xattrs_if_absent(55);
        assert!(cache.has_no_security_xattrs(55));

        // invalidate_inode clears no_security_xattrs.
        cache.invalidate_inode(55);
        assert!(!cache.has_no_security_xattrs(55));

        // clear_all_no_security_xattrs clears across shards (RecallToShared / clear_clean_meta).
        cache.upsert_inode(sample_stat(56, 64), 1, Duration::from_secs(30));
        cache.set_no_security_xattrs(55, true);
        cache.set_no_security_xattrs(56, true);
        cache.clear_all_no_security_xattrs();
        assert!(!cache.has_no_security_xattrs(55));
        assert!(!cache.has_no_security_xattrs(56));
    }

    #[test]
    fn retained_refill_rejects_old_replies_and_drains_only_old_names() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let ttl = Duration::from_secs(30);
        let refill = |stat, version, delta| {
            cache.upsert_inode_with_server_gen_guarded(
                stat, 1, version, ttl, delta, None, true,
            ).0
        };
        let forget = |ino| cache.finish_forget(ino, Some(1), || Some(1));
        let mut current = sample_stat(64, 100);
        current.xattr_hint = XATTR_HINT_NONE;
        refill(current.clone(), 10, 1);
        assert!(forget(64));

        // An older generation loses even with a later clock. A stale getattr
        // neither repins nor extends ordinary TTL.
        let mut late = sample_stat(64, 19);
        late.ctime_ns = 900;
        let out = refill(late.clone(), 9, 0);
        assert_eq!((out.server_generation, out.stat.size, out.ttl_ms), (10, 100, 0));
        assert!(cache.get_inode_any(64).is_none());
        assert_eq!(cache.snapshot().forgotten_resident, 1);
        late.ctime_ns = 199;
        let pinned = refill(late.clone(), 10, 2);
        assert_eq!((pinned.stat.size, pinned.lookup_count, pinned.ttl_ms), (100, 2, 0));
        assert_eq!(cache.pinned_inode_count(), 1);
        assert!(cache.get_fresh_inode(64).is_none());
        assert!(!cache.has_no_xattrs(64));
        assert!(cache.lease_stat(64, 1, false, |_| true).is_none());
        assert!(!forget(64));
        assert!(forget(64));
        current.ctime_ns += 1;
        assert_eq!(refill(current.clone(), 0, 1).server_generation, 10);
        assert!(forget(64));
        // A genuinely newer generation wins even when ctime moved backwards.
        assert_eq!(refill(late, 11, 1).stat.size, 19);
        assert_eq!(cache.get_fresh_inode(64).unwrap().server_generation, 11);
        assert!(forget(64));
        cache.inc_lookup_or_reinsert(CompactStat::from_file_stat(&current), 1, 30_000, 1);
        let pinned = cache.get_inode_any(64).unwrap();
        assert_eq!((pinned.server_generation, pinned.ttl_ms), (11, 0));
        assert!(forget(64));

        // A parent can return to the ordinary map before a lease is lost.
        // Its cutoff remains the owner of cleanup across multiple passes.
        refill(sample_dir_stat(65, 2, 100), 7, 1);
        for i in 0..DIRECTORY_SWEEP_BATCH {
            cache.put_child(65, format!("{i:05}"), 64, ttl);
        }
        cache.put_child(65, "z".into(), 64, ttl);
        cache.put_child(65, "zz".into(), 64, ttl);
        assert!(forget(65));
        refill(sample_dir_stat(65, 2, 101), 8, 1);
        cache.put_child(65, "00000".into(), 77, ttl);
        assert_eq!(cache.lookup_child(65, "00001"), DirLookupResult::Miss);
        cache.drain_forgotten_pass();
        assert_eq!(cache.snapshot().forgotten_resident, 0);
        assert_eq!(cache.snapshot().positive_names, 3);
        assert_eq!(cache.lookup_child(65, "00000"), DirLookupResult::Hit(77));
        assert_eq!(cache.lookup_child(65, "zz"), DirLookupResult::Miss);
        // Refill on both sides of the saved cursor, replacing one old name.
        cache.put_child(65, "00001".into(), 78, ttl);
        cache.put_child(65, "z".into(), 79, ttl);
        cache.put_negative(65, "missing".into(), ttl);
        cache.drain_forgotten_pass();
        assert_eq!(cache.snapshot().positive_names, 3);
        assert_eq!(cache.lookup_child(65, "00000"), DirLookupResult::Hit(77));
        assert_eq!(cache.lookup_child(65, "00001"), DirLookupResult::Hit(78));
        assert_eq!(cache.lookup_child(65, "z"), DirLookupResult::Hit(79));
        assert_eq!(cache.lookup_child(65, "missing"), DirLookupResult::Negative);
        assert!(cache.lease_child(65, "zz").is_none());
        let shard = cache.dir_shards[MetaCache::shard_idx(65)].read().unwrap();
        assert!(shard.forgotten_before.is_empty() && shard.forgotten_after.is_none());
    }

    #[test]
    fn relatime_drain_clears_retained_entry_before_repin() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let mut stat = sample_stat(83, 8);
        stat.atime_ns = 100;
        stat.xattr_hint = dtfs_client::XATTR_HINT_NONE;
        cache.upsert_inode_with_server_gen_returning_evicted(
            stat, 1, 2, Duration::from_secs(30), 1, None,
        );
        let due = 100 + LAZY_RELATIME_INTERVAL_NS;
        assert!(cache.mark_inode_touched_if_relatime(83, due));
        assert!(cache.finish_forget(83, Some(1), || Some(1)));
        assert_eq!(cache.drain_touched_inos(1), vec![83]);
        assert_eq!(cache.pinned_inode_count(), 0);
        assert_eq!(cache.snapshot().forgotten_resident, 1);
        assert!(cache.lease_stat(83, 1, true, |_| true).is_some());
        assert_eq!(cache.pinned_inode_count(), 1);
        assert!(cache.mark_inode_touched_if_relatime(83, due + LAZY_RELATIME_INTERVAL_NS));
        assert_eq!(cache.drain_touched_inos(1), vec![83]);
    }

    #[test]
    fn cached_open_retries_relatime_after_queue_pressure() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let mut stat = sample_stat(80, 17);
        stat.atime_ns = 100;
        cache.upsert_inode(stat, 1, Duration::from_secs(30));
        let due = 100 + LAZY_RELATIME_INTERVAL_NS;
        assert_eq!(cache.try_open_cached_ro_relatime(80, due - 1), Some(false));
        assert_eq!(cache.try_open_cached_ro_relatime(80, due), Some(true));
        cache.touched_inos_queue.lock().unwrap().resize(MAX_QUEUED_TOUCHED_INOS, 1);
        assert!(!cache.mark_inode_touched_if_relatime(80, due));
        let meta = cache.get_inode_any(80).unwrap();
        assert!(!meta.touched_local());
        assert_eq!(meta.stat.atime_ns, 100);
        cache.touched_inos_queue.lock().unwrap().clear();
        assert!(cache.mark_inode_touched_if_relatime(80, due));
        assert_eq!(cache.try_open_cached_ro_relatime(80, due), Some(false));
        assert_eq!(cache.drain_touched_inos(1), vec![80]);
    }

    #[test]
    fn unpinned_ro_open_and_server_fh_accounting() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        cache.upsert_inode(sample_stat(70, 4096), 1, Duration::from_secs(30));
        cache.upsert_inode(sample_dir_stat(71, 2, 100), 1, Duration::from_secs(30));

        // Directories are never eligible for try_open_cached_ro_sync.
        assert!(!cache.try_open_cached_ro_sync(71));

        // Fresh regular file succeeds and tracks unpinned open.
        assert!(cache.try_open_cached_ro_sync(70));
        assert!(cache.has_open_handles(70));
        assert!(cache.has_unpinned_open_handles(70));
        assert_eq!(cache.unpinned_open_inodes(), vec![70]);

        // Opening a server-backed RW handle alongside it still reports unpinned because 2 > 1.
        cache.note_open_mode_with_fh(70, true, OpenIoMode::Cached, None, true);
        assert!(cache.has_unpinned_open_handles(70));

        // Releasing the RO unpinned handle leaves only the server-backed handle -> not unpinned.
        cache.note_release_mode_with_fh(70, false, OpenIoMode::Cached, false);
        assert!(cache.has_open_handles(70));
        assert!(!cache.has_unpinned_open_handles(70));
        assert!(cache.unpinned_open_inodes().is_empty());

        // Releasing the server-backed handle drops total opens to 0.
        cache.note_release_mode_with_fh(70, true, OpenIoMode::Cached, true);
        assert!(!cache.has_open_handles(70));
    }

    #[test]
    fn meta_cache_pinned_shard_o1_short_circuit_and_unpin_eviction() {
        // `inode_cap_per_shard` hits the floor of 16 for shard 0.
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 1024,
            ..Default::default()
        });

        // Insert 8,500 pinned inodes ALL into shard 0 (multiples of 64).
        let started = Instant::now();
        for i in 1..=8_500u64 {
            let ino = i * 64;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(60), 1);
        }
        let elapsed = started.elapsed();
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert_eq!(cache.cached_inode_count(), 8_500);
        assert!(
            elapsed < Duration::from_secs(2),
            "8,500 pinned inserts in one shard took {elapsed:?} (O(N^2) regression?)"
        );

        // Insert 2,000 more pinned inodes — O(1) short-circuit keeps this super fast.
        let extra_started = Instant::now();
        for i in 8_501..=10_500u64 {
            let ino = i * 64;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(60), 1);
        }
        assert!(
            extra_started.elapsed() < Duration::from_secs(1),
            "subsequent pinned inserts must short-circuit in O(1), took {:?}",
            extra_started.elapsed()
        );
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert_eq!(cache.cached_inode_count(), 10_500);

        // Unpin via open+forget+release -> restores `unpinned_count`, and next insert evicts it!
        let target = 64u64;
        cache.note_open(target, false);
        assert!(!cache.dec_lookup(target, 1), "still pinned by open reader");
        assert_eq!(cache.shard_unpinned_count(0), 0);
        cache.note_release(target, false);
        assert_eq!(
            cache.shard_unpinned_count(0),
            1,
            "releasing last pin must increment unpinned_count"
        );

        let (_, evicted) = cache.upsert_inode_and_inc_lookup_returning_evicted(
            sample_stat(20_000 * 64, 64),
            1,
            Duration::from_secs(60),
            1,
        );
        assert_eq!(evicted, vec![target]);
        assert_eq!(cache.shard_unpinned_count(0), 0);
        assert!(cache.get_inode_any(target).is_none());

        // Forgetting pinned inodes removes them directly and keeps `unpinned_count == 0`.
        assert!(cache.dec_lookup(128, 1));
        assert_eq!(cache.shard_unpinned_count(0), 0);
    }

    #[test]
    fn inode_meta_lazy_barrier_no_xattrs_and_put_child_replace_snapshot() {
        let cache = MetaCache::new(MetaCacheConfig::default());

        // 1. On-demand weak barrier table: zero `InodeCold` allocation on insert or barrier acquire!
        let mut st = sample_stat(300, 128);
        st.xattr_hint = XATTR_HINT_NONE;
        let inserted = cache.upsert_inode(st, 1, Duration::from_secs(30));
        assert!(
            cache.try_get_inode_barrier(300).is_none(),
            "barrier must stay None on insert"
        );
        assert!(!inserted.has_cold(), "clean inode must keep cold = None");
        assert!(inserted.no_xattrs());
        assert!(cache.has_no_xattrs(300));
        assert!(cache.has_no_security_xattrs(300));

        let b1 = cache.inode_barrier(300);
        let after_barrier = cache.get_inode_any(300).unwrap();
        assert!(
            !after_barrier.has_cold(),
            "acquiring inode_barrier must NOT allocate InodeCold"
        );
        assert!(cache.try_get_inode_barrier(300).is_some());
        let b2 = cache.inode_barrier(300);
        assert!(Arc::ptr_eq(&b1, &b2));
        drop(b1);
        drop(b2);
        assert!(
            cache.try_get_inode_barrier(300).is_none(),
            "dropped barrier must not remain live"
        );

        // 2. Virtual `user.sha256` positive cache preserves `no_xattrs`, while real xattr clears it.
        cache.put_xattr(300, DIGEST_XATTR.to_owned(), Some(vec![b'a'; 64]), 1);
        assert!(cache.has_no_xattrs(300));
        cache.put_xattr(300, "user.tag".to_owned(), Some(b"v1".to_vec()), 1);
        assert!(!cache.has_no_xattrs(300));

        // 3. Server stat refresh with `XATTR_HINT_NONE` sets `no_xattrs = true`;
        //    `XATTR_HINT_PRESENT` clears `no_xattrs = false`.
        let mut none_st = sample_stat(300, 128);
        none_st.xattr_hint = XATTR_HINT_NONE;
        cache.upsert_inode(none_st, 2, Duration::from_secs(30));
        assert!(cache.has_no_xattrs(300));

        let mut present_st = sample_stat(300, 128);
        present_st.xattr_hint = XATTR_HINT_PRESENT;
        cache.upsert_inode(present_st, 3, Duration::from_secs(30));
        assert!(!cache.has_no_xattrs(300));
        assert!(!cache.has_no_security_xattrs(300));

        // 4. `put_child_replace_snapshot` invalidates snapshot + clears negative + inserts child in one lock.
        cache.put_dir_snapshot(
            1,
            vec![CompactDirEntry {
                cookie: 1,
                ino: 301,
                name: "old".into(),
                dtype: libc::DT_REG,
            }],
            Duration::from_secs(30),
        );
        cache.put_negative(1, "new.txt".into(), Duration::from_secs(30));
        cache.mark_dir_complete(1);
        assert!(cache.get_dir_snapshot(1).is_some());
        assert_eq!(cache.lookup_child(1, "new.txt"), DirLookupResult::Negative);

        cache.put_child_replace_snapshot(1, "new.txt".into(), 300, Duration::from_secs(30));
        assert!(cache.get_dir_snapshot(1).is_none(), "snapshot must be invalidated");
        assert_eq!(cache.lookup_child(1, "new.txt"), DirLookupResult::Hit(300));
        assert!(cache.is_dir_complete(1));

        // Zero TTL removes stale child and clears complete_dirs.
        cache.put_child_replace_snapshot(1, "new.txt".into(), 300, Duration::ZERO);
        assert_eq!(cache.lookup_child_any(1, "new.txt"), None);
        assert!(!cache.is_dir_complete(1));
    }

    #[test]
    fn populate_complete_dir_atomic_prevents_89761_false_enoent_and_mutation_race() {
        // Choose max_dir_entries so `dir_cap_per_shard` == 128 on shard 0.
        let cache = MetaCache::new(MetaCacheConfig {
            max_dir_entries: 128 * META_CACHE_SHARDS,
            default_ttl: Duration::from_secs(30),
            ..Default::default()
        });
        assert_eq!(cache.dir_cap_per_shard(), 128);
        let ttl = Duration::from_secs(30);

        // Pre-fill shard 0 with 118 entries (`dir_cap_per_shard - 10`) across OTHER parents
        // (all multiples of 64 land on shard 0).
        let other_a = 64u64;
        let other_b = 128u64;
        for i in 0..60u64 {
            cache.put_child(other_a, format!("a_{i}"), 10_000 + i, ttl);
        }
        for i in 0..58u64 {
            cache.put_child(other_b, format!("b_{i}"), 20_000 + i, ttl);
        }
        cache.mark_dir_complete_with_ttl(other_a, ttl);
        cache.mark_dir_complete_with_ttl(other_b, ttl);
        assert_eq!(cache.dir_shard_child_count(other_a), 118);

        // Target directory on the EXACT same shard 0 (`target_dir = 192`) populated with 50 entries
        // (would cross `dir_cap_per_shard = 128` after entry #10 under the old non-atomic loop!).
        let target_dir = 192u64;
        let gen_before = cache.dir_mutation_gen(target_dir);
        let mut pairs = Vec::with_capacity(50);
        let mut snap = Vec::with_capacity(50);
        for i in 1..=50u64 {
            let name = format!("entry_{i:02}.js");
            let child_ino = 30_000 + i;
            pairs.push((name.clone(), child_ino));
            snap.push(CompactDirEntry {
                cookie: i,
                ino: child_ino,
                name: name.into_boxed_str(),
                dtype: libc::DT_REG,
            });
        }
        let installed = cache.populate_complete_dir_atomic(
            target_dir,
            &pairs,
            Some(Arc::new(snap)),
            gen_before,
            ttl,
        );
        assert!(installed, "atomic population must succeed by evicting OTHER parents first");
        assert!(cache.is_dir_complete(target_dir));
        assert_eq!(cache.dir_children_len(target_dir), 50);
        assert!(
            cache.dir_shard_child_count(target_dir) <= cache.dir_cap_per_shard(),
            "shard child count must remain bounded"
        );

        // ALL 50 entries MUST resolve to `Hit` via `lookup_child_complete` — NEVER false Negative/ENOENT!
        for i in 1..=50u64 {
            let name = format!("entry_{i:02}.js");
            assert_eq!(
                cache.lookup_child_complete(target_dir, &name),
                (DirLookupResult::Hit(30_000 + i), false),
                "entry #{i} must NEVER suffer false ENOENT after populate_complete_dir_atomic"
            );
        }
        // Genuine missing entry still hits complete_dirs fast negative.
        assert_eq!(
            cache.lookup_child_complete(target_dir, "truly_missing.js"),
            (DirLookupResult::Negative, true)
        );
        // Evicted sibling parent(s) must have `complete_dirs` cleared so they never fabricate ENOENT!
        if cache.dir_children_len(other_a) < 60 {
            assert!(!cache.is_dir_complete(other_a));
        }
        if cache.dir_children_len(other_b) < 58 {
            assert!(!cache.is_dir_complete(other_b));
        }

        // Concurrent mutation race: capture `gen_before`, mutate `target_dir` while `ListCookie`
        // is "in flight" -> `populate_complete_dir_atomic` MUST abort (return `false`), NOT
        // install stale snapshot, and NOT mark `complete_dirs`!
        let race_dir = 256u64; // shard 0
        let stale_gen = cache.dir_mutation_gen(race_dir);
        cache.put_child_update_snapshot(
            race_dir,
            "fresh_local.txt".into(),
            99_001,
            libc::DT_REG,
            ttl,
            true,
        );
        assert_ne!(cache.dir_mutation_gen(race_dir), stale_gen);

        let stale_pairs = vec![("old_only.txt".to_owned(), 99_000)];
        let stale_snap = Arc::new(vec![CompactDirEntry {
            cookie: 1,
            ino: 99_000,
            name: "old_only.txt".into(),
            dtype: libc::DT_REG,
        }]);
        let raced_ok = cache.populate_complete_dir_atomic(
            race_dir,
            &stale_pairs,
            Some(stale_snap),
            stale_gen,
            ttl,
        );
        assert!(!raced_ok, "concurrent mutation race MUST reject stale ListCookie");
        assert!(
            !cache.is_dir_complete(race_dir),
            "raced dir must NOT be marked complete"
        );
        assert!(
            cache.get_dir_snapshot(race_dir).is_none(),
            "raced dir must NOT install stale snapshot"
        );
        assert_eq!(
            cache.lookup_child(race_dir, "fresh_local.txt"),
            DirLookupResult::Hit(99_001),
            "concurrently created local child must remain intact"
        );
    }

    #[test]
    fn inode_meta_compaction_zero_alloc_barrier_probe_and_bounded_symlink_cache() {
        let stat_sz = std::mem::size_of::<CompactStat>();
        let sz = std::mem::size_of::<InodeMeta>();
        let dirent_sz = std::mem::size_of::<CompactDirEntry>();
        assert_eq!(stat_sz, 64, "CompactStat should pack cleanly into 64 B");
        assert_eq!(sz, 120, "InodeMeta should pack cleanly into 120 B");
        assert_eq!(dirent_sz, 40, "CompactDirEntry should pack cleanly into 40 B");
        assert!(
            sz <= 144,
            "InodeMeta size {sz} B exceeded 144 B compaction budget"
        );

        let cache = MetaCache::new(MetaCacheConfig::default());

        // Clean regular file, directory, and symlink must ALL keep `cold == None`.
        let file_meta = cache.upsert_inode(sample_stat(101, 4096), 1, Duration::from_secs(30));
        let dir_meta = cache.upsert_inode(sample_dir_stat(102, 2, 500), 1, Duration::from_secs(30));
        let sym_stat = FileStat {
            ino: 103,
            kind: "symlink".to_owned(),
            size: 12,
            mode: libc::S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 100,
            mtime_ns: 100,
            ctime_ns: 100,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: XATTR_HINT_NONE,
        };
        let sym_meta = cache.upsert_inode(sym_stat, 1, Duration::from_secs(30));
        assert!(!file_meta.has_cold(), "clean regular file must have cold = None");
        assert!(!dir_meta.has_cold(), "clean directory must have cold = None");
        assert!(!sym_meta.has_cold(), "clean symlink must have cold = None");

        // `try_get_inode_barrier` MUST NOT allocate `cold` or `barrier`!
        assert!(cache.try_get_inode_barrier(101).is_none());
        assert!(cache.try_get_inode_barrier(102).is_none());
        assert!(cache.try_get_inode_barrier(103).is_none());
        assert!(!cache.get_inode_any(101).unwrap().has_cold());
        assert_eq!(cache.detached_barrier_count(), 0);

        // Once `inode_barrier` is explicitly requested, `try_get_inode_barrier` returns it.
        let b = cache.inode_barrier(101);
        assert!(Arc::ptr_eq(&b, &cache.try_get_inode_barrier(101).unwrap()));

        // Opening and releasing a clean RO file drops `cold` back to `None`!
        assert!(cache.try_open_cached_ro_sync(104) == false);
        cache.upsert_inode(sample_stat(104, 128), 1, Duration::from_secs(30));
        assert!(cache.try_open_cached_ro_sync(104));
        assert!(cache.get_inode_any(104).unwrap().has_cold());
        cache.note_release(104, false);
        assert!(
            !cache.get_inode_any(104).unwrap().has_cold(),
            "releasing last clean RO handle must free Box<InodeCold>"
        );

        // Bounded symlink cache: inserting 40,000 symlinks stays strictly `<= 32,768` entries
        // and does NOT allocate `cold` on symlink `InodeMeta`!
        cache.put_symlink(103, "/target/103".to_owned());
        assert_eq!(cache.get_symlink(103).as_deref(), Some("/target/103"));
        assert!(
            !cache.get_inode_any(103).unwrap().has_cold(),
            "symlink target must live outside InodeMeta/InodeCold"
        );
        for i in 1..=40_000u64 {
            cache.put_symlink(10_000 + i, format!("/bazel/execroot/sym_{i}"));
        }
        let cached_syms = cache.cached_symlink_count();
        assert!(
            cached_syms <= MAX_SYMLINK_CACHE_ENTRIES,
            "symlink cache {cached_syms} exceeded cap {MAX_SYMLINK_CACHE_ENTRIES}"
        );
        assert!(
            cached_syms >= MAX_SYMLINK_CACHE_ENTRIES / 2,
            "symlink cache should retain warm working set, got {cached_syms}"
        );
    }

    #[tokio::test]
    async fn meta_cache_50k_inodes_zero_cold_leak_weak_barriers_and_bounded_complete_dirs() {
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 4_096,
            max_dir_entries: 8_192,
            ..Default::default()
        });

        // Touch 50,000 unique pinned inodes and acquire/drop `inode_barrier` on every one
        // (simulating write/release/setattr/fsync across millions of small files).
        for i in 1..=50_000u64 {
            let ino = 100_000 + i;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(30), 1);
            let b = cache.inode_barrier(ino);
            let _r = b.read().await;
            drop(_r);
            drop(b);
        }

        // ZERO `InodeCold` allocations must remain across all 50,000 inodes!
        assert_eq!(
            cache.cached_cold_inode_count(),
            0,
            "inode_barrier must NEVER leak Box<InodeCold> on cached inodes"
        );
        // Live barriers must be literally 0 once guards drop, and amortized dead-Weak pruning
        // keeps table size tiny even BEFORE an explicit `prune_idle_barriers()` sweep.
        assert_eq!(cache.live_barrier_count(), 0);
        let pre_prune = cache.detached_barrier_count();
        assert!(
            pre_prune <= META_CACHE_SHARDS * (BARRIER_PRUNE_MIN_OPS as usize + 2),
            "amortized weak-barrier pruning failed: {pre_prune} entries left after 50k inodes"
        );
        cache.prune_idle_barriers();
        assert_eq!(
            cache.detached_barrier_count(),
            0,
            "barrier table must return to 0 entries after prune"
        );

        // `complete_dirs` must stay strictly bounded under per-shard cap even when marking
        // 4× cap unique directories complete (both single-shard and multi-shard).
        let cap_per_shard = cache.complete_dirs_cap_per_shard();
        let total_cap = cap_per_shard * META_CACHE_SHARDS;
        for i in 1..=(cap_per_shard * 4) as u64 {
            // Multiples of 64 all land on shard 0.
            cache.mark_dir_complete_with_ttl(i * 64, Duration::from_secs(60));
        }
        assert!(
            cache.complete_dir_count() <= cap_per_shard,
            "shard 0 complete_dirs {} exceeded per-shard cap {cap_per_shard}",
            cache.complete_dir_count()
        );
        for i in 1..=(total_cap * 2) as u64 {
            cache.seed_empty_complete_dir(500_000 + i, Duration::from_secs(60));
        }
        assert!(
            cache.complete_dir_count() <= total_cap,
            "total complete_dirs {} exceeded total cap {total_cap}",
            cache.complete_dir_count()
        );
    }

    #[test]
    fn meta_cache_maintenance_compacts_flushed_cold_and_try_release_unless_discard() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let ino = 4242u64;
        cache.upsert_inode_and_inc_lookup(sample_stat(ino, 0), 1, Duration::from_secs(30), 1);

        // Open, write, release: cold stays alive while DataEngine still holds dirty data.
        cache.note_open_mode_with_fh(ino, true, OpenIoMode::Cached, None, true);
        cache.note_local_write(ino, 4096, 999_000);
        cache.note_release_mode_with_fh(ino, true, OpenIoMode::Cached, true);
        assert!(cache.get_inode_any(ino).unwrap().has_cold());

        // While still dirty, maintenance MUST keep `local_size` / `cold`.
        let r1 = cache.run_maintenance(|id| id == ino);
        assert_eq!(r1.compacted_cold, 0);
        assert_eq!(r1.cold_inodes, 1);

        // Once flushed (`is_dirty == false`), maintenance folds `local_size`/`local_mtime_ns`
        // into `stat` and drops `Box<InodeCold>` back to `None` while preserving effective stat!
        let r2 = cache.run_maintenance(|_| false);
        assert_eq!(r2.compacted_cold, 1);
        assert_eq!(r2.cold_inodes, 0);
        let after = cache.get_inode_any(ino).unwrap();
        assert!(!after.has_cold(), "flushed closed inode must free Box<InodeCold>");
        let eff = after.effective_compact_stat();
        assert_eq!(eff.size, 4096);
        assert_eq!(eff.mtime_ns, 999_000);

        // `try_note_release_mode_with_fh_unless_discard` refuses mutation when last open
        // handle on an `unlinked_open` inode would trigger `meta_discard`.
        let unlinked_ino = 4243u64;
        cache.upsert_inode(sample_stat(unlinked_ino, 128), 1, Duration::from_secs(30));
        cache.note_open_mode_with_fh(unlinked_ino, false, OpenIoMode::Cached, None, true);
        assert!(cache.mark_unlinked(unlinked_ino));
        assert!(
            cache
                .try_note_release_mode_with_fh_unless_discard(
                    unlinked_ino,
                    false,
                    OpenIoMode::Cached,
                    true,
                )
                .is_none(),
            "last release of unlinked_open inode must return None without mutating counts"
        );
        assert!(cache.is_unlinked_open(unlinked_ino));
        assert!(cache.has_open_handles(unlinked_ino));
        // Normal async release still observes `meta_discard == true` and clears state cleanly.
        assert_eq!(
            cache.note_release_mode_with_fh(unlinked_ino, false, OpenIoMode::Cached, true),
            (0, 0, true, None)
        );
    }

    #[test]
    fn recent_local_mutations_is_monotonic_bounded_and_pruned_by_maintenance() {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let ino = 8197u64;
        assert_eq!(cache.last_local_mutation_seq(ino), 0);

        // Monotonic max: out-of-order lower seq must never regress a higher recorded seq.
        cache.record_local_mutation_seq(ino, 10);
        assert_eq!(cache.last_local_mutation_seq(ino), 10);
        cache.record_local_mutation_seq(ino, 5);
        assert_eq!(cache.last_local_mutation_seq(ino), 10);
        cache.record_local_mutation_seq(ino, 11);
        assert_eq!(cache.last_local_mutation_seq(ino), 11);

        // In-flight local mutation refcounting nests cleanly and resets to 0.
        assert!(!cache.has_inflight_local_mutation(ino));
        cache.begin_inflight_local_mutation(ino);
        cache.begin_inflight_local_mutation(ino);
        assert!(cache.has_inflight_local_mutation(ino));
        cache.end_inflight_local_mutation(ino);
        assert!(cache.has_inflight_local_mutation(ino));
        cache.end_inflight_local_mutation(ino);
        assert!(!cache.has_inflight_local_mutation(ino));

        // Maintenance prunes entries older than 30s while keeping fresh ones.
        let fresh_ino = ino + META_CACHE_SHARDS as u64;
        cache.record_local_mutation_seq(fresh_ino, 12);
        cache.backdate_local_mutation_for_test(ino, Duration::from_secs(31));
        cache.run_maintenance(|_| false);
        assert_eq!(cache.last_local_mutation_seq(ino), 0);
        assert_eq!(cache.last_local_mutation_seq(fresh_ino), 12);

        // Hard cap per shard (2048): inserting 3000 distinct inodes in shard 0 keeps len <= cap
        // and retains the newest (highest-seq) entries.
        for i in 1..=3000u64 {
            let s0_ino = i * (META_CACHE_SHARDS as u64);
            cache.record_local_mutation_seq(s0_ino, 100 + i);
        }
        assert!(
            cache.recent_local_mutations_shard_len(0) <= RECENT_LOCAL_MUTATION_CAP_PER_SHARD,
            "shard 0 len {} exceeded cap {RECENT_LOCAL_MUTATION_CAP_PER_SHARD}",
            cache.recent_local_mutations_shard_len(0)
        );
        assert_eq!(
            cache.last_local_mutation_seq(3000 * META_CACHE_SHARDS as u64),
            3100,
            "newest mutated inode must be retained after cap eviction"
        );
    }

    #[test]
    fn proactive_dentry_reclaim_enforces_all_safety_gates_clears_complete_dirs_and_handles_huge_dir_ring()
    {
        let cache = MetaCache::new(MetaCacheConfig::default());
        let root = 1u64;
        let dir = 10u64;
        cache.upsert_inode_and_inc_lookup(sample_dir_stat(root, 3, 100), 1, Duration::from_secs(30), 1);
        cache.upsert_inode_and_inc_lookup(sample_dir_stat(dir, 3, 100), 1, Duration::from_secs(30), 1);
        cache.put_child(root, "d".to_owned(), dir, Duration::from_secs(30));

        // 1. Cold eligible regular file (ino=100)
        cache.upsert_inode_and_inc_lookup(sample_stat(100, 128), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "cold_file".to_owned(), 100, Duration::from_secs(30));
        cache.backdate_inode_activity_for_test(100, Duration::from_secs(60));

        // 2. Young/hot regular file (ino=101, NOT backdated -> age < 30s)
        cache.upsert_inode_and_inc_lookup(sample_stat(101, 128), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "hot_file".to_owned(), 101, Duration::from_secs(30));

        // 3. Subdirectory (ino=102, backdated 60s -> MUST NEVER be reclaimed)
        cache.upsert_inode_and_inc_lookup(sample_dir_stat(102, 2, 100), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "sub_dir".to_owned(), 102, Duration::from_secs(30));
        cache.backdate_inode_activity_for_test(102, Duration::from_secs(60));

        // 4. Symlink (ino=103, backdated 60s -> MUST NEVER be reclaimed)
        let sym_stat = FileStat {
            ino: 103,
            kind: "symlink".to_owned(),
            size: 8,
            mode: libc::S_IFLNK | 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 100,
            mtime_ns: 100,
            ctime_ns: 100,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: XATTR_HINT_NONE,
        };
        cache.upsert_inode_and_inc_lookup(sym_stat, 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "sym".to_owned(), 103, Duration::from_secs(30));
        cache.backdate_inode_activity_for_test(103, Duration::from_secs(60));

        // 5. Hard-linked regular file (ino=104, nlink=2, backdated 60s -> skipped)
        let mut hl_stat = sample_stat(104, 128);
        hl_stat.nlink = 2;
        cache.upsert_inode_and_inc_lookup(hl_stat, 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "hardlink".to_owned(), 104, Duration::from_secs(30));
        cache.backdate_inode_activity_for_test(104, Duration::from_secs(60));

        // 6. Open regular file (ino=105, open_handles=1, backdated 60s -> skipped)
        cache.upsert_inode_and_inc_lookup(sample_stat(105, 128), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "open_file".to_owned(), 105, Duration::from_secs(30));
        cache.note_open_mode_with_fh(105, false, OpenIoMode::Cached, None, true);
        cache.backdate_inode_activity_for_test(105, Duration::from_secs(60));

        // 7. Unlinked-open regular file (ino=106, backdated 60s -> skipped)
        cache.upsert_inode_and_inc_lookup(sample_stat(106, 128), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "unlinked_open".to_owned(), 106, Duration::from_secs(30));
        cache.note_open_mode_with_fh(106, false, OpenIoMode::Cached, None, true);
        cache.mark_unlinked(106);
        cache.backdate_inode_activity_for_test(106, Duration::from_secs(60));

        // 8. Dirty regular file (ino=107, is_dirty(107)==true, backdated 60s -> skipped)
        cache.upsert_inode_and_inc_lookup(sample_stat(107, 128), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "dirty_file".to_owned(), 107, Duration::from_secs(30));
        cache.backdate_inode_activity_for_test(107, Duration::from_secs(60));

        // 9. Name replaced with a directory (ino=108 recorded in reclaim ring, then replaced
        //    under the same name by directory ino=109 -> MUST NEVER reclaim replaced name!)
        cache.upsert_inode_and_inc_lookup(sample_stat(108, 128), 1, Duration::from_secs(30), 1);
        cache.record_file_dentry_for_reclaim(dir, 108, "replaced");
        cache.backdate_inode_activity_for_test(108, Duration::from_secs(60));
        cache.upsert_inode_and_inc_lookup(sample_dir_stat(109, 2, 100), 1, Duration::from_secs(30), 1);
        cache.put_child(dir, "replaced".to_owned(), 109, Duration::from_secs(30));

        // Mark `dir` complete before reclaim to verify `complete_dirs` is cleared on reclaim!
        cache.mark_dir_complete_with_ttl(dir, Duration::from_secs(60));
        assert!(cache.is_dir_complete(dir));
        assert_eq!(cache.pinned_inode_count(), 12);

        let batch = cache.collect_proactive_dentry_reclaims(
            root,
            1, // soft_cap=1 -> excess=11
            Duration::from_secs(30),
            64,
            |ino| ino == 107,
        );
        assert_eq!(
            batch.len(),
            1,
            "ONLY cold clean closed regular file ino=100 should pass all safety gates, got {batch:?}"
        );
        assert_eq!(batch[0].parent_ino, dir);
        assert_eq!(batch[0].child_ino, 100);
        assert_eq!(batch[0].name.as_ref(), "cold_file");

        // `dir` MUST NO LONGER be marked complete (otherwise lookup_child_complete would
        // return false ENOENT for `cold_file`!).
        assert!(
            !cache.is_dir_complete(dir),
            "reclaiming a live child from dir_shards.children MUST clear complete_dirs for parent"
        );
        assert_eq!(
            cache.lookup_child_complete(dir, "cold_file"),
            (DirLookupResult::Miss, false)
        );
        // Replaced directory mapping under `replaced` MUST still be intact!
        assert_eq!(cache.lookup_child(dir, "replaced"), DirLookupResult::Hit(109));

        // Simulate kernel FUSE_FORGET for ino=100 -> pinned_inode_count decrements cleanly!
        cache.dec_lookup(100, 1);
        assert_eq!(cache.pinned_inode_count(), 11);

        // Single-huge-directory eviction blind-spot test:
        // Small `max_dir_entries = 1024` => per-shard dir cap is 64, while 500 pinned files are
        // inserted into ONE parent dir `ino=64`. Evicted entries MUST spill into `reclaim_ring`
        // and STILL be reclaimed even after eviction from `dir_shards.children`!
        let huge_cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 4_096,
            max_dir_entries: 1_024,
            ..Default::default()
        });
        let big_parent = 64u64;
        huge_cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(big_parent, 2, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        for i in 0..500u64 {
            let ino = 10_000 + i;
            huge_cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 64),
                1,
                Duration::from_secs(30),
                1,
            );
            let name = format!("f_{i:04}");
            huge_cache.put_child_tracking_eviction(big_parent, name, ino, Duration::from_secs(30));
            huge_cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        assert!(
            huge_cache.total_dir_entry_count() < 500,
            "single huge directory must have triggered dir_shards eviction"
        );
        assert!(
            huge_cache.reclaim_ring_len() > 0,
            "evicted regular-file dentries must be captured in reclaim_ring"
        );
        let reclaimed = huge_cache.collect_proactive_dentry_reclaims(
            1,
            64, // cap=64 -> excess > 400
            Duration::from_secs(30),
            500,
            |_| false,
        );
        assert!(
            reclaimed.len() >= 400,
            "reclaim_ring + dir_shards must reclaim cold files even from a single huge dir, got {}",
            reclaimed.len()
        );
        for r in &reclaimed {
            huge_cache.dec_lookup(r.child_ino, 1);
        }
        assert!(huge_cache.pinned_inode_count() <= 105);

        // Maintenance prunes dead entries from reclaim_ring and shrinks sparse inner/outer maps.
        let report = huge_cache.run_maintenance(|_| false);
        assert_eq!(report.pinned_inodes, huge_cache.pinned_inode_count());
        assert_eq!(report.dir_entries, huge_cache.total_dir_entry_count());
    }

    #[test]
    fn skewed_parents_share_only_unused_slots_and_preserve_reclaim_proofs() {
        let cfg = MetaCacheConfig {
            max_inodes: 65_536,
            max_dir_entries: 131_079, // Exercise the remainder across 64 shards.
            ..Default::default()
        };
        let ttl = Duration::from_secs(30);
        let cache = MetaCache::with_name_sharing(cfg, true);
        let check_budget = || {
            let mut slots = 0;
            for lock in &cache.dir_shards {
                let s = lock.read().unwrap();
                assert!(s.child_count <= s.child_limit);
                assert_eq!(s.child_count, s.children.values().map(BTreeMap::len).sum::<usize>());
                slots += s.child_limit;
            }
            assert_eq!(slots, cfg.max_dir_entries);
        };
        // The first donor is busy. An insertion must not wait for it.
        let busy = cache.dir_shards[1].read().unwrap();
        for i in 0..4096u64 {
            let ino = 10_000 + i;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 0), 1, ttl, 1);
            assert!(!cache.put_child_tracking_eviction(64, format!("f{i}"), ino, ttl));
        }
        assert_eq!(busy.child_limit, 2049);
        drop(busy);
        check_budget();
        assert!(cache.snapshot().transferred_name_slots >= 2047);
        let donor_limit = cache.dir_shards[2].read().unwrap().child_limit;
        assert!(donor_limit < 2049);
        let batch: Vec<_> = (0..donor_limit).map(|k| (k.to_string(), k as u64 + 2)).collect();
        let others: Vec<_> = cache.dir_shards.iter().enumerate()
            .filter(|(index, _)| *index != 2)
            .map(|(_, lock)| lock.read().unwrap()).collect();
        assert!(!cache.populate_complete_dir_atomic(66, &batch, None, cache.dir_mutation_gen(66), ttl));
        drop(others);
        assert_eq!(cache.total_dir_entry_count(), 4096);
        assert!(cache.populate_complete_dir_atomic(66, &batch, None, cache.dir_mutation_gen(66), ttl));
        assert_eq!(cache.total_dir_entry_count(), 4096 + donor_limit);
        check_budget();
        let mut confirmed = 0;
        for _ in 0..32 {
            let items = cache.collect_proactive_dentry_reclaims(1, 1, Duration::ZERO, 512, |_| false);
            for entry in items {
                assert!(entry.confirmed_in_dir);
                assert_eq!(entry.name.as_ref(), format!("f{}", entry.child_ino - 10_000));
                cache.dec_lookup(entry.child_ino, 1);
                confirmed += 1;
            }
            if confirmed == 4095 { break; }
        }
        assert_eq!(confirmed, 4095);
        // Exercise both update paths, including when the donor pool is exhausted.
        std::thread::scope(|scope| {
            for thread in 0..4u64 {
                let cache = &cache;
                scope.spawn(move || {
                    for index in 0..16u64 {
                        let parent = 256 + 4*index + thread;
                        for j in 0..2400u64 {
                            if j % 2 == 0 {
                                cache.put_child(parent, j.to_string(), j+2, ttl);
                            } else {
                                cache.put_child_update_snapshot(parent, j.to_string(), j+2, 0, ttl, false);
                            }
                        }
                    }
                });
            }
        });
        check_budget();
        cache.clear_all_dirs();
        check_budget();
        assert_eq!(cache.total_dir_entry_count(), 0);
    }

    #[test]
    fn proactive_reclaim_unconfirmed_dir_and_resync_epoch_invalidates_beyond_4096_pinned() {
        // 1. P1-10 safe reclaim: when `dir_shards` evicted a cold dentry's mapping so
        //    Pass 1 cannot confirm `child_ino`, it MUST emit `confirmed_in_dir = false`
        //    (safe FUSE_NOTIFY_INVAL_ENTRY, force_unhash = false). When `dir_shards` has
        //    a DIFFERENT child_ino for the same name, it MUST skip it entirely!
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 8_192,
            max_dir_entries: 1_024,
            ..Default::default()
        });
        let parent_evicted = 64u64;
        let parent_live = 65u64;
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(parent_evicted, 2, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(parent_live, 2, 100),
            1,
            Duration::from_secs(30),
            1,
        );
        // Push enough entries into `parent_evicted` to trigger dir_shards eviction into `reclaim_ring`,
        // while keeping `parent_live` entries live in a different shard's `dir_shards`.
        for i in 0..200u64 {
            let ino = 20_000 + i;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(30), 1);
            cache.put_child_tracking_eviction(
                parent_evicted,
                format!("k_{i:04}"),
                ino,
                Duration::from_secs(30),
            );
            cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        for i in 0..20u64 {
            let ino = 30_000 + i;
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(30), 1);
            cache.put_child_tracking_eviction(
                parent_live,
                format!("live_{i:04}"),
                ino,
                Duration::from_secs(30),
            );
            cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        let batch =
            cache.collect_proactive_dentry_reclaims(1, 1, Duration::from_secs(30), 300, |_| false);
        assert!(
            batch.iter().any(|r| !r.confirmed_in_dir),
            "P1-10: evicted reclaim_ring dentries without dir_shards confirmation MUST have confirmed_in_dir == false"
        );
        assert!(
            batch.iter().any(|r| r.confirmed_in_dir),
            "live dir_shards dentries matching child_ino MUST have confirmed_in_dir == true"
        );

        // 2. P1-10 `resync_epoch`: bump_resync_epoch() MUST invalidate ALL pinned inodes
        //    even beyond 4,096 so none retain stale fresh attributes!
        let big = MetaCache::new(MetaCacheConfig {
            max_inodes: 8_192,
            ..Default::default()
        });
        let count = 4_500u64;
        for ino in 10..10 + count {
            big.upsert_inode_and_inc_lookup(sample_stat(ino, 128), 1, Duration::from_secs(60), 1);
        }
        assert!(big.get_fresh_inode(10 + count - 1).is_some());
        let epoch_before = big.resync_epoch();
        let epoch_after = big.bump_resync_epoch();
        assert_eq!(epoch_after, epoch_before + 1);

        // Every single pinned inode (including #4,500 well beyond 4,096) MUST miss fresh cache!
        for ino in 10..10 + count {
            assert!(
                big.get_fresh_inode(ino).is_none(),
                "P1-10: pinned inode {ino} beyond 4096 must not return stale fresh meta after resync_epoch bump"
            );
            assert!(
                big.get_fresh_effective_stat_within(ino, Duration::from_secs(60))
                    .is_none(),
                "P1-10: pinned inode {ino} must miss get_fresh_effective_stat_within after resync_epoch bump"
            );
        }
    }

    #[test]
    fn pass2_rotating_cursor_reclaims_cold_entries_behind_thousands_of_hot_entries() {
        // Large `max_dir_entries` keeps ALL entries inside `dir_shards` (zero `reclaim_ring` spill)
        // so Pass 2 alone must find every cold entry buried inside a shard full of hot entries.
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 32_768,
            max_dir_entries: 16_384 * META_CACHE_SHARDS,
            ..Default::default()
        });
        let parent = 64u64; // shard 0
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(1, 3, 100),
            1,
            Duration::from_secs(60),
            1,
        );
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(parent, 2, 100),
            1,
            Duration::from_secs(60),
            1,
        );

        let hot_count = 4_000u64;
        let cold_count = 150u64;
        for i in 0..hot_count {
            let ino = 10_000 + i;
            cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 64),
                1,
                Duration::from_secs(60),
                1,
            );
            cache.put_child(parent, format!("hot_{i:05}"), ino, Duration::from_secs(60));
        }
        let mut expected_cold = HashSet::new();
        for i in 0..cold_count {
            let ino = 100_000 + i;
            expected_cold.insert(ino);
            cache.upsert_inode_and_inc_lookup(
                sample_stat(ino, 64),
                1,
                Duration::from_secs(60),
                1,
            );
            cache.put_child(parent, format!("cold_{i:04}"), ino, Duration::from_secs(60));
            cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
        }
        assert_eq!(cache.reclaim_ring_len(), 0, "all entries must reside in Pass-2 dir_shards");
        assert_eq!(
            cache.dir_children_len(parent),
            (hot_count + cold_count) as usize
        );

        // With `max_batch = 32`, Pass-2 `inspect_limit = (32 * 4).clamp(128, 8192) = 128`,
        // far smaller than 4,150 total entries in shard 0. Without a rotating per-shard cursor,
        // cold entries positioned past the first 128 HashMap slots would never be reached!
        let mut reclaimed_cold = HashSet::new();
        for _tick in 0..64 {
            let batch = cache.collect_proactive_dentry_reclaims(
                1,
                64,
                Duration::from_secs(30),
                32,
                |_| false,
            );
            for item in batch {
                assert!(
                    expected_cold.contains(&item.child_ino),
                    "hot entry {} must never be reclaimed",
                    item.child_ino
                );
                assert!(item.confirmed_in_dir);
                reclaimed_cold.insert(item.child_ino);
                cache.dec_lookup(item.child_ino, 1);
            }
            if reclaimed_cold.len() == expected_cold.len() {
                break;
            }
        }
        assert_eq!(
            reclaimed_cold, expected_cold,
            "rotating Pass-2 cursor must sweep every cold entry behind {hot_count} hot entries"
        );
    }

    #[test]
    fn proactive_reclaim_pressure_scales_min_age_while_preserving_safety_gates() {
        // Test pressure-scaled `effective_min_age` at `soft_cap = 16_384`:
        // - excess < 4096 -> full `min_age` (30s)
        // - pinned > 1.25x cap (20_480) & excess >= 4096 -> min(min_age, 5s)
        // - pinned > 1.50x cap (24_576) & excess >= 4096 -> min(min_age, 1s)
        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 65_536,
            max_dir_entries: 65_536 * META_CACHE_SHARDS,
            ..Default::default()
        });
        let soft_cap = 16_384usize;
        let test_dir = 64u64;
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(1, 3, 100),
            1,
            Duration::from_secs(60),
            1,
        );
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(test_dir, 2, 100),
            1,
            Duration::from_secs(60),
            1,
        );

        let ino_10s = 500_001u64;
        let ino_3s = 500_002u64;
        let ino_fresh = 500_003u64;
        let ino_subdir = 500_004u64;
        for (ino, name, age_opt) in [
            (ino_10s, "age_10s", Some(Duration::from_secs(10))),
            (ino_3s, "age_3s", Some(Duration::from_secs(3))),
            (ino_fresh, "age_0s", None),
        ] {
            cache.upsert_inode_and_inc_lookup(sample_stat(ino, 64), 1, Duration::from_secs(60), 1);
            cache.put_child(test_dir, name.to_owned(), ino, Duration::from_secs(60));
            if let Some(age) = age_opt {
                cache.backdate_inode_activity_for_test(ino, age);
            }
        }
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(ino_subdir, 2, 100),
            1,
            Duration::from_secs(60),
            1,
        );
        cache.put_child(
            test_dir,
            "old_subdir".to_owned(),
            ino_subdir,
            Duration::from_secs(60),
        );
        cache.backdate_inode_activity_for_test(ino_subdir, Duration::from_secs(120));

        // Helper to push pinned_inodes up to `target` using un-reclaimable fresh dirs.
        let mut next_pad = 1_000_000u64;
        let mut pad_to = |target: usize| {
            while cache.pinned_inode_count() < target {
                let ino = next_pad;
                next_pad += 1;
                cache.upsert_inode_and_inc_lookup(
                    sample_dir_stat(ino, 2, 100),
                    1,
                    Duration::from_secs(60),
                    1,
                );
            }
        };

        // 1. Mild excess (16_500 -> excess=116 < 4096): effective_min_age stays 30s -> 0 reclaimed.
        pad_to(16_500);
        let b1 = cache.collect_proactive_dentry_reclaims(
            1,
            soft_cap,
            Duration::from_secs(30),
            128,
            |_| false,
        );
        assert!(b1.is_empty(), "mild excess must keep full 30s min_age, got {b1:?}");

        // 2. >1.25x cap (20_500 > 20_480, excess=4116 >= 4096): effective_min_age = 5s
        //    -> ONLY `age_10s` is reclaimed; `age_3s`, `age_0s`, and `old_subdir` stay safe!
        pad_to(20_500);
        let b2 = cache.collect_proactive_dentry_reclaims(
            1,
            soft_cap,
            Duration::from_secs(30),
            128,
            |_| false,
        );
        assert_eq!(b2.len(), 1, "1.25x pressure must reclaim only 10s file, got {b2:?}");
        assert_eq!(b2[0].child_ino, ino_10s);

        // 3. >1.50x cap (24_600 > 24_576, excess=8216 >= 4096): effective_min_age = 1s
        //    -> ONLY `age_3s` is reclaimed; `age_0s` and `old_subdir` MUST still be protected!
        pad_to(24_600);
        let b3 = cache.collect_proactive_dentry_reclaims(
            1,
            soft_cap,
            Duration::from_secs(30),
            128,
            |_| false,
        );
        assert_eq!(b3.len(), 1, "1.50x pressure must reclaim only 3s file, got {b3:?}");
        assert_eq!(b3[0].child_ino, ino_3s);
        assert!(cache.has_inode(ino_fresh));
        assert!(cache.has_inode(ino_subdir));
    }

    #[test]
    fn amortized_evict_inode_shard_skips_hot_scan_below_threshold_and_sweeps_on_batch_or_maint() {
        // Default config: max_inodes = 262_144 -> inode_cap_per_shard = 4096, threshold = 64.
        let cache = MetaCache::new(MetaCacheConfig::default());
        assert_eq!(cache.inode_cap_per_shard(), 4096);
        let threshold = cache.hot_path_evict_min_unpinned();
        assert_eq!(threshold, 64);

        // Fill shard 0 (multiples of 64) to exact cap with 4,096 pinned inodes.
        for i in 1..=4096u64 {
            cache.upsert_inode_and_inc_lookup(
                sample_stat(i * 64, 64),
                1,
                Duration::from_secs(60),
                1,
            );
        }
        assert_eq!(cache.shard_unpinned_count(0), 0);

        // Insert 64 unpinned inodes in shard 0: for every insert while `unpinned_count < 64`,
        // hot-path `evict_inode_shard` MUST short-circuit in O(1) and return zero evicted entries!
        for i in 1..=64u64 {
            let ino = (100_000 + i) * 64;
            let (_, evicted) = cache.upsert_inode_and_inc_lookup_returning_evicted(
                sample_stat(ino, 64),
                1,
                Duration::from_secs(60),
                0,
            );
            assert!(
                evicted.is_empty(),
                "hot-path insert #{i} (unpinned before insert = {}) must skip O(N) scan",
                i - 1
            );
        }
        assert_eq!(cache.shard_unpinned_count(0), 64);

        // Next insert sees `unpinned_count == 64 >= threshold` -> sweeps ALL 64 unpinned entries
        // in one single amortized batch!
        let (_, batch_evicted) = cache.upsert_inode_and_inc_lookup_returning_evicted(
            sample_stat(200_000 * 64, 64),
            1,
            Duration::from_secs(60),
            1,
        );
        assert_eq!(
            batch_evicted.len(),
            64,
            "reaching threshold must sweep the full 64-entry unpinned batch"
        );
        assert_eq!(cache.shard_unpinned_count(0), 0);

        // Performance check: inserting 8,000 pinned inodes while 1 unpinned inode sits in shard 0
        // MUST stay O(1) per insert (previously O(N^2) scanning 4,096..12,096 entries twice each!).
        let _ = cache.upsert_inode_and_inc_lookup_returning_evicted(
            sample_stat(300_000 * 64, 64),
            1,
            Duration::from_secs(60),
            0,
        );
        assert_eq!(cache.shard_unpinned_count(0), 1);
        let started = Instant::now();
        for i in 1..=8_000u64 {
            let (_, ev) = cache.upsert_inode_and_inc_lookup_returning_evicted(
                sample_stat((400_000 + i) * 64, 64),
                1,
                Duration::from_secs(60),
                1,
            );
            assert!(ev.is_empty());
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "8,000 pinned inserts with 1 unpinned entry must short-circuit in O(1), took {:?}",
            started.elapsed()
        );
        assert_eq!(cache.shard_unpinned_count(0), 1);

        // Add 4 more unpinned entries (total 5 < 64) -> `run_maintenance` (`min_unpinned = 1`)
        // sweeps every last unpinned entry cleanly!
        for i in 1..=4u64 {
            let (_, ev) = cache.upsert_inode_and_inc_lookup_returning_evicted(
                sample_stat((500_000 + i) * 64, 64),
                1,
                Duration::from_secs(60),
                0,
            );
            assert!(ev.is_empty());
        }
        assert_eq!(cache.shard_unpinned_count(0), 5);
        let report = cache.run_maintenance(|_| false);
        assert_eq!(
            report.evicted_inodes.len(),
            5,
            "run_maintenance must sweep all remaining unpinned entries with min_unpinned = 1"
        );
        assert_eq!(cache.shard_unpinned_count(0), 0);
    }

    #[test]
    fn pass2_bounded_by_cross_shard_budget_and_rotates_cursor_to_later_shards() {
        // Populate all 64 shards with unreclaimable pinned directories (> 65,536 total) so
        // `dir_shards` is full across every shard with zero `reclaim_ring` spill.
        // Verify Pass 2 strictly obeys `pass2_total_budget = (budget * 4).clamp(4096, 65_536)`
        // per tick AND advances `reclaim_scan_cursor` across ticks to reach cold regular files
        // placed in later shards.
        const UNRECLAIMABLE_PER_SHARD: usize = 1_500;
        const COLD_PER_TARGET_SHARD: usize = 12;
        const TARGET_SHARDS: [usize; 2] = [50, 60];
        let total_unreclaimable = META_CACHE_SHARDS * UNRECLAIMABLE_PER_SHARD; // 96,000 > 65,536
        assert!(total_unreclaimable > 65_536);

        let cache = MetaCache::new(MetaCacheConfig {
            max_inodes: 131_072,
            max_dir_entries: 131_072, // 2,048 per shard (> 1,512) -> zero reclaim_ring spill
            ..Default::default()
        });
        cache.upsert_inode_and_inc_lookup(
            sample_dir_stat(1, 3, 100),
            1,
            Duration::from_secs(60),
            1,
        );

        let mut next_ino = 10_000u64;
        for s in 0..META_CACHE_SHARDS {
            let parent = 64 + s as u64; // shard_idx(parent) == s
            assert_eq!(MetaCache::shard_idx(parent), s);
            cache.upsert_inode_and_inc_lookup(
                sample_dir_stat(parent, 2, 100),
                1,
                Duration::from_secs(60),
                1,
            );
            for i in 0..UNRECLAIMABLE_PER_SHARD {
                let ino = next_ino;
                next_ino += 1;
                cache.upsert_inode_and_inc_lookup(
                    sample_dir_stat(ino, 2, 100),
                    1,
                    Duration::from_secs(60),
                    1,
                );
                cache.put_child(parent, format!("dir_{i:04}"), ino, Duration::from_secs(60));
            }
        }

        // Place cold reclaimable regular files in later shards (50 and 60), well past the
        // 65,536-entry Pass-2 budget from shard 0 (43 * 1,500 = 64,500; shard 43 takes 1,036).
        let mut expected_cold = HashSet::new();
        for &s in &TARGET_SHARDS {
            let parent = 64 + s as u64;
            for i in 0..COLD_PER_TARGET_SHARD {
                let ino = next_ino;
                next_ino += 1;
                expected_cold.insert(ino);
                cache.upsert_inode_and_inc_lookup(
                    sample_stat(ino, 64),
                    1,
                    Duration::from_secs(60),
                    1,
                );
                cache.put_child(
                    parent,
                    format!("cold_{s}_{i:02}"),
                    ino,
                    Duration::from_secs(60),
                );
                cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
            }
        }
        assert_eq!(
            cache.reclaim_ring_len(),
            0,
            "all entries must reside in Pass-2 dir_shards"
        );

        let total_entry_cursor = |c: &MetaCache| -> usize {
            c.reclaim_pass2_entry_cursor
                .iter()
                .map(|cur| cur.load(Ordering::Relaxed))
                .sum()
        };

        // Tick 1 with max_batch = 32,768 -> pass2_total_budget = 65,536:
        // Must stop at 65,536 inspected entries (visiting shards 0..=43 -> 44 shards),
        // advance `reclaim_scan_cursor` by 44, leave shards 44..63 untouched, and NOT yet
        // reach shards 50/60.
        let cursor_before_t1 = cache.reclaim_scan_cursor.load(Ordering::Relaxed);
        let inspected_before_t1 = total_entry_cursor(&cache);
        let batch1 = cache.collect_proactive_dentry_reclaims(
            1,
            1_000,
            Duration::from_secs(30),
            32_768,
            |_| false,
        );
        let inspected_t1 = total_entry_cursor(&cache) - inspected_before_t1;
        let cursor_after_t1 = cache.reclaim_scan_cursor.load(Ordering::Relaxed);
        assert!(
            batch1.is_empty(),
            "tick 1 must stop before shards 50/60 due to 65,536 cross-shard cap, got {batch1:?}"
        );
        assert_eq!(
            inspected_t1, 65_536,
            "tick 1 Pass-2 inspection must be bounded at exact pass2_total_budget (65,536)"
        );
        let expected_shards_t1 = 65_536usize.div_ceil(UNRECLAIMABLE_PER_SHARD); // 44
        assert_eq!(
            cursor_after_t1 - cursor_before_t1,
            expected_shards_t1,
            "reclaim_scan_cursor must advance by visited shard count ({expected_shards_t1}) for disjoint round-robin sweep"
        );
        for s in expected_shards_t1..META_CACHE_SHARDS {
            assert_eq!(
                cache.reclaim_pass2_entry_cursor[s].load(Ordering::Relaxed),
                0,
                "unvisited shard {s} must not have been scanned in tick 1"
            );
        }

        // Tick 2 starts at shard 44 (disjoint from tick 1!) -> reaches shards 50 and 60,
        // reclaims every cold regular file, and STILL stays bounded within 65,536!
        let inspected_before_t2 = total_entry_cursor(&cache);
        let batch2 = cache.collect_proactive_dentry_reclaims(
            1,
            1_000,
            Duration::from_secs(30),
            32_768,
            |_| false,
        );
        let inspected_t2 = total_entry_cursor(&cache) - inspected_before_t2;
        let cursor_after_t2 = cache.reclaim_scan_cursor.load(Ordering::Relaxed);
        assert!(
            inspected_t2 <= 65_536,
            "tick 2 Pass-2 inspection ({inspected_t2}) must stay within pass2_total_budget (65,536)"
        );
        assert!(
            cursor_after_t2 > cursor_after_t1 + 1,
            "reclaim_scan_cursor must continue rotating across ticks ({cursor_after_t1} -> {cursor_after_t2})"
        );
        let reclaimed_t2: HashSet<u64> = batch2.iter().map(|d| d.child_ino).collect();
        assert_eq!(
            reclaimed_t2, expected_cold,
            "tick 2 must reach rotated later shards (50 & 60) and reclaim all cold entries"
        );
        for d in &batch2 {
            assert!(d.confirmed_in_dir);
            cache.dec_lookup(d.child_ino, 1);
        }

        // Also verify smaller `max_batch = 1_024` (`pass2_total_budget = 4_096`) rotates across
        // consecutive ticks while strictly respecting the 4,096 per-tick inspection cap.
        let mut expected_small = HashSet::new();
        for &s in &[7usize, 31usize] {
            let parent = 64 + s as u64;
            for i in 0..4usize {
                let ino = next_ino;
                next_ino += 1;
                expected_small.insert(ino);
                cache.upsert_inode_and_inc_lookup(
                    sample_stat(ino, 64),
                    1,
                    Duration::from_secs(60),
                    1,
                );
                cache.put_child(
                    parent,
                    format!("cold_small_{s}_{i:02}"),
                    ino,
                    Duration::from_secs(60),
                );
                cache.backdate_inode_activity_for_test(ino, Duration::from_secs(60));
            }
        }
        let mut reclaimed_small = HashSet::new();
        for tick in 0..64 {
            let before_insp = total_entry_cursor(&cache);
            let before_cur = cache.reclaim_scan_cursor.load(Ordering::Relaxed);
            let batch = cache.collect_proactive_dentry_reclaims(
                1,
                1_000,
                Duration::from_secs(30),
                1_024,
                |_| false,
            );
            let delta_insp = total_entry_cursor(&cache) - before_insp;
            let after_cur = cache.reclaim_scan_cursor.load(Ordering::Relaxed);
            assert!(
                delta_insp <= 4_096,
                "tick {tick} with max_batch=1024 inspected {delta_insp} > pass2_total_budget (4096)"
            );
            assert!(
                after_cur > before_cur,
                "tick {tick} must advance reclaim_scan_cursor"
            );
            for d in batch {
                reclaimed_small.insert(d.child_ino);
                cache.dec_lookup(d.child_ino, 1);
            }
            if reclaimed_small.len() == expected_small.len() {
                break;
            }
        }
        assert_eq!(
            reclaimed_small, expected_small,
            "multi-tick bounded rotation (4,096/tick) must reach and reclaim cold entries in all shards"
        );
    }

    #[test]
    fn lazy_relatime_flag_touched_local_120b_invariant_and_heartbeat_drain() {
        assert_eq!(
            std::mem::size_of::<InodeMeta>(),
            120,
            "InodeMeta must remain exactly 120 bytes with FLAG_TOUCHED_LOCAL in bit 7"
        );
        let cache = MetaCache::new(MetaCacheConfig::default());
        let base_ns = 1_700_000_000_000_000_000u64;
        for ino in 100u64..700 {
            let mut st = sample_stat(ino, 4096);
            st.atime_ns = base_ns;
            cache.upsert_inode(st, 0, Duration::from_secs(60));
        }

        // Before 3600s elapsed -> must NOT mark touched.
        assert!(!cache.mark_inode_touched_if_relatime(100, base_ns + 3_599_000_000_000));
        assert!(cache.drain_touched_inos(512).is_empty());

        // At >= 3600s elapsed -> marks bit 7 and deduplicates repeated reads!
        let later_ns = base_ns + LAZY_RELATIME_INTERVAL_NS + 1;
        assert!(cache.mark_inode_touched_if_relatime(100, later_ns));
        assert!(
            !cache.mark_inode_touched_if_relatime(100, later_ns + 10_000),
            "repeated read must deduplicate via FLAG_TOUCHED_LOCAL"
        );
        assert!(cache.get_inode_any(100).unwrap().touched_local());

        // Mark all 600 inodes; heartbeat drain caps strictly at 512 unique entries per batch.
        for ino in 100u64..700 {
            let _ = cache.mark_inode_touched_if_relatime(ino, later_ns);
        }
        let batch1 = cache.drain_touched_inos(512);
        assert_eq!(batch1.len(), 512);
        let uniq1: HashSet<u64> = batch1.iter().copied().collect();
        assert_eq!(uniq1.len(), 512, "drained touched_inos must be deduplicated");
        assert!(
            !cache.get_inode_any(batch1[0]).unwrap().touched_local(),
            "drain must clear FLAG_TOUCHED_LOCAL"
        );

        let batch2 = cache.drain_touched_inos(512);
        assert_eq!(batch2.len(), 88);
        assert!(cache.drain_touched_inos(512).is_empty());
    }
}
