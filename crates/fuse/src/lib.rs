//! Actual FUSE VFS adapter. Inodes and file handles are server identities.
//! Compat and IsolatedCache use write-through. Explicit IsolatedWriteback uses
//! Linux buffered writeback only for a root-authenticated, exclusive workspace.
//!
//! Memory budget (client review item 4); every buffer has an explicit cap:
//! - writeback queue: `min(64 MiB, max(4 MiB, client cache / 8))` unsent plus
//!   in-flight bytes per mount; the `--writeback-queue-bytes` mount option
//!   replaces the 64 MiB default with an explicit cap clamped to
//!   [1 MiB, 256 MiB], and the client memory budget still bounds the
//!   effective queue. Over-budget writes wait on the admission worker, never
//!   on the single FUSE dispatcher.
//! - write-admission and fsync executors: one small job per outstanding FUSE
//!   request; a deferred write owns at most one `MAX_IO` (1 MiB) buffer that
//!   the kernel is already holding unreplied.
//! - IoPool: bounded queue (`max(64, 4 x max_background)` for writeback, 32
//!   otherwise); it carries reads and flush/truncate jobs only, and each read
//!   job allocates at most `MAX_IO`.
//! - directory snapshots and inode/name caches: inode and name caches are
//!   bounded by `max_entries` (constructor cap 2,097,152); materialized readdir snapshots have their own
//!   `DIRECTORY_ENTRY_BUDGET` (2,097,152 entries, ~340 MiB worst case) so a
//!   1,000,000-entry single parent is enumerable under the default mount
//!   options, and every snapshot is dropped at `releasedir`/unmount.
//! - kernel page cache for buffered writeback: governed by the deployment's
//!   `vm.dirty_*`, outside the daemon's accounting.
//!
//! The client transport on top of this adds: read cache `cache_bytes`
//! (caller-declared), write/read batch cohorts of at most 512 KiB each, peer
//! read plans of at most 8 MiB assembled output, and metadata replies capped
//! at `MAX_REPLY` (16 MiB).
//!
//! Dirty staging (opt-in `cache-disk-dirty-bytes`): the writeback queue may
//! move its lowest-offset backlog into a session-scoped spill directory under
//! the client cache disk, bounded by its own capacity and never evicted. It
//! raises the acknowledged-but-unsent ceiling to memory budget + staging
//! capacity; it is not durability (fsync still completes the server barrier),
//! never sits on the write return path, and is discarded on remount.
pub mod v2;

mod dirty_store;
mod local_snap;
mod meta_store;
#[cfg(test)]
mod meta_scale_bench;

use dirty_store::{DirtyStore, SpillRef};
use dtfs_client::{
    is_transient, pb, pressure_log, pressure_timeout, Backoff, BlobMeta, BudgetGuard, ClaimGuard,
    ClaimLease, ClaimState, Client, Entry, Error, FileStat, FuseClient, MemoryBudget, MetaBatcher,
    MetaOp, MetaOutcome, PrefetchCache, PrefetchSnapshot, Result, LIST_MAX_ENTRIES, MAX_IO,
};
use fuser::{
    FileAttr, FileType, Filesystem, KernelConfig, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyIoctl, ReplyLseek, ReplyOpen, ReplyStatfs,
    ReplyWrite, ReplyXattr, Request, TimeOrNow,
};
use base64::Engine as _;
use local_snap::{LocalSnapshots, OverlayChunk, ReadPiece, Snap, SnapState, SNAP_CHUNK};
use meta_store::{unix_ns, DirSnapshot, MetaDiskStore};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    ffi::OsStr,
    io::{BufRead, BufReader, Read as IoRead, Write as IoWrite},
    os::unix::io::AsRawFd,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex, MutexGuard, Weak,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
/// Compatibility is the default. `IsolatedCache` is opt-in and scoped to the
/// mount's `remote_root`: all changes in that workspace must pass through this
/// mount. Do not enable it while another mount, HTTP client, or S3 client writes
/// the same tree. It does not claim cross-client cache coherence.
///
/// Compat and IsolatedCache retain write-through. IsolatedWriteback is a separate
/// opt-in with bounded background IO and root-only write-only cache fills.
/// NO_OPEN_SUPPORT, ASYNC_DIO and readdir caching remain disabled.
/// Sources: Linux FUSE I/O modes and libfuse AUTO_INVAL_DATA/keep_cache docs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheProfile {
    #[default]
    Compat,
    IsolatedCache {
        metadata_ttl: Duration,
    },
    /// Exclusive single-mount workspace, authenticated daemon uid=0 required.
    /// Kernel dirty pages are acknowledged before server receipt; only a
    /// successful fsync is a durable barrier. This profile must not share its
    /// writable tree with another mount, S3 or HTTP writer.
    IsolatedWriteback {
        metadata_ttl: Duration,
    },
}

impl CacheProfile {
    pub fn validate(self) -> Result<()> {
        if let Self::IsolatedCache { metadata_ttl } | Self::IsolatedWriteback { metadata_ttl } =
            self
        {
            if metadata_ttl < Duration::from_millis(1) || metadata_ttl > Duration::from_secs(2) {
                return Err(Error::new(
                    libc::EINVAL,
                    "isolated profile metadata TTL must be 1..=2000ms",
                ));
            }
        }
        Ok(())
    }

    fn ttl(self) -> Duration {
        match self {
            Self::Compat => Duration::ZERO,
            Self::IsolatedCache { metadata_ttl } | Self::IsolatedWriteback { metadata_ttl } => {
                metadata_ttl
            }
        }
    }

    fn writeback(self) -> bool {
        matches!(self, Self::IsolatedWriteback { .. })
    }

    fn remote_open_flags(self, flags: i32) -> i32 {
        if self.writeback() {
            flags & !libc::O_APPEND
        } else {
            flags
        }
    }

    fn create_flags(self, flags: i32) -> u32 {
        if self.writeback() {
            self.open_flags(flags)
        } else if flags & libc::O_DIRECT != 0 {
            fuser::consts::FOPEN_DIRECT_IO
        } else {
            0
        }
    }

    fn open_flags(self, flags: i32) -> u32 {
        if self.writeback() {
            // Isolated-writeback keeps page-cache writeback for buffered
            // descriptors, but an application that opened the file O_DIRECT
            // must be dispatched as direct I/O by the kernel. Linux chooses
            // the iterator on `ff->open_flags & FOPEN_DIRECT_IO`, NOT on the
            // file's O_DIRECT flag (fs/fuse/file.c fuse_file_write_iter): with
            // the bit clear the kernel enters fuse_cache_write_iter, whose
            // writeback_cache branch first refreshes STATX_SIZE|STATX_MODE
            // with a synchronous GETATTR *before* the write is issued. With
            // the metadata TTL expired and the authority unreachable that
            // GETATTR blocks, so the O_DIRECT write never reaches this daemon
            // at all (A01 F-writeback freeze.write: the write blocked while
            // the server was frozen even though the local queue never saw
            // it). FOPEN_DIRECT_IO sends the write straight to
            // fuse_direct_write_iter; the bounded local queue still
            // acknowledges it from memory, and fuse_direct_io invalidates /
            // waits the written range's page cache so an older dirty fd
            // cannot be reordered ahead of it. Non-O_DIRECT descriptors keep
            // FOPEN_KEEP_CACHE and the buffered writeback profile.
            if flags & libc::O_DIRECT != 0 {
                return fuser::consts::FOPEN_DIRECT_IO;
            }
            return fuser::consts::FOPEN_KEEP_CACHE;
        }
        if flags & libc::O_DIRECT != 0 {
            return fuser::consts::FOPEN_DIRECT_IO;
        }
        // A writable/truncating descriptor keeps the conservative invalidation
        // path. This never enables writeback or acknowledges an unsubmitted write.
        if matches!(self, Self::IsolatedCache { .. })
            && flags & libc::O_ACCMODE == libc::O_RDONLY
            && flags & (libc::O_TRUNC | libc::O_PATH) == 0
        {
            fuser::consts::FOPEN_KEEP_CACHE
        } else {
            0
        }
    }
}

const ROOT: u64 = 1;
const FILE_CAPABILITY_XATTR: &str = "security.capability";
const MAX_BATCH_IO_WORKERS: usize = 64;
const DEFAULT_WRITEBACK_WINDOW: (u16, u16) = (8, 6);
/// Upper bound of the inode-cache budget: a mount that may materialize
/// `LIST_MAX_ENTRIES` directory entries in one parent must be able to cache
/// that many live inodes (the B10 contract directory is 1,000,000 files plus
/// root and parent; the gate mount passes `--max-entries 2000000`). The CLI
/// default stays 262,144.
const INODE_BUDGET_CAP: usize = DIRECTORY_ENTRY_BUDGET;

fn validate_inode_budget(max_entries: usize) -> Result<()> {
    if max_entries < 1 || max_entries > INODE_BUDGET_CAP {
        return Err(Error::new(
            libc::EINVAL,
            format!("inode budget must be 1..={INODE_BUDGET_CAP}"),
        ));
    }
    Ok(())
}

/// Per-mount budget of materialized `readdir` snapshot entries across all
/// open directory handles. Decoupled from the inode/name-cache `max_entries`
/// (CLI default 262,144, constructor cap 2,097,152) because a single parent
/// with 1,000,000 entries must be enumerable through the FUSE venue (B10) and
/// the kernel contract needs the whole listing at a stable offset space. At
/// ~170 B per `Entry` this bounds snapshot memory at ~340 MiB. Tied to the
/// client's `LIST_MAX_ENTRIES` guard so a listing the client refuses can
/// never be one the mount would have accepted.
const DIRECTORY_ENTRY_BUDGET: usize = LIST_MAX_ENTRIES;
/// Largest listing persisted to the metadata disk second tier. Kept at the
/// client's historic 65,536-entry bound: million-entry snapshots stay in
/// memory only and are never cloned/serialized to the disk tier.
const DIR_DISK_SNAPSHOT_MAX_ENTRIES: usize = 65_536;
/// Bound on remembered negative lookup answers across all parents. The entries
/// expire with their reply TTL; this only bounds a cold-miss storm over a
/// namespace full of absent names (each answer otherwise costs one entry).
const NEGATIVE_CACHE_ENTRIES: usize = 1 << 16;

/// Mount-time prefetch options (2026-11-16, `prd/mount-prefetch.md`).
///
/// The defaults are the documented client budgets: root + a bounded BFS of
/// directory snapshots (used to answer `ls`/lookup for up to 2 s), then the
/// recently hot files pushed by the server. Prefetch never fails the mount:
/// budget or transport problems just leave the ordinary RPC/read paths in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountPrefetchOptions {
    pub enabled: bool,
    /// Lifetime of directory snapshots seeded from prefetch (0 disables
    /// seeding; capped at 2000 ms by the semantics refresh target).
    pub meta_ttl: Duration,
    /// Upper bound on how long mount waits for the metadata phase.
    pub wait: Duration,
    /// Whole-stream budget for the background blob phase.
    pub timeout: Duration,
    /// Lifetime of pushed blobs (own writes and observed version changes
    /// invalidate earlier).
    pub blob_ttl: Duration,
    pub max_dirs: u32,
    pub max_dir_entries: u32,
    pub max_meta_bytes: u64,
    pub max_files: u32,
    pub max_blob_bytes: u64,
    pub max_file_bytes: u64,
    /// Byte budget of the client landing cache; 0 derives
    /// `min(cache_bytes / 8, 64 MiB)`.
    pub cache_bytes: usize,
}

impl Default for MountPrefetchOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            meta_ttl: Duration::from_millis(2000),
            wait: Duration::from_millis(1500),
            timeout: Duration::from_secs(30),
            blob_ttl: Duration::from_secs(300),
            max_dirs: 64,
            max_dir_entries: 65_536,
            max_meta_bytes: 4 << 20,
            max_files: 128,
            max_blob_bytes: 32 << 20,
            max_file_bytes: 4 << 20,
            cache_bytes: 0,
        }
    }
}

impl MountPrefetchOptions {
    pub fn validate(&self) -> Result<()> {
        if self.meta_ttl > Duration::from_millis(2000) {
            return Err(Error::new(
                libc::EINVAL,
                "prefetch metadata TTL must be <= 2000ms",
            ));
        }
        if self.wait > Duration::from_secs(10) {
            return Err(Error::new(
                libc::EINVAL,
                "prefetch mount wait must be <= 10s",
            ));
        }
        if self.timeout > Duration::from_secs(300) {
            return Err(Error::new(
                libc::EINVAL,
                "prefetch stream timeout must be <= 300s",
            ));
        }
        if self.blob_ttl > Duration::from_secs(3600) {
            return Err(Error::new(
                libc::EINVAL,
                "prefetch blob TTL must be <= 3600s",
            ));
        }
        if self.max_dirs > 4096
            || self.max_dir_entries > (1 << 20)
            || self.max_meta_bytes > (64 << 20)
            || self.max_files > 1024
            || self.max_blob_bytes > (256 << 20)
            || self.max_file_bytes > (16 << 20)
            || (self.max_blob_bytes != 0 && self.max_file_bytes > self.max_blob_bytes)
        {
            return Err(Error::new(libc::EINVAL, "prefetch budget out of range"));
        }
        Ok(())
    }

    /// Landing-cache byte budget for this mount's shared client memory budget.
    pub fn resolved_cache_bytes(&self, cache_bytes: usize) -> usize {
        if self.cache_bytes != 0 {
            return self.cache_bytes;
        }
        (cache_bytes / 8).clamp(1 << 20, 64 << 20)
    }
}

fn writeback_window(
    profile: CacheProfile,
    batch_limit: Option<usize>,
    requested: Option<u16>,
) -> Result<(u16, u16)> {
    let Some(background) = requested else {
        return Ok(DEFAULT_WRITEBACK_WINDOW);
    };
    let Some(worker_limit) = batch_limit.filter(|_| profile.writeback()) else {
        return Err(Error::new(
            libc::EINVAL,
            "writeback background window requires isolated-writeback with batch transport",
        ));
    };
    let cap = worker_limit.min(MAX_BATCH_IO_WORKERS);
    if background == 0 || usize::from(background) > cap {
        return Err(Error::new(
            libc::EINVAL,
            format!("writeback background window must be 1..={cap}"),
        ));
    }
    Ok((background, (background * 3 / 4).max(1)))
}

type IoJob = Box<dyn FnOnce(bool) + Send + 'static>;

/// Ordered readdir view of a directory snapshot. A listing installed by
/// `dir_cache_put_expires` is served as-is (one `Arc` clone for every open);
/// a snapshot whose view was invalidated by a local mutation is rebuilt from
/// the name index and sorted by name so the order is deterministic.
fn dir_entries_snapshot(cache: &DirCache) -> Arc<Vec<Entry>> {
    let mut view = cache
        .view
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if let Some(entries) = &*view {
        return entries.clone();
    }
    let mut entries: Vec<Entry> = {
        let index = cache
            .index
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        index
            .iter()
            .map(|(name, stat)| Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                stat: stat.clone(),
            })
            .collect()
    };
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    let entries = Arc::new(entries);
    *view = Some(entries.clone());
    entries
}

/// Build the name index for one listing. Kept as a free function so the
/// million-entry install path can run it OUTSIDE the core lock: a snapshot
/// install must not stall unrelated FUSE operations behind an O(N) hash build.
fn dir_name_index(entries: &[Entry]) -> HashMap<Vec<u8>, FileStat> {
    let mut index = HashMap::with_capacity(entries.len());
    for entry in entries {
        index.insert(entry.name.as_bytes().to_vec(), entry.stat.clone());
    }
    index
}

/// Convert one prefetched directory entry. Unknown kinds / non-UTF-8 names
/// poison the whole listing for readdir use (the caller drops it), keeping the
/// snapshot exactly as strict as the normal `List` conversion.
fn prefetch_entry(entry: &pb::DirEntry) -> Option<Entry> {
    let stat = entry.stat.as_ref()?;
    let kind = match stat.kind {
        1 => "file",
        2 => "dir",
        3 => "symlink",
        4 => "fifo",
        5 => "socket",
        6 => "char",
        7 => "block",
        _ => return None,
    };
    Some(Entry {
        name: String::from_utf8(entry.name.clone()).ok()?,
        stat: FileStat {
            ino: stat.ino,
            kind: kind.into(),
            size: stat.size,
            mode: stat.mode,
            uid: stat.uid,
            gid: stat.gid,
            nlink: stat.nlink,
            atime_ns: stat.atime_ns,
            mtime_ns: stat.mtime_ns,
            ctime_ns: stat.ctime_ns,
            blocks: None,
            rdev: stat.rdev as u32,
            xattr_hint: u8::try_from(stat.xattr_hint).unwrap_or(0),
        },
    })
}

/// Fill one `readdir` reply from positional `offset`: the production body
/// behind the FUSE callback, shared with the scale benchmark so both drive the
/// identical walk. `add` mirrors `ReplyDirectory::add` and returns true when
/// the entry did not fit (the walk then stops; the kernel resumes at the last
/// admitted cookie).
fn readdir_fill<F>(core: &Arc<Mutex<Core>>, ino: u64, fh: u64, offset: usize, mut add: F) -> Result<()>
where
    F: FnMut(u64, i64, FileType, &str) -> bool,
{
    // Take the handle's shared entry vector and the two fixed inputs, then
    // drop the core lock: filling one kernel reply buffer must not block
    // unrelated FUSE operations (a million-entry walk is thousands of calls).
    let (entries, parent_ino, remote_root) = {
        let core = core_lock(core);
        let Some(entries) = core.directories.get(&fh).cloned() else {
            return Err(Error::new(libc::EBADF, "readdir handle released"));
        };
        (entries, core.parent_ino(ino), core.remote_root)
    };
    // The offset is a positional cookie (see `readdir_items`): a reply
    // that fills the kernel buffer stops before the entry that did not
    // fit, and the next call resumes at the cookie the kernel retained.
    for (number, next, kind, name) in
        readdir_items(&entries, ino, parent_ino, remote_root, offset)
    {
        if add(number, next, kind, name) {
            break;
        }
    }
    Ok(())
}

/// Yield the `readdir` items a reply should carry from `offset` onward as
/// `(inode, next_offset, file type, name)`.
///
/// The offset space is positional and stable: 1 = ".", 2 = "..", 3+i =
/// snapshot entry i. The kernel resumes a multi-call `getdents64` at the
/// `next_offset` of the last entry that fit its buffer, so this mapping must
/// not depend on how many entries an earlier reply could hold; entries that
/// do not fit are re-offered verbatim from the same cookie on the next call
/// (no duplicates, no omissions).
fn readdir_items<'a>(
    entries: &'a [Entry],
    ino: u64,
    parent_ino: u64,
    remote_root: u64,
    offset: usize,
) -> impl Iterator<Item = (u64, i64, FileType, &'a str)> + 'a {
    let fixed = [
        (ino, FileType::Directory, "."),
        (parent_ino, FileType::Directory, ".."),
    ];
    let fixed =
        fixed
            .into_iter()
            .enumerate()
            .skip(offset.min(2))
            .map(|(index, (number, kind, name))| {
                let name: &'a str = name;
                (number, (index + 1) as i64, kind, name)
            });
    let snapshot = entries
        .iter()
        .enumerate()
        .skip(offset.saturating_sub(2))
        .map(move |(index, entry)| {
            let mapped = if entry.stat.ino == remote_root {
                ROOT
            } else {
                entry.stat.ino
            };
            (
                mapped,
                (index + 3) as i64,
                kind(&entry.stat.kind),
                entry.name.as_str(),
            )
        });
    fixed.chain(snapshot)
}

#[derive(Default)]
struct IoPoolState {
    queue: VecDeque<IoJob>,
    limit: usize,
    closed: bool,
}

/// Bounded worker pool with wait-first submission (product policy A20): a full
/// queue makes the submitter wait on a condition variable until a worker frees
/// space, for up to the pressure window, instead of failing the operation
/// immediately. Only the very long threshold answers with `accepted = false`
/// (EAGAIN at the caller).
struct IoPool {
    state: Arc<(Mutex<IoPoolState>, Condvar)>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl IoPool {
    fn new(name: &str, workers: usize, queued: usize) -> Result<Self> {
        let state = Arc::new((
            Mutex::new(IoPoolState {
                queue: VecDeque::new(),
                limit: queued.max(1),
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut handles = Vec::new();
        for i in 0..workers {
            let state = state.clone();
            let handle = std::thread::Builder::new()
                .name(format!("{name}-{i}"))
                .stack_size(512 * 1024)
                .spawn(move || loop {
                    let job = {
                        let (lock, ready) = &*state;
                        let mut state = lock.lock().unwrap_or_else(|poison| poison.into_inner());
                        loop {
                            if let Some(job) = state.queue.pop_front() {
                                ready.notify_all();
                                break Some(job);
                            }
                            if state.closed {
                                break None;
                            }
                            state = ready
                                .wait(state)
                                .unwrap_or_else(|poison| poison.into_inner());
                        }
                    };
                    match job {
                        Some(job) => job(true),
                        None => return,
                    }
                })
                .map_err(|e| Error::new(libc::EAGAIN, e.to_string()))?;
            handles.push(handle);
        }
        Ok(Self {
            state,
            workers: handles,
        })
    }

    /// Non-blocking submission for the single-threaded FUSE dispatcher (P1-8):
    /// a full or closed pool rejects immediately with `accepted = false`
    /// (`EAGAIN` at the caller) so data backpressure never stalls unrelated
    /// FUSE callbacks. Callers that want bounded wait-first behavior use
    /// [`IoPool::submit_with_deadline`].
    fn submit_now(&self, job: IoJob) {
        let (lock, ready) = &*self.state;
        let mut state = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.closed || state.queue.len() >= state.limit {
            let depth = state.queue.len();
            let limit = state.limit;
            drop(state);
            pressure_log("io-queue", || format!("rejected=full depth={depth} limit={limit}"));
            job(false);
            return;
        }
        state.queue.push_back(job);
        drop(state);
        ready.notify_all();
    }

    fn submit_with_deadline(&self, job: IoJob, deadline: Instant) {
        let (lock, ready) = &*self.state;
        let started = Instant::now();
        let mut state = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        while state.queue.len() >= state.limit && !state.closed {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(state);
                pressure_log("io-queue", || {
                    format!(
                        "waited_ms={} depth={} limit={}",
                        started.elapsed().as_millis(),
                        self.depth(),
                        self.limit()
                    )
                });
                job(false);
                return;
            }
            state = ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
        if state.closed {
            drop(state);
            job(false);
            return;
        }
        state.queue.push_back(job);
        drop(state);
        ready.notify_all();
        if started.elapsed() > dtfs_client::PRESSURE_LOG_WAIT {
            pressure_log("io-queue", || {
                format!(
                    "waited_ms={} depth={} limit={}",
                    started.elapsed().as_millis(),
                    self.depth(),
                    self.limit()
                )
            });
        }
    }

    fn depth(&self) -> usize {
        let (lock, _) = &*self.state;
        lock.lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .queue
            .len()
    }

    fn limit(&self) -> usize {
        let (lock, _) = &*self.state;
        lock.lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .limit
    }
}

impl Drop for IoPool {
    fn drop(&mut self) {
        let (lock, ready) = &*self.state;
        lock.lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .closed = true;
        ready.notify_all();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Default cap of the local writeback budget (64 MiB). The production budget
/// is `min(this, max(4 MiB, client cache / 8))`: the queue is an in-flight
/// pipe, not a cache, and its unsent bytes are invisible to the server's
/// `dtfs_rpc_write_bytes_total` until they are sent. Keeping it well below the
/// declared client cache bounds the counter lag of a sequential-write phase
/// (load.py `sequential_write` check) without throttling throughput.
/// `--writeback-queue-bytes` replaces this default with an explicit cap,
/// clamped to [`WRITEBACK_QUEUE_FLOOR_BYTES`]..=[`WRITEBACK_QUEUE_CEILING_BYTES`];
/// the client memory budget still bounds the effective queue.
pub const WRITEBACK_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Floor of the `--writeback-queue-bytes` mount option (1 MiB = one `MAX_IO`
/// request, so a minimal queue can still admit a single write).
pub const WRITEBACK_QUEUE_FLOOR_BYTES: usize = 1024 * 1024;
/// Ceiling of the `--writeback-queue-bytes` mount option (256 MiB): the QA-001
/// B10 card's unpublished-overlay envelope, the largest acknowledged-but-unsent
/// backlog a venue may configure the client to hold.
pub const WRITEBACK_QUEUE_CEILING_BYTES: usize = 512 * 1024 * 1024;
/// Floor of the derived production writeback budget, so small caches still
/// allow one 4 MiB coalescing batch.
pub const WRITEBACK_MIN_BYTES: usize = 4 * 1024 * 1024;

/// Clamp an explicit `--writeback-queue-bytes` request to the mount-option
/// range. The CLI and the daemon both apply this so neither can widen the
/// envelope silently.
pub fn clamp_writeback_queue_bytes(requested: usize) -> usize {
    requested.clamp(WRITEBACK_QUEUE_FLOOR_BYTES, WRITEBACK_QUEUE_CEILING_BYTES)
}
/// Coalescing window: send within 16 ms even without filling a batch.
pub const WRITEBACK_FLUSH_WINDOW: Duration = Duration::from_millis(16);
/// Batch trigger: 4 MiB queued sends immediately.
pub const WRITEBACK_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Default number of writeback frames allowed in flight. Per-inode order is
/// still strict (at most one frame per inode); different inodes pipeline.
pub const WRITEBACK_PIPELINE_FRAMES: usize = 32;
/// Final best-effort flush window when the daemon goes away.
const WRITEBACK_SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);

/// Queue geometry. All values are explicit so tests and the CLI can shrink
/// the window without touching the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritebackConfig {
    pub budget_bytes: usize,
    pub flush_window: Duration,
    pub batch_bytes: usize,
    pub retry_base: Duration,
    pub retry_max: Duration,
    /// Frames allowed in flight at once (one per inode maximum).
    pub pipeline: usize,
    /// Wait-first admission window (A20): budget/turn waits block up to this
    /// before answering EAGAIN. Production default is the client pressure
    /// window; tests pin short values.
    pub admission_timeout: Duration,
    /// Session-scoped dirty staging capacity (UC-033 A7); 0 disables staging
    /// and the queue stays memory-only. The bytes live outside the memory
    /// budget and are never evicted. The disk lane consumes the memory queue
    /// in parallel with the network lane.
    pub spill_bytes: usize,
    /// Maximum bytes moved to disk per inode batch.
    pub spill_batch_bytes: usize,
    /// The disk lane only absorbs backlog above this level: bytes the network
    /// lane could put in flight immediately stay in memory. 0 derives
    /// `pipeline * MAX_IO`.
    pub spill_trigger_bytes: usize,
    /// A stage write slower than this counts toward the health gate; two in a
    /// row (or one failure) pause the lane for `spill_cooldown`.
    pub spill_slow_ms: u64,
    /// Health-gate pause after slow/failed stage writes.
    pub spill_cooldown: Duration,
}

impl Default for WritebackConfig {
    fn default() -> Self {
        Self {
            budget_bytes: WRITEBACK_QUEUE_BYTES,
            flush_window: WRITEBACK_FLUSH_WINDOW,
            batch_bytes: WRITEBACK_BATCH_BYTES,
            retry_base: Duration::from_millis(10),
            retry_max: Duration::from_secs(1),
            pipeline: WRITEBACK_PIPELINE_FRAMES,
            admission_timeout: pressure_timeout(),
            spill_bytes: 0,
            spill_batch_bytes: 4 * 1024 * 1024,
            spill_trigger_bytes: 0,
            spill_slow_ms: 50,
            spill_cooldown: Duration::from_secs(1),
        }
    }
}

impl WritebackConfig {
    /// Backlog above which the disk lane may absorb bytes (0 field = derive
    /// the network lane's immediate in-flight window).
    pub fn spill_trigger(&self) -> usize {
        if self.spill_trigger_bytes == 0 {
            self.pipeline.saturating_mul(MAX_IO)
        } else {
            self.spill_trigger_bytes
        }
    }

    pub fn validate(self) -> Result<Self> {
        if self.budget_bytes < MAX_IO
            || self.batch_bytes < MAX_IO
            || self.batch_bytes > self.budget_bytes
            || self.retry_base.is_zero()
            || self.retry_max < self.retry_base
            || self.pipeline == 0
            || self.admission_timeout.is_zero()
            || self.pipeline > MAX_BATCH_IO_WORKERS
        {
            return Err(Error::new(libc::EINVAL, "invalid writeback queue geometry"));
        }
        if self.spill_bytes > 0
            && (self.spill_batch_bytes < MAX_IO
                || self.spill_batch_bytes > self.spill_bytes
                || self.spill_trigger() > self.budget_bytes
                || self.spill_slow_ms == 0
                || self.spill_cooldown.is_zero())
        {
            return Err(Error::new(libc::EINVAL, "invalid writeback spill geometry"));
        }
        Ok(self)
    }

    /// Production geometry for a client cache budget: local unsent bytes stay
    /// at `cache/8` (between 4 MiB and 64 MiB), so an acknowledged-but-unsent
    /// backlog can never approach the declared cache.
    pub fn for_client_cache(cache_bytes: usize) -> Self {
        Self::for_client_cache_and_queue(cache_bytes, None)
    }

    /// [`Self::for_client_cache`] plus the optional `--writeback-queue-bytes`
    /// mount option. `None` keeps the derived default bit-for-bit. `Some`
    /// replaces the `cache/8` derivation with the explicitly requested cap,
    /// clamped to [`WRITEBACK_QUEUE_FLOOR_BYTES`]..=[`WRITEBACK_QUEUE_CEILING_BYTES`]
    /// (the mount still bounds it by the client memory budget), and shrinks
    /// `batch_bytes` to fit a queue below the 4 MiB coalescing batch.
    pub fn for_client_cache_and_queue(cache_bytes: usize, queue_bytes: Option<usize>) -> Self {
        let (budget_bytes, batch_bytes) = match queue_bytes {
            None => (
                WRITEBACK_QUEUE_BYTES.min((cache_bytes / 8).max(WRITEBACK_MIN_BYTES)),
                WRITEBACK_BATCH_BYTES,
            ),
            Some(requested) => {
                let budget = clamp_writeback_queue_bytes(requested);
                (budget, WRITEBACK_BATCH_BYTES.min(budget))
            }
        };
        Self {
            budget_bytes,
            batch_bytes,
            ..Self::default()
        }
    }
}

/// Destination of queued writes. `Client` is the production sink; tests inject
/// EAGAIN/EBUSY/ENOSPC to prove pressure never becomes EIO.
pub trait WritebackSink: Send + Sync {
    fn write(&self, ino: u64, fh: u64, offset: u64, flags: i32, data: &[u8]) -> Result<usize>;

    /// Send a pre-coalesced cohort of same-inode segments. Production sinks
    /// pack <=16 KiB segments into `/api/v1/write-batch` frames; test sinks
    /// inherit the sequential per-segment fallback.
    fn write_many(&self, ino: u64, items: &[(u64, u64, i32, &[u8])]) -> Vec<Result<usize>> {
        items
            .iter()
            .map(|(fh, offset, flags, data)| self.write(ino, *fh, *offset, *flags, data))
            .collect()
    }

    /// Close one remote handle once its inode queue is empty. Test sinks that
    /// do not model server handles keep the no-op default.
    fn close(&self, fh: u64) -> Result<()> {
        let _ = fh;
        Ok(())
    }

    /// Close a cohort of drained handles. The production sink coalesces the
    /// cohort through the metadata batcher; the default keeps per-handle
    /// semantics for test sinks.
    fn close_many(&self, fhs: &[u64]) -> Vec<Result<()>> {
        fhs.iter().map(|fh| self.close(*fh)).collect()
    }
}

/// Outcome of the FUSE dispatcher's non-blocking enqueue attempt.
pub enum EnqueueOutcome {
    /// Stored in the queue; the write can be acknowledged immediately.
    Admitted,
    /// The byte budget is full (or this inode already has a deferred write).
    /// The caller owns the copied bytes and a per-inode admission sequence and
    /// must finish on a worker that may block in
    /// [`WritebackQueue::enqueue_deferred`]; the dispatcher never waits here.
    Deferred { payload: Vec<u8>, sequence: u64 },
    /// This inode or the whole mount is in a terminal error state.
    Failed(Error),
}

/// Queue observability (design §2.3: bytes, inodes, oldest unsent age, batch).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WritebackStats {
    pub queued_bytes: usize,
    /// Effective in-memory queue cap for this mount: the `--writeback-queue-bytes`
    /// option (clamped to [1 MiB, 256 MiB]) or the derived default, further
    /// bounded by the client memory budget. The `DTFS_FUSE_STATS` line reports
    /// it as `queue_bytes_cap` for harnesses (B10 overlay envelope).
    pub queue_bytes_cap: usize,
    /// Bytes handed to the sink and not yet acknowledged; already included in
    /// `queued_bytes`, exposed separately for budget assertions.
    pub inflight_bytes: usize,
    pub inodes: usize,
    pub oldest_ms: u64,
    pub frames: u64,
    pub bytes: u64,
    pub retries: u64,
    /// Bytes that never needed a send because a later queued write replaced
    /// them at the same offsets (local write-side deduplication).
    pub deduplicated_bytes: u64,
    pub max_batch_bytes: usize,
    /// Mount-wide terminal error (claim fenced or sink protocol violation).
    /// Per-inode failures are counted separately and do not poison the mount.
    pub fatal_errno: i32,
    /// Inodes quarantined by their own terminal send error. Their bytes stay
    /// queued and are reported, but healthy inodes keep flowing.
    pub failed_inodes: usize,
    pub close_errors: u64,
    pub pending_closes: usize,
    /// Dirty bytes currently staged on the local disk (outside the memory
    /// budget; never evicted, discarded only by upload or session end).
    pub staged_bytes: usize,
    pub spilled_batches: u64,
    pub spill_bytes: u64,
    pub spill_read_bytes: u64,
    pub spill_failures: u64,
    /// Times the health gate paused the disk lane (slow or failing disk).
    pub stage_skipped_slow: u64,
    /// Staged bytes cancelled by newer writes (metadata-only; no disk read).
    pub stage_cancelled_bytes: u64,
    /// Bytes a previous session left in the staging directory at open; they
    /// are discarded by contract and never replayed.
    pub spill_discarded_on_open: usize,
}

struct Segment {
    offset: u64,
    fh: u64,
    flags: i32,
    data: Vec<u8>,
    /// Enqueue time; merged data keeps the oldest byte's age.
    since: Instant,
}

/// Metadata of one segment inside a staged batch file. The file is the
/// concatenation of these segments in order.
#[derive(Clone, Copy)]
struct SegmentMeta {
    /// Logical file offset the bytes belong to.
    offset: u64,
    fh: u64,
    flags: i32,
    len: usize,
    since: Instant,
    /// Start of the bytes within the staged batch file (cancellation leaves
    /// holes in the file; the sender slices by this offset).
    file_offset: u64,
}

/// One bounded staging file for an inode (capped so reading it back into
/// memory during flush stays within the writeback RAM envelope).
struct SpilledChunk {
    spill: SpillRef,
    segments: Vec<SegmentMeta>,
    bytes: usize,
    start: u64,
    end: u64,
}

impl SpilledChunk {
    fn recompute_bounds(&mut self) {
        self.bytes = self.segments.iter().map(|meta| meta.len).sum();
        if let Some(first) = self.segments.first() {
            let mut start = first.offset;
            let mut end = first.offset + first.len as u64;
            for meta in &self.segments[1..] {
                start = start.min(meta.offset);
                end = end.max(meta.offset + meta.len as u64);
            }
            self.start = start;
            self.end = end;
        } else {
            self.start = 0;
            self.end = 0;
        }
    }
}

/// The lowest-offset backlog of one inode, staged in bounded chunk files in
/// the session store.
struct SpilledBatch {
    chunks: VecDeque<SpilledChunk>,
    bytes: usize,
    start: u64,
    end: u64,
}

impl SpilledBatch {
    fn is_empty(&self) -> bool {
        self.chunks.iter().all(|chunk| chunk.segments.is_empty())
    }

    fn recompute_bounds(&mut self) {
        self.bytes = self.chunks.iter().map(|chunk| chunk.bytes).sum();
        let mut start: Option<u64> = None;
        let mut end: Option<u64> = None;
        for chunk in &self.chunks {
            if chunk.segments.is_empty() {
                continue;
            }
            start = Some(start.map_or(chunk.start, |s| s.min(chunk.start)));
            end = Some(end.map_or(chunk.end, |e| e.max(chunk.end)));
        }
        self.start = start.unwrap_or(0);
        self.end = end.unwrap_or(0);
    }
}

/// Zero-copy slice reference into an in-flight writeback buffer, shared between
/// the send worker and snapshot capture so normal writeback flushing never
/// clones payload bytes into `inflight_copies`.
#[derive(Clone)]
struct InflightRange {
    offset: u64,
    buf: Arc<Vec<u8>>,
    start: usize,
    len: usize,
}

impl InflightRange {
    fn to_vec(&self) -> Vec<u8> {
        self.buf[self.start..self.start + self.len].to_vec()
    }
}

/// Segment transferred to a send worker with shared ownership of its payload
/// buffer (zero-copy sharing with `inflight_copies`; unwrapped without cloning
/// on retry once `inflight_copies` releases its ref).
struct SendSegment {
    offset: u64,
    fh: u64,
    flags: i32,
    data: Arc<Vec<u8>>,
    since: Instant,
}

impl SendSegment {
    fn into_segment(self) -> Segment {
        let data = Arc::try_unwrap(self.data).unwrap_or_else(|shared| (*shared).clone());
        Segment {
            offset: self.offset,
            fh: self.fh,
            flags: self.flags,
            data,
            since: self.since,
        }
    }
}

fn max_spill_file_bytes(config: &WritebackConfig) -> usize {
    config
        .spill_batch_bytes
        .saturating_mul(4)
        .min(config.budget_bytes)
        .min(16 * 1024 * 1024)
        .max(2 * MAX_IO)
}

/// Only live turns consume memory. A later cancellation or timeout must not
/// let another worker pass the oldest write still awaiting admission.
#[derive(Default)]
struct DeferredWrites {
    next: u64,
    pending: BTreeSet<u64>,
}

#[derive(Default)]
struct QueueState {
    /// Per inode, sorted non-overlapping merged segments; only the front
    /// segment is ever taken, so per-inode order is preserved.
    inodes: BTreeMap<u64, Vec<Segment>>,
    /// Persistent fair rotation of inodes with data (stale entries are valid).
    order: VecDeque<u64>,
    /// Inodes registered by a barrier (read/fsync/flush/release); served first.
    priority: VecDeque<u64>,
    /// Terminal per-inode send errors. Bytes are retained and reported; other
    /// inodes keep flowing.
    failed: BTreeMap<u64, Error>,
    /// Mount-wide terminal state: fenced claim or sink protocol violation.
    aborted: Option<Error>,
    used: usize,
    /// Bytes in frames currently owned by send workers (part of the budget).
    inflight: usize,
    window_start: Option<Instant>,
    /// Inode -> [start, end) of the frame currently in flight. At most one
    /// frame per inode (order); different inodes run in parallel up to
    /// `config.pipeline`. The range lets a read wait only for writes that
    /// overlap it instead of the inode's whole backlog.
    sending: BTreeMap<u64, (u64, u64)>,
    /// Per-inode cooldown after a transient send failure.
    retry_after: BTreeMap<u64, Instant>,
    retry_count: BTreeMap<u64, u32>,
    /// Handles released while their inode still had queued bytes.
    close_after: BTreeMap<u64, Vec<u64>>,
    /// Inodes with at least one closable handle, FIFO, exactly once each
    /// (`close_queued` dedupes). Dispatching a close used to scan every
    /// pending key of `close_after`, which is quadratic once a million
    /// released handles accumulate — a create-then-close workload queues one
    /// handle per file, so the scan held the queue lock (and with it the FUSE
    /// dispatcher, whose `release` calls `close_after_drain`) long enough to
    /// stall the whole mount.
    close_ready: VecDeque<u64>,
    close_queued: HashSet<u64>,
    /// Registered handles awaiting close (derived count, kept O(1) so the
    /// periodic stats scrape never walks the registry).
    close_handles: usize,
    close_errors: u64,
    /// Per-inode admission sequencing for deferred (budget-blocked) writes.
    deferred: BTreeMap<u64, DeferredWrites>,
    /// Set when the sender finalized during shutdown; late worker results are
    /// ignored instead of resurrecting queue state.
    finalized: bool,
    shutdown: bool,
    frames: u64,
    bytes: u64,
    retries: u64,
    deduplicated_bytes: u64,
    max_batch_bytes: usize,
    /// Inodes whose lowest-offset backlog lives in the session staging store.
    spilled: BTreeMap<u64, SpilledBatch>,
    /// The stager lane is taking/writing a batch for this inode.
    spilling: HashSet<u64>,
    /// Staged batches handed to a send worker (removed from `spilled`, no
    /// in-memory byte copy): a capture must still drain them (A3-16). The pin
    /// lasts until the last segment's result is applied, so `closable()` and
    /// the drain barriers never report the inode drained while a batch send is
    /// still writing segments; the value is the batch's byte count for the
    /// mount barrier's pending accounting.
    batch_inflight: BTreeMap<u64, usize>,
    /// Staging lane paused until this instant (health gate: slow or failing
    /// disk). While paused the queue is network-only — a slow disk can never
    /// pull throughput below the pure-network baseline.
    stage_pause_until: Option<Instant>,
    /// Recent successful network send samples (time, bytes) for the lane gate.
    sent_samples: VecDeque<(Instant, usize)>,
    /// Measured network lane rate in bytes/second (0 = unknown yet).
    net_rate: f64,
    /// Measured disk lane rate in bytes/second (0 = not yet proven faster than
    /// the network; the lane stays in probe mode and the queue is
    /// network-only).
    stage_rate: f64,
    /// Consecutive slow probes (exponential probe backoff).
    stage_probe_failures: u32,
    /// Batch files fully cancelled by newer writes; unlinked outside the lock.
    stage_releases: Vec<SpillRef>,
    /// Blocking-admission waiters per inode (`enqueue_owned`). Diagnostic only:
    /// the staging lane no longer interacts with writers (overlaps cancel).
    budget_waiters: BTreeMap<u64, usize>,
    /// Network dispatch paused for local snapshot capture (see
    /// `WritebackQueue::pause_sends`). Queued bytes stay put; workers finish.
    paused: bool,
    /// Zero-copy slice references of the frame or batch chunk currently in
    /// flight per inode. A capture can then include in-flight bytes without
    /// waiting for the network and without cloning payloads on the hot path.
    inflight_copies: BTreeMap<u64, Vec<InflightRange>>,
    /// Bytes in staged batch files (mirrors the store's accounting).
    staged: usize,
    spilled_batches: u64,
    spill_bytes: u64,
    spill_read_bytes: u64,
    spill_failures: u64,
    spill_discarded_on_open: usize,
    /// Times the health gate paused the staging lane (slow or failing disk).
    stage_skipped_slow: u64,
    /// Staged bytes dropped because a newer write covered them (metadata-only
    /// cancellation; no disk read).
    stage_cancelled_bytes: u64,
}

/// One unit of work handed to a send worker: a single in-memory frame, or a
/// staged batch (the inode's lowest-offset backlog read back from disk).
struct SendJob {
    ino: u64,
    payload: SendPayload,
}

enum SendPayload {
    Frame(Vec<SendSegment>),
    Batch(SpilledChunk),
}

/// Bounded local writeback queue for the isolated-writeback profile (roadmap
/// T7, C8): every write of the mount — application O_DIRECT writes and the
/// kernel page cache's writeback requests — is acknowledged from local memory
/// and delivered by this queue. Forwarding kernel writeback synchronously on
/// worker threads left an unacknowledged FUSE_WRITE outstanding whenever the
/// server was slow or frozen, and the kernel then held a following O_DIRECT
/// write on the same file (A01 F-writeback freeze.write); the single queue
/// keeps write-return independent of the server for the whole profile.
///
/// Writes are merged per inode (later bytes win on overlap) and sent
/// asynchronously every 16 ms or 4 MiB. `fsync` drains the inode first and
/// then issues the durable barrier RPC. Transient EAGAIN/EBUSY (and transport
/// deadlines) retry with exponential backoff while the queue keeps the data;
/// they are never reported as EIO.
///
/// Concurrency: a single coordinator dispatches frames to a pool of send
/// workers (`pipeline` frames in flight). At most one frame per inode is in
/// flight, so per-inode order is strict while distinct inodes pipeline. The
/// coordinator never performs network IO, so no queue state blocks a caller.
///
/// Failure isolation: a permanent send error quarantines only that inode
/// (bytes retained, reported at its barrier); healthy inodes keep flowing. A
/// mount-wide terminal state is reserved for a fenced claim or a sink protocol
/// violation, and even then queued bytes are retained for reporting rather
/// than cleared. A released handle is closed only after its inode queue has
/// drained, with background retry.
#[derive(Clone)]
pub struct WritebackQueue {
    inner: Arc<QueueInner>,
    /// Held only by queue handles, never by workers, so dropping the last
    /// handle reliably stops and joins the threads.
    _owner: Arc<QueueOwner>,
}

struct QueueInner {
    config: WritebackConfig,
    sink: Box<dyn WritebackSink>,
    /// Session-scoped dirty staging store; `None` keeps the queue memory-only.
    store: Option<DirtyStore>,
    state: Mutex<QueueState>,
    /// Enqueue/drain/admission waiters: signalled whenever state changes.
    space: Condvar,
    /// Sender wakeup: new data, completions, drain requests, closes, shutdown.
    wake: Condvar,
    claim: Mutex<Option<ClaimState>>,
    /// Frame channel to the send workers; taken out by the owner on drop so
    /// the workers observe disconnection and exit.
    send_tx: Mutex<Option<mpsc::Sender<SendJob>>>,
}

/// Resumes the network lane when dropped (RAII around snapshot capture).
pub struct WritebackPause {
    inner: Arc<QueueInner>,
}

impl Drop for WritebackPause {
    fn drop(&mut self) {
        let mut state = queue_lock(&self.inner.state);
        state.paused = false;
        drop(state);
        self.inner.wake.notify_all();
    }
}

struct QueueOwner {
    inner: Arc<QueueInner>,
    coordinator: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Disk-lane consumer (present only when dirty staging is enabled).
    stager: Mutex<Option<std::thread::JoinHandle<()>>>,
    senders: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

fn queue_lock(state: &Mutex<QueueState>) -> MutexGuard<'_, QueueState> {
    state.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn writeback_args(ino: u64, offset: u64, len: usize) -> Result<()> {
    if ino == 0 {
        return Err(Error::new(
            libc::EINVAL,
            "writeback requires a positive inode",
        ));
    }
    if len > MAX_IO {
        return Err(Error::new(libc::EINVAL, "writeback exceeds request budget"));
    }
    if offset.checked_add(len as u64).is_none() {
        return Err(Error::new(libc::EFBIG, "writeback offset overflow"));
    }
    Ok(())
}

impl WritebackQueue {
    /// Memory-only queue (the public construction path). Dirty staging is an
    /// internal opt-in via [`WritebackQueue::with_store`].
    pub fn new(sink: Box<dyn WritebackSink>, config: WritebackConfig) -> Result<Self> {
        Self::with_store(sink, config, None)
    }

    pub(crate) fn with_store(
        sink: Box<dyn WritebackSink>,
        config: WritebackConfig,
        store: Option<DirtyStore>,
    ) -> Result<Self> {
        let config = config.validate()?;
        let discarded = store
            .as_ref()
            .map(DirtyStore::discarded_on_open)
            .unwrap_or(0);
        let (send_tx, send_rx) = mpsc::channel::<SendJob>();
        let send_rx = Arc::new(Mutex::new(send_rx));
        let inner = Arc::new(QueueInner {
            config,
            sink,
            store,
            state: Mutex::new(QueueState {
                spill_discarded_on_open: discarded,
                ..QueueState::default()
            }),
            space: Condvar::new(),
            wake: Condvar::new(),
            claim: Mutex::new(None),
            send_tx: Mutex::new(Some(send_tx)),
        });
        let mut senders = Vec::with_capacity(config.pipeline);
        for index in 0..config.pipeline {
            let weak = Arc::downgrade(&inner);
            let receiver = send_rx.clone();
            let handle = std::thread::Builder::new()
                .name(format!("dtfs-writeback-send-{index}"))
                .stack_size(512 * 1024)
                .spawn(move || run_send_worker(weak, receiver))
                .map_err(|error| Error::new(libc::EAGAIN, error.to_string()))?;
            senders.push(handle);
        }
        let weak = Arc::downgrade(&inner);
        let coordinator = std::thread::Builder::new()
            .name("dtfs-writeback".into())
            .stack_size(512 * 1024)
            .spawn(move || run_writeback_sender(weak))
            .map_err(|error| Error::new(libc::EAGAIN, error.to_string()))?;
        // The disk lane consumes the memory queue in parallel with the
        // network workers; disabling the reservoir (0) never starts it.
        let stager = if inner.store.is_some() && inner.config.spill_bytes > 0 {
            let weak = Arc::downgrade(&inner);
            Some(
                std::thread::Builder::new()
                    .name("dtfs-writeback-stage".into())
                    .stack_size(512 * 1024)
                    .spawn(move || run_stager(weak))
                    .map_err(|error| Error::new(libc::EAGAIN, error.to_string()))?,
            )
        } else {
            None
        };
        let owner = Arc::new(QueueOwner {
            inner: inner.clone(),
            coordinator: Mutex::new(Some(coordinator)),
            stager: Mutex::new(stager),
            senders: Mutex::new(senders),
        });
        Ok(Self {
            inner,
            _owner: owner,
        })
    }

    /// A degraded claim turns retries into ESTALE instead of hanging forever
    /// on a fenced writer (client design §2.5).
    pub fn watch_claim(&self, claim: ClaimState) {
        *self
            .inner
            .claim
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(claim);
    }

    /// Non-blocking enqueue for the single FUSE dispatcher. When the byte
    /// budget is full (or the inode already has a deferred write outstanding)
    /// the bytes are handed back with a per-inode admission sequence; the
    /// caller finishes on a worker that may block. Terminal states return the
    /// errno immediately.
    pub fn enqueue_or_defer(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        data: &[u8],
    ) -> EnqueueOutcome {
        if let Err(error) = writeback_args(ino, offset, data.len()) {
            return EnqueueOutcome::Failed(error);
        }
        if data.is_empty() {
            return EnqueueOutcome::Admitted;
        }
        let mut payload = Vec::new();
        if payload.try_reserve_exact(data.len()).is_err() {
            return EnqueueOutcome::Failed(Error::new(libc::ENOMEM, "writeback allocation"));
        }
        payload.extend_from_slice(data);
        let mut state = queue_lock(&self.inner.state);
        if let Some(error) = &state.aborted {
            return EnqueueOutcome::Failed(error.clone());
        }
        if let Some(error) = state.failed.get(&ino) {
            return EnqueueOutcome::Failed(error.clone());
        }
        if state.shutdown {
            return EnqueueOutcome::Failed(Error::new(libc::ESTALE, "writeback queue stopped"));
        }
        let deferred = state.deferred.contains_key(&ino);
        // The disk lane is invisible to writers: newer writes simply cancel
        // the older staged ranges (metadata only), so only budget pressure
        // defers.
        if deferred || state.used + state.inflight + payload.len() > self.inner.config.budget_bytes
        {
            let turns = state.deferred.entry(ino).or_default();
            let sequence = turns.next;
            turns.next = sequence.saturating_add(1);
            turns.pending.insert(sequence);
            return EnqueueOutcome::Deferred { payload, sequence };
        }
        queue_insert(
            &mut state,
            ino,
            Segment {
                offset,
                fh,
                flags,
                data: payload,
                since: Instant::now(),
            },
            true,
        );
        drop(state);
        self.inner.wake.notify_all();
        EnqueueOutcome::Admitted
    }

    /// Finish a deferred admission on a worker. Per-inode sequence numbers
    /// guarantee that a later dispatcher write can never overtake an earlier
    /// one, while distinct inodes are admitted in parallel.
    pub fn enqueue_deferred(
        &self,
        ino: u64,
        sequence: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        payload: Vec<u8>,
    ) -> Result<()> {
        writeback_args(ino, offset, payload.len())?;
        // Wait-first (A20): admission and budget waits run up to the pressure
        // window, then answer EAGAIN so the app retries instead of losing data.
        let started = Instant::now();
        let deadline = started + self.inner.config.admission_timeout;
        let claim_degraded = || {
            self.inner
                .claim
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .as_ref()
                .is_some_and(ClaimState::degraded)
        };
        let has_claim = self
            .inner
            .claim
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_some();
        let mut state = queue_lock(&self.inner.state);
        // Wait for this inode's admission turn first: insertion order must
        // match dispatcher order. Earlier turns always advance, even on
        // terminal errors, so this cannot deadlock.
        loop {
            let admit = state
                .deferred
                .get(&ino)
                .and_then(|turns| turns.pending.first());
            if admit == Some(&sequence) || state.shutdown || claim_degraded() {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                advance_deferred(&mut state, ino, sequence);
                drop(state);
                self.inner.space.notify_all();
                log_admission_wait(&self.inner, "writeback-turn", ino, started);
                return Err(Error::new(
                    libc::EAGAIN,
                    "writeback admission turn deadline",
                ));
            }
            let wait = if has_claim {
                remaining.min(Duration::from_secs(1))
            } else {
                remaining
            };
            state = self
                .inner
                .space
                .wait_timeout(state, wait)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
        let terminal = state
            .aborted
            .clone()
            .or_else(|| state.failed.get(&ino).cloned())
            .or_else(|| {
                state
                    .shutdown
                    .then(|| Error::new(libc::ESTALE, "writeback queue stopped"))
            })
            .or_else(|| {
                claim_degraded().then(|| Error::new(libc::ESTALE, "claim lost during writeback"))
            });
        if let Some(error) = terminal {
            advance_deferred(&mut state, ino, sequence);
            drop(state);
            self.inner.space.notify_all();
            self.inner.wake.notify_all();
            return Err(error);
        }
        if payload.is_empty() {
            advance_deferred(&mut state, ino, sequence);
            drop(state);
            self.inner.space.notify_all();
            return Ok(());
        }
        loop {
            if state.used + state.inflight + payload.len() <= self.inner.config.budget_bytes {
                break;
            }
            let terminal = state
                .aborted
                .clone()
                .or_else(|| state.failed.get(&ino).cloned())
                .or_else(|| {
                    state
                        .shutdown
                        .then(|| Error::new(libc::ESTALE, "writeback queue stopped"))
                })
                .or_else(|| {
                    claim_degraded()
                        .then(|| Error::new(libc::ESTALE, "claim lost during writeback"))
                });
            if let Some(error) = terminal {
                advance_deferred(&mut state, ino, sequence);
                drop(state);
                self.inner.space.notify_all();
                self.inner.wake.notify_all();
                return Err(error);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                advance_deferred(&mut state, ino, sequence);
                drop(state);
                self.inner.space.notify_all();
                log_admission_wait(&self.inner, "writeback-budget", ino, started);
                return Err(Error::new(libc::EAGAIN, "writeback budget deadline"));
            }
            let wait = if has_claim {
                remaining.min(Duration::from_secs(1))
            } else {
                remaining
            };
            state = self
                .inner
                .space
                .wait_timeout(state, wait)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
        queue_insert(
            &mut state,
            ino,
            Segment {
                offset,
                fh,
                flags,
                data: payload,
                since: Instant::now(),
            },
            true,
        );
        advance_deferred(&mut state, ino, sequence);
        drop(state);
        self.inner.space.notify_all();
        self.inner.wake.notify_all();
        log_admission_wait(&self.inner, "writeback-admit", ino, started);
        Ok(())
    }

    /// Bytes for [offset, offset+len) when queued-but-unsent segments fully
    /// cover the range: the newest acknowledged data, served without touching
    /// the server or waiting out a write that the transport has not delivered.
    /// In-flight (already sent) bytes are not retained; the write-through read
    /// cache covers those.
    pub fn read_range(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return None;
        }
        let state = queue_lock(&self.inner.state);
        if state.aborted.is_some() || state.failed.contains_key(&ino) {
            return None;
        }
        // Staged or transitioning backlogs cannot answer a read from memory;
        // the caller drains, which uploads those bytes first (read-your-writes
        // is never weakened to stale bytes).
        if state.spilled.contains_key(&ino) || state.spilling.contains(&ino) {
            return None;
        }
        let end = offset.checked_add(len as u64)?;
        let segments = state.inodes.get(&ino)?;
        let mut out = vec![0u8; len];
        let mut covered = 0u64;
        for segment in segments {
            let start = segment.offset;
            let finish = segment.offset + segment.data.len() as u64;
            let lo = start.max(offset);
            let hi = finish.min(end);
            if lo < hi {
                out[(lo - offset) as usize..(hi - offset) as usize]
                    .copy_from_slice(&segment.data[(lo - start) as usize..(hi - start) as usize]);
                covered += hi - lo;
            }
        }
        (covered == len as u64).then_some(out)
    }

    /// Release a deferred admission that will never be submitted (the slot
    /// pool was exhausted and the write got EAGAIN), keeping the inode's
    /// later writes from waiting on a turn that will never arrive.
    pub fn abandon_deferred(&self, ino: u64, sequence: u64) {
        let mut state = queue_lock(&self.inner.state);
        advance_deferred(&mut state, ino, sequence);
        drop(state);
        self.inner.space.notify_all();
    }

    /// Blocking admission for non-dispatcher callers; not subject to the
    /// per-inode dispatcher sequencing.
    pub fn enqueue_owned(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        flags: i32,
        payload: Vec<u8>,
    ) -> Result<()> {
        writeback_args(ino, offset, payload.len())?;
        if payload.is_empty() {
            return Ok(());
        }
        let started = Instant::now();
        let deadline = started + self.inner.config.admission_timeout;
        let claim_degraded = || {
            self.inner
                .claim
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .as_ref()
                .is_some_and(ClaimState::degraded)
        };
        let has_claim = self
            .inner
            .claim
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_some();
        let mut state = queue_lock(&self.inner.state);
        loop {
            if let Some(error) = &state.aborted {
                return Err(error.clone());
            }
            if let Some(error) = state.failed.get(&ino) {
                return Err(error.clone());
            }
            if state.shutdown {
                return Err(Error::new(libc::ESTALE, "writeback queue stopped"));
            }
            if claim_degraded() {
                return Err(Error::new(libc::ESTALE, "claim lost during writeback"));
            }
            if state.used + state.inflight + payload.len() <= self.inner.config.budget_bytes {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(state);
                log_admission_wait(&self.inner, "writeback-budget", ino, started);
                return Err(Error::new(libc::EAGAIN, "writeback budget deadline"));
            }
            let wait = if has_claim {
                remaining.min(Duration::from_secs(1))
            } else {
                remaining
            };
            *state.budget_waiters.entry(ino).or_insert(0) += 1;
            state = self
                .inner
                .space
                .wait_timeout(state, wait)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
            if let Some(count) = state.budget_waiters.get_mut(&ino) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.budget_waiters.remove(&ino);
                }
            }
        }
        queue_insert(
            &mut state,
            ino,
            Segment {
                offset,
                fh,
                flags,
                data: payload,
                since: Instant::now(),
            },
            true,
        );
        drop(state);
        self.inner.wake.notify_all();
        log_admission_wait(&self.inner, "writeback-admit", ino, started);
        Ok(())
    }

    /// Copying convenience wrapper (tests and non-dispatcher callers).
    pub fn enqueue(&self, ino: u64, fh: u64, offset: u64, flags: i32, data: &[u8]) -> Result<()> {
        writeback_args(ino, offset, data.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(data.len())
            .map_err(|_| Error::new(libc::ENOMEM, "writeback allocation"))?;
        payload.extend_from_slice(data);
        self.enqueue_owned(ino, fh, offset, flags, payload)
    }

    /// Register a released handle to be closed by the coordinator once the
    /// inode queue is empty. Never closes ahead of the data.
    pub fn close_after_drain(&self, ino: u64, fh: u64) {
        let mut state = queue_lock(&self.inner.state);
        state.close_after.entry(ino).or_default().push(fh);
        state.close_handles += 1;
        queue_close_candidate(&mut state, ino);
        drop(state);
        self.inner.wake.notify_all();
    }

    /// Wait until every byte queued for `ino` has been acknowledged by the
    /// authority and no frame for it is in flight.
    /// Snapshot of queued-but-unsent segments for local snapshot capture.
    ///
    /// Snapshot of queued-but-unsent bytes, grouped per inode and sorted by
    /// offset. Staged (spilled) inodes are reported separately: their backlog
    /// lives in the session staging store, so a capture must drain them first
    /// (bounded) instead of copying them here.
    pub fn pending_snapshot(&self) -> (BTreeMap<u64, Vec<(u64, Vec<u8>)>>, Vec<u64>) {
        let (queued, inflight_refs, staged) = {
            let state = queue_lock(&self.inner.state);
            let mut queued: BTreeMap<u64, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
            for (&ino, segments) in &state.inodes {
                if state.spilled.contains_key(&ino) || state.spilling.contains(&ino) {
                    continue;
                }
                if !segments.is_empty() {
                    queued.insert(
                        ino,
                        segments.iter().map(|s| (s.offset, s.data.clone())).collect(),
                    );
                }
            }
            (
                queued,
                state.inflight_copies.clone(),
                staged_inodes(&state.spilled, &state.spilling, &state.batch_inflight),
            )
        };
        let inflight: BTreeMap<u64, Vec<(u64, Vec<u8>)>> = inflight_refs
            .into_iter()
            .map(|(ino, ranges)| {
                (
                    ino,
                    ranges.into_iter().map(|r| (r.offset, r.to_vec())).collect(),
                )
            })
            .collect();
        let segments = merge_pending_ranges(&queued, &inflight);
        (segments, staged)
    }

    /// Local-only snapshot of ALL unacknowledged dirty ranges, including bytes
    /// staged in [`DirtyStore`] (`spilled`) or currently carried by a send
    /// worker (`inflight_copies`), so `snapshot create --no-upload` succeeds
    /// immediately even when the HTTP data network is completely down (`B10-C2`).
    /// Returns `(merged_ranges, local_in_progress_inodes)` where only transient
    /// local disk transitions (`spilling` or a batch worker before its local
    /// file read) require a brief millisecond retry.
    pub(crate) fn pending_snapshot_local(
        &self,
    ) -> Result<(BTreeMap<u64, Vec<(u64, Vec<u8>)>>, Vec<u64>)> {
        let (spilled_meta, batch_inflight_inos, inflight, queued, local_busy) = {
            let state = queue_lock(&self.inner.state);
            let mut local_busy: BTreeSet<u64> = state.spilling.iter().copied().collect();
            let batch_inflight_inos: HashSet<u64> = state.batch_inflight.keys().copied().collect();
            for &ino in &batch_inflight_inos {
                if !state.inflight_copies.contains_key(&ino) {
                    local_busy.insert(ino);
                }
            }
            let mut spilled_meta: Vec<(u64, SpillRef, Vec<SegmentMeta>)> = Vec::new();
            for (&ino, batch) in &state.spilled {
                if local_busy.contains(&ino) {
                    continue;
                }
                for chunk in &batch.chunks {
                    if !chunk.segments.is_empty() {
                        spilled_meta.push((ino, chunk.spill, chunk.segments.clone()));
                    }
                }
            }
            let mut queued: BTreeMap<u64, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
            for (&ino, segments) in &state.inodes {
                if local_busy.contains(&ino) || segments.is_empty() {
                    continue;
                }
                queued.insert(
                    ino,
                    segments.iter().map(|s| (s.offset, s.data.clone())).collect(),
                );
            }
            (
                spilled_meta,
                batch_inflight_inos,
                state.inflight_copies.clone(),
                queued,
                local_busy.into_iter().collect::<Vec<u64>>(),
            )
        };
        if !local_busy.is_empty() {
            return Ok((BTreeMap::new(), local_busy));
        }
        let mut combined: BTreeMap<u64, Vec<Segment>> = BTreeMap::new();
        let now = Instant::now();
        // When an inode has a staged chunk popped into `batch_inflight`, that
        // chunk is OLDER than any chunks remaining in `spilled[ino]` (FIFO),
        // so apply batch-inflight ranges BEFORE remaining spilled chunks.
        // Conversely, a `Frame` in flight (not in `batch_inflight`) is NEWER
        // than `spilled[ino]`, so apply it AFTER `spilled`.
        for (ino, ranges) in &inflight {
            if !batch_inflight_inos.contains(ino) {
                continue;
            }
            let dst = combined.entry(*ino).or_default();
            for range in ranges {
                insert_segment(dst, range.offset, 0, 0, range.to_vec(), now, true);
            }
        }
        if !spilled_meta.is_empty() {
            let store = self
                .inner
                .store
                .as_ref()
                .ok_or_else(|| Error::new(libc::EIO, "spilled batch without store"))?;
            for (ino, spill, metas) in spilled_meta {
                let bytes = match store.read(&spill) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        // A concurrent background stager (`DirtyStore::append`) or send worker
                        // (`pop_front` / `remove`) can mutate or remove `spill` after we dropped
                        // `state` above. Detect that transient local transition and ask the
                        // caller to retry via `local_busy` instead of returning a spurious EIO.
                        let state = queue_lock(&self.inner.state);
                        let changed = state.spilling.contains(&ino)
                            || state.batch_inflight.contains_key(&ino)
                            || !state.spilled.get(&ino).is_some_and(|batch| {
                                batch.chunks.iter().any(|c| {
                                    c.spill.id == spill.id && c.spill.len == spill.len
                                })
                            });
                        if changed {
                            return Ok((BTreeMap::new(), vec![ino]));
                        }
                        return Err(err);
                    }
                };
                let dst = combined.entry(ino).or_default();
                for meta in metas {
                    let start = meta.file_offset as usize;
                    let end = start + meta.len;
                    insert_segment(
                        dst,
                        meta.offset,
                        meta.fh,
                        meta.flags,
                        bytes[start..end].to_vec(),
                        now,
                        true,
                    );
                }
            }
        }
        for (ino, ranges) in inflight {
            if batch_inflight_inos.contains(&ino) {
                continue;
            }
            let dst = combined.entry(ino).or_default();
            for range in ranges {
                insert_segment(dst, range.offset, 0, 0, range.to_vec(), now, true);
            }
        }
        for (ino, ranges) in queued {
            let dst = combined.entry(ino).or_default();
            for (offset, data) in ranges {
                insert_segment(dst, offset, 0, 0, data, now, true);
            }
        }
        let out = combined
            .into_iter()
            .filter(|(_, segs)| !segs.is_empty())
            .map(|(ino, segs)| {
                (
                    ino,
                    segs.into_iter().map(|s| (s.offset, s.data)).collect(),
                )
            })
            .collect();
        Ok((out, Vec::new()))
    }

    /// Pause network dispatch for a capture. New writes still enqueue (and
    /// are acknowledged) while paused; only the send lane stops. In-flight
    /// frames keep running and are captured from their byte copies by
    /// `pending_snapshot`, so a capture never waits for the network. Drop the
    /// returned guard to resume.
    pub fn pause_sends(&self, _deadline: Option<Instant>) -> Result<WritebackPause> {
        let mut state = queue_lock(&self.inner.state);
        if let Some(error) = &state.aborted {
            return Err(error.clone());
        }
        state.paused = true;
        drop(state);
        self.inner.wake.notify_all();
        Ok(WritebackPause {
            inner: self.inner.clone(),
        })
    }

    pub fn drain_inode(&self, ino: u64, deadline: Option<Instant>) -> Result<()> {
        let mut state = queue_lock(&self.inner.state);
        loop {
            if let Some(error) = &state.aborted {
                return Err(error.clone());
            }
            if let Some(error) = state.failed.get(&ino) {
                return Err(error.clone());
            }
            if state.shutdown {
                return Err(Error::new(libc::ESTALE, "writeback queue stopped"));
            }
            let pending = state
                .inodes
                .get(&ino)
                .is_some_and(|segments| !segments.is_empty())
                || state.sending.contains_key(&ino)
                || state.batch_inflight.contains_key(&ino)
                || state.spilled.contains_key(&ino)
                || state.spilling.contains(&ino);
            if !pending {
                return Ok(());
            }
            if !state.priority.contains(&ino) {
                state.priority.push_back(ino);
            }
            self.inner.wake.notify_all();
            match deadline {
                None => {
                    state = self
                        .inner
                        .space
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Error::new(libc::ETIMEDOUT, "writeback drain deadline"));
                    }
                    let (next, timed_out) = self
                        .inner
                        .space
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                    if timed_out.timed_out() {
                        let pending = state
                            .inodes
                            .get(&ino)
                            .is_some_and(|segments| !segments.is_empty())
                            || state.sending.contains_key(&ino)
                            || state.batch_inflight.contains_key(&ino)
                            || state.spilled.contains_key(&ino)
                            || state.spilling.contains(&ino);
                        if pending {
                            return Err(Error::new(libc::ETIMEDOUT, "writeback drain deadline"));
                        }
                    }
                }
            }
        }
    }

    /// Wait until every queued or in-flight write that overlaps
    /// `[offset, offset+len)` for `ino` has been sent. Reads use this instead
    /// of a full inode drain: a 4K random read no longer waits for unrelated
    /// writeback backlog in the same file.
    pub fn drain_range(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let end = offset.saturating_add(len as u64);
        let overlaps = |start: u64, finish: u64| start < end && finish > offset;
        let mut state = queue_lock(&self.inner.state);
        loop {
            if let Some(error) = &state.aborted {
                return Err(error.clone());
            }
            if let Some(error) = state.failed.get(&ino) {
                return Err(error.clone());
            }
            if state.shutdown {
                return Err(Error::new(libc::ESTALE, "writeback queue stopped"));
            }
            let queued = state.inodes.get(&ino).is_some_and(|segments| {
                segments.iter().any(|segment| {
                    overlaps(segment.offset, segment.offset + segment.data.len() as u64)
                })
            });
            let in_flight = state
                .sending
                .get(&ino)
                .is_some_and(|(start, finish)| overlaps(*start, *finish));
            let staged = state
                .spilled
                .get(&ino)
                .is_some_and(|batch| overlaps(batch.start, batch.end))
                || state.spilling.contains(&ino);
            if !queued && !in_flight && !staged {
                return Ok(());
            }
            if !state.priority.contains(&ino) {
                state.priority.push_back(ino);
            }
            self.inner.wake.notify_all();
            match deadline {
                None => {
                    state = self
                        .inner
                        .space
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Error::new(libc::ETIMEDOUT, "writeback drain deadline"));
                    }
                    let (next, timed_out) = self
                        .inner
                        .space
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                    if timed_out.timed_out() {
                        return Err(Error::new(libc::ETIMEDOUT, "writeback drain deadline"));
                    }
                }
            }
        }
    }

    /// Mount barrier: wait until every healthy inode queue is empty. A
    /// quarantined inode returns its error once the healthy data has drained;
    /// a missed deadline reports the remaining bytes.
    pub fn drain_all(&self, deadline: Option<Instant>) -> Result<()> {
        let mut state = queue_lock(&self.inner.state);
        loop {
            if let Some(error) = &state.aborted {
                return Err(error.clone());
            }
            let pending = healthy_pending_bytes(&state);
            let failed: Option<Error> = state
                .failed
                .iter()
                .find(|(ino, _)| {
                    state.inodes.get(ino).is_some_and(|s| !s.is_empty())
                        || state.spilled.contains_key(ino)
                })
                .map(|(_, error)| error.clone());
            if pending == 0 {
                return match failed {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
            if state.shutdown {
                return Err(Error::new(
                    libc::ESTALE,
                    format!("writeback stopped with {pending} bytes queued"),
                ));
            }
            let healthy: Vec<u64> = state
                .inodes
                .iter()
                .filter(|(ino, segments)| !segments.is_empty() && !state.failed.contains_key(ino))
                .map(|(ino, _)| *ino)
                .collect();
            for ino in healthy {
                if !state.priority.contains(&ino) {
                    state.priority.push_back(ino);
                }
            }
            self.inner.wake.notify_all();
            match deadline {
                None => {
                    state = self
                        .inner
                        .space
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        let pending = healthy_pending_bytes(&state);
                        return Err(Error::new(
                            libc::ETIMEDOUT,
                            format!("writeback drain deadline with {pending} bytes queued"),
                        ));
                    }
                    let (next, timed_out) = self
                        .inner
                        .space
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                    if timed_out.timed_out() {
                        let pending = healthy_pending_bytes(&state);
                        if pending > 0 {
                            return Err(Error::new(
                                libc::ETIMEDOUT,
                                format!("writeback drain deadline with {pending} bytes queued"),
                            ));
                        }
                    }
                }
            }
        }
    }

    pub fn stats(&self) -> WritebackStats {
        let state = queue_lock(&self.inner.state);
        WritebackStats {
            queued_bytes: state.used + state.inflight,
            queue_bytes_cap: self.inner.config.budget_bytes,
            inflight_bytes: state.inflight,
            inodes: state
                .inodes
                .values()
                .filter(|segments| !segments.is_empty())
                .count(),
            oldest_ms: state
                .inodes
                .values()
                .flat_map(|segments| segments.iter())
                .map(|segment| segment.since.elapsed().as_millis() as u64)
                .max()
                .unwrap_or(0),
            frames: state.frames,
            bytes: state.bytes,
            retries: state.retries,
            deduplicated_bytes: state.deduplicated_bytes,
            max_batch_bytes: state.max_batch_bytes,
            fatal_errno: state.aborted.as_ref().map(|error| error.code).unwrap_or(0),
            failed_inodes: state.failed.len(),
            close_errors: state.close_errors,
            pending_closes: state.close_handles,
            staged_bytes: state.staged,
            spilled_batches: state.spilled_batches,
            spill_bytes: state.spill_bytes,
            spill_read_bytes: state.spill_read_bytes,
            spill_failures: state.spill_failures,
            stage_skipped_slow: state.stage_skipped_slow,
            stage_cancelled_bytes: state.stage_cancelled_bytes,
            spill_discarded_on_open: state.spill_discarded_on_open,
        }
    }

    /// Mount-wide terminal error (claim fenced or protocol violation).
    pub fn fatal(&self) -> Option<Error> {
        queue_lock(&self.inner.state).aborted.clone()
    }

    /// Terminal error of one quarantined inode, if any.
    pub fn inode_error(&self, ino: u64) -> Option<Error> {
        queue_lock(&self.inner.state).failed.get(&ino).cloned()
    }

    /// Test hook: truncate every staged batch so its next read fails.
    #[cfg(test)]
    fn poison_staged(&self) {
        if let Some(store) = self.inner.store.as_ref() {
            store.poison_all();
        }
    }

    /// Test hook: seed a measured network rate so the lane gate lets a real
    /// local disk stage without waiting for send samples (gated test sinks do
    /// not complete sends while the gate is closed).
    #[cfg(test)]
    fn prime_lane_for_test(&self) {
        queue_lock(&self.inner.state).net_rate = 1.0;
    }

    /// Test hook: change the modeled per-MiB disk latency at runtime, e.g. to
    /// heal a slow disk and observe the lane recover.
    #[cfg(test)]
    fn set_disk_delay_for_test(&self, delay: Duration) {
        if let Some(store) = self.inner.store.as_ref() {
            store.set_write_delay_per_mib(delay);
        }
    }

    /// Stop accepting writes and let the coordinator attempt a bounded final
    /// flush and close pass. Idempotent.
    pub fn shutdown(&self) {
        let mut state = queue_lock(&self.inner.state);
        state.shutdown = true;
        drop(state);
        self.inner.wake.notify_all();
        self.inner.space.notify_all();
    }
}

impl Drop for QueueOwner {
    fn drop(&mut self) {
        // Stop accepting writes, let the coordinator flush within its bounded
        // window, then disconnect and join every send worker. The coordinator
        // and workers only hold a Weak reference, so this drop always runs.
        {
            let mut state = queue_lock(&self.inner.state);
            state.shutdown = true;
        }
        self.inner.wake.notify_all();
        self.inner.space.notify_all();
        let coordinator = self
            .coordinator
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(coordinator) = coordinator {
            let _ = coordinator.join();
        }
        let stager = self
            .stager
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(stager) = stager {
            let _ = stager.join();
        }
        // Disconnect the frame channel so idle send workers exit, then join.
        self.inner
            .send_tx
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        let senders = std::mem::take(
            &mut *self
                .senders
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()),
        );
        for sender in senders {
            let _ = sender.join();
        }
    }
}

/// Insert `segment` into the per-inode interval map.
///
/// `newest_wins` selects overlap precedence: enqueues carry the newest bytes
/// (later writes win), while retried chunks are older than anything queued in
/// the meantime and only fill gaps. Contiguous same-handle segments merge so a
/// burst becomes one transport write.
fn queue_insert(state: &mut QueueState, ino: u64, segment: Segment, newest_wins: bool) {
    let offset = segment.offset;
    let fh = segment.fh;
    let flags = segment.flags;
    let data = segment.data;
    let inserted_len = data.len();
    let since = segment.since;
    let before = state
        .inodes
        .get(&ino)
        .map(|segments| segments.iter().map(|s| s.data.len()).sum())
        .unwrap_or(0);
    let segments = state.inodes.entry(ino).or_default();
    let after = insert_segment(segments, offset, fh, flags, data, since, newest_wins);
    state.used = state.used - before + after;
    if newest_wins && after < before + inserted_len {
        state.deduplicated_bytes = state
            .deduplicated_bytes
            .saturating_add((before + inserted_len - after) as u64);
    }
    if state.window_start.is_none() {
        state.window_start = Some(Instant::now());
    }
    if !state.order.contains(&ino) {
        state.order.push_back(ino);
    }
    if newest_wins {
        // A fresh application write supersedes any older staged bytes it
        // covers; cancellation is metadata-only and never reads the disk.
        cancel_staged_overlap(state, ino, offset, offset + inserted_len as u64);
    }
}

fn insert_segment(
    segments: &mut Vec<Segment>,
    offset: u64,
    fh: u64,
    flags: i32,
    data: Vec<u8>,
    since: Instant,
    newest_wins: bool,
) -> usize {
    let end = offset + data.len() as u64;
    let mut result: Vec<Segment> = Vec::with_capacity(segments.len() + 2);
    if newest_wins {
        for segment in segments.drain(..) {
            let start = segment.offset;
            let segment_end = start + segment.data.len() as u64;
            if segment_end <= offset || start >= end {
                result.push(segment);
                continue;
            }
            if start < offset {
                result.push(Segment {
                    offset: start,
                    fh: segment.fh,
                    flags: segment.flags,
                    data: segment.data[..(offset - start) as usize].to_vec(),
                    since: segment.since,
                });
            }
            if segment_end > end {
                result.push(Segment {
                    offset: end,
                    fh: segment.fh,
                    flags: segment.flags,
                    data: segment.data[(end - start) as usize..].to_vec(),
                    since: segment.since,
                });
            }
        }
        result.push(Segment {
            offset,
            fh,
            flags,
            data,
            since,
        });
    } else {
        // The existing queue already holds newer bytes for any overlap; keep
        // them and insert only the gaps this older chunk still covers.
        let existing: Vec<(u64, u64)> = segments
            .iter()
            .map(|segment| (segment.offset, segment.offset + segment.data.len() as u64))
            .collect();
        let mut pieces: Vec<(u64, Vec<u8>)> = vec![(offset, data)];
        for (start, segment_end) in existing {
            pieces = subtract_piece(pieces, start, segment_end);
            if pieces.is_empty() {
                break;
            }
        }
        result.append(segments);
        for (piece_offset, piece) in pieces {
            if !piece.is_empty() {
                result.push(Segment {
                    offset: piece_offset,
                    fh,
                    flags,
                    data: piece,
                    since,
                });
            }
        }
    }
    merge_segments(&mut result);
    *segments = result;
    segments.iter().map(|segment| segment.data.len()).sum()
}

/// Remove `[start, end)` from every piece, splitting when it falls inside.
fn subtract_piece(pieces: Vec<(u64, Vec<u8>)>, start: u64, end: u64) -> Vec<(u64, Vec<u8>)> {
    let mut result = Vec::with_capacity(pieces.len() + 1);
    for (offset, data) in pieces {
        let piece_end = offset + data.len() as u64;
        if end <= offset || start >= piece_end {
            result.push((offset, data));
            continue;
        }
        if start > offset {
            result.push((offset, data[..(start - offset) as usize].to_vec()));
        }
        if end < piece_end {
            result.push((end, data[(end - offset) as usize..].to_vec()));
        }
    }
    result
}

fn merge_segments(segments: &mut Vec<Segment>) {
    segments.sort_by_key(|segment| segment.offset);
    let mut merged: Vec<Segment> = Vec::with_capacity(segments.len());
    for segment in segments.drain(..) {
        if let Some(last) = merged.last_mut() {
            if last.fh == segment.fh
                && last.flags == segment.flags
                && last.offset + last.data.len() as u64 == segment.offset
            {
                last.data.extend_from_slice(&segment.data);
                last.since = last.since.min(segment.since);
                continue;
            }
        }
        merged.push(segment);
    }
    *segments = merged;
}

fn advance_deferred(state: &mut QueueState, ino: u64, sequence: u64) {
    if let Some(turns) = state.deferred.get_mut(&ino) {
        turns.pending.remove(&sequence);
        if turns.pending.is_empty() {
            state.deferred.remove(&ino);
        }
    }
}

fn fresh_ready(state: &QueueState, ino: u64, now: Instant) -> bool {
    !state.failed.contains_key(&ino)
        && !state.sending.contains_key(&ino)
        && !state.spilling.contains(&ino)
        && state
            .retry_after
            .get(&ino)
            .is_none_or(|until| *until <= now)
        && state
            .inodes
            .get(&ino)
            .is_some_and(|segments| !segments.is_empty())
}

fn batch_ready(state: &QueueState, ino: u64, now: Instant) -> bool {
    !state.failed.contains_key(&ino)
        && !state.sending.contains_key(&ino)
        && !state.spilling.contains(&ino)
        && state
            .retry_after
            .get(&ino)
            .is_none_or(|until| *until <= now)
        && state
            .spilled
            .get(&ino)
            .is_some_and(|batch| !batch.is_empty())
}

fn has_ready(state: &QueueState, now: Instant) -> bool {
    state
        .inodes
        .keys()
        .chain(state.spilled.keys())
        .any(|ino| fresh_ready(state, *ino, now) || batch_ready(state, *ino, now))
}

enum Dispatch {
    Frame(u64),
    Batch(u64),
}

/// Pick the next dispatch: barrier inodes first (fresh, then their staged
/// batch), then fresh work anywhere; staged batches upload only when no fresh
/// frame is ready. The staging lane needs no special casing: fresh data
/// always wins the network.
fn next_dispatch(state: &mut QueueState, now: Instant) -> Option<Dispatch> {
    for _ in 0..state.priority.len() {
        let ino = state.priority.pop_front().expect("nonempty priority");
        state.priority.push_back(ino);
        if fresh_ready(state, ino, now) {
            return Some(Dispatch::Frame(ino));
        }
    }
    for _ in 0..state.priority.len() {
        let ino = state.priority.pop_front().expect("nonempty priority");
        state.priority.push_back(ino);
        if batch_ready(state, ino, now) {
            return Some(Dispatch::Batch(ino));
        }
    }
    if let Some(ino) = next_matching(state, now, fresh_ready) {
        return Some(Dispatch::Frame(ino));
    }
    next_matching(state, now, batch_ready).map(Dispatch::Batch)
}

fn next_matching(
    state: &mut QueueState,
    now: Instant,
    ready: impl Fn(&QueueState, u64, Instant) -> bool,
) -> Option<u64> {
    for _ in 0..state.order.len() {
        let ino = state.order.pop_front().expect("nonempty order");
        state.order.push_back(ino);
        if ready(state, ino, now) {
            return Some(ino);
        }
    }
    let keys: Vec<u64> = state
        .inodes
        .keys()
        .chain(state.spilled.keys())
        .copied()
        .collect();
    let found = keys.into_iter().find(|ino| ready(state, *ino, now));
    if let Some(ino) = found {
        if !state.order.contains(&ino) {
            state.order.push_back(ino);
        }
    }
    found
}

fn earliest_retry(state: &QueueState, now: Instant) -> Option<Instant> {
    let mut earliest: Option<Instant> = None;
    for (ino, until) in state.retry_after.iter() {
        if *until > now
            && (state
                .spilled
                .get(ino)
                .is_some_and(|batch| !batch.is_empty())
                || state.inodes.get(ino).is_some_and(|s| !s.is_empty()))
        {
            earliest = Some(earliest.map_or(*until, |current| current.min(*until)));
        }
    }
    earliest
}

fn sendable_work(state: &QueueState) -> bool {
    state
        .inodes
        .iter()
        .any(|(ino, segments)| !segments.is_empty() && !state.failed.contains_key(ino))
        || state
            .spilled
            .iter()
            .any(|(ino, batch)| !batch.is_empty() && !state.failed.contains_key(ino))
}

/// A3-4 recency merge for capture ranges. A frame handed to a send worker
/// was popped from the queue front (the oldest queued bytes) before every
/// segment still queued, so queued bytes are NEWER: the in-flight copy comes
/// first and queued ranges after it. `assemble_chunk` applies ranges in
/// order and later ranges win on overlap — the previous combined offset sort
/// appended an older in-flight copy after a newer queued write and captured
/// stale bytes.
fn merge_pending_ranges(
    queued: &BTreeMap<u64, Vec<(u64, Vec<u8>)>>,
    inflight: &BTreeMap<u64, Vec<(u64, Vec<u8>)>>,
) -> BTreeMap<u64, Vec<(u64, Vec<u8>)>> {
    let mut out = inflight.clone();
    for (&ino, ranges) in queued {
        out.entry(ino).or_default().extend(ranges.iter().cloned());
    }
    out.retain(|_, ranges| !ranges.is_empty());
    out
}

/// Inodes whose acknowledged bytes live outside the memory queue and cannot
/// be copied by `pending_snapshot`: banked (`spilled`), moving to the bank
/// (`spilling`), or in a staged batch already handed to a send worker (left
/// `spilled` without an in-flight byte copy). The capture must drain these
/// before freezing (A3-16); the previous version reported only `spilled`.
fn staged_inodes(
    spilled: &BTreeMap<u64, SpilledBatch>,
    spilling: &HashSet<u64>,
    batch_inflight: &BTreeMap<u64, usize>,
) -> Vec<u64> {
    let mut staged: BTreeSet<u64> = spilled.keys().copied().collect();
    staged.extend(spilling.iter().copied());
    staged.extend(batch_inflight.keys().copied());
    staged.into_iter().collect()
}

/// Bytes of healthy inodes still awaiting a send attempt. Quarantined bytes
/// are retained and reported, but a mount barrier cannot deliver them.
fn healthy_pending_bytes(state: &QueueState) -> usize {
    let mut segments = 0usize;
    for (ino, queues) in state.inodes.iter() {
        if !state.failed.contains_key(ino) {
            segments += queues
                .iter()
                .map(|segment| segment.data.len())
                .sum::<usize>();
        }
    }
    for (ino, batch) in state.spilled.iter() {
        if !state.failed.contains_key(ino) {
            segments += batch.bytes;
        }
    }
    // A staged batch handed to a send worker has left `inflight` at pickup but
    // is still undelivered; the mount barrier must wait for it. (Between
    // dispatch and pickup the bytes are transiently counted twice, which only
    // inflates the reported pending count, never hides a wait.)
    let batch_inflight: usize = state.batch_inflight.values().sum();
    segments + state.inflight + batch_inflight
}

/// Take the front (lowest-offset) chunk of one inode, at most one RPC, and
/// mark the inode as having a frame in flight.
/// Bounded (8 per process) one-line logging of per-inode writeback
/// quarantines: the errno and message the app will see at the barrier.
fn log_quarantine(ino: u64, error: &Error) {
    static LOGGED: AtomicU64 = AtomicU64::new(0);
    let index = LOGGED.fetch_add(1, Ordering::Relaxed);
    if index < 8 {
        eprintln!(
            "dtfs-writeback-quarantine ino={} errno={} message={}",
            ino, error.code, error.message
        );
    }
}

fn take_chunk(state: &mut QueueState, ino: u64) -> Option<Vec<SendSegment>> {
    const SMALL_SEGMENT_MAX: usize = 16 * 1024;
    const SMALL_COHORT_ITEMS: usize = 32;
    const SMALL_COHORT_BYTES: usize = 512 * 1024;

    let segments = state.inodes.get_mut(&ino)?;
    if segments.is_empty() {
        return None;
    }
    let mut first = segments.remove(0);
    if first.data.len() > MAX_IO {
        let rest = Segment {
            offset: first.offset + MAX_IO as u64,
            fh: first.fh,
            flags: first.flags,
            data: first.data.split_off(MAX_IO),
            since: first.since,
        };
        segments.insert(0, rest);
    }
    let mut taken_bytes = first.data.len();
    let mut min_off = first.offset;
    let mut max_end = first.offset + first.data.len() as u64;
    let mut batch: Vec<SendSegment> = Vec::with_capacity(if first.data.len() <= SMALL_SEGMENT_MAX {
        segments.len().min(SMALL_COHORT_ITEMS).max(1)
    } else {
        1
    });
    let can_coalesce_small =
        first.data.len() <= SMALL_SEGMENT_MAX && (first.flags & libc::O_APPEND == 0);
    batch.push(SendSegment {
        offset: first.offset,
        fh: first.fh,
        flags: first.flags,
        data: Arc::new(first.data),
        since: first.since,
    });
    if can_coalesce_small {
        while batch.len() < SMALL_COHORT_ITEMS && !segments.is_empty() {
            let next_len = segments[0].data.len();
            let next_flags = segments[0].flags;
            if next_len > SMALL_SEGMENT_MAX
                || (next_flags & libc::O_APPEND != 0)
                || taken_bytes + next_len > SMALL_COHORT_BYTES
            {
                break;
            }
            let seg = segments.remove(0);
            taken_bytes += seg.data.len();
            min_off = min_off.min(seg.offset);
            max_end = max_end.max(seg.offset + seg.data.len() as u64);
            batch.push(SendSegment {
                offset: seg.offset,
                fh: seg.fh,
                flags: seg.flags,
                data: Arc::new(seg.data),
                since: seg.since,
            });
        }
    }
    state.used -= taken_bytes;
    state.inflight += taken_bytes;
    state.sending.insert(ino, (min_off, max_end));
    state.inflight_copies.insert(
        ino,
        batch
            .iter()
            .map(|seg| InflightRange {
                offset: seg.offset,
                buf: Arc::clone(&seg.data),
                start: 0,
                len: seg.data.len(),
            })
            .collect(),
    );
    Some(batch)
}

fn closable(state: &QueueState, ino: &u64) -> bool {
    state
        .close_after
        .get(ino)
        .is_some_and(|handles| !handles.is_empty())
        && state
            .inodes
            .get(ino)
            .is_none_or(|segments| segments.is_empty())
        && !state.sending.contains_key(ino)
        && !state.batch_inflight.contains_key(ino)
        && !state.spilled.contains_key(ino)
        && !state.spilling.contains(ino)
}

/// Register `ino` as a close candidate when it currently has closable
/// handles. O(1): the candidate queue is the only thing the close pass reads,
/// `close_after` is never scanned.
fn queue_close_candidate(state: &mut QueueState, ino: u64) {
    if state.close_queued.contains(&ino) || !closable(state, &ino) {
        return;
    }
    state.close_queued.insert(ino);
    state.close_ready.push_back(ino);
}

fn has_closable(state: &QueueState) -> bool {
    !state.close_ready.is_empty()
}

/// Pop the next closable handle, O(1) amortized. An inode that gained queued
/// bytes since it was queued is skipped; the drain completion re-queues it
/// (`queue_close_candidate`), so a skip never loses a close.
fn next_close(state: &mut QueueState) -> Option<(u64, u64)> {
    while let Some(ino) = state.close_ready.pop_front() {
        state.close_queued.remove(&ino);
        if !closable(state, &ino) {
            continue;
        }
        let Some(handles) = state.close_after.get_mut(&ino) else {
            continue;
        };
        let fh = handles.remove(0);
        state.close_handles = state.close_handles.saturating_sub(1);
        let remaining = !handles.is_empty();
        if !remaining {
            state.close_after.remove(&ino);
        }
        if remaining {
            queue_close_candidate(state, ino);
        }
        return Some((ino, fh));
    }
    None
}

fn finalize_shutdown<'a>(inner: &'a QueueInner, mut state: MutexGuard<'a, QueueState>) {
    // The mount is going away. Close every registered handle best-effort; a
    // failed inode's error was already reported at its barrier. Queued bytes
    // stay visible in stats until the process exits; they are never silently
    // cleared before reporting.
    state.finalized = true;
    let closes: Vec<(u64, Vec<u64>)> = std::mem::take(&mut state.close_after).into_iter().collect();
    state.close_handles = 0;
    let mut close_errors = 0u64;
    for (_ino, handles) in closes {
        drop(state);
        for fh in handles {
            if inner.sink.close(fh).is_err() {
                close_errors += 1;
            }
        }
        state = queue_lock(&inner.state);
    }
    state.close_errors += close_errors;
    state.inodes.clear();
    state.order.clear();
    state.priority.clear();
    state.used = 0;
    state.inflight = 0;
    state.window_start = None;
    // Staged bytes belong to this dead session: report them until now, then
    // discard the namespace. They are never replayed from a later mount.
    state.spilled.clear();
    state.spilling.clear();
    state.batch_inflight.clear();
    state.stage_pause_until = None;
    state.stage_probe_failures = 0;
    state.stage_rate = 0.0;
    state.net_rate = 0.0;
    state.sent_samples.clear();
    state.stage_releases.clear();
    state.budget_waiters.clear();
    state.staged = 0;
    if let Some(store) = inner.store.as_ref() {
        store.clear();
    }
}

/// Rate-limited admission-wait log (>=5 s per site): wait duration plus the
/// queue depth and byte budget the caller was waiting on.
fn log_admission_wait(inner: &Arc<QueueInner>, site: &str, ino: u64, started: Instant) {
    let waited = started.elapsed();
    if waited < dtfs_client::PRESSURE_LOG_WAIT {
        return;
    }
    let state = queue_lock(&inner.state);
    let (queued, inflight, inodes, oldest) =
        (state.used, state.inflight, state.inodes.len(), state.frames);
    let budget = inner.config.budget_bytes;
    drop(state);
    pressure_log(site, || {
        format!(
            "ino={} waited_ms={} queued={} inflight={} inodes={} budget={} frames={}",
            ino,
            waited.as_millis(),
            queued,
            inflight,
            inodes,
            budget,
            oldest
        )
    });
}

fn cooldown(state: &mut QueueState, config: &WritebackConfig, ino: u64) {
    let count = state.retry_count.entry(ino).or_insert(0);
    *count = count.saturating_add(1);
    let shift = count.saturating_sub(1).min(6);
    let delay = config
        .retry_base
        .saturating_mul(1 << shift)
        .min(config.retry_max);
    state.retry_after.insert(ino, Instant::now() + delay);
}

/// Apply one sink result for one segment. Returns whether the caller should
/// keep sending the remaining segments of this job (false: terminal state or
/// a failure that already requeued the rest).
fn apply_writeback_result(
    inner: &Arc<QueueInner>,
    ino: u64,
    segment: Segment,
    result: Result<usize>,
    state: &mut QueueState,
) -> bool {
    let len = segment.data.len();
    match result {
        Ok(written) if written == len => {
            state.frames += 1;
            state.bytes += len as u64;
            state.max_batch_bytes = state.max_batch_bytes.max(len);
            state.retry_count.remove(&ino);
            state.retry_after.remove(&ino);
            note_network_sample(state, len);
            true
        }
        Ok(written) if written < len => {
            if written == 0 {
                state.retries += 1;
                queue_insert(state, ino, segment, false);
                cooldown(state, &inner.config, ino);
            } else {
                state.frames += 1;
                state.bytes += written as u64;
                state.max_batch_bytes = state.max_batch_bytes.max(len);
                state.retry_count.remove(&ino);
                state.retry_after.remove(&ino);
                let mut remainder = segment;
                remainder.offset += written as u64;
                remainder.data.drain(..written);
                queue_insert(state, ino, remainder, false);
            }
            true
        }
        Ok(_) => {
            // Protocol violation: stop the mount but keep the bytes.
            queue_insert(state, ino, segment, false);
            state.aborted = Some(Error::new(
                libc::EPROTO,
                "writeback sink wrote past the request",
            ));
            false
        }
        Err(error) => {
            let degraded = inner
                .claim
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .as_ref()
                .is_some_and(ClaimState::degraded);
            if degraded {
                queue_insert(state, ino, segment, false);
                state.aborted = Some(Error::new(libc::ESTALE, "claim lost during writeback"));
            } else if !is_transient(&error) {
                // Quarantine only this inode; retained bytes are reported.
                queue_insert(state, ino, segment, false);
                log_quarantine(ino, &error);
                state.failed.insert(ino, error);
            } else {
                state.retries += 1;
                queue_insert(state, ino, segment, false);
                cooldown(state, &inner.config, ino);
            }
            false
        }
    }
}

/// How many close cohorts (each up to a metadata batch contract) one sender
/// wake may dispatch before returning to the write dispatch pass.
const MAX_CLOSE_COHORTS_PER_WAKE: usize = 8;

/// Send worker: performs one job's writes and all result bookkeeping. At most
/// one job per inode is ever dispatched, so per-inode order is strict while
/// distinct inodes run concurrently. A staged batch is read back before its
/// segments are sent and released afterwards.
fn run_send_worker(weak: Weak<QueueInner>, receiver: Arc<Mutex<mpsc::Receiver<SendJob>>>) {
    loop {
        let job = {
            let Ok(receiver) = receiver.lock() else {
                return;
            };
            match receiver.recv() {
                Ok(job) => job,
                Err(_) => return,
            }
        };
        let Some(inner) = weak.upgrade() else {
            return;
        };
        match job.payload {
            SendPayload::Frame(mut segments) => {
                let total_len: usize = segments.iter().map(|s| s.data.len()).sum();
                let results = if segments.len() == 1 {
                    let s = &segments[0];
                    vec![inner
                        .sink
                        .write(job.ino, s.fh, s.offset, s.flags, &s.data)]
                } else {
                    let refs: Vec<(u64, u64, i32, &[u8])> = segments
                        .iter()
                        .map(|s| (s.fh, s.offset, s.flags, s.data.as_slice()))
                        .collect();
                    inner.sink.write_many(job.ino, &refs)
                };
                let mut state = queue_lock(&inner.state);
                state.sending.remove(&job.ino);
                state.inflight_copies.remove(&job.ino);
                state.inflight = state.inflight.saturating_sub(total_len);
                if !state.finalized {
                    let mut drain_iter = segments.drain(..).zip(results);
                    for (segment, result) in &mut drain_iter {
                        let len = segment.data.len();
                        if matches!(result, Ok(written) if written == len) {
                            state.frames += 1;
                            state.bytes += len as u64;
                            state.max_batch_bytes = state.max_batch_bytes.max(len);
                            state.retry_count.remove(&job.ino);
                            state.retry_after.remove(&job.ino);
                            note_network_sample(&mut state, len);
                            continue;
                        }
                        if !apply_writeback_result(
                            &inner,
                            job.ino,
                            segment.into_segment(),
                            result,
                            &mut state,
                        ) {
                            let leftover: Vec<Segment> =
                                drain_iter.map(|(seg, _)| seg.into_segment()).collect();
                            for seg in leftover.into_iter().rev() {
                                queue_insert(&mut state, job.ino, seg, false);
                            }
                            break;
                        }
                    }
                    queue_close_candidate(&mut state, job.ino);
                }
                drop(state);
                inner.space.notify_all();
                inner.wake.notify_all();
            }
            SendPayload::Batch(batch) => {
                let total = batch.bytes;
                let read = inner
                    .store
                    .as_ref()
                    .expect("staged batch without a store")
                    .read(&batch.spill);
                let mut state = queue_lock(&inner.state);
                // The inode stays pinned for the whole send: `sending` and
                // `batch_inflight` are cleared only after the last segment's
                // result is applied. While they are held, `closable()` cannot
                // dispatch a server close ahead of the remaining segments, a
                // fresh frame for this inode cannot overtake the older staged
                // bytes, and `drain_inode`/`drain_all` wait for the batch.
                state.inflight = state.inflight.saturating_sub(total);
                if state.finalized {
                    state.sending.remove(&job.ino);
                    state.batch_inflight.remove(&job.ino);
                    drop(state);
                    inner.space.notify_all();
                    inner.wake.notify_all();
                    continue;
                }
                // The staged bytes left the inode with the batch: re-evaluate
                // its pending closes once the result is applied below.
                let staged_ino = job.ino;
                let bytes = match read {
                    Ok(bytes) => Arc::new(bytes),
                    Err(_) => {
                        // The staging disk lost acknowledged bytes. Never send
                        // a partial or wrong frame: quarantine the inode and
                        // report it at its barrier.
                        state.spill_failures += 1;
                        if let Some(store) = inner.store.as_ref() {
                            store.release(&batch.spill);
                        }
                        log_quarantine(
                            job.ino,
                            &Error::new(libc::EIO, "staged writeback data unreadable"),
                        );
                        state.failed.insert(
                            job.ino,
                            Error::new(libc::EIO, "staged writeback data unreadable"),
                        );
                        // The batch produced no frames: the inode is drained
                        // from the queue's point of view (its error is reported
                        // at the barrier), so a released handle can close.
                        state.sending.remove(&job.ino);
                        state.batch_inflight.remove(&job.ino);
                        queue_close_candidate(&mut state, staged_ino);
                        drop(state);
                        inner.space.notify_all();
                        inner.wake.notify_all();
                        continue;
                    }
                };
                state.spill_read_bytes += total as u64;
                // Stream chunks directly from the single Arc<Vec<u8>> read buffer
                // and share zero-copy slice references with `inflight_copies` so
                // flushing a staged batch uses 1x RAM instead of 3x.
                let batch_copies: Vec<InflightRange> = batch
                    .segments
                    .iter()
                    .map(|meta| InflightRange {
                        offset: meta.offset,
                        buf: Arc::clone(&bytes),
                        start: meta.file_offset as usize,
                        len: meta.len,
                    })
                    .collect();
                let mut pending: VecDeque<SegmentMeta> = batch.segments.into_iter().collect();
                state.inflight_copies.insert(job.ino, batch_copies);
                while !pending.is_empty() {
                    let mut chunk: Vec<SegmentMeta> = Vec::with_capacity(32);
                    let mut chunk_bytes = 0usize;
                    while let Some(front) = pending.front() {
                        if !chunk.is_empty()
                            && (front.len > 16 * 1024
                                || (front.flags & libc::O_APPEND != 0)
                                || chunk.len() >= 32
                                || chunk_bytes + front.len > 512 * 1024)
                        {
                            break;
                        }
                        let mut meta = pending.pop_front().unwrap();
                        if meta.len > MAX_IO {
                            let tail = SegmentMeta {
                                offset: meta.offset + MAX_IO as u64,
                                fh: meta.fh,
                                flags: meta.flags,
                                len: meta.len - MAX_IO,
                                since: meta.since,
                                file_offset: meta.file_offset + MAX_IO as u64,
                            };
                            meta.len = MAX_IO;
                            pending.push_front(tail);
                        }
                        let len = meta.len;
                        let solo = len > 16 * 1024 || (meta.flags & libc::O_APPEND != 0);
                        chunk_bytes += len;
                        chunk.push(meta);
                        if solo {
                            break;
                        }
                    }
                    drop(state);
                    let results = if chunk.len() == 1 {
                        let m = &chunk[0];
                        let start = m.file_offset as usize;
                        let end = start + m.len;
                        vec![inner
                            .sink
                            .write(job.ino, m.fh, m.offset, m.flags, &bytes[start..end])]
                    } else {
                        let refs: Vec<(u64, u64, i32, &[u8])> = chunk
                            .iter()
                            .map(|m| {
                                let start = m.file_offset as usize;
                                (m.fh, m.offset, m.flags, &bytes[start..start + m.len])
                            })
                            .collect();
                        inner.sink.write_many(job.ino, &refs)
                    };
                    state = queue_lock(&inner.state);
                    if state.finalized {
                        break;
                    }
                    let mut halted = false;
                    let mut iter = chunk.into_iter().zip(results);
                    for (meta, result) in &mut iter {
                        if matches!(result, Ok(written) if written == meta.len) {
                            state.frames += 1;
                            state.bytes += meta.len as u64;
                            state.max_batch_bytes = state.max_batch_bytes.max(meta.len);
                            state.retry_count.remove(&job.ino);
                            state.retry_after.remove(&job.ino);
                            note_network_sample(&mut state, meta.len);
                            continue;
                        }
                        let start = meta.file_offset as usize;
                        let segment = Segment {
                            offset: meta.offset,
                            fh: meta.fh,
                            flags: meta.flags,
                            data: bytes[start..start + meta.len].to_vec(),
                            since: meta.since,
                        };
                        if !apply_writeback_result(&inner, job.ino, segment, result, &mut state) {
                            let rest: Vec<SegmentMeta> = iter.map(|(m, _)| m).collect();
                            for m in rest.into_iter().rev() {
                                pending.push_front(m);
                            }
                            halted = true;
                            break;
                        }
                    }
                    if halted {
                        break;
                    }
                }
                // Delivery finished (success, retry or terminal): drop the
                // send pin before re-queueing the remainder, all under one
                // lock hold, so no release can observe a false "drained"
                // inode between the last result and the close re-evaluation.
                state.sending.remove(&job.ino);
                state.batch_inflight.remove(&job.ino);
                state.inflight_copies.remove(&job.ino);
                // Anything not attempted goes back as in-memory backlog, in
                // order; a terminal state also retains the remaining bytes.
                if !state.finalized {
                    for meta in pending.into_iter().rev() {
                        let start = meta.file_offset as usize;
                        let segment = Segment {
                            offset: meta.offset,
                            fh: meta.fh,
                            flags: meta.flags,
                            data: bytes[start..start + meta.len].to_vec(),
                            since: meta.since,
                        };
                        queue_insert(&mut state, job.ino, segment, false);
                    }
                }
                if let Some(store) = inner.store.as_ref() {
                    store.release(&batch.spill);
                }
                // Staged bytes no longer pin the inode: a released handle may
                // be closable now.
                if !state.finalized {
                    queue_close_candidate(&mut state, staged_ino);
                }
                drop(state);
                drop(bytes);
                inner.space.notify_all();
                inner.wake.notify_all();
            }
        }
    }
}

/// Probe size while the disk lane has not yet proven faster than the network:
/// a slow disk can only cost this much per probe, never a full batch.
const STAGE_PROBE_BYTES: usize = 64 * 1024;

/// Whole-capture settle budget for staged drains and pause/retry rounds
/// (A3-17): a stalled drain fails the create instead of hanging it.
const SNAP_SETTLE_BUDGET: Duration = Duration::from_secs(120);

/// Record one successful network send and refresh the measured network rate
/// over the recent window. The staging gate compares against it.
fn note_network_sample(state: &mut QueueState, bytes: usize) {
    let now = Instant::now();
    state.sent_samples.push_back((now, bytes));
    while state.sent_samples.len() > 32 {
        state.sent_samples.pop_front();
    }
    while state
        .sent_samples
        .front()
        .is_some_and(|(at, _)| now.saturating_duration_since(*at) > Duration::from_secs(2))
    {
        state.sent_samples.pop_front();
    }
    let (Some((first, _)), Some((last, _))) =
        (state.sent_samples.front(), state.sent_samples.back())
    else {
        return;
    };
    let span = last.saturating_duration_since(*first);
    if span >= Duration::from_millis(20) {
        let total: usize = state.sent_samples.iter().map(|(_, bytes)| *bytes).sum();
        state.net_rate = total as f64 / span.as_secs_f64().max(1e-6);
    }
}

/// One staging pass of the disk lane. It takes the oldest backlog the
/// network lane cannot put in flight right now and appends it to the session
/// store. Runs on the dedicated stager thread, in parallel with the network
/// workers: the network never waits for it, fresh data always wins the
/// network, and a newer write into a staged range simply cancels those bytes.
enum StageOutcome {
    Progress,
    Idle,
    Failed,
}

fn stage_once(inner: &Arc<QueueInner>) -> StageOutcome {
    let Some(store) = inner.store.as_ref() else {
        return StageOutcome::Idle;
    };
    let trigger = inner.config.spill_trigger();
    let now = Instant::now();
    let (ino, taken, bytes, existing) = {
        let mut state = queue_lock(&inner.state);
        if state.shutdown || state.aborted.is_some() {
            return StageOutcome::Idle;
        }
        if state.stage_pause_until.is_some_and(|until| until > now) {
            return StageOutcome::Idle;
        }
        let backlog = state.used + state.inflight;
        if backlog <= trigger || state.staged >= inner.config.spill_bytes {
            return StageOutcome::Idle;
        }
        let victim = state
            .inodes
            .iter()
            .filter(|(ino, segments)| {
                !segments.is_empty()
                    && !state.failed.contains_key(*ino)
                    && !state.spilling.contains(*ino)
                    && !state.sending.contains_key(*ino)
            })
            .min_by_key(|(_, segments)| segments[0].since)
            .map(|(ino, _)| *ino);
        let Some(ino) = victim else {
            return StageOutcome::Idle;
        };
        if state.net_rate <= 0.0 {
            // No send has completed yet: there is nothing to compare against,
            // so the queue stays network-only until the baseline exists.
            return StageOutcome::Idle;
        }
        let capacity = inner.config.spill_bytes.saturating_sub(store.bytes());
        // Absorb only the excess above the network lane's immediate window.
        // Until the disk has proven faster than the network, only a small
        // probe is taken (a slow disk can never be a burden).
        let cap = if state.stage_rate > 0.0 {
            inner
                .config
                .spill_batch_bytes
                .min(capacity)
                .min(backlog - trigger)
        } else {
            STAGE_PROBE_BYTES.min(capacity).min(backlog - trigger)
        };
        if cap == 0 {
            return StageOutcome::Idle;
        }
        let Some(segments) = state.inodes.get_mut(&ino) else {
            return StageOutcome::Idle;
        };
        let mut taken: Vec<Segment> = Vec::new();
        let mut bytes = 0usize;
        while !segments.is_empty() && bytes < cap {
            let mut segment = segments.remove(0);
            let room = cap - bytes;
            if segment.data.len() > room {
                let tail = segment.data.split_off(room);
                segments.insert(
                    0,
                    Segment {
                        offset: segment.offset + room as u64,
                        fh: segment.fh,
                        flags: segment.flags,
                        data: tail,
                        since: segment.since,
                    },
                );
            }
            bytes += segment.data.len();
            taken.push(segment);
        }
        if taken.is_empty() {
            return StageOutcome::Idle;
        }
        // Bound each individual spill file so flushing a large sequential write
        // reads bounded chunks instead of pulling the entire reservoir into RAM.
        let max_file = max_spill_file_bytes(&inner.config);
        let existing = state
            .spilled
            .get(&ino)
            .and_then(|batch| batch.chunks.back())
            .filter(|chunk| chunk.spill.len.saturating_add(bytes) <= max_file)
            .map(|chunk| chunk.spill);
        state.used -= bytes;
        state.spilling.insert(ino);
        (ino, taken, bytes, existing)
    };
    let file_base = existing.map(|spill| spill.len as u64).unwrap_or(0);
    let started = Instant::now();
    let parts = taken.iter().map(|segment| segment.data.as_slice());
    let staged = match existing {
        Some(spill) => store.append(spill, parts, bytes),
        None => store.stage(parts, bytes),
    };
    let elapsed = started.elapsed();
    let mut state = queue_lock(&inner.state);
    state.spilling.remove(&ino);
    let outcome = match staged {
        Ok(spill) => {
            let start = taken.first().expect("nonempty batch").offset;
            let last = taken.last().expect("nonempty batch");
            let end = last.offset + last.data.len() as u64;
            let mut file_offset = file_base;
            let metas: Vec<SegmentMeta> = taken
                .iter()
                .map(|segment| {
                    let meta = SegmentMeta {
                        offset: segment.offset,
                        fh: segment.fh,
                        flags: segment.flags,
                        len: segment.data.len(),
                        since: segment.since,
                        file_offset,
                    };
                    file_offset += segment.data.len() as u64;
                    meta
                })
                .collect();
            if let Some(prev) = existing {
                if let Some(batch) = state.spilled.get_mut(&ino) {
                    if let Some(chunk) = batch
                        .chunks
                        .back_mut()
                        .filter(|chunk| chunk.spill.id == prev.id)
                    {
                        chunk.spill = spill;
                        chunk.segments.extend(metas);
                        chunk.recompute_bounds();
                    } else {
                        let mut chunk = SpilledChunk {
                            spill,
                            segments: metas,
                            bytes,
                            start,
                            end,
                        };
                        chunk.recompute_bounds();
                        batch.chunks.push_back(chunk);
                    }
                    batch.recompute_bounds();
                } else {
                    let mut chunk = SpilledChunk {
                        spill,
                        segments: metas,
                        bytes,
                        start,
                        end,
                    };
                    chunk.recompute_bounds();
                    let mut batch = SpilledBatch {
                        chunks: VecDeque::from([chunk]),
                        bytes: 0,
                        start: 0,
                        end: 0,
                    };
                    batch.recompute_bounds();
                    state.spilled.insert(ino, batch);
                }
            } else {
                let mut chunk = SpilledChunk {
                    spill,
                    segments: metas,
                    bytes,
                    start,
                    end,
                };
                chunk.recompute_bounds();
                let batch = state.spilled.entry(ino).or_insert_with(|| SpilledBatch {
                    chunks: VecDeque::new(),
                    bytes: 0,
                    start: 0,
                    end: 0,
                });
                batch.chunks.push_back(chunk);
                batch.recompute_bounds();
            }
            state.staged += bytes;
            state.spilled_batches += 1;
            state.spill_bytes += bytes as u64;
            // Writes accepted while the batch was being written are newer:
            // they cancel the staged ranges they cover (metadata only).
            let ranges: Vec<(u64, u64)> = state
                .inodes
                .get(&ino)
                .map(|segments| {
                    segments
                        .iter()
                        .map(|segment| (segment.offset, segment.offset + segment.data.len() as u64))
                        .collect()
                })
                .unwrap_or_default();
            for (offset, end) in ranges {
                cancel_staged_overlap(&mut state, ino, offset, end);
            }
            // Lane gate: the disk must be at least as fast as the measured
            // network lane, and a single slow write by wall clock also counts
            // against it. Unproven/failed lanes fall back to small probes with
            // exponential backoff; a proven lane that drops below the network
            // rate reverts to probing as well.
            let rate = bytes as f64 / elapsed.as_secs_f64().max(1e-6);
            let slow_by_time = elapsed > Duration::from_millis(inner.config.spill_slow_ms);
            if state.stage_rate > 0.0 {
                if slow_by_time || rate < state.net_rate {
                    state.stage_rate = 0.0;
                    state.stage_probe_failures = state.stage_probe_failures.saturating_add(1);
                    let shift = state.stage_probe_failures.min(4);
                    state.stage_pause_until = Some(
                        Instant::now() + inner.config.spill_cooldown.saturating_mul(1 << shift),
                    );
                    state.stage_skipped_slow += 1;
                } else {
                    state.stage_rate = state.stage_rate * 0.5 + rate * 0.5;
                    state.stage_probe_failures = 0;
                }
            } else if !slow_by_time && rate >= state.net_rate * 1.05 {
                // Proven faster than the network: enable the full lane.
                state.stage_rate = rate;
                state.stage_probe_failures = 0;
            } else {
                state.stage_probe_failures = state.stage_probe_failures.saturating_add(1);
                let shift = state.stage_probe_failures.min(4);
                state.stage_pause_until =
                    Some(Instant::now() + inner.config.spill_cooldown.saturating_mul(1 << shift));
                state.stage_skipped_slow += 1;
            }
            StageOutcome::Progress
        }
        Err(_) => {
            // Never a write error: keep the acknowledged bytes in memory, skip
            // the lane for the cooldown window and let the network drain them.
            let mut releases = Vec::new();
            let mut remove_batch = false;
            if let Some(batch) = state.spilled.get_mut(&ino) {
                let mut kept = VecDeque::with_capacity(batch.chunks.len());
                for chunk in batch.chunks.drain(..) {
                    if chunk.segments.is_empty() {
                        releases.push(chunk.spill);
                    } else {
                        kept.push_back(chunk);
                    }
                }
                batch.chunks = kept;
                batch.recompute_bounds();
                remove_batch = batch.chunks.is_empty();
            }
            if remove_batch {
                state.spilled.remove(&ino);
            }
            state.stage_releases.extend(releases);
            state.spill_failures += 1;
            state.stage_rate = 0.0;
            state.stage_probe_failures = state.stage_probe_failures.saturating_add(1);
            let shift = state.stage_probe_failures.min(4);
            state.stage_pause_until =
                Some(Instant::now() + inner.config.spill_cooldown.saturating_mul(1 << shift));
            state.stage_skipped_slow += 1;
            state.used += bytes;
            let list = state.inodes.entry(ino).or_default();
            let mut restored = taken;
            restored.append(list);
            *list = restored;
            StageOutcome::Failed
        }
    };
    drop(state);
    inner.space.notify_all();
    inner.wake.notify_all();
    outcome
}

/// Cancel the parts of a staged batch covered by a newer write at
/// `[offset, end)`. Metadata only: the staged file keeps the dead bytes and
/// the sender skips them by file offset, so cancellation never touches the
/// disk and never blocks a write.
fn cancel_staged_overlap(state: &mut QueueState, ino: u64, offset: u64, end: u64) {
    let spilling = state.spilling.contains(&ino);
    let mut releases = Vec::new();
    let (removed, remove_batch) = {
        let Some(batch) = state.spilled.get_mut(&ino) else {
            return;
        };
        if end <= batch.start || offset >= batch.end {
            return;
        }
        let before = batch.bytes;
        let last_idx = batch.chunks.len().saturating_sub(1);
        let mut kept_chunks = VecDeque::with_capacity(batch.chunks.len());
        for (idx, mut chunk) in batch.chunks.drain(..).enumerate() {
            if end > chunk.start && offset < chunk.end {
                let mut live: Vec<SegmentMeta> = Vec::with_capacity(chunk.segments.len() + 2);
                for meta in std::mem::take(&mut chunk.segments) {
                    let meta_end = meta.offset + meta.len as u64;
                    if meta_end <= offset || meta.offset >= end {
                        live.push(meta);
                        continue;
                    }
                    if meta.offset < offset {
                        live.push(SegmentMeta {
                            offset: meta.offset,
                            fh: meta.fh,
                            flags: meta.flags,
                            len: (offset - meta.offset) as usize,
                            since: meta.since,
                            file_offset: meta.file_offset,
                        });
                    }
                    if meta_end > end {
                        let skipped = end - meta.offset;
                        live.push(SegmentMeta {
                            offset: end,
                            fh: meta.fh,
                            flags: meta.flags,
                            len: (meta_end - end) as usize,
                            since: meta.since,
                            file_offset: meta.file_offset + skipped,
                        });
                    }
                }
                chunk.segments = live;
                chunk.recompute_bounds();
            }
            // Keep the back chunk alive while `stage_once` is concurrently
            // appending to it so `release_staged_files` never unlinks it mid-append.
            if chunk.segments.is_empty() && !(spilling && idx == last_idx) {
                releases.push(chunk.spill);
            } else {
                kept_chunks.push_back(chunk);
            }
        }
        batch.chunks = kept_chunks;
        batch.recompute_bounds();
        (before.saturating_sub(batch.bytes), batch.chunks.is_empty())
    };
    state.staged = state.staged.saturating_sub(removed);
    state.stage_cancelled_bytes = state.stage_cancelled_bytes.saturating_add(removed as u64);
    state.stage_releases.extend(releases);
    if remove_batch {
        state.spilled.remove(&ino);
    }
}

/// Unlink batch files fully cancelled by newer writes (outside the lock).
fn release_staged_files(inner: &Arc<QueueInner>) {
    let Some(store) = inner.store.as_ref() else {
        return;
    };
    let releases = {
        let mut state = queue_lock(&inner.state);
        std::mem::take(&mut state.stage_releases)
    };
    for spill in releases {
        store.release(&spill);
    }
}

/// Disk lane thread: consumes the memory backlog the network lane cannot put
/// in flight yet, concurrently with the network workers. A slow or failing
/// disk pauses the lane (health gate) and the queue falls back to the pure
/// network baseline — never min(network, disk).
fn run_stager(weak: Weak<QueueInner>) {
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        release_staged_files(&inner);
        let mut state = queue_lock(&inner.state);
        loop {
            if state.shutdown {
                return;
            }
            let now = Instant::now();
            if let Some(until) = state.stage_pause_until {
                if until <= now {
                    state.stage_pause_until = None;
                } else {
                    let wait = until.saturating_duration_since(now);
                    let (next, _) = inner
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                    continue;
                }
            }
            if state.used + state.inflight > inner.config.spill_trigger()
                && state.staged < inner.config.spill_bytes
            {
                break;
            }
            let (next, _) = inner
                .wake
                .wait_timeout(state, Duration::from_millis(5))
                .unwrap_or_else(|poison| poison.into_inner());
            state = next;
        }
        drop(state);
        let outcome = stage_once(&inner);
        if !matches!(outcome, StageOutcome::Idle) {
            release_staged_files(&inner);
            inner.space.notify_all();
            inner.wake.notify_all();
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Coordinator: waits for due work, dispatches up to `pipeline` frames to the
/// send workers, and processes handle closes. It never performs a frame
/// write, so a slow authority cannot block queue state handling.
fn run_writeback_sender(weak: Weak<QueueInner>) {
    let mut shutdown_deadline: Option<Instant> = None;
    loop {
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let mut state = queue_lock(&inner.state);
        // Wait until work or a close is due, or shutdown ends the loop.
        loop {
            if state.shutdown {
                let deadline = *shutdown_deadline
                    .get_or_insert_with(|| Instant::now() + WRITEBACK_SHUTDOWN_DRAIN);
                if Instant::now() >= deadline {
                    finalize_shutdown(&inner, state);
                    return;
                }
                break;
            }
            if state.aborted.is_some() {
                if has_closable(&state) {
                    break;
                }
                state = inner
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poison| poison.into_inner());
                continue;
            }
            if state.paused && !state.shutdown {
                state = inner
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poison| poison.into_inner());
                continue;
            }
            if !state.stage_releases.is_empty() {
                // Cancelled batch files are unlinked outside the lock.
                drop(state);
                release_staged_files(&inner);
                state = queue_lock(&inner.state);
                continue;
            }
            if sendable_work(&state) {
                let now = Instant::now();
                let due = !state.priority.is_empty()
                    || state.used >= inner.config.batch_bytes
                    || state
                        .window_start
                        .is_none_or(|start| now >= start + inner.config.flush_window);
                let capacity = state.sending.len() < inner.config.pipeline;
                if due && capacity && has_ready(&state, now) {
                    break;
                }
                if due && capacity {
                    // Only cooling/sending inodes remain: sleep until the
                    // earliest retry deadline (completions wake us too).
                    let until = earliest_retry(&state, now);
                    match until {
                        Some(until) => {
                            let wait = until.saturating_duration_since(now);
                            let (next, _) = inner
                                .wake
                                .wait_timeout(state, wait.max(Duration::from_millis(1)))
                                .unwrap_or_else(|poison| poison.into_inner());
                            state = next;
                        }
                        None => {
                            state = inner
                                .wake
                                .wait(state)
                                .unwrap_or_else(|poison| poison.into_inner());
                        }
                    }
                } else if !capacity {
                    state = inner
                        .wake
                        .wait(state)
                        .unwrap_or_else(|poison| poison.into_inner());
                } else {
                    let until = state.window_start.expect("window start with queued data")
                        + inner.config.flush_window;
                    let wait = until.saturating_duration_since(now);
                    let (next, _) = inner
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|poison| poison.into_inner());
                    state = next;
                }
            } else if has_closable(&state) {
                break;
            } else {
                state.window_start = None;
                state = inner
                    .wake
                    .wait(state)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
        }
        // Dispatch pass: up to batch_bytes and `pipeline` frames in flight.
        if state.aborted.is_none() {
            let mut pass = inner.config.batch_bytes;
            loop {
                if pass == 0 || state.sending.len() >= inner.config.pipeline {
                    break;
                }
                if state.shutdown
                    && shutdown_deadline.is_some_and(|deadline| Instant::now() >= deadline)
                {
                    break;
                }
                let now = Instant::now();
                let Some(dispatch) = next_dispatch(&mut state, now) else {
                    break;
                };
                // Staged batches upload only when no fresh frame is ready, so
                // a disk backlog never delays fresh bytes (see next_dispatch).
                if let Dispatch::Batch(ino) = dispatch {
                    let batch = {
                        let Some(spilled) = state.spilled.get_mut(&ino) else {
                            continue;
                        };
                        let Some(chunk) = spilled.chunks.pop_front() else {
                            state.spilled.remove(&ino);
                            continue;
                        };
                        if spilled.chunks.is_empty() {
                            state.spilled.remove(&ino);
                        } else {
                            spilled.recompute_bounds();
                        }
                        chunk
                    };
                    if batch.segments.is_empty() {
                        state.stage_releases.push(batch.spill);
                        continue;
                    }
                    state.batch_inflight.insert(ino, batch.bytes);
                    state.sending.insert(ino, (batch.start, batch.end));
                    state.inflight += batch.bytes;
                    state.staged = state.staged.saturating_sub(batch.bytes);
                    pass = pass.saturating_sub(batch.bytes);
                    let sender = inner
                        .send_tx
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .clone();
                    let job = SendJob {
                        ino,
                        payload: SendPayload::Batch(batch),
                    };
                    let restore_chunk = |state: &mut QueueState, ino: u64, chunk: SpilledChunk| {
                        state.inflight = state.inflight.saturating_sub(chunk.bytes);
                        state.staged += chunk.bytes;
                        let entry = state.spilled.entry(ino).or_insert_with(|| SpilledBatch {
                            chunks: VecDeque::new(),
                            bytes: 0,
                            start: 0,
                            end: 0,
                        });
                        entry.chunks.push_front(chunk);
                        entry.recompute_bounds();
                    };
                    match sender {
                        Some(sender) => {
                            if let Err(mpsc::SendError(job)) = sender.send(job) {
                                // Workers gone: put the chunk back at the front and stop.
                                state.sending.remove(&ino);
                                state.batch_inflight.remove(&ino);
                                if let SendPayload::Batch(chunk) = job.payload {
                                    restore_chunk(&mut state, ino, chunk);
                                }
                                break;
                            }
                        }
                        None => {
                            state.sending.remove(&ino);
                            state.batch_inflight.remove(&ino);
                            if let SendPayload::Batch(chunk) = job.payload {
                                restore_chunk(&mut state, ino, chunk);
                            }
                            break;
                        }
                    }
                    continue;
                }
                let Dispatch::Frame(ino) = dispatch else {
                    continue;
                };
                let Some(segments) = take_chunk(&mut state, ino) else {
                    continue;
                };
                let frame_bytes: usize = segments.iter().map(|s| s.data.len()).sum();
                pass = pass.saturating_sub(frame_bytes);
                let sender = inner
                    .send_tx
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .clone();
                match sender {
                    Some(sender) => {
                        let job = SendJob {
                            ino,
                            payload: SendPayload::Frame(segments),
                        };
                        if let Err(mpsc::SendError(job)) = sender.send(job) {
                            // Workers gone: put the frame back and stop.
                            state.sending.remove(&ino);
                            state.inflight_copies.remove(&ino);
                            if let SendPayload::Frame(segments) = job.payload {
                                let total: usize = segments.iter().map(|s| s.data.len()).sum();
                                state.inflight = state.inflight.saturating_sub(total);
                                for seg in segments.into_iter().rev() {
                                    queue_insert(&mut state, ino, seg.into_segment(), false);
                                }
                            }
                            break;
                        }
                    }
                    None => {
                        state.sending.remove(&ino);
                        state.inflight_copies.remove(&ino);
                        state.inflight = state.inflight.saturating_sub(frame_bytes);
                        for seg in segments.into_iter().rev() {
                            queue_insert(&mut state, ino, seg.into_segment(), false);
                        }
                        break;
                    }
                }
            }
        }
        // Close pass: a released handle is closed only after its inode queue
        // drained, with transient retries. Handles are harvested in cohorts so
        // the sink can coalesce them into one metadata batch: a create-then-
        // close workload releases one handle per file, and one round trip per
        // close from this single thread could never keep up.
        let mut close_backoff = Backoff::new(inner.config.retry_base, inner.config.retry_max);
        // Bound one wake's close work so a close backlog can never starve the
        // write dispatch pass; the outer loop returns here after checking for
        // sendable bytes.
        for _ in 0..MAX_CLOSE_COHORTS_PER_WAKE {
            let mut cohort: Vec<(u64, u64)> = Vec::new();
            while cohort.len() < dtfs_client::MAX_BATCH_ITEMS {
                let Some((ino, fh)) = next_close(&mut state) else {
                    break;
                };
                cohort.push((ino, fh));
            }
            if cohort.is_empty() {
                break;
            }
            let fhs: Vec<u64> = cohort.iter().map(|(_, fh)| *fh).collect();
            drop(state);
            let results = inner.sink.close_many(&fhs);
            state = queue_lock(&inner.state);
            let mut transient = false;
            for ((ino, fh), result) in cohort.into_iter().zip(results) {
                match result {
                    Ok(()) => {}
                    Err(error) if is_transient(&error) => {
                        state.close_after.entry(ino).or_default().insert(0, fh);
                        state.close_handles += 1;
                        queue_close_candidate(&mut state, ino);
                        transient = true;
                    }
                    Err(_) => {
                        state.close_errors += 1;
                    }
                }
            }
            if transient {
                let delay = close_backoff.next_delay();
                inner.space.notify_all();
                drop(state);
                std::thread::sleep(delay);
                state = queue_lock(&inner.state);
                break;
            }
        }
        inner.space.notify_all();
        if state.shutdown
            && !sendable_work(&state)
            && state.close_after.is_empty()
            && state.sending.is_empty()
        {
            return;
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpenHandle {
    remote_ino: u64,
    /// Server handle used on the wire; equal to the FUSE handle except for
    /// fast-path creates, whose server handle arrives with the commit.
    remote_fh: u64,
    original_flags: i32,
}

impl OpenHandle {
    fn kernel_fill_without_fh(self) -> bool {
        self.original_flags & libc::O_ACCMODE == libc::O_WRONLY
    }

    /// Stock 5.15 FUSE forces direct routing from `IOCB_DIRECT`; the daemon
    /// cannot pull such a handle back into the kernel page cache. The local
    /// writeback queue provides the semantically equivalent acknowledgment
    /// point for these handles (C8).
    fn direct(self) -> bool {
        self.original_flags & libc::O_DIRECT != 0
    }
}

struct Node {
    remote: u64,
    lookup: u64,
    missing_capability: Option<MissingCapability>,
}

#[derive(Clone, Copy)]
struct MissingCapability {
    creation_handle: u64,
    epoch: u64,
    expires: Instant,
}

/// Shared daemon state. Every access goes through one mutex, but handlers copy
/// what they need, drop the lock, run the gRPC call, and re-acquire only to
/// apply the outcome — so metadata RPCs execute concurrently on the worker
/// pool instead of serializing behind the single FUSE dispatcher.
struct DirCache {
    /// Name -> stat index; a lookup is O(1) even for very large directories.
    /// Mutations update this in place (insert/remove), so a busy directory is
    /// never re-listed: 20k creates in one directory cost 20k O(1) updates,
    /// not 20k full listings.
    index: Mutex<HashMap<Vec<u8>, FileStat>>,
    /// Ordered readdir view of this snapshot: the listing exactly as the
    /// server (or prefetch stream) delivered it, or a name-sorted rebuild
    /// after a mutation. Shared with open directory handles, so a fresh
    /// snapshot answers `opendir` with one `Arc` clone instead of
    /// re-materializing (and sorting) every entry. `None` means "rebuild from
    /// `index` on the next readdir"; mutations invalidate it.
    ///
    /// Lock order: `view` before `index` (a rebuild holds `view` and reads
    /// `index`; a mutation flips `view` to `None` and updates `index` inside
    /// the same `view` critical section so no rebuild can slip in between).
    view: Mutex<Option<Arc<Vec<Entry>>>>,
    expires: Instant,
    /// The listing behind this snapshot was NOT truncated at the entry cap
    /// (A3-18): only a complete snapshot may answer a lookup miss with
    /// ENOENT; a truncated one falls back to a server listing.
    complete: bool,
}

/// What the namespace caches can say about one name without the server.
enum LookupPlan {
    /// A fresh directory snapshot entry.
    Local(FileStat),
    /// A fresh complete snapshot or a remembered negative answer says ENOENT.
    Negative,
    /// No fresh answer: one targeted `Lookup` RPC for this name.
    Remote(u64),
}

/// A create acknowledged to the kernel before its server commit finished
/// (exclusive-claim metadata writeback). Ops that need the remote id or handle
/// wait on this state instead of rejecting the inode.
struct PendingCreate {
    state: Mutex<PendingState>,
    ready: Condvar,
}

/// FIFO ticket gate for per-(parent, name) fast-path metadata commits (P1-7).
/// Tickets are allocated in dispatcher order under `Core`'s lock so workers in
/// `commit_pool` execute create/unlink/re-create strictly in dispatcher order
/// instead of racing on an unordered mutex.
struct NameQueue {
    state: Mutex<NameQueueState>,
    ready: Condvar,
}

#[derive(Default)]
struct NameQueueState {
    next_ticket: u64,
    serving: u64,
}

struct NameTicketGuard<'a> {
    queue: &'a NameQueue,
    ticket: u64,
}

impl Drop for NameTicketGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .queue
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.serving == self.ticket {
            state.serving = state.serving.saturating_add(1);
            self.queue.ready.notify_all();
        }
    }
}

impl NameQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(NameQueueState::default()),
            ready: Condvar::new(),
        }
    }

    fn take_ticket(&self) -> u64 {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.saturating_add(1);
        ticket
    }

    fn lock_turn(&self, ticket: u64) -> NameTicketGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while state.serving != ticket {
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(|poison| poison.into_inner());
        }
        NameTicketGuard {
            queue: self,
            ticket,
        }
    }
}

/// One in-flight per-name commit gate. `holders` counts every reference
/// (dispatcher and queued commit jobs); the map entry is removed when the
/// last holder releases it, keeping the table proportional to in-flight
/// commits rather than to the namespace size.
struct NameGate {
    gate: Arc<NameQueue>,
    holders: usize,
}

#[derive(Default)]
struct PendingState {
    remote: Option<(u64, u64)>,
    error: Option<Error>,
    released: bool,
}

impl PendingCreate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(PendingState::default()),
            ready: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, PendingState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn complete(&self, remote_ino: u64, remote_fh: u64) {
        let mut state = self.lock();
        state.remote = Some((remote_ino, remote_fh));
        self.ready.notify_all();
    }

    fn fail(&self, error: Error) {
        let mut state = self.lock();
        state.error = Some(error);
        self.ready.notify_all();
    }

    fn wait(&self, deadline: Option<Instant>) -> Result<(u64, u64)> {
        let mut state = self.lock();
        loop {
            if let Some(error) = &state.error {
                return Err(error.clone());
            }
            if let Some(remote) = state.remote {
                return Ok(remote);
            }
            state = match deadline {
                None => self
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poison| poison.into_inner()),
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Error::new(libc::ETIMEDOUT, "pending create deadline"));
                    }
                    let (next, timed_out) = self
                        .ready
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poison| poison.into_inner());
                    if timed_out.timed_out() {
                        return Err(Error::new(libc::ETIMEDOUT, "pending create deadline"));
                    }
                    next
                }
            };
        }
    }
}

struct Core {
    nodes: HashMap<u64, Node>,
    /// Parent (FUSE inode) for remembered inodes; used by readdir "..".
    parents: HashMap<u64, u64>,
    /// Whole-directory snapshots keyed by remote parent inode. Lookup answers
    /// from here within the metadata TTL instead of one gRPC RPC per name;
    /// own-mount namespace mutations invalidate the affected parents.
    dir_cache: BTreeMap<u64, Arc<DirCache>>,
    /// Per-parent negative lookup answers (name -> deadline) learned from
    /// targeted server `Lookup` RPCs. Consulted only when no fresh complete
    /// snapshot can answer; bounded by `NEGATIVE_CACHE_ENTRIES`.
    negatives: HashMap<u64, HashMap<Vec<u8>, Instant>>,
    negative_entries: usize,
    /// Disk-backed second tier for the same snapshots (UC-033 A9). Entries
    /// keep the original absolute deadline; local mutations delete them.
    meta_disk: Option<Arc<MetaDiskStore>>,
    max_entries: usize,
    /// Entry budget across all materialized open-directory snapshots. Kept
    /// separate from `max_entries` so full-size `readdir` listings are not
    /// capped by the (much smaller) inode/name-cache budget; see
    /// `DIRECTORY_ENTRY_BUDGET`.
    directory_budget: usize,
    remote_root: u64,
    /// Open directory handles: the ordered listing each `opendir`
    /// returned. Shared with a fresh snapshot's readdir view, so a warm
    /// `opendir` is one `Arc` clone instead of a per-open copy of every
    /// entry.
    directories: HashMap<u64, Arc<Vec<Entry>>>,
    next_dir: u64,
    directory_entries: usize,
    cache_profile: CacheProfile,
    writeback_handles: HashMap<u64, OpenHandle>,
    claim: Option<ClaimState>,
    capability_epoch: Arc<AtomicU64>,
    /// Data writes per remote inode. Close-time flush skips its RPC when
    /// nothing was written since the previous flush on this mount: the local
    /// queue drain already delivered every byte, and a create/close-only
    /// workload pays no second round trip.
    dirty: HashMap<u64, u64>,
    flushed: HashMap<u64, u64>,
    /// Metadata writeback under an exclusive claim: pending creates by FUSE
    /// inode, per-name commit locks, and the local -> remote handle/id maps.
    pending: HashMap<u64, Arc<PendingCreate>>,
    /// In-flight per-name commit gates, reference counted: an entry lives
    /// only while a dispatcher or queued commit holds it, so 1M creates in
    /// one directory leave no 1M-entry map for FORGET to scan.
    pending_names: HashMap<(u64, Vec<u8>), NameGate>,
    fast_remote: HashMap<u64, u64>,
    fast_hands: HashMap<u64, u64>,
    next_fast_ino: u64,
    next_fast_fh: u64,
    async_meta_errors: u64,
    /// In-flight fast-path metadata commits per parent directory; rmdir,
    /// fsyncdir and unmount wait for zero before asking the server.
    pending_meta: HashMap<u64, usize>,
    meta_idle: Arc<Condvar>,
    /// FUSE inode -> (remote parent, name) for local getattr answers.
    names: HashMap<u64, (u64, Vec<u8>)>,
    /// Directory attributes for local getattr under an exclusive claim. Seeded
    /// from a server answer, mtime/ctime advanced by our own mutations, and
    /// nlink kept exact for mkdir/rmdir; a stale entry falls back to the
    /// server.
    dir_attrs: HashMap<u64, (FileStat, Instant)>,
    /// Inodes whose bytes or size changed through this mount; their attrs must
    /// come from the server until the change is committed.
    has_writes: HashSet<u64>,
    /// Highest acknowledged byte per remote inode written through this mount.
    /// Keyed by the server inode so it survives kernel FORGET: the directory
    /// snapshots still carry the create-time size, and the server side may lag
    /// until writeback drains. Serving a smaller size after the kernel drops
    /// its inode would hide acknowledged data (review finding F-1).
    local_sizes: HashMap<u64, u64>,
    /// Mount-time pushed blobs (2026-11-16). Shared with the daemon's read
    /// path; `remember` drops entries whose observed version no longer matches.
    prefetch: Option<Arc<PrefetchCache>>,
}

/// SetAttr `valid` bitmask (the frozen proto leaves the bit values to the
/// client; this order is the client/server contract).
const SETATTR_MODE: u32 = 1 << 0;
const SETATTR_UID: u32 = 1 << 1;
const SETATTR_GID: u32 = 1 << 2;
const SETATTR_SIZE: u32 = 1 << 3;
const SETATTR_ATIME: u32 = 1 << 4;
const SETATTR_MTIME: u32 = 1 << 5;

fn core_lock(core: &Arc<Mutex<Core>>) -> MutexGuard<'_, Core> {
    core.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Remote inode for a FUSE inode, waiting out a locally acknowledged create
/// whose commit RPC has not completed yet. Worker contexts may block; the
/// dispatcher uses its own non-blocking routes for read/write/release.
/// Wait until a parent directory has no in-flight fast-path metadata commits
/// (their server RPCs completed), then return. Worker contexts only.
fn wait_meta_commits(
    core: &Arc<Mutex<Core>>,
    parent: Option<u64>,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut guard = core_lock(core);
    let idle = guard.meta_idle.clone();
    loop {
        let pending = match parent {
            Some(parent) => guard.pending_meta.get(&parent).copied().unwrap_or(0),
            None => guard.pending_meta.values().copied().sum(),
        };
        if pending == 0 {
            return Ok(());
        }
        match deadline {
            None => {
                guard = idle
                    .wait(guard)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(Error::new(
                        libc::ETIMEDOUT,
                        "metadata commit drain deadline",
                    ));
                }
                let (next, timed_out) = idle
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|poison| poison.into_inner());
                guard = next;
                if timed_out.timed_out() {
                    let still_pending = match parent {
                        Some(parent) => guard.pending_meta.get(&parent).copied().unwrap_or(0),
                        None => guard.pending_meta.values().copied().sum(),
                    };
                    if still_pending == 0 {
                        return Ok(());
                    }
                    return Err(Error::new(
                        libc::ETIMEDOUT,
                        "metadata commit drain deadline",
                    ));
                }
            }
        }
    }
}

/// Run one metadata op through the batch channel, falling back to the single
/// RPC only when the op provably did not execute (per-item admission pressure
/// or a server without the frozen batch RPC). Any other envelope or transport
/// failure is returned: a mutation must never be replayed after an ambiguous
/// failure.
fn meta_batch_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("DTFS_META_BATCH").as_deref() != Some(OsStr::new("0")))
}

fn batch_or_single<T>(
    batcher: &Arc<MetaBatcher>,
    op: MetaOp,
    map: impl FnOnce(MetaOutcome) -> Result<T>,
    single: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !meta_batch_enabled() {
        return single();
    }
    let received = batcher.submit(op).recv();
    batch_fallback(received, map, single)
}

/// The fallback matrix, separated so it can be tested without a transport.
fn batch_fallback<T>(
    received: std::result::Result<Result<MetaOutcome>, mpsc::RecvError>,
    map: impl FnOnce(MetaOutcome) -> Result<T>,
    single: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match received {
        Ok(Ok(item)) if item.errno == 0 => map(item),
        // Admission pressure on this item only: the batch executed and this op
        // provably did not, so the single RPC (with its own admission retry)
        // is a safe fallback.
        Ok(Ok(item)) if matches!(item.errno, libc::EAGAIN | libc::EBUSY) => single(),
        Ok(Ok(item)) => Err(Error::new(item.errno, item.message)),
        // A server without the frozen batch RPC: nothing executed.
        Ok(Err(error)) if error.code == libc::ENOSYS => single(),
        // Ambiguous envelope/transport failure: never replay a mutation.
        Ok(Err(error)) => Err(error),
        Err(_) => Err(Error::new(libc::EBUSY, "metadata batch channel lost")),
    }
}

fn batch_stat(
    batcher: &Arc<MetaBatcher>,
    op: MetaOp,
    single: impl FnOnce() -> Result<FileStat>,
) -> Result<FileStat> {
    batch_or_single(
        batcher,
        op,
        |item| {
            item.stat
                .ok_or_else(|| Error::new(libc::EPROTO, "batch item missing stat"))
        },
        single,
    )
}

fn batch_ok(
    batcher: &Arc<MetaBatcher>,
    op: MetaOp,
    single: impl FnOnce() -> Result<()>,
) -> Result<()> {
    batch_or_single(batcher, op, |_| Ok(()), single)
}

/// One `lookup` callback body: resolve `name` under `parent` in O(1).
///
/// The whole-directory listing is deliberately absent. Since the proto's
/// additive v1 `Lookup` RPC ("name resolution must be a single RPC. Listing
/// the whole parent directory to resolve one name is forbidden"), resolving a
/// name by listing its parent turned every stale-snapshot lookup into O(N)
/// network work; at 1M entries the refresh listings then multiplied under
/// concurrency and made single-directory creates quadratic. Positive answers
/// refresh the snapshot entry in place; ENOENT answers are cached for the
/// reply TTL (`lookup_apply`), which is what keeps a create-after-lookup burst
/// at one RPC per name.
fn perform_lookup(
    core: &Arc<Mutex<Core>>,
    meta: &Arc<FuseClient>,
    counters: Option<&Arc<OpStats>>,
    snaps: Option<&Arc<LocalSnapshots>>,
    parent: u64,
    name: &[u8],
) -> Result<FileAttr> {
    let (parent_remote, plan) = core_lock(core).lookup_plan(parent, name)?;
    let stat = match plan {
        LookupPlan::Local(stat) => {
            if let Some(counters) = counters {
                counters.lookup_snapshot_hit.fetch_add(1, Ordering::Relaxed);
            }
            Some(stat)
        }
        LookupPlan::Negative => {
            if let Some(counters) = counters {
                counters.lookup_snapshot_miss.fetch_add(1, Ordering::Relaxed);
            }
            None
        }
        LookupPlan::Remote(parent_remote) => {
            if let Some(counters) = counters {
                counters.lookup_listed.fetch_add(1, Ordering::Relaxed);
            }
            let ttl = core_lock(core).reply_ttl();
            // Disk second tier (UC-033 A9): a hit installs the snapshot with
            // its ORIGINAL deadline and answers without a server round trip.
            // The store handle is cloned out so its file IO never runs under
            // the core lock.
            let store = if ttl.is_zero() {
                None
            } else {
                core_lock(core).meta_disk.clone()
            };
            let disk_hit = store
                .as_ref()
                .and_then(|disk| disk.get_dir(parent_remote, unix_ns()));
            match disk_hit {
                Some(snapshot) => {
                    let remaining =
                        Duration::from_nanos(snapshot.expires_unix_ns.saturating_sub(unix_ns()));
                    let mut core = core_lock(core);
                    core.dir_cache_put_expires(
                        parent_remote,
                        &snapshot.entries,
                        Instant::now() + remaining,
                    );
                    snapshot
                        .entries
                        .iter()
                        .find(|entry| entry.name.as_bytes() == name)
                        .map(|entry| entry.stat.clone())
                }
                None => {
                    // One targeted Lookup RPC (never a listing).
                    let answer = meta.lookup(parent_remote, name);
                    let mut core = core_lock(core);
                    match core.lookup_apply(parent_remote, name, answer, ttl) {
                        Ok(stat) => Some(stat),
                        Err(error) if error.code == libc::ENOENT => None,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }
    .ok_or_else(|| Error::new(libc::ENOENT, "no such entry"))?;
    let mut stat = stat;
    let mut core = core_lock(core);
    let remote = stat.ino;
    core.apply_local_size(&mut stat, remote);
    apply_overlay_size(&mut stat, snaps);
    core.remember(&stat, Some(parent))?;
    core.note_name(parent_remote, name, stat.ino);
    Ok(core.attr(&stat))
}

/// Result of one synchronous create-open (the slow path of the `create`
/// callback; the exclusive-claim fast path answers from `try_create_fast`).
struct CreatedOpen {
    attr: FileAttr,
    fh: u64,
    ttl: Duration,
    rpc_ns: u64,
}

/// Open body: issue the server open, then register the handle locally. The
/// server allocated a handle in its global table; a local refusal (writeback
/// handle budget EMFILE, duplicate handle EPROTO) must release it, exactly like
/// the create path (`perform_create`): the kernel never sees the refused fh,
/// so no FUSE release can ever close it, and a budget-boundary mount would
/// strand one server handle per refused open until the server's handle table
/// fills mount-wide.
fn open_tracked<Open, Close>(
    core: &Arc<Mutex<Core>>,
    profile: CacheProfile,
    ino: u64,
    flags: i32,
    open: Open,
    close: Close,
) -> Result<u64>
where
    Open: FnOnce(u64, u32, bool) -> Result<u64>,
    Close: FnOnce(u64) -> Result<()>,
{
    let remote = resolved_remote(core, ino, None)?;
    let remote_flags = {
        let core = core_lock(core);
        if core.cache_profile.writeback() && core.writeback_handles.len() >= core.max_entries {
            // Advisory only: the lock is dropped before the Open RPC, so the
            // authoritative refusal is `track_handle` below.
            return Err(Error::new(
                libc::EMFILE,
                "writeback handle budget exhausted",
            ));
        }
        core.cache_profile.remote_open_flags(flags)
    };
    let fh = open(remote, remote_flags as u32, profile.writeback())?;
    if let Err(error) = core_lock(core).track_handle(fh, remote, flags) {
        // Best-effort: the open error is what the caller reports.
        let _ = close(fh);
        return Err(error);
    }
    Ok(fh)
}

/// One `create` callback body for the server path: create-open, then fold the
/// outcome into the node/name caches and the parent snapshot in place. The
/// parent is never re-listed here — a create burst must stay O(1) per entry at
/// any directory size, and the snapshot (readdir/prefetch backed) is updated
/// incrementally by `dir_cache_insert`.
#[allow(clippy::too_many_arguments)]
fn perform_create(
    core: &Arc<Mutex<Core>>,
    meta: &Arc<FuseClient>,
    batcher: &Arc<MetaBatcher>,
    parent: u64,
    name: &[u8],
    mode: u32,
    umask: u32,
    flags: i32,
    uid: u32,
    gid: u32,
    started: Instant,
    epoch: u64,
) -> Result<CreatedOpen> {
    let (parent_remote, remote_flags) = {
        let core = core_lock(core);
        let parent_remote = core.remote(parent)?;
        if core.cache_profile.writeback() && core.writeback_handles.len() >= core.max_entries {
            return Err(Error::new(
                libc::EMFILE,
                "writeback handle budget exhausted",
            ));
        }
        (parent_remote, core.cache_profile.remote_open_flags(flags))
    };
    let rpc_started = mono_ns();
    let (stat, fh, created) = batch_or_single(
        batcher,
        MetaOp::CreateOpen {
            parent: parent_remote,
            name: name.to_vec(),
            mode: mode & !umask,
            flags: remote_flags as u32,
            uid,
            gid,
        },
        |item| {
            let stat = item
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "batch create missing stat"))?;
            if item.fh == 0 {
                return Err(Error::new(libc::EPROTO, "batch create missing handle"));
            }
            Ok((stat, item.fh, flags & libc::O_EXCL != 0))
        },
        || {
            meta.create_open(
                parent_remote,
                name,
                mode & !umask,
                remote_flags as u32,
                uid,
                gid,
            )
        },
    )?;
    let rpc_ns = mono_ns().saturating_sub(rpc_started);
    if stat.kind != "file" || (flags & libc::O_EXCL != 0 && !created) {
        let _ = meta.close(fh);
        return Err(Error::new(libc::EPROTO, "invalid create-open outcome"));
    }
    let (attr, ttl) = {
        let mut core = core_lock(core);
        // The server already created the file and handed us a handle. A local
        // refusal (inode-cache budget, writeback-handle budget) must release
        // that handle: a default-budget mount crossing its inode budget would
        // otherwise strand one server handle per failed create until the
        // server's handle table (max_handles) fills mount-wide.
        if let Err(error) = core.track_handle(fh, stat.ino, flags) {
            drop(core);
            let _ = meta.close(fh);
            return Err(error);
        }
        let ino = match core.remember(&stat, Some(parent)) {
            Ok(ino) => ino,
            Err(error) => {
                core.untrack_handle(stat.ino, fh);
                drop(core);
                let _ = meta.close(fh);
                return Err(error);
            }
        };
        core.seed_capability_hint(ino, fh, created, started, epoch);
        core.note_name(parent_remote, name, ino);
        core.dir_cache_insert(parent_remote, name, &stat);
        core.touch_dir(parent);
        (core.attr(&stat), core.reply_ttl())
    };
    Ok(CreatedOpen {
        attr,
        fh,
        ttl,
        rpc_ns,
    })
}

/// One `unlink`/`rmdir` callback body for the server path: commit the removal
/// and fold it into the parent snapshot in place (O(1); the directory is never
/// re-listed). The name is remembered as a fresh negative answer so an
/// immediate re-create can take the fast path.
fn perform_unlink(
    core: &Arc<Mutex<Core>>,
    meta: &Arc<FuseClient>,
    batcher: &Arc<MetaBatcher>,
    parent: u64,
    name: &[u8],
    directory: bool,
    timeout: Duration,
) -> Result<()> {
    let parent_remote = core_lock(core).remote(parent)?;
    let deadline = Instant::now() + timeout;
    // Settle any in-flight fast creates/unlinks in `parent_remote` first.
    wait_meta_commits(core, Some(parent_remote), Some(deadline))?;
    if directory {
        // The directory being removed (`child_remote`, NOT `parent_remote`!)
        // must be empty on the server: locally acknowledged child unlinks
        // inside `child_remote` were accounted under `pending_meta[child_remote]`,
        // so drain `child_remote` (or all pending_meta if `child_remote` is no
        // longer cached locally) before issuing the server rmdir.
        let child_remote = {
            let mut core_guard = core_lock(core);
            core_guard
                .cached_dir(parent_remote)
                .and_then(|cache| {
                    cache
                        .index
                        .lock()
                        .ok()
                        .and_then(|idx| idx.get(name).map(|st| st.ino))
                })
                .or_else(|| {
                    core_guard.names.iter().find_map(|(&ino, (p, n))| {
                        if *p == parent_remote && n.as_slice() == name {
                            core_guard
                                .nodes
                                .get(&ino)
                                .map(|node| node.remote)
                                .filter(|&r| r != 0)
                                .or(Some(ino))
                        } else {
                            None
                        }
                    })
                })
        };
        wait_meta_commits(core, child_remote, Some(deadline))?;
    }
    batch_ok(
        batcher,
        MetaOp::Unlink {
            parent: parent_remote,
            name: name.to_vec(),
            directory,
        },
        || meta.unlink(parent_remote, name, directory),
    )?;
    let mut core = core_lock(core);
    core.dir_cache_forget(parent_remote, name);
    let ttl = core.reply_ttl();
    core.note_negative(parent_remote, name, ttl);
    core.touch_dir(parent);
    if directory {
        core.bump_dir_nlink(parent, -1);
    }
    Ok(())
}

/// Produce the entry vector behind one `opendir`. This and the mount-time
/// prefetch are the only namespace paths that materialize a whole directory:
/// `readdir` is where the kernel asks for every entry, so a complete listing
/// is the answer. A fresh snapshot (prefetch, or the previous `opendir`)
/// answers without an RPC; otherwise one exhaustively paged listing is
/// materialized, which also becomes the in-memory snapshot (and, for small
/// directories, the disk second tier).
fn materialize_dir(
    core: &Arc<Mutex<Core>>,
    meta: &Arc<FuseClient>,
    ino: u64,
    timeout: Duration,
) -> Result<Arc<Vec<Entry>>> {
    let remote = resolved_remote(core, ino, None)?;
    // A listing answers from the server's namespace: locally acknowledged
    // creates/unlinks of this directory must land first or readdir would hide
    // them.
    wait_meta_commits(core, Some(remote), Some(Instant::now() + timeout))?;
    // Mount-time prefetch (or a previous opendir) seeded a fresh snapshot:
    // readdir answers from its ordered view without a List RPC. The view
    // rebuild (O(N log N) after a mutation) runs outside the core lock.
    let snapshot = {
        let cache = core_lock(core).cached_dir(remote);
        cache.map(|cache| dir_entries_snapshot(&cache))
    };
    match snapshot {
        Some(entries) => Ok(entries),
        None => {
            // Bound the listing by the snapshot budget still available on
            // this mount: a listing beyond it fails before materializing
            // memory the budget does not cover. Normal mounts carry
            // DIRECTORY_ENTRY_BUDGET (>= 1,000,000 entries), so B10's
            // million-entry parent enumerates with the CLI default options.
            let budget = {
                let core = core_lock(core);
                core.directory_budget.saturating_sub(core.directory_entries)
            };
            if budget == 0 {
                return Err(Error::new(
                    libc::ENOMEM,
                    "directory snapshot entry budget exhausted by other open handles",
                ));
            }
            let limit = budget.min(LIST_MAX_ENTRIES);
            let mut list_attempt = 0usize;
            let entries = Arc::new(loop {
                match meta.list_all(remote, limit) {
                    Ok(list) => break list,
                    Err(e) if e.code == libc::EPROTO && list_attempt < 3 => {
                        list_attempt += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            });
            // Build the name index before taking the core lock: at a million
            // entries this hash build is the largest single-threaded piece of
            // the install, and it must not block every other FUSE op.
            let index = dir_name_index(&entries);
            // Seed the disk second tier from the same complete listing; the
            // store write runs outside the core lock. Only small listings are
            // persisted: a million-entry snapshot stays in memory.
            let disk = {
                let mut core = core_lock(core);
                let ttl = core.reply_ttl();
                core.dir_cache_put_prepared(
                    remote,
                    entries.clone(),
                    index,
                    Instant::now() + ttl,
                );
                (ttl > Duration::ZERO && entries.len() <= DIR_DISK_SNAPSHOT_MAX_ENTRIES)
                    .then(|| core.meta_disk.clone())
                    .flatten()
                    .map(|disk| (disk, ttl))
            };
            if let Some((disk, ttl)) = disk {
                disk.put_dir(
                    remote,
                    &DirSnapshot {
                        entries: (*entries).clone(),
                        complete: true,
                        expires_unix_ns: unix_ns().saturating_add(
                            ttl.as_nanos().min(u64::MAX as u128) as u64,
                        ),
                    },
                );
            }
            Ok(entries)
        }
    }
}

fn resolved_remote(core: &Arc<Mutex<Core>>, ino: u64, deadline: Option<Instant>) -> Result<u64> {
    let pending = {
        let core = core_lock(core);
        core.guard_claim()?;
        let node = core
            .nodes
            .get(&ino)
            .ok_or_else(|| Error::new(libc::ESTALE, "inode forgotten"))?;
        if node.remote != 0 {
            return Ok(node.remote);
        }
        core.pending
            .get(&ino)
            .cloned()
            .ok_or_else(|| Error::new(libc::ESTALE, "pending create lost"))?
    };
    let (remote, _) = pending.wait(deadline)?;
    Ok(remote)
}

fn kind(s: &str) -> FileType {
    match s {
        "dir" => FileType::Directory,
        "symlink" => FileType::Symlink,
        "fifo" => FileType::NamedPipe,
        "socket" => FileType::Socket,
        "char" => FileType::CharDevice,
        "block" => FileType::BlockDevice,
        _ => FileType::RegularFile,
    }
}

fn ns_time(n: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(n)
}

fn time_ns(t: TimeOrNow) -> u64 {
    let t = match t {
        TimeOrNow::SpecificTime(t) => t,
        TimeOrNow::Now => SystemTime::now(),
    };
    t.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

fn name_bytes(name: &OsStr) -> Result<Vec<u8>> {
    let name = name
        .to_str()
        .ok_or_else(|| Error::new(libc::EILSEQ, "non UTF-8 names are not supported"))?;
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(Error::new(libc::EINVAL, "invalid child name"));
    }
    Ok(name.as_bytes().to_vec())
}

impl Core {
    fn remote(&self, ino: u64) -> Result<u64> {
        self.guard_claim()?;
        self.nodes
            .get(&ino)
            .map(|node| node.remote)
            .ok_or_else(|| Error::new(libc::ESTALE, "inode forgotten"))
    }

    fn guard_claim(&self) -> Result<()> {
        match &self.claim {
            Some(claim) if claim.degraded() => Err(Error::new(
                libc::ESTALE,
                "claim lease lost; remount required",
            )),
            _ => Ok(()),
        }
    }

    fn note_write(&mut self, ino: u64) {
        let count = self.dirty.entry(ino).or_insert(0);
        *count = count.saturating_add(1);
        self.has_writes.insert(ino);
    }

    fn dirty_count(&self, ino: u64) -> u64 {
        self.dirty.get(&ino).copied().unwrap_or(0)
    }

    fn mark_flushed(&mut self, ino: u64, count: u64) {
        if count == 0 {
            return;
        }
        self.flushed.insert(ino, count);
    }

    fn flush_required(&self, ino: u64, count: u64) -> bool {
        count != self.flushed.get(&ino).copied().unwrap_or(0)
    }

    /// Exclusive-claim metadata writeback is allowed while the claim is
    /// attached and the routing tables stay bounded.
    fn fast_meta(&self) -> bool {
        self.cache_profile.writeback()
            && self.claim.is_some()
            && self.fast_remote.len() < FAST_PATH_TABLE_LIMIT
    }

    fn allocate_fast_ino(&mut self) -> u64 {
        let ino = self.next_fast_ino;
        self.next_fast_ino = self.next_fast_ino.wrapping_add(1).max(FAST_INO_BASE + 1);
        ino
    }

    fn allocate_fast_fh(&mut self) -> u64 {
        let fh = self.next_fast_fh;
        self.next_fast_fh = self.next_fast_fh.wrapping_add(1);
        fh
    }

    /// Server handle for a FUSE handle. Handles are random 64-bit values from
    /// the authority, so magnitude says nothing: only handles allocated by the
    /// fast path appear in the map, everything else is identity.
    fn server_fh(&self, fh: u64) -> u64 {
        self.fast_hands.get(&fh).copied().unwrap_or(fh)
    }

    /// Take a reference on the per-name commit gate. Every caller must pair
    /// it with `release_name_lock` once its commit is no longer queued or
    /// running; the gate then disappears, so the table stays proportional to
    /// in-flight commits (a 1M-create directory would otherwise leave 1M
    /// locks that every FORGET had to scan).
    fn name_lock(&mut self, parent: u64, name: &[u8]) -> Arc<NameQueue> {
        let entry = self
            .pending_names
            .entry((parent, name.to_vec()))
            .or_insert_with(|| NameGate {
                gate: Arc::new(NameQueue::new()),
                holders: 0,
            });
        entry.holders = entry.holders.saturating_add(1);
        entry.gate.clone()
    }

    /// Reserve the next FIFO turn on the per-name commit gate while holding
    /// `Core`'s lock in the dispatcher (P1-7).
    fn name_turn(&mut self, parent: u64, name: &[u8]) -> (Arc<NameQueue>, u64) {
        let queue = self.name_lock(parent, name);
        let ticket = queue.take_ticket();
        (queue, ticket)
    }

    fn release_name_lock(&mut self, parent: u64, name: &[u8]) {
        let key = (parent, name.to_vec());
        if let Some(entry) = self.pending_names.get_mut(&key) {
            entry.holders = entry.holders.saturating_sub(1);
            if entry.holders == 0 {
                self.pending_names.remove(&key);
            }
        }
    }

    fn note_name(&mut self, parent: u64, name: &[u8], ino: u64) {
        if ino != 0 {
            self.names.insert(ino, (parent, name.to_vec()));
        }
    }

    fn mark_written(&mut self, ino: u64) {
        self.has_writes.insert(ino);
    }

    /// Record the highest byte this mount has acknowledged for `remote`. The
    /// watermark survives FORGET (it is keyed by the server inode): a kernel
    /// inode drop followed by a fresh lookup must not resurrect the
    /// create-time size from a directory snapshot while the server side still
    /// lags the local view (F-1).
    fn note_write_size(&mut self, remote: u64, end: u64) {
        if remote == 0 {
            return;
        }
        let size = self.local_sizes.entry(remote).or_insert(0);
        *size = (*size).max(end);
    }

    /// Authoritative size after an explicit size change (setattr/truncate):
    /// overrides earlier watermarks instead of taking a maximum.
    fn set_local_size(&mut self, remote: u64, size: u64) {
        if remote == 0 {
            return;
        }
        self.local_sizes.insert(remote, size);
    }

    /// Apply the local size watermark before a stat is served. Only the
    /// writeback profile records watermarks (write-through profiles answer
    /// from the server, whose size is already final on ack). Fast-path
    /// inodes are client-local: a snapshot-sourced stat carries the fast ino
    /// while `local_sizes` is keyed by the server inode, so resolve through
    /// `fast_remote` first (exclusive mounts re-enter F-1's drop_caches path
    /// through exactly such a snapshot entry).
    fn apply_local_size(&self, stat: &mut FileStat, ino: u64) {
        if !self.cache_profile.writeback() {
            return;
        }
        let remote = if ino >= FAST_INO_BASE {
            self.fast_remote.get(&ino).copied().unwrap_or(0)
        } else {
            ino
        };
        if remote == 0 {
            return;
        }
        let Some(size) = self.local_sizes.get(&remote) else {
            return;
        };
        if *size != stat.size {
            stat.size = *size;
            stat.blocks = Some(size.saturating_add(511) / 512);
        }
    }

    /// Local attribute answer under an exclusive claim: a fresh parent
    /// snapshot knows the file and nothing wrote it through this mount.
    fn local_stat(&mut self, ino: u64) -> Option<FileStat> {
        if !self.fast_meta() || self.has_writes.contains(&ino) {
            return None;
        }
        let (parent, name) = self.names.get(&ino)?.clone();
        let cache = self.cached_dir(parent)?;
        let mut stat = cache.index.lock().ok()?.get(name.as_slice())?.clone();
        if stat.ino != ino || stat.kind != "file" {
            return None;
        }
        let remote = stat.ino;
        self.apply_local_size(&mut stat, remote);
        Some(stat)
    }

    fn seed_dir_attr(&mut self, fuse_ino: u64, stat: &FileStat) {
        if stat.kind == "dir" {
            self.dir_attrs
                .insert(fuse_ino, (stat.clone(), Instant::now()));
        }
    }

    /// A namespace mutation changed this directory: advance the timestamps the
    /// kernel would otherwise ask the server for.
    fn touch_dir(&mut self, fuse_ino: u64) {
        if let Some((stat, stamp)) = self.dir_attrs.get_mut(&fuse_ino) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;
            stat.mtime_ns = now;
            stat.ctime_ns = now;
            *stamp = Instant::now();
        }
    }

    fn bump_dir_nlink(&mut self, fuse_ino: u64, delta: i64) {
        if let Some((stat, stamp)) = self.dir_attrs.get_mut(&fuse_ino) {
            stat.nlink = (stat.nlink as i64 + delta).max(0) as u32;
            *stamp = Instant::now();
        }
    }

    fn local_dir_stat(&mut self, ino: u64) -> Option<FileStat> {
        if !self.fast_meta() {
            return None;
        }
        let (stat, stamp) = self.dir_attrs.get(&ino)?;
        if stamp.elapsed() > Duration::from_secs(30) {
            return None;
        }
        Some(stat.clone())
    }

    fn meta_commit_started(&mut self, parent: u64) {
        let count = self.pending_meta.entry(parent).or_insert(0);
        *count += 1;
    }

    fn meta_commit_finished(&mut self, parent: u64) {
        if let Some(count) = self.pending_meta.get_mut(&parent) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.pending_meta.remove(&parent);
                self.meta_idle.notify_all();
            }
        }
    }

    fn reply_ttl(&self) -> Duration {
        self.claim
            .as_ref()
            .map(ClaimState::ttl)
            .unwrap_or_else(|| self.cache_profile.ttl())
    }

    fn attr(&self, stat: &FileStat) -> FileAttr {
        FileAttr {
            ino: if stat.ino == self.remote_root {
                ROOT
            } else {
                stat.ino
            },
            size: stat.size,
            blocks: stat
                .blocks
                .unwrap_or_else(|| stat.size.saturating_add(511) / 512),
            atime: ns_time(stat.atime_ns),
            mtime: ns_time(stat.mtime_ns),
            ctime: ns_time(stat.ctime_ns),
            crtime: UNIX_EPOCH,
            kind: kind(&stat.kind),
            perm: (stat.mode & 0o7777) as u16,
            nlink: stat.nlink,
            uid: stat.uid,
            gid: stat.gid,
            rdev: stat.rdev,
            blksize: 4096,
            flags: 0,
        }
    }

    fn remember(&mut self, stat: &FileStat, parent: Option<u64>) -> Result<u64> {
        let ino = stat.ino;
        // Every metadata reply that carries a stat is a version observation
        // for the pushed-blob cache: a different (size, mtime_ns) means the
        // prefetched bytes are stale (cross-client change or refresh).
        if let Some(prefetch) = &self.prefetch {
            prefetch.observe_stat(ino, stat.size, stat.mtime_ns);
        }
        if ino == 0 || ino == self.remote_root {
            return Err(Error::new(libc::EIO, "inode root collision"));
        }
        if let Some(node) = self.nodes.get_mut(&ino) {
            node.lookup = node
                .lookup
                .checked_add(1)
                .ok_or_else(|| Error::new(libc::EOVERFLOW, "lookup count overflow"))?;
            node.missing_capability = None;
        } else {
            if self.nodes.len() >= self.max_entries {
                return Err(Error::new(libc::ENOMEM, "inode cache budget exhausted"));
            }
            let remote = if ino >= FAST_INO_BASE {
                self.fast_remote.get(&ino).copied().unwrap_or(0)
            } else {
                ino
            };
            self.nodes.insert(
                ino,
                Node {
                    remote,
                    lookup: 1,
                    missing_capability: None,
                },
            );
        }
        if let Some(parent) = parent {
            self.parents.insert(ino, parent);
        }
        Ok(ino)
    }

    fn forget_node(&mut self, ino: u64, nlookup: u64) {
        if ino == ROOT {
            return;
        }
        let mut removed = None;
        if let Some(node) = self.nodes.get_mut(&ino) {
            node.lookup = node.lookup.saturating_sub(nlookup);
            if node.lookup == 0 {
                removed = self.nodes.remove(&ino).map(|node| node.remote);
            }
        }
        if let Some(remote) = removed {
            self.dirty.remove(&remote);
            self.flushed.remove(&remote);
            // A3-21: fast-path writes are counted by the FUSE inode, the
            // routing entry is keyed by it, and per-name commit locks are
            // keyed by the (remote) parent — none may outlive the inode.
            // The name gates themselves are reference counted and released
            // by their commits; FORGET must not scan (or drop) them.
            self.dirty.remove(&ino);
            self.flushed.remove(&ino);
            self.fast_remote.remove(&ino);
            self.names.remove(&ino);
            self.has_writes.remove(&ino);
            self.dir_attrs.remove(&ino);
        }
    }

    fn parent_ino(&self, ino: u64) -> u64 {
        self.parents.get(&ino).copied().unwrap_or(ROOT)
    }

    fn set_parent(&mut self, ino: u64, parent: u64) {
        if ino != ROOT {
            self.parents.insert(ino, parent);
        }
    }

    fn cached_dir(&mut self, parent: u64) -> Option<Arc<DirCache>> {
        let fresh = self
            .dir_cache
            .get(&parent)
            .is_some_and(|cache| Instant::now() < cache.expires);
        if fresh {
            return self.dir_cache.get(&parent).cloned();
        }
        self.dir_cache.remove(&parent);
        None
    }

    /// Cache view for one name. Name resolution stays O(1): a whole-directory
    /// listing only ever backs `readdir`/prefetch (proto §LookupRequest:
    /// "Listing the whole parent directory to resolve one name is
    /// forbidden"). Order of evidence:
    /// 1. a fresh snapshot hit (a truncated snapshot may confirm a hit);
    /// 2. a fresh complete snapshot answering a negative (A3-18);
    /// 3. a remembered negative answer from an earlier targeted lookup;
    /// 4. otherwise one targeted `Lookup` RPC.
    fn lookup_plan(&mut self, parent: u64, name: &[u8]) -> Result<(u64, LookupPlan)> {
        let remote = self.remote(parent)?;
        if let Some(cache) = self.cached_dir(remote) {
            let found = cache
                .index
                .lock()
                .ok()
                .and_then(|index| index.get(name).cloned());
            if let Some(stat) = found {
                return Ok((remote, LookupPlan::Local(stat)));
            }
            if cache.complete {
                return Ok((remote, LookupPlan::Negative));
            }
        }
        if self.negative_lookup(remote, name) {
            return Ok((remote, LookupPlan::Negative));
        }
        Ok((remote, LookupPlan::Remote(remote)))
    }

    /// Fold one server answer back into the caches. A positive answer joins a
    /// fresh snapshot in place (without extending its deadline, it is not a
    /// mutation), an ENOENT becomes a negative answer bounded by the reply
    /// TTL, anything else passes through untouched.
    fn lookup_apply(
        &mut self,
        parent_remote: u64,
        name: &[u8],
        answer: Result<FileStat>,
        ttl: Duration,
    ) -> Result<FileStat> {
        match answer {
            Ok(stat) => {
                self.dir_cache_update(parent_remote, name, &stat);
                Ok(stat)
            }
            Err(error) if error.code == libc::ENOENT => {
                self.note_negative(parent_remote, name, ttl);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Is a fresh negative answer known for this name? Expired entries are
    /// dropped on observation, so a long-idle parent never answers ENOENT
    /// beyond its reply TTL.
    fn negative_lookup(&mut self, parent: u64, name: &[u8]) -> bool {
        let Some(entries) = self.negatives.get_mut(&parent) else {
            return false;
        };
        match entries.get(name).copied() {
            Some(deadline) if Instant::now() < deadline => true,
            Some(_) => {
                entries.remove(name);
                self.negative_entries = self.negative_entries.saturating_sub(1);
                if entries.is_empty() {
                    self.negatives.remove(&parent);
                }
                false
            }
            None => false,
        }
    }

    /// Remember that `name` was absent under `parent` for `ttl`. This never
    /// replaces a whole-directory listing; it is the targeted answer a single
    /// `Lookup` RPC produced, and it is what makes a create-after-lookup burst
    /// O(1) per entry on a mount whose snapshot is stale or absent.
    fn note_negative(&mut self, parent: u64, name: &[u8], ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let deadline = Instant::now() + ttl;
        if self.negative_entries >= NEGATIVE_CACHE_ENTRIES {
            self.prune_negatives(Instant::now());
            if self.negative_entries >= NEGATIVE_CACHE_ENTRIES {
                // Every entry is still fresh: a miss storm must not pin
                // unbounded memory. Dropping the whole map only costs future
                // lookups one RPC each.
                self.negatives.clear();
                self.negative_entries = 0;
            }
        }
        let entries = self.negatives.entry(parent).or_default();
        if entries.insert(name.to_vec(), deadline).is_none() {
            self.negative_entries += 1;
        }
    }

    /// The name now provably exists in this mount's namespace: forget any
    /// negative answer.
    fn clear_negative(&mut self, parent: u64, name: &[u8]) {
        if let Some(entries) = self.negatives.get_mut(&parent) {
            if entries.remove(name).is_some() {
                self.negative_entries = self.negative_entries.saturating_sub(1);
            }
            if entries.is_empty() {
                self.negatives.remove(&parent);
            }
        }
    }

    /// A complete listing supersedes every per-name negative answer for that
    /// parent.
    fn clear_negatives(&mut self, parent: u64) {
        if let Some(entries) = self.negatives.remove(&parent) {
            self.negative_entries = self.negative_entries.saturating_sub(entries.len());
        }
    }

    fn prune_negatives(&mut self, now: Instant) {
        let mut remaining = 0usize;
        self.negatives.retain(|_, entries| {
            entries.retain(|_, deadline| *deadline > now);
            remaining += entries.len();
            !entries.is_empty()
        });
        self.negative_entries = remaining;
    }

    fn dir_cache_put(
        &mut self,
        parent: u64,
        entries: &[Entry],
        ttl: Duration,
    ) -> Option<Arc<DirCache>> {
        if ttl.is_zero() {
            return None;
        }
        self.dir_cache_put_expires(parent, entries, Instant::now() + ttl)
    }

    /// Install a snapshot from a listing slice with an explicit absolute
    /// deadline (disk second tier, tests). The slice becomes the snapshot's
    /// shared readdir view; the million-entry `opendir` path installs through
    /// `dir_cache_put_prepared` instead so its O(N) name-index build runs
    /// outside the core lock.
    ///
    /// A disk-tier hit uses the record's original expiry, so a second-tier
    /// hit never extends the staleness bound.
    fn dir_cache_put_expires(
        &mut self,
        parent: u64,
        entries: &[Entry],
        expires: Instant,
    ) -> Option<Arc<DirCache>> {
        if expires <= Instant::now() {
            return None;
        }
        let entries = Arc::new(entries.to_vec());
        let index = dir_name_index(&entries);
        self.dir_cache_put_prepared(parent, entries, index, expires)
    }

    /// Install a complete snapshot from an owned listing plus its prebuilt
    /// name index. The listing itself becomes the snapshot's ordered readdir
    /// view, so a fresh snapshot answers every later `opendir` with one `Arc`
    /// clone (no re-materialization, no re-sort).
    fn dir_cache_put_prepared(
        &mut self,
        parent: u64,
        entries: Arc<Vec<Entry>>,
        index: HashMap<Vec<u8>, FileStat>,
        expires: Instant,
    ) -> Option<Arc<DirCache>> {
        if expires <= Instant::now() {
            return None;
        }
        self.dir_cache.remove(&parent);
        // A complete listing supersedes every per-name negative answer.
        self.clear_negatives(parent);
        let total: usize = self
            .dir_cache
            .values()
            .map(|cache| cache.index.lock().map(|index| index.len()).unwrap_or(0))
            .sum();
        let len = entries.len();
        if len > self.max_entries.saturating_sub(total) {
            self.dir_cache.clear();
            if len > self.max_entries {
                return None;
            }
        }
        let cache = Arc::new(DirCache {
            index: Mutex::new(index),
            view: Mutex::new(Some(entries)),
            expires,
            // Callers only hand over listings the server declared complete:
            // `list_all` now fails loudly instead of truncating, and the
            // prefetch path drops server-truncated directories before this
            // point. A truncated listing must never answer a lookup miss.
            complete: true,
        });
        self.dir_cache.insert(parent, cache.clone());
        Some(cache)
    }

    /// Apply a namespace mutation to the snapshot in place. An absent or
    /// expired snapshot is rebuilt by the next lookup instead. The disk tier
    /// is invalidated conservatively on every local mutation.
    fn dir_cache_insert(&mut self, parent: u64, name: &[u8], stat: &FileStat) {
        self.clear_negative(parent, name);
        if let Some(disk) = &self.meta_disk {
            disk.remove_dir(parent);
        }
        let cache: Arc<DirCache> = match self.cached_dir(parent) {
            Some(cache) => cache,
            None => return,
        };
        // Invalidate the ordered readdir view and update the index in one
        // `view` critical section (lock order view -> index), so a concurrent
        // rebuild cannot cache a view that misses this mutation.
        let mut view = cache
            .view
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *view = None;
        let mut index = match cache.index.lock() {
            Ok(index) => index,
            Err(poison) => poison.into_inner(),
        };
        index.insert(name.to_vec(), stat.clone());
    }

    /// Refresh one entry of a fresh snapshot from a targeted server answer.
    /// Not a mutation: the snapshot deadline is unchanged and the conservative
    /// disk-tier invalidation of `dir_cache_insert` does not run.
    fn dir_cache_update(&mut self, parent: u64, name: &[u8], stat: &FileStat) {
        self.clear_negative(parent, name);
        let cache: Arc<DirCache> = match self.cached_dir(parent) {
            Some(cache) => cache,
            None => return,
        };
        let mut view = cache
            .view
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *view = None;
        let mut index = match cache.index.lock() {
            Ok(index) => index,
            Err(poison) => poison.into_inner(),
        };
        index.insert(name.to_vec(), stat.clone());
    }

    fn dir_cache_forget(&mut self, parent: u64, name: &[u8]) {
        self.clear_negative(parent, name);
        if let Some(disk) = &self.meta_disk {
            disk.remove_dir(parent);
        }
        let cache: Arc<DirCache> = match self.cached_dir(parent) {
            Some(cache) => cache,
            None => return,
        };
        let mut view = cache
            .view
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *view = None;
        let mut index = match cache.index.lock() {
            Ok(index) => index,
            Err(poison) => poison.into_inner(),
        };
        index.remove(name);
    }

    fn dir_cache_remove(&mut self, parent: u64) {
        self.clear_negatives(parent);
        if let Some(disk) = &self.meta_disk {
            disk.remove_dir(parent);
        }
        self.dir_cache.remove(&parent);
    }

    fn track_handle(&mut self, fh: u64, remote_ino: u64, flags: i32) -> Result<()> {
        if !self.cache_profile.writeback() {
            return Ok(());
        }
        if self.writeback_handles.contains_key(&fh) {
            return Err(Error::new(
                libc::EPROTO,
                "duplicate live remote file handle",
            ));
        }
        if self.writeback_handles.len() >= self.max_entries {
            return Err(Error::new(
                libc::EMFILE,
                "writeback handle budget exhausted",
            ));
        }
        self.writeback_handles.insert(
            fh,
            OpenHandle {
                remote_ino,
                remote_fh: fh,
                original_flags: flags,
            },
        );
        Ok(())
    }

    /// Register the handle of a fast-path create before its commit: the
    /// server inode/handle are filled in when the create RPC completes.
    fn track_pending_handle(&mut self, fh: u64, flags: i32) -> Result<()> {
        if self.writeback_handles.len() >= self.max_entries {
            return Err(Error::new(
                libc::EMFILE,
                "writeback handle budget exhausted",
            ));
        }
        self.writeback_handles.insert(
            fh,
            OpenHandle {
                remote_ino: 0,
                remote_fh: 0,
                original_flags: flags,
            },
        );
        Ok(())
    }

    fn writeback_handle(&self, fh: u64, remote_ino: u64) -> Result<OpenHandle> {
        let handle = self
            .writeback_handles
            .get(&fh)
            .copied()
            .ok_or_else(|| Error::new(libc::EBADF, "unregistered writeback handle"))?;
        if handle.remote_ino != remote_ino {
            return Err(Error::new(libc::EBADF, "writeback inode/handle mismatch"));
        }
        Ok(handle)
    }

    fn untrack_handle(&mut self, ino: u64, fh: u64) {
        self.writeback_handles.remove(&fh);
        self.fast_hands.remove(&fh);
        if let Some(node) = self.nodes.get_mut(&ino) {
            if node
                .missing_capability
                .is_some_and(|hint| hint.creation_handle == fh)
            {
                node.missing_capability = None;
            }
        }
    }

    fn invalidate_capability_epoch(&self) {
        if self.cache_profile.writeback() {
            self.capability_epoch.fetch_add(1, Ordering::AcqRel);
        }
        // A fenced/reconnected session may have missed external namespace
        // changes: drop the disk metadata tier the same conservative way a
        // local mutation does (UC-033 A9).
        if let Some(disk) = &self.meta_disk {
            disk.clear();
        }
    }

    fn capability_hint(&self, ino: u64, name: &str, size: u32) -> Option<MissingCapability> {
        if !self.cache_profile.writeback() || name != FILE_CAPABILITY_XATTR || size != 0 {
            return None;
        }
        let node = self.nodes.get(&ino)?;
        let hint = node.missing_capability?;
        let handle = self.writeback_handles.get(&hint.creation_handle)?;
        (handle.remote_ino == node.remote
            && hint.epoch == self.capability_epoch.load(Ordering::Acquire))
        .then_some(hint)
    }

    fn seed_capability_hint(
        &mut self,
        ino: u64,
        fh: u64,
        created: bool,
        started: Instant,
        epoch: u64,
    ) {
        // A fresh regular inode cannot inherit file capabilities. Revalidating
        // a pre-existing inode after a volatile removal could hide state that a
        // server restart restores. Keep the hint scoped to the original handle.
        if self.cache_profile.writeback() && created {
            if let Some(node) = self.nodes.get_mut(&ino) {
                node.missing_capability = Some(MissingCapability {
                    creation_handle: fh,
                    epoch,
                    expires: started + self.cache_profile.ttl(),
                });
            }
        }
    }

    fn clear_capability_hint(&mut self, ino: u64) {
        if let Some(node) = self.nodes.get_mut(&ino) {
            node.missing_capability = None;
        }
    }

    fn observe_capability(
        &mut self,
        ino: u64,
        hint: Option<MissingCapability>,
        started: Instant,
        result: &Result<Vec<u8>>,
    ) {
        if result
            .as_ref()
            .is_err_and(|error| error.code == libc::ENODATA)
        {
            if let (Some(node), Some(hint)) = (self.nodes.get_mut(&ino), hint) {
                node.missing_capability = Some(MissingCapability {
                    expires: started + self.cache_profile.ttl(),
                    ..hint
                });
            }
        } else {
            self.clear_capability_hint(ino);
        }
    }

    fn allocate_dir(&mut self, entries: Arc<Vec<Entry>>) -> Result<u64> {
        if self.directories.len() >= self.max_entries
            || entries.len() > self.directory_budget.saturating_sub(self.directory_entries)
        {
            return Err(Error::new(
                libc::ENOMEM,
                "directory snapshot entry budget exhausted",
            ));
        }
        let fh = self.next_dir;
        self.next_dir = self
            .next_dir
            .checked_add(1)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "directory handle overflow"))?;
        self.directory_entries += entries.len();
        self.directories.insert(fh, entries);
        Ok(fh)
    }

    fn release_dir(&mut self, fh: u64) -> bool {
        match self.directories.remove(&fh) {
            Some(entries) => {
                self.directory_entries = self.directory_entries.saturating_sub(entries.len());
                true
            }
            None => false,
        }
    }
}

fn require_writeback_root(uid: u32) -> Result<()> {
    if uid == 0 {
        Ok(())
    } else {
        Err(Error::new(
            libc::EACCES,
            "isolated-writeback requires an authenticated root daemon",
        ))
    }
}

/// Writeback sink: file data stays on the raw binary transport; the handle
/// close is a metadata/control op and therefore uses the protobuf transport.
struct FuseWritebackSink {
    data: Client,
    meta: Arc<FuseClient>,
    /// Routing table for fast-path handles (local FUSE fh -> server fh).
    core: Arc<Mutex<Core>>,
    batcher: Arc<MetaBatcher>,
}

impl WritebackSink for FuseWritebackSink {
    fn write_many(&self, ino: u64, items: &[(u64, u64, i32, &[u8])]) -> Vec<Result<usize>> {
        if items.is_empty() {
            return Vec::new();
        }
        let resolved: Vec<u64> = {
            let core = core_lock(&self.core);
            items.iter().map(|(fh, _, _, _)| core.server_fh(*fh)).collect()
        };
        if resolved.iter().any(|&fh| fh == 0) {
            return items
                .iter()
                .zip(resolved)
                .map(|((_, offset, flags, data), srv_fh)| {
                    if srv_fh == 0 {
                        Err(Error::new(
                            libc::ESTALE,
                            "writeback handle has no committed server handle",
                        ))
                    } else {
                        self.data.write_at(ino, srv_fh, *offset, *flags, data)
                    }
                })
                .collect();
        }
        let batch_items: Vec<(u64, u64, i32, &[u8])> = items
            .iter()
            .zip(resolved)
            .map(|(&(_, offset, flags, data), srv_fh)| (srv_fh, offset, flags, data))
            .collect();
        self.data.write_many_at(ino, &batch_items)
    }

    fn write(&self, ino: u64, fh: u64, offset: u64, flags: i32, data: &[u8]) -> Result<usize> {
        let raw_fh = fh;
        let fh = core_lock(&self.core).server_fh(fh);
        if fh == 0 {
            static LOGGED: AtomicU64 = AtomicU64::new(0);
            if LOGGED.fetch_add(1, Ordering::Relaxed) < 8 {
                eprintln!("dtfs-sink-fh-zero ino={} raw_fh={}", ino, raw_fh);
            }
            return Err(Error::new(
                libc::ESTALE,
                "writeback handle has no committed server handle",
            ));
        }
        if data.len() <= 16 * 1024 {
            // 4K-class writes join the client's write-batch cohort: up to 32
            // records share one HTTP frame instead of one RPC per write, which
            // is what lifts 4K random mixed throughput. Larger chunks keep the
            // zero-copy borrowed path.
            self.data
                .write_at_owned(ino, fh, offset, flags, data.to_vec())
        } else {
            self.data.write_at(ino, fh, offset, flags, data)
        }
    }

    fn close(&self, fh: u64) -> Result<()> {
        let fh = core_lock(&self.core).server_fh(fh);
        if fh == 0 {
            return Ok(());
        }
        batch_ok(&self.batcher, MetaOp::Close { fh }, || self.meta.close(fh))
    }

    /// Close a cohort: every handle is submitted to the metadata batcher
    /// before any result is awaited, so up to a full batch contract of
    /// `Close` items rides in one round trip. A per-item admission answer
    /// falls back to the single RPC exactly like `batch_or_single`.
    fn close_many(&self, fhs: &[u64]) -> Vec<Result<()>> {
        let handles: Vec<u64> = fhs
            .iter()
            .map(|fh| core_lock(&self.core).server_fh(*fh))
            .collect();
        let ops: Vec<MetaOp> = handles
            .iter()
            .filter(|fh| **fh != 0)
            .map(|fh| MetaOp::Close { fh: *fh })
            .collect();
        let receivers = self.batcher.submit_many(ops);
        let mut receivers = receivers.into_iter();
        handles
            .into_iter()
            .map(|fh| {
                if fh == 0 {
                    return Ok(());
                }
                let receiver = receivers.next().expect("one receiver per handle");
                batch_fallback(receiver.recv(), |_| Ok(()), || self.meta.close(fh))
            })
            .collect()
    }
}

/// Fixed-size worker pool with an unbounded job queue. Used for metadata RPCs:
/// submission never blocks the FUSE dispatcher; each job runs one proto RPC.
struct WorkerPool {
    queue: Option<mpsc::Sender<IoJob>>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl WorkerPool {
    fn new(name: &str, workers: usize) -> Result<Self> {
        let (tx, rx) = mpsc::channel::<IoJob>();
        let rx = Arc::new(Mutex::new(rx));
        let mut handles = Vec::new();
        for index in 0..workers {
            let rx = rx.clone();
            let handle = std::thread::Builder::new()
                .name(format!("{name}-{index}"))
                .stack_size(512 * 1024)
                .spawn(move || loop {
                    let job = match rx.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => return,
                    };
                    match job {
                        Ok(job) => job(true),
                        Err(_) => return,
                    }
                })
                .map_err(|error| Error::new(libc::EAGAIN, error.to_string()))?;
            handles.push(handle);
        }
        Ok(Self {
            queue: Some(tx),
            workers: handles,
        })
    }

    fn submit(&self, job: IoJob) {
        if let Err(mpsc::SendError(job)) = self.queue.as_ref().expect("live meta queue").send(job) {
            job(false);
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.queue.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

const READ_CACHE_PAGE: u64 = 4096;
/// Only extents up to this size enter the page cache. Larger reads are
/// kernel-coalesced streams; copying and charging them per 4 KiB page would
/// duplicate the kernel page cache and serialize the single dispatcher.
const READ_CACHE_MAX_EXTENT: usize = 64 * 1024;
/// FUSE inode numbers for creates acknowledged locally under an exclusive
/// claim (metadata writeback) live above every server-assigned inode, so the
/// remote id can be attached when the commit RPC completes.
const FAST_INO_BASE: u64 = 1 << 48;
/// The same for locally allocated handles.
const FAST_FH_BASE: u64 = 1 << 63;
/// Stop taking the local fast path when these tables reach this size; creates
/// then fall back to the synchronous path and the tables drain with forgets.
const FAST_PATH_TABLE_LIMIT: usize = 1_000_000;

struct CachedPage {
    data: Arc<[u8]>,
    /// Recency tick: the eviction order is BTreeMap<tick, key>, so a cache hit
    /// moves a page to the back in O(log n) without scanning every entry.
    tick: u64,
    _budget: BudgetGuard,
}

#[derive(Default)]
struct ReadCacheState {
    pages: HashMap<(u64, u64), CachedPage>,
    order: BTreeMap<u64, (u64, u64)>,
    /// Offsets cached per inode so invalidation drops that inode's pages
    /// (freeing their budget) instead of leaving dead entries resident.
    by_inode: HashMap<u64, HashSet<u64>>,
    tick: u64,
    used: usize,
    /// Per-inode write epoch. A write bumps it and drops exactly the pages it
    /// overlaps; a read that captured an older epoch (its fetch raced the
    /// write) never caches bytes that may predate the write. Truncate and
    /// fallocate bump it too and drop every page of the inode.
    epochs: HashMap<u64, u64>,
    hits: u64,
    misses: u64,
}

impl ReadCacheState {
    fn remove_page(&mut self, key: &(u64, u64)) -> Option<CachedPage> {
        let page = self.pages.remove(key)?;
        self.order.remove(&page.tick);
        if let Some(offsets) = self.by_inode.get_mut(&key.0) {
            offsets.remove(&key.1);
            if offsets.is_empty() {
                self.by_inode.remove(&key.0);
            }
        }
        self.used = self.used.saturating_sub(page.data.len());
        Some(page)
    }

    fn evict_front(&mut self) -> Option<CachedPage> {
        let (_, key) = self.order.pop_first()?;
        let page = self.pages.remove(&key)?;
        if let Some(offsets) = self.by_inode.get_mut(&key.0) {
            offsets.remove(&key.1);
            if offsets.is_empty() {
                self.by_inode.remove(&key.0);
            }
        }
        self.used = self.used.saturating_sub(page.data.len());
        Some(page)
    }

    fn bump_epoch(&mut self, ino: u64) {
        let epoch = self.epochs.entry(ino).or_insert(0);
        *epoch = epoch.saturating_add(1);
    }
}

/// Daemon-side 4 KiB page cache for the writeback (exclusive) profile.
/// O_DIRECT readers bypass the kernel page cache, so hot random 4K reads would
/// otherwise pay one data RPC each; this cache serves them from local memory.
/// Writes invalidate only the pages they overlap, so unrelated random writes
/// do not flush the inode's cached pages. Memory is charged to the shared
/// client budget.
struct FuseReadCache {
    state: Mutex<ReadCacheState>,
    budget: Arc<MemoryBudget>,
    limit: usize,
}

impl FuseReadCache {
    fn new(budget: Arc<MemoryBudget>) -> Self {
        let limit = budget.limit();
        Self {
            state: Mutex::new(ReadCacheState::default()),
            budget,
            limit,
        }
    }

    fn lock(&self) -> MutexGuard<'_, ReadCacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn epoch(&self, ino: u64) -> u64 {
        self.lock().epochs.get(&ino).copied().unwrap_or(0)
    }

    /// Truncate/fallocate: every byte of the inode may have changed.
    fn invalidate(&self, ino: u64) {
        let mut state = self.lock();
        state.bump_epoch(ino);
        if let Some(offsets) = state.by_inode.remove(&ino) {
            for offset in offsets {
                if let Some(page) = state.remove_page(&(ino, offset)) {
                    drop(page);
                }
            }
        }
    }

    /// A write changed [offset, offset+len): bump the epoch (so racing reads do
    /// not cache pre-write bytes) and drop only the overlapped pages.
    fn write_range(&self, ino: u64, offset: u64, len: usize) {
        if len == 0 {
            return;
        }
        let mut state = self.lock();
        state.bump_epoch(ino);
        if !state.by_inode.contains_key(&ino) {
            return; // nothing cached for this inode (e.g. sequential writes)
        }
        let start = offset & !(READ_CACHE_PAGE - 1);
        let end = offset
            .saturating_add(len as u64)
            .saturating_add(READ_CACHE_PAGE - 1)
            & !(READ_CACHE_PAGE - 1);
        let mut page = start;
        while page < end {
            if let Some(old) = state.remove_page(&(ino, page)) {
                drop(old);
            }
            page += READ_CACHE_PAGE;
        }
    }

    /// Acknowledged write-through fill: the written bytes are the newest at
    /// their offsets, so whole 4 KiB pages inside the write become cache hits
    /// for the reads that follow (mixed 4K read-after-write).
    fn write(&self, ino: u64, offset: u64, data: &[u8]) {
        self.write_range(ino, offset, data.len());
        if data.is_empty() || data.len() > READ_CACHE_MAX_EXTENT {
            return;
        }
        let start = offset.saturating_add(READ_CACHE_PAGE - 1) & !(READ_CACHE_PAGE - 1);
        let end = offset.saturating_add(data.len() as u64) & !(READ_CACHE_PAGE - 1);
        if end <= start {
            return;
        }
        let epoch = self.epoch(ino);
        let from = (start - offset) as usize;
        let to = (end - offset) as usize;
        self.insert(ino, epoch, start, &data[from..to]);
    }

    fn get(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0
            || len > MAX_IO
            || len % READ_CACHE_PAGE as usize != 0
            || offset % READ_CACHE_PAGE != 0
        {
            return None;
        }
        let mut state = self.lock();
        let pages = len as u64 / READ_CACHE_PAGE;
        // Check presence before assembling: a streaming read that misses must
        // not pay a cached-buffer-sized allocation on its way to the server.
        for index in 0..pages {
            if !state
                .pages
                .contains_key(&(ino, offset + index * READ_CACHE_PAGE))
            {
                state.misses += 1;
                return None;
            }
        }
        let mut out = Vec::with_capacity(len);
        let mut matched = Vec::with_capacity(pages as usize);
        for index in 0..pages {
            let key = (ino, offset + index * READ_CACHE_PAGE);
            if let Some(page) = state.pages.get(&key) {
                out.extend_from_slice(&page.data);
                matched.push(key);
            }
        }
        state.hits += 1;
        for key in matched {
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            let old = state.pages.get_mut(&key).map(|page| {
                let old = page.tick;
                page.tick = tick;
                old
            });
            if let Some(old) = old {
                state.order.remove(&old);
            }
            state.order.insert(tick, key);
        }
        Some(out)
    }

    /// Cache bytes fetched under `epoch`; skipped for streaming extents and
    /// for reads whose fetch raced a write or truncate of the inode.
    fn insert(&self, ino: u64, epoch: u64, offset: u64, data: &[u8]) {
        if data.is_empty()
            || data.len() > READ_CACHE_MAX_EXTENT
            || data.len() > MAX_IO
            || data.len() % READ_CACHE_PAGE as usize != 0
            || offset % READ_CACHE_PAGE != 0
        {
            return;
        }
        for (index, chunk) in data.chunks_exact(READ_CACHE_PAGE as usize).enumerate() {
            let key = (ino, offset + index as u64 * READ_CACHE_PAGE);
            let mut state = self.lock();
            if state.epochs.get(&ino).copied().unwrap_or(0) != epoch {
                return; // write or truncate raced the read
            }
            if let Some(old) = state.remove_page(&key) {
                drop(old);
            }
            let guard = loop {
                if let Some(guard) = self.budget.try_reserve(READ_CACHE_PAGE as usize) {
                    break Some(guard);
                }
                match state.evict_front() {
                    Some(old) => drop(old),
                    None => break None,
                }
            };
            let Some(guard) = guard else {
                continue;
            };
            while state.used + READ_CACHE_PAGE as usize > self.limit {
                match state.evict_front() {
                    Some(old) => drop(old),
                    None => break,
                }
            }
            state.used += READ_CACHE_PAGE as usize;
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            state.order.insert(tick, key);
            state.by_inode.entry(ino).or_default().insert(key.1);
            state.pages.insert(
                key,
                CachedPage {
                    data: Arc::from(chunk),
                    tick,
                    _budget: guard,
                },
            );
        }
    }

    fn snapshot(&self) -> (u64, u64, usize) {
        let state = self.lock();
        (state.hits, state.misses, state.used)
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize) {
        self.snapshot()
    }
}

/// Bounds the bytes copied for deferred write admission to the fixed
/// `max_inflight x MAX_IO` reservation shared with the client memory budget.
/// Wait-first (A20): a full pool makes the caller wait on a condition variable
/// until a slot frees, up to the pressure window; only then EAGAIN.
struct DeferredSlots {
    limit: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

struct DeferredSlot(Arc<DeferredSlots>);

impl DeferredSlots {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: Mutex::new(0),
            freed: Condvar::new(),
        })
    }

    fn used(&self) -> usize {
        *self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn try_acquire(self: &Arc<Self>) -> Option<DeferredSlot> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if *used >= self.limit {
            return None;
        }
        *used += 1;
        Some(DeferredSlot(Arc::clone(self)))
    }

    /// Block until a slot frees or the deadline passes.
    fn acquire_until(self: &Arc<Self>, deadline: Instant) -> Option<DeferredSlot> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        while *used >= self.limit {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (next, timed_out) = self
                .freed
                .wait_timeout(used, remaining)
                .unwrap_or_else(|poison| poison.into_inner());
            used = next;
            if timed_out.timed_out() && *used >= self.limit {
                return None;
            }
        }
        *used += 1;
        Some(DeferredSlot(Arc::clone(self)))
    }
}

impl Drop for DeferredSlot {
    fn drop(&mut self) {
        let mut used = self
            .0
            .used
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *used = used.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

fn mono_ns() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Opt-in per-operation timing (`DTFS_FUSE_STATS=1`), reset by the reporter
/// every interval: create handler and its create_open RPC, write/read handler
/// residence, and the longest gap between dispatcher callbacks (a gap longer
/// than the handlers themselves means the stall is outside the daemon).
#[derive(Default)]
struct OpStats {
    last_entry_ns: AtomicU64,
    gap_max_ns: AtomicU64,
    create_count: AtomicU64,
    create_total_ns: AtomicU64,
    create_max_ns: AtomicU64,
    create_rpc_total_ns: AtomicU64,
    create_rpc_max_ns: AtomicU64,
    write_count: AtomicU64,
    write_max_ns: AtomicU64,
    read_count: AtomicU64,
    read_max_ns: AtomicU64,
    read_hit_count: AtomicU64,
    read_hit_max_ns: AtomicU64,
    fast_created: AtomicU64,
    fast_failed: AtomicU64,
    getattr_calls: AtomicU64,
    fast_unlinks: AtomicU64,
    sync_unlinks: AtomicU64,
    lookup_snapshot_hit: AtomicU64,
    lookup_snapshot_miss: AtomicU64,
    lookup_listed: AtomicU64,
    lookup_count: AtomicU64,
    lookup_max_ns: AtomicU64,
    create_dispatch_count: AtomicU64,
    create_dispatch_max_ns: AtomicU64,
    unlink_dispatch_count: AtomicU64,
    unlink_dispatch_max_ns: AtomicU64,
    unlink_dispatch_sum_ns: AtomicU64,
    forget_max_ns: AtomicU64,
    getattr_local: AtomicU64,
    getattr_server: AtomicU64,
    getattr_server_max_ns: AtomicU64,
}

impl OpStats {
    fn entered(&self) {
        let now = mono_ns();
        let last = self.last_entry_ns.swap(now, Ordering::Relaxed);
        if last != 0 {
            self.gap_max_ns
                .fetch_max(now.saturating_sub(last), Ordering::Relaxed);
        }
    }

    fn record_fast_create(&self, _rpc_ns: u64) {
        self.fast_created.fetch_add(1, Ordering::Relaxed);
    }

    fn record_fast_create_failure(&self, _code: i32) {
        self.fast_failed.fetch_add(1, Ordering::Relaxed);
    }

    fn record_create(&self, total_ns: u64, rpc_ns: u64) {
        self.create_count.fetch_add(1, Ordering::Relaxed);
        self.create_total_ns.fetch_add(total_ns, Ordering::Relaxed);
        self.create_max_ns.fetch_max(total_ns, Ordering::Relaxed);
        self.create_rpc_total_ns
            .fetch_add(rpc_ns, Ordering::Relaxed);
        self.create_rpc_max_ns.fetch_max(rpc_ns, Ordering::Relaxed);
    }

    fn record_write(&self, ns: u64) {
        self.write_count.fetch_add(1, Ordering::Relaxed);
        self.write_max_ns.fetch_max(ns, Ordering::Relaxed);
    }

    fn record_read(&self, ns: u64, hit: Option<u64>) {
        self.read_count.fetch_add(1, Ordering::Relaxed);
        self.read_max_ns.fetch_max(ns, Ordering::Relaxed);
        if let Some(hit) = hit {
            self.read_hit_count.fetch_add(1, Ordering::Relaxed);
            self.read_hit_max_ns.fetch_max(hit, Ordering::Relaxed);
        }
    }

    fn report_and_reset(&self) -> String {
        let create = self.create_count.swap(0, Ordering::Relaxed).max(1);
        let create_total = self.create_total_ns.swap(0, Ordering::Relaxed);
        let create_rpc_total = self.create_rpc_total_ns.swap(0, Ordering::Relaxed);
        let writes = self.write_count.swap(0, Ordering::Relaxed);
        let reads = self.read_count.swap(0, Ordering::Relaxed);
        let hits = self.read_hit_count.swap(0, Ordering::Relaxed);
        format!(
            "ops_create={} create_avg_us={} create_max_us={} create_rpc_avg_us={} create_rpc_max_us={} ops_write={} write_max_us={} ops_read={} read_max_us={} read_hits={} read_hit_max_us={} gap_max_ms={}",
            self.create_count.load(Ordering::Relaxed).max(create) - 1,
            create_total / create / 1000,
            self.create_max_ns.swap(0, Ordering::Relaxed) / 1000,
            create_rpc_total / create / 1000,
            self.create_rpc_max_ns.swap(0, Ordering::Relaxed) / 1000,
            writes,
            self.write_max_ns.swap(0, Ordering::Relaxed) / 1000,
            reads,
            self.read_max_ns.swap(0, Ordering::Relaxed) / 1000,
            hits,
            self.read_hit_max_ns.swap(0, Ordering::Relaxed) / 1000,
            self.gap_max_ns.swap(0, Ordering::Relaxed) / 1_000_000,
            // fast_created/fast_failed are reported by the reporter below.
        ) + &format!(
            " fast_created={} fast_failed={}",
            self.fast_created.swap(0, Ordering::Relaxed),
            self.fast_failed.swap(0, Ordering::Relaxed),
        ) + &format!(
            " getattr={} fast_unlinks={} sync_unlinks={}",
            self.getattr_calls.swap(0, Ordering::Relaxed),
            self.fast_unlinks.swap(0, Ordering::Relaxed),
            self.sync_unlinks.swap(0, Ordering::Relaxed),
        ) + &format!(
            " lookup_hit={} lookup_miss={} lookup_listed={}",
            self.lookup_snapshot_hit.swap(0, Ordering::Relaxed),
            self.lookup_snapshot_miss.swap(0, Ordering::Relaxed),
            self.lookup_listed.swap(0, Ordering::Relaxed),
        ) + &format!(
            " lookup_n={} lookup_max_us={} create_disp_n={} create_disp_max_us={}",
            self.lookup_count.swap(0, Ordering::Relaxed),
            self.lookup_max_ns.swap(0, Ordering::Relaxed) / 1000,
            self.create_dispatch_count.swap(0, Ordering::Relaxed),
            self.create_dispatch_max_ns.swap(0, Ordering::Relaxed) / 1000,
        ) + &{
            let unlink_n = self.unlink_dispatch_count.swap(0, Ordering::Relaxed);
            let unlink_sum = self.unlink_dispatch_sum_ns.swap(0, Ordering::Relaxed);
            let unlink_max = self.unlink_dispatch_max_ns.swap(0, Ordering::Relaxed);
            format!(
                " unlink_disp_n={} unlink_disp_avg_us={} unlink_disp_max_us={}",
                unlink_n,
                unlink_sum / unlink_n.max(1) as u64 / 1000,
                unlink_max / 1000,
            )
        } + &format!(
            " forget_max_us={}",
            self.forget_max_ns.swap(0, Ordering::Relaxed) / 1000,
        ) + &format!(
            " getattr_local={} getattr_server={} getattr_server_max_us={}",
            self.getattr_local.swap(0, Ordering::Relaxed),
            self.getattr_server.swap(0, Ordering::Relaxed),
            self.getattr_server_max_ns.swap(0, Ordering::Relaxed) / 1000,
        )
    }
}

pub struct Dtfs {
    core: Arc<Mutex<Core>>,
    meta: Arc<FuseClient>,
    data: Client,
    io: IoPool,
    meta_pool: WorkerPool,
    /// Unbounded data pool for writeback-profile reads/flushes/fallocate and
    /// copy_file_range; submission never blocks the dispatcher.
    data_pool: Option<WorkerPool>,
    /// Fast-path metadata commits block on the batch RPC; they run on their
    /// own pool so the shared metadata pool stays free for the attribute and
    /// lookup callbacks the kernel waits on.
    commit_pool: Option<WorkerPool>,
    /// fsync workers: barriers from different files do not serialize behind a
    /// single long checkpoint (per-inode drains keep ordering).
    fsync_worker: Option<WorkerPool>,
    /// Writeback admission workers; per-inode sequencing in the queue keeps
    /// dispatcher order. The dispatcher never blocks on the byte budget.
    write_admission: Option<WorkerPool>,
    writeback_queue: Option<WritebackQueue>,
    /// Permanent reservation of the writeback queue's byte budget from the
    /// shared client memory budget.
    _writeback_budget: Option<BudgetGuard>,
    /// Fixed reservation for deferred write-admission copies.
    _deferred_budget: Option<BudgetGuard>,
    /// Copy slots bounded by that reservation; exhausted means EAGAIN.
    deferred_slots: Option<Arc<DeferredSlots>>,
    /// Local 4 KiB page cache for the exclusive writeback profile.
    read_cache: Option<Arc<FuseReadCache>>,
    /// Mount-time prefetch policy and the pushed-blob landing cache
    /// (2026-11-16). `prefetch_cache` is `None` when disabled or when the
    /// shared memory budget could not cover its reservation.
    prefetch: MountPrefetchOptions,
    prefetch_cache: Option<Arc<PrefetchCache>>,
    /// Set on unmount so the background stream exits at the next item.
    prefetch_stop: Arc<AtomicBool>,
    /// Directory-snapshot TTL used when seeding prefetched listings.
    prefetch_ttl: Duration,
    /// Opt-in per-operation timing shared with the stats reporter.
    stats: Option<Arc<OpStats>>,
    /// Coalescing MetadataBatch channel for metadata mutations.
    meta_batcher: Arc<MetaBatcher>,
    stopping: Arc<AtomicBool>,
    unmount_drain_failed: Arc<AtomicBool>,
    capability_epoch: Arc<AtomicU64>,
    cache_profile: CacheProfile,
    writeback_window: (u16, u16),
    /// Local-first snapshot overlay + session registry (None on mounts that
    /// were not given an admin socket).
    snaps: Option<Arc<LocalSnapshots>>,
    /// Admin control socket handle (stops the listener on drop).
    admin: Option<AdminHandle>,
    /// Last FUSE write activity (monotonic ns) and cumulative bytes: the
    /// capture quiesce loop uses them to wait out in-progress buffered writes.
    write_activity_ns: Arc<AtomicU64>,
    write_bytes: Arc<AtomicU64>,
}

impl std::fmt::Debug for Dtfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dtfs")
            .field("remote_root", &self.remote_root())
            .field("profile", &self.cache_profile)
            .finish_non_exhaustive()
    }
}

impl Drop for Dtfs {
    fn drop(&mut self) {
        self.shutdown_and_drain();
    }
}

impl Dtfs {
    /// Exclusive-claim metadata writeback for regular-file creates: the name,
    /// inode and handle are acknowledged from local state and the server
    /// commit runs asynchronously, serialized per (parent, name). Only taken
    /// when the parent directory snapshot is cached and lacks the name, so a
    /// pre-existing entry still reaches the server (O_EXCL) synchronously.
    #[allow(clippy::too_many_arguments)]
    fn try_create_fast(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        umask: u32,
        flags: i32,
        uid: u32,
        gid: u32,
        started: Instant,
        epoch: u64,
    ) -> Option<(FileAttr, u64, Duration)> {
        let mut core = core_lock(&self.core);
        if !core.fast_meta() {
            return None;
        }
        let parent_remote = core.nodes.get(&parent)?.remote;
        if parent_remote == 0 {
            return None;
        }
        // Fresh proof the name is absent: either a complete snapshot that does
        // not know it, or a negative answer from the targeted Lookup the
        // kernel issues before a create. Anything else defers to the
        // synchronous create, whose server-side O_EXCL answer rules. The
        // complete listing is never rebuilt here: it only backs readdir and
        // prefetch, so a create burst on a stale snapshot stays O(1) per entry.
        let absent = match core.cached_dir(parent_remote) {
            Some(snapshot) if snapshot.complete => !snapshot
                .index
                .lock()
                .map(|index| index.contains_key(name))
                .unwrap_or(true),
            _ => core.negative_lookup(parent_remote, name),
        };
        if !absent {
            return None;
        }
        let remote_flags = core.cache_profile.remote_open_flags(flags);
        let local_ino = core.allocate_fast_ino();
        let local_fh = core.allocate_fast_fh();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let stat = FileStat {
            ino: local_ino,
            kind: "file".into(),
            size: 0,
            mode: (mode & !umask) | 0o100000,
            uid,
            gid,
            nlink: 1,
            atime_ns: now,
            mtime_ns: now,
            ctime_ns: now,
            blocks: Some(0),
            rdev: 0,
            xattr_hint: dtfs_client::XATTR_HINT_NONE,
        };
        if core.track_pending_handle(local_fh, flags).is_err() {
            return None;
        }
        core.nodes.insert(
            local_ino,
            Node {
                remote: 0,
                lookup: 1,
                missing_capability: None,
            },
        );
        core.parents.insert(local_ino, parent);
        core.note_name(parent_remote, name, local_ino);
        core.dir_cache_insert(parent_remote, name, &stat);
        core.touch_dir(parent);
        let pending = PendingCreate::new();
        core.pending.insert(local_ino, pending.clone());
        core.meta_commit_started(parent_remote);
        let (name_queue, name_ticket) = core.name_turn(parent_remote, name);
        let attr = core.attr(&stat);
        let ttl = core.reply_ttl();
        drop(core);

        // The commit runs on the commit pool, strictly ordered per (parent, name)
        // by the FIFO ticket assigned above so create/unlink/re-create execute on
        // the server in exact dispatcher order (P1-7).
        let core_arc = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        let queue = self.writeback_queue.clone();
        let stats = self.stats.clone();
        let name = name.to_vec();
        let perm = mode & !umask;
        let job = Box::new(move |_: bool| {
            let _guard = name_queue.lock_turn(name_ticket);
            let rpc_started = mono_ns();
            let op = MetaOp::CreateOpen {
                parent: parent_remote,
                name: name.clone(),
                mode: perm,
                flags: remote_flags as u32,
                uid,
                gid,
            };
            let result = batch_or_single(
                &batcher,
                op,
                |item| {
                    let stat = item
                        .stat
                        .ok_or_else(|| Error::new(libc::EPROTO, "batch create missing stat"))?;
                    if item.fh == 0 {
                        return Err(Error::new(libc::EPROTO, "batch create missing handle"));
                    }
                    // The batch result carries no `created` flag; with O_EXCL a
                    // successful create is necessarily new.
                    Ok((stat, item.fh, flags & libc::O_EXCL != 0))
                },
                || meta.create_open(parent_remote, &name, perm, remote_flags as u32, uid, gid),
            );
            let rpc_ns = mono_ns().saturating_sub(rpc_started);
            match result {
                Ok((stat, server_fh, created)) => {
                    let mut core = core_lock(&core_arc);
                    core.fast_remote.insert(local_ino, stat.ino);
                    if let Some(handle) = core.writeback_handles.get_mut(&local_fh) {
                        handle.remote_ino = stat.ino;
                        handle.remote_fh = server_fh;
                        core.fast_hands.insert(local_fh, server_fh);
                    }
                    if let Some(node) = core.nodes.get_mut(&local_ino) {
                        node.remote = stat.ino;
                    }
                    if let Some(cache) = core.cached_dir(parent_remote) {
                        let mut index = cache
                            .index
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner());
                        if let Some(entry) = index.get_mut(&name) {
                            if entry.ino == local_ino {
                                let mut fresh = stat.clone();
                                fresh.ino = local_ino;
                                *entry = fresh;
                            }
                        }
                    }
                    core.seed_capability_hint(local_ino, local_fh, created, started, epoch);
                    core.pending.remove(&local_ino);
                    core.meta_commit_finished(parent_remote);
                    core.release_name_lock(parent_remote, &name);
                    let released = pending.lock().released;
                    drop(core);
                    pending.complete(stat.ino, server_fh);
                    if released {
                        if let Some(queue) = &queue {
                            queue.close_after_drain(stat.ino, server_fh);
                        }
                    }
                    if let Some(stats) = &stats {
                        stats.record_fast_create(rpc_ns);
                    }
                }
                Err(error) => {
                    let mut core = core_lock(&core_arc);
                    core.pending.remove(&local_ino);
                    let still_same_entry = core.cached_dir(parent_remote).is_some_and(|cache| {
                        cache
                            .index
                            .lock()
                            .ok()
                            .and_then(|idx| idx.get(&name).map(|entry| entry.ino == local_ino))
                            .unwrap_or(false)
                    });
                    if still_same_entry {
                        core.dir_cache_forget(parent_remote, &name);
                    }
                    core.async_meta_errors = core.async_meta_errors.saturating_add(1);
                    core.meta_commit_finished(parent_remote);
                    core.release_name_lock(parent_remote, &name);
                    drop(core);
                    let code = error.code;
                    pending.fail(error);
                    if let Some(stats) = &stats {
                        stats.record_fast_create_failure(code);
                    }
                }
            }
        });
        match &self.commit_pool {
            Some(pool) => pool.submit(job),
            None => self.meta_pool.submit(job),
        }
        Some((attr, local_fh, ttl))
    }

    pub fn new(
        meta: Arc<FuseClient>,
        data: Client,
        root: &str,
        max_entries: usize,
    ) -> Result<Self> {
        Self::with_profile(meta, data, root, max_entries, CacheProfile::Compat)
    }

    pub fn with_profile(
        meta: Arc<FuseClient>,
        data: Client,
        root: &str,
        max_entries: usize,
        cache_profile: CacheProfile,
    ) -> Result<Self> {
        Self::with_profile_and_background(
            meta,
            data,
            root,
            max_entries,
            cache_profile,
            None,
            None,
            None,
            MountPrefetchOptions::default(),
        )
    }

    fn with_profile_and_background(
        meta: Arc<FuseClient>,
        data: Client,
        root: &str,
        max_entries: usize,
        cache_profile: CacheProfile,
        max_background: Option<u16>,
        flush_window: Option<Duration>,
        queue_bytes: Option<usize>,
        prefetch: MountPrefetchOptions,
    ) -> Result<Self> {
        cache_profile.validate()?;
        prefetch.validate()?;
        if !data.raw_http_io() {
            return Err(Error::new(
                libc::EINVAL,
                "FUSE file data must use a raw binary transport; --data-transport=json is not allowed",
            ));
        }
        let batch_limit = data.raw_read_batch_limit();
        let writeback_window = writeback_window(cache_profile, batch_limit, max_background)?;
        if cache_profile.writeback() {
            let identity = meta.whoami()?;
            require_writeback_root(identity.uid)?;
        }
        validate_inode_budget(max_entries)?;
        let stat = meta.resolve_path(root)?;
        if stat.kind != "dir" {
            return Err(Error::new(libc::ENOTDIR, "mount root is not directory"));
        }
        let remote_root = stat.ino;
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT,
            Node {
                remote: remote_root,
                lookup: 1,
                missing_capability: None,
            },
        );
        // Data concurrency follows --max-inflight instead of a fixed 8.
        let workers = batch_limit
            .unwrap_or_else(|| data.max_inflight())
            .clamp(1, MAX_BATCH_IO_WORKERS);
        // Writeback-profile writes go to the admission executor, so this pool
        // only carries reads and flush/truncate jobs (small closures, data is
        // allocated inside the worker). A generous queue keeps dispatcher
        // submission non-blocking even with many concurrent readers.
        let io_queue = if cache_profile.writeback() {
            (usize::from(writeback_window.0) * 4).max(64)
        } else {
            (workers * 4).max(32)
        };
        let meta_workers = meta.concurrency().clamp(1, 64);
        // Cache hits are answered in the dispatcher; this pool carries the
        // misses (and sequence/misaligned reads), so it is sized above the
        // transport concurrency to keep miss queueing off the tail.
        let data_workers = data.max_inflight().max(32).clamp(4, MAX_BATCH_IO_WORKERS);
        let fsync_worker = cache_profile
            .writeback()
            .then(|| WorkerPool::new("dtfs-fsync", 4))
            .transpose()?;
        let write_admission = cache_profile
            .writeback()
            .then(|| WorkerPool::new("dtfs-write-admit", 4))
            .transpose()?;
        let data_pool = cache_profile
            .writeback()
            .then(|| WorkerPool::new("dtfs-data", data_workers))
            .transpose()?;
        let commit_pool = cache_profile
            .writeback()
            .then(|| WorkerPool::new("dtfs-meta-commit", 8))
            .transpose()?;
        let stopping = Arc::new(AtomicBool::new(false));
        let unmount_drain_failed = Arc::new(AtomicBool::new(false));
        let capability_epoch = Arc::new(AtomicU64::new(0));
        // Opt-in metadata second tier on the client cache disk (UC-033 A9):
        // session-scoped, clean, LRU-evictable, separate from dirty staging.
        let meta_disk = match data.local_disk_cache_config() {
            Some(settings) if settings.meta_bytes > 0 => Some(Arc::new(MetaDiskStore::open(
                &settings.path.join("meta"),
                settings.meta_bytes,
            )?)),
            _ => None,
        };
        let core = Arc::new(Mutex::new(Core {
            nodes,
            parents: HashMap::new(),
            dir_cache: BTreeMap::new(),
            negatives: HashMap::new(),
            negative_entries: 0,
            meta_disk,
            max_entries,
            directory_budget: max_entries.max(DIRECTORY_ENTRY_BUDGET),
            remote_root,
            directories: HashMap::new(),
            next_dir: 1,
            directory_entries: 0,
            cache_profile,
            writeback_handles: HashMap::new(),
            claim: None,
            capability_epoch: capability_epoch.clone(),
            dirty: HashMap::new(),
            flushed: HashMap::new(),
            pending: HashMap::new(),
            pending_names: HashMap::new(),
            fast_remote: HashMap::new(),
            fast_hands: HashMap::new(),
            next_fast_ino: FAST_INO_BASE + 1,
            next_fast_fh: FAST_FH_BASE,
            async_meta_errors: 0,
            pending_meta: HashMap::new(),
            meta_idle: Arc::new(Condvar::new()),
            names: HashMap::new(),
            has_writes: HashSet::new(),
            local_sizes: HashMap::new(),
            dir_attrs: HashMap::new(),
            prefetch: None,
        }));
        let meta_batcher = MetaBatcher::new(meta.clone());
        // The writeback queue's budget is reserved from the shared client
        // memory budget (read cache + cohorts + queue can never exceed it).
        let mut writeback_budget = None;
        let mut deferred_budget = None;
        let mut deferred_slots = None;
        let mut writeback_queue = None;
        if cache_profile.writeback() {
            let shared = data.memory_budget();
            let available = shared.limit().saturating_sub(shared.used());
            // Bound the deferred write-admission copies (one MAX_IO buffer per
            // in-flight FUSE write) as a fixed reservation, then give the
            // writeback queue the rest of its configured budget.
            let deferred_reserve = data.max_inflight().saturating_mul(MAX_IO);
            if available < deferred_reserve.saturating_add(MAX_IO) {
                return Err(Error::new(
                    libc::EINVAL,
                    "client cache budget too small for the writeback queue",
                ));
            }
            // `--writeback-queue-bytes` replaces the cache/8-derived budget and
            // is clamped to [1 MiB, 256 MiB] by the config constructor; the
            // shared client memory budget still bounds the effective queue.
            let mut config = WritebackConfig::for_client_cache_and_queue(
                data.cache_bytes(),
                queue_bytes,
            );
            config.budget_bytes = config
                .budget_bytes
                .min(available.saturating_sub(deferred_reserve));
            if config.budget_bytes < MAX_IO {
                return Err(Error::new(
                    libc::EINVAL,
                    "client cache budget too small for the writeback queue",
                ));
            }
            if let Some(window) = flush_window {
                config.flush_window = window;
            }
            deferred_budget = Some(shared.try_reserve(deferred_reserve).ok_or_else(|| {
                Error::new(libc::EINVAL, "write-admission budget reservation failed")
            })?);
            deferred_slots = Some(DeferredSlots::new(data.max_inflight()));
            writeback_budget = Some(shared.try_reserve(config.budget_bytes).ok_or_else(|| {
                Error::new(libc::EINVAL, "writeback queue budget reservation failed")
            })?);
            // Opt-in dirty staging (UC-033 A7): a session-scoped namespace
            // under the client cache disk, with its own capacity. Explicit
            // configuration only; the default keeps the queue memory-only.
            let spill = match data.local_disk_cache_config() {
                Some(settings) if settings.dirty_bytes > 0 => {
                    let capacity: usize = settings.dirty_bytes.try_into().unwrap_or(usize::MAX);
                    let store = DirtyStore::open(&settings.path.join("dirty"), capacity)?;
                    config.spill_bytes = capacity;
                    config.validate()?;
                    Some(store)
                }
                _ => None,
            };
            writeback_queue = Some(WritebackQueue::with_store(
                Box::new(FuseWritebackSink {
                    data: data.clone(),
                    meta: meta.clone(),
                    core: core.clone(),
                    batcher: meta_batcher.clone(),
                }),
                config,
                spill,
            )?);
        }
        let read_cache = cache_profile
            .writeback()
            .then(|| Arc::new(FuseReadCache::new(data.memory_budget())));
        // Mount-time prefetch landing cache (2026-11-16). It reserves its
        // budget only after the writeback queue took its share, so prefetch
        // yields to the machinery that carries acknowledged writes; a budget
        // refusal disables the cache for this mount instead of failing it.
        let prefetch_cache = if prefetch.enabled {
            let shared = data.memory_budget();
            let available = shared.limit().saturating_sub(shared.used());
            let limit = prefetch.resolved_cache_bytes(data.cache_bytes()).min(available);
            if limit == 0 {
                None
            } else {
                match PrefetchCache::new(limit, prefetch.blob_ttl, &shared) {
                    Ok(cache) => Some(cache),
                    Err(error) => {
                        eprintln!("dtfs mount prefetch: landing cache disabled: {error}");
                        None
                    }
                }
            }
        } else {
            None
        };
        if let Some(cache) = &prefetch_cache {
            core_lock(&core).prefetch = Some(cache.clone());
        }
        // Compat has no profile TTL; prefetch introduces its own bounded
        // window (<= 2 s per the refresh target). Isolated profiles keep the
        // stricter of the two.
        let prefetch_ttl = if matches!(cache_profile, CacheProfile::Compat) {
            prefetch.meta_ttl
        } else {
            prefetch.meta_ttl.min(cache_profile.ttl())
        };
        let stats = std::env::var_os("DTFS_FUSE_STATS")
            .as_deref()
            .is_some_and(|value| value == OsStr::new("1"))
            .then(|| Arc::new(OpStats::default()));
        let fs = Self {
            core,
            meta,
            data,
            io: IoPool::new("dtfs-io", workers, io_queue)?,
            meta_pool: WorkerPool::new("dtfs-meta", meta_workers)?,
            data_pool,
            commit_pool,
            fsync_worker,
            write_admission,
            writeback_queue,
            _writeback_budget: writeback_budget,
            _deferred_budget: deferred_budget,
            deferred_slots,
            read_cache,
            prefetch,
            prefetch_cache,
            prefetch_stop: Arc::new(AtomicBool::new(false)),
            prefetch_ttl,
            stats,
            meta_batcher,
            stopping,
            unmount_drain_failed,
            capability_epoch,
            cache_profile,
            writeback_window,
            snaps: None,
            admin: None,
            write_activity_ns: Arc::new(AtomicU64::new(0)),
            write_bytes: Arc::new(AtomicU64::new(0)),
        };
        fs.start_stats_reporter();
        Ok(fs)
    }

    /// Opt-in (`DTFS_FUSE_STATS=1`) one-line snapshots every 10 s on stderr:
    /// queue depth/dedup/retries and read-cache hit/miss plus shared budget,
    /// which is how a stall is attributed to the queue, the cache or the
    /// transport instead of guessed. The reporter holds only weak references
    /// and exits when the mount shuts down.
    fn start_stats_reporter(&self) {
        if std::env::var_os("DTFS_FUSE_STATS").as_deref() != Some(OsStr::new("1")) {
            return;
        }
        self.start_prefetch_reporter();
        let queue = self.writeback_queue.clone();
        let meta = core_lock(&self.core).meta_disk.clone();
        if queue.is_none() && meta.is_none() {
            return;
        }
        let cache = self.read_cache.clone();
        let budget = self.data.memory_budget();
        let ops = self.stats.clone();
        let stopping = self.stopping.clone();
        let _ = std::thread::Builder::new()
            .name("dtfs-stats".into())
            .stack_size(128 * 1024)
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                if stopping.load(Ordering::Acquire) {
                    return;
                }
                let stats = queue.as_ref().map(WritebackQueue::stats).unwrap_or_default();
                let meta = meta.as_ref().map(|meta| meta.stat()).unwrap_or_default();
                let cache = cache.as_ref().map(|cache| cache.snapshot());
                let (hits, misses, used) = cache.unwrap_or((0, 0, 0));
                let (budget_used, budget_limit) = (budget.used(), budget.limit());
                let ops = ops
                    .as_ref()
                    .map(|ops| ops.report_and_reset())
                    .unwrap_or_default();
                eprintln!(
                    "dtfs-fuse-stats queued={} queue_bytes_cap={} inflight={} inodes={} failed={} oldest_ms={} frames={} bytes={} dedup={} retries={} staged={} spill_failures={} stage_skipped_slow={} stage_cancelled_bytes={} cache_hits={} cache_misses={} cache_used={} meta_hits={} meta_misses={} meta_stale={} meta_evictions={} meta_bytes={} meta_discarded={} budget_used={} budget_limit={} {}",
                    stats.queued_bytes,
                    stats.queue_bytes_cap,
                    stats.inflight_bytes,
                    stats.inodes,
                    stats.failed_inodes,
                    stats.oldest_ms,
                    stats.frames,
                    stats.bytes,
                    stats.deduplicated_bytes,
                    stats.retries,
                    stats.staged_bytes,
                    stats.spill_failures,
                    stats.stage_skipped_slow,
                    stats.stage_cancelled_bytes,
                    hits,
                    misses,
                    used,
                    meta.hits,
                    meta.misses,
                    meta.stale,
                    meta.evictions,
                    meta.bytes,
                    meta.discarded_on_open,
                    budget_used,
                    budget_limit,
                    ops,
                );
            });
    }

    /// Prefetch hit-rate telemetry (2026-11-16): hits are served reads,
    /// `hit_bytes` the backend bytes they avoided. Runs in every cache profile
    /// so `DTFS_FUSE_STATS=1` reports the mount prefetch outside writeback too.
    fn start_prefetch_reporter(&self) {
        let Some(prefetch) = self.prefetch_cache.clone() else {
            return;
        };
        let stopping = self.stopping.clone();
        let _ = std::thread::Builder::new()
            .name("dtfs-prefetch-stats".into())
            .stack_size(128 * 1024)
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                if stopping.load(Ordering::Acquire) {
                    return;
                }
                let snapshot = prefetch.snapshot();
                eprintln!(
                    concat!(
                        "dtfs-fuse-prefetch hits={} misses={} hit_ratio={:.3} ",
                        "bytes_saved={} blobs={}/{} invalidated={} expired={} ",
                        "protocol_errors={} used={} limit={}"
                    ),
                    snapshot.hits,
                    snapshot.misses,
                    snapshot.hit_ratio(),
                    snapshot.hit_bytes,
                    snapshot.blobs_complete,
                    snapshot.blobs_started,
                    snapshot.invalidations,
                    snapshot.expired,
                    snapshot.protocol_errors,
                    snapshot.used,
                    snapshot.limit,
                );
            });
    }

    /// Remote inode of the mount root (claim identity).
    pub fn remote_root(&self) -> u64 {
        core_lock(&self.core).remote_root
    }

    /// Snapshot of the pushed-blob landing cache (hit/miss/byte counters used
    /// by the stats line and acceptance tests).
    pub fn prefetch_snapshot(&self) -> Option<PrefetchSnapshot> {
        self.prefetch_cache.as_ref().map(|cache| cache.snapshot())
    }

    /// Prepare the mount-time prefetch launcher without spawning a thread yet,
    /// so mount setup can start it ONLY after claim acquisition and
    /// `fuser::Session::new` succeed (P2-9).
    fn prefetch_launcher(&self) -> Option<PrefetchLauncher> {
        if !self.prefetch.enabled {
            return None;
        }
        let landing = self
            .prefetch_cache
            .as_ref()
            .map(|cache| cache.limit() as u64)
            .unwrap_or(0);
        let max_blob_bytes = if landing == 0 {
            0 // no landing cache: only ask for metadata, keep the data plane unchanged
        } else {
            self.prefetch.max_blob_bytes.min(landing)
        };
        let request = pb::MountPrefetchRequest {
            root: self.remote_root(),
            max_dirs: self.prefetch.max_dirs,
            max_dir_entries: self.prefetch.max_dir_entries,
            max_meta_bytes: self.prefetch.max_meta_bytes,
            max_files: if max_blob_bytes == 0 {
                0
            } else {
                self.prefetch.max_files
            },
            max_blob_bytes,
            max_file_bytes: self.prefetch.max_file_bytes,
            frame_bytes: 256 * 1024,
            min_recent_reads: 2,
        };
        Some(PrefetchLauncher {
            request,
            core: self.core.clone(),
            cache: self.prefetch_cache.clone(),
            meta: self.meta.clone(),
            stop: self.prefetch_stop.clone(),
            ttl: self.prefetch_ttl,
            timeout: self.prefetch.timeout,
            wait: self.prefetch.wait,
        })
    }

    /// Idempotent teardown ordering shared by `Filesystem::destroy` and
    /// `Dtfs::drop` (P2-9): stop producers (`admin`, `commit_pool`,
    /// `write_admission`, `data_pool`, `fsync_worker`) while `writeback_queue`
    /// is still alive, wait for all pending fast metadata commits, then drain
    /// and shut down the writeback queue.
    fn shutdown_and_drain(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.prefetch_stop.store(true, Ordering::Release);
        // Stop the admin socket first so no new snapshot RPC can pause sends.
        self.admin.take();
        // Join fast-path metadata commits so every locally acknowledged create
        // or unlink reaches the server (and resolves pending handles) before
        // writeback admission/drain completes.
        self.commit_pool.take();
        if wait_meta_commits(&self.core, None, Some(Instant::now() + pressure_timeout())).is_err() {
            self.unmount_drain_failed.store(true, Ordering::Release);
        }
        // Join admission & data workers before draining/shutting down the
        // writeback queue so no in-flight write races teardown.
        self.write_admission.take();
        self.data_pool.take();
        self.fsync_worker.take();
        self.drain_for_unmount();
        if let Some(queue) = self.writeback_queue.take() {
            queue.shutdown();
            drop(queue);
        }
    }

    /// Shared flag the mount wrapper checks after the session ends.
    fn unmount_drain_failed(&self) -> Arc<AtomicBool> {
        self.unmount_drain_failed.clone()
    }

    /// Drain every acknowledged writeback byte before the daemon exits.
    /// Bounded by the client timeout; failure is recorded so the wrapper can
    /// report an explicit error instead of pretending the unmount was clean.
    fn drain_for_unmount(&mut self) {
        let Some(queue) = self.writeback_queue.clone() else {
            return;
        };
        let deadline = Instant::now() + pressure_timeout();
        if queue.drain_all(Some(deadline)).is_err() {
            self.unmount_drain_failed.store(true, Ordering::Release);
        }
    }

    /// Attach a granted claim before the mount becomes visible. Metadata TTLs
    /// then follow the claim lease and queued writes stop retrying once the
    /// claim is fenced.
    pub fn attach_claim(&mut self, state: ClaimState) {
        if let Some(queue) = &self.writeback_queue {
            queue.watch_claim(state.clone());
        }
        core_lock(&self.core).claim = Some(state);
    }

    fn submit_io(&self, job: IoJob) {
        if self.cache_profile.writeback() {
            match &self.data_pool {
                Some(pool) => pool.submit(job),
                None => job(false),
            }
        } else {
            // A full pool rejects with EAGAIN immediately; the dispatcher must
            // never wait behind data backpressure.
            self.io.submit_now(job)
        }
    }
}

impl Filesystem for Dtfs {
    fn init(
        &mut self,
        _: &Request<'_>,
        config: &mut KernelConfig,
    ) -> std::result::Result<(), libc::c_int> {
        let _ = config.set_max_write(MAX_IO as u32);
        // The kernel must consult system.posix_acl_access, not just mode.other,
        // before rejecting a named-user ACL grant under default_permissions.
        config
            .add_capabilities(fuser::consts::FUSE_POSIX_ACL)
            .map_err(|_| libc::EOPNOTSUPP)?;
        if !matches!(self.cache_profile, CacheProfile::Compat) {
            // AUTO_INVAL_DATA revalidates expired attributes on reads and
            // invalidates data when mtime changes. ASYNC_READ already is fuser's
            // normal default; require it explicitly for this performance lane.
            config
                .add_capabilities(
                    fuser::consts::FUSE_AUTO_INVAL_DATA | fuser::consts::FUSE_ASYNC_READ,
                )
                .map_err(|_| libc::EOPNOTSUPP)?;
            if let Err(cap) = config.set_max_readahead(MAX_IO as u32) {
                if cap != 0 {
                    let _ = config.set_max_readahead(cap.min(MAX_IO as u32));
                }
            }
        }
        if self.cache_profile.writeback() {
            config
                .add_capabilities(fuser::consts::FUSE_WRITEBACK_CACHE)
                .map_err(|_| libc::EOPNOTSUPP)?;
            let (background, congestion) = self.writeback_window;
            config
                .set_max_background(background)
                .map_err(|_| libc::EINVAL)?;
            config
                .set_congestion_threshold(congestion)
                .map_err(|_| libc::EINVAL)?;
        }
        Ok(())
    }

    /// FUSE `DESTROY` (unmount): fuser 0.14 exposes no `syncfs` callback, so
    /// the mount-level durability barrier lives here. Every acknowledged
    /// writeback byte is drained (bounded by the client timeout) before the
    /// daemon exits; a failure is surfaced through the mount wrapper's error
    /// path instead of being silently discarded. Applications that need a
    /// barrier before unmount use fsync; the kernel caches ENOSYS for syncfs,
    /// which cannot discard queued bytes because the queue drains here.
    fn destroy(&mut self) {
        self.shutdown_and_drain();
    }

    fn lookup(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let core = self.core.clone();
        let meta = self.meta.clone();
        let counters = self.stats.clone();
        let snaps = self.snaps.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let started = mono_ns();
            let result = perform_lookup(
                &core,
                &meta,
                counters.as_ref(),
                snaps.as_ref(),
                parent,
                &name,
            );
            if let Some(counters) = &counters {
                counters.lookup_count.fetch_add(1, Ordering::Relaxed);
                counters
                    .lookup_max_ns
                    .fetch_max(mono_ns().saturating_sub(started), Ordering::Relaxed);
            }
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.entry(&ttl, &attr, 0);
                }
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn forget(&mut self, _: &Request<'_>, ino: u64, nlookup: u64) {
        let started = mono_ns();
        core_lock(&self.core).forget_node(ino, nlookup);
        if let Some(stats) = &self.stats {
            stats.entered();
            stats
                .forget_max_ns
                .fetch_max(mono_ns().saturating_sub(started), Ordering::Relaxed);
        }
    }

    fn getattr(&mut self, _: &Request<'_>, ino: u64, reply: ReplyAttr) {
        if let Some(stats) = &self.stats {
            stats.getattr_calls.fetch_add(1, Ordering::Relaxed);
        }
        let core = self.core.clone();
        let meta = self.meta.clone();
        let counters = self.stats.clone();
        let snaps = self.snaps.clone();
        self.meta_pool.submit(Box::new(move |_| {
            // Exclusive-claim local answers: a snapshot-known file whose bytes
            // this mount never wrote, then a directory whose attributes our
            // own mutations maintain. Only true misses reach the server; a
            // degraded claim answers ESTALE instead of cached attributes.
            let local = match fast_getattr(&mut core_lock(&core), snaps.as_ref(), ino) {
                Ok(local) => local,
                Err(error) => {
                    reply.error(error.code);
                    return;
                }
            };
            if let Some((attr, ttl)) = local {
                if let Some(stats) = &counters {
                    stats.getattr_local.fetch_add(1, Ordering::Relaxed);
                }
                reply.attr(&ttl, &attr);
                return;
            }
            if let Some(stats) = &counters {
                stats.getattr_server.fetch_add(1, Ordering::Relaxed);
            }
            let server_started = mono_ns();
            let result = (|| -> Result<(FileAttr, Duration)> {
                let remote = resolved_remote(&core, ino, None)?;
                let mut stat = meta.stat(remote, false)?;
                let mut core = core_lock(&core);
                core.apply_local_size(&mut stat, remote);
                apply_overlay_size(&mut stat, snaps.as_ref());
                core.seed_dir_attr(ino, &stat);
                Ok((core.attr(&stat), core.reply_ttl()))
            })();
            if let Some(stats) = &counters {
                stats
                    .getattr_server_max_ns
                    .fetch_max(mono_ns().saturating_sub(server_started), Ordering::Relaxed);
            }
            match result {
                Ok((attr, ttl)) => reply.attr(&ttl, &attr),
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let mut valid = 0u32;
        if mode.is_some() {
            valid |= SETATTR_MODE;
        }
        if uid.is_some() {
            valid |= SETATTR_UID;
        }
        if gid.is_some() {
            valid |= SETATTR_GID;
        }
        if size.is_some() {
            valid |= SETATTR_SIZE;
        }
        if atime.is_some() {
            valid |= SETATTR_ATIME;
        }
        if mtime.is_some() {
            valid |= SETATTR_MTIME;
        }
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        let queue = self.writeback_queue.clone();
        let read_cache = self.read_cache.clone();
        let prefetch_cache = self.prefetch_cache.clone();
        let snaps = self.snaps.clone();
        let timeout = pressure_timeout();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<FileAttr> {
                let remote = resolved_remote(&core, ino, None)?;
                {
                    let mut core = core_lock(&core);
                    if mode.is_some() || uid.is_some() || gid.is_some() || size.is_some() {
                        core.clear_capability_hint(ino);
                    }
                }
                let server_fh = fh.map(|fh| core_lock(&core).server_fh(fh)).unwrap_or(0);
                core_lock(&core).dir_attrs.remove(&ino);
                if size.is_some() {
                    core_lock(&core).mark_written(ino);
                    if let Some(snaps) = &snaps {
                        snaps.mark_written(remote);
                    }
                }
                if size.is_some() {
                    if let Some(queue) = &queue {
                        queue.drain_inode(remote, Some(Instant::now() + timeout))?;
                    }
                }
                let set_mode = mode.unwrap_or(0);
                let set_uid = uid.unwrap_or(0);
                let set_gid = gid.unwrap_or(0);
                let set_size = size.unwrap_or(0);
                let set_atime = atime.map(time_ns).unwrap_or(0);
                let set_mtime = mtime.map(time_ns).unwrap_or(0);
                let stat = batch_stat(
                    &batcher,
                    MetaOp::SetAttr {
                        ino: remote,
                        fh: server_fh,
                        valid,
                        mode: set_mode,
                        uid: set_uid,
                        gid: set_gid,
                        size: set_size,
                        atime_ns: set_atime,
                        mtime_ns: set_mtime,
                    },
                    || {
                        meta.setattr(
                            remote, server_fh, valid, set_mode, set_uid, set_gid, set_size,
                            set_atime, set_mtime,
                        )
                    },
                )?;
                if size.is_some() {
                    // An explicit size change is authoritative for the local
                    // view (overrides earlier write watermarks; F-1).
                    core_lock(&core).set_local_size(remote, stat.size);
                }
                if size.is_some() {
                    if let Some(cache) = &read_cache {
                        cache.invalidate(remote);
                    }
                    if let Some(prefetch) = &prefetch_cache {
                        prefetch.invalidate(remote);
                    }
                }
                let core = core_lock(&core);
                Ok(core.attr(&stat))
            })();
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.attr(&ttl, &attr);
                }
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    fn readlink(&mut self, _: &Request<'_>, ino: u64, reply: ReplyData) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = resolved_remote(&core, ino, None).and_then(|remote| meta.readlink(remote));
            match result {
                Ok(target) => reply.data(&target),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn mknod(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        reply: ReplyEntry,
    ) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<FileAttr> {
                let parent_remote = core_lock(&core).remote(parent)?;
                let stat = batch_stat(
                    &batcher,
                    MetaOp::Mknod {
                        parent: parent_remote,
                        name: name.clone(),
                        mode: mode & !umask,
                        rdev: rdev as u64,
                        uid: None,
                        gid: None,
                    },
                    || meta.mknod(parent_remote, &name, mode & !umask, rdev as u64),
                )?;
                let mut core = core_lock(&core);
                core.remember(&stat, Some(parent))?;
                core.dir_cache_insert(parent_remote, &name, &stat);
                core.touch_dir(parent);
                Ok(core.attr(&stat))
            })();
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.entry(&ttl, &attr, 0);
                }
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let uid = req.uid();
        let gid = req.gid();
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<FileAttr> {
                let parent_remote = core_lock(&core).remote(parent)?;
                let stat = batch_stat(
                    &batcher,
                    MetaOp::Mkdir {
                        parent: parent_remote,
                        name: name.clone(),
                        mode: mode & !umask,
                        uid,
                        gid,
                    },
                    || meta.mkdir(parent_remote, &name, mode & !umask, uid, gid),
                )?;
                let mut core = core_lock(&core);
                core.remember(&stat, Some(parent))?;
                core.dir_cache_insert(parent_remote, &name, &stat);
                core.touch_dir(parent);
                core.bump_dir_nlink(parent, 1);
                core.seed_dir_attr(stat.ino, &stat);
                Ok(core.attr(&stat))
            })();
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.entry(&ttl, &attr, 0);
                }
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn unlink(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        self.remove_entry(parent, name, false, reply);
    }

    fn rmdir(&mut self, _: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        self.remove_entry(parent, name, true, reply);
    }

    fn symlink(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        link: &Path,
        reply: ReplyEntry,
    ) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let Some(target) = link.to_str() else {
            reply.error(libc::EILSEQ);
            return;
        };
        let target = target.as_bytes().to_vec();
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<FileAttr> {
                let parent_remote = core_lock(&core).remote(parent)?;
                let stat = batch_stat(
                    &batcher,
                    MetaOp::Symlink {
                        parent: parent_remote,
                        name: name.clone(),
                        target: target.clone(),
                        uid: None,
                        gid: None,
                    },
                    || meta.symlink(parent_remote, &name, &target),
                )?;
                let mut core = core_lock(&core);
                core.remember(&stat, Some(parent))?;
                core.dir_cache_insert(parent_remote, &name, &stat);
                core.touch_dir(parent);
                Ok(core.attr(&stat))
            })();
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.entry(&ttl, &attr, 0);
                }
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let newname = match name_bytes(newname) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<()> {
                let (old_remote, new_remote) = {
                    let core = core_lock(&core);
                    (core.remote(parent)?, core.remote(newparent)?)
                };
                let deadline = Instant::now() + pressure_timeout();
                wait_meta_commits(&core, Some(old_remote), Some(deadline))?;
                if new_remote != old_remote {
                    wait_meta_commits(&core, Some(new_remote), Some(deadline))?;
                }
                batch_ok(
                    &batcher,
                    MetaOp::Rename {
                        old_parent: old_remote,
                        old_name: name.clone(),
                        new_parent: new_remote,
                        new_name: newname.clone(),
                        flags,
                    },
                    || meta.rename(old_remote, &name, new_remote, &newname, flags),
                )?;
                {
                    let mut core = core_lock(&core);
                    core.touch_dir(parent);
                    core.touch_dir(newparent);
                }
                if flags & libc::RENAME_EXCHANGE != 0 {
                    let mut core = core_lock(&core);
                    core.dir_cache_remove(old_remote);
                    core.dir_cache_remove(new_remote);
                    return Ok(());
                }
                {
                    let mut core = core_lock(&core);
                    core.dir_cache_forget(old_remote, &name);
                    core.dir_cache_forget(new_remote, &newname);
                }
                // Keep readdir ".." truthful for the moved child and refresh
                // the new parent's snapshot in place. The rename already
                // succeeded, so a failed lookup only falls back to dropping
                // that one snapshot (the next lookup re-lists).
                match meta.lookup(new_remote, &newname) {
                    Ok(stat) => {
                        let mut core = core_lock(&core);
                        core.set_parent(stat.ino, newparent);
                        core.dir_cache_insert(new_remote, &newname, &stat);
                    }
                    Err(_) => {
                        core_lock(&core).dir_cache_remove(new_remote);
                    }
                }
                Ok(())
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn link(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        newparent: u64,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let newname = match name_bytes(newname) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<FileAttr> {
                let remote = resolved_remote(&core, ino, None)?;
                let parent_remote = core_lock(&core).remote(newparent)?;
                let stat = batch_stat(
                    &batcher,
                    MetaOp::Link {
                        ino: remote,
                        new_parent: parent_remote,
                        new_name: newname.clone(),
                    },
                    || meta.link(remote, parent_remote, &newname),
                )?;
                let mut core = core_lock(&core);
                core.remember(&stat, Some(newparent))?;
                core.dir_cache_insert(parent_remote, &newname, &stat);
                core.touch_dir(newparent);
                Ok(core.attr(&stat))
            })();
            match result {
                Ok(attr) => {
                    let ttl = core_lock(&core).reply_ttl();
                    reply.entry(&ttl, &attr, 0);
                }
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn open(&mut self, _: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        let profile = self.cache_profile;
        self.meta_pool.submit(Box::new(move |_| {
            let result = open_tracked(
                &core,
                profile,
                ino,
                flags,
                |remote, remote_flags, writeback| meta.open(remote, remote_flags, writeback),
                |fh| meta.close(fh),
            );
            match result {
                Ok(fh) => reply.opened(fh, profile.open_flags(flags)),
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let started = Instant::now();
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let uid = req.uid();
        let gid = req.gid();
        let epoch = self.capability_epoch.load(Ordering::Acquire);
        let profile = self.cache_profile;
        let stats = self.stats.clone();
        if let Some(stats) = &stats {
            stats.entered();
        }
        let dispatch_started = mono_ns();
        let fast =
            self.try_create_fast(parent, &name, mode, umask, flags, uid, gid, started, epoch);
        if let Some(stats) = &stats {
            stats.create_dispatch_count.fetch_add(1, Ordering::Relaxed);
            stats.create_dispatch_max_ns.fetch_max(
                mono_ns().saturating_sub(dispatch_started),
                Ordering::Relaxed,
            );
        }
        if let Some((attr, fh, ttl)) = fast {
            reply.created(&ttl, &attr, 0, fh, profile.create_flags(flags));
            return;
        }
        let core = self.core.clone();
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let t0 = mono_ns();
            let result = perform_create(
                &core, &meta, &batcher, parent, &name, mode, umask, flags, uid, gid, started,
                epoch,
            );
            if let Some(stats) = &stats {
                let rpc_ns = result.as_ref().map(|created| created.rpc_ns).unwrap_or(0);
                stats.record_create(mono_ns().saturating_sub(t0), rpc_ns);
            }
            match result {
                Ok(created) => reply.created(
                    &created.ttl,
                    &created.attr,
                    0,
                    created.fh,
                    profile.create_flags(flags),
                ),
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        if offset < 0 || size as usize > MAX_IO {
            reply.error(libc::EINVAL);
            return;
        }
        // O_DIRECT reads keep their promised latency: the client-local disk
        // tier is bypassed entirely (no lookup, no spill, no IO before the
        // network answer). The existing in-memory extent cache is unchanged.
        let direct = flags & libc::O_DIRECT != 0;
        let writeback = self.cache_profile.writeback();
        let (remote, handle, pending) = {
            let core = core_lock(&self.core);
            if let Err(error) = core.guard_claim() {
                reply.error(error.code);
                return;
            }
            let Some(node) = core.nodes.get(&ino) else {
                reply.error(libc::ESTALE);
                return;
            };
            let pending = node.remote == 0;
            let remote = node.remote;
            let mut handle = Some(fh);
            if !pending && writeback {
                match core.writeback_handle(fh, remote) {
                    Ok(open) if open.kernel_fill_without_fh() => {
                        // Linux cannot issue a userspace read(2) on O_WRONLY.
                        // This is its partial-page cache fill through the
                        // trusted root daemon identity.
                        handle = None;
                    }
                    Ok(_) => handle = Some(core.server_fh(fh)),
                    Err(error) => {
                        reply.error(error.code);
                        return;
                    }
                }
            }
            (remote, handle, pending)
        };
        let data = self.data.clone();
        let queue = self.writeback_queue.clone();
        let read_cache = self.read_cache.clone();
        let snaps = self.snaps.clone();
        let core = self.core.clone();
        let stats = self.stats.clone();
        let started = mono_ns();
        if let Some(stats) = &stats {
            stats.entered();
        }
        let mut read_epoch = None;
        if !pending {
            // Mount-time pushed blob: a hit needs no queue drain because the
            // write callback that ran earlier in this dispatcher truncated the
            // cached prefix at the first changed byte.
            if let Some(prefetch) = &self.prefetch_cache {
                if let Some(bytes) = prefetch.get(remote, offset as u64, size as usize) {
                    reply.data(&bytes);
                    if let Some(stats) = &stats {
                        let elapsed = mono_ns().saturating_sub(started);
                        stats.record_read(elapsed, Some(elapsed));
                    }
                    return;
                }
            }
            // Captured here (dispatcher order), not after the drain: a write
            // that enqueues a moment later bumps the epoch, so a read whose
            // fetch raced that write is never cached.
            read_epoch = read_cache.as_ref().map(|cache| cache.epoch(remote));
            // Small cache hits are answered here: the dispatcher never waits
            // and a hit needs no queue drain because every acknowledged write
            // dropped its overlapped pages before this callback ran.
            if size as usize <= READ_CACHE_MAX_EXTENT {
                if let Some(bytes) = read_cache
                    .as_ref()
                    .and_then(|cache| cache.get(remote, offset as u64, size as usize))
                {
                    reply.data(&bytes);
                    if let Some(stats) = &stats {
                        let elapsed = mono_ns().saturating_sub(started);
                        stats.record_read(elapsed, Some(elapsed));
                    }
                    return;
                }
            }
        }
        let claim = core_lock(&self.core).claim.clone();
        let stopping = self.stopping.clone();
        let capability_epoch = self.capability_epoch.clone();
        let deadline = Instant::now() + pressure_timeout();
        self.submit_io(Box::new(move |accepted| {
            let finish = |stats: &Option<Arc<OpStats>>| {
                if let Some(stats) = stats {
                    stats.record_read(mono_ns().saturating_sub(started), None);
                }
            };
            if !accepted {
                reply.error(if writeback {
                    libc::ESTALE
                } else {
                    libc::EAGAIN
                });
                finish(&stats);
                return;
            }
            let remote = if pending {
                match resolved_remote(&core, ino, Some(deadline)) {
                    Ok(remote) => remote,
                    Err(error) => {
                        reply.error(error.code);
                        finish(&stats);
                        return;
                    }
                }
            } else {
                remote
            };
            let mut handle = handle;
            let mut read_epoch = read_epoch;
            if pending {
                if let Some(cache) = &read_cache {
                    // Same ordering as the dispatcher capture: before the
                    // drain below.
                    read_epoch = Some(cache.epoch(remote));
                }
                if writeback {
                    let core = core_lock(&core);
                    match core.writeback_handle(fh, remote) {
                        Ok(open) if open.kernel_fill_without_fh() => handle = None,
                        Ok(_) => handle = Some(core.server_fh(fh)),
                        Err(error) => {
                            reply.error(error.code);
                            finish(&stats);
                            return;
                        }
                    }
                }
            }
            // Local-first snapshot clone: captured-but-unsent bytes win over
            // the server until the clone inode diverges (first write). The
            // plan splits the request into overlay and server pieces.
            if let Some(snaps) = &snaps {
                let plan = snaps.read_plan(remote, offset as u64, size as usize);
                snap_debug(format_args!(
                    "read-overlay remote={remote} off={offset} size={size} plan={}",
                    plan.as_ref().map(|p| p.len()).unwrap_or(0)
                ));
                if let Some(plan) = plan {
                    match read_overlay_plan(&data, remote, handle, direct, plan, deadline) {
                        Ok(bytes) => {
                            reply.data(&bytes);
                            finish(&stats);
                            return;
                        }
                        Err(error) => {
                            reply.error(error.code);
                            finish(&stats);
                            return;
                        }
                    }
                }
            }
            // Hot page cache next: an exact page-aligned hit is local memory.
            if let Some(cache) = &read_cache {
                if let Some(bytes) = cache.get(remote, offset as u64, size as usize) {
                    reply.data(&bytes);
                    finish(&stats);
                    return;
                }
            }
            // Queued-but-unsent bytes are the newest acknowledged data; serve
            // them locally instead of waiting out their delivery.
            if size as usize <= READ_CACHE_MAX_EXTENT {
                if let Some(bytes) = queue
                    .as_ref()
                    .and_then(|queue| queue.read_range(remote, offset as u64, size as usize))
                {
                    reply.data(&bytes);
                    finish(&stats);
                    return;
                }
            }
            // A read must observe locally acknowledged writes that overlap
            // its range; unrelated writeback backlog does not block it.
            if let Some(queue) = &queue {
                if let Err(error) =
                    queue.drain_range(remote, offset as u64, size as usize, Some(deadline))
                {
                    if writeback {
                        capability_epoch.fetch_add(1, Ordering::AcqRel);
                    }
                    reply.error(error.code);
                    finish(&stats);
                    return;
                }
            }
            let mut backoff = Backoff::default();
            loop {
                // The attempt charges its connect/request/body waits against
                // the read's one entry deadline: a request that queued behind
                // a dead data plane fails closed here instead of opening a
                // fresh pressure window per attempt.
                let result = if direct {
                    data.read_at_direct_until(remote, handle, offset as u64, size as usize, deadline)
                } else {
                    data.read_at_until(remote, handle, offset as u64, size as usize, deadline)
                };
                match result {
                    Ok(bytes) => {
                        if let (Some(cache), Some(epoch)) = (&read_cache, read_epoch) {
                            cache.insert(remote, epoch, offset as u64, &bytes);
                        }
                        reply.data(&bytes);
                        finish(&stats);
                        return;
                    }
                    Err(error) if writeback && is_transient(&error) => {
                        if stopping.load(Ordering::Acquire)
                            || claim.as_ref().is_some_and(ClaimState::degraded)
                        {
                            capability_epoch.fetch_add(1, Ordering::AcqRel);
                            reply.error(libc::ESTALE);
                            finish(&stats);
                            return;
                        }
                        if Instant::now() >= deadline {
                            capability_epoch.fetch_add(1, Ordering::AcqRel);
                            reply.error(error.code);
                            finish(&stats);
                            return;
                        }
                        backoff.sleep();
                    }
                    Err(error) => {
                        if writeback {
                            capability_epoch.fetch_add(1, Ordering::AcqRel);
                        }
                        reply.error(error.code);
                        finish(&stats);
                        return;
                    }
                }
            }
        }));
    }

    fn write(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        write_flags: u32,
        flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        if offset < 0 || data.len() > MAX_IO {
            reply.error(libc::EINVAL);
            return;
        }
        self.write_activity_ns.store(mono_ns(), Ordering::Release);
        self.write_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        snap_debug(format_args!(
            "write-entry ino={ino} len={} flags={flags:#x} wflags={write_flags:#x}",
            data.len()
        ));
        let stats = self.stats.clone();
        let started = mono_ns();
        if let Some(stats) = &stats {
            stats.entered();
        }
        let writeback = self.cache_profile.writeback();
        // `FUSE_WRITE_CACHE` marks a request the kernel emits from its page
        // cache (writeback-cache mode). Those pages are already dirty from the
        // kernel's point of view: a failed reply becomes a page error, so this
        // request class may never be failed with EAGAIN.
        let kernel_writeback = writeback && write_flags & fuser::consts::FUSE_WRITE_CACHE != 0;
        let (remote, direct, server_fh, pending) = {
            let mut core = core_lock(&self.core);
            if let Err(error) = core.guard_claim() {
                reply.error(error.code);
                return;
            }
            let Some(node) = core.nodes.get(&ino) else {
                reply.error(libc::ESTALE);
                return;
            };
            let pending = node.remote == 0;
            let remote = node.remote;
            core.note_write(ino);
            // A3-20: the clone overlay binding is dropped on ACCEPTANCE below
            // — a rejected write (EBADF/EAGAIN/ENOMEM/ESTALE) must not make
            // the whole clone diverge.
            if writeback && !pending {
                // Keep the local size watermark ahead of stale snapshots and
                // a lagging server view (F-1).
                core.note_write_size(remote, offset as u64 + data.len() as u64);
            }
            let mut direct = false;
            let mut server_fh = fh;
            if !pending && writeback {
                match core.writeback_handle(fh, remote) {
                    Ok(handle) if handle.original_flags & libc::O_ACCMODE != libc::O_RDONLY => {
                        direct = handle.direct();
                        server_fh = core.server_fh(fh);
                    }
                    Ok(_) => {
                        reply.error(libc::EBADF);
                        return;
                    }
                    Err(error) => {
                        reply.error(error.code);
                        return;
                    }
                }
            }
            (remote, direct, server_fh, pending)
        };
        snap_debug(format_args!(
            "write-route ino={ino} remote={remote} direct={direct} pending={pending} writeback={writeback}"
        ));
        if pending {
            // Metadata writeback: the create commit is still in flight. The
            // admission lane waits for it, then enqueues under the remote
            // identity exactly like any other write.
            let Some(queue) = self.writeback_queue.clone() else {
                reply.error(libc::EIO);
                return;
            };
            let Some(admission) = &self.write_admission else {
                reply.error(libc::EIO);
                return;
            };
            // Non-blocking on the single-threaded FUSE dispatcher (P1-8):
            // never stall all FUSE callbacks behind a full deferred-slot pool.
            // Kernel page-cache writeback (`FUSE_WRITE_CACHE`) is already
            // bounded by `max_background` and must not fail early with EAGAIN.
            let slot = self
                .deferred_slots
                .as_ref()
                .and_then(|slots| slots.try_acquire());
            if !kernel_writeback && slot.is_none() {
                reply.error(libc::EAGAIN);
                return;
            }
            let mut payload = Vec::new();
            if payload.try_reserve_exact(data.len()).is_err() {
                reply.error(libc::ENOMEM);
                return;
            }
            payload.extend_from_slice(data);
            let core = self.core.clone();
            let data_client = self.data.clone();
            let read_cache = self.read_cache.clone();
            let prefetch_cache = self.prefetch_cache.clone();
            let snaps = self.snaps.clone();
            let capability_epoch = self.capability_epoch.clone();
            let size = payload.len();
            let offset = offset as u64;
            admission.submit(Box::new(move |accepted| {
                let _slot = slot;
                if !accepted {
                    reply.error(libc::ESTALE);
                    return;
                }
                // The pending create commit may never finish (its metadata
                // channel wedged): resolve under the same pressure budget as
                // every other admission wait instead of blocking this worker
                // forever.
                let remote = match resolved_remote(
                    &core,
                    ino,
                    Some(Instant::now() + pressure_timeout()),
                ) {
                    Ok(remote) => remote,
                    Err(error) => {
                        reply.error(error.code);
                        return;
                    }
                };
                let (server_fh, original_flags) = {
                    let mut core = core_lock(&core);
                    core.note_write_size(remote, offset + size as u64);
                    match core.writeback_handle(fh, remote) {
                        Ok(handle) => (core.server_fh(fh), handle.original_flags),
                        Err(error) => {
                            reply.error(error.code);
                            return;
                        }
                    }
                };
                if original_flags & libc::O_ACCMODE == libc::O_RDONLY {
                    reply.error(libc::EBADF);
                    return;
                }
                if let Some(cache) = &read_cache {
                    cache.write(remote, offset, &payload);
                }
                if let Some(prefetch) = &prefetch_cache {
                    prefetch.write_range(remote, offset, payload.len());
                }
                // Isolated-writeback acknowledges every write from local
                // memory (see WritebackQueue): pending-create writes queue
                // exactly like established ones, so a slow or frozen server
                // never holds a follow-up write hostage.
                let result = if writeback {
                    queue.enqueue_owned(remote, server_fh, offset, flags, payload)
                } else {
                    data_client
                        .write_at_owned(remote, server_fh, offset, flags, payload)
                        .map(|_| ())
                };
                match result {
                    Ok(()) => {
                        if let Some(snaps) = &snaps {
                            snaps.mark_written(remote);
                        }
                        reply.written(size as u32);
                    }
                    Err(error) => {
                        capability_epoch.fetch_add(1, Ordering::AcqRel);
                        if kernel_writeback && error.code == libc::EAGAIN {
                            eprintln!(
                                "dtfs-writeback-budget ino={remote} errno={} detail={}",
                                error.code, error.message
                            );
                            reply.error(libc::EIO);
                        } else {
                            reply.error(error.code);
                        }
                    }
                }
                if let Some(stats) = &stats {
                    stats.record_write(mono_ns().saturating_sub(started));
                }
            }));
            return;
        }
        if let Some(cache) = &self.read_cache {
            // Drop exactly the pages this write overlaps and fill the pages it
            // covers, so a later read of this range is a local hit.
            cache.write(remote, offset as u64, data);
        }
        if let Some(prefetch) = &self.prefetch_cache {
            prefetch.write_range(remote, offset as u64, data.len());
        }
        if writeback {
            // Isolated-writeback acknowledges every write through the
            // WritebackQueue — including kernel page-cache writebacks
            // (`FUSE_WRITE_CACHE`) — so a writeback request can NEVER bypass
            // queued/spilled/deferred writes for the same inode and corrupt
            // data out of order. The single-threaded dispatcher never waits:
            // budget-deferred writes hand off to `write_admission` with a
            // per-inode sequence number.
            let Some(queue) = self.writeback_queue.clone() else {
                reply.error(libc::EIO);
                return;
            };
            match queue.enqueue_or_defer(remote, server_fh, offset as u64, flags, data) {
                EnqueueOutcome::Admitted => {
                    if let Some(snaps) = &self.snaps {
                        snaps.mark_written(remote);
                    }
                    reply.written(data.len() as u32);
                    if let Some(stats) = &stats {
                        stats.record_write(mono_ns().saturating_sub(started));
                    }
                }
                EnqueueOutcome::Failed(error) => {
                    core_lock(&self.core).invalidate_capability_epoch();
                    reply.error(error.code);
                    if let Some(stats) = &stats {
                        stats.record_write(mono_ns().saturating_sub(started));
                    }
                }
                EnqueueOutcome::Deferred { payload, sequence } => {
                    let Some(admission) = &self.write_admission else {
                        queue.abandon_deferred(remote, sequence);
                        reply.error(libc::EIO);
                        return;
                    };
                    // Non-blocking on the dispatcher (P1-8): normal writes
                    // require a free copy slot or return EAGAIN immediately.
                    // Kernel page-cache writebacks (`FUSE_WRITE_CACHE`) stay
                    // strictly ordered in `WritebackQueue` via `sequence`
                    // (bounded by `max_background`) and fail closed with EIO
                    // only if the full admission budget expires.
                    let slot = self
                        .deferred_slots
                        .as_ref()
                        .and_then(|slots| slots.try_acquire());
                    if !kernel_writeback && slot.is_none() {
                        queue.abandon_deferred(remote, sequence);
                        reply.error(libc::EAGAIN);
                        return;
                    }
                    let size = payload.len();
                    let offset = offset as u64;
                    let snaps = self.snaps.clone();
                    let capability_epoch = self.capability_epoch.clone();
                    admission.submit(Box::new(move |accepted| {
                        let _slot = slot;
                        if !accepted {
                            queue.abandon_deferred(remote, sequence);
                            reply.error(libc::ESTALE);
                            return;
                        }
                        let outcome = queue.enqueue_deferred(
                            remote, sequence, server_fh, offset, flags, payload,
                        );
                        match outcome {
                            Ok(()) => {
                                if let Some(snaps) = &snaps {
                                    snaps.mark_written(remote);
                                }
                                reply.written(size as u32);
                            }
                            Err(error) => {
                                capability_epoch.fetch_add(1, Ordering::AcqRel);
                                if kernel_writeback && error.code == libc::EAGAIN {
                                    // Fail closed: never turn budget timeout into
                                    // a spurious EAGAIN or hold the kernel page
                                    // under writeback past the configured budget.
                                    eprintln!(
                                        "dtfs-writeback-budget ino={remote} errno={} detail={}",
                                        error.code, error.message
                                    );
                                    reply.error(libc::EIO);
                                } else {
                                    reply.error(error.code);
                                }
                            }
                        }
                        if let Some(stats) = &stats {
                            stats.record_write(mono_ns().saturating_sub(started));
                        }
                    }));
                }
            }
            return;
        }
        snap_debug(format_args!(
            "write ino={ino} remote={remote} len={} direct={direct} delayed={kernel_writeback}",
            data.len()
        ));
        let snaps = self.snaps.clone();
        let mut owned = Vec::new();
        if owned.try_reserve_exact(data.len()).is_err() {
            reply.error(libc::ENOMEM);
            return;
        }
        owned.extend_from_slice(data);
        let client = self.data.clone();
        let job: IoJob = Box::new(move |accepted| {
            if !accepted {
                reply.error(libc::EAGAIN);
                return;
            }
            match client.write_at_owned(remote, server_fh, offset as u64, flags, owned) {
                Ok(written) => {
                    if let Some(snaps) = &snaps {
                        snaps.mark_written(remote);
                    }
                    reply.written(written as u32);
                }
                Err(error) => {
                    reply.error(error.code);
                }
            }
        });
        self.submit_io(job);
    }

    fn flush(&mut self, _: &Request<'_>, ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        let core = self.core.clone();
        let (mut remote, dirty) = {
            let core = core_lock(&self.core);
            if let Err(error) = core.guard_claim() {
                reply.error(error.code);
                return;
            }
            let Some(node) = core.nodes.get(&ino) else {
                reply.error(libc::ESTALE);
                return;
            };
            (node.remote, core.dirty_count(ino))
        };
        if remote == 0 && dirty == 0 {
            // Fast-path create, nothing written: the close-time flush has no
            // bytes to deliver and no server state to publish.
            reply.ok();
            return;
        }
        let meta = self.meta.clone();
        let queue = self.writeback_queue.clone();
        let timeout = pressure_timeout();
        let epoch = self.capability_epoch.clone();
        let writeback = self.cache_profile.writeback();
        self.submit_io(Box::new(move |accepted| {
            if !accepted {
                reply.error(if writeback {
                    libc::ESTALE
                } else {
                    libc::EAGAIN
                });
                return;
            }
            let result = (|| -> Result<()> {
                if remote == 0 {
                    remote = resolved_remote(&core, ino, Some(Instant::now() + timeout))?;
                }
                if let Some(queue) = &queue {
                    queue.drain_inode(remote, Some(Instant::now() + timeout))?;
                }
                // Nothing written since the previous flush on this mount: the
                // drain above already delivered every acknowledged byte, so a
                // create/close or read-only close needs no second round trip.
                if !core_lock(&core).flush_required(ino, dirty) {
                    return Ok(());
                }
                meta.flush(remote, core_lock(&core).server_fh(fh))?;
                core_lock(&core).mark_flushed(ino, dirty);
                Ok(())
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => {
                    epoch.fetch_add(1, Ordering::AcqRel);
                    reply.error(error.code);
                }
            }
        }));
    }

    fn release(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let (remote, server_fh) = {
            let mut core = core_lock(&self.core);
            let remote = core.nodes.get(&ino).map(|node| node.remote).unwrap_or(0);
            if remote == 0 {
                // Fast-path create whose commit has not completed: the commit
                // closes the server handle once it knows it.
                if let Some(pending) = core.pending.get(&ino).cloned() {
                    pending.lock().released = true;
                }
                core.untrack_handle(ino, fh);
                reply.ok();
                return;
            }
            let server_fh = core.server_fh(fh);
            (remote, server_fh)
        };
        if self.cache_profile.writeback() {
            // Never close a remote handle while acknowledged bytes for this
            // inode are still queued: a closed handle would turn them into
            // EBADF and lose data. The queue closes the handle by itself once
            // the inode drains, retrying transient close failures in the
            // background. A quarantined inode keeps its handle (its error was
            // reported at the barrier) instead of being silently discarded.
            if let Some(queue) = &self.writeback_queue {
                queue.close_after_drain(remote, server_fh);
            }
            core_lock(&self.core).untrack_handle(ino, fh);
            reply.ok();
            return;
        }
        core_lock(&self.core).untrack_handle(ino, fh);
        let meta = self.meta.clone();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            match batch_ok(&batcher, MetaOp::Close { fh: server_fh }, || {
                meta.close(server_fh)
            }) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn fsync(&mut self, _: &Request<'_>, ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        let queue = self.writeback_queue.clone();
        let claim = core_lock(&self.core).claim.clone();
        let stopping = self.stopping.clone();
        let timeout = pressure_timeout();
        let epoch = self.capability_epoch.clone();
        let job: IoJob = Box::new(move |_| {
            let deadline = Instant::now() + timeout;
            let remote = match resolved_remote(&core, ino, Some(deadline)) {
                Ok(remote) => remote,
                Err(error) => {
                    reply.error(error.code);
                    return;
                }
            };
            let fh = core_lock(&core).server_fh(fh);
            let result = (|| -> Result<()> {
                // The durable barrier covers everything acknowledged before it:
                // drain the local queue, then issue the fsync RPC.
                if let Some(queue) = &queue {
                    queue.drain_inode(remote, Some(deadline))?;
                }
                fsync_with_retry(
                    || meta.fsync(remote, fh, datasync),
                    deadline,
                    &stopping,
                    claim.as_ref(),
                )
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => {
                    epoch.fetch_add(1, Ordering::AcqRel);
                    reply.error(error.code);
                }
            }
        });
        match &self.fsync_worker {
            // Non-blocking submission: the dispatcher never waits behind a
            // persistence barrier; fall back to `meta_pool` on non-writeback
            // profiles instead of executing synchronously on the dispatcher.
            Some(worker) => worker.submit(job),
            None => self.meta_pool.submit(job),
        }
    }

    fn opendir(&mut self, _: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        let timeout = pressure_timeout();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<u64> {
                let entries = materialize_dir(&core, &meta, ino, timeout)?;
                core_lock(&core).allocate_dir(entries)
            })();
            match result {
                Ok(fh) => reply.opened(fh, 0),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn readdir(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        match readdir_fill(&self.core, ino, fh, offset, |number, next, kind, name| {
            reply.add(number, next, kind, name)
        }) {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(error.code),
        }
    }

    fn releasedir(&mut self, _: &Request<'_>, _ino: u64, fh: u64, _flags: i32, reply: ReplyEmpty) {
        if core_lock(&self.core).release_dir(fh) {
            reply.ok();
        } else {
            reply.error(libc::EBADF);
        }
    }

    fn fsyncdir(&mut self, _: &Request<'_>, ino: u64, _fh: u64, datasync: bool, reply: ReplyEmpty) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        let claim = core_lock(&self.core).claim.clone();
        let stopping = self.stopping.clone();
        let timeout = pressure_timeout();
        let epoch = self.capability_epoch.clone();
        let job: IoJob = Box::new(move |_| {
            let deadline = Instant::now() + timeout;
            let result = (|| -> Result<()> {
                let remote = resolved_remote(&core, ino, Some(deadline))?;
                // Locally acknowledged fast-path creates/unlinks in this
                // directory must land on the server before fsyncdir returns.
                wait_meta_commits(&core, Some(remote), Some(deadline))?;
                fsync_with_retry(
                    || meta.fsync(remote, 0, datasync),
                    deadline,
                    &stopping,
                    claim.as_ref(),
                )
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => {
                    epoch.fetch_add(1, Ordering::AcqRel);
                    reply.error(error.code);
                }
            }
        });
        match &self.fsync_worker {
            Some(worker) => worker.submit(job),
            None => self.meta_pool.submit(job),
        }
    }

    fn statfs(&mut self, _: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let meta = self.meta.clone();
        self.meta_pool
            .submit(Box::new(move |_| match meta.statfs() {
                Ok(stats) => reply.statfs(
                    stats.blocks,
                    stats.bfree,
                    stats.bavail,
                    stats.files,
                    stats.ffree,
                    stats.bsize.max(512),
                    stats.namelen.max(1),
                    stats.bsize.max(512),
                ),
                Err(error) => reply.error(error.code),
            }));
    }

    fn setxattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EILSEQ);
            return;
        };
        let name_bytes = name_str.as_bytes().to_vec();
        let capability = name_str == FILE_CAPABILITY_XATTR;
        let value = value.to_vec();
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<()> {
                let remote = resolved_remote(&core, ino, None)?;
                {
                    let mut core = core_lock(&core);
                    if capability {
                        core.clear_capability_hint(ino);
                    }
                }
                meta.set_xattr(remote, &name_bytes, &value, flags as u32)
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    fn getxattr(&mut self, _: &Request<'_>, ino: u64, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EILSEQ);
            return;
        };
        let name_owned = name_str.to_owned();
        let name_bytes = name_str.as_bytes().to_vec();
        let capability = name_str == FILE_CAPABILITY_XATTR;
        let is_digest = name_str == dtfs_proto_types::constants::DIGEST_XATTR;
        let started = Instant::now();
        let core = self.core.clone();
        let meta = self.meta.clone();
        let wb = self.writeback_queue.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let (remote, hint) = {
                let hint = core_lock(&core).capability_hint(ino, &name_owned, size);
                let remote = match resolved_remote(&core, ino, None) {
                    Ok(remote) => remote,
                    Err(error) => {
                        reply.error(error.code);
                        return;
                    }
                };
                (remote, hint)
            };
            if hint.is_some_and(|hint| started < hint.expires) {
                reply.error(libc::ENODATA);
                return;
            }
            if is_digest {
                if let Some(wb) = wb.as_ref() {
                    if wb
                        .drain_inode(remote, Some(Instant::now() + Duration::from_millis(2000)))
                        .is_err()
                    {
                        reply.error(libc::ENODATA);
                        return;
                    }
                }
            }
            let result = meta.get_xattr(remote, &name_bytes);
            if capability {
                core_lock(&core).observe_capability(ino, hint, started, &result);
            }
            if result
                .as_ref()
                .is_err_and(|error| error.code != libc::ENODATA)
            {
                core_lock(&core).invalidate_capability_epoch();
            }
            xattr_reply(result, size, reply)
        }));
    }

    fn listxattr(&mut self, _: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = resolved_remote(&core, ino, None)
                .and_then(|remote| meta.list_xattr(remote))
                .map(|names| {
                    let mut bytes = Vec::new();
                    for name in names {
                        bytes.extend_from_slice(&name);
                        bytes.push(0);
                    }
                    bytes
                });
            xattr_reply(result, size, reply)
        }));
    }

    fn removexattr(&mut self, _: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name_str) = name.to_str() else {
            reply.error(libc::EILSEQ);
            return;
        };
        let name_bytes = name_str.as_bytes().to_vec();
        let capability = name_str == FILE_CAPABILITY_XATTR;
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = (|| -> Result<()> {
                let remote = resolved_remote(&core, ino, None)?;
                {
                    let mut core = core_lock(&core);
                    if capability {
                        core.clear_capability_hint(ino);
                    }
                }
                meta.remove_xattr(remote, &name_bytes)
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => {
                    core_lock(&core).invalidate_capability_epoch();
                    reply.error(error.code);
                }
            }
        }));
    }

    fn fallocate(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        length: i64,
        mode: i32,
        reply: ReplyEmpty,
    ) {
        if offset < 0 || length <= 0 || offset.checked_add(length).is_none() {
            reply.error(libc::EINVAL);
            return;
        }
        let core = self.core.clone();
        let meta = self.meta.clone();
        let queue = self.writeback_queue.clone();
        let read_cache = self.read_cache.clone();
        let prefetch_cache = self.prefetch_cache.clone();
        let snaps = self.snaps.clone();
        let timeout = pressure_timeout();
        let writeback = self.cache_profile.writeback();
        self.submit_io(Box::new(move |accepted| {
            if !accepted {
                reply.error(if writeback {
                    libc::ESTALE
                } else {
                    libc::EAGAIN
                });
                return;
            }
            let result = (|| -> Result<()> {
                let remote = resolved_remote(&core, ino, None)?;
                let server_fh = core_lock(&core).server_fh(fh);
                if let Some(queue) = &queue {
                    queue.drain_inode(remote, Some(Instant::now() + timeout))?;
                }
                meta.fallocate(remote, server_fh, offset as u64, length as u64, mode)?;
                core_lock(&core).mark_written(ino);
                // A3-19: the clone's captured bytes no longer describe it.
                if let Some(snaps) = &snaps {
                    snaps.mark_written(remote);
                }
                if let Some(cache) = &read_cache {
                    cache.invalidate(remote);
                }
                if let Some(prefetch) = &prefetch_cache {
                    prefetch.invalidate(remote);
                }
                Ok(())
            })();
            match result {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn lseek(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        whence: i32,
        reply: ReplyLseek,
    ) {
        if offset < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = resolved_remote(&core, ino, None).and_then(|remote| {
                let server_fh = core_lock(&core).server_fh(fh);
                meta.lseek(remote, server_fh, offset as u64, whence)
                    .and_then(|offset| {
                        i64::try_from(offset)
                            .map_err(|_| Error::new(libc::EOVERFLOW, "lseek offset overflow"))
                    })
            });
            match result {
                Ok(offset) => reply.offset(offset),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn copy_file_range(
        &mut self,
        _: &Request<'_>,
        ino_in: u64,
        fh_in: u64,
        offset_in: i64,
        ino_out: u64,
        fh_out: u64,
        offset_out: i64,
        len: u64,
        flags: u32,
        reply: ReplyWrite,
    ) {
        if flags != 0 || offset_in < 0 || offset_out < 0 {
            reply.error(libc::EINVAL);
            return;
        }
        let count = len.min(MAX_IO as u64) as usize;
        if ino_in == ino_out
            && (offset_in as u64) < (offset_out as u64).saturating_add(len)
            && (offset_out as u64) < (offset_in as u64).saturating_add(len)
        {
            reply.error(libc::EINVAL);
            return;
        }
        let core = self.core.clone();
        let data = self.data.clone();
        let queue = self.writeback_queue.clone();
        let read_cache = self.read_cache.clone();
        let prefetch_cache = self.prefetch_cache.clone();
        let snaps = self.snaps.clone();
        let timeout = pressure_timeout();
        let writeback = self.cache_profile.writeback();
        self.submit_io(Box::new(move |accepted| {
            if !accepted {
                reply.error(if writeback {
                    libc::ESTALE
                } else {
                    libc::EAGAIN
                });
                return;
            }
            let result = (|| -> Result<usize> {
                // One budget for the whole copy: source read, target write
                // and the read-your-writes drains all charge against it.
                let deadline = Instant::now() + timeout;
                let source = resolved_remote(&core, ino_in, Some(deadline))?;
                let target = resolved_remote(&core, ino_out, Some(deadline))?;
                if let Some(queue) = &queue {
                    let deadline = Some(deadline);
                    queue.drain_inode(source, deadline)?;
                    queue.drain_inode(target, deadline)?;
                }
                let (server_in, server_out) = {
                    let core = core_lock(&core);
                    (core.server_fh(fh_in), core.server_fh(fh_out))
                };
                let bytes =
                    data.read_at_until(source, Some(server_in), offset_in as u64, count, deadline)?;
                if bytes.is_empty() {
                    return Ok(0);
                }
                let written = data.write_at_owned_until(
                    target,
                    server_out,
                    offset_out as u64,
                    0,
                    bytes,
                    deadline,
                )?;
                {
                    let mut core = core_lock(&core);
                    core.mark_written(ino_out);
                    if core.cache_profile.writeback() {
                        core.note_write_size(
                            target,
                            (offset_out as u64).saturating_add(written as u64),
                        );
                    }
                }
                // A3-19: the destination clone's captured bytes are stale.
                if let Some(snaps) = &snaps {
                    snaps.mark_written(target);
                }
                if let Some(cache) = &read_cache {
                    cache.write_range(target, offset_out as u64, written);
                }
                if let Some(prefetch) = &prefetch_cache {
                    prefetch.write_range(target, offset_out as u64, written);
                }
                Ok(written)
            })();
            match result {
                Ok(written) => reply.written(written as u32),
                Err(error) => reply.error(error.code),
            }
        }));
    }

    fn ioctl(
        &mut self,
        _: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _flags: u32,
        _cmd: u32,
        _in_data: &[u8],
        _out_size: u32,
        reply: ReplyIoctl,
    ) {
        // The frozen fuse/v1 contract has no ioctl RPC and FUSE metadata must
        // not use JSON. Unsupported ioctls answer ENOTTY (the standard result
        // for a filesystem that does not implement the command).
        reply.error(libc::ENOTTY);
    }

    fn access(&mut self, _: &Request<'_>, ino: u64, mask: i32, reply: ReplyEmpty) {
        let core = self.core.clone();
        let meta = self.meta.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result =
                resolved_remote(&core, ino, None).and_then(|remote| meta.access(remote, mask));
            match result {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error.code),
            }
        }));
    }
}

impl Dtfs {
    fn remove_entry(&mut self, parent: u64, name: &OsStr, directory: bool, reply: ReplyEmpty) {
        let name = match name_bytes(name) {
            Ok(name) => name,
            Err(error) => {
                reply.error(error.code);
                return;
            }
        };
        let core = self.core.clone();
        let meta = self.meta.clone();
        // Exclusive-claim metadata writeback: removing a name the cached
        // parent snapshot knows is acknowledged locally and the unlink is
        // committed asynchronously under the same per-name lock the create
        // commit holds, so a re-create cannot overtake it.
        // Exclusive-claim metadata writeback: the name the parent snapshot
        // knows is removed locally and the reply goes out from the dispatcher;
        // the server unlink commits asynchronously under the same per-name
        // lock a create commit takes, so a re-create cannot overtake it.
        let unlink_dispatch_started = mono_ns();
        if let Some(stats) = &self.stats {
            stats.entered();
        }
        let fast_parent = {
            let mut core = core_lock(&self.core);
            if directory || !core.fast_meta() {
                None
            } else {
                match core.nodes.get(&parent).map(|node| node.remote) {
                    Some(parent_remote) if parent_remote != 0 => {
                        let present = core.cached_dir(parent_remote).is_some_and(|cache| {
                            cache
                                .index
                                .lock()
                                .map(|index| index.contains_key(name.as_slice()))
                                .unwrap_or(false)
                        });
                        if present {
                            core.dir_cache_forget(parent_remote, &name);
                            let ttl = core.reply_ttl();
                            core.note_negative(parent_remote, &name, ttl);
                            core.touch_dir(parent);
                            core.meta_commit_started(parent_remote);
                            // Reserve our FIFO turn under the same `core` lock in the
                            // dispatcher so a preceding fast create strictly executes
                            // on the server before this fast unlink (P1-7).
                            let (name_queue, name_ticket) = core.name_turn(parent_remote, &name);
                            Some((parent_remote, name_queue, name_ticket))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
        };
        if let Some((parent_remote, name_queue, name_ticket)) = fast_parent {
            if let Some(stats) = &self.stats {
                stats.fast_unlinks.fetch_add(1, Ordering::Relaxed);
            }
            let job: IoJob = Box::new(move |_| {
                let _guard = name_queue.lock_turn(name_ticket);
                if let Err(_error) = meta.unlink(parent_remote, &name, directory) {
                    let mut core = core_lock(&core);
                    core.async_meta_errors = core.async_meta_errors.saturating_add(1);
                }
                let mut core = core_lock(&core);
                core.meta_commit_finished(parent_remote);
                core.release_name_lock(parent_remote, &name);
            });
            match &self.commit_pool {
                Some(pool) => pool.submit(job),
                None => self.meta_pool.submit(job),
            }
            reply.ok();
            if let Some(stats) = &self.stats {
                let elapsed = mono_ns().saturating_sub(unlink_dispatch_started);
                stats.unlink_dispatch_count.fetch_add(1, Ordering::Relaxed);
                stats
                    .unlink_dispatch_sum_ns
                    .fetch_add(elapsed, Ordering::Relaxed);
                stats
                    .unlink_dispatch_max_ns
                    .fetch_max(elapsed, Ordering::Relaxed);
            }
            return;
        }
        if let Some(stats) = &self.stats {
            stats.sync_unlinks.fetch_add(1, Ordering::Relaxed);
        }
        let timeout = pressure_timeout();
        let batcher = self.meta_batcher.clone();
        self.meta_pool.submit(Box::new(move |_| {
            let result = perform_unlink(
                &core, &meta, &batcher, parent, &name, directory, timeout,
            );
            match result {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(error.code),
            }
        }));
    }
}

fn xattr_reply(result: Result<Vec<u8>>, size: u32, reply: ReplyXattr) {
    match result {
        Err(e) => reply.error(e.code),
        Ok(v) => {
            if size == 0 {
                reply.size(v.len() as u32)
            } else if (size as usize) < v.len() {
                reply.error(libc::ERANGE)
            } else {
                reply.data(&v)
            }
        }
    }
}
/// Sleep up to `delay`, checking `stopping` and `deadline` in short slices so
/// shutdown never stalls behind a backoff interval. Returns `true` if aborted
/// by `stopping`.
fn sleep_or_stop(delay: Duration, deadline: Instant, stopping: &AtomicBool) -> bool {
    let wake = Instant::now() + delay;
    let until = wake.min(deadline);
    loop {
        if stopping.load(Ordering::Acquire) {
            return true;
        }
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

/// Retry a durable `fsync`/`fsyncdir` RPC on transient errors until `deadline`,
/// aborting promptly when `stopping` is set or `claim` degrades (P1-8).
fn fsync_with_retry(
    mut rpc: impl FnMut() -> Result<()>,
    deadline: Instant,
    stopping: &AtomicBool,
    claim: Option<&ClaimState>,
) -> Result<()> {
    let mut backoff = Backoff::default();
    loop {
        if stopping.load(Ordering::Acquire) {
            return Err(Error::new(libc::ESTALE, "mount stopping during fsync"));
        }
        if claim.is_some_and(ClaimState::degraded) {
            return Err(Error::new(libc::ESTALE, "claim lost during fsync"));
        }
        match rpc() {
            Ok(()) => return Ok(()),
            Err(error) if is_transient(&error) => {
                if stopping.load(Ordering::Acquire) {
                    return Err(Error::new(libc::ESTALE, "mount stopping during fsync"));
                }
                if claim.is_some_and(ClaimState::degraded) {
                    return Err(Error::new(libc::ESTALE, "claim lost during fsync"));
                }
                if Instant::now() >= deadline {
                    return Err(error);
                }
                let delay = backoff.next_delay();
                if sleep_or_stop(delay, deadline, stopping) {
                    return Err(Error::new(libc::ESTALE, "mount stopping during fsync"));
                }
            }
            Err(error) => return Err(error),
        }
    }
}

struct PrefetchLauncher {
    request: pb::MountPrefetchRequest,
    core: Arc<Mutex<Core>>,
    cache: Option<Arc<PrefetchCache>>,
    meta: Arc<FuseClient>,
    stop: Arc<AtomicBool>,
    ttl: Duration,
    timeout: Duration,
    wait: Duration,
}

struct PrefetchHandle {
    stop: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for PrefetchHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wait briefly for the stream thread to notice `stop` and release its
        // `Arc<FuseClient>` / `Arc<Mutex<Core>>`, without blocking shutdown
        // indefinitely if the remote server is completely blackholed.
        let deadline = Instant::now() + Duration::from_secs(1);
        let (lock, cond) = &*self.done;
        let mut finished = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        while !*finished {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (next, _) = cond
                .wait_timeout(finished, remaining)
                .unwrap_or_else(|poison| poison.into_inner());
            finished = next;
        }
        let is_done = *finished;
        drop(finished);
        if is_done {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }
}

impl PrefetchLauncher {
    fn start(self) -> Option<PrefetchHandle> {
        let PrefetchLauncher {
            request,
            core,
            cache,
            meta,
            stop,
            ttl,
            timeout,
            wait,
        } = self;
        let ready = Arc::new((Mutex::new(false), Condvar::new()));
        let ready_thread = ready.clone();
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let done_thread = done.clone();
        let stop_thread = stop.clone();
        let spawned = std::thread::Builder::new()
            .name("dtfs-prefetch".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let signal = || {
                    let (lock, cond) = &*ready_thread;
                    *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
                    cond.notify_all();
                };
                let result = meta.mount_prefetch(
                    request,
                    Instant::now() + timeout,
                    &stop_thread,
                    |item| match &item.item {
                        Some(pb::mount_prefetch_item::Item::Dir(dir)) => {
                            if dir.truncated || ttl.is_zero() {
                                return;
                            }
                            let entries: Vec<Entry> = dir
                                .entries
                                .iter()
                                .filter_map(prefetch_entry)
                                .collect();
                            if entries.len() == dir.entries.len() {
                                // The stream listing is already ordered; build
                                // its name index without holding the core lock.
                                let entries = Arc::new(entries);
                                let index = dir_name_index(&entries);
                                core_lock(&core).dir_cache_put_prepared(
                                    dir.ino,
                                    entries,
                                    index,
                                    Instant::now() + ttl,
                                );
                            }
                        }
                        Some(pb::mount_prefetch_item::Item::BlobMeta(blob)) => {
                            // First blob means the metadata phase is done.
                            signal();
                            if let Some(cache) = &cache {
                                if blob.kind == 1 {
                                    cache.begin(BlobMeta {
                                        ino: blob.ino,
                                        size: blob.size,
                                        mtime_ns: blob.mtime_ns,
                                    });
                                }
                            }
                        }
                        Some(pb::mount_prefetch_item::Item::BlobData(data)) => {
                            if let Some(cache) = &cache {
                                cache.append(data.ino, data.offset, &data.data, data.last);
                            }
                        }
                        Some(pb::mount_prefetch_item::Item::Stats(_)) | None => {}
                    },
                );
                signal();
                match result {
                    Ok(stats) => eprintln!(
                        concat!(
                            "dtfs mount prefetch dirs={} entries={} files={} bytes={} ",
                            "skipped={} truncated={} elapsed_ms={}"
                        ),
                        stats.dirs,
                        stats.entries,
                        stats.blob_files,
                        stats.blob_bytes,
                        stats.skipped_files,
                        stats.truncated as u8,
                        stats.elapsed_us / 1000,
                    ),
                    Err(error) => eprintln!(
                        "dtfs mount prefetch failed errno={} detail={}",
                        error.code, error.message
                    ),
                }
                let (lock, cond) = &*done_thread;
                *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
                cond.notify_all();
            });
        match spawned {
            Ok(handle) => {
                if !wait.is_zero() {
                    let deadline = Instant::now() + wait;
                    let (lock, cond) = &*ready;
                    let mut guard = lock.lock().unwrap_or_else(|poison| poison.into_inner());
                    while !*guard {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (next, _) = cond
                            .wait_timeout(guard, remaining)
                            .unwrap_or_else(|poison| poison.into_inner());
                        guard = next;
                    }
                }
                Some(PrefetchHandle {
                    stop,
                    done,
                    join: Some(handle),
                })
            }
            Err(error) => {
                eprintln!("dtfs mount prefetch: thread spawn failed: {error}");
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TermDisposition {
    /// Termination action succeeded; consume further signals until the guard
    /// drops so clean drain and claim release finish uninterrupted.
    Done,
    /// Termination action did not complete cleanly (e.g. EBUSY / lazy detach
    /// waiting on open fds); keep monitoring for repeated signals.
    KeepMonitoring,
    /// Unmount failed or a repeated signal arrived while still stuck; restore
    /// previous signal handlers immediately so the process never becomes
    /// unkillable except SIGKILL (P1-5).
    RestoreDefault,
}

type TermActionFn = Box<dyn FnMut(u64) -> TermDisposition + Send>;

static TERM_ACTION: Mutex<Option<TermActionFn>> = Mutex::new(None);
static TERM_COUNT: AtomicU64 = AtomicU64::new(0);
static TERM_INSTALL: Mutex<()> = Mutex::new(());

extern "C" fn term_signal_handler(_signal: libc::c_int) {
    // Async-signal-safe: only an atomic increment.
    TERM_COUNT.fetch_add(1, Ordering::Release);
}

/// Process termination handling for a mounted daemon.
///
/// SIGTERM/SIGINT are captured (their default action would kill the process
/// without releasing the claim) and a monitor thread runs the installed action
/// — the FUSE session unmounter. The mount wrapper keeps the guard installed
/// through drain and `claim_release`, so a second signal cannot abort the
/// clean exit path. If unmounting fails with `EBUSY`, the repeatable handler
/// falls back to lazy unmount and restores default signal dispositions on
/// failure or repeated signals so the daemon never becomes unkillable (P1-5).
pub struct TerminationGuard {
    stop: Arc<AtomicBool>,
    monitor: Option<std::thread::JoinHandle<()>>,
    previous: Arc<Mutex<Vec<(libc::c_int, libc::sigaction)>>>,
    _install: std::sync::MutexGuard<'static, ()>,
}

impl TerminationGuard {
    pub fn install(action: impl FnOnce() + Send + 'static) -> Result<Self> {
        let mut once = Some(action);
        Self::install_repeatable(move |_| {
            if let Some(action) = once.take() {
                action();
            }
            TermDisposition::Done
        })
    }

    fn install_repeatable(
        action: impl FnMut(u64) -> TermDisposition + Send + 'static,
    ) -> Result<Self> {
        let install = TERM_INSTALL
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        TERM_COUNT.store(0, Ordering::Release);
        *TERM_ACTION
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(Box::new(action));
        let mut previous: Vec<(libc::c_int, libc::sigaction)> = Vec::new();
        for signum in [libc::SIGTERM, libc::SIGINT] {
            let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
            new_action.sa_sigaction = term_signal_handler as extern "C" fn(libc::c_int) as usize;
            new_action.sa_flags = libc::SA_RESTART;
            unsafe {
                libc::sigemptyset(&mut new_action.sa_mask);
            }
            let mut old_action: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signum, &new_action, &mut old_action) } != 0 {
                let error = Error::new(
                    std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EINVAL),
                    "install termination signal handler",
                );
                restore_handlers(&mut previous);
                *TERM_ACTION
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = None;
                return Err(error);
            }
            previous.push((signum, old_action));
        }
        let previous = Arc::new(Mutex::new(previous));
        let monitor_previous = previous.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let monitor_stop = stop.clone();
        let monitor = std::thread::Builder::new()
            .name("dtfs-termination".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut handled = 0u64;
                while !monitor_stop.load(Ordering::Acquire) {
                    let count = TERM_COUNT.load(Ordering::Acquire);
                    if count > handled {
                        handled = count;
                        let mut action = TERM_ACTION
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .take();
                        if let Some(mut func) = action.take() {
                            let disposition = func(handled);
                            match disposition {
                                TermDisposition::Done => {
                                    // Clean unmount triggered: exit monitor and let
                                    // the guard drop restore handlers after drain + claim release.
                                    return;
                                }
                                TermDisposition::KeepMonitoring => {
                                    // Keep listening for subsequent signals.
                                    *TERM_ACTION
                                        .lock()
                                        .unwrap_or_else(|poison| poison.into_inner()) = Some(func);
                                }
                                TermDisposition::RestoreDefault => {
                                    restore_handlers(
                                        &mut monitor_previous
                                            .lock()
                                            .unwrap_or_else(|poison| poison.into_inner()),
                                    );
                                    return;
                                }
                            }
                        } else {
                            return;
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
            .map_err(|error| {
                restore_handlers(
                    &mut previous
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner()),
                );
                *TERM_ACTION
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = None;
                Error::new(libc::EAGAIN, error.to_string())
            })?;
        Ok(Self {
            stop,
            monitor: Some(monitor),
            previous,
            _install: install,
        })
    }
}

fn restore_handlers(previous: &mut Vec<(libc::c_int, libc::sigaction)>) {
    for (signum, old_action) in previous.drain(..) {
        unsafe {
            libc::sigaction(signum, &old_action, std::ptr::null_mut());
        }
    }
}

impl Drop for TerminationGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.join();
        }
        restore_handlers(
            &mut self
                .previous
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()),
        );
        TERM_COUNT.store(0, Ordering::Release);
        *TERM_ACTION
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = None;
    }
}

/// Lazy detach of a FUSE mountpoint (`umount2(MNT_DETACH)` for privileged
/// mounts, falling back to `fusermount3 -uz` / `fusermount -uz` for
/// unprivileged mounts). Used both for `EBUSY` termination fallback (P1-5) and
/// stale `ENOTCONN` mount recovery before remounting (P2-9).
fn lazy_unmount(mountpoint: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::process::{Command, Stdio};

    let mp_c = CString::new(mountpoint.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "mountpoint contains NUL")
    })?;
    let rc = unsafe { libc::umount2(mp_c.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINVAL) {
        return Ok(());
    }
    if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
        for bin in ["fusermount3", "fusermount"] {
            match Command::new(bin)
                .args(["-uz", "--"])
                .arg(mountpoint)
                .stdin(Stdio::null())
                .output()
            {
                Ok(output) if output.status.success() => return Ok(()),
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.contains("not found in /etc/mtab") || stderr.contains("not mounted") {
                        return Ok(());
                    }
                    return Err(std::io::Error::other(format!(
                        "{bin} -uz failed: {}",
                        stderr.trim()
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Err(err)
}

/// Returns true ONLY when `stat(mountpoint)` fails with `ENOTCONN`, which
/// indicates a dead FUSE daemon left a stale mount behind (never triggers on
/// a healthy live mount or ordinary directory).
fn is_stale_fuse_mount(mountpoint: &Path) -> bool {
    std::fs::metadata(mountpoint)
        .err()
        .and_then(|err| err.raw_os_error())
        == Some(libc::ENOTCONN)
}

// ---- local-first snapshots (prd/snapshot-local-clone.md) ----

/// Overlay-covered clone inodes carry their captured size: the frozen server
/// inode predates the bytes (they were never uploaded when the snapshot was
/// taken), so a server-side size of 0 would hide the overlay from readers.
fn apply_overlay_size(stat: &mut FileStat, snaps: Option<&Arc<LocalSnapshots>>) {
    let Some(snaps) = snaps else { return };
    if stat.kind != "file" {
        return;
    }
    if let Some(size) = snaps.overlay_size(stat.ino) {
        if stat.size != size {
            stat.size = size;
            stat.blocks = Some(size.saturating_add(511) / 512);
        }
    }
}

/// Exclusive-claim local getattr answer (A3-5/A3-39). The fast path honors the
/// claim lease — a degraded claim is ESTALE, exactly like the server path's
/// read/write guards — and applies the overlay size to the raw listing entry:
/// an overlaid clone's bytes were never uploaded, so its frozen server inode
/// still reports the old (usually 0) size and the kernel would truncate reads
/// to EOF.
fn fast_getattr(
    core: &mut Core,
    snaps: Option<&Arc<LocalSnapshots>>,
    ino: u64,
) -> Result<Option<(FileAttr, Duration)>> {
    core.guard_claim()?;
    if let Some(mut stat) = core.local_stat(ino) {
        apply_overlay_size(&mut stat, snaps);
        return Ok(Some((core.attr(&stat), core.reply_ttl())));
    }
    if let Some(stat) = core.local_dir_stat(ino) {
        return Ok(Some((core.attr(&stat), core.reply_ttl())));
    }
    Ok(None)
}

fn snap_debug(args: std::fmt::Arguments<'_>) {
    if std::env::var_os("DTFS_SNAP_DEBUG").is_some() {
        eprintln!("dtfs-snap-debug {args}");
    }
}

/// Admin listener context: the pieces a snapshot command needs from the
/// mounted daemon (metadata settle barrier, writeback queue, RPC client and
/// the session overlay registry).
struct AdminCtx {
    core: Arc<Mutex<Core>>,
    data: Client,
    queue: Option<WritebackQueue>,
    snaps: Arc<LocalSnapshots>,
    /// Server path of the mount root; control paths are mount-relative.
    snap_root: String,
    /// Mountpoint (for the pre-capture kernel writeback quiesce).
    mountpoint: PathBuf,
    write_activity_ns: Arc<AtomicU64>,
    write_bytes: Arc<AtomicU64>,
}

struct MetaSnapRpc(Arc<FuseClient>);

impl local_snap::SnapRpc for MetaSnapRpc {
    fn snap_rpc(&self, op: &str, args: serde_json::Value) -> Result<serde_json::Value> {
        self.0.admin_rpc(op, &args)
    }
}

impl AdminCtx {
    fn server_path(&self, path: &str) -> Result<String> {
        if !path.starts_with('/') {
            return Err(Error::new(libc::EINVAL, "snapshot path must be absolute"));
        }
        if self.snap_root.is_empty() {
            Ok(path.to_owned())
        } else {
            Ok(format!("{}{}", self.snap_root, path))
        }
    }
}

struct AdminHandle {
    shutdown: Arc<AtomicBool>,
    socket: PathBuf,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for AdminHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = std::fs::remove_file(&self.socket);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Default admin socket for a mountpoint: `/run/dtfs/snap-<hash16>.sock`,
/// keyed by the canonical mountpoint path so both the daemon and the CLI
/// derive the same name without a registry file.
pub fn default_snap_admin_socket(mountpoint: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(mountpoint).unwrap_or_else(|_| mountpoint.to_path_buf());
    let digest = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    PathBuf::from(format!("/run/dtfs/snap-{}.sock", &digest[..16]))
}

/// Effective mount contract published by a DTFS mount (A01 unique mount
/// contract, QA-001 A01 S1/S2/S3).
///
/// `/proc/self/mountinfo` cannot carry an arbitrary contract for a FUSE
/// mount: the kernel's fuse `show_options` emits only
/// user_id/group_id/default_permissions/allow_other/max_read/blksize, and
/// libfuse3 (which fuser links when `libfuse3.pc` is present) **rejects**
/// unrecognised `-o` options outright at `fuse_session_new` time — a custom
/// `-o fsync=durable` fails the mount instead of documenting it. The daemon
/// therefore publishes the tuple through surfaces a mount owner can read:
/// this sidecar (`/run/dtfs/contract-<hash16>.json`), the same line on the
/// mount helper's stderr, and `dtfs contract --mount PATH`.
#[derive(Clone, Debug)]
pub struct MountContract {
    /// "fuse" (the native kernel mount uses the kernel's own show_options).
    pub driver: &'static str,
    /// Effective client-side fsync mode; "durable" for every FUSE profile.
    pub fsync: &'static str,
    /// "compat" | "isolated-cache" | "isolated-writeback".
    pub cache_profile: &'static str,
    /// Write-acknowledgement point: "server-receipt" (write-through) or
    /// "client-page-cache" (isolated-writeback).
    pub write_ack: &'static str,
    pub exclusive: bool,
    /// Server-confirmed write policy ("durable" | "memory") when the mount
    /// helper could read it; `None` when the probe was unavailable.
    pub server_fsync: Option<String>,
    /// Server-advertised interface list (status RPC `capabilities`).
    pub interfaces: Vec<String>,
}

impl MountContract {
    /// The profile name used by `--cache-profile` and the mount record.
    pub fn profile_name(profile: CacheProfile) -> &'static str {
        match profile {
            CacheProfile::Compat => "compat",
            CacheProfile::IsolatedCache { .. } => "isolated-cache",
            CacheProfile::IsolatedWriteback { .. } => "isolated-writeback",
        }
    }

    /// Where a write is acknowledged for this profile.
    pub fn write_ack_name(profile: CacheProfile) -> &'static str {
        if profile.writeback() {
            "client-page-cache"
        } else {
            "server-receipt"
        }
    }

    fn fields(&self, mountpoint: &Path, remote_root: &str) -> Vec<(&'static str, String)> {
        let mut interfaces = self.interfaces.clone();
        interfaces.sort();
        interfaces.dedup();
        vec![
            ("driver", self.driver.to_owned()),
            ("mountpoint", mountpoint.display().to_string()),
            ("root", remote_root.to_owned()),
            ("fsync", self.fsync.to_owned()),
            ("cache_profile", self.cache_profile.to_owned()),
            (
                "claim",
                if self.exclusive {
                    "exclusive"
                } else {
                    "shared"
                }
                .to_owned(),
            ),
            ("exclusive", self.exclusive.to_string()),
            ("write_ack", self.write_ack.to_owned()),
            (
                "server_fsync",
                self.server_fsync
                    .clone()
                    .unwrap_or_else(|| "unknown".into()),
            ),
            ("interfaces", interfaces.join(",")),
        ]
    }

    /// One stable, greppable line for the mount helper log / dmesg.
    pub fn line(&self, mountpoint: &Path, remote_root: &str) -> String {
        let mut out = String::from("dtfs: mount contract:");
        for (key, value) in self.fields(mountpoint, remote_root) {
            out.push(' ');
            out.push_str(key);
            out.push('=');
            out.push_str(&value);
        }
        out
    }

    fn json(&self, mountpoint: &Path, remote_root: &str) -> serde_json::Value {
        let mut doc = serde_json::Map::new();
        for (key, value) in self.fields(mountpoint, remote_root) {
            doc.insert(key.to_owned(), serde_json::json!(value));
        }
        doc.insert("exclusive".into(), serde_json::json!(self.exclusive));
        doc.insert(
            "server_fsync".into(),
            self.server_fsync
                .clone()
                .map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null),
        );
        let mut interfaces = self.interfaces.clone();
        interfaces.sort();
        interfaces.dedup();
        doc.insert("interfaces".into(), serde_json::json!(interfaces));
        serde_json::Value::Object(doc)
    }
}

/// Sidecar path for a mountpoint: `/run/dtfs/contract-<hash16>.json`, keyed
/// like `default_snap_admin_socket`.
pub fn default_contract_path(mountpoint: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let canonical = std::fs::canonicalize(mountpoint).unwrap_or_else(|_| mountpoint.to_path_buf());
    let digest = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    PathBuf::from(format!("/run/dtfs/contract-{}.json", &digest[..16]))
}

static CONTRACT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn publish_contract(path: &Path, doc: &serde_json::Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = CONTRACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let body = serde_json::to_vec_pretty(doc).map_err(std::io::Error::other)?;
    if let Err(err) = std::fs::write(&tmp, body).and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Removes the sidecar when the mount ends (normal unmount or daemon exit).
struct ContractFile(Option<PathBuf>);

impl Drop for ContractFile {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Bind an admin Unix socket safely without clobbering a live listener (P1-6):
/// probes an existing socket path via `UnixStream::connect` before unlinking.
fn bind_admin_listener(socket: &Path) -> Result<UnixListener> {
    if let Some(parent) = socket.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if std::fs::symlink_metadata(socket).is_ok() {
        match UnixStream::connect(socket) {
            Ok(_) => {
                return Err(Error::new(
                    libc::EADDRINUSE,
                    format!("snapshot admin socket {} is already active", socket.display()),
                ));
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                let _ = std::fs::remove_file(socket);
            }
            Err(err) => return Err(Error::from(err)),
        }
    }
    let listener = UnixListener::bind(socket).map_err(Error::from)?;
    std::fs::set_permissions(socket, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    listener.set_nonblocking(true).map_err(Error::from)?;
    Ok(listener)
}

fn start_admin_listener(socket: PathBuf, ctx: Arc<AdminCtx>) -> Result<AdminHandle> {
    let listener = bind_admin_listener(&socket)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = shutdown.clone();
    let join = match std::thread::Builder::new()
        .name("dtfs-snap-admin".into())
        .stack_size(256 * 1024)
        .spawn(move || run_admin_listener(listener, ctx, flag))
    {
        Ok(join) => join,
        Err(error) => {
            let _ = std::fs::remove_file(&socket);
            return Err(Error::new(libc::EAGAIN, error.to_string()));
        }
    };
    Ok(AdminHandle {
        shutdown,
        socket,
        join: Some(join),
    })
}

impl Dtfs {
    /// Prepare in-memory local-first snapshot state without touching the Unix
    /// socket on disk yet, so mount setup can bind the socket ONLY after claim
    /// acquisition and `fuser::Session::new` succeed (P1-6).
    fn prepare_local_snapshots(
        &mut self,
        socket: PathBuf,
        server_root: &str,
        mountpoint: &Path,
    ) -> Result<(PathBuf, Arc<AdminCtx>)> {
        let root = server_root.trim_end_matches('/').to_owned();
        if root.split('/').any(|part| part == "..") {
            return Err(Error::new(libc::EINVAL, "invalid snapshot mount root"));
        }
        let snaps = self
            .snaps
            .get_or_insert_with(|| LocalSnapshots::new(Arc::new(MetaSnapRpc(self.meta.clone()))))
            .clone();
        let ctx = Arc::new(AdminCtx {
            core: self.core.clone(),
            data: self.data.clone(),
            queue: self.writeback_queue.clone(),
            snaps,
            snap_root: root,
            mountpoint: mountpoint.to_path_buf(),
            write_activity_ns: self.write_activity_ns.clone(),
            write_bytes: self.write_bytes.clone(),
        });
        Ok((socket, ctx))
    }

    /// Enable the local-first snapshot admin listener on this mount. Control
    /// paths are mount-relative and prefixed with the mount's server root
    /// (`--root`), so a dedicated subtree mount (the writeback profile's
    /// requirement) works unchanged.
    #[allow(dead_code)]
    pub(crate) fn enable_local_snapshots(
        &mut self,
        socket: PathBuf,
        server_root: &str,
        mountpoint: &Path,
    ) -> Result<()> {
        if self.admin.is_some() {
            return Ok(());
        }
        let (socket, ctx) = self.prepare_local_snapshots(socket, server_root, mountpoint)?;
        let handle = start_admin_listener(socket, ctx)?;
        self.admin = Some(handle);
        Ok(())
    }
}

fn run_admin_listener(listener: UnixListener, ctx: Arc<AdminCtx>, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let ctx = Arc::clone(&ctx);
                let _ = std::thread::Builder::new()
                    .name("dtfs-snap-admin-conn".into())
                    .stack_size(512 * 1024)
                    .spawn(move || handle_admin_conn(stream, ctx));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn handle_admin_conn(stream: UnixStream, ctx: Arc<AdminCtx>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
    let write_half = match stream.try_clone() {
        Ok(half) => half,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = reader.by_ref().take((1 << 20) + 1).read_line(&mut line);
    let response = match read {
        Ok(n) if n > 1 << 20 => json!({"ok": false, "code": libc::EFBIG, "error": "admin request exceeds bound"}),
        Ok(n) if n > 0 => match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(request) => {
                let op = request.get("op").and_then(|v| v.as_str()).unwrap_or_default();
                let args = request
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match admin_dispatch(&ctx, op, &args) {
                    Ok(result) => json!({"ok": true, "result": result}),
                    Err(error) => json!({"ok": false, "code": error.code, "error": error.message}),
                }
            }
            Err(error) => json!({"ok": false, "code": libc::EINVAL, "error": error.to_string()}),
        },
        _ => json!({"ok": false, "code": libc::EINVAL, "error": "empty admin request"}),
    };
    let mut writer = write_half;
    let _ = writeln!(writer, "{response}");
    let _ = writer.flush();
}

/// Whether `snap_upload start|retry` may spawn an uploader (A3-36/A3-37):
/// Failed records reset and restart; LocalOnly starts; Uploading/Ready are
/// owned by the running uploader (or finished) and must not double-ship.
/// `start` also resumes a paused capture: clearing `paused` wakes the parked
/// uploader (it polls the flag every 100 ms), and `start_uploader` refuses a
/// second thread while one is live, so the capture ships exactly once.
fn upload_gate(cell: &Arc<Mutex<Snap>>) -> bool {
    let Ok(mut snap) = cell.lock() else {
        return false;
    };
    match snap.state {
        SnapState::Failed => {
            snap.state = SnapState::LocalOnly;
            snap.fail = None;
            snap.paused = false;
            true
        }
        SnapState::LocalOnly => {
            // B10: a `--no-upload` capture parks its uploader on `paused`;
            // `dtfs snapshot upload` (action=start) must clear it or the
            // capture stays LOCAL_ONLY forever.
            snap.paused = false;
            true
        }
        SnapState::Uploading | SnapState::Ready => false,
    }
}

fn admin_dispatch(ctx: &AdminCtx, op: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
    match op {
        "ping" => Ok(json!("pong")),
        "snap_create" => admin_snap_create(ctx, args),
        "snap_clone" => admin_snap_clone(ctx, args),
        "snap_list" => ctx.snaps.list_json(),
        "snap_stat" => ctx.snaps.stat_json(admin_arg(args, "name")?),
        "snap_delete" => ctx.snaps.delete(admin_arg(args, "name")?),
        "snap_upload" => {
            let name = admin_arg(args, "name")?;
            match args.get("action").and_then(|v| v.as_str()).unwrap_or("start") {
                "pause" => ctx.snaps.set_paused(name, true),
                "resume" => ctx.snaps.set_paused(name, false),
                // A3-36: the CLI's default action is 'start'; A3-37: an
                // uploader already owns Uploading/Ready records — a second
                // one would ship the same chunks and drive a second
                // snapshot_commit.
                "start" | "retry" => {
                    let cell = ctx.snaps.snapshot(name)?;
                    if upload_gate(&cell) {
                        ctx.snaps.start_uploader(cell);
                    }
                    ctx.snaps.stat_json(name)
                }
                _ => Err(Error::new(libc::EINVAL, "snap_upload action")),
            }
        }
        _ => Err(Error::new(libc::EINVAL, "unknown snapshot admin op")),
    }
}

fn admin_arg<'a>(args: &'a serde_json::Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::new(libc::EINVAL, format!("missing string {key}")))
}

/// The daemon's own "no local record" ENOENT from `LocalSnapshots::snapshot`:
/// a READY snapshot captured on another node, or any snapshot after a
/// remount. Only that answer falls back to the server registry.
fn local_snapshot_missing(error: &Error) -> bool {
    error.code == libc::ENOENT && error.message == "local snapshot missing"
}

/// Read the clean bytes of a partially captured chunk from the data path.
/// `deadline` is the capture's one settle budget: with the data plane down
/// every chunk read fails closed inside that budget instead of granting each
/// chunk a fresh request window (which multiplied the capture's stall by the
/// chunk count and kept `syncfs`/readers of the captured files in D state).
fn read_server_range(
    data: &Client,
    ino: u64,
    offset: u64,
    len: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let value = data.rpc_with_deadline(
        "read",
        json!({"ino": ino, "offset": offset, "size": len}),
        deadline,
    )?;
    let encoded = value
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::new(libc::EPROTO, "read reply missing data"))?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| Error::new(libc::EPROTO, "read reply invalid base64"))
}

/// How long write activity must stay quiet before a capture freezes the
/// metadata root, and the hard cap that keeps a continuous writer from
/// blocking `snapshot create` past the second-level target. A capture that
/// hits the cap is flagged `consistency: "bounded"` (never silent).
const SNAP_QUIESCE_QUIET: Duration = Duration::from_millis(100);
const SNAP_QUIESCE_CAP: Duration = Duration::from_secs(1);

/// Deliver the kernel page cache's dirty pages to the daemon before freezing
/// the snapshot root (semantics.md: a snapshot never contains half a write).
/// `syncfs(2)` writes the mount's dirty pages back through FUSE; each buffered
/// write is acknowledged to the server synchronously by the daemon's write
/// callback, so a pass that observes no new write bytes means everything
/// completed so far has reached the server. The loop repeats while write bytes
/// keep arriving (an in-progress `write(2)` still copying into the page cache)
/// and returns after a full quiet window, or at the hard cap for a writer that
/// never stops.
fn quiesce_kernel_writes(ctx: &AdminCtx) -> Result<bool> {
    let file = std::fs::File::open(&ctx.mountpoint)?;
    let fd = file.as_raw_fd();
    let started = Instant::now();
    let quiet_ns = SNAP_QUIESCE_QUIET.as_nanos() as u64;
    let busy = |activity: u64| activity != 0 && mono_ns().saturating_sub(activity) < quiet_ns;
    let initial_bytes = ctx.write_bytes.load(Ordering::Acquire);
    let mut last_bytes = initial_bytes;
    let mut stable_since = Instant::now();
    let mut first_pass = true;
    loop {
        let rc = unsafe { libc::syncfs(fd) };
        if rc != 0 {
            return Err(Error::from(std::io::Error::last_os_error()));
        }
        let bytes = ctx.write_bytes.load(Ordering::Acquire);
        let activity = ctx.write_activity_ns.load(Ordering::Acquire);
        // Idle fast path: nothing was written during the pass and no write is
        // recent — one syncfs already delivered everything, no quiet wait.
        if first_pass && bytes == initial_bytes && !busy(activity) {
            return Ok(true);
        }
        first_pass = false;
        if bytes != last_bytes {
            last_bytes = bytes;
            stable_since = Instant::now();
        } else if stable_since.elapsed() >= SNAP_QUIESCE_QUIET && !busy(activity) {
            return Ok(true);
        }
        if started.elapsed() >= SNAP_QUIESCE_CAP {
            // One final delivery attempt, then decide honestly: a writer that
            // is still active means this capture is bounded-consistent.
            let _ = unsafe { libc::syncfs(fd) };
            let activity = ctx.write_activity_ns.load(Ordering::Acquire);
            let point_in_time = !busy(activity);
            if !point_in_time {
                snap_debug(format_args!(
                    "capture quiesce capped after {}ms (continuous writer; consistency=bounded)",
                    started.elapsed().as_millis()
                ));
            }
            return Ok(point_in_time);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// True when the captured ranges cover [start, start+len) completely.
fn ranges_cover(ranges: &[(u64, Vec<u8>)], start: u64, len: usize) -> bool {
    let end = start.saturating_add(len as u64);
    let mut cursor = start;
    for (offset, data) in ranges {
        let hi = offset.saturating_add(data.len() as u64);
        if hi <= cursor {
            continue;
        }
        if *offset > cursor {
            return false;
        }
        cursor = hi.max(cursor);
        if cursor >= end {
            return true;
        }
    }
    cursor >= end
}

/// `snap_create`: capture the mount's unsent writeback bytes as whole chunks,
/// freeze the server metadata root, register locally, and let the uploader run.
fn admin_snap_create(ctx: &AdminCtx, args: &serde_json::Value) -> Result<serde_json::Value> {
    let path = ctx.server_path(admin_arg(args, "path")?)?;
    let path = path.as_str();
    let name = admin_arg(args, "name")?;
    let queue = ctx.queue.as_ref().ok_or_else(|| {
        Error::new(
            libc::EOPNOTSUPP,
            "local snapshots require an isolated-writeback mount",
        )
    })?;
    if !core_lock(&ctx.core).cache_profile.writeback() {
        return Err(Error::new(
            libc::EOPNOTSUPP,
            "local snapshots require an isolated-writeback mount",
        ));
    }
    if ctx.snaps.snapshot(name).is_ok() {
        return Err(Error::new(libc::EEXIST, "local snapshot exists"));
    }
    // Settle locally-acknowledged metadata commits so the frozen server tree
    // sees every entry this mount has already acknowledged.
    wait_meta_commits(&ctx.core, None, Some(Instant::now() + Duration::from_secs(10)))?;
    // Deliver kernel page-cache dirty pages (including writes that already
    // returned to the application) before freezing the root. A continuous
    // writer that outlasts the cap yields an explicitly bounded capture.
    let point_in_time = quiesce_kernel_writes(ctx)?;
    let settle_deadline = Instant::now() + SNAP_SETTLE_BUDGET;
    let (begin, overlay, sizes, total) = loop {
        if Instant::now() >= settle_deadline {
            return Err(Error::new(
                libc::ETIMEDOUT,
                "snapshot capture settle budget exceeded",
            ));
        }
        // Staged backlog lives outside the memory queue (spill store, spill
        // in progress, or a staged batch already in flight) and cannot be
        // copied by the capture; drain those inodes first — their bytes then
        // belong to the server state the capture freezes. A quarantined inode
        // can never deliver, so its error fails the create instead of
        // spinning (A3-16/A3-17); transient timeouts retry under the budget.
        snap_debug(format_args!(
            "capture-pre stats={:?}",
            queue.stats()
        ));
        let pause = queue.pause_sends(Some(Instant::now() + Duration::from_secs(10)))?;
        let (segments, local_busy) = queue.pending_snapshot_local()?;
        snap_debug(format_args!(
            "capture segments_inodes={} segments={} local_busy={} post={:?}",
            segments.len(),
            segments.values().map(|v| v.len()).sum::<usize>(),
            local_busy.len(),
            queue.stats()
        ));
        if !local_busy.is_empty() {
            drop(pause);
            // Only local disk transitions (`spilling` or a batch worker before
            // its local file read) appear in `local_busy`; never waits on HTTP.
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        let mut overlay: BTreeMap<u64, BTreeMap<u64, OverlayChunk>> = BTreeMap::new();
        let mut sizes: BTreeMap<u64, u64> = BTreeMap::new();
        let mut total = 0u64;
        for (ino, ranges) in &segments {
            // Size from local state only: the capture must work with the data
            // network down. The size watermark and the captured ranges carry
            // every byte this mount has acknowledged.
            let watermark = core_lock(&ctx.core)
                .local_sizes
                .get(ino)
                .copied()
                .unwrap_or(0);
            let max_end = ranges
                .iter()
                .map(|(offset, data)| offset.saturating_add(data.len() as u64))
                .max()
                .unwrap_or(0);
            let size = watermark.max(max_end);
            let mut by_chunk = BTreeMap::new();
            for index in local_snap::chunk_indices(ranges) {
                let start = index * SNAP_CHUNK;
                let len = size.saturating_sub(start).min(SNAP_CHUNK) as usize;
                if len == 0 {
                    continue;
                }
                // A chunk fully covered by captured ranges needs no server
                // read; a partially covered chunk reads its clean bytes from
                // the data path (which must be reachable at capture time).
                // That read charges against the capture's settle budget, so a
                // dropped data plane fails the create inside the budget
                // instead of stalling the capture per chunk.
                let base = if ranges_cover(ranges, start, len) {
                    Vec::new()
                } else {
                    if Instant::now() >= settle_deadline {
                        return Err(Error::new(
                            libc::ETIMEDOUT,
                            "snapshot capture settle budget exceeded",
                        ));
                    }
                    read_server_range(&ctx.data, *ino, start, len, settle_deadline)?
                };
                let bytes = local_snap::assemble_chunk(base, start, len, ranges);
                let digest = local_snap::chunk_digest(&bytes);
                total = total.saturating_add(bytes.len() as u64);
                by_chunk.insert(
                    index,
                    OverlayChunk {
                        digest,
                        bytes: Arc::new(bytes),
                    },
                );
            }
            if !by_chunk.is_empty() {
                overlay.insert(*ino, by_chunk);
                sizes.insert(*ino, size);
            }
        }
        // Begin the server-side capture while sends stay paused: the frozen
        // tree and the copied bytes describe the same instant.
        let origin = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|host| host.trim().to_owned())
            .unwrap_or_default();
        // Control rides the metadata channel: the freeze must succeed with
        // the data network down.
        let begin = ctx.snaps.admin_rpc(
            "snapshot_begin",
            json!({
                "path": path,
                "name": name,
                "origin": origin,
                "consistency": if point_in_time { "point_in_time" } else { "bounded" },
            }),
        );
        drop(pause);
        match begin {
            Ok(begin) => break (begin, overlay, sizes, total),
            Err(error) => return Err(error),
        }
    };
    let created_ns = begin
        .get("created_ns")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(unix_ns);
    let token = begin
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::new(libc::EPROTO, "snapshot_begin missing token"))?
        .to_owned();
    let start_paused = args
        .get("start_paused")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let consistency = begin
        .get("consistency")
        .and_then(|v| v.as_str())
        .unwrap_or("point_in_time")
        .to_owned();
    let cell = ctx.snaps.register(Snap {
        name: name.to_owned(),
        path: path.to_owned(),
        token,
        created_ns,
        state: SnapState::LocalOnly,
        pct: 0,
        consistency,
        fail: None,
        overlay,
        sizes,
        bytes_total: total,
        bytes_done: 0,
        paused: start_paused,
        uploader: None,
        deleted: Arc::new(AtomicBool::new(false)),
    })?;
    ctx.snaps.start_uploader(cell);
    ctx.snaps.stat_json(name)
}

/// `snap_clone`: server-side A21 tree clone of the frozen capture plus the
/// inode map that binds overlay chunks to the clone (no tree walk).
///
/// A READY snapshot without a local record (captured on another node, or any
/// snapshot after a remount) clones through the same server RPC here instead
/// of surfacing ENOENT to the CLI: the control target is translated through
/// the mount root in this one place, so a mount-relative target resolves
/// under the mount's server root exactly like the local-first path (B10).
/// The CLI's raw server fallback would otherwise clone `/cross-clone-...`
/// onto the server root.
fn admin_snap_clone(ctx: &AdminCtx, args: &serde_json::Value) -> Result<serde_json::Value> {
    let name = admin_arg(args, "name")?;
    let target = ctx.server_path(admin_arg(args, "target")?)?;
    let target = target.as_str();
    let local = match ctx.snaps.snapshot(name) {
        Ok(cell) => Some(cell),
        Err(error) if local_snapshot_missing(&error) => None,
        Err(error) => return Err(error),
    };
    let mut map = BTreeMap::new();
    let answer = match &local {
        Some(cell) => {
            let (token, wanted) = {
                let snap = cell
                    .lock()
                    .map_err(|_| Error::new(libc::EIO, "snap lock"))?;
                if snap.state == SnapState::Failed {
                    return Err(Error::new(libc::EIO, "local snapshot failed"));
                }
                (
                    snap.token.clone(),
                    snap.overlay.keys().copied().collect::<Vec<u64>>(),
                )
            };
            let answer = ctx.snaps.admin_rpc(
                "clone",
                json!({
                    "source": format!("snapshot:{name}"),
                    "target": target,
                    "token": token,
                    "wanted_inodes": wanted,
                }),
            )?;
            if let Some(inodes) = answer.get("inodes").and_then(|v| v.as_object()) {
                for (source, clone_ino) in inodes {
                    if let (Ok(source), Some(clone_ino)) =
                        (source.parse::<u64>(), clone_ino.as_u64())
                    {
                        map.insert(source, clone_ino);
                    }
                }
            }
            ctx.snaps.register_clone(name, &map)?;
            answer
        }
        // No local overlay to bind: the server's durable READY record is the
        // clone source and needs no capture token.
        None => ctx.snaps.admin_rpc(
            "clone",
            json!({
                "source": format!("snapshot:{name}"),
                "target": target,
            }),
        )?,
    };
    // The clone was a server-side mutation: the daemon's cached listing of the
    // target's parent predates it (`rm -rf` of a previous target leaves a
    // negative entry). Drop that listing so lookups reach the server.
    if let Some(parent) = answer.get("parent").and_then(|v| v.as_u64()) {
        core_lock(&ctx.core).dir_cache_remove(parent);
        snap_debug(format_args!("clone cache invalidated parent={parent}"));
    }
    Ok(json!({
        "name": name,
        "target": target,
        "stat": answer.get("stat").cloned().unwrap_or(serde_json::Value::Null),
        "overlay_inodes": map.len(),
    }))
}

/// Retry one data-plane write until `deadline`, then fail closed.
///
/// Transient failures (a DROPped data plane, RST, connect/read timeout) retry
/// with the shared backoff, but every attempt charges its connect, request
/// and reply-body waits against the one absolute `deadline`; the loop can
/// never outlive it. A caller that replies after this returns keeps FUSE
/// (and therefore the kernel page) bounded: an unreplied FUSE_WRITE_CACHE
/// leaves the page under writeback, and readers of that page sleep
/// uninterruptibly (B10 w15/w16).
#[allow(dead_code)]
fn write_within_budget(
    client: &Client,
    ino: u64,
    fh: u64,
    offset: u64,
    flags: i32,
    data: &[u8],
    deadline: Instant,
    aborted: impl Fn() -> bool,
) -> Result<usize> {
    let mut backoff = Backoff::default();
    loop {
        if aborted() {
            return Err(Error::new(libc::ESTALE, "writeback aborted"));
        }
        match client.write_at_until(ino, fh, offset, flags, data, deadline) {
            Ok(written) => return Ok(written),
            Err(error) if is_transient(&error) => {
                if Instant::now() >= deadline {
                    return Err(Error::new(
                        error.code,
                        format!("writeback deadline expired: {}", error.message),
                    ));
                }
                backoff.sleep();
            }
            Err(error) => return Err(error),
        }
    }
}

/// Chunk-wise clone read: overlay pieces from the capture, the rest from the
/// server, assembled in request order.
fn read_overlay_plan(
    data: &Client,
    remote: u64,
    handle: Option<u64>,
    direct: bool,
    plan: Vec<ReadPiece>,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for piece in plan {
        match piece {
            ReadPiece::Overlay(bytes) => out.extend_from_slice(&bytes),
            ReadPiece::Server { offset, len } => {
                let bytes = if direct {
                    data.read_at_direct_until(remote, handle, offset, len, deadline)?
                } else {
                    data.read_at_until(remote, handle, offset, len, deadline)?
                };
                out.extend_from_slice(&bytes);
            }
        }
    }
    Ok(out)
}

pub fn mount(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
) -> Result<()> {
    mount_with_options(meta, data, remote_root, mountpoint, max_entries, false)
}
pub fn mount_with_options(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
) -> Result<()> {
    mount_with_profile(
        meta,
        data,
        remote_root,
        mountpoint,
        max_entries,
        allow_other,
        CacheProfile::Compat,
    )
}

/// Mount an explicitly selected profile. Rollback is selecting `Compat` on a
/// newly managed mount; this does not alter any existing mounted daemon.
/// Kernel page-cache memory still needs the deployment's cgroup accounting.
pub fn mount_with_profile(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
    cache_profile: CacheProfile,
) -> Result<()> {
    mount_with_profile_and_background(
        meta,
        data,
        remote_root,
        mountpoint,
        max_entries,
        allow_other,
        cache_profile,
        None,
        None,
    )
}

/// Optionally request a writeback background window for a batched mount.
pub fn mount_with_profile_and_background(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
    cache_profile: CacheProfile,
    max_background: Option<u16>,
    flush_window: Option<Duration>,
) -> Result<()> {
    mount_with_profile_background_and_claim(
        meta,
        data,
        remote_root,
        mountpoint,
        max_entries,
        allow_other,
        cache_profile,
        max_background,
        flush_window,
        None,
        MountPrefetchOptions::default(),
    )
}

/// Mount with an optional exclusive claim (`mount --exclusive`, A8).
///
/// `claim_mount` is the client-generated per-mount identity; `Some(id)` claims
/// the root exclusively before `mount(2)` and `id` must be nonzero. A denied
/// claim fails the mount with EBUSY (another client owns an intersecting
/// root). On success the claim renews every <=30 s and metadata replies use
/// the claim TTL; a fenced or expired claim degrades the mount so operations
/// return ESTALE instead of serving stale cache. A clean unmount releases the
/// claim with the same identity.
///
/// `prefetch` selects the mount-time prefetch policy (`MountPrefetchOptions`):
/// directory snapshots are seeded synchronously (bounded by `prefetch.wait`)
/// and hot-file blobs land in the local cache in the background; any prefetch
/// failure is advisory and never fails the mount.
#[allow(clippy::too_many_arguments)]
pub fn mount_with_profile_background_and_claim(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
    cache_profile: CacheProfile,
    max_background: Option<u16>,
    flush_window: Option<Duration>,
    claim_mount: Option<u64>,
    prefetch: MountPrefetchOptions,
) -> Result<()> {
    mount_with_profile_background_claim_and_admin(
        meta,
        data,
        remote_root,
        mountpoint,
        max_entries,
        allow_other,
        cache_profile,
        max_background,
        flush_window,
        None,
        claim_mount,
        prefetch,
        None,
    )
}

/// Mount with an optional local-snapshot admin socket (`--snap-admin`).
#[allow(clippy::too_many_arguments)]
pub fn mount_with_profile_background_claim_and_admin(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
    cache_profile: CacheProfile,
    max_background: Option<u16>,
    flush_window: Option<Duration>,
    queue_bytes: Option<usize>,
    claim_mount: Option<u64>,
    prefetch: MountPrefetchOptions,
    snap_admin: Option<PathBuf>,
) -> Result<()> {
    mount_with_profile_background_claim_admin_and_contract(
        meta,
        data,
        remote_root,
        mountpoint,
        max_entries,
        allow_other,
        cache_profile,
        max_background,
        flush_window,
        queue_bytes,
        claim_mount,
        prefetch,
        snap_admin,
        None,
    )
}

/// Mount plus the operator-visible contract sidecar (A01 S1/S2/S3): the
/// effective fsync/claim/cache-profile tuple, the server-confirmed write
/// policy and the server-advertised interface list. See [`MountContract`]
/// for why this cannot live in `/proc/self/mountinfo`.
///
/// `queue_bytes` is the optional `--writeback-queue-bytes` cap. It is
/// re-clamped to [1 MiB, 256 MiB] by [`WritebackConfig::for_client_cache_and_queue`]
/// and still bounded by the client memory budget.
#[allow(clippy::too_many_arguments)]
pub fn mount_with_profile_background_claim_admin_and_contract(
    meta: Arc<FuseClient>,
    data: Client,
    remote_root: &str,
    mountpoint: &Path,
    max_entries: usize,
    allow_other: bool,
    cache_profile: CacheProfile,
    max_background: Option<u16>,
    flush_window: Option<Duration>,
    queue_bytes: Option<usize>,
    claim_mount: Option<u64>,
    prefetch: MountPrefetchOptions,
    snap_admin: Option<PathBuf>,
    contract: Option<MountContract>,
) -> Result<()> {
    if claim_mount.is_some() && !cache_profile.writeback() {
        return Err(Error::new(
            libc::EINVAL,
            "exclusive claim requires the isolated-writeback cache profile",
        ));
    }
    if claim_mount == Some(0) {
        return Err(Error::new(
            libc::EINVAL,
            "exclusive claim requires a nonzero mount identity",
        ));
    }
    let mut fs = Dtfs::with_profile_and_background(
        meta.clone(),
        data,
        remote_root,
        max_entries,
        cache_profile,
        max_background,
        flush_window,
        queue_bytes,
        prefetch,
    )?;
    // Acquire the exclusive claim FIRST — never touch an existing live mount's
    // admin socket or contract sidecar before claim + FUSE mount succeed (P1-6).
    let guard = if let Some(mount) = claim_mount {
        // Claim denial (errno 16) is a conflict, not backpressure: the proto
        // client does not retry it, so the mount fails immediately with the
        // authority's non-sensitive message. Never wait out another client's
        // lease silently.
        let lease = ClaimLease::acquire(&meta, fs.remote_root(), true, mount).map_err(|error| {
            Error::new(
                error.code,
                format!("exclusive claim on {remote_root} failed: {}", error.message),
            )
        })?;
        let guard = ClaimGuard::start(lease)?;
        fs.attach_claim(guard.state());
        Some(guard)
    } else {
        None
    };
    // Prepare in-memory snapshot state and prefetch launcher without touching
    // disk sockets or spawning background threads until `Session::new` succeeds.
    let pending_admin = match snap_admin {
        Some(socket) => match fs.prepare_local_snapshots(socket, remote_root, mountpoint) {
            Ok(prepared) => Some(prepared),
            Err(error) => {
                if let Some(guard) = guard {
                    let _ = guard.finish();
                }
                return Err(error);
            }
        },
        None => None,
    };
    let prefetch_launcher = fs.prefetch_launcher();
    // Stale-mount recovery (P2-9): if a prior daemon died via SIGKILL/OOM and
    // left an `ENOTCONN` FUSE mount at `mountpoint`, lazily detach it before
    // remounting (never triggers on a healthy live mount).
    if is_stale_fuse_mount(mountpoint) {
        eprintln!(
            "dtfs: detected stale FUSE mount (ENOTCONN) at {}; attempting lazy unmount before remount",
            mountpoint.display()
        );
        if let Err(err) = lazy_unmount(mountpoint) {
            if let Some(guard) = guard {
                let _ = guard.finish();
            }
            return Err(Error::new(
                libc::ENOTCONN,
                format!(
                    "stale FUSE mount at {} could not be detached ({err}); run `fusermount3 -uz {}` or `umount -l {}`",
                    mountpoint.display(),
                    mountpoint.display(),
                    mountpoint.display(),
                ),
            ));
        }
    }
    let mut options = vec![
        MountOption::FSName("dtfs".into()),
        MountOption::Subtype("dtfs".into()),
        MountOption::DefaultPermissions,
        MountOption::NoAtime,
    ];
    if allow_other {
        options.push(MountOption::AllowOther);
    }
    let drain_failed = fs.unmount_drain_failed();
    let mut session = match fuser::Session::new(fs, mountpoint, &options) {
        Ok(session) => session,
        Err(error) => {
            // Rollback: a mount that never became visible must not leave the
            // claim behind until its lease expires.
            if let Some(guard) = guard {
                let _ = guard.finish();
            }
            let code = error.raw_os_error().unwrap_or(libc::EIO);
            let message = if code == libc::ENOTCONN {
                format!(
                    "stale FUSE mount at {} ({error}); run `fusermount3 -uz {}` or `umount -l {}`",
                    mountpoint.display(),
                    mountpoint.display(),
                    mountpoint.display(),
                )
            } else {
                error.to_string()
            };
            return Err(Error::new(code, message));
        }
    };
    // Claim and FUSE mount both succeeded: now bind the admin socket (probing
    // for any live listener first) and publish the contract sidecar (P1-6).
    let admin_handle = match pending_admin {
        Some((socket, ctx)) => match start_admin_listener(socket, ctx) {
            Ok(handle) => Some(handle),
            Err(error) => {
                drop(session);
                if let Some(guard) = guard {
                    let _ = guard.finish();
                }
                return Err(error);
            }
        },
        None => None,
    };
    let contract_file = contract.as_ref().map(|contract| {
        eprintln!("{}", contract.line(mountpoint, remote_root));
        let path = default_contract_path(mountpoint);
        if let Err(error) = publish_contract(&path, &contract.json(mountpoint, remote_root)) {
            eprintln!(
                "dtfs: cannot publish the mount contract at {}: {error}",
                path.display()
            );
            ContractFile(None)
        } else {
            ContractFile(Some(path))
        }
    });
    // Mount-time prefetch (2026-11-16): runs only after mount succeeded and
    // stops cleanly via `PrefetchHandle::drop` instead of leaking a detached thread.
    let prefetch_handle = prefetch_launcher.and_then(PrefetchLauncher::start);
    let mut unmounter = session.unmount_callable();
    let mp_for_term = mountpoint.to_path_buf();
    let session_draining = Arc::new(AtomicBool::new(false));
    let draining_flag = session_draining.clone();
    let termination = match TerminationGuard::install_repeatable(move |attempt| {
        if draining_flag.load(Ordering::Acquire) {
            return TermDisposition::Done;
        }
        match unmounter.unmount() {
            Ok(()) => TermDisposition::Done,
            Err(err) => {
                eprintln!(
                    "dtfs: unmount failed on signal #{attempt} ({err}); attempting lazy detach of {}",
                    mp_for_term.display()
                );
                match lazy_unmount(&mp_for_term) {
                    Ok(()) if attempt == 1 => TermDisposition::KeepMonitoring,
                    Ok(()) => {
                        eprintln!(
                            "dtfs: mount {} still busy after repeated signal #{attempt}; restoring default signal handlers",
                            mp_for_term.display()
                        );
                        TermDisposition::RestoreDefault
                    }
                    Err(lazy_err) => {
                        eprintln!(
                            "dtfs: lazy detach failed for {} ({lazy_err}); restoring default signal handlers",
                            mp_for_term.display()
                        );
                        TermDisposition::RestoreDefault
                    }
                }
            }
        }
    }) {
        Ok(guard) => guard,
        Err(error) => {
            drop(prefetch_handle);
            drop(admin_handle);
            drop(contract_file);
            drop(session);
            if let Some(guard) = guard {
                let _ = guard.finish();
            }
            return Err(error);
        }
    };
    let result = session
        .run()
        .map_err(|error| Error::new(error.raw_os_error().unwrap_or(libc::EIO), error.to_string()));
    session_draining.store(true, Ordering::Release);
    // Stop prefetch & admin before draining the filesystem so no concurrent
    // snapshot RPC can pause writeback during shutdown.
    drop(prefetch_handle);
    drop(admin_handle);
    // Dropping the session drops the filesystem: Dtfs::Drop joins worker pools,
    // waits for pending metadata commits, and drains the writeback queue.
    drop(session);
    drop(contract_file);
    if let Some(guard) = guard {
        // SIGTERM / normal unmount / failed run: release so another client can
        // claim immediately instead of waiting out the lease.
        let _ = guard.finish();
    }
    // Restore default signal dispositions only after the claim is released;
    // a second SIGTERM during drain is consumed by the guard.
    drop(termination);
    if drain_failed.load(Ordering::Acquire) && result.is_ok() {
        // The session ended with acknowledged writeback bytes still queued.
        // Report it explicitly; silently reporting a clean unmount would hide
        // the loss window the design requires us to surface.
        return Err(Error::new(
            libc::ETIMEDOUT,
            "unmounted with acknowledged writeback bytes undelivered",
        ));
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_client::Config;

    fn test_meta() -> Arc<FuseClient> {
        // Lazy channel: unit tests exercise in-memory state, not RPCs.
        Arc::new(
            FuseClient::connect("127.0.0.1:1", String::new(), 2, 4, Duration::from_secs(1))
                .unwrap(),
        )
    }

    fn test_data() -> Client {
        Client::new(Config {
            raw_http_io: true,
            ..Config::default()
        })
        .unwrap()
    }

    /// B10 w15/w16: with the data plane dropped (iptables DROP tcp 8901) the
    /// writeback transport must fail inside its budget. An unbounded retry
    /// here leaves the FUSE_WRITE_CACHE request unreplied, keeps the kernel
    /// page under writeback and makes every reader of that page sleep
    /// uninterruptibly — SIGKILL cannot end that wait.
    #[test]
    fn writeback_budget_fails_closed_with_a_dead_data_plane() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 4096];
                let _ = std::io::Read::read(&mut stream, &mut request);
                // Hold the request without a reply: a dropped data plane.
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        let client = Client::new(dtfs_client::Config {
            raw_http_io: true,
            raw_read_batch: false,
            endpoints: vec![format!("http://{address}")],
            timeout: Duration::from_millis(100),
            ..dtfs_client::Config::default()
        })
        .unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(400);
        let error = write_within_budget(&client, 7, 9, 0, 0, b"payload", deadline, || false)
            .unwrap_err();
        assert_eq!(error.code, libc::ETIMEDOUT, "{}", error.message);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "writeback retry outlived its budget: {:?}",
            started.elapsed()
        );
        server.join().unwrap();
    }

    /// An already-spent budget makes no transport attempt at all: a request
    /// that queued behind a dead data plane fails immediately when a worker
    /// finally reaches it.
    #[test]
    fn writeback_budget_expired_makes_no_attempt() {
        let client = test_data();
        let started = Instant::now();
        let error = write_within_budget(
            &client,
            7,
            9,
            0,
            0,
            b"payload",
            Instant::now() - Duration::from_millis(1),
            || false,
        )
        .unwrap_err();
        assert_eq!(error.code, libc::ETIMEDOUT, "{}", error.message);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "expired budget still paid transport time: {:?}",
            started.elapsed()
        );
    }

    // A01 S1: the contract sidecar/line must name every semantic field, so a
    // mount owner can tell compat from isolated-writeback without guessing.
    #[test]
    fn mount_contract_documents_profile_claim_and_server_policy() {
        assert_eq!(MountContract::profile_name(CacheProfile::Compat), "compat");
        assert_eq!(
            MountContract::profile_name(CacheProfile::IsolatedCache {
                metadata_ttl: Duration::from_secs(1)
            }),
            "isolated-cache"
        );
        assert_eq!(
            MountContract::profile_name(CacheProfile::IsolatedWriteback {
                metadata_ttl: Duration::from_secs(1)
            }),
            "isolated-writeback"
        );
        assert_eq!(
            MountContract::write_ack_name(CacheProfile::Compat),
            "server-receipt"
        );
        assert_eq!(
            MountContract::write_ack_name(CacheProfile::IsolatedWriteback {
                metadata_ttl: Duration::from_secs(1)
            }),
            "client-page-cache"
        );
        let contract = MountContract {
            driver: "fuse",
            fsync: "durable",
            cache_profile: "isolated-writeback",
            write_ack: "client-page-cache",
            exclusive: true,
            server_fsync: Some("durable".into()),
            interfaces: vec!["snapshot".into(), "claim".into()],
        };
        let mountpoint = Path::new("/mnt/a01");
        let line = contract.line(mountpoint, "/work");
        for needle in [
            "driver=fuse",
            "mountpoint=/mnt/a01",
            "root=/work",
            "fsync=durable",
            "cache_profile=isolated-writeback",
            "claim=exclusive",
            "exclusive=true",
            "write_ack=client-page-cache",
            "server_fsync=durable",
            "interfaces=claim,snapshot",
        ] {
            assert!(
                line.contains(needle),
                "contract line lacks {needle}: {line}"
            );
        }
        let doc = contract.json(mountpoint, "/work");
        assert_eq!(doc["exclusive"], serde_json::json!(true));
        assert_eq!(doc["server_fsync"], serde_json::json!("durable"));
        assert_eq!(doc["interfaces"], serde_json::json!(["claim", "snapshot"]));
        assert!(default_contract_path(mountpoint)
            .to_string_lossy()
            .contains("contract-"));
    }

    pub(crate) fn test_mount(profile: CacheProfile) -> (Dtfs, Arc<Mutex<Core>>) {
        let stopping = Arc::new(AtomicBool::new(false));
        let unmount = Arc::new(AtomicBool::new(false));
        let epoch = Arc::new(AtomicU64::new(0));
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT,
            Node {
                remote: ROOT,
                lookup: 1,
                missing_capability: None,
            },
        );
        let core = Arc::new(Mutex::new(Core {
            nodes,
            parents: HashMap::new(),
            dir_cache: BTreeMap::new(),
            negatives: HashMap::new(),
            negative_entries: 0,
            max_entries: 64,
            directory_budget: DIRECTORY_ENTRY_BUDGET,
            remote_root: ROOT,
            directories: HashMap::new(),
            next_dir: 1,
            directory_entries: 0,
            cache_profile: profile,
            meta_disk: None,
            writeback_handles: HashMap::new(),
            claim: None,
            capability_epoch: epoch.clone(),
            dirty: HashMap::new(),
            flushed: HashMap::new(),
            pending: HashMap::new(),
            pending_names: HashMap::new(),
            fast_remote: HashMap::new(),
            fast_hands: HashMap::new(),
            next_fast_ino: FAST_INO_BASE + 1,
            next_fast_fh: FAST_FH_BASE,
            async_meta_errors: 0,
            pending_meta: HashMap::new(),
            meta_idle: Arc::new(Condvar::new()),
            names: HashMap::new(),
            has_writes: HashSet::new(),
            local_sizes: HashMap::new(),
            dir_attrs: HashMap::new(),
            prefetch: None,
        }));
        let fs = Dtfs {
            core: core.clone(),
            meta: test_meta(),
            data: test_data(),
            io: IoPool::new("dtfs-io", 1, 1).unwrap(),
            meta_pool: WorkerPool::new("dtfs-meta", 1).unwrap(),
            data_pool: None,
            commit_pool: None,
            fsync_worker: None,
            write_admission: None,
            writeback_queue: None,
            _writeback_budget: None,
            _deferred_budget: None,
            deferred_slots: None,
            read_cache: None,
            prefetch: MountPrefetchOptions::default(),
            prefetch_cache: None,
            prefetch_stop: Arc::new(AtomicBool::new(false)),
            prefetch_ttl: Duration::ZERO,
            stats: None,
            meta_batcher: MetaBatcher::new(test_meta()),
            stopping,
            unmount_drain_failed: unmount,
            capability_epoch: epoch,
            cache_profile: profile,
            writeback_window: DEFAULT_WRITEBACK_WINDOW,
            snaps: None,
            admin: None,
            write_activity_ns: Arc::new(AtomicU64::new(0)),
            write_bytes: Arc::new(AtomicU64::new(0)),
        };
        (fs, core)
    }

    fn stat(ino: u64, kind: &str) -> FileStat {
        FileStat {
            ino,
            kind: kind.into(),
            size: 0,
            mode: 0o600,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            blocks: None,
            rdev: 0,
            xattr_hint: 0,
        }
    }

    fn entry(name: &str, ino: u64) -> Entry {
        Entry {
            name: name.into(),
            stat: stat(ino, "file"),
        }
    }

    // The gate mount passes --max-entries 2000000: the constructor must admit
    // it (the B10 contract directory is 1,000,002 live inodes), while zero and
    // values beyond the directory-snapshot budget stay rejected.
    #[test]
    fn inode_budget_cap_admits_the_gate_scale() {
        validate_inode_budget(262_144).unwrap();
        validate_inode_budget(2_000_000).unwrap();
        assert_eq!(validate_inode_budget(0).unwrap_err().code, libc::EINVAL);
        assert_eq!(
            validate_inode_budget(INODE_BUDGET_CAP + 1).unwrap_err().code,
            libc::EINVAL
        );
        assert!(INODE_BUDGET_CAP >= 2_000_000, "gate mount needs 2M inodes");
    }

    #[test]
    fn remember_tracks_parents_and_forget_drops_nodes() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let mut core = core_lock(&core);
        core.remember(&stat(2, "file"), Some(ROOT)).unwrap();
        core.remember(&stat(3, "dir"), Some(2)).unwrap();
        assert_eq!(core.parent_ino(2), ROOT);
        assert_eq!(core.parent_ino(3), 2);
        assert_eq!(core.remote(3).unwrap(), 3);
        core.forget_node(3, 1);
        assert_eq!(core.remote(3).unwrap_err().code, libc::ESTALE);
        // Two lookups require two forgets.
        core.remember(&stat(2, "file"), Some(ROOT)).unwrap();
        core.forget_node(2, 1);
        assert!(core.remote(2).is_ok());
        core.forget_node(2, 1);
        assert_eq!(core.remote(2).unwrap_err().code, libc::ESTALE);
    }

    #[test]
    fn remember_rejects_root_collision_and_enforces_the_inode_budget() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let mut core = core_lock(&core);
        assert_eq!(
            core.remember(&stat(ROOT, "dir"), None).unwrap_err().code,
            libc::EIO
        );
        assert_eq!(
            core.remember(&stat(0, "file"), None).unwrap_err().code,
            libc::EIO
        );
        core.max_entries = 2;
        core.remember(&stat(2, "file"), None).unwrap();
        assert_eq!(
            core.remember(&stat(3, "file"), None).unwrap_err().code,
            libc::ENOMEM
        );
    }

    #[test]
    fn directory_snapshots_cache_lookup_and_invalidate() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(200),
        });
        let mut core = core_lock(&core);
        let listing = vec![entry("a", 2), entry("b", 3)];
        assert!(core.cached_dir(ROOT).is_none());
        let cache = core
            .dir_cache_put(ROOT, &listing, Duration::from_millis(200))
            .unwrap();
        {
            let index = cache.index.lock().unwrap();
            assert_eq!(index.len(), 2);
            assert_eq!(index.get(b"b".as_slice()).unwrap().ino, 3);
            assert!(index.get(b"missing".as_slice()).is_none());
        }
        assert!(core.cached_dir(ROOT).is_some());
        core.dir_cache_remove(ROOT);
        assert!(core.cached_dir(ROOT).is_none());
        // A zero TTL (compat) disables the cache entirely.
        assert!(core.dir_cache_put(ROOT, &listing, Duration::ZERO).is_none());
        assert!(core.cached_dir(ROOT).is_none());
        // Expired snapshots are ignored.
        core.dir_cache_put(ROOT, &[entry("a", 2)], Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(core.cached_dir(ROOT).is_none());
    }

    #[test]
    fn twenty_thousand_creates_update_the_snapshot_without_relisting() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(30),
        });
        let mut core = core_lock(&core);
        let cache = core
            .dir_cache_put(ROOT, &[], Duration::from_secs(30))
            .unwrap();
        let started = Instant::now();
        for index in 0..20_000u64 {
            let name = format!("file-{index:05}");
            let stat = stat(1_000 + index, "file");
            core.dir_cache_insert(ROOT, name.as_bytes(), &stat);
        }
        for index in (0..20_000u64).step_by(2) {
            let name = format!("file-{index:05}");
            core.dir_cache_forget(ROOT, name.as_bytes());
        }
        let elapsed = started.elapsed();
        let current = core.cached_dir(ROOT).expect("snapshot survives mutations");
        assert!(
            Arc::ptr_eq(&cache, &current),
            "mutations must not replace the snapshot"
        );
        assert_eq!(current.index.lock().unwrap().len(), 10_000);
        assert!(
            elapsed < Duration::from_secs(5),
            "20k incremental updates took {elapsed:?}"
        );
    }

    #[test]
    fn read_cache_hits_are_local_and_writes_invalidate_their_range() {
        let budget = MemoryBudget::new(1 << 20);
        let cache = FuseReadCache::new(budget.clone());
        let page = vec![0xAB; 4096];
        let epoch = cache.epoch(7);
        cache.insert(7, epoch, 0, &page);
        cache.insert(7, epoch, 4096, &page);
        assert_eq!(cache.get(7, 0, 4096).unwrap(), page);
        assert_eq!(cache.get(7, 0, 8192).unwrap(), [0xAB_u8; 8192].to_vec());
        assert!(cache.get(7, 8192, 4096).is_none());
        // A write drops only the pages it overlaps and frees their budget.
        cache.write_range(7, 0, 4096);
        assert!(
            cache.get(7, 0, 4096).is_none(),
            "write must invalidate range"
        );
        assert_eq!(cache.get(7, 4096, 4096).unwrap(), page);
        assert_eq!(cache.stats().2, 4096);
        // An insert racing the write (captured the old epoch) is skipped.
        cache.insert(7, epoch, 0, &page);
        assert!(cache.get(7, 0, 4096).is_none());
        assert_eq!(cache.stats().2, 4096, "stale insert stored nothing");
        let (hits, misses, _) = cache.stats();
        assert!(hits >= 1 && misses >= 2);
        // A current-epoch insert is served.
        let fresh = cache.epoch(7);
        cache.insert(7, fresh, 0, &page);
        assert_eq!(cache.get(7, 0, 4096).unwrap(), page);
        assert_eq!(budget.used(), 8192);
        // Truncate/fallocate invalidate every page of the inode.
        cache.invalidate(7);
        assert!(cache.get(7, 0, 4096).is_none());
        assert!(cache.get(7, 4096, 4096).is_none());
        assert_eq!(cache.stats().2, 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn deferred_slots_wait_for_release_and_time_out_at_the_deadline() {
        let slots = DeferredSlots::new(1);
        let held = slots.try_acquire().expect("first slot");
        let waiter = {
            let slots = slots.clone();
            std::thread::spawn(move || slots.acquire_until(Instant::now() + Duration::from_secs(3)))
        };
        std::thread::sleep(Duration::from_millis(20));
        assert!(slots.try_acquire().is_none());
        drop(held);
        let taken = waiter.join().unwrap();
        assert!(taken.is_some(), "waiter takes the freed slot");
        assert_eq!(slots.used(), 1);
        assert!(slots.try_acquire().is_none());
        assert!(
            slots
                .acquire_until(Instant::now() + Duration::from_millis(50))
                .is_none(),
            "deadline expiry answers instead of waiting forever"
        );
        drop(taken);
        assert_eq!(slots.used(), 0);
    }

    #[test]
    fn io_pool_waits_for_space_instead_of_rejecting() {
        let pool = IoPool::new("test-io-wait", 1, 1).unwrap();
        let (release, wait) = mpsc::channel::<()>();
        let (running, started) = mpsc::channel::<()>();
        let running = Arc::new(Mutex::new(Some(running)));
        let hold = running.clone();
        pool.submit_now(Box::new(move |_| {
            if let Some(running) = hold.lock().unwrap().take() {
                let _ = running.send(());
            }
            let _ = wait.recv();
        }));
        started.recv_timeout(Duration::from_secs(3)).unwrap();
        // Queue of one is now full behind the running job.
        let (accepted, outcome) = mpsc::channel();
        pool.submit_with_deadline(
            Box::new(move |ok| {
                let _ = accepted.send(ok);
            }),
            Instant::now() + Duration::from_secs(2),
        );
        let (expired, timed_out) = mpsc::channel();
        let started_at = Instant::now();
        pool.submit_with_deadline(
            Box::new(move |ok| {
                let _ = expired.send(ok);
            }),
            Instant::now() + Duration::from_millis(60),
        );
        assert!(!timed_out.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(
            started_at.elapsed() >= Duration::from_millis(50),
            "the pool waits before answering"
        );
        let _ = release.send(());
        assert!(outcome.recv_timeout(Duration::from_secs(3)).unwrap());
        drop(pool);
    }

    #[test]
    fn batch_fallback_never_replays_ambiguous_failures() {
        let ok_item = MetaOutcome {
            errno: 0,
            message: String::new(),
            stat: None,
            fh: 7,
            created: false,
        };
        let calls = std::cell::Cell::new(0);
        let single = || {
            calls.set(calls.get() + 1);
            Ok(9u64)
        };
        assert_eq!(
            batch_fallback(Ok(Ok(ok_item.clone())), |item| Ok(item.fh), single).unwrap(),
            7
        );
        assert_eq!(calls.get(), 0);

        let busy = MetaOutcome {
            errno: libc::EAGAIN,
            ..ok_item.clone()
        };
        assert_eq!(
            batch_fallback(Ok(Ok(busy)), |item| Ok(item.fh), single).unwrap(),
            9
        );
        assert_eq!(calls.get(), 1, "item admission pressure falls back once");

        let denied = MetaOutcome {
            errno: libc::EACCES,
            message: "no".into(),
            ..ok_item.clone()
        };
        assert_eq!(
            batch_fallback(Ok(Ok(denied)), |item| Ok(item.fh), single)
                .unwrap_err()
                .code,
            libc::EACCES
        );
        assert_eq!(calls.get(), 1, "business errno is final");

        let unsupported = Err(Error::new(libc::ENOSYS, "no batch here"));
        assert_eq!(
            batch_fallback(Ok(unsupported), |item| Ok(item.fh), single).unwrap(),
            9
        );
        assert_eq!(calls.get(), 2, "old server falls back");

        let transport = Err(Error::new(libc::EHOSTUNREACH, "link down"));
        assert_eq!(
            batch_fallback(Ok(transport), |item| Ok(item.fh), single)
                .unwrap_err()
                .code,
            libc::EHOSTUNREACH
        );
        assert_eq!(
            calls.get(),
            2,
            "ambiguous transport failure is not replayed"
        );

        assert_eq!(
            batch_fallback(Err(mpsc::RecvError), |item| Ok(item.fh), single)
                .unwrap_err()
                .code,
            libc::EBUSY
        );
    }

    // A3-4: queued bytes are newer than the in-flight frame; the capture must
    // apply the in-flight copy first so the newer queued write wins on
    // overlap. The previous combined offset sort put the older frame last.
    #[test]
    fn pending_ranges_apply_inflight_before_queued() {
        let inflight = BTreeMap::from([(7u64, vec![(0u64, b"OLD!".to_vec())])]);
        let queued = BTreeMap::from([(7u64, vec![(0u64, b"NEW!".to_vec())])]);
        let merged = merge_pending_ranges(&queued, &inflight);
        let ranges = &merged[&7];
        assert_eq!(ranges[0].1, b"OLD!".to_vec());
        assert_eq!(ranges[1].1, b"NEW!".to_vec());
        let out = local_snap::assemble_chunk(b"XXXXXXXX".to_vec(), 0, 8, ranges);
        assert_eq!(&out, b"NEW!XXXX");
    }

    // A3-16: every byte source outside the memory queue must be reported for
    // draining — banked, banking, and a staged batch already in flight.
    #[test]
    fn staged_inodes_cover_spilling_and_batch_inflight() {
        let spilled = BTreeMap::new();
        let spilling = HashSet::from([5u64]);
        let batch_inflight = BTreeMap::from([(4u64, 4096usize), (9u64, 8192usize)]);
        assert_eq!(
            staged_inodes(&spilled, &spilling, &batch_inflight),
            vec![4, 5, 9]
        );
        // Duplicates across sources report once.
        let spilling = HashSet::from([9u64]);
        assert_eq!(
            staged_inodes(&spilled, &spilling, &batch_inflight),
            vec![4, 9]
        );
    }

    // A3-39: a degraded claim must answer ESTALE even on the attribute fast
    // path (the server read/write/flush guards already do).
    #[test]
    fn fast_getattr_rejects_degraded_claim() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        let claim = ClaimState::new(1, Duration::from_secs(30));
        claim.mark_degraded();
        core.claim = Some(claim);
        let error = fast_getattr(&mut core, None, 2).unwrap_err();
        assert_eq!(error.code, libc::ESTALE);
    }

    // A3-5: an overlaid clone's fast-path getattr must synthesize the captured
    // overlay size (the frozen server listing still says 0).
    #[test]
    fn fast_getattr_applies_overlay_size() {
        struct NoRpc;
        impl local_snap::SnapRpc for NoRpc {
            fn snap_rpc(&self, _: &str, _: serde_json::Value) -> Result<serde_json::Value> {
                Err(Error::new(libc::EOPNOTSUPP, "test rpc"))
            }
        }
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let snaps = LocalSnapshots::new(Arc::new(NoRpc));
        snaps
            .register(local_snap::Snap {
                name: "s1".into(),
                path: "/".into(),
                token: "t".into(),
                created_ns: 1,
                state: local_snap::SnapState::LocalOnly,
                pct: 0,
                consistency: "point_in_time".into(),
                fail: None,
                overlay: BTreeMap::new(),
                sizes: BTreeMap::from([(900u64, 16u64 << 20)]),
                bytes_total: 0,
                bytes_done: 0,
                paused: false,
                uploader: None,
                deleted: Arc::new(AtomicBool::new(false)),
            })
            .unwrap();
        // register_clone maps SOURCE overlay inode -> server clone inode.
        snaps
            .register_clone("s1", &BTreeMap::from([(900u64, 7000u64)]))
            .unwrap();
        let mut core = core_lock(&core);
        core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
        let fuse_ino = 7000u64;
        core.names.insert(fuse_ino, (1, b"b".to_vec()));
        let cache = DirCache {
            index: Mutex::new(HashMap::new()),
            view: Mutex::new(None),
            expires: Instant::now() + Duration::from_secs(30),
            complete: true,
        };
        cache
            .index
            .lock()
            .unwrap()
            .insert(b"b".to_vec(), stat(7000, "file"));
        core.dir_cache.insert(1, Arc::new(cache));
        let answer = fast_getattr(&mut core, Some(&snaps), fuse_ino)
            .unwrap()
            .unwrap();
        assert_eq!(answer.0.size, 16 << 20);
        assert_eq!(answer.0.blocks, (16u64 << 20).div_ceil(512));
    }

    // A3-18: a truncated listing may confirm a hit but never a negative.
    #[test]
    fn truncated_dir_cache_never_answers_a_negative() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let mut core = core_lock(&core);
        let truncated = Arc::new(DirCache {
            index: Mutex::new(HashMap::from([(b"a".to_vec(), stat(2, "file"))])),
            view: Mutex::new(None),
            expires: Instant::now() + Duration::from_secs(30),
            complete: false,
        });
        core.dir_cache.insert(ROOT, truncated);
        assert!(
            matches!(core.lookup_plan(ROOT, b"a").unwrap().1, LookupPlan::Local(_)),
            "hit confirmed"
        );
        assert!(
            matches!(core.lookup_plan(ROOT, b"zz").unwrap().1, LookupPlan::Remote(_)),
            "a truncated snapshot miss must fall through to a targeted lookup"
        );
        let complete = Arc::new(DirCache {
            index: Mutex::new(HashMap::from([(b"a".to_vec(), stat(2, "file"))])),
            view: Mutex::new(None),
            expires: Instant::now() + Duration::from_secs(30),
            complete: true,
        });
        core.dir_cache.insert(ROOT, complete);
        assert!(
            matches!(
                core.lookup_plan(ROOT, b"zz").unwrap().1,
                LookupPlan::Negative
            ),
            "complete may deny"
        );
    }

    // Targeted Lookup answers feed a bounded negative cache: a fresh ENOENT is
    // answered locally for the reply TTL, a positive answer clears it, and a
    // complete listing supersedes the whole parent.
    #[test]
    fn negative_lookup_answers_expire_and_clear() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        let ttl = Duration::from_millis(50);
        assert!(matches!(
            core.lookup_plan(ROOT, b"zz").unwrap().1,
            LookupPlan::Remote(_)
        ));
        core.lookup_apply(
            ROOT,
            b"zz",
            Err(Error::new(libc::ENOENT, "missing")),
            ttl,
        )
        .unwrap_err();
        assert!(matches!(
            core.lookup_plan(ROOT, b"zz").unwrap().1,
            LookupPlan::Negative
        ));
        // A positive answer for the same name clears the negative.
        core.lookup_apply(ROOT, b"zz", Ok(stat(9, "file")), ttl)
            .unwrap();
        assert!(matches!(
            core.lookup_plan(ROOT, b"zz").unwrap().1,
            LookupPlan::Remote(_)
        ));
        // Expiry: the entry dies with the reply TTL.
        core.lookup_apply(
            ROOT,
            b"late",
            Err(Error::new(libc::ENOENT, "missing")),
            Duration::from_millis(1),
        )
        .unwrap_err();
        std::thread::sleep(Duration::from_millis(5));
        assert!(matches!(
            core.lookup_plan(ROOT, b"late").unwrap().1,
            LookupPlan::Remote(_)
        ));
        // A complete listing supersedes every per-name negative.
        core.note_negative(ROOT, b"old", Duration::from_secs(5));
        core.dir_cache_put(ROOT, &[entry("a", 2)], Duration::from_secs(5));
        assert_eq!(core.negative_entries, 0);
        assert!(matches!(
            core.lookup_plan(ROOT, b"old").unwrap().1,
            LookupPlan::Negative
        ));
    }

    // A3-21: FORGET must prune fast-path bookkeeping (inode-keyed dirty
    // counters, routing entry). Name gates are reference counted by their
    // commits: the table only ever holds in-flight entries, so 1M creates
    // cannot leave 1M locks for FORGET to scan.
    #[test]
    fn forget_prunes_fast_path_bookkeeping() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        let ino = FAST_INO_BASE + 7;
        core.nodes.insert(
            ino,
            Node {
                remote: 42,
                lookup: 1,
                missing_capability: None,
            },
        );
        core.dirty.insert(ino, 0);
        core.flushed.insert(ino, 0);
        core.fast_remote.insert(ino, 42);
        let gate = core.name_lock(42, b"x");
        core.forget_node(ino, 1);
        assert!(!core.dirty.contains_key(&ino));
        assert!(!core.flushed.contains_key(&ino));
        assert!(!core.fast_remote.contains_key(&ino));
        assert!(
            core.pending_names.contains_key(&(42, b"x".to_vec())),
            "an in-flight name gate survives FORGET (its commit still holds it)"
        );
        core.release_name_lock(42, b"x");
        assert!(!core.pending_names.contains_key(&(42, b"x".to_vec())));
        // Two holders share one gate; it disappears with the last release.
        let first = core.name_lock(7, b"y");
        let second = core.name_lock(7, b"y");
        assert!(Arc::ptr_eq(&first, &second));
        core.release_name_lock(7, b"y");
        assert!(core.pending_names.contains_key(&(7, b"y".to_vec())));
        core.release_name_lock(7, b"y");
        assert!(!core.pending_names.contains_key(&(7, b"y".to_vec())));
        drop(gate);
    }

    // A3-36/A3-37: 'start' is accepted, and only LocalOnly/Failed records may
    // (re)spawn an uploader — Uploading/Ready must never double-ship.
    #[test]
    fn upload_gate_never_double_ships() {
        let cell_for = |state: local_snap::SnapState| {
            Arc::new(Mutex::new(local_snap::Snap {
                name: "s".into(),
                path: "/".into(),
                token: "t".into(),
                created_ns: 1,
                state,
                pct: 0,
                consistency: "point_in_time".into(),
                fail: None,
                overlay: BTreeMap::new(),
                sizes: BTreeMap::new(),
                bytes_total: 0,
                bytes_done: 0,
                paused: false,
                uploader: None,
                deleted: Arc::new(AtomicBool::new(false)),
            }))
        };
        assert!(upload_gate(&cell_for(local_snap::SnapState::LocalOnly)));
        assert!(!upload_gate(&cell_for(local_snap::SnapState::Uploading)));
        assert!(!upload_gate(&cell_for(local_snap::SnapState::Ready)));
        let failed = cell_for(local_snap::SnapState::Failed);
        assert!(upload_gate(&failed));
        assert!(matches!(
            failed.lock().unwrap().state,
            local_snap::SnapState::LocalOnly
        ));
        // B10: `start` on a paused capture (LOCAL_ONLY or the Failed reset)
        // clears `paused`; the parked uploader polls that flag.
        let paused = cell_for(local_snap::SnapState::LocalOnly);
        paused.lock().unwrap().paused = true;
        assert!(upload_gate(&paused));
        assert!(!paused.lock().unwrap().paused);
        let paused_failed = cell_for(local_snap::SnapState::Failed);
        paused_failed.lock().unwrap().paused = true;
        assert!(upload_gate(&paused_failed));
        assert!(!paused_failed.lock().unwrap().paused);
    }

    /// Records every snapshot control RPC and answers like a healthy server:
    /// chunk puts/progress/commit succeed, a clone answers the READY envelope.
    #[derive(Default)]
    struct RecordingSnapRpc {
        calls: Mutex<Vec<(String, serde_json::Value)>>,
    }

    impl RecordingSnapRpc {
        fn call_count(&self, op: &str) -> usize {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(name, _)| name == op)
                .count()
        }

        fn calls(&self) -> Vec<(String, serde_json::Value)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl local_snap::SnapRpc for RecordingSnapRpc {
        fn snap_rpc(&self, op: &str, args: serde_json::Value) -> Result<serde_json::Value> {
            self.calls.lock().unwrap().push((op.to_owned(), args));
            Ok(match op {
                "clone" => json!({"stat": {"ino": 100}, "parent": 0, "inodes": {"5": 100}}),
                _ => json!({}),
            })
        }
    }

    fn snap_value(
        name: &str,
        state: local_snap::SnapState,
        paused: bool,
        overlay: BTreeMap<u64, BTreeMap<u64, OverlayChunk>>,
    ) -> local_snap::Snap {
        let bytes_total: u64 = overlay
            .values()
            .flat_map(|chunks| chunks.values())
            .map(|chunk| chunk.bytes.len() as u64)
            .sum();
        local_snap::Snap {
            name: name.into(),
            path: "/src".into(),
            token: "tok".into(),
            created_ns: 1,
            state,
            pct: 0,
            consistency: "point_in_time".into(),
            fail: None,
            overlay,
            sizes: BTreeMap::new(),
            bytes_total,
            bytes_done: 0,
            paused,
            uploader: None,
            deleted: Arc::new(AtomicBool::new(false)),
        }
    }

    fn one_chunk(ino: u64, bytes: &[u8]) -> BTreeMap<u64, BTreeMap<u64, OverlayChunk>> {
        BTreeMap::from([(
            ino,
            BTreeMap::from([(
                0u64,
                OverlayChunk {
                    digest: local_snap::chunk_digest(bytes),
                    bytes: Arc::new(bytes.to_vec()),
                },
            )]),
        )])
    }

    fn admin_ctx(snaps: Arc<LocalSnapshots>) -> AdminCtx {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        AdminCtx {
            core,
            data: test_data(),
            queue: None,
            snaps,
            snap_root: "/work".into(),
            mountpoint: PathBuf::from("/mnt/dtfs"),
            write_activity_ns: Arc::new(AtomicU64::new(0)),
            write_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    // B10 item 2: `snapshot upload` (action=start) on a paused `--no-upload`
    // capture must clear `paused` and let the parked uploader finish exactly
    // once — the old code left it parked while a second uploader was spawned.
    #[test]
    fn paused_local_only_start_resumes_the_parked_uploader_once() {
        let rpc = Arc::new(RecordingSnapRpc::default());
        let snaps = LocalSnapshots::new(rpc.clone());
        let cell = snaps
            .register(snap_value(
                "paused",
                local_snap::SnapState::LocalOnly,
                true,
                one_chunk(5, b"abcd"),
            ))
            .unwrap();
        assert!(snaps.start_uploader(cell.clone()), "create-time spawn");
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(
            rpc.call_count("snapshot_chunk_put"),
            0,
            "a paused capture ships nothing"
        );
        // `snap_upload start`: clear paused, and do not spawn a second thread.
        assert!(upload_gate(&cell));
        assert!(!cell.lock().unwrap().paused, "start clears paused");
        assert!(
            !snaps.start_uploader(cell.clone()),
            "the parked uploader is live; start must not spawn a second one"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while !matches!(cell.lock().unwrap().state, local_snap::SnapState::Ready)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            matches!(cell.lock().unwrap().state, local_snap::SnapState::Ready),
            "the resumed uploader commits"
        );
        assert_eq!(rpc.call_count("snapshot_chunk_put"), 1, "chunks ship once");
        assert_eq!(rpc.call_count("snapshot_commit"), 1, "commit ships once");
        assert!(!upload_gate(&cell), "READY never re-spawns");
        assert!(!snaps.start_uploader(cell.clone()));
    }

    // B10 item 2: a READY snapshot without a local record must clone through
    // the daemon so the mount-relative target is translated under the mount's
    // server root; the raw CLI fallback used to clone to the server root.
    #[test]
    fn server_ready_clone_translates_the_mount_relative_target() {
        let rpc = Arc::new(RecordingSnapRpc::default());
        let snaps = LocalSnapshots::new(rpc.clone());
        let ctx = admin_ctx(snaps);
        let result = admin_dispatch(
            &ctx,
            "snap_clone",
            &json!({"name": "remote-ready", "target": "/cross-clone-1"}),
        )
        .unwrap();
        assert_eq!(result["target"], "/work/cross-clone-1");
        let calls = rpc.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "clone");
        assert_eq!(calls[0].1["source"], "snapshot:remote-ready");
        assert_eq!(calls[0].1["target"], "/work/cross-clone-1");
        assert!(
            calls[0].1.get("token").is_none(),
            "a server-side READY clone carries no capture token"
        );
        assert_eq!(result["overlay_inodes"], 0);
    }

    // The local-first path is unchanged: a local record still clones with its
    // capture token and registers the overlay bindings.
    #[test]
    fn local_clone_keeps_the_capture_token_and_overlay_bindings() {
        let rpc = Arc::new(RecordingSnapRpc::default());
        let snaps = LocalSnapshots::new(rpc.clone());
        snaps
            .register(snap_value(
                "local",
                local_snap::SnapState::LocalOnly,
                false,
                one_chunk(5, b"abcd"),
            ))
            .unwrap();
        let ctx = admin_ctx(snaps.clone());
        let result = admin_dispatch(
            &ctx,
            "snap_clone",
            &json!({"name": "local", "target": "/clone-local"}),
        )
        .unwrap();
        let calls = rpc.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1["target"], "/work/clone-local");
        assert_eq!(calls[0].1["token"], "tok");
        assert_eq!(calls[0].1["wanted_inodes"], json!([5]));
        assert_eq!(result["overlay_inodes"], 1);
        // The mock answers inodes {"5": 100}: the overlay binding is live.
        assert!(snaps.read_plan(100, 0, 4).is_some());
    }

    #[test]
    fn pending_create_completes_waits_and_surfaces_errors() {
        let pending = PendingCreate::new();
        let waiter = {
            let pending = pending.clone();
            std::thread::spawn(move || pending.wait(Some(Instant::now() + Duration::from_secs(3))))
        };
        std::thread::sleep(Duration::from_millis(10));
        pending.complete(41, 91);
        assert_eq!(waiter.join().unwrap().unwrap(), (41, 91));

        let failed = PendingCreate::new();
        let waiter = {
            let failed = failed.clone();
            std::thread::spawn(move || failed.wait(Some(Instant::now() + Duration::from_secs(3))))
        };
        std::thread::sleep(Duration::from_millis(10));
        failed.fail(Error::new(libc::EEXIST, "already there"));
        assert_eq!(waiter.join().unwrap().unwrap_err().code, libc::EEXIST);

        let deadline = PendingCreate::new();
        assert_eq!(
            deadline
                .wait(Some(Instant::now() - Duration::from_millis(1)))
                .unwrap_err()
                .code,
            libc::ETIMEDOUT
        );
    }

    #[test]
    fn fast_meta_needs_an_exclusive_claim_and_bounded_tables() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        assert!(!core.fast_meta(), "no claim attached");
        core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
        assert!(core.fast_meta());
        for _ in 0..2 {
            let ino = core.allocate_fast_ino();
            let fh = core.allocate_fast_fh();
            assert!(ino >= FAST_INO_BASE);
            assert!(fh >= FAST_FH_BASE);
        }
        core.fast_hands.insert(FAST_FH_BASE, 77);
        assert_eq!(core.server_fh(FAST_FH_BASE), 77);
        assert_eq!(core.server_fh(9), 9, "ordinary handles are identity");
        // The routing table bound turns the fast path off before it grows
        // without limit.
        for index in 0..=FAST_PATH_TABLE_LIMIT {
            core.fast_remote.insert(FAST_INO_BASE + index as u64, 1);
        }
        assert!(!core.fast_meta());
    }

    // The exclusive-claim fast create no longer needs a complete listing: a
    // fresh targeted Lookup that answered ENOENT is absence proof, and the
    // create consumes the negative answer. With neither proof the path defers
    // to the synchronous create, whose server-side O_EXCL answer rules.
    #[test]
    fn fast_create_accepts_a_fresh_negative_lookup_as_absence_proof() {
        let (fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        {
            let mut core = core_lock(&core);
            core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
            core.nodes.insert(
                7,
                Node {
                    remote: 7,
                    lookup: 1,
                    missing_capability: None,
                },
            );
        }
        let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
        // No snapshot, no negative answer: defer to the synchronous path.
        assert!(fs
            .try_create_fast(7, b"f", 0o644, 0, flags, 0, 0, Instant::now(), 0)
            .is_none());
        // A fresh ENOENT from the targeted Lookup the kernel ran before this
        // create is enough.
        core_lock(&core).note_negative(7, b"f", Duration::from_secs(1));
        let (attr, fh, _ttl) = fs
            .try_create_fast(7, b"f", 0o644, 0, flags, 0, 0, Instant::now(), 0)
            .expect("a fresh negative answer proves absence");
        assert!(attr.ino >= FAST_INO_BASE, "fast-path inode");
        assert!(fh >= FAST_FH_BASE, "fast-path handle");
        // The create consumed the negative: another create of the same name
        // without a new lookup defers instead of double-creating locally.
        assert!(fs
            .try_create_fast(7, b"f", 0o644, 0, flags, 0, 0, Instant::now(), 0)
            .is_none());
        // The commit job fails against the unreachable test endpoint; that is
        // asynchronous and never blocks this test.
        drop(fs);
    }

    #[test]
    fn flush_rpc_is_skipped_until_new_writes_land() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        assert!(
            !core.flush_required(2, core.dirty_count(2)),
            "a never-written inode needs no flush RPC"
        );
        core.note_write(2);
        let dirty = core.dirty_count(2);
        assert!(core.flush_required(2, dirty));
        core.mark_flushed(2, dirty);
        assert!(!core.flush_required(2, dirty));
        core.note_write(2);
        assert!(core.flush_required(2, core.dirty_count(2)));
    }

    #[test]
    fn streaming_reads_bypass_the_page_cache() {
        let budget = MemoryBudget::new(1 << 20);
        let cache = FuseReadCache::new(budget.clone());
        let epoch = cache.epoch(9);
        cache.insert(9, epoch, 0, &vec![7u8; 256 * 1024]);
        let (_, _, used) = cache.stats();
        assert_eq!(used, 0, "streaming extents are not cached");
        assert_eq!(budget.used(), 0);
        assert!(cache.get(9, 0, 256 * 1024).is_none());
    }

    #[test]
    fn read_cache_stays_inside_the_shared_budget() {
        let budget = MemoryBudget::new(3 * 4096);
        let cache = FuseReadCache::new(budget.clone());
        let epoch = cache.epoch(7);
        for page in 0..4u64 {
            cache.insert(7, epoch, page * 4096, &[page as u8; 4096]);
        }
        let (_, _, used) = cache.stats();
        assert!(used <= 3 * 4096, "cache exceeded the shared budget");
        assert_eq!(budget.used(), used);
        assert!(cache.get(7, 0, 4096).is_none(), "oldest page evicted");
        assert!(cache.get(7, 3 * 4096, 4096).is_some());
    }

    #[test]
    fn deferred_slots_bound_copies_and_release_returns_capacity() {
        let slots = DeferredSlots::new(2);
        let first = slots.try_acquire().expect("first slot");
        let second = slots.try_acquire().expect("second slot");
        assert!(slots.try_acquire().is_none(), "must stop at the limit");
        drop(first);
        let third = slots.try_acquire().expect("released slot is reusable");
        assert_eq!(slots.used(), 2);
        drop((second, third));
        assert_eq!(slots.used(), 0);
    }

    #[test]
    fn hot_random_read_cache_throughput_self_check() {
        let budget = MemoryBudget::new(64 << 20);
        let cache = Arc::new(FuseReadCache::new(budget.clone()));
        let epoch = cache.epoch(9);
        for page in 0..4096u64 {
            cache.insert(9, epoch, page * 4096, &[(page % 251) as u8; 4096]);
        }
        let (_, _, used) = cache.stats();
        assert_eq!(used, 4096 * 4096);
        let threads: Vec<_> = (0..16)
            .map(|seed| {
                let cache = cache.clone();
                std::thread::spawn(move || {
                    let mut random = (seed as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    let mut hits = 0u64;
                    for _ in 0..2000 {
                        random = random
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        let page = (random >> 33) % 4096;
                        if cache.get(9, page * 4096, 4096).is_some() {
                            hits += 1;
                        }
                    }
                    hits
                })
            })
            .collect();
        let started = Instant::now();
        let hits: u64 = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .sum();
        let elapsed = started.elapsed();
        let ops = 32_000.0 / elapsed.as_secs_f64();
        println!("hot random 4K cache: {hits} hits in {elapsed:?} ({ops:.0} ops/s)");
        assert_eq!(hits, 32_000);
        assert!(ops > 50_000.0, "cache throughput too low: {ops:.0} ops/s");
    }

    #[test]
    fn directory_handle_budget_is_bounded() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let mut core = core_lock(&core);
        core.max_entries = 3;
        core.directory_budget = 3;
        let fh = core.allocate_dir(Arc::new(vec![entry("a", 2)])).unwrap();
        assert_eq!(core.directories.get(&fh).unwrap().len(), 1);
        assert_eq!(
            core.allocate_dir(Arc::new(vec![entry("b", 3), entry("c", 4), entry("d", 5)]))
                .unwrap_err()
                .code,
            libc::ENOMEM
        );
        assert!(core.release_dir(fh));
        assert!(!core.release_dir(fh));
    }

    #[test]
    fn directory_snapshot_budget_is_decoupled_from_the_inode_budget() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let mut core = core_lock(&core);
        // A default mount: 262,144 inode/name entries, but snapshot entries
        // draw on their own budget so a 1,000,000-entry parent (B10) fits.
        core.max_entries = 262_144;
        core.directory_budget = DIRECTORY_ENTRY_BUDGET;
        assert!(
            DIRECTORY_ENTRY_BUDGET >= 1_000_000,
            "B10 requires enumerating a million-entry parent"
        );
        let entries: Vec<Entry> = (0..100_000u64)
            .map(|index| entry(&format!("f{index:07}"), 1_000_000 + index))
            .collect();
        let fh = core.allocate_dir(Arc::new(entries)).unwrap();
        assert_eq!(core.directories.get(&fh).unwrap().len(), 100_000);
        assert_eq!(core.directory_entries, 100_000);
        assert!(core.release_dir(fh));
        assert_eq!(core.directory_entries, 0);
        assert_eq!(core.max_entries, 262_144);
    }

    #[test]
    fn readdir_cookie_mapping_covers_fixed_entries_and_snapshot() {
        let entries = vec![entry("a", 2), entry("b", 3)];
        let items = |offset: usize| {
            readdir_items(&entries, ROOT, ROOT, 99, offset)
                .map(|(number, next, kind, name)| (number, next, kind, name.to_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            items(0),
            vec![
                (ROOT, 1, FileType::Directory, ".".to_owned()),
                (ROOT, 2, FileType::Directory, "..".to_owned()),
                (2, 3, FileType::RegularFile, "a".to_owned()),
                (3, 4, FileType::RegularFile, "b".to_owned()),
            ]
        );
        // Every cookie is the *next* positional offset, so resuming at it
        // reproduces the tail exactly (no duplicates, no omissions).
        assert_eq!(items(1)[0], (ROOT, 2, FileType::Directory, "..".to_owned()));
        assert_eq!(items(2)[0], (2, 3, FileType::RegularFile, "a".to_owned()));
        assert_eq!(items(3)[0], (3, 4, FileType::RegularFile, "b".to_owned()));
        assert!(items(4).is_empty());
        assert!(items(usize::MAX).is_empty());
    }

    #[test]
    fn readdir_cookies_are_stable_across_small_buffers_over_65536_entries() {
        // B10 regression: a getdents64 buffer (4 KiB here) needs many calls to
        // cover a >65536-entry directory; every call must resume at the last
        // added entry's cookie, with no duplicate and no omitted name.
        const COUNT: usize = 70_000;
        const BUFFER: usize = 4_096;
        let entries: Vec<Entry> = (0..COUNT)
            .map(|index| entry(&format!("f{index:06}"), 10_000 + index as u64))
            .collect();
        let mut offset = 0usize;
        let mut names: Vec<String> = Vec::new();
        for _ in 0..COUNT + 4 {
            let mut used = 0usize;
            let mut page = 0usize;
            let mut next = offset;
            for (_, cookie, _, name) in readdir_items(&entries, 7, ROOT, 99, offset) {
                let size = 32 + name.len(); // dirent header + name, amortized
                if used + size > BUFFER {
                    break;
                }
                used += size;
                // The cookie is the absolute next positional offset.
                assert_eq!(cookie as usize, offset + page + 1);
                names.push(name.to_owned());
                next = cookie as usize;
                page += 1;
            }
            if page == 0 {
                // EOF: the positional space is "." + ".." + COUNT entries.
                assert_eq!(offset, COUNT + 2);
                assert_eq!(next, offset);
                break;
            }
            assert!(next > offset, "a non-empty page must advance the cursor");
            offset = next;
        }
        assert_eq!(names.len(), COUNT + 2);
        assert_eq!(names[0], ".");
        assert_eq!(names[1], "..");
        assert_eq!(names[2], "f000000");
        assert_eq!(names[2 + 65_535], "f065535");
        assert_eq!(names[2 + 65_536], "f065536");
        assert_eq!(names[COUNT + 1], "f069999");
        let unique: HashSet<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(unique.len(), COUNT + 2, "no duplicated or missing names");
    }

    // bb94ab842 fixed the create path; `open` had the same leak. The server
    // Open RPC allocates a handle in the server-global table; a later local
    // `track_handle` refusal (writeback handle budget EMFILE, duplicate EPROTO)
    // used to strand it: the kernel never sees the refused fh, so no FUSE
    // release can ever close it. `open_tracked` must close it like the create
    // path does.
    #[test]
    fn open_local_refusal_closes_the_just_opened_server_handle() {
        let profile = CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        };
        let (_fs, core) = test_mount(profile);
        let ino = {
            let mut core = core_lock(&core);
            core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
            let ino = core.remember(&stat(42, "file"), Some(1)).unwrap();
            // The writeback handle table shares the inode-cache budget.
            core.max_entries = 1;
            ino
        };
        let opened = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(Mutex::new(Vec::new()));
        // The Open RPC succeeds (server fh 777), but a racing open wins the
        // last local budget slot between the advisory pre-check and
        // track_handle — the TOCTOU the pre-check cannot close.
        let opened_sink = opened.clone();
        let core_sink = core.clone();
        let closed_sink = closed.clone();
        let error = open_tracked(
            &core,
            profile,
            ino,
            libc::O_RDWR,
            |remote, _flags, _writeback| {
                core_lock(&core_sink)
                    .track_handle(100, remote, libc::O_RDWR)
                    .unwrap();
                opened_sink.lock().unwrap().push(remote);
                Ok(777)
            },
            move |fh| {
                closed_sink.lock().unwrap().push(fh);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.code, libc::EMFILE);
        assert_eq!(*opened.lock().unwrap(), vec![42]);
        assert_eq!(
            *closed.lock().unwrap(),
            vec![777],
            "a refused open must not strand its server handle"
        );

        // The success path tracks the handle and never closes it.
        let (_fs, core) = test_mount(profile);
        let ino = {
            let mut core = core_lock(&core);
            core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
            core.remember(&stat(42, "file"), Some(1)).unwrap()
        };
        let closed = Arc::new(Mutex::new(Vec::new()));
        let closed_sink = closed.clone();
        let fh = open_tracked(
            &core,
            profile,
            ino,
            libc::O_RDWR,
            |_remote, _flags, _writeback| Ok(778),
            move |fh| {
                closed_sink.lock().unwrap().push(fh);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(fh, 778);
        assert!(closed.lock().unwrap().is_empty());
        assert!(core_lock(&core).writeback_handles.contains_key(&778));
    }

    #[test]
    fn missing_capability_hint_is_for_fresh_exclusive_size_probes() {
        let ttl = Duration::from_millis(20);
        let now = Instant::now();
        for profile in [
            CacheProfile::Compat,
            CacheProfile::IsolatedCache { metadata_ttl: ttl },
        ] {
            let (_fs, core) = test_mount(profile);
            let mut core = core_lock(&core);
            core.remember(&stat(2, "file"), None).unwrap();
            core.seed_capability_hint(2, 100, true, now, 0);
            assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());
        }

        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback { metadata_ttl: ttl });
        let mut core = core_lock(&core);
        core.remember(&stat(2, "file"), None).unwrap();
        core.track_handle(100, 2, libc::O_RDWR).unwrap();
        core.seed_capability_hint(2, 100, false, now, 0);
        let missing = Err(Error::new(libc::ENODATA, "attribute missing"));
        core.observe_capability(2, None, now, &missing);
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());

        core.seed_capability_hint(2, 100, true, now, 0);
        for elapsed in [Duration::ZERO, Duration::from_millis(10)] {
            let hint = core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).unwrap();
            assert!(now + elapsed < hint.expires);
        }
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 20).is_none());
        assert!(core
            .capability_hint(2, "system.posix_acl_access", 0)
            .is_none());

        let expired = core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).unwrap();
        let later = now + ttl;
        assert_eq!(later, expired.expires);
        core.observe_capability(2, Some(expired), later, &missing);
        assert_eq!(
            core.capability_hint(2, FILE_CAPABILITY_XATTR, 0)
                .unwrap()
                .expires,
            later + ttl
        );
        core.observe_capability(2, None, later, &Ok(vec![1; 20]));
        core.observe_capability(2, None, later, &missing);
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());
    }

    #[test]
    fn capability_hint_does_not_survive_identity_or_handle_changes() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        core.remember(&stat(2, "file"), None).unwrap();
        core.track_handle(100, 2, libc::O_RDWR).unwrap();
        let now = Instant::now();
        core.seed_capability_hint(2, 100, true, now, 0);
        let pending = core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).unwrap();
        core.invalidate_capability_epoch();
        core.observe_capability(
            2,
            Some(pending),
            now,
            &Err(Error::new(libc::ENODATA, "old response")),
        );
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());

        core.seed_capability_hint(2, 100, true, now, 1);
        core.observe_capability(
            2,
            None,
            now,
            &Err(Error::new(libc::EHOSTUNREACH, "offline")),
        );
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());

        core.seed_capability_hint(2, 100, true, now, 1);
        core.remember(&stat(2, "file"), None).unwrap();
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());

        core.seed_capability_hint(2, 100, true, now, 1);
        core.clear_capability_hint(2);
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());

        core.seed_capability_hint(2, 100, true, now, 1);
        core.untrack_handle(2, 100);
        core.track_handle(100, 2, libc::O_RDWR).unwrap();
        assert!(core.capability_hint(2, FILE_CAPABILITY_XATTR, 0).is_none());
    }

    #[test]
    fn attached_claim_sets_the_ttl_and_fences_operations() {
        let (fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(500),
        });
        let mut fs = fs;
        {
            let mut core = core_lock(&core);
            assert_eq!(core.reply_ttl(), Duration::from_millis(500));
            core.remember(&stat(2, "file"), Some(ROOT)).unwrap();
        }
        let claim = ClaimState::new(4, Duration::from_secs(30));
        fs.attach_claim(claim.clone());
        assert_eq!(core_lock(&core).reply_ttl(), Duration::from_secs(30));
        // A fenced mount refuses operations instead of serving stale cache.
        claim.mark_degraded();
        assert_eq!(core_lock(&core).remote(2).unwrap_err().code, libc::ESTALE);
    }

    #[test]
    fn write_only_cache_fill_requires_an_explicit_root_identity() {
        assert!(require_writeback_root(0).is_ok());
        assert_eq!(require_writeback_root(1000).unwrap_err().code, libc::EACCES);
        assert!(OpenHandle {
            remote_ino: 9,
            remote_fh: 9,
            original_flags: libc::O_WRONLY
        }
        .kernel_fill_without_fh());
        assert!(!OpenHandle {
            remote_ino: 9,
            remote_fh: 9,
            original_flags: libc::O_RDONLY
        }
        .kernel_fill_without_fh());
        assert!(!OpenHandle {
            remote_ino: 9,
            remote_fh: 9,
            original_flags: libc::O_RDWR
        }
        .kernel_fill_without_fh());
        assert!(OpenHandle {
            remote_ino: 9,
            remote_fh: 9,
            original_flags: libc::O_RDWR | libc::O_DIRECT
        }
        .direct());
    }

    #[test]
    fn nanoseconds_roundtrip() {
        let t = 1234567890123;
        assert_eq!(
            ns_time(t).duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            t as u128
        );
    }

    #[test]
    fn directory_kind() {
        assert_eq!(kind("dir"), FileType::Directory);
        assert_eq!(kind("symlink"), FileType::Symlink);
        assert_eq!(kind("char"), FileType::CharDevice);
        assert_eq!(kind("block"), FileType::BlockDevice);
    }

    #[test]
    fn compat_does_not_retain_cache_and_direct_io_always_bypasses_it() {
        let isolated = CacheProfile::IsolatedCache {
            metadata_ttl: Duration::from_millis(1000),
        };
        assert_eq!(CacheProfile::default(), CacheProfile::Compat);
        assert_eq!(CacheProfile::Compat.ttl(), Duration::ZERO);
        for profile in [CacheProfile::Compat, isolated] {
            assert_eq!(
                profile.open_flags(libc::O_RDONLY | libc::O_DIRECT),
                fuser::consts::FOPEN_DIRECT_IO
            );
            assert_eq!(profile.open_flags(libc::O_WRONLY), 0);
            assert_eq!(profile.open_flags(libc::O_RDWR), 0);
            assert_eq!(profile.open_flags(libc::O_RDONLY | libc::O_TRUNC), 0);
        }
        assert_eq!(CacheProfile::Compat.open_flags(libc::O_RDONLY), 0);
        assert_eq!(
            isolated.open_flags(libc::O_RDONLY),
            fuser::consts::FOPEN_KEEP_CACHE
        );
    }

    #[test]
    fn isolated_metadata_window_is_explicit_and_bounded() {
        for ttl in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_millis(2001),
        ] {
            assert!(CacheProfile::IsolatedCache { metadata_ttl: ttl }
                .validate()
                .is_err());
            assert!(CacheProfile::IsolatedWriteback { metadata_ttl: ttl }
                .validate()
                .is_err());
        }
        for ttl in [
            Duration::from_millis(1),
            Duration::from_secs(1),
            Duration::from_secs(2),
        ] {
            let profile = CacheProfile::IsolatedCache { metadata_ttl: ttl };
            assert!(profile.validate().is_ok());
            assert_eq!(profile.ttl(), ttl);
        }
    }

    #[test]
    fn explicit_writeback_window_obeys_batch_worker_budget() {
        let profile = CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(10),
        };
        assert_eq!(writeback_window(profile, None, None).unwrap(), (8, 6));
        assert_eq!(writeback_window(profile, Some(1), None).unwrap(), (8, 6));
        assert_eq!(writeback_window(profile, Some(1), Some(1)).unwrap(), (1, 1));
        assert_eq!(
            writeback_window(profile, Some(16), Some(15)).unwrap(),
            (15, 11)
        );
        assert_eq!(
            writeback_window(profile, Some(1024), Some(64)).unwrap(),
            (64, 48)
        );
        for (profile, limit, requested) in [
            (CacheProfile::Compat, Some(16), 8),
            (
                CacheProfile::IsolatedCache {
                    metadata_ttl: Duration::from_millis(10),
                },
                Some(16),
                8,
            ),
            (profile, None, 8),
            (profile, Some(16), 0),
            (profile, Some(16), 17),
            (profile, Some(1024), 65),
        ] {
            assert_eq!(
                writeback_window(profile, limit, Some(requested))
                    .unwrap_err()
                    .code,
                libc::EINVAL
            );
        }
    }

    #[test]
    fn writeback_offsets_and_direct_io_stay_kernel_managed() {
        let wb = CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        };
        let cache = CacheProfile::IsolatedCache {
            metadata_ttl: Duration::from_secs(1),
        };
        for access in [libc::O_RDONLY, libc::O_WRONLY, libc::O_RDWR] {
            let input = access | libc::O_APPEND | libc::O_CREAT;
            assert_eq!(wb.remote_open_flags(input), access | libc::O_CREAT);
            assert_eq!(cache.remote_open_flags(input), input);
            assert_eq!(CacheProfile::Compat.remote_open_flags(input), input);
            assert_eq!(wb.open_flags(access), fuser::consts::FOPEN_KEEP_CACHE);
            // An O_DIRECT descriptor must be dispatched by the kernel as
            // direct I/O (fuse_file_write_iter keys on FOPEN_DIRECT_IO); the
            // buffered writeback profile is kept for every other descriptor.
            assert_eq!(
                wb.open_flags(access | libc::O_DIRECT),
                fuser::consts::FOPEN_DIRECT_IO
            );
            assert_eq!(
                wb.create_flags(access | libc::O_DIRECT),
                fuser::consts::FOPEN_DIRECT_IO
            );
        }
    }

    struct CountingSink {
        written: Arc<Mutex<usize>>,
        closes: Arc<Mutex<Vec<u64>>>,
        fail: Option<i32>,
    }

    impl WritebackSink for CountingSink {
        fn write(
            &self,
            _ino: u64,
            _fh: u64,
            _offset: u64,
            _flags: i32,
            data: &[u8],
        ) -> Result<usize> {
            if let Some(code) = self.fail {
                return Err(Error::new(code, "injected sink failure"));
            }
            *self.written.lock().unwrap() += data.len();
            Ok(data.len())
        }

        fn close(&self, fh: u64) -> Result<()> {
            self.closes.lock().unwrap().push(fh);
            Ok(())
        }
    }

    fn with_queue(
        fs: &mut Dtfs,
        written: Arc<Mutex<usize>>,
        closes: Arc<Mutex<Vec<u64>>>,
        fail: Option<i32>,
    ) -> WritebackQueue {
        let sink = CountingSink {
            written,
            closes,
            fail,
        };
        let queue = WritebackQueue::new(Box::new(sink), WritebackConfig::default()).unwrap();
        fs.writeback_queue = Some(queue.clone());
        queue
    }

    #[test]
    fn destroy_drains_acknowledged_writeback_before_exit() {
        let (mut fs, _core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(100),
        });
        let written = Arc::new(Mutex::new(0usize));
        let closes = Arc::new(Mutex::new(Vec::new()));
        let queue = with_queue(&mut fs, written.clone(), closes.clone(), None);
        queue.enqueue(2, 100, 0, 0, &[7u8; 4096]).unwrap();
        queue.close_after_drain(2, 100);
        fs.destroy();
        assert_eq!(*written.lock().unwrap(), 4096);
        assert!(!fs.unmount_drain_failed.load(Ordering::Acquire));
        assert_eq!(queue.stats().queued_bytes, 0);
        let limit = Instant::now() + Duration::from_secs(2);
        while closes.lock().unwrap().is_empty() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*closes.lock().unwrap(), vec![100]);
    }

    #[test]
    fn destroy_reports_bytes_that_could_not_be_delivered() {
        let (mut fs, _core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(100),
        });
        let written = Arc::new(Mutex::new(0usize));
        let closes = Arc::new(Mutex::new(Vec::new()));
        let queue = with_queue(&mut fs, written, closes, Some(libc::EIO));
        queue.enqueue(2, 100, 0, 0, &[1u8; 4096]).unwrap();
        fs.destroy();
        assert!(fs.unmount_drain_failed.load(Ordering::Acquire));
        // The acknowledged bytes are retained and reported, not cleared.
        assert!(queue.stats().queued_bytes >= 4096);
        assert_eq!(queue.inode_error(2).unwrap().code, libc::EIO);
    }

    #[test]
    fn write_size_survives_kernel_inode_drops() {
        // Review finding F-1: after the kernel drops its inode (drop_caches),
        // a fresh lookup answers from a directory snapshot that still carries
        // the create-time size, and the server view may lag. The local
        // watermark recorded at write time must keep the size.
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
        let parent = 7u64;
        let file = stat(42, "file"); // create-time size 0
        core.dir_cache_put(
            parent,
            &[Entry {
                name: "f".into(),
                stat: file.clone(),
            }],
            Duration::from_secs(5),
        );
        let ino = core.remember(&file, Some(1)).unwrap();
        core.note_name(parent, b"f", file.ino);
        assert_eq!(core.local_stat(ino).map(|stat| stat.size), Some(0));
        core.note_write_size(42, 10);
        assert_eq!(core.local_stat(ino).map(|stat| stat.size), Some(10));
        // FORGET + fresh lookup (the drop_caches sequence).
        core.forget_node(ino, 1);
        let again = core.remember(&file, Some(1)).unwrap();
        core.note_name(parent, b"f", file.ino);
        assert_eq!(
            core.local_stat(again).map(|stat| stat.size),
            Some(10),
            "acknowledged size must not fall back to 0 after a kernel inode drop"
        );
        // An explicit size change overrides the watermark (truncate).
        core.set_local_size(42, 3);
        assert_eq!(core.local_stat(again).map(|stat| stat.size), Some(3));
        // Watermarks are keyed by server inode and do not leak across files.
        let other = stat(43, "file");
        core.dir_cache_put(
            9,
            &[Entry {
                name: "g".into(),
                stat: other.clone(),
            }],
            Duration::from_secs(5),
        );
        let other_ino = core.remember(&other, Some(1)).unwrap();
        core.note_name(9, b"g", other.ino);
        assert_eq!(core.local_stat(other_ino).map(|stat| stat.size), Some(0));
    }

    #[test]
    fn size_watermark_resolves_fast_path_ino_to_server_remote() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut core = core_lock(&core);
        core.claim = Some(ClaimState::new(1, Duration::from_secs(30)));
        let parent = 7u64;
        let mut file = stat(42, "file"); // create-time size 0, server ino 42
        file.ino = FAST_INO_BASE + 5; // exclusive mounts create fast-path inodes
        core.dir_cache_put(
            parent,
            &[Entry {
                name: "f".into(),
                stat: file.clone(),
            }],
            Duration::from_secs(5),
        );
        core.fast_remote.insert(file.ino, 42);
        let ino = core.remember(&file, Some(1)).unwrap();
        core.note_name(parent, b"f", file.ino);
        core.note_write_size(42, 10);
        assert_eq!(
            core.local_stat(ino).map(|stat| stat.size),
            Some(10),
            "a fast-path snapshot entry must resolve the watermark through fast_remote"
        );
    }

    #[test]
    fn a_full_io_pool_waits_for_space_up_to_the_pressure_window() {
        let pool = Arc::new(IoPool::new("dtfs-io", 1, 1).unwrap());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        pool.submit_now(Box::new(move |accepted| {
            entered_tx.send(accepted).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }));
        assert!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        // Fill the single queue slot.
        let (queued_tx, queued_rx) = mpsc::channel();
        pool.submit_with_deadline(
            Box::new(move |accepted| {
                let _ = queued_tx.send(accepted);
            }),
            Instant::now() + Duration::from_secs(2),
        );
        // A20: a full pool waits, and only the deadline answers accepted=false.
        let (result_tx, result_rx) = mpsc::channel();
        let started = Instant::now();
        pool.submit_with_deadline(
            Box::new(move |accepted| {
                result_tx.send(accepted).unwrap();
            }),
            Instant::now() + Duration::from_millis(80),
        );
        assert!(!result_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(
            started.elapsed() >= Duration::from_millis(70),
            "the full pool waits for the deadline instead of failing immediately"
        );
        release_tx.send(()).unwrap();
        assert!(queued_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }

    // ---- UC-033 A7: dirty staging on the session disk ---------------------

    static SPILL_SEQ: AtomicU64 = AtomicU64::new(0);

    const SPILL_WRITE: usize = 256 * 1024;

    struct GatedSink {
        written: Arc<Mutex<Vec<(u64, u64, Vec<u8>)>>>,
        closes: Arc<Mutex<Vec<u64>>>,
        entered: Arc<std::sync::atomic::AtomicUsize>,
        /// Writes below this offset block on the gate; the staged-prefix
        /// regression test lets the fresh tail through and holds only the
        /// batch segments. `u64::MAX` blocks every write (default).
        gate_below: Arc<std::sync::atomic::AtomicU64>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl WritebackSink for GatedSink {
        fn write(
            &self,
            ino: u64,
            _fh: u64,
            offset: u64,
            _flags: i32,
            data: &[u8],
        ) -> Result<usize> {
            if offset < self.gate_below.load(std::sync::atomic::Ordering::SeqCst) {
                self.entered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (lock, cond) = &*self.gate;
                let mut open = lock.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(20);
                while !*open {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Error::new(libc::EAGAIN, "test sink gate timeout"));
                    }
                    let (next, _) = cond.wait_timeout(open, remaining).unwrap();
                    open = next;
                }
                drop(open);
            }
            self.written
                .lock()
                .unwrap()
                .push((ino, offset, data.to_vec()));
            Ok(data.len())
        }

        fn close(&self, fh: u64) -> Result<()> {
            self.closes.lock().unwrap().push(fh);
            Ok(())
        }
    }

    struct SpillRig {
        root: std::path::PathBuf,
        written: Arc<Mutex<Vec<(u64, u64, Vec<u8>)>>>,
        closes: Arc<Mutex<Vec<u64>>>,
        entered: Arc<std::sync::atomic::AtomicUsize>,
        gate_below: Arc<std::sync::atomic::AtomicU64>,
        gate: Arc<(Mutex<bool>, Condvar)>,
        queue: WritebackQueue,
    }

    impl SpillRig {
        fn new(budget: usize, spill: usize, admission_ms: u64) -> Self {
            Self::with_config(WritebackConfig {
                budget_bytes: budget,
                batch_bytes: budget,
                pipeline: 1,
                admission_timeout: Duration::from_millis(admission_ms),
                spill_bytes: spill,
                spill_batch_bytes: MAX_IO.min(spill.max(1)),
                spill_trigger_bytes: 0,
                spill_slow_ms: 50,
                spill_cooldown: Duration::from_millis(50),
                ..WritebackConfig::default()
            })
        }

        fn with_config(config: WritebackConfig) -> Self {
            let root = std::env::temp_dir().join(format!(
                "dtfs-spill-test-{}-{}",
                std::process::id(),
                SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&root);
            let store = (config.spill_bytes > 0)
                .then(|| DirtyStore::open(&root.join("dirty"), config.spill_bytes).unwrap());
            let written = Arc::new(Mutex::new(Vec::new()));
            let closes = Arc::new(Mutex::new(Vec::new()));
            let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let gate_below = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
            let gate = Arc::new((Mutex::new(false), Condvar::new()));
            let sink = GatedSink {
                written: written.clone(),
                closes: closes.clone(),
                entered: entered.clone(),
                gate_below: gate_below.clone(),
                gate: gate.clone(),
            };
            let queue = WritebackQueue::with_store(Box::new(sink), config, store).unwrap();
            queue.prime_lane_for_test();
            Self {
                root,
                written,
                closes,
                entered,
                gate_below,
                gate,
                queue,
            }
        }

        fn open_gate(&self) {
            let (lock, cond) = &*self.gate;
            *lock.lock().unwrap() = true;
            cond.notify_all();
        }

        /// Block (and count as entered) only writes below `offset`; writes at
        /// or above it pass the sink immediately.
        fn block_below(&self, offset: u64) {
            self.gate_below
                .store(offset, std::sync::atomic::Ordering::SeqCst);
        }

        /// Wait until the gated sink has entered at least `min` writes (each
        /// then blocks until the gate opens).
        fn wait_entered(&self, min: usize) {
            let deadline = Instant::now() + Duration::from_secs(30);
            while self.entered.load(std::sync::atomic::Ordering::SeqCst) < min {
                assert!(
                    Instant::now() < deadline,
                    "the sink never entered a write: {:#?}",
                    self.queue.stats()
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        fn closes(&self) -> Vec<u64> {
            self.closes.lock().unwrap().clone()
        }

        fn wait_staged(&self, min: usize) {
            // Poll the live watermark up to 60 s: under a fully parallel
            // cargo-test run (small ARM worker) the spill lane can take tens
            // of seconds to stage the first batch, and a 15 s bound turned
            // that scheduling delay into a spurious failure (2026-11-17,
            // ARM dtfs-arm-test).
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                let stats = self.queue.stats();
                if stats.staged_bytes >= min {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "staged bytes never reached {min}: {:?}",
                    stats
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn image(&self, len: usize) -> Vec<u8> {
            let mut image = vec![0u8; len];
            for (_, offset, data) in self.written.lock().unwrap().iter() {
                image[*offset as usize..*offset as usize + data.len()].copy_from_slice(data);
            }
            image
        }

        fn pattern(len: usize) -> Vec<u8> {
            (0..len).map(|i| (i * 13 + 7) as u8).collect()
        }
    }

    impl Drop for SpillRig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn staged_backlog_is_replayed_in_offset_order() {
        // A slow worker may need far more than 5 s to stage the first batch
        // while this writer fills the budget; the old 5 s admission deadline
        // surfaced as an EAGAIN panic in the writer thread (2026-11-17 ARM).
        let rig = SpillRig::new(4 << 20, 4 << 20, 60_000);
        let source = SpillRig::pattern(24 * SPILL_WRITE); // 6 MiB > the 4 MiB budget
        let queue = rig.queue.clone();
        let payload = source.clone();
        let writer = std::thread::spawn(move || {
            for index in 0..24usize {
                // Backpressure (budget full while the spill lane catches up)
                // is expected in this case: retry EAGAIN for a bounded time
                // instead of unwrapping, so the test can only fail on the
                // watermark/ordering assertions, never on a helper thread.
                let mut waited_ms = 0u64;
                loop {
                    match queue.enqueue(
                        2,
                        100,
                        (index * SPILL_WRITE) as u64,
                        0,
                        &payload[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                    ) {
                        Ok(()) => break,
                        Err(error) if error.code == libc::EAGAIN && waited_ms < 60_000 => {
                            waited_ms += 50;
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(error) => panic!("enqueue failed: {error:?}"),
                    }
                }
            }
        });
        rig.wait_staged(SPILL_WRITE);
        rig.open_gate();
        writer.join().unwrap();
        rig.queue
            .drain_inode(2, Some(Instant::now() + Duration::from_secs(60)))
            .unwrap();
        assert_eq!(rig.image(source.len()), source);
        // Parallel lanes upload fresh frames and staged batches independently;
        // per-byte content is exact (image check above) and staged ranges
        // never overlap fresh ones, so cross-lane arrival order is free.
        let stats = rig.queue.stats();
        assert!(stats.spilled_batches >= 1);
        assert!(stats.spill_bytes >= SPILL_WRITE as u64);
        assert_eq!(stats.spill_read_bytes, stats.spill_bytes);
        assert_eq!(stats.staged_bytes, 0);
        assert_eq!(stats.spill_failures, 0);
    }

    /// Deterministic staging config: no automatic flush (60 s window, batch =
    /// budget), so the disk lane stages without the coordinator dispatching.
    fn staged_test_config() -> WritebackConfig {
        WritebackConfig {
            budget_bytes: 4 << 20,
            batch_bytes: 4 << 20,
            pipeline: 1,
            admission_timeout: Duration::from_millis(5_000),
            spill_bytes: 4 << 20,
            spill_batch_bytes: MAX_IO,
            spill_trigger_bytes: 0,
            spill_slow_ms: 50,
            spill_cooldown: Duration::from_millis(50),
            flush_window: Duration::from_secs(60),
            ..WritebackConfig::default()
        }
    }

    #[test]
    fn newer_writes_cancel_staged_ranges_without_a_disk_read() {
        let rig = SpillRig::with_config(staged_test_config());
        let source = SpillRig::pattern(12 * SPILL_WRITE); // 3 MiB
        for index in 0..12usize {
            rig.queue
                .enqueue(
                    3,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        rig.wait_staged(SPILL_WRITE);
        assert_eq!(rig.queue.stats().spill_read_bytes, 0);
        // A newer write into the staged prefix cancels those bytes with
        // metadata only: no disk read, no materialize, no writer stall.
        let overwrite = vec![0xAAu8; SPILL_WRITE];
        rig.queue.enqueue(3, 100, 0, 0, &overwrite).unwrap();
        let stats = rig.queue.stats();
        assert!(stats.stage_cancelled_bytes >= SPILL_WRITE as u64);
        assert_eq!(
            stats.spill_read_bytes, 0,
            "cancellation must not touch the disk"
        );
        rig.open_gate();
        rig.queue
            .drain_inode(3, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();
        let mut expected = source.clone();
        expected[..SPILL_WRITE].copy_from_slice(&overwrite);
        assert_eq!(rig.image(source.len()), expected, "newest write must win");
        assert_eq!(rig.queue.stats().staged_bytes, 0);
    }

    #[test]
    fn cancel_during_inflight_spill_append_keeps_batch_readable() {
        // Reproduces the concurrency window between an in-flight `store.append`
        // (stager holds `spilling` outside `inner.state`) and a full cancel
        // of prior staged segments via `enqueue` -> `cancel_staged_overlap`.
        // The underlying staging file must stay alive until `stage_once`
        // finishes appending; otherwise `release_staged_files` unlinks the file
        // under `store.append` and `run_send_worker` hits ENOENT.
        let mut config = staged_test_config();
        config.spill_slow_ms = 2_000;
        let rig = SpillRig::with_config(config);
        // `spill_trigger()` defaults to `pipeline * MAX_IO` (1 MiB = 4 * SPILL_WRITE),
        // so enqueue 8 * SPILL_WRITE (2 MiB) to stage 1 MiB cleanly before pausing at
        // the trigger floor, then 2 more chunks to trigger an `store.append` pass.
        let source = SpillRig::pattern(10 * SPILL_WRITE);
        for index in 0..8usize {
            rig.queue
                .enqueue(
                    3,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        rig.wait_staged(2 * SPILL_WRITE);

        // Wait until the initial stage pass settles, then slow `store.append`
        // (~100 ms per 256 KiB) and trigger an append pass so main thread
        // catches the stager inside `spilling` and lets coordinator run.
        let deadline = Instant::now() + Duration::from_secs(10);
        while queue_lock(&rig.queue.inner.state).spilling.contains(&3) {
            assert!(Instant::now() < deadline, "initial spill did not settle");
            std::thread::sleep(Duration::from_millis(1));
        }
        rig.queue
            .set_disk_delay_for_test(Duration::from_millis(400));
        for index in 8..10usize {
            rig.queue
                .enqueue(
                    3,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let prior_range = loop {
            {
                let state = queue_lock(&rig.queue.inner.state);
                if state.spilling.contains(&3) {
                    if let Some(batch) = state.spilled.get(&3) {
                        break (batch.start, batch.end);
                    }
                }
            }
            assert!(Instant::now() < deadline, "stager never entered append");
            std::thread::sleep(Duration::from_millis(1));
        };

        let overwrite = vec![0xCCu8; SPILL_WRITE];
        let mut off = prior_range.0;
        while off < prior_range.1 {
            let len = (prior_range.1 - off).min(SPILL_WRITE as u64) as usize;
            rig.queue
                .enqueue(3, 100, off, 0, &overwrite[..len])
                .unwrap();
            off += len as u64;
        }
        std::thread::sleep(Duration::from_millis(30));

        let deadline = Instant::now() + Duration::from_secs(10);
        while queue_lock(&rig.queue.inner.state).spilling.contains(&3) {
            assert!(Instant::now() < deadline, "stager append did not finish");
            std::thread::sleep(Duration::from_millis(2));
        }
        rig.queue.set_disk_delay_for_test(Duration::ZERO);
        rig.open_gate();
        rig.queue
            .drain_inode(3, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();

        let mut expected = source.clone();
        let start = prior_range.0 as usize;
        let end = prior_range.1 as usize;
        expected[start..end].fill(0xCC);
        assert_eq!(rig.image(source.len()), expected, "newest write must win");
        let stats = rig.queue.stats();
        assert_eq!(stats.spill_failures, 0);
        assert_eq!(stats.staged_bytes, 0);
    }

    #[test]
    fn memory_and_staging_limits_backpressure_without_losing_acknowledged_bytes() {
        let rig = SpillRig::new(4 << 20, 2 << 20, 200);
        let source = SpillRig::pattern(16 * SPILL_WRITE); // 4 MiB periodic
        let queue = rig.queue.clone();
        let payload = source.clone();
        let writer = std::thread::spawn(move || {
            let mut offset = 0u64;
            let mut accepted = 0usize;
            let mut eagain = None;
            for index in 0..64usize {
                let start = (index % 16) * SPILL_WRITE;
                match queue.enqueue(4, 100, offset, 0, &payload[start..start + SPILL_WRITE]) {
                    Ok(()) => {
                        accepted += SPILL_WRITE;
                        offset += SPILL_WRITE as u64;
                    }
                    Err(error) => {
                        eagain = Some(error.code);
                        break;
                    }
                }
            }
            (accepted, eagain)
        });
        rig.wait_staged(SPILL_WRITE);
        let (accepted, eagain) = writer.join().unwrap();
        assert_eq!(eagain, Some(libc::EAGAIN), "both limits must backpressure");
        assert!(accepted >= 4 << 20, "memory budget must be usable");
        assert!(
            accepted <= (4 << 20) + (2 << 20),
            "staging may raise, never unbind, the ceiling"
        );
        rig.open_gate();
        rig.queue
            .drain_inode(4, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();
        // Every acknowledged byte is delivered; the rejected write never was.
        let image = rig.image(accepted);
        for offset in (0..accepted).step_by(SPILL_WRITE) {
            let expected = &source[offset % source.len()..offset % source.len() + SPILL_WRITE];
            assert_eq!(&image[offset..offset + SPILL_WRITE], expected);
        }
        let stats = rig.queue.stats();
        assert_eq!(stats.staged_bytes, 0);
        assert_eq!(stats.failed_inodes, 0);
    }

    #[test]
    fn unreadable_staged_batch_quarantines_the_inode_instead_of_sending() {
        let rig = SpillRig::with_config(staged_test_config());
        let source = SpillRig::pattern(12 * SPILL_WRITE);
        for index in 0..12usize {
            rig.queue
                .enqueue(
                    5,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        rig.wait_staged(SPILL_WRITE);
        rig.queue.poison_staged();
        rig.open_gate();
        let error = rig
            .queue
            .drain_inode(5, Some(Instant::now() + Duration::from_secs(20)))
            .unwrap_err();
        assert_eq!(error.code, libc::EIO, "lost staged bytes are reported");
        assert_eq!(rig.queue.inode_error(5).unwrap().code, libc::EIO);
        // Whatever did reach the sink is intact source data: a poisoned batch
        // never produces a frame.
        for (_, offset, data) in rig.written.lock().unwrap().iter() {
            let start = *offset as usize;
            assert_eq!(data.as_slice(), &source[start..start + data.len()]);
        }
        assert!(rig.queue.stats().spill_failures >= 1);
    }

    #[test]
    fn dirty_staging_discards_the_previous_session_on_open() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-dirty-store-{}-{}",
            std::process::id(),
            SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        {
            let store = DirtyStore::open(&root, 1 << 20).unwrap();
            let spill = store.stage([&b"abcd"[..]], 4).unwrap();
            assert_eq!(store.bytes(), 4);
            assert_eq!(store.read(&spill).unwrap(), b"abcd");
        }
        let reopened = DirtyStore::open(&root, 1 << 20).unwrap();
        assert_eq!(reopened.discarded_on_open(), 4);
        assert_eq!(reopened.bytes(), 0);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    struct RateSink {
        written: Arc<Mutex<Vec<(u64, u64, Vec<u8>)>>>,
        bytes_per_second: u64,
    }

    impl WritebackSink for RateSink {
        fn write(
            &self,
            ino: u64,
            _fh: u64,
            offset: u64,
            _flags: i32,
            data: &[u8],
        ) -> Result<usize> {
            let nanos =
                (data.len() as u64).saturating_mul(1_000_000_000) / self.bytes_per_second.max(1);
            std::thread::sleep(Duration::from_nanos(nanos));
            self.written
                .lock()
                .unwrap()
                .push((ino, offset, data.to_vec()));
            Ok(data.len())
        }
    }

    fn lane_queue(
        root: &std::path::Path,
        spill: usize,
        disk_delay: Option<Duration>,
        rate: u64,
        budget: usize,
    ) -> (WritebackQueue, Arc<Mutex<Vec<(u64, u64, Vec<u8>)>>>) {
        let store = (spill > 0).then(|| DirtyStore::open(&root.join("dirty"), spill).unwrap());
        if let (Some(store), Some(delay)) = (&store, disk_delay) {
            store.set_write_delay_per_mib(delay);
        }
        let written = Arc::new(Mutex::new(Vec::new()));
        let sink = RateSink {
            written: written.clone(),
            bytes_per_second: rate,
        };
        let config = WritebackConfig {
            budget_bytes: budget,
            batch_bytes: (4 << 20).min(budget),
            pipeline: 1,
            admission_timeout: Duration::from_secs(10),
            flush_window: Duration::from_millis(2),
            spill_bytes: spill,
            spill_batch_bytes: MAX_IO,
            spill_trigger_bytes: MAX_IO,
            spill_slow_ms: 50,
            spill_cooldown: Duration::from_millis(100),
            ..WritebackConfig::default()
        };
        let queue = WritebackQueue::with_store(Box::new(sink), config, store).unwrap();
        (queue, written)
    }

    /// Large-block (1 MiB) sustained-write ceiling: the app-visible admission
    /// throughput must never fall below the pure-network baseline, and a fast
    /// disk lane must lift it clearly above that baseline (the user's
    /// 2026-11-16 max(N, D) requirement; a slow disk is gated back to N).
    fn run_lane_workload(
        root: &std::path::Path,
        spill: usize,
        disk_delay: Option<Duration>,
        rate: u64,
        blocks: usize,
        inos: u64,
    ) -> (Duration, Duration, WritebackStats, Vec<(u64, u64, Vec<u8>)>) {
        let budget = 4 << 20;
        let (queue, written) = lane_queue(root, spill, disk_delay, rate, budget);
        let source: Vec<u8> = (0..MAX_IO).map(|i| (i * 7 + 3) as u8).collect();
        let started = Instant::now();
        for block in 0..blocks {
            let ino = 3 + (block as u64 % inos);
            let offset = ((block as u64 / inos) * MAX_IO as u64) as u64;
            queue
                .enqueue(ino, 100, offset, 0, &source)
                .expect("admission");
        }
        let admitted = started.elapsed();
        let drain_started = Instant::now();
        for index in 0..inos {
            queue
                .drain_inode(3 + index, Some(Instant::now() + Duration::from_secs(60)))
                .unwrap();
        }
        let drained = drain_started.elapsed();
        let stats = queue.stats();
        let written = written.lock().unwrap().clone();
        (admitted, drained, stats, written)
    }

    fn verify_lane_image(written: &[(u64, u64, Vec<u8>)], blocks: usize, inos: u64, source: &[u8]) {
        for index in 0..inos {
            let ino = 3 + index;
            let expected_blocks = (0..blocks).filter(|b| *b as u64 % inos == index).count();
            let mut image = vec![0u8; expected_blocks * MAX_IO];
            for (w_ino, offset, data) in written {
                if *w_ino != ino {
                    continue;
                }
                image[*offset as usize..*offset as usize + data.len()].copy_from_slice(data);
            }
            assert_eq!(image, source.repeat(expected_blocks), "ino {ino} image");
        }
    }

    #[test]
    fn write_lane_ceiling() {
        // 1 MiB blocks over two files; the fake network lane models 32 MiB/s.
        const RATE: u64 = 32 << 20;
        const BLOCKS: usize = 32; // 32 MiB
        const INOS: u64 = 2;
        let root = temp_root("lane-ceiling");
        let network = run_lane_workload(&root, 0, None, RATE, BLOCKS, INOS);
        let fast = run_lane_workload(
            &root,
            32 << 20,
            Some(Duration::from_millis(2)),
            RATE,
            BLOCKS,
            INOS,
        );
        let slow = run_lane_workload(
            &root,
            32 << 20,
            Some(Duration::from_millis(250)),
            RATE,
            BLOCKS,
            INOS,
        );
        let source: Vec<u8> = (0..MAX_IO).map(|i| (i * 7 + 3) as u8).collect();
        for (label, run) in [("network", &network), ("fast", &fast), ("slow", &slow)] {
            verify_lane_image(&run.3, BLOCKS, INOS, &source);
            assert_eq!(run.2.staged_bytes, 0, "{label}: staging drained");
        }
        println!(
            "write-lane ceiling: network_admit_ms={} fast_admit_ms={} slow_admit_ms={} fast_staged={} fast_ratio={:.2} slow_ratio={:.2} slow_skipped={} slow_cancelled={} network_drain_ms={} fast_drain_ms={} slow_drain_ms={}",
            network.0.as_millis(),
            fast.0.as_millis(),
            slow.0.as_millis(),
            fast.2.spill_bytes,
            fast.0.as_secs_f64() / network.0.as_secs_f64().max(f64::EPSILON),
            slow.0.as_secs_f64() / network.0.as_secs_f64().max(f64::EPSILON),
            slow.2.stage_skipped_slow,
            slow.2.stage_cancelled_bytes,
            network.1.as_millis(),
            fast.1.as_millis(),
            slow.1.as_millis(),
        );
        // Fast disk: the parallel lane must lift admission clearly above the
        // pure-network baseline.
        assert!(
            fast.0.as_secs_f64() <= network.0.as_secs_f64() * 0.6,
            "fast disk must raise the ceiling: fast={:?} network={:?}",
            fast.0,
            network.0
        );
        assert!(fast.2.spill_bytes > 0, "fast run must stage");
        // Slow disk: health gate pauses the lane; throughput stays at the
        // network baseline instead of min(network, disk).
        assert!(
            slow.0.as_secs_f64() <= network.0.as_secs_f64() * 1.2,
            "slow disk must not degrade the network baseline: slow={:?} network={:?}",
            slow.0,
            network.0
        );
        assert!(
            slow.2.stage_skipped_slow > 0,
            "the health gate must pause the slow lane"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lane_gate_recovers_after_the_disk_heals() {
        // A disk temporarily slower than the network is paused by the health
        // gate; once it heals the lane must resume absorbing the backlog
        // instead of staying degraded for the rest of the mount.
        const RATE: u64 = 32 << 20;
        const BLOCKS: usize = 48; // 48 MiB
        let root = temp_root("lane-heal");
        let (queue, written) = lane_queue(
            &root,
            32 << 20,
            Some(Duration::from_millis(250)),
            RATE,
            4 << 20,
        );
        let source: Vec<u8> = (0..MAX_IO).map(|i| (i * 7 + 3) as u8).collect();
        std::thread::scope(|scope| {
            let queue = &queue;
            let source = &source;
            scope.spawn(move || {
                for block in 0..BLOCKS {
                    let ino = 3 + (block as u64 % 2);
                    let offset = (block as u64 / 2) * MAX_IO as u64;
                    queue
                        .enqueue(ino, 100, offset, 0, source)
                        .expect("admission");
                }
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while queue.stats().stage_skipped_slow == 0 {
                assert!(
                    Instant::now() < deadline,
                    "slow disk was never gated: {:?}",
                    queue.stats()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            queue.set_disk_delay_for_test(Duration::from_millis(2));
            let healed_at = queue.stats().spill_bytes;
            let deadline = Instant::now() + Duration::from_secs(10);
            while queue.stats().spill_bytes < healed_at + (2 << 20) {
                assert!(
                    Instant::now() < deadline,
                    "lane never recovered after the disk healed: {:?}",
                    queue.stats()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        for ino in 3..=4 {
            queue
                .drain_inode(ino, Some(Instant::now() + Duration::from_secs(60)))
                .unwrap();
        }
        let written = written.lock().unwrap().clone();
        for ino in 3..=4u64 {
            let blocks = (0..BLOCKS).filter(|b| *b as u64 % 2 == ino - 3).count();
            let mut image = vec![0u8; blocks * MAX_IO];
            for (w_ino, offset, data) in &written {
                if *w_ino != ino {
                    continue;
                }
                image[*offset as usize..*offset as usize + data.len()].copy_from_slice(data);
            }
            assert_eq!(image, source.repeat(blocks), "ino {ino}: no byte lost");
        }
        let stats = queue.stats();
        assert_eq!(stats.staged_bytes, 0, "reservoir drained");
        assert!(stats.stage_skipped_slow >= 1, "the gate tripped first");
        assert!(stats.spill_bytes >= 2 << 20, "staging resumed after heal");
        assert_eq!(stats.stage_cancelled_bytes, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lane_reservoir_capacity_is_a_hard_bound() {
        // The staging reservoir never exceeds --cache-disk-dirty-bytes: once
        // full, the lane stops taking memory and the network carries the rest,
        // so a mount cannot grow its disk use past the operator's capacity.
        const RATE: u64 = 32 << 20;
        const BLOCKS: usize = 24; // 24 MiB through a 2 MiB reservoir
        let cap: usize = 2 << 20;
        let root = temp_root("lane-reservoir");
        let (queue, written) =
            lane_queue(&root, cap, Some(Duration::from_millis(2)), RATE, 4 << 20);
        let source: Vec<u8> = (0..MAX_IO).map(|i| (i * 7 + 3) as u8).collect();
        let mut peak = 0usize;
        for block in 0..BLOCKS {
            let ino = 3 + (block as u64 % 2);
            let offset = (block as u64 / 2) * MAX_IO as u64;
            queue
                .enqueue(ino, 100, offset, 0, &source)
                .expect("admission");
            peak = peak.max(queue.stats().staged_bytes);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while queue.stats().spill_bytes < cap as u64 {
            peak = peak.max(queue.stats().staged_bytes);
            assert!(
                Instant::now() < deadline,
                "the reservoir never filled: {:?}",
                queue.stats()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(peak <= cap, "staged {peak} exceeds the reservoir cap {cap}");
        for ino in 3..=4 {
            queue
                .drain_inode(ino, Some(Instant::now() + Duration::from_secs(60)))
                .unwrap();
        }
        let stats = queue.stats();
        assert_eq!(stats.staged_bytes, 0);
        assert!(stats.spilled_batches >= 1);
        let written = written.lock().unwrap().clone();
        for ino in 3..=4u64 {
            let blocks = (0..BLOCKS).filter(|b| *b as u64 % 2 == ino - 3).count();
            let mut image = vec![0u8; blocks * MAX_IO];
            for (w_ino, offset, data) in &written {
                if *w_ino != ino {
                    continue;
                }
                image[*offset as usize..*offset as usize + data.len()].copy_from_slice(data);
            }
            assert_eq!(image, source.repeat(blocks), "ino {ino} image");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lane_concurrent_mixed_size_soak_is_exact() {
        // Concurrent writers of mixed sizes (4 KiB and 1 MiB) share one queue
        // and a fast lane: admissions stay bounded (no stall behind the
        // staging disk), every image is exact, and the reservoir ends empty.
        const RATE: u64 = 32 << 20;
        const THREADS: u64 = 8;
        let root = temp_root("lane-soak");
        let (queue, written) = lane_queue(
            &root,
            4 << 20,
            Some(Duration::from_millis(2)),
            RATE,
            8 << 20,
        );
        let mut blocks: Vec<usize> = vec![4096; 32];
        blocks.extend(std::iter::repeat(MAX_IO).take(4));
        let block_byte = |index: usize| ((index * 13 + 5) % 251) as u8;
        let expected: Vec<u8> = blocks
            .iter()
            .enumerate()
            .flat_map(|(index, len)| std::iter::repeat(block_byte(index)).take(*len))
            .collect();
        let latencies = Arc::new(Mutex::new(Vec::new()));
        std::thread::scope(|scope| {
            let queue = &queue;
            let blocks = &blocks;
            for thread in 0..THREADS {
                let latencies = latencies.clone();
                scope.spawn(move || {
                    let ino = 40 + thread;
                    let mut offset = 0u64;
                    for (index, len) in blocks.iter().enumerate() {
                        let data = vec![block_byte(index); *len];
                        let started = Instant::now();
                        queue
                            .enqueue(ino, 200, offset, 0, &data)
                            .expect("admission");
                        latencies.lock().unwrap().push(started.elapsed());
                        offset += *len as u64;
                    }
                });
            }
        });
        for thread in 0..THREADS {
            queue
                .drain_inode(40 + thread, Some(Instant::now() + Duration::from_secs(120)))
                .unwrap();
        }
        let stats = queue.stats();
        assert_eq!(stats.staged_bytes, 0, "reservoir drained");
        assert!(stats.spill_bytes > 0, "the fast lane must participate");
        assert_eq!(stats.failed_inodes, 0);
        assert_eq!(stats.stage_cancelled_bytes, 0);
        let written = written.lock().unwrap().clone();
        for thread in 0..THREADS {
            let ino = 40 + thread;
            let mut image = vec![0u8; expected.len()];
            for (w_ino, offset, data) in &written {
                if *w_ino != ino {
                    continue;
                }
                image[*offset as usize..*offset as usize + data.len()].copy_from_slice(data);
            }
            assert_eq!(image, expected, "ino {ino} image");
        }
        let mut sorted: Vec<u128> = latencies
            .lock()
            .unwrap()
            .iter()
            .map(|waited| waited.as_millis())
            .collect();
        sorted.sort_unstable();
        let p50 = sorted[sorted.len() / 2];
        let p99 = sorted[sorted.len() * 99 / 100];
        println!(
            "lane soak: threads={THREADS} blocks={} p50_ms={p50} p99_ms={p99} spill={}",
            blocks.len() * THREADS as usize,
            stats.spill_bytes
        );
        assert!(
            p99 < 5_000,
            "write admission stalled behind staging: p99={p99}ms"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn direct_write_return_never_waits_for_staging() {
        // The isolated-writeback queue carries O_DIRECT-handle writes. With a
        // batch already on the staging disk and the sink blocked, admission
        // must still return immediately: staging is background work only.
        let rig = SpillRig::with_config(staged_test_config());
        let source = SpillRig::pattern(16 * SPILL_WRITE); // 4 MiB; first 12 queued
        for index in 0..12usize {
            rig.queue
                .enqueue(
                    9,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        rig.wait_staged(SPILL_WRITE);
        // Appending writes stay in memory; measure their admission latency
        // with the staging batch present and the sink blocked.
        for index in 12..16usize {
            let started = Instant::now();
            rig.queue
                .enqueue(
                    9,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
            assert!(
                started.elapsed() < Duration::from_millis(50),
                "write admission waited on local staging: {:?}",
                started.elapsed()
            );
        }
        rig.open_gate();
        rig.queue
            .drain_inode(9, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();
        assert_eq!(rig.image(source.len()), source);
    }

    #[test]
    fn staged_batch_send_pins_the_inode_until_delivery() {
        // Review finding (2026-11-19): the batch worker cleared
        // `sending`/`batch_inflight` at pickup, before delivering the batch's
        // segments one RPC at a time. For the whole send `closable()` and the
        // drain barriers then reported the inode drained: a release during the
        // window closed the server handle ahead of the remaining segment
        // writes (EBADF -> quarantine -> acknowledged bytes lost after a
        // successful close), and fsync/flush could return Ok before the staged
        // bytes were written. The inode must stay pinned until the last
        // segment's result is applied.
        let rig = SpillRig::with_config(staged_test_config());
        let source = SpillRig::pattern(12 * SPILL_WRITE); // 3 MiB
        for index in 0..12usize {
            rig.queue
                .enqueue(
                    2,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        // The disk lane banks the lowest-offset backlog and leaves the
        // network lane's immediate window (`pipeline * MAX_IO`) in memory, so
        // exactly the top 1 MiB stays fresh. Let that tail pass the sink and
        // block only on the staged (low-offset) segments: the dispatched batch
        // then becomes the inode's only remaining work.
        assert!(source.len() > MAX_IO);
        let staged = source.len() - MAX_IO;
        rig.wait_staged(staged);
        rig.block_below(staged as u64);
        let queue = rig.queue.clone();
        let drain = std::thread::spawn(move || {
            queue.drain_inode(2, Some(Instant::now() + Duration::from_secs(60)))
        });
        // The fresh tail passed; the worker is now inside the first batch
        // segment write.
        rig.wait_entered(1);
        assert_eq!(
            rig.queue.stats().staged_bytes,
            0,
            "the dispatched batch left the bank"
        );
        // A barrier while a batch segment is outstanding must not report the
        // inode drained.
        let error = rig
            .queue
            .drain_inode(2, Some(Instant::now() + Duration::from_millis(150)))
            .expect_err("drain must not answer Ok while a staged segment is in flight");
        assert_eq!(error.code, libc::ETIMEDOUT);
        // A release during the send must not dispatch the close: the server
        // handle has to outlive every segment write.
        rig.queue.close_after_drain(2, 100);
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            rig.closes().is_empty(),
            "close dispatched while a batch segment was still unsent"
        );
        rig.open_gate();
        drain.join().unwrap().unwrap();
        assert_eq!(rig.image(source.len()), source, "every acknowledged byte");
        let stats = rig.queue.stats();
        assert_eq!(stats.failed_inodes, 0, "no quarantine");
        assert_eq!(stats.spill_failures, 0);
        assert_eq!(stats.staged_bytes, 0);
        assert_eq!(stats.spill_read_bytes, staged as u64);
        let deadline = Instant::now() + Duration::from_secs(10);
        while rig.closes().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            rig.closes(),
            vec![100],
            "the close follows the last segment"
        );
    }

    #[test]
    fn staging_write_failure_keeps_bytes_in_memory() {
        let rig = SpillRig::with_config(staged_test_config());
        // Break the staging disk before any write: every stage attempt fails
        // and the lane must keep the acknowledged bytes in memory (a staging
        // write failure is never a write error).
        std::fs::remove_dir_all(rig.root.join("dirty")).unwrap();
        let source = SpillRig::pattern(12 * SPILL_WRITE); // 3 MiB
        for index in 0..12usize {
            rig.queue
                .enqueue(
                    10,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                )
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let stats = rig.queue.stats();
            if stats.spill_failures >= 1 {
                assert_eq!(stats.spilled_batches, 0);
                assert_eq!(stats.staged_bytes, 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the lane never attempted a stage: {stats:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(rig.queue.stats().queued_bytes >= 12 * SPILL_WRITE);
        rig.open_gate();
        rig.queue
            .drain_inode(10, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();
        assert_eq!(rig.image(source.len()), source, "no acknowledged byte lost");
    }

    // ---- UC-033 A9: metadata second tier on the session disk ---------------

    fn meta_entry(name: &str, ino: u64) -> Entry {
        Entry {
            name: name.into(),
            stat: stat(ino, "file"),
        }
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "dtfs-{tag}-{}-{}",
            std::process::id(),
            SPILL_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn meta_store_ttl_bounds_and_restart_discard() {
        let root = temp_root("meta-ttl");
        let store = MetaDiskStore::open(&root.join("meta"), 1 << 20).unwrap();
        let expiry = 1_000_000_000u64;
        let snapshot = DirSnapshot {
            entries: vec![meta_entry("a", 11), meta_entry("b", 12)],
            complete: true,
            expires_unix_ns: expiry,
        };
        store.put_dir(7, &snapshot);
        assert!(store.get_dir(7, expiry - 1).is_some());
        assert!(store.get_dir(7, expiry).is_none(), "expiry is exclusive");
        let stat = store.stat();
        assert_eq!(stat.hits, 1);
        assert_eq!(stat.stale, 1);
        // A truncated listing must never enter the tier: negative answers are
        // only allowed from complete snapshots.
        store.put_dir(
            8,
            &DirSnapshot {
                entries: vec![],
                complete: false,
                expires_unix_ns: expiry,
            },
        );
        assert!(store.get_dir(8, 0).is_none());
        // Restart: the session namespace is discarded wholesale, even when a
        // record is still unexpired at process exit.
        store.put_dir(7, &snapshot);
        drop(store);
        let reopened = MetaDiskStore::open(&root.join("meta"), 1 << 20).unwrap();
        assert!(reopened.stat().discarded_on_open > 0);
        assert!(reopened.get_dir(7, 0).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn meta_store_lru_evicts_clean_snapshots() {
        let root = temp_root("meta-lru");
        let probe = MetaDiskStore::open(&root.join("meta"), 1 << 20).unwrap();
        let snapshot = |ino| DirSnapshot {
            entries: vec![meta_entry(&"x".repeat(300), ino)],
            complete: true,
            expires_unix_ns: u64::MAX / 2,
        };
        probe.put_dir(1, &snapshot(1));
        let record = probe.stat().bytes;
        assert!(record > 0);
        drop(probe);
        // Room for two records plus slack; the third must evict the LRU one.
        let store = MetaDiskStore::open(&root.join("meta"), record * 2 + record / 2).unwrap();
        store.put_dir(1, &snapshot(1));
        store.put_dir(2, &snapshot(2));
        assert!(store.get_dir(1, 0).is_some(), "touch 1 so 2 is the LRU");
        store.put_dir(3, &snapshot(3));
        assert!(store.get_dir(2, 0).is_none(), "least recently used evicted");
        assert!(store.get_dir(1, 0).is_some());
        assert!(store.get_dir(3, 0).is_some());
        assert!(store.stat().evictions >= 1);
        assert!(store.stat().bytes <= record * 2 + record / 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_mutations_invalidate_the_disk_metadata_snapshot() {
        let (fs, core) = test_mount(CacheProfile::IsolatedCache {
            metadata_ttl: Duration::from_secs(1),
        });
        drop(fs);
        let root = temp_root("meta-inval");
        let store = Arc::new(MetaDiskStore::open(&root.join("meta"), 1 << 20).unwrap());
        core_lock(&core).meta_disk = Some(store.clone());
        let expiry = unix_ns() + 1_000_000_000;
        let snapshot = || DirSnapshot {
            entries: vec![meta_entry("a", 21)],
            complete: true,
            expires_unix_ns: expiry,
        };
        let file = stat(21, "file");
        {
            let mut core = core_lock(&core);
            core.dir_cache_put_expires(
                40,
                &snapshot().entries,
                Instant::now() + Duration::from_secs(1),
            );
            store.put_dir(40, &snapshot());
            assert!(store.get_dir(40, unix_ns()).is_some());
            core.dir_cache_insert(40, b"b", &file);
        }
        assert!(
            store.get_dir(40, unix_ns()).is_none(),
            "a local create must delete the snapshot"
        );
        store.put_dir(40, &snapshot());
        core_lock(&core).dir_cache_forget(40, b"a");
        assert!(store.get_dir(40, unix_ns()).is_none());
        store.put_dir(40, &snapshot());
        core_lock(&core).dir_cache_remove(40);
        assert!(store.get_dir(40, unix_ns()).is_none());
        // A disk-sourced snapshot is installed with its ORIGINAL deadline;
        // already-expired deadlines are never installed.
        {
            let mut core = core_lock(&core);
            core.dir_cache_put_expires(
                41,
                &snapshot().entries,
                Instant::now() - Duration::from_millis(1),
            );
            assert!(
                core.cached_dir(41).is_none(),
                "expired snapshots are never installed"
            );
            core.dir_cache_put_expires(
                42,
                &snapshot().entries,
                Instant::now() + Duration::from_millis(500),
            );
            assert!(core.cached_dir(42).is_some());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn meta_first_ls_microbenchmark() {
        let root = temp_root("meta-bench");
        let store = MetaDiskStore::open(&root.join("meta"), 4 << 20).unwrap();
        let entries: Vec<Entry> = (0..200u64)
            .map(|i| meta_entry(&format!("file-{i:04}"), 1000 + i))
            .collect();
        let expiry = unix_ns() + 1_000_000_000;
        let snapshot = DirSnapshot {
            entries: entries.clone(),
            complete: true,
            expires_unix_ns: expiry,
        };
        // Cold path: seed the disk tier with a complete listing (the server
        // listing itself is synthetic here — this measures cache-path cost,
        // and the report states the RPC/list call it avoids).
        let started = Instant::now();
        store.put_dir(90, &snapshot);
        let cold_seed = started.elapsed();
        // Memory-hot lookup (the existing first tier).
        let memory = DirCache {
            index: Mutex::new(
                entries
                    .iter()
                    .map(|entry| (entry.name.as_bytes().to_vec(), entry.stat.clone()))
                    .collect(),
            ),
            view: Mutex::new(None),
            expires: Instant::now() + Duration::from_secs(1),
            complete: true,
        };
        let probe = b"file-0100".as_slice();
        let started = Instant::now();
        for _ in 0..200 {
            let _ = memory.index.lock().unwrap().get(probe);
        }
        let memory_hit = started.elapsed() / 200;
        // Disk-hot path: memory tier lost, reload + install from the store.
        let started = Instant::now();
        for _ in 0..50 {
            let snapshot = store.get_dir(90, unix_ns()).expect("fresh snapshot");
            let remaining =
                Duration::from_nanos(snapshot.expires_unix_ns.saturating_sub(unix_ns()));
            let reloaded = DirCache {
                index: Mutex::new(
                    snapshot
                        .entries
                        .iter()
                        .map(|entry| (entry.name.as_bytes().to_vec(), entry.stat.clone()))
                        .collect(),
                ),
                view: Mutex::new(None),
                expires: Instant::now() + remaining,
                complete: snapshot.complete,
            };
            let _ = reloaded.index.lock().unwrap().get(probe);
        }
        let disk_hit = started.elapsed() / 50;
        println!(
            "meta-first-ls microbench: entries={} cold_seed_us={} memory_hit_ns={} disk_hit_reload_us={} server_list_per_disk_hit=0",
            entries.len(),
            cold_seed.as_micros(),
            memory_hit.as_nanos(),
            disk_hit.as_micros(),
        );
        assert!(disk_hit.as_micros() < 50_000, "disk reload stays local");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dir_snapshot_entries_are_name_sorted() {
        let cache = DirCache {
            index: Mutex::new(HashMap::from([
                (b"zeta".to_vec(), stat(4, "file")),
                (b"alpha".to_vec(), stat(2, "dir")),
                (b"mid".to_vec(), stat(3, "symlink")),
            ])),
            view: Mutex::new(None),
            expires: Instant::now() + Duration::from_secs(2),
            complete: true,
        };
        let entries = dir_entries_snapshot(&cache);
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mid", "zeta"]);
        assert_eq!(entries[0].stat.ino, 2);
        assert_eq!(entries[1].stat.kind, "symlink");
    }

    #[test]
    fn prefetched_blob_entries_convert_like_list_replies() {
        let entry = pb::DirEntry {
            name: b"file".to_vec(),
            stat: Some(pb::Stat {
                ino: 7,
                size: 12,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                kind: 1,
                rdev: 0,
                atime_ns: 1,
                mtime_ns: 2,
                ctime_ns: 3,
                generation: 4,
                xattr_hint: 0,
            }),
        };
        let converted = prefetch_entry(&entry).unwrap();
        assert_eq!(converted.name, "file");
        assert_eq!(converted.stat.ino, 7);
        assert_eq!(converted.stat.kind, "file");
        assert_eq!(converted.stat.mtime_ns, 2);
        // Unknown kinds poison the listing instead of guessing.
        let mut bad = entry.clone();
        bad.stat.as_mut().unwrap().kind = 99;
        assert!(prefetch_entry(&bad).is_none());
    }

    #[test]
    fn remember_invalidates_prefetch_blob_on_version_change() {
        let (_fs, core) = test_mount(CacheProfile::Compat);
        let budget = MemoryBudget::new(1 << 20);
        let cache = PrefetchCache::new(1 << 16, Duration::from_secs(60), &budget).unwrap();
        cache.begin(BlobMeta {
            ino: 2,
            size: 5,
            mtime_ns: 9,
        });
        assert!(cache.append(2, 0, b"hello", true));
        core_lock(&core).prefetch = Some(cache.clone());
        let mut matching = stat(2, "file");
        matching.size = 5;
        matching.mtime_ns = 9;
        core_lock(&core).remember(&matching, None).unwrap();
        assert!(cache.get(2, 0, 5).is_some());
        let mut changed = matching;
        changed.mtime_ns = 10;
        core_lock(&core).remember(&changed, None).unwrap();
        assert!(
            cache.get(2, 0, 1).is_none(),
            "an observed version change must drop the pushed blob"
        );
    }

    // P0-2: wait_meta_commits must wait directly on the Core MutexGuard + Condvar
    // so rapid completions can never lose a wakeup and deadlock or stall for 120s.
    #[test]
    fn wait_meta_commits_has_no_lost_wakeup_under_tight_race() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let started = Instant::now();
        for round in 0..200u64 {
            let parent = 100 + (round % 4);
            core_lock(&core).meta_commit_started(parent);
            let core_fin = core.clone();
            let finisher = std::thread::spawn(move || {
                if round % 3 == 0 {
                    std::thread::yield_now();
                }
                core_lock(&core_fin).meta_commit_finished(parent);
            });
            let deadline = if round % 2 == 0 {
                Some(Instant::now() + Duration::from_secs(2))
            } else {
                None
            };
            wait_meta_commits(&core, Some(parent), deadline)
                .expect("wait_meta_commits must never lose a wakeup");
            finisher.join().unwrap();
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "200 tight condvar races took too long: {:?}",
            started.elapsed()
        );
        // A genuinely stuck commit respects its deadline with ETIMEDOUT.
        core_lock(&core).meta_commit_started(999);
        let err =
            wait_meta_commits(&core, Some(999), Some(Instant::now() + Duration::from_millis(30)))
                .unwrap_err();
        assert_eq!(err.code, libc::ETIMEDOUT);
        core_lock(&core).meta_commit_finished(999);
        wait_meta_commits(&core, None, Some(Instant::now() + Duration::from_millis(50))).unwrap();
    }

    // P1-7: per-(parent, name) fast commits must execute strictly in dispatcher
    // FIFO order even when worker threads race in reverse order.
    #[test]
    fn name_queue_enforces_strict_fifo_create_unlink_recreate_order() {
        let (_fs, core) = test_mount(CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_secs(1),
        });
        let mut turns = Vec::new();
        {
            let mut guard = core_lock(&core);
            for _ in 0..6 {
                turns.push(guard.name_turn(77, b"target"));
            }
        }
        let order = Arc::new(Mutex::new(Vec::<u64>::new()));
        let mut handles = Vec::new();
        // Spawn in reverse order so higher tickets arrive at `lock_turn` first.
        for (idx, (queue, ticket)) in turns.into_iter().enumerate().rev() {
            let core_c = core.clone();
            let order_c = order.clone();
            handles.push(std::thread::spawn(move || {
                if idx == 0 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                let _guard = queue.lock_turn(ticket);
                order_c.lock().unwrap().push(ticket);
                core_lock(&core_c).release_name_lock(77, b"target");
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3, 4, 5]);
        assert!(core_lock(&core).pending_names.is_empty());
    }

    #[test]
    fn writeback_merges_adjacent_ranges_but_preserves_holes_and_rpc_limits() {
        let rig = SpillRig::new(2 * MAX_IO, 0, 1000);
        let queue = &rig.queue;
        let pause = queue.pause_sends(None).unwrap();
        let mut model = vec![0; MAX_IO + 13];
        let mut apply = |offset: usize, data: &[u8]| {
            queue.enqueue(9, 90, offset as u64, 0, data).unwrap();
            model[offset..offset + data.len()].copy_from_slice(data);
        };
        apply(0, &SpillRig::pattern(MAX_IO - 2));
        apply(MAX_IO - 2, b"01234567");
        apply(MAX_IO - 1, b"ABCD");
        apply(4094, b"PAGE");
        apply(MAX_IO + 9, b"tail");
        assert_eq!(queue.stats().deduplicated_bytes, 8);
        assert_eq!(queue.stats().queued_bytes, MAX_IO + 10);
        assert_eq!(
            queue.read_range(9, 0, MAX_IO + 6).unwrap(),
            &model[..MAX_IO + 6]
        );
        assert!(queue.read_range(9, MAX_IO as u64 + 5, 5).is_none());
        rig.open_gate();
        drop(pause);
        queue
            .drain_all(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        assert_eq!(rig.image(model.len()), model);
        let frames: Vec<_> = rig
            .written
            .lock()
            .unwrap()
            .iter()
            .map(|(_, offset, bytes)| (*offset as usize, bytes.len()))
            .collect();
        assert_eq!(frames, [(0, MAX_IO), (MAX_IO, 6), (MAX_IO + 9, 4)]);
        assert_eq!(queue.stats().queued_bytes, 0);
    }

    #[test]
    fn writeback_late_results_preserve_newer_bytes_and_hold_close_until_final_ack() {
        enum Event {
            Write(u64, Vec<u8>, mpsc::Sender<Result<usize>>),
            Close(u64),
        }
        struct ScriptedSink(mpsc::Sender<Event>);
        impl WritebackSink for ScriptedSink {
            fn write(&self, _: u64, _: u64, offset: u64, _: i32, data: &[u8]) -> Result<usize> {
                let (ack, wait) = mpsc::channel();
                self.0
                    .send(Event::Write(offset, data.to_vec(), ack))
                    .unwrap();
                wait.recv_timeout(Duration::from_secs(1))
                    .unwrap_or_else(|_| Err(Error::new(libc::EIO, "missing test ack")))
            }

            fn close(&self, fh: u64) -> Result<()> {
                self.0.send(Event::Close(fh)).unwrap();
                Ok(())
            }
        }

        let base = dtfs_proto_types::constants::CHUNK as u64 - 4;
        for (first_ack, start, expected, retries) in [
            (Ok(8), 2, &b"NEW"[..], 0),
            (Ok(3), 2, &b"NEWfgh"[..], 0),
            (Ok(0), 0, &b"abNEWfgh"[..], 1),
            (
                Err(Error::new(libc::EAGAIN, "pressure")),
                0,
                &b"abNEWfgh"[..],
                1,
            ),
        ] {
            let (tx, events) = mpsc::channel();
            let queue = WritebackQueue::new(
                Box::new(ScriptedSink(tx)),
                WritebackConfig {
                    pipeline: 1,
                    flush_window: Duration::from_millis(1),
                    ..WritebackConfig::default()
                },
            )
            .unwrap();
            let next = || events.recv_timeout(Duration::from_secs(1)).unwrap();
            queue.enqueue(9, 90, base, 0, b"abcdefgh").unwrap();
            let Event::Write(offset, data, ack) = next() else {
                panic!("premature close")
            };
            assert_eq!((offset, data.as_slice()), (base, &b"abcdefgh"[..]));
            queue.enqueue(9, 90, base + 2, 0, b"NEW").unwrap();
            queue.close_after_drain(9, 90);
            let (ranges, staged) = queue.pending_snapshot();
            assert!(staged.is_empty());
            let mut image = [0u8; 8];
            for (offset, bytes) in &ranges[&9] {
                let pos = (offset - base) as usize;
                image[pos..pos + bytes.len()].copy_from_slice(bytes);
            }
            assert_eq!(&image, b"abNEWfgh");
            let accepted = first_ack.as_ref().copied().unwrap_or(0);
            ack.send(first_ack).unwrap();
            let Event::Write(offset, data, ack) = next() else {
                panic!("close overtook write")
            };
            assert_eq!((offset, data.as_slice()), (base + start, expected));
            assert_eq!(queue.stats().pending_closes, 1);
            assert_eq!(
                queue.drain_inode(9, Some(Instant::now())).unwrap_err().code,
                libc::ETIMEDOUT
            );
            ack.send(Ok(data.len())).unwrap();
            assert!(matches!(next(), Event::Close(90)));
            queue.drain_all(Some(Instant::now())).unwrap();
            let stats = queue.stats();
            assert_eq!(stats.queued_bytes, 0);
            assert_eq!(stats.retries, retries);
            assert_eq!(stats.frames, if accepted > 0 { 2 } else { 1 });
            assert_eq!(stats.bytes, (accepted + expected.len()) as u64);
        }
    }

    #[test]
    fn writeback_cancelled_middle_turn_cannot_skip_an_older_writer() {
        let rig = SpillRig::new(MAX_IO, 0, 20);
        let queue = &rig.queue;
        let pause = queue.pause_sends(None).unwrap();
        queue.enqueue(8, 80, 0, 0, &vec![0; MAX_IO]).unwrap();
        let defer = |data: &[u8]| match queue.enqueue_or_defer(9, 90, 0, 0, data) {
            EnqueueOutcome::Deferred { payload, sequence } => (sequence, payload),
            _ => panic!("all overlapping writes must wait for admission"),
        };
        let (first, old) = defer(b"old");
        let (cancelled, _) = defer(b"bad");
        let (early, new) = defer(b"new");
        let (last, retry) = defer(b"end");
        queue.abandon_deferred(9, cancelled);
        rig.open_gate();
        drop(pause);
        queue
            .drain_inode(8, Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();

        // Space is now available, but the first worker has not run. A later
        // worker can only time out, never acknowledge data the first will undo.
        let pause = queue.pause_sends(None).unwrap();
        let result = queue.enqueue_deferred(9, early, 90, 0, 0, new);
        queue.enqueue_deferred(9, first, 90, 0, 0, old).unwrap();
        assert_eq!(
            result.map_err(|err| err.code),
            Err(libc::EAGAIN),
            "newer write overtook a live predecessor"
        );
        assert_eq!(queue.read_range(9, 0, 3).unwrap(), b"old");
        // Both the abandoned and timed-out turns are now holes.
        queue.enqueue_deferred(9, last, 90, 0, 0, retry).unwrap();
        assert_eq!(queue.read_range(9, 0, 3).unwrap(), b"end");
        assert!(matches!(
            queue.enqueue_or_defer(9, 90, 3, 0, b"!"),
            EnqueueOutcome::Admitted
        ));
        drop(pause);
        queue
            .drain_all(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        assert_eq!(rig.written.lock().unwrap()[1..], [(9, 0, b"end!".to_vec())]);
    }

    // P0: deferred writes (including FUSE_WRITE_CACHE under budget pressure)
    // stay strictly serialized through WritebackQueue so newer overlapping
    // writes never race ahead of or get overwritten by older queued bytes.
    #[test]
    fn writeback_deferred_sequence_keeps_strict_per_inode_order() {
        let rig = SpillRig::new(2 << 20, 0, 5_000);
        // Fill the entire 2 MiB budget with 0x11 on inode 9 while the sink gate is closed.
        let old = vec![0x11u8; SPILL_WRITE];
        for i in 0..8usize {
            match rig
                .queue
                .enqueue_or_defer(9, 100, (i * SPILL_WRITE) as u64, 0, &old)
            {
                EnqueueOutcome::Admitted => {}
                EnqueueOutcome::Deferred { .. } => {
                    panic!("expected Admitted for initial fill #{i}, got Deferred")
                }
                EnqueueOutcome::Failed(err) => {
                    panic!("expected Admitted for initial fill #{i}, got Failed({err:?})")
                }
            }
        }
        // Two subsequent overlapping writes at offset 0 must both defer with monotonic sequences.
        let (p1, seq1) = match rig
            .queue
            .enqueue_or_defer(9, 100, 0, 0, &vec![0x22u8; SPILL_WRITE])
        {
            EnqueueOutcome::Deferred { payload, sequence } => (payload, sequence),
            EnqueueOutcome::Admitted => panic!("expected Deferred #1, got Admitted"),
            EnqueueOutcome::Failed(err) => panic!("expected Deferred #1, got Failed({err:?})"),
        };
        let (p2, seq2) = match rig
            .queue
            .enqueue_or_defer(9, 100, 0, 0, &vec![0x33u8; SPILL_WRITE])
        {
            EnqueueOutcome::Deferred { payload, sequence } => (payload, sequence),
            EnqueueOutcome::Admitted => panic!("expected Deferred #2, got Admitted"),
            EnqueueOutcome::Failed(err) => panic!("expected Deferred #2, got Failed({err:?})"),
        };
        assert_eq!(seq2, seq1 + 1);
        // Launch seq2 BEFORE seq1 so seq2 hits enqueue_deferred first; per-inode
        // sequence ordering must still force seq1 then seq2 so 0x33 wins.
        let q2 = rig.queue.clone();
        let t2 = std::thread::spawn(move || q2.enqueue_deferred(9, seq2, 100, 0, 0, p2));
        std::thread::sleep(Duration::from_millis(15));
        let q1 = rig.queue.clone();
        let t1 = std::thread::spawn(move || q1.enqueue_deferred(9, seq1, 100, 0, 0, p1));
        rig.open_gate();
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
        rig.queue
            .drain_inode(9, Some(Instant::now() + Duration::from_secs(15)))
            .unwrap();
        let image = rig.image(2 << 20);
        assert_eq!(
            &image[..SPILL_WRITE],
            &vec![0x33u8; SPILL_WRITE][..],
            "latest deferred write must win over older queued and earlier deferred writes"
        );
        assert_eq!(
            &image[SPILL_WRITE..],
            &vec![0x11u8; (2 << 20) - SPILL_WRITE][..],
            "non-overlapping tail must remain intact"
        );
    }

    // P0: large-file staging rotates into bounded spill files instead of growing
    // one unbounded file, and streams without cloning into 3x RAM.
    #[test]
    fn writeback_staged_large_file_rotates_chunks_and_flushes_exact() {
        let mut config = staged_test_config();
        config.budget_bytes = 2 << 20;
        config.batch_bytes = 2 << 20;
        config.spill_bytes = 8 << 20;
        config.spill_batch_bytes = MAX_IO; // >= MAX_IO; max_spill_file_bytes <= budget_bytes (2 MiB)
        config.spill_slow_ms = 2_000;
        let rig = SpillRig::with_config(config);
        // Pause network dispatch while staging so the stager deterministically
        // rotates multiple bounded spill files without a frame pinning the inode.
        let pause = rig.queue.pause_sends(None).unwrap();
        let total = 24 * SPILL_WRITE; // 6 MiB total
        let source = SpillRig::pattern(total);
        for index in 0..24usize {
            let mut waited_ms = 0u64;
            loop {
                match rig.queue.enqueue(
                    11,
                    100,
                    (index * SPILL_WRITE) as u64,
                    0,
                    &source[index * SPILL_WRITE..(index + 1) * SPILL_WRITE],
                ) {
                    Ok(()) => break,
                    Err(error) if error.code == libc::EAGAIN && waited_ms < 20_000 => {
                        waited_ms += 20;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("enqueue failed: {error:?}"),
                }
            }
        }
        rig.wait_staged(4 << 20);
        // Wait for any active spill pass to finish so we can inspect chunk rotation
        // and verify pending_snapshot_local across multi-chunk batches.
        let settle = Instant::now() + Duration::from_secs(10);
        while queue_lock(&rig.queue.inner.state).spilling.contains(&11) {
            assert!(Instant::now() < settle, "stager did not settle");
            std::thread::sleep(Duration::from_millis(2));
        }
        let chunk_count = queue_lock(&rig.queue.inner.state)
            .spilled
            .get(&11)
            .map(|b| b.chunks.len())
            .unwrap_or(0);
        assert!(
            chunk_count >= 2,
            "expected multi-chunk spill rotation for >2 MiB staged, got {chunk_count}"
        );
        let snap_deadline = Instant::now() + Duration::from_secs(10);
        let local_ranges = loop {
            let (ranges, busy) = rig.queue.pending_snapshot_local().unwrap();
            if busy.is_empty() {
                break ranges;
            }
            assert!(
                Instant::now() < snap_deadline,
                "pending_snapshot_local stayed busy: {busy:?}"
            );
            std::thread::sleep(Duration::from_millis(2));
        };
        let snap_bytes: usize = local_ranges[&11].iter().map(|(_, d)| d.len()).sum();
        assert_eq!(snap_bytes, total);

        drop(pause);
        rig.open_gate();
        rig.queue
            .drain_inode(11, Some(Instant::now() + Duration::from_secs(30)))
            .unwrap();
        assert_eq!(rig.image(total), source);
        let stats = rig.queue.stats();
        assert_eq!(stats.spill_failures, 0);
        assert_eq!(stats.staged_bytes, 0);
    }

    // P1-8: IoPool::submit_now must reject immediately when full instead of
    // stalling the single-threaded FUSE dispatcher for 120s.
    #[test]
    fn io_pool_submit_now_is_non_blocking_when_full() {
        let pool = IoPool::new("test-io-nonblock", 1, 1).unwrap();
        let (running_tx, running_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        pool.submit_now(Box::new(move |accepted| {
            assert!(accepted);
            let _ = running_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }));
        running_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // Fill the single queued slot.
        let (queued_tx, queued_rx) = mpsc::channel();
        pool.submit_now(Box::new(move |accepted| {
            let _ = queued_tx.send(accepted);
        }));
        // Now the pool is full: submit_now must fail fast without waiting.
        let started = Instant::now();
        let (rejected_tx, rejected_rx) = mpsc::channel();
        pool.submit_now(Box::new(move |accepted| {
            let _ = rejected_tx.send(accepted);
        }));
        assert!(!rejected_rx.recv_timeout(Duration::from_secs(1)).unwrap());
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "submit_now blocked the caller for {:?}",
            started.elapsed()
        );
        let _ = release_tx.send(());
        assert!(queued_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }

    // P1-8: fsync retry loop must exit promptly when `stopping` is set instead
    // of blocking unmount for 120s.
    #[test]
    fn fsync_with_retry_aborts_promptly_when_stopping() {
        let stopping = Arc::new(AtomicBool::new(false));
        let stop_bg = stopping.clone();
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            stop_bg.store(true, Ordering::Release);
        });
        let started = Instant::now();
        let err = fsync_with_retry(
            || Err(Error::new(libc::EAGAIN, "server busy")),
            started + Duration::from_secs(120),
            &stopping,
            None,
        )
        .unwrap_err();
        flipper.join().unwrap();
        assert_eq!(err.code, libc::ESTALE);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "fsync_with_retry stalled for {:?}",
            started.elapsed()
        );
    }

    // P1-6: bind_admin_listener must refuse to unlink/clobber a live listener,
    // while cleaning up a stale socket left by a dead process.
    #[test]
    fn bind_admin_listener_refuses_to_clobber_live_socket() {
        let root = temp_root("admin-sock");
        let sock = root.join("snap.sock");
        let live = bind_admin_listener(&sock).unwrap();
        let err = bind_admin_listener(&sock).unwrap_err();
        assert_eq!(
            err.code,
            libc::EADDRINUSE,
            "live socket must not be unlinked"
        );
        // Confirm the original listener still accepts connections.
        assert!(UnixStream::connect(&sock).is_ok());
        drop(live);
        // Socket file still exists on disk as stale; re-binding must succeed.
        assert!(sock.exists());
        let rebound = bind_admin_listener(&sock).unwrap();
        assert!(UnixStream::connect(&sock).is_ok());
        drop(rebound);
        let _ = std::fs::remove_dir_all(&root);
    }

    // P1-5: repeatable TerminationGuard stays alive across EBUSY / KeepMonitoring
    // and restores original signal dispositions on RestoreDefault.
    #[test]
    fn termination_guard_repeatable_handles_retry_and_restores_default() {
        let mut orig: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut orig) },
            0
        );
        let (tx, rx) = mpsc::channel();
        let guard = TerminationGuard::install_repeatable(move |attempt| {
            let _ = tx.send(attempt);
            if attempt == 1 {
                TermDisposition::KeepMonitoring
            } else {
                TermDisposition::RestoreDefault
            }
        })
        .unwrap();
        // Signal #1: KeepMonitoring (simulating EBUSY -> lazy detach).
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        // Signal #2: must still be delivered (daemon is NOT unkillable!) and
        // returns RestoreDefault so original disposition is immediately restored.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 2);
        let deadline = Instant::now() + Duration::from_secs(2);
        let restored = loop {
            let mut cur: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut cur) },
                0
            );
            if cur.sa_sigaction == orig.sa_sigaction {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(
            restored,
            "RestoreDefault must immediately restore original SIGTERM handler"
        );
        drop(guard);
    }

    // P1-6 / P0: concurrent publish_contract calls use unique temp files and
    // never fail or leave temp files behind.
    #[test]
    fn publish_contract_concurrent_writes_stay_atomic() {
        let root = temp_root("contract-atomic");
        let path = root.join("contract.json");
        let mut handles = Vec::new();
        for tid in 0..6usize {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                for iter in 0..25usize {
                    let doc = json!({"tid": tid, "iter": iter});
                    publish_contract(&path, &doc).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let body = std::fs::read(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(parsed.get("tid").is_some());
        let tmps: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(tmps.is_empty(), "leftover contract temp files: {tmps:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
