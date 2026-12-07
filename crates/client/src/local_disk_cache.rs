//! Client local ephemeral-disk cache: a content-addressed LRU tier of
//! immutable blobs between the in-memory chunk cache and the servers.
//!
//! Product contract: `prd/local-disk-cache.md` and `usecase/UC-033`. The
//! invariants this module enforces:
//!
//! - **Cache, never a source of truth.** Entries are named by the lowercase
//!   SHA-256 of their bytes. `open` rebuilds the index by scanning the entries
//!   directory; entries staged by a crashed writer are detected by length or
//!   digest and dropped. A stale or corrupt entry can only ever cost a miss.
//! - **Hard capacity budget.** The effective budget is the smaller of the
//!   explicit byte cap and `max_percent` of the backing filesystem total; LRU
//!   clean entries are evicted to stay inside it, and a `min_free_bytes` floor
//!   is kept for the rest of the node.
//! - **Best effort, never fail the caller.** Disk errors, a full backing disk
//!   or an unmounted cache path degrade to bypass/miss and are counted in
//!   [`CacheStat`]; they are never returned as an IO error to the data path.
//! - **Off the return path.** `put_async` hands the bytes to a bounded
//!   single-worker queue; a full queue drops the spill instead of blocking the
//!   writer. Cached lookups do disk IO outside the index lock.
//! - **Direct I/O never inherits cache latency.** [`CacheMode::Direct`]
//!   admissions and lookups perform no disk IO and take no index lock; they
//!   only count a bypass. The direct/write-through path stays immediately
//!   returnable by construction.

use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    ffi::CString,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
};

/// Default entry/block granularity: one 4 MiB chunk, the server's default
/// chunk size. Entries are whole immutable blobs up to this size.
pub const DEFAULT_BLOCK_BYTES: u32 = 4 << 20;
/// Allocation alignment charged per entry (filesystem block granularity).
const CHARGE_ALIGN: u64 = 4096;
/// Default percentage ceiling of the backing filesystem total.
pub const DEFAULT_MAX_PERCENT: u32 = 50;
/// Default free-space floor kept for the rest of the node.
pub const DEFAULT_MIN_FREE_BYTES: u64 = 1 << 30;
/// Bounded spill queue: at most this many entries may wait for the worker.
/// Queued entries keep their bytes reserved in the client memory budget until
/// the worker finishes the disk write, so the queue never hides memory.
const SPILL_QUEUE_DEPTH: usize = 8;

/// CLI/option keys owned by this module. The CLI folds these into
/// [`LocalDiskCacheConfig::from_options`]; the native kernel client wires its
/// own module parameters in the later phase (see the PRD).
pub const DISK_CACHE_OPTION_KEYS: [&str; 8] = [
    "cache-disk",
    "cache-disk-bytes",
    "cache-disk-percent",
    "cache-disk-block-bytes",
    "cache-disk-min-free-bytes",
    "cache-disk-verify",
    "cache-disk-dirty-bytes",
    "cache-disk-meta-bytes",
];

/// Configuration for the client local disk cache. `capacity_bytes == 0` means
/// "derive from `max_percent` of the backing filesystem"; a nonzero value is
/// still bounded by that percentage. `dirty_bytes` is the writeback staging
/// capacity (UC-033 A7): it lives in a separate session-scoped `dirty/`
/// namespace, is never evicted, and only applies to the isolated-writeback
/// FUSE profile. 0 disables dirty staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalDiskCacheConfig {
    pub path: PathBuf,
    pub capacity_bytes: u64,
    pub max_percent: u32,
    pub min_free_bytes: u64,
    pub block_bytes: u32,
    pub verify_reads: bool,
    pub dirty_bytes: u64,
    /// Metadata second-tier capacity in bytes (UC-033 A9): session-scoped
    /// directory snapshots under `meta/`, clean and LRU-evictable, separate
    /// from the writeback staging budget. 0 disables the metadata tier.
    pub meta_bytes: u64,
}

impl LocalDiskCacheConfig {
    /// Parse the `--cache-disk*` option family. Returns `None` when no cache
    /// key is present (tier disabled); any invalid value is EINVAL.
    pub fn from_options(options: &HashMap<String, String>) -> Result<Option<Self>> {
        let Some(path) = options.get("cache-disk") else {
            if DISK_CACHE_OPTION_KEYS
                .iter()
                .any(|key| options.contains_key(*key))
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "--cache-disk PATH is required by the other cache-disk options",
                ));
            }
            return Ok(None);
        };
        let number = |key: &str, default: u64| -> Result<u64> {
            match options.get(key) {
                Some(value) => value
                    .parse()
                    .map_err(|_| Error::new(libc::EINVAL, format!("invalid --{key}: {value}"))),
                None => Ok(default),
            }
        };
        let boolean = |key: &str, default: bool| -> Result<bool> {
            match options.get(key).map(String::as_str) {
                None => Ok(default),
                Some("true") => Ok(true),
                Some("false") => Ok(false),
                Some(other) => Err(Error::new(
                    libc::EINVAL,
                    format!("--{key} must be true or false, not {other}"),
                )),
            }
        };
        let config = Self {
            path: PathBuf::from(path),
            capacity_bytes: number("cache-disk-bytes", 0)?,
            max_percent: number("cache-disk-percent", u64::from(DEFAULT_MAX_PERCENT))?
                .try_into()
                .map_err(|_| Error::new(libc::EINVAL, "--cache-disk-percent is out of range"))?,
            min_free_bytes: number("cache-disk-min-free-bytes", DEFAULT_MIN_FREE_BYTES)?,
            block_bytes: number("cache-disk-block-bytes", u64::from(DEFAULT_BLOCK_BYTES))?
                .try_into()
                .map_err(|_| {
                    Error::new(libc::EINVAL, "--cache-disk-block-bytes is out of range")
                })?,
            verify_reads: boolean("cache-disk-verify", true)?,
            dirty_bytes: number("cache-disk-dirty-bytes", 0)?,
            meta_bytes: number("cache-disk-meta-bytes", 0)?,
        };
        config.validate()?;
        Ok(Some(config))
    }

    pub fn validate(&self) -> Result<()> {
        if !self.path.is_absolute() {
            return Err(Error::new(
                libc::EINVAL,
                "cache disk path must be absolute (the mount may run under any cwd)",
            ));
        }
        if !(1..=90).contains(&self.max_percent) {
            return Err(Error::new(
                libc::EINVAL,
                "cache disk percentage must be 1..=90 of the backing filesystem",
            ));
        }
        if !(4096..=(64 << 20)).contains(&self.block_bytes) {
            return Err(Error::new(
                libc::EINVAL,
                "cache disk block size must be 4 KiB..=64 MiB",
            ));
        }
        Ok(())
    }
}

/// How a caller treats the local tier for one operation. `Direct` is the
/// O_DIRECT-class path: it must return immediately, so it neither reads nor
/// stages through the disk cache and never waits on its lock or IO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMode {
    Cached,
    Direct,
}

/// Point-in-time accounting for one cache instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStat {
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub payload_bytes: u64,
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub inserted: u64,
    pub replaced: u64,
    pub evicted: u64,
    pub evicted_bytes: u64,
    pub bypassed_full: u64,
    pub bypassed_error: u64,
    pub corrupt: u64,
    /// Operations that took the direct/write-through bypass.
    pub direct_bypassed: u64,
    pub reads: u64,
    pub writes: u64,
}

#[derive(Default)]
struct Stats {
    hits: AtomicU64,
    misses: AtomicU64,
    inserted: AtomicU64,
    replaced: AtomicU64,
    evicted: AtomicU64,
    evicted_bytes: AtomicU64,
    bypassed_full: AtomicU64,
    bypassed_error: AtomicU64,
    corrupt: AtomicU64,
    direct_bypassed: AtomicU64,
    reads: AtomicU64,
    writes: AtomicU64,
}

impl Stats {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

const NIL: u32 = u32::MAX;

#[derive(Debug)]
struct Node {
    key: String,
    charge: u64,
    payload: u64,
    prev: u32,
    next: u32,
}

/// HashMap + intrusive doubly-linked LRU over a slab. Every operation is O(1):
/// no `VecDeque::retain` scans on touch, and eviction never walks the map.
struct Index {
    map: HashMap<String, u32>,
    nodes: Vec<Option<Node>>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    used: u64,
    payload: u64,
}

impl Index {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            used: 0,
            payload: 0,
        }
    }

    fn len(&self) -> u64 {
        self.map.len() as u64
    }

    fn node_mut(&mut self, idx: u32) -> &mut Node {
        self.nodes[idx as usize]
            .as_mut()
            .expect("live LRU node during mutation")
    }

    fn detach(&mut self, idx: u32) -> Node {
        let node = self.nodes[idx as usize]
            .take()
            .expect("live LRU node during detach");
        if node.prev != NIL {
            self.node_mut(node.prev).next = node.next;
        } else {
            self.head = node.next;
        }
        if node.next != NIL {
            self.node_mut(node.next).prev = node.prev;
        } else {
            self.tail = node.prev;
        }
        node
    }

    fn push_front(&mut self, idx: u32, mut node: Node) {
        node.prev = NIL;
        node.next = self.head;
        self.nodes[idx as usize] = Some(node);
        if self.head != NIL {
            self.node_mut(self.head).prev = idx;
        }
        self.head = idx;
        if self.tail == NIL {
            self.tail = idx;
        }
    }

    fn reserve_slot(&mut self) -> u32 {
        match self.free.pop() {
            Some(idx) => idx,
            None => {
                self.nodes.push(None);
                (self.nodes.len() - 1) as u32
            }
        }
    }

    /// Insert (or replace) `key` at the MRU end. Returns the replaced charge.
    fn insert_front(&mut self, key: String, charge: u64, payload: u64) -> Option<u64> {
        let replaced = self.remove(&key).map(|(_, charge, _)| charge);
        let idx = self.reserve_slot();
        self.push_front(
            idx,
            Node {
                key: key.clone(),
                charge,
                payload,
                prev: NIL,
                next: NIL,
            },
        );
        self.map.insert(key, idx);
        self.used += charge;
        self.payload += payload;
        replaced
    }

    /// Mark `key` as most recently used. Returns false for a miss.
    fn touch(&mut self, key: &str) -> bool {
        let Some(idx) = self.map.get(key).copied() else {
            return false;
        };
        if self.head == idx {
            return true;
        }
        let node = self.detach(idx);
        self.push_front(idx, node);
        true
    }

    fn remove(&mut self, key: &str) -> Option<(String, u64, u64)> {
        let idx = self.map.remove(key)?;
        let node = self.detach(idx);
        self.used -= node.charge;
        self.payload -= node.payload;
        self.free.push(idx);
        Some((node.key, node.charge, node.payload))
    }

    fn pop_tail(&mut self) -> Option<(String, u64)> {
        if self.tail == NIL {
            return None;
        }
        let idx = self.tail;
        let node = self.detach(idx);
        self.map.remove(&node.key);
        self.used -= node.charge;
        self.payload -= node.payload;
        self.free.push(idx);
        Some((node.key, node.charge))
    }
}

struct Inner {
    entries_dir: PathBuf,
    tmp_dir: PathBuf,
    capacity: u64,
    block_bytes: u32,
    min_free: u64,
    verify_reads: bool,
    /// Client memory budget the spill queue reserves against; `None` in
    /// standalone use (tests), where the queue is only bounded by its depth.
    budget: Option<Arc<crate::MemoryBudget>>,
    index: Mutex<Index>,
    stats: Stats,
}

impl Inner {
    fn lock_index(&self) -> std::sync::MutexGuard<'_, Index> {
        // A poisoned cache lock only means some thread panicked mid-bookkeeping;
        // the entries are self-describing on disk, so recover instead of
        // letting a cache panic escape into the data path.
        self.index
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        self.entries_dir.join(key)
    }

    /// Charge for one entry: payload rounded to filesystem block granularity.
    fn charge_for(len: u64) -> u64 {
        (len + CHARGE_ALIGN - 1) & !(CHARGE_ALIGN - 1)
    }

    /// Stage a complete entry: unique temp file, fsync, atomic rename. A
    /// crashed or torn write leaves only a temp file (removed on open) or an
    /// entry that later fails length/digest verification.
    fn stage(&self, key: &str, data: &[u8]) -> std::io::Result<PathBuf> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .tmp_dir
            .join(format!("{key}.{}.{seq}.part", std::process::id()));
        let staged = (|| {
            dtfs_proto_types::bw::HostBwLimiter::global().pace_disk(data.len());
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(data)?;
            file.sync_all()?;
            let path = self.entry_path(key);
            fs::rename(&tmp, &path)?;
            Ok(path)
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        staged
    }

    /// Evict LRU entries until `used <= capacity`; returns victim keys to
    /// unlink outside the index lock.
    fn trim_locked(&self, index: &mut Index) -> Vec<String> {
        let mut victims = Vec::new();
        let mut freed = 0u64;
        while index.used > self.capacity {
            match index.pop_tail() {
                Some((key, charge)) => {
                    freed += charge;
                    victims.push(key);
                }
                None => break,
            }
        }
        if !victims.is_empty() {
            Stats::add(&self.stats.evicted, victims.len() as u64);
            Stats::add(&self.stats.evicted_bytes, freed);
        }
        victims
    }

    fn unlink_victims(&self, victims: Vec<String>) {
        for key in victims {
            let _ = fs::remove_file(self.entry_path(&key));
        }
    }

    /// Make room on the *backing filesystem* for one more admission without
    /// eating the free-space floor, evicting LRU entries when needed.
    fn ensure_disk_room(&self, charge: u64) -> bool {
        let floor = self.min_free.saturating_add(charge);
        let Ok((_, avail)) = fs_space(&self.entries_dir) else {
            return false;
        };
        if avail >= floor {
            return true;
        }
        loop {
            let victim = { self.lock_index().pop_tail() };
            let Some((key, charge)) = victim else {
                return false;
            };
            Stats::inc(&self.stats.evicted);
            Stats::add(&self.stats.evicted_bytes, charge);
            let _ = fs::remove_file(self.entry_path(&key));
            match fs_space(&self.entries_dir) {
                Ok((_, avail)) if avail >= floor => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    }

    fn admit(&self, key: &str, data: &[u8]) {
        let charge = Self::charge_for(data.len() as u64);
        if charge > self.capacity {
            Stats::inc(&self.stats.bypassed_full);
            return;
        }
        if !self.ensure_disk_room(charge) {
            Stats::inc(&self.stats.bypassed_full);
            return;
        }
        if self.stage(key, data).is_err() {
            Stats::inc(&self.stats.bypassed_error);
            return;
        }
        Stats::inc(&self.stats.writes);
        let victims = {
            let mut index = self.lock_index();
            if index
                .insert_front(key.to_owned(), charge, data.len() as u64)
                .is_some()
            {
                Stats::inc(&self.stats.replaced);
            }
            Stats::inc(&self.stats.inserted);
            self.trim_locked(&mut index)
        };
        self.unlink_victims(victims);
    }

    fn drop_entry(&self, key: &str) {
        let existed = self.lock_index().remove(key).is_some();
        if existed {
            let _ = fs::remove_file(self.entry_path(key));
        }
    }

    fn snapshot(&self) -> CacheStat {
        let (used, payload, entries) = {
            let index = self.lock_index();
            (index.used, index.payload, index.len())
        };
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        CacheStat {
            capacity_bytes: self.capacity,
            used_bytes: used,
            payload_bytes: payload,
            entries,
            hits: read(&self.stats.hits),
            misses: read(&self.stats.misses),
            inserted: read(&self.stats.inserted),
            replaced: read(&self.stats.replaced),
            evicted: read(&self.stats.evicted),
            evicted_bytes: read(&self.stats.evicted_bytes),
            bypassed_full: read(&self.stats.bypassed_full),
            bypassed_error: read(&self.stats.bypassed_error),
            corrupt: read(&self.stats.corrupt),
            direct_bypassed: read(&self.stats.direct_bypassed),
            reads: read(&self.stats.reads),
            writes: read(&self.stats.writes),
        }
    }

    fn evict_to(&self, target_bytes: u64) -> u64 {
        let (victims, freed) = {
            let mut index = self.lock_index();
            let before = index.used;
            let mut victims = Vec::new();
            while index.used > target_bytes {
                match index.pop_tail() {
                    Some((key, _)) => victims.push(key),
                    None => break,
                }
            }
            let freed = before - index.used;
            (victims, freed)
        };
        if !victims.is_empty() {
            Stats::add(&self.stats.evicted, victims.len() as u64);
            Stats::add(&self.stats.evicted_bytes, freed);
        }
        self.unlink_victims(victims);
        freed
    }
}

struct SpillJob {
    key: String,
    data: Arc<[u8]>,
    /// Keeps the queued bytes inside the client memory budget until the disk
    /// write completes; dropped with the job.
    _reservation: Option<crate::BudgetGuard>,
}

struct Spill {
    tx: Option<mpsc::SyncSender<SpillJob>>,
    worker: Option<thread::JoinHandle<()>>,
}

/// An open client-local disk cache rooted at one directory. One client (mount
/// session) owns one root; the directory must not be shared between live
/// clients (see the PRD ownership rule).
pub struct LocalDiskCache {
    inner: Arc<Inner>,
    spill: Mutex<Spill>,
}

impl LocalDiskCache {
    /// Open (or create) the cache under `config.path`, rebuild the index by
    /// scanning, clean interrupted staging files, trim to capacity, and start
    /// the single spill worker. Standalone use carries no memory-budget link;
    /// clients open through [`open_with_budget`](Self::open_with_budget).
    pub fn open(config: &LocalDiskCacheConfig) -> Result<Self> {
        Self::open_inner(config, None)
    }

    /// Open with the client memory budget: bytes waiting in the spill queue or
    /// being written stay reserved against it until the write completes.
    pub fn open_with_budget(
        config: &LocalDiskCacheConfig,
        budget: Arc<crate::MemoryBudget>,
    ) -> Result<Self> {
        Self::open_inner(config, Some(budget))
    }

    fn open_inner(
        config: &LocalDiskCacheConfig,
        budget: Option<Arc<crate::MemoryBudget>>,
    ) -> Result<Self> {
        config.validate()?;
        let root_existed = config.path.exists();
        fs::create_dir_all(&config.path)?;
        if !root_existed {
            // Cached bytes are user data; a fresh root is private to the
            // mounting user. Operator-provided directories keep their mode.
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&config.path, fs::Permissions::from_mode(0o700));
        }
        let entries_dir = config.path.join("entries");
        let tmp_dir = config.path.join("tmp");
        fs::create_dir_all(&entries_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        // Interrupted writers leave temp files only; entries are self-describing.
        for entry in fs::read_dir(&tmp_dir)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let (total, _) = fs_space(&config.path)?;
        let percent_cap = total / 100 * u64::from(config.max_percent);
        let capacity = if config.capacity_bytes == 0 {
            percent_cap
        } else {
            config.capacity_bytes.min(percent_cap)
        };
        if capacity < u64::from(config.block_bytes) {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "cache disk capacity {capacity} bytes cannot hold one {} byte block",
                    config.block_bytes
                ),
            ));
        }
        let inner = Arc::new(Inner {
            entries_dir,
            tmp_dir,
            capacity,
            block_bytes: config.block_bytes,
            min_free: config.min_free_bytes,
            verify_reads: config.verify_reads,
            budget,
            index: Mutex::new(Index::new()),
            stats: Stats::default(),
        });
        inner.scan_and_trim()?;
        let (tx, worker) = Self::spawn_worker(inner.clone())?;
        Ok(Self {
            inner,
            spill: Mutex::new(Spill {
                tx: Some(tx),
                worker: Some(worker),
            }),
        })
    }

    fn spawn_worker(
        inner: Arc<Inner>,
    ) -> Result<(mpsc::SyncSender<SpillJob>, thread::JoinHandle<()>)> {
        let (tx, rx) = mpsc::sync_channel::<SpillJob>(SPILL_QUEUE_DEPTH);
        let worker = thread::Builder::new()
            .name("dtfs-disk-cache".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    inner.admit(&job.key, &job.data);
                }
            })
            .map_err(|_| Error::new(libc::EAGAIN, "cannot start the cache spill worker"))?;
        Ok((tx, worker))
    }

    /// Advisory (non-blocking) admission used by the read path after fetching
    /// an immutable blob. A full queue, missing memory budget or non-cached
    /// mode drops the spill; the caller never waits.
    pub fn put_async(&self, key: &str, data: Arc<[u8]>) -> Result<bool> {
        let key = normalize_key(key)?;
        if data.is_empty() || data.len() > self.inner.block_bytes as usize {
            return Err(Error::new(
                libc::EINVAL,
                "cache entry size is outside the 1..=block window",
            ));
        }
        // The queued Arc keeps the bytes alive; charge them to the same client
        // budget the in-memory cache uses so the queue cannot hide memory.
        let reservation = match &self.inner.budget {
            Some(budget) => match budget.try_reserve(data.len()) {
                Some(guard) => Some(guard),
                None => return Ok(false),
            },
            None => None,
        };
        let spill = self
            .spill
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(tx) = spill.tx.as_ref() else {
            return Ok(false);
        };
        Ok(tx
            .try_send(SpillJob {
                key,
                data,
                _reservation: reservation,
            })
            .is_ok())
    }

    /// Synchronous admission (worker and tests). Returns whether the entry is
    /// now cached; IO trouble degrades to `Ok(false)` plus a counter.
    pub fn put(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.put_mode(key, data, CacheMode::Cached)
    }

    pub fn put_mode(&self, key: &str, data: &[u8], mode: CacheMode) -> Result<bool> {
        let key = normalize_key(key)?;
        if data.is_empty() || data.len() > self.inner.block_bytes as usize {
            return Err(Error::new(
                libc::EINVAL,
                "cache entry size is outside the 1..=block window",
            ));
        }
        if mode == CacheMode::Direct {
            Stats::inc(&self.inner.stats.direct_bypassed);
            return Ok(false);
        }
        let charge = Inner::charge_for(data.len() as u64);
        if charge > self.inner.capacity || !self.inner.ensure_disk_room(charge) {
            Stats::inc(&self.inner.stats.bypassed_full);
            return Ok(false);
        }
        if self.inner.stage(&key, data).is_err() {
            Stats::inc(&self.inner.stats.bypassed_error);
            return Ok(false);
        }
        Stats::inc(&self.inner.stats.writes);
        let victims = {
            let mut index = self.inner.lock_index();
            if index.insert_front(key, charge, data.len() as u64).is_some() {
                Stats::inc(&self.inner.stats.replaced);
            }
            Stats::inc(&self.inner.stats.inserted);
            self.inner.trim_locked(&mut index)
        };
        self.inner.unlink_victims(victims);
        Ok(true)
    }

    /// Cached lookup; promotes the entry to MRU and verifies length/digest
    /// (digest verification can be disabled by `verify_reads=false` in the
    /// performance profile; entries are verified when staged either way).
    pub fn get(&self, key: &str) -> Result<Option<Arc<[u8]>>> {
        self.get_mode(key, CacheMode::Cached)
    }

    /// Lookup that always re-verifies the entry against its content digest,
    /// regardless of the `verify_reads` profile flag. Read paths that must not
    /// surface bad bytes on a hit (the peer read hook, UC-033 A8) use this.
    pub fn get_verified(&self, key: &str) -> Result<Option<Arc<[u8]>>> {
        let key = normalize_key(key)?;
        self.lookup(&key, true)
    }

    pub fn get_mode(&self, key: &str, mode: CacheMode) -> Result<Option<Arc<[u8]>>> {
        let key = normalize_key(key)?;
        if mode == CacheMode::Direct {
            Stats::inc(&self.inner.stats.direct_bypassed);
            return Ok(None);
        }
        self.lookup(&key, self.inner.verify_reads)
    }

    fn lookup(&self, key: &str, verify: bool) -> Result<Option<Arc<[u8]>>> {
        let hit = { self.inner.lock_index().touch(key) };
        if !hit {
            Stats::inc(&self.inner.stats.misses);
            return Ok(None);
        }
        match fs::read(self.inner.entry_path(key)) {
            Ok(data) => {
                dtfs_proto_types::bw::HostBwLimiter::global().pace_disk(data.len());
                let intact = data.len() <= self.inner.block_bytes as usize
                    && (!verify || sha256_hex(&data) == key);
                if !intact {
                    Stats::inc(&self.inner.stats.corrupt);
                    self.inner.drop_entry(&key);
                    Stats::inc(&self.inner.stats.misses);
                    return Ok(None);
                }
                Stats::inc(&self.inner.stats.hits);
                Stats::inc(&self.inner.stats.reads);
                Ok(Some(Arc::from(data)))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Evicted or unlinked between the index lookup and the read.
                self.inner.drop_entry(&key);
                Stats::inc(&self.inner.stats.misses);
                Ok(None)
            }
            Err(_) => {
                Stats::inc(&self.inner.stats.bypassed_error);
                Stats::inc(&self.inner.stats.misses);
                Ok(None)
            }
        }
    }

    pub fn contains(&self, key: &str) -> Result<bool> {
        let key = normalize_key(key)?;
        Ok(self.inner.lock_index().map.contains_key(&key))
    }

    pub fn stat(&self) -> CacheStat {
        self.inner.snapshot()
    }

    /// Evict LRU entries until `used_bytes <= target_bytes`; returns the bytes
    /// freed (charged bytes, not raw payload).
    pub fn evict_to(&self, target_bytes: u64) -> u64 {
        self.inner.evict_to(target_bytes)
    }

    /// Remove every cached entry. Entries a reader currently has open stay
    /// until that reader closes them.
    pub fn clear(&self) -> Result<()> {
        self.inner.evict_to(0);
        Ok(())
    }
}

impl Drop for LocalDiskCache {
    fn drop(&mut self) {
        let mut spill = self
            .spill
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        // Closing the channel lets the worker drain the queued batches and
        // return; joining keeps the root consistent for a re-open.
        if let Some(tx) = spill.tx.take() {
            drop(tx);
        }
        if let Some(worker) = spill.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Inner {
    /// Rebuild the index by scanning the entries directory (oldest mtime
    /// first, so refill order survives restarts approximately), then trim.
    fn scan_and_trim(&self) -> Result<()> {
        struct Found {
            key: String,
            charge: u64,
            payload: u64,
            modified: std::time::SystemTime,
        }
        let max_payload = u64::from(self.block_bytes);
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.entries_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(key) = name.to_str() else {
                continue;
            };
            if !is_content_key(key) {
                // Never touch files this cache did not create.
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            let payload = metadata.len();
            if payload == 0 || payload > max_payload {
                let _ = fs::remove_file(entry.path());
                continue;
            }
            found.push(Found {
                key: key.to_ascii_lowercase(),
                charge: Inner::charge_for(payload),
                payload,
                modified: metadata
                    .modified()
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
            });
        }
        found.sort_by_key(|entry| entry.modified);
        let victims = {
            let mut index = self.lock_index();
            for entry in found {
                index.insert_front(entry.key, entry.charge, entry.payload);
            }
            self.trim_locked(&mut index)
        };
        self.unlink_victims(victims);
        Ok(())
    }
}

/// `statvfs` on the cache root: (total, available-to-unprivileged) bytes.
pub(crate) fn fs_space(path: &Path) -> Result<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::new(libc::EINVAL, "cache path contains a NUL byte"))?;
    let mut space: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut space) } != 0 {
        return Err(Error::from(std::io::Error::last_os_error()));
    }
    let unit = if space.f_frsize != 0 {
        u64::from(space.f_frsize)
    } else {
        u64::from(space.f_bsize)
    };
    Ok((
        (space.f_blocks as u64).saturating_mul(unit),
        (space.f_bavail as u64).saturating_mul(unit),
    ))
}

fn is_content_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn normalize_key(key: &str) -> Result<String> {
    if !is_content_key(key) {
        return Err(Error::new(
            libc::EINVAL,
            "cache entry key must be a 64-hex SHA-256 content id",
        ));
    }
    Ok(key.to_ascii_lowercase())
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64 as TestSeq;

    static TEST_SEQ: TestSeq = TestSeq::new(0);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "dtfs-disk-cache-test-{}-{}",
                std::process::id(),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("test root");
            Self(path)
        }

        fn cache(&self) -> PathBuf {
            self.0.join("cache")
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn config(root: &Path, capacity: u64, block: u32) -> LocalDiskCacheConfig {
        LocalDiskCacheConfig {
            path: root.to_path_buf(),
            capacity_bytes: capacity,
            max_percent: 90,
            min_free_bytes: 0,
            block_bytes: block,
            verify_reads: true,
            dirty_bytes: 0,
            meta_bytes: 0,
        }
    }

    fn entry(seed: u8, len: usize) -> (String, Vec<u8>) {
        let data: Vec<u8> = (0..len).map(|i| seed.wrapping_add(i as u8)).collect();
        (sha256_hex(&data), data)
    }

    #[test]
    fn lru_evicts_least_recently_used_and_capacity_holds() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 2 * 4096, 4096)).unwrap();
        let (ka, a) = entry(1, 4096);
        let (kb, b) = entry(2, 4096);
        let (kc, c) = entry(3, 4096);
        assert!(cache.put(&ka, &a).unwrap());
        assert!(cache.put(&kb, &b).unwrap());
        // Touch A so B becomes the LRU victim.
        assert_eq!(cache.get(&ka).unwrap().as_deref(), Some(a.as_slice()));
        assert!(cache.put(&kc, &c).unwrap());
        assert!(cache.get(&kb).unwrap().is_none(), "B must be evicted");
        assert!(cache.get(&ka).unwrap().is_some(), "A was refreshed");
        assert!(cache.get(&kc).unwrap().is_some(), "C is the newest");
        let stat = cache.stat();
        assert_eq!(stat.evicted, 1);
        assert_eq!(stat.evicted_bytes, 4096);
        assert!(stat.used_bytes <= stat.capacity_bytes);
        assert_eq!(stat.entries, 2);
        assert_eq!(stat.capacity_bytes, 2 * 4096);
    }

    #[test]
    fn capacity_derived_from_percent_of_backing_filesystem() {
        let dir = TestRoot::new();
        let mut cfg = config(&dir.cache(), 1 << 40, 4096);
        cfg.max_percent = 1;
        let cache = LocalDiskCache::open(&cfg).unwrap();
        let (total, _) = fs_space(&dir.cache()).unwrap();
        // The percentage cap wins over the explicit cap when it is smaller.
        assert_eq!(cache.stat().capacity_bytes, total / 100);
        drop(cache);
        // Explicit capacity under the percentage cap wins.
        let mut small = config(&dir.cache(), 3 * 4096, 4096);
        small.max_percent = 90;
        let cache = LocalDiskCache::open(&small).unwrap();
        assert_eq!(cache.stat().capacity_bytes, 3 * 4096);
    }

    #[test]
    fn entry_outside_block_window_is_rejected() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 64 * 1024, 8192)).unwrap();
        let (_key, big) = entry(9, 8193);
        assert_eq!(
            cache.put(&sha256_hex(&big), &big).unwrap_err().code,
            libc::EINVAL
        );
        let err = cache.put("not-a-content-id", b"x").unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert_eq!(
            cache.get("not-a-content-id").unwrap_err().code,
            libc::EINVAL
        );
    }

    #[test]
    fn capacity_pressure_evicts_instead_of_failing() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 4096, 4096)).unwrap();
        let (key, data) = entry(4, 4096);
        assert!(cache.put(&key, &data).unwrap());
        let (key2, data2) = entry(5, 4096);
        assert!(cache.put(&key2, &data2).unwrap());
        let stat = cache.stat();
        assert_eq!(stat.entries, 1);
        assert_eq!(stat.evicted, 1);
        assert!(stat.used_bytes <= stat.capacity_bytes);
    }

    #[test]
    fn corrupt_entry_is_detected_and_dropped() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 64 * 1024, 4096)).unwrap();
        let (key, data) = entry(6, 4096);
        assert!(cache.put(&key, &data).unwrap());
        let path = dir.cache().join("entries").join(&key);
        let mut tampered = data.clone();
        tampered[0] ^= 0xff;
        fs::write(&path, &tampered).unwrap();
        assert!(cache.get(&key).unwrap().is_none(), "corruption is a miss");
        let stat = cache.stat();
        assert_eq!(stat.corrupt, 1);
        assert_eq!(stat.entries, 0);
        assert!(!path.exists(), "corrupt entry is removed");
    }

    #[test]
    fn disk_errors_degrade_to_miss_and_bypass() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 64 * 1024, 4096)).unwrap();
        // Break staging as an unmounted or failing local disk would: the cache
        // must degrade, never raise IO errors into the data path.
        fs::remove_dir_all(dir.cache().join("tmp")).unwrap();
        let (key, data) = entry(7, 4096);
        assert!(!cache.put(&key, &data).unwrap());
        let stat = cache.stat();
        assert!(stat.bypassed_error >= 1);
        assert_eq!(stat.entries, 0);
    }

    #[test]
    fn restart_rebuilds_index_and_cleans_interrupted_staging() {
        let dir = TestRoot::new();
        let (ka, a) = entry(10, 4096);
        let (kb, b) = entry(11, 4096);
        {
            let cache = LocalDiskCache::open(&config(&dir.cache(), 2 * 4096, 4096)).unwrap();
            assert!(cache.put(&ka, &a).unwrap());
            assert!(cache.put(&kb, &b).unwrap());
        }
        let tmp = dir.cache().join("tmp");
        fs::write(tmp.join("orphan.part"), b"torn").unwrap();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 2 * 4096, 4096)).unwrap();
        assert!(cache.contains(&ka).unwrap());
        assert!(cache.contains(&kb).unwrap());
        assert!(fs::read_dir(&tmp).unwrap().next().is_none(), "temp cleaned");
        assert_eq!(cache.stat().entries, 2);
    }

    #[test]
    fn restart_trims_to_capacity_oldest_first() {
        let dir = TestRoot::new();
        let (ka, a) = entry(12, 4096);
        let (kb, b) = entry(13, 4096);
        {
            let cache = LocalDiskCache::open(&config(&dir.cache(), 4 * 4096, 4096)).unwrap();
            assert!(cache.put(&ka, &a).unwrap());
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(cache.put(&kb, &b).unwrap());
        }
        // Shrinking the capacity on restart evicts the oldest (A) first.
        let cache = LocalDiskCache::open(&config(&dir.cache(), 4096, 4096)).unwrap();
        assert!(cache.contains(&kb).unwrap());
        assert!(!cache.contains(&ka).unwrap());
        assert_eq!(cache.stat().entries, 1);
    }

    #[test]
    fn direct_mode_never_enters_the_store() {
        let dir = TestRoot::new();
        let cache = Arc::new(LocalDiskCache::open(&config(&dir.cache(), 64 * 1024, 4096)).unwrap());
        let (key, data) = entry(8, 4096);
        assert!(cache.put(&key, &data).unwrap());
        let before = cache.stat();
        // Deterministic proof the direct path does not block on the cache: break
        // the cached-path IO (no staging dir), hold the index lock, and require
        // direct admissions/lookups to finish while both are in effect. Any
        // accidental lock or IO take in the direct path hangs this test
        // instead of returning.
        fs::remove_dir_all(dir.cache().join("tmp")).unwrap();
        let guard = cache.inner.lock_index();
        let probe = cache.clone();
        let probe_key = key.clone();
        let probe_data = data.clone();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut ok = true;
            for _ in 0..128 {
                ok &= !probe
                    .put_mode(&probe_key, &probe_data, CacheMode::Direct)
                    .unwrap();
                ok &= probe
                    .get_mode(&probe_key, CacheMode::Direct)
                    .unwrap()
                    .is_none();
            }
            let _ = tx.send(ok);
        });
        let answered = rx.recv_timeout(std::time::Duration::from_secs(5));
        drop(guard);
        handle.join().unwrap();
        assert_eq!(answered, Ok(true));
        let after = cache.stat();
        assert_eq!(after.reads, before.reads, "direct must not read the tier");
        assert_eq!(after.writes, before.writes, "direct must not stage");
        assert_eq!(after.bypassed_error, before.bypassed_error);
        assert_eq!(after.direct_bypassed, before.direct_bypassed + 256);
        // The cached entry is still intact after all direct bypasses.
        assert!(cache.get(&key).unwrap().is_some());
    }

    #[test]
    fn concurrent_put_and_get_stays_consistent() {
        let dir = TestRoot::new();
        let cache = Arc::new(LocalDiskCache::open(&config(&dir.cache(), 8 * 4096, 4096)).unwrap());
        let entries: Vec<(String, Vec<u8>)> = (0..16u8).map(|seed| entry(seed, 4096)).collect();
        let mut threads = Vec::new();
        for worker in 0..8u64 {
            let cache = cache.clone();
            let entries = entries.clone();
            threads.push(std::thread::spawn(move || {
                for step in 0..64u64 {
                    let index = ((worker * 31 + step) % entries.len() as u64) as usize;
                    let (key, data) = &entries[index];
                    if step % 2 == 0 {
                        cache.put(key, data).unwrap();
                    } else if let Some(hit) = cache.get(key).unwrap() {
                        assert_eq!(hit.as_ref(), data.as_slice());
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        let stat = cache.stat();
        assert!(stat.used_bytes <= stat.capacity_bytes);
        assert!(stat.entries <= 8);
        assert!(stat.inserted > 0 && stat.hits > 0);
    }

    #[test]
    fn evict_and_clear_release_every_entry() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 4 * 4096, 4096)).unwrap();
        for seed in 0..4u8 {
            let (key, data) = entry(seed, 4096);
            assert!(cache.put(&key, &data).unwrap());
        }
        let freed = cache.evict_to(2 * 4096);
        assert_eq!(freed, 2 * 4096);
        assert_eq!(cache.stat().entries, 2);
        assert_eq!(
            fs::read_dir(dir.cache().join("entries")).unwrap().count(),
            2
        );
        cache.clear().unwrap();
        let stat = cache.stat();
        assert_eq!(stat.entries, 0);
        assert_eq!(stat.used_bytes, 0);
        assert_eq!(
            fs::read_dir(dir.cache().join("entries")).unwrap().count(),
            0
        );
    }

    #[test]
    fn async_spill_is_visible_after_the_worker_runs() {
        let dir = TestRoot::new();
        let cache = LocalDiskCache::open(&config(&dir.cache(), 64 * 1024, 4096)).unwrap();
        let (key, data) = entry(14, 4096);
        assert!(cache.put_async(&key, Arc::from(data.clone())).unwrap());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if cache.contains(&key).unwrap() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "spill worker did not admit the entry"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(cache.get(&key).unwrap().as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn async_spill_respects_the_memory_budget() {
        let dir = TestRoot::new();
        let budget = crate::MemoryBudget::new(4096);
        let cache = LocalDiskCache::open_with_budget(
            &config(&dir.cache(), 64 * 1024, 4096),
            budget.clone(),
        )
        .unwrap();
        let (key, data) = entry(20, 4096);
        // The budget is fully held elsewhere: the spill is dropped, not queued
        // behind anyone else's memory.
        let held = budget.try_reserve(4096).expect("budget starts empty");
        assert!(!cache.put_async(&key, Arc::from(data.clone())).unwrap());
        drop(held);
        assert!(cache.put_async(&key, Arc::from(data)).unwrap());
    }

    #[test]
    fn config_options_parse_and_validate() {
        let mut options = HashMap::new();
        assert_eq!(LocalDiskCacheConfig::from_options(&options).unwrap(), None);
        options.insert("cache-disk".into(), "/var/lib/dtfs/cache-client".into());
        let parsed = LocalDiskCacheConfig::from_options(&options)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.capacity_bytes, 0);
        assert_eq!(parsed.max_percent, DEFAULT_MAX_PERCENT);
        assert_eq!(parsed.block_bytes, DEFAULT_BLOCK_BYTES);
        assert_eq!(parsed.min_free_bytes, DEFAULT_MIN_FREE_BYTES);
        assert!(parsed.verify_reads);
        assert_eq!(parsed.dirty_bytes, 0, "dirty staging is opt-in");
        assert_eq!(parsed.meta_bytes, 0, "metadata tier is opt-in");

        options.insert("cache-disk-bytes".into(), "1073741824".into());
        options.insert("cache-disk-percent".into(), "25".into());
        options.insert("cache-disk-block-bytes".into(), "1048576".into());
        options.insert("cache-disk-min-free-bytes".into(), "0".into());
        options.insert("cache-disk-verify".into(), "false".into());
        options.insert("cache-disk-dirty-bytes".into(), "536870912".into());
        options.insert("cache-disk-meta-bytes".into(), "104857600".into());
        let parsed = LocalDiskCacheConfig::from_options(&options)
            .unwrap()
            .unwrap();
        assert_eq!(parsed.capacity_bytes, 1 << 30);
        assert_eq!(parsed.max_percent, 25);
        assert_eq!(parsed.block_bytes, 1 << 20);
        assert_eq!(parsed.min_free_bytes, 0);
        assert!(!parsed.verify_reads);
        assert_eq!(parsed.dirty_bytes, 512 << 20);
        assert_eq!(parsed.meta_bytes, 100 << 20);

        let bad = |key: &str, value: &str| {
            let mut broken = options.clone();
            broken.insert(key.into(), value.into());
            assert!(
                LocalDiskCacheConfig::from_options(&broken).is_err(),
                "{key}={value} must be rejected"
            );
        };
        bad("cache-disk-percent", "0");
        bad("cache-disk-percent", "91");
        bad("cache-disk-percent", "many");
        bad("cache-disk-bytes", "-1");
        bad("cache-disk-block-bytes", "1024");
        bad("cache-disk-block-bytes", "134217728");
        bad("cache-disk-verify", "maybe");
        bad("cache-disk", "relative/path");

        let mut no_path = HashMap::new();
        no_path.insert("cache-disk-bytes".into(), "4096".into());
        assert!(LocalDiskCacheConfig::from_options(&no_path).is_err());
    }

    #[test]
    fn capacity_below_one_block_is_rejected() {
        let dir = TestRoot::new();
        let err = LocalDiskCache::open(&config(&dir.cache(), 4096, 8192))
            .err()
            .expect("capacity below one block must be rejected");
        assert_eq!(err.code, libc::EINVAL);
    }
}
