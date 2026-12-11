//! Tier-1 RAM Read LRU, Tier-3 Local NVMe CAS Disk Cache, and Known-Durable Digest LRU.

use crate::bos_pool::sha256_hex;
use crate::metrics::Metrics;
use dtfs_proto_types::{direct::is_valid_digest, Error, Result};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::CString,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::sync::{watch, Semaphore};

/// Filesystem free/total byte snapshot obtained via `statvfs(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsSpaceStats {
    pub total_bytes: u64,
    pub avail_bytes: u64,
}

/// Optional injectable `statvfs` provider for deterministic unit testing of low-space floors.
pub type StatvfsProvider = Arc<dyn Fn(&Path) -> Option<FsSpaceStats> + Send + Sync>;

const STATVFS_CACHE_TTL: Duration = Duration::from_secs(1);

struct StatvfsCache {
    cached: Option<(Instant, FsSpaceStats)>,
}

fn query_os_statvfs(path: &Path) -> Option<FsSpaceStats> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
    let avail_bytes = (st.f_bavail as u64).saturating_mul(frsize);
    Some(FsSpaceStats {
        total_bytes,
        avail_bytes,
    })
}

pub const MAX_DURABLE_DIGESTS: usize = crate::config::DEFAULT_DURABLE_LRU_MAX_DIGESTS;
/// Per-entry metadata & allocator overhead charged to Tier-1 RAM Read LRU budget
/// (`DigestKey` 40B + `HashMap` bucket/load slack ~80B + `BTreeMap` LRU node ~72B +
/// `Arc<Vec<u8>>` header/allocator rounding ~64B). Prevents 1-4 KiB small-file workloads
/// from overshooting `ram_read_bytes` by 75-100+ MiB of RSS.
pub const RAM_CACHE_ENTRY_OVERHEAD_BYTES: u64 = 256;
/// Minimum HashMap capacity before periodic/post-eviction sparse shrinking kicks in.
const CACHE_MAP_SHRINK_THRESHOLD: usize = 4096;
const CACHE_MAP_SHRINK_FLOOR: usize = 1024;
/// Bounded TTL for local known-durable dedup entries (strictly below the server's
/// `DIRECT_MIN_GC_GRACE_SECS = 900s` so digests evicted by `data-gc` are re-verified
/// via batched `CheckDigests` before skipping BOS upload).
pub const KNOWN_DURABLE_TTL: Duration = Duration::from_secs(120);
const MAX_CONCURRENT_DISK_WRITES: usize = 16;
pub(crate) const MAX_CONCURRENT_DISK_READS: usize = 16;
static CAS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline]
fn hex_nibble_lower(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Parse a canonical 64-character lowercase SHA-256 hex digest into a compact 32-byte key.
/// Returns `None` for any non-canonical string (wrong length, uppercase, or non-hex).
pub fn digest_hex_to_key(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn key_to_digest_hex_buf(key: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for (i, &b) in key.iter().enumerate() {
        buf[i * 2] = HEX[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    buf
}

/// Format a compact 32-byte SHA-256 digest key back to its canonical 64-character lowercase hex string.
pub fn key_to_digest_hex(key: &[u8; 32]) -> String {
    hex::encode(key)
}

/// Compact content-digest index key: stores canonical 64-char lowercase SHA-256 digests
/// inline as `[u8; 32]` (zero heap allocations, 40 bytes total) while preserving exact
/// string semantics for any non-canonical or synthetic fallback key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DigestKey {
    Sha256([u8; 32]),
    Other(Box<str>),
}

impl DigestKey {
    #[inline]
    pub fn from_digest(digest: &str) -> Self {
        match digest_hex_to_key(digest) {
            Some(bytes) => Self::Sha256(bytes),
            None => Self::Other(Box::from(digest)),
        }
    }

    pub fn to_hex_string(&self) -> String {
        match self {
            Self::Sha256(bytes) => key_to_digest_hex(bytes),
            Self::Other(s) => s.as_ref().to_owned(),
        }
    }
}

impl Ord for DigestKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            // Lowercase ASCII hex ('0'..'9' < 'a'..'f') is strictly order-preserving with
            // big-endian byte comparison, so comparing `[u8; 32]` directly matches string order.
            (Self::Sha256(a), Self::Sha256(b)) => a.cmp(b),
            (Self::Other(a), Self::Other(b)) => a.cmp(b),
            (Self::Sha256(a), Self::Other(b)) => {
                let buf = key_to_digest_hex_buf(a);
                let s = std::str::from_utf8(&buf).expect("valid ascii hex");
                s.cmp(b.as_ref())
            }
            (Self::Other(a), Self::Sha256(b)) => {
                let buf = key_to_digest_hex_buf(b);
                let s = std::str::from_utf8(&buf).expect("valid ascii hex");
                a.as_ref().cmp(s)
            }
        }
    }
}

impl PartialOrd for DigestKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn cas_path_key(cas_dir: &Path, key: &DigestKey) -> PathBuf {
    match key {
        DigestKey::Sha256(bytes) => {
            let buf = key_to_digest_hex_buf(bytes);
            let hex = std::str::from_utf8(&buf).expect("valid ascii hex");
            cas_dir.join(&hex[0..2]).join(hex)
        }
        DigestKey::Other(s) => cas_path(cas_dir, s),
    }
}

/// P1-12: atomically rename evicted CAS files to unique `.evict.<pid>-<seq>` tombstones
/// BEFORE releasing `CacheManager::disk` index mutex, so a concurrent re-insertion of the
/// same digest can NEVER be unlinked by a delayed background `remove_file`.
fn rename_evicted_to_tombstones(cas_dir: &Path, evicted: &[DigestKey]) -> Vec<PathBuf> {
    let mut tombstones = Vec::with_capacity(evicted.len());
    let pid = std::process::id();
    for victim in evicted {
        let orig = cas_path_key(cas_dir, victim);
        if let Some(parent) = orig.parent() {
            let seq = CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tomb = parent.join(format!(".evict.{pid}-{seq}"));
            if fs::rename(&orig, &tomb).is_ok() {
                tombstones.push(tomb);
            }
        }
    }
    tombstones
}

struct RamLruState {
    /// `key -> (payload, lru_seq, accounted_bytes)` where `accounted_bytes` includes
    /// both `Vec` backing capacity (`max(len, capacity)`) and `RAM_CACHE_ENTRY_OVERHEAD_BYTES`.
    entries: HashMap<DigestKey, (Arc<Vec<u8>>, u64, u64)>,
    order: BTreeMap<u64, DigestKey>,
    used_bytes: u64,
    next_seq: u64,
}

impl RamLruState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            used_bytes: 0,
            next_seq: 1,
        }
    }

    #[inline]
    fn entry_cost(data: &Vec<u8>) -> u64 {
        (data.capacity().max(data.len()) as u64).saturating_add(RAM_CACHE_ENTRY_OVERHEAD_BYTES)
    }

    #[inline]
    fn shrink_if_sparse(&mut self) {
        if self.entries.capacity() > CACHE_MAP_SHRINK_THRESHOLD
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            let target = self.entries.len().max(CACHE_MAP_SHRINK_FLOOR);
            self.entries.shrink_to(target);
        }
    }

    fn get(&mut self, key: &DigestKey) -> Option<Arc<Vec<u8>>> {
        let (data, old_seq, _) = self.entries.get_mut(key)?;
        let out = Arc::clone(data);
        let prev = *old_seq;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        *old_seq = seq;
        self.order.remove(&prev);
        self.order.insert(seq, key.clone());
        Some(out)
    }

    fn put(&mut self, key: DigestKey, data: Arc<Vec<u8>>, max_bytes: u64) -> u64 {
        let payload_len = data.len() as u64;
        if max_bytes == 0 || payload_len > max_bytes {
            return self.used_bytes;
        }
        if let Some((_, old_seq, _)) = self.entries.get_mut(&key) {
            let prev = *old_seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_seq = seq;
            self.order.remove(&prev);
            self.order.insert(seq, key);
            return self.used_bytes;
        }
        let cost = Self::entry_cost(&data);
        let mut evicted_any = false;
        while !self.entries.is_empty() && self.used_bytes.saturating_add(cost) > max_bytes {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, _, vcost)) = self.entries.remove(&victim) {
                self.used_bytes = self.used_bytes.saturating_sub(vcost);
                evicted_any = true;
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.used_bytes = self.used_bytes.saturating_add(cost);
        self.entries.insert(key.clone(), (data, seq, cost));
        self.order.insert(seq, key);
        if evicted_any {
            self.shrink_if_sparse();
        }
        self.used_bytes
    }

    fn evict_to_bytes(&mut self, max_bytes: u64) -> u64 {
        let mut evicted_any = false;
        while !self.entries.is_empty() && self.used_bytes > max_bytes {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, _, vcost)) = self.entries.remove(&victim) {
                self.used_bytes = self.used_bytes.saturating_sub(vcost);
                evicted_any = true;
            }
        }
        if evicted_any {
            self.shrink_if_sparse();
        }
        self.used_bytes
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to(0);
        self.order.clear();
        self.used_bytes = 0;
    }
}

struct DiskIndexState {
    entries: HashMap<DigestKey, (u64, u64)>, // digest -> (size, seq)
    order: BTreeMap<u64, DigestKey>,
    used_bytes: u64,
    next_seq: u64,
    max_files: usize,
}

impl DiskIndexState {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_max_files(crate::config::DEFAULT_DISK_CACHE_MAX_FILES)
    }

    fn with_max_files(max_files: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            used_bytes: 0,
            next_seq: 1,
            max_files,
        }
    }

    fn touch(&mut self, key: &DigestKey) -> bool {
        let Some((_, old_seq)) = self.entries.get_mut(key) else {
            return false;
        };
        let prev = *old_seq;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        *old_seq = seq;
        self.order.remove(&prev);
        self.order.insert(seq, key.clone());
        true
    }

    fn remove(&mut self, key: &DigestKey) -> u64 {
        if let Some((size, seq)) = self.entries.remove(key) {
            self.order.remove(&seq);
            self.used_bytes = self.used_bytes.saturating_sub(size);
        }
        self.used_bytes
    }

    /// Evict oldest LRU entries whenever EITHER `used_bytes > max_bytes` OR
    /// `entries.len() > max_files`, returning evicted digests to unlink outside the lock.
    fn evict_to_budget(&mut self, max_bytes: u64, max_files: usize) -> (Vec<DigestKey>, u64) {
        let mut evicted = Vec::new();
        while self.used_bytes > max_bytes || self.entries.len() > max_files {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            if let Some((vsize, _)) = self.entries.remove(&victim) {
                self.used_bytes = self.used_bytes.saturating_sub(vsize);
                evicted.push(victim);
            }
        }
        if !evicted.is_empty() {
            self.shrink_if_sparse();
        }
        (evicted, self.used_bytes)
    }

    #[inline]
    fn shrink_if_sparse(&mut self) {
        if self.entries.capacity() > CACHE_MAP_SHRINK_THRESHOLD
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            let target = self.entries.len().max(CACHE_MAP_SHRINK_FLOOR);
            self.entries.shrink_to(target);
        }
    }

    /// Insert or update entry and return evicted digests to delete from disk outside the lock.
    fn insert(&mut self, key: DigestKey, size: u64, max_bytes: u64) -> (Vec<DigestKey>, u64) {
        self.insert_with_limits(key, size, max_bytes, self.max_files)
    }

    fn insert_with_limits(
        &mut self,
        key: DigestKey,
        size: u64,
        max_bytes: u64,
        max_files: usize,
    ) -> (Vec<DigestKey>, u64) {
        if max_bytes == 0 || max_files == 0 || size > max_bytes {
            let mut evicted = Vec::new();
            if let Some((old_size, old_seq)) = self.entries.remove(&key) {
                self.order.remove(&old_seq);
                self.used_bytes = self.used_bytes.saturating_sub(old_size);
            }
            // P1-12: always return `key` for tombstone-rename + unlink even when it was not yet
            // indexed (e.g. an in-flight disk write racing with `set_disk_max_files(0)`) so zero
            // orphan CAS files can ever remain on disk!
            evicted.push(key);
            let (more, used) = self.evict_to_budget(max_bytes, max_files);
            evicted.extend(more);
            return (evicted, used);
        }
        if let Some((old_size, old_seq)) = self.entries.get_mut(&key) {
            let prev = *old_seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.used_bytes = self.used_bytes.saturating_sub(*old_size).saturating_add(size);
            *old_size = size;
            *old_seq = seq;
            self.order.remove(&prev);
            self.order.insert(seq, key);
            return self.evict_to_budget(max_bytes, max_files);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.used_bytes = self.used_bytes.saturating_add(size);
        self.entries.insert(key.clone(), (size, seq));
        self.order.insert(seq, key);
        self.evict_to_budget(max_bytes, max_files)
    }

    /// Evict oldest LRU entries until at least `target_reclaim_bytes` have been freed
    /// (or the index is empty). Returns `(evicted_keys, bytes_freed, remaining_used_bytes)`.
    fn evict_at_least_bytes(&mut self, target_reclaim_bytes: u64) -> (Vec<DigestKey>, u64, u64) {
        let mut evicted = Vec::new();
        let mut freed = 0u64;
        while freed < target_reclaim_bytes {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            if let Some((vsize, _)) = self.entries.remove(&victim) {
                self.used_bytes = self.used_bytes.saturating_sub(vsize);
                freed = freed.saturating_add(vsize);
                evicted.push(victim);
            }
        }
        if !evicted.is_empty() {
            self.shrink_if_sparse();
        }
        (evicted, freed, self.used_bytes)
    }

    fn set_max_files(&mut self, max_files: usize, max_bytes: u64) -> (Vec<DigestKey>, u64) {
        self.max_files = max_files;
        self.evict_to_budget(max_bytes, max_files)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to(0);
        self.order.clear();
        self.used_bytes = 0;
    }
}

struct DurableLruState {
    entries: HashMap<DigestKey, (u64, Instant)>,
    order: BTreeMap<u64, DigestKey>,
    next_seq: u64,
    cap: usize,
}

impl DurableLruState {
    fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 1,
            cap: cap.max(1),
        }
    }

    fn contains(&mut self, key: &DigestKey) -> bool {
        let now = Instant::now();
        let Some(&(old_seq, confirmed_at)) = self.entries.get(key) else {
            return false;
        };
        if now.duration_since(confirmed_at) > KNOWN_DURABLE_TTL {
            self.entries.remove(key);
            self.order.remove(&old_seq);
            return false;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        if let Some(entry) = self.entries.get_mut(key) {
            entry.0 = seq;
        }
        self.order.remove(&old_seq);
        self.order.insert(seq, key.clone());
        true
    }

    fn insert(&mut self, key: DigestKey) -> usize {
        let now = Instant::now();
        if let Some((old_seq, confirmed_at)) = self.entries.get_mut(&key) {
            let prev = *old_seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_seq = seq;
            *confirmed_at = now;
            self.order.remove(&prev);
            self.order.insert(seq, key);
            return self.entries.len();
        }
        while self.entries.len() >= self.cap {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(key.clone(), (seq, now));
        self.order.insert(seq, key);
        self.entries.len()
    }

    fn remove(&mut self, key: &DigestKey) -> usize {
        if let Some((seq, _)) = self.entries.remove(key) {
            self.order.remove(&seq);
        }
        self.entries.len()
    }

    fn set_cap(&mut self, cap: usize) -> usize {
        self.cap = cap.max(1);
        while self.entries.len() > self.cap {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&victim);
        }
        self.shrink_if_sparse();
        self.entries.len()
    }

    fn prune_expired(&mut self, now: Instant) -> usize {
        let expired: Vec<(DigestKey, u64)> = self
            .entries
            .iter()
            .filter(|(_, &(_, confirmed_at))| {
                now.saturating_duration_since(confirmed_at) > KNOWN_DURABLE_TTL
            })
            .map(|(k, &(seq, _))| (k.clone(), seq))
            .collect();
        for (k, seq) in expired {
            self.entries.remove(&k);
            self.order.remove(&seq);
        }
        self.shrink_if_sparse();
        self.entries.len()
    }

    #[inline]
    fn shrink_if_sparse(&mut self) {
        if self.entries.capacity() > CACHE_MAP_SHRINK_THRESHOLD
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            let target = self.entries.len().max(CACHE_MAP_SHRINK_FLOOR);
            self.entries.shrink_to(target);
        }
    }
}

type DiskFlightResult = Option<Arc<Vec<u8>>>;

struct DiskFlightMap {
    map: Mutex<HashMap<DigestKey, watch::Sender<Option<DiskFlightResult>>>>,
}

impl DiskFlightMap {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

struct DiskFlightLeader {
    digest: DigestKey,
    inflight: Arc<DiskFlightMap>,
    tx: watch::Sender<Option<DiskFlightResult>>,
    finished: bool,
}

impl DiskFlightLeader {
    fn finish(mut self, result: DiskFlightResult) {
        self.finished = true;
        let mut map = self
            .inflight
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&self.digest);
        if map.is_empty() && map.capacity() > 256 {
            map.shrink_to(0);
        }
        drop(map);
        let _ = self.tx.send(Some(result));
    }
}

impl Drop for DiskFlightLeader {
    fn drop(&mut self) {
        if !self.finished {
            let mut map = self
                .inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&self.digest);
            if map.is_empty() && map.capacity() > 256 {
                map.shrink_to(0);
            }
            drop(map);
            let _ = self.tx.send(Some(None));
        }
    }
}

pub struct CacheManager {
    cas_dir: PathBuf,
    base_ram_max_bytes: u64,
    ram_max_bytes: AtomicU64,
    disk_max_bytes: u64,
    disk_max_files: AtomicUsize,
    disk_min_free_bytes: AtomicU64,
    disk_max_percent: AtomicU64,
    statvfs_cache: Mutex<StatvfsCache>,
    statvfs_provider: Mutex<Option<StatvfsProvider>>,
    ram: Mutex<RamLruState>,
    disk: Mutex<DiskIndexState>,
    disk_inflight: Arc<DiskFlightMap>,
    durable: Mutex<DurableLruState>,
    metrics: Arc<Metrics>,
    disk_write_sem: Arc<Semaphore>,
    disk_read_sem: Arc<Semaphore>,
    drop_epoch: AtomicU64,
    /// Tracks whether `cas/<xx>` hex bucket directories have been created.
    bucket_dirs_ready: [AtomicBool; 256],
}

impl CacheManager {
    pub fn open(
        cache_dir: &Path,
        ram_max_bytes: u64,
        disk_max_bytes: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>> {
        Self::open_with_caps(
            cache_dir,
            ram_max_bytes,
            disk_max_bytes,
            crate::config::default_disk_cache_max_files(),
            MAX_DURABLE_DIGESTS,
            metrics,
        )
    }

    pub fn open_with_durable_cap(
        cache_dir: &Path,
        ram_max_bytes: u64,
        disk_max_bytes: u64,
        durable_lru_max_digests: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>> {
        Self::open_with_caps(
            cache_dir,
            ram_max_bytes,
            disk_max_bytes,
            crate::config::default_disk_cache_max_files(),
            durable_lru_max_digests,
            metrics,
        )
    }

    pub fn open_with_caps(
        cache_dir: &Path,
        ram_max_bytes: u64,
        disk_max_bytes: u64,
        disk_max_files: usize,
        durable_lru_max_digests: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>> {
        let cas_dir = cache_dir.join("cas");
        fs::create_dir_all(&cas_dir)?;

        let mut disk_state = DiskIndexState::with_max_files(disk_max_files);
        let mut found: Vec<(u128, DigestKey, u64)> = Vec::new();
        let mut to_delete: Vec<PathBuf> = Vec::new();

        if let Ok(entries) = fs::read_dir(&cas_dir) {
            for sub in entries.flatten() {
                let sub_path = sub.path();
                if !sub_path.is_dir() {
                    continue;
                }
                let Some(sub_name) = sub_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if sub_name.len() != 2 || !sub_name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                if let Ok(files) = fs::read_dir(&sub_path) {
                    for f in files.flatten() {
                        let fp = f.path();
                        let Some(fname) = fp.file_name().and_then(|s| s.to_str()) else {
                            continue;
                        };
                        if fname.starts_with(".tmp-") || fname.starts_with(".evict.") {
                            to_delete.push(fp);
                            continue;
                        }
                        if !is_valid_digest(fname) || !fname.starts_with(sub_name) {
                            continue;
                        }
                        if let Ok(meta) = f.metadata() {
                            if meta.is_file() {
                                let mtime = meta
                                    .modified()
                                    .ok()
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|d| d.as_nanos())
                                    .unwrap_or(0);
                                found.push((mtime, DigestKey::from_digest(fname), meta.len()));
                            }
                        }
                    }
                }
            }
        }
        for stray in to_delete {
            let _ = fs::remove_file(stray);
        }
        // Oldest first so eviction drops stale entries cleanly.
        found.sort_by_key(|(mtime, _, _)| *mtime);
        let mut evict_startup = Vec::new();
        for (_, digest, size) in found {
            if disk_max_bytes == 0 || disk_max_files == 0 || size > disk_max_bytes {
                evict_startup.push(digest);
                continue;
            }
            let (ev, _) = disk_state.insert(digest, size, disk_max_bytes);
            evict_startup.extend(ev);
        }
        for d in evict_startup {
            let _ = fs::remove_file(cas_path_key(&cas_dir, &d));
        }

        metrics
            .disk_cache_bytes
            .store(disk_state.used_bytes, Ordering::Relaxed);
        metrics.ram_cache_bytes.store(0, Ordering::Relaxed);
        metrics.known_durable_digests.store(0, Ordering::Relaxed);

        Ok(Arc::new(Self {
            cas_dir,
            base_ram_max_bytes: ram_max_bytes,
            ram_max_bytes: AtomicU64::new(ram_max_bytes),
            disk_max_bytes,
            disk_max_files: AtomicUsize::new(disk_max_files),
            disk_min_free_bytes: AtomicU64::new(0),
            disk_max_percent: AtomicU64::new(100),
            statvfs_cache: Mutex::new(StatvfsCache { cached: None }),
            statvfs_provider: Mutex::new(None),
            ram: Mutex::new(RamLruState::new()),
            disk: Mutex::new(disk_state),
            disk_inflight: Arc::new(DiskFlightMap::new()),
            durable: Mutex::new(DurableLruState::new(durable_lru_max_digests)),
            metrics,
            disk_write_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISK_WRITES)),
            disk_read_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_DISK_READS)),
            drop_epoch: AtomicU64::new(0),
            bucket_dirs_ready: std::array::from_fn(|_| AtomicBool::new(false)),
        }))
    }

    /// Configure the hard NVMe free-space floor (`disk_cache_min_free_bytes`) and maximum
    /// filesystem percentage (`disk_cache_max_percent`) enforced before CAS and spill writes.
    pub fn set_disk_space_floor(&self, min_free_bytes: u64, max_percent: u32) {
        self.disk_min_free_bytes
            .store(min_free_bytes, Ordering::Relaxed);
        self.disk_max_percent
            .store(max_percent.clamp(1, 100) as u64, Ordering::Relaxed);
        self.statvfs_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cached = None;
    }

    #[cfg(test)]
    pub fn set_statvfs_provider_for_test(&self, provider: Option<StatvfsProvider>) {
        *self
            .statvfs_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = provider;
        self.statvfs_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cached = None;
    }

    fn query_fs_space_fresh(&self) -> Option<FsSpaceStats> {
        let provider = self
            .statvfs_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let stats = if let Some(p) = provider {
            p(&self.cas_dir)
        } else {
            query_os_statvfs(&self.cas_dir)
        };
        if let Some(st) = stats {
            self.statvfs_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cached = Some((Instant::now(), st));
        }
        stats
    }

    /// Return cached (1s TTL) `statvfs(2)` snapshot for the cache filesystem.
    pub fn query_fs_space(&self) -> Option<FsSpaceStats> {
        if self
            .statvfs_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return self.query_fs_space_fresh();
        }
        {
            let guard = self.statvfs_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, st)) = guard.cached {
                if ts.elapsed() < STATVFS_CACHE_TTL {
                    return Some(st);
                }
            }
        }
        self.query_fs_space_fresh()
    }

    fn effective_disk_max_bytes(&self, fs_stats: Option<FsSpaceStats>) -> u64 {
        let pct = self.disk_max_percent.load(Ordering::Relaxed);
        if pct >= 100 {
            return self.disk_max_bytes;
        }
        if pct == 0 {
            return 0;
        }
        match fs_stats {
            Some(st) => {
                let pct_cap = ((st.total_bytes as u128).saturating_mul(pct as u128) / 100) as u64;
                self.disk_max_bytes.min(pct_cap)
            }
            None => self.disk_max_bytes,
        }
    }

    /// Check whether the NVMe cache filesystem currently satisfies `disk_cache_min_free_bytes`
    /// for writing an additional `incoming_len` bytes of stage spill data.
    pub fn has_stage_free_floor(&self, incoming_len: u64) -> bool {
        let min_free = self.disk_min_free_bytes.load(Ordering::Relaxed);
        if min_free == 0 {
            return true;
        }
        let Some(st) = self.query_fs_space() else {
            return true;
        };
        if st.avail_bytes >= min_free.saturating_add(incoming_len) {
            return true;
        }
        // Try evicting clean CAS entries to reclaim space for foreground stage spill.
        let deficit = min_free
            .saturating_add(incoming_len)
            .saturating_sub(st.avail_bytes);
        let (tombstones, freed, used) = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            let (evicted, freed, used) = guard.evict_at_least_bytes(deficit);
            let tombs = rename_evicted_to_tombstones(&self.cas_dir, &evicted);
            (tombs, freed, used)
        };
        if freed > 0 {
            self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
            for tomb in tombstones {
                let _ = fs::remove_file(tomb);
            }
            if let Some(fresh) = self.query_fs_space_fresh() {
                return fresh.avail_bytes >= min_free.saturating_add(incoming_len);
            }
        }
        false
    }

    /// Enforce `disk_cache_min_free_bytes` and `disk_cache_max_percent` before admitting a new
    /// CAS object. Evicts oldest LRU CAS entries if possible; returns `None` (skipping CAS
    /// admission cleanly without failing foreground IO) if still below the free-space floor.
    async fn ensure_cas_space_or_skip(&self, incoming_len: u64) -> Option<u64> {
        let fs_stats = self.query_fs_space();
        let eff_max = self.effective_disk_max_bytes(fs_stats);
        if eff_max == 0 || incoming_len > eff_max {
            self.metrics
                .cas_skipped_low_free_total
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let min_free = self.disk_min_free_bytes.load(Ordering::Relaxed);
        if min_free == 0 {
            return Some(eff_max);
        }
        let Some(st) = fs_stats else {
            return Some(eff_max);
        };
        let required_avail = min_free.saturating_add(incoming_len);
        if st.avail_bytes >= required_avail {
            return Some(eff_max);
        }
        let deficit = required_avail.saturating_sub(st.avail_bytes);
        let (tombstones, freed, used) = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            let (evicted, freed, used) = guard.evict_at_least_bytes(deficit);
            let tombs = rename_evicted_to_tombstones(&self.cas_dir, &evicted);
            (tombs, freed, used)
        };
        if !tombstones.is_empty() {
            self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
            let _ = tokio::task::spawn_blocking(move || {
                for tomb in tombstones {
                    let _ = fs::remove_file(tomb);
                }
            })
            .await;
        }
        if freed > 0 {
            if let Some(fresh) = self.query_fs_space_fresh() {
                if fresh.avail_bytes >= required_avail {
                    return Some(self.effective_disk_max_bytes(Some(fresh)));
                }
            }
        }
        self.metrics
            .cas_skipped_low_free_total
            .fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Halve the Tier-1 RAM Read LRU budget (RSS soft pressure >= 80%) and immediately evict
    /// excess entries down to the reduced ceiling.
    pub fn halve_ram_cache(&self) {
        let halved = self.base_ram_max_bytes / 2;
        self.ram_max_bytes.store(halved, Ordering::Relaxed);
        let used = self
            .ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_to_bytes(halved);
        self.metrics.ram_cache_bytes.store(used, Ordering::Relaxed);
    }

    /// Restore the Tier-1 RAM Read LRU budget to its configured baseline after RSS pressure clears.
    pub fn restore_ram_cache_limit(&self) {
        self.ram_max_bytes
            .store(self.base_ram_max_bytes, Ordering::Relaxed);
    }

    /// Drop all clean Tier-1 RAM Read LRU entries immediately (RSS hard pressure >= 92%).
    /// Never touches dirty write state or Tier-3 NVMe CAS files.
    pub fn drop_ram_cache_only(&self) {
        self.ram.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.metrics.ram_cache_bytes.store(0, Ordering::Relaxed);
    }

    pub fn current_ram_max_bytes(&self) -> u64 {
        self.ram_max_bytes.load(Ordering::Relaxed)
    }

    pub fn cas_dir(&self) -> &Path {
        &self.cas_dir
    }

    /// Lightweight check whether `digest` is currently present in Tier-1 RAM Read LRU
    /// without mutating LRU order or hit counters (used by lookahead prefetch).
    pub fn is_cached_in_ram(&self, digest: &str) -> bool {
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 || !is_valid_digest(digest) {
            return false;
        }
        let key = DigestKey::from_digest(digest);
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(&key)
    }

    /// Lightweight check whether `digest` is currently indexed in Tier-3 NVMe CAS
    /// without mutating LRU order or hit counters (used by lookahead prefetch).
    pub fn is_cached_on_disk(&self, digest: &str) -> bool {
        if self.disk_max_bytes == 0
            || self.disk_max_files.load(Ordering::Relaxed) == 0
            || !is_valid_digest(digest)
        {
            return false;
        }
        let key = DigestKey::from_digest(digest);
        self.disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(&key)
    }

    /// Open an immutable Tier-3 NVMe CAS file `O_RDONLY` after verifying the digest,
    /// regular-file type, and exact byte length (`expected_size`), for Linux 6.9+
    /// `FUSE_PASSTHROUGH` backing-file registration.
    pub fn open_cas_file_verified(&self, digest: &str, expected_size: u64) -> Option<std::fs::File> {
        if !is_valid_digest(digest)
            || expected_size == 0
            || self.disk_max_bytes == 0
            || self.disk_max_files.load(Ordering::Relaxed) == 0
        {
            return None;
        }
        let key = DigestKey::from_digest(digest);
        {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.touch(&key) {
                return None;
            }
        }
        let path = cas_path(&self.cas_dir, digest);
        let file = fs::File::open(&path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() != expected_size {
            return None;
        }
        Some(file)
    }

    /// Fast lookup: Tier-1 RAM Read LRU -> Tier-3 NVMe CAS Disk Cache.
    pub async fn get(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if !is_valid_digest(digest) {
            return None;
        }
        let key = DigestKey::from_digest(digest);
        // 1. Tier-1 RAM Read LRU
        if let Some(hit) = self.get_ram_key(&key) {
            self.metrics
                .ram_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }
        // 2. Tier-3 NVMe CAS Disk Cache
        if self.disk_max_bytes == 0 || self.disk_max_files.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
        let present = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            guard.touch(&key)
        };
        if !present {
            return None;
        }
        // Single-flight dedup on Tier-3 NVMe CAS reads so parallel 128 KiB FUSE reads
        // targeting the same 1 MiB chunk never perform duplicate disk reads + SHA-256 hashes.
        let leader_or_waiter = {
            let mut guard = self
                .disk_inflight
                .map
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = guard.get(&key) {
                Err(tx.subscribe())
            } else {
                let (tx, _rx) = watch::channel(None);
                guard.insert(key.clone(), tx.clone());
                Ok(DiskFlightLeader {
                    digest: key.clone(),
                    inflight: Arc::clone(&self.disk_inflight),
                    tx,
                    finished: false,
                })
            }
        };

        let leader = match leader_or_waiter {
            Ok(l) => l,
            Err(mut rx) => {
                if let Ok(guard) = rx.wait_for(|v| v.is_some()).await {
                    if let Some(Some(arc)) = guard.as_ref() {
                        self.metrics
                            .ram_cache_hits_total
                            .fetch_add(1, Ordering::Relaxed);
                        return Some(Arc::clone(arc));
                    }
                }
                return None;
            }
        };

        let Ok(read_permit) = self.disk_read_sem.clone().acquire_owned().await else {
            leader.finish(None);
            return None;
        };
        let path = cas_path(&self.cas_dir, digest);
        let expected = digest.to_owned();
        let loaded = tokio::task::spawn_blocking(move || -> Option<Vec<u8>> {
            let _read_permit = read_permit;
            let bytes = fs::read(&path).ok()?;
            if sha256_hex(&bytes) != expected {
                let _ = fs::remove_file(&path);
                return None;
            }
            Some(bytes)
        })
        .await
        .ok()
        .flatten();

        match loaded {
            Some(bytes) => {
                let arc = Arc::new(bytes);
                if self.drop_epoch.load(Ordering::Acquire) == epoch_at_start {
                    self.put_ram_key(key, Arc::clone(&arc));
                }
                self.metrics
                    .disk_cache_hits_total
                    .fetch_add(1, Ordering::Relaxed);
                leader.finish(Some(Arc::clone(&arc)));
                Some(arc)
            }
            None => {
                let used = self
                    .disk
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
                leader.finish(None);
                None
            }
        }
    }

    fn get_ram_key(&self, key: &DigestKey) -> Option<Arc<Vec<u8>>> {
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 {
            return None;
        }
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
    }

    fn put_ram_key(&self, key: DigestKey, data: Arc<Vec<u8>>) {
        let max_bytes = self.ram_max_bytes.load(Ordering::Relaxed);
        if max_bytes == 0 {
            return;
        }
        let used = self
            .ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(key, data, max_bytes);
        self.metrics.ram_cache_bytes.store(used, Ordering::Relaxed);
    }

    pub fn get_ram(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let key = DigestKey::from_digest(digest);
        self.get_ram_key(&key)
    }

    pub fn put_ram(&self, digest: String, data: Arc<Vec<u8>>) {
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 || !is_valid_digest(&digest) {
            return;
        }
        self.put_ram_key(DigestKey::from_digest(&digest), data);
    }

    /// Batch-populate Tier-1 RAM Read LRU under a single mutex acquisition (eliminates
    /// per-chunk lock contention on large 4 KiB small-file flush waves).
    pub fn put_ram_batch(&self, items: impl IntoIterator<Item = (String, Arc<Vec<u8>>)>) {
        let max_bytes = self.ram_max_bytes.load(Ordering::Relaxed);
        if max_bytes == 0 {
            return;
        }
        let mut guard = self.ram.lock().unwrap_or_else(|e| e.into_inner());
        let mut used = guard.used_bytes;
        for (digest, data) in items {
            if is_valid_digest(&digest) {
                used = guard.put(DigestKey::from_digest(&digest), data, max_bytes);
            }
        }
        drop(guard);
        self.metrics.ram_cache_bytes.store(used, Ordering::Relaxed);
    }

    /// Populate RAM Read LRU synchronously and persist to NVMe CAS synchronously (async awaited).
    pub async fn put_ram_and_disk(self: &Arc<Self>, digest: String, data: Arc<Vec<u8>>) {
        if !is_valid_digest(&digest) {
            return;
        }
        let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
        self.put_ram(digest.clone(), Arc::clone(&data));
        self.put_disk_with_epoch(digest, data, epoch_at_start).await;
    }

    /// Populate RAM Read LRU immediately and best-effort persist to NVMe CAS without
    /// queueing unbounded tasks or pinning RAM when local disk I/O is saturated.
    pub fn put_ram_and_try_spawn_disk(self: &Arc<Self>, digest: String, data: Arc<Vec<u8>>) {
        if !is_valid_digest(&digest) {
            return;
        }
        let key = DigestKey::from_digest(&digest);
        let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
        self.put_ram_key(key.clone(), Arc::clone(&data));
        if self.disk_max_bytes == 0
            || self.disk_max_files.load(Ordering::Relaxed) == 0
            || data.len() as u64 > self.disk_max_bytes
        {
            return;
        }
        // Fast skip if already indexed on disk.
        {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            if guard.touch(&key) {
                return;
            }
        }
        let Ok(permit) = self.disk_write_sem.clone().try_acquire_owned() else {
            return;
        };
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            this.put_disk_already_permitted(digest, data, epoch_at_start)
                .await;
        });
    }

    async fn put_disk_already_permitted(
        &self,
        digest: String,
        data: Arc<Vec<u8>>,
        epoch_at_start: u64,
    ) {
        if self.drop_epoch.load(Ordering::Acquire) != epoch_at_start {
            return;
        }
        let len = data.len() as u64;
        let Some(eff_disk_max) = self.ensure_cas_space_or_skip(len).await else {
            return;
        };
        let bucket_byte = u8::from_str_radix(&digest[0..2], 16).unwrap_or(0);
        let need_mkdir = !self.bucket_dirs_ready[bucket_byte as usize].load(Ordering::Relaxed);
        let target_path = cas_path(&self.cas_dir, &digest);
        let data_clone = Arc::clone(&data);
        let write_ok = tokio::task::spawn_blocking(move || -> bool {
            let Some(parent) = target_path.parent() else {
                return false;
            };
            if need_mkdir || !parent.is_dir() {
                if fs::create_dir_all(parent).is_err() {
                    return false;
                }
            }
            let tmp = parent.join(format!(
                ".tmp-cas-{}-{}",
                std::process::id(),
                CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let ok = (|| -> std::io::Result<()> {
                let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
                f.write_all(&data_clone)?;
                fs::rename(&tmp, &target_path)?;
                Ok(())
            })()
            .is_ok();
            if !ok {
                let _ = fs::remove_file(&tmp);
            }
            ok
        })
        .await
        .unwrap_or(false);
        if !write_ok {
            return;
        }
        self.bucket_dirs_ready[bucket_byte as usize].store(true, Ordering::Relaxed);
        let key = DigestKey::from_digest(&digest);
        let (tombstones, used_opt) = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            if self.drop_epoch.load(Ordering::Acquire) != epoch_at_start {
                let tombs = if !guard.entries.contains_key(&key) {
                    rename_evicted_to_tombstones(&self.cas_dir, std::slice::from_ref(&key))
                } else {
                    Vec::new()
                };
                (tombs, None)
            } else {
                let (evicted, used) = guard.insert(key, len, eff_disk_max);
                let tombs = rename_evicted_to_tombstones(&self.cas_dir, &evicted);
                (tombs, Some(used))
            }
        };
        if let Some(used) = used_opt {
            self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
        }
        if !tombstones.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for tomb in tombstones {
                    let _ = fs::remove_file(tomb);
                }
            })
            .await;
        }
    }

    /// Populate RAM Read LRU immediately and fire-and-forget NVMe CAS persistence under bounded concurrency.
    pub fn put_ram_and_spawn_disk(self: &Arc<Self>, digest: String, data: Arc<Vec<u8>>) {
        if !is_valid_digest(&digest) {
            return;
        }
        let epoch_at_start = self.drop_epoch.load(Ordering::Acquire);
        self.put_ram(digest.clone(), Arc::clone(&data));
        if self.disk_max_bytes == 0
            || self.disk_max_files.load(Ordering::Relaxed) == 0
            || data.len() as u64 > self.disk_max_bytes
        {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.put_disk_with_epoch(digest, data, epoch_at_start).await;
        });
    }

    async fn put_disk_with_epoch(&self, digest: String, data: Arc<Vec<u8>>, epoch_at_start: u64) {
        if self.disk_max_bytes == 0
            || self.disk_max_files.load(Ordering::Relaxed) == 0
            || !is_valid_digest(&digest)
            || data.len() as u64 > self.disk_max_bytes
            || self.drop_epoch.load(Ordering::Acquire) != epoch_at_start
        {
            return;
        }
        let key = DigestKey::from_digest(&digest);
        // Fast skip if already indexed on disk.
        {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            if guard.touch(&key) {
                return;
            }
        }
        let Ok(_permit) = self.disk_write_sem.clone().acquire_owned().await else {
            return;
        };
        if self.drop_epoch.load(Ordering::Acquire) != epoch_at_start {
            return;
        }
        let len = data.len() as u64;
        let Some(eff_disk_max) = self.ensure_cas_space_or_skip(len).await else {
            return;
        };
        let bucket_byte = u8::from_str_radix(&digest[0..2], 16).unwrap_or(0);
        let need_mkdir = !self.bucket_dirs_ready[bucket_byte as usize].load(Ordering::Relaxed);
        let target_path = cas_path(&self.cas_dir, &digest);
        let data_clone = Arc::clone(&data);
        let write_ok = tokio::task::spawn_blocking(move || -> bool {
            let Some(parent) = target_path.parent() else {
                return false;
            };
            if need_mkdir || !parent.is_dir() {
                if fs::create_dir_all(parent).is_err() {
                    return false;
                }
            }
            let tmp = parent.join(format!(
                ".tmp-cas-{}-{}",
                std::process::id(),
                CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let ok = (|| -> std::io::Result<()> {
                let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
                f.write_all(&data_clone)?;
                fs::rename(&tmp, &target_path)?;
                Ok(())
            })()
            .is_ok();
            if !ok {
                let _ = fs::remove_file(&tmp);
            }
            ok
        })
        .await
        .unwrap_or(false);

        if !write_ok {
            return;
        }
        self.bucket_dirs_ready[bucket_byte as usize].store(true, Ordering::Relaxed);
        // P1-12: check drop_epoch and atomically rename evicted files to `.evict.<seq>`
        // BEFORE releasing `self.disk` lock so concurrent re-insertions can never be deleted.
        let (tombstones, used_opt) = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            if self.drop_epoch.load(Ordering::Acquire) != epoch_at_start {
                let tombs = if !guard.entries.contains_key(&key) {
                    rename_evicted_to_tombstones(&self.cas_dir, std::slice::from_ref(&key))
                } else {
                    Vec::new()
                };
                (tombs, None)
            } else {
                let (evicted, used) = guard.insert(key, len, eff_disk_max);
                let tombs = rename_evicted_to_tombstones(&self.cas_dir, &evicted);
                (tombs, Some(used))
            }
        };
        if let Some(used) = used_opt {
            self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
        }
        if !tombstones.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for tomb in tombstones {
                    let _ = fs::remove_file(tomb);
                }
            })
            .await;
        }
    }

    pub fn is_known_durable(&self, digest: &str) -> bool {
        let key = DigestKey::from_digest(digest);
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let hit = guard.contains(&key);
        self.metrics
            .known_durable_digests
            .store(guard.entries.len() as u64, Ordering::Relaxed);
        hit
    }

    /// Batch partition `digests` into `(known_durable_hits, unknown_digests)` under a
    /// single mutex acquisition.
    pub fn partition_known_durable(&self, digests: &[String]) -> (Vec<String>, Vec<String>) {
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let mut hits = Vec::new();
        let mut unknown = Vec::with_capacity(digests.len());
        for d in digests {
            let key = DigestKey::from_digest(d);
            if guard.contains(&key) {
                hits.push(d.clone());
            } else {
                unknown.push(d.clone());
            }
        }
        self.metrics
            .known_durable_digests
            .store(guard.entries.len() as u64, Ordering::Relaxed);
        (hits, unknown)
    }

    pub fn mark_known_durable(&self, digests: impl IntoIterator<Item = String>) {
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = guard.entries.len();
        for d in digests {
            if is_valid_digest(&d) {
                count = guard.insert(DigestKey::from_digest(&d));
            }
        }
        self.metrics
            .known_durable_digests
            .store(count as u64, Ordering::Relaxed);
    }

    pub fn evict_known_durable<'a>(&self, digests: impl IntoIterator<Item = &'a str>) {
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = guard.entries.len();
        for d in digests {
            count = guard.remove(&DigestKey::from_digest(d));
        }
        self.metrics
            .known_durable_digests
            .store(count as u64, Ordering::Relaxed);
    }

    /// Configured maximum number of individual CAS files retained in Tier-3 NVMe disk cache.
    pub fn disk_max_files(&self) -> usize {
        self.disk_max_files.load(Ordering::Relaxed)
    }

    /// Update the maximum number of individual CAS files retained in Tier-3 NVMe disk cache,
    /// evicting oldest LRU files immediately if the current count exceeds the new cap.
    pub fn set_disk_max_files(&self, max_files: usize) {
        self.disk_max_files.store(max_files, Ordering::Relaxed);
        let (tombstones, used) = {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            let (evicted, used) = guard.set_max_files(max_files, self.disk_max_bytes);
            let tombs = rename_evicted_to_tombstones(&self.cas_dir, &evicted);
            (tombs, used)
        };
        self.metrics.disk_cache_bytes.store(used, Ordering::Relaxed);
        if !tombstones.is_empty() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    for tomb in tombstones {
                        let _ = fs::remove_file(tomb);
                    }
                });
            } else {
                for tomb in tombstones {
                    let _ = fs::remove_file(tomb);
                }
            }
        }
    }

    /// Periodic low-overhead maintenance: prunes expired known-durable digests (> 120s)
    /// and shrinks sparse hash maps across Tier-1 RAM LRU, Tier-3 disk index, and durable LRU.
    pub fn run_maintenance(&self) {
        let now = Instant::now();
        {
            let mut guard = self.ram.lock().unwrap_or_else(|e| e.into_inner());
            guard.shrink_if_sparse();
        }
        {
            let mut guard = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            guard.shrink_if_sparse();
        }
        {
            let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
            let rem = guard.prune_expired(now);
            self.metrics
                .known_durable_digests
                .store(rem as u64, Ordering::Relaxed);
        }
    }

    #[cfg(test)]
    pub fn ram_entry_count(&self) -> usize {
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    #[cfg(test)]
    pub fn ram_used_bytes(&self) -> u64 {
        self.ram
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .used_bytes
    }

    #[cfg(test)]
    pub fn disk_entry_count(&self) -> usize {
        self.disk
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Configured maximum number of content digests tracked in the known-durable dedup LRU.
    pub fn durable_lru_max_digests(&self) -> usize {
        self.durable
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cap
    }

    /// Update the maximum number of content digests tracked in the known-durable dedup LRU,
    /// evicting oldest entries immediately if the current count exceeds the new cap.
    pub fn set_durable_lru_max_digests(&self, max_digests: usize) {
        let mut guard = self.durable.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.set_cap(max_digests);
        self.metrics
            .known_durable_digests
            .store(count as u64, Ordering::Relaxed);
    }

    /// Synchronous Tier-1 RAM LRU lookup (zero copy, returns cloned `Arc<Vec<u8>>`).
    pub fn get_ram_sync(&self, digest: &str) -> Option<Arc<Vec<u8>>> {
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 || !is_valid_digest(digest) {
            return None;
        }
        let key = DigestKey::from_digest(digest);
        self.get_ram_key(&key)
    }

    /// All-or-nothing synchronous Tier-1 RAM LRU lookup for a set of chunk digests under a
    /// single mutex acquisition. Returns `None` on the first missing digest (zero disk I/O,
    /// zero BOS I/O, zero spawning); increments `ram_cache_hits_total` when all resolve.
    pub fn get_ram_batch_sync<'a>(
        &self,
        digests: impl IntoIterator<Item = &'a str>,
    ) -> Option<HashMap<String, Arc<Vec<u8>>>> {
        let mut iter = digests.into_iter().peekable();
        if iter.peek().is_none() {
            return Some(HashMap::new());
        }
        if self.ram_max_bytes.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut guard = self.ram.lock().unwrap_or_else(|e| e.into_inner());
        let mut resolved = HashMap::new();
        for digest in iter {
            if resolved.contains_key(digest) {
                continue;
            }
            if !is_valid_digest(digest) {
                return None;
            }
            let key = DigestKey::from_digest(digest);
            let bytes = guard.get(&key)?;
            resolved.insert(digest.to_owned(), bytes);
        }
        drop(guard);
        self.metrics
            .ram_cache_hits_total
            .fetch_add(resolved.len() as u64, Ordering::Relaxed);
        Some(resolved)
    }

    /// Clear Tier-1 RAM Read LRU and Tier-3 NVMe CAS Disk Cache (`cas/` only;
    /// NEVER touches unflushed dirty writes or `stage/`).
    pub async fn drop_read_caches(&self) -> Result<()> {
        self.drop_epoch.fetch_add(1, Ordering::AcqRel);
        // Wait until any in-flight CAS disk writes and reads finish before wiping cas/.
        let _write_permits = self
            .disk_write_sem
            .acquire_many(MAX_CONCURRENT_DISK_WRITES as u32)
            .await
            .map_err(|_| Error::new(libc::EIO, "cache write semaphore closed"))?;
        let _read_permits = self
            .disk_read_sem
            .acquire_many(MAX_CONCURRENT_DISK_READS as u32)
            .await
            .map_err(|_| Error::new(libc::EIO, "cache read semaphore closed"))?;
        {
            self.ram.lock().unwrap_or_else(|e| e.into_inner()).clear();
            self.metrics.ram_cache_bytes.store(0, Ordering::Relaxed);
        }
        {
            self.disk.lock().unwrap_or_else(|e| e.into_inner()).clear();
            self.metrics.disk_cache_bytes.store(0, Ordering::Relaxed);
        }
        for flag in &self.bucket_dirs_ready {
            flag.store(false, Ordering::Relaxed);
        }
        let cas_dir = self.cas_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if cas_dir.exists() {
                for entry in fs::read_dir(&cas_dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = fs::remove_dir_all(&path);
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            fs::create_dir_all(&cas_dir)?;
            Ok(())
        })
        .await
        .map_err(|e| Error::new(libc::EIO, format!("drop_read_caches join: {e}")))??;
        Ok(())
    }

    /// Wait for any spawned background disk cache writes to finish (useful in tests).
    #[cfg(test)]
    pub async fn wait_pending_disk_writes(&self) {
        let _ = self
            .disk_write_sem
            .acquire_many(MAX_CONCURRENT_DISK_WRITES as u32)
            .await;
    }

    /// Clear RAM Read LRU only (for testing NVMe CAS hit path after RAM eviction).
    #[cfg(test)]
    pub fn clear_ram_only(&self) {
        self.ram.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.metrics.ram_cache_bytes.store(0, Ordering::Relaxed);
    }
}

pub fn cas_path(cas_dir: &Path, digest: &str) -> PathBuf {
    cas_dir.join(&digest[0..2]).join(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn hash_of<T: Hash>(v: &T) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }

    #[test]
    fn digest_key_size_roundtrip_and_string_order_semantics() {
        assert!(
            std::mem::size_of::<DigestKey>() <= 48,
            "DigestKey size {} must be <= 48 bytes",
            std::mem::size_of::<DigestKey>()
        );
        assert!(
            std::mem::size_of::<DigestKey>() <= 40,
            "DigestKey size {} expected <= 40 bytes on 64-bit",
            std::mem::size_of::<DigestKey>()
        );

        let d0 = sha256_hex(b"");
        let d1 = sha256_hex(b"hello dtfs wave3");
        let d2 = "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
        let d3 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned();

        for d in [&d0, &d1, &d2, &d3] {
            let raw = digest_hex_to_key(d).expect("valid 64-char lowercase hex");
            assert_eq!(key_to_digest_hex(&raw), *d);
            let k = DigestKey::from_digest(d);
            assert!(matches!(k, DigestKey::Sha256(_)));
            assert_eq!(k.to_hex_string(), *d);
            assert_eq!(k, DigestKey::from_digest(d));
            assert_eq!(hash_of(&k), hash_of(&DigestKey::from_digest(d)));
        }

        // Non-canonical inputs (wrong len, uppercase hex, synthetic test string) fall back cleanly.
        let upper = d1.to_ascii_uppercase();
        let synthetic = "synthetic-digest-key-42".to_owned();
        let short_hex = "0123456789abcdef".to_owned();
        let empty = String::new();
        for s in [&upper, &synthetic, &short_hex, &empty] {
            assert!(digest_hex_to_key(s).is_none());
            let k = DigestKey::from_digest(s);
            assert!(matches!(k, DigestKey::Other(_)));
            assert_eq!(k.to_hex_string(), *s);
        }
        assert_ne!(DigestKey::from_digest(&d1), DigestKey::from_digest(&upper));

        // Verify `Ord` / `PartialOrd` matches exact `String` ordering across Sha256 & Other mixes.
        let samples = vec![d0, d1, d2, d3, upper, synthetic, short_hex, empty];
        for a in &samples {
            for b in &samples {
                let ka = DigestKey::from_digest(a);
                let kb = DigestKey::from_digest(b);
                assert_eq!(ka.cmp(&kb), a.cmp(b), "Ord mismatch for {a:?} vs {b:?}");
                assert_eq!(ka == kb, a == b);
            }
        }
    }

    #[test]
    fn disk_index_and_durable_lru_compact_keys_and_synthetic_fallback() {
        let mut disk = DiskIndexState::new();
        let k1 = DigestKey::from_digest(&sha256_hex(b"block-1"));
        let k2 = DigestKey::from_digest(&sha256_hex(b"block-2"));
        let k_syn = DigestKey::from_digest("synthetic-block-3");
        assert!(matches!(k1, DigestKey::Sha256(_)));
        assert!(matches!(k_syn, DigestKey::Other(_)));

        let (ev, used) = disk.insert(k1.clone(), 4096, 8192);
        assert!(ev.is_empty());
        assert_eq!(used, 4096);
        let (ev, used) = disk.insert(k2.clone(), 4096, 8192);
        assert!(ev.is_empty());
        assert_eq!(used, 8192);
        assert!(disk.touch(&k1)); // k2 is now LRU victim

        let (ev, used) = disk.insert(k_syn.clone(), 4096, 8192);
        assert_eq!(ev, vec![k2.clone()]);
        assert_eq!(used, 8192);
        assert!(disk.touch(&k_syn));
        assert_eq!(disk.remove(&k1), 4096);

        let mut durable = DurableLruState::new(2);
        assert_eq!(durable.insert(k1.clone()), 1);
        assert_eq!(durable.insert(k_syn.clone()), 2);
        assert!(durable.contains(&k1)); // refreshes k1 so k_syn becomes LRU victim
        assert_eq!(durable.insert(k2.clone()), 2);
        assert!(durable.contains(&k1));
        assert!(durable.contains(&k2));
        assert!(!durable.contains(&k_syn));
    }

    #[tokio::test]
    async fn disk_read_sem_bounds_tier3_cas_read_concurrency_and_cleans_up_on_cancel() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cache-disk-read-sem-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&dir, 64 * 1024 * 1024, 64 * 1024 * 1024, metrics).unwrap();
        assert_eq!(
            cache.disk_read_sem.available_permits(),
            MAX_CONCURRENT_DISK_READS
        );
        assert_eq!(MAX_CONCURRENT_DISK_READS, 16);

        // Persist 4 distinct chunks to Tier-3 NVMe CAS, then clear Tier-1 RAM so `get()` hits disk.
        let mut items: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0u8..4 {
            let payload = vec![i.wrapping_add(17); 32 * 1024];
            let digest = sha256_hex(&payload);
            cache
                .put_ram_and_disk(digest.clone(), Arc::new(payload.clone()))
                .await;
            items.push((digest, payload));
        }
        cache.clear_ram_only();

        // Hold all 16 disk_read_sem permits: Tier-3 CAS reads MUST wait on the semaphore.
        let held_all = cache
            .disk_read_sem
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_DISK_READS as u32)
            .await
            .unwrap();
        assert_eq!(cache.disk_read_sem.available_permits(), 0);

        let c0 = Arc::clone(&cache);
        let d0 = items[0].0.clone();
        let mut blocked_task = tokio::spawn(async move { c0.get(&d0).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(60), &mut blocked_task)
                .await
                .is_err(),
            "Tier-3 CAS disk read must block while disk_read_sem has 0 permits"
        );

        // Cancel a waiter while blocked on disk_read_sem; DiskFlightLeader::drop must clear inflight.
        let c_cancel = Arc::clone(&cache);
        let d_cancel = items[1].0.clone();
        let cancel_task = tokio::spawn(async move { c_cancel.get(&d_cancel).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_task.abort();
        let _ = cancel_task.await;

        // Release all permits -> blocked read completes and cancelled digest can still be fetched.
        drop(held_all);
        let got0 = blocked_task.await.unwrap().expect("CAS hit for item 0");
        assert_eq!(got0.as_slice(), items[0].1.as_slice());

        // Concurrently read all remaining items under a tight 2-permit window.
        let held_14 = cache
            .disk_read_sem
            .clone()
            .acquire_many_owned((MAX_CONCURRENT_DISK_READS - 2) as u32)
            .await
            .unwrap();
        let mut futs = Vec::new();
        for (digest, payload) in items.iter().skip(1) {
            let c = Arc::clone(&cache);
            let d = digest.clone();
            let p = payload.clone();
            futs.push(tokio::spawn(async move {
                let got = c.get(&d).await.expect("CAS hit");
                assert_eq!(got.as_slice(), p.as_slice());
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        drop(held_14);
        assert_eq!(
            cache.disk_read_sem.available_permits(),
            MAX_CONCURRENT_DISK_READS
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn disk_index_and_cache_manager_enforce_disk_max_files_lru_cap() {
        // 1. Unit test DiskIndexState LRU eviction strictly on max_files even when total bytes are tiny.
        let mut disk = DiskIndexState::with_max_files(32);
        let huge_byte_budget = 32u64 * 1024 * 1024 * 1024;
        let mut keys = Vec::new();
        for i in 0u32..100 {
            let payload = format!("small-4k-block-{i:04}").into_bytes();
            let k = DigestKey::from_digest(&sha256_hex(&payload));
            keys.push(k.clone());
            let (_ev, used) = disk.insert(k, 4096, huge_byte_budget);
            assert!(
                disk.entries.len() <= 32,
                "DiskIndexState must never exceed max_files=32, got {}",
                disk.entries.len()
            );
            assert_eq!(used, (disk.entries.len() as u64) * 4096);
        }
        assert_eq!(disk.entries.len(), 32);
        assert_eq!(disk.used_bytes, 32 * 4096);
        // Oldest 68 entries evicted; newest 32 retained.
        for k in &keys[..68] {
            assert!(!disk.entries.contains_key(k), "oldest entry must be evicted");
        }
        for k in &keys[68..] {
            assert!(disk.entries.contains_key(k), "newest 32 entries must remain");
        }
        // Touch key #68 (currently oldest surviving) -> inserting #100 evicts #69 instead of #68!
        assert!(disk.touch(&keys[68]));
        let k100 = DigestKey::from_digest(&sha256_hex(b"block-100"));
        let (ev, _) = disk.insert(k100.clone(), 4096, huge_byte_budget);
        assert_eq!(ev, vec![keys[69].clone()]);
        assert!(disk.entries.contains_key(&keys[68]));
        assert!(disk.entries.contains_key(&k100));

        // 2. End-to-end CacheManager test with 100 x 4 KiB files and disk_max_files = 32.
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cache-disk-max-files-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open_with_caps(
            &dir,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
            32,
            1024,
            Arc::clone(&metrics),
        )
        .unwrap();
        assert_eq!(cache.disk_max_files(), 32);

        for i in 0u32..100 {
            let mut payload = vec![0u8; 4096];
            payload[0..4].copy_from_slice(&i.to_le_bytes());
            let digest = sha256_hex(&payload);
            cache.put_ram_and_disk(digest, Arc::new(payload)).await;
        }
        assert_eq!(cache.disk_entry_count(), 32);
        assert_eq!(metrics.disk_cache_bytes.load(Ordering::Relaxed), 32 * 4096);

        let count_cas_files = |root: &Path| -> usize {
            let mut n = 0usize;
            if let Ok(subs) = fs::read_dir(root.join("cas")) {
                for sub in subs.flatten() {
                    if let Ok(files) = fs::read_dir(sub.path()) {
                        for f in files.flatten() {
                            if f.path().is_file() {
                                n += 1;
                            }
                        }
                    }
                }
            }
            n
        };
        assert_eq!(
            count_cas_files(&dir),
            32,
            "on-disk CAS file count must match disk_max_files=32"
        );

        // Runtime cap tightening via `set_disk_max_files(16)` evicts immediately.
        cache.set_disk_max_files(16);
        assert_eq!(cache.disk_entry_count(), 16);
        assert_eq!(metrics.disk_cache_bytes.load(Ordering::Relaxed), 16 * 4096);

        // Re-opening with an even smaller cap (10) evicts excess files on startup scan.
        let metrics2 = Arc::new(Metrics::default());
        let cache2 = CacheManager::open_with_caps(
            &dir,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
            10,
            1024,
            Arc::clone(&metrics2),
        )
        .unwrap();
        assert_eq!(cache2.disk_entry_count(), 10);
        assert_eq!(count_cas_files(&dir), 10);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ram_cache_accounts_metadata_overhead_and_spare_capacity_and_shrinks() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cache-ram-overhead-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        // 64 KiB RAM budget.
        let budget = 64 * 1024u64;
        let cache = CacheManager::open(&dir, budget, 0, Arc::clone(&metrics)).unwrap();

        // Insert 1,000 x 256-byte small chunks.
        // Without metadata overhead, 256 entries would fit; with 256 B/entry overhead,
        // each entry costs 512 B so at most `65536 / 512 = 128` entries can stay resident!
        for i in 0u32..1_000 {
            let mut payload = vec![0u8; 256];
            payload[0..4].copy_from_slice(&i.to_le_bytes());
            let digest = sha256_hex(&payload);
            cache.put_ram(digest, Arc::new(payload));
        }
        let entries = cache.ram_entry_count();
        let used = cache.ram_used_bytes();
        assert!(
            entries <= (budget / (256 + RAM_CACHE_ENTRY_OVERHEAD_BYTES)) as usize,
            "RamCache must cap small-file entries using metadata overhead: entries={entries}, used={used}"
        );
        assert!(used <= budget, "used={used} exceeded budget={budget}");
        assert_eq!(
            used,
            (entries as u64) * (256 + RAM_CACHE_ENTRY_OVERHEAD_BYTES)
        );
        assert_eq!(metrics.ram_cache_bytes.load(Ordering::Relaxed), used);

        // Oversized spare `Vec` capacity must also be accounted so sparse buffers cannot
        // silently bypass the RAM ceiling.
        let mut sparse = Vec::with_capacity(16 * 1024);
        sparse.extend_from_slice(&[0x5Au8; 100]);
        let sparse_cap = sparse.capacity() as u64;
        let sparse_digest = sha256_hex(&sparse);
        cache.put_ram(sparse_digest.clone(), Arc::new(sparse));
        let used_after_sparse = cache.ram_used_bytes();
        assert!(used_after_sparse <= budget);
        assert!(used_after_sparse >= sparse_cap + RAM_CACHE_ENTRY_OVERHEAD_BYTES);
        assert!(cache.get_ram_sync(&sparse_digest).is_some());

        // Maintenance + clear shrink sparse tables cleanly without losing consistency.
        cache.run_maintenance();
        cache.clear_ram_only();
        assert_eq!(cache.ram_entry_count(), 0);
        assert_eq!(cache.ram_used_bytes(), 0);
        assert_eq!(metrics.ram_cache_bytes.load(Ordering::Relaxed), 0);

        // DurableLruState::prune_expired drops TTL-expired entries and shrinks sparse capacity.
        let mut durable = DurableLruState::new(1024);
        for i in 0u32..600 {
            let k = DigestKey::from_digest(&sha256_hex(&i.to_le_bytes()));
            durable.insert(k);
        }
        assert_eq!(durable.entries.len(), 600);
        let expired_ts = Instant::now() - KNOWN_DURABLE_TTL - Duration::from_secs(1);
        for (_, ts) in durable.entries.values_mut() {
            *ts = expired_ts;
        }
        let remaining = durable.prune_expired(Instant::now());
        assert_eq!(remaining, 0);
        assert_eq!(durable.entries.len(), 0);
        assert!(durable.order.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    fn count_files_recursive(dir: &Path) -> usize {
        let mut count = 0usize;
        let Ok(rd) = fs::read_dir(dir) else {
            return 0;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                count += count_files_recursive(&p);
            } else {
                count += 1;
            }
        }
        count
    }

    #[tokio::test]
    async fn cache_p1_12_atomic_rename_eviction_and_disk_max_files_zero_no_orphans() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cache-p1-12-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&dir, 4 * 1024 * 1024, 16 * 1024 * 1024, Arc::clone(&metrics))
            .unwrap();
        cache.set_disk_max_files(2);

        let b1 = Arc::new(vec![0x11u8; 4096]);
        let b2 = Arc::new(vec![0x22u8; 4096]);
        let b3 = Arc::new(vec![0x33u8; 4096]);
        let d1 = sha256_hex(&b1);
        let d2 = sha256_hex(&b2);
        let d3 = sha256_hex(&b3);

        // Insert d1, d2, then d3 -> d1 evicted atomically via `.evict.<seq>` rename before lock drop.
        cache.put_ram_and_try_spawn_disk(d1.clone(), Arc::clone(&b1));
        cache.wait_pending_disk_writes().await;
        cache.put_ram_and_try_spawn_disk(d2.clone(), Arc::clone(&b2));
        cache.wait_pending_disk_writes().await;
        cache.put_ram_and_try_spawn_disk(d3.clone(), Arc::clone(&b3));
        cache.wait_pending_disk_writes().await;

        assert_eq!(cache.disk_entry_count(), 2);
        assert_eq!(count_files_recursive(&dir.join("cas")), 2);
        assert!(!cas_path(cache.cas_dir(), &d1).exists());
        assert!(cas_path(cache.cas_dir(), &d2).exists());
        assert!(cas_path(cache.cas_dir(), &d3).exists());

        // Stress concurrent eviction & immediate re-insertion of the SAME digests:
        // rename-under-lock guarantees an evicted tombstone unlink NEVER deletes a newly re-inserted file!
        let mut tasks = Vec::new();
        for round in 0..8 {
            let c = Arc::clone(&cache);
            let payloads = vec![
                (d1.clone(), Arc::clone(&b1)),
                (d2.clone(), Arc::clone(&b2)),
                (d3.clone(), Arc::clone(&b3)),
            ];
            tasks.push(tokio::spawn(async move {
                let (d, b) = &payloads[round % 3];
                c.put_ram_and_try_spawn_disk(d.clone(), Arc::clone(b));
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        cache.wait_pending_disk_writes().await;
        assert_eq!(
            count_files_recursive(&dir.join("cas")),
            cache.disk_entry_count(),
            "on-disk file count must match indexed entries with 0 leaked tombstones"
        );
        // Every indexed digest must still exist cleanly on disk!
        for d in [&d1, &d2, &d3] {
            let indexed = cache
                .disk
                .lock()
                .unwrap()
                .entries
                .contains_key(&DigestKey::from_digest(d));
            assert_eq!(
                cas_path(cache.cas_dir(), d).exists(),
                indexed,
                "indexed state and on-disk CAS file must remain 100% consistent for {d}"
            );
        }

        // `disk_max_files == 0` racing with in-flight writes MUST leave ZERO orphan files in `cas/`.
        for i in 0u32..12 {
            let payload = Arc::new(vec![(i as u8).wrapping_mul(7); 2048]);
            let d = sha256_hex(&payload);
            cache.put_ram_and_try_spawn_disk(d, payload);
        }
        cache.set_disk_max_files(0);
        cache.wait_pending_disk_writes().await;
        assert_eq!(cache.disk_entry_count(), 0);
        assert_eq!(
            count_files_recursive(&dir.join("cas")),
            0,
            "P1-12: disk_max_files=0 with concurrent in-flight writes must leave ZERO orphan files"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cas_min_free_bytes_and_max_percent_evict_or_skip_gracefully() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cache-min-free-{}-{}",
            std::process::id(),
            CAS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let metrics = Arc::new(Metrics::default());
        let cache = CacheManager::open(&dir, 4 * 1024 * 1024, 1024 * 1024, Arc::clone(&metrics))
            .unwrap();
        // Enforce 1 MiB min free floor and 50% max filesystem percent.
        cache.set_disk_space_floor(1024 * 1024, 50);

        let sim_avail = Arc::new(AtomicU64::new(4 * 1024 * 1024));
        let sim_total = 16 * 1024 * 1024u64;
        {
            let avail_ref = Arc::clone(&sim_avail);
            cache.set_statvfs_provider_for_test(Some(Arc::new(move |_| {
                Some(FsSpaceStats {
                    total_bytes: sim_total,
                    avail_bytes: avail_ref.load(Ordering::Relaxed),
                })
            })));
        }

        // With 4 MiB avail (>= 1 MiB floor), CAS admission succeeds.
        let p1 = Arc::new(vec![0xAAu8; 8192]);
        let d1 = sha256_hex(&p1);
        cache.put_ram_and_disk(d1.clone(), Arc::clone(&p1)).await;
        assert!(cache.is_cached_on_disk(&d1));
        assert_eq!(metrics.cas_skipped_low_free_total.load(Ordering::Relaxed), 0);

        // Drop simulated free space well below min_free_bytes (512 KiB < 1 MiB):
        // existing CAS entry is evicted in an attempt to reclaim space, and because free space
        // remains below floor, the new CAS write is gracefully skipped (no IO error, RAM still populated!).
        sim_avail.store(512 * 1024, Ordering::Relaxed);
        let p2 = Arc::new(vec![0xBBu8; 8192]);
        let d2 = sha256_hex(&p2);
        cache.put_ram_and_disk(d2.clone(), Arc::clone(&p2)).await;
        assert!(
            cache.is_cached_in_ram(&d2),
            "foreground RAM cache must still succeed when CAS is skipped"
        );
        assert!(
            !cache.is_cached_on_disk(&d2),
            "CAS admission must be skipped when below disk_cache_min_free_bytes"
        );
        assert_eq!(cache.disk_entry_count(), 0);
        assert!(metrics.cas_skipped_low_free_total.load(Ordering::Relaxed) >= 1);

        // Verify RSS soft-pressure halving and hard-pressure drop.
        cache.halve_ram_cache();
        assert_eq!(cache.current_ram_max_bytes(), 2 * 1024 * 1024);
        cache.restore_ram_cache_limit();
        assert_eq!(cache.current_ram_max_bytes(), 4 * 1024 * 1024);
        cache.drop_ram_cache_only();
        assert_eq!(cache.ram_entry_count(), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
