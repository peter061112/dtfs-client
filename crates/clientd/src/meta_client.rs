//! Pooled HTTP keep-alive client for `dtfs-server` `/api/v1/direct/*` metadata endpoints
//! plus short-lived TTL read-plan cache invalidated immediately on write/truncate/discard/barrier.

use crate::metrics::Metrics;
use dtfs_proto_types::{
    constants::CHUNK,
    direct::{
        DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectCommitBatchReply,
        DirectCommitBatchRequest, DirectObjectLoc, DirectPageOverlay, DirectReadExtent,
        DirectReadPlan, DirectReadPlanBatchReply, DirectReadPlanBatchRequest, DirectReadPlanItem,
        DirectStorageLayout, DirectUploadLeaseReply, DirectUploadLeaseRequest,
        DIRECT_CHECK_DIGESTS_PATH, DIRECT_COMMIT_BATCH_PATH, DIRECT_LAYOUT_PATH,
        DIRECT_MAX_CHECK_DIGESTS, DIRECT_MAX_READ_PLAN_ITEMS, DIRECT_READ_PLAN_BATCH_PATH,
        DIRECT_UPLOAD_LEASE_PATH,
    },
    Error, Result,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, Notify};

const MAX_CACHED_INODE_PLANS: usize = 65_536;
/// Hard ceiling on total cached per-chunk extent entries across ALL inodes in `ReadPlanCache`
/// so large multi-GiB files cannot accumulate hundreds of MiB of extent metadata under the
/// 65,536-inode cap.
const MAX_CACHED_PLAN_CHUNKS: usize = 131_072;
const INO_EPOCH_SLOTS: usize = 4096;
/// Up to 6 retries (7 attempts): 50ms, 100ms, 250ms, 500ms, 1000ms, 2000ms + jitter (~5s budget).
const META_MAX_RETRIES: usize = 6;
const META_RETRY_BASE_MS: [u64; META_MAX_RETRIES] = [50, 100, 250, 500, 1_000, 2_000];
/// Strictly below `dtfs-server`'s 15s HTTP/1.1 idle-connection close so `reqwest`
/// retires idle sockets proactively before the peer sends FIN/RST.
pub(crate) const META_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const META_TCP_KEEPALIVE: Duration = Duration::from_secs(30);
const META_POOL_MAX_IDLE_PER_HOST: usize = 64;
const READ_PLAN_BATCHER_MAX_ITEMS: usize = 64;
const MAX_READ_PLAN_BATCHER_FLIGHTS: usize = 2;
static META_RETRY_JITTER_SEQ: AtomicU64 = AtomicU64::new(1);

struct ReadPlanWaiter {
    item: DirectReadPlanItem,
    tx: oneshot::Sender<Result<DirectReadPlan>>,
}

struct ReadPlanBatcherState {
    active_flights: usize,
    waiters: VecDeque<ReadPlanWaiter>,
}

struct ReadPlanBatcher {
    state: Mutex<ReadPlanBatcherState>,
    slot_notify: Notify,
}

impl ReadPlanBatcher {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReadPlanBatcherState {
                active_flights: 0,
                waiters: VecDeque::new(),
            }),
            slot_notify: Notify::new(),
        }
    }
}

struct ReadPlanFlightGuard<'a> {
    batcher: &'a ReadPlanBatcher,
}

impl Drop for ReadPlanFlightGuard<'_> {
    fn drop(&mut self) {
        let has_waiters = {
            let mut st = self
                .batcher
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.active_flights = st.active_flights.saturating_sub(1);
            !st.waiters.is_empty()
        };
        if has_waiters {
            self.batcher.slot_notify.notify_waiters();
        }
    }
}

#[derive(Debug, Clone)]
struct CachedChunkPlan {
    extent_size: usize,
    base: Option<DirectObjectLoc>,
    overlay: Option<DirectObjectLoc>,
    overlay_pages: Vec<DirectPageOverlay>,
}

#[derive(Debug, Clone)]
struct CachedInodePlan {
    fetched_at: Instant,
    seq: u64,
    file_size: u64,
    generation: u64,
    chunks: HashMap<u64, CachedChunkPlan>,
}

struct ReadPlanCache {
    ttl: Duration,
    entries: HashMap<u64, CachedInodePlan>,
    order: BTreeMap<u64, u64>, // seq -> ino
    total_chunks: usize,
    next_seq: u64,
    clear_epoch: u64,
    ino_epochs: [u64; INO_EPOCH_SLOTS],
}

impl ReadPlanCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            total_chunks: 0,
            next_seq: 1,
            clear_epoch: 0,
            ino_epochs: [0; INO_EPOCH_SLOTS],
        }
    }

    #[inline]
    fn epoch_slot(ino: u64) -> usize {
        (ino as usize) & (INO_EPOCH_SLOTS - 1)
    }

    fn remove_entry(&mut self, ino: u64) {
        if let Some(old) = self.entries.remove(&ino) {
            self.order.remove(&old.seq);
            self.total_chunks = self.total_chunks.saturating_sub(old.chunks.len());
        }
    }

    #[inline]
    fn shrink_if_sparse(&mut self) {
        if self.entries.capacity() > 4096
            && self.entries.len().saturating_mul(4) < self.entries.capacity()
        {
            let target = self.entries.len().max(1024);
            self.entries.shrink_to(target);
        }
    }

    fn invalidate(&mut self, ino: u64) -> usize {
        if ino == 0 {
            self.clear_epoch = self.clear_epoch.wrapping_add(1);
            self.entries.clear();
            self.entries.shrink_to(0);
            self.order.clear();
            self.total_chunks = 0;
            return 0;
        }
        let slot = Self::epoch_slot(ino);
        self.ino_epochs[slot] = self.ino_epochs[slot].wrapping_add(1);
        self.remove_entry(ino);
        self.entries.len()
    }

    fn prune_expired(&mut self, now: Instant) -> usize {
        if self.entries.is_empty() {
            self.shrink_if_sparse();
            return 0;
        }
        if self.ttl.is_zero() {
            self.entries.clear();
            self.entries.shrink_to(0);
            self.order.clear();
            self.total_chunks = 0;
            return 0;
        }
        let expired: Vec<u64> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.fetched_at) > self.ttl)
            .map(|(&ino, _)| ino)
            .collect();
        for ino in expired {
            self.remove_entry(ino);
        }
        self.shrink_if_sparse();
        self.entries.len()
    }

    fn lookup(
        &mut self,
        item: &DirectReadPlanItem,
        now: Instant,
        min_generation: Option<u64>,
    ) -> Option<DirectReadPlan> {
        if self.ttl.is_zero() {
            return None;
        }
        let (expired, stale_gen) = self.entries.get(&item.ino).map(|e| {
            let exp = now.duration_since(e.fetched_at) > self.ttl;
            let stale = min_generation
                .is_some_and(|min_gen| min_gen == u64::MAX || e.generation < min_gen);
            (exp, stale)
        })?;
        if expired || stale_gen {
            self.invalidate(item.ino);
            return None;
        }
        let entry = self.entries.get_mut(&item.ino)?;
        if item.size == 0 || item.offset >= entry.file_size {
            let plan = DirectReadPlan {
                ino: item.ino,
                errno: 0,
                file_size: entry.file_size,
                generation: entry.generation,
                read_size: 0,
                extents: Vec::new(),
            };
            self.touch(item.ino);
            return Some(plan);
        }
        let end = item
            .offset
            .saturating_add(item.size as u64)
            .min(entry.file_size);
        let read_size = (end - item.offset) as usize;
        let start_chunk = item.offset / (CHUNK as u64);
        let end_chunk = (end - 1) / (CHUNK as u64);
        for c in start_chunk..=end_chunk {
            if !entry.chunks.contains_key(&c) {
                return None;
            }
        }
        let mut extents = Vec::with_capacity((end_chunk - start_chunk + 1) as usize);
        let mut cursor = item.offset;
        while cursor < end {
            let cidx = cursor / (CHUNK as u64);
            let inside = (cursor % (CHUNK as u64)) as usize;
            let chunk_limit = ((cidx + 1) * (CHUNK as u64)).min(end);
            let len = (chunk_limit - cursor) as usize;
            let cached = &entry.chunks[&cidx];
            extents.push(DirectReadExtent {
                chunk_index: cidx,
                inside_offset: inside,
                len,
                extent_size: cached.extent_size,
                base: cached.base.clone(),
                overlay: cached.overlay.clone(),
                overlay_pages: cached.overlay_pages.clone(),
            });
            cursor = chunk_limit;
        }
        let plan = DirectReadPlan {
            ino: item.ino,
            errno: 0,
            file_size: entry.file_size,
            generation: entry.generation,
            read_size,
            extents,
        };
        self.touch(item.ino);
        Some(plan)
    }

    fn touch(&mut self, ino: u64) {
        if let Some(entry) = self.entries.get_mut(&ino) {
            let old_seq = entry.seq;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            entry.seq = seq;
            self.order.remove(&old_seq);
            self.order.insert(seq, ino);
        }
    }

    fn merge_plan(&mut self, req: &DirectReadPlanItem, plan: &DirectReadPlan, now: Instant) {
        if self.ttl.is_zero() || plan.errno != 0 {
            return;
        }
        // P1-08: reject stale lower-generation read plans so out-of-order RPCs can NEVER
        // downgrade an already-cached newer generation!
        if let Some(existing) = self.entries.get(&plan.ino) {
            if plan.generation < existing.generation {
                return;
            }
        }
        let range_chunks = if req.size > 0 && req.offset < plan.file_size {
            let end = req
                .offset
                .saturating_add(req.size as u64)
                .min(plan.file_size);
            let start_chunk = req.offset / (CHUNK as u64);
            let end_chunk = (end - 1) / (CHUNK as u64);
            (end_chunk - start_chunk + 1) as usize
        } else {
            0
        };
        let incoming_chunks = plan.extents.len().max(range_chunks);
        if incoming_chunks > MAX_CACHED_PLAN_CHUNKS {
            // R1-P2-3: If an oversized read plan observes a newer generation (or changed size)
            // than the currently cached entry, invalidate the stale lower-generation entry
            // before returning early!
            if self
                .entries
                .get(&plan.ino)
                .is_some_and(|e| plan.generation > e.generation || plan.file_size != e.file_size)
            {
                self.invalidate(plan.ino);
            }
            return;
        }
        self.ensure_capacity(plan.ino, incoming_chunks, now);
        let gen_advanced = self
            .entries
            .get(&plan.ino)
            .is_some_and(|e| plan.generation > e.generation);
        if gen_advanced {
            let slot = Self::epoch_slot(plan.ino);
            self.ino_epochs[slot] = self.ino_epochs[slot].wrapping_add(1);
        }
        let entry = self.entries.entry(plan.ino).or_insert_with(|| {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.order.insert(seq, plan.ino);
            CachedInodePlan {
                fetched_at: now,
                seq,
                file_size: plan.file_size,
                generation: plan.generation,
                chunks: HashMap::new(),
            }
        });
        let before_chunks = entry.chunks.len();
        if entry.generation != plan.generation
            || entry.file_size != plan.file_size
            || entry.chunks.len().saturating_add(incoming_chunks) > MAX_CACHED_PLAN_CHUNKS
        {
            entry.chunks.clear();
            entry.generation = plan.generation;
            entry.file_size = plan.file_size;
        }
        entry.fetched_at = now;
        // Record every returned extent.
        for ext in &plan.extents {
            entry.chunks.insert(
                ext.chunk_index,
                CachedChunkPlan {
                    extent_size: ext.extent_size,
                    base: ext.base.clone(),
                    overlay: ext.overlay.clone(),
                    overlay_pages: ext.overlay_pages.clone(),
                },
            );
        }
        // Any chunk inside the queried range within `file_size` that had no extent is an explicit hole.
        if req.size > 0 && req.offset < plan.file_size {
            let end = req
                .offset
                .saturating_add(req.size as u64)
                .min(plan.file_size);
            let start_chunk = req.offset / (CHUNK as u64);
            let end_chunk = (end - 1) / (CHUNK as u64);
            for c in start_chunk..=end_chunk {
                entry.chunks.entry(c).or_insert_with(|| {
                    let chunk_start = c * (CHUNK as u64);
                    let ext_sz = plan
                        .file_size
                        .saturating_sub(chunk_start)
                        .min(CHUNK as u64) as usize;
                    CachedChunkPlan {
                        extent_size: ext_sz,
                        base: None,
                        overlay: None,
                        overlay_pages: Vec::new(),
                    }
                });
            }
        }
        let after_chunks = entry.chunks.len();
        self.total_chunks = self
            .total_chunks
            .saturating_sub(before_chunks)
            .saturating_add(after_chunks);
        self.touch(plan.ino);
    }

    fn record_committed(
        &mut self,
        ino: u64,
        file_size: u64,
        final_generation: u64,
        batch_gen_delta: u64,
        chunks: Vec<(u64, usize, DirectObjectLoc)>,
        now: Instant,
    ) {
        // P1-08: unconditionally invalidate `ino` before returning early on oversized/empty/disabled
        // commits (or out-of-order lower generation) so stale pre-commit plans never persist!
        if self.ttl.is_zero() || chunks.is_empty() || chunks.len() > MAX_CACHED_PLAN_CHUNKS {
            self.invalidate(ino);
            return;
        }
        if self
            .entries
            .get(&ino)
            .is_some_and(|existing| final_generation < existing.generation)
        {
            self.invalidate(ino);
            return;
        }
        let slot = Self::epoch_slot(ino);
        self.ino_epochs[slot] = self.ino_epochs[slot].wrapping_add(1);
        let incoming_chunks = chunks.len();
        self.ensure_capacity(ino, incoming_chunks, now);
        let entry = self.entries.entry(ino).or_insert_with(|| {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.order.insert(seq, ino);
            CachedInodePlan {
                fetched_at: now,
                seq,
                file_size,
                generation: final_generation,
                chunks: HashMap::new(),
            }
        });
        let before_chunks = entry.chunks.len();
        let contiguous_gen =
            entry.generation.saturating_add(batch_gen_delta) == final_generation
                || entry.generation == final_generation;
        if !contiguous_gen
            || entry.chunks.len().saturating_add(incoming_chunks) > MAX_CACHED_PLAN_CHUNKS
        {
            entry.chunks.clear();
        }
        entry.fetched_at = now;
        entry.file_size = file_size;
        entry.generation = final_generation;
        for (cidx, extent_size, loc) in chunks {
            entry.chunks.insert(
                cidx,
                CachedChunkPlan {
                    extent_size,
                    base: Some(loc),
                    overlay: None,
                    overlay_pages: Vec::new(),
                },
            );
        }
        let after_chunks = entry.chunks.len();
        self.total_chunks = self
            .total_chunks
            .saturating_sub(before_chunks)
            .saturating_add(after_chunks);
        self.touch(ino);
    }

    fn ensure_capacity(&mut self, incoming_ino: u64, incoming_chunks: usize, now: Instant) {
        // Opportunistically expire a bounded slice of oldest TTL-expired entries first.
        let mut swept = 0usize;
        while swept < 64 {
            let Some((&oldest_seq, &oldest_ino)) = self.order.first_key_value() else {
                break;
            };
            let is_expired = self
                .entries
                .get(&oldest_ino)
                .is_none_or(|e| now.saturating_duration_since(e.fetched_at) > self.ttl);
            if !is_expired {
                break;
            }
            self.order.remove(&oldest_seq);
            if let Some(old) = self.entries.remove(&oldest_ino) {
                self.total_chunks = self.total_chunks.saturating_sub(old.chunks.len());
            }
            swept += 1;
        }
        let is_new_ino = !self.entries.contains_key(&incoming_ino);
        let mut evicted_any = swept > 0;
        while (is_new_ino && self.entries.len() >= MAX_CACHED_INODE_PLANS)
            || (!self.entries.is_empty()
                && self.total_chunks.saturating_add(incoming_chunks) > MAX_CACHED_PLAN_CHUNKS)
        {
            let Some((_, victim)) = self.order.pop_first() else {
                break;
            };
            if victim == incoming_ino {
                if let Some(old) = self.entries.remove(&victim) {
                    self.total_chunks = self.total_chunks.saturating_sub(old.chunks.len());
                }
                break;
            }
            if let Some(old) = self.entries.remove(&victim) {
                self.total_chunks = self.total_chunks.saturating_sub(old.chunks.len());
                evicted_any = true;
            }
        }
        if evicted_any {
            self.shrink_if_sparse();
        }
    }
}

/// In-process Direct-BOS metadata authority trait for `MetaTransport::LocalFfi`.
///
/// Implemented by embedded `dtfs-fuse` bridges over `dtfs_client::LocalServerFfi`
/// or standalone C-ABI wrappers so `dtfs-clientd` talks to `libdtfs_local_server.so`
/// with zero TCP/HTTP framing while reusing `ReadPlanCache`, `BosPool`, and NVMe CAS.
pub trait LocalDirectAuthority: Send + Sync {
    fn get_layout(&self) -> Result<DirectStorageLayout>;
    fn check_digests(&self, req: &DirectCheckDigestsRequest) -> Result<DirectCheckDigestsReply>;
    fn read_plan_batch(&self, req: &DirectReadPlanBatchRequest) -> Result<DirectReadPlanBatchReply>;
    fn commit_batch(&self, req: &DirectCommitBatchRequest) -> Result<DirectCommitBatchReply>;
    fn upload_lease(&self, req: &DirectUploadLeaseRequest) -> Result<DirectUploadLeaseReply>;
}

/// Zero-copy in-process local-server handle carried inside [`MetaTransport::LocalFfi`].
pub struct LocalServerFfi {
    authority: Arc<dyn LocalDirectAuthority>,
}

impl LocalServerFfi {
    pub fn new(authority: Arc<dyn LocalDirectAuthority>) -> Self {
        Self { authority }
    }

    pub fn get_layout(&self) -> Result<DirectStorageLayout> {
        self.authority.get_layout()
    }

    pub fn check_digests(&self, req: &DirectCheckDigestsRequest) -> Result<DirectCheckDigestsReply> {
        self.authority.check_digests(req)
    }

    pub fn read_plan_batch(
        &self,
        req: &DirectReadPlanBatchRequest,
    ) -> Result<DirectReadPlanBatchReply> {
        self.authority.read_plan_batch(req)
    }

    pub fn commit_batch(&self, req: &DirectCommitBatchRequest) -> Result<DirectCommitBatchReply> {
        self.authority.commit_batch(req)
    }

    pub fn upload_lease(&self, req: &DirectUploadLeaseRequest) -> Result<DirectUploadLeaseReply> {
        self.authority.upload_lease(req)
    }
}

/// Active metadata transport for [`MetaClient`]: pooled HTTP keep-alive or
/// zero-copy in-process `libdtfs_local_server.so` FFI.
pub enum MetaTransport {
    Http {
        http: reqwest::Client,
        base_url: RwLock<String>,
        auth_header: String,
    },
    LocalFfi(Arc<LocalServerFfi>),
}

pub struct MetaClient {
    transport: MetaTransport,
    mount_id: AtomicU64,
    coherence_epoch: AtomicU64,
    read_plan_cache: Mutex<ReadPlanCache>,
    read_plan_batcher: ReadPlanBatcher,
    cached_inodes_count: AtomicUsize,
    metrics: Arc<Metrics>,
}

impl MetaClient {
    pub fn new(
        server_http: String,
        token: String,
        read_plan_ttl_ms: u64,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Some(META_TCP_KEEPALIVE))
            .pool_max_idle_per_host(META_POOL_MAX_IDLE_PER_HOST)
            .pool_idle_timeout(Some(META_POOL_IDLE_TIMEOUT))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("meta reqwest client init: {e}")))?;

        Ok(Self {
            transport: MetaTransport::Http {
                http,
                base_url: RwLock::new(server_http.trim_end_matches('/').to_owned()),
                auth_header: if token.trim().is_empty() {
                    String::new()
                } else {
                    format!("Bearer {token}")
                },
            },
            mount_id: AtomicU64::new(0),
            coherence_epoch: AtomicU64::new(0),
            read_plan_cache: Mutex::new(ReadPlanCache::new(Duration::from_millis(
                read_plan_ttl_ms,
            ))),
            read_plan_batcher: ReadPlanBatcher::new(),
            cached_inodes_count: AtomicUsize::new(0),
            metrics,
        })
    }

    /// Construct a zero-socket in-process `MetaClient` backed by `MetaTransport::LocalFfi`.
    pub fn new_local_ffi(
        ffi: Arc<LocalServerFfi>,
        read_plan_ttl_ms: u64,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            transport: MetaTransport::LocalFfi(ffi),
            mount_id: AtomicU64::new(0),
            coherence_epoch: AtomicU64::new(0),
            read_plan_cache: Mutex::new(ReadPlanCache::new(Duration::from_millis(
                read_plan_ttl_ms,
            ))),
            read_plan_batcher: ReadPlanBatcher::new(),
            cached_inodes_count: AtomicUsize::new(0),
            metrics,
        }
    }

    /// Returns `true` when operating in zero-copy in-process `LocalFfi` mode.
    pub fn is_local_ffi(&self) -> bool {
        matches!(self.transport, MetaTransport::LocalFfi(_))
    }

    /// Returns the active [`MetaTransport`].
    pub fn transport(&self) -> &MetaTransport {
        &self.transport
    }

    /// Dynamically switch the target direct HTTP base URL (e.g. when FUSE v2 discovers
    /// the dedicated async `coherence_listen` endpoint). No-op in `LocalFfi` mode.
    pub fn set_direct_base_url(&self, base_url: String) {
        if let MetaTransport::Http {
            base_url: slot, ..
        } = &self.transport
        {
            let normalized = base_url.trim_end_matches('/').to_owned();
            *slot.write().unwrap_or_else(|e| e.into_inner()) = normalized;
        }
    }

    /// Current normalized direct HTTP base URL (empty in `LocalFfi` mode).
    pub fn direct_base_url(&self) -> String {
        match &self.transport {
            MetaTransport::Http { base_url, .. } => {
                base_url.read().unwrap_or_else(|e| e.into_inner()).clone()
            }
            MetaTransport::LocalFfi(_) => "local-ffi://in-process".to_owned(),
        }
    }

    /// Attach `X-DTFS-Mount: <mount_id>` to direct HTTP requests (`read-plan-batch`,
    /// `commit-batch`, etc.) so `dtfs-server`'s `CoherenceHub` skips self-recall
    /// and self-origin event echoes.
    pub fn set_mount_id(&self, mount_id: u64) {
        self.mount_id.store(mount_id, Ordering::Release);
    }

    pub fn mount_id(&self) -> u64 {
        self.mount_id.load(Ordering::Acquire)
    }

    /// Attach `X-DTFS-Coherence-Epoch: <epoch>` to `commit-batch` requests so
    /// non-exclusive mounts still get recall-timeout split-brain fencing without
    /// colliding with exclusive `claims.active_epoch`.
    pub fn set_coherence_epoch(&self, epoch: u64) {
        self.coherence_epoch.store(epoch, Ordering::Release);
    }

    pub fn coherence_epoch(&self) -> u64 {
        self.coherence_epoch.load(Ordering::Acquire)
    }

    pub async fn get_layout(&self) -> Result<DirectStorageLayout> {
        if let MetaTransport::LocalFfi(ffi) = &self.transport {
            return ffi.get_layout();
        }
        let (http, auth_header) = match &self.transport {
            MetaTransport::Http {
                http, auth_header, ..
            } => (http, auth_header),
            MetaTransport::LocalFfi(_) => unreachable!(),
        };
        let url = format!("{}{}", self.direct_base_url(), DIRECT_LAYOUT_PATH);
        let max_attempts = META_MAX_RETRIES + 1;
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let mut req_builder = http.get(&url);
            if !auth_header.is_empty() {
                req_builder = req_builder.header("authorization", auth_header);
            }
            let res = req_builder.send().await;
            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if is_retryable_http_status(status.as_u16(), true) && attempt < max_attempts {
                        drain_small_meta_body(resp).await;
                        tokio::time::sleep(meta_retry_delay(attempt)).await;
                        continue;
                    }
                    match resp.bytes().await {
                        Ok(bytes) => match decode_json_response(status, &bytes) {
                            Ok(val) => return Ok(val),
                            Err(e)
                                if attempt < max_attempts
                                    && matches!(e.code, libc::EAGAIN | libc::EBUSY) =>
                            {
                                tokio::time::sleep(meta_retry_delay(attempt)).await;
                                continue;
                            }
                            Err(e) => return Err(e),
                        },
                        Err(e) if attempt < max_attempts => {
                            let _ = e;
                            tokio::time::sleep(meta_retry_delay(attempt)).await;
                        }
                        Err(e) => {
                            return Err(Error::new(
                                libc::EHOSTUNREACH,
                                format!("direct layout body read: {e}"),
                            ))
                        }
                    }
                }
                Err(e) if attempt < max_attempts && is_retryable_idempotent_meta_err(&e) => {
                    tokio::time::sleep(meta_retry_delay(attempt)).await;
                    let _ = e;
                }
                Err(e) => {
                    return Err(Error::new(
                        libc::EHOSTUNREACH,
                        format!("direct layout request failed: {e}"),
                    ))
                }
            }
        }
    }

    pub async fn check_digests(&self, digests: Vec<String>) -> Result<Vec<String>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let mut durable = Vec::new();
        for chunk in digests.chunks(DIRECT_MAX_CHECK_DIGESTS) {
            let req = DirectCheckDigestsRequest {
                digests: chunk.to_vec(),
            };
            let reply: DirectCheckDigestsReply = match &self.transport {
                MetaTransport::LocalFfi(ffi) => ffi.check_digests(&req)?,
                MetaTransport::Http { .. } => {
                    self.post_json_retryable(DIRECT_CHECK_DIGESTS_PATH, &req, true)
                        .await?
                }
            };
            durable.extend(reply.durable);
        }
        Ok(durable)
    }

    pub async fn acquire_upload_lease(
        &self,
        mount_id: u64,
        keys: Vec<String>,
        ttl_secs: u64,
    ) -> Result<DirectUploadLeaseReply> {
        let req = DirectUploadLeaseRequest {
            lease_id: None,
            mount_id,
            keys,
            ttl_secs,
            release: false,
        };
        match &self.transport {
            MetaTransport::LocalFfi(ffi) => ffi.upload_lease(&req),
            MetaTransport::Http { .. } => {
                self.post_json_retryable(DIRECT_UPLOAD_LEASE_PATH, &req, true)
                    .await
            }
        }
    }

    /// Renew an existing `UploadLease` (or re-pin its keys idempotently if the server restarted).
    pub async fn renew_upload_lease(
        &self,
        mount_id: u64,
        lease_id: String,
        keys: Vec<String>,
        ttl_secs: u64,
    ) -> Result<DirectUploadLeaseReply> {
        let req = DirectUploadLeaseRequest {
            lease_id: Some(lease_id),
            mount_id,
            keys,
            ttl_secs,
            release: false,
        };
        match &self.transport {
            MetaTransport::LocalFfi(ffi) => ffi.upload_lease(&req),
            MetaTransport::Http { .. } => {
                self.post_json_retryable(DIRECT_UPLOAD_LEASE_PATH, &req, true)
                    .await
            }
        }
    }

    pub async fn release_upload_lease(&self, mount_id: u64, lease_id: String) -> Result<()> {
        let req = DirectUploadLeaseRequest {
            lease_id: Some(lease_id),
            mount_id,
            keys: Vec::new(),
            ttl_secs: 30,
            release: true,
        };
        let _: DirectUploadLeaseReply = match &self.transport {
            MetaTransport::LocalFfi(ffi) => ffi.upload_lease(&req)?,
            MetaTransport::Http { .. } => {
                self.post_json_retryable(DIRECT_UPLOAD_LEASE_PATH, &req, true)
                    .await?
            }
        };
        Ok(())
    }

    pub async fn commit_batch(
        &self,
        req: &DirectCommitBatchRequest,
    ) -> Result<DirectCommitBatchReply> {
        let reply: DirectCommitBatchReply = match &self.transport {
            MetaTransport::LocalFfi(ffi) => ffi.commit_batch(req)?,
            MetaTransport::Http { .. } => {
                self.post_json_retryable(DIRECT_COMMIT_BATCH_PATH, req, false)
                    .await?
            }
        };
        self.metrics
            .commit_batches_total
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .commit_writes_total
            .fetch_add(reply.committed as u64, Ordering::Relaxed);
        Ok(reply)
    }

    /// Resolve a batch of read plans, using the TTL read-plan cache unless `bypass_cache` is true.
    pub async fn get_read_plan_batch(
        &self,
        items: Vec<DirectReadPlanItem>,
        bypass_cache: bool,
    ) -> Result<Vec<DirectReadPlan>> {
        self.get_read_plan_batch_min_gen(items, bypass_cache, None)
            .await
    }

    /// Resolve a batch of read plans with optional per-inode minimum generation verification.
    ///
    /// When `min_generation == Some(min_gen)` and `bypass_cache == false`, any cached inode
    /// entry with `entry.generation < min_gen` (or unconditionally when `min_gen == u64::MAX`)
    /// is treated as a `ReadPlanCache` miss and refreshed from `dtfs-server`, while preserving
    /// all content-addressed Tier-1 RAM and Tier-3 NVMe CAS chunk hits.
    pub async fn get_read_plan_batch_min_gen(
        &self,
        items: Vec<DirectReadPlanItem>,
        bypass_cache: bool,
        min_generation: Option<u64>,
    ) -> Result<Vec<DirectReadPlan>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let now = Instant::now();
        let mut results: Vec<Option<DirectReadPlan>> = vec![None; items.len()];
        let mut misses: Vec<(usize, DirectReadPlanItem, u64, u64)> = Vec::new();

        if !bypass_cache {
            let mut cache = self
                .read_plan_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut raw_misses: Vec<(usize, DirectReadPlanItem)> = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                if let Some(plan) = cache.lookup(item, now, min_generation) {
                    self.metrics
                        .read_plan_cache_hits_total
                        .fetch_add(1, Ordering::Relaxed);
                    results[idx] = Some(plan);
                } else {
                    raw_misses.push((idx, item.clone()));
                }
            }
            // Snapshot `(clear_epoch, ino_epochs[ino & 4095])` under the lock AFTER lookups
            // complete so any concurrent `invalidate` or `record_committed` during the RPC
            // prevents stale pre-commit plans from poisoning `ReadPlanCache`.
            let snap_clear = cache.clear_epoch;
            for (idx, item) in raw_misses {
                let snap_ino = cache.ino_epochs[ReadPlanCache::epoch_slot(item.ino)];
                misses.push((idx, item, snap_clear, snap_ino));
            }
            self.cached_inodes_count
                .store(cache.entries.len(), Ordering::Release);
        } else {
            for (idx, item) in items.iter().enumerate() {
                misses.push((idx, item.clone(), 0, 0));
            }
        }

        if !misses.is_empty() {
            let chunk_ranges: Vec<(usize, usize)> = (0..misses.len())
                .step_by(DIRECT_MAX_READ_PLAN_ITEMS)
                .map(|start| (start, (start + DIRECT_MAX_READ_PLAN_ITEMS).min(misses.len())))
                .collect();

            let chunk_replies: Vec<(usize, usize, DirectReadPlanBatchReply)> =
                if let MetaTransport::LocalFfi(ffi) = &self.transport {
                    let mut out = Vec::with_capacity(chunk_ranges.len());
                    for (start, end) in chunk_ranges {
                        let req = DirectReadPlanBatchRequest {
                            reads: misses[start..end]
                                .iter()
                                .map(|(_, it, _, _)| it.clone())
                                .collect(),
                        };
                        self.metrics
                            .read_plan_rpc_total
                            .fetch_add(1, Ordering::Relaxed);
                        let reply = ffi.read_plan_batch(&req)?;
                        out.push((start, end, reply));
                    }
                    out
                } else if chunk_ranges.len() == 1 && misses.len() < READ_PLAN_BATCHER_MAX_ITEMS {
                    let (start, end) = chunk_ranges[0];
                    let items_req: Vec<DirectReadPlanItem> = misses[start..end]
                        .iter()
                        .map(|(_, it, _, _)| it.clone())
                        .collect();
                    let plans = self.fetch_read_plans_coalesced(items_req).await?;
                    vec![(start, end, DirectReadPlanBatchReply { plans })]
                } else if chunk_ranges.len() == 1 {
                    let (start, end) = chunk_ranges[0];
                    let req = DirectReadPlanBatchRequest {
                        reads: misses[start..end]
                            .iter()
                            .map(|(_, it, _, _)| it.clone())
                            .collect(),
                    };
                    self.metrics
                        .read_plan_rpc_total
                        .fetch_add(1, Ordering::Relaxed);
                    let reply: DirectReadPlanBatchReply = self
                        .post_json_retryable(DIRECT_READ_PLAN_BATCH_PATH, &req, true)
                        .await?;
                    vec![(start, end, reply)]
                } else {
                    const MAX_CONCURRENT_PLAN_RPCS: usize = 4;
                    let (http_client, auth_header_str) = match &self.transport {
                        MetaTransport::Http {
                            http, auth_header, ..
                        } => (http, auth_header),
                        MetaTransport::LocalFfi(_) => unreachable!(),
                    };
                    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PLAN_RPCS));
                    let mut set = tokio::task::JoinSet::new();
                    let url = format!("{}{}", self.direct_base_url(), DIRECT_READ_PLAN_BATCH_PATH);
                    let mid = self.mount_id.load(Ordering::Acquire);
                    for (start, end) in chunk_ranges {
                        let req = DirectReadPlanBatchRequest {
                            reads: misses[start..end]
                                .iter()
                                .map(|(_, it, _, _)| it.clone())
                                .collect(),
                        };
                        self.metrics
                            .read_plan_rpc_total
                            .fetch_add(1, Ordering::Relaxed);
                        let permit = sem
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| Error::new(libc::EIO, "read-plan semaphore closed"))?;
                        let http = http_client.clone();
                        let url_c = url.clone();
                        let auth_c = auth_header_str.clone();
                        set.spawn(async move {
                            let _permit = permit;
                            let reply: DirectReadPlanBatchReply = post_json_http(
                                &http,
                                &url_c,
                                &auth_c,
                                mid,
                                0,
                                DIRECT_READ_PLAN_BATCH_PATH,
                                &req,
                                true,
                            )
                            .await?;
                            Ok::<(usize, usize, DirectReadPlanBatchReply), Error>((
                                start, end, reply,
                            ))
                        });
                    }
                    let mut collected = Vec::new();
                    while let Some(joined) = set.join_next().await {
                        let item = joined
                            .map_err(|e| Error::new(libc::EIO, format!("read-plan join: {e}")))??;
                        collected.push(item);
                    }
                    collected.sort_by_key(|(start, _, _)| *start);
                    collected
                };

            for (start, end, reply) in chunk_replies {
                let batch = &misses[start..end];
                if reply.plans.len() != batch.len() {
                    return Err(Error::new(
                        libc::EIO,
                        "read-plan-batch reply count mismatch",
                    ));
                }
                if !bypass_cache {
                    let fetched_at = Instant::now();
                    let mut cache = self
                        .read_plan_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for ((orig_idx, req_item, snap_clear, snap_ino), plan) in
                        batch.iter().zip(reply.plans.into_iter())
                    {
                        let slot = ReadPlanCache::epoch_slot(req_item.ino);
                        let epochs_unchanged = cache.clear_epoch == *snap_clear
                            && cache.ino_epochs[slot] == *snap_ino;
                        if epochs_unchanged {
                            if plan.errno == 0 {
                                cache.merge_plan(req_item, &plan, fetched_at);
                            } else if plan.errno == libc::ENOENT {
                                cache.remove_entry(req_item.ino);
                            }
                        }
                        results[*orig_idx] = Some(plan);
                    }
                    self.cached_inodes_count
                        .store(cache.entries.len(), Ordering::Release);
                } else {
                    for ((orig_idx, _, _, _), plan) in batch.iter().zip(reply.plans.into_iter()) {
                        results[*orig_idx] = Some(plan);
                    }
                }
            }
        }

        Ok(results
            .into_iter()
            .map(|p| p.expect("all read plan slots populated"))
            .collect())
    }

    /// Zero-timer double-buffered leader-follower batcher coalescing concurrent small
    /// `read-plan-batch` misses (up to 64 items per HTTP request).
    async fn fetch_read_plans_coalesced(
        &self,
        items: Vec<DirectReadPlanItem>,
    ) -> Result<Vec<DirectReadPlan>> {
        let count = items.len();
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut results: Vec<Option<Result<DirectReadPlan>>> = vec![None; count];
        let mut pending: Vec<(usize, DirectReadPlanItem)> =
            items.into_iter().enumerate().collect();

        while !pending.is_empty() {
            let mut rxs: Vec<(usize, DirectReadPlanItem, oneshot::Receiver<Result<DirectReadPlan>>)> =
                Vec::with_capacity(pending.len());
            let mut become_leader_prev: Option<usize> = None;
            {
                let mut st = self
                    .read_plan_batcher
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for (idx, item) in pending.drain(..) {
                    let (tx, rx) = oneshot::channel();
                    st.waiters.push_back(ReadPlanWaiter {
                        item: item.clone(),
                        tx,
                    });
                    rxs.push((idx, item, rx));
                }
                if st.active_flights < MAX_READ_PLAN_BATCHER_FLIGHTS {
                    become_leader_prev = Some(st.active_flights);
                    st.active_flights += 1;
                }
            }

            if let Some(prev_flights) = become_leader_prev {
                let guard = ReadPlanFlightGuard {
                    batcher: &self.read_plan_batcher,
                };
                // Zero-timer double-buffering: Flight 1 fires immediately with zero yield;
                // Flight 2 yields once so concurrent callers arriving in the same tick
                // enqueue into `waiters` and coalesce into a single <=64-item HTTP request.
                if prev_flights > 0 {
                    tokio::task::yield_now().await;
                }
                self.drain_one_read_plan_batch_as_leader().await;
                drop(guard);
            }

            // Collect our receivers, promoting ourselves to leader if a flight slot opens
            // while any queued waiters remain (zero stalls, cancellation-safe).
            for (idx, item, mut rx) in rxs {
                let res = loop {
                    match rx.try_recv() {
                        Ok(r) => break Ok(r),
                        Err(oneshot::error::TryRecvError::Closed) => break Err(()),
                        Err(oneshot::error::TryRecvError::Empty) => {}
                    }
                    let notified = self.read_plan_batcher.slot_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();

                    let can_lead = {
                        let mut st = self
                            .read_plan_batcher
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if st.active_flights < MAX_READ_PLAN_BATCHER_FLIGHTS
                            && !st.waiters.is_empty()
                        {
                            st.active_flights += 1;
                            true
                        } else {
                            false
                        }
                    };
                    if can_lead {
                        let guard = ReadPlanFlightGuard {
                            batcher: &self.read_plan_batcher,
                        };
                        self.drain_one_read_plan_batch_as_leader().await;
                        drop(guard);
                        continue;
                    }

                    tokio::select! {
                        r = &mut rx => {
                            match r {
                                Ok(v) => break Ok(v),
                                Err(_) => break Err(()),
                            }
                        }
                        _ = notified => {}
                    }
                };
                match res {
                    Ok(v) => results[idx] = Some(v),
                    Err(()) => {
                        // Leader was cancelled before fulfilling this waiter -> re-submit cleanly.
                        pending.push((idx, item));
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(count);
        for slot in results {
            out.push(slot.expect("all coalesced read-plan slots resolved")?);
        }
        Ok(out)
    }

    async fn drain_one_read_plan_batch_as_leader(&self) {
        let (batch, wake_more) = {
            let mut st = self
                .read_plan_batcher
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let take = st.waiters.len().min(READ_PLAN_BATCHER_MAX_ITEMS);
            let mut batch = Vec::with_capacity(take);
            for _ in 0..take {
                if let Some(w) = st.waiters.pop_front() {
                    batch.push(w);
                }
            }
            let wake_more =
                !st.waiters.is_empty() && st.active_flights < MAX_READ_PLAN_BATCHER_FLIGHTS;
            (batch, wake_more)
        };
        if wake_more {
            self.read_plan_batcher.slot_notify.notify_waiters();
        }
        if batch.is_empty() {
            return;
        }
        let req = DirectReadPlanBatchRequest {
            reads: batch.iter().map(|w| w.item.clone()).collect(),
        };
        self.metrics
            .read_plan_rpc_total
            .fetch_add(1, Ordering::Relaxed);
        match self
            .post_json_retryable::<_, DirectReadPlanBatchReply>(
                DIRECT_READ_PLAN_BATCH_PATH,
                &req,
                true,
            )
            .await
        {
            Ok(reply) if reply.plans.len() == batch.len() => {
                for (w, plan) in batch.into_iter().zip(reply.plans.into_iter()) {
                    let _ = w.tx.send(Ok(plan));
                }
            }
            Ok(_) => {
                let err = Error::new(libc::EIO, "read-plan-batch reply count mismatch");
                for w in batch {
                    let _ = w.tx.send(Err(err.clone()));
                }
            }
            Err(e) => {
                for w in batch {
                    let _ = w.tx.send(Err(e.clone()));
                }
            }
        }
    }

    pub fn invalidate_read_plan(&self, ino: u64) {
        let remaining = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate(ino);
        self.cached_inodes_count.store(remaining, Ordering::Release);
    }

    /// Periodic maintenance sweep: removes TTL-expired read-plan entries and shrinks sparse capacity.
    pub fn prune_expired_read_plans(&self) {
        let remaining = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prune_expired(Instant::now());
        self.cached_inodes_count.store(remaining, Ordering::Release);
    }

    #[cfg(test)]
    pub fn read_plan_stats(&self) -> (usize, usize) {
        let cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (cache.entries.len(), cache.total_chunks)
    }

    /// Batch-invalidate cached read plans under a single mutex acquisition.
    pub fn invalidate_read_plan_batch(&self, inos: impl IntoIterator<Item = u64>) {
        let mut iter = inos.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut remaining = cache.entries.len();
        for ino in iter {
            remaining = cache.invalidate(ino);
        }
        drop(cache);
        self.cached_inodes_count.store(remaining, Ordering::Release);
    }

    pub fn is_read_plan_cached(&self, ino: u64) -> bool {
        if self.cached_inodes_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(&ino)
    }

    /// Synchronous read-plan cache lookup without issuing any RPC.
    ///
    /// Returns `Some(plan)` if a non-expired cached entry for `ino` covers `[offset, offset+size)`
    /// (or reaches EOF) and satisfies `min_generation` (when `Some`), and `None` on any miss,
    /// expiration, gap, or stale generation.
    pub fn lookup_read_plan_cached_sync(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        min_generation: Option<u64>,
    ) -> Option<DirectReadPlan> {
        if ino == 0 || self.cached_inodes_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let item = DirectReadPlanItem { ino, offset, size };
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let plan = cache.lookup(&item, Instant::now(), min_generation);
        let remaining = cache.entries.len();
        drop(cache);
        self.cached_inodes_count.store(remaining, Ordering::Release);
        if plan.is_some() {
            self.metrics
                .read_plan_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
        }
        plan
    }

    pub fn record_committed_chunks(
        &self,
        ino: u64,
        file_size: u64,
        final_generation: u64,
        batch_gen_delta: u64,
        chunks: Vec<(u64, usize, DirectObjectLoc)>,
    ) {
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.record_committed(
            ino,
            file_size,
            final_generation,
            batch_gen_delta,
            chunks,
            Instant::now(),
        );
        self.cached_inodes_count
            .store(cache.entries.len(), Ordering::Release);
    }

    /// Batch-record committed chunk locations for many inodes under a single mutex acquisition.
    pub fn record_committed_chunks_batch(
        &self,
        items: impl IntoIterator<Item = (u64, u64, u64, u64, Vec<(u64, usize, DirectObjectLoc)>)>,
    ) {
        let mut iter = items.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let now = Instant::now();
        let mut cache = self
            .read_plan_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (ino, file_size, final_generation, batch_gen_delta, chunks) in iter {
            cache.record_committed(
                ino,
                file_size,
                final_generation,
                batch_gen_delta,
                chunks,
                now,
            );
        }
        let len = cache.entries.len();
        drop(cache);
        self.cached_inodes_count.store(len, Ordering::Release);
    }

    async fn post_json_retryable<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
        retry_transport: bool,
    ) -> Result<Resp> {
        let (http, auth_header) = match &self.transport {
            MetaTransport::Http {
                http, auth_header, ..
            } => (http, auth_header),
            MetaTransport::LocalFfi(_) => {
                return Err(Error::new(
                    libc::ENOSYS,
                    "post_json_retryable called on LocalFfi transport",
                ))
            }
        };
        let url = format!("{}{}", self.direct_base_url(), path);
        let mid = self.mount_id.load(Ordering::Acquire);
        let coherence_epoch = if path == DIRECT_COMMIT_BATCH_PATH {
            self.coherence_epoch.load(Ordering::Acquire)
        } else {
            0
        };
        post_json_http(
            http,
            &url,
            auth_header,
            mid,
            coherence_epoch,
            path,
            body,
            retry_transport,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn post_json_http<Req: Serialize, Resp: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    auth_header: &str,
    mount_id: u64,
    coherence_epoch: u64,
    path: &str,
    body: &Req,
    retry_transport: bool,
) -> Result<Resp> {
    let max_attempts = META_MAX_RETRIES + 1;
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let mut req_builder = http.post(url);
        if !auth_header.is_empty() {
            req_builder = req_builder.header("authorization", auth_header);
        }
        if mount_id != 0 {
            req_builder = req_builder.header("x-dtfs-mount", mount_id.to_string());
        }
        if coherence_epoch != 0 {
            req_builder =
                req_builder.header("x-dtfs-coherence-epoch", coherence_epoch.to_string());
        }
        let res = req_builder.json(body).send().await;
        match res {
            Ok(resp) => {
                let status = resp.status();
                if is_retryable_http_status(status.as_u16(), retry_transport)
                    && attempt < max_attempts
                {
                    drain_small_meta_body(resp).await;
                    tokio::time::sleep(meta_retry_delay(attempt)).await;
                    continue;
                }
                match resp.bytes().await {
                    Ok(bytes) => match decode_json_response(status, &bytes) {
                        Ok(val) => return Ok(val),
                        Err(e)
                            if attempt < max_attempts
                                && matches!(e.code, libc::EAGAIN | libc::EBUSY) =>
                        {
                            tokio::time::sleep(meta_retry_delay(attempt)).await;
                            continue;
                        }
                        Err(e) => return Err(e),
                    },
                    Err(e) if retry_transport && attempt < max_attempts => {
                        let _ = e;
                        tokio::time::sleep(meta_retry_delay(attempt)).await;
                    }
                    Err(e) => {
                        return Err(Error::new(
                            libc::EHOSTUNREACH,
                            format!("direct API POST {path} body read: {e}"),
                        ))
                    }
                }
            }
            Err(e)
                if attempt < max_attempts
                    && ((retry_transport && is_retryable_idempotent_meta_err(&e))
                        || (!retry_transport && e.is_connect())) =>
            {
                tokio::time::sleep(meta_retry_delay(attempt)).await;
                let _ = e;
            }
            Err(e) => {
                return Err(Error::new(
                    libc::EHOSTUNREACH,
                    format!("direct API POST {path} transport failed: {e}"),
                ))
            }
        }
    }
}

#[inline]
fn is_retryable_http_status(status: u16, idempotent: bool) -> bool {
    if idempotent {
        matches!(status, 429 | 502 | 503 | 504)
    } else {
        matches!(status, 429 | 503)
    }
}

#[inline]
fn meta_retry_delay(attempt: usize) -> Duration {
    let idx = attempt.saturating_sub(1).min(META_RETRY_BASE_MS.len() - 1);
    let base_ms = META_RETRY_BASE_MS[idx];
    let seq = META_RETRY_JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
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

async fn drain_small_meta_body(mut resp: reqwest::Response) {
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

fn is_retryable_idempotent_meta_err(err: &reqwest::Error) -> bool {
    err.is_connect()
        || err.is_timeout()
        || err.is_request()
        || err.is_body()
        || is_stale_keepalive_or_connect_err(err)
}

fn is_stale_keepalive_or_connect_err(err: &reqwest::Error) -> bool {
    if err.is_timeout() {
        return false;
    }
    if err.is_connect() {
        return true;
    }
    let mut src = std::error::Error::source(err);
    while let Some(e) = src {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if matches!(
                io_err.raw_os_error(),
                Some(
                    libc::EADDRNOTAVAIL
                        | libc::ECONNREFUSED
                        | libc::EHOSTUNREACH
                        | libc::ENETUNREACH
                )
            ) {
                return true;
            }
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::AddrNotAvailable
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::NotConnected
            ) {
                return true;
            }
        }
        let lower = e.to_string().to_ascii_lowercase();
        if lower.contains("cannot assign requested address")
            || lower.contains("no route to host")
            || lower.contains("connection refused")
            || lower.contains("connection closed before message completed")
            || lower.contains("channel closed")
            || lower.contains("connection reset")
            || lower.contains("broken pipe")
            || lower.contains("unexpected eof")
        {
            return true;
        }
        src = e.source();
    }
    false
}

fn decode_json_response<T: DeserializeOwned>(
    status: reqwest::StatusCode,
    bytes: &[u8],
) -> Result<T> {
    if status.is_success() {
        return serde_json::from_slice(bytes)
            .map_err(|e| Error::new(libc::EIO, format!("direct API JSON decode: {e}")));
    }
    Err(parse_error_response(status.as_u16(), bytes))
}

pub(crate) fn parse_error_response(status: u16, bytes: &[u8]) -> Error {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
        // 1. Nested structured server error (`{"ok": false, "error": {"code": ..., "message": ...}}`
        //    or `{"error": {"errno": ..., "message": ...}}`) takes precedence over top-level fields.
        if let Some(err_obj) = val.get("error").and_then(|v| v.as_object()) {
            if let Some(code) = err_obj
                .get("code")
                .or_else(|| err_obj.get("errno"))
                .and_then(|v| v.as_i64())
            {
                if (1..=4095).contains(&code) {
                    let msg = err_obj
                        .get("message")
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("message").and_then(|v| v.as_str()))
                        .unwrap_or("direct API error");
                    return Error::new(code as i32, msg);
                }
            }
        }
        // 2. Flat error (`{"code": ..., "message": ...}` or `{"errno": ..., "error": "..."}`).
        if let Some(code) = val
            .get("code")
            .or_else(|| val.get("errno"))
            .and_then(|v| v.as_i64())
        {
            if (1..=4095).contains(&code) {
                let msg = val
                    .get("message")
                    .or_else(|| val.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("direct API error");
                return Error::new(code as i32, msg);
            }
        }
    }
    let code = match status {
        400 => libc::EINVAL,
        401 | 403 => libc::EACCES,
        404 => libc::ENOENT,
        409 => libc::ESTALE,
        413 => libc::EFBIG,
        429 | 503 => libc::EBUSY,
        _ => libc::EIO,
    };
    let text = String::from_utf8_lossy(bytes);
    Error::new(
        code,
        format!("direct API HTTP {status}: {text}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_req_until_headers(sock: &mut tokio::net::TcpStream) -> Option<String> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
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
        Some(hdr_str)
    }

    #[tokio::test]
    async fn meta_client_retries_502_503_504_eagain_and_pre_send_connect_errors() {
        // Verify extended ~5s retry budget schedule.
        assert_eq!(META_MAX_RETRIES, 6);
        assert!(META_POOL_IDLE_TIMEOUT <= Duration::from_secs(10));
        for attempt in 1..=META_MAX_RETRIES {
            let base = META_RETRY_BASE_MS[attempt - 1];
            let d = meta_retry_delay(attempt);
            assert!(d >= Duration::from_millis(base));
            assert!(d <= Duration::from_millis(base + (base / 4).max(1)));
        }

        // 1. Idempotent `check_digests`: transport drop -> 502 -> 504 -> 503 -> 200 OK (4 retries).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let check_attempts = Arc::new(AtomicU64::new(0));
        let commit_attempts = Arc::new(AtomicU64::new(0));
        let ca_srv = Arc::clone(&check_attempts);
        let cma_srv = Arc::clone(&commit_attempts);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ca = Arc::clone(&ca_srv);
                let cma = Arc::clone(&cma_srv);
                tokio::spawn(async move {
                    let Some(hdrs) = read_req_until_headers(&mut sock).await else {
                        return;
                    };
                    let path = hdrs
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    if path == DIRECT_CHECK_DIGESTS_PATH {
                        let n = ca.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = match n {
                            1 => {
                                // Abrupt TCP drop (transport error).
                                drop(sock);
                                return;
                            }
                            2 => "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad".to_owned(),
                            3 => "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntmo".to_owned(),
                            4 => "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_owned(),
                            _ => {
                                let body = serde_json::to_string(&DirectCheckDigestsReply {
                                    durable: vec!["d1".to_owned()],
                                })
                                .unwrap();
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if path == DIRECT_COMMIT_BATCH_PATH {
                        let n = cma.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = match n {
                            1..=3 => {
                                // 3 consecutive 503s exceed the legacy 2-retry / 150ms cap!
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_owned()
                            }
                            4 => {
                                let body = serde_json::json!({
                                    "ok": false,
                                    "error": {"code": libc::EAGAIN, "message": "try again"}
                                })
                                .to_string();
                                format!(
                                    "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                            _ => {
                                let body = serde_json::to_string(&DirectCommitBatchReply {
                                    packs_registered: 0,
                                    durable_marked: 0,
                                    committed: 0,
                                    failed: 0,
                                    results: Vec::new(),
                                })
                                .unwrap();
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            }
                        };
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let mc = MetaClient::new(
            format!("http://{addr}"),
            "tok".to_owned(),
            1000,
            Arc::new(Metrics::default()),
        )
        .unwrap();

        let durable = mc
            .check_digests(vec!["d1".to_owned()])
            .await
            .expect("check_digests must retry transport drop + 502 + 504 + 503");
        assert_eq!(durable, vec!["d1".to_owned()]);
        assert_eq!(check_attempts.load(Ordering::SeqCst), 5);

        let empty_commit = DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 0,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            writes: Vec::new(),
        };
        mc.commit_batch(&empty_commit)
            .await
            .expect("commit_batch must retry 3x 503 + EAGAIN within ~5s budget");
        assert_eq!(commit_attempts.load(Ordering::SeqCst), 5);
        srv.abort();

        // 2. Pure pre-send connect error (`ECONNREFUSED`) on `commit_batch` retries and succeeds
        //    once the target port starts listening!
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let delayed_addr = probe.local_addr().unwrap();
        drop(probe);
        let delayed_srv = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let l = TcpListener::bind(delayed_addr).await.unwrap();
            let (mut sock, _) = l.accept().await.unwrap();
            let _ = read_req_until_headers(&mut sock).await;
            let body = serde_json::to_string(&DirectCommitBatchReply {
                packs_registered: 0,
                durable_marked: 0,
                committed: 0,
                failed: 0,
                results: Vec::new(),
            })
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let mc_conn = MetaClient::new(
            format!("http://{delayed_addr}"),
            "tok".to_owned(),
            1000,
            Arc::new(Metrics::default()),
        )
        .unwrap();
        mc_conn
            .commit_batch(&empty_commit)
            .await
            .expect("commit_batch must retry pure pre-send connect error and succeed");
        delayed_srv.await.unwrap();
    }

    #[test]
    fn read_plan_cache_caps_total_chunks_and_prunes_expired_entries() {
        let mut cache = ReadPlanCache::new(Duration::from_secs(60));
        let now = Instant::now();
        // Insert 200 inodes x 1,000 chunks each (200,000 total > MAX_CACHED_PLAN_CHUNKS=131,072).
        for ino in 1..=200u64 {
            let chunks: Vec<(u64, usize, DirectObjectLoc)> = (0..1_000u64)
                .map(|c| {
                    (
                        c,
                        4096,
                        DirectObjectLoc::Chunk {
                            digest: format!("d-{ino}-{c}"),
                        },
                    )
                })
                .collect();
            cache.record_committed(ino, 1_000 * 4096, 1, 1, chunks, now);
            assert!(
                cache.total_chunks <= MAX_CACHED_PLAN_CHUNKS,
                "total_chunks {} exceeded MAX_CACHED_PLAN_CHUNKS={MAX_CACHED_PLAN_CHUNKS}",
                cache.total_chunks
            );
            assert!(cache.entries.len() <= MAX_CACHED_INODE_PLANS);
        }
        let exact_sum: usize = cache.entries.values().map(|e| e.chunks.len()).sum();
        assert_eq!(cache.total_chunks, exact_sum);
        assert!(cache.entries.len() >= 100 && cache.entries.len() <= 131);

        // TTL expiry pruning drops all stale entries and resets total_chunks to 0.
        let future = now + Duration::from_secs(120);
        let remaining = cache.prune_expired(future);
        assert_eq!(remaining, 0);
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.total_chunks, 0);
        assert!(cache.order.is_empty());

        // MetaClient::prune_expired_read_plans also updates cached_inodes_count & shrinks.
        let mc = MetaClient::new(
            "http://127.0.0.1:1".to_owned(),
            "tok".to_owned(),
            10,
            Arc::new(Metrics::default()),
        )
        .unwrap();
        mc.record_committed_chunks(
            777,
            4096,
            1,
            1,
            vec![(
                0,
                4096,
                DirectObjectLoc::Chunk {
                    digest: "abc".to_owned(),
                },
            )],
        );
        assert_eq!(mc.read_plan_stats(), (1, 1));
        std::thread::sleep(Duration::from_millis(25));
        mc.prune_expired_read_plans();
        assert_eq!(mc.read_plan_stats(), (0, 0));
    }

    #[tokio::test]
    async fn meta_client_p0_07_commit_batch_never_retries_post_write_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let commit_attempts = Arc::new(AtomicU64::new(0));
        let ca_srv = Arc::clone(&commit_attempts);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ca = Arc::clone(&ca_srv);
                tokio::spawn(async move {
                    // Read the FULL request headers + body so bytes are guaranteed written on the wire,
                    // then abruptly close the socket (post-write EOF / RST).
                    if read_req_until_headers(&mut sock).await.is_some() {
                        ca.fetch_add(1, Ordering::SeqCst);
                        drop(sock);
                    }
                });
            }
        });

        let mc = MetaClient::new(
            format!("http://{addr}"),
            "tok".to_owned(),
            1000,
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let req = DirectCommitBatchRequest {
            mount_id: 1,
            claim_epoch: 1,
            lease_id: None,
            packs: Vec::new(),
            standalone_digests: Vec::new(),
            writes: Vec::new(),
        };
        let err = mc
            .commit_batch(&req)
            .await
            .expect_err("commit_batch must fail on post-write EOF");
        assert!(
            matches!(err.code, libc::EHOSTUNREACH | libc::EIO | libc::ECONNRESET),
            "unexpected errno for post-write EOF: {err:?}"
        );
        assert_eq!(
            commit_attempts.load(Ordering::SeqCst),
            1,
            "P0-07: commit_batch (retry_transport=false) MUST NOT retry after request bytes were sent!"
        );
        srv.abort();
    }

    #[test]
    fn meta_client_p1_08_read_plan_cache_rejects_gen_downgrade_and_invalidates_oversized() {
        let mut cache = ReadPlanCache::new(Duration::from_secs(60));
        let now = Instant::now();
        let req = DirectReadPlanItem {
            ino: 42,
            offset: 0,
            size: 8192,
        };

        // 1. Insert generation 5.
        let plan_v5 = DirectReadPlan {
            ino: 42,
            errno: 0,
            file_size: 8192,
            generation: 5,
            read_size: 8192,
            extents: vec![DirectReadExtent {
                chunk_index: 0,
                inside_offset: 0,
                len: 8192,
                extent_size: 8192,
                base: Some(DirectObjectLoc::Chunk {
                    digest: "d-v5".to_owned(),
                }),
                overlay: None,
                overlay_pages: Vec::new(),
            }],
        };
        cache.merge_plan(&req, &plan_v5, now);
        let ep_after_v5 = cache.ino_epochs[ReadPlanCache::epoch_slot(42)];
        assert_eq!(cache.lookup(&req, now, None).unwrap().generation, 5);

        // 2. Generation downgrade (gen 3 < gen 5) MUST be rejected!
        let plan_v3 = DirectReadPlan {
            ino: 42,
            errno: 0,
            file_size: 1024,
            generation: 3,
            read_size: 1024,
            extents: vec![DirectReadExtent {
                chunk_index: 0,
                inside_offset: 0,
                len: 1024,
                extent_size: 1024,
                base: Some(DirectObjectLoc::Chunk {
                    digest: "d-v3-stale".to_owned(),
                }),
                overlay: None,
                overlay_pages: Vec::new(),
            }],
        };
        cache.merge_plan(&req, &plan_v3, now);
        let cached = cache.lookup(&req, now, None).unwrap();
        assert_eq!(cached.generation, 5, "older generation must never overwrite newer");
        assert_eq!(cached.file_size, 8192);
        assert_eq!(cache.ino_epochs[ReadPlanCache::epoch_slot(42)], ep_after_v5);

        // 3. Generation advance (gen 6 > gen 5) MUST bump ino_epochs and replace cached chunks.
        let plan_v6 = DirectReadPlan {
            ino: 42,
            errno: 0,
            file_size: 16384,
            generation: 6,
            read_size: 8192,
            extents: vec![DirectReadExtent {
                chunk_index: 0,
                inside_offset: 0,
                len: 8192,
                extent_size: 16384,
                base: Some(DirectObjectLoc::Chunk {
                    digest: "d-v6".to_owned(),
                }),
                overlay: None,
                overlay_pages: Vec::new(),
            }],
        };
        cache.merge_plan(&req, &plan_v6, now);
        assert_eq!(cache.lookup(&req, now, None).unwrap().generation, 6);
        assert!(
            cache.ino_epochs[ReadPlanCache::epoch_slot(42)] > ep_after_v5,
            "generation advance in merge_plan must bump ino_epochs"
        );

        // 4. `record_committed` with oversized commit (> MAX_CACHED_PLAN_CHUNKS) OR empty chunks
        //    MUST unconditionally invalidate the existing cached entry before returning early!
        let oversized: Vec<(u64, usize, DirectObjectLoc)> = (0..=(MAX_CACHED_PLAN_CHUNKS as u64))
            .map(|c| {
                (
                    c,
                    4096,
                    DirectObjectLoc::Chunk {
                        digest: format!("big-{c}"),
                    },
                )
            })
            .collect();
        cache.record_committed(42, 999_999, 7, 1, oversized, now);
        assert!(
            cache.lookup(&req, now, None).is_none(),
            "oversized record_committed must invalidate existing cached plan before early return"
        );

        // Re-populate gen 6, then call record_committed with empty chunks -> must invalidate!
        cache.merge_plan(&req, &plan_v6, now);
        assert!(cache.lookup(&req, now, None).is_some());
        cache.record_committed(42, 0, 8, 1, Vec::new(), now);
        assert!(
            cache.lookup(&req, now, None).is_none(),
            "empty record_committed must invalidate existing cached plan"
        );

        // 5. R1-P2-3: `merge_plan` with oversized plan (`incoming_chunks > MAX_CACHED_PLAN_CHUNKS`)
        //    and a newer generation MUST invalidate the stale lower-generation cached entry!
        cache.merge_plan(&req, &plan_v6, now);
        let ep_before_oversized = cache.ino_epochs[ReadPlanCache::epoch_slot(42)];
        assert_eq!(cache.lookup(&req, now, None).unwrap().generation, 6);
        let oversized_req = DirectReadPlanItem {
            ino: 42,
            offset: 0,
            size: (MAX_CACHED_PLAN_CHUNKS + 2) * CHUNK,
        };
        let oversized_plan_v9 = DirectReadPlan {
            ino: 42,
            errno: 0,
            file_size: ((MAX_CACHED_PLAN_CHUNKS + 2) * CHUNK) as u64,
            generation: 9,
            read_size: (MAX_CACHED_PLAN_CHUNKS + 2) * CHUNK,
            extents: Vec::new(),
        };
        cache.merge_plan(&oversized_req, &oversized_plan_v9, now);
        assert!(
            cache.lookup(&req, now, None).is_none(),
            "oversized higher-generation merge_plan must invalidate stale lower-generation entry"
        );
        assert!(
            cache.ino_epochs[ReadPlanCache::epoch_slot(42)] > ep_before_oversized,
            "oversized higher-generation merge_plan invalidation must bump ino_epochs"
        );
    }

    #[tokio::test]
    async fn meta_client_read_plan_batcher_coalesces_misses_and_set_direct_base_url() {
        async fn spawn_plan_srv(
            delay_ms: u64,
            rpc_count: Arc<AtomicU64>,
            max_batch_items: Arc<AtomicUsize>,
            gen_value: u64,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let rpc_count = Arc::clone(&rpc_count);
                    let max_batch_items = Arc::clone(&max_batch_items);
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 4096];
                        let mut he = None;
                        while he.is_none() {
                            let Ok(n) = sock.read(&mut tmp).await else { return };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                he = Some(pos + 4);
                            }
                        }
                        let he = he.unwrap();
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
                            let Ok(n) = sock.read(&mut tmp).await else { return };
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let req: DirectReadPlanBatchRequest =
                            serde_json::from_slice(&buf[he..he + cl]).unwrap();
                        rpc_count.fetch_add(1, Ordering::SeqCst);
                        max_batch_items.fetch_max(req.reads.len(), Ordering::SeqCst);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let plans: Vec<DirectReadPlan> = req
                            .reads
                            .iter()
                            .map(|it| DirectReadPlan {
                                ino: it.ino,
                                errno: 0,
                                file_size: 4096,
                                generation: gen_value,
                                read_size: 4096,
                                extents: vec![DirectReadExtent {
                                    chunk_index: 0,
                                    inside_offset: 0,
                                    len: 4096,
                                    extent_size: 4096,
                                    base: Some(DirectObjectLoc::Chunk {
                                        digest: format!("dig-{}-g{}", it.ino, gen_value),
                                    }),
                                    overlay: None,
                                    overlay_pages: Vec::new(),
                                }],
                            })
                            .collect();
                        let body =
                            serde_json::to_string(&DirectReadPlanBatchReply { plans }).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            });
            (format!("http://{addr}"), handle)
        }

        let rpc1 = Arc::new(AtomicU64::new(0));
        let max_items1 = Arc::new(AtomicUsize::new(0));
        let (url1, srv1) = spawn_plan_srv(25, Arc::clone(&rpc1), Arc::clone(&max_items1), 10).await;

        let mc = Arc::new(
            MetaClient::new(url1.clone(), "tok".to_owned(), 5000, Arc::new(Metrics::default()))
                .unwrap(),
        );
        assert_eq!(mc.direct_base_url(), url1);

        // Fire 20 concurrent single-item read-plan misses -> ReadPlanBatcher must coalesce!
        let mut tasks = Vec::new();
        for ino in 1001..1021u64 {
            let m = Arc::clone(&mc);
            tasks.push(tokio::spawn(async move {
                m.get_read_plan_batch_min_gen(
                    vec![DirectReadPlanItem {
                        ino,
                        offset: 0,
                        size: 4096,
                    }],
                    false,
                    None,
                )
                .await
            }));
        }
        for (idx, t) in tasks.into_iter().enumerate() {
            let expected_ino = 1001 + idx as u64;
            let plans = t.await.unwrap().unwrap();
            assert_eq!(plans.len(), 1);
            assert_eq!(plans[0].ino, expected_ino);
            assert_eq!(plans[0].generation, 10);
        }
        assert!(
            rpc1.load(Ordering::SeqCst) <= 8,
            "ReadPlanBatcher must coalesce 20 concurrent misses into far fewer HTTP RPCs, got {}",
            rpc1.load(Ordering::SeqCst)
        );
        assert!(
            max_items1.load(Ordering::SeqCst) >= 2,
            "ReadPlanBatcher must pack multiple items per HTTP RPC, max_batch_items={}",
            max_items1.load(Ordering::SeqCst)
        );

        // Live `set_direct_base_url` switch to server #2 (returns gen=99).
        let rpc2 = Arc::new(AtomicU64::new(0));
        let max_items2 = Arc::new(AtomicUsize::new(0));
        let (url2, srv2) = spawn_plan_srv(0, Arc::clone(&rpc2), Arc::clone(&max_items2), 99).await;
        mc.set_direct_base_url(url2.clone());
        assert_eq!(mc.direct_base_url(), url2);
        let switched = mc
            .get_read_plan_batch_min_gen(
                vec![DirectReadPlanItem {
                    ino: 9999,
                    offset: 0,
                    size: 4096,
                }],
                false,
                None,
            )
            .await
            .unwrap();
        assert_eq!(switched[0].generation, 99);
        assert_eq!(rpc2.load(Ordering::SeqCst), 1);

        srv1.abort();
        srv2.abort();
    }

    #[tokio::test]
    async fn meta_client_local_ffi_transport_dispatches_zero_socket_and_caches_read_plans() {
        struct MockAuthority {
            plan_calls: AtomicU64,
        }
        impl LocalDirectAuthority for MockAuthority {
            fn get_layout(&self) -> Result<DirectStorageLayout> {
                Ok(DirectStorageLayout {
                    layout_epoch: 12,
                    chunk_bytes: CHUNK,
                    max_pack_bytes: 16 * CHUNK,
                    gc_grace_seconds: 900,
                    metadata_only: true,
                    targets: Vec::new(),
                    local_backend: Some("/tmp/local-direct".to_owned()),
                    policy: None,
                    quota_headroom: None,
                })
            }
            fn check_digests(
                &self,
                req: &DirectCheckDigestsRequest,
            ) -> Result<DirectCheckDigestsReply> {
                Ok(DirectCheckDigestsReply {
                    durable: req.digests.clone(),
                })
            }
            fn read_plan_batch(
                &self,
                req: &DirectReadPlanBatchRequest,
            ) -> Result<DirectReadPlanBatchReply> {
                self.plan_calls.fetch_add(1, Ordering::Relaxed);
                let plans = req
                    .reads
                    .iter()
                    .map(|r| DirectReadPlan {
                        ino: r.ino,
                        errno: 0,
                        file_size: 4096,
                        generation: 3,
                        read_size: r.size.min(4096),
                        extents: Vec::new(),
                    })
                    .collect();
                Ok(DirectReadPlanBatchReply { plans })
            }
            fn commit_batch(
                &self,
                req: &DirectCommitBatchRequest,
            ) -> Result<DirectCommitBatchReply> {
                Ok(DirectCommitBatchReply {
                    packs_registered: req.packs.len(),
                    durable_marked: req.standalone_digests.len(),
                    committed: req.writes.len(),
                    failed: 0,
                    results: Vec::new(),
                })
            }
            fn upload_lease(
                &self,
                req: &DirectUploadLeaseRequest,
            ) -> Result<DirectUploadLeaseReply> {
                Ok(DirectUploadLeaseReply {
                    lease_id: req.lease_id.clone().unwrap_or_else(|| "local-lease".into()),
                    expires_at_ns: 1_000_000,
                    pinned_keys: req.keys.len(),
                })
            }
        }

        let auth = Arc::new(MockAuthority {
            plan_calls: AtomicU64::new(0),
        });
        let ffi = Arc::new(LocalServerFfi::new(Arc::clone(&auth) as Arc<dyn LocalDirectAuthority>));
        let metrics = Arc::new(Metrics::default());
        let mc = MetaClient::new_local_ffi(ffi, 5_000, Arc::clone(&metrics));
        assert!(mc.is_local_ffi());

        let layout = mc.get_layout().await.unwrap();
        assert_eq!(layout.layout_epoch, 12);

        let dur = mc.check_digests(vec!["a".repeat(64)]).await.unwrap();
        assert_eq!(dur, vec!["a".repeat(64)]);

        let lease = mc
            .acquire_upload_lease(1, vec!["chunks/aaa".into()], 60)
            .await
            .unwrap();
        assert_eq!(lease.lease_id, "local-lease");
        assert_eq!(lease.pinned_keys, 1);

        let plans1 = mc
            .get_read_plan_batch(
                vec![DirectReadPlanItem {
                    ino: 55,
                    offset: 0,
                    size: 4096,
                }],
                false,
            )
            .await
            .unwrap();
        assert_eq!(plans1[0].generation, 3);
        assert_eq!(auth.plan_calls.load(Ordering::Relaxed), 1);

        // Second identical read hits ReadPlanCache with zero FFI call.
        let plans2 = mc
            .get_read_plan_batch(
                vec![DirectReadPlanItem {
                    ino: 55,
                    offset: 0,
                    size: 4096,
                }],
                false,
            )
            .await
            .unwrap();
        assert_eq!(plans2[0].generation, 3);
        assert_eq!(auth.plan_calls.load(Ordering::Relaxed), 1);
    }
}
