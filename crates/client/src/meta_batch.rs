//! Metadata batch channel (frozen `MetadataBatch`, additive v1).
//!
//! Coalesces metadata operations that are already concurrent into one gRPC
//! round trip (<=64 items, <=256 KiB encoded). A lone operation is its own
//! batch — there is no timer and no added latency — so sequential callers see
//! the same cost as a single RPC while concurrent bursts share one. File data
//! never travels here: writes stay on the raw data plane, and a per-item
//! errno never poisons the rest of the batch.

use crate::proto::pb;
use crate::{Error, FileStat, FuseClient, Result};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex, MutexGuard,
    },
};
use tokio::sync::{oneshot, Notify};

/// Frozen contract bounds: at most 64 operations and 256 KiB encoded.
pub const MAX_BATCH_ITEMS: usize = 64;
pub const MAX_BATCH_BYTES: usize = 256 * 1024;
/// Default max concurrently in-flight `MetadataBatch` RPCs for [`AsyncMetaBatcher`].
///
/// Quad-buffered pipelining (`4`): keeps multiple waves in flight across HTTP/2
/// connections while concurrent callers coalesce behind busy waves with zero
/// artificial delay for solo/sequential operations.
pub const DEFAULT_ASYNC_MAX_INFLIGHT: usize = 4;
/// Default cap on queued pending operations in [`AsyncMetaBatcher`] so non-FUSE
/// callers cannot OOM under prolonged server stalls.
pub const DEFAULT_ASYNC_MAX_PENDING: usize = 32_768;
/// Conservative per-item envelope estimate used for the byte bound.
const ITEM_BASE_BYTES: usize = 128;

/// One metadata operation that can ride in a batch. Writes/reads are absent
/// by contract (data uses the raw plane).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetaOp {
    CreateOpen {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    },
    Mkdir {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    Mknod {
        parent: u64,
        name: Vec<u8>,
        mode: u32,
        rdev: u64,
        uid: Option<u32>,
        gid: Option<u32>,
    },
    Symlink {
        parent: u64,
        name: Vec<u8>,
        target: Vec<u8>,
        uid: Option<u32>,
        gid: Option<u32>,
    },
    Unlink {
        parent: u64,
        name: Vec<u8>,
        directory: bool,
    },
    Rename {
        old_parent: u64,
        old_name: Vec<u8>,
        new_parent: u64,
        new_name: Vec<u8>,
        flags: u32,
    },
    Link {
        ino: u64,
        new_parent: u64,
        new_name: Vec<u8>,
    },
    SetAttr {
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    },
    Close {
        fh: u64,
    },
}

impl MetaOp {
    /// Conservative upper bound on the encoded protobuf size of this operation.
    pub fn estimated_len(&self) -> usize {
        let names = match self {
            MetaOp::CreateOpen { name, .. }
            | MetaOp::Mkdir { name, .. }
            | MetaOp::Mknod { name, .. }
            | MetaOp::Unlink { name, .. }
            | MetaOp::Link { new_name: name, .. } => name.len(),
            // A3-34: the symlink target rides in the encoded request; leaving
            // it out let a symlink-heavy burst pass the client-side 256 KiB
            // bound and the server reject the whole batch with E2BIG.
            MetaOp::Symlink { name, target, .. } => name.len() + target.len(),
            MetaOp::Rename {
                old_name, new_name, ..
            } => old_name.len() + new_name.len(),
            MetaOp::SetAttr { .. } | MetaOp::Close { .. } => 0,
        };
        ITEM_BASE_BYTES + names * 3
    }

    pub(crate) fn to_pb(&self, mount: u64) -> pb::MetadataOp {
        let op = match self {
            MetaOp::CreateOpen {
                parent,
                name,
                mode,
                flags,
                uid,
                gid,
            } => pb::metadata_op::Op::CreateOpen(pb::CreateOpenRequest {
                parent: *parent,
                name: name.clone(),
                mode: *mode,
                flags: *flags,
                uid: *uid as u64,
                gid: *gid as u64,
                mount,
            }),
            MetaOp::Mkdir {
                parent,
                name,
                mode,
                uid,
                gid,
            } => pb::metadata_op::Op::Mkdir(pb::MkdirRequest {
                parent: *parent,
                name: name.clone(),
                mode: *mode,
                uid: *uid as u64,
                gid: *gid as u64,
            }),
            MetaOp::Mknod {
                parent,
                name,
                mode,
                rdev,
                uid,
                gid,
            } => {
                let set_owner = uid.is_some() || gid.is_some();
                pb::metadata_op::Op::Mknod(pb::MknodRequest {
                    parent: *parent,
                    name: name.clone(),
                    mode: *mode,
                    rdev: *rdev,
                    uid: uid.unwrap_or(0) as u64,
                    gid: gid.unwrap_or(0) as u64,
                    set_owner,
                })
            }
            MetaOp::Symlink {
                parent,
                name,
                target,
                uid,
                gid,
            } => {
                let set_owner = uid.is_some() || gid.is_some();
                pb::metadata_op::Op::Symlink(pb::SymlinkRequest {
                    parent: *parent,
                    name: name.clone(),
                    target: target.clone(),
                    uid: uid.unwrap_or(0) as u64,
                    gid: gid.unwrap_or(0) as u64,
                    set_owner,
                })
            }
            MetaOp::Unlink {
                parent,
                name,
                directory,
            } => pb::metadata_op::Op::Unlink(pb::UnlinkRequest {
                parent: *parent,
                name: name.clone(),
                directory: *directory,
            }),
            MetaOp::Rename {
                old_parent,
                old_name,
                new_parent,
                new_name,
                flags,
            } => pb::metadata_op::Op::Rename(pb::RenameRequest {
                old_parent: *old_parent,
                old_name: old_name.clone(),
                new_parent: *new_parent,
                new_name: new_name.clone(),
                flags: *flags,
            }),
            MetaOp::Link {
                ino,
                new_parent,
                new_name,
            } => pb::metadata_op::Op::Link(pb::LinkRequest {
                ino: *ino,
                new_parent: *new_parent,
                new_name: new_name.clone(),
            }),
            MetaOp::SetAttr {
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
            } => pb::metadata_op::Op::SetAttr(pb::SetAttrRequest {
                ino: *ino,
                fh: *fh,
                valid: *valid,
                mode: *mode,
                uid: *uid,
                gid: *gid,
                size: *size,
                atime_ns: *atime_ns,
                mtime_ns: *mtime_ns,
            }),
            MetaOp::Close { fh } => pb::metadata_op::Op::Close(pb::CloseRequest { fh: *fh }),
        };
        pb::MetadataOp { op: Some(op) }
    }
}

/// One item's outcome. `errno` is the per-item business result; transport and
/// envelope failures never appear here.
#[derive(Clone, Debug, Default)]
pub struct MetaOutcome {
    pub errno: i32,
    pub message: String,
    pub stat: Option<FileStat>,
    pub fh: u64,
    /// Additive v1 (Wave 3): true when `CreateOpen` created a new regular file.
    pub created: bool,
}

struct BatchState {
    queue: VecDeque<(MetaOp, mpsc::SyncSender<Result<MetaOutcome>>)>,
    /// Batch leaders currently dispatching (at most `max_inflight`).
    inflight: usize,
}

/// Coalescing front-end: the first submitter of an idle queue becomes the
/// leader and immediately drains whatever is queued (no timer); it stays the
/// leader while work keeps arriving.
pub struct MetaBatcher {
    client: Arc<FuseClient>,
    /// Upper bound on concurrently dispatching batches. Queued operations
    /// coalesce behind an in-flight batch; the bound keeps one slow batch from
    /// serializing every metadata caller while still batching bursts.
    max_inflight: usize,
    state: Mutex<BatchState>,
}

impl MetaBatcher {
    pub fn new(client: Arc<FuseClient>) -> Arc<Self> {
        Self::with_inflight(client, 8)
    }

    pub fn with_inflight(client: Arc<FuseClient>, max_inflight: usize) -> Arc<Self> {
        Arc::new(Self {
            client,
            max_inflight: max_inflight.max(1),
            state: Mutex::new(BatchState {
                queue: VecDeque::new(),
                inflight: 0,
            }),
        })
    }

    pub fn with_max_inflight(client: Arc<FuseClient>, max_inflight: usize) -> Arc<Self> {
        Self::with_inflight(client, max_inflight)
    }

    pub fn max_inflight(&self) -> usize {
        self.max_inflight
    }

    fn lock(&self) -> MutexGuard<'_, BatchState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Submit one operation; the returned receiver yields its own outcome.
    /// Blocks only when this caller becomes the batch leader.
    pub fn submit(self: &Arc<Self>, op: MetaOp) -> mpsc::Receiver<Result<MetaOutcome>> {
        let mut receivers = self.submit_many(vec![op]);
        receivers.pop().expect("one submitted operation")
    }

    /// Submit a whole cohort before leading. The cohort is enqueued first, so
    /// when this caller becomes the leader its `drain` collects the cohort
    /// into as few batch round trips as the contract allows (64 items each).
    /// Serial submitters that used `submit` in a loop dispatched one
    /// single-item RPC per operation; a writeback queue closing a million
    /// released handles needs the cohort form to keep up.
    pub fn submit_many(
        self: &Arc<Self>,
        ops: Vec<MetaOp>,
    ) -> Vec<mpsc::Receiver<Result<MetaOutcome>>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let mut receivers = Vec::with_capacity(ops.len());
        let lead = {
            let mut state = self.lock();
            for op in ops {
                let (tx, rx) = mpsc::sync_channel(1);
                state.queue.push_back((op, tx));
                receivers.push(rx);
            }
            if state.inflight < self.max_inflight {
                state.inflight += 1;
                true
            } else {
                false
            }
        };
        if lead {
            self.drain();
        }
        receivers
    }

    fn drain(&self) {
        self.drain_with(|batch| self.dispatch(batch));
    }

    fn drain_with(&self, mut dispatch: impl FnMut(Vec<(MetaOp, mpsc::SyncSender<Result<MetaOutcome>>)>)) {
        struct DrainGuard<'a> {
            batcher: &'a MetaBatcher,
            active: bool,
        }
        impl Drop for DrainGuard<'_> {
            fn drop(&mut self) {
                if !self.active {
                    return;
                }
                let mut state = self.batcher.lock();
                state.inflight = state.inflight.saturating_sub(1);
                // If this leader panicked and no other leader remains while
                // callers are queued behind it, fail those waiters instead of
                // letting their `rx.recv()` deadlock forever.
                if std::thread::panicking() && state.inflight == 0 && !state.queue.is_empty() {
                    let stranded = std::mem::take(&mut state.queue);
                    drop(state);
                    let error = Error::new(libc::EIO, "metadata batch leader panicked");
                    for (_, sender) in stranded {
                        let _ = sender.send(Err(error.clone()));
                    }
                }
            }
        }
        let mut guard = DrainGuard {
            batcher: self,
            active: true,
        };
        loop {
            let batch = {
                let mut state = self.lock();
                let mut batch = Vec::new();
                let mut bytes = 0;
                while batch.len() < MAX_BATCH_ITEMS {
                    let Some((op, _)) = state.queue.front() else {
                        break;
                    };
                    let size = op.estimated_len();
                    if !batch.is_empty() && bytes + size > MAX_BATCH_BYTES {
                        break;
                    }
                    bytes += size;
                    batch.push(state.queue.pop_front().expect("front checked"));
                }
                if batch.is_empty() {
                    state.inflight = state.inflight.saturating_sub(1);
                    guard.active = false;
                    return;
                }
                batch
            };
            dispatch(batch);
            // Loop: if work queued while this batch was in flight, keep this
            // slot busy with the next batch (other leaders may exist up to
            // `max_inflight`).
        }
    }

    fn dispatch(&self, batch: Vec<(MetaOp, mpsc::SyncSender<Result<MetaOutcome>>)>) {
        let mut ops = Vec::with_capacity(batch.len());
        let mut senders = Vec::with_capacity(batch.len());
        for (op, sender) in batch {
            ops.push(op);
            senders.push(sender);
        }
        match self.client.metadata_batch(ops) {
            Ok(results) if results.len() == senders.len() => {
                for (sender, outcome) in senders.into_iter().zip(results) {
                    let _ = sender.send(Ok(outcome));
                }
            }
            Ok(_) => {
                for sender in senders {
                    let _ = sender.send(Err(Error::new(
                        libc::EPROTO,
                        "metadata batch reply count mismatch",
                    )));
                }
            }
            Err(error) => {
                for sender in senders {
                    let _ = sender.send(Err(error.clone()));
                }
            }
        }
    }
}

/// Boxed future returned by [`AsyncMetaExecutor::execute_batch`].
pub type BoxMetaBatchFuture =
    Pin<Box<dyn Future<Output = Result<Vec<MetaOutcome>>> + Send + 'static>>;

/// Async batch executor abstraction for [`AsyncMetaBatcher`].
///
/// Production callers construct [`AsyncMetaBatcher::new`] with `Arc<FuseClient>`,
/// which dispatches directly to [`FuseClient::async_metadata_batch`] without
/// extra boxing. Unit tests and custom transports can implement this trait or
/// pass any matching async closure to [`AsyncMetaBatcher::with_executor`].
pub trait AsyncMetaExecutor: Send + Sync + 'static {
    fn execute_batch(&self, ops: Vec<MetaOp>) -> BoxMetaBatchFuture;
}

impl<F, Fut> AsyncMetaExecutor for F
where
    F: Fn(Vec<MetaOp>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<MetaOutcome>>> + Send + 'static,
{
    fn execute_batch(&self, ops: Vec<MetaOp>) -> BoxMetaBatchFuture {
        Box::pin((self)(ops))
    }
}

enum AsyncBatchBackend {
    Fuse(Arc<FuseClient>),
    Custom(Arc<dyn AsyncMetaExecutor>),
}

impl AsyncBatchBackend {
    async fn execute(&self, ops: &mut Vec<MetaOp>) -> Result<Vec<(MetaOutcome, u64)>> {
        match self {
            // Production path: borrow `&[MetaOp]` directly and encode into protobuf
            // once inside `async_unary_with` — zero upfront `Vec<MetaOp>` deep-clone
            // and zero `pb::MetadataBatchRequest` clone, while keeping `ops` intact
            // if `E2BIG` triggers a binary split.
            Self::Fuse(client) => {
                client
                    .async_metadata_batch_slice_with_gen(ops.as_slice())
                    .await
            }
            Self::Custom(exec) => {
                let owned = if ops.len() <= 1 {
                    // Single-item batches never E2BIG-split, so move without cloning.
                    std::mem::take(ops)
                } else {
                    ops.clone()
                };
                exec.execute_batch(owned)
                    .await
                    .map(|items| items.into_iter().map(|o| (o, 0)).collect())
            }
        }
    }
}

/// Lightweight telemetry snapshot for [`AsyncMetaBatcher`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AsyncMetaBatchStats {
    /// Total `MetadataBatch` RPCs dispatched (including any split retries after `E2BIG`).
    pub batches_sent: u64,
    /// Total operations submitted via `submit` / `submit_many`.
    pub items_submitted: u64,
    /// Number of follower items coalesced behind a batch leader (`batch.len() - 1`
    /// per successful/non-split multi-item batch, i.e. RPC round trips eliminated).
    pub items_coalesced: u64,
    /// Currently in-flight batch waves (`<= max_inflight`).
    pub inflight: usize,
    /// Operations currently queued waiting for an in-flight worker to drain.
    pub pending: usize,
}

struct PendingOp {
    op: MetaOp,
    /// `Some(tx)` for normal callers; `None` for internal fire-and-forget cleanup
    /// operations (e.g. compensating `MetaOp::Close { fh }` for cancelled `CreateOpen`).
    tx: Option<oneshot::Sender<Result<(MetaOutcome, u64)>>>,
}

impl PendingOp {
    #[inline]
    fn is_abandoned(&self) -> bool {
        self.tx.as_ref().is_some_and(|tx| tx.is_closed())
    }
}

struct BatchChunk {
    ops: Vec<MetaOp>,
    txs: Vec<Option<oneshot::Sender<Result<(MetaOutcome, u64)>>>>,
}

impl BatchChunk {
    fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    fn len(&self) -> usize {
        self.ops.len()
    }

    fn retain_live(&mut self) {
        if self
            .txs
            .iter()
            .all(|tx| tx.as_ref().is_none_or(|t| !t.is_closed()))
        {
            return;
        }
        let mut keep_ops = Vec::with_capacity(self.ops.len());
        let mut keep_txs = Vec::with_capacity(self.txs.len());
        for (op, tx) in self.ops.drain(..).zip(self.txs.drain(..)) {
            if tx.as_ref().is_none_or(|t| !t.is_closed()) {
                keep_ops.push(op);
                keep_txs.push(tx);
            }
        }
        self.ops = keep_ops;
        self.txs = keep_txs;
    }

    fn split_half(mut self) -> (Self, Self) {
        let mid = self.ops.len() / 2;
        let right_ops = self.ops.split_off(mid);
        let right_txs = self.txs.split_off(mid);
        (
            self,
            Self {
                ops: right_ops,
                txs: right_txs,
            },
        )
    }

    fn fail_all(self, error: Error) {
        for tx in self.txs.into_iter().flatten() {
            let _ = tx.send(Err(error.clone()));
        }
    }
}

struct AsyncBatchState {
    /// Conservation invariant: `inflight == active_workers + ready_batches.len()`
    /// and `inflight <= max_inflight`.
    inflight: usize,
    /// Persistent worker tasks currently alive (`<= max_inflight`).
    workers: usize,
    /// Pre-drained batches handed off to parked persistent workers without
    /// spawning a new task per batch.
    ready_batches: VecDeque<BatchChunk>,
    /// Operations queued behind saturated in-flight waves for coalescing.
    pending: VecDeque<PendingOp>,
    /// Set true when the last [`AsyncMetaBatcher`] handle is dropped so parked
    /// workers exit cleanly with zero leaked tasks.
    closed: bool,
}

struct AsyncBatcherInner {
    backend: AsyncBatchBackend,
    max_inflight: usize,
    max_items: usize,
    max_bytes: usize,
    max_pending: usize,
    state: Mutex<AsyncBatchState>,
    work_notify: Notify,
    batches_sent: AtomicU64,
    items_submitted: AtomicU64,
    items_coalesced: AtomicU64,
    workers_spawned: AtomicU64,
}

/// RAII lifetime guard for a persistent worker task. On normal shutdown
/// (`exited = true`) it is a no-op; on executor panic, task abort, or runtime
/// teardown before first poll it releases `workers`/`inflight`, wakes any
/// surviving peer worker, or fails stranded waiters if no worker remains.
struct WorkerGuard {
    inner: Arc<AsyncBatcherInner>,
    active: bool,
    exited: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.exited {
            return;
        }
        let mut stranded_ready = VecDeque::new();
        let mut stranded_pending = VecDeque::new();
        let mut wake_peer = false;
        {
            let mut state = self.inner.lock();
            if self.active {
                state.inflight = state.inflight.saturating_sub(1);
            }
            state.workers = state.workers.saturating_sub(1);
            if state.workers == 0 {
                stranded_ready = std::mem::take(&mut state.ready_batches);
                stranded_pending = std::mem::take(&mut state.pending);
                state.inflight = 0;
            } else if !state.ready_batches.is_empty() || !state.pending.is_empty() {
                wake_peer = true;
            }
        }
        if wake_peer {
            self.inner.work_notify.notify_one();
        }
        if !stranded_ready.is_empty() || !stranded_pending.is_empty() {
            let error = Error::new(libc::EIO, "async metadata batch worker terminated");
            for chunk in stranded_ready {
                chunk.fail_all(error.clone());
            }
            for item in stranded_pending {
                if let Some(tx) = item.tx {
                    let _ = tx.send(Err(error.clone()));
                }
            }
        }
    }
}

impl AsyncBatcherInner {
    fn lock(&self) -> MutexGuard<'_, AsyncBatchState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn shutdown(&self) {
        {
            let mut state = self.lock();
            state.closed = true;
        }
        self.work_notify.notify_waiters();
    }

    /// Drain up to `max_items` / `max_bytes` live operations from `state.pending`.
    /// Callers that already dropped their receiver before dispatch are skipped
    /// so we never execute abandoned mutations or leak `CreateOpen` handles.
    fn drain_batch_locked(&self, state: &mut AsyncBatchState) -> BatchChunk {
        if state.pending.is_empty() {
            return BatchChunk {
                ops: Vec::new(),
                txs: Vec::new(),
            };
        }
        let cap = state.pending.len().min(self.max_items);
        let mut ops = Vec::with_capacity(cap);
        let mut txs = Vec::with_capacity(cap);
        let mut bytes = 0usize;
        while ops.len() < self.max_items {
            let Some(front) = state.pending.front() else {
                break;
            };
            if front.is_abandoned() {
                let _ = state.pending.pop_front();
                continue;
            }
            let size = front.op.estimated_len();
            if !ops.is_empty() && bytes + size > self.max_bytes {
                break;
            }
            bytes += size;
            let item = state.pending.pop_front().expect("front checked");
            ops.push(item.op);
            txs.push(item.tx);
        }
        if state.pending.is_empty() && state.pending.capacity() > 1024 {
            state.pending.shrink_to(256);
        }
        BatchChunk { ops, txs }
    }

    fn spawn_worker(self: &Arc<Self>, handle: &tokio::runtime::Handle, initial_batch: BatchChunk) {
        let guard = WorkerGuard {
            inner: Arc::clone(self),
            active: true,
            exited: false,
        };
        self.workers_spawned.fetch_add(1, Ordering::Relaxed);
        handle.spawn(async move {
            Self::run_persistent_worker(guard, initial_batch).await;
        });
    }

    async fn dispatch_batch(&self, first: BatchChunk) {
        // Keep the common (non-E2BIG) path free of VecDeque heap allocations.
        let mut overflow: VecDeque<BatchChunk> = VecDeque::new();
        let mut current = Some(first);
        while let Some(mut chunk) = current.take().or_else(|| overflow.pop_front()) {
            chunk.retain_live();
            if chunk.is_empty() {
                continue;
            }
            let len = chunk.len();
            self.batches_sent.fetch_add(1, Ordering::Relaxed);
            match self.backend.execute(&mut chunk.ops).await {
                Ok(outcomes) if outcomes.len() == len => {
                    if len > 1 {
                        self.items_coalesced
                            .fetch_add((len - 1) as u64, Ordering::Relaxed);
                    }
                    let mut leaked_fhs: Vec<u64> = Vec::new();
                    for (tx, (outcome, server_gen)) in chunk.txs.into_iter().zip(outcomes) {
                        if let Some(tx) = tx {
                            let leaked_fh = if outcome.errno == 0 && outcome.fh != 0 {
                                outcome.fh
                            } else {
                                0
                            };
                            if tx.send(Ok((outcome, server_gen))).is_err() && leaked_fh != 0 {
                                leaked_fhs.push(leaked_fh);
                            }
                        }
                    }
                    if !leaked_fhs.is_empty() {
                        // P1-05 (#2): caller cancelled while `CreateOpen` (or handle-opening
                        // op) was already in flight on the server. Enqueue compensating
                        // `MetaOp::Close { fh }` cleanups so server handles never leak.
                        let wake_peer = {
                            let mut state = self.lock();
                            for fh in leaked_fhs {
                                state.pending.push_back(PendingOp {
                                    op: MetaOp::Close { fh },
                                    tx: None,
                                });
                            }
                            state.inflight < state.workers
                        };
                        if wake_peer {
                            self.work_notify.notify_one();
                        }
                    }
                }
                Ok(outcomes) => {
                    let error = Error::new(
                        libc::EPROTO,
                        format!(
                            "metadata batch reply count mismatch: expected {len}, got {}",
                            outcomes.len()
                        ),
                    );
                    chunk.fail_all(error);
                }
                Err(error) if error.code == libc::E2BIG && len > 1 => {
                    // Server rejects E2BIG before executing any item, so splitting
                    // preserves exact-once semantics and FIFO order.
                    let (left, right) = chunk.split_half();
                    overflow.push_front(right);
                    current = Some(left);
                }
                Err(error) => {
                    chunk.fail_all(error);
                }
            }
        }
    }

    async fn run_persistent_worker(mut guard: WorkerGuard, initial_batch: BatchChunk) {
        let mut current_batch = Some(initial_batch);
        loop {
            if let Some(batch) = current_batch.take() {
                guard.inner.dispatch_batch(batch).await;
            }

            let notified = guard.inner.work_notify.notified();
            tokio::pin!(notified);
            let (next_batch, wake_peer, already_notified) = {
                let mut state = guard.inner.lock();
                if let Some(batch) = state.ready_batches.pop_front() {
                    // Taking a pre-claimed batch: if we were already executing,
                    // our finished batch releases its slot while we take over
                    // this batch's reserved slot (net inflight -= 1); if we
                    // just woke up idle, we adopt its reserved slot (net 0).
                    if guard.active {
                        state.inflight = state.inflight.saturating_sub(1);
                    } else {
                        guard.active = true;
                    }
                    let wake = !state.ready_batches.is_empty()
                        || (!state.pending.is_empty() && state.inflight < state.workers);
                    (Some(batch), wake, false)
                } else {
                    let batch = guard.inner.drain_batch_locked(&mut state);
                    if !batch.is_empty() {
                        if !guard.active {
                            state.inflight += 1;
                            guard.active = true;
                        }
                        let wake = !state.pending.is_empty() && state.inflight < state.workers;
                        (Some(batch), wake, false)
                    } else {
                        if guard.active {
                            state.inflight = state.inflight.saturating_sub(1);
                            guard.active = false;
                        }
                        if state.closed {
                            state.workers = state.workers.saturating_sub(1);
                            guard.exited = true;
                            return;
                        }
                        // Register on `work_notify` while still holding `state`
                        // so no concurrent `submit` or `shutdown` notification
                        // can race past us and be lost.
                        let already = notified.as_mut().enable();
                        (None, false, already)
                    }
                }
            };

            if wake_peer {
                guard.inner.work_notify.notify_one();
            }
            if let Some(batch) = next_batch {
                current_batch = Some(batch);
                continue;
            }
            if already_notified {
                continue;
            }
            notified.await;
        }
    }
}

struct AsyncBatcherLifetime {
    inner: Arc<AsyncBatcherInner>,
}

impl Drop for AsyncBatcherLifetime {
    fn drop(&mut self) {
        self.inner.shutdown();
    }
}

/// High-throughput, cancel-safe async metadata coalescer (`MetadataBatch`).
///
/// Uses zero-timer double-buffered leader-follower coalescing backed by a lazy
/// pool of persistent worker tasks (at most `max_inflight` tasks spawned once
/// on demand, parked on a `tokio::sync::Notify` between bursts, and shut down
/// cleanly when the last `AsyncMetaBatcher` handle drops):
/// - When `inflight < max_inflight`, an arriving `submit` immediately drains up
///   to `max_items` / `max_bytes` and hands the batch to a persistent worker so
///   solo or low-concurrency callers pay zero artificial delay and zero
///   per-batch `tokio::spawn` overhead.
/// - When `inflight == max_inflight`, concurrent callers queue in `pending` and
///   coalesce into multi-item batches drained immediately as active workers
///   complete their RPCs.
/// - Because RPCs run on persistent worker tasks, dropping a caller's `submit`
///   future (e.g., Linux FUSE `INTERRUPT`) is 100% cancel-safe and never aborts
///   sibling callers sharing the same in-flight batch.
#[derive(Clone)]
pub struct AsyncMetaBatcher {
    handle: Arc<AsyncBatcherLifetime>,
}

impl std::fmt::Debug for AsyncMetaBatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        let inner = &self.handle.inner;
        f.debug_struct("AsyncMetaBatcher")
            .field("max_inflight", &inner.max_inflight)
            .field("max_items", &inner.max_items)
            .field("max_bytes", &inner.max_bytes)
            .field("max_pending", &inner.max_pending)
            .field("stats", &stats)
            .finish()
    }
}

impl AsyncMetaBatcher {
    /// Construct an async batcher backed by `client` with the frozen item/byte
    /// bounds (`MAX_BATCH_ITEMS = 64`, `MAX_BATCH_BYTES = 256 KiB`) and the
    /// requested `max_inflight` concurrency cap (clamped to `>= 1`).
    pub fn new(client: Arc<FuseClient>, max_inflight: usize) -> Self {
        Self::with_limits(client, max_inflight, MAX_BATCH_ITEMS, MAX_BATCH_BYTES)
    }

    /// Construct an async batcher using [`DEFAULT_ASYNC_MAX_INFLIGHT`] (`4`),
    /// [`MAX_BATCH_ITEMS`] (`64`), and [`MAX_BATCH_BYTES`] (`256 KiB`).
    pub fn with_default_inflight(client: Arc<FuseClient>) -> Self {
        Self::new(client, DEFAULT_ASYNC_MAX_INFLIGHT)
    }

    /// Construct an async batcher with explicit `max_inflight`, `max_items`, and
    /// `max_bytes` bounds (clamped within the frozen protocol ceilings) and
    /// [`DEFAULT_ASYNC_MAX_PENDING`] pending-queue cap.
    pub fn with_limits(
        client: Arc<FuseClient>,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
    ) -> Self {
        Self::with_pending_limit(
            client,
            max_inflight,
            max_items,
            max_bytes,
            DEFAULT_ASYNC_MAX_PENDING,
        )
    }

    /// Construct an async batcher with explicit `max_inflight`, `max_items`,
    /// `max_bytes`, and `max_pending` queue cap (`>= 1`).
    pub fn with_pending_limit(
        client: Arc<FuseClient>,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
        max_pending: usize,
    ) -> Self {
        Self::from_backend(
            AsyncBatchBackend::Fuse(client),
            max_inflight,
            max_items,
            max_bytes,
            max_pending,
        )
    }

    /// Construct an async batcher backed by a custom [`AsyncMetaExecutor`] or
    /// async closure (`Fn(Vec<MetaOp>) -> impl Future<Output = Result<Vec<MetaOutcome>>>`).
    pub fn with_executor<E: AsyncMetaExecutor>(
        executor: E,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
    ) -> Self {
        Self::with_arc_executor(Arc::new(executor), max_inflight, max_items, max_bytes)
    }

    /// Construct an async batcher backed by a custom [`AsyncMetaExecutor`] and
    /// explicit `max_pending` cap.
    pub fn with_executor_and_pending<E: AsyncMetaExecutor>(
        executor: E,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
        max_pending: usize,
    ) -> Self {
        Self::with_arc_executor_and_pending(
            Arc::new(executor),
            max_inflight,
            max_items,
            max_bytes,
            max_pending,
        )
    }

    /// Construct an async batcher backed by a shared `Arc<dyn AsyncMetaExecutor>`.
    pub fn with_arc_executor(
        executor: Arc<dyn AsyncMetaExecutor>,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
    ) -> Self {
        Self::with_arc_executor_and_pending(
            executor,
            max_inflight,
            max_items,
            max_bytes,
            DEFAULT_ASYNC_MAX_PENDING,
        )
    }

    /// Construct an async batcher backed by a shared `Arc<dyn AsyncMetaExecutor>`
    /// and explicit `max_pending` cap.
    pub fn with_arc_executor_and_pending(
        executor: Arc<dyn AsyncMetaExecutor>,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
        max_pending: usize,
    ) -> Self {
        Self::from_backend(
            AsyncBatchBackend::Custom(executor),
            max_inflight,
            max_items,
            max_bytes,
            max_pending,
        )
    }

    fn from_backend(
        backend: AsyncBatchBackend,
        max_inflight: usize,
        max_items: usize,
        max_bytes: usize,
        max_pending: usize,
    ) -> Self {
        let inner = Arc::new(AsyncBatcherInner {
            backend,
            max_inflight: max_inflight.max(1),
            max_items: max_items.clamp(1, MAX_BATCH_ITEMS),
            max_bytes: max_bytes.clamp(1, MAX_BATCH_BYTES),
            max_pending: max_pending.max(1),
            state: Mutex::new(AsyncBatchState {
                inflight: 0,
                workers: 0,
                ready_batches: VecDeque::new(),
                pending: VecDeque::new(),
                closed: false,
            }),
            work_notify: Notify::new(),
            batches_sent: AtomicU64::new(0),
            items_submitted: AtomicU64::new(0),
            items_coalesced: AtomicU64::new(0),
            workers_spawned: AtomicU64::new(0),
        });
        Self {
            handle: Arc::new(AsyncBatcherLifetime { inner }),
        }
    }

    pub fn max_inflight(&self) -> usize {
        self.handle.inner.max_inflight
    }

    pub fn max_items(&self) -> usize {
        self.handle.inner.max_items
    }

    pub fn max_bytes(&self) -> usize {
        self.handle.inner.max_bytes
    }

    pub fn max_pending(&self) -> usize {
        self.handle.inner.max_pending
    }

    pub fn batches_sent(&self) -> u64 {
        self.handle.inner.batches_sent.load(Ordering::Relaxed)
    }

    pub fn items_submitted(&self) -> u64 {
        self.handle.inner.items_submitted.load(Ordering::Relaxed)
    }

    pub fn items_coalesced(&self) -> u64 {
        self.handle.inner.items_coalesced.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn workers_spawned(&self) -> u64 {
        self.handle.inner.workers_spawned.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn live_workers(&self) -> usize {
        self.handle.inner.lock().workers
    }

    #[cfg(test)]
    fn inner_weak(&self) -> std::sync::Weak<AsyncBatcherInner> {
        Arc::downgrade(&self.handle.inner)
    }

    pub fn stats(&self) -> AsyncMetaBatchStats {
        let state = self.handle.inner.lock();
        AsyncMetaBatchStats {
            batches_sent: self.batches_sent(),
            items_submitted: self.items_submitted(),
            items_coalesced: self.items_coalesced(),
            inflight: state.inflight,
            pending: state.pending.len(),
        }
    }

    /// Submit one metadata operation and await its per-item outcome.
    ///
    /// 100% cancel-safe: dropping the returned future never aborts the
    /// worker batch RPC or fails sibling callers. Returns `EAGAIN` if
    /// `pending` is already saturated at `max_pending` while all in-flight
    /// waves are busy.
    pub async fn submit(&self, op: MetaOp) -> Result<MetaOutcome> {
        self.submit_with_gen(op).await.map(|(outcome, _)| outcome)
    }

    /// Submit one metadata operation and await both its [`MetaOutcome`] and the
    /// server-authoritative monotonic inode generation from `pb::Stat.generation`
    /// (`0` when no stat was returned or the backend did not supply one).
    pub async fn submit_with_gen(&self, op: MetaOp) -> Result<(MetaOutcome, u64)> {
        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::new(libc::EIO, "async metadata batcher requires a Tokio runtime"))?;
        let (tx, rx) = oneshot::channel();
        let inner = &self.handle.inner;
        let (spawn_batch, should_notify) = {
            let mut state = inner.lock();
            if state.pending.len() >= inner.max_pending {
                state.pending.retain(|item| !item.is_abandoned());
            }
            if state.pending.len() >= inner.max_pending && state.inflight >= inner.max_inflight {
                return Err(Error::new(
                    libc::EAGAIN,
                    "async metadata batcher pending queue full",
                ));
            }
            state.pending.push_back(PendingOp { op, tx: Some(tx) });
            if state.inflight < inner.max_inflight {
                let batch = inner.drain_batch_locked(&mut state);
                if batch.is_empty() {
                    (None, false)
                } else {
                    state.inflight += 1;
                    if state.workers < state.inflight {
                        state.workers += 1;
                        (Some(batch), false)
                    } else {
                        state.ready_batches.push_back(batch);
                        (None, true)
                    }
                }
            } else {
                (None, false)
            }
        };
        inner.items_submitted.fetch_add(1, Ordering::Relaxed);
        if let Some(batch) = spawn_batch {
            inner.spawn_worker(&handle, batch);
        } else if should_notify {
            inner.work_notify.notify_one();
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => Err(Error::new(libc::EIO, "async metadata batch worker terminated")),
        }
    }

    /// Enqueue a cohort of operations under one lock so they pack into as few
    /// `MetadataBatch` RPCs as possible (up to `max_inflight` concurrent waves),
    /// then await every item's outcome in submission order. Items that cannot
    /// fit within `max_pending` once all in-flight waves are busy receive
    /// `EAGAIN` immediately rather than growing `pending` unboundedly.
    pub async fn submit_many(&self, ops: Vec<MetaOp>) -> Vec<Result<MetaOutcome>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let handle = match tokio::runtime::Handle::try_current() {
            Ok(handle) => handle,
            Err(_) => {
                let err = Error::new(libc::EIO, "async metadata batcher requires a Tokio runtime");
                return vec![Err(err); ops.len()];
            }
        };
        enum SubmitSlot {
            Pending(oneshot::Receiver<Result<(MetaOutcome, u64)>>),
            Rejected(Error),
        }
        let inner = &self.handle.inner;
        let mut slots = Vec::with_capacity(ops.len());
        let mut to_spawn = Vec::new();
        let mut notify_count = 0usize;
        let mut accepted = 0u64;
        {
            let mut state = inner.lock();
            if state.pending.len().saturating_add(ops.len()) > inner.max_pending {
                state.pending.retain(|item| !item.is_abandoned());
            }
            for op in ops {
                if state.pending.len() >= inner.max_pending && state.inflight < inner.max_inflight {
                    let batch = inner.drain_batch_locked(&mut state);
                    if !batch.is_empty() {
                        state.inflight += 1;
                        if state.workers < state.inflight {
                            state.workers += 1;
                            to_spawn.push(batch);
                        } else {
                            state.ready_batches.push_back(batch);
                            notify_count += 1;
                        }
                    }
                }
                if state.pending.len() >= inner.max_pending {
                    slots.push(SubmitSlot::Rejected(Error::new(
                        libc::EAGAIN,
                        "async metadata batcher pending queue full",
                    )));
                    continue;
                }
                let (tx, rx) = oneshot::channel();
                state.pending.push_back(PendingOp { op, tx: Some(tx) });
                slots.push(SubmitSlot::Pending(rx));
                accepted += 1;
                if state.inflight < inner.max_inflight && state.pending.len() >= inner.max_items {
                    let batch = inner.drain_batch_locked(&mut state);
                    if !batch.is_empty() {
                        state.inflight += 1;
                        if state.workers < state.inflight {
                            state.workers += 1;
                            to_spawn.push(batch);
                        } else {
                            state.ready_batches.push_back(batch);
                            notify_count += 1;
                        }
                    }
                }
            }
            while state.inflight < inner.max_inflight {
                let batch = inner.drain_batch_locked(&mut state);
                if batch.is_empty() {
                    break;
                }
                state.inflight += 1;
                if state.workers < state.inflight {
                    state.workers += 1;
                    to_spawn.push(batch);
                } else {
                    state.ready_batches.push_back(batch);
                    notify_count += 1;
                }
            }
        }
        if accepted > 0 {
            inner.items_submitted.fetch_add(accepted, Ordering::Relaxed);
        }
        for batch in to_spawn {
            inner.spawn_worker(&handle, batch);
        }
        for _ in 0..notify_count {
            inner.work_notify.notify_one();
        }
        let mut out = Vec::with_capacity(slots.len());
        for slot in slots {
            out.push(match slot {
                SubmitSlot::Pending(rx) => match rx.await {
                    Ok(result) => result.map(|(outcome, _)| outcome),
                    Err(_) => Err(Error::new(libc::EIO, "async metadata batch worker terminated")),
                },
                SubmitSlot::Rejected(err) => Err(err),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::time::{Duration, Instant};

    fn ops() -> Vec<MetaOp> {
        vec![
            MetaOp::CreateOpen {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o644,
                flags: 0,
                uid: 0,
                gid: 0,
            },
            MetaOp::Mkdir {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o755,
                uid: 0,
                gid: 0,
            },
            MetaOp::Mknod {
                parent: u64::MAX,
                name: vec![b'n'; 255],
                mode: 0o600,
                rdev: u64::MAX,
                uid: Some(u32::MAX),
                gid: Some(u32::MAX),
            },
            MetaOp::Mknod {
                parent: 1,
                name: vec![b'n'; 255],
                mode: 0o600,
                rdev: 0,
                uid: None,
                gid: None,
            },
            // A3-34: a near-PATH_MAX target must be charged to the envelope.
            MetaOp::Symlink {
                parent: u64::MAX,
                name: b"s".to_vec(),
                target: vec![b't'; 4095],
                uid: Some(u32::MAX),
                gid: Some(u32::MAX),
            },
            MetaOp::Symlink {
                parent: 1,
                name: b"s".to_vec(),
                target: b"t".to_vec(),
                uid: None,
                gid: None,
            },
            MetaOp::Unlink {
                parent: 1,
                name: vec![b'n'; 255],
                directory: true,
            },
            MetaOp::Rename {
                old_parent: 1,
                old_name: vec![b'a'; 255],
                new_parent: 2,
                new_name: vec![b'b'; 255],
                flags: 0,
            },
            MetaOp::Link {
                ino: 3,
                new_parent: 1,
                new_name: vec![b'n'; 255],
            },
            MetaOp::SetAttr {
                ino: 3,
                fh: 4,
                valid: 7,
                mode: 0o644,
                uid: 0,
                gid: 0,
                size: u64::MAX,
                atime_ns: u64::MAX,
                mtime_ns: u64::MAX,
            },
            MetaOp::Close { fh: 9 },
        ]
    }

    // The estimate is documented as a conservative per-item envelope; it must
    // never be smaller than the wire encoding, or the server's 256 KiB check
    // rejects a batch the client believed was in bounds.
    #[test]
    fn estimated_len_upper_bounds_every_encoded_op() {
        for op in ops() {
            let encoded = op.to_pb(0).encoded_len();
            assert!(
                op.estimated_len() >= encoded,
                "{op:?}: estimate {} < encoded {encoded}",
                op.estimated_len()
            );
        }
    }

    #[test]
    fn symlink_target_counts_toward_the_batch_bound() {
        let target = vec![b't'; 4095];
        let op = MetaOp::Symlink {
            parent: 1,
            name: b"s".to_vec(),
            target: target.clone(),
            uid: Some(1000),
            gid: Some(1000),
        };
        assert!(op.estimated_len() >= ITEM_BASE_BYTES + 3 * target.len());
        // 64 such symlinks (the frozen item cap) must no longer pass the
        // client-side byte bound: their wire size exceeds MAX_BATCH_BYTES.
        assert!(op.estimated_len() * MAX_BATCH_ITEMS > MAX_BATCH_BYTES);
    }

    // P2-3: a panic inside `MetaBatcher::drain` must release `state.inflight`
    // via RAII and fail any stranded queued waiters instead of deadlocking.
    #[test]
    fn drain_panic_releases_leader_slot_and_unblocks_waiters() {
        let client = Arc::new(
            FuseClient::connect(
                "127.0.0.1:1",
                String::new(),
                1,
                2,
                std::time::Duration::from_secs(1),
            )
            .unwrap(),
        );
        let batcher = MetaBatcher::with_inflight(client, 1);

        let (tx1, rx1) = mpsc::sync_channel(1);
        let (tx2, rx2) = mpsc::sync_channel(1);
        let mut tx2 = Some(tx2);
        {
            let mut state = batcher.lock();
            state.queue.push_back((MetaOp::Close { fh: 1 }, tx1));
            state.inflight = 1;
        }

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            batcher.drain_with(|_batch| {
                // Simulate another waiter enqueuing while the sole leader is
                // mid-dispatch, right before the leader panics.
                let mut state = batcher.lock();
                state
                    .queue
                    .push_back((MetaOp::Close { fh: 2 }, tx2.take().unwrap()));
                drop(state);
                panic!("simulated dispatch panic");
            });
        }));
        assert!(panicked.is_err());

        // Leader slot was released and queue was drained.
        {
            let state = batcher.lock();
            assert_eq!(state.inflight, 0, "leader slot leaked after panic");
            assert!(state.queue.is_empty(), "stranded waiters remained queued");
        }
        // In-flight batch waiter gets channel disconnect, stranded queued
        // waiter receives explicit EIO — neither deadlocks.
        assert!(rx1.recv().is_err());
        let stranded = rx2.recv().expect("stranded waiter must be woken").unwrap_err();
        assert_eq!(stranded.code, libc::EIO);

        // Subsequent draining still works normally because `inflight` is 0.
        let (tx3, rx3) = mpsc::sync_channel(1);
        {
            let mut state = batcher.lock();
            state.queue.push_back((MetaOp::Close { fh: 3 }, tx3));
            state.inflight = 1;
        }
        batcher.drain_with(|batch| {
            for (_, sender) in batch {
                let _ = sender.send(Ok(MetaOutcome {
                    errno: 0,
                    message: String::new(),
                    stat: None,
                    fh: 0,
                    created: false,
                }));
            }
        });
        assert_eq!(rx3.recv().unwrap().unwrap().errno, 0);
        assert_eq!(batcher.lock().inflight, 0);
    }

    fn ok_outcome(fh: u64, created: bool) -> MetaOutcome {
        MetaOutcome {
            errno: 0,
            message: String::new(),
            stat: None,
            fh,
            created,
        }
    }

    // Test 1: Single op passes through with zero artificial timer delay (< 1ms in mock).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_single_op_has_zero_timer_delay() {
        let batcher = AsyncMetaBatcher::with_executor(
            |ops: Vec<MetaOp>| async move {
                Ok(ops
                    .into_iter()
                    .map(|op| match op {
                        MetaOp::Close { fh } => ok_outcome(fh, false),
                        _ => ok_outcome(0, false),
                    })
                    .collect())
            },
            DEFAULT_ASYNC_MAX_INFLIGHT,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        // Warm Tokio scheduler, then measure solo op latency.
        let warm = batcher.submit(MetaOp::Close { fh: 1 }).await.unwrap();
        assert_eq!(warm.fh, 1);

        let started = Instant::now();
        let outcome = batcher.submit(MetaOp::Close { fh: 42 }).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(outcome.errno, 0);
        assert_eq!(outcome.fh, 42);
        assert!(
            elapsed < Duration::from_millis(1),
            "single op must pass through without timer delay; took {elapsed:?}"
        );
        let stats = batcher.stats();
        assert_eq!(stats.batches_sent, 2);
        assert_eq!(stats.items_submitted, 2);
        assert_eq!(stats.items_coalesced, 0);
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.pending, 0);
    }

    // Test 2a: 64+ concurrent ops coalesce into multi-item batches respecting
    // `max_inflight` and `max_items`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn async_batcher_coalesces_concurrent_ops_respecting_inflight_and_item_caps() {
        const MAX_INFLIGHT: usize = 4;
        const QUEUED_BURST: usize = 130;
        const TOTAL: usize = MAX_INFLIGHT + QUEUED_BURST;

        let gate = Arc::new(Notify::new());
        let gate_open = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let peak_inflight = Arc::new(AtomicUsize::new(0));
        let batch_sizes = Arc::new(Mutex::new(Vec::<usize>::new()));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let gate = Arc::clone(&gate);
                let gate_open = Arc::clone(&gate_open);
                let active = Arc::clone(&active);
                let peak_inflight = Arc::clone(&peak_inflight);
                let batch_sizes = Arc::clone(&batch_sizes);
                move |ops: Vec<MetaOp>| {
                    let gate = Arc::clone(&gate);
                    let gate_open = Arc::clone(&gate_open);
                    let active = Arc::clone(&active);
                    let peak_inflight = Arc::clone(&peak_inflight);
                    let batch_sizes = Arc::clone(&batch_sizes);
                    async move {
                        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                        peak_inflight.fetch_max(cur, Ordering::AcqRel);
                        batch_sizes.lock().unwrap().push(ops.len());
                        while !gate_open.load(Ordering::Acquire) {
                            gate.notified().await;
                        }
                        let results = ops
                            .into_iter()
                            .map(|op| match op {
                                MetaOp::Close { fh } => ok_outcome(fh, false),
                                _ => ok_outcome(0, false),
                            })
                            .collect();
                        active.fetch_sub(1, Ordering::AcqRel);
                        Ok(results)
                    }
                }
            },
            MAX_INFLIGHT,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        // Saturate all 4 in-flight slots first so subsequent callers queue up.
        let mut tasks = Vec::with_capacity(TOTAL);
        for i in 0..MAX_INFLIGHT {
            let b = batcher.clone();
            tasks.push(tokio::spawn(async move {
                b.submit(MetaOp::Close { fh: 1000 + i as u64 }).await
            }));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while active.load(Ordering::Acquire) < MAX_INFLIGHT {
            assert!(Instant::now() < deadline, "timed out filling inflight slots");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Launch 130 concurrent ops while all 4 slots are busy; they must coalesce
        // into multi-item batches capped at MAX_BATCH_ITEMS (64).
        for i in MAX_INFLIGHT..TOTAL {
            let b = batcher.clone();
            tasks.push(tokio::spawn(async move {
                b.submit(MetaOp::Close { fh: 1000 + i as u64 }).await
            }));
        }
        while batcher.stats().pending < QUEUED_BURST {
            assert!(Instant::now() < deadline, "timed out queueing burst ops");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Release the gate and await all 134 results.
        gate_open.store(true, Ordering::Release);
        gate.notify_waiters();

        for (i, task) in tasks.into_iter().enumerate() {
            let outcome = task.await.unwrap().unwrap();
            assert_eq!(outcome.errno, 0);
            assert_eq!(outcome.fh, 1000 + i as u64);
        }

        let observed_peak = peak_inflight.load(Ordering::Acquire);
        assert!(
            observed_peak <= MAX_INFLIGHT,
            "inflight exceeded max_inflight: {observed_peak} > {MAX_INFLIGHT}"
        );
        let sizes = batch_sizes.lock().unwrap().clone();
        assert!(
            sizes.iter().all(|&n| (1..=MAX_BATCH_ITEMS).contains(&n)),
            "every batch must respect MAX_BATCH_ITEMS: {sizes:?}"
        );
        assert!(
            sizes.contains(&MAX_BATCH_ITEMS),
            "expected at least one full 64-item coalesced batch: {sizes:?}"
        );
        // 4 initial solo waves + ceil(130 / 64) = 3 coalesced waves = 7 total RPCs.
        assert!(
            sizes.len() <= MAX_INFLIGHT + 3,
            "expected tight coalescing (<= 7 batches), got {}: {sizes:?}",
            sizes.len()
        );
        let stats = batcher.stats();
        assert_eq!(stats.items_submitted, TOTAL as u64);
        assert_eq!(stats.batches_sent, sizes.len() as u64);
        assert_eq!(
            stats.batches_sent + stats.items_coalesced,
            stats.items_submitted
        );
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.pending, 0);
    }

    // Test 2b: Coalescing strictly respects `max_bytes` (256 KiB ceiling & custom cap).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_respects_max_bytes_bound() {
        // Each symlink with 2000-byte target has estimated_len >= 6128 bytes.
        // With max_bytes = 20_000, at most 3 items fit per batch.
        const MAX_BYTES: usize = 20_000;
        let observed_bytes = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let observed_bytes = Arc::clone(&observed_bytes);
                move |ops: Vec<MetaOp>| {
                    let observed_bytes = Arc::clone(&observed_bytes);
                    async move {
                        let est: usize = ops.iter().map(MetaOp::estimated_len).sum();
                        observed_bytes.lock().unwrap().push((ops.len(), est));
                        Ok((0..ops.len()).map(|i| ok_outcome(i as u64 + 1, false)).collect())
                    }
                }
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BYTES,
        );

        let batch_ops: Vec<MetaOp> = (0..10)
            .map(|i| MetaOp::Symlink {
                parent: 1,
                name: format!("l{i}").into_bytes(),
                target: vec![b'x'; 2000],
                uid: Some(1000),
                gid: Some(1000),
            })
            .collect();
        let results = batcher.submit_many(batch_ops).await;
        assert_eq!(results.len(), 10);
        for res in results {
            assert_eq!(res.unwrap().errno, 0);
        }

        let batches = observed_bytes.lock().unwrap().clone();
        assert_eq!(batches.len(), 4, "10 items at 3/batch => 4 batches: {batches:?}");
        for (count, est) in &batches {
            assert!(*count <= 3, "batch exceeded byte-derived item cap: {batches:?}");
            assert!(*est <= MAX_BYTES, "batch exceeded max_bytes: {est} > {MAX_BYTES}");
        }
        assert_eq!(batcher.stats().inflight, 0);
    }

    // Test 2c: Batch-level E2BIG cleanly binary-splits while preserving FIFO order,
    // and single-item E2BIG surfaces without looping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_splits_on_e2big_and_preserves_order() {
        let dispatched_order = Arc::new(Mutex::new(Vec::<u64>::new()));
        let batcher = AsyncMetaBatcher::with_executor(
            {
                let dispatched_order = Arc::clone(&dispatched_order);
                move |ops: Vec<MetaOp>| {
                    let dispatched_order = Arc::clone(&dispatched_order);
                    async move {
                        if ops.len() > 2 {
                            return Err(Error::new(libc::E2BIG, "synthetic batch limit"));
                        }
                        let mut out = Vec::with_capacity(ops.len());
                        for op in ops {
                            if let MetaOp::Close { fh } = op {
                                if fh == 9999 {
                                    return Err(Error::new(libc::E2BIG, "single item too large"));
                                }
                                dispatched_order.lock().unwrap().push(fh);
                                out.push(ok_outcome(fh, false));
                            }
                        }
                        Ok(out)
                    }
                }
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        let batch_ops: Vec<MetaOp> = (1..=7).map(|fh| MetaOp::Close { fh }).collect();
        let results = batcher.submit_many(batch_ops).await;
        for (idx, res) in results.into_iter().enumerate() {
            assert_eq!(res.unwrap().fh, idx as u64 + 1);
        }
        assert_eq!(*dispatched_order.lock().unwrap(), vec![1, 2, 3, 4, 5, 6, 7]);

        // Single oversized item returns E2BIG directly without infinite splitting.
        let err = batcher.submit(MetaOp::Close { fh: 9999 }).await.unwrap_err();
        assert_eq!(err.code, libc::E2BIG);
    }

    // Test 3: Per-item errno isolation (one item fails with EEXIST/ENOENT, siblings succeed).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_isolates_per_item_errnos() {
        let batcher = AsyncMetaBatcher::with_executor(
            |ops: Vec<MetaOp>| async move {
                assert_eq!(ops.len(), 4, "cohort must travel in one batch");
                Ok(ops
                    .into_iter()
                    .map(|op| match op {
                        MetaOp::Mkdir { name, .. } if name == b"exists" => MetaOutcome {
                            errno: libc::EEXIST,
                            message: "already exists".into(),
                            stat: None,
                            fh: 0,
                            created: false,
                        },
                        MetaOp::Unlink { name, .. } if name == b"missing" => MetaOutcome {
                            errno: libc::ENOENT,
                            message: "no such file".into(),
                            stat: None,
                            fh: 0,
                            created: false,
                        },
                        MetaOp::CreateOpen { .. } => ok_outcome(77, true),
                        MetaOp::Symlink { .. } => ok_outcome(0, false),
                        _ => unreachable!(),
                    })
                    .collect())
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        let results = batcher
            .submit_many(vec![
                MetaOp::Mkdir {
                    parent: 1,
                    name: b"exists".to_vec(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                },
                MetaOp::CreateOpen {
                    parent: 1,
                    name: b"fresh".to_vec(),
                    mode: 0o644,
                    flags: 0,
                    uid: 1000,
                    gid: 1000,
                },
                MetaOp::Unlink {
                    parent: 1,
                    name: b"missing".to_vec(),
                    directory: false,
                },
                MetaOp::Symlink {
                    parent: 1,
                    name: b"lnk".to_vec(),
                    target: b"/target".to_vec(),
                    uid: Some(1000),
                    gid: Some(1000),
                },
            ])
            .await;

        assert_eq!(results.len(), 4);
        assert_eq!(results[0].as_ref().unwrap().errno, libc::EEXIST);
        let created = results[1].as_ref().unwrap();
        assert_eq!(created.errno, 0);
        assert_eq!(created.fh, 77);
        assert!(created.created);
        assert_eq!(results[2].as_ref().unwrap().errno, libc::ENOENT);
        assert_eq!(results[3].as_ref().unwrap().errno, 0);
        assert_eq!(batcher.batches_sent(), 1);
        assert_eq!(batcher.items_coalesced(), 3);
    }

    // Test 4a: Cancel safety — dropping one caller's future mid-flight MUST NOT
    // abort the in-flight batch or fail sibling callers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_cancel_safe_midflight_drop_preserves_siblings() {
        let wave1_gate = Arc::new(Notify::new());
        let wave1_open = Arc::new(AtomicBool::new(false));
        let wave2_started = Arc::new(Notify::new());
        let wave2_in_rpc = Arc::new(AtomicBool::new(false));
        let wave2_gate = Arc::new(Notify::new());
        let wave2_open = Arc::new(AtomicBool::new(false));
        let call_index = Arc::new(AtomicUsize::new(0));
        let wave2_len = Arc::new(AtomicUsize::new(0));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let wave1_gate = Arc::clone(&wave1_gate);
                let wave1_open = Arc::clone(&wave1_open);
                let wave2_started = Arc::clone(&wave2_started);
                let wave2_in_rpc = Arc::clone(&wave2_in_rpc);
                let wave2_gate = Arc::clone(&wave2_gate);
                let wave2_open = Arc::clone(&wave2_open);
                let call_index = Arc::clone(&call_index);
                let wave2_len = Arc::clone(&wave2_len);
                move |ops: Vec<MetaOp>| {
                    let wave1_gate = Arc::clone(&wave1_gate);
                    let wave1_open = Arc::clone(&wave1_open);
                    let wave2_started = Arc::clone(&wave2_started);
                    let wave2_in_rpc = Arc::clone(&wave2_in_rpc);
                    let wave2_gate = Arc::clone(&wave2_gate);
                    let wave2_open = Arc::clone(&wave2_open);
                    let call_index = Arc::clone(&call_index);
                    let wave2_len = Arc::clone(&wave2_len);
                    async move {
                        let idx = call_index.fetch_add(1, Ordering::AcqRel);
                        if idx == 0 {
                            while !wave1_open.load(Ordering::Acquire) {
                                wave1_gate.notified().await;
                            }
                        } else if idx == 1 {
                            wave2_len.store(ops.len(), Ordering::Release);
                            wave2_in_rpc.store(true, Ordering::Release);
                            wave2_started.notify_waiters();
                            while !wave2_open.load(Ordering::Acquire) {
                                wave2_gate.notified().await;
                            }
                        }
                        Ok(ops
                            .into_iter()
                            .map(|op| match op {
                                MetaOp::Close { fh } => ok_outcome(fh, false),
                                _ => ok_outcome(0, false),
                            })
                            .collect())
                    }
                }
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        // Occupy the single inflight slot with wave 1.
        let w1 = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 1 }).await })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().inflight == 0 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Queue 5 siblings behind wave 1; caller #2 will be aborted mid-flight.
        let mut wave2_tasks = Vec::new();
        for fh in 10..15u64 {
            let b = batcher.clone();
            wave2_tasks.push(tokio::spawn(async move {
                b.submit(MetaOp::Close { fh }).await
            }));
        }
        while batcher.stats().pending < 5 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Release wave 1 so wave 2 (all 5 siblings) enters the RPC together.
        wave1_open.store(true, Ordering::Release);
        wave1_gate.notify_waiters();
        assert_eq!(w1.await.unwrap().unwrap().fh, 1);

        while !wave2_in_rpc.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            wave2_started.notified().await;
        }
        assert_eq!(wave2_len.load(Ordering::Acquire), 5);

        // Cancel caller #2 mid-flight (simulating FUSE INTERRUPT dropping the future).
        let cancelled = wave2_tasks.remove(2);
        cancelled.abort();
        let _ = cancelled.await;

        // Complete wave 2 RPC and verify all 4 surviving siblings succeed cleanly.
        wave2_open.store(true, Ordering::Release);
        wave2_gate.notify_waiters();

        let expected = [10u64, 11, 13, 14];
        for (task, exp_fh) in wave2_tasks.into_iter().zip(expected) {
            let outcome = task.await.unwrap().unwrap();
            assert_eq!(outcome.errno, 0);
            assert_eq!(outcome.fh, exp_fh);
        }
        assert_eq!(batcher.stats().inflight, 0);
        // Subsequent ops still work cleanly.
        assert_eq!(batcher.submit(MetaOp::Close { fh: 99 }).await.unwrap().fh, 99);
    }

    // Test 4b: Pre-dispatch cancellation skips dropped pending ops without sending them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_skips_cancelled_pending_ops_before_dispatch() {
        let gate = Arc::new(Notify::new());
        let open = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::<u64>::new()));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let gate = Arc::clone(&gate);
                let open = Arc::clone(&open);
                let seen = Arc::clone(&seen);
                move |ops: Vec<MetaOp>| {
                    let gate = Arc::clone(&gate);
                    let open = Arc::clone(&open);
                    let seen = Arc::clone(&seen);
                    async move {
                        let fhs: Vec<u64> = ops
                            .iter()
                            .map(|op| match op {
                                MetaOp::Close { fh } => *fh,
                                _ => 0,
                            })
                            .collect();
                        let first = fhs.first().copied() == Some(1);
                        seen.lock().unwrap().extend_from_slice(&fhs);
                        if first {
                            while !open.load(Ordering::Acquire) {
                                gate.notified().await;
                            }
                        }
                        Ok(fhs.into_iter().map(|fh| ok_outcome(fh, false)).collect())
                    }
                }
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        let w1 = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 1 }).await })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().inflight == 0 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let dropped_task = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 2 }).await })
        };
        let live_task = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 3 }).await })
        };
        while batcher.stats().pending < 2 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // Cancel fh=2 BEFORE wave 1 finishes and drains wave 2.
        dropped_task.abort();
        let _ = dropped_task.await;

        open.store(true, Ordering::Release);
        gate.notify_waiters();

        assert_eq!(w1.await.unwrap().unwrap().fh, 1);
        assert_eq!(live_task.await.unwrap().unwrap().fh, 3);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![1, 3],
            "cancelled pending op must be skipped before dispatch"
        );
    }

    // Test 4c: Executor panic releases inflight slot and unblocks stranded waiters.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_executor_panic_unblocks_stranded_waiters_and_recovers() {
        let should_panic = Arc::new(AtomicBool::new(true));
        let entered = Arc::new(AtomicBool::new(false));
        let proceed = Arc::new(Notify::new());
        let go = Arc::new(AtomicBool::new(false));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let should_panic = Arc::clone(&should_panic);
                let entered = Arc::clone(&entered);
                let proceed = Arc::clone(&proceed);
                let go = Arc::clone(&go);
                move |ops: Vec<MetaOp>| {
                    let should_panic = Arc::clone(&should_panic);
                    let entered = Arc::clone(&entered);
                    let proceed = Arc::clone(&proceed);
                    let go = Arc::clone(&go);
                    async move {
                        if should_panic.swap(false, Ordering::AcqRel) {
                            entered.store(true, Ordering::Release);
                            while !go.load(Ordering::Acquire) {
                                proceed.notified().await;
                            }
                            panic!("simulated async executor panic");
                        }
                        Ok(ops
                            .into_iter()
                            .map(|op| match op {
                                MetaOp::Close { fh } => ok_outcome(fh, false),
                                _ => ok_outcome(0, false),
                            })
                            .collect())
                    }
                }
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        let w1 = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 1 }).await })
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        while !entered.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let w2 = {
            let b = batcher.clone();
            tokio::spawn(async move { b.submit(MetaOp::Close { fh: 2 }).await })
        };
        while batcher.stats().pending < 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        go.store(true, Ordering::Release);
        proceed.notify_waiters();

        assert_eq!(w1.await.unwrap().unwrap_err().code, libc::EIO);
        assert_eq!(w2.await.unwrap().unwrap_err().code, libc::EIO);
        assert_eq!(batcher.stats().inflight, 0);
        assert_eq!(batcher.stats().pending, 0);

        // Batcher remains healthy after panic recovery.
        assert_eq!(batcher.submit(MetaOp::Close { fh: 3 }).await.unwrap().fh, 3);
    }

    #[test]
    fn batched_creates_preserve_acl_mode_extension() {
        use dtfs_proto_types::fuse_create_mode::encode;
        use pb::metadata_op::Op;

        let file = encode(0o666, 0o027);
        let dir = encode(0o2777, 0o027);
        let fifo = encode(libc::S_IFIFO | 0o666, 0o027);
        let ops = [
            MetaOp::CreateOpen {
                parent: 1, name: b"file".to_vec(), mode: file, flags: 0, uid: 1, gid: 2,
            },
            MetaOp::Mkdir {
                parent: 1, name: b"dir".to_vec(), mode: dir, uid: 1, gid: 2,
            },
            MetaOp::Mknod {
                parent: 1, name: b"pipe".to_vec(), mode: fifo, rdev: 0,
                uid: Some(1), gid: Some(2),
            },
        ];
        for (op, expected) in ops.iter().zip([file, dir, fifo]) {
            let bytes = op.to_pb(0).encode_to_vec();
            let mode = match pb::MetadataOp::decode(bytes.as_slice()).unwrap().op.unwrap() {
                Op::CreateOpen(req) => req.mode,
                Op::Mkdir(req) => req.mode,
                Op::Mknod(req) => req.mode,
                _ => panic!("wrong creation operation"),
            };
            assert_eq!(mode, expected);
        }
    }

    // Test 5: `MetaOutcome.created` and `Symlink`/`Mknod` owner wire encoding roundtrip.
    #[test]
    fn symlink_mknod_owner_and_meta_outcome_created_wire_roundtrip() {
        let cases: &[(Option<u32>, Option<u32>, u64, u64, bool)] = &[
            (None, None, 0, 0, false),
            (Some(1001), Some(2002), 1001, 2002, true),
            (Some(1001), None, 1001, 0, true),
            (None, Some(2002), 0, 2002, true),
            (Some(0), Some(0), 0, 0, true),
        ];

        for &(uid, gid, exp_uid, exp_gid, exp_set_owner) in cases {
            let sym = MetaOp::Symlink {
                parent: 7,
                name: b"link".to_vec(),
                target: b"/dst".to_vec(),
                uid,
                gid,
            };
            let wire = sym.to_pb(99).encode_to_vec();
            let decoded = pb::MetadataOp::decode(wire.as_slice()).unwrap();
            match decoded.op {
                Some(pb::metadata_op::Op::Symlink(req)) => {
                    assert_eq!(req.parent, 7);
                    assert_eq!(req.name, b"link");
                    assert_eq!(req.target, b"/dst");
                    assert_eq!(req.uid, exp_uid);
                    assert_eq!(req.gid, exp_gid);
                    assert_eq!(req.set_owner, exp_set_owner);
                }
                other => panic!("expected Symlink op, got {other:?}"),
            }

            let nod = MetaOp::Mknod {
                parent: 8,
                name: b"fifo".to_vec(),
                mode: libc::S_IFIFO | 0o640,
                rdev: 12,
                uid,
                gid,
            };
            let wire = nod.to_pb(99).encode_to_vec();
            let decoded = pb::MetadataOp::decode(wire.as_slice()).unwrap();
            match decoded.op {
                Some(pb::metadata_op::Op::Mknod(req)) => {
                    assert_eq!(req.parent, 8);
                    assert_eq!(req.name, b"fifo");
                    assert_eq!(req.mode, libc::S_IFIFO | 0o640);
                    assert_eq!(req.rdev, 12);
                    assert_eq!(req.uid, exp_uid);
                    assert_eq!(req.gid, exp_gid);
                    assert_eq!(req.set_owner, exp_set_owner);
                }
                other => panic!("expected Mknod op, got {other:?}"),
            }
        }

        // Verify pb::MetadataOpResult.created roundtrip across protobuf encode/decode.
        for created in [false, true] {
            let pb_res = pb::MetadataOpResult {
                errno: 0,
                message: String::new(),
                stat: Some(pb::Stat {
                    ino: 55,
                    size: 0,
                    mode: 0o644,
                    uid: 1001,
                    gid: 2002,
                    nlink: 1,
                    kind: 1,
                    rdev: 0,
                    atime_ns: 1,
                    mtime_ns: 2,
                    ctime_ns: 3,
                    generation: 4,
                    xattr_hint: 1,
                }),
                fh: 123,
                created,
            };
            let bytes = pb_res.encode_to_vec();
            let decoded = pb::MetadataOpResult::decode(bytes.as_slice()).unwrap();
            assert_eq!(decoded.created, created);
            assert_eq!(decoded.stat.unwrap().xattr_hint, 1);
            let outcome = MetaOutcome {
                errno: decoded.errno,
                message: decoded.message,
                stat: None,
                fh: decoded.fh,
                created: decoded.created,
            };
            assert_eq!(outcome.created, created);
        }
    }

    // Test 6: Persistent worker tasks are lazily spawned once (up to max_inflight),
    // reused across 500+ sequential and concurrent ops without per-batch spawns,
    // and exit cleanly with zero leaks when the last handle drops.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn async_batcher_reuses_persistent_workers_and_shuts_down_cleanly_on_drop() {
        assert_eq!(DEFAULT_ASYNC_MAX_INFLIGHT, 4);

        // 1. With max_inflight = 1, 500 sequential ops must spawn exactly 1 worker.
        let single_worker = AsyncMetaBatcher::with_executor(
            |ops: Vec<MetaOp>| async move {
                Ok(ops
                    .into_iter()
                    .map(|op| match op {
                        MetaOp::Close { fh } => ok_outcome(fh, false),
                        _ => ok_outcome(0, false),
                    })
                    .collect())
            },
            1,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );
        assert_eq!(single_worker.workers_spawned(), 0, "workers must be spawned lazily");
        for fh in 1..=500u64 {
            let outcome = single_worker.submit(MetaOp::Close { fh }).await.unwrap();
            assert_eq!(outcome.errno, 0);
            assert_eq!(outcome.fh, fh);
        }
        assert_eq!(
            single_worker.workers_spawned(),
            1,
            "500 sequential ops with max_inflight=1 must spawn exactly 1 worker"
        );
        assert_eq!(single_worker.batches_sent(), 500);
        let weak_single = single_worker.inner_weak();
        drop(single_worker);
        let deadline = Instant::now() + Duration::from_secs(2);
        while weak_single.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "single persistent worker leaked after drop"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // 2. With DEFAULT_ASYNC_MAX_INFLIGHT (4), 500 sequential + 500 concurrent
        // ops (= 1,000 ops) must never spawn more than 4 persistent worker tasks.
        let batcher = AsyncMetaBatcher::with_executor(
            |ops: Vec<MetaOp>| async move {
                Ok(ops
                    .into_iter()
                    .map(|op| match op {
                        MetaOp::Close { fh } => ok_outcome(fh, false),
                        _ => ok_outcome(0, false),
                    })
                    .collect())
            },
            DEFAULT_ASYNC_MAX_INFLIGHT,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );
        assert_eq!(batcher.max_inflight(), 4);
        assert_eq!(batcher.workers_spawned(), 0, "workers must be spawned lazily");
        assert_eq!(batcher.live_workers(), 0);

        for fh in 1..=500u64 {
            let outcome = batcher.submit(MetaOp::Close { fh }).await.unwrap();
            assert_eq!(outcome.errno, 0);
            assert_eq!(outcome.fh, fh);
        }
        assert!(
            (1..=DEFAULT_ASYNC_MAX_INFLIGHT as u64).contains(&batcher.workers_spawned()),
            "500 sequential ops must reuse <= {} persistent workers, got {}",
            DEFAULT_ASYNC_MAX_INFLIGHT,
            batcher.workers_spawned()
        );
        assert_eq!(batcher.batches_sent(), 500);

        let mut tasks = Vec::with_capacity(500);
        for fh in 501..=1000u64 {
            let b = batcher.clone();
            tasks.push(tokio::spawn(async move {
                b.submit(MetaOp::Close { fh }).await
            }));
        }
        for (idx, task) in tasks.into_iter().enumerate() {
            let outcome = task.await.unwrap().unwrap();
            assert_eq!(outcome.errno, 0);
            assert_eq!(outcome.fh, 501 + idx as u64);
        }
        assert!(
            batcher.workers_spawned() <= DEFAULT_ASYNC_MAX_INFLIGHT as u64,
            "persistent worker pool must never exceed max_inflight spawns: got {}",
            batcher.workers_spawned()
        );
        assert!(batcher.live_workers() <= DEFAULT_ASYNC_MAX_INFLIGHT);

        let deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().inflight != 0 {
            assert!(Instant::now() < deadline, "inflight did not return to 0");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(batcher.stats().pending, 0);

        // Dropping the last AsyncMetaBatcher handle wakes parked workers so they
        // exit promptly and release Arc<AsyncBatcherInner> with zero task leaks.
        let weak = batcher.inner_weak();
        drop(batcher);
        let deadline = Instant::now() + Duration::from_secs(2);
        while weak.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "persistent worker tasks leaked after AsyncMetaBatcher drop"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    // Test 7: Double-buffered coalescing under concurrent load with default
    // max_inflight = 2 achieves avg batch > 1, respects peak inflight <= 2,
    // and handles warm-worker E2BIG binary splits cleanly without extra spawns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn async_batcher_double_buffered_coalescing_and_warm_e2big_split() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak_inflight = Arc::new(AtomicUsize::new(0));
        let max_allowed = Arc::new(AtomicUsize::new(MAX_BATCH_ITEMS));

        let batcher = AsyncMetaBatcher::with_executor(
            {
                let active = Arc::clone(&active);
                let peak_inflight = Arc::clone(&peak_inflight);
                let max_allowed = Arc::clone(&max_allowed);
                move |ops: Vec<MetaOp>| {
                    let active = Arc::clone(&active);
                    let peak_inflight = Arc::clone(&peak_inflight);
                    let max_allowed = Arc::clone(&max_allowed);
                    async move {
                        let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                        peak_inflight.fetch_max(cur, Ordering::AcqRel);
                        // Simulate realistic ~1 ms RPC RTT so concurrent callers
                        // pile into wave 2 while wave 1 is on the wire.
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        let cap = max_allowed.load(Ordering::Acquire);
                        let res = if ops.len() > cap {
                            Err(Error::new(libc::E2BIG, "synthetic warm E2BIG"))
                        } else {
                            Ok(ops
                                .into_iter()
                                .map(|op| match op {
                                    MetaOp::Close { fh } => ok_outcome(fh, false),
                                    _ => ok_outcome(0, false),
                                })
                                .collect())
                        };
                        active.fetch_sub(1, Ordering::AcqRel);
                        res
                    }
                }
            },
            DEFAULT_ASYNC_MAX_INFLIGHT,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        // 16 concurrent worker tasks each issuing 10 sequential ops (160 ops total).
        let mut tasks = Vec::with_capacity(16);
        for t in 0..16u64 {
            let b = batcher.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..10u64 {
                    let fh = t * 100 + i + 1;
                    let outcome = b.submit(MetaOp::Close { fh }).await.unwrap();
                    assert_eq!(outcome.fh, fh);
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }

        let settle_deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().inflight != 0 {
            assert!(Instant::now() < settle_deadline, "inflight did not settle to 0");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let stats = batcher.stats();
        assert_eq!(stats.items_submitted, 160);
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.pending, 0);
        assert!(
            peak_inflight.load(Ordering::Acquire) <= DEFAULT_ASYNC_MAX_INFLIGHT,
            "peak inflight exceeded double-buffered cap {}",
            DEFAULT_ASYNC_MAX_INFLIGHT
        );
        let avg_batch = stats.items_submitted as f64 / stats.batches_sent.max(1) as f64;
        assert!(
            avg_batch > 2.0,
            "expected double-buffered coalescing avg batch > 2.0, got {avg_batch:.2} \
             (items={}, batches={})",
            stats.items_submitted,
            stats.batches_sent
        );
        assert_eq!(
            stats.batches_sent + stats.items_coalesced,
            stats.items_submitted
        );
        let spawned_before_split = batcher.workers_spawned();
        assert!(spawned_before_split <= DEFAULT_ASYNC_MAX_INFLIGHT as u64);

        // Warm persistent workers also handle E2BIG binary splits cleanly with zero new spawns.
        max_allowed.store(3, Ordering::Release);
        let split_ops: Vec<MetaOp> = (1..=9).map(|fh| MetaOp::Close { fh }).collect();
        let split_results = batcher.submit_many(split_ops).await;
        for (idx, res) in split_results.into_iter().enumerate() {
            assert_eq!(res.unwrap().fh, idx as u64 + 1);
        }
        assert_eq!(
            batcher.workers_spawned(),
            spawned_before_split,
            "warm worker reuse must not spawn additional tasks on E2BIG split"
        );
        let settle_deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().inflight != 0 {
            assert!(Instant::now() < settle_deadline, "inflight did not settle to 0");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(batcher.stats().inflight, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_enforces_max_pending_cap_and_reclaims_cancelled_waiters() {
        let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
        let started = Arc::new(tokio::sync::Notify::new());
        let started_exec = Arc::clone(&started);

        let batcher = AsyncMetaBatcher::with_executor_and_pending(
            move |ops: Vec<MetaOp>| {
                let mut rx = gate_rx.clone();
                let started = Arc::clone(&started_exec);
                async move {
                    started.notify_one();
                    let _ = rx.wait_for(|&open| open).await;
                    Ok(ops
                        .into_iter()
                        .map(|op| match op {
                            MetaOp::Close { fh } => ok_outcome(fh, false),
                            _ => ok_outcome(0, false),
                        })
                        .collect())
                }
            },
            1, // max_inflight = 1
            4, // max_items = 4
            MAX_BATCH_BYTES,
            4, // max_pending = 4
        );
        assert_eq!(batcher.max_pending(), 4);

        // Occupy the sole in-flight wave so subsequent submits queue in `pending`.
        let b_in_flight = batcher.clone();
        let in_flight = tokio::spawn(async move { b_in_flight.submit(MetaOp::Close { fh: 1 }).await });
        started.notified().await;

        // Fill `pending` to exact cap (4 items).
        let mut queued = Vec::new();
        for fh in 2..=5u64 {
            let b = batcher.clone();
            queued.push(tokio::spawn(async move { b.submit(MetaOp::Close { fh }).await }));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while batcher.stats().pending < 4 {
            assert!(Instant::now() < deadline, "pending queue did not fill to 4");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // Next `submit` MUST fail fast with EAGAIN instead of growing `pending` past cap.
        let err = batcher.submit(MetaOp::Close { fh: 99 }).await.unwrap_err();
        assert_eq!(err.code, libc::EAGAIN);
        assert_eq!(batcher.stats().pending, 4);

        // `submit_many` also respects `max_pending` strictly (all rejected with EAGAIN while full).
        let many = batcher
            .submit_many(vec![MetaOp::Close { fh: 100 }, MetaOp::Close { fh: 101 }])
            .await;
        assert_eq!(many.len(), 2);
        assert!(many.iter().all(|r| r.as_ref().unwrap_err().code == libc::EAGAIN));

        // Cancelling a queued waiter frees its slot when the cap is hit.
        queued.pop().unwrap().abort();
        let deadline = Instant::now() + Duration::from_secs(2);
        let replacement = {
            let b = batcher.clone();
            let mut accepted_task = None;
            while Instant::now() < deadline {
                let probe_b = b.clone();
                let t = tokio::spawn(async move { probe_b.submit(MetaOp::Close { fh: 6 }).await });
                tokio::time::sleep(Duration::from_millis(5)).await;
                if !t.is_finished() {
                    accepted_task = Some(t);
                    break;
                }
            }
            accepted_task.expect("cancelled waiter slot must be reclaimed")
        };

        // Release the stalled backend and verify all live ops finish cleanly.
        let _ = gate_tx.send(true);
        assert_eq!(in_flight.await.unwrap().unwrap().fh, 1);
        for (idx, task) in queued.into_iter().enumerate() {
            assert_eq!(task.await.unwrap().unwrap().fh, 2 + idx as u64);
        }
        assert_eq!(replacement.await.unwrap().unwrap().fh, 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_batcher_cancelled_create_open_enqueues_compensating_close() {
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let started = Arc::new(tokio::sync::Notify::new());
        let closed_fhs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

        let started_exec = Arc::clone(&started);
        let closed_exec = Arc::clone(&closed_fhs);
        let batcher = AsyncMetaBatcher::with_executor(
            move |ops: Vec<MetaOp>| {
                let mut rx = release_rx.clone();
                let started = Arc::clone(&started_exec);
                let closed = Arc::clone(&closed_exec);
                async move {
                    let mut out = Vec::with_capacity(ops.len());
                    for op in ops {
                        match op {
                            MetaOp::CreateOpen { .. } => {
                                started.notify_one();
                                let _ = rx.wait_for(|&go| go).await;
                                out.push(ok_outcome(4242, true));
                            }
                            MetaOp::Close { fh } => {
                                closed.lock().unwrap().push(fh);
                                out.push(ok_outcome(0, false));
                            }
                            _ => out.push(ok_outcome(0, false)),
                        }
                    }
                    Ok(out)
                }
            },
            2,
            MAX_BATCH_ITEMS,
            MAX_BATCH_BYTES,
        );

        let b = batcher.clone();
        let caller = tokio::spawn(async move {
            b.submit(MetaOp::CreateOpen {
                parent: 1,
                name: b"cancel_me.txt".to_vec(),
                mode: 0o644,
                flags: (libc::O_CREAT | libc::O_RDWR) as u32,
                uid: 1000,
                gid: 1000,
            })
            .await
        });

        // Wait until CreateOpen is in flight, then cancel the caller before the RPC returns.
        started.notified().await;
        caller.abort();
        let _ = caller.await;

        // Unblock the in-flight CreateOpen returning fh=4242: AsyncMetaBatcher MUST detect
        // the closed oneshot receiver and enqueue a compensating `MetaOp::Close { fh: 4242 }`!
        let _ = release_tx.send(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if closed_fhs.lock().unwrap().contains(&4242) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            *closed_fhs.lock().unwrap(),
            vec![4242],
            "cancelled CreateOpen must enqueue compensating MetaOp::Close {{ fh: 4242 }}"
        );
    }
}
