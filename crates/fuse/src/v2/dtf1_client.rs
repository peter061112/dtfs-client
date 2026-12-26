//! Async pooled DTF1 loopback client (`127.0.0.1:7945`) for optional shared
//! external `dtfs-clientd` deployments (`--data-plane clientd`).
//!
//! Wire framing matches `crates/clientd/src/dtf1.rs` byte-for-byte:
//! - Request header: 56 bytes big-endian (`DTFS_MAGIC`, `DTFS_VERSION`, opcode,
//!   request_id, ino, fh, offset, size, flags, payload_len).
//! - Response header: 24 bytes big-endian (`DTFS_MAGIC`, `DTFS_VERSION`, opcode,
//!   request_id, errno, payload_len).
//! - Opcodes: `AUTH(1)`, `CAPS(34)`, `READ(9)`, `WRITE(10)`, `DATA_BARRIER(46)`
//!   (`FLUSH=1`, `TRUNCATE=2`, `DISCARD=3`, `INVALIDATE=4`), `ENDMOUNT(28)`.

use dtfs_clientd::dtf1::{
    BARRIER_DISCARD, BARRIER_FLUSH, BARRIER_INVALIDATE, BARRIER_PENDING_SIZE, BARRIER_TRUNCATE,
    CAP_WRITE_FRAME_4M, DTFS_MAGIC, DTFS_MAX_PAYLOAD, DTFS_VERSION, DTFS_WRITE_FRAME_MAX,
    HEADER_LEN, OP_AUTH, OP_CAPS, OP_DATA_BARRIER, OP_ENDMOUNT, OP_READ, OP_WRITE, REPLY_LEN,
    SUPPORTED_DATA_CAPS, WRITE_FLAG_KEEP_MTIME, WRITE_FLAG_SET_MTIME, WRITE_FLAG_PUNCH,
    WRITE_FLAG_PUNCH_TAIL,
};
use dtfs_proto_types::{direct::DirectMtimeMode, Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

const DEFAULT_POOL_SIZE: usize = 8;
const IDLE_CONN_MAX_AGE: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const BARRIER_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_REFUSED_MAX_RETRIES: usize = 3;
const CONNECT_REFUSED_BASE_BACKOFF_MS: u64 = 50;
const KNOWN_ZERO_TRACK_CAP: usize = 65_536;

/// Bounded FIFO tracker of inodes that have had `BARRIER_TRUNCATE` or `OP_WRITE`
/// dispatched to an external `dtfs-clientd` (so `dtfs-clientd` may hold a
/// `fresh_inodes.known_zero_from` entry). Clean read-only inodes never enter this
/// tracker and incur zero extra DTF1 RPCs on forget or cold remote invalidation (`F-P0-10`).
#[derive(Default)]
struct KnownZeroTracker {
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl KnownZeroTracker {
    fn insert(&mut self, ino: u64) -> usize {
        if ino != 0 && self.set.insert(ino) {
            while self.set.len() > KNOWN_ZERO_TRACK_CAP {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                } else {
                    break;
                }
            }
            self.order.push_back(ino);
            if self.order.len() > KNOWN_ZERO_TRACK_CAP * 2 {
                let set = &self.set;
                self.order.retain(|k| set.contains(k));
            }
        }
        self.set.len()
    }

    fn remove(&mut self, ino: u64) -> (bool, usize) {
        let removed = self.set.remove(&ino);
        (removed, self.set.len())
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

struct PooledConn {
    stream: TcpStream,
    last_used: Instant,
    granted_caps: u32,
}

#[derive(Default)]
struct DirtyTracker {
    /// Global monotonic write sequence ensuring every write gets a strictly unique generation
    /// even after `write_gens[ino]` is pruned on flush/discard.
    next_gen: u64,
    /// Active per-inode write generation (pruned whenever an inode is clean and has no
    /// in-flight writes, preventing unbounded memory growth across 10M+ files).
    write_gens: HashMap<u64, u64>,
    /// Active in-flight `OP_WRITE` counts per inode.
    inflight_writes: HashMap<u64, u32>,
    /// Dirty inodes mapped to the generation at which they were marked dirty.
    dirty: HashMap<u64, u64>,
}

impl DirtyTracker {
    fn begin_write(&mut self, ino: u64) -> u64 {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let gen = self.next_gen;
        self.write_gens.insert(ino, gen);
        *self.inflight_writes.entry(ino).or_insert(0) += 1;
        gen
    }

    fn end_write(&mut self, ino: u64) {
        if let Some(cnt) = self.inflight_writes.get_mut(&ino) {
            if *cnt <= 1 {
                self.inflight_writes.remove(&ino);
                if !self.dirty.contains_key(&ino) {
                    self.write_gens.remove(&ino);
                }
            } else {
                *cnt -= 1;
            }
        }
    }

    fn mark_dirty(&mut self, ino: u64, gen: u64) {
        let cur = self.dirty.entry(ino).or_insert(0);
        if gen > *cur {
            *cur = gen;
        }
    }

    fn snapshot_inode(&self, ino: u64) -> u64 {
        self.write_gens.get(&ino).copied().unwrap_or(0)
    }

    fn snapshot_all_dirty(&self) -> Vec<(u64, u64)> {
        self.dirty
            .keys()
            .map(|&ino| (ino, self.write_gens.get(&ino).copied().unwrap_or(0)))
            .collect()
    }

    fn clear_inode_if_unchanged(&mut self, ino: u64, expected_gen: u64) {
        let current_gen = self.write_gens.get(&ino).copied().unwrap_or(0);
        if current_gen == expected_gen {
            self.dirty.remove(&ino);
            if !self.inflight_writes.contains_key(&ino) {
                self.write_gens.remove(&ino);
            }
        }
    }

    fn clear_all_if_unchanged(&mut self, snapshot: &[(u64, u64)]) {
        for &(ino, expected_gen) in snapshot {
            self.clear_inode_if_unchanged(ino, expected_gen);
        }
    }

    fn shrink_if_sparse(&mut self) {
        let dirty = &self.dirty;
        let inflight = &self.inflight_writes;
        if self.write_gens.len() > dirty.len().saturating_add(inflight.len()).saturating_add(256) {
            self.write_gens
                .retain(|k, _| dirty.contains_key(k) || inflight.contains_key(k));
        }
        if self.write_gens.capacity() > 1024
            && self.write_gens.len().saturating_mul(4) < self.write_gens.capacity()
        {
            let target = self.write_gens.len().max(256);
            self.write_gens.shrink_to(target);
        }
        if self.dirty.capacity() > 1024 && self.dirty.len().saturating_mul(4) < self.dirty.capacity()
        {
            let target = self.dirty.len().max(256);
            self.dirty.shrink_to(target);
        }
        if self.inflight_writes.capacity() > 256
            && self.inflight_writes.len().saturating_mul(4) < self.inflight_writes.capacity()
        {
            let target = self.inflight_writes.len().max(64);
            self.inflight_writes.shrink_to(target);
        }
    }
}

struct InflightDtf1WriteGuard<'a> {
    tracker: &'a StdMutex<DirtyTracker>,
    ino: u64,
}

impl Drop for InflightDtf1WriteGuard<'_> {
    fn drop(&mut self) {
        self.tracker
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .end_write(self.ino);
    }
}

#[derive(Default)]
struct Dtf1ClientMetrics {
    reads_total: AtomicU64,
    writes_total: AtomicU64,
    read_bytes_total: AtomicU64,
    write_bytes_total: AtomicU64,
    barriers_total: AtomicU64,
    reconnects_total: AtomicU64,
    errors_total: AtomicU64,
}

enum RawRpcError {
    /// Transport failure (socket reset / EOF / timeout) — connection must be dropped.
    /// `body_written` is `true` once any request body bytes were written to the socket
    /// (prevents blindly retrying non-idempotent `OP_WRITE` after bytes were sent).
    Transport { err: io::Error, body_written: bool },
    /// Business/protocol error returned by `dtfs-clientd` on a still-healthy socket.
    Protocol(Error, bool), // (err, conn_healthy)
}

#[inline]
fn is_idempotent_op(op: u16) -> bool {
    matches!(
        op,
        OP_AUTH | OP_CAPS | OP_READ | OP_DATA_BARRIER | OP_ENDMOUNT
    )
}

/// Pooled async DTF1 TCP client speaking to a node-local `dtfs-clientd`.
pub struct Dtf1DataClient {
    addr: SocketAddr,
    token: String,
    mount_id: u64,
    pool_sem: Arc<Semaphore>,
    idle: AsyncMutex<Vec<PooledConn>>,
    next_req_id: AtomicU64,
    /// Last negotiated `granted_caps` bitmask from `OP_CAPS` (governs write frame size).
    negotiated_caps: AtomicU32,
    /// Generation-guarded dirty-inode tracker cleared on `flush`/`discard`/`truncate(0)`
    /// ONLY if no concurrent write advanced the inode's write generation during the barrier.
    dirty_inos: StdMutex<DirtyTracker>,
    /// Bounded tracker of inodes that may have `known_zero_from` armed in external `dtfs-clientd`
    /// (`BARRIER_TRUNCATE` / `OP_WRITE`). Clean read-only inodes bypass via `known_zero_count == 0`.
    known_zero_inos: StdMutex<KnownZeroTracker>,
    known_zero_count: AtomicUsize,
    metrics: Dtf1ClientMetrics,
}

impl Dtf1DataClient {
    /// Create a new pooled client targeting `addr` (typically `127.0.0.1:7945`).
    pub fn new(addr: SocketAddr, token: String, mount_id: u64) -> Self {
        Self::with_pool_size(addr, token, mount_id, DEFAULT_POOL_SIZE)
    }

    /// Create a new pooled client with an explicit maximum connection concurrency.
    pub fn with_pool_size(
        addr: SocketAddr,
        token: String,
        mount_id: u64,
        pool_size: usize,
    ) -> Self {
        Self {
            addr,
            token,
            mount_id,
            pool_sem: Arc::new(Semaphore::new(pool_size.clamp(1, 64))),
            idle: AsyncMutex::new(Vec::new()),
            next_req_id: AtomicU64::new(1),
            negotiated_caps: AtomicU32::new(0),
            dirty_inos: StdMutex::new(DirtyTracker::default()),
            known_zero_inos: StdMutex::new(KnownZeroTracker::default()),
            known_zero_count: AtomicUsize::new(0),
            metrics: Dtf1ClientMetrics::default(),
        }
    }

    /// Record that external `dtfs-clientd` may hold `known_zero_from` state for `ino`.
    pub(crate) fn record_known_zero_inode(&self, ino: u64) {
        if ino == 0 {
            return;
        }
        let mut guard = self
            .known_zero_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let len = guard.insert(ino);
        self.known_zero_count.store(len, Ordering::Release);
    }

    /// Atomically check and remove `ino` from `known_zero_inos`. Returns `false` in O(1)
    /// without acquiring any lock when no inodes are tracked.
    pub(crate) fn take_known_zero_inode(&self, ino: u64) -> bool {
        if ino == 0 || self.known_zero_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut guard = self
            .known_zero_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (removed, len) = guard.remove(ino);
        self.known_zero_count.store(len, Ordering::Release);
        removed
    }

    fn clear_known_zero_inode(&self, ino: u64) {
        if self.known_zero_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut guard = self
            .known_zero_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if ino == 0 {
            guard.clear();
            self.known_zero_count.store(0, Ordering::Release);
        } else {
            let (_, len) = guard.remove(ino);
            self.known_zero_count.store(len, Ordering::Release);
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[inline]
    fn max_write_frame(&self) -> usize {
        if (self.negotiated_caps.load(Ordering::Acquire) & CAP_WRITE_FRAME_4M) != 0 {
            DTFS_WRITE_FRAME_MAX
        } else {
            DTFS_MAX_PAYLOAD
        }
    }

    /// Eagerly connect, `AUTH`, and negotiate `CAPS`, returning granted capability bits.
    pub async fn connect_and_verify(&self) -> Result<u32> {
        let _permit = self
            .pool_sem
            .acquire()
            .await
            .map_err(|_| Error::new(libc::EIO, "dtf1 pool closed"))?;
        let conn = self.dial_and_handshake(true).await?;
        let caps = conn.granted_caps;
        self.return_conn(conn).await;
        Ok(caps)
    }

    /// Write bytes into `dtfs-clientd`'s write-coalescing overlay (`OP_WRITE(10)`).
    pub async fn write(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        _mount_id: u64,
    ) -> Result<usize> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let (flags, size_field) = encode_write_mtime(mtime_mode, mtime_ns);
        let mut total_written = 0usize;
        let mut cursor = offset;
        let mut slice = data;

        while !slice.is_empty() {
            // Respect peer `granted_caps`: only use 4 MiB frames when `CAP_WRITE_FRAME_4M` was granted.
            let max_frame = self.max_write_frame();
            let chunk_len = slice.len().min(max_frame);
            let chunk = &slice[..chunk_len];

            // Bump monotonic per-inode write generation BEFORE sending so any in-flight
            // `flush(ino)` observes the advance and does not clear our dirty mark!
            let write_gen = self
                .dirty_inos
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .begin_write(ino);
            let _inflight_guard = InflightDtf1WriteGuard {
                tracker: &self.dirty_inos,
                ino,
            };

            let reply = self
                .call_pooled(OP_WRITE, ino, 0, cursor, size_field, flags, chunk, IO_TIMEOUT)
                .await?;
            if reply.len() != 8 {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EPROTO,
                    format!("DTF1 WRITE reply expected 8 bytes, got {}", reply.len()),
                ));
            }
            let written_u64 = u64::from_be_bytes(reply[..8].try_into().expect("8-byte reply"));
            if written_u64 > chunk_len as u64 {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EPROTO,
                    format!(
                        "DTF1 WRITE reply written ({written_u64}) exceeds chunk length ({chunk_len})"
                    ),
                ));
            }
            let written = written_u64 as usize;
            if written > 0 {
                // Insert into `dirty_inos` immediately on the FIRST written chunk so a
                // failure on a subsequent chunk never drops dirty tracking!
                self.dirty_inos
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .mark_dirty(ino, write_gen);
                self.record_known_zero_inode(ino);
            }
            total_written += written;
            cursor = cursor.saturating_add(written as u64);
            if written < chunk_len {
                break;
            }
            slice = &slice[chunk_len..];
        }

        if total_written > 0 {
            self.metrics.writes_total.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .write_bytes_total
                .fetch_add(total_written as u64, Ordering::Relaxed);
        }
        Ok(total_written)
    }

    /// Read bytes from `dtfs-clientd` (`OP_READ(9)`), looping cleanly if `size > 1 MiB`.
    pub async fn read(&self, ino: u64, offset: u64, size: usize) -> Result<Vec<u8>> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        if size <= DTFS_MAX_PAYLOAD {
            let reply = self
                .call_pooled(OP_READ, ino, 0, offset, size as u64, 0, &[], IO_TIMEOUT)
                .await?;
            if reply.len() > size {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EPROTO,
                    format!(
                        "DTF1 READ reply length ({}) exceeds requested size ({size})",
                        reply.len()
                    ),
                ));
            }
            self.metrics.reads_total.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .read_bytes_total
                .fetch_add(reply.len() as u64, Ordering::Relaxed);
            return Ok(reply);
        }

        let mut out = Vec::with_capacity(size.min(4 * 1024 * 1024));
        let mut cursor = offset;
        let mut remaining = size;
        while remaining > 0 {
            let step = remaining.min(DTFS_MAX_PAYLOAD);
            let part = self
                .call_pooled(OP_READ, ino, 0, cursor, step as u64, 0, &[], IO_TIMEOUT)
                .await?;
            let got = part.len();
            if got > step {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                return Err(Error::new(
                    libc::EPROTO,
                    format!("DTF1 READ reply length ({got}) exceeds step ({step})"),
                ));
            }
            out.extend_from_slice(&part);
            cursor = cursor.saturating_add(got as u64);
            remaining -= got;
            if got < step {
                break;
            }
        }
        self.metrics.reads_total.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .read_bytes_total
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }

    /// Durable flush barrier (`OP_DATA_BARRIER(46)` with `BARRIER_FLUSH(1)`).
    /// Pass `target_ino == 0` to flush all dirty inodes.
    pub async fn flush(&self, target_ino: u64) -> Result<()> {
        let (single_gen, all_snap) = {
            let tracker = self.dirty_inos.lock().unwrap_or_else(|p| p.into_inner());
            if target_ino == 0 {
                (0, tracker.snapshot_all_dirty())
            } else {
                (tracker.snapshot_inode(target_ino), Vec::new())
            }
        };

        self.call_pooled(
            OP_DATA_BARRIER,
            target_ino,
            0,
            0,
            0,
            BARRIER_FLUSH,
            &[],
            BARRIER_TIMEOUT,
        )
        .await?;
        self.metrics.barriers_total.fetch_add(1, Ordering::Relaxed);

        let mut tracker = self.dirty_inos.lock().unwrap_or_else(|p| p.into_inner());
        if target_ino == 0 {
            tracker.clear_all_if_unchanged(&all_snap);
        } else {
            tracker.clear_inode_if_unchanged(target_ino, single_gen);
        }
        Ok(())
    }

    /// Truncate barrier (`OP_DATA_BARRIER(46)` with `BARRIER_TRUNCATE(2)`).
    pub async fn truncate(&self, ino: u64, new_size: u64) -> Result<()> {
        // Record before RPC so even a timeout after server-side `on_truncate` ensures
        // future forget or cold remote invalidation clears `known_zero_from`.
        self.record_known_zero_inode(ino);
        let gen_before = self
            .dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .snapshot_inode(ino);

        self.call_pooled(
            OP_DATA_BARRIER,
            ino,
            0,
            new_size,
            0,
            BARRIER_TRUNCATE,
            &[],
            BARRIER_TIMEOUT,
        )
        .await?;
        self.metrics.barriers_total.fetch_add(1, Ordering::Relaxed);
        if new_size == 0 {
            self.dirty_inos
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear_inode_if_unchanged(ino, gen_before);
        }
        Ok(())
    }

    /// Discard dirty writes for an unlinked inode (`OP_DATA_BARRIER(46)` with `BARRIER_DISCARD(3)`).
    pub async fn discard(&self, ino: u64) -> Result<()> {
        let gen_before = self
            .dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .snapshot_inode(ino);

        self.call_pooled(
            OP_DATA_BARRIER,
            ino,
            0,
            0,
            0,
            BARRIER_DISCARD,
            &[],
            IO_TIMEOUT,
        )
        .await?;
        self.metrics.barriers_total.fetch_add(1, Ordering::Relaxed);
        self.dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear_inode_if_unchanged(ino, gen_before);
        self.clear_known_zero_inode(ino);
        Ok(())
    }

    /// Invalidate cached read plans (`OP_DATA_BARRIER(46)` with `BARRIER_INVALIDATE(4)`).
    pub async fn invalidate(&self, ino: u64) -> Result<()> {
        self.call_pooled(
            OP_DATA_BARRIER,
            ino,
            0,
            0,
            0,
            BARRIER_INVALIDATE,
            &[],
            IO_TIMEOUT,
        )
        .await?;
        self.metrics.barriers_total.fetch_add(1, Ordering::Relaxed);
        self.clear_known_zero_inode(ino);
        Ok(())
    }

    /// Query uncommitted pending size & recent-commit flags via `BARRIER_PENDING_SIZE(5)`
    /// (`DTFS_CAP_DATA_BARRIER_SIZE`, bit 20). Returns `(0, 0)` gracefully if an older
    /// external `dtfs-clientd` returns `EINVAL`.
    pub async fn pending_size(&self, ino: u64) -> Result<(u64, u64)> {
        if ino == 0 {
            return Ok((0, 0));
        }
        match self
            .call_pooled(
                OP_DATA_BARRIER,
                ino,
                0,
                0,
                0,
                BARRIER_PENDING_SIZE,
                &[],
                IO_TIMEOUT,
            )
            .await
        {
            Ok(body) if body.len() >= 16 => {
                let sz = u64::from_be_bytes(body[0..8].try_into().unwrap());
                let flags = u64::from_be_bytes(body[8..16].try_into().unwrap());
                Ok((sz, flags))
            }
            Ok(_) => Ok((0, 0)),
            Err(e) if e.code == libc::EINVAL || e.code == libc::ENOSYS => Ok((0, 0)),
            Err(e) => Err(e),
        }
    }

    /// Periodic low-overhead maintenance: prunes stale write generations and shrinks sparse maps.
    pub fn run_maintenance(&self) {
        self.dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .shrink_if_sparse();
    }

    /// Clean mount shutdown flush (`OP_ENDMOUNT(28)`).
    pub async fn endmount(&self) -> Result<()> {
        let all_snap = self
            .dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .snapshot_all_dirty();

        self.call_pooled(OP_ENDMOUNT, 0, 0, 0, 0, 0, &[], BARRIER_TIMEOUT)
            .await?;
        self.dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear_all_if_unchanged(&all_snap);
        Ok(())
    }

    /// Best-effort local check whether `ino` has unflushed writes dispatched via this client.
    pub fn has_dirty_inode(&self, ino: u64) -> bool {
        if ino == 0 {
            return false;
        }
        self.dirty_inos
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .dirty
            .contains_key(&ino)
    }

    /// Render client-side DTF1 transport metrics in Prometheus exposition format.
    pub fn render_metrics_prometheus(&self) -> String {
        let mut out = String::with_capacity(512);
        let counters = [
            ("dtfs_fuse_dtf1_reads_total", &self.metrics.reads_total),
            ("dtfs_fuse_dtf1_writes_total", &self.metrics.writes_total),
            (
                "dtfs_fuse_dtf1_read_bytes_total",
                &self.metrics.read_bytes_total,
            ),
            (
                "dtfs_fuse_dtf1_write_bytes_total",
                &self.metrics.write_bytes_total,
            ),
            (
                "dtfs_fuse_dtf1_barriers_total",
                &self.metrics.barriers_total,
            ),
            (
                "dtfs_fuse_dtf1_reconnects_total",
                &self.metrics.reconnects_total,
            ),
            ("dtfs_fuse_dtf1_errors_total", &self.metrics.errors_total),
        ];
        for (name, atom) in counters {
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_pooled(
        &self,
        op: u16,
        ino: u64,
        fh: u64,
        offset: u64,
        size: u64,
        flags: u32,
        body: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let _permit = self
            .pool_sem
            .acquire()
            .await
            .map_err(|_| Error::new(libc::EIO, "dtf1 pool closed"))?;

        let idempotent = is_idempotent_op(op);
        let (mut conn, from_pool) = self.checkout_conn(idempotent).await?;
        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);

        match send_and_recv(
            &mut conn.stream,
            op,
            req_id,
            ino,
            fh,
            offset,
            size,
            flags,
            body,
            timeout,
        )
        .await
        {
            Ok(reply) => {
                conn.last_used = Instant::now();
                self.return_conn(conn).await;
                Ok(reply)
            }
            Err(RawRpcError::Protocol(err, healthy)) => {
                if healthy {
                    conn.last_used = Instant::now();
                    self.return_conn(conn).await;
                }
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
            Err(RawRpcError::Transport {
                err: io_err,
                body_written,
            }) if from_pool && is_idle_reset(&io_err) => {
                // Idle pooled TCP connection was reset/closed by peer (e.g. clientd restart):
                // drop this socket AND purge all remaining stale idle sockets in `self.idle`!
                drop(conn);
                self.purge_idle_pool().await;

                // Never blindly retry a non-idempotent `OP_WRITE` after body bytes were
                // already written onto the wire; idempotent ops (and pre-body resets) redial cleanly.
                if !idempotent && body_written {
                    self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    return Err(transport_err(
                        "dtf1 write transport error after body sent",
                        io_err,
                    ));
                }

                self.metrics.reconnects_total.fetch_add(1, Ordering::Relaxed);
                let mut fresh = self.dial_and_handshake(idempotent).await?;
                let retry_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
                match send_and_recv(
                    &mut fresh.stream,
                    op,
                    retry_id,
                    ino,
                    fh,
                    offset,
                    size,
                    flags,
                    body,
                    timeout,
                )
                .await
                {
                    Ok(reply) => {
                        fresh.last_used = Instant::now();
                        self.return_conn(fresh).await;
                        Ok(reply)
                    }
                    Err(RawRpcError::Protocol(err, healthy)) => {
                        if healthy {
                            fresh.last_used = Instant::now();
                            self.return_conn(fresh).await;
                        }
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        Err(err)
                    }
                    Err(RawRpcError::Transport { err: err2, .. }) => {
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        Err(transport_err("dtf1 rpc retry failed", err2))
                    }
                }
            }
            Err(RawRpcError::Transport { err: io_err, .. }) => {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                Err(transport_err("dtf1 rpc transport error", io_err))
            }
        }
    }

    async fn purge_idle_pool(&self) {
        let mut pool = self.idle.lock().await;
        pool.clear();
    }

    async fn checkout_conn(&self, retry_refused: bool) -> Result<(PooledConn, bool)> {
        let now = Instant::now();
        {
            let mut pool = self.idle.lock().await;
            while let Some(conn) = pool.pop() {
                if now.saturating_duration_since(conn.last_used) <= IDLE_CONN_MAX_AGE {
                    return Ok((conn, true));
                }
            }
        }
        let conn = self.dial_and_handshake(retry_refused).await?;
        Ok((conn, false))
    }

    async fn return_conn(&self, conn: PooledConn) {
        let mut pool = self.idle.lock().await;
        pool.push(conn);
    }

    async fn dial_and_handshake(&self, retry_refused: bool) -> Result<PooledConn> {
        let max_attempts = if retry_refused {
            CONNECT_REFUSED_MAX_RETRIES + 1
        } else {
            1
        };
        let mut stream_opt = None;
        for attempt in 0..max_attempts {
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.addr)).await {
                Ok(Ok(stream)) => {
                    stream_opt = Some(stream);
                    break;
                }
                Ok(Err(e))
                    if retry_refused
                        && e.kind() == io::ErrorKind::ConnectionRefused
                        && attempt + 1 < max_attempts =>
                {
                    let backoff = Duration::from_millis(
                        CONNECT_REFUSED_BASE_BACKOFF_MS.saturating_mul(1u64 << attempt),
                    );
                    tokio::time::sleep(backoff).await;
                }
                Ok(Err(e)) => return Err(transport_err("dtf1 connect failed", e)),
                Err(_) => {
                    return Err(Error::new(
                        libc::ETIMEDOUT,
                        format!("dtf1 connect {} timed out", self.addr),
                    ));
                }
            }
        }
        let mut stream = stream_opt.expect("connected stream");
        let _ = stream.set_nodelay(true);

        // 1. AUTH(1): ino = mount_id, body = token bytes
        let auth_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        send_and_recv(
            &mut stream,
            OP_AUTH,
            auth_id,
            self.mount_id,
            0,
            0,
            0,
            0,
            self.token.as_bytes(),
            CONNECT_TIMEOUT,
        )
        .await
        .map_err(map_raw_err)?;

        // 2. CAPS(34): 16-byte payload { client_caps, data_min=0, data_max=0, reserved=0 }
        let mut caps_body = [0u8; 16];
        caps_body[0..4].copy_from_slice(&SUPPORTED_DATA_CAPS.to_be_bytes());
        let caps_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let caps_reply = send_and_recv(
            &mut stream,
            OP_CAPS,
            caps_id,
            0,
            0,
            0,
            0,
            0,
            &caps_body,
            CONNECT_TIMEOUT,
        )
        .await
        .map_err(map_raw_err)?;
        let granted_caps = if caps_reply.len() >= 4 {
            u32::from_be_bytes([caps_reply[0], caps_reply[1], caps_reply[2], caps_reply[3]])
        } else {
            0
        };
        self.negotiated_caps.store(granted_caps, Ordering::Release);

        Ok(PooledConn {
            stream,
            last_used: Instant::now(),
            granted_caps,
        })
    }
}

fn encode_write_mtime(mode: DirectMtimeMode, mtime_ns: u64) -> (u32, u64) {
    match mode {
        DirectMtimeMode::Now => (0, 0),
        DirectMtimeMode::Preserve => (WRITE_FLAG_KEEP_MTIME, 0),
        DirectMtimeMode::Set if mtime_ns != 0 => (WRITE_FLAG_SET_MTIME, mtime_ns),
        DirectMtimeMode::Set => (0, 0),
        DirectMtimeMode::Punch => (WRITE_FLAG_PUNCH, mtime_ns),
        DirectMtimeMode::PunchTail => (WRITE_FLAG_PUNCH_TAIL, mtime_ns),
    }
}

fn is_idle_reset(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}

fn transport_err(prefix: &str, err: io::Error) -> Error {
    let code = match err.kind() {
        io::ErrorKind::TimedOut => libc::ETIMEDOUT,
        io::ErrorKind::ConnectionRefused => libc::EHOSTUNREACH,
        _ => err.raw_os_error().unwrap_or(libc::EIO),
    };
    Error::new(code, format!("{prefix}: {err}"))
}

fn map_raw_err(err: RawRpcError) -> Error {
    match err {
        RawRpcError::Transport { err: e, .. } => transport_err("dtf1 handshake transport error", e),
        RawRpcError::Protocol(e, _) => e,
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_and_recv(
    stream: &mut TcpStream,
    op: u16,
    request_id: u64,
    ino: u64,
    fh: u64,
    offset: u64,
    size: u64,
    flags: u32,
    body: &[u8],
    timeout: Duration,
) -> std::result::Result<Vec<u8>, RawRpcError> {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
    hdr[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
    hdr[6..8].copy_from_slice(&op.to_be_bytes());
    hdr[8..16].copy_from_slice(&request_id.to_be_bytes());
    hdr[16..24].copy_from_slice(&ino.to_be_bytes());
    hdr[24..32].copy_from_slice(&fh.to_be_bytes());
    hdr[32..40].copy_from_slice(&offset.to_be_bytes());
    hdr[40..48].copy_from_slice(&size.to_be_bytes());
    hdr[48..52].copy_from_slice(&flags.to_be_bytes());
    hdr[52..56].copy_from_slice(&(body.len() as u32).to_be_bytes());

    let mut body_written = false;
    let io_fut = async {
        if body.is_empty() {
            stream.write_all(&hdr).await?;
        } else if body.len() <= 4096 {
            let mut frame = Vec::with_capacity(HEADER_LEN + body.len());
            frame.extend_from_slice(&hdr);
            frame.extend_from_slice(body);
            // Writing header+body together means partial/full body bytes may hit the peer
            // as soon as write_all starts writing into the socket buffer.
            body_written = true;
            stream.write_all(&frame).await?;
        } else {
            stream.write_all(&hdr).await?;
            body_written = true;
            stream.write_all(body).await?;
        }

        let mut rep_hdr = [0u8; REPLY_LEN];
        stream.read_exact(&mut rep_hdr).await?;
        let magic = u32::from_be_bytes([rep_hdr[0], rep_hdr[1], rep_hdr[2], rep_hdr[3]]);
        let version = u16::from_be_bytes([rep_hdr[4], rep_hdr[5]]);
        let rep_op = u16::from_be_bytes([rep_hdr[6], rep_hdr[7]]);
        let rep_req_id = u64::from_be_bytes(rep_hdr[8..16].try_into().expect("8-byte req_id"));
        let errno = u32::from_be_bytes([rep_hdr[16], rep_hdr[17], rep_hdr[18], rep_hdr[19]]);
        let rep_len = u32::from_be_bytes([rep_hdr[20], rep_hdr[21], rep_hdr[22], rep_hdr[23]]) as usize;

        if magic != DTFS_MAGIC || version != DTFS_VERSION || rep_op != op || rep_req_id != request_id
        {
            return Ok(Err(RawRpcError::Protocol(
                Error::new(
                    libc::EPROTO,
                    format!(
                        "DTF1 reply mismatch: magic=0x{magic:08x} ver={version} op={rep_op}/{op} id={rep_req_id}/{request_id}"
                    ),
                ),
                false,
            )));
        }
        if rep_len > DTFS_MAX_PAYLOAD {
            return Ok(Err(RawRpcError::Protocol(
                Error::new(libc::EMSGSIZE, format!("DTF1 reply too large: {rep_len}")),
                false,
            )));
        }
        let mut rep_body = vec![0u8; rep_len];
        if rep_len > 0 {
            stream.read_exact(&mut rep_body).await?;
        }
        if errno != 0 {
            let code = if (1..=4095).contains(&errno) {
                errno as i32
            } else {
                libc::EIO
            };
            return Ok(Err(RawRpcError::Protocol(
                Error::new(code, format!("DTF1 op {op} failed with errno {code}")),
                true,
            )));
        }
        Ok(Ok(rep_body))
    };

    let timeout_res = tokio::time::timeout(timeout, io_fut).await;
    match timeout_res {
        Ok(Ok(Ok(bytes))) => Ok(bytes),
        Ok(Ok(Err(proto_err))) => Err(proto_err),
        Ok(Err(io_err)) => Err(RawRpcError::Transport {
            err: io_err,
            body_written,
        }),
        Err(_) => Err(RawRpcError::Transport {
            err: io::Error::new(io::ErrorKind::TimedOut, format!("DTF1 op {op} timed out")),
            body_written,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Minimal fake DTF1 server that accepts AUTH/CAPS/WRITE/READ/DATA_BARRIER/ENDMOUNT
    /// and optionally drops the first idle connection to test automatic reconnect.
    async fn spawn_fake_dtf1_server(
        expected_token: String,
        drop_after_first_op: bool,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let store: Arc<StdMutex<std::collections::HashMap<u64, Vec<u8>>>> =
            Arc::new(StdMutex::new(std::collections::HashMap::new()));
        let dropped_once = Arc::new(std::sync::atomic::AtomicBool::new(false));

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tok = expected_token.clone();
                let st = Arc::clone(&store);
                let dropped = Arc::clone(&dropped_once);
                tokio::spawn(async move {
                    let mut authed = false;
                    let mut ops = 0usize;
                    let mut hdr = [0u8; HEADER_LEN];
                    loop {
                        if stream.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let op = u16::from_be_bytes([hdr[6], hdr[7]]);
                        let req_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                        let ino = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
                        let offset = u64::from_be_bytes(hdr[32..40].try_into().unwrap());
                        let size = u64::from_be_bytes(hdr[40..48].try_into().unwrap());
                        let flags = u32::from_be_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
                        let len =
                            u32::from_be_bytes([hdr[52], hdr[53], hdr[54], hdr[55]]) as usize;
                        let mut body = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut body).await.is_err() {
                            break;
                        }

                        let (errno, rep_body) = if !authed {
                            if op == OP_AUTH && body == tok.as_bytes() {
                                authed = true;
                                (0u32, vec![0u8; 64])
                            } else {
                                (libc::EACCES as u32, Vec::new())
                            }
                        } else {
                            ops += 1;
                            match op {
                                OP_CAPS => {
                                    let mut b = vec![0u8; 56];
                                    b[..4].copy_from_slice(&SUPPORTED_DATA_CAPS.to_be_bytes());
                                    (0, b)
                                }
                                OP_WRITE => {
                                    let mut map = st.lock().unwrap();
                                    let entry = map.entry(ino).or_default();
                                    let end = offset as usize + body.len();
                                    if end > entry.len() {
                                        entry.resize(end, 0);
                                    }
                                    entry[offset as usize..end].copy_from_slice(&body);
                                    (0, (body.len() as u64).to_be_bytes().to_vec())
                                }
                                OP_READ => {
                                    let map = st.lock().unwrap();
                                    let data = map.get(&ino).cloned().unwrap_or_default();
                                    let start = (offset as usize).min(data.len());
                                    let end = (start + size as usize).min(data.len());
                                    (0, data[start..end].to_vec())
                                }
                                OP_DATA_BARRIER => {
                                    if flags == BARRIER_TRUNCATE {
                                        let mut map = st.lock().unwrap();
                                        map.entry(ino).or_default().resize(offset as usize, 0);
                                    } else if flags == BARRIER_DISCARD {
                                        st.lock().unwrap().remove(&ino);
                                    }
                                    (0, Vec::new())
                                }
                                OP_ENDMOUNT => (0, Vec::new()),
                                _ => (libc::ENOSYS as u32, Vec::new()),
                            }
                        };

                        let mut rep = [0u8; REPLY_LEN];
                        rep[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
                        rep[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
                        rep[6..8].copy_from_slice(&op.to_be_bytes());
                        rep[8..16].copy_from_slice(&req_id.to_be_bytes());
                        rep[16..20].copy_from_slice(&errno.to_be_bytes());
                        rep[20..24].copy_from_slice(&(rep_body.len() as u32).to_be_bytes());
                        if stream.write_all(&rep).await.is_err() {
                            break;
                        }
                        if !rep_body.is_empty() && stream.write_all(&rep_body).await.is_err() {
                            break;
                        }
                        if drop_after_first_op
                            && ops == 2
                            && !dropped.swap(true, Ordering::AcqRel)
                        {
                            // Close socket immediately after replying to first data op so next op
                            // observes an idle reset and auto-reconnects.
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn dtf1_client_write_read_barriers_and_reconnect() {
        let addr = spawn_fake_dtf1_server("secret-tok".to_owned(), true).await;
        let client = Dtf1DataClient::with_pool_size(addr, "secret-tok".to_owned(), 77, 1);

        let caps = client.connect_and_verify().await.expect("handshake");
        assert_eq!(caps, SUPPORTED_DATA_CAPS);

        let w = client
            .write(10, 0, b"hello dtf1 world", DirectMtimeMode::Set, 12345, 77)
            .await
            .expect("write");
        assert_eq!(w, 16);
        assert!(client.has_dirty_inode(10));

        // Give fake server a tiny moment to close the idle socket.
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Next read must transparently redial and succeed.
        let data = client.read(10, 0, 64).await.expect("read after reconnect");
        assert_eq!(data, b"hello dtf1 world");
        assert!(client.metrics.reconnects_total.load(Ordering::Relaxed) >= 1);

        client.truncate(10, 5).await.expect("truncate");
        let truncated = client.read(10, 0, 64).await.expect("read truncated");
        assert_eq!(truncated, b"hello");

        client.flush(10).await.expect("flush");
        assert!(!client.has_dirty_inode(10));

        client.discard(10).await.expect("discard");
        let empty = client.read(10, 0, 64).await.expect("read discarded");
        assert!(empty.is_empty());

        client.invalidate(10).await.expect("invalidate");
        client.endmount().await.expect("endmount");
        assert!(client
            .render_metrics_prometheus()
            .contains("dtfs_fuse_dtf1_writes_total 1"));
    }

    #[tokio::test]
    async fn dtf1_flush_does_not_clear_dirty_if_concurrent_write_advances_generation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (flush_started_tx, flush_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_flush_tx, release_flush_rx) = tokio::sync::oneshot::channel::<()>();
        let flush_started_tx = Arc::new(StdMutex::new(Some(flush_started_tx)));
        let release_flush_rx = Arc::new(AsyncMutex::new(Some(release_flush_rx)));

        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let fs_tx = Arc::clone(&flush_started_tx);
                let rf_rx = Arc::clone(&release_flush_rx);
                tokio::spawn(async move {
                    let mut hdr = [0u8; HEADER_LEN];
                    loop {
                        if stream.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let op = u16::from_be_bytes([hdr[6], hdr[7]]);
                        let req_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                        let flags = u32::from_be_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
                        let len =
                            u32::from_be_bytes([hdr[52], hdr[53], hdr[54], hdr[55]]) as usize;
                        let mut body = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        let rep_body = match op {
                            OP_AUTH => vec![0u8; 64],
                            OP_CAPS => {
                                let mut b = vec![0u8; 56];
                                b[..4].copy_from_slice(&SUPPORTED_DATA_CAPS.to_be_bytes());
                                b
                            }
                            OP_WRITE => (body.len() as u64).to_be_bytes().to_vec(),
                            OP_DATA_BARRIER if flags == BARRIER_FLUSH => {
                                if let Some(tx) = fs_tx.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                if let Some(rx) = rf_rx.lock().await.take() {
                                    let _ = rx.await;
                                }
                                Vec::new()
                            }
                            _ => Vec::new(),
                        };
                        let mut rep = [0u8; REPLY_LEN];
                        rep[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
                        rep[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
                        rep[6..8].copy_from_slice(&op.to_be_bytes());
                        rep[8..16].copy_from_slice(&req_id.to_be_bytes());
                        rep[16..20].copy_from_slice(&0u32.to_be_bytes());
                        rep[20..24].copy_from_slice(&(rep_body.len() as u32).to_be_bytes());
                        if stream.write_all(&rep).await.is_err() {
                            break;
                        }
                        if !rep_body.is_empty() && stream.write_all(&rep_body).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let client = Arc::new(Dtf1DataClient::with_pool_size(
            addr,
            "tok".to_owned(),
            99,
            4,
        ));
        client.connect_and_verify().await.unwrap();
        client
            .write(42, 0, b"first", DirectMtimeMode::Now, 0, 99)
            .await
            .unwrap();
        assert!(client.has_dirty_inode(42));

        // Start a flush that pauses mid-flight on the server.
        let c_flush = Arc::clone(&client);
        let flush_task = tokio::spawn(async move { c_flush.flush(42).await });
        flush_started_rx.await.unwrap();

        // While flush(42) is in flight, issue a second write to inode 42!
        client
            .write(42, 5, b"second", DirectMtimeMode::Now, 0, 99)
            .await
            .unwrap();

        // Allow the older flush(42) to finish -> MUST NOT clear dirty_inos[42]!
        release_flush_tx.send(()).unwrap();
        flush_task.await.unwrap().unwrap();
        assert!(
            client.has_dirty_inode(42),
            "flush must not clear dirty_inos when write generation advanced during flush"
        );

        // Subsequent flush with no concurrent writes clears dirty_inos[42].
        client.flush(42).await.unwrap();
        assert!(!client.has_dirty_inode(42));

        srv.abort();
    }

    #[tokio::test]
    async fn dtf1_guards_got_gt_step_and_written_gt_chunk_with_eproto_and_respects_caps() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let write_frame_lens: Arc<StdMutex<Vec<usize>>> = Arc::new(StdMutex::new(Vec::new()));
        let wfl_srv = Arc::clone(&write_frame_lens);

        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let wfl = Arc::clone(&wfl_srv);
                tokio::spawn(async move {
                    let mut hdr = [0u8; HEADER_LEN];
                    loop {
                        if stream.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let op = u16::from_be_bytes([hdr[6], hdr[7]]);
                        let req_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                        let ino = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
                        let size = u64::from_be_bytes(hdr[40..48].try_into().unwrap()) as usize;
                        let len =
                            u32::from_be_bytes([hdr[52], hdr[53], hdr[54], hdr[55]]) as usize;
                        let mut body = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        let rep_body = match op {
                            OP_AUTH => vec![0u8; 64],
                            OP_CAPS => {
                                // Intentionally DO NOT grant CAP_WRITE_FRAME_4M -> client must cap writes at 1 MiB!
                                let caps_no_4m = SUPPORTED_DATA_CAPS & !CAP_WRITE_FRAME_4M;
                                let mut b = vec![0u8; 56];
                                b[..4].copy_from_slice(&caps_no_4m.to_be_bytes());
                                b
                            }
                            OP_READ if ino == 700 => {
                                // Malicious/buggy reply returning MORE bytes than `step`!
                                vec![0xAA; (size + 64).min(DTFS_MAX_PAYLOAD)]
                            }
                            OP_WRITE if ino == 701 => {
                                // Malicious/buggy reply claiming MORE bytes written than `chunk_len`!
                                ((body.len() + 10) as u64).to_be_bytes().to_vec()
                            }
                            OP_WRITE => {
                                wfl.lock().unwrap().push(body.len());
                                (body.len() as u64).to_be_bytes().to_vec()
                            }
                            _ => Vec::new(),
                        };
                        let mut rep = [0u8; REPLY_LEN];
                        rep[0..4].copy_from_slice(&DTFS_MAGIC.to_be_bytes());
                        rep[4..6].copy_from_slice(&DTFS_VERSION.to_be_bytes());
                        rep[6..8].copy_from_slice(&op.to_be_bytes());
                        rep[8..16].copy_from_slice(&req_id.to_be_bytes());
                        rep[16..20].copy_from_slice(&0u32.to_be_bytes());
                        rep[20..24].copy_from_slice(&(rep_body.len() as u32).to_be_bytes());
                        if stream.write_all(&rep).await.is_err() {
                            break;
                        }
                        if !rep_body.is_empty() && stream.write_all(&rep_body).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let client = Dtf1DataClient::with_pool_size(addr, "tok".to_owned(), 5, 2);
        let granted = client.connect_and_verify().await.unwrap();
        assert_eq!(granted & CAP_WRITE_FRAME_4M, 0);

        // 1. Single-chunk read where peer returns got > size -> EPROTO!
        let err_r1 = client.read(700, 0, 128).await.unwrap_err();
        assert_eq!(err_r1.code, libc::EPROTO);

        // 2. Multi-chunk read (> 1 MiB) where 2nd step returns got > step -> EPROTO (no underflow panic)!
        let err_r2 = client.read(700, 0, DTFS_MAX_PAYLOAD + 128).await.unwrap_err();
        assert_eq!(err_r2.code, libc::EPROTO);

        // 3. Write where peer returns written > chunk_len -> EPROTO!
        let err_w = client
            .write(701, 0, b"hello", DirectMtimeMode::Now, 0, 5)
            .await
            .unwrap_err();
        assert_eq!(err_w.code, libc::EPROTO);

        // 4. Write of 1.5 MiB without CAP_WRITE_FRAME_4M MUST be split at 1 MiB (`DTFS_MAX_PAYLOAD`)!
        let payload = vec![0x55u8; DTFS_MAX_PAYLOAD + 512 * 1024];
        let written = client
            .write(702, 0, &payload, DirectMtimeMode::Now, 0, 5)
            .await
            .unwrap();
        assert_eq!(written, payload.len());
        assert_eq!(
            *write_frame_lens.lock().unwrap(),
            vec![DTFS_MAX_PAYLOAD, 512 * 1024]
        );

        srv.abort();
    }

    #[test]
    fn dirty_tracker_prunes_write_gens_across_high_churn_flush_and_discard() {
        let mut tracker = DirtyTracker::default();
        for ino in 1..=20_000u64 {
            let gen = tracker.begin_write(ino);
            tracker.mark_dirty(ino, gen);
            tracker.end_write(ino);
            if ino % 3 == 0 {
                let snap = tracker.snapshot_inode(ino);
                tracker.clear_inode_if_unchanged(ino, snap);
            } else {
                // Simulate flush-all or discard cleanup.
                let snap = tracker.snapshot_inode(ino);
                tracker.clear_inode_if_unchanged(ino, snap);
            }
        }
        assert!(tracker.dirty.is_empty());
        assert!(
            tracker.write_gens.is_empty(),
            "write_gens must not leak entries after clean flush/discard, got {}",
            tracker.write_gens.len()
        );
        assert!(tracker.inflight_writes.is_empty());

        // Trigger bulk growth then shrink_if_sparse() to verify HashMap capacity returns to OS.
        for ino in 1..=4_096u64 {
            let g = tracker.begin_write(ino);
            tracker.mark_dirty(ino, g);
            tracker.end_write(ino);
        }
        let all = tracker.snapshot_all_dirty();
        tracker.clear_all_if_unchanged(&all);
        tracker.shrink_if_sparse();
        assert!(tracker.dirty.is_empty());
        assert!(tracker.write_gens.is_empty());
        assert!(
            tracker.write_gens.capacity() <= 512,
            "write_gens capacity must shrink when sparse, got {}",
            tracker.write_gens.capacity()
        );
        assert!(
            tracker.dirty.capacity() <= 512,
            "dirty capacity must shrink when sparse, got {}",
            tracker.dirty.capacity()
        );
    }
}
