//! Unified Direct-BOS data plane abstraction (`DirectDataPlane`) supporting both
//! in-process embedded `dtfs_clientd::write_buf::DataEngine` (zero loopback hop,
//! Tier-3 NVMe CAS passthrough fds, 0-BOS-GET `user.sha256`) and optional shared
//! external node-local `dtfs-clientd` over DTF1 loopback (`Dtf1DataClient`).

use super::dtf1_client::Dtf1DataClient;
use dtfs_clientd::bos_pool::EMPTY_SHA256;
use dtfs_clientd::write_buf::{
    DataEngine, InodeFlushHoldGuard, PassthroughCasFile, ReadRequest,
};
use dtfs_proto_types::constants::CHUNK;
use dtfs_proto_types::direct::DirectMtimeMode;
use dtfs_proto_types::{Error, Result};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;

const MAX_EXTERNAL_SHA256_FILE_SIZE: u64 = 2 * 1024 * 1024 * 1024;

/// Data-plane attachment mode for `DtfsFuseV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataPlaneMode {
    /// In-process `dtfs_clientd::write_buf::DataEngine` (default: zero TCP copy,
    /// direct Tier-3 NVMe CAS fds for Linux 6.9+ `FUSE_PASSTHROUGH` and `splice(2)`).
    Embedded,
    /// Shared node-local `dtfs-clientd` daemon reached via DTF1 loopback TCP.
    ExternalClientd(SocketAddr),
}

impl Default for DataPlaneMode {
    fn default() -> Self {
        Self::Embedded
    }
}

/// Active Direct-BOS data plane backend.
pub enum DirectDataPlane {
    Embedded(Arc<DataEngine>),
    External(Arc<Dtf1DataClient>),
}

impl DirectDataPlane {
    pub fn embedded(engine: Arc<DataEngine>) -> Self {
        Self::Embedded(engine)
    }

    pub fn external(client: Arc<Dtf1DataClient>) -> Self {
        Self::External(client)
    }

    pub fn mode(&self) -> DataPlaneMode {
        match self {
            Self::Embedded(_) => DataPlaneMode::Embedded,
            Self::External(cli) => DataPlaneMode::ExternalClientd(cli.addr()),
        }
    }

    pub fn mode_name(&self) -> &'static str {
        match self {
            Self::Embedded(_) => "embedded",
            Self::External(_) => "clientd",
        }
    }

    pub fn embedded_engine(&self) -> Option<&Arc<DataEngine>> {
        match self {
            Self::Embedded(eng) => Some(eng),
            Self::External(_) => None,
        }
    }

    /// Write bytes directly into the client-side write-coalescing overlay (never to `dtfs-server`).
    pub async fn write(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
    ) -> Result<usize> {
        match self {
            Self::Embedded(eng) => {
                eng.write_async(ino, offset, data, mtime_mode, mtime_ns, mount_id)
                    .await
            }
            Self::External(cli) => {
                cli.write(ino, offset, data, mtime_mode, mtime_ns, mount_id)
                    .await
            }
        }
    }

    /// Synchronous non-blocking inline write fast path for `Embedded` mode: writes directly
    /// into `DataEngine`'s dirty overlay without spawning a Tokio task when no spill wait or
    /// async reload is needed. Returns `None` to fall back to async [`Self::write`] (always
    /// `None` in `External` mode).
    pub fn try_write_sync(
        &self,
        ino: u64,
        offset: u64,
        data: &[u8],
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
        mount_id: u64,
    ) -> Option<Result<usize>> {
        match self {
            Self::Embedded(eng) => {
                eng.try_write_sync(ino, offset, data, mtime_mode, mtime_ns, mount_id)
            }
            Self::External(_) => None,
        }
    }

    /// Read bytes directly from RAM overlay / Tier-1 RAM / Tier-3 NVMe CAS / 5-shard BOS.
    ///
    /// In `Embedded` mode, invokes `DataEngine::read_batch_verified` so `O_DIRECT` and
    /// `SharedCoherent` reads refresh stale `ReadPlanCache` entries while keeping
    /// content-addressed RAM & NVMe CAS hits. In `External` mode, synchronously awaits
    /// `cli.invalidate(ino)` before `cli.read(...)` when `min_generation.is_some()`.
    pub async fn read(
        &self,
        ino: u64,
        offset: u64,
        size: usize,
        min_generation: Option<u64>,
    ) -> Result<Vec<u8>> {
        if size == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Embedded(eng) => {
                let mut results = eng
                    .read_batch_verified(&[ReadRequest { ino, offset, size }], min_generation)
                    .await;
                results
                    .pop()
                    .unwrap_or_else(|| Err(Error::new(libc::EIO, "missing read result")))
            }
            Self::External(cli) => {
                if min_generation.is_some() {
                    cli.invalidate(ino).await?;
                }
                cli.read(ino, offset, size).await
            }
        }
    }

    /// Flush dirty writes to BOS + `commit-batch` (`target_ino == 0` flushes all inodes).
    pub async fn flush(&self, target_ino: u64, is_barrier: bool) -> Result<()> {
        match self {
            Self::Embedded(eng) => eng.flush(target_ino, is_barrier).await,
            Self::External(cli) => cli.flush(target_ino).await,
        }
    }

    /// Acquire a non-destructive per-inode flush hold (`R2-P0-3`) preventing background or
    /// barrier flushes from draining pre-truncate dirty data across a server truncate RPC.
    /// Returns `None` in `External` mode (no embedded `DataEngine`).
    pub async fn hold_inode_flush(&self, ino: u64) -> Option<InodeFlushHoldGuard> {
        match self {
            Self::Embedded(eng) => Some(eng.hold_inode_flush(ino).await),
            Self::External(_) => None,
        }
    }

    /// Ordered truncate barrier (waits in-flight flush, trims dirty buffers & `pending_enoent`).
    pub async fn truncate(&self, ino: u64, new_size: u64) -> Result<()> {
        match self {
            Self::Embedded(eng) => eng.truncate(ino, new_size).await,
            Self::External(cli) => cli.truncate(ino, new_size).await,
        }
    }

    /// Stage the truncated tail chunk at `new_size` (`new_size % CHUNK != 0`) with `tail_bytes`
    /// while trimming all higher dirty/pending chunks, WITHOUT flushing yet so callers holding
    /// [`InodeFlushHoldGuard`] can complete local staging before dropping the hold and flushing.
    pub async fn stage_truncate_tail_chunk(
        &self,
        ino: u64,
        new_size: u64,
        tail_bytes: &[u8],
        mount_id: u64,
    ) -> Result<()> {
        match self {
            Self::Embedded(eng) => {
                eng.stage_truncate_tail_chunk(ino, new_size, tail_bytes, mount_id)
                    .await
            }
            Self::External(cli) => {
                cli.truncate(ino, new_size).await?;
                let tail_rem = (new_size % (CHUNK as u64)) as usize;
                if tail_rem > 0 && !tail_bytes.is_empty() {
                    let tail_start = new_size - tail_rem as u64;
                    let take = tail_bytes.len().min(tail_rem);
                    cli.write(
                        ino,
                        tail_start,
                        &tail_bytes[..take],
                        DirectMtimeMode::Preserve,
                        0,
                        mount_id,
                    )
                    .await?;
                }
                Ok(())
            }
        }
    }

    /// Replace the tail chunk at `new_size` (`new_size % CHUNK != 0`) with `tail_bytes`
    /// (`base_truncated_at = Some(0)`, `exact_size = true`) and synchronously flush directly
    /// to BOS so `dtfs-server` never reads or writes chunk bytes during unaligned shrink.
    pub async fn truncate_tail_chunk(
        &self,
        ino: u64,
        new_size: u64,
        tail_bytes: &[u8],
        mount_id: u64,
    ) -> Result<()> {
        match self {
            Self::Embedded(eng) => {
                eng.truncate_tail_chunk(ino, new_size, tail_bytes, mount_id)
                    .await
            }
            Self::External(cli) => {
                cli.truncate(ino, new_size).await?;
                let tail_rem = (new_size % (CHUNK as u64)) as usize;
                if tail_rem > 0 && !tail_bytes.is_empty() {
                    let tail_start = new_size - tail_rem as u64;
                    let take = tail_bytes.len().min(tail_rem);
                    cli.write(
                        ino,
                        tail_start,
                        &tail_bytes[..take],
                        DirectMtimeMode::Preserve,
                        0,
                        mount_id,
                    )
                    .await?;
                    cli.flush(ino).await?;
                }
                Ok(())
            }
        }
    }

    /// Update the mtime policy for uncommitted dirty writes of `ino` in memory (0 BOS PUTs
    /// in `Embedded` mode; waits only if an upload wave for `ino` is actively in flight).
    /// Falls back to a flush barrier in `External` mode.
    pub async fn set_dirty_mtime(
        &self,
        ino: u64,
        mtime_mode: DirectMtimeMode,
        mtime_ns: u64,
    ) -> Result<()> {
        match self {
            Self::Embedded(eng) => eng.set_dirty_mtime(ino, mtime_mode, mtime_ns).await,
            Self::External(cli) => {
                if cli.has_dirty_inode(ino) {
                    cli.flush(ino).await
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Synchronous O(1) pending uncommitted size query in `Embedded` mode (`(0, 0)` in `External`
    /// mode; call [`Self::pending_size`] for async DTF1 `BARRIER_PENDING_SIZE(5)`).
    pub fn pending_size_sync(&self, ino: u64) -> (u64, u64) {
        match self {
            Self::Embedded(eng) => eng.pending_size(ino),
            Self::External(_) => (0, 0),
        }
    }

    /// Query uncommitted pending size & flags across `dirty` / `inflight` / `pending_enoent`
    /// (`BARRIER_PENDING_SIZE(5)` in `External` mode).
    pub async fn pending_size(&self, ino: u64) -> (u64, u64) {
        match self {
            Self::Embedded(eng) => eng.pending_size(ino),
            Self::External(cli) => cli.pending_size(ino).await.unwrap_or((0, 0)),
        }
    }

    /// Register a brand-new 0-byte inode so its first write skips unnecessary
    /// `GetReadPlanBatch` RMW checks cleanly in `Embedded` mode.
    pub fn mark_fresh_inode(&self, ino: u64) {
        if let Self::Embedded(eng) = self {
            eng.mark_fresh_inode(ino);
        }
    }

    /// Fast O(1) discard of unflushed dirty bytes on unlink/overwrite.
    pub async fn discard(&self, ino: u64) -> Result<()> {
        match self {
            Self::Embedded(eng) => {
                eng.discard(ino);
                Ok(())
            }
            Self::External(cli) => cli.discard(ino).await,
        }
    }

    /// Invalidate cached read plans for `ino` (`0` invalidates all read plans).
    pub fn invalidate(&self, ino: u64) {
        match self {
            Self::Embedded(eng) => eng.invalidate(ino),
            Self::External(cli) => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let cli = Arc::clone(cli);
                    handle.spawn(async move {
                        let _ = cli.invalidate(ino).await;
                    });
                }
            }
        }
    }

    /// Invalidate `fresh_inodes` (`known_zero_from`) and `ReadPlanCache` for cold/forgotten
    /// inodes (`F-P0-10`):
    /// - `Embedded`: always calls `eng.invalidate(ino)` unconditionally (O(1) sharded, 0 RPCs).
    /// - `ExternalClientd`: sends `BARRIER_INVALIDATE` ONLY if `ino` was locally truncated or
    ///   written (zero DTF1 RPC overhead for clean read-only inodes; re-tracks on transient error).
    pub fn invalidate_cold_or_forgotten(&self, ino: u64) {
        match self {
            Self::Embedded(eng) => eng.invalidate(ino),
            Self::External(cli) => {
                if cli.take_known_zero_inode(ino) {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let cli = Arc::clone(cli);
                        handle.spawn(async move {
                            if cli.invalidate(ino).await.is_err() {
                                cli.record_known_zero_inode(ino);
                            }
                        });
                    } else {
                        cli.record_known_zero_inode(ino);
                    }
                }
            }
        }
    }

    /// Async variant of [`Self::invalidate`] that awaits completion in `External` mode.
    pub async fn invalidate_async(&self, ino: u64) -> Result<()> {
        match self {
            Self::Embedded(eng) => {
                eng.invalidate(ino);
                Ok(())
            }
            Self::External(cli) => cli.invalidate(ino).await,
        }
    }

    /// O(1) check whether `ino` has any unflushed dirty/in-flight/`pending_enoent` data.
    pub fn has_dirty_inode(&self, ino: u64) -> bool {
        match self {
            Self::Embedded(eng) => eng.has_dirty_inode(ino),
            Self::External(cli) => cli.has_dirty_inode(ino),
        }
    }

    /// Open a verified immutable Tier-3 NVMe CAS backing file for Linux 6.9+
    /// `FUSE_PASSTHROUGH` or zero-copy `splice(2)` replies. Always returns `None`
    /// in `External` mode.
    pub async fn try_open_passthrough_cas_fd(
        &self,
        ino: u64,
        expected_size: u64,
    ) -> Option<PassthroughCasFile> {
        match self {
            Self::Embedded(eng) => eng.try_open_passthrough_cas_fd(ino, expected_size).await,
            Self::External(_) => None,
        }
    }

    /// Compute lowercase 64-hex SHA-256 of a file strictly on the client with zero
    /// server data reads (0-BOS-GET single-chunk fast path in `Embedded` mode;
    /// streams via `read()` in `External` mode).
    pub async fn compute_file_sha256(&self, ino: u64, file_size: u64) -> Result<Option<String>> {
        match self {
            Self::Embedded(eng) => eng.compute_file_sha256(ino, file_size).await,
            Self::External(cli) => {
                if file_size == 0 {
                    return Ok(Some(EMPTY_SHA256.to_owned()));
                }
                if file_size > MAX_EXTERNAL_SHA256_FILE_SIZE {
                    return Ok(None);
                }
                let mut hasher = Sha256::new();
                let mut offset = 0u64;
                while offset < file_size {
                    let step = (file_size - offset).min(CHUNK as u64) as usize;
                    let data = cli.read(ino, offset, step).await?;
                    hasher.update(&data);
                    offset = offset.saturating_add(data.len() as u64);
                    if data.len() < step {
                        break;
                    }
                }
                Ok(Some(hex::encode(hasher.finalize())))
            }
        }
    }

    /// Drop clean read caches (RAM read LRU, NVMe CAS, pack cache, read-plan cache).
    /// Never drops unflushed dirty write buffers!
    pub async fn drop_read_caches(&self) -> Result<()> {
        match self {
            Self::Embedded(eng) => {
                eng.drop_read_caches().await?;
                dtfs_clientd::maybe_malloc_trim();
                Ok(())
            }
            Self::External(cli) => cli.invalidate(0).await,
        }
    }

    /// Periodic low-overhead memory-governance maintenance on the active data plane.
    pub fn run_maintenance(&self) {
        match self {
            Self::Embedded(eng) => eng.run_maintenance(),
            Self::External(cli) => cli.run_maintenance(),
        }
    }

    /// Forward RSS Soft pressure (>= 80%) to the embedded data plane (halves RAM/pack caches + flush).
    pub fn apply_rss_pressure_soft(&self, first_entry: bool) {
        if let Self::Embedded(eng) = self {
            eng.apply_rss_pressure_soft(first_entry);
        }
    }

    /// Forward RSS Hard pressure (>= 92%) to the embedded data plane (drops clean caches + backpressure).
    pub fn apply_rss_pressure_hard(&self, first_entry: bool) {
        if let Self::Embedded(eng) = self {
            eng.apply_rss_pressure_hard(first_entry);
        }
    }

    /// Release RSS Hard write backpressure (Hard -> Soft transition < 88%).
    pub fn release_rss_hard_backpressure(&self) {
        if let Self::Embedded(eng) = self {
            eng.release_rss_hard_backpressure();
        }
    }

    /// Recover embedded data-plane caches back to baseline after RSS drops below 72%.
    pub fn recover_rss_normal(&self) {
        if let Self::Embedded(eng) = self {
            eng.recover_rss_normal();
        }
    }

    /// Final unmount flush barrier.
    pub async fn endmount(&self) -> Result<()> {
        match self {
            Self::Embedded(eng) => eng.flush(0, true).await,
            Self::External(cli) => cli.endmount().await,
        }
    }

    /// Render data-plane Prometheus metrics (`dtfs_clientd_*` in `Embedded` mode,
    /// `dtfs_fuse_dtf1_*` in `External` mode).
    pub fn render_metrics_prometheus(&self) -> String {
        match self {
            Self::Embedded(eng) => eng.metrics().render_prometheus(),
            Self::External(cli) => cli.render_metrics_prometheus(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_clientd::dtf1::{
        BARRIER_INVALIDATE, DTFS_MAGIC, DTFS_VERSION, HEADER_LEN, OP_AUTH, OP_CAPS,
        OP_DATA_BARRIER, OP_READ, REPLY_LEN, SUPPORTED_DATA_CAPS,
    };
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn external_read_with_min_generation_synchronously_invalidates_before_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ops_log: Arc<StdMutex<Vec<(u16, u32)>>> = Arc::new(StdMutex::new(Vec::new()));
        let ops_srv = Arc::clone(&ops_log);

        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let log = Arc::clone(&ops_srv);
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
                            OP_DATA_BARRIER => {
                                log.lock().unwrap().push((op, flags));
                                Vec::new()
                            }
                            OP_READ => {
                                log.lock().unwrap().push((op, flags));
                                b"fresh".to_vec()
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

        let cli = Arc::new(Dtf1DataClient::new(addr, "tok".to_owned(), 42));
        let dp = DirectDataPlane::external(cli);

        // External mode never performs inline sync writes.
        assert!(dp
            .try_write_sync(99, 0, b"sync", DirectMtimeMode::Set, 123, 42)
            .is_none());

        // 1. Read with `min_generation = None`: only OP_READ.
        let d1 = dp.read(99, 0, 5, None).await.unwrap();
        assert_eq!(d1, b"fresh");
        assert_eq!(*ops_log.lock().unwrap(), vec![(OP_READ, 0)]);

        // 2. Read with `min_generation = Some(u64::MAX)`: MUST send BARRIER_INVALIDATE BEFORE OP_READ!
        ops_log.lock().unwrap().clear();
        let d2 = dp.read(99, 0, 5, Some(u64::MAX)).await.unwrap();
        assert_eq!(d2, b"fresh");
        assert_eq!(
            *ops_log.lock().unwrap(),
            vec![(OP_DATA_BARRIER, BARRIER_INVALIDATE), (OP_READ, 0)]
        );

        srv.abort();
    }
}
