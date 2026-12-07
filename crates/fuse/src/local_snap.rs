//! Local-first snapshot layer (PRD: `prd/snapshot-local-clone.md`).
//!
//! A local snapshot freezes the server metadata root (`snapshot_begin`) plus
//! the bytes this mount has acknowledged but not yet delivered (captured from
//! the writeback queue as whole 1 MiB chunks). The captured chunks stay in a
//! session-scoped overlay: reads through a same-node clone that land in an
//! overlaid chunk are answered from the overlay, everything else goes to the
//! server. A background uploader ships the chunks through the token-guarded
//! `snapshot_chunk_put` RPC (content addressed, idempotent), reports progress
//! under the server-enforced throttle (≤100 accepted reports, ≥500 ms apart),
//! and finally rebases the overlay into the frozen tree through
//! `snapshot_commit`'s `overlays` manifest.
//!
//! The layer is deliberately session-scoped: an unmount/daemon crash loses the
//! overlay and the server record fails through its token TTL (documented).

use crate::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

/// Must equal `dtfs_proto_types::constants::CHUNK`: the overlay is chunk granular.
pub(crate) const SNAP_CHUNK: u64 = 1 << 20;
/// Server-enforced throttle floor; the client also merges reports to this.
pub(crate) const REPORT_INTERVAL: Duration = Duration::from_millis(500);
const UPLOAD_RETRY_MIN: Duration = Duration::from_millis(100);
const UPLOAD_RETRY_MAX: Duration = Duration::from_secs(2);
const COMMIT_ATTEMPTS: u32 = 5;

#[derive(Clone)]
pub(crate) struct OverlayChunk {
    pub(crate) digest: String,
    pub(crate) bytes: Arc<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapState {
    LocalOnly,
    Uploading,
    Ready,
    Failed,
}

impl SnapState {
    fn as_str(self) -> &'static str {
        match self {
            SnapState::LocalOnly => "LOCAL_ONLY",
            SnapState::Uploading => "UPLOADING",
            SnapState::Ready => "READY",
            SnapState::Failed => "FAILED",
        }
    }
}

pub(crate) struct Snap {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) token: String,
    pub(crate) created_ns: u64,
    pub(crate) state: SnapState,
    pub(crate) pct: u8,
    /// Server-reported capture consistency (`point_in_time` unless the
    /// kernel-writeback quiesce cap was hit with a continuous writer).
    pub(crate) consistency: String,
    pub(crate) fail: Option<String>,
    /// Source inode -> chunk index -> captured whole-chunk content.
    pub(crate) overlay: BTreeMap<u64, BTreeMap<u64, OverlayChunk>>,
    /// Captured position at chunk start -> logical file size after overlays.
    pub(crate) sizes: BTreeMap<u64, u64>,
    pub(crate) bytes_total: u64,
    pub(crate) bytes_done: u64,
    pub(crate) paused: bool,
    /// Live uploader claim: `Some` while a background uploader thread may
    /// still run (the thread clears the flag when it exits). `snap_upload
    /// start` on a paused record resumes this parked thread instead of
    /// spawning a second one that would ship the same chunks twice (B10).
    pub(crate) uploader: Option<Arc<AtomicBool>>,
    pub(crate) deleted: Arc<AtomicBool>,
}

impl Snap {
    pub(crate) fn json(&self) -> Value {
        json!({
            "name": self.name,
            "path": self.path,
            "created_ns": self.created_ns,
            "state": self.state.as_str(),
            "pct": self.pct,
            "bytes_done": self.bytes_done,
            "bytes_total": self.bytes_total,
            "paused": self.paused,
            "consistency": self.consistency,
            "fail_reason": self.fail,
            "overlay_files": self.overlay.len(),
            "overlay_chunks": self.overlay.values().map(BTreeMap::len).sum::<usize>(),
            // Source inodes with captured bytes: tests and operators resolve
            // these through server `ls` stats to know which files a pending
            // clone can read without the server data path.
            "overlay_inodes": self.overlay.keys().copied().collect::<Vec<u64>>(),
        })
    }
}

struct Inner {
    snaps: BTreeMap<String, Arc<Mutex<Snap>>>,
    /// Clone remote inode -> (snapshot name, source inode). Entries are
    /// removed on the clone inode's first write (read-your-writes must win
    /// over the captured bytes once the file diverges).
    clones: BTreeMap<u64, (String, u64)>,
}

/// Snapshot control transport: the metadata gRPC channel (survives a data
/// network cut). Implemented by `dtfs_client::FuseClient::admin_rpc`.
pub(crate) trait SnapRpc: Send + Sync {
    fn snap_rpc(&self, op: &str, args: Value) -> Result<Value>;
}

pub(crate) struct LocalSnapshots {
    inner: Mutex<Inner>,
    rpc: std::sync::Arc<dyn SnapRpc>,
}

/// One read segment of a mixed overlay/server read.
pub(crate) enum ReadPiece {
    Overlay(Vec<u8>),
    Server { offset: u64, len: usize },
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| Error::new(libc::EIO, "local snapshot lock poisoned"))
}

fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

impl LocalSnapshots {
    pub(crate) fn new(rpc: std::sync::Arc<dyn SnapRpc>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                snaps: BTreeMap::new(),
                clones: BTreeMap::new(),
            }),
            rpc,
        })
    }

    /// Control RPC for callers that do not hold the client (clone/create
    /// glue in the daemon).
    pub(crate) fn admin_rpc(&self, op: &str, args: Value) -> Result<Value> {
        self.rpc.snap_rpc(op, args)
    }

    pub(crate) fn snapshot(&self, name: &str) -> Result<Arc<Mutex<Snap>>> {
        lock(&self.inner)?
            .snaps
            .get(name)
            .cloned()
            .ok_or_else(|| Error::new(libc::ENOENT, "local snapshot missing"))
    }

    pub(crate) fn register(&self, snap: Snap) -> Result<Arc<Mutex<Snap>>> {
        let name = snap.name.clone();
        let cell = Arc::new(Mutex::new(snap));
        lock(&self.inner)?.snaps.insert(name, cell.clone());
        Ok(cell)
    }

    /// Bind the server clone's inodes to the snapshot's overlay inodes. Only
    /// overlaid source inodes are present, so a populated map is a precise
    /// "this file has captured bytes" signal for the read path.
    pub(crate) fn register_clone(&self, name: &str, map: &BTreeMap<u64, u64>) -> Result<()> {
        let mut inner = lock(&self.inner)?;
        for (source, clone_ino) in map {
            inner.clones.insert(*clone_ino, (name.to_owned(), *source));
        }
        Ok(())
    }

    /// Synthesized size for a clone inode whose frozen server metadata
    /// predates the captured bytes (data never uploaded): without it the
    /// clone looks zero-length and reads never reach the overlay.
    pub(crate) fn overlay_size(&self, clone_remote: u64) -> Option<u64> {
        let (name, source) = lock(&self.inner).ok()?.clones.get(&clone_remote).cloned()?;
        let cell = lock(&self.inner).ok()?.snaps.get(&name).cloned()?;
        let snap = cell.lock().ok()?;
        snap.sizes.get(&source).copied()
    }

    /// A clone inode diverged (write/truncate): the overlay no longer applies.
    pub(crate) fn mark_written(&self, remote: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.clones.remove(&remote);
        }
    }

    /// Split one read into overlay pieces (captured bytes) and server pieces.
    /// Returns `None` when the inode has no overlay (normal path) and an empty
    /// plan is impossible (the caller passes size > 0).
    pub(crate) fn read_plan(&self, clone_remote: u64, offset: u64, size: usize) -> Option<Vec<ReadPiece>> {
        let (name, source) = lock(&self.inner).ok()?.clones.get(&clone_remote).cloned()?;
        let cell = lock(&self.inner).ok()?.snaps.get(&name).cloned()?;
        let snap = cell.lock().ok()?;
        let chunks = snap.overlay.get(&source)?;
        let end = offset.checked_add(size as u64)?;
        let mut pieces = Vec::new();
        let mut cursor = offset;
        while cursor < end {
            let index = cursor / SNAP_CHUNK;
            let chunk_start = index * SNAP_CHUNK;
            let chunk_end = chunk_start + SNAP_CHUNK;
            let take_end = end.min(chunk_end);
            let len = (take_end - cursor) as usize;
            match chunks.get(&index) {
                Some(chunk) => {
                    let lo = (cursor - chunk_start) as usize;
                    let hi = lo + len;
                    if hi > chunk.bytes.len() {
                        // The captured chunk is shorter than the request
                        // (file tail): the tail bytes come from the server.
                        let avail = chunk.bytes.len().saturating_sub(lo);
                        if avail > 0 {
                            pieces.push(ReadPiece::Overlay(chunk.bytes[lo..lo + avail].to_vec()));
                        }
                        pieces.push(ReadPiece::Server {
                            offset: cursor + avail as u64,
                            len: len - avail,
                        });
                    } else {
                        pieces.push(ReadPiece::Overlay(chunk.bytes[lo..hi].to_vec()));
                    }
                }
                None => pieces.push(ReadPiece::Server { offset: cursor, len }),
            }
            cursor = take_end;
        }
        Some(pieces)
    }

    pub(crate) fn list_json(&self) -> Result<Value> {
        let inner = lock(&self.inner)?;
        let mut out = Vec::with_capacity(inner.snaps.len());
        for cell in inner.snaps.values() {
            if let Ok(snap) = cell.lock() {
                out.push(snap.json());
            }
        }
        Ok(Value::Array(out))
    }

    pub(crate) fn stat_json(&self, name: &str) -> Result<Value> {
        let cell = self.snapshot(name)?;
        let snap = cell.lock().map_err(|_| Error::new(libc::EIO, "snap lock"))?;
        Ok(snap.json())
    }

    /// Stop a local snapshot: pending records abort on the server (token
    /// held here); READY ones go through the normal snapshot delete.
    pub(crate) fn delete(&self, name: &str) -> Result<Value> {
        let cell = self.snapshot(name)?;
        let (token, state) = {
            let snap = cell.lock().map_err(|_| Error::new(libc::EIO, "snap lock"))?;
            snap.deleted.store(true, Ordering::Release);
            (snap.token.clone(), snap.state)
        };
        // Pending/FAILED records are removed through the token-guarded
        // `snapshot_delete` interception; a READY name falls through to the
        // durable snapshot delete (the extra token argument is ignored there).
        let outcome = self
            .rpc
            .snap_rpc("snapshot_delete", json!({"name": name, "token": token}))
            .map(|_| ());
        let _ = state;
        if let Err(error) = outcome {
            // A vanished server record is fine (expired/aborted elsewhere).
            if error.code != libc::ENOENT {
                // A3-38: a transient RPC failure must not destroy the local
                // record, token or clone bindings — un-mark and keep them so
                // a retry can finish the delete.
                if let Ok(snap) = cell.lock() {
                    snap.deleted.store(false, Ordering::Release);
                }
                return Err(error);
            }
        }
        let mut inner = lock(&self.inner)?;
        inner.snaps.remove(name);
        inner.clones.retain(|_, (snap, _)| snap != name);
        drop(inner);
        Ok(json!({"name": name, "deleted": true}))
    }

    pub(crate) fn set_paused(&self, name: &str, paused: bool) -> Result<Value> {
        let cell = self.snapshot(name)?;
        let mut snap = cell.lock().map_err(|_| Error::new(libc::EIO, "snap lock"))?;
        snap.paused = paused;
        Ok(snap.json())
    }

    /// Background upload: chunk objects first, then the commit manifest.
    /// Returns true when this call spawned the thread. The claim happens
    /// under the record lock, so a `snap_upload start` racing the create-time
    /// spawn (or another `start`) never runs two uploaders for one snapshot:
    /// a paused capture keeps its parked thread and only needs `paused`
    /// cleared (that thread polls the flag every 100 ms).
    pub(crate) fn start_uploader(self: &Arc<Self>, cell: Arc<Mutex<Snap>>) -> bool {
        let live = Arc::new(AtomicBool::new(true));
        match cell.lock() {
            Ok(mut snap) => {
                // Only a LocalOnly record (fresh capture or a gate-reset
                // Failed one) may own a new uploader: Uploading/Ready are
                // already owned or finished.
                if matches!(
                    snap.state,
                    SnapState::Uploading | SnapState::Ready | SnapState::Failed
                ) {
                    return false;
                }
                if snap
                    .uploader
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    return false;
                }
                snap.uploader = Some(Arc::clone(&live));
            }
            Err(_) => return false,
        }
        let snaps = Arc::clone(self);
        let worker_cell = Arc::clone(&cell);
        let worker_live = Arc::clone(&live);
        let spawned = std::thread::Builder::new()
            .name("dtfs-snap-upload".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                snaps.upload_loop(worker_cell);
                worker_live.store(false, Ordering::Release);
            });
        if let Err(error) = spawned {
            live.store(false, Ordering::Release);
            if let Ok(mut snap) = cell.lock() {
                snap.uploader = None;
                snap.state = SnapState::Failed;
                snap.fail = Some(format!("uploader spawn: {error}"));
            }
            return false;
        }
        true
    }

    fn upload_loop(self: Arc<Self>, cell: Arc<Mutex<Snap>>) {
        let prepared = {
            let snap = match cell.lock() {
                Ok(snap) => snap,
                Err(_) => return,
            };
            let mut chunks: Vec<(u64, u64, OverlayChunk)> = Vec::new();
            for (ino, by_index) in &snap.overlay {
                for (index, chunk) in by_index {
                    chunks.push((*ino, *index, chunk.clone()));
                }
            }
            chunks.sort_by_key(|(ino, index, _)| (*ino, *index));
            (snap.name.clone(), snap.token.clone(), snap.sizes.clone(), chunks, snap.deleted.clone())
        };
        let (name, token, sizes, chunks, deleted) = prepared;
        let mut done = 0u64;
        let mut last_report: Option<Instant> = None;
        let mut manifest: BTreeMap<u64, Vec<(u64, String)>> = BTreeMap::new();
        for (ino, index, chunk) in chunks {
            loop {
                if deleted.load(Ordering::Acquire) {
                    return;
                }
                let paused = cell.lock().map(|snap| snap.paused).unwrap_or(false);
                if paused {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                let data = STANDARD.encode(chunk.bytes.as_slice());
                match self.rpc.snap_rpc(
                    "snapshot_chunk_put",
                    json!({"name": name, "token": token, "digest": chunk.digest, "data": data}),
                ) {
                    Ok(_) => break,
                    Err(error) if hard_snapshot_error(&error) => {
                        fail_local(&cell, error.message.clone());
                        return;
                    }
                    Err(_) => {
                        std::thread::sleep(UPLOAD_RETRY_MIN);
                        continue;
                    }
                }
            }
            done = done.saturating_add(chunk.bytes.len() as u64);
            manifest.entry(ino).or_default().push((index, chunk.digest));
            if let Ok(mut snap) = cell.lock() {
                snap.bytes_done = done;
                snap.state = SnapState::Uploading;
                snap.pct = if snap.bytes_total == 0 {
                    99
                } else {
                    ((done as u128 * 100 / snap.bytes_total as u128) as u8).min(99)
                };
            }
            // Merge reports to the throttle floor; rejections are harmless.
            if last_report.is_none_or(|at| at.elapsed() >= REPORT_INTERVAL) {
                last_report = Some(Instant::now());
                let pct = cell.lock().map(|snap| snap.pct).unwrap_or(1);
                let _ = self.rpc.snap_rpc(
                    "snapshot_progress",
                    json!({
                        "name": name,
                        "token": token,
                        "pct": pct.max(1),
                        "bytes_done": done,
                        "bytes_total": cell.lock().map(|s| s.bytes_total).unwrap_or(0),
                    }),
                );
            }
        }
        let overlays: Vec<Value> = manifest
            .iter()
            .map(|(ino, chunks)| {
                json!({
                    "ino": ino,
                    "size": sizes.get(ino).copied().unwrap_or(0),
                    "chunks": chunks
                        .iter()
                        .map(|(index, digest)| json!({"index": index, "digest": digest}))
                        .collect::<Vec<_>>(),
                })
            })
            .collect();
        let mut attempts = 0;
        loop {
            if deleted.load(Ordering::Acquire) {
                return;
            }
            if cell.lock().map(|snap| snap.paused).unwrap_or(false) {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            let answer = self.rpc.snap_rpc(
                "snapshot_commit",
                json!({"name": name, "token": token, "overlays": overlays}),
            );
            match answer {
                Ok(value) => {
                    if let Ok(mut snap) = cell.lock() {
                        snap.state = SnapState::Ready;
                        snap.pct = 100;
                        snap.bytes_done = snap.bytes_total;
                    }
                    let _ = value;
                    return;
                }
                Err(error) if error.code == libc::EAGAIN && attempts < COMMIT_ATTEMPTS => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(200));
                }
                // A3-35: the EAGAIN ceiling means the server will not take the
                // commit; PRD §5.3 requires an explicit abort + FAILED, not an
                // endless 2 s retry loop.
                Err(error) if error.code == libc::EAGAIN => {
                    let _ = self.rpc.snap_rpc(
                        "snapshot_abort",
                        json!({"name": name, "token": token}),
                    );
                    fail_local(&cell, error.message.clone());
                    return;
                }
                Err(error) if hard_snapshot_error(&error) => {
                    fail_local(&cell, error.message.clone());
                    return;
                }
                Err(_) => {
                    std::thread::sleep(UPLOAD_RETRY_MAX);
                }
            }
        }
    }
}

fn fail_local(cell: &Arc<Mutex<Snap>>, reason: String) {
    if let Ok(mut snap) = cell.lock() {
        snap.state = SnapState::Failed;
        snap.fail = Some(reason);
        // The failing uploader returns right after this: release its claim so
        // a later `retry` can spawn a fresh one (a Failed record is never
        // considered to have a live uploader).
        if let Some(flag) = snap.uploader.take() {
            flag.store(false, Ordering::Release);
        }
    }
}

fn hard_snapshot_error(error: &Error) -> bool {
    matches!(error.code, libc::EACCES | libc::ENOENT | libc::EINVAL)
}

/// Assemble the full content of one chunk from a server read plus captured
/// dirty ranges. `ranges` are (offset, bytes) sorted; `size` bounds the chunk.
pub(crate) fn assemble_chunk(
    base: Vec<u8>,
    chunk_start: u64,
    chunk_len: usize,
    ranges: &[(u64, Vec<u8>)],
) -> Vec<u8> {
    let mut out = base;
    out.resize(chunk_len, 0);
    let chunk_end = chunk_start.saturating_add(chunk_len as u64);
    for (offset, data) in ranges {
        let range_end = offset.saturating_add(data.len() as u64);
        let copy_start = (*offset).max(chunk_start);
        let copy_end = range_end.min(chunk_end);
        if copy_start >= copy_end {
            continue;
        }
        let dst_lo = (copy_start - chunk_start) as usize;
        let src_lo = (copy_start - *offset) as usize;
        let take = (copy_end - copy_start) as usize;
        out[dst_lo..dst_lo + take].copy_from_slice(&data[src_lo..src_lo + take]);
    }
    out
}

pub(crate) fn chunk_digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The chunk index range covered by a set of captured ranges for one file.
pub(crate) fn chunk_indices(ranges: &[(u64, Vec<u8>)]) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for (offset, data) in ranges {
        if data.is_empty() {
            continue;
        }
        let first = *offset / SNAP_CHUNK;
        let last = (*offset + data.len() as u64 - 1) / SNAP_CHUNK;
        for index in first..=last {
            out.insert(index);
        }
    }
    out
}

#[allow(dead_code)]
fn now_for_tests() -> u64 {
    unix_ns()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoRpc;

    impl SnapRpc for NoRpc {
        fn snap_rpc(&self, _: &str, _: Value) -> Result<Value> {
            Err(Error::new(libc::EOPNOTSUPP, "test rpc"))
        }
    }

    fn snaps() -> Arc<LocalSnapshots> {
        LocalSnapshots::new(Arc::new(NoRpc))
    }

    fn snap_with_chunk(ino: u64, index: u64, bytes: &[u8]) -> Snap {
        let mut overlay = BTreeMap::new();
        let mut by_index = BTreeMap::new();
        by_index.insert(
            index,
            OverlayChunk {
                digest: chunk_digest(bytes),
                bytes: Arc::new(bytes.to_vec()),
            },
        );
        overlay.insert(ino, by_index);
        Snap {
            name: "s1".into(),
            path: "/src".into(),
            token: "t".into(),
            created_ns: 1,
            state: SnapState::LocalOnly,
            pct: 0,
            consistency: "point_in_time".into(),
            fail: None,
            overlay,
            sizes: BTreeMap::from([(ino, bytes.len() as u64)]),
            bytes_total: bytes.len() as u64,
            bytes_done: 0,
            paused: false,
            uploader: None,
            deleted: Arc::new(AtomicBool::new(false)),
        }
    }

    struct DenyRpc;

    impl SnapRpc for DenyRpc {
        fn snap_rpc(&self, _: &str, _: Value) -> Result<Value> {
            Err(Error::new(libc::EACCES, "denied"))
        }
    }

    // A3-38: a transient admin-RPC failure must keep the local record, token
    // and clone bindings so the delete can be retried.
    #[test]
    fn delete_failure_keeps_the_local_record() {
        let snaps = LocalSnapshots::new(Arc::new(DenyRpc));
        let cell = snaps.register(snap_with_chunk(5, 0, b"x")).unwrap();
        let error = snaps.delete("s1").unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        assert!(snaps.snapshot("s1").is_ok(), "record survives a failed delete");
        assert!(!cell.lock().unwrap().deleted.load(Ordering::Acquire));
    }

    #[test]
    fn assemble_splices_dirty_ranges_into_server_base() {
        let base = b"AAAAAAAA".to_vec();
        let ranges = vec![(2u64, b"xy".to_vec()), (6u64, b"zz".to_vec())];
        let out = assemble_chunk(base, 0, 8, &ranges);
        assert_eq!(&out, b"AAxyAAzz");
    }

    #[test]
    fn chunk_indices_span_boundaries() {
        let ranges = vec![
            (SNAP_CHUNK - 2, vec![7u8; 4]), // crosses chunk 0 -> 1
            (3 * SNAP_CHUNK + 5, vec![1u8; 1]),
        ];
        let indices: Vec<u64> = chunk_indices(&ranges).into_iter().collect();
        assert_eq!(indices, vec![0, 1, 3]);
    }

    #[test]
    fn read_plan_splits_overlay_and_server() {
        let snaps = snaps();
        let bytes = b"abcdefgh";
        snaps.register(snap_with_chunk(7, 0, bytes)).unwrap();
        snaps
            .register_clone("s1", &BTreeMap::from([(7u64, 100u64)]))
            .unwrap();
        let plan = snaps.read_plan(100, 2, 4).expect("clone inode");
        assert_eq!(plan.len(), 1);
        match &plan[0] {
            ReadPiece::Overlay(data) => assert_eq!(data, b"cdef"),
            ReadPiece::Server { .. } => panic!("expected overlay piece"),
        }
        // A read past the captured chunk tail falls back to the server.
        let plan = snaps.read_plan(100, 6, 6).expect("clone inode");
        assert_eq!(plan.len(), 2);
        match &plan[0] {
            ReadPiece::Overlay(data) => assert_eq!(data, b"gh"),
            ReadPiece::Server { .. } => panic!("expected overlay piece"),
        }
        match &plan[1] {
            ReadPiece::Server { offset, len } => {
                assert_eq!((*offset, *len), (8, 4));
            }
            ReadPiece::Overlay(_) => panic!("expected server piece"),
        }
    }

    #[test]
    fn clone_writes_remove_the_overlay_binding() {
        let snaps = snaps();
        snaps.register(snap_with_chunk(7, 0, b"abcdefgh")).unwrap();
        snaps
            .register_clone("s1", &BTreeMap::from([(7u64, 100u64)]))
            .unwrap();
        assert!(snaps.read_plan(100, 0, 1).is_some());
        snaps.mark_written(100);
        assert!(snaps.read_plan(100, 0, 1).is_none());
    }

    #[test]
    fn unoverlaid_inodes_use_the_normal_path() {
        let snaps = snaps();
        snaps.register(snap_with_chunk(7, 0, b"abc")).unwrap();
        snaps
            .register_clone("s1", &BTreeMap::from([(7u64, 100u64)]))
            .unwrap();
        // A different inode in the same clone has no captured bytes.
        assert!(snaps.read_plan(101, 0, 1).is_none());
        // A chunk the snapshot did not capture falls back to the server.
        let plan = snaps.read_plan(100, SNAP_CHUNK, 1).expect("clone inode");
        assert_eq!(plan.len(), 1);
        assert!(matches!(plan[0], ReadPiece::Server { .. }));
    }

    #[test]
    fn assemble_chunk_slices_range_spanning_previous_chunk() {
        let mut span = vec![b'A'; SNAP_CHUNK as usize];
        span.extend_from_slice(b"TAIL_BYTES");
        let ranges = vec![(0u64, span)];
        let chunk0 = assemble_chunk(Vec::new(), 0, SNAP_CHUNK as usize, &ranges);
        let chunk1 = assemble_chunk(Vec::new(), SNAP_CHUNK, 10, &ranges);
        assert!(chunk0.iter().all(|&b| b == b'A'));
        assert_eq!(chunk1, b"TAIL_BYTES");
    }
}
