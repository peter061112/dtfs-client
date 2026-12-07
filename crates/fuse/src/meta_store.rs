//! Session-scoped directory-snapshot cache on the client cache disk
//! (UC-033 A9 / PRD "元数据条目命名空间缓存").
//!
//! Entries are the server's published directory listings keyed by the
//! session's remote inode. Every record carries the absolute wall-clock
//! deadline of the *original* response: a disk hit never extends staleness.
//! The namespace is discarded when the mount opens (server inode identities
//! are not proven stable across sessions), and it is clean, LRU-evictable
//! metadata — the writeback staging area (`dirty/`) is a separate budget and
//! is never evicted.

use crate::{Error, Result};
use dtfs_client::Entry;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

static META_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// One stored directory listing. `complete` is false for listings that hit
/// the server's entry cap: those are never stored (a truncated listing must
/// not produce a negative answer).
#[derive(Serialize, Deserialize)]
pub(crate) struct DirSnapshot {
    pub entries: Vec<Entry>,
    pub complete: bool,
    pub expires_unix_ns: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MetaStoreStat {
    pub hits: u64,
    pub misses: u64,
    pub stale: u64,
    pub evictions: u64,
    pub bytes: u64,
    pub discarded_on_open: u64,
}

struct Rec {
    size: u64,
}

#[derive(Default)]
struct State {
    used: u64,
    seq: u64,
    records: HashMap<u64, (Rec, u64)>,
    hits: u64,
    misses: u64,
    stale: u64,
    evictions: u64,
    discarded_on_open: u64,
}

pub(crate) struct MetaDiskStore {
    root: PathBuf,
    capacity: u64,
    state: Mutex<State>,
}

/// Wall-clock nanoseconds since the epoch; the cache's expiry domain.
pub(crate) fn unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

impl MetaDiskStore {
    pub(crate) fn open(root: &Path, capacity: u64) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "metadata cache capacity must be positive",
            ));
        }
        fs::create_dir_all(root)?;
        let mut discarded = 0u64;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                discarded += entry.metadata().map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            capacity,
            state: Mutex::new(State {
                discarded_on_open: discarded,
                ..State::default()
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn path_for(&self, ino: u64) -> PathBuf {
        self.root.join(format!("dir-{ino}.json"))
    }

    /// Load a snapshot if its original deadline has not passed. Expired or
    /// unreadable records are a miss (expired records are removed so the
    /// directory doesn't fill with dead entries).
    pub(crate) fn get_dir(&self, ino: u64, now_unix_ns: u64) -> Option<DirSnapshot> {
        {
            let mut state = self.lock();
            if !state.records.contains_key(&ino) {
                state.misses += 1;
                return None;
            }
        }
        let bytes = match fs::read(self.path_for(ino)) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.remove_dir(ino);
                self.lock().misses += 1;
                return None;
            }
        };
        let snapshot: DirSnapshot = match serde_json::from_slice(&bytes) {
            Ok(snapshot) => snapshot,
            Err(_) => {
                self.remove_dir(ino);
                self.lock().misses += 1;
                return None;
            }
        };
        let mut state = self.lock();
        if snapshot.expires_unix_ns <= now_unix_ns || !snapshot.complete {
            state.stale += 1;
            drop(state);
            self.remove_dir(ino);
            return None;
        }
        state.seq += 1;
        let seq = state.seq;
        if let Some(record) = state.records.get_mut(&ino) {
            record.1 = seq;
        }
        state.hits += 1;
        Some(snapshot)
    }

    /// Store one complete listing with its original absolute deadline. The
    /// write is a clean-cache write: temp + rename, best effort, never an
    /// error into the caller.
    pub(crate) fn put_dir(&self, ino: u64, snapshot: &DirSnapshot) {
        if !snapshot.complete {
            return;
        }
        let bytes = match serde_json::to_vec(snapshot) {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let size = bytes.len() as u64;
        if size > self.capacity {
            return;
        }
        let seq = META_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .root
            .join(format!("dir-{ino}.tmp.{}.{seq}", std::process::id()));
        if fs::write(&tmp, &bytes).is_err() || fs::rename(&tmp, self.path_for(ino)).is_err() {
            let _ = fs::remove_file(&tmp);
            return;
        }
        let mut state = self.lock();
        state.seq += 1;
        let seq = state.seq;
        if let Some((record, _)) = state.records.remove(&ino) {
            state.used = state.used.saturating_sub(record.size);
        }
        state.used += size;
        state.records.insert(ino, (Rec { size }, seq));
        let mut evicted = Vec::new();
        while state.used > self.capacity {
            let victim = state
                .records
                .iter()
                .filter(|(victim, _)| **victim != ino)
                .min_by_key(|(_, (_, seq))| *seq)
                .map(|(victim, _)| *victim);
            let Some(victim) = victim else {
                break;
            };
            if let Some((record, _)) = state.records.remove(&victim) {
                state.used = state.used.saturating_sub(record.size);
                state.evictions += 1;
                evicted.push(victim);
            }
        }
        drop(state);
        for victim in evicted {
            let _ = fs::remove_file(self.path_for(victim));
        }
    }

    /// Conservative invalidation for one directory (local mutations).
    pub(crate) fn remove_dir(&self, ino: u64) {
        let _ = fs::remove_file(self.path_for(ino));
        let mut state = self.lock();
        if let Some((record, _)) = state.records.remove(&ino) {
            state.used = state.used.saturating_sub(record.size);
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let mut state = self.lock();
        state.used = 0;
        state.records.clear();
    }

    pub(crate) fn stat(&self) -> MetaStoreStat {
        let state = self.lock();
        MetaStoreStat {
            hits: state.hits,
            misses: state.misses,
            stale: state.stale,
            evictions: state.evictions,
            bytes: state.used,
            discarded_on_open: state.discarded_on_open,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dtfs_client::FileStat;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    fn dummy_entry(tag: usize, idx: u64) -> Entry {
        Entry {
            name: format!("w{tag}-f{idx:03}"),
            stat: FileStat {
                ino: 1000 + idx,
                kind: "file".into(),
                size: idx,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                blocks: Some(1),
                rdev: 0,
                xattr_hint: 0,
            },
        }
    }

    #[test]
    fn concurrent_put_dir_same_inode_uses_unique_temp_files_without_corruption() {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "dtfs-meta-store-race-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(MetaDiskStore::open(&root, 16 << 20).unwrap());
        let expiry = unix_ns().saturating_add(60_000_000_000);
        let done = Arc::new(AtomicBool::new(false));

        let mut writers = Vec::new();
        for tid in 0..8usize {
            let store = store.clone();
            writers.push(std::thread::spawn(move || {
                let entries: Vec<Entry> = (0..16u64).map(|i| dummy_entry(tid, i)).collect();
                let snap = DirSnapshot {
                    entries,
                    complete: true,
                    expires_unix_ns: expiry,
                };
                for _ in 0..40 {
                    store.put_dir(42, &snap);
                }
            }));
        }
        let mut readers = Vec::new();
        for _ in 0..2 {
            let store = store.clone();
            let done = done.clone();
            readers.push(std::thread::spawn(move || {
                let mut observed = 0usize;
                while !done.load(Ordering::Acquire) {
                    if let Some(snap) = store.get_dir(42, unix_ns()) {
                        assert!(snap.complete);
                        assert_eq!(snap.entries.len(), 16);
                        observed += 1;
                    }
                }
                observed
            }));
        }
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Release);
        for r in readers {
            let _ = r.join().unwrap();
        }
        let final_snap = store
            .get_dir(42, unix_ns())
            .expect("final snapshot must remain readable after concurrent writes");
        assert_eq!(final_snap.entries.len(), 16);
        let leftovers: Vec<String> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp files may remain after concurrent put_dir: {leftovers:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
