//! Session-scoped staging store for un-uploaded writeback data (UC-033 A7).
//!
//! This is deliberately **not** a cache. Entries are dirty bytes the client
//! has already acknowledged; they must never be evicted, and they are
//! meaningless without the mount session that produced them, so `open`
//! discards whatever a previous session left behind. Files are plain buffered
//! writes without fsync: the staging disk is volatile by contract (a crash
//! loses the whole namespace either way), and skipping the durability work
//! keeps spill throughput high. Nothing here ever claims durability — the
//! fsync/close contract stays with the server round trip in the queue.

use crate::{Error, Result};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

/// One staged batch file. `len` is the exact payload length the writer stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpillRef {
    pub(crate) id: u64,
    pub(crate) len: usize,
}

struct StoreState {
    bytes: usize,
    discarded_on_open: usize,
}

pub(crate) struct DirtyStore {
    root: PathBuf,
    capacity: usize,
    next_id: AtomicU64,
    state: Mutex<StoreState>,
    /// Test hook: artificial per-MiB write latency to model a slow disk lane.
    write_delay_per_mib: Mutex<Duration>,
}

impl DirtyStore {
    /// Create the staging directory, discarding every file a previous session
    /// left behind. The discarded byte count is reported for accounting: those
    /// bytes were acknowledged writes from a dead session and are gone by
    /// contract (never replayed).
    pub(crate) fn open(root: &Path, capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "dirty staging capacity must be positive",
            ));
        }
        fs::create_dir_all(root)?;
        let mut discarded = 0usize;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                discarded += entry.metadata().map(|m| m.len() as usize).unwrap_or(0);
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Self {
            root: root.to_path_buf(),
            capacity,
            next_id: AtomicU64::new(1),
            state: Mutex::new(StoreState {
                bytes: 0,
                discarded_on_open: discarded,
            }),
            write_delay_per_mib: Mutex::new(Duration::ZERO),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StoreState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn path_for(&self, id: u64) -> PathBuf {
        self.root.join(format!("batch-{id}"))
    }

    /// Test hook: simulate a slow disk lane (per-MiB artificial latency).
    #[cfg(test)]
    pub(crate) fn set_write_delay_per_mib(&self, delay: Duration) {
        *self
            .write_delay_per_mib
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = delay;
    }

    fn throttle(&self, bytes: usize) {
        let per_mib = *self
            .write_delay_per_mib
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if per_mib.is_zero() || bytes == 0 {
            return;
        }
        std::thread::sleep(per_mib.mul_f64(bytes as f64 / (1024.0 * 1024.0)));
    }

    /// Stage one batch, writing the parts sequentially without concatenating
    /// them first. Capacity is reserved under the lock; an IO failure releases
    /// the reservation, so the caller can keep the bytes in memory.
    pub(crate) fn stage<'a>(
        &self,
        parts: impl IntoIterator<Item = &'a [u8]>,
        total: usize,
    ) -> Result<SpillRef> {
        {
            let mut state = self.lock();
            if state.bytes.saturating_add(total) > self.capacity {
                return Err(Error::new(libc::ENOSPC, "dirty staging capacity"));
            }
            state.bytes += total;
        }
        self.throttle(total);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let path = self.path_for(id);
        dtfs_proto_types::bw::HostBwLimiter::global().pace_disk(total);
        let written = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            let mut written = 0usize;
            for part in parts {
                file.write_all(part)?;
                written += part.len();
            }
            file.flush()?;
            Ok::<usize, std::io::Error>(written)
        })();
        match written {
            Ok(written) if written == total => Ok(SpillRef { id, len: total }),
            Ok(_) | Err(_) => {
                let _ = fs::remove_file(&path);
                {
                    let mut state = self.lock();
                    state.bytes = state.bytes.saturating_sub(total);
                }
                Err(Error::new(libc::EIO, "dirty staging write failed"))
            }
        }
    }

    pub(crate) fn read(&self, spill: &SpillRef) -> Result<Vec<u8>> {
        dtfs_proto_types::bw::HostBwLimiter::global().pace_disk(spill.len);
        let bytes = fs::read(self.path_for(spill.id))?;
        if bytes.len() != spill.len {
            return Err(Error::new(libc::EIO, "dirty staging entry truncated"));
        }
        Ok(bytes)
    }

    /// Append more of the same inode's ordered backlog to an existing batch.
    /// Capacity is reserved under the lock; an IO failure truncates back to
    /// the previous length so the entry stays readable and consistent.
    pub(crate) fn append<'a>(
        &self,
        spill: SpillRef,
        parts: impl IntoIterator<Item = &'a [u8]>,
        total: usize,
    ) -> Result<SpillRef> {
        {
            let mut state = self.lock();
            if state.bytes.saturating_add(total) > self.capacity {
                return Err(Error::new(libc::ENOSPC, "dirty staging capacity"));
            }
            state.bytes += total;
        }
        self.throttle(total);
        dtfs_proto_types::bw::HostBwLimiter::global().pace_disk(total);
        let path = self.path_for(spill.id);
        let result = (|| {
            let mut file = OpenOptions::new().append(true).open(&path)?;
            for part in parts {
                file.write_all(part)?;
            }
            file.flush()?;
            Ok::<(), std::io::Error>(())
        })();
        match result {
            Ok(()) => Ok(SpillRef {
                id: spill.id,
                len: spill.len + total,
            }),
            Err(_) => {
                // Never leave a partially appended entry: a length mismatch
                // would otherwise read as corruption at send time.
                if let Ok(file) = OpenOptions::new().write(true).open(&path) {
                    let _ = file.set_len(spill.len as u64);
                }
                let mut state = self.lock();
                state.bytes = state.bytes.saturating_sub(total);
                Err(Error::new(libc::EIO, "dirty staging append failed"))
            }
        }
    }

    /// Drop one staged batch and release its capacity. Idempotent.
    pub(crate) fn release(&self, spill: &SpillRef) {
        let _ = fs::remove_file(self.path_for(spill.id));
        let mut state = self.lock();
        state.bytes = state.bytes.saturating_sub(spill.len);
    }

    pub(crate) fn bytes(&self) -> usize {
        self.lock().bytes
    }

    pub(crate) fn discarded_on_open(&self) -> usize {
        self.lock().discarded_on_open
    }

    /// Remove every staged file (session teardown). Acknowledge-required bytes
    /// are reported by the queue before this runs; leftovers belong to a
    /// dying session and must not survive it.
    pub(crate) fn clear(&self) {
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        self.lock().bytes = 0;
    }

    /// Test hook: truncate every staged batch so the next read fails.
    #[cfg(test)]
    pub(crate) fn poison_all(&self) {
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let _ = fs::write(entry.path(), b"");
                }
            }
        }
    }
}
