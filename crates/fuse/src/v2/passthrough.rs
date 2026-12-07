//! Linux 6.9+ `FUSE_PASSTHROUGH` (`FUSE_DEV_IOC_BACKING_OPEN` / `CLOSE`) manager.
//!
//! Strictly enforces the v0.3 peer-review red-line #2:
//! passthrough is ONLY permitted for `O_RDONLY`, non-`O_DIRECT`, zero active
//! writers, zero dirty/pending chunks, and complete single-chunk files
//! (`0 < size <= 1 MiB`) materialized on Tier-3 NVMe CAS.

use super::abi::{FuseBackingMap, FUSE_DEV_IOC_BACKING_CLOSE, FUSE_DEV_IOC_BACKING_OPEN};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// Maximum default number of concurrently registered passthrough backing fds.
pub const DEFAULT_MAX_PASSTHROUGH_FDS: usize = 4096;
/// Maximum file size eligible for single-chunk NVMe CAS passthrough (1 MiB).
pub const MAX_PASSTHROUGH_FILE_SIZE: u64 = 1024 * 1024;

/// Strict safety gate deciding whether an `OPEN` call is eligible for Linux 6.9+
/// `FUSE_PASSTHROUGH`.
///
/// Only returns `true` when:
/// - `enabled` is true (kernel negotiated `FUSE_PASSTHROUGH` and config enabled),
/// - open access mode is strictly `O_RDONLY`,
/// - `O_DIRECT` is NOT set,
/// - `open_writers == 0`,
/// - `!has_dirty` (zero dirty/pending chunks in `DataEngine`),
/// - `0 < size <= 1 MiB`.
#[inline]
pub fn can_use_passthrough(
    enabled: bool,
    flags: u32,
    open_writers: u32,
    has_dirty: bool,
    size: u64,
) -> bool {
    let f = flags as i32;
    enabled
        && (f & libc::O_ACCMODE) == libc::O_RDONLY
        && (f & libc::O_DIRECT) == 0
        && open_writers == 0
        && !has_dirty
        && size > 0
        && size <= MAX_PASSTHROUGH_FILE_SIZE
}

/// Snapshot of passthrough runtime counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassthroughStats {
    pub opens: u64,
    pub closes: u64,
    pub open_errors: u64,
    pub active: u64,
}

/// Canonical identity of an immutable CAS backing file so multiple concurrent
/// `O_RDONLY` opens on the same file share a single kernel `struct fuse_backing`
/// (`backing_id`), satisfying Linux 6.9+ `fs/fuse/iomode.c`'s `oldfb == fb` rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BackingKey {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone)]
struct SharedBacking {
    backing_id: i32,
    refcount: usize,
}

struct PassthroughState {
    enabled: bool,
    permanently_disabled: bool,
    fh_to_key: HashMap<u64, BackingKey>,
    key_to_backing: HashMap<BackingKey, SharedBacking>,
}

/// Manages kernel `backing_id` registrations on `/dev/fuse` with canonical-file
/// refcounted sharing, bounded FD cap, permanent unsupported auto-disable, and
/// RAII cleanup on unmount/destroy.
pub struct PassthroughManager {
    dev_fd: OwnedFd,
    enabled: AtomicBool,
    max_active: usize,
    state: Mutex<PassthroughState>,
    pub opens: AtomicU64,
    pub closes: AtomicU64,
    pub open_errors: AtomicU64,
    pub active: AtomicU64,
}

impl PassthroughManager {
    /// Create a new passthrough manager bound to a duplicated `/dev/fuse` fd.
    pub fn new(dev_fd: OwnedFd, enabled: bool, max_active: usize) -> Self {
        Self {
            dev_fd,
            enabled: AtomicBool::new(enabled),
            max_active: max_active.max(1),
            state: Mutex::new(PassthroughState {
                enabled,
                permanently_disabled: false,
                fh_to_key: HashMap::new(),
                key_to_backing: HashMap::new(),
            }),
            opens: AtomicU64::new(0),
            closes: AtomicU64::new(0),
            open_errors: AtomicU64::new(0),
            active: AtomicU64::new(0),
        }
    }

    pub fn is_enabled(&self) -> bool {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.enabled && !guard.permanently_disabled
    }

    pub fn set_enabled(&self, enabled: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if guard.permanently_disabled {
            guard.enabled = false;
            self.enabled.store(false, Ordering::Release);
        } else {
            guard.enabled = enabled;
            self.enabled.store(enabled, Ordering::Release);
        }
    }

    pub fn max_active(&self) -> usize {
        self.max_active
    }

    pub fn stats(&self) -> PassthroughStats {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        PassthroughStats {
            opens: self.opens.load(Ordering::Relaxed),
            closes: self.closes.load(Ordering::Relaxed),
            open_errors: self.open_errors.load(Ordering::Relaxed),
            active: guard.key_to_backing.len() as u64,
        }
    }

    /// Register `backing_fd` with the kernel via `FUSE_DEV_IOC_BACKING_OPEN` and
    /// associate the returned (or refcount-shared) `backing_id` with file handle `fh`.
    ///
    /// Resolves the canonical backing file path (`/proc/self/fd/<fd>`) and `(st_dev, st_ino)`
    /// so concurrent `O_RDONLY` opens on the same CAS file reuse one kernel `backing_id`.
    pub fn open_backing(&self, fh: u64, backing_fd: RawFd) -> Result<i32, i32> {
        if !self.is_enabled() {
            return Err(libc::EOPNOTSUPP);
        }
        if backing_fd < 0 {
            return Err(libc::EBADF);
        }
        let key = match resolve_backing_key(backing_fd, None) {
            Ok(k) => k,
            Err(errno) => {
                self.open_errors.fetch_add(1, Ordering::Relaxed);
                return Err(errno);
            }
        };
        self.open_backing_with_ops(
            fh,
            key,
            backing_fd,
            |fd| self.ioctl_open_fd(fd),
            |id| self.ioctl_close_id(id),
        )
    }

    /// Variant of [`Self::open_backing`] accepting an explicit canonical CAS `file_path`.
    pub fn open_backing_with_path(
        &self,
        fh: u64,
        file_path: PathBuf,
        backing_fd: RawFd,
    ) -> Result<i32, i32> {
        if !self.is_enabled() {
            return Err(libc::EOPNOTSUPP);
        }
        if backing_fd < 0 {
            return Err(libc::EBADF);
        }
        let key = match resolve_backing_key(backing_fd, Some(file_path)) {
            Ok(k) => k,
            Err(errno) => {
                self.open_errors.fetch_add(1, Ordering::Relaxed);
                return Err(errno);
            }
        };
        self.open_backing_with_ops(
            fh,
            key,
            backing_fd,
            |fd| self.ioctl_open_fd(fd),
            |id| self.ioctl_close_id(id),
        )
    }

    fn open_backing_with_ops<FOpen, FClose>(
        &self,
        fh: u64,
        key: BackingKey,
        backing_fd: RawFd,
        open_ioctl: FOpen,
        close_ioctl: FClose,
    ) -> Result<i32, i32>
    where
        FOpen: FnOnce(RawFd) -> Result<i32, i32>,
        FClose: Fn(i32),
    {
        if backing_fd < 0 {
            return Err(libc::EBADF);
        }

        // Fast path under lock: reuse an already-registered shared `backing_id` for `key`,
        // or reject immediately if disabled / over `max_active`.
        {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if !guard.enabled || guard.permanently_disabled {
                return Err(libc::EOPNOTSUPP);
            }
            if guard.fh_to_key.get(&fh) == Some(&key) {
                if let Some(existing) = guard.key_to_backing.get(&key) {
                    return Ok(existing.backing_id);
                }
            }
            if let Some(existing_id) = guard.key_to_backing.get(&key).map(|e| e.backing_id) {
                // Decrement previous key if `fh` is being rebound.
                let stale_id_to_close = detach_fh_locked(&mut guard, fh);
                if let Some(entry) = guard.key_to_backing.get_mut(&key) {
                    entry.refcount += 1;
                }
                guard.fh_to_key.insert(fh, key);
                self.opens.fetch_add(1, Ordering::Relaxed);
                if stale_id_to_close.is_some() {
                    self.closes.fetch_add(1, Ordering::Relaxed);
                }
                self.active
                    .store(guard.key_to_backing.len() as u64, Ordering::Release);
                drop(guard);
                if let Some(old_id) = stale_id_to_close {
                    close_ioctl(old_id);
                }
                return Ok(existing_id);
            }

            let freeing_unique = guard.fh_to_key.get(&fh).is_some_and(|old_k| {
                guard
                    .key_to_backing
                    .get(old_k)
                    .is_some_and(|e| e.refcount <= 1)
            });
            if guard.key_to_backing.len() >= self.max_active && !freeing_unique {
                self.open_errors.fetch_add(1, Ordering::Relaxed);
                return Err(libc::EMFILE);
            }
        }

        // Perform the kernel ioctl outside the mutex so concurrent opens on other
        // files do not stall, then re-verify ALL invariants under the mutex.
        let new_backing_id = match open_ioctl(backing_fd) {
            Ok(id) => id,
            Err(errno) => {
                let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
                self.open_errors.fetch_add(1, Ordering::Relaxed);
                if matches!(errno, libc::EPERM | libc::EOPNOTSUPP | libc::ENOTTY) {
                    guard.permanently_disabled = true;
                    guard.enabled = false;
                    self.enabled.store(false, Ordering::Release);
                }
                return Err(errno);
            }
        };

        let mut close_after_unlock: Vec<i32> = Vec::new();
        let result = {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());

            // 1. Re-check enabled state (guards against concurrent `set_enabled(false)` / `close_all()`).
            if !guard.enabled || guard.permanently_disabled {
                close_after_unlock.push(new_backing_id);
                Err(libc::EOPNOTSUPP)
            } else if let Some(existing_id) = guard.key_to_backing.get(&key).map(|e| e.backing_id) {
                // 2. Another thread raced and registered `key` first: close our duplicate
                //    kernel `backing_id` and share the existing one so `oldfb == fb` holds!
                close_after_unlock.push(new_backing_id);
                if guard.fh_to_key.get(&fh) != Some(&key) {
                    if let Some(old_id) = detach_fh_locked(&mut guard, fh) {
                        close_after_unlock.push(old_id);
                        self.closes.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some(entry) = guard.key_to_backing.get_mut(&key) {
                        entry.refcount += 1;
                    }
                    guard.fh_to_key.insert(fh, key);
                    self.opens.fetch_add(1, Ordering::Relaxed);
                }
                self.active
                    .store(guard.key_to_backing.len() as u64, Ordering::Release);
                Ok(existing_id)
            } else {
                // 3. Re-check `max_active` under mutex (eliminates TOCTOU).
                let freeing_unique = guard.fh_to_key.get(&fh).is_some_and(|old_k| {
                    guard
                        .key_to_backing
                        .get(old_k)
                        .is_some_and(|e| e.refcount <= 1)
                });
                if guard.key_to_backing.len() >= self.max_active && !freeing_unique {
                    self.open_errors.fetch_add(1, Ordering::Relaxed);
                    close_after_unlock.push(new_backing_id);
                    Err(libc::EMFILE)
                } else {
                    if let Some(old_id) = detach_fh_locked(&mut guard, fh) {
                        close_after_unlock.push(old_id);
                        self.closes.fetch_add(1, Ordering::Relaxed);
                    }
                    guard.key_to_backing.insert(
                        key.clone(),
                        SharedBacking {
                            backing_id: new_backing_id,
                            refcount: 1,
                        },
                    );
                    guard.fh_to_key.insert(fh, key);
                    self.opens.fetch_add(1, Ordering::Relaxed);
                    self.active
                        .store(guard.key_to_backing.len() as u64, Ordering::Release);
                    Ok(new_backing_id)
                }
            }
        };

        for id in close_after_unlock {
            close_ioctl(id);
        }
        result
    }

    /// Close and unregister any passthrough `backing_id` bound to `fh`.
    ///
    /// Decrements the backing file's reference count and invokes
    /// `FUSE_DEV_IOC_BACKING_CLOSE` ONLY when the last open handle referencing
    /// that `backing_id` closes (`refcount == 0`).
    pub fn close_backing(&self, fh: u64) -> Option<i32> {
        self.close_backing_with_ops(fh, |id| self.ioctl_close_id(id))
    }

    fn close_backing_with_ops<FClose>(&self, fh: u64, close_ioctl: FClose) -> Option<i32>
    where
        FClose: Fn(i32),
    {
        let (returned_id, close_kernel_id) = {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let key = guard.fh_to_key.remove(&fh)?;
            let mut close_id = None;
            let mut tracked_id = None;
            if let Some(entry) = guard.key_to_backing.get_mut(&key) {
                tracked_id = Some(entry.backing_id);
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0 {
                    close_id = Some(entry.backing_id);
                    guard.key_to_backing.remove(&key);
                    self.closes.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.active
                .store(guard.key_to_backing.len() as u64, Ordering::Release);
            (tracked_id, close_id)
        };
        if let Some(id) = close_kernel_id {
            close_ioctl(id);
        }
        returned_id
    }

    /// Close every active `backing_id` and disable new registrations (called on
    /// `FUSE_DESTROY` and `Drop`). Synchronized under the mutex so in-flight
    /// `open_backing` calls cannot leak past `close_all()`, and `active` never underflows.
    pub fn close_all(&self) {
        self.close_all_with_ops(|id| self.ioctl_close_id(id));
    }

    fn close_all_with_ops<FClose>(&self, close_ioctl: FClose)
    where
        FClose: Fn(i32),
    {
        let ids: Vec<i32> = {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            guard.enabled = false;
            self.enabled.store(false, Ordering::Release);
            guard.fh_to_key.clear();
            let drained: Vec<i32> = guard
                .key_to_backing
                .drain()
                .map(|(_, entry)| entry.backing_id)
                .collect();
            self.closes
                .fetch_add(drained.len() as u64, Ordering::Relaxed);
            self.active.store(0, Ordering::Release);
            drained
        };
        for id in ids {
            close_ioctl(id);
        }
    }

    fn ioctl_open_fd(&self, backing_fd: RawFd) -> Result<i32, i32> {
        let map = FuseBackingMap {
            fd: backing_fd,
            flags: 0,
            padding: 0,
        };
        let ret = unsafe {
            libc::ioctl(
                self.dev_fd.as_raw_fd(),
                FUSE_DEV_IOC_BACKING_OPEN,
                &map as *const FuseBackingMap,
            )
        };
        if ret <= 0 {
            let errno = if ret < 0 {
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            } else {
                libc::EIO
            };
            Err(errno)
        } else {
            Ok(ret as i32)
        }
    }

    fn ioctl_close_id(&self, backing_id: i32) {
        let id_u32 = backing_id as u32;
        let _ = unsafe {
            libc::ioctl(
                self.dev_fd.as_raw_fd(),
                FUSE_DEV_IOC_BACKING_CLOSE,
                &id_u32 as *const u32,
            )
        };
    }
}

impl Drop for PassthroughManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn detach_fh_locked(state: &mut PassthroughState, fh: u64) -> Option<i32> {
    let old_key = state.fh_to_key.remove(&fh)?;
    if let Some(entry) = state.key_to_backing.get_mut(&old_key) {
        entry.refcount = entry.refcount.saturating_sub(1);
        if entry.refcount == 0 {
            let id = entry.backing_id;
            state.key_to_backing.remove(&old_key);
            return Some(id);
        }
    }
    None
}

fn resolve_backing_key(backing_fd: RawFd, explicit_path: Option<PathBuf>) -> Result<BackingKey, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(backing_fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EBADF));
    }
    let path = match explicit_path {
        Some(p) => p,
        None => std::fs::read_link(format!("/proc/self/fd/{backing_fd}"))
            .unwrap_or_default(),
    };
    Ok(BackingKey {
        path,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::sync::atomic::AtomicI32;

    #[test]
    fn passthrough_gating_enforces_all_safety_invariants() {
        let rdonly = libc::O_RDONLY as u32;
        let wronly = libc::O_WRONLY as u32;
        let rdwr = libc::O_RDWR as u32;
        let rdonly_direct = (libc::O_RDONLY | libc::O_DIRECT) as u32;

        // Valid case: enabled, O_RDONLY, no O_DIRECT, 0 writers, clean, 1..=1MiB
        assert!(can_use_passthrough(true, rdonly, 0, false, 1));
        assert!(can_use_passthrough(true, rdonly, 0, false, 1_048_576));

        // Every single red-line violation must return false
        assert!(!can_use_passthrough(false, rdonly, 0, false, 4096));
        assert!(!can_use_passthrough(true, wronly, 0, false, 4096));
        assert!(!can_use_passthrough(true, rdwr, 0, false, 4096));
        assert!(!can_use_passthrough(true, rdonly_direct, 0, false, 4096));
        assert!(!can_use_passthrough(true, rdonly, 1, false, 4096));
        assert!(!can_use_passthrough(true, rdonly, 0, true, 4096));
        assert!(!can_use_passthrough(true, rdonly, 0, false, 0));
        assert!(!can_use_passthrough(true, rdonly, 0, false, 1_048_577));
    }

    #[test]
    fn passthrough_manager_disabled_and_non_fuse_fd_fails_cleanly() {
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        let mgr = PassthroughManager::new(dev_null.into(), false, 16);
        assert_eq!(mgr.open_backing(1, 0), Err(libc::EOPNOTSUPP));
        assert_eq!(mgr.close_backing(1), None);

        mgr.set_enabled(true);
        // ioctl on /dev/null must fail gracefully (ENOTTY) and bump open_errors
        let err = mgr.open_backing(1, 0).unwrap_err();
        assert!(err == libc::ENOTTY || err == libc::EINVAL || err == libc::EBADF);
        assert_eq!(mgr.stats().open_errors, 1);
        assert_eq!(mgr.stats().active, 0);
        // ENOTTY must permanently auto-disable passthrough even if set_enabled(true) is called.
        if err == libc::ENOTTY || err == libc::EPERM || err == libc::EOPNOTSUPP {
            assert!(!mgr.is_enabled());
            mgr.set_enabled(true);
            assert!(!mgr.is_enabled());
        }
    }

    #[test]
    fn passthrough_refcounted_shared_backing_id_and_non_underflow() {
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        let mgr = PassthroughManager::new(dev_null.into(), true, 4);
        let next_id = AtomicI32::new(100);
        let opened_count = AtomicU64::new(0);
        let closed_ids: Mutex<Vec<i32>> = Mutex::new(Vec::new());

        let key_a = BackingKey {
            path: PathBuf::from("/cas/aa/file_a"),
            dev: 1,
            ino: 1001,
        };
        let key_b = BackingKey {
            path: PathBuf::from("/cas/bb/file_b"),
            dev: 1,
            ino: 1002,
        };

        // Two concurrent O_RDONLY opens (fh=1, fh=2) on the SAME CAS file must share ONE backing_id!
        let id1 = mgr
            .open_backing_with_ops(
                1,
                key_a.clone(),
                3,
                |_| {
                    opened_count.fetch_add(1, Ordering::SeqCst);
                    Ok(next_id.fetch_add(1, Ordering::SeqCst))
                },
                |id| closed_ids.lock().unwrap().push(id),
            )
            .expect("open fh1");
        let id2 = mgr
            .open_backing_with_ops(
                2,
                key_a.clone(),
                4,
                |_| {
                    opened_count.fetch_add(1, Ordering::SeqCst);
                    Ok(next_id.fetch_add(1, Ordering::SeqCst))
                },
                |id| closed_ids.lock().unwrap().push(id),
            )
            .expect("open fh2");

        assert_eq!(id1, 100);
        assert_eq!(id2, 100, "concurrent RO opens on same CAS file must share backing_id");
        assert_eq!(opened_count.load(Ordering::SeqCst), 1, "only 1 kernel ioctl for shared file");
        assert_eq!(mgr.stats().active, 1);

        // Closing fh1 drops refcount 2->1 and MUST NOT close kernel backing_id yet!
        assert_eq!(
            mgr.close_backing_with_ops(1, |id| closed_ids.lock().unwrap().push(id)),
            Some(100)
        );
        assert!(closed_ids.lock().unwrap().is_empty());
        assert_eq!(mgr.stats().active, 1);

        // Closing fh2 drops refcount 1->0 and closes kernel backing_id ONCE!
        assert_eq!(
            mgr.close_backing_with_ops(2, |id| closed_ids.lock().unwrap().push(id)),
            Some(100)
        );
        assert_eq!(*closed_ids.lock().unwrap(), vec![100]);
        assert_eq!(mgr.stats().active, 0);

        // Repeated close_backing / close_all must NEVER underflow `active` to u64::MAX.
        assert_eq!(
            mgr.close_backing_with_ops(2, |id| closed_ids.lock().unwrap().push(id)),
            None
        );
        assert_eq!(mgr.stats().active, 0);
        assert_eq!(mgr.active.load(Ordering::Acquire), 0);

        // Open file B, then close_all disables manager and closes B cleanly.
        let id_b = mgr
            .open_backing_with_ops(
                3,
                key_b.clone(),
                5,
                |_| Ok(next_id.fetch_add(1, Ordering::SeqCst)),
                |id| closed_ids.lock().unwrap().push(id),
            )
            .expect("open fh3");
        assert_eq!(id_b, 101);
        assert_eq!(mgr.stats().active, 1);

        mgr.close_all_with_ops(|id| closed_ids.lock().unwrap().push(id));
        assert_eq!(*closed_ids.lock().unwrap(), vec![100, 101]);
        assert_eq!(mgr.stats().active, 0);
        assert!(!mgr.is_enabled());
        // Calling close_backing after close_all is a safe no-op with active == 0.
        assert_eq!(
            mgr.close_backing_with_ops(3, |id| closed_ids.lock().unwrap().push(id)),
            None
        );
        assert_eq!(mgr.active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn passthrough_open_racing_with_close_all_and_max_active_closes_orphan_id() {
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        let mgr = PassthroughManager::new(dev_null.into(), true, 1);
        let closed_ids: Mutex<Vec<i32>> = Mutex::new(Vec::new());

        let key_a = BackingKey {
            path: PathBuf::from("/cas/aa/a"),
            dev: 1,
            ino: 1,
        };
        let key_b = BackingKey {
            path: PathBuf::from("/cas/bb/b"),
            dev: 1,
            ino: 2,
        };

        // Simulate `set_enabled(false)` happening while `open_ioctl` is running:
        // the newly allocated kernel backing_id (200) MUST be closed immediately!
        let err = mgr
            .open_backing_with_ops(
                10,
                key_a.clone(),
                3,
                |_| {
                    mgr.set_enabled(false);
                    Ok(200)
                },
                |id| closed_ids.lock().unwrap().push(id),
            )
            .unwrap_err();
        assert_eq!(err, libc::EOPNOTSUPP);
        assert_eq!(*closed_ids.lock().unwrap(), vec![200]);
        assert_eq!(mgr.stats().active, 0);

        // Re-enable and simulate TOCTOU where another thread fills `max_active = 1`
        // while our `open_ioctl` is running -> our newly opened id (202) MUST be closed!
        mgr.set_enabled(true);
        let err2 = mgr
            .open_backing_with_ops(
                11,
                key_b,
                4,
                |_| {
                    // Concurrent registration fills max_active = 1 before we re-lock.
                    let _ = mgr.open_backing_with_ops(
                        12,
                        key_a.clone(),
                        3,
                        |_| Ok(201),
                        |id| closed_ids.lock().unwrap().push(id),
                    );
                    Ok(202)
                },
                |id| closed_ids.lock().unwrap().push(id),
            )
            .unwrap_err();
        assert_eq!(err2, libc::EMFILE);
        assert_eq!(*closed_ids.lock().unwrap(), vec![200, 202]);
        assert_eq!(mgr.stats().active, 1);

        // Clean up key_a before Drop runs real ioctl on /dev/null.
        mgr.close_all_with_ops(|id| closed_ids.lock().unwrap().push(id));
        assert_eq!(*closed_ids.lock().unwrap(), vec![200, 202, 201]);
    }
}
