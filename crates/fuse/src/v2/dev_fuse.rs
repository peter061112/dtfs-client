//! Multi-queue `FUSE_DEV_IOC_CLONE` + zero-copy `splice(2)` + async Tokio
//! Linux 6.0–6.18+ FUSE kernel session engine.

use super::abi::{
    negotiate_init, read_struct, split_cstr, struct_as_bytes, FuseAccessIn, FuseAttrOut,
    FuseBatchForgetIn, FuseCopyFileRangeIn, FuseCopyFileRangeOut, FuseCreateIn, FuseCreateOut,
    FuseDirentPlus, FuseEntryOut, FuseFallocateIn, FuseFlushIn, FuseForgetIn, FuseForgetOne,
    FuseFsyncIn, FuseGetattrIn, FuseGetxattrIn, FuseGetxattrOut, FuseInHeader, FuseInitConfig,
    FuseInitIn, FuseInterruptIn, FuseIoctlIn, FuseIoctlOut, FuseKstatfs, FuseLinkIn, FuseLseekIn,
    FuseLseekOut, FuseMkdirIn, FuseMknodIn, FuseNotifyDeleteOut, FuseNotifyInvalEntryOut,
    FuseNotifyInvalInodeOut, FuseNotifyStoreOut, FuseOpenIn, FuseOpenOut, FuseOutHeader,
    FuseReadIn, FuseReleaseIn, FuseRename2In, FuseRenameIn, FuseSetattrIn, FuseSetxattrIn,
    FuseStatfsOut, FuseStatxIn, FuseStatxOut, FuseWriteIn, FuseWriteOut, NegotiatedCaps,
    FUSE_ACCESS, FUSE_BATCH_FORGET, FUSE_COMPAT_SETXATTR_IN_SIZE, FUSE_COPY_FILE_RANGE,
    FUSE_COPY_FILE_RANGE_64, FUSE_CREATE, FUSE_DESTROY, FUSE_DEV_IOC_CLONE, FUSE_EXPIRE_ONLY,
    FUSE_FALLOCATE, FUSE_FLUSH, FUSE_FORGET, FUSE_FSYNC, FUSE_FSYNCDIR, FUSE_GETATTR,
    FUSE_GETXATTR, FUSE_INIT, FUSE_INTERRUPT, FUSE_IOCTL, FUSE_LINK, FUSE_LISTXATTR, FUSE_LOOKUP,
    FUSE_LSEEK, FUSE_MIN_READ_BUFFER, FUSE_MKDIR, FUSE_MKNOD, FUSE_NOTIFY_DELETE,
    FUSE_NOTIFY_INVAL_ENTRY, FUSE_NOTIFY_INVAL_INODE, FUSE_NOTIFY_STORE, FUSE_OPEN, FUSE_OPENDIR,
    FUSE_POLL, FUSE_READ, FUSE_READDIR, FUSE_READDIRPLUS, FUSE_READLINK, FUSE_RELEASE,
    FUSE_RELEASEDIR, FUSE_REMOVEXATTR, FUSE_RENAME, FUSE_RENAME2, FUSE_RMDIR, FUSE_SETATTR,
    FUSE_SETXATTR, FUSE_STATFS, FUSE_STATX, FUSE_SYMLINK, FUSE_SYNCFS, FUSE_TMPFILE, FUSE_UNLINK,
    FUSE_WRITE,
};
use super::metrics::FuseV2Metrics;
use super::mount::FuseMount;
use super::uring::{
    create_wake_eventfd, encode_poll32_events, run_uring_session_with_destroy, signal_wake_eventfd,
    sys_io_uring_enter, sys_io_uring_register, sys_io_uring_setup, IoUringParams, UringConfig,
    UringTransportError, EPOLLIN_MASK, EPOLLEXCLUSIVE_MASK, IORING_ENTER_GETEVENTS,
    IORING_FEAT_SINGLE_MMAP, IORING_OFF_CQ_RING, IORING_OFF_SQES, IORING_OFF_SQ_RING,
    IORING_OP_POLL_ADD, IORING_OP_READ, IORING_OP_WRITE, IORING_REGISTER_FILES,
    IORING_SETUP_COOP_TASKRUN, IORING_SETUP_DEFER_TASKRUN, IORING_SETUP_SINGLE_ISSUER,
    IOSQE_FIXED_FILE, IOSQE_IO_LINK,
};
use bytes::Bytes;
use std::ffi::CString;
use std::future::Future;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};


const DESTROY_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const LARGE_FRAME_POOL_THRESHOLD: usize = 8192;
const DEFAULT_BUF_POOL_MAX: usize = 48;
const DEFAULT_MAX_INFLIGHT_REQUESTS: usize = 256;
const MAX_INFLIGHT_FRAME_BYTES: usize = 128 * 1024 * 1024;
const MAX_INFLIGHT_CLEANUP_REQUESTS: usize = 64;
const SMALL_METADATA_CHARGE: usize = 32 * 1024;
const DIRECTORY_HANDLER_ALLOWANCE: usize = 512 * 1024;
// One atomic word admits both resources. The low 32 bits hold bytes.
const ONE_FOREGROUND_TASK: u64 = 1 << 32;
const IORING_FEAT_POLL_32BITS: u32 = 1 << 6;
#[cfg(test)]
const IORING_FEAT_CQE_SKIP: u32 = 1 << 11;

fn dev_fuse_poll_flags(features: u32) -> Result<u8, i32> {
    if features & IORING_FEAT_POLL_32BITS == 0 {
        return Err(libc::EOPNOTSUPP);
    }
    Ok(IOSQE_FIXED_FILE | IOSQE_IO_LINK)
}

fn inflight_request_limit(requested: usize, frame_bytes: usize) -> usize {
    requested.clamp(1, DEFAULT_MAX_INFLIGHT_REQUESTS).min(
        (MAX_INFLIGHT_FRAME_BYTES / frame_bytes.max(1)).max(1),
    )
}

fn session_frame_bytes(caps: &NegotiatedCaps) -> usize {
    (caps.max_write as usize)
        .saturating_add(system_page_size().saturating_mul(2))
        .max(FUSE_MIN_READ_BUFFER)
}

/// Share the exact frame budget between the INIT response and both classic
/// transports. A cached WRITE has no application caller left to retry it.
/// Leave room for replies whose guards have not retired yet, even when all
/// foreground slots are taken. Never raise the configured kernel thresholds.
fn session_limits(
    caps: &mut NegotiatedCaps,
    max_inflight: usize,
) -> (usize, usize) {
    let frame = session_frame_bytes(caps);
    let total = inflight_request_limit(max_inflight, frame);
    let reserved = if caps.writeback_cache {
        (total / 2).min(usize::from(caps.max_background).saturating_mul(2))
    } else {
        0
    };
    let background = if reserved > 0 { reserved } else { total };
    caps.max_background = caps.max_background.min((background * 3 / 4).max(1) as u16);
    caps.congestion_threshold = caps.congestion_threshold.min((caps.max_background * 3 / 4).max(1));
    (total, reserved)
}

fn is_cleanup_request(opcode: u32) -> bool {
    matches!(opcode, FUSE_RELEASE | FUSE_RELEASEDIR | FUSE_FLUSH | FUSE_FSYNC | FUSE_FSYNCDIR | FUSE_SYNCFS)
}

#[inline]
fn recommended_buf_pool_max(max_background: u16, num_workers: usize) -> usize {
    (max_background as usize)
        .saturating_add(num_workers)
        .clamp(16, DEFAULT_BUF_POOL_MAX)
}

static SIGUSR2_INIT: Once = Once::new();

extern "C" fn sigusr2_noop_handler(_sig: libc::c_int) {}

/// Install a process-wide no-op `SIGUSR2` handler with `sa_flags = 0` (explicitly
/// NO `SA_RESTART`) so `pthread_kill(tid, SIGUSR2)` interrupts blocking `/dev/fuse`
/// `libc::read()` calls with `EINTR` during busy lazy-unmount shutdown.
fn install_sigusr2_wakeup_handler() {
    SIGUSR2_INIT.call_once(|| unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigusr2_noop_handler as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        let _ = libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut());
    });
}

fn unblock_sigusr2_current_thread() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        let _ = libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
}

/// RAII guard that registers the current OS thread's `pthread_t` in `worker_tids`
/// and unregisters it under the same lock BEFORE the thread exits (eliminating any
/// `pthread_t` reuse race with `pthread_kill`).
struct WorkerTidGuard {
    tid: libc::pthread_t,
    tids: Arc<Mutex<Vec<libc::pthread_t>>>,
}

impl WorkerTidGuard {
    fn register(tids: Arc<Mutex<Vec<libc::pthread_t>>>) -> Self {
        install_sigusr2_wakeup_handler();
        unblock_sigusr2_current_thread();
        let tid = unsafe { libc::pthread_self() };
        {
            let mut guard = tids.lock().unwrap_or_else(|p| p.into_inner());
            guard.push(tid);
        }
        Self { tid, tids }
    }
}

impl Drop for WorkerTidGuard {
    fn drop(&mut self) {
        let mut guard = self.tids.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = guard
            .iter()
            .position(|&t| unsafe { libc::pthread_equal(t, self.tid) } != 0)
        {
            guard.swap_remove(pos);
        }
    }
}

/// Send `SIGUSR2` to every currently registered worker thread while holding the
/// `worker_tids` lock so no target thread can exit and have its `pthread_t` reused
/// concurrently. Returns `false` if no live workers remain.
fn signal_workers_sigusr2(worker_tids: &Mutex<Vec<libc::pthread_t>>) -> bool {
    let guard = worker_tids.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_empty() {
        return false;
    }
    for &tid in guard.iter() {
        unsafe {
            let _ = libc::pthread_kill(tid, libc::SIGUSR2);
        }
    }
    true
}

/// Bounded pool of reusable large `/dev/fuse` request read buffers so large
/// async requests (e.g. 1 MiB `FUSE_WRITE`) pass ownership zero-copy via
/// `Bytes::from_owner(PooledFrame)` without per-request `memcpy` or `mmap`/`munmap`
/// page-fault & TLB-shootdown churn.
struct BufPool {
    bufs: Mutex<Vec<Vec<u8>>>,
    max_bufs: usize,
}

impl BufPool {
    fn new(max_bufs: usize) -> Self {
        Self {
            bufs: Mutex::new(Vec::with_capacity(max_bufs)),
            max_bufs,
        }
    }

    /// Acquire a reusable buffer with at least `min_cap` bytes of writable capacity and
    /// `len() == 0` (avoiding unnecessary zero-fill / minor page faults on unused tail pages).
    /// Callers fill bytes via `read(2)` / `IORING_OP_READ` and call `set_len(n)` strictly for
    /// the `n` bytes initialized by the kernel.
    fn acquire_capacity(&self, min_cap: usize) -> Vec<u8> {
        let reused = {
            let mut guard = self.bufs.lock().unwrap_or_else(|p| p.into_inner());
            guard.pop()
        };
        match reused {
            Some(mut b) => {
                b.clear();
                if b.capacity() < min_cap {
                    b.reserve(min_cap);
                }
                b
            }
            None => Vec::with_capacity(min_cap),
        }
    }

    #[cfg(test)]
    fn acquire(&self, min_len: usize) -> Vec<u8> {
        let mut b = self.acquire_capacity(min_len);
        b.resize(min_len, 0);
        b
    }

    fn release(&self, mut buf: Vec<u8>) {
        buf.clear();
        let mut guard = self.bufs.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() < self.max_bufs {
            guard.push(buf);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.bufs.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

/// Owner backing a zero-copy `Bytes::from_owner(...)` slice for large FUSE frames.
struct PooledFrame {
    buf: Option<Vec<u8>>,
    len: usize,
    pool: Arc<BufPool>,
}

impl AsRef<[u8]> for PooledFrame {
    fn as_ref(&self) -> &[u8] {
        &self.buf.as_ref().expect("PooledFrame already dropped")[..self.len]
    }
}

impl Drop for PooledFrame {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.release(buf);
        }
    }
}

/// Dynamically query the running kernel's page size via `sysconf(_SC_PAGESIZE)`
/// (handles 4 KiB x86_64/arm64 as well as 16 KiB / 64 KiB arm64/ppc64 kernels).
#[inline]
pub(crate) fn system_page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as usize
    } else {
        4096
    }
}

/// Heap-allocated `Send` future used by [`FuseHandler`] (avoids external `async-trait`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Request metadata extracted from `struct fuse_in_header`.
#[derive(Debug, Clone, Copy)]
pub struct RequestContext {
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub opcode: u32,
}

impl From<FuseInHeader> for RequestContext {
    fn from(h: FuseInHeader) -> Self {
        Self {
            unique: h.unique,
            nodeid: h.nodeid,
            uid: h.uid,
            gid: h.gid,
            pid: h.pid,
            opcode: h.opcode,
        }
    }
}

/// Reply payload returned by [`FuseHandler::read`].
pub enum ReadReply {
    /// Heap byte buffer sent with a single `writev([FuseOutHeader, bytes])`.
    Bytes(Vec<u8>),
    /// Reference-counted `Bytes` slice sent with a single `writev([FuseOutHeader, bytes])`.
    Shared(Bytes),
    /// Zero-copy kernel `splice(2)` from a readable local file descriptor (e.g., Tier-3 NVMe CAS)
    /// into `/dev/fuse` when `FUSE_SPLICE_WRITE` is negotiated (with automatic `pread` + `writev`
    /// fallback if pipe capacity or kernel refuses splice).
    SpliceFd {
        fd: OwnedFd,
        offset: u64,
        len: usize,
    },
}

/// Reply returned by [`FuseHandler::getxattr`] / [`FuseHandler::listxattr`].
#[derive(Debug, Clone)]
pub enum XattrReply {
    /// Returned when kernel sent `size == 0` (size query).
    Size(u32),
    /// Returned when kernel supplied a buffer (`size > 0`).
    Data(Vec<u8>),
}

/// Reply returned by [`FuseHandler::ioctl`].
#[derive(Debug, Clone, Default)]
pub struct IoctlReply {
    pub result: i32,
    pub data: Vec<u8>,
}

/// Complete async Linux 6.0–6.18+ FUSE filesystem handler trait.
///
/// All operations default to `Err(libc::ENOSYS)` (or no-op for `forget`/`destroy`)
/// so implementors can focus on supported opcodes cleanly.
pub trait FuseHandler: Send + Sync {
    /// Called synchronously immediately after `FUSE_INIT` succeeds and before
    /// worker threads start reading requests.
    fn init_done(&self, _caps: &NegotiatedCaps, _notifier: FuseNotifier) {}

    fn destroy(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn lookup(&self, _ctx: RequestContext, _name: Vec<u8>) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    /// Inline fast-path (no reply expected by the kernel).
    fn forget(&self, _nodeid: u64, _nlookup: u64) {}

    /// Inline fast-path for `FUSE_BATCH_FORGET` (no reply expected by the kernel).
    fn batch_forget(&self, items: &[FuseForgetOne]) {
        for item in items {
            self.forget(item.nodeid, item.nlookup);
        }
    }

    /// Inline notification that the kernel requested interrupting `target_unique`.
    fn interrupt(&self, _target_unique: u64) {}

    fn getattr(
        &self,
        _ctx: RequestContext,
        _req: FuseGetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn statx(
        &self,
        _ctx: RequestContext,
        _req: FuseStatxIn,
    ) -> BoxFuture<'_, Result<FuseStatxOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn setattr(
        &self,
        _ctx: RequestContext,
        _req: FuseSetattrIn,
    ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn readlink(&self, _ctx: RequestContext) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn mknod(
        &self,
        _ctx: RequestContext,
        _req: FuseMknodIn,
        _name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn mkdir(
        &self,
        _ctx: RequestContext,
        _req: FuseMkdirIn,
        _name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn unlink(&self, _ctx: RequestContext, _name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn rmdir(&self, _ctx: RequestContext, _name: Vec<u8>) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn symlink(
        &self,
        _ctx: RequestContext,
        _name: Vec<u8>,
        _target: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn rename(
        &self,
        _ctx: RequestContext,
        _newdir: u64,
        _flags: u32,
        _oldname: Vec<u8>,
        _newname: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn link(
        &self,
        _ctx: RequestContext,
        _oldnodeid: u64,
        _newname: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn open(
        &self,
        _ctx: RequestContext,
        _req: FuseOpenIn,
    ) -> BoxFuture<'_, Result<FuseOpenOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn read(
        &self,
        _ctx: RequestContext,
        _req: FuseReadIn,
    ) -> BoxFuture<'_, Result<ReadReply, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn write(
        &self,
        _ctx: RequestContext,
        _req: FuseWriteIn,
        _data: Bytes,
    ) -> BoxFuture<'_, Result<u32, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn statfs(&self, _ctx: RequestContext) -> BoxFuture<'_, Result<FuseKstatfs, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn release(
        &self,
        _ctx: RequestContext,
        _req: FuseReleaseIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn fsync(&self, _ctx: RequestContext, _req: FuseFsyncIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn setxattr(
        &self,
        _ctx: RequestContext,
        _req: FuseSetxattrIn,
        _name: Vec<u8>,
        _value: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::ENOTSUP) })
    }

    fn getxattr(
        &self,
        _ctx: RequestContext,
        _name: Vec<u8>,
        _size: u32,
    ) -> BoxFuture<'_, Result<XattrReply, i32>> {
        Box::pin(async { Err(libc::ENODATA) })
    }

    fn listxattr(
        &self,
        _ctx: RequestContext,
        _size: u32,
    ) -> BoxFuture<'_, Result<XattrReply, i32>> {
        Box::pin(async { Ok(XattrReply::Size(0)) })
    }

    fn removexattr(
        &self,
        _ctx: RequestContext,
        _name: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::ENOTSUP) })
    }

    fn flush(&self, _ctx: RequestContext, _req: FuseFlushIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn opendir(
        &self,
        _ctx: RequestContext,
        _req: FuseOpenIn,
    ) -> BoxFuture<'_, Result<FuseOpenOut, i32>> {
        Box::pin(async {
            Ok(FuseOpenOut {
                fh: 0,
                open_flags: 0,
                backing_id: 0,
            })
        })
    }

    fn readdir(
        &self,
        _ctx: RequestContext,
        _req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn readdirplus(
        &self,
        _ctx: RequestContext,
        _req: FuseReadIn,
    ) -> BoxFuture<'_, Result<Vec<u8>, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn releasedir(
        &self,
        _ctx: RequestContext,
        _req: FuseReleaseIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn fsyncdir(
        &self,
        _ctx: RequestContext,
        _req: FuseFsyncIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn access(&self, _ctx: RequestContext, _req: FuseAccessIn) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    fn create(
        &self,
        _ctx: RequestContext,
        _req: FuseCreateIn,
        _name: Vec<u8>,
    ) -> BoxFuture<'_, Result<FuseCreateOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn tmpfile(
        &self,
        _ctx: RequestContext,
        _req: FuseCreateIn,
    ) -> BoxFuture<'_, Result<FuseCreateOut, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn fallocate(
        &self,
        _ctx: RequestContext,
        _req: FuseFallocateIn,
    ) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Err(libc::EOPNOTSUPP) })
    }

    fn lseek(
        &self,
        _ctx: RequestContext,
        _req: FuseLseekIn,
    ) -> BoxFuture<'_, Result<u64, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn copy_file_range(
        &self,
        _ctx: RequestContext,
        _req: FuseCopyFileRangeIn,
    ) -> BoxFuture<'_, Result<u64, i32>> {
        Box::pin(async { Err(libc::ENOSYS) })
    }

    fn ioctl(
        &self,
        _ctx: RequestContext,
        _req: FuseIoctlIn,
        _in_data: Vec<u8>,
    ) -> BoxFuture<'_, Result<IoctlReply, i32>> {
        Box::pin(async { Err(libc::ENOTTY) })
    }

    fn syncfs(&self, _ctx: RequestContext) -> BoxFuture<'_, Result<(), i32>> {
        Box::pin(async { Ok(()) })
    }

    // -----------------------------------------------------------------------
    // Optional inline synchronous fast-path hooks (invoked directly on the
    // `/dev/fuse` worker thread before allocating `Bytes` or calling `rt.spawn`).
    // Returning `None` falls through transparently to the async method above.
    // -----------------------------------------------------------------------

    fn try_getattr_sync(&self, _ctx: RequestContext, _req: FuseGetattrIn) -> Option<Result<FuseAttrOut, i32>> {
        None
    }

    fn try_statx_sync(&self, _ctx: RequestContext, _req: FuseStatxIn) -> Option<Result<FuseStatxOut, i32>> {
        None
    }

    fn try_lookup_sync(&self, _ctx: RequestContext, _name: &[u8]) -> Option<Result<FuseEntryOut, i32>> {
        None
    }

    fn try_open_sync(&self, _ctx: RequestContext, _req: FuseOpenIn) -> Option<Result<FuseOpenOut, i32>> {
        None
    }

    fn try_flush_sync(&self, _ctx: RequestContext, _req: FuseFlushIn) -> Option<Result<(), i32>> {
        None
    }

    fn try_release_sync(&self, _ctx: RequestContext, _req: FuseReleaseIn) -> Option<Result<(), i32>> {
        None
    }

    fn try_getxattr_sync(&self, _ctx: RequestContext, _name: &[u8], _size: u32) -> Option<Result<XattrReply, i32>> {
        None
    }

    fn try_listxattr_sync(&self, _ctx: RequestContext, _size: u32) -> Option<Result<XattrReply, i32>> {
        None
    }

    fn try_access_sync(&self, _ctx: RequestContext, _req: FuseAccessIn) -> Option<Result<(), i32>> {
        None
    }

    fn try_readlink_sync(&self, _ctx: RequestContext) -> Option<Result<Vec<u8>, i32>> {
        None
    }

    fn try_ioctl_sync(&self, _ctx: RequestContext, _req: FuseIoctlIn) -> Option<Result<IoctlReply, i32>> {
        None
    }

    fn try_setattr_sync(&self, _ctx: RequestContext, _req: FuseSetattrIn) -> Option<Result<FuseAttrOut, i32>> {
        None
    }

    fn try_opendir_sync(&self, _ctx: RequestContext, _req: FuseOpenIn) -> Option<Result<FuseOpenOut, i32>> {
        None
    }

    fn try_readdir_sync(&self, _ctx: RequestContext, _req: FuseReadIn) -> Option<Result<Vec<u8>, i32>> {
        None
    }

    fn try_readdirplus_sync(
        &self,
        _ctx: RequestContext,
        _req: FuseReadIn,
    ) -> Option<Result<Vec<u8>, i32>> {
        None
    }

    fn try_releasedir_sync(&self, _ctx: RequestContext, _req: FuseReleaseIn) -> Option<Result<(), i32>> {
        None
    }

    fn try_write_sync(
        &self,
        _ctx: RequestContext,
        _req: FuseWriteIn,
        _data: &[u8],
    ) -> Option<Result<u32, i32>> {
        None
    }
}

// ---------------------------------------------------------------------------
// Reusable Splice Pipe Pool (deadlock-free zero-copy pipe management)
// ---------------------------------------------------------------------------

struct SplicePipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
    capacity: usize,
}

impl SplicePipe {
    fn new(desired_size: usize) -> io::Result<Self> {
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` created two valid fds.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        // Try enlarging pipe buffer (2 MiB -> 1 MiB -> default); ignore EPERM.
        for &target in &[desired_size, 1024 * 1024] {
            if target > 0 {
                let rc = unsafe {
                    libc::fcntl(write_fd.as_raw_fd(), libc::F_SETPIPE_SZ, target as libc::c_int)
                };
                if rc > 0 {
                    break;
                }
            }
        }
        let actual = unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_GETPIPE_SZ) };
        let capacity = if actual > 0 { actual as usize } else { 65_536 };
        Ok(Self {
            read_fd,
            write_fd,
            capacity,
        })
    }
}

pub(crate) struct SplicePipePool {
    pipes: Mutex<Vec<SplicePipe>>,
    max_pipes: usize,
    desired_size: usize,
}

impl SplicePipePool {
    fn new(max_pipes: usize, desired_size: usize) -> Self {
        Self {
            pipes: Mutex::new(Vec::with_capacity(max_pipes.min(32))),
            max_pipes,
            desired_size,
        }
    }

    fn acquire(&self) -> io::Result<SplicePipe> {
        {
            let mut guard = self.pipes.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(p) = guard.pop() {
                return Ok(p);
            }
        }
        SplicePipe::new(self.desired_size)
    }

    fn release(&self, pipe: SplicePipe) {
        let mut guard = self.pipes.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() < self.max_pipes {
            guard.push(pipe);
        }
        // Otherwise dropped and closed cleanly.
    }
}

// ---------------------------------------------------------------------------
// Zero-copy FuseReplySender (writev + splice_write)
// ---------------------------------------------------------------------------

/// Sends replies for a single FUSE request back over the receiving `/dev/fuse` queue fd.
#[derive(Clone)]
pub struct FuseReplySender {
    dev_fd: Arc<OwnedFd>,
    unique: u64,
    splice_write: bool,
    splice_move: bool,
    pipes: Arc<SplicePipePool>,
    metrics: Arc<FuseV2Metrics>,
}

#[inline]
fn reply_ok_struct_fd<T: Copy>(dev_fd: RawFd, unique: u64, val: &T) -> io::Result<()> {
    reply_ok_bytes_fd(dev_fd, unique, struct_as_bytes(val))
}

#[inline]
fn reply_ok_struct_checked_fd<T: Copy>(dev_fd: RawFd, unique: u64, val: &T) -> io::Result<bool> {
    let data = struct_as_bytes(val);
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + data.len()) as u32,
        error: 0,
        unique,
    };
    let iovs = [
        libc::iovec {
            iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
            iov_len: size_of::<FuseOutHeader>(),
        },
        libc::iovec {
            iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: data.len(),
        },
    ];
    match writev_dev_raw(dev_fd, &iovs) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

#[inline]
fn reply_ok_bytes_checked_fd(dev_fd: RawFd, unique: u64, data: &[u8]) -> io::Result<bool> {
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + data.len()) as u32,
        error: 0,
        unique,
    };
    if data.is_empty() {
        return write_all_dev_checked(dev_fd, struct_as_bytes(&hdr));
    }
    let iovs = [
        libc::iovec {
            iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
            iov_len: size_of::<FuseOutHeader>(),
        },
        libc::iovec {
            iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: data.len(),
        },
    ];
    match writev_dev_raw(dev_fd, &iovs) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Extract every lookup-incremented `nodeid` (`!= 0`, excluding `.` and `..`) from a
/// serialized `FUSE_READDIRPLUS` reply buffer so interrupted replies (`ENOENT`) roll back
/// every entry's `lookup_count` (`P1-04`).
fn extract_readdirplus_nodeids(buf: &[u8]) -> Vec<u64> {
    let mut nodeids = Vec::new();
    let hdr_sz = size_of::<FuseDirentPlus>();
    let mut off = 0usize;
    while off + hdr_sz <= buf.len() {
        let Ok((dp, _)) = read_struct::<FuseDirentPlus>(&buf[off..]) else {
            break;
        };
        let namelen = dp.dirent.namelen as usize;
        let Some(name_end) = off.checked_add(hdr_sz).and_then(|v| v.checked_add(namelen)) else {
            break;
        };
        if name_end > buf.len() {
            break;
        }
        let name = &buf[off + hdr_sz..name_end];
        if dp.entry_out.nodeid != 0 && name != b"." && name != b".." {
            nodeids.push(dp.entry_out.nodeid);
        }
        let aligned = (hdr_sz + namelen + 7) & !7;
        if aligned == 0 {
            break;
        }
        off = off.saturating_add(aligned);
    }
    nodeids
}

#[inline]
fn reply_ok_bytes_fd(dev_fd: RawFd, unique: u64, data: &[u8]) -> io::Result<()> {
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + data.len()) as u32,
        error: 0,
        unique,
    };
    if data.is_empty() {
        return write_all_dev(dev_fd, struct_as_bytes(&hdr));
    }
    let iovs = [
        libc::iovec {
            iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
            iov_len: size_of::<FuseOutHeader>(),
        },
        libc::iovec {
            iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: data.len(),
        },
    ];
    writev_dev(dev_fd, &iovs)
}

#[inline]
fn reply_ok_struct_and_bytes_fd<T: Copy>(
    dev_fd: RawFd,
    unique: u64,
    val: &T,
    extra: &[u8],
) -> io::Result<()> {
    let val_bytes = struct_as_bytes(val);
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + val_bytes.len() + extra.len()) as u32,
        error: 0,
        unique,
    };
    let iovs = [
        libc::iovec {
            iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
            iov_len: size_of::<FuseOutHeader>(),
        },
        libc::iovec {
            iov_base: val_bytes.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: val_bytes.len(),
        },
        libc::iovec {
            iov_base: extra.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: extra.len(),
        },
    ];
    writev_dev(dev_fd, &iovs)
}

#[inline]
fn reply_empty_fd(dev_fd: RawFd, unique: u64) -> io::Result<()> {
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: 0,
        unique,
    };
    write_all_dev(dev_fd, struct_as_bytes(&hdr))
}

#[inline]
fn reply_err_fd(dev_fd: RawFd, unique: u64, errno: i32) -> io::Result<()> {
    let neg = if errno > 0 { -errno } else { errno };
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: neg,
        unique,
    };
    write_all_dev(dev_fd, struct_as_bytes(&hdr))
}

impl FuseReplySender {
    /// Reply with a fixed-size `#[repr(C)]` struct using a single `writev` syscall.
    pub fn reply_ok_struct<T: Copy>(&self, val: &T) -> io::Result<()> {
        reply_ok_struct_fd(self.dev_fd.as_raw_fd(), self.unique, val)
    }

    /// Like [`Self::reply_ok_struct`], but distinguishes kernel `ENOENT` (the request
    /// was interrupted/cancelled before receiving the reply) by returning `Ok(false)`
    /// instead of silently returning `Ok(())`. Used by `FUSE_LOOKUP` / `FUSE_OPEN` /
    /// `FUSE_CREATE` / `FUSE_TMPFILE` / `FUSE_OPENDIR` to auto-rollback on interrupted replies.
    fn reply_ok_struct_checked<T: Copy>(&self, val: &T) -> io::Result<bool> {
        reply_ok_struct_checked_fd(self.dev_fd.as_raw_fd(), self.unique, val)
    }

    /// Reply with an arbitrary byte slice using a single `writev([FuseOutHeader, data])`.
    pub fn reply_ok_bytes(&self, data: &[u8]) -> io::Result<()> {
        reply_ok_bytes_fd(self.dev_fd.as_raw_fd(), self.unique, data)
    }

    /// Like [`Self::reply_ok_bytes`], returning `Ok(false)` when the kernel already
    /// interrupted the request (`ENOENT`) so `FUSE_READDIRPLUS` can roll back lookup counts.
    fn reply_ok_bytes_checked(&self, data: &[u8]) -> io::Result<bool> {
        reply_ok_bytes_checked_fd(self.dev_fd.as_raw_fd(), self.unique, data)
    }

    /// Reply with header + struct + trailing bytes in a single `writev` syscall.
    pub fn reply_ok_struct_and_bytes<T: Copy>(&self, val: &T, extra: &[u8]) -> io::Result<()> {
        reply_ok_struct_and_bytes_fd(self.dev_fd.as_raw_fd(), self.unique, val, extra)
    }

    /// Zero-copy `splice(2)` reply from a readable file descriptor (`file_fd`) at
    /// `offset` for up to `len` bytes into `/dev/fuse`.
    ///
    /// Automatically computes exact readable length via `fstat(file_fd)`, ensures
    /// the pipe has strictly enough page slots (`actual_len + 4096 <= pipe.capacity`)
    /// so `splice(file_fd -> pipe_w, SPLICE_F_NONBLOCK)` can never deadlock, and
    /// falls back cleanly to `pread` + `writev` on any kernel/pipe refusal.
    pub fn reply_ok_splice(&self, file_fd: RawFd, offset: u64, len: usize) -> io::Result<()> {
        if len == 0 {
            return self.reply_empty();
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file_fd, &mut st) } != 0 {
            return self.reply_err(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO),
            );
        }
        let file_size = st.st_size.max(0) as u64;
        if offset >= file_size {
            return self.reply_empty();
        }
        let actual_len = ((file_size - offset) as usize).min(len);
        if actual_len == 0 {
            return self.reply_empty();
        }

        if self.splice_write {
            match self.try_splice_reply(file_fd, offset, actual_len) {
                Ok(()) => {
                    self.metrics
                        .splice_write_bytes
                        .fetch_add(actual_len as u64, Ordering::Relaxed);
                    return Ok(());
                }
                Err(_) => {
                    self.metrics
                        .splice_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Clean fallback: pread into buffer + single writev.
        let mut buf = vec![0u8; actual_len];
        let mut filled = 0usize;
        while filled < actual_len {
            let n = unsafe {
                libc::pread(
                    file_fd,
                    buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                    actual_len - filled,
                    (offset + filled as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return self.reply_err(err.raw_os_error().unwrap_or(libc::EIO));
            }
            if n == 0 {
                break;
            }
            filled += n as usize;
        }
        self.reply_ok_bytes(&buf[..filled])
    }

    fn try_splice_reply(&self, file_fd: RawFd, offset: u64, actual_len: usize) -> io::Result<()> {
        let pipe = self.pipes.acquire()?;
        // Reserve 2 full page slots (1 page for the 16-byte FuseOutHeader + up to 1 page
        // for unaligned file offset page spanning) so `SPLICE_F_NONBLOCK` never fills the
        // pipe ring and stalls or returns partial EAGAIN.
        let page_reserve = system_page_size().saturating_mul(2);
        if actual_len.saturating_add(page_reserve) > pipe.capacity {
            self.pipes.release(pipe);
            return Err(io::Error::from_raw_os_error(libc::EAGAIN));
        }

        let total_len = size_of::<FuseOutHeader>() + actual_len;
        let hdr = FuseOutHeader {
            len: total_len as u32,
            error: 0,
            unique: self.unique,
        };
        let hdr_bytes = struct_as_bytes(&hdr);
        let written = unsafe {
            libc::write(
                pipe.write_fd.as_raw_fd(),
                hdr_bytes.as_ptr().cast::<libc::c_void>(),
                hdr_bytes.len(),
            )
        };
        if written != hdr_bytes.len() as isize {
            // Drop dirty pipe instead of returning to pool.
            return Err(io::Error::last_os_error());
        }

        let mut off = offset as libc::loff_t;
        let mut remaining = actual_len;
        let splice_in_flags = (if self.splice_move {
            libc::SPLICE_F_MOVE
        } else {
            0
        }) | libc::SPLICE_F_NONBLOCK;

        while remaining > 0 {
            let n = unsafe {
                libc::splice(
                    file_fd,
                    &mut off,
                    pipe.write_fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    remaining,
                    splice_in_flags,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // Drop pipe (it has partial unread data) so pool stays spotless.
                return Err(err);
            }
            if n == 0 {
                // File shrank concurrently; drop pipe and let pread fallback handle exact EOF.
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short splice"));
            }
            remaining -= n as usize;
        }

        let splice_out_flags = if self.splice_move {
            libc::SPLICE_F_MOVE
        } else {
            0
        };
        let n = loop {
            let rc = unsafe {
                libc::splice(
                    pipe.read_fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    self.dev_fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    total_len,
                    splice_out_flags,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                // ENOENT means the kernel already interrupted/cancelled this unique request.
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(());
                }
                return Err(err);
            }
            break rc;
        };

        if n as usize != total_len {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short splice to /dev/fuse: {}/{}", n, total_len),
            ));
        }

        // Pipe is completely empty and healthy; return to pool.
        self.pipes.release(pipe);
        Ok(())
    }

    /// Reply with success and empty payload.
    pub fn reply_empty(&self) -> io::Result<()> {
        reply_empty_fd(self.dev_fd.as_raw_fd(), self.unique)
    }

    /// Reply with a positive POSIX `errno` (encoded as `-errno` on the wire).
    pub fn reply_err(&self, errno: i32) -> io::Result<()> {
        reply_err_fd(self.dev_fd.as_raw_fd(), self.unique, errno)
    }
}

// ---------------------------------------------------------------------------
// Kernel Cache Invalidation Notifier (`FUSE_NOTIFY_*`)
// ---------------------------------------------------------------------------

/// Sends unsolicited kernel cache invalidation notifications over `/dev/fuse`.
#[derive(Clone)]
pub struct FuseNotifier {
    dev_fd: Arc<OwnedFd>,
    has_expire_only: bool,
    metrics: Arc<FuseV2Metrics>,
}

impl FuseNotifier {
    pub fn new(dev_fd: Arc<OwnedFd>, has_expire_only: bool, metrics: Arc<FuseV2Metrics>) -> Self {
        Self {
            dev_fd,
            has_expire_only,
            metrics,
        }
    }

    /// Invalidate cached attributes (and optionally page-cache range `[off, off+len)`).
    /// Pass `off = -1, len = 0` to invalidate attributes only, or `off = 0, len = 0`
    /// to invalidate attributes and ALL cached data pages.
    pub fn inval_inode(&self, ino: u64, off: i64, len: i64) -> io::Result<()> {
        let payload = FuseNotifyInvalInodeOut { ino, off, len };
        let hdr = FuseOutHeader {
            len: (size_of::<FuseOutHeader>() + size_of::<FuseNotifyInvalInodeOut>()) as u32,
            error: FUSE_NOTIFY_INVAL_INODE,
            unique: 0,
        };
        let iovs = [
            libc::iovec {
                iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
                iov_len: size_of::<FuseOutHeader>(),
            },
            libc::iovec {
                iov_base: (&payload as *const FuseNotifyInvalInodeOut)
                    .cast::<libc::c_void>()
                    .cast_mut(),
                iov_len: size_of::<FuseNotifyInvalInodeOut>(),
            },
        ];
        self.send_notify(&iovs)
    }

    /// Invalidate a directory entry `(parent, name)`. Automatically sets
    /// `FUSE_EXPIRE_ONLY` when the kernel negotiated `FUSE_HAS_EXPIRE_ONLY`
    /// (Linux 6.2+) unless `force_unhash == true`.
    pub fn inval_entry(&self, parent: u64, name: &[u8], force_unhash: bool) -> io::Result<()> {
        let flags = if self.has_expire_only && !force_unhash {
            FUSE_EXPIRE_ONLY
        } else {
            0
        };
        let payload = FuseNotifyInvalEntryOut {
            parent,
            namelen: name.len() as u32,
            flags,
        };
        let nul = [0u8; 1];
        let total = size_of::<FuseOutHeader>()
            + size_of::<FuseNotifyInvalEntryOut>()
            + name.len()
            + 1;
        let hdr = FuseOutHeader {
            len: total as u32,
            error: FUSE_NOTIFY_INVAL_ENTRY,
            unique: 0,
        };
        let iovs = [
            libc::iovec {
                iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
                iov_len: size_of::<FuseOutHeader>(),
            },
            libc::iovec {
                iov_base: (&payload as *const FuseNotifyInvalEntryOut)
                    .cast::<libc::c_void>()
                    .cast_mut(),
                iov_len: size_of::<FuseNotifyInvalEntryOut>(),
            },
            libc::iovec {
                iov_base: name.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: name.len(),
            },
            libc::iovec {
                iov_base: nul.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: 1,
            },
        ];
        self.send_notify(&iovs)
    }

    /// Notify kernel that `child` under `(parent, name)` was deleted remotely.
    pub fn delete(&self, parent: u64, child: u64, name: &[u8]) -> io::Result<()> {
        let payload = FuseNotifyDeleteOut {
            parent,
            child,
            namelen: name.len() as u32,
            padding: 0,
        };
        let nul = [0u8; 1];
        let total =
            size_of::<FuseOutHeader>() + size_of::<FuseNotifyDeleteOut>() + name.len() + 1;
        let hdr = FuseOutHeader {
            len: total as u32,
            error: FUSE_NOTIFY_DELETE,
            unique: 0,
        };
        let iovs = [
            libc::iovec {
                iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
                iov_len: size_of::<FuseOutHeader>(),
            },
            libc::iovec {
                iov_base: (&payload as *const FuseNotifyDeleteOut)
                    .cast::<libc::c_void>()
                    .cast_mut(),
                iov_len: size_of::<FuseNotifyDeleteOut>(),
            },
            libc::iovec {
                iov_base: name.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: name.len(),
            },
            libc::iovec {
                iov_base: nul.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: 1,
            },
        ];
        self.send_notify(&iovs)
    }

    /// Push bytes directly into the kernel page cache for `nodeid` at `offset` (`FUSE_NOTIFY_STORE`).
    pub fn store(&self, nodeid: u64, offset: u64, data: &[u8]) -> io::Result<()> {
        let payload = FuseNotifyStoreOut {
            nodeid,
            offset,
            size: data.len() as u32,
            padding: 0,
        };
        let total =
            size_of::<FuseOutHeader>() + size_of::<FuseNotifyStoreOut>() + data.len();
        let hdr = FuseOutHeader {
            len: total as u32,
            error: FUSE_NOTIFY_STORE,
            unique: 0,
        };
        let iovs = [
            libc::iovec {
                iov_base: (&hdr as *const FuseOutHeader).cast::<libc::c_void>().cast_mut(),
                iov_len: size_of::<FuseOutHeader>(),
            },
            libc::iovec {
                iov_base: (&payload as *const FuseNotifyStoreOut)
                    .cast::<libc::c_void>()
                    .cast_mut(),
                iov_len: size_of::<FuseNotifyStoreOut>(),
            },
            libc::iovec {
                iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
                iov_len: data.len(),
            },
        ];
        self.send_notify(&iovs)
    }

    fn send_notify(&self, iovs: &[libc::iovec]) -> io::Result<()> {
        let res = writev_dev_raw(self.dev_fd.as_raw_fd(), iovs);
        match res {
            Ok(()) => {
                self.metrics
                    .notify_inval_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                // ENOENT simply means the inode/dentry is no longer cached in kernel.
                if e.raw_os_error() == Some(libc::ENOENT) {
                    self.metrics
                        .notify_inval_total
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(())
                } else {
                    self.metrics
                        .notify_inval_errors
                        .fetch_add(1, Ordering::Relaxed);
                    Err(e)
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FuseSession: FUSE_INIT + io_uring (6.14+) OR Multi-Queue FUSE_DEV_IOC_CLONE
// ---------------------------------------------------------------------------

/// Runtime configuration for [`FuseSession`].
#[derive(Debug, Clone)]
pub struct FuseSessionConfig {
    pub init: FuseInitConfig,
    /// Number of cloned `/dev/fuse` reader threads (`1..=32`).
    pub num_workers: usize,
    /// Attempt Linux 6.14+ `FUSE_OVER_IO_URING` when negotiated by the kernel.
    pub io_uring_enabled: bool,
    /// Per-queue `io_uring` depth when `FUSE_OVER_IO_URING` is active.
    pub io_uring_queue_depth: usize,
    /// Enable `splice(2)` on `/dev/fuse` reads when pipe capacity permits.
    pub splice_read_enabled: bool,
    /// Maximum reusable splice pipes cached in the pool.
    pub splice_pipe_pool_size: usize,
    /// Ordinary asynchronous requests admitted before allocating their owned frames.
    /// Clamped to 1..=256 with a separate 128 MiB frame budget. Cleanup has 64 slots.
    pub max_inflight_requests: usize,
}

impl Default for FuseSessionConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            init: FuseInitConfig::default(),
            num_workers: cpus.clamp(2, 16),
            io_uring_enabled: true,
            io_uring_queue_depth: 64,
            splice_read_enabled: true,
            splice_pipe_pool_size: 64,
            max_inflight_requests: DEFAULT_MAX_INFLIGHT_REQUESTS,
        }
    }
}

/// Native multi-queue Linux 6.0–6.18+ FUSE session runner.
pub struct FuseSession {
    dedicated_mount_process: bool,
    cfg: FuseSessionConfig,
    metrics: Arc<FuseV2Metrics>,
}

impl FuseSession {
    pub fn new(cfg: FuseSessionConfig, metrics: Arc<FuseV2Metrics>) -> Self {
        Self { cfg, metrics, dedicated_mount_process: false }
    }

    pub(crate) fn for_mount_daemon(cfg: FuseSessionConfig, metrics: Arc<FuseV2Metrics>) -> Self {
        Self { cfg, metrics, dedicated_mount_process: true }
    }

    fn classic_ring_enabled(&self) -> bool {
        self.dedicated_mount_process && self.cfg.io_uring_enabled
    }

    /// Never opt a shared library process or an io_uring fallback into polling.
    fn reader_poll_interval(&self, value: Option<&str>) -> Option<Duration> {
        if !self.dedicated_mount_process || self.cfg.num_workers != 1 || self.cfg.io_uring_enabled {
            return None;
        }
        match value?.trim().as_bytes() {
            [us @ b'1'..=b'8'] => Some(Duration::from_micros(u64::from(*us - b'0'))),
            _ => None,
        }
    }

    pub fn metrics(&self) -> &Arc<FuseV2Metrics> {
        &self.metrics
    }

    /// Run the FUSE protocol loop on `mount` until unmounted or `shutdown_rx` becomes `true`.
    ///
    /// 1. Synchronously completes `FUSE_INIT` on `mount`'s master `/dev/fuse` fd,
    ///    negotiates [`NegotiatedCaps`], records metrics, and invokes `handler.init_done`.
    /// 2. If `caps.over_io_uring && cfg.io_uring_enabled`, tries `uring::run_uring_session`
    ///    and falls back transparently to cloned `/dev/fuse` on `Unsupported`.
    /// 3. Spawns `num_workers` (`1..=32`) OS reader threads, each calling
    ///    `open("/dev/fuse")` + `ioctl(FUSE_DEV_IOC_CLONE, &master_fd)` (falling back to
    ///    the master fd on kernels/containers where cloning fails).
    /// 4. Dispatches every incoming request onto `rt` without ever blocking a reader thread.
    /// 5. On shutdown or unmount (`ENODEV`/`ECONNABORTED`), runs `handler.destroy()` and joins.
    pub fn run<H: FuseHandler + 'static>(
        &self,
        mount: Arc<FuseMount>,
        handler: Arc<H>,
        rt: tokio::runtime::Handle,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<NegotiatedCaps> {
        let master_fd_owned = Arc::new(mount.dup_dev_fd()?);
        let pipes = Arc::new(SplicePipePool::new(
            self.cfg.splice_pipe_pool_size,
            2 * 1024 * 1024,
        ));

        // Install process-wide no-op SIGUSR2 handler (`sa_flags = 0`, NO `SA_RESTART`)
        // before spawning the shutdown watcher and workers (needed for `perform_fuse_init`
        // and any worker that falls back to blocking `libc::read()`).
        // Also create one shared `wake_eventfd` (`EFD_CLOEXEC | EFD_NONBLOCK`) so every
        // `DevFuseUring` worker wakes immediately on busy lazy-unmount without `SIGUSR2`.
        //
        // Spawn shutdown watcher BEFORE `perform_fuse_init` so a shutdown signal arriving
        // prior to FUSE_INIT immediately unmounts and unblocks the initial `/dev/fuse` read!
        // Blocking `FuseMount::unmount` runs inside `spawn_blocking` to never stall Tokio.
        //
        // On Linux, `umount2(MNT_DETACH)` / `fusermount3 -uz` on a busy mountpoint detaches
        // the mount from the namespace immediately, but the kernel keeps `/dev/fuse` alive
        // (no `ENODEV`) until every external holder closes its open FDs inside the detached
        // tree. After a 250ms grace period for normal `FUSE_DESTROY`, the watcher sets
        // `force_exit`, signals `wake_efd` (waking every `DevFuseUring` worker at once),
        // and pokes any live blocking-read `worker_tids` with `SIGUSR2`.
        install_sigusr2_wakeup_handler();
        let force_exit = Arc::new(AtomicBool::new(false));
        let worker_tids: Arc<Mutex<Vec<libc::pthread_t>>> = Arc::new(Mutex::new(Vec::new()));
        let wake_efd: Option<Arc<OwnedFd>> = create_wake_eventfd().ok().map(Arc::new);
        let mount_for_shutdown = mount.clone();
        let watcher_done = Arc::new(AtomicBool::new(false));
        let watcher_done_flag = watcher_done.clone();
        let worker_tids_for_shutdown = worker_tids.clone();
        let wake_efd_for_shutdown = wake_efd.clone();
        let force_exit_for_shutdown = force_exit.clone();
        let mut watcher_rx = shutdown_rx.clone();
        let watcher_handle = rt.spawn(async move {
            loop {
                if *watcher_rx.borrow() {
                    if !watcher_done_flag.load(Ordering::Acquire) {
                        let mp = mount_for_shutdown.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if mp.unmount(false).is_err() {
                                let _ = mp.unmount(true);
                            }
                        })
                        .await;
                        // Brief grace window for normal `FUSE_DESTROY`/`ENODEV` on idle mounts
                        // before forcing idle workers out on busy lazy-detached mounts.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        if !watcher_done_flag.load(Ordering::Acquire) {
                            force_exit_for_shutdown.store(true, Ordering::Release);
                            if let Some(ref wfd) = wake_efd_for_shutdown {
                                signal_wake_eventfd(wfd.as_raw_fd());
                            }
                            for iter in 0..10usize {
                                if watcher_done_flag.load(Ordering::Acquire) {
                                    break;
                                }
                                if !signal_workers_sigusr2(&worker_tids_for_shutdown) {
                                    break;
                                }
                                if iter + 1 < 10 {
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                    break;
                }
                if watcher_rx.changed().await.is_err() {
                    break;
                }
            }
        });
        let _watcher_guard = WatcherGuard {
            done: watcher_done,
            handle: watcher_handle,
        };

        // Phase 1: Synchronous FUSE_INIT handshake on master fd.
        let (caps, request_limit, writeback_limit) = {
            let _init_tid_guard = WorkerTidGuard::register(worker_tids.clone());
            perform_fuse_init(
                master_fd_owned.as_raw_fd(),
                &self.cfg.init,
                self.cfg.max_inflight_requests,
                &self.metrics,
                &force_exit,
            )?
        };
        let notifier = FuseNotifier::new(
            master_fd_owned.clone(),
            caps.has_expire_only,
            self.metrics.clone(),
        );
        handler.init_done(&caps, notifier);

        let destroyed = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InflightTracker::with_budget(
            self.cfg.max_inflight_requests, writeback_limit, session_frame_bytes(&caps),
        ));
        self.metrics.request_inflight_limit.store(
            (inflight.request_limit + writeback_limit) as u64, Ordering::Relaxed,
        );
        self.metrics.request_full_frame_limit.store(request_limit as u64, Ordering::Relaxed);
        self.metrics.request_foreground_bytes_limit.store(
            inflight.foreground_bytes_limit as u64, Ordering::Relaxed,
        );
        self.metrics.request_writeback_reserve.store(writeback_limit as u64, Ordering::Relaxed);
        self.metrics.request_cleanup_limit.store(MAX_INFLIGHT_CLEANUP_REQUESTS as u64, Ordering::Relaxed);

        // Phase 2: Attempt Linux 6.14+ FUSE_OVER_IO_URING if negotiated and enabled.
        let mut ran_uring = false;
        if caps.over_io_uring && self.cfg.io_uring_enabled {
            let uring_cfg = UringConfig {
                num_queues: self.cfg.num_workers,
                queue_depth: self.cfg.io_uring_queue_depth,
            };
            match run_uring_session_with_destroy(
                master_fd_owned.as_raw_fd(),
                &caps,
                uring_cfg,
                handler.clone(),
                self.metrics.clone(),
                rt.clone(),
                shutdown_rx.clone(),
                destroyed.clone(),
            ) {
                Ok(()) => ran_uring = true,
                Err(UringTransportError::Unsupported(_)) => {
                    // Clean fallback to multi-queue FUSE_DEV_IOC_CLONE below.
                }
                Err(UringTransportError::Io(e)) => {
                    if !destroyed.swap(true, Ordering::AcqRel) {
                        rt.block_on(handler.destroy());
                    }
                    return Err(e);
                }
            }
        }

        // Phase 3: Multi-queue FUSE_DEV_IOC_CLONE reader threads using per-worker
        //          `DevFuseUring` (Linux 5.15+ batched `io_uring` + `EPOLLEXCLUSIVE`)
        //          with transparent fallback to blocking `worker_read_loop` + `SIGUSR2`,
        //          inline sync fast path, and zero-copy pooled Tokio async dispatch.
        if !ran_uring {
            let num_workers = self.cfg.num_workers.clamp(1, 32);
            let mut worker_fds: Vec<(Arc<OwnedFd>, bool)> = Vec::with_capacity(num_workers);
            let mut cloned_ok = 0usize;

            for _ in 0..num_workers {
                match clone_fuse_dev_fd(master_fd_owned.as_raw_fd()) {
                    Ok(cloned) => {
                        worker_fds.push((Arc::new(cloned), true));
                        cloned_ok += 1;
                    }
                    Err(_) => {
                        worker_fds.push((master_fd_owned.clone(), false));
                    }
                }
            }

            let effective_queues = if cloned_ok > 0 { cloned_ok } else { 1 };
            self.metrics
                .record_negotiated_caps(&caps, effective_queues);
            // Explicitly clear `fuse_cap_io_uring` when running `/dev/fuse` (including after
            // 6.14+ `FUSE_OVER_IO_URING` fallback) so `/debug/caps` and Prometheus keep
            // `fuse_cap_io_uring` strictly reflecting Linux 6.14+ kernel `FUSE_OVER_IO_URING`.
            self.metrics.fuse_cap_io_uring.store(0, Ordering::Relaxed);

            let caps_arc = Arc::new(caps.clone());
            let buf_size = session_frame_bytes(&caps);
            let buf_pool = Arc::new(BufPool::new(recommended_buf_pool_max(
                caps.max_background,
                num_workers,
            )));
            let use_dev_fuse_uring = self.classic_ring_enabled();
            let poll_interval = self.reader_poll_interval(
                std::env::var("DTFS_FUSE_READER_POLL_US").ok().as_deref(),
            );

            let (init_tx, init_rx) = std::sync::mpsc::channel::<bool>();
            let mut joins = Vec::with_capacity(worker_fds.len());
            for (idx, (wfd, is_cloned)) in worker_fds.into_iter().enumerate() {
                let h = handler.clone();
                let m = self.metrics.clone();
                let r = rt.clone();
                let c = caps_arc.clone();
                let p = pipes.clone();
                let d = destroyed.clone();
                let inf = inflight.clone();
                let fe = force_exit.clone();
                let tids = worker_tids.clone();
                let pool = buf_pool.clone();
                let wefd = wake_efd.clone();
                let tx = init_tx.clone();
                // Avoid setting O_NONBLOCK on a shared `master_fd_owned` if multiple
                // workers failed `FUSE_DEV_IOC_CLONE` and might mix blocking/uring loops.
                let allow_uring =
                    use_dev_fuse_uring && (is_cloned || num_workers == 1) && wefd.is_some();

                match std::thread::Builder::new()
                    .name(format!("dtfs-fuse-q{}", idx))
                    .spawn(move || {
                        if allow_uring {
                            if let Some(wake_fd) = wefd {
                                if let Ok(ring) =
                                    try_init_dev_fuse_uring(wfd.as_raw_fd(), wake_fd.as_raw_fd())
                                {
                                    let _reader =
                                        super::metrics::LiveReader::enter(&m.dev_fuse_uring_workers);
                                    let _ = tx.send(true);
                                    drop(tx);
                                    worker_uring_dev_fuse_loop(
                                        ring, wfd, wake_fd, buf_size, c, h, Arc::clone(&m),
                                        p, r, d, inf, fe, pool,
                                    );
                                    return;
                                }
                            }
                        }
                        let _reader =
                            super::metrics::LiveReader::enter(&m.dev_fuse_blocking_workers);
                        let _ = tx.send(false);
                        drop(tx);
                        worker_read_loop_with_poll(
                            wfd, buf_size, c, h, Arc::clone(&m), p, r, d, inf, fe, tids, pool,
                            poll_interval,
                        );
                    }) {
                    Ok(jh) => joins.push(jh),
                    Err(e) => {
                        drop(init_tx);
                        // Detach mount and wake live workers via wake_efd + SIGUSR2.
                        let _ = mount.unmount(true);
                        force_exit.store(true, Ordering::Release);
                        if let Some(ref wfd) = wake_efd {
                            signal_wake_eventfd(wfd.as_raw_fd());
                        }
                        for iter in 0..10usize {
                            if !signal_workers_sigusr2(&worker_tids) {
                                break;
                            }
                            if iter + 1 < 10 {
                                std::thread::sleep(Duration::from_millis(50));
                            }
                        }
                        for jh in joins {
                            let _ = jh.join();
                        }
                        rt.block_on(inflight.drain(DESTROY_DRAIN_TIMEOUT));
                        if !destroyed.swap(true, Ordering::AcqRel) {
                            rt.block_on(handler.destroy());
                        }
                        return Err(e);
                    }
                }
            }
            drop(init_tx);

            let mut uring_active = 0usize;
            for _ in 0..joins.len() {
                if let Ok(true) = init_rx.recv() {
                    uring_active += 1;
                }
            }
            if uring_active > 0 {
                eprintln!(
                    "dtfs-fuse v2 /dev/fuse transport: dev_fuse_io_uring ({}/{} queues)",
                    uring_active,
                    joins.len()
                );
            } else {
                eprintln!(
                    "dtfs-fuse v2 /dev/fuse transport: blocking_dev_fuse ({} queues)",
                    joins.len()
                );
            }

            for jh in joins {
                let _ = jh.join();
            }

            if uring_active > 0 {
                eprintln!("dtfs-fuse classic workers after join={}",
                          self.metrics.dev_fuse_uring_workers.load(Ordering::Acquire));
            }
            rt.block_on(inflight.drain(DESTROY_DRAIN_TIMEOUT));
        }

        if !destroyed.swap(true, Ordering::AcqRel) {
            rt.block_on(handler.destroy());
        }
        Ok(caps)
    }
}

struct WatcherGuard {
    done: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        self.handle.abort();
    }
}

/// Tracks all in-flight spawned FUSE request tasks so `handler.destroy()` drains
/// active handlers (with a bounded timeout) before tearing down shared state.
struct InflightTracker {
    count: AtomicUsize,
    foreground: AtomicU64,
    frame_bytes: usize,
    foreground_bytes_limit: usize,
    writeback: AtomicUsize,
    writeback_limit: usize,
    cleanup: AtomicUsize,
    request_limit: usize,
    zero: Notify,
}

impl InflightTracker {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_limit(DEFAULT_MAX_INFLIGHT_REQUESTS)
    }

    #[cfg(test)]
    fn with_limit(request_limit: usize) -> Self {
        Self::with_reserve(request_limit, 0)
    }

    #[cfg(test)]
    fn with_reserve(request_limit: usize, writeback_limit: usize) -> Self {
        Self::with_budget(request_limit, writeback_limit, 1024 * 1024 + 8192)
    }

    fn with_budget(request_limit: usize, writeback_limit: usize, frame_bytes: usize) -> Self {
        let total = request_limit.clamp(1, DEFAULT_MAX_INFLIGHT_REQUESTS);
        let writeback_limit = writeback_limit.min(total / 2);
        let foreground_bytes_limit = MAX_INFLIGHT_FRAME_BYTES - writeback_limit * frame_bytes;
        Self {
            count: AtomicUsize::new(0),
            foreground: AtomicU64::new(0),
            frame_bytes,
            foreground_bytes_limit,
            writeback: AtomicUsize::new(0),
            writeback_limit,
            cleanup: AtomicUsize::new(0),
            request_limit: total - writeback_limit,
            zero: Notify::new(),
        }
    }

    #[cfg(test)]
    fn enter(self: &Arc<Self>) -> InflightGuard {
        self.try_enter(FUSE_READ).expect("test request admission")
    }

    #[cfg(test)]
    fn try_enter(self: &Arc<Self>, opcode: u32) -> Option<InflightGuard> {
        self.admit(opcode, &[])
    }

    #[cfg(test)]
    fn admit(self: &Arc<Self>, opcode: u32, body: &[u8]) -> Option<InflightGuard> {
        self.admit_frame(opcode, body, size_of::<FuseInHeader>() + body.len(), &FuseV2Metrics::new())
    }

    /// A pooled request borrows a full read buffer even if its parsed body
    /// is tiny (e.g. extensions). READ and WRITE keep their full frame charge.
    /// For directory misses, budget a ListCookie page plus the reply, vector
    /// growth, pending references and rollback. The handler allowance is a
    /// scheduling weight, not an upper bound on allocator or RPC memory.
    fn foreground_charge(
        &self,
        opcode: u32,
        body: &[u8],
        wire_len: usize,
        metrics: &FuseV2Metrics,
    ) -> usize {
        let full = self.frame_bytes;
        let pooled = wire_len > LARGE_FRAME_POOL_THRESHOLD;
        match opcode {
            FUSE_READ | FUSE_READDIR | FUSE_READDIRPLUS => {
                let Ok((req, _)) = read_struct::<FuseReadIn>(body) else { return full };
                let size = req.size as usize;
                if opcode == FUSE_READDIRPLUS {
                    metrics.request_readdirplus_max_size.fetch_max(size as u64, Ordering::Relaxed);
                }
                // Preserve the old full-frame concurrency for negotiated sizes.
                // An oversized declared reply must still fit the byte budget.
                let reply = size.saturating_add(LARGE_FRAME_POOL_THRESHOLD);
                if pooled || opcode == FUSE_READ {
                    return full.max(reply);
                }
                let weight = DIRECTORY_HANDLER_ALLOWANCE
                    .saturating_add(LARGE_FRAME_POOL_THRESHOLD)
                    .saturating_add(size.saturating_mul(4));
                weight.min(full).max(reply)
            }
            FUSE_LOOKUP | FUSE_GETATTR | FUSE_STATX | FUSE_ACCESS | FUSE_STATFS | FUSE_OPENDIR
                if !pooled => SMALL_METADATA_CHARGE.min(full),
            _ => full,
        }
    }

    fn admit_frame(
        self: &Arc<Self>,
        opcode: u32,
        body: &[u8],
        wire_len: usize,
        metrics: &FuseV2Metrics,
    ) -> Option<InflightGuard> {
        if is_cleanup_request(opcode) {
            return self.try_cleanup();
        }
        if opcode == FUSE_WRITE && self.writeback_limit != 0
            && read_struct::<FuseWriteIn>(body).is_ok_and(|(w, _)|
                w.write_flags & super::abi::FUSE_WRITE_CACHE != 0)
        {
            if let Some(guard) = self.acquire(&self.writeback, self.writeback_limit, Slot::Writeback) {
                return Some(guard);
            }
        }
        let charge = self.foreground_charge(opcode, body, wire_len, metrics);
        let delta = ONE_FOREGROUND_TASK + charge as u64;
        let old = self.foreground.fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
            let tasks = (state >> 32) as usize;
            let used = state as u32 as usize;
            (tasks < self.request_limit && charge <= self.foreground_bytes_limit - used)
                .then_some(state + delta)
        });
        let next = match old {
            Ok(previous) => previous + delta,
            Err(state) => {
                let reason = if (state >> 32) as usize >= self.request_limit {
                    &metrics.request_task_rejects_total
                } else {
                    &metrics.request_byte_rejects_total
                };
                reason.fetch_add(1, Ordering::Relaxed);
                if opcode == FUSE_READDIRPLUS {
                    metrics.request_readdirplus_rejects_total.fetch_add(1, Ordering::Relaxed);
                }
                return None;
            }
        };
        self.count.fetch_add(1, Ordering::AcqRel);
        metrics.request_foreground_peak.fetch_max(next >> 32, Ordering::Relaxed);
        metrics.request_foreground_bytes_peak.fetch_max(next as u32 as u64, Ordering::Relaxed);
        if opcode == FUSE_READDIRPLUS && charge < self.frame_bytes {
            metrics.request_readdirplus_discounted_total.fetch_add(1, Ordering::Relaxed);
        }
        Some(InflightGuard { tracker: Arc::clone(self), slot: Slot::Request(delta) })
    }

    fn try_cleanup(self: &Arc<Self>) -> Option<InflightGuard> {
        self.acquire(&self.cleanup, MAX_INFLIGHT_CLEANUP_REQUESTS, Slot::Cleanup)
    }

    fn acquire(self: &Arc<Self>, counter: &AtomicUsize, limit: usize, slot: Slot) -> Option<InflightGuard> {
        counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < limit).then_some(n + 1)
        }).ok()?;
        self.count.fetch_add(1, Ordering::AcqRel);
        Some(InflightGuard {
            tracker: Arc::clone(self),
            slot,
        })
    }

    /// Only reader threads use this fallback, so at most num_workers (<=32)
    /// exist. Include them in drain without consuming another reserved slot.
    fn enter_inline(self: &Arc<Self>) -> InflightGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        InflightGuard { tracker: Arc::clone(self), slot: Slot::Inline }
    }

    async fn drain(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let notified = self.zero.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }
}

enum Slot {
    Request(u64),
    Writeback,
    Cleanup,
    Inline,
}

struct InflightGuard {
    tracker: Arc<InflightTracker>,
    slot: Slot,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        match self.slot {
            Slot::Request(delta) => { self.tracker.foreground.fetch_sub(delta, Ordering::AcqRel); }
            Slot::Writeback => { self.tracker.writeback.fetch_sub(1, Ordering::AcqRel); }
            Slot::Cleanup => { self.tracker.cleanup.fetch_sub(1, Ordering::AcqRel); }
            Slot::Inline => {}
        }
        if self.tracker.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.zero.notify_waiters();
        }
    }
}

/// Cleanup uses its own fixed-size reserve. Keep only the bytes its
/// decoder consumes, including on the inline fallback for a full reserve.
fn copy_request_body(opcode: u32, body: &[u8]) -> Bytes {
    let len = match opcode {
        FUSE_RELEASE | FUSE_RELEASEDIR => size_of::<FuseReleaseIn>(),
        FUSE_FLUSH => size_of::<FuseFlushIn>(),
        FUSE_FSYNC | FUSE_FSYNCDIR => size_of::<FuseFsyncIn>(),
        FUSE_SYNCFS => 0,
        _ => body.len(),
    };
    Bytes::copy_from_slice(&body[..body.len().min(len)])
}

/// Admit before copying a frame or spawning a task. Kernel max_background does
/// not bound foreground callers, and a bounded recycling pool does not bound
/// checked-out frames. Never wait for a work slot on a reader: it must remain
/// able to consume FORGET/INTERRUPT and release handles under data-path pressure.
#[allow(clippy::too_many_arguments)]
fn admit_async_request<H: FuseHandler + 'static>(
    hdr: FuseInHeader,
    wire_len: usize,
    body: &[u8],
    dev_fd: &Arc<OwnedFd>,
    caps: &Arc<NegotiatedCaps>,
    handler: &Arc<H>,
    metrics: &Arc<FuseV2Metrics>,
    pipes: &Arc<SplicePipePool>,
    rt: &tokio::runtime::Handle,
    inflight: &Arc<InflightTracker>,
) -> Option<InflightGuard> {
    if let Some(guard) = inflight.admit_frame(hdr.opcode, body, wire_len, metrics) {
        return Some(guard);
    }
    if is_cleanup_request(hdr.opcode) {
        // A separate, bounded cleanup reserve remains usable when work slots are
        // full. If even it is exhausted, finish on this reader (at most 32 extra
        // requests); never enqueue unlimited cleanup futures. Do not introduce
        // cancellation here: RELEASE owns a removed handle across awaits and
        // must finish returning its inode references and remote file handle.
        metrics.request_cleanup_inline_total.fetch_add(1, Ordering::Relaxed);
        let _inflight_guard = inflight.enter_inline();
        let sender = FuseReplySender {
            dev_fd: Arc::clone(dev_fd),
            unique: hdr.unique,
            splice_write: caps.splice_write,
            splice_move: caps.splice_move,
            pipes: Arc::clone(pipes),
            metrics: Arc::clone(metrics),
        };
        rt.block_on(dispatch_async_request(
            hdr, copy_request_body(hdr.opcode, body), Arc::clone(caps),
            Arc::clone(handler), sender, Arc::clone(metrics),
        ));
    } else {
        metrics.request_admission_rejects_total.fetch_add(1, Ordering::Relaxed);
        metrics.record_op(hdr.opcode, 0, true);
        let _ = reply_err_fd(dev_fd.as_raw_fd(), hdr.unique, libc::ENOMEM);
    }
    None
}

/// Ensures that if an async FUSE request handler panics or is cancelled before
/// sending a reply, `-EIO` is ALWAYS sent back to `/dev/fuse` so the kernel
/// caller never hangs indefinitely.
struct PanicReplyGuard {
    sender: FuseReplySender,
    metrics: Arc<FuseV2Metrics>,
    opcode: u32,
    started: Instant,
    replied: bool,
}

impl PanicReplyGuard {
    fn new(
        sender: FuseReplySender,
        metrics: Arc<FuseV2Metrics>,
        opcode: u32,
        started: Instant,
    ) -> Self {
        Self {
            sender,
            metrics,
            opcode,
            started,
            replied: false,
        }
    }

    #[inline]
    fn mark_replied(&mut self) {
        self.replied = true;
    }
}

impl Drop for PanicReplyGuard {
    fn drop(&mut self) {
        if !self.replied {
            let _ = self.sender.reply_err(libc::EIO);
            self.metrics.record_op(
                self.opcode,
                self.started.elapsed().as_nanos() as u64,
                true,
            );
        }
    }
}

/// Clone a `/dev/fuse` fd via `FUSE_DEV_IOC_CLONE` for lock-free per-worker kernel queues.
pub fn clone_fuse_dev_fd(master_fd: RawFd) -> io::Result<OwnedFd> {
    let path = CString::new("/dev/fuse").expect("static cstr");
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid fd.
    let cloned = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut src: u32 = master_fd as u32;
    let rc = unsafe {
        libc::ioctl(
            cloned.as_raw_fd(),
            FUSE_DEV_IOC_CLONE,
            &mut src as *mut u32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cloned)
}

fn perform_fuse_init(
    master_fd: RawFd,
    init_cfg: &FuseInitConfig,
    max_inflight: usize,
    metrics: &FuseV2Metrics,
    force_exit: &AtomicBool,
) -> io::Result<(NegotiatedCaps, usize, usize)> {
    let init_buf_len = FUSE_MIN_READ_BUFFER.max(system_page_size().saturating_mul(2));
    let mut buf = vec![0u8; init_buf_len];
    let n = loop {
        if force_exit.load(Ordering::Acquire) {
            return Err(io::Error::from_raw_os_error(libc::EINTR));
        }
        let rc = unsafe {
            libc::read(
                master_fd,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if force_exit.load(Ordering::Acquire) {
                    return Err(err);
                }
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                continue;
            }
            return Err(err);
        }
        break rc as usize;
    };

    let (hdr, _) = read_struct::<FuseInHeader>(&buf[..n])
        .map_err(|e| io::Error::from_raw_os_error(e))?;
    let frame_len = hdr.len as usize;
    if frame_len < size_of::<FuseInHeader>() || frame_len > n {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let body = &buf[size_of::<FuseInHeader>()..frame_len];
    if hdr.opcode != FUSE_INIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected FUSE_INIT (26), got opcode {}", hdr.opcode),
        ));
    }

    let started = Instant::now();
    let init_in = FuseInitIn::parse(body).map_err(io::Error::from_raw_os_error)?;
    let (mut init_out, out_len, mut caps) = match negotiate_init(&init_in, init_cfg) {
        Ok(res) => res,
        Err(errno) => {
            let err_hdr = FuseOutHeader {
                len: size_of::<FuseOutHeader>() as u32,
                error: -errno,
                unique: hdr.unique,
            };
            let _ = write_all_dev(master_fd, struct_as_bytes(&err_hdr));
            return Err(io::Error::from_raw_os_error(errno));
        }
    };

    if session_frame_bytes(&caps) > MAX_INFLIGHT_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "FUSE frame exceeds session budget"));
    }
    let (limit, reserve) = session_limits(&mut caps, max_inflight);
    init_out.max_background = caps.max_background;
    init_out.congestion_threshold = caps.congestion_threshold;
    let out_bytes = &struct_as_bytes(&init_out)[..out_len];
    let reply_hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + out_len) as u32,
        error: 0,
        unique: hdr.unique,
    };
    let iovs = [
        libc::iovec {
            iov_base: (&reply_hdr as *const FuseOutHeader)
                .cast::<libc::c_void>()
                .cast_mut(),
            iov_len: size_of::<FuseOutHeader>(),
        },
        libc::iovec {
            iov_base: out_bytes.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: out_bytes.len(),
        },
    ];
    writev_dev(master_fd, &iovs)?;
    metrics.record_op(FUSE_INIT, started.elapsed().as_nanos() as u64, false);
    metrics.record_negotiated_caps(&caps, 1);
    Ok((caps, limit, reserve))
}

/// Zero-allocation stack panic guard for inline synchronous FUSE fast paths.
/// Replies `-EIO` if a `try_*_sync` implementation panics before replying so the
/// kernel caller never hangs indefinitely.
struct InlinePanicReplyGuard<'a> {
    dev_fd: RawFd,
    unique: u64,
    metrics: &'a FuseV2Metrics,
    opcode: u32,
    started: Instant,
    armed: bool,
}

impl<'a> InlinePanicReplyGuard<'a> {
    #[inline]
    fn new(
        dev_fd: RawFd,
        unique: u64,
        metrics: &'a FuseV2Metrics,
        opcode: u32,
        started: Instant,
    ) -> Self {
        Self {
            dev_fd,
            unique,
            metrics,
            opcode,
            started,
            armed: true,
        }
    }

    #[inline]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InlinePanicReplyGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = reply_err_fd(self.dev_fd, self.unique, libc::EIO);
            self.metrics.record_op(
                self.opcode,
                self.started.elapsed().as_nanos() as u64,
                true,
            );
        }
    }
}

/// Rollback action required if the kernel cancelled (`ENOENT`) an inline
/// `FUSE_LOOKUP`, `FUSE_OPEN`, `FUSE_OPENDIR`, or `FUSE_READDIRPLUS` reply before receiving it.
pub(crate) enum SyncRollback {
    Lookup { nodeid: u64 },
    Open { fh: u64, req_flags: u32 },
    Opendir { fh: u64, req_flags: u32 },
    ReaddirPlus { nodeids: Vec<u64> },
}

/// Outcome of attempting one of the 13 inline synchronous FUSE fast paths.
pub(crate) enum SyncInlineOutcome {
    /// Opcode has no inline sync hook or the handler returned `None` (cache miss);
    /// caller should fall through to async dispatch.
    Miss,
    /// Fully handled and serialized into `out_buf` as `[FuseOutHeader][body]`.
    /// `out_err` is `0` on success or negative `-errno` on error.
    Hit {
        out_err: i32,
        rollback: Option<SyncRollback>,
    },
}

#[inline]
fn encode_reply_err(out: &mut Vec<u8>, unique: u64, errno: i32) -> i32 {
    let neg = if errno > 0 { -errno } else { errno };
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: neg,
        unique,
    };
    out.clear();
    out.extend_from_slice(struct_as_bytes(&hdr));
    neg
}

#[inline]
fn encode_reply_empty(out: &mut Vec<u8>, unique: u64) {
    let hdr = FuseOutHeader {
        len: size_of::<FuseOutHeader>() as u32,
        error: 0,
        unique,
    };
    out.clear();
    out.extend_from_slice(struct_as_bytes(&hdr));
}

#[inline]
fn encode_reply_bytes(out: &mut Vec<u8>, unique: u64, body: &[u8]) {
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + body.len()) as u32,
        error: 0,
        unique,
    };
    out.clear();
    out.reserve(size_of::<FuseOutHeader>() + body.len());
    out.extend_from_slice(struct_as_bytes(&hdr));
    out.extend_from_slice(body);
}

#[inline]
fn encode_reply_struct<T: Copy>(out: &mut Vec<u8>, unique: u64, val: &T) {
    encode_reply_bytes(out, unique, struct_as_bytes(val));
}

#[inline]
fn encode_reply_struct_and_bytes<T: Copy>(
    out: &mut Vec<u8>,
    unique: u64,
    val: &T,
    extra: &[u8],
) {
    let val_bytes = struct_as_bytes(val);
    let hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + val_bytes.len() + extra.len()) as u32,
        error: 0,
        unique,
    };
    out.clear();
    out.reserve(size_of::<FuseOutHeader>() + val_bytes.len() + extra.len());
    out.extend_from_slice(struct_as_bytes(&hdr));
    out.extend_from_slice(val_bytes);
    out.extend_from_slice(extra);
}

/// Shared inline synchronous fast-path dispatcher for all 14 `try_*_sync` opcodes
/// (13 hot metadata/handle opcodes + zero-copy inline `FUSE_WRITE`).
///
/// Serializes the wire FUSE reply (`[FuseOutHeader][body]`) directly into the
/// caller's reusable `out_buf` (zero per-op allocation) so both:
/// - Linux 5.15+ `/dev/fuse` `DevFuseUring` (batched `IORING_OP_WRITE`) &
///   blocking fallback (`write_all_dev`), and
/// - Linux 6.14+ `FUSE_OVER_IO_URING` (`uring.rs`)
/// share one canonical parser and encoder with zero duplicated opcode logic.
///
/// Pass `split_payload = None` for `/dev/fuse` (where trailing names/payload follow
/// the input struct in `op_in`), or `split_payload = Some(payload)` for
/// `FUSE_OVER_IO_URING` (where `op_in` and `payload` live in separate ring segments).
pub(crate) fn try_encode_inline_sync<H: FuseHandler>(
    hdr: FuseInHeader,
    op_in: &[u8],
    split_payload: Option<&[u8]>,
    handler: &Arc<H>,
    out_buf: &mut Vec<u8>,
) -> SyncInlineOutcome {
    if !matches!(
        hdr.opcode,
        FUSE_GETATTR
            | FUSE_STATX
            | FUSE_LOOKUP
            | FUSE_OPEN
            | FUSE_WRITE
            | FUSE_FLUSH
            | FUSE_RELEASE
            | FUSE_GETXATTR
            | FUSE_LISTXATTR
            | FUSE_POLL
            | FUSE_ACCESS
            | FUSE_READLINK
            | FUSE_IOCTL
            | FUSE_SETATTR
            | FUSE_OPENDIR
            | FUSE_READDIR
            | FUSE_READDIRPLUS
            | FUSE_RELEASEDIR
    ) {
        return SyncInlineOutcome::Miss;
    }

    let ctx = RequestContext::from(hdr);

    match hdr.opcode {
        FUSE_GETATTR => {
            let res = match read_struct::<FuseGetattrIn>(op_in) {
                Ok((req, _)) => match handler.try_getattr_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    encode_reply_struct(out_buf, hdr.unique, &v);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_STATX => {
            let res = match read_struct::<FuseStatxIn>(op_in) {
                Ok((req, _)) => match handler.try_statx_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    encode_reply_struct(out_buf, hdr.unique, &v);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_LOOKUP => {
            let name_src = split_payload.unwrap_or(op_in);
            let res = match split_cstr(name_src) {
                Ok((name, _)) => match handler.try_lookup_sync(ctx, name) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(entry) => {
                    encode_reply_struct(out_buf, hdr.unique, &entry);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: Some(SyncRollback::Lookup {
                            nodeid: entry.nodeid,
                        }),
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_OPEN => {
            let (res, req_flags) = match read_struct::<FuseOpenIn>(op_in) {
                Ok((req, _)) => match handler.try_open_sync(ctx, req) {
                    Some(r) => (r, req.flags),
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(open_out) => {
                    encode_reply_struct(out_buf, hdr.unique, &open_out);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: Some(SyncRollback::Open {
                            fh: open_out.fh,
                            req_flags,
                        }),
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_FLUSH => {
            let res = match read_struct::<FuseFlushIn>(op_in) {
                Ok((req, _)) => match handler.try_flush_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => {
                    encode_reply_empty(out_buf, hdr.unique);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_RELEASE => {
            let res = match read_struct::<FuseReleaseIn>(op_in) {
                Ok((req, _)) => match handler.try_release_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => {
                    encode_reply_empty(out_buf, hdr.unique);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_GETXATTR => {
            let res = match read_struct::<FuseGetxattrIn>(op_in) {
                Ok((req, rest)) => {
                    let name_src = split_payload.unwrap_or(rest);
                    match split_cstr(name_src) {
                        Ok((name, _)) => match handler.try_getxattr_sync(ctx, name, req.size) {
                            Some(r) => r,
                            None => return SyncInlineOutcome::Miss,
                        },
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(XattrReply::Size(sz)) => {
                    let out = FuseGetxattrOut {
                        size: sz,
                        padding: 0,
                    };
                    encode_reply_struct(out_buf, hdr.unique, &out);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Ok(XattrReply::Data(data)) => {
                    encode_reply_bytes(out_buf, hdr.unique, &data);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_LISTXATTR => {
            let res = match read_struct::<FuseGetxattrIn>(op_in) {
                Ok((req, _)) => match handler.try_listxattr_sync(ctx, req.size) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(XattrReply::Size(sz)) => {
                    let out = FuseGetxattrOut {
                        size: sz,
                        padding: 0,
                    };
                    encode_reply_struct(out_buf, hdr.unique, &out);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Ok(XattrReply::Data(data)) => {
                    encode_reply_bytes(out_buf, hdr.unique, &data);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_POLL => SyncInlineOutcome::Hit {
            out_err: encode_reply_err(out_buf, hdr.unique, libc::ENOSYS),
            rollback: None,
        },
        FUSE_ACCESS => {
            let res = match read_struct::<FuseAccessIn>(op_in) {
                Ok((req, _)) => match handler.try_access_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => {
                    encode_reply_empty(out_buf, hdr.unique);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_READLINK => {
            let res = match handler.try_readlink_sync(ctx) {
                Some(r) => r,
                None => return SyncInlineOutcome::Miss,
            };
            match res {
                Ok(v) => {
                    encode_reply_bytes(out_buf, hdr.unique, &v);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_IOCTL => {
            let res = match read_struct::<FuseIoctlIn>(op_in) {
                Ok((req, rest)) => {
                    let in_src = split_payload.unwrap_or(rest);
                    let ilen = req.in_size as usize;
                    if ilen > in_src.len() {
                        Err(libc::EINVAL)
                    } else {
                        match handler.try_ioctl_sync(ctx, req) {
                            Some(r) => r,
                            None => return SyncInlineOutcome::Miss,
                        }
                    }
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(rep) => {
                    let out = FuseIoctlOut {
                        result: rep.result,
                        flags: 0,
                        in_iovs: 0,
                        out_iovs: 0,
                    };
                    if rep.data.is_empty() {
                        encode_reply_struct(out_buf, hdr.unique, &out);
                    } else {
                        encode_reply_struct_and_bytes(out_buf, hdr.unique, &out, &rep.data);
                    }
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_SETATTR => {
            let res = match read_struct::<FuseSetattrIn>(op_in) {
                Ok((req, _)) => match handler.try_setattr_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    encode_reply_struct(out_buf, hdr.unique, &v);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_OPENDIR => {
            let (res, req_flags) = match read_struct::<FuseOpenIn>(op_in) {
                Ok((req, _)) => match handler.try_opendir_sync(ctx, req) {
                    Some(r) => (r, req.flags),
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(open_out) => {
                    encode_reply_struct(out_buf, hdr.unique, &open_out);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: Some(SyncRollback::Opendir {
                            fh: open_out.fh,
                            req_flags,
                        }),
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_READDIR => {
            let res = match read_struct::<FuseReadIn>(op_in) {
                Ok((req, _)) => match handler.try_readdir_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    encode_reply_bytes(out_buf, hdr.unique, &v);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_READDIRPLUS => {
            let res = match read_struct::<FuseReadIn>(op_in) {
                Ok((req, _)) => match handler.try_readdirplus_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let nodeids = extract_readdirplus_nodeids(&v);
                    encode_reply_bytes(out_buf, hdr.unique, &v);
                    let rollback = if nodeids.is_empty() {
                        None
                    } else {
                        Some(SyncRollback::ReaddirPlus { nodeids })
                    };
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_RELEASEDIR => {
            let res = match read_struct::<FuseReleaseIn>(op_in) {
                Ok((req, _)) => match handler.try_releasedir_sync(ctx, req) {
                    Some(r) => r,
                    None => return SyncInlineOutcome::Miss,
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => {
                    encode_reply_empty(out_buf, hdr.unique);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        FUSE_WRITE => {
            let res = match read_struct::<FuseWriteIn>(op_in) {
                Ok((req, rest)) => {
                    let data_src = split_payload.unwrap_or(rest);
                    let dlen = req.size as usize;
                    if dlen > data_src.len() {
                        Err(libc::EINVAL)
                    } else {
                        match handler.try_write_sync(ctx, req, &data_src[..dlen]) {
                            Some(r) => r,
                            None => return SyncInlineOutcome::Miss,
                        }
                    }
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(written) => {
                    let out = FuseWriteOut {
                        size: written,
                        padding: 0,
                    };
                    encode_reply_struct(out_buf, hdr.unique, &out);
                    SyncInlineOutcome::Hit {
                        out_err: 0,
                        rollback: None,
                    }
                }
                Err(errno) => SyncInlineOutcome::Hit {
                    out_err: encode_reply_err(out_buf, hdr.unique, errno),
                    rollback: None,
                },
            }
        }
        _ => SyncInlineOutcome::Miss,
    }
}

fn execute_sync_rollback<H: FuseHandler + 'static>(
    rb: SyncRollback,
    ctx: RequestContext,
    handler: &Arc<H>,
    rt: &tokio::runtime::Handle,
    inflight: &Arc<InflightTracker>,
) {
    match rb {
        SyncRollback::Lookup { nodeid } => {
            if nodeid != 0 {
                handler.forget(nodeid, 1);
            }
        }
        SyncRollback::Open { fh, req_flags } => {
            let rel_req = FuseReleaseIn {
                fh,
                flags: req_flags,
                release_flags: 0,
                lock_owner: 0,
            };
            if handler.try_release_sync(ctx, rel_req).is_none() {
                let h = Arc::clone(handler);
                if let Some(inflight_guard) = inflight.try_cleanup() {
                    rt.spawn(async move {
                        let _inflight_guard = inflight_guard;
                        let _ = h.release(ctx, rel_req).await;
                    });
                } else {
                    let _inflight_guard = inflight.enter_inline();
                    let _ = rt.block_on(h.release(ctx, rel_req));
                }
            }
        }
        SyncRollback::Opendir { fh, req_flags } => {
            let rel_req = FuseReleaseIn {
                fh,
                flags: req_flags,
                release_flags: 0,
                lock_owner: 0,
            };
            if handler.try_releasedir_sync(ctx, rel_req).is_none() {
                let h = Arc::clone(handler);
                if let Some(inflight_guard) = inflight.try_cleanup() {
                    rt.spawn(async move {
                        let _inflight_guard = inflight_guard;
                        let _ = h.releasedir(ctx, rel_req).await;
                    });
                } else {
                    let _inflight_guard = inflight.enter_inline();
                    let _ = rt.block_on(h.releasedir(ctx, rel_req));
                }
            }
        }
        SyncRollback::ReaddirPlus { nodeids } => {
            for nodeid in nodeids {
                if nodeid != 0 {
                    handler.forget(nodeid, 1);
                }
            }
        }
    }
}

/// Attempt to serve one of the 13 lock-free / cached inline synchronous opcodes
/// directly on a blocking `/dev/fuse` worker thread without allocating `Bytes` or
/// spawning a Tokio task. None falls through to async dispatch. Some(true)
/// means a successful reply was delivered, excluding cancelled requests.
#[allow(clippy::too_many_arguments)]
fn try_dispatch_inline<H: FuseHandler + 'static>(
    dev_fd: RawFd,
    hdr: FuseInHeader,
    body: &[u8],
    reply_buf: &mut Vec<u8>,
    handler: &Arc<H>,
    metrics: &FuseV2Metrics,
    rt: &tokio::runtime::Handle,
    inflight: &Arc<InflightTracker>,
) -> Option<bool> {
    let started = Instant::now();
    let mut panic_guard =
        InlinePanicReplyGuard::new(dev_fd, hdr.unique, metrics, hdr.opcode, started);

    let (out_err, rollback) = match try_encode_inline_sync(hdr, body, None, handler, reply_buf) {
        SyncInlineOutcome::Miss => {
            panic_guard.disarm();
            return None;
        }
        SyncInlineOutcome::Hit { out_err, rollback } => (out_err, rollback),
    };

    let delivered = write_all_dev_checked(dev_fd, reply_buf);
    panic_guard.disarm();
    if let (Ok(false), Some(rb)) = (&delivered, rollback) {
        execute_sync_rollback(rb, RequestContext::from(hdr), handler, rt, inflight);
    }

    metrics.record_op(hdr.opcode, started.elapsed().as_nanos() as u64, out_err != 0);
    Some(out_err == 0 && matches!(delivered, Ok(true)))
}

// ---------------------------------------------------------------------------
// Per-Worker Standard 64-byte SQE / 16-byte CQE `io_uring` `/dev/fuse` Engine
// (Linux 5.15+: zero `poll()`, `EPOLLEXCLUSIVE`, 1-syscall Reply+Poll+Read)
// ---------------------------------------------------------------------------

const DEV_FUSE_URING_ENTRIES: u32 = 32;
const DEV_FIXED_FD_FUSE: i32 = 0;
const DEV_FIXED_FD_WAKE: i32 = 1;
const DEV_FUSE_REPLY_SLOTS: usize = 8;

const TAG_POLL: u64 = 1;
const TAG_READ: u64 = 2;
const TAG_WAKE: u64 = 3;
const TAG_REPLY_BASE: u64 = 0x100;
const TAG_CANCEL: u64 = 0x200;
const IORING_OP_ASYNC_CANCEL: u8 = 14;
const WORKER_RETIRE_TIMEOUT: Duration = Duration::from_secs(2);

// Each one-shot original has exactly one terminal CQE. Cancellation CQEs
// deliberately have no ownership bit. No SQE on this ring suppresses CQEs.
const WORKER_TAGS: [u64; 3 + DEV_FUSE_REPLY_SLOTS] = [
    TAG_POLL, TAG_READ, TAG_WAKE, TAG_REPLY_BASE, TAG_REPLY_BASE + 1,
    TAG_REPLY_BASE + 2, TAG_REPLY_BASE + 3, TAG_REPLY_BASE + 4,
    TAG_REPLY_BASE + 5, TAG_REPLY_BASE + 6, TAG_REPLY_BASE + 7,
];
const WAIT_MASK: u16 = 1 | (1 << 2);
const BORROW_MASK: u16 = ((1 << WORKER_TAGS.len()) - 1) & !WAIT_MASK;

#[inline]
fn worker_op_bit(tag: u64) -> u16 {
    match tag {
        TAG_POLL => 1,
        TAG_READ => 1 << 1,
        TAG_WAKE => 1 << 2,
        _ => reply_slot_from_tag(tag).map_or(0, |slot| 1 << (3 + slot)),
    }
}

#[inline]
fn reply_slot_from_tag(tag: u64) -> Option<usize> {
    let offset = tag.checked_sub(TAG_REPLY_BASE)?;
    if (offset as usize) < DEV_FUSE_REPLY_SLOTS {
        Some(offset as usize)
    } else {
        None
    }
}

#[inline]
fn pick_free_reply_slot(in_flight_mask: u8, cursor: &mut usize) -> Option<usize> {
    for step in 0..DEV_FUSE_REPLY_SLOTS {
        let idx = (*cursor + step) % DEV_FUSE_REPLY_SLOTS;
        if (in_flight_mask & (1u8 << idx)) == 0 {
            *cursor = (idx + 1) % DEV_FUSE_REPLY_SLOTS;
            return Some(idx);
        }
    }
    None
}

/// Standard 64-byte `struct io_uring_sqe` (`<linux/io_uring.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IoUringSqe64 {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub addr3: u64,
    pub pad2: u64,
}

/// Standard 16-byte `struct io_uring_cqe` (`<linux/io_uring.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct IoUringCqe16 {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

fn set_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn clear_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Enable `O_NONBLOCK` on `dev_fd` **before** calling [`DevFuseUring::new`] so Linux 6.x
/// `IORING_REGISTER_FILES` snapshots `O_NONBLOCK` into `FFS_NOWAIT` (preventing 100%
/// `io-wq` worker offload on every `IORING_OP_READ` / `IORING_OP_WRITE`). Restores
/// blocking mode on failure so the worker can safely fall back to `worker_read_loop`.
fn try_init_dev_fuse_uring(dev_fd: RawFd, wake_fd: RawFd) -> Result<DevFuseUring, i32> {
    if let Err(e) = set_fd_nonblocking(dev_fd) {
        return Err(e.raw_os_error().unwrap_or(libc::EIO));
    }
    match DevFuseUring::new(dev_fd, wake_fd) {
        Ok(ring) => Ok(ring),
        Err(errno) => {
            let _ = clear_fd_nonblocking(dev_fd);
            Err(errno)
        }
    }
}

/// Per-worker standard `io_uring` ring for Linux 5.15+ `/dev/fuse` transport:
/// - `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_DEFER_TASKRUN`
///   (with graceful `EINVAL` fallback to `SINGLE_ISSUER` / `0`),
/// - Fixed files `[0 = dev_fd, 1 = wake_efd]` (`dev_fd` MUST already have `O_NONBLOCK` set
///   before calling [`DevFuseUring::new`] so `IORING_REGISTER_FILES` sets `FFS_NOWAIT`),
/// - `IORING_OP_POLL_ADD(EPOLLIN | EPOLLEXCLUSIVE)` linked to `IORING_OP_READ` on
///   `O_NONBLOCK` `dev_fd` -> exact 1/N single-worker wakeups with zero `io-wq` offload,
/// - Batched `IORING_OP_WRITE(reply, slot)` + `POLL_ADD` + `READ` in ONE `io_uring_enter`
///   syscall with explicit per-slot `TAG_REPLY` CQE completion tracking (no `CQE_SKIP_SUCCESS`
///   buffer-reuse race).
pub(crate) struct DevFuseUring {
    ring_fd: OwnedFd,
    sq_ptr: *mut u8,
    sq_mmap_len: usize,
    cq_ptr: *mut u8,
    cq_mmap_len: usize,
    single_mmap: bool,
    sqes_ptr: *mut IoUringSqe64,
    sqes_mmap_len: usize,
    params: IoUringParams,
    sq_mask: u32,
    cq_mask: u32,
    poll_flags: u8,
    outstanding: u16,
    max_reply_bytes: usize,
    peak_outstanding: u32,
    #[cfg_attr(not(test), allow(dead_code))]
    setup_flags: u32,
    #[cfg(test)]
    dev_fd_was_nonblocking_at_register: bool,
}

impl DevFuseUring {
    pub(crate) fn new(dev_fd: RawFd, wake_efd: RawFd) -> Result<Self, i32> {
        if dev_fd < 0 || wake_efd < 0 {
            return Err(libc::EBADF);
        }
        let candidates = [
            IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_DEFER_TASKRUN,
            IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN,
            IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN,
            IORING_SETUP_SINGLE_ISSUER,
            0,
        ];
        let mut params = IoUringParams::default();
        let mut fd = -1i32;
        let mut last_errno = libc::ENOSYS;
        let mut chosen_flags = 0u32;
        for &flags in &candidates {
            params = IoUringParams {
                flags,
                ..Default::default()
            };
            fd = unsafe { sys_io_uring_setup(DEV_FUSE_URING_ENTRIES, &mut params) };
            if fd >= 0 {
                chosen_flags = flags;
                break;
            }
            last_errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS);
            if last_errno != libc::EINVAL {
                return Err(last_errno);
            }
        }
        if fd < 0 {
            return Err(last_errno);
        }
        // SAFETY: `sys_io_uring_setup` returned a valid ring fd.
        let ring_fd = unsafe { OwnedFd::from_raw_fd(fd) };

        // Both linked operations produce terminal completions on every supported kernel.
        let poll_flags = dev_fuse_poll_flags(params.features)?;

        let sq_ring_sz =
            params.sq_off.array as usize + (params.sq_entries as usize) * size_of::<u32>();
        let cq_ring_sz = params.cq_off.cqes as usize
            + (params.cq_entries as usize) * size_of::<IoUringCqe16>();
        let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
        let sq_mmap_len = if single_mmap {
            sq_ring_sz.max(cq_ring_sz)
        } else {
            sq_ring_sz
        };

        let sq_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                sq_mmap_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd.as_raw_fd(),
                IORING_OFF_SQ_RING,
            )
        };
        if sq_ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM));
        }

        let (cq_ptr, cq_mmap_len) = if single_mmap {
            (sq_ptr, sq_mmap_len)
        } else {
            let p = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    cq_ring_sz,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_POPULATE,
                    ring_fd.as_raw_fd(),
                    IORING_OFF_CQ_RING,
                )
            };
            if p == libc::MAP_FAILED {
                unsafe {
                    libc::munmap(sq_ptr, sq_mmap_len);
                }
                return Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOMEM));
            }
            (p, cq_ring_sz)
        };

        let sqes_mmap_len = (params.sq_entries as usize) * size_of::<IoUringSqe64>();
        let sqes_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                sqes_mmap_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                ring_fd.as_raw_fd(),
                IORING_OFF_SQES,
            )
        };
        if sqes_ptr == libc::MAP_FAILED {
            if !single_mmap {
                unsafe {
                    libc::munmap(cq_ptr, cq_mmap_len);
                }
            }
            unsafe {
                libc::munmap(sq_ptr, sq_mmap_len);
            }
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM));
        }

        let sq_mask =
            unsafe { *(sq_ptr.cast::<u8>().add(params.sq_off.ring_mask as usize) as *const u32) };
        let cq_mask =
            unsafe { *(cq_ptr.cast::<u8>().add(params.cq_off.ring_mask as usize) as *const u32) };

        #[cfg(test)]
        let dev_fd_was_nonblocking_at_register =
            (unsafe { libc::fcntl(dev_fd, libc::F_GETFL) } & libc::O_NONBLOCK) != 0;

        let ring = Self {
            ring_fd,
            sq_ptr: sq_ptr.cast::<u8>(),
            sq_mmap_len,
            cq_ptr: cq_ptr.cast::<u8>(),
            cq_mmap_len,
            single_mmap,
            sqes_ptr: sqes_ptr.cast::<IoUringSqe64>(),
            sqes_mmap_len,
            params,
            sq_mask,
            cq_mask,
            poll_flags,
            outstanding: 0,
            max_reply_bytes: 4096,
            peak_outstanding: 0,
            setup_flags: chosen_flags,
            #[cfg(test)]
            dev_fd_was_nonblocking_at_register,
        };

        let fds = [dev_fd, wake_efd];
        let rc = unsafe {
            sys_io_uring_register(
                ring.ring_fd.as_raw_fd(),
                IORING_REGISTER_FILES,
                fds.as_ptr().cast::<libc::c_void>(),
                fds.len() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL));
        }

        Ok(ring)
    }

    /// Exact number of unsubmitted SQEs currently queued in the SQ ring
    /// (`sq_tail.wrapping_sub(sq_head)`), immune to drift across `-EINTR` / `-EAGAIN`.
    #[inline]
    pub(crate) fn sq_pending(&self) -> u32 {
        let tail_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.tail as usize) as *const AtomicU32 };
        let head_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.head as usize) as *const AtomicU32 };
        let tail = unsafe { (*tail_ptr).load(Ordering::Relaxed) };
        let head = unsafe { (*head_ptr).load(Ordering::Acquire) };
        tail.wrapping_sub(head)
    }

    #[inline]
    fn sq_free(&self) -> u32 {
        self.params.sq_entries.saturating_sub(self.sq_pending())
    }

    fn ensure_sq_space(&mut self, needed: u32, pending_submit: &mut u32) -> Result<(), i32> {
        *pending_submit = self.sq_pending();
        if self.sq_free() >= needed {
            return Ok(());
        }
        if *pending_submit > 0 {
            loop {
                match self.submit_and_wait(*pending_submit, 0) {
                    Ok(_) => {
                        *pending_submit = self.sq_pending();
                        break;
                    }
                    Err(libc::EINTR) => {
                        *pending_submit = self.sq_pending();
                        if *pending_submit == 0 || self.sq_free() >= needed {
                            break;
                        }
                        continue;
                    }
                    Err(e) => {
                        *pending_submit = self.sq_pending();
                        return Err(e);
                    }
                }
            }
        }
        if self.sq_free() < needed {
            return Err(libc::EBUSY);
        }
        Ok(())
    }

    fn push_sqe(&mut self, sqe: IoUringSqe64) -> Result<(), i32> {
        let tail_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.tail as usize) as *const AtomicU32 };
        let head_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.head as usize) as *const AtomicU32 };
        let tail = unsafe { (*tail_ptr).load(Ordering::Relaxed) };
        let head = unsafe { (*head_ptr).load(Ordering::Acquire) };
        if tail.wrapping_sub(head) >= self.params.sq_entries {
            return Err(libc::EBUSY);
        }
        let bit = worker_op_bit(sqe.user_data);
        if self.outstanding & bit != 0 {
            return Err(libc::EBUSY);
        }
        let idx = (tail & self.sq_mask) as usize;
        unsafe {
            ptr::write(self.sqes_ptr.add(idx), sqe);
            let array_ptr = self.sq_ptr.add(self.params.sq_off.array as usize) as *mut u32;
            ptr::write(array_ptr.add(idx), idx as u32);
            // Record ownership before publishing this SQE, including SQEs
            // queued but not yet consumed by a partially successful enter.
            self.outstanding |= bit;
            self.peak_outstanding = self.peak_outstanding.max(self.outstanding.count_ones());
            (*tail_ptr).store(tail.wrapping_add(1), Ordering::Release);
        }
        Ok(())
    }

    /// Arm a non-exclusive `IORING_OP_POLL_ADD(EPOLLIN)` on fixed fd 1 (`wake_efd`)
    /// so writing `1u64` once to the shared `wake_efd` wakes ALL workers instantaneously
    /// without consuming the counter or returning `-EAGAIN` on `EFD_NONBLOCK`.
    pub(crate) fn push_wake_poll(&mut self, pending_submit: &mut u32) -> Result<(), i32> {
        self.ensure_sq_space(1, pending_submit)?;
        let sqe = IoUringSqe64 {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: DEV_FIXED_FD_WAKE,
            op_flags: encode_poll32_events(EPOLLIN_MASK),
            user_data: TAG_WAKE,
            ..Default::default()
        };
        self.push_sqe(sqe)?;
        *pending_submit += 1;
        Ok(())
    }

    /// Arm the 2-SQE linked pair:
    /// 1. A linked exclusive poll, always with its own terminal CQE.
    /// 2. `READ(fixed_fd=0, buf_ptr, buf_len, FIXED_FILE)`
    ///
    /// Guarantees atomic SQ headroom so `POLL_ADD` is never submitted without its linked `READ`.
    /// # Safety
    /// The writable allocation must stay valid and exclusive through TAG_READ
    /// or retirement of this ring, including unwinding.
    unsafe fn push_dev_poll_and_read(
        &mut self,
        buf_ptr: *mut u8,
        buf_len: usize,
        pending_submit: &mut u32,
    ) -> Result<(), i32> {
        if buf_len > u32::MAX as usize {
            return Err(libc::EINVAL);
        }
        self.ensure_sq_space(2, pending_submit)?;
        let poll_sqe = IoUringSqe64 {
            opcode: IORING_OP_POLL_ADD,
            flags: self.poll_flags,
            fd: DEV_FIXED_FD_FUSE,
            op_flags: encode_poll32_events(EPOLLIN_MASK | EPOLLEXCLUSIVE_MASK),
            user_data: TAG_POLL,
            ..Default::default()
        };
        let read_sqe = IoUringSqe64 {
            opcode: IORING_OP_READ,
            flags: IOSQE_FIXED_FILE,
            fd: DEV_FIXED_FD_FUSE,
            off: 0,
            addr: buf_ptr as u64,
            len: buf_len as u32,
            user_data: TAG_READ,
            ..Default::default()
        };
        self.push_sqe(poll_sqe)?;
        self.push_sqe(read_sqe)?;
        *pending_submit += 2;
        Ok(())
    }

    /// Queue a non-linked `IORING_OP_WRITE(fixed_fd=0, data, FIXED_FILE)` tagged with
    /// `TAG_REPLY_BASE + slot` (NO `IOSQE_CQE_SKIP_SUCCESS`) so it batches with the next
    /// `POLL_ADD + READ` into ONE single `io_uring_enter` syscall while guaranteeing the
    /// caller observes explicit CQE completion before ever reusing `reply_bufs[slot]`.
    /// # Safety
    /// Keep the allocation alive and immutable until its slot completes or
    /// this ring retires, including unwinding.
    unsafe fn push_dev_write_slot(
        &mut self,
        slot: usize,
        data: &[u8],
        pending_submit: &mut u32,
    ) -> Result<(), i32> {
        if slot >= DEV_FUSE_REPLY_SLOTS || data.len() > self.max_reply_bytes || data.len() > u32::MAX as usize {
            return Err(libc::EINVAL);
        }
        self.ensure_sq_space(1, pending_submit)?;
        let write_sqe = IoUringSqe64 {
            opcode: IORING_OP_WRITE,
            flags: IOSQE_FIXED_FILE,
            fd: DEV_FIXED_FD_FUSE,
            off: 0,
            addr: data.as_ptr() as u64,
            len: data.len() as u32,
            user_data: TAG_REPLY_BASE + slot as u64,
            ..Default::default()
        };
        self.push_sqe(write_sqe)?;
        *pending_submit += 1;
        Ok(())
    }

    pub(crate) fn submit_and_wait(&self, to_submit: u32, min_complete: u32) -> Result<u32, i32> {
        let flags = if min_complete > 0 {
            IORING_ENTER_GETEVENTS
        } else {
            0
        };
        let rc = unsafe {
            sys_io_uring_enter(self.ring_fd.as_raw_fd(), to_submit, min_complete, flags)
        };
        if rc < 0 {
            Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO))
        } else {
            Ok(rc as u32)
        }
    }

    pub(crate) fn pop_cqe(&mut self) -> Option<IoUringCqe16> {
        let head_ptr =
            unsafe { self.cq_ptr.add(self.params.cq_off.head as usize) as *const AtomicU32 };
        let tail_ptr =
            unsafe { self.cq_ptr.add(self.params.cq_off.tail as usize) as *const AtomicU32 };
        let head = unsafe { (*head_ptr).load(Ordering::Relaxed) };
        let tail = unsafe { (*tail_ptr).load(Ordering::Acquire) };
        if head == tail {
            return None;
        }
        let idx = (head & self.cq_mask) as usize;
        let cqes_base =
            unsafe { self.cq_ptr.add(self.params.cq_off.cqes as usize) as *const IoUringCqe16 };
        let cqe = unsafe { ptr::read(cqes_base.add(idx)) };
        unsafe {
            (*head_ptr).store(head.wrapping_add(1), Ordering::Release);
        }
        self.outstanding &= !worker_op_bit(cqe.user_data);
        Some(cqe)
    }

    /// Called on the original issuing thread, also during Rust unwind. A
    /// cancel result (including ENOENT or EALREADY) never releases a borrow:
    /// only consuming the corresponding READ/WRITE CQE releases its slot.
    fn retire(&mut self) -> Result<(), i32> {
        let start = Instant::now();
        let mut cancels = 0u16;
        let mut last_error = libc::ETIMEDOUT;
        while self.outstanding != 0 {
            while self.pop_cqe().is_some() {}
            if self.outstanding == 0 {
                break;
            }
            let elapsed = start.elapsed();
            if elapsed >= WORKER_RETIRE_TIMEOUT {
                return Err(last_error);
            }
            for tag in WORKER_TAGS {
                let bit = worker_op_bit(tag);
                // Let ordinary replies finish before attempting cancellation.
                if self.outstanding & !cancels & bit == 0
                    || (tag >= TAG_REPLY_BASE && elapsed < Duration::from_millis(20))
                {
                    continue;
                }
                match self.push_sqe(IoUringSqe64 {
                    opcode: IORING_OP_ASYNC_CANCEL,
                    fd: -1,
                    addr: tag,
                    user_data: TAG_CANCEL,
                    ..Default::default()
                }) {
                    Ok(()) => cancels |= bit,
                    Err(libc::EBUSY) => break,
                    Err(e) => {
                        last_error = e;
                        break;
                    }
                }
            }
            // GETEVENTS drives DEFER_TASKRUN on its owner. min_complete=0
            // ensures a quiet device cannot turn this poll into an infinite wait.
            let rc = unsafe {
                sys_io_uring_enter(
                    self.ring_fd.as_raw_fd(), self.sq_pending(), 0, IORING_ENTER_GETEVENTS,
                )
            };
            if rc < 0 {
                let code = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                if !matches!(code, libc::EINTR | libc::EAGAIN | libc::EBUSY) {
                    last_error = code;
                }
            }
            if self.outstanding != 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        Ok(())
    }
}

impl DevFuseUring {
    fn retire_before_release(&mut self) {
        if self.retire().is_ok() || self.outstanding & BORROW_MASK == 0 {
            return;
        }
        // This transport is only selected by the dedicated mount daemon.
        // Bypassing Rust destructors prevents recycling borrowed storage
        // when the kernel has not confirmed retirement. _exit emits no core.
        // Re-open stderr nonblocking: a full logging pipe cannot hold shutdown.
        const MESSAGE: &[u8] = b"dtfs: unconfirmed io_uring buffer retirement; mount daemon exits 74\n";
        unsafe {
            let fd = libc::open(
                c"/proc/self/fd/2".as_ptr(),
                libc::O_WRONLY | libc::O_APPEND | libc::O_NONBLOCK | libc::O_CLOEXEC,
            );
            if fd >= 0 {
                libc::write(fd, MESSAGE.as_ptr().cast(), MESSAGE.len());
            }
            libc::_exit(74);
        }
    }
}

impl Drop for DevFuseUring {
    fn drop(&mut self) {
        self.retire_before_release();
        unsafe {
            libc::munmap(self.sqes_ptr.cast::<libc::c_void>(), self.sqes_mmap_len);
            if !self.single_mmap {
                libc::munmap(self.cq_ptr.cast::<libc::c_void>(), self.cq_mmap_len);
            }
            libc::munmap(self.sq_ptr.cast::<libc::c_void>(), self.sq_mmap_len);
        }
    }
}

/// Per-worker batched `io_uring` `/dev/fuse` event loop (Linux 5.15+):
/// - Zero `poll(2)` syscalls,
/// - Exact 1/N single-worker wakeups via `IORING_OP_POLL_ADD(EPOLLIN | EPOLLEXCLUSIVE)`,
/// - Zero `io-wq` thread offload (`O_NONBLOCK` `dev_fd` + `DEFER_TASKRUN`),
/// - 1-syscall `Reply WRITE + POLL_ADD + READ` batching for hot inline sync opcodes,
/// - Instant busy-unmount wakeup via shared `wake_efd`,
/// - Zero-copy `PooledFrame` + Tokio async dispatch for cache misses & large I/O.
#[allow(clippy::too_many_arguments)]
fn worker_uring_dev_fuse_loop<H: FuseHandler + 'static>(
    ring: DevFuseUring,
    dev_fd: Arc<OwnedFd>,
    _wake_efd: Arc<OwnedFd>,
    buf_size: usize,
    caps: Arc<NegotiatedCaps>,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    pipes: Arc<SplicePipePool>,
    rt: tokio::runtime::Handle,
    destroyed: Arc<AtomicBool>,
    inflight: Arc<InflightTracker>,
    force_exit: Arc<AtomicBool>,
    buf_pool: Arc<BufPool>,
) {
    let raw_dev_fd = dev_fd.as_raw_fd();
    // Declare buffers BEFORE rebinding `ring` so Rust's reverse drop order ALWAYS
    // retires kernel buffer references before freeing `raw_buf`
    // or `reply_bufs` — even on panic unwind!
    let mut raw_buf = buf_pool.acquire_capacity(buf_size);
    let mut reply_bufs: [Vec<u8>; DEV_FUSE_REPLY_SLOTS] =
        std::array::from_fn(|_| Vec::with_capacity(4096));
    let mut fallback_reply_buf = Vec::with_capacity(4096);
    let mut reply_in_flight_mask: u8 = 0;
    let mut reply_cursor: usize = 0;
    // Unwind drops this binding before the allocations declared above.
    let mut ring = ring;
    ring.max_reply_bytes = buf_size;

    let mut pending_submit: u32 = 0;
    let mut read_armed = false;
    let mut wake_armed = false;
    let mut dev_dead = false;
    let mut exit_loop = false;

    while !exit_loop {
        if force_exit.load(Ordering::Acquire) {
            break;
        }
        if !wake_armed {
            if ring.push_wake_poll(&mut pending_submit).is_err() {
                dev_dead = true;
                break;
            }
            wake_armed = true;
        }
        if !read_armed && ring.outstanding & worker_op_bit(TAG_POLL) == 0 {
            raw_buf.clear();
            if raw_buf.capacity() < buf_size {
                raw_buf.reserve(buf_size);
            }
            if unsafe { ring.push_dev_poll_and_read(raw_buf.as_mut_ptr(), buf_size, &mut pending_submit) }
                .is_err()
            {
                dev_dead = true;
                break;
            }
            read_armed = true;
        }

        // Wait for all currently in-flight `TAG_REPLY` writes plus at least 1 read/wake CQE
        // so the common batched `WRITE + POLL_ADD + READ` completes in ONE `io_uring_enter`!
        // On `force_exit`, wait for at most 1 CQE so teardown exits immediately.
        // P1-03: Recompute `pending_submit` directly from `sq_tail.wrapping_sub(sq_head)` and
        // fall through to drain any already-ready CQEs after `-EINTR` / `-EAGAIN`.
        pending_submit = ring.sq_pending();
        let min_complete = if force_exit.load(Ordering::Acquire) {
            1
        } else {
            (reply_in_flight_mask.count_ones() + 1).min(DEV_FUSE_URING_ENTRIES)
        };
        match ring.submit_and_wait(pending_submit, min_complete) {
            Ok(_) | Err(libc::EINTR) | Err(libc::EAGAIN) => {
                pending_submit = ring.sq_pending();
            }
            Err(_) => {
                dev_dead = true;
                break;
            }
        }

        while let Some(cqe) = ring.pop_cqe() {
            match cqe.user_data {
                TAG_WAKE => {
                    wake_armed = false;
                    if force_exit.load(Ordering::Acquire) {
                        exit_loop = true;
                        break;
                    }
                    if cqe.res < 0 && -cqe.res == libc::EBADF {
                        dev_dead = true;
                        exit_loop = true;
                        break;
                    }
                }
                tag if reply_slot_from_tag(tag).is_some() => {
                    let slot = reply_slot_from_tag(tag).unwrap();
                    reply_in_flight_mask &= !(1u8 << slot);
                    // `-ENOENT` simply means the kernel already interrupted the request.
                    if cqe.res < 0 {
                        let errno = -cqe.res;
                        if errno == libc::ENODEV
                            || errno == libc::ECONNABORTED
                            || errno == libc::EBADF
                        {
                            dev_dead = true;
                            exit_loop = true;
                            break;
                        }
                    }
                }
                TAG_POLL => {
                    // A successful poll reports readiness only. The
                    // linked TAG_READ still owns the buffer until it completes.
                    if cqe.res < 0 {
                        let errno = -cqe.res;
                        if errno == libc::ENODEV
                            || errno == libc::ECONNABORTED
                            || errno == libc::EBADF
                        {
                            dev_dead = true;
                            exit_loop = true;
                            break;
                        }
                    }
                }
                TAG_READ => {
                    read_armed = false;
                    if cqe.res <= 0 {
                        if cqe.res == 0 {
                            dev_dead = true;
                            exit_loop = true;
                            break;
                        }
                        let errno = -cqe.res;
                        if errno == libc::EINTR || errno == libc::ECANCELED {
                            if force_exit.load(Ordering::Acquire) {
                                exit_loop = true;
                                break;
                            }
                            continue;
                        }
                        if errno == libc::EAGAIN
                            || errno == libc::EWOULDBLOCK
                            || errno == libc::ENOENT
                        {
                            continue;
                        }
                        // ENODEV / ECONNABORTED / EBADF -> clean unmount or abort.
                        dev_dead = true;
                        exit_loop = true;
                        break;
                    }

                    let n = (cqe.res as usize).min(buf_size);
                    // SAFETY: kernel `IORING_OP_READ` wrote `n <= buf_size <= raw_buf.capacity()`
                    // initialized bytes starting at `raw_buf.as_mut_ptr()`.
                    unsafe {
                        raw_buf.set_len(n);
                    }
                    if n < size_of::<FuseInHeader>() {
                        continue;
                    }
                    let Ok((hdr, _)) = read_struct::<FuseInHeader>(&raw_buf[..n]) else {
                        continue;
                    };

                    let is_noreply_op = matches!(
                        hdr.opcode,
                        FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT
                    );

                    // Validate frame length: `size_of::<FuseInHeader>() <= hdr.len <= n`.
                    let frame_len = hdr.len as usize;
                    let body_start = size_of::<FuseInHeader>();
                    if frame_len < body_start || frame_len > n {
                        if !is_noreply_op && hdr.unique != 0 {
                            if let Some(slot) =
                                pick_free_reply_slot(reply_in_flight_mask, &mut reply_cursor)
                            {
                                let rbuf = &mut reply_bufs[slot];
                                encode_reply_err(rbuf, hdr.unique, libc::EINVAL);
                                if unsafe { ring.push_dev_write_slot(slot, rbuf, &mut pending_submit) }
                                    .is_ok()
                                {
                                    reply_in_flight_mask |= 1u8 << slot;
                                } else {
                                    let _ = write_all_dev(raw_dev_fd, rbuf);
                                }
                            } else {
                                encode_reply_err(&mut fallback_reply_buf, hdr.unique, libc::EINVAL);
                                let _ = write_all_dev(raw_dev_fd, &fallback_reply_buf);
                            }
                        }
                        metrics.record_op(hdr.opcode, 0, true);
                        continue;
                    }

                    // Trim any ABI 7.38+ trailing extension block (`total_extlen * 8` bytes).
                    let ext_bytes = (hdr.total_extlen as usize).saturating_mul(8);
                    let raw_body_len = frame_len - body_start;
                    if ext_bytes > raw_body_len {
                        if !is_noreply_op && hdr.unique != 0 {
                            if let Some(slot) =
                                pick_free_reply_slot(reply_in_flight_mask, &mut reply_cursor)
                            {
                                let rbuf = &mut reply_bufs[slot];
                                encode_reply_err(rbuf, hdr.unique, libc::EINVAL);
                                if unsafe { ring.push_dev_write_slot(slot, rbuf, &mut pending_submit) }
                                    .is_ok()
                                {
                                    reply_in_flight_mask |= 1u8 << slot;
                                } else {
                                    let _ = write_all_dev(raw_dev_fd, rbuf);
                                }
                            } else {
                                encode_reply_err(&mut fallback_reply_buf, hdr.unique, libc::EINVAL);
                                let _ = write_all_dev(raw_dev_fd, &fallback_reply_buf);
                            }
                        }
                        metrics.record_op(hdr.opcode, 0, true);
                        continue;
                    }
                    let body_end = frame_len - ext_bytes;

                    // Fast inline paths for no-reply / lifecycle opcodes.
                    match hdr.opcode {
                        FUSE_FORGET => {
                            let started = Instant::now();
                            if let Ok((f, _)) =
                                read_struct::<FuseForgetIn>(&raw_buf[body_start..body_end])
                            {
                                handler.forget(hdr.nodeid, f.nlookup);
                            }
                            metrics.record_op(
                                FUSE_FORGET,
                                started.elapsed().as_nanos() as u64,
                                false,
                            );
                            continue;
                        }
                        FUSE_BATCH_FORGET => {
                            let started = Instant::now();
                            if let Ok((bf, rest)) =
                                read_struct::<FuseBatchForgetIn>(&raw_buf[body_start..body_end])
                            {
                                let count =
                                    (bf.count as usize).min(rest.len() / size_of::<FuseForgetOne>());
                                let mut items = Vec::with_capacity(count);
                                let mut cur = rest;
                                for _ in 0..count {
                                    if let Ok((one, next)) = read_struct::<FuseForgetOne>(cur) {
                                        items.push(one);
                                        cur = next;
                                    } else {
                                        break;
                                    }
                                }
                                handler.batch_forget(&items);
                            }
                            metrics.record_op(
                                FUSE_BATCH_FORGET,
                                started.elapsed().as_nanos() as u64,
                                false,
                            );
                            continue;
                        }
                        FUSE_INTERRUPT => {
                            let started = Instant::now();
                            if let Ok((intr, _)) =
                                read_struct::<FuseInterruptIn>(&raw_buf[body_start..body_end])
                            {
                                handler.interrupt(intr.unique);
                            }
                            metrics.record_op(
                                FUSE_INTERRUPT,
                                started.elapsed().as_nanos() as u64,
                                false,
                            );
                            continue;
                        }
                        FUSE_DESTROY => {
                            let started = Instant::now();
                            rt.block_on(inflight.drain(DESTROY_DRAIN_TIMEOUT));
                            if !destroyed.swap(true, Ordering::AcqRel) {
                                rt.block_on(handler.destroy());
                            }
                            let _ = reply_empty_fd(raw_dev_fd, hdr.unique);
                            metrics.record_op(
                                FUSE_DESTROY,
                                started.elapsed().as_nanos() as u64,
                                false,
                            );
                            exit_loop = true;
                            break;
                        }
                        _ => {}
                    }

                    // Inline synchronous fast path for the 14 hot metadata/handle/write opcodes.
                    // Non-rollback replies (and all error replies including negative lookups!)
                    // batch via `IORING_OP_WRITE` + `POLL_ADD` + `READ` in ONE `io_uring_enter`!
                    let inline_started = Instant::now();
                    let mut panic_guard = InlinePanicReplyGuard::new(
                        raw_dev_fd,
                        hdr.unique,
                        &metrics,
                        hdr.opcode,
                        inline_started,
                    );
                    let maybe_slot = pick_free_reply_slot(reply_in_flight_mask, &mut reply_cursor);
                    let rbuf = match maybe_slot {
                        Some(slot) => &mut reply_bufs[slot],
                        None => &mut fallback_reply_buf,
                    };
                    match try_encode_inline_sync(
                        hdr,
                        &raw_buf[body_start..body_end],
                        None,
                        &handler,
                        rbuf,
                    ) {
                        SyncInlineOutcome::Hit { out_err, rollback } => {
                            if let Some(rb) = rollback {
                                // Rollback-sensitive `Ok` replies (LOOKUP/OPEN/OPENDIR): write
                                // synchronously to observe `ENOENT` cancellation immediately.
                                let interrupted =
                                    matches!(write_all_dev_checked(raw_dev_fd, rbuf), Ok(false));
                                panic_guard.disarm();
                                if interrupted {
                                    execute_sync_rollback(
                                        rb,
                                        RequestContext::from(hdr),
                                        &handler,
                                        &rt,
                                        &inflight,
                                    );
                                }
                            } else if let Some(slot) = maybe_slot {
                                // Batch reply write with the upcoming `POLL_ADD + READ`!
                                // Slot stays reserved in `reply_in_flight_mask` until its explicit
                                // `TAG_REPLY_BASE + slot` CQE confirms kernel read completion.
                                if unsafe { ring.push_dev_write_slot(slot, rbuf, &mut pending_submit) }
                                    .is_ok()
                                {
                                    panic_guard.disarm();
                                    reply_in_flight_mask |= 1u8 << slot;
                                } else {
                                    let _ = write_all_dev(raw_dev_fd, rbuf);
                                    panic_guard.disarm();
                                }
                            } else {
                                let _ = write_all_dev(raw_dev_fd, rbuf);
                                panic_guard.disarm();
                            }
                            metrics.record_op(
                                hdr.opcode,
                                inline_started.elapsed().as_nanos() as u64,
                                out_err != 0,
                            );
                            continue;
                        }
                        SyncInlineOutcome::Miss => {
                            panic_guard.disarm();
                        }
                    }

                    // Async cache-miss / I/O path: zero-copy `PooledFrame` for >8 KiB frames,
                    // cheap copy for <=8 KiB, dispatched to Tokio while we immediately re-arm.
                    let Some(inflight_guard) = admit_async_request(
                        hdr, n, &raw_buf[body_start..body_end], &dev_fd, &caps, &handler,
                        &metrics, &pipes, &rt, &inflight,
                    ) else { continue; };
                    let body_owned = if n > LARGE_FRAME_POOL_THRESHOLD && !is_cleanup_request(hdr.opcode) {
                        let replacement = buf_pool.acquire_capacity(buf_size);
                        let old_buf = std::mem::replace(&mut raw_buf, replacement);
                        let frame = PooledFrame {
                            buf: Some(old_buf),
                            len: n,
                            pool: Arc::clone(&buf_pool),
                        };
                        Bytes::from_owner(frame).slice(body_start..body_end)
                    } else {
                        copy_request_body(hdr.opcode, &raw_buf[body_start..body_end])
                    };
                    let sender = FuseReplySender {
                        dev_fd: dev_fd.clone(),
                        unique: hdr.unique,
                        splice_write: caps.splice_write,
                        splice_move: caps.splice_move,
                        pipes: pipes.clone(),
                        metrics: metrics.clone(),
                    };
                    let h = handler.clone();
                    let c = caps.clone();
                    let m = metrics.clone();
                    rt.spawn(async move {
                        let _inflight_guard = inflight_guard;
                        dispatch_async_request(hdr, body_owned, c, h, sender, m).await;
                    });
                }
                _ => {}
            }
        }
    }

    // Flush any queued inline reply write before closing the ring.
    if !dev_dead && pending_submit > 0 {
        let _ = ring.submit_and_wait(pending_submit, 0);
    }
    ring.retire_before_release();
    eprintln!("dtfs-fuse classic ring retirement outstanding={} peak_operations={} operation_bound={} borrowed_byte_bound={}",
              ring.outstanding.count_ones(), ring.peak_outstanding, WORKER_TAGS.len(),
              buf_size.saturating_mul(1 + DEV_FUSE_REPLY_SLOTS));
    drop(ring);
    buf_pool.release(raw_buf);
}

/// Only the single blocking reader owns this fixed-window budget. No
/// outstanding poll, fd flags or request buffers survive a burst.
struct ReaderPoll {
    interval: Duration,
    window: Instant,
    remaining: Duration,
}

impl ReaderPoll {
    const WINDOW: Duration = Duration::from_millis(10);
    const BUDGET: Duration = Duration::from_millis(1);
    const MAX_POLLS: usize = 32;

    fn new(interval: Duration) -> Self {
        Self { interval, window: Instant::now(), remaining: Self::BUDGET }
    }

    fn allowance(&mut self, now: Instant) -> Duration {
        if now.saturating_duration_since(self.window) >= Self::WINDOW {
            self.window = now;
            self.remaining = Self::BUDGET;
        }
        self.interval.min(self.remaining)
    }

    fn after_reply(&mut self, fd: RawFd, force_exit: &AtomicBool, metrics: &FuseV2Metrics) {
        if force_exit.load(Ordering::Acquire) {
            return;
        }
        let start = Instant::now();
        let limit = self.allowance(start);
        if limit.is_zero() {
            metrics.reader_poll_budget_skips_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let mut ready = false;
        for _ in 0..Self::MAX_POLLS {
            if force_exit.load(Ordering::Acquire) || start.elapsed() >= limit {
                break;
            }
            // SAFETY: one stack pollfd, borrowed only for this syscall.
            // Any error (including EINTR) or hangup ends the hint. The
            // normal interruptible read still owns all request handling.
            let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
            if rc != 0 {
                ready = rc > 0 && pfd.revents == libc::POLLIN;
                break;
            }
        }
        // Charge actual wall time, including preemption. A stalled clock
        // still consumes the full allowance and can't spin indefinitely.
        let elapsed = start.elapsed();
        let charge = if elapsed.is_zero() { limit } else { elapsed };
        self.remaining = self.remaining.saturating_sub(charge);
        metrics.reader_poll_attempts_total.fetch_add(1, Ordering::Relaxed);
        if ready {
            metrics.reader_poll_ready_total.fetch_add(1, Ordering::Relaxed);
        }
        metrics.reader_poll_elapsed_ns_total.fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
    }
}

/// Existing transport and admission fixtures exercise the default reader.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn worker_read_loop<H: FuseHandler + 'static>(
    dev_fd: Arc<OwnedFd>,
    buf_size: usize,
    caps: Arc<NegotiatedCaps>,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    pipes: Arc<SplicePipePool>,
    rt: tokio::runtime::Handle,
    destroyed: Arc<AtomicBool>,
    inflight: Arc<InflightTracker>,
    force_exit: Arc<AtomicBool>,
    worker_tids: Arc<Mutex<Vec<libc::pthread_t>>>,
    buf_pool: Arc<BufPool>,
) {
    worker_read_loop_with_poll(
        dev_fd, buf_size, caps, handler, metrics, pipes, rt, destroyed, inflight,
        force_exit, worker_tids, buf_pool, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn worker_read_loop_with_poll<H: FuseHandler + 'static>(
    dev_fd: Arc<OwnedFd>,
    buf_size: usize,
    caps: Arc<NegotiatedCaps>,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    pipes: Arc<SplicePipePool>,
    rt: tokio::runtime::Handle,
    destroyed: Arc<AtomicBool>,
    inflight: Arc<InflightTracker>,
    force_exit: Arc<AtomicBool>,
    worker_tids: Arc<Mutex<Vec<libc::pthread_t>>>,
    buf_pool: Arc<BufPool>,
    poll_interval: Option<Duration>,
) {
    // Register this worker's pthread_t (and unblock SIGUSR2) with an RAII guard
    // so shutdown can interrupt blocking `read(dev_fd)` via SIGUSR2 while keeping
    // `/dev/fuse` 100% blocking (`WQ_FLAG_EXCLUSIVE` single-worker wakeups).
    let _tid_guard = WorkerTidGuard::register(worker_tids);
    let mut reader_poll = poll_interval.map(ReaderPoll::new);
    let _poll_active = reader_poll.as_ref().map(|_| {
        super::metrics::LiveReader::enter(&metrics.reader_poll_active)
    });
    let raw_dev_fd = dev_fd.as_raw_fd();
    let mut raw_buf = buf_pool.acquire_capacity(buf_size);
    let mut reply_buf = Vec::with_capacity(4096);

    loop {
        if force_exit.load(Ordering::Acquire) {
            break;
        }
        let n = match read_one_request(raw_dev_fd, &mut raw_buf, buf_size) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(errno) => {
                if errno == libc::EINTR {
                    if force_exit.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                if errno == libc::ENOENT || errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                    continue;
                }
                // ENODEV / ECONNABORTED / EBADF signals clean unmount or abort.
                break;
            }
        };

        if n < size_of::<FuseInHeader>() {
            continue;
        }
        let Ok((hdr, _)) = read_struct::<FuseInHeader>(&raw_buf[..n]) else {
            continue;
        };

        let is_noreply_op = matches!(
            hdr.opcode,
            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT
        );

        // Validate frame length: `size_of::<FuseInHeader>() <= hdr.len <= n`.
        let frame_len = hdr.len as usize;
        let body_start = size_of::<FuseInHeader>();
        if frame_len < body_start || frame_len > n {
            if !is_noreply_op && hdr.unique != 0 {
                let _ = reply_err_fd(raw_dev_fd, hdr.unique, libc::EINVAL);
            }
            metrics.record_op(hdr.opcode, 0, true);
            continue;
        }

        // Trim any ABI 7.38+ trailing extension block (`total_extlen * 8` bytes).
        let ext_bytes = (hdr.total_extlen as usize).saturating_mul(8);
        let raw_body_len = frame_len - body_start;
        if ext_bytes > raw_body_len {
            if !is_noreply_op && hdr.unique != 0 {
                let _ = reply_err_fd(raw_dev_fd, hdr.unique, libc::EINVAL);
            }
            metrics.record_op(hdr.opcode, 0, true);
            continue;
        }
        let body_end = frame_len - ext_bytes;

        // Fast inline paths for no-reply / lifecycle opcodes so we avoid spawning tasks.
        match hdr.opcode {
            FUSE_FORGET => {
                let started = Instant::now();
                if let Ok((f, _)) = read_struct::<FuseForgetIn>(&raw_buf[body_start..body_end]) {
                    handler.forget(hdr.nodeid, f.nlookup);
                }
                metrics.record_op(FUSE_FORGET, started.elapsed().as_nanos() as u64, false);
                continue;
            }
            FUSE_BATCH_FORGET => {
                let started = Instant::now();
                if let Ok((bf, rest)) =
                    read_struct::<FuseBatchForgetIn>(&raw_buf[body_start..body_end])
                {
                    let count = (bf.count as usize).min(rest.len() / size_of::<FuseForgetOne>());
                    let mut items = Vec::with_capacity(count);
                    let mut cur = rest;
                    for _ in 0..count {
                        if let Ok((one, next)) = read_struct::<FuseForgetOne>(cur) {
                            items.push(one);
                            cur = next;
                        } else {
                            break;
                        }
                    }
                    handler.batch_forget(&items);
                }
                metrics.record_op(
                    FUSE_BATCH_FORGET,
                    started.elapsed().as_nanos() as u64,
                    false,
                );
                continue;
            }
            FUSE_INTERRUPT => {
                let started = Instant::now();
                if let Ok((intr, _)) =
                    read_struct::<FuseInterruptIn>(&raw_buf[body_start..body_end])
                {
                    handler.interrupt(intr.unique);
                }
                metrics.record_op(FUSE_INTERRUPT, started.elapsed().as_nanos() as u64, false);
                continue;
            }
            FUSE_DESTROY => {
                let started = Instant::now();
                rt.block_on(inflight.drain(DESTROY_DRAIN_TIMEOUT));
                if !destroyed.swap(true, Ordering::AcqRel) {
                    rt.block_on(handler.destroy());
                }
                let _ = reply_empty_fd(raw_dev_fd, hdr.unique);
                metrics.record_op(FUSE_DESTROY, started.elapsed().as_nanos() as u64, false);
                break;
            }
            _ => {}
        }

        // Inline synchronous fast path for the 13 hot metadata/handle opcodes
        // (zero Bytes allocation, zero Arc clones, zero rt.spawn).
        if let Some(delivered) = try_dispatch_inline(
            raw_dev_fd,
            hdr,
            &raw_buf[body_start..body_end],
            &mut reply_buf,
            &handler,
            &metrics,
            &rt,
            &inflight,
        ) {
            if let Some(poll) = &mut reader_poll {
                if delivered && n <= 512 && reply_buf.len() <= 512
                    && matches!(hdr.opcode, FUSE_LOOKUP | FUSE_GETATTR | FUSE_STATX
                        | FUSE_OPEN | FUSE_FLUSH | FUSE_RELEASE | FUSE_ACCESS | FUSE_IOCTL)
                {
                    poll.after_reply(raw_dev_fd, &force_exit, &metrics);
                }
            }
            continue;
        }

        // Own the request body bytes (zero-copy pooled ownership for large frames > 8 KiB,
        // cheap small copy for <= 8 KiB) and dispatch asynchronously onto Tokio so this
        // `/dev/fuse` reader thread returns immediately to read the next kernel request.
        let Some(inflight_guard) = admit_async_request(
            hdr, n, &raw_buf[body_start..body_end], &dev_fd, &caps, &handler,
            &metrics, &pipes, &rt, &inflight,
        ) else { continue; };
        let body_owned = if n > LARGE_FRAME_POOL_THRESHOLD && !is_cleanup_request(hdr.opcode) {
            let replacement = buf_pool.acquire_capacity(buf_size);
            let old_buf = std::mem::replace(&mut raw_buf, replacement);
            let frame = PooledFrame {
                buf: Some(old_buf),
                len: n,
                pool: Arc::clone(&buf_pool),
            };
            Bytes::from_owner(frame).slice(body_start..body_end)
        } else {
            copy_request_body(hdr.opcode, &raw_buf[body_start..body_end])
        };
        let sender = FuseReplySender {
            dev_fd: dev_fd.clone(),
            unique: hdr.unique,
            splice_write: caps.splice_write,
            splice_move: caps.splice_move,
            pipes: pipes.clone(),
            metrics: metrics.clone(),
        };
        let h = handler.clone();
        let c = caps.clone();
        let m = metrics.clone();
        rt.spawn(async move {
            let _inflight_guard = inflight_guard;
            dispatch_async_request(hdr, body_owned, c, h, sender, m).await;
        });
    }

    buf_pool.release(raw_buf);
}

fn read_one_request(dev_fd: RawFd, buf: &mut Vec<u8>, max_len: usize) -> Result<usize, i32> {
    buf.clear();
    if buf.capacity() < max_len {
        buf.reserve(max_len);
    }
    let rc = unsafe { libc::read(dev_fd, buf.as_mut_ptr().cast::<libc::c_void>(), max_len) };
    if rc < 0 {
        return Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    let n = (rc as usize).min(max_len);
    // SAFETY: `libc::read` wrote `n <= max_len <= buf.capacity()` initialized bytes at `buf.as_mut_ptr()`.
    unsafe {
        buf.set_len(n);
    }
    Ok(n)
}

async fn dispatch_async_request<H: FuseHandler>(
    hdr: FuseInHeader,
    body: Bytes,
    caps: Arc<NegotiatedCaps>,
    handler: Arc<H>,
    sender: FuseReplySender,
    metrics: Arc<FuseV2Metrics>,
) {
    let started = Instant::now();
    let ctx = RequestContext::from(hdr);
    let mut is_err = false;
    // Guarantees `-EIO` is ALWAYS replied to `/dev/fuse` if the handler panics
    // or the task is cancelled before replying (prevents permanent kernel hangs).
    let mut reply_guard = PanicReplyGuard::new(sender.clone(), metrics.clone(), hdr.opcode, started);

    macro_rules! reply_res {
        ($res:expr, |$v:ident| $ok_expr:expr) => {
            match $res {
                Ok($v) => {
                    let _ = $ok_expr;
                    reply_guard.mark_replied();
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        };
    }

    match hdr.opcode {
        FUSE_LOOKUP => {
            let res = match split_cstr(&body) {
                Ok((name, _)) => handler.lookup(ctx, name.to_vec()).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted && v.nodeid != 0 {
                        handler.forget(v.nodeid, 1);
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_GETATTR => {
            let res = match read_struct::<FuseGetattrIn>(&body) {
                Ok((req, _)) => handler.getattr(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |v| sender.reply_ok_struct(&v));
        }
        FUSE_STATX => {
            let res = match read_struct::<FuseStatxIn>(&body) {
                Ok((req, _)) => handler.statx(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |v| sender.reply_ok_struct(&v));
        }
        FUSE_SETATTR => {
            let res = match read_struct::<FuseSetattrIn>(&body) {
                Ok((req, _)) => handler.setattr(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |v| sender.reply_ok_struct(&v));
        }
        FUSE_READLINK => {
            let res = handler.readlink(ctx).await;
            reply_res!(res, |v| sender.reply_ok_bytes(&v));
        }
        FUSE_MKNOD => {
            let res = match read_struct::<FuseMknodIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, _)) => handler.mknod(ctx, req, name.to_vec()).await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted && v.nodeid != 0 {
                        handler.forget(v.nodeid, 1);
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_MKDIR => {
            let res = match read_struct::<FuseMkdirIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, _)) => handler.mkdir(ctx, req, name.to_vec()).await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted && v.nodeid != 0 {
                        handler.forget(v.nodeid, 1);
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_UNLINK => {
            let res = match split_cstr(&body) {
                Ok((name, _)) => handler.unlink(ctx, name.to_vec()).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_RMDIR => {
            let res = match split_cstr(&body) {
                Ok((name, _)) => handler.rmdir(ctx, name.to_vec()).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_SYMLINK => {
            let res = match split_cstr(&body) {
                Ok((name, rest)) => match split_cstr(rest) {
                    Ok((target, _)) => {
                        handler.symlink(ctx, name.to_vec(), target.to_vec()).await
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted && v.nodeid != 0 {
                        handler.forget(v.nodeid, 1);
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_RENAME => {
            let res = match read_struct::<FuseRenameIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((oldname, rest2)) => match split_cstr(rest2) {
                        Ok((newname, _)) => {
                            handler
                                .rename(ctx, req.newdir, 0, oldname.to_vec(), newname.to_vec())
                                .await
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_RENAME2 => {
            let res = match read_struct::<FuseRename2In>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((oldname, rest2)) => match split_cstr(rest2) {
                        Ok((newname, _)) => {
                            handler
                                .rename(
                                    ctx,
                                    req.newdir,
                                    req.flags,
                                    oldname.to_vec(),
                                    newname.to_vec(),
                                )
                                .await
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_LINK => {
            let res = match read_struct::<FuseLinkIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, _)) => handler.link(ctx, req.oldnodeid, name.to_vec()).await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted && v.nodeid != 0 {
                        handler.forget(v.nodeid, 1);
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_OPEN => {
            let (res, req_flags) = match read_struct::<FuseOpenIn>(&body) {
                Ok((req, _)) => (handler.open(ctx, req).await, req.flags),
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted {
                        // Kernel interrupted FUSE_OPEN before receiving `fh` (writev ENOENT):
                        // auto-release so handles[local_fh], remote_fh, and backing_id never leak!
                        let _ = handler
                            .release(
                                ctx,
                                FuseReleaseIn {
                                    fh: v.fh,
                                    flags: req_flags,
                                    release_flags: 0,
                                    lock_owner: 0,
                                },
                            )
                            .await;
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_READ => {
            let res = match read_struct::<FuseReadIn>(&body) {
                Ok((req, _)) => handler.read(ctx, req).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(ReadReply::Bytes(data)) => {
                    let _ = sender.reply_ok_bytes(&data);
                    reply_guard.mark_replied();
                }
                Ok(ReadReply::Shared(data)) => {
                    let _ = sender.reply_ok_bytes(&data);
                    reply_guard.mark_replied();
                }
                Ok(ReadReply::SpliceFd { fd, offset, len }) => {
                    let _ = sender.reply_ok_splice(fd.as_raw_fd(), offset, len);
                    reply_guard.mark_replied();
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_WRITE => {
            let res = match read_struct::<FuseWriteIn>(&body) {
                Ok((req, _)) => {
                    let hdr_sz = size_of::<FuseWriteIn>();
                    match hdr_sz.checked_add(req.size as usize) {
                        Some(end) if end <= body.len() => {
                            let data = body.slice(hdr_sz..end);
                            handler.write(ctx, req, data).await
                        }
                        _ => Err(libc::EINVAL),
                    }
                }
                Err(e) => Err(e),
            };
            reply_res!(res, |written| {
                let out = FuseWriteOut {
                    size: written,
                    padding: 0,
                };
                sender.reply_ok_struct(&out)
            });
        }
        FUSE_STATFS => {
            let res = handler.statfs(ctx).await;
            reply_res!(res, |st| {
                let out = FuseStatfsOut { st };
                sender.reply_ok_struct(&out)
            });
        }
        FUSE_RELEASE => {
            let res = match read_struct::<FuseReleaseIn>(&body) {
                Ok((req, _)) => handler.release(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_FSYNC => {
            let res = match read_struct::<FuseFsyncIn>(&body) {
                Ok((req, _)) => handler.fsync(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_SETXATTR => {
            let parsed = parse_setxattr_in(&body, caps.setxattr_ext);
            let res = match parsed {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, val_slice)) => {
                        let vlen = req.size as usize;
                        if vlen > val_slice.len() {
                            Err(libc::EINVAL)
                        } else {
                            handler
                                .setxattr(ctx, req, name.to_vec(), val_slice[..vlen].to_vec())
                                .await
                        }
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_GETXATTR => {
            let res = match read_struct::<FuseGetxattrIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, _)) => handler.getxattr(ctx, name.to_vec(), req.size).await,
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            match res {
                Ok(XattrReply::Size(sz)) => {
                    let out = FuseGetxattrOut {
                        size: sz,
                        padding: 0,
                    };
                    let _ = sender.reply_ok_struct(&out);
                    reply_guard.mark_replied();
                }
                Ok(XattrReply::Data(data)) => {
                    let _ = sender.reply_ok_bytes(&data);
                    reply_guard.mark_replied();
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_LISTXATTR => {
            let res = match read_struct::<FuseGetxattrIn>(&body) {
                Ok((req, _)) => handler.listxattr(ctx, req.size).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(XattrReply::Size(sz)) => {
                    let out = FuseGetxattrOut {
                        size: sz,
                        padding: 0,
                    };
                    let _ = sender.reply_ok_struct(&out);
                    reply_guard.mark_replied();
                }
                Ok(XattrReply::Data(data)) => {
                    let _ = sender.reply_ok_bytes(&data);
                    reply_guard.mark_replied();
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_REMOVEXATTR => {
            let res = match split_cstr(&body) {
                Ok((name, _)) => handler.removexattr(ctx, name.to_vec()).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_FLUSH => {
            let res = match read_struct::<FuseFlushIn>(&body) {
                Ok((req, _)) => handler.flush(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_OPENDIR => {
            let (res, req_flags) = match read_struct::<FuseOpenIn>(&body) {
                Ok((req, _)) => (handler.opendir(ctx, req).await, req.flags),
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted {
                        let _ = handler
                            .releasedir(
                                ctx,
                                FuseReleaseIn {
                                    fh: v.fh,
                                    flags: req_flags,
                                    release_flags: 0,
                                    lock_owner: 0,
                                },
                            )
                            .await;
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_READDIR => {
            let res = match read_struct::<FuseReadIn>(&body) {
                Ok((req, _)) => handler.readdir(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |v| sender.reply_ok_bytes(&v));
        }
        FUSE_READDIRPLUS => {
            let res = match read_struct::<FuseReadIn>(&body) {
                Ok((req, _)) => handler.readdirplus(ctx, req).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_bytes_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted {
                        for nodeid in extract_readdirplus_nodeids(&v) {
                            handler.forget(nodeid, 1);
                        }
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_RELEASEDIR => {
            let res = match read_struct::<FuseReleaseIn>(&body) {
                Ok((req, _)) => handler.releasedir(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_FSYNCDIR => {
            let res = match read_struct::<FuseFsyncIn>(&body) {
                Ok((req, _)) => handler.fsyncdir(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_ACCESS => {
            let res = match read_struct::<FuseAccessIn>(&body) {
                Ok((req, _)) => handler.access(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_CREATE => {
            let (res, req_flags) = match read_struct::<FuseCreateIn>(&body) {
                Ok((req, rest)) => match split_cstr(rest) {
                    Ok((name, _)) => (handler.create(ctx, req, name.to_vec()).await, req.flags),
                    Err(e) => (Err(e), 0),
                },
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted {
                        // Kernel interrupted FUSE_CREATE before receiving `fh` (writev ENOENT):
                        // auto-release AND forget so handles, remote_fh, and lookup_count never leak!
                        let child_ctx = RequestContext {
                            nodeid: v.entry.nodeid,
                            ..ctx
                        };
                        let _ = handler
                            .release(
                                child_ctx,
                                FuseReleaseIn {
                                    fh: v.open.fh,
                                    flags: req_flags,
                                    release_flags: 0,
                                    lock_owner: 0,
                                },
                            )
                            .await;
                        if v.entry.nodeid != 0 {
                            handler.forget(v.entry.nodeid, 1);
                        }
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_TMPFILE => {
            let (res, req_flags) = match read_struct::<FuseCreateIn>(&body) {
                Ok((req, _)) => (handler.tmpfile(ctx, req).await, req.flags),
                Err(e) => (Err(e), 0),
            };
            match res {
                Ok(v) => {
                    let interrupted = matches!(sender.reply_ok_struct_checked(&v), Ok(false));
                    reply_guard.mark_replied();
                    if interrupted {
                        let child_ctx = RequestContext {
                            nodeid: v.entry.nodeid,
                            ..ctx
                        };
                        let _ = handler
                            .release(
                                child_ctx,
                                FuseReleaseIn {
                                    fh: v.open.fh,
                                    flags: req_flags,
                                    release_flags: 0,
                                    lock_owner: 0,
                                },
                            )
                            .await;
                        if v.entry.nodeid != 0 {
                            handler.forget(v.entry.nodeid, 1);
                        }
                    }
                }
                Err(errno) => {
                    is_err = true;
                    let _ = sender.reply_err(errno);
                    reply_guard.mark_replied();
                }
            }
        }
        FUSE_FALLOCATE => {
            let res = match read_struct::<FuseFallocateIn>(&body) {
                Ok((req, _)) => handler.fallocate(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |_v| sender.reply_empty());
        }
        FUSE_LSEEK => {
            let res = match read_struct::<FuseLseekIn>(&body) {
                Ok((req, _)) => handler.lseek(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |off| {
                let out = FuseLseekOut { offset: off };
                sender.reply_ok_struct(&out)
            });
        }
        FUSE_COPY_FILE_RANGE => {
            let res = match read_struct::<FuseCopyFileRangeIn>(&body) {
                Ok((req, _)) => handler.copy_file_range(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |copied| {
                let out = FuseWriteOut {
                    size: copied.min(u32::MAX as u64) as u32,
                    padding: 0,
                };
                sender.reply_ok_struct(&out)
            });
        }
        FUSE_COPY_FILE_RANGE_64 => {
            let res = match read_struct::<FuseCopyFileRangeIn>(&body) {
                Ok((req, _)) => handler.copy_file_range(ctx, req).await,
                Err(e) => Err(e),
            };
            reply_res!(res, |copied| {
                let out = FuseCopyFileRangeOut {
                    bytes_copied: copied,
                };
                sender.reply_ok_struct(&out)
            });
        }
        FUSE_IOCTL => {
            let res = match read_struct::<FuseIoctlIn>(&body) {
                Ok((req, rest)) => {
                    let ilen = req.in_size as usize;
                    if ilen > rest.len() {
                        Err(libc::EINVAL)
                    } else {
                        handler.ioctl(ctx, req, rest[..ilen].to_vec()).await
                    }
                }
                Err(e) => Err(e),
            };
            reply_res!(res, |rep| {
                let out = FuseIoctlOut {
                    result: rep.result,
                    flags: 0,
                    in_iovs: 0,
                    out_iovs: 0,
                };
                if rep.data.is_empty() {
                    sender.reply_ok_struct(&out)
                } else {
                    sender.reply_ok_struct_and_bytes(&out, &rep.data)
                }
            });
        }
        FUSE_SYNCFS => {
            let res = handler.syncfs(ctx).await;
            reply_res!(res, |_v| sender.reply_empty());
        }
        _ => {
            is_err = true;
            let _ = sender.reply_err(libc::ENOSYS);
            reply_guard.mark_replied();
        }
    }

    metrics.record_op(hdr.opcode, started.elapsed().as_nanos() as u64, is_err);
}

fn parse_setxattr_in(bytes: &[u8], setxattr_ext: bool) -> Result<(FuseSetxattrIn, &[u8]), i32> {
    if setxattr_ext {
        read_struct::<FuseSetxattrIn>(bytes)
    } else if bytes.len() >= FUSE_COMPAT_SETXATTR_IN_SIZE {
        let sz = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let flags = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok((
            FuseSetxattrIn {
                size: sz,
                flags,
                setxattr_flags: 0,
                padding: 0,
            },
            &bytes[FUSE_COMPAT_SETXATTR_IN_SIZE..],
        ))
    } else {
        Err(libc::EINVAL)
    }
}

/// Shared in-memory request dispatcher used by the Linux 6.14+ `io_uring` backend
/// (returns `(fuse_out_header.error, reply_payload_bytes)`).
pub(crate) async fn dispatch_raw_request<H: FuseHandler>(
    hdr: FuseInHeader,
    op_in: &[u8],
    payload: &[u8],
    caps: &NegotiatedCaps,
    handler: &Arc<H>,
    metrics: &Arc<FuseV2Metrics>,
) -> (i32, Vec<u8>) {
    let started = Instant::now();
    let ctx = RequestContext::from(hdr);
    let mut is_err = false;

    let res: Result<Vec<u8>, i32> = match hdr.opcode {
        FUSE_LOOKUP => match split_cstr(payload) {
            Ok((name, _)) => handler
                .lookup(ctx, name.to_vec())
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_GETATTR => match read_struct::<FuseGetattrIn>(op_in) {
            Ok((req, _)) => handler
                .getattr(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_STATX => match read_struct::<FuseStatxIn>(op_in) {
            Ok((req, _)) => handler
                .statx(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_SETATTR => match read_struct::<FuseSetattrIn>(op_in) {
            Ok((req, _)) => handler
                .setattr(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_MKNOD => match read_struct::<FuseMknodIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, _)) => handler
                    .mknod(ctx, req, name.to_vec())
                    .await
                    .map(|v| struct_as_bytes(&v).to_vec()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_RENAME => match read_struct::<FuseRenameIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((oldname, rest)) => match split_cstr(rest) {
                    Ok((newname, _)) => handler
                        .rename(ctx, req.newdir, 0, oldname.to_vec(), newname.to_vec())
                        .await
                        .map(|()| Vec::new()),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_RENAME2 => match read_struct::<FuseRename2In>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((oldname, rest)) => match split_cstr(rest) {
                    Ok((newname, _)) => handler
                        .rename(
                            ctx,
                            req.newdir,
                            req.flags,
                            oldname.to_vec(),
                            newname.to_vec(),
                        )
                        .await
                        .map(|()| Vec::new()),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_LINK => match read_struct::<FuseLinkIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, _)) => handler
                    .link(ctx, req.oldnodeid, name.to_vec())
                    .await
                    .map(|v| struct_as_bytes(&v).to_vec()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_OPEN => match read_struct::<FuseOpenIn>(op_in) {
            Ok((req, _)) => handler
                .open(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_READ => match read_struct::<FuseReadIn>(op_in) {
            Ok((req, _)) => match handler.read(ctx, req).await {
                Ok(ReadReply::Bytes(b)) => Ok(b),
                Ok(ReadReply::Shared(b)) => Ok(b.to_vec()),
                Ok(ReadReply::SpliceFd { fd, offset, len }) => {
                    let mut buf = vec![0u8; len];
                    let mut filled = 0usize;
                    let mut read_err: Option<i32> = None;
                    while filled < len {
                        let n = unsafe {
                            libc::pread(
                                fd.as_raw_fd(),
                                buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                                len - filled,
                                (offset + filled as u64) as libc::off_t,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            read_err = Some(err.raw_os_error().unwrap_or(libc::EIO));
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        filled += n as usize;
                    }
                    if let Some(e) = read_err {
                        Err(e)
                    } else {
                        buf.truncate(filled);
                        Ok(buf)
                    }
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_WRITE => match read_struct::<FuseWriteIn>(op_in) {
            Ok((req, _)) => {
                let dlen = req.size as usize;
                if dlen > payload.len() {
                    Err(libc::EINVAL)
                } else {
                    handler
                        .write(ctx, req, Bytes::copy_from_slice(&payload[..dlen]))
                        .await
                        .map(|written| {
                            let out = FuseWriteOut {
                                size: written,
                                padding: 0,
                            };
                            struct_as_bytes(&out).to_vec()
                        })
                }
            }
            Err(e) => Err(e),
        },
        FUSE_RELEASE => match read_struct::<FuseReleaseIn>(op_in) {
            Ok((req, _)) => handler.release(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_FLUSH => match read_struct::<FuseFlushIn>(op_in) {
            Ok((req, _)) => handler.flush(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_FSYNC => match read_struct::<FuseFsyncIn>(op_in) {
            Ok((req, _)) => handler.fsync(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_SETXATTR => match parse_setxattr_in(op_in, caps.setxattr_ext) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, val_slice)) => {
                    let vlen = req.size as usize;
                    if vlen > val_slice.len() {
                        Err(libc::EINVAL)
                    } else {
                        handler
                            .setxattr(ctx, req, name.to_vec(), val_slice[..vlen].to_vec())
                            .await
                            .map(|()| Vec::new())
                    }
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_GETXATTR => match read_struct::<FuseGetxattrIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, _)) => match handler.getxattr(ctx, name.to_vec(), req.size).await {
                    Ok(XattrReply::Size(sz)) => {
                        let out = FuseGetxattrOut {
                            size: sz,
                            padding: 0,
                        };
                        Ok(struct_as_bytes(&out).to_vec())
                    }
                    Ok(XattrReply::Data(data)) => Ok(data),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_LISTXATTR => match read_struct::<FuseGetxattrIn>(op_in) {
            Ok((req, _)) => match handler.listxattr(ctx, req.size).await {
                Ok(XattrReply::Size(sz)) => {
                    let out = FuseGetxattrOut {
                        size: sz,
                        padding: 0,
                    };
                    Ok(struct_as_bytes(&out).to_vec())
                }
                Ok(XattrReply::Data(data)) => Ok(data),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_REMOVEXATTR => match split_cstr(payload) {
            Ok((name, _)) => handler
                .removexattr(ctx, name.to_vec())
                .await
                .map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_OPENDIR => match read_struct::<FuseOpenIn>(op_in) {
            Ok((req, _)) => handler
                .opendir(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_READDIR => match read_struct::<FuseReadIn>(op_in) {
            Ok((req, _)) => handler.readdir(ctx, req).await,
            Err(e) => Err(e),
        },
        FUSE_READDIRPLUS => match read_struct::<FuseReadIn>(op_in) {
            Ok((req, _)) => handler.readdirplus(ctx, req).await,
            Err(e) => Err(e),
        },
        FUSE_RELEASEDIR => match read_struct::<FuseReleaseIn>(op_in) {
            Ok((req, _)) => handler.releasedir(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_FSYNCDIR => match read_struct::<FuseFsyncIn>(op_in) {
            Ok((req, _)) => handler.fsyncdir(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_SYNCFS => handler.syncfs(ctx).await.map(|()| Vec::new()),
        FUSE_STATFS => handler.statfs(ctx).await.map(|st| {
            let out = FuseStatfsOut { st };
            struct_as_bytes(&out).to_vec()
        }),
        FUSE_ACCESS => match read_struct::<FuseAccessIn>(op_in) {
            Ok((req, _)) => handler.access(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_CREATE => match read_struct::<FuseCreateIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, _)) => handler
                    .create(ctx, req, name.to_vec())
                    .await
                    .map(|v| struct_as_bytes(&v).to_vec()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_TMPFILE => match read_struct::<FuseCreateIn>(op_in) {
            Ok((req, _)) => handler
                .tmpfile(ctx, req)
                .await
                .map(|v| struct_as_bytes(&v).to_vec()),
            Err(e) => Err(e),
        },
        FUSE_FALLOCATE => match read_struct::<FuseFallocateIn>(op_in) {
            Ok((req, _)) => handler.fallocate(ctx, req).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_LSEEK => match read_struct::<FuseLseekIn>(op_in) {
            Ok((req, _)) => handler.lseek(ctx, req).await.map(|off| {
                let out = FuseLseekOut { offset: off };
                struct_as_bytes(&out).to_vec()
            }),
            Err(e) => Err(e),
        },
        FUSE_COPY_FILE_RANGE => match read_struct::<FuseCopyFileRangeIn>(op_in) {
            Ok((req, _)) => handler.copy_file_range(ctx, req).await.map(|copied| {
                let out = FuseWriteOut {
                    size: copied.min(u32::MAX as u64) as u32,
                    padding: 0,
                };
                struct_as_bytes(&out).to_vec()
            }),
            Err(e) => Err(e),
        },
        FUSE_COPY_FILE_RANGE_64 => match read_struct::<FuseCopyFileRangeIn>(op_in) {
            Ok((req, _)) => handler.copy_file_range(ctx, req).await.map(|copied| {
                let out = FuseCopyFileRangeOut {
                    bytes_copied: copied,
                };
                struct_as_bytes(&out).to_vec()
            }),
            Err(e) => Err(e),
        },
        FUSE_IOCTL => match read_struct::<FuseIoctlIn>(op_in) {
            Ok((req, _)) => {
                let ilen = req.in_size as usize;
                if ilen > payload.len() {
                    Err(libc::EINVAL)
                } else {
                    handler
                        .ioctl(ctx, req, payload[..ilen].to_vec())
                        .await
                        .map(|rep| {
                            let out = FuseIoctlOut {
                                result: rep.result,
                                flags: 0,
                                in_iovs: 0,
                                out_iovs: 0,
                            };
                            let mut buf = Vec::with_capacity(size_of::<FuseIoctlOut>() + rep.data.len());
                            buf.extend_from_slice(struct_as_bytes(&out));
                            buf.extend_from_slice(&rep.data);
                            buf
                        })
                }
            }
            Err(e) => Err(e),
        },
        FUSE_UNLINK => match split_cstr(payload) {
            Ok((name, _)) => handler.unlink(ctx, name.to_vec()).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_RMDIR => match split_cstr(payload) {
            Ok((name, _)) => handler.rmdir(ctx, name.to_vec()).await.map(|()| Vec::new()),
            Err(e) => Err(e),
        },
        FUSE_MKDIR => match read_struct::<FuseMkdirIn>(op_in) {
            Ok((req, _)) => match split_cstr(payload) {
                Ok((name, _)) => handler
                    .mkdir(ctx, req, name.to_vec())
                    .await
                    .map(|v| struct_as_bytes(&v).to_vec()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_READLINK => handler.readlink(ctx).await,
        FUSE_SYMLINK => match split_cstr(payload) {
            Ok((name, rest)) => match split_cstr(rest) {
                Ok((target, _)) => handler
                    .symlink(ctx, name.to_vec(), target.to_vec())
                    .await
                    .map(|v| struct_as_bytes(&v).to_vec()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        FUSE_FORGET => {
            if let Ok((f, _)) = read_struct::<FuseForgetIn>(op_in) {
                handler.forget(hdr.nodeid, f.nlookup);
            }
            Ok(Vec::new())
        }
        FUSE_BATCH_FORGET => {
            if let Ok((bf, _)) = read_struct::<FuseBatchForgetIn>(op_in) {
                let count = (bf.count as usize).min(payload.len() / size_of::<FuseForgetOne>());
                let mut items = Vec::with_capacity(count);
                let mut cur = payload;
                for _ in 0..count {
                    if let Ok((one, next)) = read_struct::<FuseForgetOne>(cur) {
                        items.push(one);
                        cur = next;
                    } else {
                        break;
                    }
                }
                handler.batch_forget(&items);
            }
            Ok(Vec::new())
        }
        FUSE_INTERRUPT => {
            if let Ok((intr, _)) = read_struct::<FuseInterruptIn>(op_in) {
                handler.interrupt(intr.unique);
            }
            Ok(Vec::new())
        }
        FUSE_DESTROY => {
            handler.destroy().await;
            Ok(Vec::new())
        }
        _ => Err(libc::ENOSYS),
    };

    let (err_code, out_bytes) = match res {
        Ok(b) => (0, b),
        Err(e) => {
            is_err = true;
            (if e > 0 { -e } else { e }, Vec::new())
        }
    };
    metrics.record_op(hdr.opcode, started.elapsed().as_nanos() as u64, is_err);
    (err_code, out_bytes)
}

fn write_all_dev(fd: RawFd, data: &[u8]) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err);
        }
        return Ok(());
    }
}

/// Write a complete contiguous FUSE reply buffer to `/dev/fuse`, distinguishing
/// kernel `ENOENT` (interrupted/cancelled request -> `Ok(false)`) from normal
/// delivery (`Ok(true)`) so rollback-sensitive opcodes can release leaked state.
fn write_all_dev_checked(fd: RawFd, data: &[u8]) -> io::Result<bool> {
    loop {
        let rc = unsafe { libc::write(fd, data.as_ptr().cast::<libc::c_void>(), data.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err);
        }
        return Ok(true);
    }
}

fn writev_dev_raw(fd: RawFd, iovs: &[libc::iovec]) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::writev(fd, iovs.as_ptr(), iovs.len() as libc::c_int) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(());
    }
}

fn writev_dev(fd: RawFd, iovs: &[libc::iovec]) -> io::Result<()> {
    match writev_dev_raw(fd, iovs) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    /// The one-shot linked poll has a separate readiness completion.
    /// Check the readiness CQE independently of the data/reply CQEs.
    fn batch_completions(
        ring: &mut DevFuseUring,
        pending: u32,
        data_count: u32,
    ) -> (u32, Vec<IoUringCqe16>) {
        let poll_count = 1;
        let submitted = ring.submit_and_wait(pending, data_count + poll_count).unwrap();
        let mut observed_polls = 0;
        let mut completions = Vec::new();
        while let Some(cqe) = ring.pop_cqe() {
            if cqe.user_data == TAG_POLL {
                assert!(cqe.res > 0 && (cqe.res as u32 & EPOLLIN_MASK) != 0);
                observed_polls += 1;
            } else {
                completions.push(cqe);
            }
        }
        assert_eq!(observed_polls, poll_count);
        assert_eq!(completions.len(), data_count as usize);
        (submitted, completions)
    }
    use super::*;
    use crate::v2::abi::FUSE_SETXATTR_EXT;
    use std::io::Read as _;
    use std::sync::atomic::AtomicU64;

    struct DummyHandler {
        calls: Mutex<Vec<String>>,
        panic_on_getattr: bool,
    }

    impl DummyHandler {
        fn new(panic_on_getattr: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                panic_on_getattr,
            }
        }
        fn log(&self, s: impl Into<String>) {
            self.calls.lock().unwrap().push(s.into());
        }
        fn snapshot(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl FuseHandler for DummyHandler {
        fn getattr(
            &self,
            _ctx: RequestContext,
            _req: FuseGetattrIn,
        ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
            Box::pin(async move {
                if self.panic_on_getattr {
                    panic!("simulated handler panic");
                }
                Ok(FuseAttrOut::default())
            })
        }
        fn mknod(
            &self,
            _ctx: RequestContext,
            _req: FuseMknodIn,
            name: Vec<u8>,
        ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
            Box::pin(async move {
                self.log(format!("mknod:{}", String::from_utf8_lossy(&name)));
                Ok(FuseEntryOut {
                    nodeid: 77,
                    ..Default::default()
                })
            })
        }
        fn rename(
            &self,
            _ctx: RequestContext,
            newdir: u64,
            flags: u32,
            oldname: Vec<u8>,
            newname: Vec<u8>,
        ) -> BoxFuture<'_, Result<(), i32>> {
            Box::pin(async move {
                self.log(format!(
                    "rename:{newdir}:{flags}:{}:{}",
                    String::from_utf8_lossy(&oldname),
                    String::from_utf8_lossy(&newname)
                ));
                Ok(())
            })
        }
        fn link(
            &self,
            _ctx: RequestContext,
            oldnodeid: u64,
            newname: Vec<u8>,
        ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
            Box::pin(async move {
                self.log(format!(
                    "link:{oldnodeid}:{}",
                    String::from_utf8_lossy(&newname)
                ));
                Ok(FuseEntryOut {
                    nodeid: oldnodeid,
                    ..Default::default()
                })
            })
        }
        fn setxattr(
            &self,
            _ctx: RequestContext,
            _req: FuseSetxattrIn,
            name: Vec<u8>,
            value: Vec<u8>,
        ) -> BoxFuture<'_, Result<(), i32>> {
            Box::pin(async move {
                self.log(format!(
                    "setxattr:{}={}",
                    String::from_utf8_lossy(&name),
                    String::from_utf8_lossy(&value)
                ));
                Ok(())
            })
        }
        fn getxattr(
            &self,
            _ctx: RequestContext,
            name: Vec<u8>,
            size: u32,
        ) -> BoxFuture<'_, Result<XattrReply, i32>> {
            Box::pin(async move {
                self.log(format!("getxattr:{}:{size}", String::from_utf8_lossy(&name)));
                if size == 0 {
                    Ok(XattrReply::Size(3))
                } else {
                    Ok(XattrReply::Data(b"val".to_vec()))
                }
            })
        }
        fn listxattr(
            &self,
            _ctx: RequestContext,
            size: u32,
        ) -> BoxFuture<'_, Result<XattrReply, i32>> {
            Box::pin(async move {
                self.log(format!("listxattr:{size}"));
                if size == 0 {
                    Ok(XattrReply::Size(2))
                } else {
                    Ok(XattrReply::Data(b"a\0".to_vec()))
                }
            })
        }
        fn removexattr(
            &self,
            _ctx: RequestContext,
            name: Vec<u8>,
        ) -> BoxFuture<'_, Result<(), i32>> {
            Box::pin(async move {
                self.log(format!("removexattr:{}", String::from_utf8_lossy(&name)));
                Ok(())
            })
        }
        fn fallocate(
            &self,
            _ctx: RequestContext,
            req: FuseFallocateIn,
        ) -> BoxFuture<'_, Result<(), i32>> {
            Box::pin(async move {
                self.log(format!("fallocate:{}:{}", req.offset, req.length));
                Ok(())
            })
        }
        fn lseek(
            &self,
            _ctx: RequestContext,
            req: FuseLseekIn,
        ) -> BoxFuture<'_, Result<u64, i32>> {
            Box::pin(async move {
                self.log(format!("lseek:{}:{}", req.offset, req.whence));
                Ok(req.offset + 128)
            })
        }
        fn copy_file_range(
            &self,
            _ctx: RequestContext,
            req: FuseCopyFileRangeIn,
        ) -> BoxFuture<'_, Result<u64, i32>> {
            Box::pin(async move {
                self.log(format!("cfr:{}:{}", req.nodeid_out, req.len));
                Ok(req.len)
            })
        }
        fn ioctl(
            &self,
            _ctx: RequestContext,
            req: FuseIoctlIn,
            in_data: Vec<u8>,
        ) -> BoxFuture<'_, Result<IoctlReply, i32>> {
            Box::pin(async move {
                self.log(format!("ioctl:{}:{}", req.cmd, in_data.len()));
                Ok(IoctlReply {
                    result: 7,
                    data: b"ok".to_vec(),
                })
            })
        }
        fn fsyncdir(
            &self,
            _ctx: RequestContext,
            req: FuseFsyncIn,
        ) -> BoxFuture<'_, Result<(), i32>> {
            Box::pin(async move {
                self.log(format!("fsyncdir:{}", req.fsync_flags));
                Ok(())
            })
        }
        fn batch_forget(&self, items: &[FuseForgetOne]) {
            self.log(format!("batch_forget:{}", items.len()));
        }
        fn interrupt(&self, target_unique: u64) {
            self.log(format!("interrupt:{target_unique}"));
        }
    }

    fn make_test_caps() -> NegotiatedCaps {
        let (_, _, caps) = negotiate_init(
            &FuseInitIn {
                major: 7,
                minor: 42,
                max_readahead: 131_072,
                flags: FUSE_SETXATTR_EXT as u32,
                flags2: 0,
                unused: [0; 11],
            },
            &FuseInitConfig::default(),
        )
        .unwrap();
        caps
    }

    fn make_hdr(opcode: u32, unique: u64) -> FuseInHeader {
        FuseInHeader {
            len: 40,
            opcode,
            unique,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        }
    }

    #[tokio::test]
    async fn dispatch_raw_request_supports_all_17_added_opcodes() {
        let handler = Arc::new(DummyHandler::new(false));
        let metrics = Arc::new(FuseV2Metrics::new());
        let caps = make_test_caps();

        // FUSE_RENAME
        let ren = FuseRenameIn { newdir: 2 };
        let (err, _) = dispatch_raw_request(
            make_hdr(FUSE_RENAME, 1),
            struct_as_bytes(&ren),
            b"a\0b\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);

        // FUSE_RENAME2
        let ren2 = FuseRename2In {
            newdir: 3,
            flags: 1,
            padding: 0,
        };
        let (err, _) = dispatch_raw_request(
            make_hdr(FUSE_RENAME2, 2),
            struct_as_bytes(&ren2),
            b"c\0d\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);

        // FUSE_LINK
        let lnk = FuseLinkIn { oldnodeid: 55 };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_LINK, 3),
            struct_as_bytes(&lnk),
            b"hard\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(body.len(), size_of::<FuseEntryOut>());

        // FUSE_MKNOD
        let mk = FuseMknodIn {
            mode: libc::S_IFIFO | 0o644,
            rdev: 0,
            umask: 0,
            padding: 0,
        };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_MKNOD, 4),
            struct_as_bytes(&mk),
            b"fifo1\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(body.len(), size_of::<FuseEntryOut>());

        // FUSE_SETXATTR / GETXATTR / LISTXATTR / REMOVEXATTR
        let sx = FuseSetxattrIn {
            size: 3,
            flags: 0,
            setxattr_flags: 0,
            padding: 0,
        };
        let (err, _) = dispatch_raw_request(
            make_hdr(FUSE_SETXATTR, 5),
            struct_as_bytes(&sx),
            b"user.k\0val",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);

        let gx = FuseGetxattrIn { size: 0, padding: 0 };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_GETXATTR, 6),
            struct_as_bytes(&gx),
            b"user.k\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        let (gx_out, _) = read_struct::<FuseGetxattrOut>(&body).unwrap();
        assert_eq!(gx_out.size, 3);

        let lx = FuseGetxattrIn { size: 16, padding: 0 };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_LISTXATTR, 7),
            struct_as_bytes(&lx),
            &[],
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(body, b"a\0");

        let (err, _) = dispatch_raw_request(
            make_hdr(FUSE_REMOVEXATTR, 8),
            &[],
            b"user.k\0",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);

        // FUSE_FALLOCATE / LSEEK / COPY_FILE_RANGE / COPY_FILE_RANGE_64
        let fa = FuseFallocateIn {
            fh: 1,
            offset: 10,
            length: 4096,
            mode: 0,
            padding: 0,
        };
        assert_eq!(
            dispatch_raw_request(
                make_hdr(FUSE_FALLOCATE, 9),
                struct_as_bytes(&fa),
                &[],
                &caps,
                &handler,
                &metrics,
            )
            .await
            .0,
            0
        );

        let ls = FuseLseekIn {
            fh: 1,
            offset: 64,
            whence: libc::SEEK_DATA as u32,
            padding: 0,
        };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_LSEEK, 10),
            struct_as_bytes(&ls),
            &[],
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(read_struct::<FuseLseekOut>(&body).unwrap().0.offset, 192);

        let cfr = FuseCopyFileRangeIn {
            fh_in: 1,
            off_in: 0,
            nodeid_out: 9,
            fh_out: 2,
            off_out: 0,
            len: 512,
            flags: 0,
        };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_COPY_FILE_RANGE, 11),
            struct_as_bytes(&cfr),
            &[],
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(read_struct::<FuseWriteOut>(&body).unwrap().0.size, 512);

        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_COPY_FILE_RANGE_64, 12),
            struct_as_bytes(&cfr),
            &[],
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        assert_eq!(
            read_struct::<FuseCopyFileRangeOut>(&body).unwrap().0.bytes_copied,
            512
        );

        // FUSE_IOCTL / FSYNCDIR / BATCH_FORGET / INTERRUPT
        let ioc = FuseIoctlIn {
            fh: 1,
            flags: 0,
            cmd: 123,
            arg: 0,
            in_size: 4,
            out_size: 2,
        };
        let (err, body) = dispatch_raw_request(
            make_hdr(FUSE_IOCTL, 13),
            struct_as_bytes(&ioc),
            b"1234",
            &caps,
            &handler,
            &metrics,
        )
        .await;
        assert_eq!(err, 0);
        let (ioc_out, tail) = read_struct::<FuseIoctlOut>(&body).unwrap();
        assert_eq!(ioc_out.result, 7);
        assert_eq!(tail, b"ok");

        let fsd = FuseFsyncIn {
            fh: 1,
            fsync_flags: 1,
            padding: 0,
        };
        assert_eq!(
            dispatch_raw_request(
                make_hdr(FUSE_FSYNCDIR, 14),
                struct_as_bytes(&fsd),
                &[],
                &caps,
                &handler,
                &metrics,
            )
            .await
            .0,
            0
        );

        let bf = FuseBatchForgetIn { count: 2, dummy: 0 };
        let f1 = FuseForgetOne { nodeid: 10, nlookup: 1 };
        let f2 = FuseForgetOne { nodeid: 11, nlookup: 2 };
        let mut bf_payload = Vec::new();
        bf_payload.extend_from_slice(struct_as_bytes(&f1));
        bf_payload.extend_from_slice(struct_as_bytes(&f2));
        assert_eq!(
            dispatch_raw_request(
                make_hdr(FUSE_BATCH_FORGET, 15),
                struct_as_bytes(&bf),
                &bf_payload,
                &caps,
                &handler,
                &metrics,
            )
            .await
            .0,
            0
        );

        let intr = FuseInterruptIn { unique: 999 };
        assert_eq!(
            dispatch_raw_request(
                make_hdr(FUSE_INTERRUPT, 16),
                struct_as_bytes(&intr),
                &[],
                &caps,
                &handler,
                &metrics,
            )
            .await
            .0,
            0
        );

        let log = handler.snapshot();
        assert!(log.contains(&"rename:2:0:a:b".to_string()));
        assert!(log.contains(&"rename:3:1:c:d".to_string()));
        assert!(log.contains(&"link:55:hard".to_string()));
        assert!(log.contains(&"mknod:fifo1".to_string()));
        assert!(log.contains(&"setxattr:user.k=val".to_string()));
        assert!(log.contains(&"removexattr:user.k".to_string()));
        assert!(log.contains(&"fallocate:10:4096".to_string()));
        assert!(log.contains(&format!("lseek:64:{}", libc::SEEK_DATA)));
        assert!(log.contains(&"cfr:9:512".to_string()));
        assert!(log.contains(&"ioctl:123:4".to_string()));
        assert!(log.contains(&"fsyncdir:1".to_string()));
        assert!(log.contains(&"batch_forget:2".to_string()));
        assert!(log.contains(&"interrupt:999".to_string()));
    }

    #[tokio::test]
    async fn dispatch_async_request_replies_eio_on_handler_panic_and_einval_on_truncated_write() {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let write_end = Arc::new(unsafe { OwnedFd::from_raw_fd(fds[1]) });

        let metrics = Arc::new(FuseV2Metrics::new());
        let pipes = Arc::new(SplicePipePool::new(2, 65_536));
        let caps = Arc::new(make_test_caps());
        let handler = Arc::new(DummyHandler::new(true));

        // 1. Spawn a panicking FUSE_GETATTR task -> PanicReplyGuard MUST write -EIO to fd!
        let sender = FuseReplySender {
            dev_fd: write_end.clone(),
            unique: 777,
            splice_write: false,
            splice_move: false,
            pipes: pipes.clone(),
            metrics: metrics.clone(),
        };
        let hdr = make_hdr(FUSE_GETATTR, 777);
        let body = Bytes::copy_from_slice(struct_as_bytes(&FuseGetattrIn::default()));
        let jh = tokio::spawn(dispatch_async_request(
            hdr,
            body,
            caps.clone(),
            handler.clone(),
            sender,
            metrics.clone(),
        ));
        assert!(jh.await.is_err(), "expected spawned task to catch panic via JoinError");

        let mut raw = [0u8; size_of::<FuseOutHeader>()];
        read_end.read_exact(&mut raw).expect("read panic reply");
        let (out_hdr, _) = read_struct::<FuseOutHeader>(&raw).unwrap();
        assert_eq!(out_hdr.unique, 777);
        assert_eq!(out_hdr.error, -libc::EIO);

        // 2. Truncated FUSE_WRITE body (req.size > available body bytes) MUST reply -EINVAL!
        let sender2 = FuseReplySender {
            dev_fd: write_end.clone(),
            unique: 778,
            splice_write: false,
            splice_move: false,
            pipes,
            metrics: metrics.clone(),
        };
        let write_in = FuseWriteIn {
            fh: 1,
            offset: 0,
            size: 1024, // claims 1024 bytes, but only 4 bytes follow
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let mut trunc_body = Vec::new();
        trunc_body.extend_from_slice(struct_as_bytes(&write_in));
        trunc_body.extend_from_slice(b"1234");
        dispatch_async_request(
            make_hdr(FUSE_WRITE, 778),
            Bytes::from(trunc_body),
            caps,
            handler,
            sender2,
            metrics,
        )
        .await;
        read_end.read_exact(&mut raw).expect("read einval reply");
        let (out_hdr2, _) = read_struct::<FuseOutHeader>(&raw).unwrap();
        assert_eq!(out_hdr2.unique, 778);
        assert_eq!(out_hdr2.error, -libc::EINVAL);
    }

    #[tokio::test]
    async fn inflight_tracker_drains_after_active_guards_drop() {
        let tracker = Arc::new(InflightTracker::new());
        let g1 = tracker.enter();
        let g2 = tracker.enter();
        let done = Arc::new(AtomicU64::new(0));
        let done_c = done.clone();
        let t_c = tracker.clone();
        let waiter = tokio::spawn(async move {
            t_c.drain(Duration::from_secs(2)).await;
            done_c.store(1, Ordering::Release);
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(done.load(Ordering::Acquire), 0);
        drop(g1);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(done.load(Ordering::Acquire), 0);
        drop(g2);
        waiter.await.unwrap();
        assert_eq!(done.load(Ordering::Acquire), 1);
    }

    fn make_seqpacket_pair() -> (Arc<OwnedFd>, OwnedFd) {
        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let a = Arc::new(unsafe { OwnedFd::from_raw_fd(fds[0]) });
        let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let tv = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    b.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&tv as *const libc::timeval).cast::<libc::c_void>(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                )
            },
            0
        );
        (a, b)
    }

    fn send_fuse_frame(peer: RawFd, opcode: u32, unique: u64, nodeid: u64, body: &[u8]) {
        let hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + body.len()) as u32,
            opcode,
            unique,
            nodeid,
            uid: 1000,
            gid: 1000,
            pid: 42,
            total_extlen: 0,
            padding: 0,
        };
        let mut frame = Vec::with_capacity(hdr.len as usize);
        frame.extend_from_slice(struct_as_bytes(&hdr));
        frame.extend_from_slice(body);
        let rc = unsafe { libc::send(peer, frame.as_ptr().cast::<libc::c_void>(), frame.len(), 0) };
        assert_eq!(rc as usize, frame.len());
    }

    fn recv_fuse_reply(peer: RawFd) -> (FuseOutHeader, Vec<u8>) {
        let mut buf = vec![0u8; 4096];
        let n = unsafe { libc::recv(peer, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0) };
        assert!(n >= size_of::<FuseOutHeader>() as isize, "short recv: {n}");
        let n = n as usize;
        let (out_hdr, rest) = read_struct::<FuseOutHeader>(&buf[..n]).unwrap();
        assert_eq!(out_hdr.len as usize, n);
        (out_hdr, rest.to_vec())
    }

    #[tokio::test]
    async fn reader_poll_is_bounded_opt_in_and_interruptible() {
        let metrics = Arc::new(FuseV2Metrics::new());
        let cfg = FuseSessionConfig {
            num_workers: 1,
            io_uring_enabled: false,
            ..Default::default()
        };
        let shared = FuseSession::new(cfg.clone(), metrics.clone());
        assert_eq!(shared.reader_poll_interval(Some("8")), None);
        let mut daemon = FuseSession::for_mount_daemon(cfg, metrics.clone());
        for value in [None, Some(""), Some("0"), Some("-1"), Some("9"), Some("8ms")] {
            assert_eq!(daemon.reader_poll_interval(value), None);
        }
        let interval = daemon.reader_poll_interval(Some("8")).unwrap();
        assert_eq!(interval, Duration::from_micros(8));
        daemon.cfg.num_workers = 2;
        assert_eq!(daemon.reader_poll_interval(Some("8")), None);
        daemon.cfg.num_workers = 1;
        daemon.cfg.io_uring_enabled = true;
        assert_eq!(daemon.reader_poll_interval(Some("8")), None);

        let (dev, peer) = make_seqpacket_pair();
        let fd = dev.as_raw_fd();
        let prev = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(prev & libc::O_NONBLOCK, 0);
        let exit = Arc::new(AtomicBool::new(false));
        let mut budget = ReaderPoll::new(interval);
        // Hold this synthetic window open even if this test gets descheduled.
        let start = Instant::now() + Duration::from_secs(5);
        budget.window = start;
        budget.remaining = Duration::from_nanos(1);
        assert_eq!(budget.allowance(start), Duration::from_nanos(1));
        budget.after_reply(fd, &exit, &metrics);
        assert!(budget.remaining.is_zero());
        budget.after_reply(fd, &exit, &metrics);
        assert_eq!(metrics.reader_poll_budget_skips_total.load(Ordering::Relaxed), 1);
        assert!(budget.allowance(start + Duration::from_millis(9)).is_zero());
        assert_eq!(budget.allowance(start + ReaderPoll::WINDOW), interval);
        assert_eq!(budget.remaining, ReaderPoll::BUDGET);
        budget.after_reply(fd, &AtomicBool::new(true), &metrics);
        assert_eq!(metrics.reader_poll_attempts_total.load(Ordering::Relaxed), 1);

        // Queue a second frame before the worker starts. A readiness
        // hint must leave it untouched, and its error must not start a poll.
        let peer_fd = peer.as_raw_fd();
        send_fuse_frame(peer_fd, FUSE_GETATTR, 1, 1, struct_as_bytes(&FuseGetattrIn::default()));
        send_fuse_frame(peer_fd, FUSE_GETATTR, 2, 1, &[]);
        let tids = Arc::new(Mutex::new(Vec::new()));
        let rt = tokio::runtime::Handle::current();
        let worker = {
            let (dev, metrics, exit, tids) = (dev.clone(), metrics.clone(), exit.clone(), tids.clone());
            std::thread::spawn(move || {
                worker_read_loop_with_poll(
                    dev, 16_384, Arc::new(make_test_caps()), Arc::new(SyncFastPathHandler::new(true)),
                    metrics, Arc::new(SplicePipePool::new(2, 65_536)), rt, Arc::new(AtomicBool::new(false)),
                    Arc::new(InflightTracker::new()), exit, tids, Arc::new(BufPool::new(4)), Some(interval),
                );
            })
        };
        let (ok, _) = recv_fuse_reply(peer_fd);
        let (err, _) = recv_fuse_reply(peer_fd);
        assert_eq!((ok.unique, ok.error), (1, 0));
        assert_eq!((err.unique, err.error), (2, -libc::EINVAL));
        assert_eq!(metrics.reader_poll_active.load(Ordering::Relaxed), 1);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, prev);

        exit.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !worker.is_finished() {
            assert!(Instant::now() < deadline, "reader did not stop on SIGUSR2");
            signal_workers_sigusr2(&tids);
            std::thread::sleep(Duration::from_millis(2));
        }
        worker.join().unwrap();
        let report = metrics.render_prometheus();
        assert!(report.contains("dtfs_fuse_reader_poll_active 0\n"));
        assert!(report.contains("dtfs_fuse_reader_poll_attempts_total 2\n"));
        assert!(report.contains("dtfs_fuse_reader_poll_ready_total 1\n"));
        assert!(report.contains("dtfs_fuse_reader_poll_budget_skips_total 1\n"));
        assert!(metrics.reader_poll_elapsed_ns_total.load(Ordering::Relaxed) > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sigusr2_interrupts_blocking_read_on_force_exit_and_resumes_normal_eintr() {
        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let flags_before = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags_before & libc::O_NONBLOCK, 0, "dev_fd must stay blocking");

        let handler = Arc::new(DummyHandler::new(false));
        let metrics = Arc::new(FuseV2Metrics::new());
        let pipes = Arc::new(SplicePipePool::new(2, 65_536));
        let caps = Arc::new(make_test_caps());
        let destroyed = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InflightTracker::new());
        let force_exit = Arc::new(AtomicBool::new(false));
        let worker_tids: Arc<Mutex<Vec<libc::pthread_t>>> = Arc::new(Mutex::new(Vec::new()));
        let buf_pool = Arc::new(BufPool::new(4));

        let w_dev = dev_fd.clone();
        let w_caps = caps.clone();
        let w_handler = handler.clone();
        let w_metrics = metrics.clone();
        let w_pipes = pipes.clone();
        let w_rt = tokio::runtime::Handle::current();
        let w_destroyed = destroyed.clone();
        let w_inflight = inflight.clone();
        let w_force = force_exit.clone();
        let w_tids = worker_tids.clone();
        let w_pool = buf_pool.clone();

        let jh = std::thread::spawn(move || {
            worker_read_loop(
                w_dev,
                16_384,
                w_caps,
                w_handler,
                w_metrics,
                w_pipes,
                w_rt,
                w_destroyed,
                w_inflight,
                w_force,
                w_tids,
                w_pool,
            );
        });

        // Wait until worker registers its pthread_t and enters blocking libc::read.
        let deadline = Instant::now() + Duration::from_secs(2);
        while worker_tids.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "worker did not register tid");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 1. Spurious SIGUSR2 while force_exit == false -> EINTR -> worker MUST continue!
        assert!(signal_workers_sigusr2(&worker_tids));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            worker_tids.lock().unwrap().len(),
            1,
            "normal EINTR must not terminate worker"
        );

        // Verify worker still serves requests and kept dev_fd strictly blocking.
        send_fuse_frame(
            peer_fd.as_raw_fd(),
            FUSE_GETATTR,
            501,
            1,
            struct_as_bytes(&FuseGetattrIn::default()),
        );
        let (out_hdr, payload) = recv_fuse_reply(peer_fd.as_raw_fd());
        assert_eq!(out_hdr.unique, 501);
        assert_eq!(out_hdr.error, 0);
        assert_eq!(payload.len(), size_of::<FuseAttrOut>());

        let flags_after = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            flags_after & libc::O_NONBLOCK,
            0,
            "worker must never set O_NONBLOCK on dev_fd"
        );

        // 2. Now set force_exit = true and send SIGUSR2 -> worker exits promptly & unregisters tid.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let stop_started = Instant::now();
        force_exit.store(true, Ordering::Release);
        for _ in 0..10 {
            if !signal_workers_sigusr2(&worker_tids) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::task::spawn_blocking(move || jh.join().unwrap())
            .await
            .unwrap();
        assert!(
            stop_started.elapsed() < Duration::from_secs(1),
            "SIGUSR2 force_exit took too long"
        );
        assert!(
            worker_tids.lock().unwrap().is_empty(),
            "WorkerTidGuard must unregister tid before thread exits"
        );
    }

    struct SyncFastPathHandler {
        sync_enabled: AtomicBool,
        sync_calls: AtomicU64,
        async_calls: AtomicU64,
        last_write: Mutex<Vec<u8>>,
    }

    impl SyncFastPathHandler {
        fn new(sync_enabled: bool) -> Self {
            Self {
                sync_enabled: AtomicBool::new(sync_enabled),
                sync_calls: AtomicU64::new(0),
                async_calls: AtomicU64::new(0),
                last_write: Mutex::new(Vec::new()),
            }
        }
    }

    impl FuseHandler for SyncFastPathHandler {
        fn try_getattr_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseGetattrIn,
        ) -> Option<Result<FuseAttrOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            let mut out = FuseAttrOut::default();
            out.attr.size = 4242;
            Some(Ok(out))
        }

        fn getattr(
            &self,
            _ctx: RequestContext,
            _req: FuseGetattrIn,
        ) -> BoxFuture<'_, Result<FuseAttrOut, i32>> {
            Box::pin(async move {
                self.async_calls.fetch_add(1, Ordering::AcqRel);
                let mut out = FuseAttrOut::default();
                out.attr.size = 9999;
                Ok(out)
            })
        }

        fn try_statx_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseStatxIn,
        ) -> Option<Result<FuseStatxOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            let mut out = FuseStatxOut::default();
            out.stat.size = 5353;
            Some(Ok(out))
        }

        fn try_lookup_sync(
            &self,
            _ctx: RequestContext,
            name: &[u8],
        ) -> Option<Result<FuseEntryOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            assert_eq!(name, b"hello.txt");
            Some(Ok(FuseEntryOut {
                nodeid: 99,
                ..Default::default()
            }))
        }

        fn lookup(
            &self,
            _ctx: RequestContext,
            name: Vec<u8>,
        ) -> BoxFuture<'_, Result<FuseEntryOut, i32>> {
            Box::pin(async move {
                self.async_calls.fetch_add(1, Ordering::AcqRel);
                assert_eq!(name, b"async.txt");
                Ok(FuseEntryOut {
                    nodeid: 199,
                    ..Default::default()
                })
            })
        }

        fn try_open_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseOpenIn,
        ) -> Option<Result<FuseOpenOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(FuseOpenOut {
                fh: 7001,
                open_flags: 0,
                backing_id: 0,
            }))
        }

        fn try_flush_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseFlushIn,
        ) -> Option<Result<(), i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(()))
        }

        fn try_release_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseReleaseIn,
        ) -> Option<Result<(), i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(()))
        }

        fn try_getxattr_sync(
            &self,
            _ctx: RequestContext,
            name: &[u8],
            size: u32,
        ) -> Option<Result<XattrReply, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            assert_eq!(name, b"user.sha256");
            if size == 0 {
                Some(Ok(XattrReply::Size(5)))
            } else {
                Some(Ok(XattrReply::Data(b"xval!".to_vec())))
            }
        }

        fn try_access_sync(
            &self,
            _ctx: RequestContext,
            req: FuseAccessIn,
        ) -> Option<Result<(), i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            if req.mask == 0xdead {
                Some(Err(libc::EACCES))
            } else {
                Some(Ok(()))
            }
        }

        fn try_readlink_sync(&self, _ctx: RequestContext) -> Option<Result<Vec<u8>, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(b"/target/path".to_vec()))
        }

        fn try_ioctl_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseIoctlIn,
        ) -> Option<Result<IoctlReply, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(IoctlReply {
                result: 11,
                data: b"io".to_vec(),
            }))
        }

        fn try_setattr_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseSetattrIn,
        ) -> Option<Result<FuseAttrOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            let mut out = FuseAttrOut::default();
            out.attr.size = 8181;
            Some(Ok(out))
        }

        fn try_opendir_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseOpenIn,
        ) -> Option<Result<FuseOpenOut, i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(FuseOpenOut {
                fh: 8002,
                open_flags: 0,
                backing_id: 0,
            }))
        }

        fn try_releasedir_sync(
            &self,
            _ctx: RequestContext,
            _req: FuseReleaseIn,
        ) -> Option<Result<(), i32>> {
            if !self.sync_enabled.load(Ordering::Acquire) {
                return None;
            }
            self.sync_calls.fetch_add(1, Ordering::AcqRel);
            Some(Ok(()))
        }

        fn write(
            &self,
            _ctx: RequestContext,
            _req: FuseWriteIn,
            data: Bytes,
        ) -> BoxFuture<'_, Result<u32, i32>> {
            Box::pin(async move {
                *self.last_write.lock().unwrap() = data.to_vec();
                Ok(data.len() as u32)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inline_sync_fast_path_dispatches_all_13_opcodes_records_metrics_and_falls_back_on_none() {
        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let handler = Arc::new(SyncFastPathHandler::new(true));
        let metrics = Arc::new(FuseV2Metrics::new());
        let pipes = Arc::new(SplicePipePool::new(2, 65_536));
        let caps = Arc::new(make_test_caps());
        let destroyed = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InflightTracker::new());
        let force_exit = Arc::new(AtomicBool::new(false));
        let worker_tids: Arc<Mutex<Vec<libc::pthread_t>>> = Arc::new(Mutex::new(Vec::new()));
        let buf_pool = Arc::new(BufPool::new(4));

        let w_dev = dev_fd.clone();
        let w_caps = caps.clone();
        let w_handler = handler.clone();
        let w_metrics = metrics.clone();
        let w_pipes = pipes.clone();
        let w_rt = tokio::runtime::Handle::current();
        let w_destroyed = destroyed.clone();
        let w_inflight = inflight.clone();
        let w_force = force_exit.clone();
        let w_tids = worker_tids.clone();
        let w_pool = buf_pool.clone();

        let jh = std::thread::spawn(move || {
            worker_read_loop(
                w_dev,
                32_768,
                w_caps,
                w_handler,
                w_metrics,
                w_pipes,
                w_rt,
                w_destroyed,
                w_inflight,
                w_force,
                w_tids,
                w_pool,
            );
        });

        let p = peer_fd.as_raw_fd();

        // 1. FUSE_GETATTR
        send_fuse_frame(p, FUSE_GETATTR, 1, 1, struct_as_bytes(&FuseGetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (1, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 4242);

        // 2. FUSE_STATX
        send_fuse_frame(p, FUSE_STATX, 2, 1, struct_as_bytes(&FuseStatxIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (2, 0));
        assert_eq!(read_struct::<FuseStatxOut>(&body).unwrap().0.stat.size, 5353);

        // 3. FUSE_LOOKUP
        send_fuse_frame(p, FUSE_LOOKUP, 3, 1, b"hello.txt\0");
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (3, 0));
        assert_eq!(read_struct::<FuseEntryOut>(&body).unwrap().0.nodeid, 99);

        // 4. FUSE_OPEN
        send_fuse_frame(p, FUSE_OPEN, 4, 99, struct_as_bytes(&FuseOpenIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (4, 0));
        assert_eq!(read_struct::<FuseOpenOut>(&body).unwrap().0.fh, 7001);

        // 5. FUSE_FLUSH
        send_fuse_frame(p, FUSE_FLUSH, 5, 99, struct_as_bytes(&FuseFlushIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error, body.len()), (5, 0, 0));

        // 6. FUSE_RELEASE
        send_fuse_frame(p, FUSE_RELEASE, 6, 99, struct_as_bytes(&FuseReleaseIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error, body.len()), (6, 0, 0));

        // 7a. FUSE_GETXATTR (size=0)
        let mut gx0 = struct_as_bytes(&FuseGetxattrIn { size: 0, padding: 0 }).to_vec();
        gx0.extend_from_slice(b"user.sha256\0");
        send_fuse_frame(p, FUSE_GETXATTR, 7, 99, &gx0);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (7, 0));
        assert_eq!(read_struct::<FuseGetxattrOut>(&body).unwrap().0.size, 5);

        // 7b. FUSE_GETXATTR (size=16)
        let mut gx1 = struct_as_bytes(&FuseGetxattrIn { size: 16, padding: 0 }).to_vec();
        gx1.extend_from_slice(b"user.sha256\0");
        send_fuse_frame(p, FUSE_GETXATTR, 8, 99, &gx1);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (8, 0));
        assert_eq!(body, b"xval!");

        // 8a. FUSE_ACCESS (ok) & 8b (error)
        send_fuse_frame(
            p,
            FUSE_ACCESS,
            9,
            99,
            struct_as_bytes(&FuseAccessIn { mask: 0, padding: 0 }),
        );
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (9, 0));
        send_fuse_frame(
            p,
            FUSE_ACCESS,
            10,
            99,
            struct_as_bytes(&FuseAccessIn {
                mask: 0xdead,
                padding: 0,
            }),
        );
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (10, -libc::EACCES));

        // 9. FUSE_READLINK
        send_fuse_frame(p, FUSE_READLINK, 11, 99, &[]);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (11, 0));
        assert_eq!(body, b"/target/path");

        // 10. FUSE_IOCTL
        send_fuse_frame(p, FUSE_IOCTL, 12, 99, struct_as_bytes(&FuseIoctlIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (12, 0));
        let (ioc_out, ioc_tail) = read_struct::<FuseIoctlOut>(&body).unwrap();
        assert_eq!(ioc_out.result, 11);
        assert_eq!(ioc_tail, b"io");

        // 11. FUSE_SETATTR
        send_fuse_frame(p, FUSE_SETATTR, 13, 99, struct_as_bytes(&FuseSetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (13, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 8181);

        // 12. FUSE_OPENDIR
        send_fuse_frame(p, FUSE_OPENDIR, 14, 1, struct_as_bytes(&FuseOpenIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (14, 0));
        assert_eq!(read_struct::<FuseOpenOut>(&body).unwrap().0.fh, 8002);

        // 13. FUSE_RELEASEDIR
        send_fuse_frame(
            p,
            FUSE_RELEASEDIR,
            15,
            1,
            struct_as_bytes(&FuseReleaseIn::default()),
        );
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (15, 0));

        assert_eq!(handler.sync_calls.load(Ordering::Acquire), 15);
        assert_eq!(handler.async_calls.load(Ordering::Acquire), 0);
        assert_eq!(metrics.op_count(FUSE_GETATTR), 1);
        assert_eq!(metrics.op_count(FUSE_STATX), 1);
        assert_eq!(metrics.op_count(FUSE_LOOKUP), 1);
        assert_eq!(metrics.op_count(FUSE_OPEN), 1);
        assert_eq!(metrics.op_count(FUSE_FLUSH), 1);
        assert_eq!(metrics.op_count(FUSE_RELEASE), 1);
        assert_eq!(metrics.op_count(FUSE_GETXATTR), 2);
        assert_eq!(metrics.op_count(FUSE_ACCESS), 2);
        assert_eq!(metrics.op_count(FUSE_READLINK), 1);
        assert_eq!(metrics.op_count(FUSE_IOCTL), 1);
        assert_eq!(metrics.op_count(FUSE_SETATTR), 1);
        assert_eq!(metrics.op_count(FUSE_OPENDIR), 1);
        assert_eq!(metrics.op_count(FUSE_RELEASEDIR), 1);

        // Disable sync fast path -> MUST fall back seamlessly to async methods!
        handler.sync_enabled.store(false, Ordering::Release);
        send_fuse_frame(p, FUSE_GETATTR, 16, 1, struct_as_bytes(&FuseGetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (16, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 9999);

        send_fuse_frame(p, FUSE_LOOKUP, 17, 1, b"async.txt\0");
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (17, 0));
        assert_eq!(read_struct::<FuseEntryOut>(&body).unwrap().0.nodeid, 199);

        assert_eq!(handler.async_calls.load(Ordering::Acquire), 2);
        assert_eq!(metrics.op_count(FUSE_GETATTR), 2);
        assert_eq!(metrics.op_count(FUSE_LOOKUP), 2);

        // Large async FUSE_WRITE (> 8 KiB) exercises zero-copy PooledFrame + BufPool recycle!
        let payload: Vec<u8> = (0..12_000usize).map(|i| (i % 251) as u8).collect();
        let write_in = FuseWriteIn {
            fh: 7001,
            offset: 0,
            size: payload.len() as u32,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let mut write_body = struct_as_bytes(&write_in).to_vec();
        write_body.extend_from_slice(&payload);
        send_fuse_frame(p, FUSE_WRITE, 18, 99, &write_body);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (18, 0));
        assert_eq!(read_struct::<FuseWriteOut>(&body).unwrap().0.size, 12_000);
        assert_eq!(*handler.last_write.lock().unwrap(), payload);

        // Wait briefly for spawned async task to drop PooledFrame back into buf_pool.
        let deadline = Instant::now() + Duration::from_secs(1);
        while buf_pool.len() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            buf_pool.len() >= 1,
            "large FUSE_WRITE PooledFrame must recycle back to BufPool on drop"
        );

        force_exit.store(true, Ordering::Release);
        for _ in 0..10 {
            if !signal_workers_sigusr2(&worker_tids) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::task::spawn_blocking(move || jh.join().unwrap())
            .await
            .unwrap();
    }

    #[test]
    fn buf_pool_recycles_large_pooled_frames_and_enforces_max_cap() {
        let pool = Arc::new(BufPool::new(2));
        assert_eq!(pool.len(), 0);

        let mut b1 = pool.acquire(16_384);
        let ptr1 = b1.as_ptr() as usize;
        for (idx, slot) in b1[40..10_040].iter_mut().enumerate() {
            *slot = (idx % 251) as u8;
        }

        let raw = Bytes::from_owner(PooledFrame {
            buf: Some(b1),
            len: 10_040,
            pool: Arc::clone(&pool),
        });
        let sliced = raw.slice(40..10_040);
        let cloned = sliced.clone();
        drop(raw);
        assert_eq!(sliced.len(), 10_000);
        assert_eq!(sliced[0], 0);
        assert_eq!(sliced[9_999], (9_999 % 251) as u8);
        assert_eq!(pool.len(), 0, "buffer must stay owned while slices live");

        drop(sliced);
        assert_eq!(pool.len(), 0, "buffer must stay owned while clones live");
        drop(cloned);
        assert_eq!(pool.len(), 1, "buffer must recycle on final Bytes drop");

        // Re-acquiring must hand back the exact same underlying Vec allocation (zero mmap churn).
        let reused = pool.acquire(16_384);
        assert_eq!(reused.as_ptr() as usize, ptr1);
        assert_eq!(pool.len(), 0);

        // Dropping 3 frames into a max_bufs=2 pool must retain at most 2 buffers.
        let b2 = pool.acquire(16_384);
        let b3 = pool.acquire(16_384);
        let f1 = Bytes::from_owner(PooledFrame {
            buf: Some(reused),
            len: 16_384,
            pool: Arc::clone(&pool),
        });
        let f2 = Bytes::from_owner(PooledFrame {
            buf: Some(b2),
            len: 16_384,
            pool: Arc::clone(&pool),
        });
        let f3 = Bytes::from_owner(PooledFrame {
            buf: Some(b3),
            len: 16_384,
            pool: Arc::clone(&pool),
        });
        drop(f1);
        drop(f2);
        drop(f3);
        assert_eq!(pool.len(), 2, "BufPool must enforce max_bufs cap");
    }

    #[test]
    fn dev_fuse_uring_abi_sizes_offsets_setup_and_single_syscall_batch_roundtrip() {
        use std::mem::{offset_of, size_of};

        // 1. Exact Linux `<linux/io_uring.h>` 64-byte SQE / 16-byte CQE layout assertions.
        assert_eq!(size_of::<IoUringSqe64>(), 64);
        assert_eq!(size_of::<IoUringCqe16>(), 16);
        assert_eq!(offset_of!(IoUringSqe64, opcode), 0);
        assert_eq!(offset_of!(IoUringSqe64, flags), 1);
        assert_eq!(offset_of!(IoUringSqe64, ioprio), 2);
        assert_eq!(offset_of!(IoUringSqe64, fd), 4);
        assert_eq!(offset_of!(IoUringSqe64, off), 8);
        assert_eq!(offset_of!(IoUringSqe64, addr), 16);
        assert_eq!(offset_of!(IoUringSqe64, len), 24);
        assert_eq!(offset_of!(IoUringSqe64, op_flags), 28);
        assert_eq!(offset_of!(IoUringSqe64, user_data), 32);
        assert_eq!(offset_of!(IoUringSqe64, buf_index), 40);
        assert_eq!(offset_of!(IoUringSqe64, personality), 42);
        assert_eq!(offset_of!(IoUringSqe64, splice_fd_in), 44);
        assert_eq!(offset_of!(IoUringSqe64, addr3), 48);
        assert_eq!(offset_of!(IoUringSqe64, pad2), 56);
        assert_eq!(offset_of!(IoUringCqe16, user_data), 0);
        assert_eq!(offset_of!(IoUringCqe16, res), 8);
        assert_eq!(offset_of!(IoUringCqe16, flags), 12);
        assert_eq!(IORING_OP_POLL_ADD, 6);
        assert_eq!(IORING_OP_READ, 22);
        assert_eq!(IORING_OP_WRITE, 23);
        assert_eq!(EPOLLEXCLUSIVE_MASK, 1u32 << 28);

        // 2. Setup ring with O_NONBLOCK set BEFORE IORING_REGISTER_FILES (so FFS_NOWAIT is captured)
        //    and SINGLE_ISSUER | COOP_TASKRUN | DEFER_TASKRUN + fixed files.
        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let wake_efd = Arc::new(create_wake_eventfd().expect("eventfd"));
        let mut read_buf = vec![0u8; 4096];
        let preferred = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN | IORING_SETUP_DEFER_TASKRUN;
        let mut probe = IoUringParams { flags: preferred, ..Default::default() };
        // Probe and close one empty ring before allocating the ring under test.
        let probe_fd = unsafe { sys_io_uring_setup(DEV_FUSE_URING_ENTRIES, &mut probe) };
        if probe_fd >= 0 {
            drop(unsafe { OwnedFd::from_raw_fd(probe_fd) });
        }
        let mut ring = match try_init_dev_fuse_uring(dev_fd.as_raw_fd(), wake_efd.as_raw_fd()) {
            Ok(r) => r,
            Err(libc::ENOSYS) | Err(libc::EPERM) | Err(libc::EOPNOTSUPP) => {
                assert!(std::env::var_os("DTFS_REQUIRE_DEV_URING").is_none(),
                        "this test venue requires successful ring setup");
                return;
            }
            Err(e) => panic!("try_init_dev_fuse_uring unexpected errno={e}"),
        };
        if probe_fd >= 0 {
            assert_eq!(ring.setup_flags, preferred, "use the supported task-run flags");
        } else {
            assert_eq!(ring.setup_flags & !preferred, 0, "unexpected setup flags");
        }
        let fd_flags = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(
            fd_flags & libc::O_NONBLOCK,
            0,
            "try_init_dev_fuse_uring must set O_NONBLOCK before IORING_REGISTER_FILES"
        );

        // 3. Single-syscall batched `IORING_OP_WRITE` + `POLL_ADD(EPOLLEXCLUSIVE, IO_LINK)` + `READ` round-trip.
        let mut pending = 0u32;
        ring.push_wake_poll(&mut pending).unwrap();
        unsafe { ring.push_dev_poll_and_read(read_buf.as_mut_ptr(), read_buf.len(), &mut pending) }
            .unwrap();
        assert_eq!(pending, 3);

        let req1 = b"req-one";
        let rc = unsafe {
            libc::send(
                peer_fd.as_raw_fd(),
                req1.as_ptr().cast::<libc::c_void>(),
                req1.len(),
                0,
            )
        };
        assert_eq!(rc as usize, req1.len());

        let (submitted, completions) = batch_completions(&mut ring, pending, 1);
        pending = pending.saturating_sub(submitted);
        assert_eq!(pending, 0);
        let cqe1 = &completions[0];
        assert_eq!(cqe1.user_data, TAG_READ);
        assert_eq!(cqe1.res as usize, req1.len());
        assert_eq!(&read_buf[..req1.len()], req1);

        // Now batch reply #1 WRITE(slot=0) + POLL_ADD + READ (3 SQEs in ONE io_uring_enter!).
        let rep1 = b"reply-one";
        let req2 = b"req-two";
        unsafe { ring.push_dev_write_slot(0, rep1, &mut pending) }.unwrap();
        unsafe { ring.push_dev_poll_and_read(read_buf.as_mut_ptr(), read_buf.len(), &mut pending) }
            .unwrap();
        assert_eq!(pending, 3);

        let rc2 = unsafe {
            libc::send(
                peer_fd.as_raw_fd(),
                req2.as_ptr().cast::<libc::c_void>(),
                req2.len(),
                0,
            )
        };
        assert_eq!(rc2 as usize, req2.len());

        let (submitted2, completions) = batch_completions(&mut ring, pending, 2);
        pending = pending.saturating_sub(submitted2);
        assert_eq!(pending, 0);

        // Peer MUST have received rep1 from the batched IORING_OP_WRITE!
        let mut peer_rx = [0u8; 64];
        let prc = unsafe {
            libc::recv(
                peer_fd.as_raw_fd(),
                peer_rx.as_mut_ptr().cast::<libc::c_void>(),
                peer_rx.len(),
                0,
            )
        };
        assert_eq!(prc as usize, rep1.len());
        assert_eq!(&peer_rx[..rep1.len()], rep1);

        // Collect both the explicit reply-slot completion and the read.
        let mut saw_reply_slot0 = false;
        let mut saw_read2 = false;
        for cqe in completions {
            if let Some(slot) = reply_slot_from_tag(cqe.user_data) {
                assert_eq!(slot, 0);
                assert_eq!(cqe.res as usize, rep1.len());
                saw_reply_slot0 = true;
            } else if cqe.user_data == TAG_READ {
                assert_eq!(cqe.res as usize, req2.len());
                assert_eq!(&read_buf[..req2.len()], req2);
                saw_read2 = true;
            } else {
                panic!("unexpected CQE user_data={}", cqe.user_data);
            }
        }
        assert!(saw_reply_slot0, "explicit TAG_REPLY CQE must be delivered (no CQE_SKIP_SUCCESS)");
        assert!(saw_read2, "second TAG_READ CQE must arrive in the same io_uring_enter call");

        // 4. Instant wake_eventfd shutdown interruption on an idle ring!
        unsafe { ring.push_dev_poll_and_read(read_buf.as_mut_ptr(), read_buf.len(), &mut pending) }
            .unwrap();
        let wake_clone = Arc::clone(&wake_efd);
        let waker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            signal_wake_eventfd(wake_clone.as_raw_fd());
        });
        let started = Instant::now();
        let _ = ring.submit_and_wait(pending, 1).unwrap();
        let cqe_wake = ring.pop_cqe().expect("TAG_WAKE CQE");
        assert_eq!(cqe_wake.user_data, TAG_WAKE);
        assert!(cqe_wake.res > 0, "wake_efd POLL_ADD must return EPOLLIN");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "wake_eventfd must interrupt io_uring_enter immediately"
        );
        assert_ne!(ring.outstanding & worker_op_bit(TAG_READ), 0);
        ring.retire().expect("consume all original CQEs");
        assert_eq!(ring.outstanding, 0);
        eprintln!("classic-ring ordinary batch verified submitted=3 wake=1 outstanding=0 peak={} operation_bound={} setup_flags={:#x}",
                  ring.peak_outstanding, WORKER_TAGS.len(), ring.setup_flags);
        drop(ring);
        waker.join().unwrap();
    }

    #[test]
    fn dev_fuse_uring_epollexclusive_wakes_exactly_one_of_eight_rings_and_shared_wake_efd_wakes_all()
    {
        use std::sync::Barrier;

        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let pipe_r = Arc::new(unsafe { OwnedFd::from_raw_fd(fds[0]) });
        let pipe_w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let wake_efd = Arc::new(create_wake_eventfd().expect("eventfd"));

        // Quick probe for io_uring availability (handles seccomp / io_uring_disabled=2).
        match DevFuseUring::new(pipe_r.as_raw_fd(), wake_efd.as_raw_fd()) {
            Ok(probe_ring) => drop(probe_ring),
            Err(libc::ENOSYS) | Err(libc::EPERM) | Err(libc::EOPNOTSUPP) => return,
            Err(e) => panic!("DevFuseUring probe unexpected errno={e}"),
        }

        const N_RINGS: usize = 8;
        let barrier = Arc::new(Barrier::new(N_RINGS + 1));
        let stop = Arc::new(AtomicBool::new(false));
        let byte_read_count = Arc::new(AtomicUsize::new(0));
        let read_cqe_woke_count = Arc::new(AtomicUsize::new(0));
        let eagain_count = Arc::new(AtomicUsize::new(0));
        let wake_exits = Arc::new(AtomicUsize::new(0));

        let mut joins = Vec::with_capacity(N_RINGS);
        for _ in 0..N_RINGS {
            let pr = Arc::clone(&pipe_r);
            let we = Arc::clone(&wake_efd);
            let bar = Arc::clone(&barrier);
            let st = Arc::clone(&stop);
            let brc = Arc::clone(&byte_read_count);
            let rwc = Arc::clone(&read_cqe_woke_count);
            let eac = Arc::clone(&eagain_count);
            let wex = Arc::clone(&wake_exits);

            joins.push(std::thread::spawn(move || {
                let mut buf = [0u8; 16];
                let mut ring = DevFuseUring::new(pr.as_raw_fd(), we.as_raw_fd()).unwrap();
                let mut pending = 0u32;
                ring.push_wake_poll(&mut pending).unwrap();
                unsafe { ring.push_dev_poll_and_read(buf.as_mut_ptr(), 1, &mut pending) }
                    .unwrap();
                // Synchronously submit POLL_ADD(EPOLLIN | EPOLLEXCLUSIVE) into pipe waitqueue
                // BEFORE crossing the barrier so all 8 waiters are guaranteed registered!
                let submitted = ring.submit_and_wait(pending, 0).unwrap();
                assert_eq!(submitted, 3);

                bar.wait();

                loop {
                    match ring.submit_and_wait(0, 1) {
                        Ok(_) => {}
                        Err(libc::EINTR) | Err(libc::EAGAIN) => continue,
                        Err(e) => panic!("submit_and_wait failed: {e}"),
                    }
                    let mut done = false;
                    while let Some(cqe) = ring.pop_cqe() {
                        match cqe.user_data {
                            TAG_WAKE => {
                                if st.load(Ordering::Acquire) {
                                    wex.fetch_add(1, Ordering::AcqRel);
                                    done = true;
                                    break;
                                }
                            }
                            TAG_READ => {
                                rwc.fetch_add(1, Ordering::AcqRel);
                                if cqe.res == 1 {
                                    assert_eq!(buf[0], 0x5A);
                                    brc.fetch_add(1, Ordering::AcqRel);
                                    done = true;
                                    break;
                                } else if cqe.res == -libc::EAGAIN {
                                    eac.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                            _ => {}
                        }
                    }
                    if done {
                        break;
                    }
                }
                drop(ring);
            }));
        }

        // Release all 8 rings into `submit_and_wait(0, 1)` simultaneously.
        barrier.wait();
        std::thread::sleep(Duration::from_millis(20));

        // Write EXACTLY 1 byte -> EPOLLEXCLUSIVE MUST wake EXACTLY 1 of 8 rings!
        let byte = [0x5Au8; 1];
        assert_eq!(
            unsafe { libc::write(pipe_w.as_raw_fd(), byte.as_ptr().cast::<libc::c_void>(), 1) },
            1
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while byte_read_count.load(Ordering::Acquire) < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
        // Let any potential thundering-herd wakeups settle before asserting.
        std::thread::sleep(Duration::from_millis(50));

        assert_eq!(byte_read_count.load(Ordering::Acquire), 1);
        assert_eq!(
            read_cqe_woke_count.load(Ordering::Acquire),
            1,
            "EPOLLIN | EPOLLEXCLUSIVE must wake exactly 1/8 rings (zero thundering herd)"
        );
        assert_eq!(
            eagain_count.load(Ordering::Acquire),
            0,
            "zero other rings should suffer spurious EAGAIN wakeups"
        );

        // One single write to shared `wake_efd` MUST wake ALL 7 remaining sleeping rings!
        let shutdown_start = Instant::now();
        stop.store(true, Ordering::Release);
        signal_wake_eventfd(wake_efd.as_raw_fd());

        for jh in joins {
            jh.join().unwrap();
        }
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(1),
            "shared wake_efd must wake all sleeping rings immediately"
        );
        assert_eq!(wake_exits.load(Ordering::Acquire), N_RINGS - 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_uring_dev_fuse_loop_dispatches_all_13_sync_ops_async_pooled_write_and_wake_efd_shutdown(
    ) {
        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let wake_efd = Arc::new(create_wake_eventfd().expect("eventfd"));
        let handler = Arc::new(SyncFastPathHandler::new(true));
        let metrics = Arc::new(FuseV2Metrics::new());
        let pipes = Arc::new(SplicePipePool::new(2, 65_536));
        let caps = Arc::new(make_test_caps());
        let destroyed = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InflightTracker::new());
        let force_exit = Arc::new(AtomicBool::new(false));
        let buf_pool = Arc::new(BufPool::new(4));

        // Probe io_uring availability first (handles restricted seccomp cleanly).
        match DevFuseUring::new(dev_fd.as_raw_fd(), wake_efd.as_raw_fd()) {
            Ok(probe) => drop(probe),
            Err(libc::ENOSYS) | Err(libc::EPERM) | Err(libc::EOPNOTSUPP) => return,
            Err(e) => panic!("DevFuseUring probe failed: {e}"),
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let w_dev = dev_fd.clone();
        let w_wake = wake_efd.clone();
        let w_caps = caps.clone();
        let w_handler = handler.clone();
        let w_metrics = metrics.clone();
        let w_pipes = pipes.clone();
        let w_rt = tokio::runtime::Handle::current();
        let w_destroyed = destroyed.clone();
        let w_inflight = inflight.clone();
        let w_force = force_exit.clone();
        let w_pool = buf_pool.clone();

        let jh = std::thread::spawn(move || {
            let ring =
                try_init_dev_fuse_uring(w_dev.as_raw_fd(), w_wake.as_raw_fd()).unwrap();
            let _ = ready_tx.send(());
            worker_uring_dev_fuse_loop(
                ring,
                w_dev,
                w_wake,
                32_768,
                w_caps,
                w_handler,
                w_metrics,
                w_pipes,
                w_rt,
                w_destroyed,
                w_inflight,
                w_force,
                w_pool,
            );
        });
        ready_rx.recv().unwrap();

        let flags = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(
            flags & libc::O_NONBLOCK,
            0,
            "DevFuseUring worker must set O_NONBLOCK on dev_fd"
        );

        let p = peer_fd.as_raw_fd();

        // Exercise all 13 inline sync opcodes (10 batched via IORING_OP_WRITE + 3 checked-write).
        send_fuse_frame(p, FUSE_GETATTR, 1, 1, struct_as_bytes(&FuseGetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (1, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 4242);

        send_fuse_frame(p, FUSE_STATX, 2, 1, struct_as_bytes(&FuseStatxIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (2, 0));
        assert_eq!(read_struct::<FuseStatxOut>(&body).unwrap().0.stat.size, 5353);

        send_fuse_frame(p, FUSE_LOOKUP, 3, 1, b"hello.txt\0");
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (3, 0));
        assert_eq!(read_struct::<FuseEntryOut>(&body).unwrap().0.nodeid, 99);

        send_fuse_frame(p, FUSE_OPEN, 4, 99, struct_as_bytes(&FuseOpenIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (4, 0));
        assert_eq!(read_struct::<FuseOpenOut>(&body).unwrap().0.fh, 7001);

        send_fuse_frame(p, FUSE_FLUSH, 5, 99, struct_as_bytes(&FuseFlushIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error, body.len()), (5, 0, 0));

        send_fuse_frame(p, FUSE_RELEASE, 6, 99, struct_as_bytes(&FuseReleaseIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error, body.len()), (6, 0, 0));

        let mut gx0 = struct_as_bytes(&FuseGetxattrIn { size: 0, padding: 0 }).to_vec();
        gx0.extend_from_slice(b"user.sha256\0");
        send_fuse_frame(p, FUSE_GETXATTR, 7, 99, &gx0);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (7, 0));
        assert_eq!(read_struct::<FuseGetxattrOut>(&body).unwrap().0.size, 5);

        let mut gx1 = struct_as_bytes(&FuseGetxattrIn { size: 16, padding: 0 }).to_vec();
        gx1.extend_from_slice(b"user.sha256\0");
        send_fuse_frame(p, FUSE_GETXATTR, 8, 99, &gx1);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (8, 0));
        assert_eq!(body, b"xval!");

        send_fuse_frame(
            p,
            FUSE_ACCESS,
            9,
            99,
            struct_as_bytes(&FuseAccessIn { mask: 0, padding: 0 }),
        );
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (9, 0));

        send_fuse_frame(
            p,
            FUSE_ACCESS,
            10,
            99,
            struct_as_bytes(&FuseAccessIn {
                mask: 0xdead,
                padding: 0,
            }),
        );
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (10, -libc::EACCES));

        send_fuse_frame(p, FUSE_READLINK, 11, 99, &[]);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (11, 0));
        assert_eq!(body, b"/target/path");

        send_fuse_frame(p, FUSE_IOCTL, 12, 99, struct_as_bytes(&FuseIoctlIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (12, 0));
        let (ioc_out, ioc_tail) = read_struct::<FuseIoctlOut>(&body).unwrap();
        assert_eq!(ioc_out.result, 11);
        assert_eq!(ioc_tail, b"io");

        send_fuse_frame(p, FUSE_SETATTR, 13, 99, struct_as_bytes(&FuseSetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (13, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 8181);

        send_fuse_frame(p, FUSE_OPENDIR, 14, 1, struct_as_bytes(&FuseOpenIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (14, 0));
        assert_eq!(read_struct::<FuseOpenOut>(&body).unwrap().0.fh, 8002);

        send_fuse_frame(p, FUSE_RELEASEDIR, 15, 1, struct_as_bytes(&FuseReleaseIn::default()));
        let (hdr, _) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (15, 0));

        assert_eq!(handler.sync_calls.load(Ordering::Acquire), 15);
        assert_eq!(handler.async_calls.load(Ordering::Acquire), 0);

        // Disable sync fast path -> async fallback + large >8 KiB PooledFrame write!
        handler.sync_enabled.store(false, Ordering::Release);
        send_fuse_frame(p, FUSE_GETATTR, 16, 1, struct_as_bytes(&FuseGetattrIn::default()));
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (16, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&body).unwrap().0.attr.size, 9999);

        let payload: Vec<u8> = (0..12_000usize).map(|i| (i % 251) as u8).collect();
        let write_in = FuseWriteIn {
            fh: 7001,
            offset: 0,
            size: payload.len() as u32,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let mut write_body = struct_as_bytes(&write_in).to_vec();
        write_body.extend_from_slice(&payload);
        send_fuse_frame(p, FUSE_WRITE, 17, 99, &write_body);
        let (hdr, body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (17, 0));
        assert_eq!(read_struct::<FuseWriteOut>(&body).unwrap().0.size, 12_000);
        assert_eq!(*handler.last_write.lock().unwrap(), payload);

        let deadline = Instant::now() + Duration::from_secs(1);
        while buf_pool.len() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            buf_pool.len() >= 1,
            "large FUSE_WRITE PooledFrame must recycle back to BufPool"
        );

        // Shutdown purely via `force_exit` + `wake_efd` (zero SIGUSR2!).
        let stop_started = Instant::now();
        force_exit.store(true, Ordering::Release);
        signal_wake_eventfd(wake_efd.as_raw_fd());
        tokio::task::spawn_blocking(move || jh.join().unwrap())
            .await
            .unwrap();
        assert!(
            stop_started.elapsed() < Duration::from_secs(1),
            "DevFuseUring worker must exit immediately on wake_efd signal"
        );
    }

    #[test]
    fn buf_pool_default_sizing_and_uninit_capacity_acquire() {
        assert_eq!(
            DEFAULT_BUF_POOL_MAX, 48,
            "DEFAULT_BUF_POOL_MAX must stay bounded to 48 (~48 MiB) now that FUSE_WRITE runs inline"
        );
        assert_eq!(recommended_buf_pool_max(128, 16), 48);
        assert_eq!(recommended_buf_pool_max(64, 4), 48);
        assert_eq!(recommended_buf_pool_max(256, 32), 48);
        assert_eq!(recommended_buf_pool_max(8, 4), 16);

        let pool = BufPool::new(4);
        let mut buf = pool.acquire_capacity(65_536);
        assert_eq!(
            buf.len(),
            0,
            "acquire_capacity must not zero-fill unused tail pages"
        );
        assert!(buf.capacity() >= 65_536);
        let orig_ptr = buf.as_ptr() as usize;
        buf.extend_from_slice(b"hdr");
        pool.release(buf);
        assert_eq!(pool.len(), 1);

        let reused = pool.acquire_capacity(65_536);
        assert_eq!(reused.len(), 0);
        assert!(reused.capacity() >= 65_536);
        assert_eq!(
            reused.as_ptr() as usize,
            orig_ptr,
            "acquire_capacity must reuse pooled allocation without realloc/zero-fill"
        );
    }

    #[test]
    fn dev_fuse_uring_reply_slot_picker_never_reuses_inflight_slots() {
        let mut cursor = 0usize;
        let mut mask = 0u8;
        let mut picked = Vec::new();
        for _ in 0..DEV_FUSE_REPLY_SLOTS {
            let slot = pick_free_reply_slot(mask, &mut cursor).expect("slot available");
            assert_eq!(mask & (1u8 << slot), 0, "must never pick an in-flight slot");
            mask |= 1u8 << slot;
            picked.push(slot);
        }
        assert_eq!(picked.len(), DEV_FUSE_REPLY_SLOTS);
        assert_eq!(mask, u8::MAX);
        assert_eq!(
            pick_free_reply_slot(mask, &mut cursor),
            None,
            "full ring must signal caller to use synchronous fallback buffer"
        );

        // Complete slot 3 only -> picker MUST return slot 3 and nothing else.
        assert_eq!(reply_slot_from_tag(TAG_REPLY_BASE + 3), Some(3));
        assert_eq!(reply_slot_from_tag(TAG_READ), None);
        assert_eq!(
            reply_slot_from_tag(TAG_REPLY_BASE + DEV_FUSE_REPLY_SLOTS as u64),
            None
        );
        mask &= !(1u8 << 3);
        assert_eq!(pick_free_reply_slot(mask, &mut cursor), Some(3));
    }

    #[test]
    fn try_init_dev_fuse_uring_sets_nonblocking_before_register_and_restores_on_error() {
        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let before = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(before & libc::O_NONBLOCK, 0);

        // Failure path (invalid wake_fd = -2; note -1 is sparse IORING_REGISTER_FILES slot):
        // must return Err AND restore blocking mode!
        assert_eq!(
            try_init_dev_fuse_uring(dev_fd.as_raw_fd(), -2).err(),
            Some(libc::EBADF)
        );
        let after_err = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            after_err & libc::O_NONBLOCK,
            0,
            "failed DevFuseUring setup must restore blocking mode before worker_read_loop fallback"
        );

        // Success path: sets O_NONBLOCK BEFORE IORING_REGISTER_FILES so FFS_NOWAIT is active.
        let wake_efd = create_wake_eventfd().expect("eventfd");
        let mut buf = [0u8; 64];
        let mut ring = match try_init_dev_fuse_uring(dev_fd.as_raw_fd(), wake_efd.as_raw_fd()) {
            Ok(r) => r,
            Err(libc::ENOSYS) | Err(libc::EPERM) | Err(libc::EOPNOTSUPP) => {
                let restored = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
                assert_eq!(restored & libc::O_NONBLOCK, 0);
                return;
            }
            Err(e) => panic!("unexpected try_init_dev_fuse_uring errno={e}"),
        };
        assert!(
            ring.dev_fd_was_nonblocking_at_register,
            "O_NONBLOCK must already be set on dev_fd before IORING_REGISTER_FILES snapshots FFS_NOWAIT"
        );
        let after_ok = unsafe { libc::fcntl(dev_fd.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(after_ok & libc::O_NONBLOCK, 0);

        // Verify fixed-file READ completes cleanly after peer sends a message.
        let msg = b"ping";
        let sent = unsafe {
            libc::send(
                peer_fd.as_raw_fd(),
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
            )
        };
        assert_eq!(sent as usize, msg.len());

        let mut pending = 0u32;
        unsafe { ring.push_dev_poll_and_read(buf.as_mut_ptr(), buf.len(), &mut pending) }
            .unwrap();
        let (submitted, completions) = batch_completions(&mut ring, pending, 1);
        assert_eq!(submitted, 2);
        let cqe = &completions[0];
        assert_eq!(cqe.user_data, TAG_READ);
        assert_eq!(cqe.res as usize, msg.len());
        assert_eq!(&buf[..msg.len()], msg);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_uring_dev_fuse_loop_inline_sync_write_fast_path_and_reply_slot_safety() {
        struct InlineWriteHandler {
            inline_enabled: AtomicBool,
            sync_writes: AtomicUsize,
            async_writes: AtomicUsize,
            total_bytes: AtomicUsize,
        }
        impl FuseHandler for InlineWriteHandler {
            fn try_write_sync(
                &self,
                _ctx: RequestContext,
                req: FuseWriteIn,
                data: &[u8],
            ) -> Option<Result<u32, i32>> {
                if !self.inline_enabled.load(Ordering::Acquire) {
                    return None;
                }
                assert_eq!(data.len(), req.size as usize);
                self.sync_writes.fetch_add(1, Ordering::AcqRel);
                self.total_bytes.fetch_add(data.len(), Ordering::AcqRel);
                Some(Ok(data.len() as u32))
            }

            fn write(
                &self,
                _ctx: RequestContext,
                _req: FuseWriteIn,
                data: Bytes,
            ) -> BoxFuture<'_, Result<u32, i32>> {
                Box::pin(async move {
                    self.async_writes.fetch_add(1, Ordering::AcqRel);
                    self.total_bytes.fetch_add(data.len(), Ordering::AcqRel);
                    Ok(data.len() as u32)
                })
            }
        }

        let (dev_fd, peer_fd) = make_seqpacket_pair();
        let wake_efd = Arc::new(create_wake_eventfd().expect("eventfd"));
        match try_init_dev_fuse_uring(dev_fd.as_raw_fd(), wake_efd.as_raw_fd()) {
            Ok(probe) => {
                drop(probe);
                clear_fd_nonblocking(dev_fd.as_raw_fd()).unwrap();
            }
            Err(libc::ENOSYS) | Err(libc::EPERM) | Err(libc::EOPNOTSUPP) => return,
            Err(e) => panic!("probe failed: {e}"),
        }

        let handler = Arc::new(InlineWriteHandler {
            inline_enabled: AtomicBool::new(true),
            sync_writes: AtomicUsize::new(0),
            async_writes: AtomicUsize::new(0),
            total_bytes: AtomicUsize::new(0),
        });
        let metrics = Arc::new(FuseV2Metrics::new());
        let pipes = Arc::new(SplicePipePool::new(2, 65_536));
        let caps = Arc::new(make_test_caps());
        let destroyed = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(InflightTracker::new());
        let force_exit = Arc::new(AtomicBool::new(false));
        let buf_pool = Arc::new(BufPool::new(4));

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let w_dev = dev_fd.clone();
        let w_wake = wake_efd.clone();
        let w_caps = caps.clone();
        let w_handler = handler.clone();
        let w_metrics = metrics.clone();
        let w_pipes = pipes.clone();
        let w_rt = tokio::runtime::Handle::current();
        let w_destroyed = destroyed.clone();
        let w_inflight = inflight.clone();
        let w_force = force_exit.clone();
        let w_pool = buf_pool.clone();

        let jh = std::thread::spawn(move || {
            let ring =
                try_init_dev_fuse_uring(w_dev.as_raw_fd(), w_wake.as_raw_fd()).unwrap();
            let _ = ready_tx.send(());
            worker_uring_dev_fuse_loop(
                ring,
                w_dev,
                w_wake,
                32_768,
                w_caps,
                w_handler,
                w_metrics,
                w_pipes,
                w_rt,
                w_destroyed,
                w_inflight,
                w_force,
                w_pool,
            );
        });
        ready_rx.recv().unwrap();

        let p = peer_fd.as_raw_fd();
        let payload = vec![0xA5u8; 16_384]; // > LARGE_FRAME_POOL_THRESHOLD (8 KiB)

        // 1. 16 inline FUSE_WRITEs cycle through all 8 reply slots twice with ZERO BufPool swap!
        for seq in 1..=16u64 {
            let write_in = FuseWriteIn {
                fh: 101,
                offset: (seq - 1) * 16_384,
                size: payload.len() as u32,
                write_flags: 0,
                lock_owner: 0,
                flags: 0,
                padding: 0,
            };
            let mut body = struct_as_bytes(&write_in).to_vec();
            body.extend_from_slice(&payload);
            send_fuse_frame(p, FUSE_WRITE, seq, 42, &body);
            let (hdr, rep_body) = recv_fuse_reply(p);
            assert_eq!((hdr.unique, hdr.error), (seq, 0));
            assert_eq!(read_struct::<FuseWriteOut>(&rep_body).unwrap().0.size, 16_384);
        }
        assert_eq!(handler.sync_writes.load(Ordering::Acquire), 16);
        assert_eq!(handler.async_writes.load(Ordering::Acquire), 0);
        assert_eq!(
            buf_pool.len(),
            0,
            "inline try_write_sync must not swap/recycle BufPool frames"
        );

        // 2. Returning None falls back seamlessly to async PooledFrame FUSE_WRITE.
        handler.inline_enabled.store(false, Ordering::Release);
        let write_in = FuseWriteIn {
            fh: 101,
            offset: 16 * 16_384,
            size: payload.len() as u32,
            write_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let mut body = struct_as_bytes(&write_in).to_vec();
        body.extend_from_slice(&payload);
        send_fuse_frame(p, FUSE_WRITE, 17, 42, &body);
        let (hdr, rep_body) = recv_fuse_reply(p);
        assert_eq!((hdr.unique, hdr.error), (17, 0));
        assert_eq!(read_struct::<FuseWriteOut>(&rep_body).unwrap().0.size, 16_384);
        assert_eq!(handler.async_writes.load(Ordering::Acquire), 1);

        let deadline = Instant::now() + Duration::from_secs(1);
        while buf_pool.len() == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            buf_pool.len() >= 1,
            "async FUSE_WRITE fallback must still recycle PooledFrame into BufPool"
        );

        force_exit.store(true, Ordering::Release);
        signal_wake_eventfd(wake_efd.as_raw_fd());
        tokio::task::spawn_blocking(move || jh.join().unwrap())
            .await
            .unwrap();
    }

    #[test]
    fn inline_sync_listxattr_and_poll_encode_wire_replies() {
        struct ListPollHandler {
            hit: AtomicBool,
        }
        impl FuseHandler for ListPollHandler {
            fn try_listxattr_sync(
                &self,
                _ctx: RequestContext,
                size: u32,
            ) -> Option<Result<XattrReply, i32>> {
                if !self.hit.load(Ordering::Acquire) {
                    return None;
                }
                if size == 0 {
                    Some(Ok(XattrReply::Size(0)))
                } else {
                    Some(Ok(XattrReply::Data(Vec::new())))
                }
            }
        }

        let handler = Arc::new(ListPollHandler {
            hit: AtomicBool::new(true),
        });
        let mut out = Vec::new();

        // 1. FUSE_LISTXATTR size query (`size == 0`) -> inline FuseGetxattrOut { size: 0 }.
        let list_req_zero = FuseGetxattrIn { size: 0, padding: 0 };
        let hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseGetxattrIn>()) as u32,
            opcode: FUSE_LISTXATTR,
            unique: 701,
            nodeid: 42,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        match try_encode_inline_sync(hdr, struct_as_bytes(&list_req_zero), None, &handler, &mut out)
        {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                assert!(rollback.is_none());
            }
            SyncInlineOutcome::Miss => panic!("expected FUSE_LISTXATTR(0) inline hit"),
        }
        let (out_hdr, body) = read_struct::<FuseOutHeader>(&out).unwrap();
        assert_eq!((out_hdr.unique, out_hdr.error), (701, 0));
        let (xout, rest) = read_struct::<FuseGetxattrOut>(body).unwrap();
        assert_eq!(xout.size, 0);
        assert!(rest.is_empty());

        // 2. FUSE_LISTXATTR buffer read (`size > 0`) -> inline empty payload.
        let list_req_buf = FuseGetxattrIn {
            size: 64,
            padding: 0,
        };
        let hdr2 = FuseInHeader { unique: 702, ..hdr };
        match try_encode_inline_sync(hdr2, struct_as_bytes(&list_req_buf), None, &handler, &mut out)
        {
            SyncInlineOutcome::Hit { out_err, .. } => assert_eq!(out_err, 0),
            SyncInlineOutcome::Miss => panic!("expected FUSE_LISTXATTR(64) inline hit"),
        }
        let (out_hdr, body) = read_struct::<FuseOutHeader>(&out).unwrap();
        assert_eq!((out_hdr.unique, out_hdr.error), (702, 0));
        assert!(body.is_empty());

        // 3. FUSE_LISTXATTR cache miss falls through cleanly to async path.
        handler.hit.store(false, Ordering::Release);
        assert!(matches!(
            try_encode_inline_sync(hdr2, struct_as_bytes(&list_req_buf), None, &handler, &mut out),
            SyncInlineOutcome::Miss
        ));

        // 4. FUSE_POLL returns inline -ENOSYS directly without touching async workers.
        let poll_hdr = FuseInHeader {
            len: size_of::<FuseInHeader>() as u32,
            opcode: FUSE_POLL,
            unique: 703,
            nodeid: 42,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        match try_encode_inline_sync(poll_hdr, &[], None, &handler, &mut out) {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, -libc::ENOSYS);
                assert!(rollback.is_none());
            }
            SyncInlineOutcome::Miss => panic!("expected FUSE_POLL inline -ENOSYS hit"),
        }
        let (out_hdr, body) = read_struct::<FuseOutHeader>(&out).unwrap();
        assert_eq!((out_hdr.unique, out_hdr.error), (703, -libc::ENOSYS));
        assert!(body.is_empty());
    }

    #[test]
    fn try_encode_inline_sync_handles_readdir_and_readdirplus_hits_and_misses() {
        struct ReaddirInlineHandler {
            hit: AtomicBool,
        }
        impl FuseHandler for ReaddirInlineHandler {
            fn try_readdir_sync(
                &self,
                _ctx: RequestContext,
                req: FuseReadIn,
            ) -> Option<Result<Vec<u8>, i32>> {
                if !self.hit.load(Ordering::Acquire) {
                    return None;
                }
                let mut db = crate::v2::abi::DirentBuf::new(req.size as usize);
                db.push_dirent(1, 1, libc::DT_DIR as u32, b".");
                Some(Ok(db.into_bytes()))
            }

            fn try_readdirplus_sync(
                &self,
                _ctx: RequestContext,
                req: FuseReadIn,
            ) -> Option<Result<Vec<u8>, i32>> {
                if !self.hit.load(Ordering::Acquire) {
                    return None;
                }
                let mut db = crate::v2::abi::DirentBuf::new(req.size as usize);
                db.push_dirent_plus(FuseEntryOut::default(), 1, 1, libc::DT_DIR as u32, b".");
                Some(Ok(db.into_bytes()))
            }
        }

        let handler = Arc::new(ReaddirInlineHandler {
            hit: AtomicBool::new(true),
        });
        let req = FuseReadIn {
            fh: 7,
            offset: 0,
            size: 4096,
            read_flags: 0,
            lock_owner: 0,
            flags: 0,
            padding: 0,
        };
        let mut out = Vec::new();

        for (opcode, unique) in [(FUSE_READDIR, 801u64), (FUSE_READDIRPLUS, 802u64)] {
            let hdr = FuseInHeader {
                len: (size_of::<FuseInHeader>() + size_of::<FuseReadIn>()) as u32,
                opcode,
                unique,
                nodeid: 1,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            match try_encode_inline_sync(hdr, struct_as_bytes(&req), None, &handler, &mut out) {
                SyncInlineOutcome::Hit { out_err, rollback } => {
                    assert_eq!(out_err, 0);
                    assert!(rollback.is_none());
                }
                SyncInlineOutcome::Miss => panic!("expected inline hit for opcode {opcode}"),
            }
            let (out_hdr, body) = read_struct::<FuseOutHeader>(&out).unwrap();
            assert_eq!((out_hdr.unique, out_hdr.error), (unique, 0));
            assert!(!body.is_empty());

            // Cache miss returns `SyncInlineOutcome::Miss` to fall back to async dispatch.
            handler.hit.store(false, Ordering::Release);
            assert!(matches!(
                try_encode_inline_sync(hdr, struct_as_bytes(&req), None, &handler, &mut out),
                SyncInlineOutcome::Miss
            ));
            handler.hit.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn readdirplus_nodeid_extraction_and_sync_enoent_rollback_forgets_entries() {
        struct ForgetRecordingHandler {
            forgotten: Mutex<Vec<(u64, u64)>>,
        }
        impl FuseHandler for ForgetRecordingHandler {
            fn forget(&self, nodeid: u64, nlookup: u64) {
                self.forgotten.lock().unwrap().push((nodeid, nlookup));
            }
            fn try_readdirplus_sync(
                &self,
                _ctx: RequestContext,
                req: FuseReadIn,
            ) -> Option<Result<Vec<u8>, i32>> {
                let mut db = crate::v2::abi::DirentBuf::new(req.size as usize);
                // `.` and `..` have nodeid == 0 (no lookup bump), real children have nodeids 501, 502.
                db.push_dirent_plus(FuseEntryOut::default(), 1, 1, libc::DT_DIR as u32, b".");
                db.push_dirent_plus(FuseEntryOut::default(), 1, 2, libc::DT_DIR as u32, b"..");
                db.push_dirent_plus(
                    FuseEntryOut {
                        nodeid: 501,
                        ..FuseEntryOut::default()
                    },
                    501,
                    3,
                    libc::DT_REG as u32,
                    b"alpha",
                );
                db.push_dirent_plus(
                    FuseEntryOut {
                        nodeid: 502,
                        ..FuseEntryOut::default()
                    },
                    502,
                    4,
                    libc::DT_REG as u32,
                    b"beta",
                );
                Some(Ok(db.into_bytes()))
            }
        }

        let handler = Arc::new(ForgetRecordingHandler {
            forgotten: Mutex::new(Vec::new()),
        });
        let req = FuseReadIn {
            fh: 1,
            offset: 0,
            size: 4096,
            ..FuseReadIn::default()
        };
        let hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseReadIn>()) as u32,
            opcode: FUSE_READDIRPLUS,
            unique: 9001,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        let mut out = Vec::new();
        let rb = match try_encode_inline_sync(hdr, struct_as_bytes(&req), None, &handler, &mut out)
        {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                rollback.expect("READDIRPLUS with real child entries must produce SyncRollback")
            }
            SyncInlineOutcome::Miss => panic!("expected inline READDIRPLUS hit"),
        };

        // Direct extraction check skips `.` and `..` (nodeid 0) and extracts exact child nodeids.
        let (_, body) = read_struct::<FuseOutHeader>(&out).unwrap();
        assert_eq!(extract_readdirplus_nodeids(body), vec![501, 502]);

        // Simulated kernel ENOENT reply failure triggers rollback -> handler.forget(nodeid, 1)
        // for every bumped entry!
        let inflight = Arc::new(InflightTracker::new());
        let rt = tokio::runtime::Handle::current();
        let ctx = RequestContext {
            unique: 9001,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            opcode: FUSE_READDIRPLUS,
        };
        execute_sync_rollback(rb, ctx, &handler, &rt, &inflight);
        assert_eq!(*handler.forgotten.lock().unwrap(), vec![(501, 1), (502, 1)]);

        // Lookup rollback also invokes handler.forget(nodeid, 1).
        execute_sync_rollback(
            SyncRollback::Lookup { nodeid: 777 },
            ctx,
            &handler,
            &rt,
            &inflight,
        );
        assert_eq!(
            *handler.forgotten.lock().unwrap(),
            vec![(501, 1), (502, 1), (777, 1)]
        );
    }

    #[test]
    fn r2_p0_1_inline_readdir_and_readlink_never_extract_readdirplus_nodeids() {
        struct ReaddirAndReadlinkHandler;
        impl FuseHandler for ReaddirAndReadlinkHandler {
            fn try_readlink_sync(
                &self,
                _ctx: RequestContext,
            ) -> Option<std::result::Result<Vec<u8>, i32>> {
                // Craft a >= 152-byte symlink payload whose raw bytes match a valid
                // FuseEntryOut (nodeid = 999) + FuseDirent header if misparsed as READDIRPLUS.
                let mut db = crate::v2::abi::DirentBuf::new(4096);
                let mut e = FuseEntryOut::default();
                e.nodeid = 999;
                db.push_dirent_plus(e, 999, 1, libc::DT_REG as u32, b"symlink_target_payload");
                let bytes = db.into_bytes();
                assert!(bytes.len() >= 152);
                Some(Ok(bytes))
            }

            fn try_readdir_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseReadIn,
            ) -> Option<std::result::Result<Vec<u8>, i32>> {
                let mut db = crate::v2::abi::DirentBuf::new(4096);
                for i in 1..=8u64 {
                    let name = format!("entry_with_long_name_{i:02}");
                    db.push_dirent(100 + i, i, libc::DT_REG as u32, name.as_bytes());
                }
                let bytes = db.into_bytes();
                assert!(bytes.len() >= 152);
                Some(Ok(bytes))
            }
        }

        let handler = Arc::new(ReaddirAndReadlinkHandler);
        let mut out = Vec::new();

        // 1. Inline FUSE_READLINK (>= 152B) MUST produce rollback: None.
        let rl_hdr = FuseInHeader {
            len: size_of::<FuseInHeader>() as u32,
            opcode: FUSE_READLINK,
            unique: 9101,
            nodeid: 42,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        match try_encode_inline_sync(rl_hdr, &[], None, &handler, &mut out) {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                assert!(
                    rollback.is_none(),
                    "FUSE_READLINK must never extract READDIRPLUS rollback nodeids"
                );
            }
            SyncInlineOutcome::Miss => panic!("expected inline READLINK hit"),
        }

        // 2. Inline FUSE_READDIR (>= 152B) MUST produce rollback: None.
        let rd_req = FuseReadIn {
            fh: 1,
            offset: 0,
            size: 4096,
            ..FuseReadIn::default()
        };
        let rd_hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseReadIn>()) as u32,
            opcode: FUSE_READDIR,
            unique: 9102,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        out.clear();
        match try_encode_inline_sync(rd_hdr, struct_as_bytes(&rd_req), None, &handler, &mut out) {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                assert!(
                    rollback.is_none(),
                    "FUSE_READDIR must never extract READDIRPLUS rollback nodeids"
                );
            }
            SyncInlineOutcome::Miss => panic!("expected inline READDIR hit"),
        }
    }

    #[tokio::test]
    async fn readdirplus_non_pinning_zero_nodeid_entries_skipped_in_rollback_and_never_forget_zero()
    {
        struct NonPinningReaddirPlusHandler {
            forgotten: Mutex<Vec<(u64, u64)>>,
        }
        impl FuseHandler for NonPinningReaddirPlusHandler {
            fn try_readdirplus_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseReadIn,
            ) -> Option<std::result::Result<Vec<u8>, i32>> {
                let mut db = crate::v2::abi::DirentBuf::new(4096);
                // `.` and `..` plus regular-file entries with `FuseEntryOut::default()` (`nodeid == 0`).
                assert!(db.push_dirent_plus(
                    FuseEntryOut::default(),
                    1,
                    1,
                    libc::DT_DIR as u32,
                    b"."
                ));
                assert!(db.push_dirent_plus(
                    FuseEntryOut::default(),
                    1,
                    2,
                    libc::DT_DIR as u32,
                    b".."
                ));
                assert!(db.push_dirent_plus(
                    FuseEntryOut::default(),
                    501,
                    4,
                    libc::DT_REG as u32,
                    b"cold_a.bin"
                ));
                assert!(db.push_dirent_plus(
                    FuseEntryOut::default(),
                    502,
                    5,
                    libc::DT_REG as u32,
                    b"cold_b.bin"
                ));
                Some(Ok(db.into_bytes()))
            }

            fn forget(&self, nodeid: u64, nlookup: u64) {
                self.forgotten.lock().unwrap().push((nodeid, nlookup));
            }
        }

        let handler = Arc::new(NonPinningReaddirPlusHandler {
            forgotten: Mutex::new(Vec::new()),
        });
        let req = FuseReadIn {
            fh: 1,
            offset: 0,
            size: 4096,
            ..FuseReadIn::default()
        };
        let hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + size_of::<FuseReadIn>()) as u32,
            opcode: FUSE_READDIRPLUS,
            unique: 9201,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        let mut out = Vec::new();
        match try_encode_inline_sync(hdr, struct_as_bytes(&req), None, &handler, &mut out) {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                assert!(
                    rollback.is_none(),
                    "non-pinning READDIRPLUS (all entry_out.nodeid == 0) must produce rollback: None"
                );
            }
            SyncInlineOutcome::Miss => panic!("expected inline READDIRPLUS hit"),
        }

        let (_, body) = read_struct::<FuseOutHeader>(&out).unwrap();
        assert!(
            extract_readdirplus_nodeids(body).is_empty(),
            "extract_readdirplus_nodeids must skip all entry_out.nodeid == 0 entries"
        );
        assert!(
            handler.forgotten.lock().unwrap().is_empty(),
            "ENOENT rollback must never attempt forget(0)"
        );

        // Mixed buffer: one non-pinning (`nodeid == 0`) + one pinned (`nodeid == 777`).
        let mut mixed = crate::v2::abi::DirentBuf::new(4096);
        assert!(mixed.push_dirent_plus(
            FuseEntryOut::default(),
            601,
            4,
            libc::DT_REG as u32,
            b"skip_me.bin"
        ));
        let mut pinned_out = FuseEntryOut::default();
        pinned_out.nodeid = 777;
        assert!(mixed.push_dirent_plus(pinned_out, 777, 5, libc::DT_REG as u32, b"pinned.bin"));
        let mixed_bytes = mixed.into_bytes();
        let extracted = extract_readdirplus_nodeids(&mixed_bytes);
        assert_eq!(extracted, vec![777]);

        // End-to-end mixed-buffer inline encode + `execute_sync_rollback`:
        // only the pinned nodeid (`777`) is rolled back, never `0`.
        struct MixedReaddirPlusHandler {
            payload: Vec<u8>,
            forgotten: Mutex<Vec<(u64, u64)>>,
        }
        impl FuseHandler for MixedReaddirPlusHandler {
            fn try_readdirplus_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseReadIn,
            ) -> Option<std::result::Result<Vec<u8>, i32>> {
                Some(Ok(self.payload.clone()))
            }

            fn forget(&self, nodeid: u64, nlookup: u64) {
                self.forgotten.lock().unwrap().push((nodeid, nlookup));
            }
        }

        let inflight = Arc::new(InflightTracker::new());
        let rt = tokio::runtime::Handle::current();
        let ctx = RequestContext::from(hdr);

        let mixed_handler = Arc::new(MixedReaddirPlusHandler {
            payload: mixed_bytes,
            forgotten: Mutex::new(Vec::new()),
        });
        let mut mixed_reply = Vec::new();
        let mixed_rb = match try_encode_inline_sync(
            hdr,
            struct_as_bytes(&req),
            None,
            &mixed_handler,
            &mut mixed_reply,
        ) {
            SyncInlineOutcome::Hit { out_err, rollback } => {
                assert_eq!(out_err, 0);
                rollback.expect("mixed READDIRPLUS buffer must produce SyncRollback for nodeid 777")
            }
            SyncInlineOutcome::Miss => panic!("expected inline mixed READDIRPLUS hit"),
        };
        execute_sync_rollback(mixed_rb, ctx, &mixed_handler, &rt, &inflight);
        assert_eq!(
            *mixed_handler.forgotten.lock().unwrap(),
            vec![(777, 1)],
            "mixed-buffer rollback must forget ONLY pinned nodeid 777 and never 0"
        );

        // Also directly exercise `execute_sync_rollback`'s own `nodeid != 0` guard on
        // `SyncRollback::ReaddirPlus { nodeids: vec![0, 777] }`.
        execute_sync_rollback(
            SyncRollback::ReaddirPlus {
                nodeids: vec![0, 777],
            },
            ctx,
            &handler,
            &rt,
            &inflight,
        );
        assert_eq!(
            *handler.forgotten.lock().unwrap(),
            vec![(777, 1)],
            "execute_sync_rollback must skip nodeid == 0 and forget ONLY (777, 1)"
        );
    }
}
