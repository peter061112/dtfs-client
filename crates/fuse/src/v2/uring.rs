//! Linux 6.14+ `FUSE_OVER_IO_URING` transport backend (zero external crates).
//!
//! Uses raw Linux syscalls (`io_uring_setup`, `io_uring_enter`,
//! `io_uring_register`) with `IORING_SETUP_SQE128 | IORING_SETUP_CQE32` and
//! `IORING_OP_URING_CMD` (`FUSE_IO_URING_CMD_REGISTER` /
//! `FUSE_IO_URING_CMD_COMMIT_AND_FETCH`).
//!
//! On kernels `< 6.14` or when `/sys/module/fuse/parameters/enable_uring` is
//! disabled, [`probe_fuse_uring_support`] returns `false` and
//! [`run_uring_session`] returns `Err(UringTransportError::Unsupported(_))` so
//! `FuseSession` transparently falls back to multi-queue `FUSE_DEV_IOC_CLONE`.

use super::abi::{
    read_struct, struct_as_bytes, FuseBatchForgetIn, FuseForgetIn, FuseForgetOne, FuseInHeader,
    FuseInterruptIn, FuseOutHeader, FuseReleaseIn, FuseUringCmdReq, FuseUringReqHeader,
    NegotiatedCaps, FUSE_BATCH_FORGET, FUSE_DESTROY, FUSE_FORGET, FUSE_INTERRUPT,
    FUSE_IO_URING_CMD_COMMIT_AND_FETCH, FUSE_IO_URING_CMD_REGISTER, FUSE_URING_IOV_SEGS,
    FUSE_URING_OP_IN_OUT_SZ,
};
use super::dev_fuse::{
    dispatch_raw_request, system_page_size, try_encode_inline_sync, FuseHandler, RequestContext,
    SyncInlineOutcome, SyncRollback,
};
use super::metrics::FuseV2Metrics;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

// ---------------------------------------------------------------------------
// Exact Linux `<linux/io_uring.h>` constants & #[repr(C)] ABI structures
// ---------------------------------------------------------------------------

pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_READ: u8 = 22;
pub const IORING_OP_WRITE: u8 = 23;
pub const IORING_OP_URING_CMD: u8 = 46;

pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_IO_LINK: u8 = 1 << 2;
pub const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;

pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_REGISTER_FILES: u32 = 2;

pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;

pub const IORING_OFF_SQ_RING: i64 = 0;
pub const IORING_OFF_CQ_RING: i64 = 0x0800_0000;
pub const IORING_OFF_SQES: i64 = 0x1000_0000;

pub(crate) const EPOLLIN_MASK: u32 = libc::EPOLLIN as u32;
pub(crate) const EPOLLEXCLUSIVE_MASK: u32 = 1u32 << 28;

const FIXED_FD_DEV_FUSE: i32 = 0;
const FIXED_FD_WAKE_EFD: i32 = 1;
const WAKE_POLL_USER_DATA: u64 = u64::MAX - 1;
const WAKE_USER_DATA: u64 = u64::MAX;
const URING_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Encode Linux `poll32_events` field in `struct io_uring_sqe` (word-swapped on BE).
#[inline]
pub(crate) fn encode_poll32_events(mask: u32) -> u32 {
    #[cfg(target_endian = "big")]
    {
        mask.rotate_right(16)
    }
    #[cfg(target_endian = "little")]
    {
        mask
    }
}

/// Create a non-blocking, close-on-exec `eventfd(2)` used to wake `io_uring`
/// worker threads without `poll(2)` or `SIGUSR2`.
pub(crate) fn create_wake_eventfd() -> io::Result<OwnedFd> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `eventfd` returned a valid newly created fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Signal a wakeup `eventfd` by writing `1u64`.
/// Ignores `EAGAIN` (counter already saturated => already readable).
pub(crate) fn signal_wake_eventfd(efd: RawFd) {
    let val: u64 = 1;
    loop {
        let rc = unsafe {
            libc::write(
                efd,
                (&val as *const u64).cast::<libc::c_void>(),
                size_of::<u64>(),
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        break;
    }
}

/// `struct io_sqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `struct io_cqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `struct io_uring_params` (120 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}

/// 128-byte Submission Queue Entry (`IORING_SETUP_SQE128`).
/// Bytes 0..48 match standard `struct io_uring_sqe` header; bytes 48..128 are
/// the 80-byte `cmd` area used by `IORING_OP_URING_CMD`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IoUringSqe128 {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    /// `cmd_op` in lower 32 bits for `IORING_OP_URING_CMD`.
    pub cmd_op: u32,
    pub pad1: u32,
    /// `addr` (`struct iovec *` for `FUSE_IO_URING_CMD_REGISTER`).
    pub addr: u64,
    /// `len` (`FUSE_URING_IOV_SEGS = 2` for `FUSE_IO_URING_CMD_REGISTER`).
    pub len: u32,
    pub uring_cmd_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    /// 80-byte command payload (`FuseUringCmdReq` occupies first 24 bytes).
    pub cmd: [u8; 80],
}

impl Default for IoUringSqe128 {
    fn default() -> Self {
        Self {
            opcode: 0,
            flags: 0,
            ioprio: 0,
            fd: 0,
            cmd_op: 0,
            pad1: 0,
            addr: 0,
            len: 0,
            uring_cmd_flags: 0,
            user_data: 0,
            buf_index: 0,
            personality: 0,
            splice_fd_in: 0,
            cmd: [0u8; 80],
        }
    }
}

/// 32-byte Completion Queue Entry (`IORING_SETUP_CQE32`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringCqe32 {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
    pub big_cqe: [u64; 2],
}

// ---------------------------------------------------------------------------
// Raw Linux io_uring syscall wrappers
// ---------------------------------------------------------------------------

#[inline]
pub(crate) unsafe fn sys_io_uring_setup(entries: u32, params: *mut IoUringParams) -> i32 {
    libc::syscall(libc::SYS_io_uring_setup, entries, params) as i32
}

#[inline]
pub(crate) unsafe fn sys_io_uring_enter(
    fd: RawFd,
    to_submit: u32,
    min_complete: u32,
    flags: u32,
) -> i32 {
    libc::syscall(
        libc::SYS_io_uring_enter,
        fd,
        to_submit,
        min_complete,
        flags,
        ptr::null::<libc::sigset_t>(),
        0usize,
    ) as i32
}

#[inline]
pub(crate) unsafe fn sys_io_uring_register(
    fd: RawFd,
    opcode: u32,
    arg: *const libc::c_void,
    nr_args: u32,
) -> i32 {
    libc::syscall(libc::SYS_io_uring_register, fd, opcode, arg, nr_args) as i32
}

/// Error returned when starting or running the `io_uring` FUSE transport.
#[derive(Debug)]
pub enum UringTransportError {
    /// Kernel lacks `FUSE_OVER_IO_URING` or `io_uring` is disabled; caller should
    /// fall back to multi-queue `FUSE_DEV_IOC_CLONE`.
    Unsupported(i32),
    /// Runtime I/O failure after the `io_uring` transport became active.
    Io(io::Error),
}

impl std::fmt::Display for UringTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(e) => write!(f, "FUSE over io_uring unsupported (errno={})", e),
            Self::Io(e) => write!(f, "FUSE over io_uring I/O error: {}", e),
        }
    }
}

impl std::error::Error for UringTransportError {}

/// Probe whether the running kernel supports `FUSE_OVER_IO_URING`:
/// 1. `/sys/module/fuse/parameters/enable_uring` exists and equals `Y`/`1`.
/// 2. `io_uring_setup` accepts `IORING_SETUP_SQE128 | IORING_SETUP_CQE32`.
pub fn probe_fuse_uring_support() -> bool {
    let enabled = match std::fs::read_to_string("/sys/module/fuse/parameters/enable_uring") {
        Ok(s) => {
            let trimmed = s.trim();
            trimmed == "Y" || trimmed == "y" || trimmed == "1"
        }
        Err(_) => false,
    };
    if !enabled {
        return false;
    }

    let mut params = IoUringParams {
        flags: IORING_SETUP_SQE128 | IORING_SETUP_CQE32,
        ..Default::default()
    };
    let fd = unsafe { sys_io_uring_setup(2, &mut params) };
    if fd < 0 {
        return false;
    }
    unsafe {
        libc::close(fd);
    }
    true
}

/// RAII wrapper around a single `SQE128` + `CQE32` `io_uring` ring instance.
struct IoUringRing {
    ring_fd: OwnedFd,
    sq_ptr: *mut u8,
    sq_mmap_len: usize,
    cq_ptr: *mut u8,
    cq_mmap_len: usize,
    single_mmap: bool,
    sqes_ptr: *mut IoUringSqe128,
    sqes_mmap_len: usize,
    params: IoUringParams,
    sq_mask: u32,
    cq_mask: u32,
    #[cfg_attr(not(test), allow(dead_code))]
    setup_flags: u32,
}

impl IoUringRing {
    fn new(entries: u32) -> Result<Self, i32> {
        let base = IORING_SETUP_SQE128 | IORING_SETUP_CQE32;
        let candidates = [
            base | IORING_SETUP_SINGLE_ISSUER
                | IORING_SETUP_COOP_TASKRUN
                | IORING_SETUP_DEFER_TASKRUN,
            base | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN,
            base | IORING_SETUP_SINGLE_ISSUER,
            base,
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
            fd = unsafe { sys_io_uring_setup(entries.max(2), &mut params) };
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

        let sq_ring_sz =
            params.sq_off.array as usize + (params.sq_entries as usize) * size_of::<u32>();
        let cq_ring_sz = params.cq_off.cqes as usize
            + (params.cq_entries as usize) * size_of::<IoUringCqe32>();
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

        let sqes_mmap_len = (params.sq_entries as usize) * size_of::<IoUringSqe128>();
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

        Ok(Self {
            ring_fd,
            sq_ptr: sq_ptr.cast::<u8>(),
            sq_mmap_len,
            cq_ptr: cq_ptr.cast::<u8>(),
            cq_mmap_len,
            single_mmap,
            sqes_ptr: sqes_ptr.cast::<IoUringSqe128>(),
            sqes_mmap_len,
            params,
            sq_mask,
            cq_mask,
            setup_flags: chosen_flags,
        })
    }

    fn register_files(&self, fds: &[RawFd]) -> Result<(), i32> {
        let rc = unsafe {
            sys_io_uring_register(
                self.ring_fd.as_raw_fd(),
                IORING_REGISTER_FILES,
                fds.as_ptr().cast::<libc::c_void>(),
                fds.len() as u32,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL))
        } else {
            Ok(())
        }
    }

    /// Exact number of unsubmitted SQEs currently queued in the SQ ring
    /// (`sq_tail.wrapping_sub(sq_head)`), immune to drift across `-EINTR` / `-EAGAIN`.
    #[inline]
    fn sq_pending(&self) -> u32 {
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

    /// Arm a linked `POLL_ADD(EPOLLIN) -> READ(wake_buf, 8)` on fixed fd 1 (`wake_efd`).
    /// Because `wake_efd` is `EFD_NONBLOCK`, linking `POLL_ADD` (with `CQE_SKIP_SUCCESS`)
    /// ahead of `READ` sleeps with zero `io-wq` thread offload and atomically drains the
    /// `eventfd` counter inside `DEFER_TASKRUN` upon wakeup.
    fn arm_wake_read(&mut self, wake_buf: *mut u64, pending_submit: &mut u32) -> Result<(), i32> {
        self.ensure_sq_space(2, pending_submit)?;
        let poll_sqe = IoUringSqe128 {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS,
            fd: FIXED_FD_WAKE_EFD,
            uring_cmd_flags: encode_poll32_events(EPOLLIN_MASK),
            user_data: WAKE_POLL_USER_DATA,
            ..Default::default()
        };
        let read_sqe = IoUringSqe128 {
            opcode: IORING_OP_READ,
            flags: IOSQE_FIXED_FILE,
            fd: FIXED_FD_WAKE_EFD,
            addr: wake_buf as u64,
            len: size_of::<u64>() as u32,
            user_data: WAKE_USER_DATA,
            ..Default::default()
        };
        self.push_sqe(poll_sqe)?;
        self.push_sqe(read_sqe)?;
        *pending_submit += 2;
        Ok(())
    }

    fn push_sqe(&mut self, sqe: IoUringSqe128) -> Result<(), i32> {
        let tail_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.tail as usize) as *const AtomicU32 };
        let head_ptr =
            unsafe { self.sq_ptr.add(self.params.sq_off.head as usize) as *const AtomicU32 };
        let tail = unsafe { (*tail_ptr).load(Ordering::Relaxed) };
        let head = unsafe { (*head_ptr).load(Ordering::Acquire) };
        if tail.wrapping_sub(head) >= self.params.sq_entries {
            return Err(libc::EBUSY);
        }
        let idx = (tail & self.sq_mask) as usize;
        unsafe {
            ptr::write(self.sqes_ptr.add(idx), sqe);
            let array_ptr = self.sq_ptr.add(self.params.sq_off.array as usize) as *mut u32;
            ptr::write(array_ptr.add(idx), idx as u32);
            (*tail_ptr).store(tail.wrapping_add(1), Ordering::Release);
        }
        Ok(())
    }

    fn submit_and_wait(&self, to_submit: u32, min_complete: u32) -> Result<u32, i32> {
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

    fn pop_cqe(&mut self) -> Option<IoUringCqe32> {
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
            unsafe { self.cq_ptr.add(self.params.cq_off.cqes as usize) as *const IoUringCqe32 };
        let cqe = unsafe { ptr::read(cqes_base.add(idx)) };
        unsafe {
            (*head_ptr).store(head.wrapping_add(1), Ordering::Release);
        }
        Some(cqe)
    }

    /// Push `sqe`, flushing already-queued SQEs first if the SQ ring is full (`EBUSY`),
    /// so `FUSE_IO_URING_CMD_COMMIT_AND_FETCH` is never silently dropped.
    fn push_sqe_flushing(&mut self, sqe: IoUringSqe128, pending_submit: &mut u32) -> Result<(), i32> {
        match self.push_sqe(sqe) {
            Ok(()) => {
                *pending_submit = self.sq_pending();
                Ok(())
            }
            Err(libc::EBUSY) => {
                *pending_submit = self.sq_pending();
                if *pending_submit > 0 {
                    loop {
                        match self.submit_and_wait(*pending_submit, 0) {
                            Ok(_) => {
                                *pending_submit = self.sq_pending();
                                break;
                            }
                            Err(libc::EINTR) => {
                                *pending_submit = self.sq_pending();
                                if *pending_submit == 0 || self.sq_free() > 0 {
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
                self.push_sqe(sqe)?;
                *pending_submit = self.sq_pending();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

impl Drop for IoUringRing {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.sqes_ptr.cast::<libc::c_void>(), self.sqes_mmap_len);
            if !self.single_mmap {
                libc::munmap(self.cq_ptr.cast::<libc::c_void>(), self.cq_mmap_len);
            }
            libc::munmap(self.sq_ptr.cast::<libc::c_void>(), self.sq_mmap_len);
        }
    }
}

/// Inline synchronous rollback preserved across `FUSE_IO_URING_CMD_COMMIT_AND_FETCH`
/// until the next CQE confirms commit success (`cqe.res >= 0`) or reports `-ENOENT`
/// (`F-P1-19`: kernel aborted/interrupted the request before receiving our reply).
struct PendingRollback {
    rollback: SyncRollback,
    ctx: RequestContext,
}

/// Pre-allocated per-slot header + payload buffers registered with Linux 6.14+ `fuse_uring`.
struct UringEntrySlot {
    header: Box<FuseUringReqHeader>,
    payload: Vec<u8>,
    iov: Box<[libc::iovec; FUSE_URING_IOV_SEGS]>,
    pending_rollback: Option<PendingRollback>,
}

impl UringEntrySlot {
    fn new(payload_cap: usize) -> Self {
        let mut header = Box::new(FuseUringReqHeader::default());
        let mut payload = vec![0u8; payload_cap];
        let iov = Box::new([
            libc::iovec {
                iov_base: (&mut *header as *mut FuseUringReqHeader).cast::<libc::c_void>(),
                iov_len: size_of::<FuseUringReqHeader>(),
            },
            libc::iovec {
                iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: payload.len(),
            },
        ]);
        Self {
            header,
            payload,
            iov,
            pending_rollback: None,
        }
    }

    fn make_sqe(&self, cmd_op: u32, qid: u16, commit_id: u64, slot_idx: usize) -> IoUringSqe128 {
        let mut sqe = IoUringSqe128 {
            opcode: IORING_OP_URING_CMD,
            flags: IOSQE_FIXED_FILE,
            fd: FIXED_FD_DEV_FUSE, // fixed file slot 0 = /dev/fuse
            cmd_op,
            addr: if cmd_op == FUSE_IO_URING_CMD_REGISTER {
                self.iov.as_ptr() as u64
            } else {
                0
            },
            len: if cmd_op == FUSE_IO_URING_CMD_REGISTER {
                FUSE_URING_IOV_SEGS as u32
            } else {
                0
            },
            user_data: slot_idx as u64,
            ..Default::default()
        };
        let cmd_req = FuseUringCmdReq {
            flags: 0,
            commit_id,
            qid,
            padding: [0u8; 6],
        };
        let cmd_bytes = struct_as_bytes(&cmd_req);
        sqe.cmd[..cmd_bytes.len()].copy_from_slice(cmd_bytes);
        sqe
    }

    /// Build a fresh fetch SQE to re-arm a slot after a recoverable CQE error
    /// (`-ENOENT`, `-EINTR`, `-EAGAIN`) so interrupted requests never leak ring slots
    /// or hang the mount after `queue_depth` interruptions (`P1-03`).
    fn make_rearm_fetch_sqe(&mut self, qid: u16, slot_idx: usize, errno: i32) -> IoUringSqe128 {
        if errno == libc::ENOENT || self.header.ring_ent_in_out.commit_id == 0 {
            self.pending_rollback = None;
            self.header.in_out.fill(0);
            self.header.ring_ent_in_out.flags = 0;
            self.header.ring_ent_in_out.payload_sz = 0;
            self.header.ring_ent_in_out.padding = 0;
            self.header.ring_ent_in_out.reserved = 0;
            self.header.ring_ent_in_out.commit_id = 0;
            self.make_sqe(FUSE_IO_URING_CMD_REGISTER, qid, 0, slot_idx)
        } else {
            // R2-P1-4 / F-P1-19: Preserve staged reply `in_out`, `payload_sz`, AND
            // `pending_rollback` on `-EINTR`/`-EAGAIN` retry of `COMMIT_AND_FETCH` so
            // the uncommitted reply is never zero-corrupted and rollback remains armed!
            let cid = self.header.ring_ent_in_out.commit_id;
            self.make_sqe(FUSE_IO_URING_CMD_COMMIT_AND_FETCH, qid, cid, slot_idx)
        }
    }
}

/// Execute a saved inline synchronous rollback when a staged inline reply is NOT
/// delivered to the kernel (`-ENOENT`, oversized `-EIO`, `push_sqe_flushing` failure,
/// or unexpected negative CQE).
fn execute_uring_sync_rollback<H: FuseHandler + 'static>(
    pending: PendingRollback,
    handler: &Arc<H>,
    rt: Option<&tokio::runtime::Handle>,
) {
    let PendingRollback { rollback, ctx } = pending;
    match rollback {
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
                if let Some(rt) = rt {
                    let h = Arc::clone(handler);
                    rt.spawn(async move {
                        let _ = h.release(ctx, rel_req).await;
                    });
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
                if let Some(rt) = rt {
                    let h = Arc::clone(handler);
                    rt.spawn(async move {
                        let _ = h.releasedir(ctx, rel_req).await;
                    });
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

/// Take and execute any armed `PendingRollback` on `slot` (used on `push_sqe_flushing`
/// failures, unexpected negative CQEs, and fatal CQE teardown).
fn rollback_slot_if_armed<H: FuseHandler + 'static>(
    slot: &mut UringEntrySlot,
    handler: &Arc<H>,
    rt: Option<&tokio::runtime::Handle>,
) {
    if let Some(pending) = slot.pending_rollback.take() {
        execute_uring_sync_rollback(pending, handler, rt);
    }
}

/// Handle a recoverable CQE error (`-ENOENT`, `-EINTR`, `-EAGAIN`) on a ring slot:
/// on `-ENOENT`, invoke any preserved [`PendingRollback`] before clearing and re-registering
/// the slot; on `-EINTR`/`-EAGAIN` with an in-flight `commit_id`, preserve `pending_rollback`
/// and retry `COMMIT_AND_FETCH`.
fn rearm_slot_on_recoverable_cqe<H: FuseHandler + 'static>(
    slot: &mut UringEntrySlot,
    qid: u16,
    slot_idx: usize,
    errno: i32,
    handler: &Arc<H>,
    rt: Option<&tokio::runtime::Handle>,
) -> IoUringSqe128 {
    if errno == libc::ENOENT {
        rollback_slot_if_armed(slot, handler, rt);
    }
    slot.make_rearm_fetch_sqe(qid, slot_idx, errno)
}

#[inline]
fn is_recoverable_uring_cqe_errno(errno: i32) -> bool {
    matches!(errno, libc::ENOENT | libc::EINTR | libc::EAGAIN)
}

#[inline]
fn is_fatal_uring_cqe_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENODEV | libc::ECONNABORTED | libc::ECANCELED | libc::EBADF | libc::ESHUTDOWN
    )
}

/// Cross-queue coordinator ensuring `FUSE_DESTROY` wakes every sibling CPU ring worker
/// and waits for all queues to drain their in-flight async requests BEFORE running
/// `handler.destroy()` (`P1-03`).
struct UringDestroyCoord {
    shutdown_requested: AtomicBool,
    wake_efds: Vec<Arc<OwnedFd>>,
    workers_drained: Mutex<usize>,
    drained_cvar: Condvar,
    total_workers: usize,
}

impl UringDestroyCoord {
    fn new(wake_efds: Vec<Arc<OwnedFd>>, total_workers: usize) -> Self {
        Self {
            shutdown_requested: AtomicBool::new(false),
            wake_efds,
            workers_drained: Mutex::new(0),
            drained_cvar: Condvar::new(),
            total_workers: total_workers.max(1),
        }
    }

    #[inline]
    fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::Acquire)
    }

    fn request_shutdown(&self) {
        if !self.shutdown_requested.swap(true, Ordering::AcqRel) {
            for wfd in &self.wake_efds {
                signal_wake_eventfd(wfd.as_raw_fd());
            }
        }
    }

    fn mark_worker_drained(&self) {
        let mut count = self
            .workers_drained
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *count = count.saturating_add(1);
        if *count >= self.total_workers {
            self.drained_cvar.notify_all();
        }
    }

    fn wait_all_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut count = self
            .workers_drained
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        while *count < self.total_workers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (g, wait_res) = self
                .drained_cvar
                .wait_timeout(count, rem)
                .unwrap_or_else(|p| p.into_inner());
            count = g;
            if wait_res.timed_out() {
                return *count >= self.total_workers;
            }
        }
        true
    }
}

/// RAII guard guaranteeing a CPU ring worker always reports drained on return or unwind.
struct WorkerDrainGuard {
    coord: Arc<UringDestroyCoord>,
    marked: bool,
}

impl WorkerDrainGuard {
    fn new(coord: Arc<UringDestroyCoord>) -> Self {
        Self {
            coord,
            marked: false,
        }
    }

    fn mark_now(&mut self) {
        if !self.marked {
            self.marked = true;
            self.coord.mark_worker_drained();
        }
    }
}

impl Drop for WorkerDrainGuard {
    fn drop(&mut self) {
        self.mark_now();
    }
}

/// Completed asynchronous FUSE-over-io_uring reply handed back from a Tokio task
/// to the owning `UringQueue` thread (zero head-of-line blocking).
#[derive(Debug)]
pub(crate) struct CompletedUringReply {
    pub(crate) slot_idx: usize,
    pub(crate) commit_id: u64,
    pub(crate) unique: u64,
    pub(crate) out_err: i32,
    pub(crate) out_body: Vec<u8>,
}

/// Thread-safe completion queue pairing a `Mutex<Vec<CompletedUringReply>>` with
/// an `eventfd(2)` wakeup for the active ring loop and a `Condvar` for shutdown drain.
struct CompletedReplyQueue {
    items: Mutex<Vec<CompletedUringReply>>,
    cvar: Condvar,
}

impl CompletedReplyQueue {
    fn new() -> Self {
        Self {
            items: Mutex::new(Vec::with_capacity(32)),
            cvar: Condvar::new(),
        }
    }

    fn push_and_wake(&self, reply: CompletedUringReply, wake_efd: RawFd) {
        {
            let mut guard = self.items.lock().unwrap_or_else(|p| p.into_inner());
            guard.push(reply);
        }
        self.cvar.notify_all();
        signal_wake_eventfd(wake_efd);
    }

    fn drain_all(&self) -> Vec<CompletedUringReply> {
        let mut guard = self.items.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *guard)
    }

    fn wait_and_drain(&self, timeout: Duration) -> Vec<CompletedUringReply> {
        let mut guard = self.items.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_empty() && !timeout.is_zero() {
            let (g, _) = self
                .cvar
                .wait_timeout(guard, timeout)
                .unwrap_or_else(|p| p.into_inner());
            guard = g;
        }
        std::mem::take(&mut *guard)
    }
}

/// Panic/cancellation guard for spawned `FUSE_OVER_IO_URING` async tasks.
/// Guarantees every spawned slot ALWAYS delivers a `CompletedUringReply` (with `-EIO`
/// on panic/abort) and signals `wake_efd` so kernel requests never hang and
/// `inflight_async` always drains to zero.
struct AsyncUringReplyGuard {
    slot_idx: usize,
    commit_id: u64,
    unique: u64,
    opcode: u32,
    completed: Arc<CompletedReplyQueue>,
    wake_efd: Arc<OwnedFd>,
    metrics: Arc<FuseV2Metrics>,
    sent: bool,
}

impl AsyncUringReplyGuard {
    fn complete(&mut self, out_err: i32, out_body: Vec<u8>) {
        self.sent = true;
        self.completed.push_and_wake(
            CompletedUringReply {
                slot_idx: self.slot_idx,
                commit_id: self.commit_id,
                unique: self.unique,
                out_err,
                out_body,
            },
            self.wake_efd.as_raw_fd(),
        );
    }
}

impl Drop for AsyncUringReplyGuard {
    fn drop(&mut self) {
        if !self.sent {
            self.metrics.record_op(self.opcode, 0, true);
            self.completed.push_and_wake(
                CompletedUringReply {
                    slot_idx: self.slot_idx,
                    commit_id: self.commit_id,
                    unique: self.unique,
                    out_err: -libc::EIO,
                    out_body: Vec::new(),
                },
                self.wake_efd.as_raw_fd(),
            );
        }
    }
}

struct UringShutdownForwarderGuard {
    done: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for UringShutdownForwarderGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        self.handle.abort();
    }
}

/// Owns an `IoUringRing` and its registered `UringEntrySlot` + wakeup buffers with
/// guaranteed drop ordering: `ring` is the FIRST field so Rust always closes `ring_fd`
/// (canceling kernel references to registered buffers & `wake_buf`) BEFORE freeing
/// `slots`, `wake_efd`, or `wake_buf` on every return or panic!
struct UringQueue {
    ring: IoUringRing,
    slots: Vec<UringEntrySlot>,
    wake_efd: Arc<OwnedFd>,
    wake_buf: Box<u64>,
}

impl UringQueue {
    fn setup_and_register(
        dev_fd: RawFd,
        qid: u16,
        depth: usize,
        payload_cap: usize,
    ) -> Result<(Self, Vec<IoUringCqe32>), i32> {
        let wake_efd = Arc::new(
            create_wake_eventfd()
                .map_err(|e| e.raw_os_error().unwrap_or(libc::EMFILE))?,
        );
        // Reserve extra SQ headroom beyond `depth` for linked `wake_efd` POLL_ADD + READ.
        let ring_entries = (depth as u32).saturating_add(4).next_power_of_two();
        let ring = IoUringRing::new(ring_entries)?;
        let slots: Vec<UringEntrySlot> = (0..depth)
            .map(|_| UringEntrySlot::new(payload_cap))
            .collect();
        // Construct `UringQueue` BEFORE registering files or submitting any
        // `REGISTER` SQE pointing into `slots` so every error/unwind drops `ring` first.
        let mut queue = Self {
            ring,
            slots,
            wake_efd,
            wake_buf: Box::new(0u64),
        };
        queue
            .ring
            .register_files(&[dev_fd, queue.wake_efd.as_raw_fd()])?;
        for (idx, slot) in queue.slots.iter().enumerate() {
            let sqe = slot.make_sqe(FUSE_IO_URING_CMD_REGISTER, qid, 0, idx);
            queue.ring.push_sqe(sqe)?;
        }
        queue.ring.submit_and_wait(depth as u32, 0)?;

        // Inspect any immediately completed CQEs: reject unsupported errno cleanly,
        // and PRESERVE any real incoming FUSE requests (`cqe.res >= 0`) for dispatch!
        let mut initial_cqes = Vec::new();
        while let Some(cqe) = queue.ring.pop_cqe() {
            if cqe.res < 0 {
                let errno = -cqe.res;
                if is_uring_unsupported_errno(errno) {
                    return Err(errno);
                }
                initial_cqes.push(cqe);
            } else {
                initial_cqes.push(cqe);
            }
        }
        Ok((queue, initial_cqes))
    }
}

#[inline]
fn is_uring_unsupported_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM | libc::EPROTONOSUPPORT
    )
}

/// Parse Linux cpulist syntax (e.g. `"0"`, `"0-7"`, `"0-3,8-11"`) into the kernel
/// `nr_cpu_ids` (`max_cpu_id + 1`) required by `fuse_uring` queue registration.
fn parse_possible_cpu_count(spec: &str) -> Option<usize> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut max_id: Option<usize> = None;
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let end_id = if let Some((_, hi)) = p.split_once('-') {
            hi.trim().parse::<usize>().ok()?
        } else {
            p.parse::<usize>().ok()?
        };
        max_id = Some(max_id.map_or(end_id, |cur| cur.max(end_id)));
    }
    max_id.and_then(|m| m.checked_add(1))
}

fn detect_nr_possible_cpus() -> usize {
    if let Ok(spec) = std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        if let Some(n) = parse_possible_cpu_count(&spec) {
            if n > 0 {
                return n;
            }
        }
    }
    let conf = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
    if conf > 0 {
        conf as usize
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }
}

/// Write `FuseOutHeader` + reply payload into a registered ring slot.
///
/// If a successful reply exceeds `slot.payload.len()`, replies `-EIO` with empty
/// payload rather than silently truncating, and always zeroes `ring_ent_in_out.flags`.
fn encode_uring_reply(slot: &mut UringEntrySlot, unique: u64, out_err: i32, out_body: &[u8]) {
    let (final_err, reply_slice): (i32, &[u8]) = if out_err == 0 && out_body.len() > slot.payload.len()
    {
        (-libc::EIO, &[])
    } else {
        (out_err, out_body)
    };
    let out_hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + reply_slice.len()) as u32,
        error: final_err,
        unique,
    };
    let hdr_bytes = struct_as_bytes(&out_hdr);
    slot.header.in_out[..hdr_bytes.len()].copy_from_slice(hdr_bytes);
    if !reply_slice.is_empty() {
        slot.payload[..reply_slice.len()].copy_from_slice(reply_slice);
    }
    slot.pending_rollback = None;
    slot.header.ring_ent_in_out.flags = 0;
    slot.header.ring_ent_in_out.payload_sz = reply_slice.len() as u32;
    slot.header.ring_ent_in_out.padding = 0;
    slot.header.ring_ent_in_out.reserved = 0;
}

/// Configuration for the Linux 6.14+ `FUSE_OVER_IO_URING` transport.
#[derive(Debug, Clone, Copy)]
pub struct UringConfig {
    pub num_queues: usize,
    pub queue_depth: usize,
}

impl Default for UringConfig {
    fn default() -> Self {
        Self {
            num_queues: 4,
            queue_depth: 64,
        }
    }
}

/// Attempt to run the active FUSE session over Linux 6.14+ `FUSE_OVER_IO_URING`.
///
/// Immediately returns `Err(UringTransportError::Unsupported(_))` on kernels
/// without `FUSE_OVER_IO_URING` (such as Linux 6.0–6.13) so `FuseSession`
/// falls back seamlessly to multi-queue `FUSE_DEV_IOC_CLONE`.
pub fn run_uring_session<H: FuseHandler + 'static>(
    dev_fd: RawFd,
    caps: &NegotiatedCaps,
    cfg: UringConfig,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    rt: tokio::runtime::Handle,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), UringTransportError> {
    let destroyed = Arc::new(AtomicBool::new(false));
    run_uring_session_with_destroy(
        dev_fd,
        caps,
        cfg,
        handler,
        metrics,
        rt,
        shutdown_rx,
        destroyed,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_uring_session_with_destroy<H: FuseHandler + 'static>(
    dev_fd: RawFd,
    caps: &NegotiatedCaps,
    cfg: UringConfig,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    rt: tokio::runtime::Handle,
    shutdown_rx: watch::Receiver<bool>,
    destroyed: Arc<AtomicBool>,
) -> Result<(), UringTransportError> {
    if !caps.over_io_uring || !probe_fuse_uring_support() {
        return Err(UringTransportError::Unsupported(libc::ENOSYS));
    }

    // Linux 6.14+ fuse_uring requires queues `0..nr_possible_cpus` to register before
    // the kernel activates io_uring dispatch. If `nr_possible_cpus` exceeds our configured
    // queue budget, fall back cleanly to multi-queue `/dev/fuse`.
    let nr_possible_cpus = detect_nr_possible_cpus().max(1);
    let queue_budget = cfg.num_queues.clamp(1, 64);
    if nr_possible_cpus > queue_budget {
        return Err(UringTransportError::Unsupported(libc::E2BIG));
    }
    let num_queues = nr_possible_cpus;
    let depth = cfg.queue_depth.clamp(4, 256).next_power_of_two();
    let page_size = system_page_size();
    let payload_cap = (caps.max_write as usize)
        .saturating_add(page_size)
        .max(page_size.saturating_mul(2));

    // Validate queue 0 registration synchronously before spawning worker queues.
    let (queue0, initial_cqes0) = match UringQueue::setup_and_register(dev_fd, 0, depth, payload_cap)
    {
        Ok(pair) => pair,
        Err(e) if is_uring_unsupported_errno(e) => {
            return Err(UringTransportError::Unsupported(e));
        }
        Err(e) => return Err(UringTransportError::Io(io::Error::from_raw_os_error(e))),
    };

    let mut handles = Vec::with_capacity(num_queues.saturating_sub(1));
    let caps_arc = Arc::new(caps.clone());
    let mut all_wake_efds: Vec<Arc<OwnedFd>> = Vec::with_capacity(num_queues);
    all_wake_efds.push(Arc::clone(&queue0.wake_efd));

    // Two-phase startup barrier: every queue `1..num_queues` registers first and reports
    // its wakeup eventfd (or error). If ANY queue fails to spawn or register, all started
    // threads abort and join cleanly BEFORE we return `Unsupported` for `/dev/fuse` fallback!
    let (reg_tx, reg_rx) = std::sync::mpsc::channel::<Result<Arc<OwnedFd>, i32>>();
    let start_gate: Arc<(Mutex<Option<Option<Arc<UringDestroyCoord>>>>, Condvar)> =
        Arc::new((Mutex::new(None), Condvar::new()));

    let mut spawn_err: Option<i32> = None;
    for qid in 1..num_queues {
        let h = handler.clone();
        let m = metrics.clone();
        let r = rt.clone();
        let c = caps_arc.clone();
        let s = shutdown_rx.clone();
        let d = destroyed.clone();
        let tx = reg_tx.clone();
        let gate = start_gate.clone();

        match std::thread::Builder::new()
            .name(format!("dtfs-uring-{}", qid))
            .spawn(move || {
                let (queue, initial_cqes) =
                    match UringQueue::setup_and_register(dev_fd, qid as u16, depth, payload_cap) {
                        Ok(pair) => {
                            let _ = tx.send(Ok(Arc::clone(&pair.0.wake_efd)));
                            pair
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    };
                drop(tx);

                // Wait for coordinator to confirm all queues registered before entering loop.
                let coord = {
                    let (lock, cvar) = &*gate;
                    let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
                    while guard.is_none() {
                        guard = cvar.wait(guard).unwrap_or_else(|p| p.into_inner());
                    }
                    guard.clone().flatten()
                };
                let Some(coord) = coord else {
                    // Drops `queue` (closing `ring_fd` before freeing `slots`).
                    return;
                };
                run_uring_queue_loop(qid as u16, queue, initial_cqes, c, h, m, r, s, d, coord);
            }) {
            Ok(jh) => handles.push(jh),
            Err(e) => {
                spawn_err = Some(e.raw_os_error().unwrap_or(libc::EAGAIN));
                break;
            }
        }
    }
    drop(reg_tx);

    let mut reg_err: Option<i32> = spawn_err;
    if reg_err.is_none() {
        for _ in 0..handles.len() {
            match reg_rx.recv() {
                Ok(Ok(wfd)) => all_wake_efds.push(wfd),
                Ok(Err(e)) => {
                    if reg_err.is_none() {
                        reg_err = Some(e);
                    }
                }
                Err(_) => {
                    if reg_err.is_none() {
                        reg_err = Some(libc::EIO);
                    }
                }
            }
        }
    }

    if let Some(errno) = reg_err {
        {
            let (lock, cvar) = &*start_gate;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = Some(None);
            cvar.notify_all();
        }
        for jh in handles {
            let _ = jh.join();
        }
        drop(queue0);
        return Err(UringTransportError::Unsupported(errno));
    }

    let destroy_coord = Arc::new(UringDestroyCoord::new(all_wake_efds.clone(), num_queues));

    // Spawn a lightweight shutdown forwarder that pokes EVERY queue's `wake_efd`
    // immediately when `shutdown_rx` turns true so busy lazy-unmount wakes all
    // `FUSE_OVER_IO_URING` rings without stalling in `io_uring_enter`.
    let fwd_done = Arc::new(AtomicBool::new(false));
    let fwd_done_c = Arc::clone(&fwd_done);
    let mut fwd_rx = shutdown_rx.clone();
    let fwd_handle = rt.spawn(async move {
        loop {
            if *fwd_rx.borrow() {
                if !fwd_done_c.load(Ordering::Acquire) {
                    for wfd in &all_wake_efds {
                        signal_wake_eventfd(wfd.as_raw_fd());
                    }
                }
                break;
            }
            if fwd_rx.changed().await.is_err() {
                break;
            }
        }
    });
    let _fwd_guard = UringShutdownForwarderGuard {
        done: fwd_done,
        handle: fwd_handle,
    };

    // All queues registered cleanly: release worker queues and enter queue 0 inline.
    metrics
        .fuse_cloned_queues
        .store(num_queues as u64, Ordering::Relaxed);
    {
        let (lock, cvar) = &*start_gate;
        *lock.lock().unwrap_or_else(|p| p.into_inner()) = Some(Some(Arc::clone(&destroy_coord)));
        cvar.notify_all();
    }

    // Queue 0 runs inline on the registering thread (honors IORING_SETUP_SINGLE_ISSUER).
    run_uring_queue_loop(
        0,
        queue0,
        initial_cqes0,
        caps_arc,
        handler.clone(),
        metrics,
        rt.clone(),
        shutdown_rx,
        destroyed.clone(),
        destroy_coord,
    );

    for jh in handles {
        let _ = jh.join();
    }

    if !destroyed.swap(true, Ordering::AcqRel) {
        rt.block_on(handler.destroy());
    }
    Ok(())
}

/// Attempt to serve a `FUSE_OVER_IO_URING` request slot synchronously inline on the
/// ring thread (handling `FORGET`/`BATCH_FORGET`/`INTERRUPT` plus all 13 `try_*_sync`
/// metadata/handle fast paths with zero `rt.spawn` and zero heap allocation).
///
/// Returns `true` if `slot` was encoded with the reply (and metrics recorded) ready
/// for immediate `FUSE_IO_URING_CMD_COMMIT_AND_FETCH`, or `false` on cache miss / async op.
fn try_dispatch_uring_sync_slot<H: FuseHandler + 'static>(
    slot: &mut UringEntrySlot,
    in_hdr: FuseInHeader,
    payload_sz: usize,
    handler: &Arc<H>,
    metrics: &FuseV2Metrics,
    sync_reply_buf: &mut Vec<u8>,
    rt: Option<&tokio::runtime::Handle>,
) -> bool {
    let started = Instant::now();
    match in_hdr.opcode {
        FUSE_FORGET => {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                if let Ok((f, _)) = read_struct::<FuseForgetIn>(&slot.header.op_in) {
                    handler.forget(in_hdr.nodeid, f.nlookup);
                }
            }))
            .is_err();
            encode_uring_reply(slot, in_hdr.unique, if panicked { -libc::EIO } else { 0 }, &[]);
            metrics.record_op(FUSE_FORGET, started.elapsed().as_nanos() as u64, panicked);
            return true;
        }
        FUSE_BATCH_FORGET => {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                if let Ok((bf, _)) = read_struct::<FuseBatchForgetIn>(&slot.header.op_in) {
                    let payload = &slot.payload[..payload_sz];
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
            }))
            .is_err();
            encode_uring_reply(slot, in_hdr.unique, if panicked { -libc::EIO } else { 0 }, &[]);
            metrics.record_op(
                FUSE_BATCH_FORGET,
                started.elapsed().as_nanos() as u64,
                panicked,
            );
            return true;
        }
        FUSE_INTERRUPT => {
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                if let Ok((intr, _)) = read_struct::<FuseInterruptIn>(&slot.header.op_in) {
                    handler.interrupt(intr.unique);
                }
            }))
            .is_err();
            encode_uring_reply(slot, in_hdr.unique, if panicked { -libc::EIO } else { 0 }, &[]);
            metrics.record_op(FUSE_INTERRUPT, started.elapsed().as_nanos() as u64, panicked);
            return true;
        }
        _ => {}
    }

    let op_in = &slot.header.op_in;
    let payload = &slot.payload[..payload_sz];
    match catch_unwind(AssertUnwindSafe(|| {
        try_encode_inline_sync(in_hdr, op_in, Some(payload), handler, sync_reply_buf)
    })) {
        Ok(SyncInlineOutcome::Miss) => false,
        Ok(SyncInlineOutcome::Hit { out_err, rollback }) => {
            let body = if sync_reply_buf.len() > size_of::<FuseOutHeader>() {
                &sync_reply_buf[size_of::<FuseOutHeader>()..]
            } else {
                &[]
            };
            let oversized = out_err == 0 && body.len() > slot.payload.len();
            encode_uring_reply(slot, in_hdr.unique, out_err, body);
            if oversized {
                // Reply was replaced with `-EIO` (body never delivered to kernel): execute
                // rollback immediately so lookup counts / open handles never leak (`F-P1-19`).
                if let Some(rb) = rollback {
                    execute_uring_sync_rollback(
                        PendingRollback {
                            rollback: rb,
                            ctx: RequestContext::from(in_hdr),
                        },
                        handler,
                        rt,
                    );
                }
            } else {
                slot.pending_rollback = rollback.map(|rb| PendingRollback {
                    rollback: rb,
                    ctx: RequestContext::from(in_hdr),
                });
            }
            metrics.record_op(
                in_hdr.opcode,
                started.elapsed().as_nanos() as u64,
                out_err != 0 || oversized,
            );
            true
        }
        Err(_) => {
            encode_uring_reply(slot, in_hdr.unique, -libc::EIO, &[]);
            metrics.record_op(in_hdr.opcode, started.elapsed().as_nanos() as u64, true);
            true
        }
    }
}

/// Drain all finished async replies into their registered `UringEntrySlot`s and push
/// `FUSE_IO_URING_CMD_COMMIT_AND_FETCH` SQEs. Returns `Err(())` if pushing to the ring fails.
fn drain_completed_replies(
    qid: u16,
    queue: &mut UringQueue,
    completed: &CompletedReplyQueue,
    pending_submit: &mut u32,
    inflight_async: &mut usize,
) -> Result<(), ()> {
    let replies = completed.drain_all();
    for rep in replies {
        *inflight_async = inflight_async.saturating_sub(1);
        if rep.slot_idx >= queue.slots.len() {
            continue;
        }
        encode_uring_reply(
            &mut queue.slots[rep.slot_idx],
            rep.unique,
            rep.out_err,
            &rep.out_body,
        );
        let sqe = queue.slots[rep.slot_idx].make_sqe(
            FUSE_IO_URING_CMD_COMMIT_AND_FETCH,
            qid,
            rep.commit_id,
            rep.slot_idx,
        );
        if queue.ring.push_sqe_flushing(sqe, pending_submit).is_err() {
            return Err(());
        }
    }
    Ok(())
}

/// Wait for all in-flight spawned async replies on this queue to complete (up to `timeout`).
/// If `!dev_dead`, encodes and commits completed replies to the kernel before returning.
fn drain_inflight_async_replies(
    qid: u16,
    queue: &mut UringQueue,
    completed: &CompletedReplyQueue,
    pending_submit: &mut u32,
    inflight_async: &mut usize,
    dev_dead: &mut bool,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while *inflight_async > 0 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let batch = completed.wait_and_drain(deadline - now);
        for rep in batch {
            *inflight_async = inflight_async.saturating_sub(1);
            if *dev_dead || rep.slot_idx >= queue.slots.len() {
                continue;
            }
            encode_uring_reply(
                &mut queue.slots[rep.slot_idx],
                rep.unique,
                rep.out_err,
                &rep.out_body,
            );
            let sqe = queue.slots[rep.slot_idx].make_sqe(
                FUSE_IO_URING_CMD_COMMIT_AND_FETCH,
                qid,
                rep.commit_id,
                rep.slot_idx,
            );
            if queue.ring.push_sqe_flushing(sqe, pending_submit).is_err() {
                *dev_dead = true;
            }
        }
        *pending_submit = queue.ring.sq_pending();
        if !*dev_dead && *pending_submit > 0 {
            match queue.ring.submit_and_wait(*pending_submit, 0) {
                Ok(_) | Err(libc::EINTR) | Err(libc::EAGAIN) => {
                    *pending_submit = queue.ring.sq_pending();
                }
                Err(_) => {
                    *pending_submit = queue.ring.sq_pending();
                    *dev_dead = true;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_uring_queue_loop<H: FuseHandler + 'static>(
    qid: u16,
    mut queue: UringQueue,
    mut initial_cqes: Vec<IoUringCqe32>,
    caps: Arc<NegotiatedCaps>,
    handler: Arc<H>,
    metrics: Arc<FuseV2Metrics>,
    rt: tokio::runtime::Handle,
    shutdown_rx: watch::Receiver<bool>,
    destroyed: Arc<AtomicBool>,
    destroy_coord: Arc<UringDestroyCoord>,
) {
    let mut drain_guard = WorkerDrainGuard::new(Arc::clone(&destroy_coord));
    let mut pending_submit = queue.ring.sq_pending();
    let mut wake_armed = false;
    let mut inflight_async = 0usize;
    let mut dev_dead = false;
    let mut sync_reply_buf = Vec::with_capacity(4096);
    let completed = Arc::new(CompletedReplyQueue::new());

    // Dispatch any CQEs that already completed during registration probe first!
    for cqe in initial_cqes.drain(..) {
        if !handle_uring_cqe(
            qid,
            &mut queue,
            cqe,
            &mut pending_submit,
            &mut inflight_async,
            &mut dev_dead,
            &mut sync_reply_buf,
            &completed,
            &caps,
            &handler,
            &metrics,
            &rt,
            &destroyed,
            &destroy_coord,
            &mut drain_guard,
        ) {
            drain_inflight_async_replies(
                qid,
                &mut queue,
                &completed,
                &mut pending_submit,
                &mut inflight_async,
                &mut dev_dead,
                URING_DRAIN_TIMEOUT,
            );
            pending_submit = queue.ring.sq_pending();
            if !dev_dead && pending_submit > 0 {
                let _ = queue.ring.submit_and_wait(pending_submit, 0);
            }
            drain_guard.mark_now();
            return;
        }
    }

    let mut exit_loop = false;
    while !exit_loop && !*shutdown_rx.borrow() && !destroy_coord.is_shutdown_requested() {
        // Flush any async replies that finished while we were processing CQEs.
        if drain_completed_replies(
            qid,
            &mut queue,
            &completed,
            &mut pending_submit,
            &mut inflight_async,
        )
        .is_err()
        {
            dev_dead = true;
            break;
        }

        // Keep linked `POLL_ADD + READ` armed on `wake_efd` (fixed fd 1) so async
        // completions and shutdown immediately wake this ring without `poll(2)`.
        if !wake_armed {
            let wake_ptr: *mut u64 = &mut *queue.wake_buf;
            if queue.ring.arm_wake_read(wake_ptr, &mut pending_submit).is_err() {
                dev_dead = true;
                break;
            }
            wake_armed = true;
        }

        // P1-03: Recompute `pending_submit` directly from `sq_tail.wrapping_sub(sq_head)`
        // and fall through to drain any already-ready CQEs after `-EINTR` / `-EAGAIN`!
        pending_submit = queue.ring.sq_pending();
        match queue.ring.submit_and_wait(pending_submit, 1) {
            Ok(_) | Err(libc::EINTR) | Err(libc::EAGAIN) => {
                pending_submit = queue.ring.sq_pending();
            }
            Err(_) => {
                dev_dead = true;
                break;
            }
        }

        while let Some(cqe) = queue.ring.pop_cqe() {
            match cqe.user_data {
                WAKE_POLL_USER_DATA => {
                    // Only posted on error (CQE_SKIP_SUCCESS suppresses success).
                    // Linked `WAKE_USER_DATA` will deliver `-ECANCELED` and clear `wake_armed`.
                    if cqe.res < 0 && -cqe.res == libc::EBADF {
                        dev_dead = true;
                        exit_loop = true;
                        break;
                    }
                }
                WAKE_USER_DATA => {
                    wake_armed = false;
                    if drain_completed_replies(
                        qid,
                        &mut queue,
                        &completed,
                        &mut pending_submit,
                        &mut inflight_async,
                    )
                    .is_err()
                    {
                        dev_dead = true;
                        exit_loop = true;
                        break;
                    }
                    if *shutdown_rx.borrow() || destroy_coord.is_shutdown_requested() {
                        exit_loop = true;
                        break;
                    }
                }
                _ => {
                    if !handle_uring_cqe(
                        qid,
                        &mut queue,
                        cqe,
                        &mut pending_submit,
                        &mut inflight_async,
                        &mut dev_dead,
                        &mut sync_reply_buf,
                        &completed,
                        &caps,
                        &handler,
                        &metrics,
                        &rt,
                        &destroyed,
                        &destroy_coord,
                        &mut drain_guard,
                    ) {
                        exit_loop = true;
                        break;
                    }
                }
            }
        }
    }

    // Drain all in-flight spawned async tasks before closing `ring_fd` and freeing `slots`.
    drain_inflight_async_replies(
        qid,
        &mut queue,
        &completed,
        &mut pending_submit,
        &mut inflight_async,
        &mut dev_dead,
        URING_DRAIN_TIMEOUT,
    );
    pending_submit = queue.ring.sq_pending();
    if !dev_dead && pending_submit > 0 {
        let _ = queue.ring.submit_and_wait(pending_submit, 0);
    }
    drain_guard.mark_now();
    // `queue` drops here: `queue.ring` (closing `ring_fd`) drops BEFORE `queue.slots`,
    // `queue.wake_efd`, and `queue.wake_buf`.
}

/// Process a single completed FUSE slot CQE. Returns `false` if the queue loop should exit.
#[allow(clippy::too_many_arguments)]
fn handle_uring_cqe<H: FuseHandler + 'static>(
    qid: u16,
    queue: &mut UringQueue,
    cqe: IoUringCqe32,
    pending_submit: &mut u32,
    inflight_async: &mut usize,
    dev_dead: &mut bool,
    sync_reply_buf: &mut Vec<u8>,
    completed: &Arc<CompletedReplyQueue>,
    caps: &Arc<NegotiatedCaps>,
    handler: &Arc<H>,
    metrics: &Arc<FuseV2Metrics>,
    rt: &tokio::runtime::Handle,
    destroyed: &Arc<AtomicBool>,
    destroy_coord: &Arc<UringDestroyCoord>,
    drain_guard: &mut WorkerDrainGuard,
) -> bool {
    let slot_idx = cqe.user_data as usize;
    if cqe.res < 0 {
        let errno = -cqe.res;
        if is_fatal_uring_cqe_errno(errno) {
            if slot_idx < queue.slots.len() {
                rollback_slot_if_armed(&mut queue.slots[slot_idx], handler, Some(rt));
            }
            *dev_dead = true;
            return false;
        }
        // P1-03 / F-P1-19: Re-arm `UringEntrySlot` on recoverable CQE errors (`-ENOENT`,
        // `-EINTR`, `-EAGAIN`); on `-ENOENT`, invoke any preserved `SyncRollback` before
        // re-registering the slot so aborted inline `LOOKUP`/`OPEN`/`OPENDIR`/`READDIRPLUS`
        // never leak lookup counts or open handles!
        if is_recoverable_uring_cqe_errno(errno) && slot_idx < queue.slots.len() {
            let sqe = rearm_slot_on_recoverable_cqe(
                &mut queue.slots[slot_idx],
                qid,
                slot_idx,
                errno,
                handler,
                Some(rt),
            );
            if queue.ring.push_sqe_flushing(sqe, pending_submit).is_err() {
                rollback_slot_if_armed(&mut queue.slots[slot_idx], handler, Some(rt));
                *dev_dead = true;
                return false;
            }
        } else if slot_idx < queue.slots.len() {
            // Unexpected non-fatal, non-recoverable negative CQE: staged reply was not
            // committed, so execute and clear any armed rollback cleanly.
            rollback_slot_if_armed(&mut queue.slots[slot_idx], handler, Some(rt));
        }
        return true;
    }
    if slot_idx >= queue.slots.len() {
        return true;
    }
    // Previous COMMIT_AND_FETCH succeeded (cqe.res >= 0): clear any armed rollback.
    queue.slots[slot_idx].pending_rollback = None;

    let (in_hdr, commit_id, payload_sz) = {
        let slot = &queue.slots[slot_idx];
        let commit_id = slot.header.ring_ent_in_out.commit_id;
        let payload_sz = (slot.header.ring_ent_in_out.payload_sz as usize).min(slot.payload.len());
        let in_hdr: FuseInHeader = unsafe {
            ptr::read_unaligned(slot.header.in_out.as_ptr().cast::<FuseInHeader>())
        };
        (in_hdr, commit_id, payload_sz)
    };

    if in_hdr.opcode == FUSE_DESTROY {
        let started = Instant::now();
        // P1-03: Signal all sibling CPU ring workers to stop & drain before invoking `handler.destroy()`.
        destroy_coord.request_shutdown();
        drain_inflight_async_replies(
            qid,
            queue,
            completed,
            pending_submit,
            inflight_async,
            dev_dead,
            URING_DRAIN_TIMEOUT,
        );
        drain_guard.mark_now();
        let _ = destroy_coord.wait_all_drained(URING_DRAIN_TIMEOUT);
        if !destroyed.swap(true, Ordering::AcqRel) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                rt.block_on(handler.destroy());
            }));
        }
        metrics.record_op(FUSE_DESTROY, started.elapsed().as_nanos() as u64, false);
        encode_uring_reply(&mut queue.slots[slot_idx], in_hdr.unique, 0, &[]);
        let sqe = queue.slots[slot_idx].make_sqe(
            FUSE_IO_URING_CMD_COMMIT_AND_FETCH,
            qid,
            commit_id,
            slot_idx,
        );
        if queue.ring.push_sqe_flushing(sqe, pending_submit).is_ok() {
            *pending_submit = queue.ring.sq_pending();
            if *pending_submit > 0 {
                let _ = queue.ring.submit_and_wait(*pending_submit, 0);
                *pending_submit = queue.ring.sq_pending();
            }
        }
        return false;
    }

    // Inline synchronous fast path: zero `rt.spawn`, zero `BoxFuture`, zero Tokio wakeup!
    if try_dispatch_uring_sync_slot(
        &mut queue.slots[slot_idx],
        in_hdr,
        payload_sz,
        handler,
        metrics,
        sync_reply_buf,
        Some(rt),
    ) {
        let sqe = queue.slots[slot_idx].make_sqe(
            FUSE_IO_URING_CMD_COMMIT_AND_FETCH,
            qid,
            commit_id,
            slot_idx,
        );
        if queue.ring.push_sqe_flushing(sqe, pending_submit).is_err() {
            rollback_slot_if_armed(&mut queue.slots[slot_idx], handler, Some(rt));
            *dev_dead = true;
            return false;
        }
        return true;
    }

    // Async cache-miss / I/O path: copy request input, leave `slots[slot_idx]` untouched
    // until completion, spawn onto Tokio (ZERO head-of-line blocking!), and wake via `wake_efd`.
    let op_in: [u8; FUSE_URING_OP_IN_OUT_SZ] = queue.slots[slot_idx].header.op_in;
    let payload: Vec<u8> = if payload_sz > 0 {
        queue.slots[slot_idx].payload[..payload_sz].to_vec()
    } else {
        Vec::new()
    };
    *inflight_async += 1;

    let h = Arc::clone(handler);
    let c = Arc::clone(caps);
    let m = Arc::clone(metrics);
    let completed_q = Arc::clone(completed);
    let wake_efd = Arc::clone(&queue.wake_efd);
    rt.spawn(async move {
        let mut guard = AsyncUringReplyGuard {
            slot_idx,
            commit_id,
            unique: in_hdr.unique,
            opcode: in_hdr.opcode,
            completed: completed_q,
            wake_efd,
            metrics: Arc::clone(&m),
            sent: false,
        };
        let (out_err, out_body) =
            dispatch_raw_request(in_hdr, &op_in, &payload, &c, &h, &m).await;
        guard.complete(out_err, out_body);
    });

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn io_uring_abi_struct_sizes_and_offsets_match_linux_headers() {
        assert_eq!(size_of::<IoSqringOffsets>(), 40);
        assert_eq!(size_of::<IoCqringOffsets>(), 40);
        assert_eq!(size_of::<IoUringParams>(), 120);
        assert_eq!(size_of::<IoUringSqe128>(), 128);
        assert_eq!(size_of::<IoUringCqe32>(), 32);
        assert_eq!(offset_of!(IoUringSqe128, cmd), 48);
        assert_eq!(offset_of!(IoUringSqe128, cmd_op), 8);
        assert_eq!(offset_of!(IoUringSqe128, addr), 16);
        assert_eq!(offset_of!(IoUringSqe128, len), 24);
        assert_eq!(offset_of!(IoUringSqe128, user_data), 32);
        assert_eq!(IORING_OP_URING_CMD, 46);
    }

    #[test]
    fn fuse_uring_gracefully_reports_unsupported_on_pre_6_14_kernel() {
        // On Linux 6.8 (no /sys/module/fuse/parameters/enable_uring), probe must return false.
        if !std::path::Path::new("/sys/module/fuse/parameters/enable_uring").exists() {
            assert!(!probe_fuse_uring_support());
        }
    }

    #[test]
    fn parse_possible_cpu_list_handles_single_range_and_disjoint_ranges() {
        assert_eq!(parse_possible_cpu_count("0\n"), Some(1));
        assert_eq!(parse_possible_cpu_count("0-7\n"), Some(8));
        assert_eq!(parse_possible_cpu_count("0-3,8-11\n"), Some(12));
        assert_eq!(parse_possible_cpu_count("0,2,4,6"), Some(7));
        assert_eq!(parse_possible_cpu_count(""), None);
        assert!(detect_nr_possible_cpus() >= 1);
    }

    #[test]
    fn encode_uring_reply_returns_eio_on_oversized_body_and_zeroes_flags() {
        let mut slot = UringEntrySlot::new(16);
        slot.header.ring_ent_in_out.flags = 0xDEAD_BEEF;
        slot.header.ring_ent_in_out.padding = 7;
        slot.header.ring_ent_in_out.reserved = 99;

        // Oversized reply must NOT truncate: must return -EIO and empty payload.
        let oversized = vec![0xAB; 32];
        encode_uring_reply(&mut slot, 42, 0, &oversized);
        let out_hdr: FuseOutHeader =
            unsafe { ptr::read_unaligned(slot.header.in_out.as_ptr().cast::<FuseOutHeader>()) };
        assert_eq!(out_hdr.unique, 42);
        assert_eq!(out_hdr.error, -libc::EIO);
        assert_eq!(out_hdr.len as usize, size_of::<FuseOutHeader>());
        assert_eq!(slot.header.ring_ent_in_out.flags, 0);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 0);
        assert_eq!(slot.header.ring_ent_in_out.padding, 0);
        assert_eq!(slot.header.ring_ent_in_out.reserved, 0);

        // Fitting reply copies bytes cleanly and zeroes flags.
        slot.header.ring_ent_in_out.flags = 1;
        encode_uring_reply(&mut slot, 43, 0, b"hello");
        let out_hdr2: FuseOutHeader =
            unsafe { ptr::read_unaligned(slot.header.in_out.as_ptr().cast::<FuseOutHeader>()) };
        assert_eq!(out_hdr2.unique, 43);
        assert_eq!(out_hdr2.error, 0);
        assert_eq!(out_hdr2.len as usize, size_of::<FuseOutHeader>() + 5);
        assert_eq!(slot.header.ring_ent_in_out.flags, 0);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 5);
        assert_eq!(&slot.payload[..5], b"hello");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn io_uring_ring_defer_taskrun_and_nonblocking_completed_reply_queue_eventfd_wakeup() {
        let mut fds = [-1i32; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let pipe_r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let _pipe_w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let wake_efd = Arc::new(create_wake_eventfd().expect("eventfd"));

        let mut slots = vec![
            UringEntrySlot::new(64),
            UringEntrySlot::new(64),
            UringEntrySlot::new(64),
        ];
        let mut wake_buf = Box::new(0u64);

        let mut ring = match IoUringRing::new(16) {
            Ok(r) => r,
            Err(libc::ENOSYS) | Err(libc::EPERM) => return,
            Err(e) => panic!("IoUringRing::new unexpected errno={e}"),
        };
        assert_ne!(
            ring.setup_flags & IORING_SETUP_SINGLE_ISSUER,
            0,
            "Linux 6.x must enable IORING_SETUP_SINGLE_ISSUER"
        );
        assert_ne!(
            ring.setup_flags & IORING_SETUP_DEFER_TASKRUN,
            0,
            "Linux 6.1+ must enable IORING_SETUP_DEFER_TASKRUN"
        );

        ring.register_files(&[pipe_r.as_raw_fd(), wake_efd.as_raw_fd()])
            .expect("register [dev_fd, wake_efd]");

        let completed = Arc::new(CompletedReplyQueue::new());
        let metrics = Arc::new(FuseV2Metrics::new());

        // Arm wake_efd POLL_ADD + READ in SQE128 ring.
        let mut pending = 0u32;
        ring.arm_wake_read(&mut *wake_buf as *mut u64, &mut pending)
            .expect("arm_wake_read");
        assert_eq!(pending, 2);

        // Spawn 3 concurrent async tasks to prove zero head-of-line blocking:
        // - slot 0: slow (80ms)
        // - slot 1: fast (immediate) -> MUST arrive & encode BEFORE slot 0!
        // - slot 2: panics inside AsyncUringReplyGuard -> MUST deliver -EIO & wake ring!
        {
            let cq = Arc::clone(&completed);
            let wf = Arc::clone(&wake_efd);
            let m = Arc::clone(&metrics);
            tokio::spawn(async move {
                let mut g = AsyncUringReplyGuard {
                    slot_idx: 0,
                    commit_id: 100,
                    unique: 1000,
                    opcode: 15,
                    completed: cq,
                    wake_efd: wf,
                    metrics: m,
                    sent: false,
                };
                tokio::time::sleep(Duration::from_millis(80)).await;
                g.complete(0, b"slow-slot-0".to_vec());
            });
        }
        {
            let cq = Arc::clone(&completed);
            let wf = Arc::clone(&wake_efd);
            let m = Arc::clone(&metrics);
            tokio::spawn(async move {
                let mut g = AsyncUringReplyGuard {
                    slot_idx: 1,
                    commit_id: 101,
                    unique: 1001,
                    opcode: 15,
                    completed: cq,
                    wake_efd: wf,
                    metrics: m,
                    sent: false,
                };
                g.complete(0, b"fast-slot-1".to_vec());
            });
        }
        {
            let cq = Arc::clone(&completed);
            let wf = Arc::clone(&wake_efd);
            let m = Arc::clone(&metrics);
            tokio::spawn(async move {
                let _g = AsyncUringReplyGuard {
                    slot_idx: 2,
                    commit_id: 102,
                    unique: 1002,
                    opcode: 15,
                    completed: cq,
                    wake_efd: wf,
                    metrics: m,
                    sent: false,
                };
                panic!("simulated async uring handler panic");
            });
        }

        // Run the ring event loop on a blocking thread (honoring SINGLE_ISSUER? Wait:
        // ring was created on this thread, so pump it right here on this thread!).
        let mut order: Vec<usize> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut wake_armed = true;
        while order.len() < 3 && Instant::now() < deadline {
            if !wake_armed {
                ring.arm_wake_read(&mut *wake_buf as *mut u64, &mut pending)
                    .expect("re-arm wake_read");
                wake_armed = true;
            }
            let submitted = ring.submit_and_wait(pending, 1).expect("submit_and_wait");
            pending = pending.saturating_sub(submitted);
            while let Some(cqe) = ring.pop_cqe() {
                if cqe.user_data == WAKE_USER_DATA {
                    wake_armed = false;
                    assert!(cqe.res == 8 || cqe.res == -libc::EAGAIN);
                    for rep in completed.drain_all() {
                        encode_uring_reply(
                            &mut slots[rep.slot_idx],
                            rep.unique,
                            rep.out_err,
                            &rep.out_body,
                        );
                        order.push(rep.slot_idx);
                    }
                }
            }
        }
        // Drop ring BEFORE slots and wake_buf!
        drop(ring);

        assert_eq!(order.len(), 3, "all 3 async slots must complete via eventfd wakeup");
        let pos_fast = order.iter().position(|&s| s == 1).unwrap();
        let pos_slow = order.iter().position(|&s| s == 0).unwrap();
        assert!(
            pos_fast < pos_slow,
            "fast slot 1 must complete before slow slot 0 (zero HOL blocking), order={order:?}"
        );

        let hdr0: FuseOutHeader =
            unsafe { ptr::read_unaligned(slots[0].header.in_out.as_ptr().cast::<FuseOutHeader>()) };
        assert_eq!((hdr0.unique, hdr0.error), (1000, 0));
        assert_eq!(&slots[0].payload[..11], b"slow-slot-0");

        let hdr1: FuseOutHeader =
            unsafe { ptr::read_unaligned(slots[1].header.in_out.as_ptr().cast::<FuseOutHeader>()) };
        assert_eq!((hdr1.unique, hdr1.error), (1001, 0));
        assert_eq!(&slots[1].payload[..11], b"fast-slot-1");

        let hdr2: FuseOutHeader =
            unsafe { ptr::read_unaligned(slots[2].header.in_out.as_ptr().cast::<FuseOutHeader>()) };
        assert_eq!((hdr2.unique, hdr2.error), (1002, -libc::EIO));
        assert_eq!(slots[2].header.ring_ent_in_out.payload_sz, 0);
    }

    #[test]
    fn uring_inline_sync_fast_path_handles_all_13_ops_noreply_ops_miss_and_panic() {
        use super::super::abi::{
            FuseAccessIn, FuseAttrOut, FuseEntryOut, FuseFlushIn, FuseGetattrIn, FuseGetxattrIn,
            FuseGetxattrOut, FuseIoctlIn, FuseIoctlOut, FuseOpenIn, FuseOpenOut, FuseReleaseIn,
            FuseSetattrIn, FuseStatxIn, FuseStatxOut, FUSE_ACCESS, FUSE_FLUSH, FUSE_GETATTR,
            FUSE_GETXATTR, FUSE_IOCTL, FUSE_LOOKUP, FUSE_OPEN, FUSE_OPENDIR, FUSE_READ,
            FUSE_READLINK, FUSE_RELEASE, FUSE_RELEASEDIR, FUSE_SETATTR, FUSE_STATX,
        };
        use super::super::dev_fuse::{IoctlReply, RequestContext, XattrReply};
        use std::sync::atomic::AtomicU64;

        struct UringSyncHandler {
            enabled: AtomicBool,
            panic_getattr: AtomicBool,
            sync_hits: AtomicU64,
            forgets: AtomicU64,
            interrupts: AtomicU64,
        }

        impl FuseHandler for UringSyncHandler {
            fn forget(&self, _nodeid: u64, nlookup: u64) {
                self.forgets.fetch_add(nlookup, Ordering::AcqRel);
            }
            fn interrupt(&self, _target_unique: u64) {
                self.interrupts.fetch_add(1, Ordering::AcqRel);
            }
            fn try_getattr_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseGetattrIn,
            ) -> Option<Result<FuseAttrOut, i32>> {
                if self.panic_getattr.load(Ordering::Acquire) {
                    panic!("simulated sync panic");
                }
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                let mut out = FuseAttrOut::default();
                out.attr.size = 1111;
                Some(Ok(out))
            }
            fn try_statx_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseStatxIn,
            ) -> Option<Result<FuseStatxOut, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                let mut out = FuseStatxOut::default();
                out.stat.size = 2222;
                Some(Ok(out))
            }
            fn try_lookup_sync(
                &self,
                _ctx: RequestContext,
                name: &[u8],
            ) -> Option<Result<FuseEntryOut, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                assert_eq!(name, b"uring_file.bin");
                Some(Ok(FuseEntryOut {
                    nodeid: 505,
                    ..Default::default()
                }))
            }
            fn try_open_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseOpenIn,
            ) -> Option<Result<FuseOpenOut, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(FuseOpenOut {
                    fh: 88,
                    open_flags: 0,
                    backing_id: 0,
                }))
            }
            fn try_flush_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseFlushIn,
            ) -> Option<Result<(), i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(()))
            }
            fn try_release_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseReleaseIn,
            ) -> Option<Result<(), i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(()))
            }
            fn try_getxattr_sync(
                &self,
                _ctx: RequestContext,
                name: &[u8],
                size: u32,
            ) -> Option<Result<XattrReply, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                assert_eq!(name, b"user.sha256");
                if size == 0 {
                    Some(Ok(XattrReply::Size(4)))
                } else {
                    Some(Ok(XattrReply::Data(b"abcd".to_vec())))
                }
            }
            fn try_access_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseAccessIn,
            ) -> Option<Result<(), i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(()))
            }
            fn try_readlink_sync(&self, _ctx: RequestContext) -> Option<Result<Vec<u8>, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(b"/symlink/target".to_vec()))
            }
            fn try_ioctl_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseIoctlIn,
            ) -> Option<Result<IoctlReply, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(IoctlReply {
                    result: 9,
                    data: b"xy".to_vec(),
                }))
            }
            fn try_setattr_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseSetattrIn,
            ) -> Option<Result<FuseAttrOut, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                let mut out = FuseAttrOut::default();
                out.attr.size = 3333;
                Some(Ok(out))
            }
            fn try_opendir_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseOpenIn,
            ) -> Option<Result<FuseOpenOut, i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(FuseOpenOut {
                    fh: 99,
                    open_flags: 0,
                    backing_id: 0,
                }))
            }
            fn try_releasedir_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseReleaseIn,
            ) -> Option<Result<(), i32>> {
                if !self.enabled.load(Ordering::Acquire) {
                    return None;
                }
                self.sync_hits.fetch_add(1, Ordering::AcqRel);
                Some(Ok(()))
            }
        }

        let handler = Arc::new(UringSyncHandler {
            enabled: AtomicBool::new(true),
            panic_getattr: AtomicBool::new(false),
            sync_hits: AtomicU64::new(0),
            forgets: AtomicU64::new(0),
            interrupts: AtomicU64::new(0),
        });
        let metrics = FuseV2Metrics::new();
        let mut slot = UringEntrySlot::new(1024);
        let mut reply_buf = Vec::with_capacity(4096);

        let run_slot = |slot: &mut UringEntrySlot,
                        reply_buf: &mut Vec<u8>,
                        opcode: u32,
                        unique: u64,
                        op_in: &[u8],
                        payload: &[u8]|
         -> bool {
            slot.header.op_in.fill(0);
            slot.header.op_in[..op_in.len()].copy_from_slice(op_in);
            slot.payload[..payload.len()].copy_from_slice(payload);
            let hdr = FuseInHeader {
                len: (size_of::<FuseInHeader>() + op_in.len() + payload.len()) as u32,
                opcode,
                unique,
                nodeid: 1,
                uid: 0,
                gid: 0,
                pid: 1,
                total_extlen: 0,
                padding: 0,
            };
            try_dispatch_uring_sync_slot(
                slot,
                hdr,
                payload.len(),
                &handler,
                &metrics,
                reply_buf,
                None,
            )
        };

        let read_out = |slot: &UringEntrySlot| -> (FuseOutHeader, Vec<u8>) {
            let out_hdr: FuseOutHeader =
                unsafe { ptr::read_unaligned(slot.header.in_out.as_ptr().cast::<FuseOutHeader>()) };
            let sz = slot.header.ring_ent_in_out.payload_sz as usize;
            (out_hdr, slot.payload[..sz].to_vec())
        };

        // Test all 13 try_*_sync opcodes with split (op_in, payload) layout.
        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_GETATTR, 1, struct_as_bytes(&FuseGetattrIn::default()), &[]));
        let (h, b) = read_out(&slot);
        assert_eq!((h.unique, h.error), (1, 0));
        assert_eq!(read_struct::<FuseAttrOut>(&b).unwrap().0.attr.size, 1111);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_STATX, 2, struct_as_bytes(&FuseStatxIn::default()), &[]));
        let (h, b) = read_out(&slot);
        assert_eq!((h.unique, h.error), (2, 0));
        assert_eq!(read_struct::<FuseStatxOut>(&b).unwrap().0.stat.size, 2222);

        // FUSE_LOOKUP: name lives in `payload`!
        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_LOOKUP, 3, &[], b"uring_file.bin\0"));
        let (h, b) = read_out(&slot);
        assert_eq!((h.unique, h.error), (3, 0));
        assert_eq!(read_struct::<FuseEntryOut>(&b).unwrap().0.nodeid, 505);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_OPEN, 4, struct_as_bytes(&FuseOpenIn::default()), &[]));
        assert_eq!(read_struct::<FuseOpenOut>(&read_out(&slot).1).unwrap().0.fh, 88);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_FLUSH, 5, struct_as_bytes(&FuseFlushIn::default()), &[]));
        assert_eq!(read_out(&slot).0.error, 0);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_RELEASE, 6, struct_as_bytes(&FuseReleaseIn::default()), &[]));
        assert_eq!(read_out(&slot).0.error, 0);

        // FUSE_GETXATTR: FuseGetxattrIn in `op_in`, name in `payload`!
        assert!(run_slot(
            &mut slot,
            &mut reply_buf,
            FUSE_GETXATTR,
            7,
            struct_as_bytes(&FuseGetxattrIn { size: 0, padding: 0 }),
            b"user.sha256\0",
        ));
        assert_eq!(read_struct::<FuseGetxattrOut>(&read_out(&slot).1).unwrap().0.size, 4);

        assert!(run_slot(
            &mut slot,
            &mut reply_buf,
            FUSE_GETXATTR,
            8,
            struct_as_bytes(&FuseGetxattrIn { size: 16, padding: 0 }),
            b"user.sha256\0",
        ));
        assert_eq!(read_out(&slot).1, b"abcd");

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_ACCESS, 9, struct_as_bytes(&FuseAccessIn::default()), &[]));
        assert_eq!(read_out(&slot).0.error, 0);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_READLINK, 10, &[], &[]));
        assert_eq!(read_out(&slot).1, b"/symlink/target");

        // FUSE_IOCTL: FuseIoctlIn in `op_in`, in_data in `payload`!
        let ioc_in = FuseIoctlIn {
            in_size: 3,
            ..Default::default()
        };
        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_IOCTL, 11, struct_as_bytes(&ioc_in), b"123"));
        let (_, ioc_body) = read_out(&slot);
        let (ioc_out, tail) = read_struct::<FuseIoctlOut>(&ioc_body).unwrap();
        assert_eq!(ioc_out.result, 9);
        assert_eq!(tail, b"xy");

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_SETATTR, 12, struct_as_bytes(&FuseSetattrIn::default()), &[]));
        assert_eq!(read_struct::<FuseAttrOut>(&read_out(&slot).1).unwrap().0.attr.size, 3333);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_OPENDIR, 13, struct_as_bytes(&FuseOpenIn::default()), &[]));
        assert_eq!(read_struct::<FuseOpenOut>(&read_out(&slot).1).unwrap().0.fh, 99);

        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_RELEASEDIR, 14, struct_as_bytes(&FuseReleaseIn::default()), &[]));
        assert_eq!(read_out(&slot).0.error, 0);

        assert_eq!(handler.sync_hits.load(Ordering::Acquire), 14);

        // No-reply ops handled inline too: FORGET, BATCH_FORGET, INTERRUPT.
        assert!(run_slot(
            &mut slot,
            &mut reply_buf,
            FUSE_FORGET,
            15,
            struct_as_bytes(&FuseForgetIn { nlookup: 3 }),
            &[],
        ));
        let bf = FuseBatchForgetIn { count: 1, dummy: 0 };
        let fo = FuseForgetOne { nodeid: 2, nlookup: 4 };
        assert!(run_slot(
            &mut slot,
            &mut reply_buf,
            FUSE_BATCH_FORGET,
            16,
            struct_as_bytes(&bf),
            struct_as_bytes(&fo),
        ));
        assert!(run_slot(
            &mut slot,
            &mut reply_buf,
            FUSE_INTERRUPT,
            17,
            struct_as_bytes(&FuseInterruptIn { unique: 42 }),
            &[],
        ));
        assert_eq!(handler.forgets.load(Ordering::Acquire), 7);
        assert_eq!(handler.interrupts.load(Ordering::Acquire), 1);

        // Async-only opcode (FUSE_READ) and disabled sync hook MUST return false (miss -> rt.spawn).
        assert!(!run_slot(&mut slot, &mut reply_buf, FUSE_READ, 18, &[], &[]));
        handler.enabled.store(false, Ordering::Release);
        assert!(!run_slot(&mut slot, &mut reply_buf, FUSE_GETATTR, 19, struct_as_bytes(&FuseGetattrIn::default()), &[]));

        // Handler panic MUST be caught cleanly and encoded as -EIO without killing the ring thread.
        handler.panic_getattr.store(true, Ordering::Release);
        assert!(run_slot(&mut slot, &mut reply_buf, FUSE_GETATTR, 20, struct_as_bytes(&FuseGetattrIn::default()), &[]));
        let (h_panic, b_panic) = read_out(&slot);
        assert_eq!((h_panic.unique, h_panic.error), (20, -libc::EIO));
        assert!(b_panic.is_empty());
    }

    #[test]
    fn uring_slot_rearm_recoverable_errnos_sq_pending_and_destroy_coord() {
        // 1. P1-03 recoverable CQE errno classification.
        assert!(is_recoverable_uring_cqe_errno(libc::ENOENT));
        assert!(is_recoverable_uring_cqe_errno(libc::EINTR));
        assert!(is_recoverable_uring_cqe_errno(libc::EAGAIN));
        assert!(!is_recoverable_uring_cqe_errno(libc::ENODEV));
        assert!(!is_recoverable_uring_cqe_errno(libc::EBADF));
        assert!(!is_recoverable_uring_cqe_errno(libc::EIO));

        // 2. P1-03 + R2-P1-4 UringEntrySlot re-arm SQE logic:
        //    - On EINTR/EAGAIN with commit_id != 0: preserves commit_id, in_out, and payload_sz
        //      and re-issues COMMIT_AND_FETCH.
        //    - On ENOENT: clears commit_id/in_out/payload_sz to 0 and re-issues REGISTER.
        //    - On EINTR/EAGAIN with commit_id == 0: clears in_out/payload_sz and re-issues REGISTER.
        let mut slot = UringEntrySlot::new(4096);
        slot.header.in_out[..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        slot.header.ring_ent_in_out.commit_id = 77;
        slot.header.ring_ent_in_out.payload_sz = 128;

        let sqe_eintr = slot.make_rearm_fetch_sqe(3, 5, libc::EINTR);
        assert_eq!(sqe_eintr.cmd_op, FUSE_IO_URING_CMD_COMMIT_AND_FETCH);
        assert_eq!(slot.header.ring_ent_in_out.commit_id, 77);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 128);
        assert_eq!(
            &slot.header.in_out[..8],
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );

        let sqe_eagain_commit = slot.make_rearm_fetch_sqe(3, 5, libc::EAGAIN);
        assert_eq!(sqe_eagain_commit.cmd_op, FUSE_IO_URING_CMD_COMMIT_AND_FETCH);
        assert_eq!(slot.header.ring_ent_in_out.commit_id, 77);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 128);
        assert_eq!(
            &slot.header.in_out[..8],
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        );

        let sqe_enoent = slot.make_rearm_fetch_sqe(3, 5, libc::ENOENT);
        assert_eq!(sqe_enoent.cmd_op, FUSE_IO_URING_CMD_REGISTER);
        assert_eq!(slot.header.ring_ent_in_out.commit_id, 0);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 0);
        assert!(slot.header.in_out.iter().all(|&b| b == 0));

        slot.header.in_out[0] = 0xAA;
        slot.header.ring_ent_in_out.payload_sz = 64;
        let sqe_eagain = slot.make_rearm_fetch_sqe(3, 5, libc::EAGAIN);
        assert_eq!(sqe_eagain.cmd_op, FUSE_IO_URING_CMD_REGISTER);
        assert_eq!(slot.header.ring_ent_in_out.commit_id, 0);
        assert_eq!(slot.header.ring_ent_in_out.payload_sz, 0);
        assert_eq!(slot.header.in_out[0], 0);

        // 3. P1-03 IoUringRing::sq_pending() reflects exact (sq_tail - sq_head) count.
        if let Ok(mut ring) = IoUringRing::new(16) {
            assert_eq!(ring.sq_pending(), 0);
            let nop: IoUringSqe128 = unsafe { std::mem::zeroed() }; // opcode 0 = IORING_OP_NOP
            assert!(ring.push_sqe(nop).is_ok());
            assert_eq!(ring.sq_pending(), 1);
            assert!(ring.push_sqe(nop).is_ok());
            assert_eq!(ring.sq_pending(), 2);
            let _ = ring.submit_and_wait(2, 2);
            assert_eq!(ring.sq_pending(), 0);
        }

        // 4. P1-03 UringDestroyCoord wakes all sibling eventfds and blocks until all workers drain.
        let efd0 = Arc::new(create_wake_eventfd().expect("eventfd 0"));
        let efd1 = Arc::new(create_wake_eventfd().expect("eventfd 1"));
        let coord = Arc::new(UringDestroyCoord::new(
            vec![Arc::clone(&efd0), Arc::clone(&efd1)],
            2,
        ));
        assert!(!coord.is_shutdown_requested());
        coord.request_shutdown();
        assert!(coord.is_shutdown_requested());

        // Both sibling eventfds must have been signaled non-blocking.
        for efd in [&efd0, &efd1] {
            let mut val = 0u64;
            let n = unsafe {
                libc::read(
                    efd.as_raw_fd(),
                    (&mut val as *mut u64).cast::<libc::c_void>(),
                    size_of::<u64>(),
                )
            };
            assert_eq!(n as usize, size_of::<u64>());
            assert!(val >= 1, "sibling eventfd must be woken by request_shutdown");
        }

        let mut g0 = WorkerDrainGuard::new(Arc::clone(&coord));
        let g1 = WorkerDrainGuard::new(Arc::clone(&coord));
        g0.mark_now();
        // Still waiting on sibling worker 1 -> tiny timeout must return false.
        assert!(!coord.wait_all_drained(Duration::from_millis(10)));
        // Dropping sibling worker 1's guard must immediately satisfy the destroy barrier.
        drop(g1);
        assert!(coord.wait_all_drained(Duration::from_millis(200)));
    }

    #[tokio::test]
    async fn f_p1_19_uring_slot_preserves_and_executes_sync_rollback_on_enoent() {
        use super::super::abi::{
            FuseAttr, FuseEntryOut, FuseOpenIn, FuseOpenOut, FUSE_LOOKUP, FUSE_OPEN, FUSE_OPENDIR,
        };
        use super::super::dev_fuse::BoxFuture;
        use std::sync::atomic::AtomicU64;

        struct RollbackMockHandler {
            forgets: Mutex<Vec<(u64, u64)>>,
            sync_releases: Mutex<Vec<u64>>,
            async_releases: Mutex<Vec<u64>>,
            sync_releasedirs: Mutex<Vec<u64>>,
            allow_sync_release: AtomicBool,
            next_fh: AtomicU64,
        }

        impl FuseHandler for RollbackMockHandler {
            fn try_lookup_sync(
                &self,
                _ctx: RequestContext,
                _name: &[u8],
            ) -> Option<std::result::Result<FuseEntryOut, i32>> {
                Some(Ok(FuseEntryOut {
                    nodeid: 505,
                    attr: FuseAttr {
                        ino: 505,
                        ..Default::default()
                    },
                    ..Default::default()
                }))
            }
            fn try_open_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseOpenIn,
            ) -> Option<std::result::Result<FuseOpenOut, i32>> {
                let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                Some(Ok(FuseOpenOut {
                    fh,
                    open_flags: 0,
                    backing_id: 0,
                }))
            }
            fn try_opendir_sync(
                &self,
                _ctx: RequestContext,
                _req: FuseOpenIn,
            ) -> Option<std::result::Result<FuseOpenOut, i32>> {
                let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
                Some(Ok(FuseOpenOut {
                    fh,
                    open_flags: 0,
                    backing_id: 0,
                }))
            }
            fn try_release_sync(
                &self,
                _ctx: RequestContext,
                req: FuseReleaseIn,
            ) -> Option<std::result::Result<(), i32>> {
                if self.allow_sync_release.load(Ordering::Acquire) {
                    self.sync_releases.lock().unwrap().push(req.fh);
                    Some(Ok(()))
                } else {
                    None
                }
            }
            fn release(
                &self,
                _ctx: RequestContext,
                req: FuseReleaseIn,
            ) -> BoxFuture<'_, std::result::Result<(), i32>> {
                self.async_releases.lock().unwrap().push(req.fh);
                Box::pin(async { Ok(()) })
            }
            fn try_releasedir_sync(
                &self,
                _ctx: RequestContext,
                req: FuseReleaseIn,
            ) -> Option<std::result::Result<(), i32>> {
                self.sync_releasedirs.lock().unwrap().push(req.fh);
                Some(Ok(()))
            }
            fn forget(&self, nodeid: u64, nlookup: u64) {
                self.forgets.lock().unwrap().push((nodeid, nlookup));
            }
        }

        let handler = Arc::new(RollbackMockHandler {
            forgets: Mutex::new(Vec::new()),
            sync_releases: Mutex::new(Vec::new()),
            async_releases: Mutex::new(Vec::new()),
            sync_releasedirs: Mutex::new(Vec::new()),
            allow_sync_release: AtomicBool::new(true),
            next_fh: AtomicU64::new(100),
        });
        let metrics = Arc::new(FuseV2Metrics::new());
        let rt = tokio::runtime::Handle::current();
        let mut slot = UringEntrySlot::new(1024);
        let mut reply_buf = Vec::new();

        // 1. Inline FUSE_LOOKUP arms `PendingRollback::Lookup { nodeid: 505 }`.
        slot.header.op_in.fill(0);
        slot.payload[..5].copy_from_slice(b"file\0");
        slot.header.ring_ent_in_out.commit_id = 42;
        let lookup_hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + 5) as u32,
            opcode: FUSE_LOOKUP,
            unique: 1,
            nodeid: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        assert!(try_dispatch_uring_sync_slot(
            &mut slot,
            lookup_hdr,
            5,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        assert!(slot.pending_rollback.is_some());

        // `-EINTR` retry of COMMIT_AND_FETCH must PRESERVE `pending_rollback` without invoking forget!
        let sqe_retry =
            rearm_slot_on_recoverable_cqe(&mut slot, 0, 0, libc::EINTR, &handler, Some(&rt));
        assert_eq!(sqe_retry.cmd_op, FUSE_IO_URING_CMD_COMMIT_AND_FETCH);
        assert!(slot.pending_rollback.is_some());
        assert!(handler.forgets.lock().unwrap().is_empty());

        // `-ENOENT` must execute `forget(505, 1)`, clear `pending_rollback`, and re-arm REGISTER!
        let sqe_abort =
            rearm_slot_on_recoverable_cqe(&mut slot, 0, 0, libc::ENOENT, &handler, Some(&rt));
        assert_eq!(sqe_abort.cmd_op, FUSE_IO_URING_CMD_REGISTER);
        assert!(slot.pending_rollback.is_none());
        assert_eq!(*handler.forgets.lock().unwrap(), vec![(505, 1)]);

        // 2. Inline FUSE_OPEN + `-ENOENT` invokes `try_release_sync` (and falls back to async `release`).
        let open_in = FuseOpenIn {
            flags: libc::O_RDONLY as u32,
            open_flags: 0,
        };
        let open_bytes = struct_as_bytes(&open_in);
        slot.header.op_in.fill(0);
        slot.header.op_in[..open_bytes.len()].copy_from_slice(open_bytes);
        slot.header.ring_ent_in_out.commit_id = 43;
        let open_hdr = FuseInHeader {
            len: (size_of::<FuseInHeader>() + open_bytes.len()) as u32,
            opcode: FUSE_OPEN,
            unique: 2,
            nodeid: 505,
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        assert!(try_dispatch_uring_sync_slot(
            &mut slot,
            open_hdr,
            0,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        let _ = rearm_slot_on_recoverable_cqe(&mut slot, 0, 0, libc::ENOENT, &handler, Some(&rt));
        assert_eq!(*handler.sync_releases.lock().unwrap(), vec![100]);

        // Async fallback when `try_release_sync` returns None.
        handler.allow_sync_release.store(false, Ordering::Release);
        slot.header.ring_ent_in_out.commit_id = 44;
        assert!(try_dispatch_uring_sync_slot(
            &mut slot,
            open_hdr,
            0,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        let _ = rearm_slot_on_recoverable_cqe(&mut slot, 0, 0, libc::ENOENT, &handler, Some(&rt));
        for _ in 0..50 {
            if !handler.async_releases.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(*handler.async_releases.lock().unwrap(), vec![101]);

        // 3. Inline FUSE_OPENDIR + `-ENOENT` invokes `try_releasedir_sync`.
        slot.header.ring_ent_in_out.commit_id = 45;
        let opendir_hdr = FuseInHeader {
            opcode: FUSE_OPENDIR,
            unique: 3,
            ..open_hdr
        };
        assert!(try_dispatch_uring_sync_slot(
            &mut slot,
            opendir_hdr,
            0,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        let _ = rearm_slot_on_recoverable_cqe(&mut slot, 0, 0, libc::ENOENT, &handler, Some(&rt));
        assert_eq!(*handler.sync_releasedirs.lock().unwrap(), vec![102]);

        // 4. Oversized inline reply (`-EIO` truncation) MUST execute SyncRollback immediately!
        handler.forgets.lock().unwrap().clear();
        let mut tiny_slot = UringEntrySlot::new(8); // smaller than FuseEntryOut
        tiny_slot.payload[..5].copy_from_slice(b"file\0");
        assert!(try_dispatch_uring_sync_slot(
            &mut tiny_slot,
            lookup_hdr,
            5,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        let out_hdr: FuseOutHeader = unsafe {
            ptr::read_unaligned(tiny_slot.header.in_out.as_ptr().cast::<FuseOutHeader>())
        };
        assert_eq!(out_hdr.error, -libc::EIO);
        assert!(tiny_slot.pending_rollback.is_none());
        assert_eq!(
            *handler.forgets.lock().unwrap(),
            vec![(505, 1)],
            "F-P1-19: oversized inline reply (-EIO) must immediately execute SyncRollback"
        );

        // 5. `rollback_slot_if_armed` (push_sqe_flushing Err / unexpected negative CQE) rolls back cleanly.
        handler.forgets.lock().unwrap().clear();
        slot.header.op_in.fill(0);
        slot.payload[..5].copy_from_slice(b"file\0");
        assert!(try_dispatch_uring_sync_slot(
            &mut slot,
            lookup_hdr,
            5,
            &handler,
            &metrics,
            &mut reply_buf,
            Some(&rt),
        ));
        assert!(slot.pending_rollback.is_some());
        rollback_slot_if_armed(&mut slot, &handler, Some(&rt));
        assert!(slot.pending_rollback.is_none());
        assert_eq!(*handler.forgets.lock().unwrap(), vec![(505, 1)]);
    }
}
