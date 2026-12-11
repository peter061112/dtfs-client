//! Native Linux 6.0–6.18+ FUSE Kernel Protocol ABI (`ABI 7.36` → `7.45`).
//!
//! Every `#[repr(C)]` structure, field offset, constant, and ioctl number is
//! verified against `/usr/include/linux/fuse.h` (Linux 6.8, ABI 7.39) and
//! upstream Linux 6.9–6.16 `include/uapi/linux/fuse.h` (ABI 7.40–7.44:
//! `FUSE_PASSTHROUGH`, `FUSE_OVER_IO_URING`, `FUSE_REQUEST_TIMEOUT`,
//! `FUSE_COPY_FILE_RANGE_64`).

use dtfs_client::FileStat;
use std::mem::{align_of, size_of};

/// FUSE kernel major version (always 7).
pub const FUSE_KERNEL_VERSION: u32 = 7;
/// Highest FUSE kernel minor version actively targeted by this engine
/// (7.45 covers Linux 6.13–6.18+ `FUSE_OVER_IO_URING`, `FUSE_REQUEST_TIMEOUT` 7.43,
/// and `FUSE_COPY_FILE_RANGE_64` 7.45, negotiating down cleanly on older kernels).
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 45;
/// Root inode nodeid in FUSE protocol.
pub const FUSE_ROOT_ID: u64 = 1;

/// Minimum `/dev/fuse` read buffer mandated by the kernel.
pub const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Legacy compatibility struct sizes from `<linux/fuse.h>`.
pub const FUSE_COMPAT_ENTRY_OUT_SIZE: usize = 120;
pub const FUSE_COMPAT_ATTR_OUT_SIZE: usize = 96;
pub const FUSE_COMPAT_MKNOD_IN_SIZE: usize = 8;
pub const FUSE_COMPAT_WRITE_IN_SIZE: usize = 24;
pub const FUSE_COMPAT_STATFS_SIZE: usize = 48;
pub const FUSE_COMPAT_SETXATTR_IN_SIZE: usize = 8;
pub const FUSE_COMPAT_INIT_OUT_SIZE: usize = 8;
pub const FUSE_COMPAT_22_INIT_OUT_SIZE: usize = 24;
/// Standard `struct fuse_init_out` size for ABI >= 7.23 (Linux 6.0 through 6.18+ = 64 bytes).
pub const FUSE_INIT_OUT_SIZE: usize = 64;

// ---------------------------------------------------------------------------
// 64-bit FUSE_INIT capability flags (low 32 bits in `flags`, high 32 in `flags2`)
// ---------------------------------------------------------------------------
pub const FUSE_ASYNC_READ: u64 = 1 << 0;
pub const FUSE_POSIX_LOCKS: u64 = 1 << 1;
pub const FUSE_FILE_OPS: u64 = 1 << 2;
pub const FUSE_ATOMIC_O_TRUNC: u64 = 1 << 3;
pub const FUSE_EXPORT_SUPPORT: u64 = 1 << 4;
pub const FUSE_BIG_WRITES: u64 = 1 << 5;
pub const FUSE_DONT_MASK: u64 = 1 << 6;
pub const FUSE_SPLICE_WRITE: u64 = 1 << 7;
pub const FUSE_SPLICE_MOVE: u64 = 1 << 8;
pub const FUSE_SPLICE_READ: u64 = 1 << 9;
pub const FUSE_FLOCK_LOCKS: u64 = 1 << 10;
pub const FUSE_HAS_IOCTL_DIR: u64 = 1 << 11;
pub const FUSE_AUTO_INVAL_DATA: u64 = 1 << 12;
pub const FUSE_DO_READDIRPLUS: u64 = 1 << 13;
pub const FUSE_READDIRPLUS_AUTO: u64 = 1 << 14;
pub const FUSE_ASYNC_DIO: u64 = 1 << 15;
pub const FUSE_WRITEBACK_CACHE: u64 = 1 << 16;
pub const FUSE_NO_OPEN_SUPPORT: u64 = 1 << 17;
pub const FUSE_PARALLEL_DIROPS: u64 = 1 << 18;
pub const FUSE_HANDLE_KILLPRIV: u64 = 1 << 19;
pub const FUSE_POSIX_ACL: u64 = 1 << 20;
pub const FUSE_ABORT_ERROR: u64 = 1 << 21;
pub const FUSE_MAX_PAGES: u64 = 1 << 22;
pub const FUSE_CACHE_SYMLINKS: u64 = 1 << 23;
pub const FUSE_NO_OPENDIR_SUPPORT: u64 = 1 << 24;
pub const FUSE_EXPLICIT_INVAL_DATA: u64 = 1 << 25;
pub const FUSE_MAP_ALIGNMENT: u64 = 1 << 26;
pub const FUSE_SUBMOUNTS: u64 = 1 << 27;
pub const FUSE_HANDLE_KILLPRIV_V2: u64 = 1 << 28;
pub const FUSE_SETXATTR_EXT: u64 = 1 << 29;
pub const FUSE_INIT_EXT: u64 = 1 << 30;
pub const FUSE_INIT_RESERVED: u64 = 1 << 31;
// Bits 32..63 are transmitted in `flags2` (shifted right by 32) when FUSE_INIT_EXT is set.
pub const FUSE_SECURITY_CTX: u64 = 1 << 32;
pub const FUSE_HAS_INODE_DAX: u64 = 1 << 33;
pub const FUSE_CREATE_SUPP_GROUP: u64 = 1 << 34;
pub const FUSE_HAS_EXPIRE_ONLY: u64 = 1 << 35;
pub const FUSE_DIRECT_IO_ALLOW_MMAP: u64 = 1 << 36;
pub const FUSE_PASSTHROUGH: u64 = 1 << 37;
pub const FUSE_NO_EXPORT_SUPPORT: u64 = 1 << 38;
pub const FUSE_HAS_RESEND: u64 = 1 << 39;
pub const FUSE_ALLOW_IDMAP: u64 = 1 << 40;
pub const FUSE_OVER_IO_URING: u64 = 1 << 41;
pub const FUSE_REQUEST_TIMEOUT: u64 = 1 << 42;

// ---------------------------------------------------------------------------
// FOPEN_* flags returned in FuseOpenOut.open_flags
// ---------------------------------------------------------------------------
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;
pub const FOPEN_NONSEEKABLE: u32 = 1 << 2;
pub const FOPEN_CACHE_DIR: u32 = 1 << 3;
pub const FOPEN_STREAM: u32 = 1 << 4;
pub const FOPEN_NOFLUSH: u32 = 1 << 5;
pub const FOPEN_PARALLEL_DIRECT_WRITES: u32 = 1 << 6;
pub const FOPEN_PASSTHROUGH: u32 = 1 << 7;

// ---------------------------------------------------------------------------
// FATTR_* bitmasks in FuseSetattrIn.valid
// ---------------------------------------------------------------------------
pub const FATTR_MODE: u32 = 1 << 0;
pub const FATTR_UID: u32 = 1 << 1;
pub const FATTR_GID: u32 = 1 << 2;
pub const FATTR_SIZE: u32 = 1 << 3;
pub const FATTR_ATIME: u32 = 1 << 4;
pub const FATTR_MTIME: u32 = 1 << 5;
pub const FATTR_FH: u32 = 1 << 6;
pub const FATTR_ATIME_NOW: u32 = 1 << 7;
pub const FATTR_MTIME_NOW: u32 = 1 << 8;
pub const FATTR_LOCKOWNER: u32 = 1 << 9;
pub const FATTR_CTIME: u32 = 1 << 10;
pub const FATTR_KILL_SUIDGID: u32 = 1 << 11;

// ---------------------------------------------------------------------------
// Operation-specific flags
// ---------------------------------------------------------------------------
pub const FUSE_RELEASE_FLUSH: u32 = 1 << 0;
pub const FUSE_RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;

pub const FUSE_GETATTR_FH: u32 = 1 << 0;
pub const FUSE_LK_FLOCK: u32 = 1 << 0;

pub const FUSE_WRITE_CACHE: u32 = 1 << 0;
pub const FUSE_WRITE_LOCKOWNER: u32 = 1 << 1;
pub const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;

pub const FUSE_READ_LOCKOWNER: u32 = 1 << 1;

pub const FUSE_IOCTL_COMPAT: u32 = 1 << 0;
pub const FUSE_IOCTL_UNRESTRICTED: u32 = 1 << 1;
pub const FUSE_IOCTL_RETRY: u32 = 1 << 2;
pub const FUSE_IOCTL_32BIT: u32 = 1 << 3;
pub const FUSE_IOCTL_DIR: u32 = 1 << 4;
pub const FUSE_IOCTL_COMPAT_X32: u32 = 1 << 5;
pub const FUSE_IOCTL_MAX_IOV: u32 = 256;

pub const FUSE_FSYNC_FDATASYNC: u32 = 1 << 0;
pub const FUSE_ATTR_SUBMOUNT: u32 = 1 << 0;
pub const FUSE_ATTR_DAX: u32 = 1 << 1;
pub const FUSE_OPEN_KILL_SUIDGID: u32 = 1 << 0;
pub const FUSE_SETXATTR_ACL_KILL_SGID: u32 = 1 << 0;

/// Linux `renameat2(2)` / `FUSE_RENAME2` flags.
pub const FUSE_RENAME_NOREPLACE: u32 = 1 << 0;
pub const FUSE_RENAME_EXCHANGE: u32 = 1 << 1;
pub const FUSE_RENAME_WHITEOUT: u32 = 1 << 2;
pub const RENAME_NOREPLACE: u32 = FUSE_RENAME_NOREPLACE;
pub const RENAME_EXCHANGE: u32 = FUSE_RENAME_EXCHANGE;
pub const RENAME_WHITEOUT: u32 = FUSE_RENAME_WHITEOUT;

/// `FUSE_NOTIFY_INVAL_ENTRY` flag (ABI 7.38+ / Linux 6.2+).
pub const FUSE_EXPIRE_ONLY: u32 = 1 << 0;

/// Extension types in `FuseExtHeader`.
pub const FUSE_MAX_NR_SECCTX: u32 = 31;
pub const FUSE_EXT_GROUPS: u32 = 32;

/// `statx(2)` basic mask bits (`<linux/stat.h>`).
pub const STATX_TYPE: u32 = 0x0000_0001;
pub const STATX_MODE: u32 = 0x0000_0002;
pub const STATX_NLINK: u32 = 0x0000_0004;
pub const STATX_UID: u32 = 0x0000_0008;
pub const STATX_GID: u32 = 0x0000_0010;
pub const STATX_ATIME: u32 = 0x0000_0020;
pub const STATX_MTIME: u32 = 0x0000_0040;
pub const STATX_CTIME: u32 = 0x0000_0080;
pub const STATX_INO: u32 = 0x0000_0100;
pub const STATX_SIZE: u32 = 0x0000_0200;
pub const STATX_BLOCKS: u32 = 0x0000_0400;
pub const STATX_BASIC_STATS: u32 = 0x0000_07ff;
pub const STATX_BTIME: u32 = 0x0000_0800;

// ---------------------------------------------------------------------------
// FUSE notify codes (written to `/dev/fuse` with `unique = 0`, `error = code`)
// ---------------------------------------------------------------------------
pub const FUSE_NOTIFY_POLL: i32 = 1;
pub const FUSE_NOTIFY_INVAL_INODE: i32 = 2;
pub const FUSE_NOTIFY_INVAL_ENTRY: i32 = 3;
pub const FUSE_NOTIFY_STORE: i32 = 4;
pub const FUSE_NOTIFY_RETRIEVE: i32 = 5;
pub const FUSE_NOTIFY_DELETE: i32 = 6;

// ---------------------------------------------------------------------------
// Linux ioctl numbers (verified via `<sys/ioctl.h>` + `<linux/fuse.h>` + `<linux/fs.h>`)
// ---------------------------------------------------------------------------
pub const FUSE_DEV_IOC_MAGIC: u32 = 229;
/// `_IOR(229, 0, uint32_t)` — clone a `/dev/fuse` queue fd from the master fd.
pub const FUSE_DEV_IOC_CLONE: libc::Ioctl = 0x8004_e500u32 as libc::Ioctl;
/// `_IOW(229, 1, struct fuse_backing_map)` (16 bytes) — register passthrough backing fd (Linux 6.9+).
pub const FUSE_DEV_IOC_BACKING_OPEN: libc::Ioctl = 0x4010_e501u32 as libc::Ioctl;
/// `_IOW(229, 2, uint32_t)` — close passthrough backing_id (Linux 6.9+).
pub const FUSE_DEV_IOC_BACKING_CLOSE: libc::Ioctl = 0x4004_e502u32 as libc::Ioctl;
/// `_IOW(0x94, 9, int)` — whole-file COW reflink clone.
pub const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;
/// `_IOW(0x94, 13, struct file_clone_range)` (32 bytes) — range COW reflink clone.
pub const FICLONERANGE: libc::Ioctl = 0x4020_940du32 as libc::Ioctl;

// ---------------------------------------------------------------------------
// FUSE opcodes (1..=53)
// ---------------------------------------------------------------------------
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_READLINK: u32 = 5;
pub const FUSE_SYMLINK: u32 = 6;
pub const FUSE_MKNOD: u32 = 8;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_LINK: u32 = 13;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_SETXATTR: u32 = 21;
pub const FUSE_GETXATTR: u32 = 22;
pub const FUSE_LISTXATTR: u32 = 23;
pub const FUSE_REMOVEXATTR: u32 = 24;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_FSYNCDIR: u32 = 30;
pub const FUSE_GETLK: u32 = 31;
pub const FUSE_SETLK: u32 = 32;
pub const FUSE_SETLKW: u32 = 33;
pub const FUSE_ACCESS: u32 = 34;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_INTERRUPT: u32 = 36;
pub const FUSE_BMAP: u32 = 37;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_IOCTL: u32 = 39;
pub const FUSE_POLL: u32 = 40;
pub const FUSE_NOTIFY_REPLY: u32 = 41;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_FALLOCATE: u32 = 43;
pub const FUSE_READDIRPLUS: u32 = 44;
pub const FUSE_RENAME2: u32 = 45;
pub const FUSE_LSEEK: u32 = 46;
pub const FUSE_COPY_FILE_RANGE: u32 = 47;
pub const FUSE_SETUPMAPPING: u32 = 48;
pub const FUSE_REMOVEMAPPING: u32 = 49;
pub const FUSE_SYNCFS: u32 = 50;
pub const FUSE_TMPFILE: u32 = 51;
pub const FUSE_STATX: u32 = 52;
pub const FUSE_COPY_FILE_RANGE_64: u32 = 53;

/// Maximum opcode ID tracked in dense metric tables.
pub const FUSE_OPCODE_MAX: usize = 54;

/// Human-readable opcode name for metrics and logging.
pub fn opcode_name(opcode: u32) -> &'static str {
    match opcode {
        FUSE_LOOKUP => "lookup",
        FUSE_FORGET => "forget",
        FUSE_GETATTR => "getattr",
        FUSE_SETATTR => "setattr",
        FUSE_READLINK => "readlink",
        FUSE_SYMLINK => "symlink",
        FUSE_MKNOD => "mknod",
        FUSE_MKDIR => "mkdir",
        FUSE_UNLINK => "unlink",
        FUSE_RMDIR => "rmdir",
        FUSE_RENAME => "rename",
        FUSE_LINK => "link",
        FUSE_OPEN => "open",
        FUSE_READ => "read",
        FUSE_WRITE => "write",
        FUSE_STATFS => "statfs",
        FUSE_RELEASE => "release",
        FUSE_FSYNC => "fsync",
        FUSE_SETXATTR => "setxattr",
        FUSE_GETXATTR => "getxattr",
        FUSE_LISTXATTR => "listxattr",
        FUSE_REMOVEXATTR => "removexattr",
        FUSE_FLUSH => "flush",
        FUSE_INIT => "init",
        FUSE_OPENDIR => "opendir",
        FUSE_READDIR => "readdir",
        FUSE_RELEASEDIR => "releasedir",
        FUSE_FSYNCDIR => "fsyncdir",
        FUSE_GETLK => "getlk",
        FUSE_SETLK => "setlk",
        FUSE_SETLKW => "setlkw",
        FUSE_ACCESS => "access",
        FUSE_CREATE => "create",
        FUSE_INTERRUPT => "interrupt",
        FUSE_BMAP => "bmap",
        FUSE_DESTROY => "destroy",
        FUSE_IOCTL => "ioctl",
        FUSE_POLL => "poll",
        FUSE_NOTIFY_REPLY => "notify_reply",
        FUSE_BATCH_FORGET => "batch_forget",
        FUSE_FALLOCATE => "fallocate",
        FUSE_READDIRPLUS => "readdirplus",
        FUSE_RENAME2 => "rename2",
        FUSE_LSEEK => "lseek",
        FUSE_COPY_FILE_RANGE => "copy_file_range",
        FUSE_SETUPMAPPING => "setupmapping",
        FUSE_REMOVEMAPPING => "removemapping",
        FUSE_SYNCFS => "syncfs",
        FUSE_TMPFILE => "tmpfile",
        FUSE_STATX => "statx",
        FUSE_COPY_FILE_RANGE_64 => "copy_file_range_64",
        7 => "unknown_7",
        19 => "unknown_19",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// FUSE-over-io_uring ABI constants (Linux 6.14+, ABI 7.42+)
// ---------------------------------------------------------------------------
pub const FUSE_URING_IN_OUT_HEADER_SZ: usize = 128;
pub const FUSE_URING_OP_IN_OUT_SZ: usize = 128;
pub const FUSE_URING_IOV_SEGS: usize = 2;

pub const FUSE_IO_URING_CMD_INVALID: u32 = 0;
pub const FUSE_IO_URING_CMD_REGISTER: u32 = 1;
pub const FUSE_IO_URING_CMD_COMMIT_AND_FETCH: u32 = 2;

// ---------------------------------------------------------------------------
// Exact #[repr(C)] Kernel ABI Structures
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    /// Length of trailing extensions in 8-byte units (ABI 7.38+).
    pub total_extlen: u16,
    pub padding: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseOutHeader {
    pub len: u32,
    /// Negative errno on error, 0 on success, or positive `FUSE_NOTIFY_*` when `unique == 0`.
    pub error: i32,
    pub unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseSxTime {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub reserved: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseStatx {
    pub mask: u32,
    pub blksize: u32,
    pub attributes: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub spare0: [u16; 1],
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub attributes_mask: u64,
    pub atime: FuseSxTime,
    pub btime: FuseSxTime,
    pub ctime: FuseSxTime,
    pub mtime: FuseSxTime,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub spare2: [u64; 14],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseKstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
    pub spare: [u32; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseFileLock {
    pub start: u64,
    pub end: u64,
    pub typ: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseEntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseForgetIn {
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseBatchForgetIn {
    pub count: u32,
    pub dummy: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseGetattrIn {
    pub getattr_flags: u32,
    pub dummy: u32,
    pub fh: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseAttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseStatxIn {
    pub getattr_flags: u32,
    pub reserved: u32,
    pub fh: u64,
    pub sx_flags: u32,
    pub sx_mask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseStatxOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub flags: u32,
    pub spare: [u64; 2],
    pub stat: FuseStatx,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseMknodIn {
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseMkdirIn {
    pub mode: u32,
    pub umask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseRenameIn {
    pub newdir: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseRename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseLinkIn {
    pub oldnodeid: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseSetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
}

/// Reply payload for `FUSE_OPEN` / `FUSE_OPENDIR`.
///
/// On Linux 6.9+ (ABI 7.40+) with `FOPEN_PASSTHROUGH`, `backing_id` carries the
/// positive backing file ID returned by `FUSE_DEV_IOC_BACKING_OPEN`. When
/// `FOPEN_PASSTHROUGH` is not set, `backing_id` MUST be `0` (matching the
/// `padding` field on ABI < 7.40).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseOpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}

/// Wire reply for `FUSE_CREATE` and `FUSE_TMPFILE` (`FuseEntryOut` + `FuseOpenOut`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseCreateOut {
    pub entry: FuseEntryOut,
    pub open: FuseOpenOut,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseFlushIn {
    pub fh: u64,
    pub unused: u32,
    pub padding: u32,
    pub lock_owner: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseWriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseWriteOut {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseStatfsOut {
    pub st: FuseKstatfs,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseFsyncIn {
    pub fh: u64,
    pub fsync_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseSetxattrIn {
    pub size: u32,
    pub flags: u32,
    pub setxattr_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseGetxattrIn {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseGetxattrOut {
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseLkIn {
    pub fh: u64,
    pub owner: u64,
    pub lk: FuseFileLock,
    pub lk_flags: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseLkOut {
    pub lk: FuseFileLock,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseAccessIn {
    pub mask: u32,
    pub padding: u32,
}

/// Full 64-byte `struct fuse_init_in` (ABI 7.36+). On kernels < 7.36 without
/// `FUSE_INIT_EXT`, only the first 16 bytes are sent on the wire; use
/// [`FuseInitIn::parse`] to handle both sizes safely.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseInitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub flags2: u32,
    pub unused: [u32; 11],
}

impl FuseInitIn {
    /// Parse either a legacy 16-byte or extended 64-byte `fuse_init_in` payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < 16 {
            return Err(libc::EINVAL);
        }
        let mut out = Self::default();
        out.major = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        out.minor = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        out.max_readahead = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        out.flags = u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if (out.flags as u64 & FUSE_INIT_EXT) != 0 && bytes.len() >= 20 {
            out.flags2 = u32::from_ne_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        }
        Ok(out)
    }

    /// Combined 64-bit capability flags advertised by the kernel.
    pub fn full_flags(&self) -> u64 {
        let low = self.flags as u64;
        if (low & FUSE_INIT_EXT) != 0 {
            low | ((self.flags2 as u64) << 32)
        } else {
            low
        }
    }
}

/// Complete 64-byte `struct fuse_init_out` across Linux 6.0–6.18+ (ABI 7.23–7.45).
///
/// Layout evolution (all 64 bytes total):
/// - ABI 7.36–7.39 (Linux 6.0–6.8): `flags2` + `uint32_t unused[7]` (28 bytes)
/// - ABI 7.40–7.41 (Linux 6.9–6.12): `flags2` + `max_stack_depth: u32` + `uint32_t unused[6]` (28 bytes)
/// - ABI 7.42+ (Linux 6.13–6.18+): `flags2` + `max_stack_depth: u32` + `request_timeout: u16` + `uint16_t unused[11]` (28 bytes)
///
/// For pre-7.23 kernels, serialize only the prefix length returned by [`negotiate_init`].
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseInitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub unused: [u16; 11],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseInterruptIn {
    pub unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseBmapIn {
    pub block: u64,
    pub blocksize: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseBmapOut {
    pub block: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseIoctlIn {
    pub fh: u64,
    pub flags: u32,
    pub cmd: u32,
    pub arg: u64,
    pub in_size: u32,
    pub out_size: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseIoctlIovec {
    pub base: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseIoctlOut {
    pub result: i32,
    pub flags: u32,
    pub in_iovs: u32,
    pub out_iovs: u32,
}

/// Linux `struct file_clone_range` for `FICLONERANGE` (`<linux/fs.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileCloneRange {
    pub src_fd: i64,
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FusePollIn {
    pub fh: u64,
    pub kh: u64,
    pub flags: u32,
    pub events: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FusePollOut {
    pub revents: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseFallocateIn {
    pub fh: u64,
    pub offset: u64,
    pub length: u64,
    pub mode: u32,
    pub padding: u32,
}

/// Fixed header of `struct fuse_dirent` (24 bytes), immediately followed by `namelen` bytes + 8-byte pad.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseDirent {
    pub ino: u64,
    pub off: u64,
    pub namelen: u32,
    pub typ: u32,
}

/// Fixed header of `struct fuse_direntplus` (152 bytes), immediately followed by `namelen` bytes + 8-byte pad.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseDirentPlus {
    pub entry_out: FuseEntryOut,
    pub dirent: FuseDirent,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseNotifyInvalInodeOut {
    pub ino: u64,
    pub off: i64,
    pub len: i64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseNotifyInvalEntryOut {
    pub parent: u64,
    pub namelen: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseNotifyDeleteOut {
    pub parent: u64,
    pub child: u64,
    pub namelen: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseNotifyStoreOut {
    pub nodeid: u64,
    pub offset: u64,
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseNotifyRetrieveOut {
    pub notify_unique: u64,
    pub nodeid: u64,
    pub offset: u64,
    pub size: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseLseekIn {
    pub fh: u64,
    pub offset: u64,
    pub whence: u32,
    pub padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseLseekOut {
    pub offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseCopyFileRangeIn {
    pub fh_in: u64,
    pub off_in: u64,
    pub nodeid_out: u64,
    pub fh_out: u64,
    pub off_out: u64,
    pub len: u64,
    pub flags: u64,
}

/// Reply for `FUSE_COPY_FILE_RANGE_64` (opcode 53, Linux 6.16+).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseCopyFileRangeOut {
    pub bytes_copied: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseSyncfsIn {
    pub padding: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseExtHeader {
    pub size: u32,
    pub typ: u32,
}

/// Backing-file registration payload for `FUSE_DEV_IOC_BACKING_OPEN` (Linux 6.9+, ABI 7.40+).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseBackingMap {
    pub fd: i32,
    pub flags: u32,
    pub padding: u64,
}

// ---------------------------------------------------------------------------
// FUSE-over-io_uring ABI structures (Linux 6.14+, ABI 7.42+)
// ---------------------------------------------------------------------------

/// `struct fuse_uring_ent_in_out` (32 bytes) embedded in `FuseUringReqHeader`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseUringEntInOut {
    pub flags: u64,
    pub commit_id: u64,
    pub payload_sz: u32,
    pub padding: u32,
    pub reserved: u64,
}

/// `struct fuse_uring_req_header` (288 bytes), placed in `iov[0]` of a registered ring entry.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FuseUringReqHeader {
    /// Holds `FuseInHeader` (kernel -> daemon) or `FuseOutHeader` (daemon -> kernel).
    pub in_out: [u8; FUSE_URING_IN_OUT_HEADER_SZ],
    /// Holds operation-specific input or output struct (e.g., `FuseReadIn`, `FuseAttrOut`).
    pub op_in: [u8; FUSE_URING_OP_IN_OUT_SZ],
    pub ring_ent_in_out: FuseUringEntInOut,
}

impl Default for FuseUringReqHeader {
    fn default() -> Self {
        Self {
            in_out: [0u8; FUSE_URING_IN_OUT_HEADER_SZ],
            op_in: [0u8; FUSE_URING_OP_IN_OUT_SZ],
            ring_ent_in_out: FuseUringEntInOut::default(),
        }
    }
}

/// `struct fuse_uring_cmd_req` (24 bytes), written at the start of the 80-byte
/// `io_uring_sqe.cmd` area (with remaining bytes zeroed).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuseUringCmdReq {
    pub flags: u64,
    pub commit_id: u64,
    pub qid: u16,
    pub padding: [u8; 6],
}

// ---------------------------------------------------------------------------
// Safe POD byte helpers (no unaligned reference UB)
// ---------------------------------------------------------------------------

/// View a `#[repr(C)]` plain-old-data struct as a byte slice.
///
/// # Safety
/// Every field of `T` must be initialized with no uninitialized padding bytes.
/// All ABI structs in this module have explicit padding fields and `#[repr(C)]`
/// layouts that pack completely on 64-bit / 32-bit Linux.
#[inline]
pub fn struct_as_bytes<T: Copy>(val: &T) -> &[u8] {
    // SAFETY: `val` is a valid aligned reference to a `Copy` POD `#[repr(C)]` struct.
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

/// Safely read a `#[repr(C)]` POD struct from the prefix of `bytes` using
/// unaligned read (safe even if `bytes` is not `align_of::<T>()`-aligned).
#[inline]
pub fn read_struct<T: Copy>(bytes: &[u8]) -> Result<(T, &[u8]), i32> {
    let sz = size_of::<T>();
    if bytes.len() < sz {
        return Err(libc::EINVAL);
    }
    // SAFETY: `bytes` has at least `sz` readable bytes and `T: Copy` is POD.
    let val = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) };
    let _ = align_of::<T>();
    Ok((val, &bytes[sz..]))
}

/// Extract a NUL-terminated byte slice from `buf`, returning `(name, remainder_after_nul)`.
#[inline]
pub fn split_cstr(buf: &[u8]) -> Result<(&[u8], &[u8]), i32> {
    let Some(pos) = buf.iter().position(|&b| b == 0) else {
        return Err(libc::EINVAL);
    };
    Ok((&buf[..pos], &buf[pos + 1..]))
}

// ---------------------------------------------------------------------------
// Dirent / DirentPlus 8-byte aligned packing buffer
// ---------------------------------------------------------------------------

/// Align a record length up to an 8-byte boundary (`FUSE_REC_ALIGN`).
#[inline]
pub const fn fuse_rec_align(len: usize) -> usize {
    (len + 7) & !7
}

/// Convert POSIX `st_mode` file type bits (`S_IFMT`) to `d_type` (`DT_*`).
#[inline]
pub const fn mode_to_dtype(mode: u32) -> u32 {
    (mode & libc::S_IFMT) >> 12
}

/// Packs `FuseDirent` or `FuseDirentPlus` records with exact 8-byte alignment
/// up to a caller-supplied `max_size` byte budget.
#[derive(Debug, Clone)]
pub struct DirentBuf {
    buf: Vec<u8>,
    max_size: usize,
}

impl DirentBuf {
    pub fn new(max_size: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_size.min(64 * 1024)),
            max_size,
        }
    }

    /// Remaining capacity in bytes.
    pub fn remaining(&self) -> usize {
        self.max_size.saturating_sub(self.buf.len())
    }

    /// Current serialized byte length.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Append a `FUSE_READDIR` entry. Returns `true` if appended, `false` if full.
    pub fn push_dirent(&mut self, ino: u64, off: u64, dtype: u32, name: &[u8]) -> bool {
        let raw_len = size_of::<FuseDirent>() + name.len();
        let aligned_len = fuse_rec_align(raw_len);
        if self.buf.len() + aligned_len > self.max_size {
            return false;
        }
        let ent = FuseDirent {
            ino,
            off,
            namelen: name.len() as u32,
            typ: dtype,
        };
        self.buf.extend_from_slice(struct_as_bytes(&ent));
        self.buf.extend_from_slice(name);
        let pad = aligned_len - raw_len;
        if pad > 0 {
            self.buf.extend_from_slice(&[0u8; 8][..pad]);
        }
        true
    }

    /// Append a `FUSE_READDIRPLUS` entry. Returns `true` if appended, `false` if full.
    pub fn push_dirent_plus(
        &mut self,
        entry_out: FuseEntryOut,
        ino: u64,
        off: u64,
        dtype: u32,
        name: &[u8],
    ) -> bool {
        let raw_len = size_of::<FuseDirentPlus>() + name.len();
        let aligned_len = fuse_rec_align(raw_len);
        if self.buf.len() + aligned_len > self.max_size {
            return false;
        }
        let ent = FuseDirentPlus {
            entry_out,
            dirent: FuseDirent {
                ino,
                off,
                namelen: name.len() as u32,
                typ: dtype,
            },
        };
        self.buf.extend_from_slice(struct_as_bytes(&ent));
        self.buf.extend_from_slice(name);
        let pad = aligned_len - raw_len;
        if pad > 0 {
            self.buf.extend_from_slice(&[0u8; 8][..pad]);
        }
        true
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

// ---------------------------------------------------------------------------
// Conversion helpers: dtfs_client::FileStat -> FuseAttr / FuseStatx
// ---------------------------------------------------------------------------

fn kind_to_ifmt(kind: &str) -> u32 {
    match kind {
        "file" => libc::S_IFREG,
        "dir" => libc::S_IFDIR,
        "symlink" => libc::S_IFLNK,
        "fifo" => libc::S_IFIFO,
        "socket" => libc::S_IFSOCK,
        "char" => libc::S_IFCHR,
        "block" => libc::S_IFBLK,
        _ => libc::S_IFREG,
    }
}

/// Convert a `dtfs_client::FileStat` to a kernel `FuseAttr`.
pub fn file_stat_to_fuse_attr(stat: &FileStat, blksize: u32) -> FuseAttr {
    let mode = if (stat.mode & libc::S_IFMT) != 0 {
        stat.mode
    } else {
        kind_to_ifmt(&stat.kind) | (stat.mode & 0o7777)
    };
    let blocks = stat.blocks.unwrap_or_else(|| stat.size.div_ceil(512));
    FuseAttr {
        ino: stat.ino,
        size: stat.size,
        blocks,
        atime: stat.atime_ns / 1_000_000_000,
        mtime: stat.mtime_ns / 1_000_000_000,
        ctime: stat.ctime_ns / 1_000_000_000,
        atimensec: (stat.atime_ns % 1_000_000_000) as u32,
        mtimensec: (stat.mtime_ns % 1_000_000_000) as u32,
        ctimensec: (stat.ctime_ns % 1_000_000_000) as u32,
        mode,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        rdev: stat.rdev,
        blksize,
        flags: 0,
    }
}

/// Convert a `dtfs_client::FileStat` to a kernel `FuseStatx` (Linux 6.8+ `FUSE_STATX`).
pub fn file_stat_to_fuse_statx(stat: &FileStat, blksize: u32) -> FuseStatx {
    let attr = file_stat_to_fuse_attr(stat, blksize);
    let rdev_major = libc::major(attr.rdev as libc::dev_t);
    let rdev_minor = libc::minor(attr.rdev as libc::dev_t);
    FuseStatx {
        mask: STATX_BASIC_STATS,
        blksize,
        attributes: 0,
        nlink: attr.nlink,
        uid: attr.uid,
        gid: attr.gid,
        mode: attr.mode as u16,
        spare0: [0],
        ino: attr.ino,
        size: attr.size,
        blocks: attr.blocks,
        attributes_mask: 0,
        atime: FuseSxTime {
            tv_sec: attr.atime as i64,
            tv_nsec: attr.atimensec,
            reserved: 0,
        },
        btime: FuseSxTime::default(),
        ctime: FuseSxTime {
            tv_sec: attr.ctime as i64,
            tv_nsec: attr.ctimensec,
            reserved: 0,
        },
        mtime: FuseSxTime {
            tv_sec: attr.mtime as i64,
            tv_nsec: attr.mtimensec,
            reserved: 0,
        },
        rdev_major,
        rdev_minor,
        dev_major: 0,
        dev_minor: 0,
        spare2: [0; 14],
    }
}

// ---------------------------------------------------------------------------
// Kernel parameter probes & FUSE_INIT 64-bit dynamic capability negotiation
// ---------------------------------------------------------------------------

fn read_sys_u32(path: &str) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}

/// Probe kernel `fs.fuse.max_pages_limit` (Linux 6.13+) or return 256 (Linux 6.0–6.12).
pub fn probe_max_pages_limit(kernel_minor: u32) -> u16 {
    if kernel_minor >= 42 {
        if let Some(limit) = read_sys_u32("/proc/sys/fs/fuse/max_pages_limit") {
            return limit.clamp(32, 1024) as u16;
        }
        // Linux 6.13+ supports up to 1024 pages (4 MiB) when sysctl is raised,
        // defaulting to 256 if sysctl is absent/default.
        return 256;
    }
    256
}

/// Probe `/sys/module/fuse/parameters/max_user_bgreq`.
pub fn probe_max_user_bgreq() -> Option<u16> {
    let v = read_sys_u32("/sys/module/fuse/parameters/max_user_bgreq")?;
    Some(v.min(u16::MAX as u32) as u16)
}

/// Probe `/sys/module/fuse/parameters/max_user_congthresh`.
pub fn probe_max_user_congthresh() -> Option<u16> {
    let v = read_sys_u32("/sys/module/fuse/parameters/max_user_congthresh")?;
    Some(v.min(u16::MAX as u32) as u16)
}

/// Desired FUSE session negotiation knobs.
#[derive(Debug, Clone)]
pub struct FuseInitConfig {
    /// Enable `FUSE_WRITEBACK_CACHE` when kernel supports it.
    pub writeback_cache: bool,
    /// Enable `FUSE_SPLICE_READ | FUSE_SPLICE_WRITE | FUSE_SPLICE_MOVE`.
    pub splice: bool,
    /// Enable `FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO`.
    pub readdirplus: bool,
    /// Prefer `FUSE_EXPLICIT_INVAL_DATA` over `FUSE_AUTO_INVAL_DATA`.
    pub explicit_inval_data: bool,
    /// Enable `FUSE_POSIX_ACL` (requires `default_permissions` mount option).
    pub posix_acl: bool,
    /// Enable `FUSE_PASSTHROUGH` on Linux 6.9+ (ABI 7.40+).
    pub passthrough: bool,
    /// Backing filesystem stacking depth for `FUSE_PASSTHROUGH` (`1..=2`).
    pub max_stack_depth: u32,
    /// Enable `FUSE_OVER_IO_URING` on Linux 6.14+ (ABI 7.42+).
    pub over_io_uring: bool,
    /// Optional kernel request timeout in seconds (`FUSE_REQUEST_TIMEOUT`, Linux 6.13+). `0` disables.
    pub request_timeout_secs: u16,
    /// Desired `max_readahead` in bytes (default 4 MiB; clamped to kernel limit).
    pub max_readahead: u32,
    /// Desired `max_pages` per request (256 = 1 MiB on 6.0–6.12; up to 1024 = 4 MiB on 6.13+).
    pub max_pages: u16,
    /// Optional override for probed `max_pages_limit` (used by deterministic tests).
    pub max_pages_limit_override: Option<u16>,
    /// Desired `max_background` pending kernel async requests (default 128).
    pub max_background: u16,
    /// Desired `congestion_threshold` (default 96).
    pub congestion_threshold: u16,
    /// Enable `FUSE_NO_OPEN_SUPPORT` (default false so open/release track writers & passthrough).
    pub no_open_support: bool,
    /// Enable `FUSE_NO_OPENDIR_SUPPORT` (default false).
    pub no_opendir_support: bool,
    /// Enable `FUSE_CREATE_SUPP_GROUP` (ABI 7.38+).
    pub create_supp_group: bool,
    /// Timestamp granularity in nanoseconds (1 = nanosecond).
    pub time_gran: u32,
}

impl Default for FuseInitConfig {
    fn default() -> Self {
        Self {
            writeback_cache: true,
            splice: true,
            readdirplus: true,
            explicit_inval_data: true,
            posix_acl: true,
            passthrough: true,
            max_stack_depth: 1,
            over_io_uring: false,
            request_timeout_secs: 0,
            max_readahead: 4 * 1024 * 1024,
            max_pages: probe_max_pages_limit(FUSE_KERNEL_MINOR_VERSION).clamp(256, 1024),
            max_pages_limit_override: None,
            max_background: 128,
            congestion_threshold: 96,
            no_open_support: false,
            no_opendir_support: false,
            create_supp_group: false,
            time_gran: 1,
        }
    }
}

/// Effective capabilities negotiated with the running Linux kernel at `FUSE_INIT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedCaps {
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub negotiated_minor: u32,
    pub kernel_flags: u64,
    pub negotiated_flags: u64,
    pub max_readahead: u32,
    pub max_write: u32,
    pub max_pages: u16,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub init_ext: bool,
    pub async_read: bool,
    pub atomic_o_trunc: bool,
    pub big_writes: bool,
    pub dont_mask: bool,
    pub splice_write: bool,
    pub splice_move: bool,
    pub splice_read: bool,
    pub auto_inval_data: bool,
    pub explicit_inval_data: bool,
    pub do_readdirplus: bool,
    pub readdirplus_auto: bool,
    pub async_dio: bool,
    pub writeback_cache: bool,
    pub parallel_dirops: bool,
    pub posix_acl: bool,
    pub abort_error: bool,
    pub max_pages_cap: bool,
    pub cache_symlinks: bool,
    pub handle_killpriv_v2: bool,
    pub setxattr_ext: bool,
    pub create_supp_group: bool,
    pub has_expire_only: bool,
    pub direct_io_allow_mmap: bool,
    pub passthrough: bool,
    pub no_export_support: bool,
    pub has_resend: bool,
    pub over_io_uring: bool,
    pub has_request_timeout: bool,
    pub supports_tmpfile: bool,
    pub supports_statx: bool,
    pub supports_syncfs: bool,
    pub supports_parallel_direct_writes: bool,
}

impl NegotiatedCaps {
    /// Compact human-readable capability summary for logs and diagnostics.
    pub fn summary_string(&self) -> String {
        let mut features = Vec::with_capacity(16);
        if self.init_ext {
            features.push("init_ext");
        }
        if self.writeback_cache {
            features.push("writeback");
        }
        if self.splice_read || self.splice_write {
            features.push("splice");
        }
        if self.do_readdirplus {
            features.push("readdirplus");
        }
        if self.parallel_dirops {
            features.push("parallel_dirops");
        }
        if self.cache_symlinks {
            features.push("cache_symlinks");
        }
        if self.handle_killpriv_v2 {
            features.push("killpriv_v2");
        }
        if self.explicit_inval_data {
            features.push("explicit_inval");
        }
        if self.has_expire_only {
            features.push("expire_only");
        }
        if self.direct_io_allow_mmap {
            features.push("dio_mmap");
        }
        if self.supports_statx {
            features.push("statx");
        }
        if self.supports_tmpfile {
            features.push("tmpfile");
        }
        if self.passthrough {
            features.push("passthrough");
        }
        if self.over_io_uring {
            features.push("io_uring");
        }
        if self.has_request_timeout {
            features.push("req_timeout");
        }
        format!(
            "abi={}.{} (kernel={}.{}) max_pages={} max_write={} max_ra={} bg={}/{} flags=0x{:016x} [{}]",
            self.kernel_major,
            self.negotiated_minor,
            self.kernel_major,
            self.kernel_minor,
            self.max_pages,
            self.max_write,
            self.max_readahead,
            self.max_background,
            self.congestion_threshold,
            self.negotiated_flags,
            features.join(","),
        )
    }

    /// Key-value Prometheus labels describing negotiated kernel capabilities.
    pub fn prometheus_labels(&self) -> Vec<(&'static str, String)> {
        vec![
            ("abi_minor", self.negotiated_minor.to_string()),
            ("kernel_minor", self.kernel_minor.to_string()),
            ("writeback", u8::from(self.writeback_cache).to_string()),
            (
                "splice",
                u8::from(self.splice_read || self.splice_write).to_string(),
            ),
            ("passthrough", u8::from(self.passthrough).to_string()),
            ("io_uring", u8::from(self.over_io_uring).to_string()),
            ("readdirplus", u8::from(self.do_readdirplus).to_string()),
            (
                "parallel_dirops",
                u8::from(self.parallel_dirops).to_string(),
            ),
            ("statx", u8::from(self.supports_statx).to_string()),
        ]
    }
}

/// Query runtime OS page size via `sysconf(_SC_PAGESIZE)` (supports 4K, 16K, and 64K kernels).
#[inline]
fn system_page_size() -> u32 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if (4096..=(1 << 20)).contains(&ps) {
        ps as u32
    } else {
        4096
    }
}

/// Pure Linux 6.0–6.18+ capability negotiation for `FUSE_INIT`.
///
/// Returns `(FuseInitOut, serialized_byte_len, NegotiatedCaps)` on success, or
/// a positive POSIX errno (e.g., `libc::EPROTO`) if the kernel major version
/// is incompatible.
pub fn negotiate_init(
    init_in: &FuseInitIn,
    config: &FuseInitConfig,
) -> Result<(FuseInitOut, usize, NegotiatedCaps), i32> {
    negotiate_init_with_euid(init_in, config, unsafe { libc::geteuid() })
}

fn negotiate_init_with_euid(
    init_in: &FuseInitIn,
    config: &FuseInitConfig,
    euid: libc::uid_t,
) -> Result<(FuseInitOut, usize, NegotiatedCaps), i32> {
    if init_in.major != FUSE_KERNEL_VERSION {
        return Err(libc::EPROTO);
    }

    let kernel_minor = init_in.minor;
    let negotiated_minor = kernel_minor.min(FUSE_KERNEL_MINOR_VERSION);
    let kernel_flags = init_in.full_flags();

    // Negotiate FUSE_HANDLE_KILLPRIV_V2 (implemented across FUSE_WRITE, FUSE_SETATTR,
    // FUSE_OPEN(O_TRUNC), and FUSE_CREATE(O_TRUNC) in `v2::fs`, eliminating kernel
    // per-write `getxattr("security.capability")` round-trips).
    // Do NOT negotiate FUSE_SETXATTR_EXT or FUSE_HAS_RESEND:
    // - Leaving SETXATTR_EXT off lets the kernel emit standard SETATTR for ACL SGID clearing.
    // - Leaving HAS_RESEND off avoids un-deduplicated re-execution of non-idempotent mutations.
    let mut desired: u64 = FUSE_ASYNC_READ
        | FUSE_ATOMIC_O_TRUNC
        | FUSE_BIG_WRITES
        | FUSE_DONT_MASK
        | FUSE_ASYNC_DIO
        | FUSE_PARALLEL_DIROPS
        | FUSE_ABORT_ERROR
        | FUSE_MAX_PAGES
        | FUSE_CACHE_SYMLINKS
        | FUSE_HANDLE_KILLPRIV_V2
        | FUSE_INIT_EXT
        | FUSE_HAS_EXPIRE_ONLY
        | FUSE_DIRECT_IO_ALLOW_MMAP
        | FUSE_NO_EXPORT_SUPPORT;

    if config.writeback_cache {
        desired |= FUSE_WRITEBACK_CACHE;
    }
    if config.splice {
        desired |= FUSE_SPLICE_WRITE | FUSE_SPLICE_MOVE | FUSE_SPLICE_READ;
    }
    if config.readdirplus {
        desired |= FUSE_DO_READDIRPLUS | FUSE_READDIRPLUS_AUTO;
    }
    if config.explicit_inval_data {
        desired |= FUSE_EXPLICIT_INVAL_DATA;
    } else {
        desired |= FUSE_AUTO_INVAL_DATA;
    }
    if config.posix_acl {
        desired |= FUSE_POSIX_ACL;
    }
    if config.passthrough {
        desired |= FUSE_PASSTHROUGH;
    }
    if config.over_io_uring {
        desired |= FUSE_OVER_IO_URING;
    }
    if config.request_timeout_secs > 0 {
        desired |= FUSE_REQUEST_TIMEOUT;
    }
    if config.no_open_support {
        desired |= FUSE_NO_OPEN_SUPPORT;
    }
    if config.no_opendir_support {
        desired |= FUSE_NO_OPENDIR_SUPPORT;
    }
    if config.create_supp_group {
        desired |= FUSE_CREATE_SUPP_GROUP;
    }

    let mut negotiated = desired & kernel_flags;

    // Fallback: if explicit_inval_data was requested but kernel lacks it,
    // fall back to auto_inval_data when advertised.
    if config.explicit_inval_data
        && (negotiated & FUSE_EXPLICIT_INVAL_DATA) == 0
        && (kernel_flags & FUSE_AUTO_INVAL_DATA) != 0
    {
        negotiated |= FUSE_AUTO_INVAL_DATA;
    }

    // Kernel requires FUSE_INIT_EXT to interpret bits >= 32 in flags2.
    let init_ext = (negotiated & FUSE_INIT_EXT) != 0;
    if !init_ext {
        negotiated &= 0xFFFF_FFFF;
    }

    // Linux 6.9+ kernel rejects FUSE_PASSTHROUGH when combined with FUSE_WRITEBACK_CACHE
    // and requires CAP_SYS_ADMIN (euid == 0) for FUSE_DEV_IOC_BACKING_OPEN.
    if (negotiated & FUSE_WRITEBACK_CACHE) != 0 || euid != 0 {
        negotiated &= !FUSE_PASSTHROUGH;
    }

    // Determine max_pages (Linux 6.0–6.12: up to 256 = 1 MiB; 6.13+: up to 1024 = 4 MiB).
    let limit_pages = config
        .max_pages_limit_override
        .unwrap_or_else(|| probe_max_pages_limit(kernel_minor));
    let has_max_pages = (negotiated & FUSE_MAX_PAGES) != 0;
    let max_pages = if has_max_pages {
        config.max_pages.clamp(1, limit_pages.max(1))
    } else {
        32 // legacy 128 KiB default
    };
    let page_size: u32 = system_page_size();
    let max_write = (max_pages as u32)
        .saturating_mul(page_size)
        .max(page_size);

    // Clamp max_readahead to kernel's offered ceiling (if non-zero).
    let max_readahead = if init_in.max_readahead > 0 {
        config.max_readahead.min(init_in.max_readahead)
    } else {
        config.max_readahead
    };

    // Respect module-level user bgreq cap when non-root, while keeping config values sane.
    let mut max_background = config.max_background.max(1);
    let mut congestion_threshold = config.congestion_threshold.clamp(1, max_background);
    if euid != 0 {
        if let Some(bg_cap) = probe_max_user_bgreq() {
            if bg_cap > 0 {
                max_background = max_background.min(bg_cap);
            }
        }
        if let Some(cg_cap) = probe_max_user_congthresh() {
            if cg_cap > 0 {
                congestion_threshold = congestion_threshold.min(cg_cap);
            }
        }
        congestion_threshold = congestion_threshold.clamp(1, max_background);
    }

    let passthrough = (negotiated & FUSE_PASSTHROUGH) != 0;
    let max_stack_depth = if passthrough {
        config.max_stack_depth.clamp(1, 2)
    } else {
        0
    };

    let has_request_timeout = (negotiated & FUSE_REQUEST_TIMEOUT) != 0;
    let request_timeout = if has_request_timeout {
        config.request_timeout_secs
    } else {
        0
    };

    let out = FuseInitOut {
        major: FUSE_KERNEL_VERSION,
        minor: negotiated_minor,
        max_readahead,
        flags: (negotiated & 0xFFFF_FFFF) as u32,
        max_background,
        congestion_threshold,
        max_write,
        time_gran: config.time_gran.max(1),
        max_pages: if has_max_pages { max_pages } else { 0 },
        map_alignment: 0,
        flags2: if init_ext {
            (negotiated >> 32) as u32
        } else {
            0
        },
        max_stack_depth,
        request_timeout,
        unused: [0u16; 11],
    };

    let out_len = if negotiated_minor >= 23 {
        FUSE_INIT_OUT_SIZE
    } else if negotiated_minor >= 5 {
        FUSE_COMPAT_22_INIT_OUT_SIZE
    } else {
        FUSE_COMPAT_INIT_OUT_SIZE
    };

    let caps = NegotiatedCaps {
        kernel_major: init_in.major,
        kernel_minor,
        negotiated_minor,
        kernel_flags,
        negotiated_flags: negotiated,
        max_readahead,
        max_write,
        max_pages,
        max_background,
        congestion_threshold,
        max_stack_depth,
        request_timeout,
        init_ext,
        async_read: (negotiated & FUSE_ASYNC_READ) != 0,
        atomic_o_trunc: (negotiated & FUSE_ATOMIC_O_TRUNC) != 0,
        big_writes: (negotiated & FUSE_BIG_WRITES) != 0,
        dont_mask: (negotiated & FUSE_DONT_MASK) != 0,
        splice_write: (negotiated & FUSE_SPLICE_WRITE) != 0,
        splice_move: (negotiated & FUSE_SPLICE_MOVE) != 0,
        splice_read: (negotiated & FUSE_SPLICE_READ) != 0,
        auto_inval_data: (negotiated & FUSE_AUTO_INVAL_DATA) != 0,
        explicit_inval_data: (negotiated & FUSE_EXPLICIT_INVAL_DATA) != 0,
        do_readdirplus: (negotiated & FUSE_DO_READDIRPLUS) != 0,
        readdirplus_auto: (negotiated & FUSE_READDIRPLUS_AUTO) != 0,
        async_dio: (negotiated & FUSE_ASYNC_DIO) != 0,
        writeback_cache: (negotiated & FUSE_WRITEBACK_CACHE) != 0,
        parallel_dirops: (negotiated & FUSE_PARALLEL_DIROPS) != 0,
        posix_acl: (negotiated & FUSE_POSIX_ACL) != 0,
        abort_error: (negotiated & FUSE_ABORT_ERROR) != 0,
        max_pages_cap: has_max_pages,
        cache_symlinks: (negotiated & FUSE_CACHE_SYMLINKS) != 0,
        handle_killpriv_v2: (negotiated & FUSE_HANDLE_KILLPRIV_V2) != 0,
        setxattr_ext: (negotiated & FUSE_SETXATTR_EXT) != 0,
        create_supp_group: (negotiated & FUSE_CREATE_SUPP_GROUP) != 0,
        has_expire_only: (negotiated & FUSE_HAS_EXPIRE_ONLY) != 0,
        direct_io_allow_mmap: (negotiated & FUSE_DIRECT_IO_ALLOW_MMAP) != 0,
        passthrough,
        no_export_support: (negotiated & FUSE_NO_EXPORT_SUPPORT) != 0,
        has_resend: (negotiated & FUSE_HAS_RESEND) != 0,
        over_io_uring: (negotiated & FUSE_OVER_IO_URING) != 0,
        has_request_timeout,
        supports_tmpfile: kernel_minor >= 37,
        supports_statx: kernel_minor >= 39,
        supports_syncfs: kernel_minor >= 34,
        supports_parallel_direct_writes: kernel_minor >= 38,
    };

    Ok((out, out_len, caps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn abi_struct_sizes_and_offsets_match_linux_6_8_to_6_18() {
        assert_eq!(size_of::<FuseInHeader>(), 40);
        assert_eq!(size_of::<FuseOutHeader>(), 16);
        assert_eq!(size_of::<FuseAttr>(), 88);
        assert_eq!(size_of::<FuseSxTime>(), 16);
        assert_eq!(size_of::<FuseStatx>(), 256);
        assert_eq!(size_of::<FuseKstatfs>(), 80);
        assert_eq!(size_of::<FuseFileLock>(), 24);
        assert_eq!(size_of::<FuseEntryOut>(), 128);
        assert_eq!(size_of::<FuseForgetIn>(), 8);
        assert_eq!(size_of::<FuseForgetOne>(), 16);
        assert_eq!(size_of::<FuseBatchForgetIn>(), 8);
        assert_eq!(size_of::<FuseGetattrIn>(), 16);
        assert_eq!(size_of::<FuseAttrOut>(), 104);
        assert_eq!(size_of::<FuseStatxIn>(), 24);
        assert_eq!(size_of::<FuseStatxOut>(), 288);
        assert_eq!(size_of::<FuseMknodIn>(), 16);
        assert_eq!(size_of::<FuseMkdirIn>(), 8);
        assert_eq!(size_of::<FuseRenameIn>(), 8);
        assert_eq!(size_of::<FuseRename2In>(), 16);
        assert_eq!(size_of::<FuseLinkIn>(), 8);
        assert_eq!(size_of::<FuseSetattrIn>(), 88);
        assert_eq!(size_of::<FuseOpenIn>(), 8);
        assert_eq!(size_of::<FuseCreateIn>(), 16);
        assert_eq!(size_of::<FuseOpenOut>(), 16);
        assert_eq!(size_of::<FuseCreateOut>(), 144);
        assert_eq!(size_of::<FuseReleaseIn>(), 24);
        assert_eq!(size_of::<FuseFlushIn>(), 24);
        assert_eq!(size_of::<FuseReadIn>(), 40);
        assert_eq!(size_of::<FuseWriteIn>(), 40);
        assert_eq!(size_of::<FuseWriteOut>(), 8);
        assert_eq!(size_of::<FuseStatfsOut>(), 80);
        assert_eq!(size_of::<FuseFsyncIn>(), 16);
        assert_eq!(size_of::<FuseSetxattrIn>(), 16);
        assert_eq!(size_of::<FuseGetxattrIn>(), 8);
        assert_eq!(size_of::<FuseGetxattrOut>(), 8);
        assert_eq!(size_of::<FuseLkIn>(), 48);
        assert_eq!(size_of::<FuseLkOut>(), 24);
        assert_eq!(size_of::<FuseAccessIn>(), 8);
        assert_eq!(size_of::<FuseInitIn>(), 64);
        assert_eq!(size_of::<FuseInitOut>(), 64);
        assert_eq!(size_of::<FuseInterruptIn>(), 8);
        assert_eq!(size_of::<FuseBmapIn>(), 16);
        assert_eq!(size_of::<FuseBmapOut>(), 8);
        assert_eq!(size_of::<FuseIoctlIn>(), 32);
        assert_eq!(size_of::<FuseIoctlIovec>(), 16);
        assert_eq!(size_of::<FuseIoctlOut>(), 16);
        assert_eq!(size_of::<FileCloneRange>(), 32);
        assert_eq!(size_of::<FusePollIn>(), 24);
        assert_eq!(size_of::<FusePollOut>(), 8);
        assert_eq!(size_of::<FuseFallocateIn>(), 32);
        assert_eq!(size_of::<FuseDirent>(), 24);
        assert_eq!(size_of::<FuseDirentPlus>(), 152);
        assert_eq!(size_of::<FuseNotifyInvalInodeOut>(), 24);
        assert_eq!(size_of::<FuseNotifyInvalEntryOut>(), 16);
        assert_eq!(size_of::<FuseNotifyDeleteOut>(), 24);
        assert_eq!(size_of::<FuseNotifyStoreOut>(), 24);
        assert_eq!(size_of::<FuseNotifyRetrieveOut>(), 32);
        assert_eq!(size_of::<FuseLseekIn>(), 24);
        assert_eq!(size_of::<FuseLseekOut>(), 8);
        assert_eq!(size_of::<FuseCopyFileRangeIn>(), 56);
        assert_eq!(size_of::<FuseCopyFileRangeOut>(), 8);
        assert_eq!(size_of::<FuseSyncfsIn>(), 8);
        assert_eq!(size_of::<FuseExtHeader>(), 8);
        assert_eq!(size_of::<FuseBackingMap>(), 16);
        assert_eq!(size_of::<FuseUringEntInOut>(), 32);
        assert_eq!(size_of::<FuseUringReqHeader>(), 288);
        assert_eq!(size_of::<FuseUringCmdReq>(), 24);

        // Key field offsets verified against Linux 6.8–6.14 uapi/linux/fuse.h.
        assert_eq!(offset_of!(FuseInitOut, flags2), 32);
        assert_eq!(offset_of!(FuseInitOut, max_stack_depth), 36);
        assert_eq!(offset_of!(FuseInitOut, request_timeout), 40);
        assert_eq!(offset_of!(FuseInitOut, unused), 42);
        assert_eq!(offset_of!(FuseOpenOut, backing_id), 12);
        assert_eq!(offset_of!(FuseInHeader, total_extlen), 36);
        assert_eq!(offset_of!(FuseDirentPlus, dirent), 128);
        assert_eq!(offset_of!(FuseUringReqHeader, op_in), 128);
        assert_eq!(offset_of!(FuseUringReqHeader, ring_ent_in_out), 256);

        // Ioctl numbers verified against `<linux/fuse.h>` and `<linux/fs.h>`.
        assert_eq!(FUSE_DEV_IOC_CLONE, 0x8004_e500u32 as libc::Ioctl);
        assert_eq!(FUSE_DEV_IOC_BACKING_OPEN, 0x4010_e501u32 as libc::Ioctl);
        assert_eq!(FUSE_DEV_IOC_BACKING_CLOSE, 0x4004_e502u32 as libc::Ioctl);
        assert_eq!(FICLONE, 0x4004_9409u32 as libc::Ioctl);
        assert_eq!(FICLONERANGE, 0x4020_940du32 as libc::Ioctl);
    }

    #[test]
    fn negotiate_init_across_linux_6_0_through_6_18_matrix() {
        let ps = system_page_size();
        let base_6_0 = FUSE_ASYNC_READ
            | FUSE_ATOMIC_O_TRUNC
            | FUSE_BIG_WRITES
            | FUSE_DONT_MASK
            | FUSE_SPLICE_WRITE
            | FUSE_SPLICE_MOVE
            | FUSE_SPLICE_READ
            | FUSE_AUTO_INVAL_DATA
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_ASYNC_DIO
            | FUSE_WRITEBACK_CACHE
            | FUSE_PARALLEL_DIROPS
            | FUSE_ABORT_ERROR
            | FUSE_MAX_PAGES
            | FUSE_CACHE_SYMLINKS
            | FUSE_EXPLICIT_INVAL_DATA
            | FUSE_HANDLE_KILLPRIV_V2
            | FUSE_SETXATTR_EXT
            | FUSE_INIT_EXT;

        let make_in = |minor: u32, flags64: u64, ra: u32| FuseInitIn {
            major: 7,
            minor,
            max_readahead: ra,
            flags: (flags64 & 0xFFFF_FFFF) as u32,
            flags2: (flags64 >> 32) as u32,
            unused: [0; 11],
        };

        // Linux 6.0 (ABI 7.36)
        let cfg = FuseInitConfig {
            max_pages_limit_override: Some(256),
            ..Default::default()
        };
        assert!(!cfg.over_io_uring, "io_uring must default to false");
        assert!(cfg.posix_acl, "FUSE_POSIX_ACL must default to true for dtfs.ko parity");
        let (out, len, caps) = negotiate_init(&make_in(36, base_6_0, 131_072), &cfg).unwrap();
        assert!(!caps.posix_acl, "posix_acl stays off if kernel omits FUSE_POSIX_ACL");
        let (_, _, caps_acl) =
            negotiate_init(&make_in(36, base_6_0 | FUSE_POSIX_ACL, 131_072), &cfg).unwrap();
        assert!(
            caps_acl.posix_acl,
            "default FuseInitConfig must negotiate FUSE_POSIX_ACL when kernel supports it"
        );
        assert_eq!(len, 64);
        assert_eq!(out.minor, 36);
        assert_eq!(out.max_pages, 256);
        assert_eq!(out.max_write, 256 * ps);
        assert!(caps.init_ext);
        assert!(caps.writeback_cache);
        assert!(caps.splice_read && caps.splice_write);
        assert!(caps.handle_killpriv_v2);
        assert!(caps.summary_string().contains("killpriv_v2"));
        assert!(!caps.setxattr_ext);
        assert!(!caps.has_resend);

        // Older kernel not advertising FUSE_HANDLE_KILLPRIV_V2 negotiates it off cleanly.
        let (_, _, caps_no_kp) =
            negotiate_init(&make_in(36, base_6_0 & !FUSE_HANDLE_KILLPRIV_V2, 131_072), &cfg)
                .unwrap();
        assert!(!caps_no_kp.handle_killpriv_v2);
        assert!(!caps.supports_tmpfile);
        assert!(!caps.supports_statx);
        assert!(!caps.passthrough);
        assert!(!caps.over_io_uring);

        // Linux 6.1 (ABI 7.37) + 6.2 (ABI 7.38) + 6.8 (ABI 7.39)
        let flags_6_8 = base_6_0 | FUSE_HAS_EXPIRE_ONLY | FUSE_DIRECT_IO_ALLOW_MMAP;
        let (out, len, caps) = negotiate_init(&make_in(39, flags_6_8, 4 << 20), &cfg).unwrap();
        assert_eq!(len, 64);
        assert_eq!(out.minor, 39);
        assert!(caps.has_expire_only);
        assert!(caps.direct_io_allow_mmap);
        assert!(caps.supports_tmpfile);
        assert!(caps.supports_statx);
        assert!(!caps.passthrough);
        assert_eq!(out.max_stack_depth, 0);

        // Linux 6.9 (ABI 7.40): FUSE_PASSTHROUGH rejected with writeback OR non-root
        let flags_6_9 = flags_6_8 | FUSE_PASSTHROUGH | FUSE_NO_EXPORT_SUPPORT | FUSE_HAS_RESEND;
        let (out_wb, _, caps_wb) =
            negotiate_init_with_euid(&make_in(40, flags_6_9, 4 << 20), &cfg, 0).unwrap();
        assert!(!caps_wb.passthrough);
        assert_eq!(out_wb.max_stack_depth, 0);
        assert!(caps_wb.no_export_support);
        assert!(!caps_wb.has_resend);

        let cfg_no_wb = FuseInitConfig {
            writeback_cache: false,
            passthrough: true,
            max_pages_limit_override: Some(256),
            ..Default::default()
        };
        let (out_nonroot, _, caps_nonroot) =
            negotiate_init_with_euid(&make_in(40, flags_6_9, 4 << 20), &cfg_no_wb, 1000).unwrap();
        assert!(!caps_nonroot.passthrough);
        assert_eq!(out_nonroot.max_stack_depth, 0);

        let (out_root, len, caps_root) =
            negotiate_init_with_euid(&make_in(40, flags_6_9, 4 << 20), &cfg_no_wb, 0).unwrap();
        assert_eq!(len, 64);
        assert_eq!(out_root.minor, 40);
        assert!(caps_root.passthrough);
        assert!(caps_root.no_export_support);
        assert!(!caps_root.has_resend);
        assert_eq!(out_root.max_stack_depth, 1);

        // Linux 6.13–6.18+ (ABI 7.42–7.45): minor 45, 4 MiB max_pages, FUSE_REQUEST_TIMEOUT,
        // and opt-in FUSE_OVER_IO_URING
        let flags_6_14 = flags_6_9 | FUSE_OVER_IO_URING | FUSE_REQUEST_TIMEOUT;
        let cfg_6_14_default = FuseInitConfig {
            max_pages: 1024,
            max_pages_limit_override: Some(1024),
            request_timeout_secs: 60,
            ..Default::default()
        };
        let (out_def, _, caps_def) =
            negotiate_init_with_euid(&make_in(45, flags_6_14, 4 << 20), &cfg_6_14_default, 0)
                .unwrap();
        assert_eq!(out_def.minor, 45);
        assert!(!caps_def.over_io_uring, "default must not advertise io_uring");

        let cfg_6_14_uring = FuseInitConfig {
            writeback_cache: false,
            over_io_uring: true,
            max_pages: 1024,
            max_pages_limit_override: Some(1024),
            request_timeout_secs: 60,
            ..Default::default()
        };
        let (out, len, caps) =
            negotiate_init_with_euid(&make_in(45, flags_6_14, 4 << 20), &cfg_6_14_uring, 0)
                .unwrap();
        assert_eq!(len, 64);
        assert_eq!(out.minor, 45);
        assert_eq!(FUSE_KERNEL_MINOR_VERSION, 45);
        assert_eq!(caps.kernel_minor, 45);
        assert_eq!(out.max_pages, 1024);
        assert_eq!(out.max_write, 1024 * ps);
        assert!(caps.over_io_uring);
        assert!(caps.has_request_timeout);
        assert_eq!(out.request_timeout, 60);
        assert!(caps.summary_string().contains("io_uring"));
        assert!(caps.summary_string().contains("passthrough"));
    }

    #[test]
    fn opcode_name_returns_distinct_labels_for_all_opcodes() {
        assert_eq!(opcode_name(7), "unknown_7");
        assert_eq!(opcode_name(19), "unknown_19");
        assert_ne!(opcode_name(7), opcode_name(19));

        let mut seen = std::collections::HashSet::new();
        for op in 1..FUSE_OPCODE_MAX {
            let name = opcode_name(op as u32);
            assert!(
                seen.insert(name),
                "duplicate opcode_name '{name}' for opcode {op}"
            );
        }
    }

    #[test]
    fn dirent_buf_packs_exact_8_byte_alignment() {
        let mut db = DirentBuf::new(64);
        assert!(db.push_dirent(1, 1, libc::DT_DIR as u32, b"."));
        // 24 + 1 = 25 -> aligned to 32
        assert_eq!(db.len(), 32);
        assert!(db.push_dirent(1, 2, libc::DT_DIR as u32, b".."));
        // 24 + 2 = 26 -> aligned to 32; total 64
        assert_eq!(db.len(), 64);
        // Full -> must reject cleanly
        assert!(!db.push_dirent(2, 3, libc::DT_REG as u32, b"a"));
        assert_eq!(db.len(), 64);

        let mut dbp = DirentBuf::new(160);
        let entry = FuseEntryOut {
            nodeid: 42,
            ..Default::default()
        };
        // 152 + 3 = 155 -> aligned to 160
        assert!(dbp.push_dirent_plus(entry, 42, 3, libc::DT_REG as u32, b"foo"));
        assert_eq!(dbp.len(), 160);
        assert!(!dbp.push_dirent_plus(entry, 43, 4, libc::DT_REG as u32, b"b"));
    }
}
