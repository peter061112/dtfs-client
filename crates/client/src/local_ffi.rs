//! Zero-copy in-process loader for `libdtfs_local_server.so` matching the frozen
//! C-ABI in `include/dtfs_local_server.h` (`DTFS_LOCAL_ABI_VERSION = 0x0003_0000`).
//!
//! Security & ABI invariants:
//! - Before `dlopen()`, the library file's SHA-256 digest is verified against an
//!   explicit expected digest, a manifest file, or a sibling `<lib>.sha256` file.
//!   Loading fails closed (`EACCES`) when no expected digest is available unless
//!   `LocalServerLoadOptions::allow_unverified_local_lib` is explicitly set.
//!   An explicit digest mismatch ALWAYS fails closed.
//! - Immediately after `dlopen()`, `dtfs_local_abi_version()` is checked against
//!   `DTFS_LOCAL_ABI_VERSION`; any mismatch closes the handle and fails (`EPROTO`).
//! - On `Drop`, invalidation callbacks are unregistered, `dtfs_local_shutdown` and
//!   `dtfs_local_destroy` are invoked, and the dynamic library handle is closed.

use crate::{CookieEntry, Error, FileStat, ListCookiePage, Result};
use dtfs_proto_types::direct::{
    DirectCheckDigestsReply, DirectCheckDigestsRequest, DirectCommitBatchReply,
    DirectCommitBatchRequest, DirectReadPlanBatchReply, DirectReadPlanBatchRequest,
    DirectStorageLayout, DirectUploadLeaseReply, DirectUploadLeaseRequest,
};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_void, CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Frozen ABI version for v0.3.0 (`major = 0x0003, minor = 0x0000`).
pub const DTFS_LOCAL_ABI_VERSION: u32 = 0x0003_0000;

/// Inode kind codes matching `enum DtfsKindC` in `include/dtfs_local_server.h`.
pub const DTFS_KIND_FILE: u32 = 1;
pub const DTFS_KIND_DIR: u32 = 2;
pub const DTFS_KIND_SYMLINK: u32 = 3;
pub const DTFS_KIND_FIFO: u32 = 4;
pub const DTFS_KIND_SOCKET: u32 = 5;
pub const DTFS_KIND_CHAR: u32 = 6;
pub const DTFS_KIND_BLOCK: u32 = 7;

/// Xattr presence hint matching `enum DtfsXattrHintC`.
pub const DTFS_XATTR_HINT_UNKNOWN: u32 = 0;
pub const DTFS_XATTR_HINT_NONE: u32 = 1;
pub const DTFS_XATTR_HINT_PRESENT: u32 = 2;

/// In-process invalidation event kinds matching `enum DtfsInvalEventKindC`.
pub const DTFS_INVAL_ENTRY_CHANGED: u32 = 1;
pub const DTFS_INVAL_INODE_DATA: u32 = 2;
pub const DTFS_INVAL_INODE_ATTR: u32 = 3;
pub const DTFS_INVAL_FULL_RESYNC: u32 = 4;
pub const DTFS_INVAL_POLICY_CHANGED: u32 = 5;

/// Opaque handle matching `typedef struct DtfsLocalHandle DtfsLocalHandle;`.
#[repr(C)]
pub struct DtfsLocalHandle {
    _opaque: [u8; 0],
}

/// Borrowed immutable byte slice matching `struct DtfsSliceC`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DtfsSliceC {
    pub ptr: *const u8,
    pub len: usize,
}

impl DtfsSliceC {
    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            ptr: if bytes.is_empty() {
                ptr::null()
            } else {
                bytes.as_ptr()
            },
            len: bytes.len(),
        }
    }
}

/// Library-owned heap byte buffer matching `struct DtfsOwnedBufC`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DtfsOwnedBufC {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl Default for DtfsOwnedBufC {
    fn default() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }
}

/// Fixed-width inode metadata structure matching `struct DtfsStatC`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DtfsStatC {
    pub ino: u64,
    pub size: u64,
    pub rdev: u64,
    pub atime_ns: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub generation: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub kind: u32,
    pub xattr_hint: u32,
    pub reserved: u32,
}

/// One stable-cookie directory entry matching `struct DtfsCookieEntryC`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DtfsCookieEntryC {
    pub cookie: u64,
    pub stat: DtfsStatC,
    pub name_ptr: *const u8,
    pub name_len: u32,
    pub reserved: u32,
}

/// Paginated directory listing matching `struct DtfsListCookieOutC`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DtfsListCookieOutC {
    pub entries: *mut DtfsCookieEntryC,
    pub count: usize,
    pub next_cookie: u64,
    pub eof: bool,
    pub reserved: [u8; 7],
    pub internal_arena: *mut c_void,
}

impl Default for DtfsListCookieOutC {
    fn default() -> Self {
        Self {
            entries: ptr::null_mut(),
            count: 0,
            next_cookie: 0,
            eof: false,
            reserved: [0u8; 7],
            internal_arena: ptr::null_mut(),
        }
    }
}

/// Filesystem usage statistics matching `struct DtfsStatFsC`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DtfsStatFsC {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
}

/// Invalidation event payload matching `struct DtfsInvalEventC`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DtfsInvalEventC {
    pub seq: u64,
    pub parent_ino: u64,
    pub ino: u64,
    pub replaced_ino: u64,
    pub new_gen: u64,
    pub kind: u32,
    pub name_len: u32,
    pub name_ptr: *const u8,
}

/// C callback function pointer matching `typedef void (*DtfsInvalCallback)(...)`.
pub type DtfsInvalCallback = extern "C" fn(ctx: *mut c_void, ev: *const DtfsInvalEventC);

/// Safe Rust representation of an in-process invalidation/policy event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalInvalEventKind {
    EntryChanged,
    InodeData,
    InodeAttr,
    FullResync,
    PolicyChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInvalEvent {
    pub seq: u64,
    pub parent_ino: u64,
    pub ino: u64,
    pub replaced_ino: u64,
    pub new_gen: u64,
    pub kind: LocalInvalEventKind,
    pub name: Option<String>,
}

/// Complete resolved C-ABI function table matching `include/dtfs_local_server.h`.
#[derive(Clone, Copy)]
pub struct DtfsLocalVtable {
    pub abi_version: unsafe extern "C" fn() -> u32,
    pub create: unsafe extern "C" fn(
        config_json: *const c_char,
        config_len: usize,
        out_handle: *mut *mut DtfsLocalHandle,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> i32,
    pub shutdown: unsafe extern "C" fn(handle: *mut DtfsLocalHandle) -> i32,
    pub destroy: unsafe extern "C" fn(handle: *mut DtfsLocalHandle),
    pub buf_free: unsafe extern "C" fn(buf: DtfsOwnedBufC),
    pub list_cookie_free: unsafe extern "C" fn(page: *mut DtfsListCookieOutC),

    pub stat: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub lookup: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub list_cookie: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        dir_ino: u64,
        cookie: u64,
        limit: u32,
        uid: u32,
        gid: u32,
        out_page: *mut DtfsListCookieOutC,
    ) -> i32,
    pub create_open: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
        out_fh: *mut u64,
        out_created: *mut bool,
    ) -> i32,
    pub open: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        flags: u32,
        uid: u32,
        gid: u32,
        out_fh: *mut u64,
    ) -> i32,
    pub close_batch: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        fhs: *const u64,
        count: usize,
    ) -> i32,
    pub mkdir: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        mode: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub mknod: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        mode: u32,
        rdev: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub symlink: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        target: DtfsSliceC,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub readlink: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        uid: u32,
        gid: u32,
        out_target: *mut DtfsOwnedBufC,
    ) -> i32,
    pub link: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        new_parent: u64,
        new_name: DtfsSliceC,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub unlink: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        is_dir: bool,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub rename: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        old_parent: u64,
        old_name: DtfsSliceC,
        new_parent: u64,
        new_name: DtfsSliceC,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub setattr: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
        caller_uid: u32,
        caller_gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub truncate: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        fh: u64,
        size: u64,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub fallocate: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        fh: u64,
        offset: u64,
        len: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub lseek: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        fh: u64,
        offset: u64,
        whence: u32,
        uid: u32,
        gid: u32,
        out_offset: *mut u64,
    ) -> i32,
    pub clone_file: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
    ) -> i32,
    pub fsync: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        fh: u64,
        data_only: bool,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub statfs: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        uid: u32,
        gid: u32,
        out_statfs: *mut DtfsStatFsC,
    ) -> i32,
    pub getxattr: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        uid: u32,
        gid: u32,
        out_val: *mut DtfsOwnedBufC,
    ) -> i32,
    pub setxattr: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        val: DtfsSliceC,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub listxattr: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        uid: u32,
        gid: u32,
        out_nul_names: *mut DtfsOwnedBufC,
    ) -> i32,
    pub removexattr: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub access: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        ino: u64,
        mask: u32,
        uid: u32,
        gid: u32,
    ) -> i32,
    pub tmpfile: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        parent: u64,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
        out_fh: *mut u64,
    ) -> i32,

    pub get_layout:
        unsafe extern "C" fn(h: *mut DtfsLocalHandle, out_json: *mut DtfsOwnedBufC) -> i32,
    pub check_digests: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        req_json: DtfsSliceC,
        out_json: *mut DtfsOwnedBufC,
    ) -> i32,
    pub read_plan_batch: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        req_json: DtfsSliceC,
        out_json: *mut DtfsOwnedBufC,
    ) -> i32,
    pub commit_batch: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        req_json: DtfsSliceC,
        out_json: *mut DtfsOwnedBufC,
    ) -> i32,
    pub upload_lease: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        req_json: DtfsSliceC,
        out_json: *mut DtfsOwnedBufC,
    ) -> i32,

    pub register_inval_cb: unsafe extern "C" fn(
        h: *mut DtfsLocalHandle,
        cb: Option<DtfsInvalCallback>,
        ctx: *mut c_void,
    ) -> i32,
}

/// Loader integrity options for `libdtfs_local_server.so`.
#[derive(Debug, Clone, Default)]
pub struct LocalServerLoadOptions {
    /// Expected 64-char lowercase hex SHA-256 of the shared library.
    pub expected_sha256: Option<String>,
    /// Optional checksum manifest file (`.sha256` or JSON manifest).
    pub manifest_path: Option<PathBuf>,
    /// Explicitly allow loading a library without a verified digest (default `false`: fail-closed).
    pub allow_unverified_local_lib: bool,
}

type BoxedInvalCallback = Box<dyn Fn(LocalInvalEvent) + Send + Sync>;

/// In-process local DTFS server handle loaded via `dlopen` (or a mock vtable in tests).
pub struct LocalServerFfi {
    dl_handle: *mut c_void,
    handle: *mut DtfsLocalHandle,
    vtable: DtfsLocalVtable,
    shutdown_called: AtomicBool,
    inval_cb_ptr: Mutex<Option<usize>>,
    verified_sha256: Option<String>,
}

// SAFETY: `libdtfs_local_server.so` guarantees its `DtfsLocalHandle` is internally
// synchronized and safe for concurrent calls across worker threads; callback registration
// is serialized by `inval_cb_ptr` Mutex and `Drop` runs exclusively when the last `Arc` drops.
unsafe impl Send for LocalServerFfi {}
unsafe impl Sync for LocalServerFfi {}

struct OwnedBufGuard<'a> {
    free_fn: unsafe extern "C" fn(DtfsOwnedBufC),
    buf: DtfsOwnedBufC,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> OwnedBufGuard<'a> {
    fn as_slice(&self) -> &[u8] {
        if self.buf.ptr.is_null() || self.buf.len == 0 {
            &[]
        } else {
            // SAFETY: `libdtfs_local_server.so` populated `buf.ptr` with `buf.len` readable bytes.
            unsafe { std::slice::from_raw_parts(self.buf.ptr, self.buf.len) }
        }
    }
}

impl Drop for OwnedBufGuard<'_> {
    fn drop(&mut self) {
        if !self.buf.ptr.is_null() {
            let b = std::mem::take(&mut self.buf);
            // SAFETY: `b` was allocated by the library and is freed once here.
            unsafe { (self.free_fn)(b) };
        }
    }
}

struct ListCookieGuard<'a> {
    free_fn: unsafe extern "C" fn(*mut DtfsListCookieOutC),
    page: DtfsListCookieOutC,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl Drop for ListCookieGuard<'_> {
    fn drop(&mut self) {
        if !self.page.entries.is_null() || !self.page.internal_arena.is_null() {
            // SAFETY: `page` was populated by `dtfs_local_list_cookie` and is released once here.
            unsafe { (self.free_fn)(&mut self.page) };
        }
    }
}

extern "C" fn inval_callback_trampoline(ctx: *mut c_void, ev: *const DtfsInvalEventC) {
    if ctx.is_null() || ev.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: `ctx` is a valid pointer to `BoxedInvalCallback` owned by `LocalServerFfi`
        // until unregistered, and `ev` is valid for the duration of this callback.
        let cb: &BoxedInvalCallback = unsafe { &*(ctx as *const BoxedInvalCallback) };
        let raw = unsafe { &*ev };
        let kind = match raw.kind {
            DTFS_INVAL_ENTRY_CHANGED => LocalInvalEventKind::EntryChanged,
            DTFS_INVAL_INODE_DATA => LocalInvalEventKind::InodeData,
            DTFS_INVAL_INODE_ATTR => LocalInvalEventKind::InodeAttr,
            DTFS_INVAL_FULL_RESYNC => LocalInvalEventKind::FullResync,
            DTFS_INVAL_POLICY_CHANGED => LocalInvalEventKind::PolicyChanged,
            _ => LocalInvalEventKind::FullResync,
        };
        let name = if !raw.name_ptr.is_null() && raw.name_len > 0 {
            let slice = unsafe { std::slice::from_raw_parts(raw.name_ptr, raw.name_len as usize) };
            Some(String::from_utf8_lossy(slice).into_owned())
        } else {
            None
        };
        cb(LocalInvalEvent {
            seq: raw.seq,
            parent_ino: raw.parent_ino,
            ino: raw.ino,
            replaced_ino: raw.replaced_ino,
            new_gen: raw.new_gen,
            kind,
            name,
        });
    });
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut f = File::open(path).map_err(|e| {
        Error::new(
            e.raw_os_error().unwrap_or(libc::ENOENT),
            format!("open local server library {}: {e}", path.display()),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            Error::new(
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("read local server library {}: {e}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_lower_hex(&hasher.finalize()))
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn normalize_sha256(raw: &str) -> Result<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(Error::new(
            libc::EINVAL,
            format!("invalid expected SHA-256 digest: {raw:?}"),
        ));
    }
    Ok(s)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_expected_digest_from_manifest(manifest_path: &Path, lib_path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(manifest_path).map_err(|e| {
        Error::new(
            e.raw_os_error().unwrap_or(libc::ENOENT),
            format!("read local server manifest {}: {e}", manifest_path.display()),
        )
    })?;
    let lib_name = lib_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("libdtfs_local_server.so");

    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            Error::new(
                libc::EINVAL,
                format!("parse JSON manifest {}: {e}", manifest_path.display()),
            )
        })?;
        let candidate = val
            .get("files")
            .and_then(|f| f.get(lib_name))
            .and_then(|v| v.as_str())
            .or_else(|| val.get(lib_name).and_then(|v| v.as_str()))
            .or_else(|| val.get("sha256").and_then(|v| v.as_str()));
        if let Some(hex) = candidate {
            return normalize_sha256(hex);
        }
        return Err(Error::new(
            libc::ENOENT,
            format!(
                "manifest {} does not contain SHA-256 entry for {lib_name}",
                manifest_path.display()
            ),
        ));
    }

    // Standard `sha256sum` line format: `<64-hex>  <filename>` or bare `<64-hex>`.
    let mut fallback: Option<String> = None;
    let mut matched: Option<String> = None;
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(digest) = parts.next() else {
            continue;
        };
        let file = parts.next().map(|f| f.trim_start_matches('*'));
        match file {
            Some(f) if Path::new(f).file_name().and_then(|s| s.to_str()) == Some(lib_name) => {
                matched = Some(normalize_sha256(digest)?);
                break;
            }
            None if fallback.is_none() => {
                fallback = Some(normalize_sha256(digest)?);
            }
            _ => {}
        }
    }
    matched.or(fallback).ok_or_else(|| {
        Error::new(
            libc::ENOENT,
            format!(
                "manifest {} did not match {lib_name}",
                manifest_path.display()
            ),
        )
    })
}

/// Verify SHA-256 integrity of `lib_path` prior to `dlopen()`.
///
/// Returns `Ok(Some(actual_sha256))` when verified against an expected digest, or
/// `Ok(None)` only when no expected digest exists AND `allow_unverified_local_lib == true`.
/// Fails closed (`EACCES`) on missing digest (without opt-in) or any digest mismatch.
pub fn verify_local_lib_sha256(
    lib_path: &Path,
    opts: &LocalServerLoadOptions,
) -> Result<Option<String>> {
    let actual = sha256_file_hex(lib_path)?;
    let expected = if let Some(ref exp) = opts.expected_sha256 {
        Some(normalize_sha256(exp)?)
    } else if let Some(ref mp) = opts.manifest_path {
        Some(parse_expected_digest_from_manifest(mp, lib_path)?)
    } else {
        let mut sibling_os = lib_path.as_os_str().to_os_string();
        sibling_os.push(".sha256");
        let sibling = PathBuf::from(sibling_os);
        if sibling.is_file() {
            Some(parse_expected_digest_from_manifest(&sibling, lib_path)?)
        } else {
            None
        }
    };

    match expected {
        Some(exp) => {
            if !constant_time_eq(actual.as_bytes(), exp.as_bytes()) {
                return Err(Error::new(
                    libc::EACCES,
                    format!(
                        "SHA-256 mismatch for {}: expected {exp}, got {actual}",
                        lib_path.display()
                    ),
                ));
            }
            Ok(Some(actual))
        }
        None if opts.allow_unverified_local_lib => Ok(None),
        None => Err(Error::new(
            libc::EACCES,
            format!(
                "refusing to load unverified local server library {} (provide expected SHA-256/manifest or pass --allow-unverified-local-lib)",
                lib_path.display()
            ),
        )),
    }
}

fn dlerror_string() -> String {
    // SAFETY: `dlerror` returns a thread-local NUL-terminated error string or NULL.
    let ptr = unsafe { libc::dlerror() };
    if ptr.is_null() {
        "unknown dlopen/dlsym error".to_owned()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

unsafe fn load_sym<T: Copy>(dl_handle: *mut c_void, name: &str) -> Result<T> {
    debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
    let c_name = CString::new(name)
        .map_err(|_| Error::new(libc::EINVAL, format!("invalid symbol name {name:?}")))?;
    let _ = libc::dlerror();
    let sym = libc::dlsym(dl_handle, c_name.as_ptr());
    if sym.is_null() {
        return Err(Error::new(
            libc::ENOSYS,
            format!("missing required symbol {name}: {}", dlerror_string()),
        ));
    }
    Ok(std::mem::transmute_copy::<*mut c_void, T>(&sym))
}

unsafe fn resolve_vtable(dl_handle: *mut c_void) -> Result<DtfsLocalVtable> {
    let abi_version: unsafe extern "C" fn() -> u32 =
        load_sym(dl_handle, "dtfs_local_abi_version")?;
    let version = abi_version();
    if version != DTFS_LOCAL_ABI_VERSION {
        return Err(Error::new(
            libc::EPROTO,
            format!(
                "libdtfs_local_server.so ABI version mismatch: expected 0x{:08x}, got 0x{:08x}",
                DTFS_LOCAL_ABI_VERSION, version
            ),
        ));
    }

    Ok(DtfsLocalVtable {
        abi_version,
        create: load_sym(dl_handle, "dtfs_local_create")?,
        shutdown: load_sym(dl_handle, "dtfs_local_shutdown")?,
        destroy: load_sym(dl_handle, "dtfs_local_destroy")?,
        buf_free: load_sym(dl_handle, "dtfs_local_buf_free")?,
        list_cookie_free: load_sym(dl_handle, "dtfs_local_list_cookie_free")?,
        stat: load_sym(dl_handle, "dtfs_local_stat")?,
        lookup: load_sym(dl_handle, "dtfs_local_lookup")?,
        list_cookie: load_sym(dl_handle, "dtfs_local_list_cookie")?,
        create_open: load_sym(dl_handle, "dtfs_local_create_open")?,
        open: load_sym(dl_handle, "dtfs_local_open")?,
        close_batch: load_sym(dl_handle, "dtfs_local_close_batch")?,
        mkdir: load_sym(dl_handle, "dtfs_local_mkdir")?,
        mknod: load_sym(dl_handle, "dtfs_local_mknod")?,
        symlink: load_sym(dl_handle, "dtfs_local_symlink")?,
        readlink: load_sym(dl_handle, "dtfs_local_readlink")?,
        link: load_sym(dl_handle, "dtfs_local_link")?,
        unlink: load_sym(dl_handle, "dtfs_local_unlink")?,
        rename: load_sym(dl_handle, "dtfs_local_rename")?,
        setattr: load_sym(dl_handle, "dtfs_local_setattr")?,
        truncate: load_sym(dl_handle, "dtfs_local_truncate")?,
        fallocate: load_sym(dl_handle, "dtfs_local_fallocate")?,
        lseek: load_sym(dl_handle, "dtfs_local_lseek")?,
        clone_file: load_sym(dl_handle, "dtfs_local_clone_file")?,
        fsync: load_sym(dl_handle, "dtfs_local_fsync")?,
        statfs: load_sym(dl_handle, "dtfs_local_statfs")?,
        getxattr: load_sym(dl_handle, "dtfs_local_getxattr")?,
        setxattr: load_sym(dl_handle, "dtfs_local_setxattr")?,
        listxattr: load_sym(dl_handle, "dtfs_local_listxattr")?,
        removexattr: load_sym(dl_handle, "dtfs_local_removexattr")?,
        access: load_sym(dl_handle, "dtfs_local_access")?,
        tmpfile: load_sym(dl_handle, "dtfs_local_tmpfile")?,
        get_layout: load_sym(dl_handle, "dtfs_local_get_layout")?,
        check_digests: load_sym(dl_handle, "dtfs_local_check_digests")?,
        read_plan_batch: load_sym(dl_handle, "dtfs_local_read_plan_batch")?,
        commit_batch: load_sym(dl_handle, "dtfs_local_commit_batch")?,
        upload_lease: load_sym(dl_handle, "dtfs_local_upload_lease")?,
        register_inval_cb: load_sym(dl_handle, "dtfs_local_register_inval_cb")?,
    })
}

fn c_rc_to_err(op: &str, rc: i32) -> Error {
    let errno = if rc < 0 {
        rc.saturating_neg()
    } else if rc > 0 {
        rc
    } else {
        libc::EIO
    };
    Error::new(errno, format!("dtfs_local_{op} failed (errno {errno})"))
}

pub fn dtfs_stat_c_to_file_stat(st: &DtfsStatC) -> (FileStat, u64) {
    let kind = match st.kind {
        DTFS_KIND_FILE => "file",
        DTFS_KIND_DIR => "dir",
        DTFS_KIND_SYMLINK => "symlink",
        DTFS_KIND_FIFO => "fifo",
        DTFS_KIND_SOCKET => "socket",
        DTFS_KIND_CHAR => "char",
        DTFS_KIND_BLOCK => "block",
        _ => "file",
    };
    let fs = FileStat {
        ino: st.ino,
        kind: kind.to_owned(),
        size: st.size,
        mode: st.mode,
        uid: st.uid,
        gid: st.gid,
        nlink: st.nlink,
        atime_ns: st.atime_ns,
        mtime_ns: st.mtime_ns,
        ctime_ns: st.ctime_ns,
        blocks: Some(st.size.div_ceil(512)),
        rdev: st.rdev as u32,
        xattr_hint: st.xattr_hint.min(u8::MAX as u32) as u8,
    };
    (fs, st.generation)
}

#[inline]
fn current_euid_egid() -> (u32, u32) {
    // SAFETY: geteuid/getegid have no preconditions or side effects.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

impl LocalServerFfi {
    /// Verify SHA-256, `dlopen` `lib_path`, verify ABI version `0x0003_0000`, resolve all
    /// whitelisted C-ABI symbols, and instantiate the in-process local DTFS server with
    /// `config_json`.
    pub fn load(
        lib_path: &Path,
        config_json: &str,
        opts: &LocalServerLoadOptions,
    ) -> Result<Self> {
        let verified_sha256 = verify_local_lib_sha256(lib_path, opts)?;
        let c_path = CString::new(lib_path.as_os_str().as_bytes())
            .map_err(|_| Error::new(libc::EINVAL, "library path contains interior NUL"))?;

        // SAFETY: `c_path` is a valid NUL-terminated path; RTLD_NOW | RTLD_LOCAL isolates symbols.
        let dl_handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if dl_handle.is_null() {
            return Err(Error::new(
                libc::ENOENT,
                format!(
                    "dlopen({}) failed: {}",
                    lib_path.display(),
                    dlerror_string()
                ),
            ));
        }

        let vtable = match unsafe { resolve_vtable(dl_handle) } {
            Ok(vt) => vt,
            Err(e) => {
                unsafe { libc::dlclose(dl_handle) };
                return Err(e);
            }
        };

        match Self::instantiate(dl_handle, vtable, config_json, verified_sha256) {
            Ok(instance) => Ok(instance),
            Err(e) => {
                unsafe { libc::dlclose(dl_handle) };
                Err(e)
            }
        }
    }

    /// Construct a `LocalServerFfi` directly from an in-process vtable (primarily for
    /// deterministic unit tests without building a dynamic `.so`). Checks ABI version first.
    pub fn from_vtable(vtable: DtfsLocalVtable, config_json: &str) -> Result<Self> {
        let version = unsafe { (vtable.abi_version)() };
        if version != DTFS_LOCAL_ABI_VERSION {
            return Err(Error::new(
                libc::EPROTO,
                format!(
                    "local server ABI version mismatch: expected 0x{:08x}, got 0x{:08x}",
                    DTFS_LOCAL_ABI_VERSION, version
                ),
            ));
        }
        Self::instantiate(ptr::null_mut(), vtable, config_json, None)
    }

    fn instantiate(
        dl_handle: *mut c_void,
        vtable: DtfsLocalVtable,
        config_json: &str,
        verified_sha256: Option<String>,
    ) -> Result<Self> {
        let mut handle: *mut DtfsLocalHandle = ptr::null_mut();
        let mut err_buf = [0u8; 512];
        let rc = unsafe {
            (vtable.create)(
                config_json.as_ptr().cast::<c_char>(),
                config_json.len(),
                &mut handle,
                err_buf.as_mut_ptr().cast::<c_char>(),
                err_buf.len(),
            )
        };
        if rc != 0 || handle.is_null() {
            let nul_pos = err_buf.iter().position(|&b| b == 0).unwrap_or(err_buf.len());
            let diag = String::from_utf8_lossy(&err_buf[..nul_pos]).trim().to_owned();
            let errno = if rc < 0 {
                rc.saturating_neg()
            } else if rc > 0 {
                rc
            } else {
                libc::EIO
            };
            let msg = if diag.is_empty() {
                format!("dtfs_local_create failed (errno {errno})")
            } else {
                format!("dtfs_local_create failed: {diag}")
            };
            return Err(Error::new(errno, msg));
        }

        Ok(Self {
            dl_handle,
            handle,
            vtable,
            shutdown_called: AtomicBool::new(false),
            inval_cb_ptr: Mutex::new(None),
            verified_sha256,
        })
    }

    /// Returns the verified SHA-256 digest of the loaded library, if verified.
    pub fn verified_sha256(&self) -> Option<&str> {
        self.verified_sha256.as_deref()
    }

    /// Returns the ABI version reported by the loaded library.
    pub fn abi_version(&self) -> u32 {
        unsafe { (self.vtable.abi_version)() }
    }

    /// Flush metadata checkpoint and quiesce background workers (idempotent).
    pub fn shutdown(&self) -> Result<()> {
        if self.shutdown_called.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let rc = unsafe { (self.vtable.shutdown)(self.handle) };
        if rc != 0 {
            return Err(c_rc_to_err("shutdown", rc));
        }
        Ok(())
    }

    /// Register an in-process invalidation / policy callback.
    pub fn register_inval_callback<F>(&self, cb: F) -> Result<()>
    where
        F: Fn(LocalInvalEvent) + Send + Sync + 'static,
    {
        let boxed: Box<BoxedInvalCallback> = Box::new(Box::new(cb));
        let raw_ptr = Box::into_raw(boxed);
        let mut guard = self.inval_cb_ptr.lock().unwrap_or_else(|e| e.into_inner());
        let rc = unsafe {
            (self.vtable.register_inval_cb)(
                self.handle,
                Some(inval_callback_trampoline),
                raw_ptr.cast::<c_void>(),
            )
        };
        if rc != 0 {
            // SAFETY: registration failed; reclaim the newly allocated callback box.
            unsafe {
                drop(Box::from_raw(raw_ptr));
            }
            return Err(c_rc_to_err("register_inval_cb", rc));
        }
        if let Some(prev_addr) = guard.replace(raw_ptr as usize) {
            // SAFETY: library switched to the new callback before returning; drop old box.
            unsafe {
                drop(Box::from_raw(prev_addr as *mut BoxedInvalCallback));
            }
        }
        Ok(())
    }

    /// Clear any previously registered in-process invalidation callback.
    pub fn clear_inval_callback(&self) -> Result<()> {
        let mut guard = self.inval_cb_ptr.lock().unwrap_or_else(|e| e.into_inner());
        let rc = unsafe { (self.vtable.register_inval_cb)(self.handle, None, ptr::null_mut()) };
        if rc != 0 {
            return Err(c_rc_to_err("register_inval_cb", rc));
        }
        if let Some(prev_addr) = guard.take() {
            // SAFETY: callback was cleared before returning.
            unsafe {
                drop(Box::from_raw(prev_addr as *mut BoxedInvalCallback));
            }
        }
        Ok(())
    }

    // =========================================================================
    // Metadata operations (zero-copy C-ABI)
    // =========================================================================

    pub fn stat_as(&self, ino: u64, uid: u32, gid: u32) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe { (self.vtable.stat)(self.handle, ino, uid, gid, &mut out) };
        if rc != 0 {
            return Err(c_rc_to_err("stat", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn stat(&self, ino: u64) -> Result<(FileStat, u64)> {
        let (uid, gid) = current_euid_egid();
        self.stat_as(ino, uid, gid)
    }

    pub fn lookup_as(
        &self,
        parent: u64,
        name: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.lookup)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("lookup", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<(FileStat, u64)> {
        let (uid, gid) = current_euid_egid();
        self.lookup_as(parent, name, uid, gid)
    }

    pub fn list_cookie_as(
        &self,
        dir_ino: u64,
        cookie: u64,
        limit: u32,
        uid: u32,
        gid: u32,
    ) -> Result<ListCookiePage> {
        let mut guard = ListCookieGuard {
            free_fn: self.vtable.list_cookie_free,
            page: DtfsListCookieOutC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.list_cookie)(
                self.handle,
                dir_ino,
                cookie,
                limit,
                uid,
                gid,
                &mut guard.page,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("list_cookie", rc));
        }
        let mut entries = Vec::with_capacity(guard.page.count);
        if guard.page.count > 0 && !guard.page.entries.is_null() {
            let slice = unsafe { std::slice::from_raw_parts(guard.page.entries, guard.page.count) };
            for raw in slice {
                let name_bytes = if raw.name_ptr.is_null() || raw.name_len == 0 {
                    &[][..]
                } else {
                    unsafe { std::slice::from_raw_parts(raw.name_ptr, raw.name_len as usize) }
                };
                let name = dtfs_proto_types::dentry::encode(name_bytes)
                    .map_err(|_| Error::new(libc::EPROTO, "invalid local list_cookie name"))?
                    .into_owned();
                let (stat, generation) = dtfs_stat_c_to_file_stat(&raw.stat);
                entries.push(CookieEntry {
                    cookie: raw.cookie,
                    name,
                    stat,
                    generation,
                });
            }
        }
        Ok(ListCookiePage {
            entries,
            next_cookie: guard.page.next_cookie,
            eof: guard.page.eof,
        })
    }

    pub fn list_cookie(&self, dir_ino: u64, cookie: u64, limit: u32) -> Result<ListCookiePage> {
        let (uid, gid) = current_euid_egid();
        self.list_cookie_as(dir_ino, cookie, limit, uid, gid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_open(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, u64, bool)> {
        let mut out_stat = DtfsStatC::default();
        let mut out_fh = 0u64;
        let mut out_created = false;
        let rc = unsafe {
            (self.vtable.create_open)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                mode,
                flags,
                uid,
                gid,
                &mut out_stat,
                &mut out_fh,
                &mut out_created,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("create_open", rc));
        }
        let (stat, gen) = dtfs_stat_c_to_file_stat(&out_stat);
        Ok((stat, gen, out_fh, out_created))
    }

    pub fn open_as(&self, ino: u64, flags: u32, uid: u32, gid: u32) -> Result<u64> {
        let mut out_fh = 0u64;
        let rc = unsafe { (self.vtable.open)(self.handle, ino, flags, uid, gid, &mut out_fh) };
        if rc != 0 {
            return Err(c_rc_to_err("open", rc));
        }
        Ok(out_fh)
    }

    pub fn open(&self, ino: u64, flags: u32) -> Result<u64> {
        let (uid, gid) = current_euid_egid();
        self.open_as(ino, flags, uid, gid)
    }

    pub fn close_batch(&self, fhs: &[u64]) -> Result<()> {
        if fhs.is_empty() {
            return Ok(());
        }
        let rc = unsafe { (self.vtable.close_batch)(self.handle, fhs.as_ptr(), fhs.len()) };
        if rc != 0 {
            return Err(c_rc_to_err("close_batch", rc));
        }
        Ok(())
    }

    pub fn mkdir(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.mkdir)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                mode,
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("mkdir", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn mknod(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        rdev: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.mknod)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                mode,
                rdev,
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("mknod", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn symlink(
        &self,
        parent: u64,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.symlink)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                DtfsSliceC::from_bytes(target),
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("symlink", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn readlink_as(&self, ino: u64, uid: u32, gid: u32) -> Result<Vec<u8>> {
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe { (self.vtable.readlink)(self.handle, ino, uid, gid, &mut guard.buf) };
        if rc != 0 {
            return Err(c_rc_to_err("readlink", rc));
        }
        Ok(guard.as_slice().to_vec())
    }

    pub fn readlink(&self, ino: u64) -> Result<Vec<u8>> {
        let (uid, gid) = current_euid_egid();
        self.readlink_as(ino, uid, gid)
    }

    pub fn link_as(
        &self,
        ino: u64,
        new_parent: u64,
        new_name: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.link)(
                self.handle,
                ino,
                new_parent,
                DtfsSliceC::from_bytes(new_name),
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("link", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn link(&self, ino: u64, new_parent: u64, new_name: &[u8]) -> Result<(FileStat, u64)> {
        let (uid, gid) = current_euid_egid();
        self.link_as(ino, new_parent, new_name, uid, gid)
    }

    pub fn unlink_as(
        &self,
        parent: u64,
        name: &[u8],
        is_dir: bool,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        let rc = unsafe {
            (self.vtable.unlink)(
                self.handle,
                parent,
                DtfsSliceC::from_bytes(name),
                is_dir,
                uid,
                gid,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("unlink", rc));
        }
        Ok(())
    }

    pub fn unlink(&self, parent: u64, name: &[u8], is_dir: bool) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.unlink_as(parent, name, is_dir, uid, gid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rename_as(
        &self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        let rc = unsafe {
            (self.vtable.rename)(
                self.handle,
                old_parent,
                DtfsSliceC::from_bytes(old_name),
                new_parent,
                DtfsSliceC::from_bytes(new_name),
                flags,
                uid,
                gid,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("rename", rc));
        }
        Ok(())
    }

    pub fn rename(
        &self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.rename_as(old_parent, old_name, new_parent, new_name, flags, uid, gid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setattr_as(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
        caller_uid: u32,
        caller_gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.setattr)(
                self.handle,
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
                caller_uid,
                caller_gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("setattr", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setattr(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    ) -> Result<(FileStat, u64)> {
        let (caller_uid, caller_gid) = current_euid_egid();
        self.setattr_as(
            ino, fh, valid, mode, uid, gid, size, atime_ns, mtime_ns, caller_uid, caller_gid,
        )
    }

    pub fn truncate_as(
        &self,
        ino: u64,
        fh: u64,
        size: u64,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc =
            unsafe { (self.vtable.truncate)(self.handle, ino, fh, size, uid, gid, &mut out) };
        if rc != 0 {
            return Err(c_rc_to_err("truncate", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn truncate(&self, ino: u64, fh: u64, size: u64) -> Result<(FileStat, u64)> {
        let (uid, gid) = current_euid_egid();
        self.truncate_as(ino, fh, size, uid, gid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fallocate_as(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        len: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        let rc = unsafe {
            (self.vtable.fallocate)(self.handle, ino, fh, offset, len, mode, uid, gid)
        };
        if rc != 0 {
            return Err(c_rc_to_err("fallocate", rc));
        }
        Ok(())
    }

    pub fn fallocate(&self, ino: u64, fh: u64, offset: u64, len: u64, mode: u32) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.fallocate_as(ino, fh, offset, len, mode, uid, gid)
    }

    pub fn lseek_as(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        whence: u32,
        uid: u32,
        gid: u32,
    ) -> Result<u64> {
        let mut out_offset = 0u64;
        let rc = unsafe {
            (self.vtable.lseek)(
                self.handle,
                ino,
                fh,
                offset,
                whence,
                uid,
                gid,
                &mut out_offset,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("lseek", rc));
        }
        Ok(out_offset)
    }

    pub fn lseek(&self, ino: u64, fh: u64, offset: u64, whence: u32) -> Result<u64> {
        let (uid, gid) = current_euid_egid();
        self.lseek_as(ino, fh, offset, whence, uid, gid)
    }

    pub fn clone_file_as(
        &self,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let mut out = DtfsStatC::default();
        let rc = unsafe {
            (self.vtable.clone_file)(
                self.handle,
                src_ino,
                src_fh,
                dst_ino,
                dst_fh,
                uid,
                gid,
                &mut out,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("clone_file", rc));
        }
        Ok(dtfs_stat_c_to_file_stat(&out))
    }

    pub fn clone_file(
        &self,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
    ) -> Result<(FileStat, u64)> {
        let (uid, gid) = current_euid_egid();
        self.clone_file_as(src_ino, src_fh, dst_ino, dst_fh, uid, gid)
    }

    pub fn fsync_as(
        &self,
        ino: u64,
        fh: u64,
        data_only: bool,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        let rc = unsafe { (self.vtable.fsync)(self.handle, ino, fh, data_only, uid, gid) };
        if rc != 0 {
            return Err(c_rc_to_err("fsync", rc));
        }
        Ok(())
    }

    pub fn fsync(&self, ino: u64, fh: u64, data_only: bool) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.fsync_as(ino, fh, data_only, uid, gid)
    }

    pub fn statfs_as(&self, ino: u64, uid: u32, gid: u32) -> Result<DtfsStatFsC> {
        let mut out = DtfsStatFsC::default();
        let rc = unsafe { (self.vtable.statfs)(self.handle, ino, uid, gid, &mut out) };
        if rc != 0 {
            return Err(c_rc_to_err("statfs", rc));
        }
        Ok(out)
    }

    pub fn statfs(&self, ino: u64) -> Result<DtfsStatFsC> {
        let (uid, gid) = current_euid_egid();
        self.statfs_as(ino, uid, gid)
    }

    pub fn getxattr_as(&self, ino: u64, name: &[u8], uid: u32, gid: u32) -> Result<Vec<u8>> {
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.getxattr)(
                self.handle,
                ino,
                DtfsSliceC::from_bytes(name),
                uid,
                gid,
                &mut guard.buf,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("getxattr", rc));
        }
        Ok(guard.as_slice().to_vec())
    }

    pub fn getxattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>> {
        let (uid, gid) = current_euid_egid();
        self.getxattr_as(ino, name, uid, gid)
    }

    pub fn setxattr_as(
        &self,
        ino: u64,
        name: &[u8],
        val: &[u8],
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        let rc = unsafe {
            (self.vtable.setxattr)(
                self.handle,
                ino,
                DtfsSliceC::from_bytes(name),
                DtfsSliceC::from_bytes(val),
                flags,
                uid,
                gid,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("setxattr", rc));
        }
        Ok(())
    }

    pub fn setxattr(&self, ino: u64, name: &[u8], val: &[u8], flags: u32) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.setxattr_as(ino, name, val, flags, uid, gid)
    }

    pub fn listxattr_as(&self, ino: u64, uid: u32, gid: u32) -> Result<Vec<Vec<u8>>> {
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe { (self.vtable.listxattr)(self.handle, ino, uid, gid, &mut guard.buf) };
        if rc != 0 {
            return Err(c_rc_to_err("listxattr", rc));
        }
        let mut names = Vec::new();
        for part in guard.as_slice().split(|&b| b == 0) {
            if !part.is_empty() {
                names.push(part.to_vec());
            }
        }
        Ok(names)
    }

    pub fn listxattr(&self, ino: u64) -> Result<Vec<Vec<u8>>> {
        let (uid, gid) = current_euid_egid();
        self.listxattr_as(ino, uid, gid)
    }

    pub fn removexattr_as(&self, ino: u64, name: &[u8], uid: u32, gid: u32) -> Result<()> {
        let rc = unsafe {
            (self.vtable.removexattr)(
                self.handle,
                ino,
                DtfsSliceC::from_bytes(name),
                uid,
                gid,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("removexattr", rc));
        }
        Ok(())
    }

    pub fn removexattr(&self, ino: u64, name: &[u8]) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.removexattr_as(ino, name, uid, gid)
    }

    pub fn access_as(&self, ino: u64, mask: u32, uid: u32, gid: u32) -> Result<()> {
        let rc = unsafe { (self.vtable.access)(self.handle, ino, mask, uid, gid) };
        if rc != 0 {
            return Err(c_rc_to_err("access", rc));
        }
        Ok(())
    }

    pub fn access(&self, ino: u64, mask: u32) -> Result<()> {
        let (uid, gid) = current_euid_egid();
        self.access_as(ino, mask, uid, gid)
    }

    pub fn tmpfile_as(
        &self,
        parent: u64,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, u64)> {
        let mut out_stat = DtfsStatC::default();
        let mut out_fh = 0u64;
        let rc = unsafe {
            (self.vtable.tmpfile)(
                self.handle,
                parent,
                mode,
                umask,
                uid,
                gid,
                &mut out_stat,
                &mut out_fh,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("tmpfile", rc));
        }
        let (stat, gen) = dtfs_stat_c_to_file_stat(&out_stat);
        Ok((stat, gen, out_fh))
    }

    pub fn tmpfile(&self, parent: u64, mode: u32, umask: u32) -> Result<(FileStat, u64, u64)> {
        let (uid, gid) = current_euid_egid();
        self.tmpfile_as(parent, mode, umask, uid, gid)
    }

    // =========================================================================
    // Direct Object-Storage Data-Plane Authority (In-Process Zero-Socket)
    // =========================================================================

    pub fn get_layout(&self) -> Result<DirectStorageLayout> {
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe { (self.vtable.get_layout)(self.handle, &mut guard.buf) };
        if rc != 0 {
            return Err(c_rc_to_err("get_layout", rc));
        }
        serde_json::from_slice(guard.as_slice())
            .map_err(|e| Error::new(libc::EPROTO, format!("local get_layout JSON: {e}")))
    }

    pub fn check_digests(
        &self,
        req: &DirectCheckDigestsRequest,
    ) -> Result<DirectCheckDigestsReply> {
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| Error::new(libc::EINVAL, format!("encode check_digests: {e}")))?;
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.check_digests)(
                self.handle,
                DtfsSliceC::from_bytes(&req_bytes),
                &mut guard.buf,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("check_digests", rc));
        }
        serde_json::from_slice(guard.as_slice())
            .map_err(|e| Error::new(libc::EPROTO, format!("local check_digests JSON: {e}")))
    }

    pub fn read_plan_batch(
        &self,
        req: &DirectReadPlanBatchRequest,
    ) -> Result<DirectReadPlanBatchReply> {
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| Error::new(libc::EINVAL, format!("encode read_plan_batch: {e}")))?;
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.read_plan_batch)(
                self.handle,
                DtfsSliceC::from_bytes(&req_bytes),
                &mut guard.buf,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("read_plan_batch", rc));
        }
        serde_json::from_slice(guard.as_slice())
            .map_err(|e| Error::new(libc::EPROTO, format!("local read_plan_batch JSON: {e}")))
    }

    pub fn commit_batch(&self, req: &DirectCommitBatchRequest) -> Result<DirectCommitBatchReply> {
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| Error::new(libc::EINVAL, format!("encode commit_batch: {e}")))?;
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.commit_batch)(
                self.handle,
                DtfsSliceC::from_bytes(&req_bytes),
                &mut guard.buf,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("commit_batch", rc));
        }
        serde_json::from_slice(guard.as_slice())
            .map_err(|e| Error::new(libc::EPROTO, format!("local commit_batch JSON: {e}")))
    }

    pub fn upload_lease(&self, req: &DirectUploadLeaseRequest) -> Result<DirectUploadLeaseReply> {
        let req_bytes = serde_json::to_vec(req)
            .map_err(|e| Error::new(libc::EINVAL, format!("encode upload_lease: {e}")))?;
        let mut guard = OwnedBufGuard {
            free_fn: self.vtable.buf_free,
            buf: DtfsOwnedBufC::default(),
            _marker: std::marker::PhantomData,
        };
        let rc = unsafe {
            (self.vtable.upload_lease)(
                self.handle,
                DtfsSliceC::from_bytes(&req_bytes),
                &mut guard.buf,
            )
        };
        if rc != 0 {
            return Err(c_rc_to_err("upload_lease", rc));
        }
        serde_json::from_slice(guard.as_slice())
            .map_err(|e| Error::new(libc::EPROTO, format!("local upload_lease JSON: {e}")))
    }
}

impl Drop for LocalServerFfi {
    fn drop(&mut self) {
        let _ = self.clear_inval_callback();
        if !self.shutdown_called.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = (self.vtable.shutdown)(self.handle);
            }
        }
        if !self.handle.is_null() {
            unsafe { (self.vtable.destroy)(self.handle) };
            self.handle = ptr::null_mut();
        }
        if !self.dl_handle.is_null() {
            unsafe {
                libc::dlclose(self.dl_handle);
            }
            self.dl_handle = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FuseClient, MetaOp};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    struct StubServer {
        inodes: Mutex<HashMap<u64, DtfsStatC>>,
        children: Mutex<HashMap<(u64, Vec<u8>), u64>>,
        xattrs: Mutex<HashMap<(u64, Vec<u8>), Vec<u8>>>,
        next_ino: Mutex<u64>,
        next_fh: Mutex<u64>,
        closed_fhs: Mutex<Vec<u64>>,
        shutdown_count: AtomicUsize,
        inval_cb: Mutex<Option<(DtfsInvalCallback, usize)>>,
    }

    impl StubServer {
        fn new() -> Box<Self> {
            let mut inodes = HashMap::new();
            inodes.insert(
                1,
                DtfsStatC {
                    ino: 1,
                    size: 0,
                    rdev: 0,
                    atime_ns: 100,
                    mtime_ns: 100,
                    ctime_ns: 100,
                    generation: 1,
                    mode: libc::S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    kind: DTFS_KIND_DIR,
                    xattr_hint: DTFS_XATTR_HINT_NONE,
                    reserved: 0,
                },
            );
            Box::new(Self {
                inodes: Mutex::new(inodes),
                children: Mutex::new(HashMap::new()),
                xattrs: Mutex::new(HashMap::new()),
                next_ino: Mutex::new(2),
                next_fh: Mutex::new(10),
                closed_fhs: Mutex::new(Vec::new()),
                shutdown_count: AtomicUsize::new(0),
                inval_cb: Mutex::new(None),
            })
        }
    }

    static DESTROY_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SHUTDOWN_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe fn slice_bytes<'a>(s: DtfsSliceC) -> &'a [u8] {
        if s.ptr.is_null() || s.len == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(s.ptr, s.len)
        }
    }

    fn alloc_owned_buf(mut v: Vec<u8>) -> DtfsOwnedBufC {
        let out = DtfsOwnedBufC {
            ptr: v.as_mut_ptr(),
            len: v.len(),
            cap: v.capacity(),
        };
        std::mem::forget(v);
        out
    }

    unsafe extern "C" fn stub_abi_ok() -> u32 {
        DTFS_LOCAL_ABI_VERSION
    }
    unsafe extern "C" fn stub_abi_bad() -> u32 {
        0x0002_0000
    }
    unsafe extern "C" fn stub_create(
        _cfg: *const c_char,
        _len: usize,
        out_handle: *mut *mut DtfsLocalHandle,
        _err_buf: *mut c_char,
        _err_cap: usize,
    ) -> i32 {
        let srv = StubServer::new();
        *out_handle = Box::into_raw(srv).cast::<DtfsLocalHandle>();
        0
    }
    unsafe extern "C" fn stub_shutdown(h: *mut DtfsLocalHandle) -> i32 {
        if !h.is_null() {
            let srv = &*(h.cast::<StubServer>());
            srv.shutdown_count.fetch_add(1, Ordering::Relaxed);
            SHUTDOWN_CALLS.fetch_add(1, Ordering::Relaxed);
        }
        0
    }
    unsafe extern "C" fn stub_destroy(h: *mut DtfsLocalHandle) {
        if !h.is_null() {
            DESTROY_CALLS.fetch_add(1, Ordering::Relaxed);
            drop(Box::from_raw(h.cast::<StubServer>()));
        }
    }
    unsafe extern "C" fn stub_buf_free(buf: DtfsOwnedBufC) {
        if !buf.ptr.is_null() {
            drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
        }
    }
    struct CookieArena {
        entries: Vec<DtfsCookieEntryC>,
        _names: Vec<Vec<u8>>,
    }
    unsafe extern "C" fn stub_list_cookie_free(page: *mut DtfsListCookieOutC) {
        if !page.is_null() && !(*page).internal_arena.is_null() {
            drop(Box::from_raw((*page).internal_arena.cast::<CookieArena>()));
            (*page).entries = ptr::null_mut();
            (*page).count = 0;
            (*page).internal_arena = ptr::null_mut();
        }
    }
    unsafe extern "C" fn stub_stat(
        h: *mut DtfsLocalHandle,
        ino: u64,
        _uid: u32,
        _gid: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        match srv.inodes.lock().unwrap().get(&ino) {
            Some(st) => {
                *out = *st;
                0
            }
            None => -libc::ENOENT,
        }
    }
    unsafe extern "C" fn stub_lookup(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        _uid: u32,
        _gid: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let key = (parent, slice_bytes(name).to_vec());
        let Some(&ino) = srv.children.lock().unwrap().get(&key) else {
            return -libc::ENOENT;
        };
        match srv.inodes.lock().unwrap().get(&ino) {
            Some(st) => {
                *out = *st;
                0
            }
            None => -libc::ENOENT,
        }
    }
    unsafe extern "C" fn stub_list_cookie(
        h: *mut DtfsLocalHandle,
        dir_ino: u64,
        cookie: u64,
        limit: u32,
        _uid: u32,
        _gid: u32,
        out: *mut DtfsListCookieOutC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let children = srv.children.lock().unwrap();
        let inodes = srv.inodes.lock().unwrap();
        let mut names = Vec::new();
        let mut entries = Vec::new();
        for ((p, name), &ino) in children.iter() {
            if *p == dir_ino && ino > cookie {
                if let Some(&st) = inodes.get(&ino) {
                    names.push(name.clone());
                    let idx = names.len() - 1;
                    entries.push(DtfsCookieEntryC {
                        cookie: ino,
                        stat: st,
                        name_ptr: names[idx].as_ptr(),
                        name_len: names[idx].len() as u32,
                        reserved: 0,
                    });
                    if entries.len() >= limit.max(1) as usize {
                        break;
                    }
                }
            }
        }
        let next_cookie = entries.last().map_or(cookie, |e| e.cookie);
        let mut arena = Box::new(CookieArena {
            entries,
            _names: names,
        });
        // Fix up name_ptr after moving into Box.
        for (i, e) in arena.entries.iter_mut().enumerate() {
            e.name_ptr = arena._names[i].as_ptr();
        }
        (*out).entries = arena.entries.as_mut_ptr();
        (*out).count = arena.entries.len();
        (*out).next_cookie = next_cookie;
        (*out).eof = true;
        (*out).internal_arena = Box::into_raw(arena).cast::<c_void>();
        0
    }
    unsafe extern "C" fn stub_create_open(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        mode: u32,
        _flags: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
        out_fh: *mut u64,
        out_created: *mut bool,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let mut next_ino = srv.next_ino.lock().unwrap();
        let ino = *next_ino;
        *next_ino += 1;
        let mut next_fh = srv.next_fh.lock().unwrap();
        let fh = *next_fh;
        *next_fh += 1;
        let st = DtfsStatC {
            ino,
            size: 0,
            rdev: 0,
            atime_ns: 200,
            mtime_ns: 200,
            ctime_ns: 200,
            generation: 7,
            mode: libc::S_IFREG | (mode & 0o7777),
            uid,
            gid,
            nlink: 1,
            kind: DTFS_KIND_FILE,
            xattr_hint: DTFS_XATTR_HINT_NONE,
            reserved: 0,
        };
        srv.inodes.lock().unwrap().insert(ino, st);
        srv.children
            .lock()
            .unwrap()
            .insert((parent, slice_bytes(name).to_vec()), ino);
        *out_stat = st;
        *out_fh = fh;
        *out_created = true;
        if let Some((cb, ctx)) = *srv.inval_cb.lock().unwrap() {
            let nm = slice_bytes(name);
            let ev = DtfsInvalEventC {
                seq: 1,
                parent_ino: parent,
                ino,
                replaced_ino: 0,
                new_gen: 7,
                kind: DTFS_INVAL_ENTRY_CHANGED,
                name_len: nm.len() as u32,
                name_ptr: nm.as_ptr(),
            };
            cb(ctx as *mut c_void, &ev);
        }
        0
    }
    unsafe extern "C" fn stub_open(
        h: *mut DtfsLocalHandle,
        _ino: u64,
        _flags: u32,
        _uid: u32,
        _gid: u32,
        out_fh: *mut u64,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let mut next_fh = srv.next_fh.lock().unwrap();
        *out_fh = *next_fh;
        *next_fh += 1;
        0
    }
    unsafe extern "C" fn stub_close_batch(
        h: *mut DtfsLocalHandle,
        fhs: *const u64,
        count: usize,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        if !fhs.is_null() && count > 0 {
            let slice = std::slice::from_raw_parts(fhs, count);
            srv.closed_fhs.lock().unwrap().extend_from_slice(slice);
        }
        0
    }
    unsafe extern "C" fn stub_mkdir(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        mode: u32,
        uid: u32,
        gid: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let mut next_ino = srv.next_ino.lock().unwrap();
        let ino = *next_ino;
        *next_ino += 1;
        let st = DtfsStatC {
            ino,
            size: 0,
            rdev: 0,
            atime_ns: 200,
            mtime_ns: 200,
            ctime_ns: 200,
            generation: 2,
            mode: libc::S_IFDIR | (mode & 0o7777),
            uid,
            gid,
            nlink: 2,
            kind: DTFS_KIND_DIR,
            xattr_hint: DTFS_XATTR_HINT_NONE,
            reserved: 0,
        };
        srv.inodes.lock().unwrap().insert(ino, st);
        srv.children
            .lock()
            .unwrap()
            .insert((parent, slice_bytes(name).to_vec()), ino);
        *out = st;
        0
    }
    unsafe extern "C" fn stub_mknod(
        _h: *mut DtfsLocalHandle,
        _p: u64,
        _n: DtfsSliceC,
        _m: u32,
        _r: u32,
        _u: u32,
        _g: u32,
        _o: *mut DtfsStatC,
    ) -> i32 {
        -libc::ENOSYS
    }
    unsafe extern "C" fn stub_symlink(
        _h: *mut DtfsLocalHandle,
        _p: u64,
        _n: DtfsSliceC,
        _t: DtfsSliceC,
        _u: u32,
        _g: u32,
        _o: *mut DtfsStatC,
    ) -> i32 {
        -libc::ENOSYS
    }
    unsafe extern "C" fn stub_readlink(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _u: u32,
        _g: u32,
        _o: *mut DtfsOwnedBufC,
    ) -> i32 {
        -libc::ENOSYS
    }
    unsafe extern "C" fn stub_link(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _p: u64,
        _n: DtfsSliceC,
        _u: u32,
        _g: u32,
        _o: *mut DtfsStatC,
    ) -> i32 {
        -libc::ENOSYS
    }
    unsafe extern "C" fn stub_unlink(
        h: *mut DtfsLocalHandle,
        parent: u64,
        name: DtfsSliceC,
        _is_dir: bool,
        _u: u32,
        _g: u32,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let removed = srv
            .children
            .lock()
            .unwrap()
            .remove(&(parent, slice_bytes(name).to_vec()));
        if removed.is_some() {
            0
        } else {
            -libc::ENOENT
        }
    }
    unsafe extern "C" fn stub_rename(
        _h: *mut DtfsLocalHandle,
        _op: u64,
        _on: DtfsSliceC,
        _np: u64,
        _nn: DtfsSliceC,
        _fl: u32,
        _u: u32,
        _g: u32,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn stub_setattr(
        h: *mut DtfsLocalHandle,
        ino: u64,
        _fh: u64,
        _valid: u32,
        _mode: u32,
        _uid: u32,
        _gid: u32,
        _size: u64,
        _a: u64,
        _m: u64,
        _cu: u32,
        _cg: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        stub_stat(h, ino, 0, 0, out)
    }
    unsafe extern "C" fn stub_truncate(
        h: *mut DtfsLocalHandle,
        ino: u64,
        _fh: u64,
        size: u64,
        _u: u32,
        _g: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let mut guard = srv.inodes.lock().unwrap();
        let Some(st) = guard.get_mut(&ino) else {
            return -libc::ENOENT;
        };
        st.size = size;
        st.generation += 1;
        *out = *st;
        0
    }
    unsafe extern "C" fn stub_fallocate(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _f: u64,
        _o: u64,
        _l: u64,
        _m: u32,
        _u: u32,
        _g: u32,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn stub_lseek(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _f: u64,
        offset: u64,
        _w: u32,
        _u: u32,
        _g: u32,
        out: *mut u64,
    ) -> i32 {
        *out = offset;
        0
    }
    unsafe extern "C" fn stub_clone_file(
        h: *mut DtfsLocalHandle,
        _si: u64,
        _sf: u64,
        di: u64,
        _df: u64,
        _u: u32,
        _g: u32,
        out: *mut DtfsStatC,
    ) -> i32 {
        stub_stat(h, di, 0, 0, out)
    }
    unsafe extern "C" fn stub_fsync(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _f: u64,
        _d: bool,
        _u: u32,
        _g: u32,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn stub_statfs(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _u: u32,
        _g: u32,
        out: *mut DtfsStatFsC,
    ) -> i32 {
        *out = DtfsStatFsC {
            blocks: 1024,
            bfree: 512,
            bavail: 512,
            files: 100_000,
            ffree: 99_000,
            bsize: 4096,
            namelen: 255,
        };
        0
    }
    unsafe extern "C" fn stub_getxattr(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        _u: u32,
        _g: u32,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let guard = srv.xattrs.lock().unwrap();
        match guard.get(&(ino, slice_bytes(name).to_vec())) {
            Some(v) => {
                *out = alloc_owned_buf(v.clone());
                0
            }
            None => -libc::ENODATA,
        }
    }
    unsafe extern "C" fn stub_setxattr(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        val: DtfsSliceC,
        _fl: u32,
        _u: u32,
        _g: u32,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        srv.xattrs
            .lock()
            .unwrap()
            .insert((ino, slice_bytes(name).to_vec()), slice_bytes(val).to_vec());
        0
    }
    unsafe extern "C" fn stub_listxattr(
        h: *mut DtfsLocalHandle,
        ino: u64,
        _u: u32,
        _g: u32,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        let mut buf = Vec::new();
        for ((i, k), _) in srv.xattrs.lock().unwrap().iter() {
            if *i == ino {
                buf.extend_from_slice(k);
                buf.push(0);
            }
        }
        *out = alloc_owned_buf(buf);
        0
    }
    unsafe extern "C" fn stub_removexattr(
        h: *mut DtfsLocalHandle,
        ino: u64,
        name: DtfsSliceC,
        _u: u32,
        _g: u32,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        if srv
            .xattrs
            .lock()
            .unwrap()
            .remove(&(ino, slice_bytes(name).to_vec()))
            .is_some()
        {
            0
        } else {
            -libc::ENODATA
        }
    }
    unsafe extern "C" fn stub_access(
        _h: *mut DtfsLocalHandle,
        _i: u64,
        _m: u32,
        _u: u32,
        _g: u32,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn stub_tmpfile(
        h: *mut DtfsLocalHandle,
        parent: u64,
        mode: u32,
        _umask: u32,
        uid: u32,
        gid: u32,
        out_stat: *mut DtfsStatC,
        out_fh: *mut u64,
    ) -> i32 {
        let mut created = false;
        stub_create_open(
            h,
            parent,
            DtfsSliceC::from_bytes(b".tmp"),
            mode,
            0,
            uid,
            gid,
            out_stat,
            out_fh,
            &mut created,
        )
    }
    unsafe extern "C" fn stub_get_layout(
        _h: *mut DtfsLocalHandle,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let layout = DirectStorageLayout {
            layout_epoch: 9,
            chunk_bytes: 1024 * 1024,
            max_pack_bytes: 16 * 1024 * 1024,
            gc_grace_seconds: 900,
            metadata_only: true,
            targets: Vec::new(),
            local_backend: Some("/tmp/local-stub".to_owned()),
            policy: None,
            quota_headroom: None,
        };
        *out = alloc_owned_buf(serde_json::to_vec(&layout).unwrap());
        0
    }
    unsafe extern "C" fn stub_check_digests(
        _h: *mut DtfsLocalHandle,
        req: DtfsSliceC,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let parsed: DirectCheckDigestsRequest =
            serde_json::from_slice(slice_bytes(req)).unwrap();
        let reply = DirectCheckDigestsReply {
            durable: parsed.digests.into_iter().take(1).collect(),
        };
        *out = alloc_owned_buf(serde_json::to_vec(&reply).unwrap());
        0
    }
    unsafe extern "C" fn stub_read_plan_batch(
        _h: *mut DtfsLocalHandle,
        req: DtfsSliceC,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let parsed: DirectReadPlanBatchRequest =
            serde_json::from_slice(slice_bytes(req)).unwrap();
        let plans = parsed
            .reads
            .into_iter()
            .map(|r| dtfs_proto_types::direct::DirectReadPlan {
                ino: r.ino,
                errno: 0,
                file_size: 0,
                generation: 1,
                read_size: 0,
                extents: Vec::new(),
            })
            .collect();
        let reply = DirectReadPlanBatchReply { plans };
        *out = alloc_owned_buf(serde_json::to_vec(&reply).unwrap());
        0
    }
    unsafe extern "C" fn stub_commit_batch(
        _h: *mut DtfsLocalHandle,
        _req: DtfsSliceC,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let reply = DirectCommitBatchReply {
            packs_registered: 0,
            durable_marked: 0,
            committed: 1,
            failed: 0,
            results: Vec::new(),
        };
        *out = alloc_owned_buf(serde_json::to_vec(&reply).unwrap());
        0
    }
    unsafe extern "C" fn stub_upload_lease(
        _h: *mut DtfsLocalHandle,
        req: DtfsSliceC,
        out: *mut DtfsOwnedBufC,
    ) -> i32 {
        let parsed: DirectUploadLeaseRequest =
            serde_json::from_slice(slice_bytes(req)).unwrap();
        let reply = DirectUploadLeaseReply {
            lease_id: parsed.lease_id.unwrap_or_else(|| "lease-local-1".to_owned()),
            expires_at_ns: 999999,
            pinned_keys: parsed.keys.len(),
        };
        *out = alloc_owned_buf(serde_json::to_vec(&reply).unwrap());
        0
    }
    unsafe extern "C" fn stub_register_inval_cb(
        h: *mut DtfsLocalHandle,
        cb: Option<DtfsInvalCallback>,
        ctx: *mut c_void,
    ) -> i32 {
        let srv = &*(h.cast::<StubServer>());
        *srv.inval_cb.lock().unwrap() = cb.map(|f| (f, ctx as usize));
        0
    }

    fn stub_vtable(abi_version: unsafe extern "C" fn() -> u32) -> DtfsLocalVtable {
        DtfsLocalVtable {
            abi_version,
            create: stub_create,
            shutdown: stub_shutdown,
            destroy: stub_destroy,
            buf_free: stub_buf_free,
            list_cookie_free: stub_list_cookie_free,
            stat: stub_stat,
            lookup: stub_lookup,
            list_cookie: stub_list_cookie,
            create_open: stub_create_open,
            open: stub_open,
            close_batch: stub_close_batch,
            mkdir: stub_mkdir,
            mknod: stub_mknod,
            symlink: stub_symlink,
            readlink: stub_readlink,
            link: stub_link,
            unlink: stub_unlink,
            rename: stub_rename,
            setattr: stub_setattr,
            truncate: stub_truncate,
            fallocate: stub_fallocate,
            lseek: stub_lseek,
            clone_file: stub_clone_file,
            fsync: stub_fsync,
            statfs: stub_statfs,
            getxattr: stub_getxattr,
            setxattr: stub_setxattr,
            listxattr: stub_listxattr,
            removexattr: stub_removexattr,
            access: stub_access,
            tmpfile: stub_tmpfile,
            get_layout: stub_get_layout,
            check_digests: stub_check_digests,
            read_plan_batch: stub_read_plan_batch,
            commit_batch: stub_commit_batch,
            upload_lease: stub_upload_lease,
            register_inval_cb: stub_register_inval_cb,
        }
    }

    #[test]
    fn legacy_ffi_keeps_masked_owner_mode_on_create() {
        use dtfs_proto_types::fuse_create_mode::encode;

        // These v1 stubs store only the traditional low permission bits.
        let ffi = LocalServerFfi::from_vtable(stub_vtable(stub_abi_ok), "{}").unwrap();
        let (directory, _) = ffi.mkdir(1, b"dir", encode(0o2777, 0o027), 1, 2).unwrap();
        assert_eq!(directory.mode & 0o7777, 0o2750);
        let (file, _, fh, created) = ffi
            .create_open(directory.ino, b"file", encode(0o666, 0o027), 0, 1, 2)
            .unwrap();
        assert!(created);
        assert_eq!(file.mode & 0o7777, 0o640);
        ffi.close_batch(&[fh]).unwrap();
    }

    #[test]
    fn local_ffi_abi_mismatch_rejected() {
        let err = LocalServerFfi::from_vtable(stub_vtable(stub_abi_bad), "{}")
            .err()
            .expect("ABI mismatch must be rejected");
        assert_eq!(err.code, libc::EPROTO);
        assert!(err.message.contains("ABI version mismatch"));
    }

    #[test]
    fn local_ffi_sha256_verification_fail_closed_and_match() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-local-ffi-sha-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let fake_so = dir.join("libdtfs_local_server.so");
        std::fs::write(&fake_so, b"not-a-real-elf-payload-for-sha-test").unwrap();
        let actual = sha256_file_hex(&fake_so).unwrap();

        // 1. Fail-closed when no expected SHA-256 and allow_unverified_local_lib == false.
        let err = verify_local_lib_sha256(&fake_so, &LocalServerLoadOptions::default())
            .err()
            .expect("must fail closed without expected SHA-256");
        assert_eq!(err.code, libc::EACCES);

        // 2. Explicit opt-in allows unverified library.
        let unverified = verify_local_lib_sha256(
            &fake_so,
            &LocalServerLoadOptions {
                allow_unverified_local_lib: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(unverified, None);

        // 3. Explicit expected SHA-256 succeeds on match and fails closed on mismatch even with opt-in.
        let verified = verify_local_lib_sha256(
            &fake_so,
            &LocalServerLoadOptions {
                expected_sha256: Some(actual.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(verified.as_deref(), Some(actual.as_str()));

        let bad_hex = "0".repeat(64);
        let mismatch = verify_local_lib_sha256(
            &fake_so,
            &LocalServerLoadOptions {
                expected_sha256: Some(bad_hex),
                allow_unverified_local_lib: true,
                ..Default::default()
            },
        )
        .err()
        .expect("mismatch must always fail closed");
        assert_eq!(mismatch.code, libc::EACCES);

        // 4. Manifest file (sha256sum format) verifies cleanly.
        let manifest = dir.join("SHA256SUMS");
        std::fs::write(&manifest, format!("{actual}  libdtfs_local_server.so\n")).unwrap();
        let from_manifest = verify_local_lib_sha256(
            &fake_so,
            &LocalServerLoadOptions {
                manifest_path: Some(manifest),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(from_manifest.as_deref(), Some(actual.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_ffi_zero_copy_dispatch_and_clean_drop() {
        let before_shutdown = SHUTDOWN_CALLS.load(Ordering::Relaxed);
        let before_destroy = DESTROY_CALLS.load(Ordering::Relaxed);

        let ffi = Arc::new(LocalServerFfi::from_vtable(stub_vtable(stub_abi_ok), "{}").unwrap());
        let events: Arc<Mutex<Vec<LocalInvalEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        ffi.register_inval_callback(move |ev| {
            events_cb.lock().unwrap().push(ev);
        })
        .unwrap();

        let client = FuseClient::from_local_ffi(Arc::clone(&ffi));
        assert!(client.is_local_ffi());

        // Stat root, create file, lookup, list_cookie, xattr, truncate, batch close.
        let root = client.async_stat(1, false).await.unwrap();
        assert_eq!(root.ino, 1);
        assert_eq!(root.kind, "dir");

        let (created_stat, gen, fh, created) = client
            .async_create_open_with_gen(1, b"hello.txt", 0o644, 0, 1000, 1000)
            .await
            .unwrap();
        assert!(created);
        assert_eq!(gen, 7);
        assert!(fh >= 10);

        let (looked, looked_gen) = client.async_lookup_with_gen(1, b"hello.txt").await.unwrap();
        assert_eq!(looked.ino, created_stat.ino);
        assert_eq!(looked_gen, 7);

        let page = client.async_list_cookie(1, 0, 128).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, "hello.txt");
        assert!(page.eof);

        client
            .async_setxattr(created_stat.ino, b"user.k", b"val123", 0)
            .await
            .unwrap();
        assert_eq!(
            client
                .async_getxattr(created_stat.ino, b"user.k")
                .await
                .unwrap(),
            b"val123"
        );
        assert_eq!(
            client.async_listxattr(created_stat.ino).await.unwrap(),
            vec![b"user.k".to_vec()]
        );

        let (trunc_st, trunc_gen) = client
            .async_truncate_with_gen(created_stat.ino, 4096, fh)
            .await
            .unwrap();
        assert_eq!(trunc_st.size, 4096);
        assert_eq!(trunc_gen, 8);

        let outcomes = client
            .async_metadata_batch(vec![MetaOp::Close { fh }])
            .await
            .unwrap();
        assert_eq!(outcomes.len(), 1);

        // Invalidation callback delivered synchronously on create_open.
        {
            let evs = events.lock().unwrap();
            assert_eq!(evs.len(), 1);
            assert_eq!(evs[0].kind, LocalInvalEventKind::EntryChanged);
            assert_eq!(evs[0].name.as_deref(), Some("hello.txt"));
        }

        // Direct-BOS in-process authority round-trips.
        let layout = ffi.get_layout().unwrap();
        assert_eq!(layout.layout_epoch, 9);
        let cd = ffi
            .check_digests(&DirectCheckDigestsRequest {
                digests: vec!["a".repeat(64), "b".repeat(64)],
            })
            .unwrap();
        assert_eq!(cd.durable, vec!["a".repeat(64)]);

        drop(client);
        drop(ffi);

        assert!(SHUTDOWN_CALLS.load(Ordering::Relaxed) > before_shutdown);
        assert!(DESTROY_CALLS.load(Ordering::Relaxed) > before_destroy);
    }
}
