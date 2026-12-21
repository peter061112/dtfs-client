//! Native DTFS mounts. This module never loads a kernel module and never serializes
//! a credential into mount data. The live credential fd belongs to this process.
//!
//! The pure-function models in [`semantics`] mirror the kernel-side logic for
//! claim handling, GCRA pacing and writeback batching. The C module in
//! `kernel/dtfs.c` is authoritative at runtime; these models exist so the
//! state machines can be unit-tested on the host (5.15 module code cannot be
//! unit-tested on a build host) and are compiled only for test targets.
use dtfs_client::{Error, Result};
use std::{
    ffi::CString,
    fs::File,
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::AsRawFd,
    os::unix::ffi::OsStrExt,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

/// UC-031 performance profile (C12): 32 RPC slots, 4 MiB per socket.
pub const DEFAULT_RPC_SLOTS: u64 = 32;
pub const MAX_RPC_SLOTS: u64 = 64;
pub const DEFAULT_SOCK_BUF_BYTES: u64 = 4 * 1024 * 1024;
pub const MIN_SOCK_BUF_BYTES: u64 = 64 * 1024;
pub const MAX_SOCK_BUF_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_DIRTY_AGE_MS: u64 = 1000;
pub const MIN_DIRTY_AGE_MS: u64 = 100;
pub const MAX_DIRTY_AGE_MS: u64 = 10_000;
/// Phase 4 node-level local-disk cache mount overrides (kernel/dtfs.c
/// `cache_disk_*` mount options).  The module parameter `cache_disk_enable`
/// remains the total switch: passing these to a node whose module was loaded
/// with it off fails the mount with EINVAL instead of ignoring the request.
pub const CACHE_DISK_PERCENT_MIN: u64 = 1;
pub const CACHE_DISK_PERCENT_MAX: u64 = 90;
pub const DEFAULT_CACHE_DISK_PERCENT: u32 = 50;
pub const CACHE_DISK_PATH_MAX: usize = 4096;
#[allow(dead_code)] // evidence/reporting helper
pub const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;
#[allow(dead_code)] // evidence/reporting helper
pub const SOCK_OVERHEAD_BYTES: u64 = 64 * 1024;
pub const PAGE_BYTES: u64 = 4096;
/// Lower bound for the kernel's fixed mount overhead (sb/budget/inode structs,
/// token buffer, scratch page and the kernel's own 64 KiB allowance). The
/// kernel re-checks the exact value; this only fails fast with a useful number.
#[allow(dead_code)] // evidence/reporting helper
pub const KERNEL_FIXED_RESERVE_BYTES: u64 = 768 * 1024;
/// A mount must leave at least this much page cache after paying for the
/// transport buffers; otherwise the first page write starves forever.
pub const MIN_PAGE_BUDGET_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountOptions {
    pub cache_bytes: u64,
    pub rpc_slots: u64,
    pub sock_buf_bytes: u64,
    pub exclusive: bool,
    pub local_meta: Option<bool>,
    pub dirty_age_ms: u64,
    /// Optional background reclaim target for clean pages of closed, unmapped files.
    /// This is a soft target within cache_bytes. None and zero disable it.
    pub clean_page_target_bytes: Option<u64>,
    /// Server-negotiated META_BATCH framing (op35).  Default on; `false`
    /// translates to the module's `meta_batch=off` regression switch, which
    /// delivers CLOSE/SETATTR one op per round trip even when the server
    /// grants DTFS_CAP_META_BATCH.
    pub meta_batch: bool,
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    /// Explicit backing-filesystem type for statfs (ext4/xfs/btrfs).  Off by
    /// default; ordinary mounts report DTFS_MAGIC unchanged.
    pub report_fstype: Option<String>,
    /// Mirror the server's `fsync=memory` policy: the client flushes dirty
    /// pages via WRITE frames and skips the extra FSYNC barrier RPC.  This is
    /// the DTFS tmp-fs speed mode; it must be requested explicitly and must
    /// match the server's policy.
    pub fsync_memory: bool,
    /// Per-mount overrides for the node-level local-disk read cache
    /// (prd/local-disk-cache.md Phase 4).  Empty means "use the module
    /// parameters"; every present field is translated to a `cache_disk_*=`
    /// mount option.
    pub cache_disk: CacheDiskOptions,
    /// DTFS v0.2 split data-plane channel (`data_addr=<ip>,data_port=<port>`),
    /// pointing at the node-local `dtfs-clientd` direct-BOS daemon (e.g.
    /// `127.0.0.1:7945`).  When absent, the kernel module's default routing
    /// applies (`default_remote_data_port` or single-channel metadata server).
    pub data_server: Option<SocketAddrV4>,
    /// Optional `statfs_usage` kernel mount option (`path` or `mount_root`) so
    /// bind-mounted per-PV subtrees report per-PV usage on `statvfs(3)`/`df`.
    pub statfs_usage: Option<String>,
    /// DTFS v0.3 in-kernel standalone local server transport (`-o transport=local`
    /// paired with `dtfs_srv_local.ko`).
    pub transport_local: bool,
    /// Hard-limit & QoS & quota mount options passed through to `dtfs.ko` (v0.3.0).
    pub max_dirty_bytes: Option<u64>,
    pub max_cached_inodes: Option<u64>,
    pub max_open_files: Option<u64>,
    pub read_iops: Option<u64>,
    pub write_iops: Option<u64>,
    pub meta_iops: Option<u64>,
    pub read_bytes_per_sec: Option<u64>,
    pub write_bytes_per_sec: Option<u64>,
    pub quota_bytes: Option<u64>,
    pub quota_inodes: Option<u64>,
}

/// `cache_disk_path`/`bytes`/`percent`/`verify`/`dirty_bytes` per-mount overrides. The
/// node-level `cache_disk_min_free_bytes` and `cache_disk_block_bytes` are
/// module parameters only (frozen design), so a kernel mount that passes
/// `--cache-disk-min-free-bytes` or `--cache-disk-block-bytes` is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheDiskOptions {
    pub path: Option<String>,
    pub bytes: Option<u64>,
    pub percent: Option<u32>,
    pub verify: Option<bool>,
    /// None inherits the module setting. Some(0) explicitly disables staging.
    pub dirty_bytes: Option<u64>,
}

impl CacheDiskOptions {
    pub fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.bytes.is_none()
            && self.percent.is_none()
            && self.verify.is_none()
            && self.dirty_bytes.is_none()
    }

    pub fn validate_staging(&self, exclusive: bool, readonly: bool) -> Result<()> {
        if self.dirty_bytes.is_some() && (!exclusive || readonly || self.path.is_none()) {
            return Err(Error::new(
                libc::EINVAL,
                "--cache-disk-dirty-bytes requires --cache-disk PATH and a writable --exclusive true kernel mount",
            ));
        }
        Ok(())
    }

    /// Mirrors the kernel validator (kernel/dtfs_cache_disk.h) so a bad
    /// mount request fails before mount(2); the module re-checks everything.
    pub fn validate(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let invalid = path != "/"
                && (!path.starts_with('/')
                    || path.len() >= CACHE_DISK_PATH_MAX
                    || path.contains(',')
                    || path.ends_with('/')
                    || path
                        .trim_start_matches('/')
                        .split('/')
                        .any(|part| part.is_empty() || part == "..")
                    || path.chars().any(|c| c.is_control()));
            if invalid {
                return Err(Error::new(
                    libc::EINVAL,
                    "--cache-disk must be an absolute path without ',', '..', '//', a trailing '/' or control bytes",
                ));
            }
        }
        if let Some(percent) = self.percent {
            if !(CACHE_DISK_PERCENT_MIN..=CACHE_DISK_PERCENT_MAX).contains(&u64::from(percent)) {
                return Err(Error::new(
                    libc::EINVAL,
                    "--cache-disk-percent must be 1..=90",
                ));
            }
        }
        if let Some(bytes) = self.dirty_bytes {
            if bytes != 0 && !(PAGE_BYTES..=(1u64 << 40)).contains(&bytes) {
                return Err(Error::new(
                    libc::EINVAL,
                    "--cache-disk-dirty-bytes must be 0 or 4096..=1099511627776",
                ));
            }
        }
        Ok(())
    }
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            cache_bytes: 64 * 1024 * 1024,
            rpc_slots: DEFAULT_RPC_SLOTS,
            sock_buf_bytes: DEFAULT_SOCK_BUF_BYTES,
            exclusive: false,
            local_meta: None,
            dirty_age_ms: DEFAULT_DIRTY_AGE_MS,
            clean_page_target_bytes: None,
            meta_batch: true,
            read_bps: None,
            write_bps: None,
            report_fstype: None,
            fsync_memory: false,
            cache_disk: CacheDiskOptions::default(),
            data_server: None,
            statfs_usage: None,
            transport_local: false,
            max_dirty_bytes: None,
            max_cached_inodes: None,
            max_open_files: None,
            read_iops: None,
            write_iops: None,
            meta_iops: None,
            read_bytes_per_sec: None,
            write_bytes_per_sec: None,
            quota_bytes: None,
            quota_inodes: None,
        }
    }
}

impl MountOptions {
    /// Per-slot buffers that the kernel charges to `cache_bytes`: one 1 MiB
    /// payload buffer plus the send and receive socket buffers.
    #[allow(dead_code)] // evidence/reporting helper
    pub fn slot_buffer_bytes(&self) -> Result<u64> {
        let per_slot = MAX_PAYLOAD_BYTES
            .checked_add(
                self.sock_buf_bytes
                    .checked_mul(2)
                    .ok_or_else(|| Error::new(libc::EOVERFLOW, "socket buffer budget overflows"))?,
            )
            .and_then(|v| v.checked_add(SOCK_OVERHEAD_BYTES))
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "slot buffer budget overflows"))?;
        per_slot
            .checked_mul(self.rpc_slots)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "slot buffer budget overflows"))
    }

    /// Transport memory accounted separately from `cache_bytes` (slot
    /// payload buffers, socket buffers, fixed mount structures).
    #[allow(dead_code)] // evidence/reporting helper
    pub fn transport_bytes(&self) -> Result<u64> {
        self.slot_buffer_bytes()?
            .checked_add(KERNEL_FIXED_RESERVE_BYTES)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "transport budget overflows"))
    }

    /// `cache_bytes` is the page-cache budget; the transport cost is charged
    /// on top of it, so slot/socket settings cannot starve the page cache.
    #[allow(dead_code)] // evidence/reporting helper
    pub fn minimum_cache_bytes(&self) -> Result<u64> {
        Ok(MIN_PAGE_BUDGET_BYTES)
    }

    /// Default `--cache-bytes` for a kernel mount that did not pass one.
    pub fn default_cache_bytes(&self) -> Result<u64> {
        Ok(64 * 1024 * 1024)
    }

    pub fn validate(&self) -> Result<()> {
        if !(PAGE_BYTES..=1 << 40).contains(&self.cache_bytes) {
            return Err(Error::new(
                libc::EINVAL,
                "invalid kernel mount fd/root/cache/slot budget",
            ));
        }
        if !(1..=MAX_RPC_SLOTS).contains(&self.rpc_slots) {
            return Err(Error::new(
                libc::EINVAL,
                "invalid kernel mount fd/root/cache/slot budget",
            ));
        }
        if !(MIN_SOCK_BUF_BYTES..=MAX_SOCK_BUF_BYTES).contains(&self.sock_buf_bytes) {
            return Err(Error::new(
                libc::EINVAL,
                "--sock-buf-bytes must be 65536..=16777216",
            ));
        }
        if !(MIN_DIRTY_AGE_MS..=MAX_DIRTY_AGE_MS).contains(&self.dirty_age_ms) {
            return Err(Error::new(
                libc::EINVAL,
                "--dirty-age-ms must be 100..=10000",
            ));
        }
        if let Some(target) = self.clean_page_target_bytes {
            if target % PAGE_BYTES != 0 || target > self.cache_bytes {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("--clean-page-target-bytes must be a multiple of {PAGE_BYTES} and cannot exceed --cache-bytes"),
                ));
            }
        }
        if let Some(name) = &self.report_fstype {
            if !matches!(name.as_str(), "ext4" | "xfs" | "btrfs") {
                return Err(Error::new(
                    libc::EINVAL,
                    "--report-fstype must be ext4, xfs or btrfs",
                ));
            }
        }
        if let Some(usage) = &self.statfs_usage {
            if !matches!(usage.as_str(), "path" | "mount_root") {
                return Err(Error::new(
                    libc::EINVAL,
                    "--statfs-usage must be path or mount_root",
                ));
            }
        }
        if self.cache_bytes < MIN_PAGE_BUDGET_BYTES {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "--cache-bytes {} is below the {} byte minimum page cache (transport is accounted separately)",
                    self.cache_bytes, MIN_PAGE_BUDGET_BYTES
                ),
            ));
        }
        self.cache_disk.validate()?;
        if let Some(ds) = self.data_server {
            if ds.port() == 0
                || ds.ip().is_unspecified()
                || ds.ip().is_multicast()
                || *ds.ip() == Ipv4Addr::BROADCAST
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "kernel data server requires a unicast address and nonzero port",
                ));
            }
        }
        Ok(())
    }
}

/// Default single memory cap for a kernel mount that did not pass
/// `--cache-bytes`: `percent` (default 10) of the node's total RAM, matching
/// the kernel's own default for mounts that omit the option. `cache_bytes` is
/// the cap for ALL client memory (page cache incl. dirty and read pages,
/// transport buffers and the dedup cache), not just the page budget.
pub fn default_cache_bytes_from_ram(percent: u64) -> Result<u64> {
    if !(1..=90).contains(&percent) {
        return Err(Error::new(libc::EINVAL, "--cache-percent must be 1..=90"));
    }
    let meminfo = std::fs::read_to_string("/proc/meminfo").map_err(|error| {
        Error::new(
            error.raw_os_error().unwrap_or(libc::EIO),
            "/proc/meminfo is required to size the client cache",
        )
    })?;
    let kb = meminfo
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemTotal:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
        .ok_or_else(|| Error::new(libc::EINVAL, "MemTotal missing from /proc/meminfo"))?;
    let total = kb
        .checked_mul(1024)
        .ok_or_else(|| Error::new(libc::EOVERFLOW, "node memory overflows"))?;
    Ok(total / 100 * percent)
}
pub fn endpoint(raw: &str) -> Result<SocketAddrV4> {
    let value = raw.parse::<SocketAddrV4>().map_err(|_| {
        Error::new(
            libc::EINVAL,
            "--kernel-server must be an explicit IPv4:port",
        )
    })?;
    if value.port() == 0
        || value.ip().is_unspecified()
        || value.ip().is_multicast()
        || *value.ip() == Ipv4Addr::BROADCAST
    {
        return Err(Error::new(
            libc::EINVAL,
            "kernel server requires a unicast address and nonzero port",
        ));
    }
    Ok(value)
}
pub fn registered(filesystems: &str) -> bool {
    filesystems
        .lines()
        .any(|line| line.split_whitespace().last() == Some("dtfs"))
}
#[cfg(test)]
pub fn mount_data(
    server: SocketAddrV4,
    token_fd: i32,
    root_ino: u64,
    options: &MountOptions,
) -> Result<CString> {
    mount_data_with_gds(server, token_fd, root_ino, options, None)
}
fn mount_data_with_gds(
    server: SocketAddrV4,
    token_fd: i32,
    root_ino: u64,
    options: &MountOptions,
    gds_dir: Option<&File>,
) -> Result<CString> {
    if (!options.transport_local && token_fd < 0) || root_ino == 0 {
        return Err(Error::new(
            libc::EINVAL,
            "invalid kernel mount fd/root/cache/slot budget",
        ));
    }
    options.validate()?;
    options.cache_disk.validate_staging(options.exclusive, gds_dir.is_some())?;
    let mut data = if options.transport_local {
        let mut s = format!(
            "transport=local,root_ino={},cache_bytes={},rpc_slots={},sock_buf_bytes={},dirty_age_ms={}",
            root_ino,
            options.cache_bytes,
            options.rpc_slots,
            options.sock_buf_bytes,
            options.dirty_age_ms
        );
        if token_fd >= 0 {
            s.push_str(&format!(",token_fd={token_fd}"));
        }
        s
    } else {
        format!(
            "addr={},port={},token_fd={},root_ino={},cache_bytes={},rpc_slots={},sock_buf_bytes={},dirty_age_ms={}",
            server.ip(),
            server.port(),
            token_fd,
            root_ino,
            options.cache_bytes,
            options.rpc_slots,
            options.sock_buf_bytes,
            options.dirty_age_ms
        )
    };
    if let Some(target) = options.clean_page_target_bytes {
        data.push_str(&format!(",clean_page_target_bytes={target}"));
    }
    if !options.meta_batch {
        data.push_str(",meta_batch=off");
    }
    if options.exclusive {
        data.push_str(",exclusive=1");
    }
    if let Some(local_meta) = options.local_meta {
        data.push_str(if local_meta {
            ",local_meta=on"
        } else {
            ",local_meta=off"
        });
    }
    if let Some(rate) = options.read_bps {
        data.push_str(&format!(",read_bps={rate}"));
    }
    if let Some(rate) = options.write_bps {
        data.push_str(&format!(",write_bps={rate}"));
    }
    if let Some(name) = &options.report_fstype {
        data.push_str(&format!(",report_fstype={name}"));
    }
    if let Some(dir) = gds_dir {
        data.push_str(&format!(",gds_ext4_fd={}", dir.as_raw_fd()));
    }
    if options.fsync_memory {
        data.push_str(",fsync=memory");
    }
    if let Some(path) = &options.cache_disk.path {
        data.push_str(&format!(",cache_disk_path={path}"));
    }
    if let Some(bytes) = options.cache_disk.bytes {
        data.push_str(&format!(",cache_disk_bytes={bytes}"));
    }
    if let Some(percent) = options.cache_disk.percent {
        data.push_str(&format!(",cache_disk_percent={percent}"));
    }
    if let Some(verify) = options.cache_disk.verify {
        data.push_str(if verify {
            ",cache_disk_verify=true"
        } else {
            ",cache_disk_verify=false"
        });
    }
    if let Some(bytes) = options.cache_disk.dirty_bytes {
        data.push_str(&format!(",cache_disk_dirty_bytes={bytes}"));
    }
    if let Some(ds) = options.data_server {
        data.push_str(&format!(",data_addr={},data_port={}", ds.ip(), ds.port()));
    }
    if let Some(usage) = &options.statfs_usage {
        data.push_str(&format!(",statfs_usage={usage}"));
    }
    if let Some(v) = options.max_dirty_bytes {
        data.push_str(&format!(",max_dirty_bytes={v}"));
    }
    if let Some(v) = options.max_cached_inodes {
        data.push_str(&format!(",max_cached_inodes={v}"));
    }
    if let Some(v) = options.max_open_files {
        data.push_str(&format!(",max_open_files={v}"));
    }
    if let Some(v) = options.read_iops {
        data.push_str(&format!(",read_iops={v}"));
    }
    if let Some(v) = options.write_iops {
        data.push_str(&format!(",write_iops={v}"));
    }
    if let Some(v) = options.meta_iops {
        data.push_str(&format!(",meta_iops={v}"));
    }
    if let Some(v) = options.read_bytes_per_sec {
        data.push_str(&format!(",read_bytes_per_sec={v}"));
    }
    if let Some(v) = options.write_bytes_per_sec {
        data.push_str(&format!(",write_bytes_per_sec={v}"));
    }
    if let Some(v) = options.quota_bytes {
        data.push_str(&format!(",quota_bytes={v}"));
    }
    if let Some(v) = options.quota_inodes {
        data.push_str(&format!(",quota_inodes={v}"));
    }
    CString::new(data).map_err(|_| Error::new(libc::EINVAL, "invalid kernel mount options"))
}
fn io_error(error: std::io::Error) -> Error {
    Error::new(error.raw_os_error().unwrap_or(libc::EIO), error.to_string())
}
pub fn ensure_registered() -> Result<()> {
    let filesystems = std::fs::read_to_string("/proc/filesystems").map_err(io_error)?;
    if !registered(&filesystems) {
        return Err(Error::new(
            libc::ENODEV,
            "dtfs is not registered; load only through the dedicated Spot node guard",
        ));
    }
    Ok(())
}
#[allow(dead_code)]
pub fn mount(
    server: SocketAddrV4,
    token_file: &File,
    root_ino: u64,
    target: &Path,
    options: &MountOptions,
    readonly: bool,
) -> Result<()> {
    mount_optional_token(
        server,
        Some(token_file),
        root_ino,
        target,
        options,
        readonly,
        None,
    )
}

fn open_gds_ext4_dir(path: &Path) -> Result<File> {
    // dtfs.ko checks the actual backing type and writable mount on this fd.
    // statfs alone cannot distinguish ext4 from DTFS reporting ext4 magic.
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(io_error)?;
    let meta = dir.metadata().map_err(io_error)?;
    if meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
        return Err(Error::new(
            libc::EPERM,
            "--gds-ext4-dir must be root-owned and mode 0700",
        ));
    }
    Ok(dir)
}

fn mount_flags(readonly: bool, gds: bool) -> Result<libc::c_ulong> {
    match (readonly, gds) {
        (true, true) => Ok(libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC),
        (false, true) => Err(Error::new(libc::EINVAL, "GDS snapshots must be read-only")),
        (true, false) => Ok(libc::MS_RDONLY),
        (false, false) => Ok(0),
    }
}

pub fn mount_optional_token(
    server: SocketAddrV4,
    token_file: Option<&File>,
    root_ino: u64,
    target: &Path,
    options: &MountOptions,
    readonly: bool,
    gds_ext4_dir: Option<&Path>,
) -> Result<()> {
    options.cache_disk.validate_staging(options.exclusive, readonly)?;
    ensure_registered()?;
    if !target.is_absolute()
        || target == Path::new("/")
        || target
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(Error::new(
            libc::EINVAL,
            "kernel mount target must be an absolute non-root directory without traversal",
        ));
    }
    let info = std::fs::symlink_metadata(target).map_err(io_error)?;
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err(Error::new(
            libc::ENOTDIR,
            "kernel mount target must be an existing real directory",
        ));
    }
    let token_fd = if let Some(tf) = token_file {
        let token_info = tf.metadata().map_err(io_error)?;
        if !token_info.is_file() {
            return Err(Error::new(
                libc::EINVAL,
                "kernel token fd must refer to a regular credential file",
            ));
        }
        if token_info.len() == 0 || token_info.len() > 4096 {
            return Err(Error::new(
                libc::EFBIG,
                "kernel credential file must contain 1..4096 bytes",
            ));
        }
        tf.as_raw_fd()
    } else if options.transport_local {
        -1
    } else {
        return Err(Error::new(
            libc::EINVAL,
            "kernel mount requires --token-file unless --local-server is enabled",
        ));
    };
    let target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| Error::new(libc::EINVAL, "NUL in mount target"))?;
    let filesystem = c"dtfs";
    let flags = mount_flags(readonly, gds_ext4_dir.is_some())?;
    let gds_dir = gds_ext4_dir.map(open_gds_ext4_dir).transpose()?;
    let data = mount_data_with_gds(server, token_fd, root_ino, options, gds_dir.as_ref())?;
    // SAFETY: strings, token and optional directory FD stay live through mount(2).
    let result = unsafe {
        libc::mount(
            filesystem.as_ptr(),
            target.as_ptr(),
            filesystem.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    if result != 0 {
        let error = io_error(std::io::Error::last_os_error());
        return Err(explain_mount_error(error, root_ino, options.exclusive));
    }
    Ok(())
}
/// Non-sensitive claim context for a failed mount: the target root and the
/// fact that an exclusive claim was requested. Holder identity is only ever
/// logged by the kernel (dmesg), never returned through mount(2).
fn explain_mount_error(error: Error, root_ino: u64, exclusive: bool) -> Error {
    if error.code != libc::EBUSY || !exclusive {
        return error;
    }
    Error::new(
        libc::EBUSY,
        format!(
            "root ino {root_ino} is already exclusively claimed; another client holds it \
             (holder details are in dmesg; a crashed holder is reclaimed within 120s), \
             original error: {}",
            error.message
        ),
    )
}
pub fn unmount(target: &Path) -> Result<()> {
    unmount_with_flags(target, false)
}
pub fn unmount_with_flags(target: &Path, lazy: bool) -> Result<()> {
    let target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| Error::new(libc::EINVAL, "NUL in unmount target"))?;
    let flags = if lazy { libc::MNT_DETACH } else { 0 };
    // SAFETY: target is a live NUL-terminated pathname; flags is 0 or MNT_DETACH.
    if unsafe { libc::umount2(target.as_ptr(), flags) } != 0 {
        return Err(io_error(std::io::Error::last_os_error()));
    }
    Ok(())
}
pub fn mount_type(text: &str, target: &str) -> Option<String> {
    let normalized_target = if target.len() > 1 {
        target.trim_end_matches('/')
    } else {
        target
    };
    let mut matched = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let Some(raw_path) = fields.get(4) else {
            continue;
        };
        let path = raw_path
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        let normalized_path = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path.as_str()
        };
        if normalized_path == normalized_target {
            if let Some(separator) = fields.iter().position(|field| *field == "-") {
                if let Some(fstype) = fields.get(separator + 1) {
                    matched = Some((*fstype).to_owned());
                }
            }
        }
    }
    matched
}

/// Reference models for the kernel-side state machines, compiled only for
/// test targets. `kernel/dtfs.c` is the runtime implementation; the
/// integration test `tests/kernel_semantics.rs` exercises these models.
#[cfg(test)]
#[allow(dead_code)]
pub mod semantics {
    use super::{Error, Result, MAX_PAYLOAD_BYTES, PAGE_BYTES};
    use std::collections::{BTreeMap, HashMap};

    // ---- DTFS_CLAIM(33) ---------------------------------------------------

    pub const CLAIM_REPLY_LEN: usize = 16;
    pub const CLAIM_EXCLUSIVE: u32 = 1 << 0;
    pub const CLAIM_GRANTED_EXCLUSIVE: u32 = 1 << 0;
    pub const CLAIM_TOMBSTONE_TTL_NS: u64 = 3600 * 1_000_000_000;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ClaimReply {
        pub epoch: u64,
        pub lease_secs: u32,
        pub granted_flags: u32,
    }

    pub fn parse_claim_reply(payload: &[u8]) -> Result<ClaimReply> {
        if payload.len() != CLAIM_REPLY_LEN {
            return Err(Error::new(
                libc::EPROTO,
                "claim reply must be exactly 16 bytes",
            ));
        }
        let word = |at: usize| u64::from_be_bytes(payload[at..at + 8].try_into().unwrap());
        let epoch = word(0);
        let lease_secs = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        let granted_flags = u32::from_be_bytes(payload[12..16].try_into().unwrap());
        if epoch == 0 || lease_secs == 0 || lease_secs > 86_400 {
            return Err(Error::new(
                libc::EPROTO,
                "claim reply has invalid epoch/lease",
            ));
        }
        Ok(ClaimReply {
            epoch,
            lease_secs,
            granted_flags,
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ClaimOutcome {
        Granted(ClaimReply),
        /// The same (uid, mount_id) re-claimed idempotently.
        Idempotent(ClaimReply),
        /// A different epoch was granted (server restarted); accepted.
        Regranted(ClaimReply),
        /// Server predates claims; the shared mount continues.
        SharedUnsupported,
        Denied {
            errno: i32,
            holder: Option<ClaimReply>,
        },
    }

    /// Client side of the claim state machine (mirrors `dtfs_claim` in C).
    #[derive(Clone, Debug)]
    pub struct ClaimClient {
        exclusive: bool,
        epoch: Option<u64>,
        unsupported: bool,
    }

    impl ClaimClient {
        pub fn new(exclusive: bool) -> Self {
            Self {
                exclusive,
                epoch: None,
                unsupported: false,
            }
        }
        pub fn exclusive(&self) -> bool {
            self.exclusive
        }
        pub fn epoch(&self) -> Option<u64> {
            self.epoch
        }
        pub fn unsupported(&self) -> bool {
            self.unsupported
        }
        pub fn claim_flags(&self) -> u32 {
            if self.exclusive {
                CLAIM_EXCLUSIVE
            } else {
                0
            }
        }
        /// `status` is the wire errno (0 or a positive Linux errno).
        pub fn observe(&mut self, status: i32, payload: &[u8]) -> Result<ClaimOutcome> {
            if status == 0 {
                let reply = parse_claim_reply(payload)?;
                if self.exclusive && reply.granted_flags & CLAIM_GRANTED_EXCLUSIVE == 0 {
                    return Ok(ClaimOutcome::Denied {
                        errno: libc::EACCES,
                        holder: None,
                    });
                }
                let outcome = match self.epoch {
                    None => ClaimOutcome::Granted(reply),
                    Some(epoch) if epoch == reply.epoch => ClaimOutcome::Idempotent(reply),
                    Some(_) => ClaimOutcome::Regranted(reply),
                };
                self.epoch = Some(reply.epoch);
                return Ok(outcome);
            }
            let holder = if payload.len() == CLAIM_REPLY_LEN {
                parse_claim_reply(payload).ok()
            } else {
                None
            };
            match status {
                libc::ENOSYS => {
                    self.unsupported = true;
                    if self.exclusive {
                        Ok(ClaimOutcome::Denied {
                            errno: libc::EOPNOTSUPP,
                            holder: None,
                        })
                    } else {
                        Ok(ClaimOutcome::SharedUnsupported)
                    }
                }
                // A registry that only implements exclusive claims (the current
                // server) answers EINVAL to the EXCLUSIVE=0 audit claim.
                libc::EINVAL if !self.exclusive => {
                    self.unsupported = true;
                    Ok(ClaimOutcome::SharedUnsupported)
                }
                libc::EBUSY => Ok(ClaimOutcome::Denied {
                    errno: libc::EBUSY,
                    holder,
                }),
                errno => Ok(ClaimOutcome::Denied {
                    errno,
                    holder: None,
                }),
            }
        }
    }

    /// Parent map used for claim interval intersection (equal, or ancestor /
    /// descendant in either direction).
    #[derive(Clone, Debug, Default)]
    pub struct ClaimTree {
        parents: HashMap<u64, u64>,
    }

    impl ClaimTree {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn link(&mut self, parent: u64, child: u64) {
            self.parents.insert(child, parent);
        }
        fn is_ancestor(&self, ancestor: u64, mut ino: u64) -> bool {
            let mut guard = 0;
            while let Some(&parent) = self.parents.get(&ino) {
                if parent == ancestor {
                    return true;
                }
                ino = parent;
                guard += 1;
                if guard > 1_000_000 {
                    break;
                }
            }
            false
        }
        pub fn intersects(&self, a: u64, b: u64) -> bool {
            a == b || self.is_ancestor(a, b) || self.is_ancestor(b, a)
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ClaimEntry {
        pub epoch: u64,
        pub mount_id: u64,
        pub uid: u32,
        pub root: u64,
        pub exclusive: bool,
        pub last_seen_ns: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ClaimDecision {
        Granted {
            epoch: u64,
            lease_secs: u32,
            granted_flags: u32,
        },
        Idempotent {
            epoch: u64,
            lease_secs: u32,
            granted_flags: u32,
        },
        Busy {
            holder_epoch: u64,
            holder_lease_secs: u32,
        },
        Eacces,
    }

    /// Server-side claim registry reference model (single in-memory authority,
    /// no persistence; the server lane owns the authoritative implementation).
    #[derive(Clone, Debug)]
    pub struct ClaimRegistry {
        lease_ns: u64,
        lease_secs: u32,
        claims: Vec<ClaimEntry>,
        /// mount_id -> (expired root, expired epoch, ttl_ns).  The root and
        /// epoch let a returning holder resume the same generation (W7
        /// resurrect-not-fence); the ttl bounds entries that never return.
        tombstones: BTreeMap<u64, (u64, u64, u64)>,
        next_epoch: u64,
    }

    impl ClaimRegistry {
        pub fn new(lease_secs: u32) -> Self {
            Self {
                lease_ns: u64::from(lease_secs) * 1_000_000_000,
                lease_secs,
                claims: Vec::new(),
                tombstones: BTreeMap::new(),
                next_epoch: 1,
            }
        }
        pub fn lease_secs(&self) -> u32 {
            self.lease_secs
        }
        fn lease_left_secs(&self, entry: &ClaimEntry, now_ns: u64) -> u32 {
            let used = now_ns.saturating_sub(entry.last_seen_ns);
            if used >= self.lease_ns {
                0
            } else {
                ((self.lease_ns - used) / 1_000_000_000) as u32
            }
        }
        pub fn claim(
            &mut self,
            tree: &ClaimTree,
            uid: u32,
            mount_id: u64,
            root: u64,
            exclusive: bool,
            now_ns: u64,
        ) -> ClaimDecision {
            if let Some(index) = self.claims.iter().position(|c| c.mount_id == mount_id) {
                let existing = self.claims[index].clone();
                if existing.uid != uid || existing.root != root || existing.exclusive != exclusive {
                    return ClaimDecision::Eacces;
                }
                let lease_secs = self.lease_left_secs(&existing, now_ns);
                self.claims[index].last_seen_ns = now_ns;
                return ClaimDecision::Idempotent {
                    epoch: existing.epoch,
                    lease_secs,
                    granted_flags: if exclusive {
                        CLAIM_GRANTED_EXCLUSIVE
                    } else {
                        0
                    },
                };
            }
            // W7 resurrect-not-fence: a lapsed lease is not a second party.
            // The returning holder re-claims below with a fresh epoch; the
            // intersection check is the real conflict gate.
            for other in &self.claims {
                // Exclusive requires the whole subtree free of claims; shared
                // claims may coexist unless an exclusive claim intersects.
                if tree.intersects(other.root, root) && (exclusive || other.exclusive) {
                    return ClaimDecision::Busy {
                        holder_epoch: other.epoch,
                        holder_lease_secs: self.lease_left_secs(other, now_ns),
                    };
                }
            }
            // W7: a resume on the tombstoned root keeps the expired epoch
            // (the server preserved the generation); a different root is a
            // new incarnation and takes a fresh epoch.
            let epoch = match self.tombstones.get(&mount_id) {
                Some(&(tomb_root, tomb_epoch, _)) if tomb_root == root => tomb_epoch,
                _ => {
                    let epoch = self.next_epoch;
                    self.next_epoch += 1;
                    epoch
                }
            };
            self.claims.push(ClaimEntry {
                epoch,
                mount_id,
                uid,
                root,
                exclusive,
                last_seen_ns: now_ns,
            });
            self.tombstones.remove(&mount_id);
            ClaimDecision::Granted {
                epoch,
                lease_secs: self.lease_secs,
                granted_flags: if exclusive {
                    CLAIM_GRANTED_EXCLUSIVE
                } else {
                    0
                },
            }
        }
        pub fn release(&mut self, mount_id: u64) {
            self.claims.retain(|c| c.mount_id != mount_id);
        }
        pub fn expire(&mut self, now_ns: u64) -> usize {
            let lease_ns = self.lease_ns;
            // Tombstones that never came back age out of the bounded map.
            self.tombstones
                .retain(|_, &mut (_, _, expiry_ns)| now_ns <= expiry_ns);
            let mut expired = Vec::new();
            self.claims.retain(|c| {
                let alive = now_ns.saturating_sub(c.last_seen_ns) <= lease_ns;
                if !alive {
                    expired.push((c.mount_id, c.root, c.epoch));
                }
                alive
            });
            for (mount_id, root, epoch) in &expired {
                self.tombstones.insert(
                    *mount_id,
                    (*root, *epoch, now_ns + CLAIM_TOMBSTONE_TTL_NS),
                );
            }
            expired.len()
        }
        pub fn authenticate(&mut self, mount_id: u64, now_ns: u64) -> std::result::Result<(), i32> {
            // W7: a lease-expired mount id may authenticate again; the
            // tombstone no longer fences AUTH.  It stays in place until the
            // re-claim revives the mount on the same root (generation kept)
            // or replaces it on a new root (generation bumped).
            if let Some(entry) = self.claims.iter_mut().find(|c| c.mount_id == mount_id) {
                entry.last_seen_ns = now_ns;
            }
            Ok(())
        }
        pub fn claim_count(&self) -> usize {
            self.claims.len()
        }
        pub fn tombstone_count(&self) -> usize {
            self.tombstones.len()
        }
        pub fn entry(&self, mount_id: u64) -> Option<&ClaimEntry> {
            self.claims.iter().find(|c| c.mount_id == mount_id)
        }
    }

    // ---- GCRA rate limiting ----------------------------------------------

    pub const GCRA_BURST_FLOOR_NS: u64 = 50_000; // 50 us

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum GcraPlan {
        /// No rate configured (None or U64_MAX).
        Unlimited,
        Send,
        /// Caller must wait until this absolute monotonic time, then re-plan.
        WaitUntil(u64),
        /// rate=0: internal pause, not an I/O error (C4).
        Paused,
    }

    /// Mount-scoped, direction-scoped GCRA (mirrors `dtfs_rate` in C).
    #[derive(Clone, Debug)]
    pub struct Gcra {
        rate_bits_per_second: Option<u64>,
        tat_ns: u64,
    }

    impl Gcra {
        pub fn new(rate_bits_per_second: Option<u64>) -> Self {
            Self {
                rate_bits_per_second,
                tat_ns: 0,
            }
        }
        pub fn rate(&self) -> Option<u64> {
            self.rate_bits_per_second
        }
        /// Hot rate update (remount); a paused waiter re-plans after
        /// `set_rate` and resumes.
        pub fn set_rate(&mut self, rate_bits_per_second: Option<u64>) {
            self.rate_bits_per_second = rate_bits_per_second;
        }
        /// Plans one charge of `bytes` at time `now_ns`. No sleeping happens
        /// here; the caller waits for `WaitUntil` and re-plans.
        pub fn plan(&mut self, bytes: u64, now_ns: u64) -> Result<GcraPlan> {
            let Some(rate) = self.rate_bits_per_second else {
                return Ok(GcraPlan::Unlimited);
            };
            if rate == u64::MAX {
                return Ok(GcraPlan::Unlimited);
            }
            if bytes == 0 {
                return Ok(GcraPlan::Send);
            }
            if bytes > MAX_PAYLOAD_BYTES {
                return Err(Error::new(
                    libc::E2BIG,
                    "rate charge exceeds the 1 MiB frame limit",
                ));
            }
            if rate == 0 {
                return Ok(GcraPlan::Paused);
            }
            let duration_ns = (bytes * 8 * 1_000_000_000 / rate).max(1);
            let burst_ns = GCRA_BURST_FLOOR_NS.max(PAGE_BYTES * 8 * 1_000_000_000 / rate);
            if self.tat_ns < now_ns {
                self.tat_ns = now_ns;
            }
            if self.tat_ns - now_ns > burst_ns {
                return Ok(GcraPlan::WaitUntil(self.tat_ns - burst_ns));
            }
            self.tat_ns += duration_ns;
            Ok(GcraPlan::Send)
        }
    }

    // ---- Writeback batching ----------------------------------------------

    pub const MAX_WRITEBACK_FRAME_BYTES: u64 = MAX_PAYLOAD_BYTES;
    /// Up to 32 records per WRITE_BATCH frame (opcode 32).
    pub const MAX_WRITEBACK_ITEMS: usize = 32;
    pub const BATCH_HEADER_BYTES: u64 = 4;
    pub const BATCH_ITEM_BYTES: u64 = 28;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DirtyPage {
        pub index: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WritebackFrame {
        pub start_index: u64,
        pub pages: u32,
        pub bytes: u64,
    }

    /// Mirrors `dtfs_writepages_actor`: contiguous dirty pages merge into one
    /// frame up to 1 MiB; a hole, a short tail page or the frame cap flushes
    /// the current run; pages entirely past EOF are dropped.
    pub fn plan_writeback(pages: &[DirtyPage], file_size: u64) -> Vec<WritebackFrame> {
        let mut frames: Vec<WritebackFrame> = Vec::new();
        let mut current: Option<WritebackFrame> = None;
        for page in pages {
            let offset = page.index.saturating_mul(PAGE_BYTES);
            if offset >= file_size {
                continue;
            }
            let bytes = PAGE_BYTES.min(file_size - offset);
            let extend = match current {
                Some(frame)
                    if page.index == frame.start_index + u64::from(frame.pages)
                        && bytes == PAGE_BYTES
                        && frame.bytes + bytes <= MAX_WRITEBACK_FRAME_BYTES =>
                {
                    true
                }
                _ => false,
            };
            if extend {
                let frame = current.as_mut().unwrap();
                frame.pages += 1;
                frame.bytes += bytes;
            } else {
                if let Some(frame) = current.take() {
                    frames.push(frame);
                }
                current = Some(WritebackFrame {
                    start_index: page.index,
                    pages: 1,
                    bytes,
                });
            }
        }
        if let Some(frame) = current {
            frames.push(frame);
        }
        frames
    }

    /// A wire frame: either one contiguous run (plain DTFS_WRITE) or 2..=32
    /// disjoint runs sent as one WRITE_BATCH(32).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct WritebackFramePlan {
        pub runs: Vec<WritebackFrame>,
        /// Application data bytes carried by the frame.
        pub payload: u64,
        /// Data plus batch record/header overhead (0 overhead for one run).
        pub wire_bytes: u64,
    }

    fn batch_overhead(runs: usize) -> u64 {
        if runs > 1 {
            BATCH_HEADER_BYTES + runs as u64 * BATCH_ITEM_BYTES
        } else {
            0
        }
    }

    /// Mirrors `dtfs_writepages_actor`/`dtfs_submit_batch_frame`: contiguous
    /// runs are packed into frames until the 32-record or 1 MiB wire cap.
    pub fn plan_writeback_frames(pages: &[DirtyPage], file_size: u64) -> Vec<WritebackFramePlan> {
        let mut frames: Vec<WritebackFramePlan> = Vec::new();
        let mut runs: Vec<WritebackFrame> = Vec::new();
        let mut payload = 0u64;
        for run in plan_writeback(pages, file_size) {
            if !runs.is_empty()
                && (runs.len() >= MAX_WRITEBACK_ITEMS
                    || payload + run.bytes + batch_overhead(runs.len() + 1)
                        > MAX_WRITEBACK_FRAME_BYTES)
            {
                frames.push(WritebackFramePlan {
                    wire_bytes: payload + batch_overhead(runs.len()),
                    payload,
                    runs: std::mem::take(&mut runs),
                });
                payload = 0;
            }
            payload += run.bytes;
            runs.push(run);
        }
        if !runs.is_empty() {
            frames.push(WritebackFramePlan {
                wire_bytes: payload + batch_overhead(runs.len()),
                payload,
                runs,
            });
        }
        frames
    }

    // ---- Failure classification ------------------------------------------

    /// Kernel-internal restart errno (not exposed by the libc crate).
    pub const ERESTARTSYS_ERRNO: i32 = 512;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum IoFailureClass {
        /// Capacity/transport/signal backpressure: retry or redirty, never a
        /// page error or mapping error (C4/C11, review F3).
        Transient,
        /// Deterministic data/identity error: surface through the mapping.
        Fatal,
    }

    /// Mirrors `dtfs_wb_retryable` in the kernel.
    pub fn classify_io_failure(errno: i32) -> IoFailureClass {
        match errno {
            libc::EAGAIN
            | libc::EBUSY
            | libc::ETIMEDOUT
            | libc::ECONNRESET
            | libc::EPIPE
            | libc::ENOTCONN
            | libc::EINTR
            | ERESTARTSYS_ERRNO
            | libc::ESHUTDOWN => IoFailureClass::Transient,
            _ => IoFailureClass::Fatal,
        }
    }

    // ---- Dirty-age policy ------------------------------------------------

    pub const DIRTY_AGE_TARGET_MS: u64 = 1000;
    pub const DIRTY_AGE_HARD_LINE_MS: u64 = 10_000;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DirtyAgeClass {
        Fresh,
        Late,
        OverHardLine,
    }

    pub fn classify_dirty_age(age_ms: u64) -> DirtyAgeClass {
        if age_ms >= DIRTY_AGE_HARD_LINE_MS {
            DirtyAgeClass::OverHardLine
        } else if age_ms >= DIRTY_AGE_TARGET_MS {
            DirtyAgeClass::Late
        } else {
            DirtyAgeClass::Fresh
        }
    }

    // ---- Page budget and write_begin admission ---------------------------

    /// In the kernel `cache_bytes` IS the page-cache budget; the transport
    /// (slot/socket buffers, mount structures) is charged on top of it, so
    /// the page budget equals the mount value.  The extra parameters are kept
    /// for source compatibility with earlier callers.
    pub fn page_budget_bytes(cache_bytes: u64, _rpc_slots: u64, _sock_buf_bytes: u64) -> u64 {
        cache_bytes
    }

    /// `dtfs_page_reserve` model: a full budget blocks the charge (and the
    /// caller reclaims) instead of failing it, so a multi-page write can
    /// never be truncated midway (A4). There is deliberately no error
    /// variant for exhaustion.
    #[derive(Clone, Debug)]
    pub struct PageBudget {
        capacity_pages: u64,
        used_pages: u64,
        charged_pages: u64,
        wait_rounds: u64,
    }

    /// Outcome of a bounded frame charge.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FrameCharge {
        Complete {
            waits: u64,
        },
        /// Reclaim made no progress for the allowed window: the kernel
        /// returns -EBUSY, which the syscall entry may retry.
        Busy,
    }

    impl PageBudget {
        pub fn new(capacity_pages: u64) -> Self {
            Self {
                capacity_pages,
                used_pages: 0,
                charged_pages: 0,
                wait_rounds: 0,
            }
        }
        pub fn used_pages(&self) -> u64 {
            self.used_pages
        }
        /// Total pages admitted over the budget's lifetime.
        pub fn charged_pages(&self) -> u64 {
            self.charged_pages
        }
        pub fn wait_rounds(&self) -> u64 {
            self.wait_rounds
        }
        pub fn release_pages(&mut self, pages: u64) {
            self.used_pages = self.used_pages.saturating_sub(pages);
        }
        /// Charges one page; false means "budget full, reclaim and retry".
        pub fn try_charge_page(&mut self) -> bool {
            if self.used_pages < self.capacity_pages {
                self.used_pages += 1;
                self.charged_pages += 1;
                true
            } else {
                false
            }
        }
        /// Charges a whole frame (e.g. one 1 MiB writepages run of 256
        /// pages). Whenever the budget is full, `reclaim` is asked to free
        /// pages and the same page is retried; the charge never partially
        /// fails. Returns the number of blocked rounds.
        pub fn charge_frame(&mut self, pages: u64, reclaim: &mut dyn FnMut(u64) -> u64) -> u64 {
            let mut waits = 0;
            for _ in 0..pages {
                while !self.try_charge_page() {
                    waits += 1;
                    self.wait_rounds += 1;
                    let freed = reclaim(self.used_pages);
                    if freed == 0 {
                        // No progress possible: the kernel blocks until a
                        // writer frees pages; the model cannot proceed.
                        return waits;
                    }
                    self.release_pages(freed);
                }
            }
            waits
        }

        /// Bounded variant used by the kernel wait loop: after
        /// `max_stalled_rounds` consecutive rounds without any reclaim
        /// progress the admission gives up with a retryable EBUSY instead of
        /// spinning forever (review F1/F4).
        pub fn charge_frame_bounded(
            &mut self,
            pages: u64,
            reclaim: &mut dyn FnMut(u64) -> u64,
            max_stalled_rounds: u64,
        ) -> FrameCharge {
            let mut waits = 0;
            let mut stalled = 0u64;
            for _ in 0..pages {
                loop {
                    if self.try_charge_page() {
                        break;
                    }
                    waits += 1;
                    self.wait_rounds += 1;
                    let freed = reclaim(self.used_pages);
                    if freed > 0 {
                        stalled = 0;
                        self.release_pages(freed);
                    } else {
                        stalled += 1;
                        if stalled >= max_stalled_rounds {
                            return FrameCharge::Busy;
                        }
                    }
                }
            }
            FrameCharge::Complete { waits }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WriteBeginPlan {
        /// Page filled locally (zeroes) with no READ round trip.
        ZeroFill,
        /// Page content must be fetched from the server before the write.
        Prefetch,
    }

    /// Mirrors the prefetch decision in `dtfs_write_begin`. `None` means the
    /// page is already up to date.
    pub fn plan_write_begin(
        page_offset: u64,
        pos: u64,
        len: usize,
        i_size: u64,
        uptodate: bool,
        dirty: bool,
    ) -> Option<WriteBeginPlan> {
        if uptodate {
            return None;
        }
        let full_page = pos % PAGE_BYTES == 0 && len as u64 == PAGE_BYTES;
        let beyond_eof = page_offset >= i_size && !dirty;
        Some(if full_page || beyond_eof {
            WriteBeginPlan::ZeroFill
        } else {
            WriteBeginPlan::Prefetch
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_kernel_transport_does_not_guess_or_resolve_hosts() {
        assert_eq!(endpoint("192.0.2.8:9841").unwrap().port(), 9841);
        for raw in [
            "192.0.2.8",
            "http://192.0.2.8:9841",
            "server:9841",
            "[::1]:9841",
            "0.0.0.0:9841",
            "239.0.0.1:9841",
            "192.0.2.8:0",
        ] {
            assert!(endpoint(raw).is_err(), "accepted {raw}");
        }
    }
    #[test]
    fn registration_requires_the_exact_native_type() {
        assert!(registered("nodev\tsysfs\nnodev\tdtfs\n"));
        assert!(!registered("nodev\tfuse.dtfs\nnodev\tdtfs_old\n"));
    }
    #[test]
    fn credential_payload_is_only_an_fd_number() {
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert_eq!(
            data.to_str().unwrap(),
            "addr=192.0.2.8,port=9841,token_fd=7,root_ino=42,cache_bytes=536870912,rpc_slots=32,sock_buf_bytes=4194304,dirty_age_ms=1000"
        );
        for (fd, ino, cache, slots) in [
            (-1, 42, 512 << 20, 1),
            (1, 0, 512 << 20, 1),
            (1, 1, 0, 1),
            (1, 1, 512 << 20, 0),
            (1, 1, 512 << 20, 65),
        ] {
            let options = MountOptions {
                cache_bytes: cache,
                rpc_slots: slots,
                ..MountOptions::default()
            };
            assert!(mount_data(endpoint("192.0.2.8:9841").unwrap(), fd, ino, &options).is_err());
        }
    }
    #[test]
    fn clean_page_target_is_optional_aligned_and_bounded() {
        let server = endpoint("127.0.0.1:7942").unwrap();
        let mut options = MountOptions::default();
        let plain = mount_data(server, 7, 1, &options).unwrap();
        assert!(!plain.to_str().unwrap().contains("clean_page_target_bytes"));
        for target in [0, PAGE_BYTES, options.cache_bytes] {
            options.clean_page_target_bytes = Some(target);
            let data = mount_data(server, 7, 1, &options).unwrap();
            assert_eq!(
                data.to_str().unwrap(),
                format!(
                    "{},clean_page_target_bytes={target}",
                    plain.to_str().unwrap()
                )
            );
        }
        for target in [1, PAGE_BYTES + 1, options.cache_bytes + PAGE_BYTES] {
            options.clean_page_target_bytes = Some(target);
            assert_eq!(
                mount_data(server, 7, 1, &options).unwrap_err().code,
                libc::EINVAL
            );
        }
    }

    #[test]
    fn meta_batch_off_is_the_only_meta_batch_translation() {
        // Default mounts leave the module's default (on) untouched: no
        // meta_batch token appears at all.
        let on = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &on).unwrap();
        assert!(!data.to_str().unwrap().contains("meta_batch"));
        // --meta-batch false maps onto the module's documented regression
        // switch, exactly `meta_batch=off`.
        let off = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            meta_batch: false,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &off).unwrap();
        assert!(data
            .to_str()
            .unwrap()
            .ends_with(",dirty_age_ms=1000,meta_batch=off"));
    }
    #[test]
    fn native_limits_keep_bits_per_second_zero_and_unlimited_distinct() {
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            rpc_slots: 8,
            read_bps: Some(0),
            write_bps: Some(20_000_000_000),
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert!(data
            .to_str()
            .unwrap()
            .ends_with(",read_bps=0,write_bps=20000000000"));
        let unlimited = mount_data(
            endpoint("192.0.2.8:9841").unwrap(),
            7,
            42,
            &MountOptions {
                cache_bytes: 512 * 1024 * 1024,
                rpc_slots: 8,
                ..MountOptions::default()
            },
        )
        .unwrap();
        assert!(!unlimited.to_str().unwrap().contains("_bps="));
    }
    #[test]
    fn cache_disk_overrides_are_rendered_only_when_present() {
        let endpoint = endpoint("192.0.2.8:9841").unwrap();
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            cache_disk: CacheDiskOptions {
                path: Some("/mnt/nvme/dtfs-cache".into()),
                bytes: Some(8 << 30),
                percent: Some(30),
                verify: Some(false),
                dirty_bytes: None,
            },
            ..MountOptions::default()
        };
        let data = mount_data(endpoint, 7, 42, &options).unwrap();
        let text = data.to_str().unwrap();
        assert!(
            text.contains(",cache_disk_path=/mnt/nvme/dtfs-cache"),
            "{text}"
        );
        assert!(text.contains(",cache_disk_bytes=8589934592"), "{text}");
        assert!(text.contains(",cache_disk_percent=30"), "{text}");
        assert!(text.ends_with(",cache_disk_verify=false"), "{text}");

        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint, 7, 42, &options).unwrap();
        assert!(!data.to_str().unwrap().contains("cache_disk"));
    }

    #[test]
    fn dirty_disk_staging_keeps_fsync_policy() {
        let server = endpoint("127.0.0.1:7942").unwrap();
        for dirty_bytes in [None, Some(0), Some(32 << 20)] {
            for fsync_memory in [false, true] {
                let options = MountOptions {
                    cache_bytes: 512 << 20,
                    exclusive: true,
                    fsync_memory,
                    cache_disk: CacheDiskOptions {
                        path: Some("/nvme/cache".into()),
                        dirty_bytes,
                        ..CacheDiskOptions::default()
                    },
                    ..MountOptions::default()
                };
                let data = mount_data(server, 7, 1, &options).unwrap();
                let fields: Vec<_> = data.to_str().unwrap().split(',').collect();
                let dirty: Vec<_> = fields.iter()
                    .filter_map(|s| s.strip_prefix("cache_disk_dirty_bytes="))
                    .collect();
                let expected = dirty_bytes.map(|n| n.to_string());
                assert_eq!(dirty, expected.as_deref().into_iter().collect::<Vec<_>>());
                assert_eq!(fields.contains(&"fsync=memory"), fsync_memory);
                assert!(!fields.iter().any(|s| s.starts_with("cache_disk_dirty=")));
            }
        }
    }

    #[test]
    fn cache_disk_override_validation_matches_the_kernel_contract() {
        let ok = |path: &str, percent: u32| {
            CacheDiskOptions {
                path: Some(path.into()),
                percent: Some(percent),
                ..CacheDiskOptions::default()
            }
            .validate()
        };
        assert!(ok("/var/lib/dtfs-cache", 1).is_ok());
        assert!(ok("/var/lib/dtfs-cache", 90).is_ok());
        assert!(ok("/", 50).is_ok());
        assert!(ok("/var/lib/dtfs-cache", 0).is_err());
        assert!(ok("/var/lib/dtfs-cache", 91).is_err());
        for path in ["relative", "", "/a/../b", "/a//b", "/a/", "/a,b"] {
            assert!(ok(path, 50).is_err(), "accepted {path}");
        }
        let long = format!("/{}", "a".repeat(CACHE_DISK_PATH_MAX));
        assert!(ok(&long, 50).is_err());
    }

    #[test]
    fn exclusive_and_dirty_age_are_rendered_for_the_kernel() {
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            exclusive: true,
            dirty_age_ms: 2500,
            sock_buf_bytes: 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        let text = data.to_str().unwrap();
        assert!(text.contains(",sock_buf_bytes=1048576,"), "{text}");
        assert!(text.contains(",dirty_age_ms=2500"), "{text}");
        assert!(text.ends_with(",exclusive=1"), "{text}");
    }
    #[test]
    fn fsync_memory_is_explicit_and_off_by_default() {
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert!(!data.to_str().unwrap().contains("fsync="));
        let options = MountOptions {
            fsync_memory: true,
            ..options
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert!(data.to_str().unwrap().ends_with(",fsync=memory"));
    }
    #[test]
    fn gds_ext4_fd_and_flags_are_opt_in() {
        let dir = File::open("/").unwrap();
        let server = endpoint("127.0.0.1:9841").unwrap();
        let opts = MountOptions::default();
        let plain = mount_data(server, 7, 42, &opts).unwrap();
        let gds = mount_data_with_gds(server, 7, 42, &opts, Some(&dir)).unwrap();
        assert!(!plain.to_str().unwrap().contains("gds_ext4_fd"));
        assert_eq!(
            gds.to_str().unwrap(),
            format!(
                "{},gds_ext4_fd={}",
                plain.to_str().unwrap(),
                dir.as_raw_fd()
            )
        );
        assert_eq!(
            mount_flags(true, true).unwrap(),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC
        );
        assert!(mount_flags(false, true).is_err());
        assert_eq!(mount_flags(false, false).unwrap(), 0);
        assert_eq!(mount_flags(true, false).unwrap(), libc::MS_RDONLY);
    }

    #[test]
    fn report_fstype_is_explicit_and_off_by_default() {
        let options = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert!(!data.to_str().unwrap().contains("report_fstype"));
        let options = MountOptions {
            report_fstype: Some("ext4".into()),
            ..options
        };
        let data = mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).unwrap();
        assert!(data.to_str().unwrap().ends_with(",report_fstype=ext4"));
        for name in ["none", "ntfs", "EXT4", ""] {
            let options = MountOptions {
                report_fstype: Some(name.into()),
                cache_bytes: 512 * 1024 * 1024,
                ..MountOptions::default()
            };
            assert!(
                mount_data(endpoint("192.0.2.8:9841").unwrap(), 7, 42, &options).is_err(),
                "accepted report_fstype={name}"
            );
        }
    }
    #[test]
    fn page_cache_budget_is_separate_from_transport_cost() {
        let options = MountOptions::default();
        // cache_bytes is the page-cache budget: the historical 64 MiB default
        // validates again, and the transport is accounted on top of it.
        options.validate().unwrap();
        assert_eq!(options.cache_bytes, 64 * 1024 * 1024);
        let per_slot = options.slot_buffer_bytes().unwrap();
        assert_eq!(
            per_slot,
            32 * (1024 * 1024 + 2 * 4 * 1024 * 1024 + 64 * 1024)
        );
        assert_eq!(
            options.transport_bytes().unwrap(),
            per_slot + KERNEL_FIXED_RESERVE_BYTES
        );
        // The page floor no longer depends on slot/socket settings.
        assert_eq!(
            options.minimum_cache_bytes().unwrap(),
            MIN_PAGE_BUDGET_BYTES
        );
        assert_eq!(
            MountOptions::default().default_cache_bytes().unwrap(),
            64 * 1024 * 1024
        );
        let tiny = MountOptions {
            cache_bytes: MIN_PAGE_BUDGET_BYTES - 1,
            ..MountOptions::default()
        };
        let error = tiny.validate().unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("cache-bytes"), "{}", error.message);
        for (sock, slots, dirty) in [
            (MIN_SOCK_BUF_BYTES - 1, 32u64, 1000u64),
            (MAX_SOCK_BUF_BYTES + 1, 32, 1000),
            (4 * 1024 * 1024, 0, 1000),
            (4 * 1024 * 1024, 65, 1000),
            (4 * 1024 * 1024, 32, 99),
            (4 * 1024 * 1024, 32, 10_001),
        ] {
            let options = MountOptions {
                cache_bytes: 64 * 1024 * 1024,
                rpc_slots: slots,
                sock_buf_bytes: sock,
                dirty_age_ms: dirty,
                ..MountOptions::default()
            };
            assert!(options.validate().is_err(), "{sock}/{slots}/{dirty}");
        }
    }
    #[test]
    fn data_server_is_explicit_and_omitted_by_default() {
        let srv = endpoint("192.0.2.23:7942").unwrap();
        let default_opts = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            ..MountOptions::default()
        };
        let default_data = mount_data(srv, 7, 42, &default_opts).unwrap();
        assert!(!default_data.to_str().unwrap().contains("data_addr="));
        assert!(!default_data.to_str().unwrap().contains("data_port="));

        let split_opts = MountOptions {
            cache_bytes: 512 * 1024 * 1024,
            data_server: Some(endpoint("127.0.0.1:7945").unwrap()),
            ..MountOptions::default()
        };
        let split_data = mount_data(srv, 7, 42, &split_opts).unwrap();
        assert!(split_data
            .to_str()
            .unwrap()
            .ends_with(",data_addr=127.0.0.1,data_port=7945"));

        for bad in [
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 7945),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        ] {
            let bad_opts = MountOptions {
                cache_bytes: 512 * 1024 * 1024,
                data_server: Some(bad),
                ..MountOptions::default()
            };
            assert!(mount_data(srv, 7, 42, &bad_opts).is_err());
        }
    }
    #[test]
    fn native_unmount_detection_is_exact_and_decodes_spaces() {
        let text =
            "11 1 0:1 / /mnt/a\\040b rw - dtfs dtfs rw\n12 1 0:2 / /mnt/f rw - fuse.dtfs dtfs rw\n";
        assert_eq!(mount_type(text, "/mnt/a b").as_deref(), Some("dtfs"));
        assert_eq!(mount_type(text, "/mnt/f").as_deref(), Some("fuse.dtfs"));
        assert!(mount_type(text, "/mnt/foreign").is_none());
    }
    #[test]
    fn mount_type_returns_last_topmost_entry_for_stacked_mounts() {
        // An ext4 mount underneath a stacked fuse.dtfs mount must report fuse.dtfs,
        // and a foreign tmpfs stacked on top of dtfs must report tmpfs (refusing unmount).
        let text = concat!(
            "10 1 8:1 / /mnt/work rw - ext4 /dev/vda1 rw\n",
            "11 10 0:42 / /mnt/work rw - fuse.dtfs dtfs rw\n",
            "20 1 0:43 / /mnt/over rw - dtfs dtfs rw\n",
            "21 20 0:44 / /mnt/over rw - tmpfs tmpfs rw\n",
        );
        assert_eq!(mount_type(text, "/mnt/work").as_deref(), Some("fuse.dtfs"));
        assert_eq!(mount_type(text, "/mnt/work/").as_deref(), Some("fuse.dtfs"));
        assert_eq!(mount_type(text, "/mnt/over").as_deref(), Some("tmpfs"));
    }

    #[test]
    fn v030_transport_local_and_hard_limit_qos_quota_mount_data() {
        let dummy_srv = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7942);
        let opts = MountOptions {
            cache_bytes: 128 * 1024 * 1024,
            transport_local: true,
            max_dirty_bytes: Some(64 * 1024 * 1024),
            max_cached_inodes: Some(32_768),
            max_open_files: Some(4_096),
            read_iops: Some(20_000),
            write_iops: Some(10_000),
            meta_iops: Some(50_000),
            read_bytes_per_sec: Some(500_000_000),
            write_bytes_per_sec: Some(250_000_000),
            quota_bytes: Some(10 * 1024 * 1024 * 1024),
            quota_inodes: Some(100_000),
            ..MountOptions::default()
        };
        let rendered = mount_data(dummy_srv, -1, 1, &opts)
            .unwrap()
            .into_string()
            .unwrap();
        assert!(rendered.starts_with("transport=local,root_ino=1,"));
        assert!(!rendered.contains("addr="));
        assert!(!rendered.contains("token_fd="));
        for expected in [
            "max_dirty_bytes=67108864",
            "max_cached_inodes=32768",
            "max_open_files=4096",
            "read_iops=20000",
            "write_iops=10000",
            "meta_iops=50000",
            "read_bytes_per_sec=500000000",
            "write_bytes_per_sec=250000000",
            "quota_bytes=10737418240",
            "quota_inodes=100000",
        ] {
            assert!(
                rendered.contains(expected),
                "expected {expected} in mount_data: {rendered}"
            );
        }
    }
}
