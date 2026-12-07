//! Exact `fuse.dtfs` mount & unmount manager supporting both privileged
//! (`mount(2)`) and unprivileged (`fusermount3` + `SCM_RIGHTS`) execution.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// Configuration for mounting a `fuse.<subtype>` (`fuse.dtfs`) filesystem.
#[derive(Debug, Clone)]
pub struct MountConfig {
    pub mountpoint: PathBuf,
    pub fsname: String,
    pub subtype: String,
    pub allow_other: bool,
    pub default_permissions: bool,
    pub noatime: bool,
    pub read_only: bool,
    pub max_read: u32,
}

impl MountConfig {
    pub fn new(mountpoint: impl Into<PathBuf>) -> Self {
        Self {
            mountpoint: mountpoint.into(),
            fsname: "dtfs".to_string(),
            subtype: "dtfs".to_string(),
            allow_other: false,
            default_permissions: true,
            noatime: true,
            read_only: false,
            max_read: 1024 * 1024,
        }
    }
}

fn validate_mount_config(cfg: &MountConfig) -> io::Result<()> {
    if cfg.fsname.is_empty()
        || cfg
            .fsname
            .chars()
            .any(|c| c == ',' || c == '\0' || c.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid fsname {:?}: must be non-empty and contain no commas, whitespace, or NUL",
                cfg.fsname
            ),
        ));
    }
    if cfg.subtype.is_empty()
        || cfg
            .subtype
            .chars()
            .any(|c| c == ',' || c == '\0' || c == '/' || c.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid subtype {:?}: must be non-empty and contain no commas, slashes, whitespace, or NUL",
                cfg.subtype
            ),
        ));
    }
    Ok(())
}

/// Active Linux FUSE mount owning the master `/dev/fuse` descriptor.
pub struct FuseMount {
    dev_fd: OwnedFd,
    mountpoint: PathBuf,
    used_fusermount: bool,
    fusermount_bin: Option<&'static str>,
    unmounted: Mutex<bool>,
}

impl FuseMount {
    /// Mount `fuse.<subtype>` at `cfg.mountpoint` and return the master `/dev/fuse` fd.
    ///
    /// - Validates `fsname` and `subtype` and canonicalizes `cfg.mountpoint` BEFORE
    ///   mounting (handling stale `ENOTCONN` mountpoints cleanly).
    /// - When `euid == 0`: opens `/dev/fuse` directly and invokes `mount(2)` with
    ///   `fstype = "fuse.<subtype>"`, falling back to `fusermount3`/`fusermount` on
    ///   `EPERM`/`EACCES` (e.g. unprivileged container root).
    /// - When `euid != 0`: opens a `SOCK_SEQPACKET` Unix socketpair, launches
    ///   `fusermount3` (falling back to `fusermount` on `NotFound`) with `_FUSE_COMMFD`,
    ///   and receives `/dev/fuse` via `SCM_RIGHTS`.
    ///
    /// Also performs best-effort BDI `read_ahead_kb` tuning (4096 KiB) immediately
    /// after mount using the pre-mount canonical path so `FUSE_INIT` is never
    /// deadlocked by post-mount `canonicalize()`.
    pub fn mount(cfg: &MountConfig) -> io::Result<Self> {
        validate_mount_config(cfg)?;

        let meta = match std::fs::metadata(&cfg.mountpoint) {
            Ok(m) => m,
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {
                // Stale/disconnected FUSE mountpoint: attempt best-effort lazy detach once.
                let _ = detach_stale_mountpoint(&cfg.mountpoint);
                match std::fs::metadata(&cfg.mountpoint) {
                    Ok(m) => m,
                    Err(e2) if e2.raw_os_error() == Some(libc::ENOTCONN) => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            format!(
                                "mountpoint {:?} is a stale disconnected FUSE mount (ENOTCONN) and lazy detach failed; run `fusermount3 -uz {:?}` or `umount -l {:?}`",
                                cfg.mountpoint, cfg.mountpoint, cfg.mountpoint
                            ),
                        ));
                    }
                    Err(e2) => return Err(e2),
                }
            }
            Err(e) => return Err(e),
        };
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mountpoint {:?} is not a directory", cfg.mountpoint),
            ));
        }

        // Canonicalize BEFORE mounting so post-mount BDI tuning never touches the
        // mounted path prior to FUSE_INIT (avoids pre-FUSE_INIT self-deadlock).
        let canonical_mp = std::fs::canonicalize(&cfg.mountpoint)?;
        let mut resolved_cfg = cfg.clone();
        resolved_cfg.mountpoint = canonical_mp.clone();

        let (dev_fd, fusermount_bin) = if unsafe { libc::geteuid() == 0 } {
            match mount_privileged(&resolved_cfg) {
                Ok(fd) => (fd, None),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EPERM | libc::EACCES)
                    ) =>
                {
                    let (fd, bin) = mount_fusermount(&resolved_cfg)?;
                    (fd, Some(bin))
                }
                Err(e) => return Err(e),
            }
        } else {
            let (fd, bin) = mount_fusermount(&resolved_cfg)?;
            (fd, Some(bin))
        };

        // Best-effort BDI readahead boost (4 MiB) before FUSE_INIT using the
        // already-canonical path; never calls canonicalize() on the live mount.
        let _ = tune_bdi_readahead(&canonical_mp, 4096);

        Ok(Self {
            dev_fd,
            mountpoint: canonical_mp,
            used_fusermount: fusermount_bin.is_some(),
            fusermount_bin,
            unmounted: Mutex::new(false),
        })
    }

    /// Borrow the master `/dev/fuse` descriptor.
    #[inline]
    pub fn dev_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `self.dev_fd` is valid for the lifetime of `&self`.
        unsafe { BorrowedFd::borrow_raw(self.dev_fd.as_raw_fd()) }
    }

    /// Raw file descriptor of the master `/dev/fuse` handle.
    #[inline]
    pub fn as_raw_fd(&self) -> RawFd {
        self.dev_fd.as_raw_fd()
    }

    /// Duplicate the master `/dev/fuse` fd with `O_CLOEXEC` (shares the same
    /// kernel `struct file` / `fuse_dev`).
    pub fn dup_dev_fd(&self) -> io::Result<OwnedFd> {
        let dup_fd = unsafe { libc::fcntl(self.dev_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup_fd` is a newly created valid fd owned by us.
        Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
    }

    /// Mounted directory path (canonicalized before mount).
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Whether unprivileged `fusermount3`/`fusermount` was used to establish this mount.
    pub fn used_fusermount(&self) -> bool {
        self.used_fusermount
    }

    /// Unmount the filesystem cleanly (`lazy = true` detaches even if busy).
    ///
    /// Serialized via `Mutex<bool>`: marks the mount as unmounted ONLY after
    /// `umount2`/`fusermount3` succeeds or confirms already-unmounted, so a failed
    /// `unmount(false)` (`EBUSY`) never prevents a fallback `unmount(true)` or `Drop`.
    pub fn unmount(&self, lazy: bool) -> io::Result<()> {
        self.unmount_with(lazy, |mp, is_lazy| {
            if !self.used_fusermount {
                unmount_privileged(mp, is_lazy)
            } else {
                let primary = self.fusermount_bin.unwrap_or("fusermount3");
                unmount_fusermount_with_fallback(primary, mp, is_lazy)
            }
        })
    }

    fn unmount_with<F>(&self, lazy: bool, do_unmount: F) -> io::Result<()>
    where
        F: FnOnce(&Path, bool) -> io::Result<()>,
    {
        let mut unmounted = self.unmounted.lock().unwrap_or_else(|p| p.into_inner());
        if *unmounted {
            return Ok(());
        }
        do_unmount(&self.mountpoint, lazy)?;
        *unmounted = true;
        Ok(())
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        let _ = self.unmount(true);
    }
}

fn unmount_privileged(mountpoint: &Path, lazy: bool) -> io::Result<()> {
    let mp_c = path_to_cstring(mountpoint)?;
    let flags = if lazy { libc::MNT_DETACH } else { 0 };
    let rc = unsafe { libc::umount2(mp_c.as_ptr(), flags) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // Already unmounted or path no longer mounted -> treat as clean.
    if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
        return Ok(());
    }
    Err(err)
}

fn unmount_fusermount_bin(bin: &str, mountpoint: &Path, lazy: bool) -> io::Result<()> {
    let flag = if lazy { "-uz" } else { "-u" };
    let output = Command::new(bin)
        .env("LC_ALL", "C")
        .arg(flag)
        .arg("--")
        .arg(mountpoint)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("not found in /etc/mtab")
        || lower.contains("not mounted")
        || lower.contains("invalid argument")
        || lower.contains("no such file or directory")
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::Other,
        format!("{bin} {flag} failed: {}", stderr.trim()),
    ))
}

fn unmount_fusermount_with_fallback(primary: &str, mountpoint: &Path, lazy: bool) -> io::Result<()> {
    match unmount_fusermount_bin(primary, mountpoint, lazy) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let fallback = if primary == "fusermount3" {
                "fusermount"
            } else {
                "fusermount3"
            };
            unmount_fusermount_bin(fallback, mountpoint, lazy)
        }
        Err(e) => Err(e),
    }
}

fn detach_stale_mountpoint(mountpoint: &Path) -> io::Result<()> {
    if unsafe { libc::geteuid() == 0 } {
        if unmount_privileged(mountpoint, true).is_ok() {
            return Ok(());
        }
    }
    unmount_fusermount_with_fallback("fusermount3", mountpoint, true)
}

/// Best-effort kernel BDI `read_ahead_kb` tuning via `/sys/class/bdi/<maj>:<min>/read_ahead_kb`.
///
/// Resolves `<maj>:<min>` strictly from `/proc/self/mountinfo` without touching
/// `mountpoint` via filesystem syscalls (never calls `canonicalize()`), so this
/// NEVER blocks waiting for `FUSE_INIT` on a freshly mounted mountpoint.
pub fn tune_bdi_readahead(mountpoint: &Path, kb: u32) -> io::Result<()> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
    let Some(maj_min) = find_bdi_maj_min_in_mountinfo(&mountinfo, mountpoint) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("mountpoint {:?} not found in /proc/self/mountinfo", mountpoint),
        ));
    };
    let sys_path = format!("/sys/class/bdi/{}/read_ahead_kb", maj_min);
    std::fs::write(sys_path, format!("{}\n", kb))
}

/// Lexically normalize a mountpoint path without issuing any filesystem syscalls.
fn normalize_mount_path_lexical(path: &Path) -> Vec<u8> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    let mut bytes = out.into_os_string().into_vec_compat();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes.pop();
    }
    bytes
}

trait OsStringBytesCompat {
    fn into_vec_compat(self) -> Vec<u8>;
}

impl OsStringBytesCompat for std::ffi::OsString {
    fn into_vec_compat(self) -> Vec<u8> {
        self.as_os_str().as_bytes().to_vec()
    }
}

/// Unescape Linux `/proc/self/mountinfo` octal escape sequences (`\040`, `\011`,
/// `\012`, `\134`, etc. emitted by kernel `seq_file.c:mangle_path`).
fn unescape_mountinfo_path(escaped: &str) -> Vec<u8> {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'7').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') as u16) * 64
                    + ((d1 - b'0') as u16) * 8
                    + ((d2 - b'0') as u16);
                if val <= 255 {
                    out.push(val as u8);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn find_bdi_maj_min_in_mountinfo(mountinfo: &str, mountpoint: &Path) -> Option<String> {
    let target_bytes = normalize_mount_path_lexical(mountpoint);
    let mut dev_maj_min: Option<String> = None;
    for line in mountinfo.lines() {
        // `/proc/self/mountinfo` separates fields with a single ASCII space; tabs/spaces
        // inside mount paths are octal-escaped (\011, \040).
        let mut fields = line.split(' ');
        let _mnt_id = fields.next();
        let _parent_id = fields.next();
        let Some(maj_min) = fields.next() else {
            continue;
        };
        let _root = fields.next();
        let Some(mp_escaped) = fields.next() else {
            continue;
        };
        let mut mp_bytes = unescape_mountinfo_path(mp_escaped);
        while mp_bytes.len() > 1 && mp_bytes.last() == Some(&b'/') {
            mp_bytes.pop();
        }
        if mp_bytes == target_bytes {
            // Keep updating so overlaid mounts resolve to the topmost (last) mount.
            dev_maj_min = Some(maj_min.to_string());
        }
    }
    dev_maj_min
}

fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains interior NUL"))
}

fn mount_privileged(cfg: &MountConfig) -> io::Result<OwnedFd> {
    let dev_path = CString::new("/dev/fuse").expect("static cstr");
    let raw = unsafe { libc::open(dev_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened valid fd.
    let dev_fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let source = CString::new(cfg.fsname.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid fsname"))?;
    let target = path_to_cstring(&cfg.mountpoint)?;
    let fstype = CString::new(format!("fuse.{}", cfg.subtype))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid subtype"))?;

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let mut data_parts = vec![
        format!("fd={}", dev_fd.as_raw_fd()),
        "rootmode=40000".to_string(),
        format!("user_id={uid}"),
        format!("group_id={gid}"),
    ];
    if cfg.max_read > 0 {
        data_parts.push(format!("max_read={}", cfg.max_read));
    }
    if cfg.default_permissions {
        data_parts.push("default_permissions".to_string());
    }
    if cfg.allow_other {
        data_parts.push("allow_other".to_string());
    }
    let data = CString::new(data_parts.join(","))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid mount options"))?;

    let mut flags: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
    if cfg.noatime {
        flags |= libc::MS_NOATIME;
    }
    if cfg.read_only {
        flags |= libc::MS_RDONLY;
    }

    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data.as_ptr().cast::<libc::c_void>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(dev_fd)
}

fn mount_fusermount(cfg: &MountConfig) -> io::Result<(OwnedFd, &'static str)> {
    match mount_with_fusermount_bin("fusermount3", cfg) {
        Ok(fd) => Ok((fd, "fusermount3")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let fd = mount_with_fusermount_bin("fusermount", cfg)?;
            Ok((fd, "fusermount"))
        }
        Err(e) => Err(e),
    }
}

fn mount_with_fusermount_bin(bin: &str, cfg: &MountConfig) -> io::Result<OwnedFd> {
    let mut sv = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `socketpair` returned two valid owned fds.
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };
    let child_fd_raw = child_sock.as_raw_fd();

    let mut opts = vec![
        format!("fsname={}", cfg.fsname),
        format!("subtype={}", cfg.subtype),
    ];
    if cfg.default_permissions {
        opts.push("default_permissions".to_string());
    }
    if cfg.noatime {
        opts.push("noatime".to_string());
    }
    if cfg.read_only {
        opts.push("ro".to_string());
    }
    if cfg.allow_other {
        opts.push("allow_other".to_string());
    }
    if cfg.max_read > 0 {
        opts.push(format!("max_read={}", cfg.max_read));
    }

    let mut cmd = Command::new(bin);
    cmd.env("LC_ALL", "C")
        .arg("-o")
        .arg(opts.join(","))
        .arg("--")
        .arg(&cfg.mountpoint)
        .env("_FUSE_COMMFD", child_fd_raw.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: Only async-signal-safe `fcntl(F_SETFD, 0)` runs in the child before exec
    // so `child_fd_raw` stays CLOEXEC in the parent process (no fd leaks under concurrency).
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(child_fd_raw, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(child_fd_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    // Close our copy of child_sock immediately so recvmsg gets EOF if fusermount exits early.
    drop(child_sock);

    let recv_res = recv_scm_rights_fd(parent_sock.as_raw_fd());
    drop(parent_sock);

    let output = child.wait_with_output()?;
    match recv_res {
        Ok(fd) if output.status.success() => Ok(fd),
        Ok(fd) => {
            // fusermount already mounted and sent /dev/fuse before exiting non-zero:
            // close the fd and lazy-unmount so we never leak an orphaned mount!
            drop(fd);
            let _ = unmount_fusermount_bin(bin, &cfg.mountpoint, true);
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "{bin} exited with {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ))
        }
        Err(err) => Err(io::Error::new(
            err.kind(),
            format!(
                "{bin} failed ({}): {} [stderr: {}]",
                output.status,
                err,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        )),
    }
}

fn recv_scm_rights_fd(sock_fd: RawFd) -> io::Result<OwnedFd> {
    let mut data_byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data_byte.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: data_byte.len(),
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    // Align control buffer to usize for CMSG alignment requirements.
    let mut cmsg_buf = vec![0usize; cmsg_space.div_ceil(std::mem::size_of::<usize>())];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space;

    let n = loop {
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fusermount3 closed communication socket without sending /dev/fuse fd",
        ));
    }
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "fusermount3 control message truncated (MSG_CTRUNC)",
        ));
    }

    let min_cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    let cmsg_hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;

    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        let (level, typ, cmsg_len) =
            unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len as usize) };
        if level == libc::SOL_SOCKET && typ == libc::SCM_RIGHTS {
            if cmsg_len < min_cmsg_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "fusermount3 SCM_RIGHTS cmsg_len {} smaller than minimum {}",
                        cmsg_len, min_cmsg_len
                    ),
                ));
            }
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
            let fd_count = (cmsg_len - cmsg_hdr_len) / std::mem::size_of::<RawFd>();
            let fd = unsafe { std::ptr::read_unaligned(data_ptr.cast::<RawFd>()) };
            // Close any unexpected extra fds beyond the first so nothing leaks.
            for idx in 1..fd_count {
                let extra = unsafe {
                    std::ptr::read_unaligned(data_ptr.cast::<RawFd>().add(idx))
                };
                if extra >= 0 {
                    unsafe {
                        libc::close(extra);
                    }
                }
            }
            if fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fusermount3 returned negative /dev/fuse fd",
                ));
            }
            // SAFETY: `fd` was transferred to this process via `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "fusermount3 reply missing SCM_RIGHTS control message",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn mount_config_defaults_to_fuse_dtfs() {
        let cfg = MountConfig::new("/tmp/test-mp");
        assert_eq!(cfg.fsname, "dtfs");
        assert_eq!(cfg.subtype, "dtfs");
        assert!(cfg.default_permissions);
        assert!(cfg.noatime);
        assert!(!cfg.read_only);
        assert_eq!(cfg.max_read, 1024 * 1024);
        assert!(validate_mount_config(&cfg).is_ok());
    }

    #[test]
    fn mount_config_rejects_injected_options_and_empty_subtype() {
        let mut cfg = MountConfig::new("/tmp/test-mp");
        cfg.fsname = "dtfs,allow_other".to_string();
        assert_eq!(
            validate_mount_config(&cfg).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut cfg2 = MountConfig::new("/tmp/test-mp");
        cfg2.fsname = "dtfs name".to_string();
        assert_eq!(
            validate_mount_config(&cfg2).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut cfg3 = MountConfig::new("/tmp/test-mp");
        cfg3.subtype = String::new();
        assert_eq!(
            validate_mount_config(&cfg3).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        let mut cfg4 = MountConfig::new("/tmp/test-mp");
        cfg4.subtype = "dtfs,ro".to_string();
        assert_eq!(
            validate_mount_config(&cfg4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn unmount_does_not_latch_on_ebusy_and_retries_lazy() {
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        let mount = FuseMount {
            dev_fd: dev_null.into(),
            mountpoint: PathBuf::from("/tmp/fake-dtfs-mp"),
            used_fusermount: false,
            fusermount_bin: None,
            unmounted: Mutex::new(false),
        };
        let calls = AtomicUsize::new(0);

        // First call: non-lazy fails with EBUSY -> must NOT latch unmounted = true!
        let err = mount
            .unmount_with(false, |_mp, lazy| {
                assert!(!lazy);
                calls.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Fallback lazy unmount MUST run and succeed!
        mount
            .unmount_with(true, |_mp, lazy| {
                assert!(lazy);
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("lazy unmount must execute after EBUSY");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Subsequent unmount calls MUST be no-ops once latched.
        mount
            .unmount_with(true, |_mp, _lazy| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .expect("idempotent second unmount");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn mountinfo_octal_unescaping_handles_spaces_tabs_newlines_and_backslashes() {
        let raw = r"a\040b\011c\134d\012e";
        assert_eq!(unescape_mountinfo_path(raw), b"a b\tc\\d\ne");

        let mountinfo = "\
22 1 0:21 / /mnt/dir\\040with\\040space rw,relatime - ext4 /dev/sda1 rw\n\
99 22 0:68 / /mnt/dir\\040with\\040space rw,nosuid,nodev - fuse.dtfs dtfs rw\n\
100 1 0:69 / /mnt/tab\\011back\\134nl\\012dir rw - fuse.dtfs dtfs rw\n";

        // Overlaid mount must select the topmost (last) entry `0:68` even with trailing slash.
        assert_eq!(
            find_bdi_maj_min_in_mountinfo(mountinfo, Path::new("/mnt/dir with space/")),
            Some("0:68".to_string())
        );
        // Tab, backslash, and newline octal escapes must match cleanly.
        assert_eq!(
            find_bdi_maj_min_in_mountinfo(mountinfo, Path::new("/mnt/tab\tback\\nl\ndir")),
            Some("0:69".to_string())
        );
        assert_eq!(
            find_bdi_maj_min_in_mountinfo(mountinfo, Path::new("/mnt/absent")),
            None
        );
    }

    #[test]
    fn recv_scm_rights_fd_transfers_fd_and_rejects_missing_cmsg() {
        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let parent = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child = unsafe { OwnedFd::from_raw_fd(sv[1]) };

        // 1. Send a plain data byte with NO SCM_RIGHTS control message -> must return InvalidData.
        let one_byte = [b'x'; 1];
        assert_eq!(
            unsafe {
                libc::send(
                    child.as_raw_fd(),
                    one_byte.as_ptr().cast::<libc::c_void>(),
                    one_byte.len(),
                    0,
                )
            },
            1
        );
        let err = recv_scm_rights_fd(parent.as_raw_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Send a real fd via SCM_RIGHTS -> must receive a valid CLOEXEC OwnedFd.
        let dev_null = File::open("/dev/null").expect("open /dev/null");
        let send_fd: RawFd = dev_null.as_raw_fd();
        let mut data = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: data.len(),
        };
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
        let mut cmsg_buf = vec![0usize; cmsg_space.div_ceil(std::mem::size_of::<usize>())];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), send_fd);
            assert_eq!(libc::sendmsg(child.as_raw_fd(), &msg, 0), 1);
        }

        let received = recv_scm_rights_fd(parent.as_raw_fd()).expect("recv valid fd");
        let fd_flags = unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) };
        assert!(fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0);
    }
}
