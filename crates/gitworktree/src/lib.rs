//! `dtfs-git-worktree`: reflink-template fast path for `git worktree add`
//! on DTFS (kernel client).
//!
//! The classic `git worktree add` writes every file of the checkout through
//! the network filesystem.  On DTFS the kernel client supports whole-file
//! `FICLONE` (CAPS bit 5, destination must be an empty file), so a worktree
//! can instead be materialised from a maintained *template* checkout with one
//! clone ioctl per file: unchanged files cost metadata only and zero bytes of
//! data transfer.
//!
//! Flow for `add` (see prd/git-worktree-fastpath.md):
//!
//! 1. `git worktree add --no-checkout` registers HEAD/index-less metadata;
//! 2. every path of the template tip (from `git ls-tree -r`) is cloned from
//!    the template working tree into the new worktree (`FICLONE`, byte-copy
//!    fallback) while preserving mode, symlinks, mtimes and empty files;
//! 3. the template's index is seeded into the new worktree so git believes
//!    the files are clean without re-hashing them (stat matching is relaxed
//!    to `core.checkStat=minimal` + `core.trustctime=false` per worktree);
//! 4. `git reset --hard <ref>` rewrites only the files that differ between
//!    the template tip and the requested ref;
//! 5. `git status --porcelain` must be empty (self-healing via one more
//!    `reset --hard` when the template had drifted); `--fsck` additionally
//!    runs the object-database check.
//!
//! Fallbacks are explicit: a missing/stale template or a template on a
//! different filesystem degrades to a plain `git worktree add` and the
//! caller sees `mode=plain` plus a note on the report.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::raw::{c_int, c_ulong};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// `_IOW(0x94, 9, int)` -- whole-file reflink, same value as
/// `include/uapi/linux/fs.h` FICLONE.
pub const FICLONE: c_ulong = 0x4004_9409;

/// Default template directory name (sibling of the repository).  The marker
/// recording which repository the directory belongs to is stored next to the
/// directory (`<template>.marker`), never inside it, so the template checkout
/// itself stays pristine and `git status`-clean.
pub const TEMPLATE_MARKER: &str = ".dtfs-git-template";

/// Marker file placed next to a template directory we created.  A directory
/// without it is never refreshed or treated as a template.
pub fn marker_path(tpl: &Path) -> PathBuf {
    let mut name = tpl
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("template"));
    name.push(".marker");
    tpl.with_file_name(name)
}

/// Default clone/copy worker threads.  Each DTFS file operation is an RPC;
/// on a kernel-client mount the mount's 64 RPC slots (DTFS_MAX_SLOTS) are the
/// concurrency cap, so ~1.5x slots keeps them saturated without excessive
/// scheduler churn (measured sweep on dtfs-worker, 2026-11-16: 96 workers
/// beat 32/64/128/256/512/1024).
pub const DEFAULT_JOBS: usize = 96;

const COPY_BUF: usize = 1 << 20;

// ---------------------------------------------------------------------------
// small git runner
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct GitError {
    pub argv: String,
    pub stderr: String,
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "git {} failed: {}", self.argv, self.stderr.trim())
    }
}

impl std::error::Error for GitError {}

pub fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::Other, msg.into())
}

fn run_git(dir: &Path, args: &[OsString]) -> Result<Output, GitError> {
    let argv: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .map_err(|e| GitError {
            argv: argv.join(" "),
            stderr: format!("spawn: {e}"),
        })?;
    if !out.status.success() {
        return Err(GitError {
            argv: argv.join(" "),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(out)
}

pub fn git_out(dir: &Path, args: &[&str]) -> Result<String, GitError> {
    let os: Vec<OsString> = args.iter().map(OsString::from).collect();
    let out = run_git(dir, &os)?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn git_bytes(dir: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let os: Vec<OsString> = args.iter().map(OsString::from).collect();
    let out = run_git(dir, &os)?;
    Ok(out.stdout)
}

pub fn git_status_ok(dir: &Path, args: &[&str]) -> bool {
    let os: Vec<OsString> = args.iter().map(OsString::from).collect();
    match Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(&os)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .status()
    {
        Ok(s) => s.success(),
        Err(_) => false,
    }
}

/// Run git with the relaxed stat config forced on the command line.  Used when
/// the persistent per-worktree config is disabled or not yet written.
fn git_out_relaxed(dir: &Path, args: &[&str]) -> Result<String, GitError> {
    let mut full: Vec<&str> = vec!["-c", "core.checkStat=minimal", "-c", "core.trustctime=false"];
    full.extend_from_slice(args);
    git_out(dir, &full)
}

// ---------------------------------------------------------------------------
// repository / template discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RepoInfo {
    /// Root of the worktree the user pointed at (empty for a bare repo).
    pub worktree_root: PathBuf,
    /// `.git` directory shared by all worktrees.
    pub common_dir: PathBuf,
    /// Default template checkout location (sibling of the repository).
    pub default_template: PathBuf,
}

pub fn repo_info(dir: &Path) -> Result<RepoInfo, String> {
    let common = git_out(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )
    .map_err(|e| e.to_string())?;
    if common.is_empty() {
        return Err(format!("{}: not a git repository", dir.display()));
    }
    let common_dir = PathBuf::from(&common);
    let worktree_root = git_out(dir, &["rev-parse", "--show-toplevel"]).unwrap_or_default();
    // The default template is a *sibling of the main worktree root* (never
    // inside it: a checkout nested in the repository would show up as
    // untracked content there).
    let is_dotgit = common_dir
        .file_name()
        .map(|n| n == OsStr::new(".git"))
        .unwrap_or(false);
    let (anchor, base) = if is_dotgit {
        let repo_root = common_dir
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let anchor = repo_root
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let base = repo_root
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| OsString::from("repo"));
        (anchor, base)
    } else {
        let anchor = common_dir
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let base = common_dir
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| OsString::from("repo"));
        (anchor, base)
    };
    let mut name = OsString::from(".");
    name.push(base);
    name.push(".dtfs-git-template");
    Ok(RepoInfo {
        worktree_root: PathBuf::from(worktree_root),
        common_dir,
        default_template: anchor.join(name),
    })
}

#[derive(Debug)]
pub struct TemplateCheck {
    pub usable: bool,
    pub reason: Option<String>,
    pub tip: Option<String>,
    pub gitdir: Option<PathBuf>,
}

pub fn inspect_template(tpl: &Path) -> TemplateCheck {
    let bad = |reason: String| TemplateCheck {
        usable: false,
        reason: Some(reason),
        tip: None,
        gitdir: None,
    };
    let md = match fs::symlink_metadata(tpl) {
        Ok(m) => m,
        Err(_) => return bad("template directory does not exist".into()),
    };
    if !md.is_dir() {
        return bad("template path is not a directory".into());
    }
    let marker = marker_path(tpl);
    if !marker.is_file() {
        return bad(format!(
            "template marker {} missing (refusing to use a foreign directory)",
            marker.display()
        ));
    }
    let tip = match git_out(tpl, &["rev-parse", "--verify", "HEAD^{commit}"]) {
        Ok(t) if !t.is_empty() => t,
        _ => return bad("template has no resolvable HEAD".into()),
    };
    let gitdir = match git_out(tpl, &["rev-parse", "--absolute-git-dir"]) {
        Ok(g) if !g.is_empty() => PathBuf::from(g),
        _ => return bad("template is not a git worktree".into()),
    };
    TemplateCheck {
        usable: true,
        reason: None,
        tip: Some(tip),
        gitdir: Some(gitdir),
    }
}

/// Advisory lock serialising template refresh (exclusive) against fast-path
/// copies (shared).  The lock file is a hidden sibling so `git clean` inside
/// the template can never remove it.
pub struct TemplateLock {
    file: File,
}

impl TemplateLock {
    pub fn acquire(tpl: &Path, exclusive: bool) -> Result<TemplateLock, io::Error> {
        let parent = tpl.parent().unwrap_or_else(|| Path::new("."));
        let name = tpl
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| OsString::from("template"));
        let mut lock_name = OsString::from(".");
        lock_name.push(name);
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let c = cstring(&lock_path)?;
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
                0o644 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let op = if exclusive { libc::LOCK_EX } else { libc::LOCK_SH };
        if unsafe { libc::flock(file.as_raw_fd(), op) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TemplateLock { file })
    }
}

impl Drop for TemplateLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

// ---------------------------------------------------------------------------
// template maintenance
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct TemplateState {
    pub dir: PathBuf,
    pub tip: String,
    pub files: u64,
    pub bytes: u64,
    pub created: bool,
}

fn write_marker(tpl: &Path, common_dir: &Path) -> io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let body = format!(
        "# dtfs-git-worktree template marker -- do not edit\nversion=1\nrepo={}\ncreated={}\n",
        common_dir.display(),
        now
    );
    let marker = marker_path(tpl);
    let mut tmp_name = marker
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| OsString::from("template.marker"));
    tmp_name.push(".tmp");
    let tmp = marker.with_file_name(tmp_name);
    fs::write(&tmp, body)?;
    fs::rename(&tmp, &marker)
}

fn marker_repo(tpl: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(marker_path(tpl)).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("repo=") {
            return Some(PathBuf::from(rest));
        }
    }
    None
}

/// The template's registered gitdir when it is still live: `git` inside the
/// template resolves an absolute gitdir that exists on disk.  A template
/// whose repository was re-cloned under the same path fails this (its old
/// `.git` file points into the deleted clone) and must be rebuilt.
fn template_alive(tpl: &Path) -> Option<PathBuf> {
    let gitdir = git_out(tpl, &["rev-parse", "--absolute-git-dir"]).ok()?;
    if gitdir.is_empty() {
        return None;
    }
    let path = PathBuf::from(gitdir);
    if path.is_dir() {
        Some(path)
    } else {
        None
    }
}

/// Create the template checkout if absent, or refresh an existing one to
/// `reference`.  Refresh is `reset --hard` + `clean -fdx` restricted to the
/// template directory; the sibling marker records which repository owns it.
pub fn ensure_template(repo_dir: &Path, tpl: &Path, reference: &str) -> Result<TemplateState, String> {
    let info = repo_info(repo_dir)?;
    if let Some(parent) = tpl.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let _lock = TemplateLock::acquire(tpl, true).map_err(|e| format!("template lock: {e}"))?;
    let mut created = !tpl.exists();
    let mut rebuild = false;
    if !created {
        // Never touch a directory we did not create -- but a *crashed
        // creation of our own template* (killed between `git worktree add`
        // and write_marker) or a template whose registered gitdir died with
        // a repo re-clone must self-heal instead of failing forever.
        match marker_repo(tpl) {
            Some(recorded) if recorded == info.common_dir => {
                if template_alive(tpl).is_none() {
                    rebuild = true;
                }
            }
            Some(recorded) => {
                return Err(format!(
                    "{} is a template for {} (this repository is {}); refusing",
                    tpl.display(),
                    recorded.display(),
                    info.common_dir.display()
                ))
            }
            None => {
                // No marker: a crashed creation is registered as a worktree
                // of this repository; a foreign directory is not.
                if worktree_registered(repo_dir, tpl) {
                    rebuild = true;
                } else {
                    return Err(format!(
                        "{} exists but carries no marker {}; refusing to refresh it",
                        tpl.display(),
                        marker_path(tpl).display()
                    ));
                }
            }
        }
    }
    if rebuild {
        // Tear down our own stale template (registration first, then any
        // residue) and recreate it below.
        let args: Vec<OsString> = vec![
            "worktree".into(),
            "remove".into(),
            "--force".into(),
            tpl.as_os_str().to_os_string(),
        ];
        let _ = run_git(repo_dir, &args);
        let _ = fs::remove_dir_all(tpl);
        let _ = git_out(repo_dir, &["worktree", "prune"]);
        created = true;
    }
    if created {
        let tpl_s = tpl.to_string_lossy().into_owned();
        // Template creation/refresh is a one-time full checkout; git's
        // parallel checkout (2.32+) turns the per-file RPC latency of DTFS
        // into in-flight concurrency.  This never applies to the plain
        // control path, which must stay faithful to a bare `git worktree
        // add`.
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8)
            .clamp(1, 32)
            .to_string();
        let add = git_out(
            repo_dir,
            &[
                "-c",
                &format!("checkout.workers={workers}"),
                "worktree",
                "add",
                "--detach",
                "--force",
                &tpl_s,
                reference,
            ],
        );
        if let Err(e) = add {
            // Kill residue so the next run starts from a clean slate.
            let _ = fs::remove_dir_all(tpl);
            let _ = git_out(repo_dir, &["worktree", "prune"]);
            return Err(e.to_string());
        }
        write_marker(tpl, &info.common_dir).map_err(|e| format!("write marker: {e}"))?;
    } else {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8)
            .clamp(1, 32)
            .to_string();
        git_out(
            tpl,
            &[
                "-c",
                "advice.detachedHead=false",
                "-c",
                &format!("checkout.workers={workers}"),
                "reset",
                "--hard",
                reference,
            ],
        )
        .map_err(|e| e.to_string())?;
        // Drop stray/ignored files so the template is a pristine checkout.
        // The marker lives next to the directory, so nothing is excluded.
        let _ = git_out(tpl, &["clean", "-fdxq"]);
    }
    let tip = git_out(tpl, &["rev-parse", "--verify", "HEAD^{commit}"]).map_err(|e| e.to_string())?;
    let (files, bytes) = tree_summary(repo_dir, &tip)?;
    Ok(TemplateState {
        dir: tpl.to_path_buf(),
        tip,
        files,
        bytes,
        created,
    })
}

/// Number of paths and total blob bytes of a tree (git's own accounting).
pub fn tree_summary(repo_dir: &Path, treeish: &str) -> Result<(u64, u64), String> {
    let raw = git_bytes(repo_dir, &["ls-tree", "-r", "-l", "-z", treeish]).map_err(|e| e.to_string())?;
    let mut files = 0u64;
    let mut bytes = 0u64;
    for rec in raw.split(|b| *b == 0) {
        if rec.is_empty() {
            continue;
        }
        files += 1;
        if let Some(idx) = rec.iter().position(|b| *b == b'\t') {
            let meta = &rec[..idx];
            let fields: Vec<&[u8]> = meta.split(|b| *b == b' ').filter(|f| !f.is_empty()).collect();
            if let Some(size) = fields.get(3) {
                if let Ok(n) = std::str::from_utf8(size).unwrap_or("-").parse::<u64>() {
                    bytes += n;
                }
            }
        }
    }
    Ok((files, bytes))
}

// ---------------------------------------------------------------------------
// tree enumeration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Symlink,
    Gitlink,
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub mode: u32,
    pub kind: EntryKind,
    pub oid: String,
    pub rel: PathBuf,
}

impl TreeEntry {
    /// Creation mode passed to `open(2)`, matching git's own checkout
    /// (`0777` when the exec bit is set, else `0666`; the kernel applies the
    /// caller's umask, so the on-disk mode is identical to a plain
    /// `git worktree add` run from the same environment).
    pub fn create_mode(&self) -> u32 {
        if self.mode & 0o111 != 0 {
            0o777
        } else {
            0o666
        }
    }
}

pub fn ls_tree(repo_dir: &Path, treeish: &str) -> Result<Vec<TreeEntry>, String> {
    let raw = git_bytes(repo_dir, &["ls-tree", "-r", "-z", treeish]).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for rec in raw.split(|b| *b == 0) {
        if rec.is_empty() {
            continue;
        }
        let entry = parse_ls_tree_record(rec)
            .ok_or_else(|| format!("unparsable ls-tree record: {:?}", String::from_utf8_lossy(rec)))?;
        out.push(entry);
    }
    Ok(out)
}

fn parse_ls_tree_record(rec: &[u8]) -> Option<TreeEntry> {
    let tab = rec.iter().position(|b| *b == b'\t')?;
    let meta = &rec[..tab];
    let path = &rec[tab + 1..];
    let mut fields = meta.split(|b| *b == b' ');
    let mode = u32::from_str_radix(std::str::from_utf8(fields.next()?).ok()?, 8).ok()?;
    let _ty = fields.next()?;
    let oid = std::str::from_utf8(fields.next()?).ok()?.to_string();
    let kind = match mode {
        0o100644 | 0o100755 => EntryKind::File,
        0o120000 => EntryKind::Symlink,
        0o160000 => EntryKind::Gitlink,
        _ => return None,
    };
    Some(TreeEntry {
        mode,
        kind,
        oid,
        rel: PathBuf::from(OsStr::from_bytes(path)),
    })
}

// ---------------------------------------------------------------------------
// the copy engine
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct CopyOutcome {
    pub cloned: u64,
    /// Files materialised by `copy_file_range(2)` (no reflink, but no
    /// userspace byte copy either: this is the DTFS FUSE path, where the
    /// daemon answers FUSE_COPY_FILE_RANGE with a server-mediated copy).
    pub cfr: u64,
    /// Files materialised by buffered read/write (last-resort fallback).
    pub copied: u64,
    /// clone ioctl errno values seen (the file took a fallback stage).
    pub clone_errnos: Vec<i32>,
    pub symlinks: u64,
    pub gitlinks: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub missing: Vec<PathBuf>,
    pub errors: Vec<(PathBuf, String)>,
}

impl CopyOutcome {
    /// Files that did not get a reflink (copy_file_range or buffered copy).
    pub fn fallback_files(&self) -> u64 {
        self.cfr + self.copied
    }
    pub fn used_reflink(&self) -> bool {
        self.cloned > 0
    }
}

/// Which mechanism materialised one regular file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CopyMethod {
    /// Whole-file `FICLONE` ioctl (DTFS kernel client CLONE: O(1) COW).
    Reflink,
    /// `copy_file_range(2)` (DTFS FUSE daemon answers FUSE_COPY_FILE_RANGE;
    /// also the generic same/cross-superblock kernel copy).
    CopyFileRange,
    /// Buffered read/write in this process.
    Buffered,
}

/// Test hooks that force one stage of the fallback chain to fail, so the
/// chain can be exercised deterministically regardless of what the host
/// filesystem supports. Production always uses `CopyPolicy::default()`.
#[derive(Debug, Default, Clone, Copy)]
struct CopyPolicy {
    /// Pretend the FICLONE ioctl failed with this errno.
    force_clone_errno: Option<i32>,
    /// Pretend `copy_file_range` failed with this errno.
    force_cfr_errno: Option<i32>,
}

fn cstring(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io_err(format!("path contains NUL: {}", p.display())))
}

fn open_no_follow(path: &Path, flags: c_int, mode: u32) -> io::Result<File> {
    let c = cstring(path)?;
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn set_times(fd: RawFd, md: &fs::Metadata) -> io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: md.atime(),
            tv_nsec: md.atime_nsec(),
        },
        libc::timespec {
            tv_sec: md.mtime(),
            tv_nsec: md.mtime_nsec(),
        },
    ];
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn byte_copy(src: &mut File, dst: &mut File) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        dst.write_all(&buf[..n])?;
    }
}

const CLONE_FALLBACK_ERRNOS: &[i32] = &[
    libc::EOPNOTSUPP,
    libc::ENOTTY,
    libc::EXDEV,
    libc::EINVAL,
    libc::EBUSY,
];

/// Errnos that make `copy_file_range(2)` degrade to the buffered copy.
/// ENOSYS: syscall absent (pre-4.5 kernel / seccomp filter). EOPNOTSUPP and
/// ENOTTY: the filesystem (or the FUSE daemon behind it) does not implement
/// the operation. EXDEV: cross-superblock pair an older kernel refuses.
/// EINVAL: unsupported flags/offset shape. Everything else (EACCES, EIO,
/// ENOSPC, ...) is a real I/O failure and must fail the add.
const CFR_FALLBACK_ERRNOS: &[i32] = &[
    libc::ENOSYS,
    libc::EOPNOTSUPP,
    libc::ENOTTY,
    libc::EXDEV,
    libc::EINVAL,
];

/// Upper bound for one `copy_file_range(2)` call (the kernel loops above
/// anyway; this keeps a single call's accounting sane on huge files).
const CFR_MAX_CHUNK: u64 = 1 << 30;

/// Copy `len` bytes with `copy_file_range(2)`, using and advancing the files'
/// current offsets (both are at 0 here: the destination was just created and
/// a failed FICLONE ioctl never touches file offsets). `Ok(Ok(bytes))` is a
/// completed stage (`bytes < len` only when the source shrank underneath us,
/// which the later `status`/`reset --hard` verify-and-heal covers).
/// `Ok(Err(errno))` reports a fallback-eligible errno; real errors are `Err`.
fn copy_file_range_whole(
    src: &mut File,
    dst: &mut File,
    len: u64,
    force_errno: Option<i32>,
) -> io::Result<std::result::Result<u64, i32>> {
    if let Some(errno) = force_errno {
        return Ok(Err(errno));
    }
    let mut done: u64 = 0;
    while done < len {
        let want = (len - done).min(CFR_MAX_CHUNK) as usize;
        let rc = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                std::ptr::null_mut(),
                dst.as_raw_fd(),
                std::ptr::null_mut(),
                want,
                0,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            if CFR_FALLBACK_ERRNOS.contains(&errno) {
                return Ok(Err(errno));
            }
            return Err(err);
        }
        if rc == 0 {
            // EOF: the source is shorter than the metadata said.
            break;
        }
        done += rc as u64;
    }
    Ok(Ok(done))
}

/// Clone one regular file from `src` to `dst` (which must not exist), then
/// pin mode and timestamps.
///
/// Fallback chain: whole-file `FICLONE` (DTFS kernel client CLONE, O(1) COW)
/// -> `copy_file_range(2)` (DTFS FUSE answers FUSE_COPY_FILE_RANGE; generic
/// kernel copy otherwise) -> buffered read/write. Returns the method used,
/// the file length, and the FICLONE errno when the reflink stage was skipped.
fn clone_or_copy_file_with(
    src: &Path,
    dst: &Path,
    perms: u32,
    policy: &CopyPolicy,
) -> io::Result<(CopyMethod, u64, Option<i32>)> {
    let mut sfile = open_no_follow(src, libc::O_RDONLY | libc::O_NOFOLLOW, 0)?;
    let md = sfile.metadata()?;
    if !md.is_file() {
        return Err(io_err(format!("{}: not a regular file", src.display())));
    }
    let len = md.len();
    let mut dfile = open_no_follow(
        dst,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        perms,
    )?;

    // ---- stage 1: whole-file reflink ----------------------------------
    let clone_errno = match policy.force_clone_errno {
        Some(errno) => {
            // The test hook injects the ioctl's observed errno; the fallback
            // decision still goes through the production classifier.
            if !CLONE_FALLBACK_ERRNOS.contains(&errno) {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Some(errno)
        }
        None => {
            let rc = unsafe { libc::ioctl(dfile.as_raw_fd(), FICLONE, sfile.as_raw_fd()) };
            if rc == 0 {
                // The create carried git's base mode and the kernel applied
                // the umask, so no fchmod is needed: on DTFS that would be an
                // extra SETATTR RPC per file.
                set_times(dfile.as_raw_fd(), &md)?;
                return Ok((CopyMethod::Reflink, len, None));
            }
            let err = io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(0);
            if !CLONE_FALLBACK_ERRNOS.contains(&errno) {
                return Err(err);
            }
            Some(errno)
        }
    };

    // ---- stage 2: copy_file_range -------------------------------------
    // On the DTFS FUSE stack FICLONE is ENOTTY (no remap_file_range), but the
    // daemon implements FUSE_COPY_FILE_RANGE, so this stage is the intended
    // fast path there: no userspace byte buffers, one server-mediated copy.
    match copy_file_range_whole(&mut sfile, &mut dfile, len, policy.force_cfr_errno) {
        Ok(Ok(bytes)) => {
            set_times(dfile.as_raw_fd(), &md)?;
            return Ok((CopyMethod::CopyFileRange, bytes, clone_errno));
        }
        Ok(Err(_errno)) => { /* fall through to the buffered copy */ }
        Err(err) => return Err(err),
    }

    // ---- stage 3: buffered copy ---------------------------------------
    // A partial copy_file_range leaves both offsets in step; restart from a
    // clean slate so a mid-way fallback can never duplicate a prefix.
    sfile.rewind()?;
    dfile.set_len(0)?;
    dfile.rewind()?;
    byte_copy(&mut sfile, &mut dfile)?;
    drop(dfile);
    set_meta_by_path(dst, &md)?;
    Ok((CopyMethod::Buffered, len, clone_errno))
}

fn set_meta_by_path(path: &Path, md: &fs::Metadata) -> io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: md.atime(),
            tv_nsec: md.atime_nsec(),
        },
        libc::timespec {
            tv_sec: md.mtime(),
            tv_nsec: md.mtime_nsec(),
        },
    ];
    let c = cstring(path)?;
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn copy_symlink(src: &Path, dst: &Path) -> io::Result<u64> {
    let target = fs::read_link(src)?;
    std::os::unix::fs::symlink(&target, dst)?;
    let len = target.as_os_str().len() as u64;
    // Symlink timestamps are cosmetic for git (entries compare by target
    // string) but cheap to mirror.
    if let Ok(md) = fs::symlink_metadata(src) {
        let times = [
            libc::timespec {
                tv_sec: md.atime(),
                tv_nsec: md.atime_nsec(),
            },
            libc::timespec {
                tv_sec: md.mtime(),
                tv_nsec: md.mtime_nsec(),
            },
        ];
        if let Ok(c) = cstring(dst) {
            unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    c.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                );
            }
        }
    }
    Ok(len)
}

fn depth_of(rel: &Path) -> usize {
    rel.components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count()
}

/// Directories of `entries`, grouped by depth (index `d-1` holds depth-`d`
/// directories, lexicographically ordered inside each level).
///
/// One pass over the tree: the previous shape re-filtered the whole directory
/// set once per depth level (O(depths x dirs) scans on every `worktree add`),
/// which is pure overhead on the big trees the m3/B14 matrices exercise.
fn dirs_by_depth(entries: &[TreeEntry]) -> Vec<Vec<PathBuf>> {
    let mut set = BTreeSet::new();
    for e in entries {
        let mut cur = e.rel.parent();
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            if !set.insert(p.to_path_buf()) {
                // Every ancestor of an already-inserted path was inserted
                // with it.
                break;
            }
            cur = p.parent();
        }
    }
    let mut levels: Vec<Vec<PathBuf>> = Vec::new();
    for dir in set {
        let depth = depth_of(&dir);
        if levels.len() < depth {
            levels.resize(depth, Vec::new());
        }
        levels[depth - 1].push(dir);
    }
    levels
}

enum CopyRecord {
    File {
        method: CopyMethod,
        bytes: u64,
        errno: Option<i32>,
    },
    Symlink {
        bytes: u64,
    },
    Gitlink,
}

/// Template drift is a *missing* source (ENOENT), a symlink loop (ELOOP), or
/// a source whose type changed under us; the follow-up `reset --hard` heals
/// those from the object database.  Everything else -- ENOSPC, EMFILE,
/// EINVAL, ENOTDIR, ... -- is a real I/O failure and must fail the add.
/// Classify on `raw_os_error`, never on the Display string: the old
/// `msg.contains("os error 2")` check also matched "os error 20".."os error
/// 29" and silently downgraded ENOSPC/EMFILE to healable drift.
fn copy_drift(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ELOOP))
        || matches!(err.kind(), io::ErrorKind::NotFound)
        || err.to_string().contains("not a regular file")
}

/// Materialise `entries` (paths relative to the tree root) under `dst_root`,
/// cloning every regular file from `src_root`.  Directory creation and file
/// copies are executed by `jobs` worker threads (each operation is one or
/// more DTFS RPCs, so in-flight parallelism is what bounds wall time).
pub fn copy_tree(
    src_root: &Path,
    dst_root: &Path,
    entries: &[TreeEntry],
    jobs: usize,
) -> (CopyOutcome, f64) {
    copy_tree_with_policy(src_root, dst_root, entries, jobs, &CopyPolicy::default())
}

fn copy_tree_with_policy(
    src_root: &Path,
    dst_root: &Path,
    entries: &[TreeEntry],
    jobs: usize,
    policy: &CopyPolicy,
) -> (CopyOutcome, f64) {
    let jobs = jobs.clamp(1, 256);
    let mut out = CopyOutcome::default();
    fs::create_dir_all(dst_root).ok();

    // -- directories, level by level so children never race parents
    let mkdir_start = Instant::now();
    let levels = dirs_by_depth(entries);
    for level in &levels {
        if level.is_empty() {
            continue;
        }
        let cursor = AtomicUsize::new(0);
        let errs: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..jobs.min(level.len()) {
                s.spawn(|| loop {
                    let i = cursor.fetch_add(1, Ordering::Relaxed);
                    if i >= level.len() {
                        break;
                    }
                    let p = dst_root.join(&level[i]);
                    match fs::create_dir(&p) {
                        Ok(()) => {}
                        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                        Err(e) => errs.lock().unwrap().push((p, e.to_string())),
                    }
                });
            }
        });
        out.dirs += level.len() as u64;
        out.errors.extend(errs.into_inner().unwrap());
    }
    let mkdir_s = mkdir_start.elapsed().as_secs_f64();

    // -- files
    let cursor = AtomicUsize::new(0);
    let results: Mutex<Vec<Result<CopyRecord, (PathBuf, String, bool)>>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..jobs.min(entries.len().max(1)) {
            s.spawn(|| loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                if i >= entries.len() {
                    break;
                }
                let e = &entries[i];
                let src = src_root.join(&e.rel);
                let dst = dst_root.join(&e.rel);
                let rec = match e.kind {
                    EntryKind::File => {
                        match clone_or_copy_file_with(&src, &dst, e.create_mode(), policy) {
                            Ok((method, bytes, errno)) => Ok(CopyRecord::File {
                                method,
                                bytes,
                                errno,
                            }),
                            Err(err) => Err((e.rel.clone(), err.to_string(), copy_drift(&err))),
                        }
                    }
                    EntryKind::Symlink => match copy_symlink(&src, &dst) {
                        Ok(bytes) => Ok(CopyRecord::Symlink { bytes }),
                        Err(err) => Err((e.rel.clone(), err.to_string(), copy_drift(&err))),
                    },
                    EntryKind::Gitlink => match fs::create_dir_all(&dst) {
                        Ok(()) => Ok(CopyRecord::Gitlink),
                        Err(err) => Err((e.rel.clone(), err.to_string(), copy_drift(&err))),
                    },
                };
                results.lock().unwrap().push(rec);
            });
        }
    });
    for rec in results.into_inner().unwrap() {
        match rec {
            Ok(CopyRecord::File {
                method,
                bytes,
                errno,
            }) => {
                match method {
                    CopyMethod::Reflink => out.cloned += 1,
                    CopyMethod::CopyFileRange => out.cfr += 1,
                    CopyMethod::Buffered => out.copied += 1,
                }
                out.bytes += bytes;
                if let Some(e) = errno {
                    out.clone_errnos.push(e);
                }
            }
            Ok(CopyRecord::Symlink { bytes }) => {
                out.symlinks += 1;
                out.bytes += bytes;
            }
            Ok(CopyRecord::Gitlink) => out.gitlinks += 1,
            Err((rel, msg, healable)) => {
                // Missing (or symlink-swapped) sources are template drift the
                // later reset --hard heals; real I/O errors stay fatal.
                if healable {
                    out.missing.push(rel);
                } else {
                    out.errors.push((rel, msg));
                }
            }
        }
    }
    (out, mkdir_s)
}

// ---------------------------------------------------------------------------
// index seeding
// ---------------------------------------------------------------------------

/// Copy the template's index into the new worktree so git does not have to
/// hash every file.  The index mtime is bumped to now: an index older than
/// the entries would make them *racily clean* and force content checks.
///
/// Split indexes (`core.splitIndex=true`) carry the same DIRC magic as a
/// normal index but keep most entries in a sibling `sharedindex.<hash>`; the
/// `link` extension names that file.  A split index copied without its
/// sharedindex leaves every git command in the worktree failing with
/// "index file open failed", so the sibling is copied too -- and when it is
/// missing, seeding is skipped (git then writes a fresh index) instead of
/// planting a broken one.
pub fn seed_index(template_gitdir: &Path, target_gitdir: &Path) -> Result<bool, String> {
    let src = template_gitdir.join("index");
    let bytes = match fs::read(&src) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };
    if bytes.len() < 4 || &bytes[..4] != b"DIRC" {
        return Ok(false);
    }
    let shared = match split_index_link(&bytes) {
        Ok(Some(hash)) => {
            let name = format!("sharedindex.{}", hex_lower(&hash));
            let path = template_gitdir.join(&name);
            if !path.is_file() {
                // A split index whose shared file is gone cannot be seeded.
                return Ok(false);
            }
            Some((name, path))
        }
        Ok(None) => None,
        // Unknown index version/layout: seeding is unsafe.
        Err(()) => return Ok(false),
    };
    if let Some((name, path)) = shared {
        let shared_bytes =
            fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let dst_shared = target_gitdir.join(&name);
        let tmp_shared = target_gitdir.join(format!("{name}.dtfs-git-worktree.tmp"));
        fs::write(&tmp_shared, &shared_bytes)
            .map_err(|e| format!("write {}: {e}", tmp_shared.display()))?;
        fs::rename(&tmp_shared, &dst_shared).map_err(|e| format!("rename sharedindex: {e}"))?;
    }
    let dst = target_gitdir.join("index");
    let tmp = target_gitdir.join("index.dtfs-git-worktree.tmp");
    fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dst).map_err(|e| format!("rename index: {e}"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let times = [
        libc::timespec {
            tv_sec: now.as_secs() as libc::time_t,
            tv_nsec: now.subsec_nanos() as libc::c_long,
        },
        libc::timespec {
            tv_sec: now.as_secs() as libc::time_t,
            tv_nsec: now.subsec_nanos() as libc::c_long,
        },
    ];
    if let Ok(c) = cstring(&dst) {
        unsafe {
            libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
        }
    }
    Ok(true)
}

/// Hash inside the index's `link` extension (split index), if present.
/// `Err(())` means the index version/layout is one this walker does not
/// understand (v4 prefix compression), where seeding must be skipped.
fn split_index_link(bytes: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    if bytes.len() < 12 {
        return Err(());
    }
    let version = u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| ())?);
    if version != 2 && version != 3 {
        return Err(());
    }
    let count = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| ())?) as usize;
    let mut pos = 12usize;
    for _ in 0..count {
        // Fixed part: 62 bytes; then the NUL-terminated name; the whole entry
        // (62 + name + NUL pad) is padded to a multiple of 8 bytes.
        let name_start = pos.checked_add(62).ok_or(())?;
        if name_start > bytes.len() {
            return Err(());
        }
        let nul = bytes[name_start..]
            .iter()
            .position(|b| *b == 0)
            .ok_or(())?;
        // Entry length = 62-byte fixed part + name + NUL, padded up to a
        // multiple of 8 (positions are relative to the entry start).
        let entry_len = (62 + nul + 8) & !7usize;
        let next = pos + entry_len;
        if next > bytes.len() {
            return Err(());
        }
        pos = next;
    }
    // Extensions run until the trailing index checksum: a 20-byte SHA-1 or
    // 32-byte SHA-256 hash of everything before it.  The table does not say
    // which; pick the length whose extension walk lands exactly on the
    // trailer.
    for hash_len in [20usize, 32usize] {
        let end = match bytes.len().checked_sub(hash_len) {
            Some(e) if e >= pos => e,
            _ => continue,
        };
        match walk_extensions(bytes, pos, end) {
            ExtWalk::Link(hash) => return Ok(Some(hash)),
            ExtWalk::Clean => return Ok(None),
            ExtWalk::Malformed => continue,
        }
    }
    Err(())
}

enum ExtWalk {
    Link(Vec<u8>),
    /// The extension table landed exactly on the trailer: this hash length is
    /// the right one and no `link` extension exists.
    Clean,
    Malformed,
}

fn walk_extensions(bytes: &[u8], mut pos: usize, end: usize) -> ExtWalk {
    while pos + 8 <= end {
        let sig = &bytes[pos..pos + 4];
        let size = u32::from_be_bytes(bytes[pos + 4..pos + 8].try_into().unwrap_or([0; 4]))
            as usize;
        let payload_start = pos + 8;
        let payload_end = match payload_start.checked_add(size) {
            Some(p) if p <= end => p,
            _ => return ExtWalk::Malformed,
        };
        if sig == b"link" {
            return ExtWalk::Link(bytes[payload_start..payload_end].to_vec());
        }
        pos = payload_end;
    }
    if pos == end {
        ExtWalk::Clean
    } else {
        ExtWalk::Malformed
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Relaxed stat matching for this worktree only.  `checkStat=minimal` ignores
/// device/inode/uid/gid and `trustctime=false` ignores ctime, so a cloned file
/// matches its index entry by mtime+size alone; without this every `git
/// status` in the new worktree would read and hash the whole checkout once.
pub fn persist_stat_config(repo_dir: &Path, target: &Path) -> Result<(), String> {
    git_status_ok(repo_dir, &["config", "extensions.worktreeConfig", "true"]);
    for (k, v) in [
        ("core.checkStat", "minimal"),
        ("core.trustctime", "false"),
    ] {
        if !git_status_ok(target, &["config", "--worktree", k, v]) {
            return Err(format!("git config --worktree {k} {v} failed"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// add
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AddOptions {
    pub repo: PathBuf,
    pub path: PathBuf,
    pub reference: Option<String>,
    pub template: Option<PathBuf>,
    pub branch: Option<String>,
    pub jobs: usize,
    pub fsck: bool,
    pub ensure_template: bool,
    pub plain: bool,
    pub persist_stat: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddMode {
    TemplateReflink,
    Plain,
}

impl AddMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AddMode::TemplateReflink => "template-reflink",
            AddMode::Plain => "plain",
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Timings {
    pub metadata_s: f64,
    pub mkdir_s: f64,
    pub copy_s: f64,
    pub index_s: f64,
    pub fixup_s: f64,
    pub verify_s: f64,
    pub fsck_s: f64,
    pub total_s: f64,
}

#[derive(Debug)]
pub struct AddReport {
    pub mode: AddMode,
    pub fallback_reason: Option<String>,
    pub note: Option<String>,
    pub path: PathBuf,
    pub reference: String,
    pub tip: String,
    pub template_tip: Option<String>,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub gitlinks: u64,
    pub bytes: u64,
    pub cloned: u64,
    /// Files copied with `copy_file_range(2)` (fallback stage 2).
    pub cfr: u64,
    pub copied: u64,
    pub clone_errnos: Vec<i32>,
    pub missing: u64,
    pub index_seeded: bool,
    pub healed: bool,
    pub fsck_ok: Option<bool>,
    pub timings: Timings,
}

fn resolve_commit(repo: &Path, reference: &str) -> Result<String, String> {
    git_out(repo, &["rev-parse", "--verify", &format!("{reference}^{{commit}}")])
        .map_err(|e| format!("cannot resolve {reference}: {e}"))
}

fn same_device(a: &Path, b: &Path) -> Option<bool> {
    // The target's parent often does not exist yet (`git worktree add`
    // creates leading directories), so resolve each side through its nearest
    // existing ancestor; a missing parent would otherwise skip the
    // cross-filesystem plain fallback entirely.
    let da = device_of_nearest(a)?;
    let db = device_of_nearest(b)?;
    Some(da == db)
}

fn device_of_nearest(path: &Path) -> Option<u64> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() {
            return None;
        }
        if let Ok(md) = fs::metadata(p) {
            return Some(md.dev());
        }
        cur = p.parent();
    }
    None
}

fn worktree_add_args(opts: &AddOptions, no_checkout: bool, commit: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["worktree".into(), "add".into()];
    if no_checkout {
        args.push("--no-checkout".into());
    }
    match &opts.branch {
        Some(b) => {
            args.push("-b".into());
            args.push(b.into());
        }
        None => args.push("--detach".into()),
    }
    args.push(opts.path.clone().into_os_string());
    args.push(commit.into());
    args
}

fn run_worktree_add(opts: &AddOptions, no_checkout: bool, commit: &str) -> Result<(), String> {
    let args = worktree_add_args(opts, no_checkout, commit);
    run_git(&opts.repo, &args).map_err(|e| e.to_string())?;
    Ok(())
}

/// Undo `git worktree add` when a later fast-path step fails (A3-23): a
/// registered, half-populated worktree blocks a retry of the identical
/// command (`already exists`), and a `-b` branch outlives the failure
/// (`a branch named ... already exists`).  Disarmed on success.
struct AddRegistration<'a> {
    repo: &'a Path,
    path: &'a Path,
    branch: Option<&'a str>,
    armed: bool,
}

impl Drop for AddRegistration<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let args: Vec<OsString> = vec![
            "worktree".into(),
            "remove".into(),
            "--force".into(),
            self.path.as_os_str().to_os_string(),
        ];
        let _ = run_git(self.repo, &args);
        if let Some(branch) = self.branch {
            let args: Vec<OsString> = vec!["branch".into(), "-D".into(), branch.into()];
            let _ = run_git(self.repo, &args);
        }
        let args: Vec<OsString> = vec!["worktree".into(), "prune".into()];
        let _ = run_git(self.repo, &args);
    }
}

fn worktree_gitdir(worktree: &Path) -> Result<PathBuf, String> {
    git_out(worktree, &["rev-parse", "--absolute-git-dir"])
        .map(PathBuf::from)
        .map_err(|e| e.to_string())
}

fn status_porcelain(worktree: &Path, relaxed: bool) -> Result<String, String> {
    let res = if relaxed {
        git_out_relaxed(worktree, &["status", "--porcelain"])
    } else {
        git_out(worktree, &["status", "--porcelain"])
    };
    res.map_err(|e| e.to_string())
}

fn reset_hard(worktree: &Path, reference: &str, relaxed: bool) -> Result<(), String> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(1, 32)
        .to_string();
    let workers_cfg = format!("checkout.workers={workers}");
    let mut full: Vec<&str> = Vec::new();
    if relaxed {
        full.extend_from_slice(&["-c", "core.checkStat=minimal", "-c", "core.trustctime=false"]);
    }
    full.extend_from_slice(&["-c", &workers_cfg, "reset", "--hard", reference]);
    let res = git_out(worktree, &full);
    res.map(|_| ()).map_err(|e| e.to_string())
}

pub fn add_worktree(opts: &AddOptions) -> Result<AddReport, String> {
    let started = Instant::now();
    let mut t = Timings::default();
    let info = repo_info(&opts.repo)?;
    let reference = opts.reference.clone().unwrap_or_else(|| "HEAD".to_string());
    let tip = resolve_commit(&opts.repo, &reference)?;
    let template_dir = opts
        .template
        .clone()
        .unwrap_or_else(|| info.default_template.clone());

    // ---- decide the mode -------------------------------------------------
    let mut fallback_reason: Option<String> = None;
    let mut note: Option<String> = None;
    let mut mode = AddMode::TemplateReflink;
    if opts.plain {
        mode = AddMode::Plain;
        note = Some("--plain requested".into());
    }
    if mode == AddMode::TemplateReflink {
        let mut check = inspect_template(&template_dir);
        if !check.usable && opts.ensure_template {
            match ensure_template(&opts.repo, &template_dir, &reference) {
                Ok(_) => check = inspect_template(&template_dir),
                Err(e) => check.reason = Some(format!("ensure failed: {e}")),
            }
        }
        if !check.usable {
            mode = AddMode::Plain;
            fallback_reason = check.reason.clone();
            note = Some(format!(
                "template unusable ({}); falling back to a plain checkout",
                check.reason.unwrap_or_else(|| "unknown".into())
            ));
        } else if let Some(false) = same_device(&template_dir, opts.path.parent().unwrap_or(Path::new("."))) {
            mode = AddMode::Plain;
            fallback_reason = Some("template and target on different filesystems".into());
            note = Some(
                "template lives on a different filesystem than the target; reflink is impossible, \
                 falling back to a plain checkout"
                    .into(),
            );
        }
    }

    // ---- metadata phase --------------------------------------------------
    let meta_start = Instant::now();
    run_worktree_add(opts, mode == AddMode::TemplateReflink, &tip)?;
    t.metadata_s = meta_start.elapsed().as_secs_f64();
    // Registration succeeded; every later failure must undo it (A3-23).
    let mut registration = AddRegistration {
        repo: &opts.repo,
        path: &opts.path,
        branch: opts.branch.as_deref(),
        armed: true,
    };

    if mode == AddMode::Plain {
        let mut report = AddReport {
            mode,
            fallback_reason,
            note,
            path: opts.path.clone(),
            reference,
            tip,
            template_tip: None,
            files: 0,
            dirs: 0,
            symlinks: 0,
            gitlinks: 0,
            bytes: 0,
            cloned: 0,
            cfr: 0,
            copied: 0,
            clone_errnos: Vec::new(),
            missing: 0,
            index_seeded: false,
            healed: false,
            fsck_ok: None,
            timings: Timings::default(),
        };
        if opts.fsck {
            let f = Instant::now();
            report.fsck_ok = Some(git_status_ok(&opts.path, &["fsck", "--no-progress"]));
            report.timings.fsck_s = f.elapsed().as_secs_f64();
        }
        t.total_s = started.elapsed().as_secs_f64();
        report.timings = Timings {
            total_s: t.total_s,
            ..report.timings
        };
        registration.armed = false;
        return Ok(report);
    }

    // ---- fast path -------------------------------------------------------
    let tpl_lock = TemplateLock::acquire(&template_dir, false)
        .map_err(|e| format!("template lock: {e}"))?;
    let tpl = inspect_template(&template_dir);
    let tpl_tip = tpl.tip.ok_or_else(|| "template disappeared mid-flight".to_string())?;
    let tpl_gitdir = tpl.gitdir.ok_or_else(|| "template gitdir vanished".to_string())?;

    if opts.persist_stat {
        persist_stat_config(&opts.repo, &opts.path)?;
    }

    let entries = ls_tree(&opts.repo, &tpl_tip)?;
    let copy_start = Instant::now();
    let (mut outcome, mkdir_s) = copy_tree(&template_dir, &opts.path, &entries, opts.jobs);
    let copy_total = copy_start.elapsed().as_secs_f64();
    t.mkdir_s = mkdir_s;
    t.copy_s = copy_total - mkdir_s;

    let tgt_gitdir = worktree_gitdir(&opts.path)?;
    let index_start = Instant::now();
    let index_seeded = match seed_index(&tpl_gitdir, &tgt_gitdir) {
        Ok(v) => v,
        Err(e) => {
            outcome.errors.push((PathBuf::from("<index>"), e));
            false
        }
    };
    t.index_s = index_start.elapsed().as_secs_f64();

    drop(tpl_lock); // template reads are done; fixup no longer needs it

    let relaxed = !opts.persist_stat;
    let fixup_start = Instant::now();
    let mut healed = false;
    // Reset to the commit resolved against --repo, never to the raw user
    // revision expression: per-worktree syntax like HEAD@{1} resolves
    // differently (or not at all) inside the fresh worktree, and a branch
    // that advances mid-copy would check out a commit other than the one
    // reported as `tip`.
    if tpl_tip != tip {
        reset_hard(&opts.path, &tip, relaxed)?;
    }
    t.fixup_s = fixup_start.elapsed().as_secs_f64();

    let verify_start = Instant::now();
    let mut dirty = status_porcelain(&opts.path, relaxed)?;
    if !dirty.is_empty() {
        // Template drift (or a stale template index): rebuild differences from
        // the object database; correctness trumps the fast path.
        healed = true;
        reset_hard(&opts.path, &tip, relaxed)?;
        dirty = status_porcelain(&opts.path, relaxed)?;
        if !dirty.is_empty() {
            let lines: Vec<&str> = dirty.lines().take(8).collect();
            return Err(format!(
                "worktree not clean after self-heal ({} entries, first: {})",
                dirty.lines().count(),
                lines.join(" | ")
            ));
        }
    }
    t.verify_s = verify_start.elapsed().as_secs_f64();

    let mut fsck_ok = None;
    if opts.fsck {
        let f = Instant::now();
        fsck_ok = Some(git_status_ok(&opts.path, &["fsck", "--no-progress"]));
        t.fsck_s = f.elapsed().as_secs_f64();
    }

    if !outcome.errors.is_empty() {
        let (p, e) = &outcome.errors[0];
        return Err(format!(
            "{} file(s) failed to copy; first: {}: {}",
            outcome.errors.len(),
            p.display(),
            e
        ));
    }

    t.total_s = started.elapsed().as_secs_f64();
    registration.armed = false;
    Ok(AddReport {
        mode,
        fallback_reason,
        note,
        path: opts.path.clone(),
        reference,
        tip,
        template_tip: Some(tpl_tip),
        files: entries.len() as u64,
        dirs: outcome.dirs,
        symlinks: outcome.symlinks,
        gitlinks: outcome.gitlinks,
        bytes: outcome.bytes,
        cloned: outcome.cloned,
        cfr: outcome.cfr,
        copied: outcome.copied,
        clone_errnos: outcome.clone_errnos,
        missing: outcome.missing.len() as u64,
        index_seeded,
        healed,
        fsck_ok,
        timings: t,
    })
}

// ---------------------------------------------------------------------------
// remove (parallel teardown, for CI cleanup and benchmarks)
// ---------------------------------------------------------------------------

pub fn remove_worktree(repo: &Path, path: &Path, jobs: usize) -> Result<(), String> {
    let jobs = jobs.clamp(1, 256);
    if !path.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    // Safety (A3-6): the recursive teardown below must never touch a main
    // worktree or an arbitrary directory.  A linked worktree is exactly a
    // registered `git worktree` whose root `.git` is a *file*; a `.git`
    // directory means the repo root itself, and deleting its contents would
    // destroy the object database.
    let target = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let repo_abs = fs::canonicalize(repo).map_err(|e| format!("{}: {e}", repo.display()))?;
    if target == repo_abs || repo_abs.starts_with(&target) {
        return Err(format!(
            "refusing to remove {}: it is the repository root (or an ancestor of {})",
            path.display(),
            repo.display()
        ));
    }
    match fs::symlink_metadata(target.join(".git")) {
        Ok(md) if md.is_file() => {}
        Ok(_) => {
            return Err(format!(
                "refusing to remove {}: .git is a directory (main worktree or bare repository); \
                 only linked worktrees are removable",
                path.display()
            ))
        }
        Err(_) => {
            return Err(format!(
                "refusing to remove {}: no .git entry (not a git worktree)",
                path.display()
            ))
        }
    }
    if !worktree_registered(repo, &target) {
        return Err(format!(
            "refusing to remove {}: not a registered worktree of {}",
            path.display(),
            repo.display()
        ));
    }
    // Gather every entry (files, symlinks, gitlink dirs).
    let mut files: Vec<PathBuf> = Vec::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                dirs.push(p.clone());
                stack.push(p);
            } else if p.file_name().map(|n| n == OsStr::new(".git")).unwrap_or(false) && p == path.join(".git") {
                // keep the gitdir link for git itself; it disappears with the dir
                files.push(p);
            } else {
                files.push(p);
            }
        }
    }
    let cursor = AtomicUsize::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..jobs.min(files.len().max(1)) {
            s.spawn(|| loop {
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                if i >= files.len() {
                    break;
                }
                if let Err(e) = fs::remove_file(&files[i]) {
                    let mut slot = first_err.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("{}: {e}", files[i].display()));
                    }
                }
            });
        }
    });
    dirs.sort_by_key(|d| std::cmp::Reverse(depth_of(d)));
    for d in &dirs {
        let _ = fs::remove_dir(d);
    }
    let _ = fs::remove_dir(path);
    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }
    // Metadata cleanup; the directory itself is gone.
    git_out(repo, &["worktree", "prune"]).map_err(|e| e.to_string())?;
    Ok(())
}

/// Is `worktree` (canonical) listed by `git -C repo worktree list`?  Used by
/// the remove guard: only linked worktrees this repository registered may be
/// recursively deleted.
fn worktree_registered(repo: &Path, worktree: &Path) -> bool {
    let out = match git_out(repo, &["worktree", "list", "--porcelain"]) {
        Ok(o) => o,
        Err(_) => return false,
    };
    out.lines()
        .filter_map(|l| l.strip_prefix("worktree "))
        .any(|p| {
            fs::canonicalize(p)
                .map(|c| c == worktree)
                .unwrap_or(false)
        })
}

// ---------------------------------------------------------------------------
// helpers for CLI output
// ---------------------------------------------------------------------------

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    fn sh(cmd: &str, dir: &Path) {
        let st = Command::new("bash")
            .arg("-c")
            .arg(cmd)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(st.success(), "command failed: {cmd}");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "dtfs-gitworktree-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn make_repo(root: &Path) {
        fs::create_dir_all(root).unwrap();
        sh("git init -q -b main", root);
        sh("git config user.email t@t && git config user.name t", root);
        sh("mkdir -p a/b c", root);
        sh("for i in $(seq 1 50); do echo \"file $i\" > a/b/f$i.txt; done", root);
        sh("printf '#!/bin/sh\\necho hi\\n' > c/run.sh && chmod +x c/run.sh", root);
        sh("ln -s a/b/f1.txt link1", root);
        sh(": > empty.txt", root);
        sh("git add -A && git commit -qm one", root);
        sh("git checkout -qb feature && echo v2 >> a/b/f1.txt && git rm -q c/run.sh && mkdir -p c && echo new > c/new.txt && git add -A && git commit -qm two && git checkout -q main", root);
    }

    #[test]
    fn default_template_is_sibling_of_repo() {
        let dir = temp_dir("tplloc");
        let repo = dir.join("repo");
        make_repo(&repo);
        let info = repo_info(&repo).unwrap();
        assert_eq!(info.default_template, dir.join(".repo.dtfs-git-template"));
        // and it must be outside the repository worktree
        assert!(!info.default_template.starts_with(&repo));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_ls_tree() {
        let rec = b"100755 blob 0123456789012345678901234567890123456789\tc/run.sh";
        let e = parse_ls_tree_record(rec).unwrap();
        assert_eq!(e.kind, EntryKind::File);
        assert_eq!(e.create_mode(), 0o777);
        assert_eq!(e.rel, PathBuf::from("c/run.sh"));
        let rec = b"120000 blob 0123456789012345678901234567890123456789\tlink1";
        assert_eq!(parse_ls_tree_record(rec).unwrap().kind, EntryKind::Symlink);
        let rec = b"160000 commit 0123456789012345678901234567890123456789\tsub";
        assert_eq!(parse_ls_tree_record(rec).unwrap().kind, EntryKind::Gitlink);
        assert!(parse_ls_tree_record(b"garbage").is_none());
    }

    #[test]
    fn dirs_are_grouped_by_depth_in_one_pass() {
        let entry = |rel: &str| TreeEntry {
            mode: 0o100644,
            kind: EntryKind::File,
            oid: "0".repeat(40),
            rel: PathBuf::from(rel),
        };
        let entries = vec![
            entry("a/b/c/f1"),
            entry("a/b/f2"),
            entry("a/f3"),
            entry("x/f4"),
            entry("a/b/c/d/f5"),
            entry("top"),
        ];
        let levels = dirs_by_depth(&entries);
        assert_eq!(
            levels,
            vec![
                vec![PathBuf::from("a"), PathBuf::from("x")],
                vec![PathBuf::from("a/b")],
                vec![PathBuf::from("a/b/c")],
                vec![PathBuf::from("a/b/c/d")],
            ]
        );
        // Each ancestor appears exactly once even though every file revisits
        // it (the set short-circuits at the first already-present path).
        let total: usize = levels.iter().map(Vec::len).sum();
        assert_eq!(total, 5);
        // Empty tree: no levels at all.
        assert!(dirs_by_depth(&[]).is_empty());
    }

    #[test]
    fn tree_summary_counts_and_bytes() {
        let dir = temp_dir("summary");
        make_repo(&dir);
        // template creation needs a second worktree; use repo itself
        let (files, bytes) = tree_summary(&dir, "HEAD").unwrap();
        assert_eq!(files, 53); // 50 files + run.sh + symlink + empty
        assert!(bytes > 50);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn full_flow_template_and_plain_match() {
        let dir = temp_dir("flow");
        let repo = dir.join("repo");
        make_repo(&repo);

        // template at main, then a fast-path worktree at main (no diff) and at
        // feature (small diff).
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        let wt_main = dir.join("wt-main");
        let wt_feat = dir.join("wt-feat");
        let mk = |path: PathBuf, reference: &str| AddOptions {
            repo: repo.clone(),
            path,
            reference: Some(reference.into()),
            template: Some(tpl.clone()),
            branch: None,
            jobs: 4,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: true,
        };
        let r1 = add_worktree(&mk(wt_main.clone(), "main")).unwrap();
        assert_eq!(r1.mode, AddMode::TemplateReflink);
        assert!(r1.index_seeded);
        assert_eq!(r1.files, 53);
        assert_eq!(r1.missing, 0);
        let r2 = add_worktree(&mk(wt_feat.clone(), "feature")).unwrap();
        assert_eq!(r2.mode, AddMode::TemplateReflink);
        assert!(r2.missing <= 1); // c/new.txt missing from template -> healed

        // content equality against a plain checkout of the same refs
        let plain = dir.join("plain-feat");
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["worktree", "add", "--detach"])
            .arg(&plain)
            .arg("feature")
            .status()
            .unwrap();
        assert!(st.success());
        let walk = |root: &Path| {
            let mut map = std::collections::BTreeMap::new();
            let mut stack = vec![root.to_path_buf()];
            while let Some(d) = stack.pop() {
                for ent in fs::read_dir(&d).unwrap().flatten() {
                    let p = ent.path();
                    if p.file_name().map(|n| n == OsStr::new(".git")).unwrap_or(false) {
                        continue;
                    }
                    let ft = ent.file_type().unwrap();
                    let rel = p.strip_prefix(root).unwrap().to_path_buf();
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_symlink() {
                        map.insert(rel, format!("link:{}", fs::read_link(&p).unwrap().display()));
                    } else {
                        let data = fs::read(&p).unwrap();
                        let mode = p.metadata().unwrap().permissions().mode() & 0o111;
                        map.insert(rel, format!("file:{mode:o}:{:x}", simple_hash(&data)));
                    }
                }
            }
            map
        };
        let a = walk(&wt_feat);
        let b = walk(&plain);
        assert_eq!(a, b, "fast-path tree differs from plain checkout");

        // same-ref add must be clean and (with persist_stat) also remain fast
        // under a default-config status call made by the user afterwards:
        // status simply must be empty either way.
        for wt in [&wt_main, &wt_feat] {
            let out = git_out(wt, &["status", "--porcelain"]).unwrap();
            assert!(out.is_empty(), "{:?}", out);
            assert!(git_status_ok(wt, &["fsck", "--no-progress"]));
        }

        // modify a file after the fact; git must notice (COW semantics rely on
        // ordinary write paths, not on the relaxed stat trick hiding edits).
        fs::write(wt_main.join("a/b/f1.txt"), "edited\n").unwrap();
        let st = git_out(&wt_main, &["status", "--porcelain"]).unwrap();
        assert!(st.contains("a/b/f1.txt"), "edit not detected: {st:?}");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn plain_fallback_when_template_missing() {
        let dir = temp_dir("fallback");
        let repo = dir.join("repo");
        make_repo(&repo);
        let wt = dir.join("wt");
        let opts = AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(dir.join("absent")),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        };
        let r = add_worktree(&opts).unwrap();
        assert_eq!(r.mode, AddMode::Plain);
        assert!(r.note.unwrap().contains("falling back"));
        assert_eq!(git_out(&wt, &["status", "--porcelain"]).unwrap(), "");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stale_template_is_healed() {
        let dir = temp_dir("heal");
        let repo = dir.join("repo");
        make_repo(&repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        // corrupt the template after ensure: modify a tracked file in place
        fs::write(tpl.join("a/b/f2.txt"), "tampered\n").unwrap();
        let wt = dir.join("wt");
        let r = add_worktree(&AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(tpl.clone()),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: true,
        })
        .unwrap();
        assert!(r.healed, "expected self-heal");
        assert_eq!(
            fs::read_to_string(wt.join("a/b/f2.txt")).unwrap(),
            "file 2\n"
        );
        assert_eq!(git_out(&wt, &["status", "--porcelain"]).unwrap(), "");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refresh_keeps_marker_and_cleanliness() {
        let dir = temp_dir("refresh");
        let repo = dir.join("repo");
        make_repo(&repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        // stray file in the template must be cleaned, marker preserved
        fs::write(tpl.join("stray.txt"), "junk").unwrap();
        let st = ensure_template(&repo, &tpl, "main").unwrap();
        assert!(!st.created);
        assert!(marker_path(&tpl).is_file(), "marker lost on refresh");
        assert!(!tpl.join("stray.txt").exists(), "clean -fdx did not run");
        assert_eq!(git_out(&tpl, &["status", "--porcelain"]).unwrap(), "");
        // and the refreshed template is still usable by add
        let wt = dir.join("wt");
        let r = add_worktree(&AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(tpl.clone()),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        })
        .unwrap();
        assert_eq!(r.mode, AddMode::TemplateReflink);
        assert!(!r.healed);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn remove_cleans_up() {
        let dir = temp_dir("remove");
        let repo = dir.join("repo");
        make_repo(&repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        let wt = dir.join("wt");
        add_worktree(&AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(tpl),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        })
        .unwrap();
        remove_worktree(&repo, &wt, 4).unwrap();
        assert!(!wt.exists());
        let list = git_out(&repo, &["worktree", "list"]).unwrap();
        assert!(!list.contains("wt\n"), "worktree record still present: {list}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn remove_refuses_repo_root_main_worktree_and_foreign_dirs() {
        let dir = temp_dir("removeguard");
        let repo = dir.join("repo");
        make_repo(&repo);
        // The repository root: .git is a directory and it IS the repo.
        let err = remove_worktree(&repo, &repo, 2).unwrap_err();
        assert!(err.contains("repository root"), "{err}");
        // A main-worktree-shaped directory (has a .git DIRECTORY).
        let main_like = dir.join("mainlike");
        fs::create_dir_all(main_like.join(".git")).unwrap();
        let err = remove_worktree(&repo, &main_like, 2).unwrap_err();
        assert!(err.contains(".git is a directory"), "{err}");
        // A linked worktree registered to a DIFFERENT repository.
        let other = dir.join("other");
        make_repo(&other);
        sh("git worktree add --detach ../fw main", &other);
        let foreign_wt = dir.join("fw");
        let err = remove_worktree(&repo, &foreign_wt, 2).unwrap_err();
        assert!(err.contains("not a registered worktree"), "{err}");
        assert!(foreign_wt.join(".git").is_file(), "foreign worktree was deleted");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn add_failure_rolls_back_registration_and_branch() {
        let dir = temp_dir("rollback");
        let repo = dir.join("repo");
        make_repo(&repo);
        // A template from another repository: its tip is absent here, so the
        // fast path fails right after `git worktree add` registered the new
        // worktree.
        let other = dir.join("other");
        fs::create_dir_all(&other).unwrap();
        sh("git init -q -b main", &other);
        sh("git config user.email t@t && git config user.name t", &other);
        sh("echo foreign > f.txt && git add -A && git commit -qm foreign", &other);
        let foreign_tpl = dir.join("tpl-foreign");
        ensure_template(&other, &foreign_tpl, "main").unwrap();
        let wt = dir.join("wt");
        let mk = |template: PathBuf| AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(template),
            branch: Some("a3b".into()),
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        };
        add_worktree(&mk(foreign_tpl)).unwrap_err();
        // Rolled back: no registration, no directory, no stray branch.
        let list = git_out(&repo, &["worktree", "list"]).unwrap();
        assert!(!list.contains("wt"), "registration survived: {list}");
        assert!(!wt.exists(), "worktree directory survived");
        let br = git_out(&repo, &["branch", "--list", "a3b"]).unwrap();
        assert!(br.trim().is_empty(), "branch survived: {br:?}");
        // The identical retry with a same-repo template now succeeds.
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        add_worktree(&mk(tpl)).unwrap();
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn template_self_heals_crash_residue_and_reclone() {
        let dir = temp_dir("heal");
        let repo = dir.join("repo");
        make_repo(&repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        // Crash residue: creation was killed before the marker was written.
        fs::remove_file(marker_path(&tpl)).unwrap();
        ensure_template(&repo, &tpl, "main").unwrap();
        assert!(marker_path(&tpl).is_file(), "marker not restored");
        // Repo rm -rf + re-clone at the same path: the template's registered
        // gitdir is dead and the template must be rebuilt, not refused.
        fs::remove_dir_all(&repo).unwrap();
        make_repo(&repo);
        ensure_template(&repo, &tpl, "main").unwrap();
        assert!(marker_path(&tpl).is_file());
        // A foreign directory is still refused and left untouched.
        let foreign = dir.join("foreign");
        fs::create_dir_all(&foreign).unwrap();
        fs::write(foreign.join("keep"), b"x").unwrap();
        let err = ensure_template(&repo, &foreign, "main").unwrap_err();
        assert!(err.contains("no marker"), "{err}");
        assert!(foreign.join("keep").exists(), "foreign directory modified");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn add_with_reflog_reference_uses_resolved_tip() {
        let dir = temp_dir("reflogref");
        let repo = dir.join("repo");
        make_repo(&repo);
        sh("echo more >> a/b/f1.txt && git add -A && git commit -qm two", &repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        let wt = dir.join("wt");
        let report = add_worktree(&AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("HEAD@{1}".into()),
            template: Some(tpl),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        })
        .unwrap();
        // The fixup must reset to the commit resolved against --repo; the old
        // code re-resolved HEAD@{1} inside the fresh worktree and failed.
        let head = git_out(&wt, &["rev-parse", "HEAD"]).unwrap();
        assert_eq!(head, report.tip);
        let st = git_out(&wt, &["status", "--porcelain"]).unwrap();
        assert!(st.is_empty(), "{st:?}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn split_index_template_copies_shared_index() {
        let dir = temp_dir("splitidx");
        let repo = dir.join("repo");
        make_repo(&repo);
        sh("git config core.splitIndex true", &repo);
        sh("git update-index --split-index", &repo);
        let tpl = dir.join("tpl");
        ensure_template(&repo, &tpl, "main").unwrap();
        let tpl_gitdir = template_alive(&tpl).unwrap();
        let idx = fs::read(tpl_gitdir.join("index")).unwrap();
        assert!(
            split_index_link(&idx).unwrap().is_some(),
            "fixture template is not a split index"
        );
        let wt = dir.join("wt");
        add_worktree(&AddOptions {
            repo: repo.clone(),
            path: wt.clone(),
            reference: Some("main".into()),
            template: Some(tpl),
            branch: None,
            jobs: 2,
            fsck: false,
            ensure_template: false,
            plain: false,
            persist_stat: false,
        })
        .unwrap();
        // The old code copied the split index without sharedindex and every
        // git command died with "index file open failed".
        let st = git_out(&wt, &["status", "--porcelain"]).unwrap();
        assert!(st.is_empty(), "{st:?}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn copy_drift_classifies_by_errno_only() {
        assert!(copy_drift(&io::Error::from_raw_os_error(libc::ENOENT)));
        assert!(copy_drift(&io::Error::from_raw_os_error(libc::ELOOP)));
        assert!(!copy_drift(&io::Error::from_raw_os_error(libc::ENOSPC)));
        assert!(!copy_drift(&io::Error::from_raw_os_error(libc::EMFILE)));
        assert!(!copy_drift(&io::Error::from_raw_os_error(libc::EINVAL)));
        assert!(!copy_drift(&io::Error::from_raw_os_error(libc::ENOTDIR)));
        assert!(copy_drift(&io_err("x: not a regular file")));
    }

    #[test]
    fn same_device_resolves_missing_parents() {
        let dir = temp_dir("samefile");
        let deep = dir.join("a/b/c");
        // Neither a nor a/b exists yet; the nearest ancestor is dir itself.
        let root_dev = fs::metadata(&dir).unwrap().dev();
        assert_eq!(device_of_nearest(&deep), Some(root_dev));
        assert_eq!(same_device(&dir, &deep), Some(true));
        fs::remove_dir_all(&dir).ok();
    }

    // tiny fnv-ish hash so the content comparison does not need sha2
    fn simple_hash(data: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in data {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    // -- copy_file_range fallback chain --------------------------------

    fn chain_src(dir: &Path) -> PathBuf {
        // > CFR_MAX_CHUNK is not needed; make it multi-buffer anyway so the
        // chain loops at least once in the buffered stage.
        let src = dir.join("chain-src.bin");
        let mut data = vec![0u8; (COPY_BUF + 4096) + 12345];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        fs::write(&src, &data).unwrap();
        src
    }

    fn assert_same_bytes(src: &Path, dst: &Path) {
        let a = fs::read(src).unwrap();
        let b = fs::read(dst).unwrap();
        assert_eq!(a.len(), b.len(), "length differs for {}", dst.display());
        assert!(a == b, "content differs for {}", dst.display());
    }

    #[test]
    fn copy_chain_forced_stages_are_byte_identical() {
        let dir = temp_dir("chain");
        let src = chain_src(&dir);
        let md = fs::metadata(&src).unwrap();
        let cases: [(&str, CopyPolicy); 4] = [
            ("default", CopyPolicy::default()),
            (
                "reflink-fails",
                CopyPolicy {
                    force_clone_errno: Some(libc::EOPNOTSUPP),
                    force_cfr_errno: None,
                },
            ),
            (
                "fuse-reflink-fails",
                CopyPolicy {
                    force_clone_errno: Some(libc::ENOTTY),
                    force_cfr_errno: None,
                },
            ),
            (
                "both-fail",
                CopyPolicy {
                    force_clone_errno: Some(libc::EOPNOTSUPP),
                    force_cfr_errno: Some(libc::EXDEV),
                },
            ),
        ];
        for (tag, policy) in cases {
            let dst = dir.join(format!("chain-dst-{tag}.bin"));
            let (method, len, errno) =
                clone_or_copy_file_with(&src, &dst, 0o644, &policy)
                    .unwrap_or_else(|e| panic!("{tag}: {e}"));
            assert_eq!(len, md.len(), "{tag}");
            assert_same_bytes(&src, &dst);
            // The chain pins the source mtime exactly (ns) regardless of the
            // stage that produced the bytes.
            let dmd = fs::metadata(&dst).unwrap();
            assert_eq!(dmd.mtime(), md.mtime(), "{tag}: mtime sec");
            assert_eq!(dmd.mtime_nsec(), md.mtime_nsec(), "{tag}: mtime ns");
            match policy.force_clone_errno {
                Some(forced) => {
                    assert_ne!(method, CopyMethod::Reflink, "{tag}");
                    assert_eq!(errno, Some(forced), "{tag}: FICLONE errno reported");
                }
                None if method != CopyMethod::Reflink => {
                    assert!(errno.is_some(), "{tag}: fallback without an errno");
                }
                None => assert_eq!(errno, None, "{tag}"),
            }
            if policy.force_cfr_errno.is_some() {
                assert_eq!(method, CopyMethod::Buffered, "{tag}");
            } else if policy.force_clone_errno.is_some() {
                // Whatever the host filesystem supports: never the reflink
                // stage once it was forced to fail.
                assert!(
                    method == CopyMethod::CopyFileRange || method == CopyMethod::Buffered,
                    "{tag}: unexpected method {method:?}"
                );
            }
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn non_fallback_clone_errno_is_fatal() {
        let dir = temp_dir("chainfatal");
        let src = chain_src(&dir);
        let dst = dir.join("fatal.bin");
        let policy = CopyPolicy {
            force_clone_errno: Some(libc::EACCES),
            force_cfr_errno: None,
        };
        let err = clone_or_copy_file_with(&src, &dst, 0o644, &policy).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EACCES));
        // Real I/O errors must never be downgraded to template drift.
        assert!(!copy_drift(&err));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dtfs_fuse_errnos_are_fallback_eligible() {
        // Kernel client without DTFS_CAP_CLONE: EOPNOTSUPP. FUSE stack (no
        // remap_file_range): the ioctl is ENOTTY. Cross-filesystem template:
        // EXDEV. Destination not empty / shape mismatch: EINVAL or EBUSY.
        for errno in [
            libc::EOPNOTSUPP,
            libc::ENOTTY,
            libc::EXDEV,
            libc::EINVAL,
            libc::EBUSY,
        ] {
            assert!(
                CLONE_FALLBACK_ERRNOS.contains(&errno),
                "FICLONE errno {errno} must fall back"
            );
        }
        // copy_file_range must degrade instead of failing when the kernel
        // lacks the syscall or the filesystem refuses the operation.
        for errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EXDEV, libc::EINVAL] {
            assert!(
                CFR_FALLBACK_ERRNOS.contains(&errno),
                "copy_file_range errno {errno} must fall back"
            );
        }
        // ... and real errors must stay fatal.
        for errno in [libc::EACCES, libc::EIO, libc::ENOSPC, libc::ENOENT] {
            assert!(!CFR_FALLBACK_ERRNOS.contains(&errno));
            assert!(!CLONE_FALLBACK_ERRNOS.contains(&errno));
        }
    }

    #[test]
    fn copy_tree_counts_each_chain_stage() {
        let dir = temp_dir("chaincount");
        let src_root = dir.join("src");
        fs::create_dir_all(&src_root).unwrap();
        let mut entries = Vec::new();
        let mut total = 0u64;
        for i in 0..3usize {
            let name = format!("f{i}.bin");
            let data = vec![i as u8; 64 * 1024 + i];
            fs::write(src_root.join(&name), &data).unwrap();
            total += data.len() as u64;
            entries.push(TreeEntry {
                mode: 0o100644,
                kind: EntryKind::File,
                oid: String::new(),
                rel: PathBuf::from(name),
            });
        }
        // Forced buffered copy: every file must land in `copied`, none in
        // `cloned`/`cfr`, and the bytes must still be right -- the
        // "reflink unsupported" no-op contract.
        let dst = dir.join("dst-buffered");
        let (out, _) = copy_tree_with_policy(
            &src_root,
            &dst,
            &entries,
            2,
            &CopyPolicy {
                force_clone_errno: Some(libc::EOPNOTSUPP),
                force_cfr_errno: Some(libc::EOPNOTSUPP),
            },
        );
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(out.cloned, 0);
        assert_eq!(out.cfr, 0);
        assert_eq!(out.copied, entries.len() as u64);
        assert_eq!(out.fallback_files(), entries.len() as u64);
        assert_eq!(out.bytes, total);
        for e in &entries {
            assert_same_bytes(&src_root.join(&e.rel), &dst.join(&e.rel));
        }
        // Forced reflink failure only: the files must land in cfr or copied
        // (host-dependent) and every file is accounted for exactly once.
        let dst2 = dir.join("dst-no-reflink");
        let (out2, _) = copy_tree_with_policy(
            &src_root,
            &dst2,
            &entries,
            2,
            &CopyPolicy {
                force_clone_errno: Some(libc::ENOTTY),
                force_cfr_errno: None,
            },
        );
        assert!(out2.errors.is_empty(), "{:?}", out2.errors);
        assert_eq!(out2.cloned, 0);
        assert_eq!(out2.cfr + out2.copied, entries.len() as u64);
        assert_eq!(out2.clone_errnos.len(), entries.len());
        assert!(out2.clone_errnos.iter().all(|e| *e == libc::ENOTTY));
        for e in &entries {
            assert_same_bytes(&src_root.join(&e.rel), &dst2.join(&e.rel));
        }
        // Real chain on the host filesystem: all three stages sum to the
        // file count and content stays identical regardless of the method.
        let dst3 = dir.join("dst-real");
        let (out3, _) = copy_tree(&src_root, &dst3, &entries, 2);
        assert!(out3.errors.is_empty(), "{:?}", out3.errors);
        assert_eq!(out3.cloned + out3.cfr + out3.copied, entries.len() as u64);
        for e in &entries {
            assert_same_bytes(&src_root.join(&e.rel), &dst3.join(&e.rel));
        }
        fs::remove_dir_all(&dir).ok();
    }
}
