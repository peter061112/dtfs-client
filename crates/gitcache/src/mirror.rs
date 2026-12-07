//! Bare-mirror lifecycle: creation, fetch, ref snapshots, epoch repack.

use crate::config::{RepoCfg, ResolvedCfg};
use crate::util::{base_git_envs, now_secs, FileLock, TimedOutput};
use crate::{bail, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Directories and names for one repository mirror.
#[derive(Debug, Clone)]
pub struct Mirror {
    pub name: String,
    /// Stable path clients clone from: `<cache_root>/<name>.git` (symlink into
    /// the current epoch so repacks never mutate a directory a clone may hold).
    pub link: PathBuf,
    pub epochs_dir: PathBuf,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Refs {
    pub heads: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
}

impl Refs {
    pub fn find(&self, name: &str) -> Option<(&'static str, &String)> {
        if let Some(sha) = self.heads.get(name) {
            return Some(("heads", sha));
        }
        self.tags.get(name).map(|sha| ("tags", sha))
    }
    pub fn is_empty(&self) -> bool {
        self.heads.is_empty() && self.tags.is_empty()
    }
}

/// Environment and credentials for every git child process.
#[derive(Debug, Clone)]
pub struct GitCtx {
    pub home: PathBuf,
    /// Executable path used as git's askpass helper. The daemon hardlinks
    /// itself into its state dir so a later in-place binary upgrade does not
    /// turn the running process's askpass path into a deleted inode.
    pub askpass: Option<PathBuf>,
    pub credential_file: Option<PathBuf>,
    pub credential_username: Option<String>,
}

impl GitCtx {
    pub fn new(
        home: PathBuf,
        askpass: Option<PathBuf>,
        credential_file: Option<PathBuf>,
        credential_username: Option<String>,
    ) -> GitCtx {
        GitCtx {
            home,
            askpass,
            credential_file,
            credential_username,
        }
    }

    fn envs(&self) -> Vec<(String, String)> {
        let mut envs = base_git_envs(&self.home, self.askpass.as_deref());
        if let Some(path) = &self.credential_file {
            envs.push((crate::ASKPASS_MODE_ENV.to_string(), "1".to_string()));
            envs.push((
                crate::ASKPASS_CRED_ENV.to_string(),
                path.display().to_string(),
            ));
            if let Some(user) = &self.credential_username {
                envs.push((crate::ASKPASS_USER_ENV.to_string(), user.clone()));
            }
        }
        envs
    }
}

/// Place a hardlink (or fallback copy) of this executable at
/// `<state_dir>/askpass` and return it. A stable path keeps `GIT_ASKPASS`
/// executable after the original binary file is replaced by an upgrade.
pub fn prepare_askpass(state_dir: &Path) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let target = state_dir.join("askpass");
    if target.exists() {
        if let (Ok(a), Ok(b)) = (std::fs::metadata(&target), std::fs::metadata(&exe)) {
            use std::os::unix::fs::MetadataExt;
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return Some(target);
            }
        }
        let _ = std::fs::remove_file(&target);
    }
    if std::fs::hard_link(&exe, &target).is_err() && std::fs::copy(&exe, &target).is_err() {
        return None;
    }
    let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700));
    Some(target)
}

impl Mirror {
    /// `rel` is the mirror path relative to the cache root ("sre/demo").
    pub fn new(cache_root: &Path, rel: &str) -> Mirror {
        Mirror {
            name: rel.replace('/', "-"),
            link: cache_root.join(format!("{rel}.git")),
            epochs_dir: cache_root.join("epochs"),
        }
    }

    /// Resolve the link (symlink or, for robustness, a plain directory).
    pub fn current_path(&self) -> Option<PathBuf> {
        match std::fs::read_link(&self.link) {
            Ok(target) => {
                let resolved = if target.is_absolute() {
                    target
                } else {
                    self.link.parent()?.join(target)
                };
                if resolved.is_dir() {
                    Some(resolved)
                } else {
                    None
                }
            }
            Err(_) => {
                if self.link.is_dir() {
                    Some(self.link.clone())
                } else {
                    None
                }
            }
        }
    }

    pub fn git_dir(&self) -> String {
        self.link.display().to_string()
    }
}

pub fn run_git(ctx: &GitCtx, args: &[String], timeout: Duration) -> Result<TimedOutput> {
    let mut spec = crate::util::CmdSpec::new("git")
        .args(args.iter().cloned())
        .timeout(timeout);
    for (key, value) in ctx.envs() {
        spec = spec.env(&key, value);
    }
    let out = spec
        .run()
        .map_err(|e| Error(format!("spawn git: {e}")))?;
    Ok(out)
}

pub fn run_git_ok(ctx: &GitCtx, args: &[String], timeout: Duration) -> Result<String> {
    let out = run_git(ctx, args, timeout)?;
    if out.timed_out {
        bail!("git {:?} timed out after {:?}", args.first(), timeout);
    }
    if !out.success {
        bail!(
            "git {:?} failed (code {:?}): {}",
            args.first().cloned().unwrap_or_default(),
            out.code,
            out.stderr_tail(400)
        );
    }
    Ok(out.stdout_string())
}

pub fn git_version(ctx: &GitCtx) -> Result<String> {
    let out = run_git(ctx, &["--version".to_string()], Duration::from_secs(10))?;
    if !out.success {
        bail!("git --version failed");
    }
    let text = out.stdout_string();
    let version = text
        .trim()
        .strip_prefix("git version ")
        .unwrap_or(text.trim())
        .to_string();
    Ok(version)
}

pub struct EnsureOutcome {
    pub created: bool,
    pub epoch: String,
}

/// Settings that make packs generated *from* this mirror deterministic, so
/// byte-identical objects dedup across clones and nodes. `git clone --mirror`
/// does not inherit any of these: every mirror needs them written and read
/// back (authored at creation, re-verified after every fetch and re-applied to
/// a freshly rotated epoch *before* it is published). `pack.threads=1` is the
/// frozen baseline (report §88 / git-cache acceptance): multi-threaded delta
/// search makes pack bytes vary run to run and destroys cross-node dedup.
pub const PACK_THREADS: &str = "1";
pub const PACK_WINDOW: &str = "250";
pub const PACK_DEPTH: &str = "50";
pub const PACK_WINDOW_MEMORY: &str = "256m";
pub const PACK_DELTA_CACHE_SIZE: &str = "128m";
pub const PACK_PINS: &[(&str, &str)] = &[
    ("pack.threads", PACK_THREADS),
    ("pack.window", PACK_WINDOW),
    ("pack.depth", PACK_DEPTH),
    ("pack.windowMemory", PACK_WINDOW_MEMORY),
    // Never explode small fetches into loose objects: keep the mirror
    // pack-based so plain-path clones hardlink whole packs.
    ("fetch.unpackLimit", "1"),
];

/// Deterministic repack command line. Kept as a builder so the pin values in
/// `PACK_PINS` and the `-c` overrides of the repack cannot drift apart
/// (a unit test asserts they agree).
pub fn repack_args(git_dir: &str) -> Vec<String> {
    vec![
        "-C".to_string(),
        git_dir.to_string(),
        "-c".into(),
        format!("pack.threads={PACK_THREADS}"),
        "-c".into(),
        format!("pack.window={PACK_WINDOW}"),
        "-c".into(),
        format!("pack.depth={PACK_DEPTH}"),
        "-c".into(),
        format!("pack.windowMemory={PACK_WINDOW_MEMORY}"),
        "-c".into(),
        format!("pack.deltaCacheSize={PACK_DELTA_CACHE_SIZE}"),
        "repack".into(),
        "-a".into(),
        "-d".into(),
        "-f".into(),
        "-b".into(),
    ]
}

/// Write the pack pins into the mirror and read them back.
/// Returns the keys that had to be (re)written.
pub fn apply_pack_pins(git_dir: &str, ctx: &GitCtx) -> Result<Vec<String>> {
    let mut repaired = Vec::new();
    for (key, expected) in PACK_PINS {
        let current = run_git(
            ctx,
            &[
                "--git-dir".into(),
                git_dir.to_string(),
                "config".into(),
                "--get".into(),
                key.to_string(),
            ],
            Duration::from_secs(10),
        )
        .ok()
        .filter(|out| out.success)
        .map(|out| out.stdout_string().trim().to_string());
        if current.as_deref() != Some(*expected) {
            run_git_ok(
                ctx,
                &[
                    "--git-dir".into(),
                    git_dir.to_string(),
                    "config".into(),
                    key.to_string(),
                    expected.to_string(),
                ],
                Duration::from_secs(10),
            )?;
            repaired.push(key.to_string());
        }
    }
    Ok(repaired)
}

/// Read back the effective pack pins for reporting.
pub fn read_pack_pins(git_dir: &str, ctx: &GitCtx) -> BTreeMap<String, String> {
    let mut pins = BTreeMap::new();
    for (key, _) in PACK_PINS {
        let value = run_git(
            ctx,
            &[
                "--git-dir".into(),
                git_dir.to_string(),
                "config".into(),
                "--get".into(),
                key.to_string(),
            ],
            Duration::from_secs(10),
        )
        .ok()
        .filter(|out| out.success)
        .map(|out| out.stdout_string().trim().to_string())
        .unwrap_or_default();
        pins.insert(key.to_string(), value);
    }
    pins
}

fn group_gid(group: &str) -> Result<u32> {
    let content = std::fs::read_to_string("/etc/group")?;
    for line in content.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(group) {
            let _ = parts.next();
            if let Some(gid) = parts.next() {
                if let Ok(gid) = gid.parse() {
                    return Ok(gid);
                }
            }
        }
    }
    bail!("unix group {group:?} does not exist")
}

/// DAC enforcement depth. `Full` walks every object (creation, or when a
/// repair stamp is missing); `Mutable` only touches the paths a fetch/repack
/// can append to: root entries, `refs/` (recursive), and `objects/pack` +
/// `objects/info`. Everything else is immutable hardlinked content whose
/// permissions were fixed by an earlier full pass, so re-walking it on every
/// 15 s refresh would burn one metadata RPC per object for no gain — a
/// per-op O(N) scan that would slow every colocated benchmark (m3/B14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupScope {
    Full,
    Mutable,
}

/// DAC template for a mirror tree: setgid group-readable directories (2750)
/// and 0640 files, group-owned by the repo's authorization group. Fail
/// closed: without this group, clients get EACCES from the first second.
pub fn apply_group(root: &Path, group: &str) -> Result<()> {
    apply_group_scoped(root, group, GroupScope::Full)
}

/// Incremental DAC pass over the mirror's mutable surface (see `GroupScope`).
pub fn apply_group_mutable(root: &Path, group: &str) -> Result<()> {
    apply_group_scoped(root, group, GroupScope::Mutable)
}

pub fn apply_group_scoped(root: &Path, group: &str, scope: GroupScope) -> Result<()> {
    let gid = group_gid(group)?;
    // The mirror link is a symlink into the current epoch; permissions must
    // land on the epoch tree itself.
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut stack = vec![(root, scope)];
    while let Some((path, scope)) = stack.pop() {
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            let _ = chown(&path, None, Some(gid));
            continue;
        }
        chown(&path, None, Some(gid))
            .map_err(|e| Error(format!("chgrp {}: {e}", path.display())))?;
        if meta.is_dir() {
            let mode = 0o2750;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| Error(format!("chmod {}: {e}", path.display())))?;
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    // Inside `objects` only `pack/` and `info/` can grow after
                    // creation (fetch.unpackLimit=1 keeps objects packed and
                    // repack rewrites packs); loose-object fan-out dirs are
                    // immutable leftovers already covered by the full pass.
                    let child_scope = if scope == GroupScope::Mutable
                        && path.file_name().map(|n| n == "objects").unwrap_or(false)
                    {
                        match entry.file_name().to_str() {
                            Some("pack") | Some("info") => GroupScope::Mutable,
                            _ => continue,
                        }
                    } else {
                        scope
                    };
                    stack.push((entry.path(), child_scope));
                }
            }
        } else {
            // Group-writable files keep the hardlink fast path under
            // fs.protected_hardlinks=1 (hardlinking a file you do not own
            // requires rw access). The write risk is bounded by the mirror's
            // single-writer service and project-member-only group membership.
            let executable = meta.permissions().mode() & 0o111 != 0;
            let mode = if executable { 0o770 } else { 0o660 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| Error(format!("chmod {}: {e}", path.display())))?;
        }
    }
    Ok(())
}

/// Self-test for the node-interception contract:
/// 1. pack pins readable and correct;
/// 2. two `file://` clones of a frozen copy produce byte-identical packs;
/// 3. a plain-path clone shares object inodes with the frozen copy (hardlinks).
/// The copy is frozen first so a concurrent mirror fetch cannot change the
/// refs between the two clones; the workdir must be on the mirror's
/// filesystem for the hardlink assertion to be meaningful.
pub fn selftest(m: &Mirror, ctx: &GitCtx, workdir: &Path) -> Result<serde_json::Value> {
    let pins = read_pack_pins(&m.git_dir(), ctx);
    let pins_ok = PACK_PINS
        .iter()
        .all(|(key, expected)| pins.get(*key).map(|v| v == expected).unwrap_or(false));
    std::fs::create_dir_all(workdir)?;
    let clone_quiet = |source: String, dest: &Path| -> Result<()> {
        if dest.exists() {
            std::fs::remove_dir_all(dest)?;
        }
        let out = run_git(
            ctx,
            &[
                "clone".into(),
                "--bare".into(),
                "--quiet".into(),
                source,
                dest.display().to_string(),
            ],
            Duration::from_secs(600),
        )?;
        if !out.success {
            bail!(
                "selftest clone to {} failed: {}",
                dest.display(),
                out.stderr_tail(300)
            );
        }
        Ok(())
    };
    let frozen = workdir.join(format!("{}.frozen.git", m.name));
    clone_quiet(m.git_dir(), &frozen)?;
    // `git clone --bare` creates fresh config: re-apply the pins to the
    // frozen copy, otherwise the two file:// clones below are served by an
    // unpinned upload-pack (non-deterministic pack bytes).
    apply_pack_pins(&frozen.display().to_string(), ctx)?;
    let c1 = workdir.join(format!("{}.file1.git", m.name));
    let c2 = workdir.join(format!("{}.file2.git", m.name));
    clone_quiet(format!("file://{}", frozen.display()), &c1)?;
    clone_quiet(format!("file://{}", frozen.display()), &c2)?;
    let hp = workdir.join(format!("{}.hard.git", m.name));
    clone_quiet(frozen.display().to_string(), &hp)?;

    let pack_digests = |repo: &Path| -> Vec<String> {
        let pack_dir = repo.join("objects/pack");
        let mut digests: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&pack_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().ends_with(".pack") {
                    if let Ok(bytes) = std::fs::read(entry.path()) {
                        use sha2::{Digest, Sha256};
                        let mut hasher = Sha256::new();
                        hasher.update(&bytes);
                        digests.push(format!("{:x}", hasher.finalize()));
                    }
                }
            }
        }
        digests.sort();
        digests
    };
    let object_inodes = |objects: &Path| -> Vec<u64> {
        use std::os::unix::fs::MetadataExt;
        let mut inodes: Vec<u64> = Vec::new();
        let mut stack = vec![objects.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().map(|n| n == "info").unwrap_or(false) {
                        continue;
                    }
                    stack.push(path);
                } else if let Ok(meta) = entry.metadata() {
                    inodes.push(meta.ino());
                }
            }
        }
        inodes.sort();
        inodes
    };

    let digests1 = pack_digests(&c1);
    let digests2 = pack_digests(&c2);
    let pack_sha_equal = !digests1.is_empty() && digests1 == digests2;
    let frozen_inodes = object_inodes(&frozen.join("objects"));
    let hard_inodes = object_inodes(&hp.join("objects"));
    let hardlink_equal = !frozen_inodes.is_empty() && frozen_inodes == hard_inodes;

    let _ = std::fs::remove_dir_all(&c1);
    let _ = std::fs::remove_dir_all(&c2);
    let _ = std::fs::remove_dir_all(&hp);
    let _ = std::fs::remove_dir_all(&frozen);

    Ok(serde_json::json!({
        "ok": pins_ok && pack_sha_equal && hardlink_equal,
        "repo": m.name,
        "workdir": workdir,
        "pins": pins,
        "pins_ok": pins_ok,
        "file_clone_pack_sha_equal": pack_sha_equal,
        "file_clone_pack_sha256": digests1,
        "file_clone_pack_sha256_second": digests2,
        "hardlink_object_inodes_equal": hardlink_equal,
        "frozen_object_files": frozen_inodes.len(),
    }))
}

/// Relative target for the stable `<rel>.git` symlink. The link sits at
/// `<cache_root>/<rel>.git` while epochs live at `<cache_root>/epochs/`, so a
/// grouped mirror (`sre/seed.git`) needs one `../` per group segment
/// (`../epochs/<name>-e<ts>.git`); a top-level mirror needs none. The old
/// unconditional `epochs/<epoch>` target dangled for every grouped mirror.
fn epoch_link_target(m: &Mirror, epoch: &str) -> String {
    let depth = m
        .epochs_dir
        .parent()
        .and_then(|cache_root| m.link.parent().and_then(|p| p.strip_prefix(cache_root).ok()))
        .map(|rel| {
            rel.components()
                .filter(|c| matches!(c, std::path::Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    format!("{}epochs/{epoch}", "../".repeat(depth))
}

/// Next free epoch directory name. The stamp has second resolution and
/// `ensure_mirror`/`repack` can run within the same second (a `repack`
/// immediately after the daemon created the mirror, or two repacks in one
/// script); bump until the directory name is free instead of failing the
/// rotation.
fn next_epoch(m: &Mirror) -> (String, PathBuf) {
    let mut ts = now_secs();
    loop {
        let epoch = format!("{}-e{}.git", m.name, ts);
        let dir = m.epochs_dir.join(&epoch);
        if !dir.exists() {
            return (epoch, dir);
        }
        ts += 1;
    }
}

/// Create the initial epoch mirror and the stable symlink when absent.
pub fn ensure_mirror(m: &Mirror, repo: &RepoCfg, ctx: &GitCtx) -> Result<EnsureOutcome> {
    if let Some(current) = m.current_path() {
        let epoch = current
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return Ok(EnsureOutcome {
            created: false,
            epoch,
        });
    }
    std::fs::create_dir_all(&m.epochs_dir)?;
    let (epoch, dir) = next_epoch(m);
    run_git_ok(
        ctx,
        &[
            "init".into(),
            "--bare".into(),
            "--quiet".into(),
            dir.display().to_string(),
        ],
        Duration::from_secs(60),
    )?;
    let dir_s = dir.display().to_string();
    for (key, value) in [
        ("gc.auto", "0"),
        ("maintenance.auto", "false"),
        ("fetch.writeCommitGraph", "false"),
        ("fetch.prune", "false"),
        ("fetch.pruneTags", "false"),
        ("core.logAllRefUpdates", "false"),
    ] {
        run_git_ok(
            ctx,
            &["-C".into(), dir_s.clone(), "config".into(), key.into(), value.into()],
            Duration::from_secs(30),
        )?;
    }
    run_git_ok(
        ctx,
        &[
            "-C".into(),
            dir_s.clone(),
            "remote".into(),
            "add".into(),
            "origin".into(),
            repo.url.clone(),
        ],
        Duration::from_secs(30),
    )?;
    // `git remote add` installs `fetch = +refs/heads/*:refs/remotes/origin/*`.
    // This mirror has no remote-tracking branches; leaving the refspec behind
    // would let any stray git command write outside the ref policy. Fetches
    // additionally pass `--refmap=`/`--no-tags` (see `fetch`).
    let _ = run_git(
        ctx,
        &[
            "-C".into(),
            dir_s.clone(),
            "config".into(),
            "--unset-all".into(),
            "remote.origin.fetch".into(),
        ],
        Duration::from_secs(30),
    );
    run_git_ok(
        ctx,
        &[
            "-C".into(),
            dir_s,
            "symbolic-ref".into(),
            "HEAD".into(),
            format!("refs/heads/{}", repo.default_branch_name()),
        ],
        Duration::from_secs(30),
    )?;

    if let Some(parent) = m.link.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_link = m
        .link
        .with_file_name(format!(".{}.link.tmp.{}", m.name, std::process::id()));
    let _ = std::fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(epoch_link_target(m, &epoch), &tmp_link)?;
    std::fs::rename(&tmp_link, &m.link)?;
    Ok(EnsureOutcome {
        created: true,
        epoch,
    })
}

pub struct FetchOutcome {
    pub refs: Refs,
    pub head: Option<String>,
    pub duration_ms: u64,
    pub stderr_tail: String,
    /// Number of live refs created or fast-forwarded by this fetch.
    pub advanced: usize,
    /// Upstream refs this fetch refused to adopt because they would have moved
    /// a cached ref backwards (stale/rolled-back upstream, tag rewrite). The
    /// live ref keeps its cached value — B14-C2 / acceptance B4: mirror refs
    /// either stay unchanged or move forward, never rewind.
    pub held_back: Vec<HeldBack>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldBack {
    pub refname: String,
    pub old: String,
    pub new: String,
    pub reason: String,
}

/// Private namespace the raw fetch lands in. Live refs are only ever updated
/// from here through the append-only rules below, never by `git fetch`
/// itself: a forced refspec writing straight into `refs/heads/*` would rewind
/// the cache whenever the upstream is a stale copy of itself (B14-C2).
pub const STAGING_REF_PREFIX: &str = "refs/dtfs/incoming/";

/// Rewrite configured forced refspecs so they land under the staging
/// namespace: `+refs/heads/*:refs/heads/*` becomes
/// `+refs/heads/*:refs/dtfs/incoming/heads/*`.
pub fn staging_refspecs(specs: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let stripped = spec
            .strip_prefix('+')
            .ok_or_else(|| Error(format!("refspec {spec:?} is not forced")))?;
        let (src, dst) = stripped
            .split_once(':')
            .ok_or_else(|| Error(format!("refspec {spec:?} has no destination")))?;
        if src.is_empty() || dst.is_empty() {
            bail!("refspec {spec:?} has an empty side");
        }
        out.push(format!("+{src}:{}", staged_refname(dst)?));
    }
    Ok(out)
}

pub fn staged_refname(dst: &str) -> Result<String> {
    let rest = dst
        .strip_prefix("refs/")
        .ok_or_else(|| Error(format!("refspec destination {dst:?} is not under refs/")))?;
    Ok(format!("{STAGING_REF_PREFIX}{rest}"))
}

pub fn map_staged_ref(name: &str) -> Option<String> {
    name.strip_prefix(STAGING_REF_PREFIX)
        .map(|rest| format!("refs/{rest}"))
}

/// Append-only decision for one upstream ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefUpdate {
    /// Cached ref did not exist yet.
    Create,
    /// Cached ref moves forward (branch fast-forward).
    Advance,
    /// Identical value; nothing to do.
    Noop,
    /// Rewind / rewrite: keep the cached value, record the upstream attempt.
    Hold(&'static str),
}

/// `is_ancestor` is only consulted for branch refs whose value changed; it is
/// the result of `git merge-base --is-ancestor old new`. Tags and custom
/// refspec destinations are never rewritten in place: a moved tag is a
/// provenance change, not a fast-forward.
pub fn classify_ref_update(
    old: Option<&str>,
    new: &str,
    is_branch: bool,
    is_ancestor: bool,
) -> RefUpdate {
    match old {
        None => RefUpdate::Create,
        Some(old) if old == new => RefUpdate::Noop,
        Some(_) if is_branch && is_ancestor => RefUpdate::Advance,
        Some(_) if is_branch => RefUpdate::Hold("non-fast-forward"),
        Some(_) => RefUpdate::Hold("ref-rewrite"),
    }
}

fn list_refs_matching(ctx: &GitCtx, git_dir: &str, pattern: &str) -> Result<BTreeMap<String, String>> {
    let out = run_git_ok(
        ctx,
        &[
            "--git-dir".into(),
            git_dir.to_string(),
            "for-each-ref".into(),
            "--format=%(objectname)%09%(refname)".into(),
            pattern.to_string(),
        ],
        Duration::from_secs(120),
    )?;
    let mut refs = BTreeMap::new();
    for line in out.lines() {
        if let Some((sha, name)) = line.split_once('\t') {
            refs.insert(name.trim().to_string(), sha.trim().to_string());
        }
    }
    Ok(refs)
}

fn is_ancestor(ctx: &GitCtx, git_dir: &str, old: &str, new: &str) -> Result<bool> {
    let out = run_git(
        ctx,
        &[
            "--git-dir".into(),
            git_dir.to_string(),
            "merge-base".into(),
            "--is-ancestor".into(),
            old.to_string(),
            new.to_string(),
        ],
        Duration::from_secs(120),
    )?;
    match out.code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => bail!(
            "merge-base --is-ancestor {old} {new} failed (code {:?}): {}",
            out.code,
            out.stderr_tail(200)
        ),
    }
}

/// Run one git plumbing command with the daemon's fixed child environment and
/// a batched stdin. Used where an O(refs) spawn loop would otherwise appear.
fn run_git_stdin(
    ctx: &GitCtx,
    args: &[String],
    input: Vec<u8>,
    timeout: Duration,
) -> Result<TimedOutput> {
    let mut spec = crate::util::CmdSpec::new("git")
        .args(args.iter().cloned())
        .stdin(input)
        .timeout(timeout);
    for (key, value) in ctx.envs() {
        spec = spec.env(&key, value);
    }
    spec.run().map_err(|e| Error(format!("spawn git: {e}")))
}

/// Apply the accepted ref moves and drop every staging ref in one atomic
/// `git update-ref` transaction with old-value CAS. On any conflict the whole
/// transaction aborts: the live mirror is never left half-updated.
fn apply_ref_updates(
    ctx: &GitCtx,
    git_dir: &str,
    updates: &[(String, String, Option<String>)],
    staging: &BTreeMap<String, String>,
) -> Result<()> {
    let mut input = String::new();
    for (dst, new, old) in updates {
        match old {
            Some(old) => input.push_str(&format!("update {dst} {new} {old}\n")),
            None => input.push_str(&format!("create {dst} {new}\n")),
        }
    }
    for (name, sha) in staging {
        input.push_str(&format!("delete {name} {sha}\n"));
    }
    if input.is_empty() {
        return Ok(());
    }
    let out = run_git_stdin(
        ctx,
        &[
            "--git-dir".to_string(),
            git_dir.to_string(),
            "update-ref".to_string(),
            "--stdin".to_string(),
        ],
        input.into_bytes(),
        Duration::from_secs(300),
    )?;
    if out.timed_out || !out.success {
        bail!(
            "git update-ref --stdin failed (code {:?}, timed_out={}): {}",
            out.code,
            out.timed_out,
            out.stderr_tail(400)
        );
    }
    Ok(())
}

/// Every ref the fetch is about to publish must resolve to a present object
/// (acceptance B4: no refs-without-objects). Batched through
/// `git cat-file --batch-check`: one process regardless of ref count.
fn verify_ref_objects(ctx: &GitCtx, git_dir: &str, shas: &[String]) -> Result<()> {
    if shas.is_empty() {
        return Ok(());
    }
    let mut input = String::new();
    for sha in shas {
        input.push_str(sha);
        input.push('\n');
    }
    let out = run_git_stdin(
        ctx,
        &[
            "--git-dir".to_string(),
            git_dir.to_string(),
            "cat-file".to_string(),
            "--batch-check".to_string(),
        ],
        input.into_bytes(),
        Duration::from_secs(300),
    )?;
    if out.timed_out || !out.success {
        bail!(
            "git cat-file --batch-check failed (code {:?}): {}",
            out.code,
            out.stderr_tail(400)
        );
    }
    let text = out.stdout_string();
    let lines: Vec<&str> = text.lines().collect();
    for (want, line) in shas.iter().zip(lines.iter()) {
        if line.ends_with(" missing") || line.starts_with("missing") {
            bail!("ref object {want} is missing from the mirror after fetch");
        }
    }
    if lines.len() != shas.len() {
        bail!(
            "cat-file returned {} lines for {} refs",
            lines.len(),
            shas.len()
        );
    }
    Ok(())
}

/// One `git fetch` into the live mirror. Callers must hold the repo lock.
///
/// The fetch itself only writes the private staging namespace; live refs are
/// then moved by an append-only rule set (`classify_ref_update`) in one
/// atomic, CAS-checked `update-ref` transaction. A stale or rolled-back
/// upstream therefore cannot rewind a cached branch: the fetch succeeds, the
/// attempted rewind lands in `held_back`, and the cached identity is kept
/// (B14-C2). A network failure fails the fetch before any ref is touched.
pub fn fetch(m: &Mirror, repo: &RepoCfg, r: &ResolvedCfg, ctx: &GitCtx) -> Result<FetchOutcome> {
    let git_dir = m.git_dir();
    let staged_specs = staging_refspecs(&repo.effective_refspecs())?;
    let mut args: Vec<String> = vec![
        "--git-dir".into(),
        git_dir.clone(),
        "-c".into(),
        "gc.auto=0".into(),
        "-c".into(),
        "maintenance.auto=false".into(),
        "-c".into(),
        "fetch.prune=false".into(),
        "-c".into(),
        "fetch.pruneTags=false".into(),
        "fetch".into(),
        "--quiet".into(),
        "--no-progress".into(),
        "--no-auto-gc".into(),
        "--no-write-fetch-head".into(),
        // Nothing may be written outside the staging namespace. Without
        // `--refmap=` git keeps updating the implicit
        // `remote.origin.fetch` mapping (`refs/remotes/origin/*`), and
        // without `--no-tags` it auto-follows tags into live `refs/tags/*`;
        // both would bypass the append-only application step below.
        "--refmap=".into(),
        "--no-tags".into(),
        // The staging namespace is disposable, so pruning it is safe and
        // keeps held-back attempts from accumulating between fetches.
        "--prune".into(),
        "origin".into(),
    ];
    args.extend(staged_specs);
    let out = run_git(ctx, &args, Duration::from_secs(r.fetch_timeout_s))?;
    if out.timed_out {
        bail!(
            "git fetch timed out after {}s (last stderr: {})",
            r.fetch_timeout_s,
            out.stderr_tail(200)
        );
    }
    if !out.success {
        bail!(
            "git fetch failed (code {:?}): {}",
            out.code,
            out.stderr_tail(400)
        );
    }

    let staging = list_refs_matching(ctx, &git_dir, STAGING_REF_PREFIX)?;
    let existing = list_refs_matching(ctx, &git_dir, "refs/")?;
    let mut updates: Vec<(String, String, Option<String>)> = Vec::new();
    let mut held_back: Vec<HeldBack> = Vec::new();
    for (staged_name, new_sha) in &staging {
        let Some(dst) = map_staged_ref(staged_name) else {
            continue;
        };
        let old = existing.get(&dst).cloned();
        let is_branch = dst.starts_with("refs/heads/");
        let ancestor = match &old {
            Some(old) if old != new_sha && is_branch => {
                is_ancestor(ctx, &git_dir, old, new_sha)?
            }
            _ => false,
        };
        match classify_ref_update(old.as_deref(), new_sha, is_branch, ancestor) {
            RefUpdate::Create => updates.push((dst, new_sha.clone(), None)),
            RefUpdate::Advance => updates.push((dst, new_sha.clone(), old)),
            RefUpdate::Noop => {}
            RefUpdate::Hold(reason) => held_back.push(HeldBack {
                refname: dst,
                old: old.unwrap_or_default(),
                new: new_sha.clone(),
                reason: reason.to_string(),
            }),
        }
    }

    apply_ref_updates(ctx, &git_dir, &updates, &staging)?;
    let published: Vec<String> = updates.iter().map(|(_, new, _)| new.clone()).collect();
    verify_ref_objects(ctx, &git_dir, &published)?;

    let refs = read_refs(m, ctx)?;
    let head = read_or_set_head(m, repo, &refs, ctx)?;
    Ok(FetchOutcome {
        refs,
        head,
        duration_ms: out.duration_ms,
        stderr_tail: out.stderr_tail(200),
        advanced: updates.len(),
        held_back,
    })
}

pub fn read_refs(m: &Mirror, ctx: &GitCtx) -> Result<Refs> {
    let out = run_git_ok(
        ctx,
        &[
            "--git-dir".into(),
            m.git_dir(),
            "for-each-ref".into(),
            "--format=%(objectname)%09%(refname)".into(),
            "refs/heads".into(),
            "refs/tags".into(),
        ],
        Duration::from_secs(120),
    )?;
    let mut refs = Refs::default();
    for line in out.lines() {
        let Some((sha, name)) = line.split_once('\t') else {
            continue;
        };
        let sha = sha.trim();
        if !sha.chars().all(|c| c.is_ascii_hexdigit()) || sha.len() < 40 {
            continue;
        }
        if let Some(branch) = name.strip_prefix("refs/heads/") {
            refs.heads.insert(branch.to_string(), sha.to_string());
        } else if let Some(tag) = name.strip_prefix("refs/tags/") {
            refs.tags.insert(tag.to_string(), sha.to_string());
        }
    }
    Ok(refs)
}

/// HEAD (short branch) of the mirror; repoints it at the configured default
/// branch when the current HEAD does not name an existing head.
fn read_or_set_head(
    m: &Mirror,
    repo: &RepoCfg,
    refs: &Refs,
    ctx: &GitCtx,
) -> Result<Option<String>> {
    let current = run_git(
        ctx,
        &[
            "--git-dir".into(),
            m.git_dir(),
            "symbolic-ref".into(),
            "--short".into(),
            "HEAD".into(),
        ],
        Duration::from_secs(30),
    )
    .ok()
    .filter(|o| o.success)
    .map(|o| o.stdout_string().trim().to_string())
    .filter(|s| !s.is_empty());
    if let Some(branch) = &current {
        if refs.heads.contains_key(branch) {
            return Ok(Some(branch.clone()));
        }
    }
    let default = repo.default_branch_name();
    if refs.heads.contains_key(default) {
        run_git_ok(
            ctx,
            &[
                "--git-dir".into(),
                m.git_dir(),
                "symbolic-ref".into(),
                "HEAD".into(),
                format!("refs/heads/{default}"),
            ],
            Duration::from_secs(30),
        )?;
        return Ok(Some(default.to_string()));
    }
    Ok(None)
}

pub struct RepackOutcome {
    pub epoch: String,
    pub path: PathBuf,
    pub replaced: Option<String>,
    pub removed_epochs: Vec<String>,
    pub duration_ms: u64,
    pub git_version: String,
    pub pack_files: usize,
    pub pack_bytes: u64,
    /// Pin keys that had to be (re)written in the fresh epoch before it was
    /// published. Empty means the inherited config already carried them.
    pub pins_repaired: Vec<String>,
}

/// Deterministic repack with epoch rotation.
///
/// The current epoch is hard-linked into a fresh directory, repacked there
/// with a pinned single-threaded configuration, indexed, and published by an
/// atomic symlink swap. The old epoch directory is retained (retention window)
/// so clones whose object alternates reference it keep working; packs in the
/// live epoch are only ever appended, never rewritten in place.
pub fn repack_epoch(
    m: &Mirror,
    r: &ResolvedCfg,
    ctx: &GitCtx,
    lock_path: &Path,
) -> Result<RepackOutcome> {
    let started = std::time::Instant::now();
    let _lock = FileLock::acquire(lock_path, true, Duration::from_secs(300))?
        .ok_or_else(|| Error("repo lock unavailable".into()))?;
    let current = m
        .current_path()
        .ok_or_else(|| Error(format!("mirror {} not initialised", m.link.display())))?;
    std::fs::create_dir_all(&m.epochs_dir)?;
    let (epoch, new_dir) = next_epoch(m);
    let status = std::process::Command::new("cp")
        .arg("-al")
        .arg(&current)
        .arg(&new_dir)
        .status()
        .map_err(|e| Error(format!("cp -al: {e}")))?;
    if !status.success() {
        bail!("cp -al {} -> {} failed", current.display(), new_dir.display());
    }
    let dir_s = new_dir.display().to_string();
    let repack_args = repack_args(&dir_s);
    run_git_ok(ctx, &repack_args, Duration::from_secs(3600))?;
    run_git_ok(
        ctx,
        &["-C".into(), dir_s.clone(), "prune-packed".into()],
        Duration::from_secs(600),
    )?;
    write_indexes_in(&dir_s, ctx)?;
    // Determinism is part of the published contract: make sure the new epoch
    // carries the pack pins *before* the symlink swap, not after it. The
    // epoch was produced from `cp -al` of the live one, so normally the pins
    // are inherited; a config that lost them (manual edit, old epoch) is
    // repaired here and a failure aborts the rotation instead of publishing
    // an unpinned epoch.
    let pins_repaired = apply_pack_pins(&dir_s, ctx)?;

    let git_version = git_version(ctx).unwrap_or_else(|_| "unknown".into());
    let metadata = serde_json::json!({
        "repo": m.name,
        "epoch": epoch,
        "created": now_secs(),
        "git_version": git_version,
        "repack_args": repack_args,
        "pins_repaired": pins_repaired,
    });
    crate::util::write_atomic(
        &new_dir.join(".dtfs-gitcache-epoch.json"),
        serde_json::to_vec_pretty(&metadata)?.as_slice(),
    )?;

    let replaced = current
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let tmp_link = m
        .link
        .with_file_name(format!(".{}.link.tmp.{}", m.name, std::process::id()));
    let _ = std::fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(epoch_link_target(m, &epoch), &tmp_link)?;
    std::fs::rename(&tmp_link, &m.link)?;

    let mut removed_epochs = Vec::new();
    let retain_cutoff = now_secs().saturating_sub(r.retain_epoch_days.saturating_mul(86_400));
    let prefix = format!("{}-e", m.name);
    if let Ok(entries) = std::fs::read_dir(&m.epochs_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if !file_name.starts_with(&prefix) || !file_name.ends_with(".git") {
                continue;
            }
            let ts_text = file_name[prefix.len()..file_name.len() - 4].to_string();
            let Ok(ts) = ts_text.parse::<u64>() else {
                continue;
            };
            if ts >= retain_cutoff {
                continue;
            }
            if entry.path() == new_dir {
                continue;
            }
            if std::fs::remove_dir_all(entry.path()).is_ok() {
                removed_epochs.push(file_name);
            }
        }
    }

    let (pack_files, pack_bytes) = pack_stats(&new_dir);
    Ok(RepackOutcome {
        epoch,
        path: new_dir,
        replaced,
        removed_epochs,
        duration_ms: started.elapsed().as_millis() as u64,
        git_version,
        pack_files,
        pack_bytes,
        pins_repaired,
    })
}

fn pack_stats(dir: &Path) -> (usize, u64) {
    let pack_dir = dir.join("objects/pack");
    let mut files = 0;
    let mut bytes = 0;
    if let Ok(entries) = std::fs::read_dir(&pack_dir) {
        for entry in entries.flatten() {
            let meta = entry.metadata().ok();
            if entry
                .file_name()
                .to_string_lossy()
                .ends_with(".pack")
            {
                files += 1;
                bytes += meta.map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (files, bytes)
}

/// Shared derived indexes for immutable operations (log/fsck/negotiation).
pub fn write_indexes(m: &Mirror, ctx: &GitCtx) -> Result<()> {
    write_indexes_in(&m.git_dir(), ctx)
}

fn write_indexes_in(git_dir: &str, ctx: &GitCtx) -> Result<()> {
    run_git_ok(
        ctx,
        &[
            "--git-dir".into(),
            git_dir.to_string(),
            "commit-graph".into(),
            "write".into(),
            "--reachable".into(),
            "--no-progress".into(),
        ],
        Duration::from_secs(1800),
    )?;
    run_git_ok(
        ctx,
        &[
            "--git-dir".into(),
            git_dir.to_string(),
            "multi-pack-index".into(),
            "write".into(),
        ],
        Duration::from_secs(1800),
    )?;
    Ok(())
}

/// Answer one askpass prompt from the credential file named in the
/// environment. The token is read fresh here and printed on the askpass
/// channel only.
pub fn askpass_answer(prompt: &str) -> Result<String> {
    let path = std::env::var(crate::ASKPASS_CRED_ENV)
        .map_err(|_| Error("no credential file in askpass environment".into()))?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| Error(format!("read credential file: {e}")))?;
    let user_hint = std::env::var(crate::ASKPASS_USER_ENV).ok();
    let (username, password) = parse_credential(&raw, user_hint)?;
    if prompt.to_ascii_lowercase().contains("username") {
        Ok(username)
    } else {
        Ok(password)
    }
}

pub fn parse_credential(raw: &str, user_hint: Option<String>) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(token) = value.as_str() {
            let user = user_hint.unwrap_or_else(|| "oauth2".to_string());
            return Ok((user, token.to_string()));
        }
        if let Some(password) = value
            .get("password")
            .or_else(|| value.get("token"))
            .and_then(|v| v.as_str())
        {
            let user = value
                .get("username")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or(user_hint)
                .unwrap_or_else(|| "oauth2".to_string());
            return Ok((user, password.to_string()));
        }
        bail!("credential JSON has no password/token field");
    }
    let token = raw.lines().next().unwrap_or("").trim().to_string();
    if token.is_empty() {
        bail!("credential file is empty");
    }
    Ok((user_hint.unwrap_or_else(|| "oauth2".to_string()), token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn credential_json_both_forms() {
        let (u, p) = parse_credential(r#"{"username":"sre-read","password":"tok"}"#, None).unwrap();
        assert_eq!(u, "sre-read");
        assert_eq!(p, "tok");
        let (u, p) = parse_credential(r#"{"token":"tok2"}"#, Some("hint".into())).unwrap();
        assert_eq!(u, "hint");
        assert_eq!(p, "tok2");
        let (u, p) = parse_credential(r#""bare-token""#, None).unwrap();
        assert_eq!(u, "oauth2");
        assert_eq!(p, "bare-token");
    }

    #[test]
    fn credential_raw_token_line() {
        let (u, p) = parse_credential("glft-abcdef\n", Some("gitlab+deploy-token-9".into())).unwrap();
        assert_eq!(u, "gitlab+deploy-token-9");
        assert_eq!(p, "glft-abcdef");
        assert!(parse_credential("   \n", None).is_err());
    }

    #[test]
    fn refs_lookup_prefers_heads() {
        let mut refs = Refs::default();
        refs.heads.insert("main".into(), "a".repeat(40));
        refs.tags.insert("v1".into(), "b".repeat(40));
        assert_eq!(refs.find("main").unwrap().0, "heads");
        assert_eq!(refs.find("v1").unwrap().0, "tags");
        assert!(refs.find("nope").is_none());
    }

    #[test]
    fn staging_refspecs_land_in_the_private_namespace() {
        let specs = crate::config::default_refspecs();
        let staged = staging_refspecs(&specs).unwrap();
        assert_eq!(
            staged,
            vec![
                "+refs/heads/*:refs/dtfs/incoming/heads/*".to_string(),
                "+refs/tags/*:refs/dtfs/incoming/tags/*".to_string(),
            ]
        );
        // Round-trip: a staged ref maps back to exactly the live ref name.
        assert_eq!(
            map_staged_ref("refs/dtfs/incoming/heads/main").as_deref(),
            Some("refs/heads/main")
        );
        assert_eq!(
            map_staged_ref("refs/dtfs/incoming/tags/v1").as_deref(),
            Some("refs/tags/v1")
        );
        assert_eq!(map_staged_ref("refs/heads/main"), None);
        // Custom (non-heads) destinations keep their path after refs/.
        let custom = staging_refspecs(&["+refs/heads/main:refs/remotes/origin/main".into()]).unwrap();
        assert_eq!(custom, vec!["+refs/heads/main:refs/dtfs/incoming/remotes/origin/main"]);
        assert_eq!(
            map_staged_ref("refs/dtfs/incoming/remotes/origin/main").as_deref(),
            Some("refs/remotes/origin/main")
        );
    }

    #[test]
    fn staging_refspecs_reject_malformed_specs() {
        assert!(staging_refspecs(&["refs/heads/*:refs/heads/*".into()]).is_err());
        assert!(staging_refspecs(&["+refs/heads/*".into()]).is_err());
        assert!(staging_refspecs(&["+:refs/heads/x".into()]).is_err());
        assert!(staging_refspecs(&["+refs/heads/x:heads/x".into()]).is_err());
        assert!(staging_refspecs(&["+refs/heads/x:".into()]).is_err());
    }

    #[test]
    fn classify_ref_update_is_append_only() {
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        assert_eq!(classify_ref_update(None, &new, true, false), RefUpdate::Create);
        assert_eq!(
            classify_ref_update(Some(&old), &old, true, false),
            RefUpdate::Noop
        );
        assert_eq!(
            classify_ref_update(Some(&old), &new, true, true),
            RefUpdate::Advance
        );
        // Branch rewind: held back with a named reason, never applied.
        assert_eq!(
            classify_ref_update(Some(&old), &new, true, false),
            RefUpdate::Hold("non-fast-forward")
        );
        // Tags (and any non-branch destination) never move once cached.
        assert_eq!(
            classify_ref_update(Some(&old), &new, false, true),
            RefUpdate::Hold("ref-rewrite")
        );
    }

    #[test]
    fn repack_args_match_the_pack_pins() {
        let args = repack_args("/mirror.git");
        let get = |key: &str| -> Option<String> {
            args.windows(2)
                .find(|w| w[0] == "-c" && w[1].starts_with(&format!("{key}=")))
                .map(|w| w[1][key.len() + 1..].to_string())
        };
        assert_eq!(get("pack.threads").as_deref(), Some(PACK_THREADS));
        assert_eq!(get("pack.window").as_deref(), Some(PACK_WINDOW));
        assert_eq!(get("pack.depth").as_deref(), Some(PACK_DEPTH));
        assert_eq!(
            get("pack.windowMemory").as_deref(),
            Some(PACK_WINDOW_MEMORY)
        );
        // The deterministic baseline is single-threaded: this is the frozen
        // m3/B14 pin, not a tunable.
        assert_eq!(PACK_THREADS, "1");
        for (key, expected) in PACK_PINS {
            if key.starts_with("pack.") {
                assert_eq!(get(key).as_deref(), Some(*expected), "pin drift on {key}");
            }
        }
        // The repack still writes one pack, prunes replaced packs, re-deltas.
        for required in ["repack", "-a", "-d", "-f"] {
            assert!(args.iter().any(|a| a == required), "missing {required}");
        }
    }

    /// A group whose gid matches the effective gid, so `chown` works without
    /// extra privileges. Root in the dtfs-ci container means "root".
    fn current_group_name() -> Option<String> {
        let gid = unsafe { libc::getegid() };
        let content = std::fs::read_to_string("/etc/group").ok()?;
        for line in content.lines() {
            let mut parts = line.split(':');
            let name = parts.next()?;
            let _ = parts.next()?;
            let this_gid = parts.next()?.parse::<u32>().ok()?;
            if this_gid == gid {
                return Some(name.to_string());
            }
        }
        None
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn mutable_group_scope_only_touches_the_growing_surface() {
        let Some(group) = current_group_name() else {
            eprintln!("skip: no /etc/group entry for the effective gid");
            return;
        };
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skip: chown requires root");
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "dtfs-gitcache-group-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let epoch = base.join("epochs").join("repo-e1.git");
        std::fs::create_dir_all(epoch.join("objects/pack")).unwrap();
        std::fs::create_dir_all(epoch.join("objects/ab")).unwrap();
        std::fs::create_dir_all(epoch.join("objects/info")).unwrap();
        std::fs::create_dir_all(epoch.join("refs/heads")).unwrap();
        let deep = epoch.join("objects/ab/0123456789");
        let pack = epoch.join("objects/pack/pack-1.pack");
        let head = epoch.join("HEAD");
        let ref_main = epoch.join("refs/heads/main");
        for path in [&deep, &pack, &head, &ref_main] {
            std::fs::write(path, b"x").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Full pass fixes everything.
        apply_group(&epoch, &group).unwrap();
        for path in [&deep, &pack, &head, &ref_main] {
            assert_eq!(mode_of(path) & 0o770, 0o660, "{}", path.display());
        }
        assert_eq!(mode_of(&epoch.join("objects/pack")) & 0o7777, 0o2750);

        // New entries a fetch/repack appends, plus a deliberately perturbed
        // immutable file that the mutable scope must NOT revisit.
        let new_pack = epoch.join("objects/pack/pack-2.pack");
        let new_ref = epoch.join("refs/heads/topic");
        for path in [&new_pack, &new_ref, &head] {
            std::fs::write(path, b"y").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        std::fs::set_permissions(&deep, std::fs::Permissions::from_mode(0o600)).unwrap();
        apply_group_mutable(&epoch, &group).unwrap();
        for path in [&new_pack, &new_ref, &head] {
            assert_eq!(mode_of(path) & 0o770, 0o660, "{}", path.display());
        }
        // Loose-object fan-out dirs and their files are outside the mutable
        // surface: the pass did not walk them (no per-object chmod storm).
        assert_eq!(mode_of(&deep) & 0o777, 0o600);
        assert_eq!(mode_of(&epoch.join("objects/ab")) & 0o7777, 0o2750);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn epoch_link_target_is_relative_to_the_group_depth() {
        // Grouped mirrors (the production layout `sre/<repo>`) must climb out
        // of their group directory; the old unconditional `epochs/<epoch>`
        // target dangled and every `git --git-dir <link>` failed with
        // "not in a git directory".
        let m = Mirror::new(Path::new("/cache"), "seed");
        assert_eq!(epoch_link_target(&m, "seed-e1.git"), "epochs/seed-e1.git");
        let m = Mirror::new(Path::new("/cache"), "sre/seed");
        assert_eq!(
            epoch_link_target(&m, "sre-seed-e1.git"),
            "../epochs/sre-seed-e1.git"
        );
        let m = Mirror::new(Path::new("/cache"), "a/b/seed");
        assert_eq!(
            epoch_link_target(&m, "a-b-seed-e1.git"),
            "../../epochs/a-b-seed-e1.git"
        );
    }
}
