//! Mirror scheduler and hot/warm/lazy branch state machine.

use crate::config::{Config, RepoCfg, ResolvedCfg};
use crate::mirror::{self, FetchOutcome, GitCtx, HeldBack, Mirror, Refs};
use crate::util::{now_secs, FileLock};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Snapshot {
    pub at: u64,
    /// Upstream URL this snapshot was fetched from. This is the provenance
    /// anchor: a cached identity may only be served after a restart when it
    /// still describes the same upstream. Absent in files written by older
    /// daemons; those are unverifiable and dropped (fail-closed).
    #[serde(default)]
    pub url: Option<String>,
    pub head: Option<String>,
    pub refs: Refs,
}

/// Re-verify a persisted snapshot before it is served again (B14-C2).
///
/// A snapshot survives a restart only when it was fetched from the configured
/// upstream URL *and* every advertised ref is still exactly what the mirror
/// carries. Ref entries that no longer match (mirror recreated, epoch lost,
/// config repointed at another upstream) are dropped so a clone can never
/// receive an identity the mirror cannot back with objects. Returns the
/// verified snapshot and the number of dropped identities.
pub fn verified_snapshot(mut snap: Snapshot, repo_url: &str, mirror_refs: &Refs) -> (Snapshot, usize) {
    let count = |snap: &Snapshot| {
        snap.refs.heads.len() + snap.refs.tags.len() + usize::from(snap.head.is_some())
    };
    if snap.at == 0 {
        return (Snapshot::default(), 0);
    }
    if snap.url.as_deref() != Some(repo_url) {
        let dropped = count(&snap);
        return (Snapshot::default(), dropped);
    }
    let before = count(&snap);
    snap.refs
        .heads
        .retain(|name, sha| mirror_refs.heads.get(name) == Some(sha));
    snap.refs
        .tags
        .retain(|name, sha| mirror_refs.tags.get(name) == Some(sha));
    if let Some(head) = &snap.head {
        if !snap.refs.heads.contains_key(head) {
            snap.head = None;
        }
    }
    if snap.refs.is_empty() {
        snap.at = 0;
    }
    let dropped = before - count(&snap);
    (snap, dropped)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Totals {
    pub fetch_ok: u64,
    pub fetch_err: u64,
    pub fetch_skipped_locked: u64,
}

pub struct RepoRt {
    pub cfg: RepoCfg,
    pub r: ResolvedCfg,
    pub m: Mirror,
    pub ctx: GitCtx,
    pub lock_path: PathBuf,
    pub snapshot_file: PathBuf,
    pub shared: Mutex<RepoShared>,
    pub cv: Condvar,
}

#[derive(Debug, Default)]
pub struct RepoShared {
    pub snapshot: Snapshot,
    /// Last client access per branch (heads and tags share the namespace).
    pub last_access: BTreeMap<String, u64>,
    pub last_fetch_start: Option<u64>,
    pub last_fetch_ok: Option<u64>,
    pub last_fetch_duration_ms: Option<u64>,
    /// Number of live refs the last successful fetch created or advanced.
    pub last_fetch_advanced: Option<usize>,
    /// Upstream ref moves refused by the append-only rule (stale upstream /
    /// tag rewrite). Keeping them here lets `status` show why a cached
    /// branch is older than the upstream without turning the fetch into an
    /// error (B14-C2).
    pub held_back: Vec<HeldBack>,
    pub last_error: Option<String>,
    pub failures: u32,
    pub backoff_until: Option<u64>,
    pub fetching: bool,
    pub force: bool,
    pub fetch_seq: u64,
    pub first_fetch_done: bool,
    pub totals: Totals,
}

impl RepoRt {
    pub fn persist_snapshot(&self, snapshot: &Snapshot) {
        if let Ok(bytes) = serde_json::to_vec_pretty(snapshot) {
            let _ = crate::util::write_atomic(&self.snapshot_file, &bytes);
        }
    }
}

/// Branch state for reporting: configured hot windows beat access recency.
pub fn branch_state(cfg: &RepoCfg, r: &ResolvedCfg, sh: &RepoShared, branch: &str, now: u64) -> &'static str {
    if cfg.is_hot(branch) {
        return "hot";
    }
    if let Some(t) = sh.last_access.get(branch) {
        if now < t.saturating_add(r.idle_timeout_s) {
            return "warm";
        }
    }
    "lazy"
}

pub fn repo_state(cfg: &RepoCfg, r: &ResolvedCfg, sh: &RepoShared, now: u64) -> &'static str {
    if sh.snapshot.refs.heads.keys().any(|b| cfg.is_hot(b)) {
        return "hot";
    }
    if sh
        .last_access
        .values()
        .any(|t| now < t.saturating_add(r.idle_timeout_s))
    {
        return "warm";
    }
    "lazy"
}

/// True when the repo worker should fetch now.
///
/// Precedence: an in-flight fetch or an active upstream backoff parks the
/// worker; then the first fetch, a forced refresh, the interval since the last
/// start, and finally "any hot branch or recent client access" decide.
pub fn compute_due(cfg: &RepoCfg, r: &ResolvedCfg, sh: &RepoShared, now: u64) -> bool {
    if sh.fetching {
        return false;
    }
    if let Some(until) = sh.backoff_until {
        if now < until {
            return false;
        }
    }
    if !sh.first_fetch_done || sh.force {
        return true;
    }
    if let Some(started) = sh.last_fetch_start {
        if now < started.saturating_add(r.refresh_interval_s) {
            return false;
        }
    }
    if !cfg.hot_branches.is_empty() {
        return true;
    }
    sh.last_access
        .values()
        .any(|t| now < t.saturating_add(r.idle_timeout_s))
}

/// Exponential backoff in seconds with small bounded jitter.
pub fn backoff_secs(failures: u32, base: u64, max: u64, seed: u64) -> u64 {
    let shift = failures.saturating_sub(1).min(16);
    let exp = base.saturating_mul(1u64 << shift);
    let capped = exp.min(max).max(1);
    let jitter = seed % (capped / 4 + 1);
    (capped + jitter).min(max.max(1))
}

fn dac_stamp_path(state_dir: &Path, repo: &str) -> PathBuf {
    state_dir.join("repos").join(format!("{repo}.dac.json"))
}

/// DAC pass at daemon start. A stamp binding `{group, epoch}` lets a restart
/// skip the full mirror walk: after the first full pass, git children inherit
/// the setgid group, so only the mutable surface (refs, packs, root files)
/// can gain entries. An incremental pass covers crash residue and new packs
/// without one chmod/chown per object — on a large mirror the full walk is a
/// per-restart O(objects) metadata storm, and the same walk used to run after
/// every 15 s refresh.
fn apply_group_at_load(m: &Mirror, state_dir: &Path, repo: &str, group: &str) -> Result<()> {
    let epoch = m
        .current_path()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let stamp_path = dac_stamp_path(state_dir, repo);
    let stamped = std::fs::read(&stamp_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .map(|value| value["group"] == json!(group) && value["epoch"] == json!(epoch))
        .unwrap_or(false);
    if stamped {
        mirror::apply_group_mutable(&m.link, group)?;
    } else {
        mirror::apply_group(&m.link, group)?;
        let stamp = json!({"group": group, "epoch": epoch});
        if let Ok(bytes) = serde_json::to_vec_pretty(&stamp) {
            let _ = crate::util::write_atomic(&stamp_path, &bytes);
        }
    }
    Ok(())
}

pub struct Daemon {
    pub cfg: Config,
    pub repos: Vec<Arc<RepoRt>>,
    pub started: u64,
}

impl Daemon {
    /// Validate paths, create the epoch mirrors if needed, restore snapshots.
    pub fn load(cfg: Config) -> Result<Daemon> {
        std::fs::create_dir_all(&cfg.cache_root)?;
        std::fs::create_dir_all(&cfg.state_dir)?;
        std::fs::create_dir_all(cfg.state_dir.join("home/.config"))?;
        std::fs::create_dir_all(cfg.state_dir.join("repos"))?;
        std::fs::create_dir_all(cfg.state_dir.join("locks"))?;
        let home = cfg.state_dir.join("home");
        let askpass = mirror::prepare_askpass(&cfg.state_dir);
        let mut repos = Vec::new();
        for repo in &cfg.repos {
            let resolved = repo.resolve(&cfg.defaults);
            let m = Mirror::new(&cfg.cache_root, &repo.effective_path());
            let ctx = GitCtx::new(
                home.clone(),
                askpass.clone(),
                resolved.credential_file.clone(),
                resolved.credential_username.clone(),
            );
            let created = mirror::ensure_mirror(&m, repo, &ctx)?;
            // Deterministic packs: pins authored at creation, re-verified on
            // every fetch/repack (clone --mirror never inherits them).
            let repaired = mirror::apply_pack_pins(&m.git_dir(), &ctx)?;
            if !repaired.is_empty() {
                eprintln!(
                    "{}",
                    json!({
                        "ts": now_secs(),
                        "event": "pack_pins_written",
                        "repo": repo.name,
                        "keys": repaired,
                    })
                );
            }
            if let Some(group) = &repo.group {
                apply_group_at_load(&m, &cfg.state_dir, &repo.name, group)?;
            }
            // Keep the recorded origin URL in sync with config and drop any
            // remote-tracking fetch refspec (mirrors have no remote-tracking
            // branches; a stray refspec would let auxiliary git commands
            // write outside the append-only ref policy).
            let _ = mirror::run_git(
                &ctx,
                &[
                    "--git-dir".into(),
                    m.git_dir(),
                    "config".into(),
                    "remote.origin.url".into(),
                    repo.url.clone(),
                ],
                Duration::from_secs(30),
            );
            let _ = mirror::run_git(
                &ctx,
                &[
                    "--git-dir".into(),
                    m.git_dir(),
                    "config".into(),
                    "--unset-all".into(),
                    "remote.origin.fetch".into(),
                ],
                Duration::from_secs(30),
            );
            let snapshot_file = cfg.state_dir.join("repos").join(format!("{}.snapshot.json", repo.name));
            let persisted: Snapshot = std::fs::read(&snapshot_file)
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
            // Provenance re-verification: only serve a cached identity that
            // still describes this upstream and still matches the mirror.
            let mirror_refs = mirror::read_refs(&m, &ctx).unwrap_or_default();
            let (snapshot, dropped) = verified_snapshot(persisted, &repo.url, &mirror_refs);
            if dropped > 0 {
                eprintln!(
                    "{}",
                    json!({
                        "ts": now_secs(),
                        "event": "snapshot_provenance_dropped",
                        "repo": repo.name,
                        "dropped_identities": dropped,
                    })
                );
            }
            let rt = RepoRt {
                cfg: repo.clone(),
                r: resolved,
                m,
                ctx,
                lock_path: cfg.state_dir.join("locks").join(format!("{}.fetch.lock", repo.name)),
                snapshot_file,
                shared: Mutex::new(RepoShared {
                    snapshot,
                    ..RepoShared::default()
                }),
                cv: Condvar::new(),
            };
            eprintln!(
                "{} dtfs-gitcached: repo {} epoch={} created={}",
                crate::util::fmt_ts(now_secs()),
                repo.name,
                created.epoch,
                created.created
            );
            repos.push(Arc::new(rt));
        }
        Ok(Daemon {
            cfg,
            repos,
            started: now_secs(),
        })
    }

    pub fn repo(&self, name: &str) -> Result<&Arc<RepoRt>> {
        self.repos
            .iter()
            .find(|r| r.cfg.name == name)
            .ok_or_else(|| Error(format!("unknown repo {name:?}")))
    }

    /// Run workers, metrics ticker and the control socket; blocks forever.
    pub fn run(self: Arc<Self>, after_bind: impl FnOnce()) -> Result<()> {
        // Mirror content is group-readable, never world-readable; git children
        // inherit this umask so new packs/refs land at 0640 with the setgid
        // group of their directory.
        unsafe {
            libc::umask(0o027);
        }
        for rt in &self.repos {
            let rt = rt.clone();
            std::thread::Builder::new()
                .name(format!("repo-{}", rt.cfg.name))
                .spawn(move || worker(rt))
                .map_err(|e| Error(format!("spawn repo worker: {e}")))?;
        }
        if self.cfg.metrics_file.is_some() {
            let daemon = self.clone();
            std::thread::Builder::new()
                .name("metrics".into())
                .spawn(move || loop {
                    crate::metrics::write(&daemon);
                    std::thread::sleep(Duration::from_secs(10));
                })
                .map_err(|e| Error(format!("spawn metrics thread: {e}")))?;
        }
        let daemon = self.clone();
        let socket = self.cfg.socket.clone();
        let handle = std::thread::Builder::new()
            .name("control".into())
            .spawn(move || {
                if let Err(e) = crate::control::serve(&socket, daemon) {
                    eprintln!("dtfs-gitcached: control socket failed: {e}");
                    std::process::exit(1);
                }
            })
            .map_err(|e| Error(format!("spawn control thread: {e}")))?;
        after_bind();
        let _ = handle.join();
        Ok(())
    }

    pub fn status_json(&self) -> serde_json::Value {
        let now = now_secs();
        let repos: Vec<serde_json::Value> = self
            .repos
            .iter()
            .map(|rt| {
                let sh = rt.shared.lock().unwrap();
                let mut branches: Vec<serde_json::Value> = Vec::new();
                let mut push = |name: &str, kind: &str, sha: &str| {
                    branches.push(json!({
                        "name": name,
                        "kind": kind,
                        "sha": sha,
                        "state": branch_state(&rt.cfg, &rt.r, &sh, name, now),
                        "last_access": sh.last_access.get(name).copied(),
                    }));
                };
                for (name, sha) in &sh.snapshot.refs.heads {
                    push(name, "heads", sha);
                }
                for (name, sha) in &sh.snapshot.refs.tags {
                    push(name, "tags", sha);
                }
                json!({
                    "name": rt.cfg.name,
                    "url": rt.cfg.url,
                    "mirror": rt.m.link,
                    "state": repo_state(&rt.cfg, &rt.r, &sh, now),
                    "fetching": sh.fetching,
                    "head": sh.snapshot.head,
                    "snapshot_at": if sh.snapshot.at == 0 { None } else { Some(sh.snapshot.at) },
                    "last_fetch_start": sh.last_fetch_start,
                    "last_fetch_ok": sh.last_fetch_ok,
                    "last_fetch_duration_ms": sh.last_fetch_duration_ms,
                    "last_fetch_advanced": sh.last_fetch_advanced,
                    "held_back": sh.held_back,
                    "failures": sh.failures,
                    "backoff_until": sh.backoff_until,
                    "last_error": sh.last_error,
                    "totals": sh.totals,
                    "refresh_interval_s": rt.r.refresh_interval_s,
                    "idle_timeout_s": rt.r.idle_timeout_s,
                    "hot_branches": rt.cfg.hot_branches,
                    "branches": branches,
                })
            })
            .collect();
        json!({
            "ok": true,
            "daemon": {
                "version": crate::VERSION,
                "pid": std::process::id(),
                "started": self.started,
                "now": now,
                "socket": self.cfg.socket,
            },
            "repos": repos,
        })
    }

    /// Register a client access and (for lazy/unknown/forced cases) refresh.
    pub fn touch(
        &self,
        repo: &str,
        branch: Option<&str>,
        force: bool,
        wait: bool,
        wait_timeout: Duration,
    ) -> Result<serde_json::Value> {
        let rt = self.repo(repo)?;
        let mut sh = rt.shared.lock().unwrap();
        let now = now_secs();
        let branch_req = branch
            .map(str::to_string)
            .or_else(|| sh.snapshot.head.clone())
            .or_else(|| Some(rt.cfg.default_branch_name().to_string()));
        if let Some(name) = &branch_req {
            sh.last_access.insert(name.clone(), now);
        }
        let known = branch_req
            .as_ref()
            .and_then(|b| sh.snapshot.refs.find(b))
            .is_some();
        let was_lazy = branch_req
            .as_ref()
            .map(|b| branch_state(&rt.cfg, &rt.r, &sh, b, now) == "lazy")
            .unwrap_or(false);
        // A clone must read the last completed snapshot immediately; only a
        // forced warm or a branch without any snapshot waits for a refresh.
        let want_fresh = force || !known || was_lazy || sh.snapshot.at == 0;
        let forced = want_fresh;
        if forced {
            sh.force = true;
        }
        rt.cv.notify_all();
        let seq_start = sh.fetch_seq;
        if wait && want_fresh {
            let deadline = Instant::now() + wait_timeout;
            loop {
                let now = now_secs();
                let in_backoff = sh
                    .backoff_until
                    .map(|until| now < until)
                    .unwrap_or(false);
                if sh.fetch_seq != seq_start || in_backoff {
                    break;
                }
                if !sh.fetching && !compute_due(&rt.cfg, &rt.r, &sh, now) {
                    break;
                }
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    break;
                }
                let (guard, _) = rt
                    .cv
                    .wait_timeout(sh, remain.min(Duration::from_millis(500)))
                    .unwrap();
                sh = guard;
            }
        }
        let now = now_secs();
        let found = branch_req
            .as_ref()
            .and_then(|b| sh.snapshot.refs.find(b).map(|(kind, sha)| (b.clone(), kind, sha.clone())));
        let refreshed = sh.fetch_seq != seq_start;
        let state = branch_req
            .as_ref()
            .map(|b| branch_state(&rt.cfg, &rt.r, &sh, b, now))
            .unwrap_or("lazy");
        let Some((branch_name, kind, sha)) = found else {
            let known_heads: Vec<&String> = sh.snapshot.refs.heads.keys().take(20).collect();
            return Err(Error(format!(
                "branch {:?} not in mirror snapshot for {} (refreshed={} head={:?} known heads: {:?})",
                branch_req.unwrap_or_default(),
                repo,
                refreshed,
                sh.snapshot.head,
                known_heads
            )));
        };
        Ok(json!({
            "ok": true,
            "repo": repo,
            "branch": branch_name,
            "kind": kind,
            "sha": sha,
            "snapshot_at": if sh.snapshot.at == 0 { None } else { Some(sh.snapshot.at) },
            "state": state,
            "head": sh.snapshot.head,
            "mirror": rt.m.link,
            "upstream": rt.cfg.url,
            "forced_refresh": forced,
            "refreshed_during_wait": refreshed,
            "fetch_ok": sh.totals.fetch_ok,
            "fetch_err": sh.totals.fetch_err,
            "failures": sh.failures,
            "backoff_until": sh.backoff_until,
            "last_error": sh.last_error,
        }))
    }

    /// One-shot lifecycle refresh behind `dtfs-gitcached sync` (the
    /// install/CLI step): creates nothing (the caller already ran
    /// `Daemon::load`, which creates missing epochs and pins), fetches every
    /// selected repository exactly once under its single-flight lock, applies
    /// the append-only ref policy through the same path the worker uses, and
    /// persists the snapshot. A repository already being fetched by a running
    /// daemon is waited for (bounded), never silently skipped; a fetch error
    /// marks the report `ok=false` so an installer can fail closed.
    pub fn sync_repos(&self, only: Option<&str>) -> Result<serde_json::Value> {
        if let Some(name) = only {
            self.repo(name)?; // unknown repo is a usage error
        }
        let mut repos = Vec::new();
        let mut failed = false;
        for rt in &self.repos {
            if only.map(|name| name != rt.cfg.name).unwrap_or(false) {
                continue;
            }
            let wait = Duration::from_secs(rt.r.fetch_timeout_s.saturating_add(60));
            let lock = FileLock::acquire(&rt.lock_path, true, wait)?;
            if lock.is_none() {
                failed = true;
                repos.push(json!({
                    "repo": rt.cfg.name,
                    "ok": false,
                    "error": format!("fetch lock busy past {wait:?}"),
                }));
                continue;
            }
            let result = match mirror::fetch(&rt.m, &rt.cfg, &rt.r, &rt.ctx) {
                Ok(outcome) => FetchResult::Ok(outcome),
                Err(err) => FetchResult::Err(err.0),
            };
            let error = match &result {
                FetchResult::Err(err) => Some(err.clone()),
                FetchResult::SkippedLocked => Some("fetch lock busy".to_string()),
                FetchResult::Ok(_) => None,
            };
            let duration_ms = match &result {
                FetchResult::Ok(outcome) => Some(outcome.duration_ms),
                _ => None,
            };
            let mut sh = rt.shared.lock().unwrap();
            apply_fetch(rt, &mut sh, result);
            drop(lock);
            let entry = match error {
                Some(err) => {
                    failed = true;
                    json!({
                        "repo": rt.cfg.name,
                        "ok": false,
                        "error": err,
                    })
                }
                None => json!({
                    "repo": rt.cfg.name,
                    "ok": true,
                    "mirror": rt.m.link,
                    "epoch": rt.m.current_path().and_then(|p| {
                        p.file_name().map(|n| n.to_string_lossy().into_owned())
                    }),
                    "head": sh.snapshot.head,
                    "heads": sh.snapshot.refs.heads.len(),
                    "tags": sh.snapshot.refs.tags.len(),
                    "last_fetch_advanced": sh.last_fetch_advanced,
                    "held_back": sh.held_back,
                    "duration_ms": duration_ms,
                    "fetch_ok": sh.totals.fetch_ok,
                }),
            };
            repos.push(entry);
        }
        Ok(json!({
            "ok": !failed,
            "repos": repos,
        }))
    }
}

enum FetchResult {
    Ok(FetchOutcome),
    SkippedLocked,
    Err(String),
}

fn do_fetch(rt: &RepoRt) -> FetchResult {
    let _lock = match FileLock::acquire(&rt.lock_path, false, Duration::ZERO) {
        Ok(Some(lock)) => lock,
        Ok(None) => return FetchResult::SkippedLocked,
        Err(e) => return FetchResult::Err(format!("repo lock: {e}")),
    };
    match mirror::fetch(&rt.m, &rt.cfg, &rt.r, &rt.ctx) {
        Ok(outcome) => FetchResult::Ok(outcome),
        Err(err) => FetchResult::Err(err.0),
    }
}

fn worker(rt: Arc<RepoRt>) {
    loop {
        let mut sh = rt.shared.lock().unwrap();
        let now = now_secs();
        if compute_due(&rt.cfg, &rt.r, &sh, now) {
            sh.fetching = true;
            sh.force = false;
            sh.last_fetch_start = Some(now);
            drop(sh);
            let result = do_fetch(&rt);
            let mut sh = rt.shared.lock().unwrap();
            apply_fetch(&rt, &mut sh, result);
            sh.fetching = false;
            sh.fetch_seq += 1;
            rt.cv.notify_all();
            continue;
        }
        let _ = rt
            .cv
            .wait_timeout(sh, Duration::from_millis(500))
            .unwrap();
    }
}

fn apply_fetch(rt: &RepoRt, sh: &mut RepoShared, result: FetchResult) {
    let now = now_secs();
    match result {
        FetchResult::Ok(outcome) => {
            sh.totals.fetch_ok += 1;
            sh.last_fetch_ok = Some(now);
            sh.last_fetch_duration_ms = Some(outcome.duration_ms);
            sh.last_fetch_advanced = Some(outcome.advanced);
            sh.failures = 0;
            sh.backoff_until = None;
            sh.last_error = None;
            sh.first_fetch_done = true;
            let held_back = outcome.held_back.clone();
            let advanced = outcome.advanced;
            sh.snapshot = Snapshot {
                at: now,
                url: Some(rt.cfg.url.clone()),
                head: outcome.head.clone(),
                refs: outcome.refs,
            };
            sh.held_back = held_back.clone();
            rt.persist_snapshot(&sh.snapshot);
            if let Ok(repaired) = mirror::apply_pack_pins(&rt.m.git_dir(), &rt.ctx) {
                if !repaired.is_empty() {
                    eprintln!(
                        "{}",
                        json!({
                            "ts": now,
                            "event": "pack_pins_repaired_after_fetch",
                            "repo": rt.cfg.name,
                            "keys": repaired,
                        })
                    );
                }
            }
            if let Some(group) = &rt.cfg.group {
                if let Err(err) = mirror::apply_group_mutable(&rt.m.link, group) {
                    eprintln!(
                        "{}",
                        json!({
                            "ts": now,
                            "event": "group_apply_failed",
                            "repo": rt.cfg.name,
                            "group": group,
                            "error": err.0,
                        })
                    );
                }
            }
            let state = repo_state(&rt.cfg, &rt.r, sh, now);
            eprintln!(
                "{}",
                json!({
                    "ts": now,
                    "event": "fetch",
                    "repo": rt.cfg.name,
                    "result": "ok",
                    "duration_ms": outcome.duration_ms,
                    "heads": sh.snapshot.refs.heads.len(),
                    "tags": sh.snapshot.refs.tags.len(),
                    "head": sh.snapshot.head,
                    "advanced": advanced,
                    "held_back": held_back.len(),
                    "state": state,
                    "fetch_ok": sh.totals.fetch_ok,
                    "fetch_err": sh.totals.fetch_err,
                })
            );
            if !held_back.is_empty() {
                // The upstream tried to rewind a cached ref. The mirror keeps
                // the cached identity (B14-C2); surface the exact refs so an
                // operator can tell a stale upstream from a real force-push.
                eprintln!(
                    "{}",
                    json!({
                        "ts": now,
                        "event": "refs_held_back",
                        "repo": rt.cfg.name,
                        "refs": held_back,
                    })
                );
            }
            if rt.cfg.hot_branches.len() > 0
                && !sh.snapshot.refs.heads.keys().any(|b| rt.cfg.is_hot(b))
            {
                eprintln!(
                    "{}",
                    json!({
                        "ts": now,
                        "event": "hot_pattern_unmatched",
                        "repo": rt.cfg.name,
                        "hot_branches": rt.cfg.hot_branches,
                    })
                );
            }
        }
        FetchResult::SkippedLocked => {
            sh.totals.fetch_skipped_locked += 1;
            eprintln!(
                "{}",
                json!({
                    "ts": now,
                    "event": "fetch_skipped",
                    "repo": rt.cfg.name,
                    "reason": "lock_held",
                })
            );
        }
        FetchResult::Err(err) => {
            sh.totals.fetch_err += 1;
            sh.failures = sh.failures.saturating_add(1);
            let backoff = backoff_secs(
                sh.failures,
                rt.r.backoff_base_s,
                rt.r.backoff_max_s,
                now ^ u64::from(std::process::id()),
            );
            sh.backoff_until = Some(now.saturating_add(backoff));
            let message = err.chars().take(400).collect::<String>();
            sh.last_error = Some(message.clone());
            eprintln!(
                "{}",
                json!({
                    "ts": now,
                    "event": "fetch",
                    "repo": rt.cfg.name,
                    "result": "error",
                    "failures": sh.failures,
                    "backoff_s": backoff,
                    "error": message,
                    "fetch_ok": sh.totals.fetch_ok,
                    "fetch_err": sh.totals.fetch_err,
                })
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Defaults, RepoCfg};

    fn repo_cfg(hot: &[&str]) -> RepoCfg {
        RepoCfg {
            name: "r".into(),
            url: "https://example.invalid/r.git".into(),
            default_branch: None,
            path: None,
            group: None,
            hot_branches: hot.iter().map(|s| s.to_string()).collect(),
            refspecs: vec![],
            refresh_interval_s: None,
            idle_timeout_s: None,
            fetch_timeout_s: None,
            backoff_base_s: None,
            backoff_max_s: None,
            retain_epoch_days: None,
            credential_file: None,
            credential_username: None,
        }
    }

    fn resolved() -> ResolvedCfg {
        repo_cfg(&[]).resolve(&Defaults::default())
    }

    #[test]
    fn branch_states_follow_hot_and_idle() {
        let cfg = repo_cfg(&["main"]);
        let r = resolved();
        let mut sh = RepoShared::default();
        let now = 10_000u64;
        assert_eq!(branch_state(&cfg, &r, &sh, "main", now), "hot");
        assert_eq!(branch_state(&cfg, &r, &sh, "dev", now), "lazy");
        sh.last_access.insert("dev".into(), now - 10);
        assert_eq!(branch_state(&cfg, &r, &sh, "dev", now), "warm");
        sh.last_access.insert("dev".into(), now - r.idle_timeout_s - 1);
        assert_eq!(branch_state(&cfg, &r, &sh, "dev", now), "lazy");
    }

    #[test]
    fn due_respects_first_fetch_backoff_interval_and_lazy() {
        let cfg = repo_cfg(&[]);
        let r = resolved();
        let mut sh = RepoShared::default();
        let now = 10_000u64;
        assert!(compute_due(&cfg, &r, &sh, now), "first fetch always due");
        sh.first_fetch_done = true;
        assert!(!compute_due(&cfg, &r, &sh, now), "no hot branch, no access");
        sh.last_access.insert("dev".into(), now - 5);
        sh.last_fetch_start = Some(now);
        assert!(!compute_due(&cfg, &r, &sh, now), "interval not elapsed");
        sh.last_fetch_start = Some(now - r.refresh_interval_s - 1);
        assert!(compute_due(&cfg, &r, &sh, now), "warm access polls");
        sh.backoff_until = Some(now + 30);
        assert!(!compute_due(&cfg, &r, &sh, now), "backoff parks the worker");
        sh.backoff_until = None;
        sh.force = true;
        sh.last_fetch_start = Some(now);
        assert!(compute_due(&cfg, &r, &sh, now), "force beats interval");
    }

    #[test]
    fn hot_repo_polls_without_access() {
        let cfg = repo_cfg(&["main"]);
        let r = resolved();
        let mut sh = RepoShared::default();
        sh.first_fetch_done = true;
        let now = 10_000u64;
        sh.last_fetch_start = Some(now - r.refresh_interval_s - 1);
        assert!(compute_due(&cfg, &r, &sh, now));
        let mut refs = Refs::default();
        refs.heads.insert("main".into(), "a".repeat(40));
        sh.snapshot.refs = refs;
        assert_eq!(repo_state(&cfg, &r, &sh, now), "hot");
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(backoff_secs(1, 5, 600, 0), 5);
        assert_eq!(backoff_secs(2, 5, 600, 0), 10);
        assert_eq!(backoff_secs(3, 5, 600, 0), 20);
        assert_eq!(backoff_secs(10, 5, 600, 0), 600);
        assert!(backoff_secs(1, 5, 600, 3) <= 600);
        assert!(backoff_secs(1, 5, 600, 3) >= 5);
    }

    fn sha(byte: char) -> String {
        byte.to_string().repeat(40)
    }

    fn snapshot_with(url: Option<&str>, head: &str, main: &str, tag: &str) -> Snapshot {
        let mut refs = Refs::default();
        refs.heads.insert("main".into(), main.to_string());
        refs.tags.insert("v1".into(), tag.to_string());
        Snapshot {
            at: 42,
            url: url.map(str::to_string),
            head: Some(head.to_string()),
            refs,
        }
    }

    #[test]
    fn snapshot_is_kept_when_it_still_matches_the_mirror() {
        let url = "https://git.example.com/org/demo.git";
        let mut mirror = Refs::default();
        mirror.heads.insert("main".into(), sha('a'));
        mirror.tags.insert("v1".into(), sha('b'));
        let (verified, dropped) =
            verified_snapshot(snapshot_with(Some(url), "main", &sha('a'), &sha('b')), url, &mirror);
        assert_eq!(dropped, 0);
        assert_eq!(verified.at, 42);
        assert_eq!(verified.head.as_deref(), Some("main"));
        assert_eq!(verified.refs.heads.get("main").unwrap(), &sha('a'));
    }

    #[test]
    fn snapshot_entries_that_the_mirror_no_longer_carries_are_dropped() {
        let url = "https://example.invalid/r.git";
        let mut mirror = Refs::default();
        // Mirror moved main forward and lost the tag: the persisted snapshot
        // advertises an identity the mirror can no longer back.
        mirror.heads.insert("main".into(), sha('c'));
        let snap = snapshot_with(Some(url), "main", &sha('a'), &sha('b'));
        let (verified, dropped) = verified_snapshot(snap, url, &mirror);
        assert_eq!(dropped, 3, "head + main + tag");
        assert_eq!(verified.at, 0);
        assert!(verified.refs.heads.is_empty());
        assert!(verified.head.is_none());
    }

    #[test]
    fn snapshot_from_another_upstream_or_without_url_is_unverifiable() {
        let url = "https://example.invalid/r.git";
        let mut mirror = Refs::default();
        mirror.heads.insert("main".into(), sha('a'));
        mirror.tags.insert("v1".into(), sha('b'));
        let other = snapshot_with(Some("https://example.invalid/other.git"), "main", &sha('a'), &sha('b'));
        let (verified, dropped) = verified_snapshot(other, url, &mirror);
        assert_eq!(dropped, 3);
        assert_eq!(verified.at, 0);
        // Legacy files (no url field) parse but are not trusted.
        let legacy: Snapshot = serde_json::from_str(
            r#"{"at":7,"head":"main","refs":{"heads":{"main":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"tags":{}}}"#,
        )
        .unwrap();
        assert!(legacy.url.is_none());
        let (verified, dropped) = verified_snapshot(legacy, url, &mirror);
        assert_eq!(dropped, 2);
        assert_eq!(verified.at, 0);
    }

    fn temp_base(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "dtfs-gitcache-state-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn test_config(base: &Path) -> Config {
        let repo: RepoCfg =
            serde_json::from_value(json!({"name": "fixture", "url": "file:///nonexistent/upstream.git"}))
                .unwrap();
        Config {
            cache_root: base.join("cache"),
            state_dir: base.join("state"),
            socket: base.join("control.sock"),
            metrics_file: None,
            gitlab_api_base: None,
            api_token_file: None,
            defaults: Defaults::default(),
            repos: vec![repo],
        }
    }

    #[test]
    fn daemon_touch_fails_closed_for_unknown_repo_and_branch() {
        let base = temp_base("coldmiss");
        let daemon = Daemon::load(test_config(&base)).unwrap();
        let err = daemon
            .touch("ghost", None, false, false, Duration::from_secs(1))
            .unwrap_err();
        assert!(err.0.contains("unknown repo"), "{err}");
        // No snapshot has been fetched yet: a branch touch must fail closed
        // instead of pretending an identity (cold-miss, B14-C2).
        let err = daemon
            .touch("fixture", Some("does-not-exist"), false, false, Duration::from_secs(1))
            .unwrap_err();
        assert!(
            err.0.contains("not in mirror snapshot"),
            "unexpected error: {err}"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn daemon_load_drops_snapshot_that_does_not_match_the_mirror() {
        let base = temp_base("provenance");
        let cfg = test_config(&base);
        let daemon = Daemon::load(cfg.clone()).unwrap();
        let snapshot_file = daemon
            .cfg
            .state_dir
            .join("repos")
            .join("fixture.snapshot.json");
        let forged = json!({
            "at": 123,
            "url": "file:///nonexistent/upstream.git",
            "head": "main",
            "refs": {"heads": {"main": sha('a')}, "tags": {}},
        });
        std::fs::write(&snapshot_file, serde_json::to_vec(&forged).unwrap()).unwrap();
        drop(daemon);
        let daemon = Daemon::load(cfg).unwrap();
        let sh = daemon.repos[0].shared.lock().unwrap();
        assert_eq!(sh.snapshot.at, 0, "unbacked snapshot was served after restart");
        assert!(sh.snapshot.refs.heads.is_empty());
        drop(sh);
        std::fs::remove_dir_all(&base).ok();
    }
}
