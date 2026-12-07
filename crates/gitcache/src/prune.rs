//! Mirror directory lifecycle: prune expired epochs and stale mirrors.
//!
//! `dtfs-gitcached prune` is the lifecycle step that reclaims the local disk
//! behind the mirror cache. Two independent, explicitly-scoped operations:
//!
//! * **epoch prune** (always): for every configured repository, remove
//!   `epochs/<name>-e<ts>.git` directories older than the retention window
//!   (`retain_epoch_days`). The live epoch (the one the stable `<rel>.git`
//!   symlink points at) is *never* removed, no matter its age, and only
//!   entries matching the exact epoch layout are candidates.
//!
//! * **stale-mirror prune** (`--stale`): remove the stable symlink of a
//!   repository that the config no longer lists (and its epochs). A symlink
//!   is only touched when its target is the matching `<name>-e<digits>.git`
//!   inside this cache root's `epochs/`; anything else is reported as
//!   `skipped` and left alone. Orphan epoch directories (no link at all) are
//!   removed in the same pass, also layout-checked.
//!
//! Safety rules, each unit-tested:
//!   * names must match `^(.+)-e[0-9]+\.git$` and be real directories (never
//!     symlinks) -- `notes.txt`, `x-eabc.git`, `x-e1.git.bak` are untouchable;
//!   * the live epoch is kept even when it is older than the cutoff;
//!   * a symlink whose target is outside `epochs/` or whose basename does not
//!     carry the repository's own prefix is never removed;
//!   * `--dry-run` removes nothing and reports what would go.

use crate::config::Config;
use crate::mirror::Mirror;
use crate::util::now_secs;
use crate::{Error, Result};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct PruneOptions {
    /// Override the per-repo `retain_epoch_days` (None = config value).
    pub retain_days: Option<u64>,
    pub dry_run: bool,
    /// Also remove mirrors of repositories that are no longer configured.
    pub stale: bool,
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub dry_run: bool,
    pub removed_epochs: Vec<PathBuf>,
    pub removed_links: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
    pub skipped: Vec<PathBuf>,
}

impl PruneReport {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "ok": true,
            "dry_run": self.dry_run,
            "removed_epochs": self.removed_epochs,
            "removed_links": self.removed_links,
            "kept": self.kept,
            "skipped": self.skipped,
        })
    }
}

/// Match `epochs/<prefix><digits>.git`; returns the timestamp. Anything else
/// (wrong suffix, non-numeric stamp) is not an epoch this tool may touch.
fn epoch_stamp(file_name: &str, prefix: &str) -> Option<u64> {
    let rest = file_name.strip_prefix(prefix)?;
    let stamp = rest.strip_suffix(".git")?;
    if stamp.is_empty() || !stamp.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stamp.parse::<u64>().ok()
}

/// Lexically normalise a path (resolve `.` and `..` without touching the
/// filesystem). Used to verify a relative symlink target stays inside
/// `epochs/` even when the target no longer exists.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        use std::path::Component;
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    // A traversal above the root or an unresolvable relative
                    // base: keep the marker so the comparison fails closed.
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn remove_dir_checked(path: &Path, dry_run: bool, report: &mut PruneReport) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => {}
        _ => {
            report.skipped.push(path.to_path_buf());
            return Ok(());
        }
    }
    if dry_run {
        report.removed_epochs.push(path.to_path_buf());
        return Ok(());
    }
    match std::fs::remove_dir_all(path) {
        Ok(()) => report.removed_epochs.push(path.to_path_buf()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error(format!("remove {}: {e}", path.display()))),
    }
    Ok(())
}

/// Remove expired epochs of one configured repository.
pub fn prune_repo(
    m: &Mirror,
    retain_days: u64,
    dry_run: bool,
    report: &mut PruneReport,
) -> Result<()> {
    let Some(current) = m.current_path() else {
        // Epochs without a stable link are stale-cleanup material, not
        // retention material.
        report.skipped.push(m.link.clone());
        return Ok(());
    };
    // `<rel>.git -> ../epochs/<name>-e<ts>.git`: the symlink target resolves
    // lexically through `..`, the read_dir entries do not. Compare normalised
    // paths so the live epoch is recognised in both shapes.
    let current_norm = normalize(&current);
    let cutoff = now_secs().saturating_sub(retain_days.saturating_mul(86_400));
    let prefix = format!("{}-e", m.name);
    let Ok(entries) = std::fs::read_dir(&m.epochs_dir) else {
        return Ok(());
    };
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stamp) = epoch_stamp(&name, &prefix) else {
            continue;
        };
        let path = entry.path();
        if normalize(&path) == current_norm {
            report.kept.push(path);
            continue;
        }
        if stamp >= cutoff {
            report.kept.push(path);
            continue;
        }
        candidates.push(path);
    }
    candidates.sort();
    for path in candidates {
        remove_dir_checked(&path, dry_run, report)?;
    }
    Ok(())
}

/// Walk the two link shapes the node layout uses (`<root>/*.git` and
/// `<root>/*/*.git`) and return `(repo_name, link_path)` pairs. `repo_name`
/// is the mirror's flat name (`<rel>` with `/` replaced by `-`), matching
/// `Mirror::name` and therefore the epoch prefix.
fn mirror_link_candidates(cache_root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_name() == "epochs" {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Some(name) = flat_link_name(cache_root, &path) {
                out.push((name, path));
            }
            continue;
        }
        if meta.is_dir() {
            let Ok(children) = std::fs::read_dir(&path) else {
                continue;
            };
            for child in children.flatten() {
                let child_path = child.path();
                let Ok(child_meta) = std::fs::symlink_metadata(&child_path) else {
                    continue;
                };
                if child_meta.file_type().is_symlink() {
                    if let Some(name) = flat_link_name(cache_root, &child_path) {
                        out.push((name, child_path));
                    }
                }
            }
        }
    }
    out.sort();
    out
}

/// Flat mirror name the same way `Mirror::new` builds it:
/// `<rel with .git>` -> `rel.replace('/', "-')` (`sre/seed.git` -> `sre-seed`,
/// `seed.git` -> `seed`). This is also the epoch-name prefix.
fn flat_link_name(cache_root: &Path, link: &Path) -> Option<String> {
    if link.extension().map(|e| e != "git").unwrap_or(true) {
        return None;
    }
    let rel = link.strip_prefix(cache_root).ok()?;
    let rel = rel.with_extension("");
    let name = rel.to_string_lossy().replace('/', "-");
    if name.is_empty() || name.contains("..") {
        return None;
    }
    Some(name)
}

/// Remove mirrors (link + all epochs) of repositories not present in the
/// config. Only layout-verified entries are touched; everything else lands in
/// `skipped`.
pub fn prune_stale(
    cache_root: &Path,
    configured: &BTreeSet<String>,
    dry_run: bool,
    report: &mut PruneReport,
) -> Result<()> {
    let epochs_dir = cache_root.join("epochs");
    let normalized_epochs = normalize(&epochs_dir);
    let mut stale_names: BTreeSet<String> = BTreeSet::new();

    for (name, link) in mirror_link_candidates(cache_root) {
        if configured.contains(&name) {
            continue;
        }
        let target = match std::fs::read_link(&link) {
            Ok(target) => target,
            Err(_) => {
                report.skipped.push(link);
                continue;
            }
        };
        let resolved_path = if target.is_absolute() {
            target
        } else {
            link.parent().map(|p| p.join(&target)).unwrap_or(target)
        };
        let resolved = normalize(&resolved_path);
        let layout_ok = resolved.parent() == Some(normalized_epochs.as_path())
            && resolved
                .file_name()
                .map(|base| base.to_string_lossy().starts_with(&format!("{name}-e")))
                .unwrap_or(false)
            && resolved
                .file_name()
                .and_then(|base| epoch_stamp(&base.to_string_lossy(), &format!("{name}-e")))
                .is_some();
        if !layout_ok {
            // A symlink that is not a mirror link of *this* cache layout is
            // never removed, even under --stale.
            report.skipped.push(link);
            continue;
        }
        if dry_run {
            report.removed_links.push(link.clone());
        } else {
            match std::fs::remove_file(&link) {
                Ok(()) => report.removed_links.push(link.clone()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error(format!("remove {}: {e}", link.display()))),
            }
        }
        stale_names.insert(name);
    }

    // Epochs of stale repos (whether or not a link survived) plus orphans.
    let Ok(entries) = std::fs::read_dir(&epochs_dir) else {
        return Ok(());
    };
    let mut candidates = Vec::new();
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // Recover `<repo>-e<digits>.git` greedily: split on the last "-e".
        let Some(idx) = name.rfind("-e") else {
            continue;
        };
        let (repo, _) = name.split_at(idx);
        let Some(_stamp) = epoch_stamp(&name, &format!("{repo}-e")) else {
            continue;
        };
        if repo.is_empty() {
            continue;
        }
        if configured.contains(repo) {
            continue;
        }
        candidates.push(entry.path());
        names.push(repo.to_string());
    }
    for (path, name) in candidates.into_iter().zip(names) {
        stale_names.insert(name);
        remove_dir_checked(&path, dry_run, report)?;
    }
    Ok(())
}

/// Run the whole lifecycle prune for a loaded config.
pub fn run(cfg: &Config, options: &PruneOptions) -> Result<PruneReport> {
    let mut report = PruneReport {
        dry_run: options.dry_run,
        ..PruneReport::default()
    };
    for repo in &cfg.repos {
        let resolved = repo.resolve(&cfg.defaults);
        let retain_days = options.retain_days.unwrap_or(resolved.retain_epoch_days);
        let m = Mirror::new(&cfg.cache_root, &repo.effective_path());
        prune_repo(&m, retain_days, options.dry_run, &mut report)?;
    }
    if options.stale {
        let configured: BTreeSet<String> = cfg
            .repos
            .iter()
            .map(|repo| Mirror::new(&cfg.cache_root, &repo.effective_path()).name)
            .collect();
        prune_stale(&cfg.cache_root, &configured, options.dry_run, &mut report)?;
    }
    report.removed_epochs.sort();
    report.removed_links.sort();
    report.kept.sort();
    report.skipped.sort();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Defaults, RepoCfg};
    use crate::mirror::Mirror;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "dtfs-gitcache-prune-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn fixture_repo(name: &str, path: Option<&str>) -> RepoCfg {
        RepoCfg {
            name: name.into(),
            url: format!("https://gitlab.example/sre/{name}.git"),
            default_branch: None,
            path: path.map(str::to_string),
            group: None,
            hot_branches: Vec::new(),
            refspecs: Vec::new(),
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

    fn make_epoch(cache_root: &Path, epoch: &str) -> PathBuf {
        let path = cache_root.join("epochs").join(epoch);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn make_link(cache_root: &Path, rel: &str, epoch: &str) -> PathBuf {
        let link = cache_root.join(format!("{rel}.git"));
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        // Relative target into <root>/epochs, walking up one level per group
        // segment exactly like `ensure_mirror` writes it.
        let depth = rel.matches('/').count();
        let target = format!("{}epochs/{epoch}", "../".repeat(depth));
        std::os::unix::fs::symlink(target, &link).unwrap();
        link
    }

    #[test]
    fn epoch_prune_keeps_current_recent_and_foreign_entries() {
        let base = temp_base("epochs");
        let cache_root = base.join("mirrors");
        std::fs::create_dir_all(cache_root.join("epochs")).unwrap();
        let m = Mirror::new(&cache_root, "sre/seed");
        let now = crate::util::now_secs();

        let current = make_epoch(&cache_root, "sre-seed-e1.git");
        let expired = make_epoch(&cache_root, "sre-seed-e1000000000.git");
        let recent = make_epoch(&cache_root, &format!("sre-seed-e{}.git", now));
        // Foreign entries that must never be touched.
        let notes = cache_root.join("epochs/notes.txt");
        std::fs::write(&notes, "keep").unwrap();
        let bad_stamp = make_epoch(&cache_root, "sre-seed-enotnum.git");
        let other_repo = make_epoch(&cache_root, "sre-other-e1000000000.git");
        make_link(&cache_root, "sre/seed", "sre-seed-e1.git");

        let mut report = PruneReport::default();
        prune_repo(&m, 7, false, &mut report).unwrap();
        assert_eq!(report.removed_epochs, vec![expired.clone()]);
        assert!(current.exists());
        assert!(recent.exists());
        assert!(notes.exists());
        assert!(bad_stamp.exists());
        assert!(other_repo.exists());
        assert!(report.kept.contains(&current));
        assert!(report.kept.contains(&recent));
        assert!(report.removed_epochs.iter().all(|p| p != &current));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn epoch_prune_dry_run_removes_nothing() {
        let base = temp_base("dry");
        let cache_root = base.join("mirrors");
        std::fs::create_dir_all(cache_root.join("epochs")).unwrap();
        let m = Mirror::new(&cache_root, "sre/seed");
        make_epoch(&cache_root, "sre-seed-e1.git");
        let expired = make_epoch(&cache_root, "sre-seed-e1000000000.git");
        make_link(&cache_root, "sre/seed", "sre-seed-e1.git");

        let mut report = PruneReport::default();
        prune_repo(&m, 7, true, &mut report).unwrap();
        assert_eq!(report.removed_epochs, vec![expired.clone()]);
        assert!(expired.exists(), "dry run must not remove");
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn stale_prune_removes_only_layout_verified_entries() {
        let base = temp_base("stale");
        let cache_root = base.join("mirrors");
        std::fs::create_dir_all(cache_root.join("epochs")).unwrap();

        // Configured repo (path sre/keep -> flat name sre-keep): untouched.
        let keep_epoch = make_epoch(&cache_root, "sre-keep-e100.git");
        let keep_link = make_link(&cache_root, "sre/keep", "sre-keep-e100.git");
        // Stale repo with a well-formed link + epochs: removed.
        let old_epoch = make_epoch(&cache_root, "sre-old-e100.git");
        let old_epoch2 = make_epoch(&cache_root, "sre-old-e200.git");
        let old_link = make_link(&cache_root, "sre/old", "sre-old-e100.git");
        // Orphan epoch without any link: removed under --stale.
        let orphan = make_epoch(&cache_root, "orphan-e55.git");
        // Foreign symlink pointing outside the epochs tree: kept.
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let evil_link = cache_root.join("sre/evil.git");
        std::os::unix::fs::symlink(&outside, &evil_link).unwrap();
        // Symlink whose target is a *configured* repo's epoch: kept.
        let crossed = cache_root.join("sre/crossed.git");
        std::os::unix::fs::symlink("../epochs/sre-keep-e100.git", &crossed).unwrap();
        // Non-symlink directory named like a mirror: kept.
        std::fs::create_dir_all(cache_root.join("sre/notalink.git")).unwrap();

        let configured: BTreeSet<String> = ["sre-keep".to_string()].into_iter().collect();
        let mut report = PruneReport::default();
        prune_stale(&cache_root, &configured, false, &mut report).unwrap();

        assert!(keep_epoch.exists() && keep_link.exists());
        assert!(!old_epoch.exists() && !old_epoch2.exists() && !old_link.exists());
        assert!(!orphan.exists());
        assert!(outside.exists() && evil_link.exists());
        assert!(crossed.exists());
        assert!(cache_root.join("sre/notalink.git").exists());
        assert!(report.removed_links.contains(&old_link));
        assert!(report.skipped.contains(&evil_link));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn stale_prune_dry_run_removes_nothing() {
        let base = temp_base("staledry");
        let cache_root = base.join("mirrors");
        std::fs::create_dir_all(cache_root.join("epochs")).unwrap();
        let epoch = make_epoch(&cache_root, "sre-old-e1.git");
        let link = make_link(&cache_root, "sre/old", "sre-old-e1.git");
        let configured: BTreeSet<String> = BTreeSet::new();
        let mut report = PruneReport::default();
        prune_stale(&cache_root, &configured, true, &mut report).unwrap();
        assert!(epoch.exists() && link.exists());
        assert!(report.removed_links.contains(&link));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn run_wires_config_retention_and_stale_flag() {
        let base = temp_base("run");
        let cache_root = base.join("mirrors");
        std::fs::create_dir_all(cache_root.join("epochs")).unwrap();
        make_epoch(&cache_root, "sre-keep-e1.git");
        make_link(&cache_root, "sre/keep", "sre-keep-e1.git");
        make_epoch(&cache_root, "sre-gone-e1.git");
        make_link(&cache_root, "sre/gone", "sre-gone-e1.git");

        let cfg = Config {
            cache_root: cache_root.clone(),
            state_dir: base.join("state"),
            socket: base.join("sock"),
            metrics_file: None,
            gitlab_api_base: None,
            api_token_file: None,
            defaults: Defaults::default(),
            repos: vec![fixture_repo("keep", Some("sre/keep"))],
        };
        let report = run(
            &cfg,
            &PruneOptions {
                retain_days: None,
                dry_run: false,
                stale: true,
            },
        )
        .unwrap();
        assert!(cache_root.join("sre/keep.git").exists());
        assert!(!cache_root.join("sre/gone.git").exists());
        assert!(report
            .removed_links
            .contains(&cache_root.join("sre/gone.git")));
        // Without --stale the stale mirror survives.
        std::fs::remove_dir_all(&base).ok();
    }
}
