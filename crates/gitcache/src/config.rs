//! Daemon configuration (JSON, mirrored after the dtfs-server config style).

use crate::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const DEFAULT_REFRESH_INTERVAL_S: u64 = 15;
pub const DEFAULT_IDLE_TIMEOUT_S: u64 = 1800;
pub const DEFAULT_FETCH_TIMEOUT_S: u64 = 600;
pub const DEFAULT_BACKOFF_BASE_S: u64 = 5;
pub const DEFAULT_BACKOFF_MAX_S: u64 = 600;
pub const DEFAULT_RETAIN_EPOCH_DAYS: u64 = 7;
pub const DEFAULT_CLONE_WAIT_TIMEOUT_S: u64 = 900;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    /// Root of the client-local mirror cache (the client node's own local
    /// disk, never a DTFS mount: the DTFS server stays unaware of git data).
    /// Holds `<repo>.git` symlinks and the `epochs/` tree; the node-level
    /// `insteadOf` mapping (`dtfs-gitcached install`) points upstream group
    /// URLs at this root.
    pub cache_root: PathBuf,
    /// Private daemon state: locks, snapshots, HOME for git children.
    pub state_dir: PathBuf,
    /// Unix domain control socket shared with `dtfs-git`.
    pub socket: PathBuf,
    /// Optional Prometheus textfile output (written atomically on change/tick).
    #[serde(default)]
    pub metrics_file: Option<PathBuf>,
    /// GitLab API base for `auth-sync` (default derived from repo URLs).
    #[serde(default)]
    pub gitlab_api_base: Option<String>,
    /// Token file for `auth-sync`; defaults to the repo credential file.
    /// The value is sent as a PRIVATE-TOKEN header and never appears in
    /// argv or logs.
    #[serde(default)]
    pub api_token_file: Option<PathBuf>,
    #[serde(default)]
    pub defaults: Defaults,
    pub repos: Vec<RepoCfg>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Defaults {
    pub refresh_interval_s: Option<u64>,
    pub idle_timeout_s: Option<u64>,
    pub fetch_timeout_s: Option<u64>,
    pub backoff_base_s: Option<u64>,
    pub backoff_max_s: Option<u64>,
    pub retain_epoch_days: Option<u64>,
    /// File holding the read-only upstream credential. Either a JSON object
    /// `{"username": ..., "password": ...}` or a single raw token line. The
    /// file is read per git invocation and never copied or logged.
    pub credential_file: Option<PathBuf>,
    /// Username when the credential file holds a bare token.
    pub credential_username: Option<String>,
    /// Pinned git version; a mismatch logs a warning (pack bytes are only
    /// deterministic per git build).
    pub required_git_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RepoCfg {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub default_branch: Option<String>,
    /// Relative mirror path under `cache_root` (default: the repo name).
    /// Node-level `insteadOf` uses a group prefix, so deployments set
    /// `<group>/<name>` (mirror lands at `<cache_root>/<group>/<name>.git`).
    #[serde(default)]
    pub path: Option<String>,
    /// Local unix group that may read this mirror (DAC, fail-closed).
    /// `auth-sync` maintains its membership from GitLab project members.
    #[serde(default)]
    pub group: Option<String>,
    /// Branches refreshed on the interval regardless of client access.
    #[serde(default)]
    pub hot_branches: Vec<String>,
    /// Fetch refspecs; defaults to all heads and tags.
    #[serde(default)]
    pub refspecs: Vec<String>,
    #[serde(default)]
    pub refresh_interval_s: Option<u64>,
    #[serde(default)]
    pub idle_timeout_s: Option<u64>,
    #[serde(default)]
    pub fetch_timeout_s: Option<u64>,
    #[serde(default)]
    pub backoff_base_s: Option<u64>,
    #[serde(default)]
    pub backoff_max_s: Option<u64>,
    #[serde(default)]
    pub retain_epoch_days: Option<u64>,
    #[serde(default)]
    pub credential_file: Option<PathBuf>,
    #[serde(default)]
    pub credential_username: Option<String>,
}

/// Per-repo settings after defaults are applied.
#[derive(Debug, Clone)]
pub struct ResolvedCfg {
    pub refresh_interval_s: u64,
    pub idle_timeout_s: u64,
    pub fetch_timeout_s: u64,
    pub backoff_base_s: u64,
    pub backoff_max_s: u64,
    pub retain_epoch_days: u64,
    pub credential_file: Option<PathBuf>,
    pub credential_username: Option<String>,
}

pub fn default_refspecs() -> Vec<String> {
    vec![
        "+refs/heads/*:refs/heads/*".to_string(),
        "+refs/tags/*:refs/tags/*".to_string(),
    ]
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| crate::Error(format!("read config {}: {e}", path.display())))?;
        let cfg: Config = serde_json::from_str(&raw)
            .map_err(|e| crate::Error(format!("parse config {}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        require_absolute("cache_root", &self.cache_root)?;
        require_absolute("state_dir", &self.state_dir)?;
        require_absolute("socket", &self.socket)?;
        if self.repos.is_empty() {
            bail!("config has no repos");
        }
        let mut seen = BTreeSet::new();
        for repo in &self.repos {
            validate_repo(repo)?;
            if !seen.insert(repo.name.clone()) {
                bail!("duplicate repo name {:?}", repo.name);
            }
        }
        Ok(())
    }

    pub fn repo(&self, name: &str) -> Option<&RepoCfg> {
        self.repos.iter().find(|r| r.name == name)
    }

    /// Match a clone argument: bare repo name, any URL suffix, or the exact URL.
    ///
    /// Suffixes must fall on a path-segment boundary: `iac` must not resolve
    /// the `.../demo` mirror. A loose suffix match would let a cold-miss or
    /// typo'd clone silently serve a different repository's identity, which is
    /// exactly what the fail-closed cache contract forbids.
    pub fn find_repo(&self, arg: &str) -> Option<&RepoCfg> {
        if let Some(repo) = self.repo(arg) {
            return Some(repo);
        }
        let normalized = arg.trim_end_matches('/').trim_end_matches(".git");
        let boundary = format!("/{normalized}");
        for repo in &self.repos {
            let url = repo.url.trim_end_matches('/').trim_end_matches(".git");
            if url == normalized || url.ends_with(&boundary) {
                return Some(repo);
            }
        }
        None
    }
}

impl RepoCfg {
    pub fn resolve(&self, defaults: &Defaults) -> ResolvedCfg {
        ResolvedCfg {
            refresh_interval_s: self
                .refresh_interval_s
                .or(defaults.refresh_interval_s)
                .unwrap_or(DEFAULT_REFRESH_INTERVAL_S),
            idle_timeout_s: self
                .idle_timeout_s
                .or(defaults.idle_timeout_s)
                .unwrap_or(DEFAULT_IDLE_TIMEOUT_S),
            fetch_timeout_s: self
                .fetch_timeout_s
                .or(defaults.fetch_timeout_s)
                .unwrap_or(DEFAULT_FETCH_TIMEOUT_S),
            backoff_base_s: self
                .backoff_base_s
                .or(defaults.backoff_base_s)
                .unwrap_or(DEFAULT_BACKOFF_BASE_S),
            backoff_max_s: self
                .backoff_max_s
                .or(defaults.backoff_max_s)
                .unwrap_or(DEFAULT_BACKOFF_MAX_S),
            retain_epoch_days: self
                .retain_epoch_days
                .or(defaults.retain_epoch_days)
                .unwrap_or(DEFAULT_RETAIN_EPOCH_DAYS),
            credential_file: self
                .credential_file
                .clone()
                .or_else(|| defaults.credential_file.clone()),
            credential_username: self
                .credential_username
                .clone()
                .or_else(|| defaults.credential_username.clone()),
        }
    }

    pub fn effective_refspecs(&self) -> Vec<String> {
        if self.refspecs.is_empty() {
            default_refspecs()
        } else {
            self.refspecs.clone()
        }
    }

    pub fn effective_path(&self) -> String {
        self.path.clone().unwrap_or_else(|| self.name.clone())
    }

    pub fn default_branch_name(&self) -> &str {
        self.default_branch.as_deref().unwrap_or("main")
    }

    pub fn is_hot(&self, branch: &str) -> bool {
        self.hot_branches
            .iter()
            .any(|pattern| crate::util::glob_match(pattern, branch))
    }
}

fn require_absolute(field: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("{field} must be an absolute path: {}", path.display());
    }
    Ok(())
}

fn validate_repo(repo: &RepoCfg) -> Result<()> {
    let name = &repo.name;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        || name == "epochs"
    {
        bail!("invalid repo name {name:?} (allowed: [A-Za-z0-9._-], not \"epochs\")");
    }
    if repo.url.trim().is_empty() {
        bail!("repo {name}: url is empty");
    }
    if !(repo.url.starts_with("https://")
        || repo.url.starts_with("http://")
        || repo.url.starts_with("file://")
        || repo.url.starts_with('/'))
    {
        bail!(
            "repo {name}: url must be http(s)://, file:// or an absolute path: {}",
            repo.url
        );
    }
    for pattern in &repo.hot_branches {
        if pattern.trim().is_empty() {
            bail!("repo {name}: empty hot_branches pattern");
        }
    }
    if let Some(path) = &repo.path {
        let valid = !path.is_empty()
            && !path.starts_with('/')
            && path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
            && path.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
            && path != "epochs";
        if !valid {
            bail!("repo {name}: invalid mirror path {path:?}");
        }
    }
    if let Some(group) = &repo.group {
        if group.is_empty()
            || !group
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            bail!("repo {name}: invalid unix group name {group:?}");
        }
    }
    for spec in &repo.refspecs {
        if !spec.starts_with('+') || !spec.contains(":refs/") {
            bail!("repo {name}: refspec must be forced and target refs/: {spec:?}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        serde_json::from_str(
            r#"{
              "cache_root": "/mnt/dtfs-gitcache/cache",
              "state_dir": "/var/lib/dtfs-gitcached",
              "socket": "/run/dtfs-gitcached.sock",
              "defaults": {
                "refresh_interval_s": 10,
                "credential_file": "/root/.store/cred.json",
                "credential_username": "sre-read"
              },
              "repos": [
                {
                  "name": "demo",
                  "url": "https://git.example.com/org/demo.git",
                  "hot_branches": ["main", "release/*"]
                }
              ]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn parses_defaults_and_resolves() {
        let cfg = sample();
        cfg.validate().unwrap();
        let repo = cfg.repo("demo").unwrap();
        let resolved = repo.resolve(&cfg.defaults);
        assert_eq!(resolved.refresh_interval_s, 10);
        assert_eq!(resolved.idle_timeout_s, DEFAULT_IDLE_TIMEOUT_S);
        assert_eq!(
            resolved.credential_file.as_deref().unwrap().to_str(),
            Some("/root/.store/cred.json")
        );
        assert_eq!(
            resolved.credential_username.as_deref(),
            Some("sre-read")
        );
        assert_eq!(repo.effective_refspecs(), default_refspecs());
        assert!(repo.is_hot("main"));
        assert!(repo.is_hot("release/1.0"));
        assert!(!repo.is_hot("feature/x"));
    }

    #[test]
    fn finds_repos_by_name_and_url() {
        let cfg = sample();
        assert_eq!(cfg.find_repo("demo").unwrap().name, "demo");
        assert_eq!(
            cfg.find_repo("https://git.example.com/org/demo.git")
                .unwrap()
                .name,
            "demo"
        );
        assert_eq!(
            cfg.find_repo("git.example.com/org/demo").unwrap().name,
            "demo"
        );
        assert!(cfg.find_repo("other").is_none());
    }

    #[test]
    fn suffix_matching_stops_at_path_segments() {
        let cfg = sample();
        // `find_repo` matches suffixes, but only whole path segments: a
        // typo'd or cold-miss name must not silently bind another repo's
        // cached identity.
        assert!(cfg.find_repo("iac").is_none());
        assert!(cfg.find_repo("reiac").is_none());
        assert!(cfg.find_repo("sre/demo").is_some());
        // Suffixes must line up with the URL's trailing segments; a longer
        // path that the URL does not end with is a different repository.
        assert!(cfg.find_repo("group/sre/demo").is_none());
        assert!(cfg.find_repo("sre/demo-other").is_none());
        assert!(cfg.find_repo("").is_none());
        assert!(cfg.find_repo(".git").is_none());
    }

    #[test]
    fn rejects_relative_paths_and_duplicates() {
        let mut cfg = sample();
        cfg.cache_root = PathBuf::from("relative");
        assert!(cfg.validate().is_err());

        let mut cfg = sample();
        cfg.repos.push(cfg.repos[0].clone());
        assert!(cfg.validate().is_err());

        let mut cfg = sample();
        cfg.repos[0].name = "epochs".into();
        assert!(cfg.validate().is_err());

        let mut cfg = sample();
        cfg.repos[0].refspecs = vec!["refs/heads/*:refs/heads/*".into()];
        assert!(cfg.validate().is_err());
    }
}
