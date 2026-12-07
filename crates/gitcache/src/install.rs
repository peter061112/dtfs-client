//! Git interception installer: render and register the node- or user-level
//! `url.<mirror>.insteadOf` mapping (plus exact `safe.directory` entries and
//! the native performance switches) through native `git config` calls.
//!
//! Single implementation, three scopes:
//!   `system` -> `git config --system`  (node-level cache node; /etc/gitconfig)
//!   `global` -> `git config --global`  (~/.gitconfig; per-user mirror)
//!   `file`   -> `git config --file P`  (explicit target; tests, cutover rigs)
//!
//! The mapping is plain-path `insteadOf`: an upstream group prefix
//! `https://host/group/` is rewritten to `<mirror_root>/group/`, where the
//! daemon keeps its bare mirrors (`<mirror_root>/group/<repo>.git`). A repo
//! without a mirror fails closed -- git never falls back upstream.
//!
//! `safe.directory` is git *protected* config: includes are not honoured for
//! it and git matches exact paths only, so the installer enumerates the
//! existing mirror links and writes one entry each. Re-run the installer
//! after adding a mirror (that is also the only file it does not manage
//! through the include).

use crate::config::Config;
use crate::{bail, Result};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Client-local mirror root (the client node's own disk, never a DTFS mount:
/// the cache is a local-disk accelerator and the DTFS server stays fully
/// unaware of git data).
pub const DEFAULT_MIRROR_ROOT: &str = "/data/gitcache/mirrors";
pub const DEFAULT_URL_PREFIX: &str = "https://git.example.com/org/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    System,
    Global,
    File,
}

impl Scope {
    pub fn parse(text: &str) -> Result<Scope> {
        match text {
            "system" => Ok(Scope::System),
            "global" => Ok(Scope::Global),
            "file" => Ok(Scope::File),
            other => bail!("--scope must be system|global|file, got {other:?}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::System => "system",
            Scope::Global => "global",
            Scope::File => "file",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub mirror_root: PathBuf,
    /// Upstream URL prefixes, e.g. `https://git.example.com/sre/`.
    pub url_prefixes: Vec<String>,
    pub scope: Scope,
    /// Required for `Scope::File`; the config file `git config --file` edits.
    pub gitconfig_file: Option<PathBuf>,
    /// Include file to write (defaults per scope when `None`).
    pub conf: Option<PathBuf>,
    pub dry_run: bool,
    pub uninstall: bool,
    /// Environment forwarded to every `git config` child. Tests set
    /// `GIT_CONFIG_SYSTEM`/`GIT_CONFIG_GLOBAL` (git >= 2.32) so the real
    /// node/user configuration is never touched. Production passes nothing.
    pub git_env: Vec<(String, String)>,
}

impl Default for InstallOptions {
    fn default() -> InstallOptions {
        InstallOptions {
            mirror_root: PathBuf::from(DEFAULT_MIRROR_ROOT),
            url_prefixes: Vec::new(),
            scope: Scope::System,
            gitconfig_file: None,
            conf: None,
            dry_run: false,
            uninstall: false,
            git_env: Vec::new(),
        }
    }
}

/// One `insteadOf` pair: every URL starting with `prefix` is rewritten into
/// the bare mirrors under `mirror_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub prefix: String,
    pub mirror_dir: PathBuf,
}

/// Mirror path segment(s) a url prefix maps onto: the URL path with scheme
/// and authority removed (`https://host/sre/` -> `sre`, `file:///data/` ->
/// `data`, `/srv/cache/` -> `srv/cache`), with every segment validated.
pub fn group_path(prefix: &str) -> Result<String> {
    let path = if let Some((_scheme, rest)) = prefix.split_once("://") {
        match rest.split_once('/') {
            Some((_authority, path)) => path,
            None => "",
        }
    } else {
        if !prefix.starts_with('/') {
            bail!("url prefix must be an absolute URL or path: {prefix:?}");
        }
        prefix
    };
    let group = path.trim_matches('/');
    if group.is_empty() {
        bail!("url prefix has no path to map onto the mirror root: {prefix:?}");
    }
    for segment in group.split('/') {
        let valid = !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !valid {
            bail!("url prefix has an unsafe path segment {segment:?}: {prefix:?}");
        }
    }
    Ok(group.to_string())
}

pub fn mappings_from_prefixes(mirror_root: &Path, prefixes: &[String]) -> Result<Vec<Mapping>> {
    if prefixes.is_empty() {
        bail!("no url prefixes: pass --url-prefix or a config with repos");
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for prefix in prefixes {
        let group = group_path(prefix)?;
        if !seen.insert(group.clone()) {
            continue;
        }
        out.push(Mapping {
            prefix: prefix.clone(),
            mirror_dir: mirror_root.join(&group),
        });
    }
    Ok(out)
}

/// Derive group prefixes from the daemon config: for a repo at mirror path
/// `<group>/<name>` served from `<parent>/<name>.git` the prefix is
/// `<parent>/` (the join point with the mirror root).
pub fn prefixes_from_config(cfg: &Config) -> Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for repo in &cfg.repos {
        let rel = repo.effective_path();
        let name = rel.rsplit('/').next().unwrap_or(rel.as_str());
        let group = rel.rsplit_once('/').map(|(g, _)| g);
        let trimmed = repo.url.trim_end_matches('/').trim_end_matches(".git");
        let suffix = match group {
            Some(group) => format!("/{group}/{name}"),
            None => format!("/{name}"),
        };
        let prefix = if trimmed.ends_with(&suffix) {
            trimmed[..trimmed.len() - name.len()].to_string()
        } else {
            match trimmed.rsplit_once('/') {
                Some((parent, _)) => format!("{parent}/"),
                None => bail!(
                    "repo {}: cannot derive a url prefix from {:?}",
                    repo.name,
                    repo.url
                ),
            }
        };
        if !prefix.ends_with('/') {
            bail!(
                "repo {}: derived prefix {prefix:?} does not end with /",
                repo.name
            );
        }
        out.insert(prefix);
    }
    Ok(out.into_iter().collect())
}

/// The managed include file. Everything except `safe.directory` (protected
/// config, see module docs) travels through this file.
pub fn render_config(mirror_root: &Path, mappings: &[Mapping]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Managed by dtfs-gitcached install -- do not edit by hand.\n\
         # Mirror root: {}\n",
        mirror_root.display()
    ));
    out.push_str(
        "# Upstream URLs are redirected to the client-local bare mirrors (plain\n\
         # paths: same-filesystem clones hardlink objects when the node permits it,\n\
         # copy otherwise). A repository without a mirror fails closed: git never\n\
         # falls back upstream.\n\
         # Hardlink note: with fs.protected_hardlinks=1 a group member can hardlink\n\
         # a service-account-owned file only when it is group-writable, so the\n\
         # daemon keeps directories 2750 / files 0660.\n\
         # credential.helper= disables https credential prompts on this node: push\n\
         # over an SSH remote (ssh URLs are not rewritten).\n",
    );
    for mapping in mappings {
        out.push_str(&format!(
            "[url \"{}\"]\n    insteadOf = {}\n\n",
            mapping.mirror_dir.display(),
            mapping.prefix
        ));
    }
    out.push_str(
        "[checkout]\n    workers = 96\n\
         [feature]\n    manyFiles = true\n\
         [core]\n    untrackedCache = true\n    commitGraph = true\n    preloadIndex = true\n\
         [gc]\n    writeCommitGraph = true\n\
         [fetch]\n    writeCommitGraph = true\n\
         [index]\n    threads = 0\n\
         [maintenance]\n    auto = false\n\
         [protocol]\n    version = 2\n\
         [credential]\n    helper =\n",
    );
    out
}

fn env_home(git_env: &[(String, String)]) -> Option<PathBuf> {
    for (key, value) in git_env {
        if key == "HOME" {
            return Some(PathBuf::from(value));
        }
    }
    std::env::var_os("HOME").map(PathBuf::from)
}

pub fn default_conf_path(
    scope: Scope,
    gitconfig_file: Option<&Path>,
    opts: &InstallOptions,
) -> Result<PathBuf> {
    match scope {
        Scope::System => Ok(PathBuf::from("/etc/gitconfig.d/dtfs-git-cache.conf")),
        Scope::Global => {
            let xdg = opts
                .git_env
                .iter()
                .find(|(k, _)| k == "XDG_CONFIG_HOME")
                .map(|(_, v)| PathBuf::from(v))
                .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from));
            match xdg {
                Some(xdg) => Ok(xdg.join("git/dtfs-git-cache.conf")),
                None => env_home(&opts.git_env)
                    .map(|home| home.join(".config/git/dtfs-git-cache.conf"))
                    .ok_or_else(|| crate::Error("HOME is unset; pass --conf PATH".into())),
            }
        }
        Scope::File => {
            let target = gitconfig_file
                .ok_or_else(|| crate::Error("--scope file needs --gitconfig PATH".into()))?;
            Ok(target.with_extension("dtfs-git-cache.conf"))
        }
    }
}

/// Existing mirror links under `mirror_root` (symlinks only): the same
/// `<root>/*.git` and `<root>/*/*.git` shapes the node layout uses. These are
/// exactly the paths git reports in `safe.directory` lookups.
pub fn mirror_links(mirror_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(mirror_root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if path.extension().map(|e| e == "git").unwrap_or(false) {
                out.push(path);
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
                if child_meta.file_type().is_symlink()
                    && child_path.extension().map(|e| e == "git").unwrap_or(false)
                {
                    out.push(child_path);
                }
            }
        }
    }
    out.sort();
    out
}

fn git_config(
    opts: &InstallOptions,
    target: Option<&Path>,
    args: &[&str],
) -> Result<std::process::Output> {
    let mut cmd = Command::new("git");
    cmd.arg("config");
    // An explicit target always wins: legacy callers pass `--gitconfig` to
    // point the *system* installer at a scratch file (tests, cutover rigs).
    if let Some(file) = target {
        cmd.arg("--file").arg(file);
    } else {
        match opts.scope {
            Scope::System => {
                cmd.arg("--system");
            }
            Scope::Global => {
                cmd.arg("--global");
            }
            Scope::File => {
                return Err(crate::Error("--scope file needs --gitconfig".into()));
            }
        }
    }
    cmd.args(args);
    for (key, value) in &opts.git_env {
        cmd.env(key, value);
    }
    cmd.output()
        .map_err(|e| crate::Error(format!("spawn git config: {e}")))
}

fn git_config_values(
    opts: &InstallOptions,
    target: Option<&Path>,
    key: &str,
) -> Result<Vec<String>> {
    let out = git_config(opts, target, &["--get-all", key])?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect())
    } else {
        // Exit 1 means "key absent", which is the common case here.
        Ok(Vec::new())
    }
}

fn git_config_add(
    opts: &InstallOptions,
    target: Option<&Path>,
    key: &str,
    value: &str,
) -> Result<()> {
    let out = git_config(opts, target, &["--add", key, value])?;
    if !out.status.success() {
        bail!(
            "git config --add {key}={value} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn git_config_unset_all(
    opts: &InstallOptions,
    target: Option<&Path>,
    key: &str,
    value: &str,
) -> Result<()> {
    let out = git_config(opts, target, &["--unset-all", key, value])?;
    if !out.status.success() {
        // Exit 5 = key/value not found; the uninstaller is idempotent.
        let code = out.status.code();
        if code != Some(5) {
            bail!(
                "git config --unset-all {key}={value} failed ({code:?}): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    Ok(())
}

/// Install (or remove) the interception configuration. Returns a JSON
/// report with every action taken; nothing is written on `dry_run`.
pub fn install(opts: &InstallOptions) -> Result<serde_json::Value> {
    let mappings = mappings_from_prefixes(&opts.mirror_root, &opts.url_prefixes)?;
    let gitconfig_target = opts.gitconfig_file.clone();
    if opts.scope == Scope::File && gitconfig_target.is_none() {
        return Err(crate::Error("--scope file needs --gitconfig PATH".into()));
    }
    let conf = match &opts.conf {
        Some(conf) => conf.clone(),
        None => default_conf_path(opts.scope, gitconfig_target.as_deref(), opts)?,
    };

    let mut actions: Vec<String> = Vec::new();
    let links = mirror_links(&opts.mirror_root);

    if opts.uninstall {
        if !opts.dry_run {
            git_config_unset_all(
                opts,
                gitconfig_target.as_deref(),
                "include.path",
                &conf.display().to_string(),
            )?;
        }
        actions.push(format!("unset include.path {}", conf.display()));
        for link in &links {
            if !opts.dry_run {
                git_config_unset_all(
                    opts,
                    gitconfig_target.as_deref(),
                    "safe.directory",
                    &link.display().to_string(),
                )?;
            }
            actions.push(format!("unset safe.directory {}", link.display()));
        }
        if !opts.dry_run {
            match std::fs::remove_file(&conf) {
                Ok(()) => actions.push(format!("removed {}", conf.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => bail!("remove {}: {e}", conf.display()),
            }
        } else {
            actions.push(format!("would remove {}", conf.display()));
        }
        return Ok(json!({
            "ok": true,
            "uninstall": true,
            "dry_run": opts.dry_run,
            "scope": opts.scope.as_str(),
            "conf": conf,
            "gitconfig": gitconfig_target,
            "actions": actions,
        }));
    }

    if !opts.dry_run {
        // Lifecycle step 1 (create): the mirror root and one directory per
        // mapped group exist before the daemon (or `sync`) populates them.
        std::fs::create_dir_all(&opts.mirror_root)?;
        for mapping in &mappings {
            std::fs::create_dir_all(&mapping.mirror_dir)?;
        }
        let rendered = render_config(&opts.mirror_root, &mappings);
        crate::util::write_atomic(&conf, rendered.as_bytes())?;
        actions.push(format!("wrote {}", conf.display()));
    } else {
        actions.push(format!("would write {}", conf.display()));
    }

    let include_values = git_config_values(opts, gitconfig_target.as_deref(), "include.path")?;
    if !include_values
        .iter()
        .any(|value| value == &conf.display().to_string())
    {
        if !opts.dry_run {
            git_config_add(
                opts,
                gitconfig_target.as_deref(),
                "include.path",
                &conf.display().to_string(),
            )?;
        }
        actions.push(format!("add include.path {}", conf.display()));
    }

    // safe.directory: protected config, exact paths only -- enumerate the
    // existing mirror links (re-run the installer after adding a mirror).
    let safe_values = git_config_values(opts, gitconfig_target.as_deref(), "safe.directory")?;
    let mut safe_added = 0usize;
    for link in &links {
        let value = link.display().to_string();
        if safe_values.iter().any(|existing| existing == &value) {
            continue;
        }
        if !opts.dry_run {
            git_config_add(opts, gitconfig_target.as_deref(), "safe.directory", &value)?;
        }
        actions.push(format!("add safe.directory {value}"));
        safe_added += 1;
    }

    Ok(json!({
        "ok": true,
        "uninstall": false,
        "dry_run": opts.dry_run,
        "scope": opts.scope.as_str(),
        "conf": conf,
        "gitconfig": gitconfig_target,
        "mirror_root": opts.mirror_root,
        "mappings": mappings.iter().map(|m| json!({
            "prefix": m.prefix,
            "mirror_dir": m.mirror_dir,
        })).collect::<Vec<_>>(),
        "safe_directories_added": safe_added,
        "safe_directories_total": links.len(),
        "actions": actions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Defaults, RepoCfg};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_base(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "dtfs-gitcache-install-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn fixture_repo(name: &str, url: &str, path: Option<&str>) -> RepoCfg {
        RepoCfg {
            name: name.into(),
            url: url.into(),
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

    fn fixture_config(repos: Vec<RepoCfg>) -> Config {
        Config {
            cache_root: PathBuf::from("/data/gitcache/mirrors"),
            state_dir: PathBuf::from("/var/lib/dtfs-gitcached"),
            socket: PathBuf::from("/run/dtfs-gitcached.sock"),
            metrics_file: None,
            gitlab_api_base: None,
            api_token_file: None,
            defaults: Defaults::default(),
            repos,
        }
    }

    #[test]
    fn group_path_of_https_file_and_plain_path() {
        assert_eq!(
            group_path("https://git.example.com/sre/").unwrap(),
            "sre"
        );
        assert_eq!(
            group_path("https://git.example.com/sre/ftr/").unwrap(),
            "sre/ftr"
        );
        assert_eq!(group_path("file:///data/seed/").unwrap(), "data/seed");
        assert_eq!(group_path("/srv/gitcache/").unwrap(), "srv/gitcache");
        assert!(group_path("https://git.example.com/").is_err());
        assert!(group_path("https://git.example.com/sre/../etc/").is_err());
        assert!(group_path("relative/path/").is_err());
    }

    #[test]
    fn mappings_dedup_and_validate() {
        let root = Path::new("/data/gitcache/mirrors");
        let mappings = mappings_from_prefixes(
            root,
            &[
                "https://git.example.com/sre/".into(),
                "https://git.example.com/sre/".into(),
                "https://git.example.com/ftr/".into(),
            ],
        )
        .unwrap();
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].mirror_dir, root.join("sre"));
        assert_eq!(mappings[1].mirror_dir, root.join("ftr"));
        assert!(mappings_from_prefixes(root, &[]).is_err());
    }

    #[test]
    fn render_config_emits_insteadof_and_native_switches() {
        let root = Path::new("/data/gitcache/mirrors");
        let mappings = mappings_from_prefixes(
            root,
            &[
                "https://git.example.com/sre/".into(),
                "https://git.example.com/ftr/".into(),
            ],
        )
        .unwrap();
        let text = render_config(root, &mappings);
        assert!(text.contains(
            "[url \"/data/gitcache/mirrors/sre\"]\n    insteadOf = https://git.example.com/sre/\n"
        ));
        assert!(text.contains(
            "[url \"/data/gitcache/mirrors/ftr\"]\n    insteadOf = https://git.example.com/ftr/\n"
        ));
        // Native performance switches + the credential helper lockdown.
        assert!(text.contains("[checkout]\n    workers = 96"));
        assert!(text.contains("[feature]\n    manyFiles = true"));
        assert!(text.contains("[credential]\n    helper ="));
        assert!(text.contains("fails closed"));
        // A managed file must never be world-writable and carries the marker.
        assert!(text.starts_with("# Managed by dtfs-gitcached install"));
    }

    #[test]
    fn prefixes_from_config_derives_group_join_points() {
        let cfg = fixture_config(vec![
            fixture_repo(
                "demo",
                "https://git.example.com/org/demo.git",
                Some("sre/demo"),
            ),
            fixture_repo(
                "ftr",
                "https://git.example.com/ftr/ftr.git",
                Some("ftr/ftr"),
            ),
            fixture_repo(
                "plain",
                "https://git.example.com/sre/plain.git",
                Some("plain"),
            ),
        ]);
        let prefixes = prefixes_from_config(&cfg).unwrap();
        assert_eq!(
            prefixes,
            vec![
                "https://git.example.com/ftr/".to_string(),
                "https://git.example.com/sre/".to_string(),
            ]
        );
        // file:// upstream (the local acceptance rig) keeps its directory.
        let cfg = fixture_config(vec![fixture_repo(
            "seed",
            "file:///data/accept/seed.git",
            Some("seed"),
        )]);
        let prefixes = prefixes_from_config(&cfg).unwrap();
        assert_eq!(prefixes, vec!["file:///data/accept/".to_string()]);
    }

    #[test]
    fn install_global_scope_registers_include_and_safe_directory() {
        let base = temp_base("global");
        let mirror_root = base.join("mirrors");
        let link = mirror_root.join("sre/seed.git");
        std::fs::create_dir_all(mirror_root.join("epochs/seed-e1.git")).unwrap();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../epochs/seed-e1.git", &link).unwrap();
        // A plain directory ending in .git must not become a safe.directory
        // entry (only mirror links are registered).
        std::fs::create_dir_all(mirror_root.join("sre/not-a-link.git")).unwrap();

        let global = base.join("global.gitconfig");
        let conf = base.join("dtfs-git-cache.conf");
        let mut opts = InstallOptions {
            mirror_root: mirror_root.clone(),
            url_prefixes: vec!["https://gitlab.example/sre/".into()],
            scope: Scope::Global,
            conf: Some(conf.clone()),
            git_env: vec![
                ("GIT_CONFIG_GLOBAL".into(), global.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                ("HOME".into(), base.display().to_string()),
            ],
            ..InstallOptions::default()
        };
        let report = install(&opts).unwrap();
        assert_eq!(report["ok"], json!(true));

        let text = std::fs::read_to_string(&conf).unwrap();
        assert!(text.contains("insteadOf = https://gitlab.example/sre/"));
        let include = git_config_values(&opts, None, "include.path").unwrap();
        assert!(include.contains(&conf.display().to_string()));
        let safe = git_config_values(&opts, None, "safe.directory").unwrap();
        assert_eq!(safe, vec![link.display().to_string()]);

        // Idempotent: a second run adds no duplicate include/safe entries.
        let report2 = install(&opts).unwrap();
        assert_eq!(report2["safe_directories_added"], json!(0));
        assert_eq!(
            git_config_values(&opts, None, "include.path")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            git_config_values(&opts, None, "safe.directory")
                .unwrap()
                .len(),
            1
        );

        // Uninstall removes the include, the safe.directory entry and conf.
        opts.uninstall = true;
        let report3 = install(&opts).unwrap();
        assert_eq!(report3["uninstall"], json!(true));
        assert!(!conf.exists());
        assert!(git_config_values(&opts, None, "include.path")
            .unwrap()
            .is_empty());
        assert!(git_config_values(&opts, None, "safe.directory")
            .unwrap()
            .is_empty());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn install_dry_run_writes_nothing() {
        let base = temp_base("dry");
        let mirror_root = base.join("mirrors");
        let conf = base.join("out.conf");
        let global = base.join("global.gitconfig");
        let opts = InstallOptions {
            mirror_root: mirror_root.clone(),
            url_prefixes: vec!["https://gitlab.example/sre/".into()],
            scope: Scope::Global,
            conf: Some(conf.clone()),
            dry_run: true,
            git_env: vec![
                ("GIT_CONFIG_GLOBAL".into(), global.display().to_string()),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                ("HOME".into(), base.display().to_string()),
            ],
            ..InstallOptions::default()
        };
        let report = install(&opts).unwrap();
        assert_eq!(report["dry_run"], json!(true));
        assert!(!conf.exists());
        assert!(!mirror_root.exists());
        let actions = report["actions"].as_array().unwrap();
        assert!(actions
            .iter()
            .any(|a| a.as_str().unwrap().starts_with("would write")));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn install_file_scope_requires_a_target() {
        let opts = InstallOptions {
            url_prefixes: vec!["https://gitlab.example/sre/".into()],
            scope: Scope::File,
            ..InstallOptions::default()
        };
        let err = install(&opts).unwrap_err();
        assert!(err.0.contains("--gitconfig"), "{err}");
    }
}
