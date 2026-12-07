//! `dtfs-gitcached` — DTFS git mirror service.
//!
//! Subcommands:
//!   run     long-running mirror daemon (systemd unit on the cache node)
//!   check   validate config, mirrors and the git toolchain
//!   repack  deterministic epoch repack (+ commit-graph/MIDX), or index-only
//!
//! Also doubles as git's askpass helper (selected by environment, never argv).

use dtfs_gitcache::config::Config;
use dtfs_gitcache::state::Daemon;
use dtfs_gitcache::{askpass_entry, bail, config_path, mirror, util, Error, Result};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const USAGE: &str = "dtfs-gitcached - DTFS git mirror service\n\
usage:\n\
  dtfs-gitcached run    [--config PATH]\n\
  dtfs-gitcached check  [--config PATH] [--json]\n\
  dtfs-gitcached sync   [--config PATH] [--repo NAME] [--json]\n\
  dtfs-gitcached prune  [--config PATH] [--repo NAME] [--stale] [--retain-days N] [--dry-run] [--json]\n\
  dtfs-gitcached install [--config PATH] [--mirror-root PATH] [--url-prefix URL]...\n\
                        [--scope system|global|file] [--gitconfig PATH] [--conf PATH]\n\
                        [--dry-run] [--uninstall] [--json]\n\
  dtfs-gitcached repack [--config PATH] --repo NAME [--index-only]\n\
  dtfs-gitcached selftest --repo NAME [--workdir DIR]\n\
  dtfs-gitcached auth-sync [--repo NAME] [--dry-run]\n\
  dtfs-gitcached version\n\
config defaults to $DTFS_GITCACHED_CONFIG or /etc/dtfs-gitcached/config.json\n\
sync is the one-shot create+refresh lifecycle step (the same load path as `run`\n\
creates missing epochs and pins); prune is the reclamation step (expired epochs;\n\
add --stale for mirrors the config no longer lists). install renders the\n\
url.<mirror>.insteadOf mapping and registers it through native git config.\n\
`prune --repo NAME` never combines with --stale (stale is a whole-cache sweep).\n";

struct Flags {
    command: String,
    config: Option<String>,
    repo: Option<String>,
    workdir: Option<String>,
    json: bool,
    index_only: bool,
    dry_run: bool,
    mirror_root: Option<String>,
    url_prefixes: Vec<String>,
    scope: Option<String>,
    gitconfig: Option<String>,
    conf: Option<String>,
    uninstall: bool,
    stale: bool,
    retain_days: Option<u64>,
}

fn parse_args(args: &[String]) -> Result<Flags> {
    let mut flags = Flags {
        command: String::new(),
        config: None,
        repo: None,
        workdir: None,
        json: false,
        index_only: false,
        dry_run: false,
        mirror_root: None,
        url_prefixes: Vec::new(),
        scope: None,
        gitconfig: None,
        conf: None,
        uninstall: false,
        stale: false,
        retain_days: None,
    };
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--json" => flags.json = true,
            "--index-only" => flags.index_only = true,
            "--dry-run" => flags.dry_run = true,
            "--uninstall" => flags.uninstall = true,
            "--stale" => flags.stale = true,
            "--mirror-root" => {
                flags.mirror_root = Some(
                    iter.next()
                        .ok_or_else(|| Error("--mirror-root needs a path".into()))?
                        .clone(),
                );
            }
            "--url-prefix" => {
                flags.url_prefixes.push(
                    iter.next()
                        .ok_or_else(|| Error("--url-prefix needs a URL".into()))?
                        .clone(),
                );
            }
            "--scope" => {
                flags.scope = Some(
                    iter.next()
                        .ok_or_else(|| Error("--scope needs system|global|file".into()))?
                        .clone(),
                );
            }
            "--gitconfig" => {
                flags.gitconfig = Some(
                    iter.next()
                        .ok_or_else(|| Error("--gitconfig needs a path".into()))?
                        .clone(),
                );
            }
            "--conf" => {
                flags.conf = Some(
                    iter.next()
                        .ok_or_else(|| Error("--conf needs a path".into()))?
                        .clone(),
                );
            }
            "--retain-days" => {
                let value = iter
                    .next()
                    .ok_or_else(|| Error("--retain-days needs a number".into()))?;
                flags.retain_days = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| Error(format!("--retain-days: not a number: {value:?}")))?,
                );
            }
            "--workdir" => {
                flags.workdir = Some(
                    iter.next()
                        .ok_or_else(|| Error("--workdir needs a path".into()))?
                        .clone(),
                );
            }
            "--config" => {
                flags.config = Some(
                    iter.next()
                        .ok_or_else(|| Error("--config needs a path".into()))?
                        .clone(),
                );
            }
            "--repo" => {
                flags.repo = Some(
                    iter.next()
                        .ok_or_else(|| Error("--repo needs a name".into()))?
                        .clone(),
                );
            }
            "--version" | "version" => flags.command = "version".into(),
            other if other.starts_with("--config=") => {
                flags.config = Some(other["--config=".len()..].to_string());
            }
            other if other.starts_with("--mirror-root=") => {
                flags.mirror_root = Some(other["--mirror-root=".len()..].to_string());
            }
            other if other.starts_with("--url-prefix=") => {
                flags.url_prefixes.push(other["--url-prefix=".len()..].to_string());
            }
            other if other.starts_with("--scope=") => {
                flags.scope = Some(other["--scope=".len()..].to_string());
            }
            other if other.starts_with("--gitconfig=") => {
                flags.gitconfig = Some(other["--gitconfig=".len()..].to_string());
            }
            other if other.starts_with("--conf=") => {
                flags.conf = Some(other["--conf=".len()..].to_string());
            }
            other if other.starts_with("--retain-days=") => {
                let value = &other["--retain-days=".len()..];
                flags.retain_days = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| Error(format!("--retain-days: not a number: {value:?}")))?,
                );
            }
            other if other.starts_with("--repo=") => {
                flags.repo = Some(other["--repo=".len()..].to_string());
            }
            other if !other.starts_with('-') && flags.command.is_empty() => {
                flags.command = other.to_string();
            }
            other => bail!("unexpected argument {other:?} (see --help)"),
        }
    }
    if flags.command.is_empty() {
        bail!("missing subcommand (see --help)");
    }
    Ok(flags)
}

fn main() {
    // Die silently when a downstream pipe closes (e.g. `check | head`).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Some(code) = askpass_entry() {
        std::process::exit(code);
    }
    if let Err(err) = real_main() {
        eprintln!("dtfs-gitcached: {err}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags = parse_args(&args)?;
    match flags.command.as_str() {
        "version" => {
            println!("dtfs-gitcached {}", dtfs_gitcache::VERSION);
            Ok(())
        }
        "run" => run(config_path(flags.config.as_deref())),
        "check" => check(config_path(flags.config.as_deref()), flags.json),
        "sync" => sync(
            config_path(flags.config.as_deref()),
            flags.repo.clone(),
            flags.json,
        ),
        "prune" => prune(
            config_path(flags.config.as_deref()),
            &flags,
        ),
        "install" => install(config_path(flags.config.as_deref()), &flags),
        "repack" => repack(
            config_path(flags.config.as_deref()),
            flags.repo,
            flags.index_only,
        ),
        "selftest" => selftest(
            config_path(flags.config.as_deref()),
            flags.repo,
            flags.workdir,
        ),
        "auth-sync" => auth_sync(
            config_path(flags.config.as_deref()),
            flags.repo,
            flags.dry_run,
        ),
        other => bail!("unknown subcommand {other:?} (see --help)"),
    }
}

fn run(config_path: PathBuf) -> Result<()> {
    let cfg = Config::load(&config_path)?;
    if let Some(required) = &cfg.defaults.required_git_version {
        let ctx = mirror::GitCtx::new(cfg.state_dir.join("home"), None, None, None);
        let actual = mirror::git_version(&ctx).unwrap_or_else(|_| "unknown".into());
        if &actual != required {
            eprintln!(
                "{}",
                json!({
                    "ts": util::now_secs(),
                    "event": "git_version_mismatch",
                    "required": required,
                    "actual": actual,
                    "note": "pack bytes are only deterministic per git build",
                })
            );
        }
    }
    let daemon = Arc::new(Daemon::load(cfg)?);
    daemon.run(|| {})
}

fn check(config_path: PathBuf, as_json: bool) -> Result<()> {
    let cfg = Config::load(&config_path)?;
    let home = cfg.state_dir.join("home");
    let probe_ctx = mirror::GitCtx::new(home, None, None, None);
    let git_version = mirror::git_version(&probe_ctx).unwrap_or_else(|_| "unknown".into());
    let mut problems: Vec<String> = Vec::new();
    let mut repos = Vec::new();
    for repo in &cfg.repos {
        let r = repo.resolve(&cfg.defaults);
        let m = mirror::Mirror::new(&cfg.cache_root, &repo.effective_path());
        let current = m.current_path();
        let credential = r.credential_file.as_ref().map(|path| {
            let meta = std::fs::metadata(path);
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.as_ref()
                    .map(|md| md.permissions().mode() & 0o777)
                    .unwrap_or(0)
            };
            let exists = meta.is_ok();
            let secure = mode & 0o077 == 0;
            if !exists {
                problems.push(format!("repo {}: credential file missing", repo.name));
            } else if !secure {
                problems.push(format!(
                    "repo {}: credential file {:?} is group/world accessible (mode {:o})",
                    repo.name, path, mode
                ));
            }
            json!({"path": path, "exists": exists, "mode": format!("{mode:o}")})
        });
        if current.is_none() {
            problems.push(format!("repo {}: mirror not initialised", repo.name));
        }
        let pins = match &current {
            Some(path) => mirror::read_pack_pins(&path.display().to_string(), &probe_ctx),
            None => Default::default(),
        };
        if !pins.is_empty()
            && !mirror::PACK_PINS
                .iter()
                .all(|(key, expected)| pins.get(*key).map(|v| v == expected).unwrap_or(false))
        {
            problems.push(format!(
                "repo {}: pack pins not pinned (run the daemon or selftest)",
                repo.name
            ));
        }
        repos.push(json!({
            "name": repo.name,
            "url": repo.url,
            "mirror": m.link,
            "epoch_path": current,
            "head": spec_default_head(&m, &probe_ctx),
            "hot_branches": repo.hot_branches,
            "refresh_interval_s": r.refresh_interval_s,
            "idle_timeout_s": r.idle_timeout_s,
            "fetch_timeout_s": r.fetch_timeout_s,
            "retain_epoch_days": r.retain_epoch_days,
            "credential": credential,
            "group": repo.group,
            "pack_pins": pins,
        }));
    }
    let ping = dtfs_gitcache::control::call(&cfg.socket, &json!({"op": "ping"}), Duration::from_secs(2));
    let report = json!({
        "ok": problems.is_empty(),
        "config": config_path,
        "git_version": git_version,
        "required_git_version": cfg.defaults.required_git_version,
        "daemon_reachable": ping.is_ok(),
        "socket": cfg.socket,
        "cache_root": cfg.cache_root,
        "state_dir": cfg.state_dir,
        "repos": repos,
        "problems": problems,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "config {} git {} daemon_reachable={}",
            config_path.display(),
            git_version,
            ping.is_ok()
        );
        for repo in report["repos"].as_array().cloned().unwrap_or_default() {
            println!(
                "  repo {} url={} mirror={} hot={}",
                repo["name"].as_str().unwrap_or("-"),
                repo["url"].as_str().unwrap_or("-"),
                repo["mirror"].as_str().unwrap_or("-"),
                repo["hot_branches"],
            );
        }
        for problem in &problems {
            println!("  PROBLEM {problem}");
        }
        if problems.is_empty() {
            println!("ok");
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        std::process::exit(2);
    }
}

fn spec_default_head(m: &mirror::Mirror, ctx: &mirror::GitCtx) -> Option<String> {
    let out = mirror::run_git(
        ctx,
        &[
            "--git-dir".into(),
            m.git_dir(),
            "symbolic-ref".into(),
            "--short".into(),
            "HEAD".into(),
        ],
        Duration::from_secs(10),
    )
    .ok()?;
    if !out.success {
        return None;
    }
    let head = out.stdout_string().trim().to_string();
    if head.is_empty() {
        None
    } else {
        Some(head)
    }
}

fn sync(config_path: PathBuf, repo: Option<String>, as_json: bool) -> Result<()> {
    let cfg = Config::load(&config_path)?;
    // The same load path as `run`: creates missing epoch mirrors, writes and
    // re-reads the deterministic pack pins, applies the DAC template and
    // restores verified snapshots. This is the lifecycle "create" step.
    let daemon = Daemon::load(cfg)?;
    let report = daemon.sync_repos(repo.as_deref())?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{report}");
    }
    if report["ok"] != json!(true) {
        std::process::exit(2);
    }
    Ok(())
}

fn prune(config_path: PathBuf, flags: &Flags) -> Result<()> {
    let cfg = Config::load(&config_path)?;
    if flags.stale && flags.repo.is_some() {
        bail!("prune: --repo and --stale are mutually exclusive (stale is a whole-cache sweep)");
    }
    let options = dtfs_gitcache::prune::PruneOptions {
        retain_days: flags.retain_days,
        dry_run: flags.dry_run,
        stale: flags.stale,
    };
    let report = match &flags.repo {
        Some(name) => {
            // Single-repo epoch retention only; the stale sweep needs the
            // full configured set and is refused above.
            let mut single = cfg.clone();
            single.repos.retain(|r| &r.name == name);
            if single.repos.is_empty() {
                bail!("unknown repo {name:?}");
            }
            dtfs_gitcache::prune::run(&single, &options)?
        }
        None => dtfs_gitcache::prune::run(&cfg, &options)?,
    };
    let value = report.to_json();
    if flags.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("{value}");
    }
    Ok(())
}

fn install(config_path: PathBuf, flags: &Flags) -> Result<()> {
    use dtfs_gitcache::install as inst;
    let scope = match (flags.scope.as_deref(), flags.gitconfig.as_deref()) {
        (Some(scope), _) => inst::Scope::parse(scope)?,
        (None, Some(_)) => inst::Scope::File,
        (None, None) => inst::Scope::System,
    };
    if scope == inst::Scope::File && flags.gitconfig.is_none() {
        bail!("install: --scope file needs --gitconfig PATH");
    }
    // The config is optional for install (a fresh node has none yet); an
    // explicitly passed --config that fails to load is a hard error.
    let cfg = match Config::load(&config_path) {
        Ok(cfg) => Some(cfg),
        Err(err) => {
            if flags.config.is_some() {
                return Err(err);
            }
            None
        }
    };
    let mirror_root = flags
        .mirror_root
        .as_ref()
        .map(PathBuf::from)
        .or_else(|| cfg.as_ref().map(|cfg| cfg.cache_root.clone()))
        .unwrap_or_else(|| PathBuf::from(inst::DEFAULT_MIRROR_ROOT));
    let url_prefixes = if !flags.url_prefixes.is_empty() {
        flags.url_prefixes.clone()
    } else if let Some(cfg) = &cfg {
        inst::prefixes_from_config(cfg)?
    } else {
        vec![inst::DEFAULT_URL_PREFIX.to_string()]
    };
    let options = inst::InstallOptions {
        mirror_root,
        url_prefixes,
        scope,
        gitconfig_file: flags.gitconfig.as_ref().map(PathBuf::from),
        conf: flags.conf.as_ref().map(PathBuf::from),
        dry_run: flags.dry_run,
        uninstall: flags.uninstall,
        git_env: Vec::new(),
    };
    let report = inst::install(&options)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn repack(config_path: PathBuf, repo: Option<String>, index_only: bool) -> Result<()> {
    let repo = repo.ok_or_else(|| Error("repack requires --repo NAME".into()))?;
    let cfg = Config::load(&config_path)?;
    let repo_cfg = cfg
        .repo(&repo)
        .ok_or_else(|| Error(format!("unknown repo {repo:?}")))?
        .clone();
    let r = repo_cfg.resolve(&cfg.defaults);
    let m = mirror::Mirror::new(&cfg.cache_root, &repo_cfg.effective_path());
    let ctx = mirror::GitCtx::new(
        cfg.state_dir.join("home"),
        mirror::prepare_askpass(&cfg.state_dir),
        r.credential_file.clone(),
        r.credential_username.clone(),
    );
    if index_only {
        mirror::write_indexes(&m, &ctx)?;
        println!(
            "{}",
            json!({"ok": true, "repo": repo, "index_only": true, "mirror": m.link})
        );
        return Ok(());
    }
    let lock_path = cfg.state_dir.join("locks").join(format!("{repo}.fetch.lock"));
    let outcome = mirror::repack_epoch(&m, &r, &ctx, &lock_path)?;
    // The fresh epoch must satisfy the same interception contract as the live
    // one: deterministic pack pins (already applied inside repack_epoch
    // before publication) and, when configured, the DAC group. Only the
    // mutable surface changed in the new epoch (`cp -al` hardlinks the rest),
    // so an incremental group pass is enough.
    let repaired = mirror::apply_pack_pins(&m.git_dir(), &ctx)?;
    let mut group_applied = false;
    if let Some(group) = &repo_cfg.group {
        mirror::apply_group_mutable(&m.link, group)?;
        group_applied = true;
    }
    println!(
        "{}",
        json!({
            "ok": true,
            "repo": repo,
            "epoch": outcome.epoch,
            "path": outcome.path,
            "replaced": outcome.replaced,
            "removed_epochs": outcome.removed_epochs,
            "duration_ms": outcome.duration_ms,
            "git_version": outcome.git_version,
            "pack_files": outcome.pack_files,
            "pack_bytes": outcome.pack_bytes,
            "pack_pins_repaired_before_publish": outcome.pins_repaired,
            "pack_pins_repaired": repaired,
            "group_applied": group_applied,
        })
    );
    Ok(())
}

fn selftest(config_path: PathBuf, repo: Option<String>, workdir: Option<String>) -> Result<()> {
    let repo = repo.ok_or_else(|| Error("selftest requires --repo NAME".into()))?;
    let cfg = Config::load(&config_path)?;
    let repo_cfg = cfg
        .repo(&repo)
        .ok_or_else(|| Error(format!("unknown repo {repo:?}")))?
        .clone();
    let r = repo_cfg.resolve(&cfg.defaults);
    let m = mirror::Mirror::new(&cfg.cache_root, &repo_cfg.effective_path());
    let ctx = mirror::GitCtx::new(
        cfg.state_dir.join("home"),
        mirror::prepare_askpass(&cfg.state_dir),
        r.credential_file.clone(),
        r.credential_username.clone(),
    );
    // Same filesystem as the mirror: the hardlink assertion is meaningless
    // across filesystems (git falls back to copies).
    let workdir = workdir
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.cache_root.join(".selftest"));
    let report = mirror::selftest(&m, &ctx, &workdir)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report["ok"] != json!(true) {
        std::process::exit(1);
    }
    Ok(())
}

fn auth_sync(config_path: PathBuf, repo: Option<String>, dry_run: bool) -> Result<()> {
    let cfg = Config::load(&config_path)?;
    let targets: Vec<dtfs_gitcache::config::RepoCfg> = match repo {
        Some(name) => vec![cfg
            .repo(&name)
            .ok_or_else(|| Error(format!("unknown repo {name:?}")))?
            .clone()],
        None => cfg
            .repos
            .iter()
            .filter(|repo| repo.group.is_some())
            .cloned()
            .collect(),
    };
    if targets.is_empty() {
        bail!("auth-sync: no repos with a group configured");
    }
    let mut failed = false;
    for target in &targets {
        match dtfs_gitcache::auth::sync_repo(&cfg, target, dry_run) {
            Ok(report) => println!("{report}"),
            Err(err) => {
                println!(
                    "{}",
                    json!({"ok": false, "repo": target.name, "error": err.0})
                );
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
    Ok(())
}
