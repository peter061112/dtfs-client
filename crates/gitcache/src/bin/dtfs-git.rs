//! `dtfs-git` — client for the DTFS git mirror service.
//!
//! Subcommands:
//!   clone   clone a managed repo from the DTFS mirror (objects by alternates)
//!   warm    register access / force-refresh one branch
//!   status  show mirror and branch state machine
//!
//! The `worktree` subcommand is owned by a separate change and is not
//! implemented here.

use dtfs_gitcache::{askpass_entry, bail, config_path, control, util, Error, Result};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

const USAGE: &str = "dtfs-git - clone and warm via the DTFS git mirror\n\
usage:\n\
  dtfs-git clone REPO DEST [--branch B] [--no-checkout] [--no-reference]\n\
                            [--verify] [--json] [--wait-timeout-s N]\n\
  dtfs-git warm REPO[:BRANCH] [--json] [--wait-timeout-s N]\n\
  dtfs-git status [--repo NAME] [--json] [--all]\n\
global: --config PATH --socket PATH\n\
REPO may be a configured name (demo) or any URL suffix of it. Clones read the\n\
mirror's pinned refs snapshot and share its object store via --reference.\n";

#[derive(Default)]
struct Flags {
    command: String,
    positionals: Vec<String>,
    config: Option<String>,
    socket: Option<String>,
    branch: Option<String>,
    no_checkout: bool,
    no_reference: bool,
    verify: bool,
    json: bool,
    all: bool,
    repo: Option<String>,
    wait_timeout_s: u64,
}

fn parse_args(args: &[String]) -> Result<Flags> {
    let mut flags = Flags {
        wait_timeout_s: 900,
        ..Flags::default()
    };
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        let mut take_value = |name: &str| -> Result<String> {
            iter.next()
                .map(|v| v.clone())
                .ok_or_else(|| Error(format!("{name} needs a value")))
        };
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--no-checkout" => flags.no_checkout = true,
            "--no-reference" => flags.no_reference = true,
            "--verify" => flags.verify = true,
            "--json" => flags.json = true,
            "--all" => flags.all = true,
            "--config" => flags.config = Some(take_value("--config")?),
            "--socket" => flags.socket = Some(take_value("--socket")?),
            "--branch" => flags.branch = Some(take_value("--branch")?),
            "--repo" => flags.repo = Some(take_value("--repo")?),
            "--wait-timeout-s" => {
                flags.wait_timeout_s = take_value("--wait-timeout-s")?
                    .parse()
                    .map_err(|e| Error(format!("bad --wait-timeout-s: {e}")))?;
            }
            other if other.starts_with("--config=") => {
                flags.config = Some(other["--config=".len()..].to_string())
            }
            other if other.starts_with("--socket=") => {
                flags.socket = Some(other["--socket=".len()..].to_string())
            }
            other if other.starts_with("--branch=") => {
                flags.branch = Some(other["--branch=".len()..].to_string())
            }
            other if other.starts_with("--repo=") => {
                flags.repo = Some(other["--repo=".len()..].to_string())
            }
            other if other.starts_with("--wait-timeout-s=") => {
                flags.wait_timeout_s = other["--wait-timeout-s=".len()..]
                    .parse()
                    .map_err(|e| Error(format!("bad --wait-timeout-s: {e}")))?;
            }
            other if other.starts_with('-') => bail!("unexpected option {other:?} (see --help)"),
            other => {
                if flags.command.is_empty() {
                    flags.command = other.to_string();
                } else {
                    flags.positionals.push(other.to_string());
                }
            }
        }
    }
    if flags.command.is_empty() {
        bail!("missing subcommand (see --help)");
    }
    Ok(flags)
}

fn main() {
    // Die silently when a downstream pipe closes (`dtfs-git status | head`).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Some(code) = askpass_entry() {
        std::process::exit(code);
    }
    if let Err(err) = real_main() {
        eprintln!("dtfs-git: {err}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags = parse_args(&args)?;
    match flags.command.as_str() {
        "clone" => clone_cmd(flags),
        "warm" => warm_cmd(flags),
        "status" => status_cmd(flags),
        other => bail!("unknown subcommand {other:?} (see --help)"),
    }
}

fn require_config(flags: &Flags) -> Result<dtfs_gitcache::config::Config> {
    let path = config_path(flags.config.as_deref());
    dtfs_gitcache::config::Config::load(&path)
}

fn socket_path(flags: &Flags, cfg: &dtfs_gitcache::config::Config) -> PathBuf {
    flags
        .socket
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.socket.clone())
}

fn clone_cmd(flags: Flags) -> Result<()> {
    if flags.positionals.len() != 2 {
        bail!("clone needs REPO and DEST (see --help)");
    }
    let repo_arg = &flags.positionals[0];
    let dest = PathBuf::from(&flags.positionals[1]);
    let cfg = require_config(&flags)?;
    let repo = cfg
        .find_repo(repo_arg)
        .ok_or_else(|| {
            Error(format!(
                "repo {repo_arg:?} is not managed by dtfs-gitcached (configured: {})",
                cfg.repos
                    .iter()
                    .map(|r| r.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?
        .clone();
    if dest.exists() {
        let empty = dest
            .read_dir()
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if !empty {
            bail!("destination {} already exists and is not empty", dest.display());
        }
    }
    let dest_abs = if dest.is_absolute() {
        dest.clone()
    } else {
        std::env::current_dir()?.join(&dest)
    };
    let socket = socket_path(&flags, &cfg);
    let request = control::touch_request(
        &repo.name,
        flags.branch.as_deref(),
        false,
        true,
        flags.wait_timeout_s,
    );
    let reply = control::call(
        &socket,
        &request,
        Duration::from_secs(flags.wait_timeout_s.saturating_add(120)),
    )?;
    if reply["ok"] != json!(true) {
        bail!(
            "mirror service refused touch: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
    }
    let mirror_path = reply["mirror"]
        .as_str()
        .ok_or_else(|| Error("reply missing mirror path".into()))?
        .to_string();
    let upstream = reply["upstream"].as_str().unwrap_or("").to_string();
    let branch = reply["branch"].as_str().map(str::to_string);
    let snapshot_sha = reply["sha"].as_str().unwrap_or("").to_string();
    let snapshot_at = reply["snapshot_at"].as_u64();
    let state = reply["state"].as_str().unwrap_or("unknown").to_string();
    let reference = !flags.no_reference;

    let started = Instant::now();
    let mut command = Command::new("git");
    command.arg("clone");
    if flags.no_checkout {
        command.arg("--no-checkout");
    }
    if reference {
        command.arg("--reference").arg(&mirror_path);
    }
    if let Some(branch) = &branch {
        if flags.branch.is_some() {
            command.arg("--branch").arg(branch);
        }
    }
    command
        .arg(format!("file://{mirror_path}"))
        .arg(&dest_abs);
    let status = command
        .status()
        .map_err(|e| Error(format!("spawn git clone: {e}")))?;
    if !status.success() {
        bail!("git clone failed with {status}");
    }
    let clone_ms = started.elapsed().as_millis() as u64;

    // Fetch stays on the mirror (cached); push goes straight to the upstream.
    let _ = Command::new("git")
        .arg("-C")
        .arg(&dest_abs)
        .args(["remote", "set-url", "origin", &format!("file://{mirror_path}")])
        .status();
    if !upstream.is_empty() {
        let _ = Command::new("git")
            .arg("-C")
            .arg(&dest_abs)
            .args(["remote", "set-url", "--push", "origin", &upstream])
            .status();
    }

    if !snapshot_sha.is_empty() {
        let present = Command::new("git")
            .arg("-C")
            .arg(&dest_abs)
            .args(["cat-file", "-e", &format!("{snapshot_sha}^{{commit}}")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !present {
            bail!(
                "snapshot commit {snapshot_sha} missing from clone; mirror snapshot was not self-consistent"
            );
        }
    }

    // Provenance re-verification (B14-C2): the advertised snapshot is the
    // cache identity. The clone's checked-out HEAD must be exactly that
    // identity, or — if a refresh landed between `touch` and `clone` and the
    // mirror advanced — a descendant of it (mirror refs never rewind). A
    // divergent HEAD means the clone does not represent the identity this
    // command reports, so it fails closed instead of recording a false
    // provenance.
    let head_sha = Command::new("git")
        .arg("-C")
        .arg(&dest_abs)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default();
    let mut identity_verified = false;
    if !snapshot_sha.is_empty() && !head_sha.is_empty() {
        if head_sha == snapshot_sha {
            identity_verified = true;
        } else {
            let descends = Command::new("git")
                .arg("-C")
                .arg(&dest_abs)
                .args(["merge-base", "--is-ancestor", &snapshot_sha, &head_sha])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !descends {
                bail!(
                    "clone HEAD {} is not a descendant of the advertised mirror snapshot {}; \
                     refusing a clone with divergent provenance",
                    short_sha(&head_sha),
                    short_sha(&snapshot_sha)
                );
            }
        }
    }

    let record = json!({
        "tool": "dtfs-git",
        "version": dtfs_gitcache::VERSION,
        "cloned_at": util::now_secs(),
        "repo": repo.name,
        "upstream": upstream,
        "mirror": mirror_path,
        "branch": branch,
        "snapshot_sha": snapshot_sha,
        "snapshot_at": snapshot_at,
        "head_sha": head_sha,
        "identity_verified": identity_verified,
        "mirror_state": state,
        "reference": reference,
        "no_checkout": flags.no_checkout,
        "clone_ms": clone_ms,
    });
    let record_path = dest_abs.join(".git").join("dtfs-clone.json");
    util::write_atomic(&record_path, serde_json::to_vec_pretty(&record)?.as_slice())?;

    let mut fsck_ok = None;
    if flags.verify {
        let status = Command::new("git")
            .arg("-C")
            .arg(&dest_abs)
            .args(["fsck", "--full", "--strict"])
            .status()
            .map_err(|e| Error(format!("spawn git fsck: {e}")))?;
        fsck_ok = Some(status.success());
        if !status.success() {
            bail!("git fsck --full --strict failed in {}", dest_abs.display());
        }
    }

    if flags.json {
        let mut out = record.clone();
        out["ok"] = json!(true);
        out["dest"] = json!(dest_abs);
        if let Some(ok) = fsck_ok {
            out["fsck_ok"] = json!(ok);
        }
        println!("{}", serde_json::to_string(&out)?);
    } else {
        println!(
            "cloned {} branch={} -> {}",
            repo.name,
            branch.as_deref().unwrap_or("<head>"),
            dest_abs.display()
        );
        println!(
            "  mirror={} reference={} state={}",
            mirror_path, reference, state
        );
        println!(
            "  identity={} verified={}",
            short_sha(&head_sha),
            identity_verified
        );
        if let Some(at) = snapshot_at {
            println!(
                "  snapshot={} at {} ({} ago)",
                short_sha(&snapshot_sha),
                util::fmt_ts(at),
                util::ago(util::now_secs(), at)
            );
        }
        if !upstream.is_empty() {
            println!("  upstream={upstream} (push url)");
        }
        println!("  elapsed={:.2}s", clone_ms as f64 / 1000.0);
    }
    Ok(())
}

fn warm_cmd(flags: Flags) -> Result<()> {
    let arg = flags
        .positionals
        .first()
        .ok_or_else(|| Error("warm needs REPO[:BRANCH] (see --help)".to_string()))?;
    let (repo_arg, branch_arg) = match arg.split_once(':') {
        Some((repo, branch)) => (repo, Some(branch.to_string())),
        None => (arg.as_str(), None),
    };
    let branch_arg = flags.branch.clone().or(branch_arg);
    let cfg = require_config(&flags)?;
    let repo = cfg
        .find_repo(repo_arg)
        .ok_or_else(|| Error(format!("repo {repo_arg:?} is not managed by dtfs-gitcached")))?
        .clone();
    let socket = socket_path(&flags, &cfg);
    let request = control::touch_request(
        &repo.name,
        branch_arg.as_deref(),
        true,
        true,
        flags.wait_timeout_s,
    );
    let reply = control::call(
        &socket,
        &request,
        Duration::from_secs(flags.wait_timeout_s.saturating_add(120)),
    )?;
    if reply["ok"] != json!(true) {
        bail!(
            "warm refused: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
    }
    if flags.json {
        println!("{}", serde_json::to_string(&reply)?);
    } else {
        println!(
            "warm {}:{} state={} sha={} refreshed={} fetch_ok={} fetch_err={}",
            repo.name,
            reply["branch"].as_str().unwrap_or("<head>"),
            reply["state"].as_str().unwrap_or("?"),
            short_sha(reply["sha"].as_str().unwrap_or("")),
            reply["refreshed_during_wait"],
            reply["fetch_ok"],
            reply["fetch_err"],
        );
        if let Some(err) = reply["last_error"].as_str() {
            println!("  last_error={err}");
        }
    }
    Ok(())
}

fn status_cmd(flags: Flags) -> Result<()> {
    let cfg = require_config(&flags)?;
    let socket = socket_path(&flags, &cfg);
    let request = control::status_request(flags.repo.as_deref());
    let reply = control::call(&socket, &request, Duration::from_secs(30))?;
    if flags.json {
        println!("{}", serde_json::to_string_pretty(&reply)?);
        if reply["ok"] != json!(true) {
            std::process::exit(1);
        }
        return Ok(());
    }
    if reply["ok"] != json!(true) {
        bail!(
            "status failed: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
    }
    let now = reply["daemon"]["now"].as_u64().unwrap_or_else(util::now_secs);
    println!(
        "dtfs-gitcached v{} pid={} pid_started={} socket={}",
        reply["daemon"]["version"].as_str().unwrap_or("?"),
        reply["daemon"]["pid"],
        reply["daemon"]["started"]
            .as_u64()
            .map(util::fmt_ts)
            .unwrap_or_else(|| "-".into()),
        reply["daemon"]["socket"].as_str().unwrap_or("-"),
    );
    for repo in reply["repos"].as_array().cloned().unwrap_or_default() {
        let snapshot = repo["snapshot_at"]
            .as_u64()
            .map(|t| format!("{} ago", util::ago(now, t)))
            .unwrap_or_else(|| "never".into());
        println!(
            "repo {} state={} fetching={} head={} snapshot={}",
            repo["name"].as_str().unwrap_or("-"),
            repo["state"].as_str().unwrap_or("-"),
            repo["fetching"],
            repo["head"].as_str().unwrap_or("-"),
            snapshot,
        );
        println!("  upstream {}", repo["url"].as_str().unwrap_or("-"));
        println!("  mirror   {}", repo["mirror"].as_str().unwrap_or("-"));
        println!(
            "  fetches ok={} err={} skipped_locked={} failures={} intervals={}s/{}s",
            repo["totals"]["fetch_ok"],
            repo["totals"]["fetch_err"],
            repo["totals"]["fetch_skipped_locked"],
            repo["failures"],
            repo["refresh_interval_s"],
            repo["idle_timeout_s"],
        );
        if let Some(err) = repo["last_error"].as_str() {
            println!("  last_error {err}");
        }
        let branches = repo["branches"].as_array().cloned().unwrap_or_default();
        if branches.is_empty() {
            println!("  (no refs fetched yet)");
            continue;
        }
        println!(
            "  {:<44} {:<6} {:<6} {:<12} {:<10} {}",
            "BRANCH", "KIND", "STATE", "SHA", "SNAPSHOT", "LAST_ACCESS"
        );
        let limit = if flags.all { usize::MAX } else { 60 };
        for branch in branches.iter().take(limit) {
            let name = branch["name"].as_str().unwrap_or("-");
            let last_access = branch["last_access"]
                .as_u64()
                .map(|t| format!("{} ago", util::ago(now, t)))
                .unwrap_or_else(|| "-".into());
            let snap = repo["snapshot_at"]
                .as_u64()
                .map(|t| format!("{} ago", util::ago(now, t)))
                .unwrap_or_else(|| "-".into());
            println!(
                "  {:<44} {:<6} {:<6} {:<12} {:<10} {}",
                name,
                branch["kind"].as_str().unwrap_or("-"),
                branch["state"].as_str().unwrap_or("-"),
                short_sha(branch["sha"].as_str().unwrap_or("")),
                snap,
                last_access,
            );
        }
        if branches.len() > limit {
            println!("  ... {} more branches (use --all)", branches.len() - limit);
        }
    }
    Ok(())
}

fn short_sha(sha: &str) -> String {
    if sha.len() > 10 {
        sha[..10].to_string()
    } else {
        sha.to_string()
    }
}
