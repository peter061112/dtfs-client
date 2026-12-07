//! CLI for the DTFS git-worktree fast path.  See crates/gitworktree/README.md
//! and prd/git-worktree-fastpath.md for the design and the acceptance
//! commands; output lines are stable `key=value` records for benchmark
//! harnesses.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use dtfs_gitworktree as gw;

const USAGE: &str = "\
usage: dtfs-git-worktree <command> [options]

commands:
  add <path> [<ref>]        create a worktree with the reflink-template fast path
      --repo DIR            repository to operate on (default: current directory)
      --template DIR        template checkout (default: sibling <repo>.dtfs-git-template)
      -b, --branch NAME     create a new branch at <ref> instead of detaching
      --jobs N              clone/copy workers (default: auto by mount regime -- 96
                        exclusive local-first, 256 shared; 0 = 4x CPUs)
      --fsck                additionally run `git fsck --no-progress`
      --ensure-template     create the template on demand if it is missing
      --plain               force the plain-checkout path (control runs)
      --no-persist-stat     do not persist the relaxed stat config in the worktree
  template ensure [--repo DIR] [--template DIR] [--ref REF]
      create or refresh the template checkout (default ref: main, else HEAD)
  template status [--repo DIR] [--template DIR]
      report template readiness, tip, file count and dirtiness
  remove <path> [--repo DIR] [--jobs N]
      delete a worktree's files in parallel and prune its metadata
  copy-tree <src> <dst> [--jobs N]
      clone/copy every file of <src> into <dst> (COW experiments, tests)
  --version
";

struct Args {
    positionals: Vec<OsString>,
    repo: Option<PathBuf>,
    template: Option<PathBuf>,
    branch: Option<String>,
    reference_flag: Option<String>,
    jobs: Option<usize>,
    fsck: bool,
    ensure_template: bool,
    plain: bool,
    persist_stat: bool,
}

fn parse(args: &[OsString]) -> Result<Args, String> {
    let mut out = Args {
        positionals: Vec::new(),
        repo: None,
        template: None,
        branch: None,
        reference_flag: None,
        jobs: None,
        fsck: false,
        ensure_template: false,
        plain: false,
        persist_stat: true,
    };
    let mut it = args.iter();
    while let Some(raw) = it.next() {
        let s = raw.to_string_lossy();
        let mut take_value = |flag: &str| -> Result<OsString, String> {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match s.as_ref() {
            "--repo" => out.repo = Some(PathBuf::from(take_value("--repo")?)),
            "--template" => out.template = Some(PathBuf::from(take_value("--template")?)),
            "-b" | "--branch" => {
                out.branch = Some(take_value("--branch")?.to_string_lossy().into_owned())
            }
            "--ref" => {
                out.reference_flag = Some(take_value("--ref")?.to_string_lossy().into_owned())
            }
            "--jobs" => {
                let v = take_value("--jobs")?;
                out.jobs = Some(
                    v.to_string_lossy()
                        .parse::<usize>()
                        .map_err(|_| format!("--jobs: not a number: {v:?}"))?,
                );
            }
            "--fsck" => out.fsck = true,
            "--ensure-template" => out.ensure_template = true,
            "--plain" => out.plain = true,
            "--no-persist-stat" => out.persist_stat = false,
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option {other}"));
            }
            _ => out.positionals.push(raw.clone()),
        }
    }
    Ok(out)
}

fn abs(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cwd: {e}"))?;
    Ok(cwd.join(path))
}

/// Worker default that follows the mount regime.  On a DTFS kernel mount the
/// mount's 64 RPC slots (DTFS_MAX_SLOTS) bound concurrency; measured optima
/// (2026-11-16, dtfs-worker) are ~96 workers on an exclusive local-first
/// mount (cheap metadata, CLONE-bound) and ~256 on a shared mount (every
/// metadata op is a server RTT, so extra in-flight requests pay off).
fn mount_default_jobs(target: &Path) -> usize {
    let Ok(mi) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return gw::DEFAULT_JOBS;
    };
    // Resolve through symlinks when possible; a not-yet-existing target uses
    // its closest existing ancestor.
    let resolved = target
        .ancestors()
        .find(|p| p.exists())
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
        .unwrap_or_else(|| target.to_path_buf());
    let mut best: Option<(usize, bool /*exclusive*/, bool /*dtfs*/)> = None;
    for line in mi.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 7 {
            continue;
        }
        let mountpoint = fields[4].replace("\\040", " ");
        if !resolved.starts_with(&mountpoint) {
            continue;
        }
        let dash = fields.iter().position(|f| *f == "-");
        let fstype = dash.and_then(|i| fields.get(i + 1)).copied().unwrap_or("");
        let super_opts = dash.and_then(|i| fields.get(i + 3)).copied().unwrap_or("");
        let exclusive = super_opts.split(',').any(|o| o == "exclusive=1");
        if best.map(|(l, _, _)| mountpoint.len() > l).unwrap_or(true) {
            best = Some((mountpoint.len(), exclusive, fstype == "dtfs"));
        }
    }
    match best {
        Some((_, true, true)) => gw::DEFAULT_JOBS,
        Some((_, _, true)) => 256,
        _ => gw::DEFAULT_JOBS,
    }
}

fn jobs_or_default(jobs: Option<usize>, target: Option<&Path>) -> usize {
    match jobs {
        None => target.map(mount_default_jobs).unwrap_or(gw::DEFAULT_JOBS),
        Some(0) => {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(8);
            (cpus * 4).min(256)
        }
        Some(n) => n,
    }
}

fn cmd_add(args: &Args) -> Result<(), String> {
    let path = args
        .positionals
        .first()
        .ok_or("add: missing <path>")?;
    let reference = args
        .positionals
        .get(1)
        .map(|s| s.to_string_lossy().into_owned())
        .or_else(|| args.reference_flag.clone());
    let repo = abs(args.repo.as_deref().unwrap_or(Path::new(".")))?;
    let opts = gw::AddOptions {
        repo,
        path: abs(Path::new(path))?,
        reference,
        template: args.template.clone().map(|t| abs(&t)).transpose()?,
        branch: args.branch.clone(),
        jobs: jobs_or_default(args.jobs, Some(&abs(Path::new(path))?)),
        fsck: args.fsck,
        ensure_template: args.ensure_template,
        plain: args.plain,
        persist_stat: args.persist_stat,
    };
    let r = gw::add_worktree(&opts)?;
    if let Some(note) = &r.note {
        println!("note={}", gw::json_escape(note));
    }
    println!(
        "mode={} path={} ref={} tip={} template_tip={} files={} dirs={} symlinks={} gitlinks={} bytes={} cloned={} cfr={} copied={} missing={} index={} healed={} fsck={}",
        r.mode.as_str(),
        r.path.display(),
        r.reference,
        r.tip,
        r.template_tip.as_deref().unwrap_or("-"),
        r.files,
        r.dirs,
        r.symlinks,
        r.gitlinks,
        r.bytes,
        r.cloned,
        r.cfr,
        r.copied,
        r.missing,
        if r.index_seeded { "seeded" } else { "none" },
        if r.healed { "yes" } else { "no" },
        match r.fsck_ok {
            None => "skipped",
            Some(true) => "ok",
            Some(false) => "FAILED",
        },
    );
    let t = &r.timings;
    println!(
        "timing metadata={:.3} mkdir={:.3} copy={:.3} index={:.3} fixup={:.3} verify={:.3} fsck={:.3} total={:.3}",
        t.metadata_s, t.mkdir_s, t.copy_s, t.index_s, t.fixup_s, t.verify_s, t.fsck_s, t.total_s
    );
    if !r.clone_errnos.is_empty() {
        let mut sorted = r.clone_errnos.clone();
        sorted.sort_unstable();
        sorted.dedup();
        println!("clone_fallback_errnos={sorted:?}");
    }
    if let Some(reason) = &r.fallback_reason {
        println!("fallback_reason={}", gw::json_escape(reason));
    }
    Ok(())
}

fn cmd_template(args: &Args, mode: &str) -> Result<(), String> {
    let repo = abs(args.repo.as_deref().unwrap_or(Path::new(".")))?;
    let info = gw::repo_info(&repo)?;
    let tpl = args
        .template
        .clone()
        .map(|t| abs(&t))
        .transpose()?
        .unwrap_or_else(|| info.default_template.clone());
    match mode {
        "ensure" => {
            let reference = args
                .reference_flag
                .clone()
                .unwrap_or_else(|| {
                    if gw::git_status_ok(&repo, &["rev-parse", "--verify", "main^{commit}"]) {
                        "main".to_string()
                    } else {
                        "HEAD".to_string()
                    }
                });
            let st = gw::ensure_template(&repo, &tpl, &reference)?;
            println!(
                "template={} tip={} files={} bytes={} created={}",
                st.dir.display(),
                st.tip,
                st.files,
                st.bytes,
                if st.created { "yes" } else { "no" }
            );
        }
        "status" => {
            let check = gw::inspect_template(&tpl);
            if !check.usable {
                println!(
                    "template={} ready=no reason={}",
                    tpl.display(),
                    gw::json_escape(&check.reason.unwrap_or_default())
                );
                return Ok(());
            }
            let tip = check.tip.unwrap();
            let (files, bytes) = gw::tree_summary(&repo, &tip)?;
            let dirty = gw::git_out(&tpl, &["status", "--porcelain"]).unwrap_or_default();
            println!(
                "template={} ready=yes tip={} files={} bytes={} dirty_entries={}",
                tpl.display(),
                tip,
                files,
                bytes,
                dirty.lines().count()
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn cmd_remove(args: &Args) -> Result<(), String> {
    let path = args.positionals.first().ok_or("remove: missing <path>")?;
    let repo = abs(args.repo.as_deref().unwrap_or(Path::new(".")))?;
    let start = std::time::Instant::now();
    let target = abs(Path::new(path))?;
    gw::remove_worktree(&repo, &target, jobs_or_default(args.jobs, Some(&target)))?;
    println!("removed={} total={:.3}", path.to_string_lossy(), start.elapsed().as_secs_f64());
    Ok(())
}

fn cmd_copy_tree(args: &Args) -> Result<(), String> {
    let src = args.positionals.first().ok_or("copy-tree: missing <src>")?;
    let dst = args.positionals.get(1).ok_or("copy-tree: missing <dst>")?;
    let src = abs(Path::new(src))?;
    let dst = abs(Path::new(dst))?;
    if dst.exists() {
        return Err(format!("copy-tree: destination {} exists", dst.display()));
    }
    // Enumerate by walking the source (no git involved).
    let mut entries = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = src.join(&rel);
        let rd = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("{}: {e}", dir.display()))?;
            let name = ent.file_name();
            let child = rel.join(&name);
            let ft = ent
                .file_type()
                .map_err(|e| format!("{}: {e}", child.display()))?;
            let oid = String::new();
            if ft.is_dir() {
                stack.push(child);
            } else if ft.is_symlink() {
                entries.push(gw::TreeEntry {
                    mode: 0o120000,
                    kind: gw::EntryKind::Symlink,
                    oid: oid.clone(),
                    rel: child,
                });
            } else {
                let mode = ent
                    .metadata()
                    .map(|m| {
                        use std::os::unix::fs::PermissionsExt;
                        if m.permissions().mode() & 0o111 != 0 {
                            0o100755
                        } else {
                            0o100644
                        }
                    })
                    .unwrap_or(0o100644);
                entries.push(gw::TreeEntry {
                    mode,
                    kind: gw::EntryKind::File,
                    oid,
                    rel: child,
                });
            }
        }
    }
    let start = std::time::Instant::now();
    let (out, mkdir_s) = gw::copy_tree(&src, &dst, &entries, jobs_or_default(args.jobs, Some(&dst)));
    let total = start.elapsed().as_secs_f64();
    let mut errnos = out.clone_errnos.clone();
    errnos.sort_unstable();
    errnos.dedup();
    println!(
        "copied files={} dirs={} symlinks={} bytes={} cloned={} cfr={} copied={} fallback_files={} errnos={:?}",
        entries.len(),
        out.dirs,
        out.symlinks,
        out.bytes,
        out.cloned,
        out.cfr,
        out.copied,
        out.fallback_files(),
        errnos
    );
    println!("timing mkdir={mkdir_s:.3} copy={:.3} total={total:.3}", total - mkdir_s);
    if !out.errors.is_empty() {
        return Err(format!("copy-tree: {} errors, first: {:?}", out.errors.len(), out.errors[0]));
    }
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    if argv.is_empty() {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    }
    if argv[0] == "--version" {
        println!("dtfs-git-worktree {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let command = argv[0].to_string_lossy().into_owned();
    let sub = match command.as_str() {
        "template" => argv.get(1).map(|s| s.to_string_lossy().into_owned()),
        _ => None,
    };
    let rest: Vec<OsString> = match command.as_str() {
        "template" => argv.iter().skip(2).cloned().collect(),
        _ => argv.iter().skip(1).cloned().collect(),
    };
    let args = match parse(&rest) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match (command.as_str(), sub.as_deref()) {
        ("add", _) => cmd_add(&args),
        ("template", Some(m @ ("ensure" | "status"))) => cmd_template(&args, m),
        ("template", _) => Err("template: expected 'ensure' or 'status'".into()),
        ("remove", _) => cmd_remove(&args),
        ("copy-tree", _) => cmd_copy_tree(&args),
        (other, _) => Err(format!("unknown command {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
