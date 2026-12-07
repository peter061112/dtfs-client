//! Small process/time/file helpers shared by the daemon and CLI.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// UTC `YYYY-MM-DDTHH:MM:SSZ` for a unix timestamp.
pub fn fmt_ts(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-to-civil algorithm (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Compact age such as `3s`, `12m`, `2h5m`, `4d` for `now - then` seconds.
pub fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86_400 {
        format!("{}h{}m", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}d", s / 86_400)
    }
}

/// Shell-style glob: `*` matches any run (including `/`), `?` one character.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Exclusive advisory lock on a lock file. The lock dies with the process.
pub struct FileLock {
    _file: fs::File,
}

impl FileLock {
    /// `Ok(None)` when non-blocking and the lock is held elsewhere.
    pub fn acquire(path: &Path, blocking: bool, timeout: Duration) -> io::Result<Option<FileLock>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let deadline = Instant::now() + timeout;
        loop {
            let flags = libc::LOCK_EX | if blocking { 0 } else { libc::LOCK_NB };
            let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
            if rc == 0 {
                return Ok(Some(FileLock { _file: file }));
            }
            if !blocking {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("lock {} busy past {:?}", path.display(), timeout),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Result of running one child command under a wall-clock timeout.
pub struct TimedOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub duration_ms: u64,
}

impl TimedOutput {
    pub fn stdout_string(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_tail(&self, limit: usize) -> String {
        let text = String::from_utf8_lossy(&self.stderr);
        let trimmed = text.trim();
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.len() <= limit {
            trimmed.to_string()
        } else {
            chars[chars.len() - limit..].iter().collect()
        }
    }
}

#[derive(Clone)]
pub struct CmdSpec {
    pub program: String,
    pub args: Vec<String>,
    pub envs: Vec<(String, String)>,
    pub timeout: Duration,
    /// Bytes fed to the child's stdin (closed after the write). Used for
    /// batched git plumbing (`update-ref --stdin`, `cat-file --batch-check`)
    /// so per-ref work stays one process instead of O(refs) spawns.
    pub stdin_bytes: Option<Vec<u8>>,
}

impl CmdSpec {
    pub fn new(program: &str) -> CmdSpec {
        CmdSpec {
            program: program.to_string(),
            args: Vec::new(),
            envs: Vec::new(),
            timeout: Duration::from_secs(600),
            stdin_bytes: None,
        }
    }
    pub fn stdin(mut self, bytes: impl Into<Vec<u8>>) -> CmdSpec {
        self.stdin_bytes = Some(bytes.into());
        self
    }
    pub fn arg(mut self, value: impl Into<String>) -> CmdSpec {
        self.args.push(value.into());
        self
    }
    pub fn args<I: IntoIterator<Item = S>, S: Into<String>>(mut self, values: I) -> CmdSpec {
        for value in values {
            self.args.push(value.into());
        }
        self
    }
    pub fn env(mut self, key: &str, value: impl Into<String>) -> CmdSpec {
        self.envs.push((key.to_string(), value.into()));
        self
    }
    pub fn timeout(mut self, timeout: Duration) -> CmdSpec {
        self.timeout = timeout;
        self
    }

    /// Run with piped output, killing the whole process group on timeout.
    pub fn run(&self) -> io::Result<TimedOutput> {
        let started = Instant::now();
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .stdin(if self.stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &self.envs {
            command.env(key, value);
        }
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        if let Some(bytes) = self.stdin_bytes.clone() {
            // Write on a thread: a child that emits output before reading all
            // input must not deadlock against a full stdin pipe.
            let mut stdin = child.stdin.take().expect("piped stdin");
            std::thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
                // Dropping stdin closes the pipe (EOF for the child).
            });
        }
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let out_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });
        let pid = child.id() as i32;
        let deadline = Instant::now() + self.timeout;
        let mut timed_out = false;
        let status = loop {
            match child.try_wait()? {
                Some(status) => break Some(status),
                None => {
                    if Instant::now() >= deadline {
                        timed_out = true;
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                            libc::kill(pid, libc::SIGKILL);
                        }
                        break child.try_wait()?;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        };
        let stdout = out_handle.join().unwrap_or_default();
        let stderr = err_handle.join().unwrap_or_default();
        let duration_ms = started.elapsed().as_millis() as u64;
        Ok(TimedOutput {
            success: status.map(|s| s.success()).unwrap_or(false),
            code: status.and_then(|s| s.code()),
            stdout,
            stderr,
            timed_out,
            duration_ms,
        })
    }
}

/// PATH plus the fixed environment every git invocation gets. Home and XDG
/// point at the daemon state dir so ambient git config and credential helpers
/// never leak into mirror maintenance. `askpass` overrides the executable
/// git runs for credentials (a stable path beats the possibly-deleted
/// `current_exe` of a long-running daemon).
pub fn base_git_envs(home: &Path, askpass: Option<&Path>) -> Vec<(String, String)> {
    let mut envs = vec![
        ("HOME".to_string(), home.display().to_string()),
        (
            "XDG_CONFIG_HOME".to_string(),
            home.join(".config").display().to_string(),
        ),
        ("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string()),
        ("GIT_TERMINAL_PROMPT".to_string(), "0".to_string()),
        ("GIT_NO_REPLACE_OBJECTS".to_string(), "1".to_string()),
        ("LANG".to_string(), "C.UTF-8".to_string()),
        ("LC_ALL".to_string(), "C.UTF-8".to_string()),
        ("GIT_PROGRESS_DELAY".to_string(), "0".to_string()),
    ];
    let exe = askpass
        .map(|p| p.to_path_buf())
        .or_else(|| std::env::current_exe().ok());
    if let Some(exe) = exe {
        envs.push(("GIT_ASKPASS".to_string(), exe.display().to_string()));
    }
    envs
}

pub fn path_display(path: Option<&PathBuf>) -> String {
    path.map(|p| p.display().to_string())
        .unwrap_or_else(|| "-".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_format_as_utc() {
        assert_eq!(fmt_ts(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt_ts(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(fmt_ts(1_763_000_000), "2025-11-13T02:13:20Z");
    }

    #[test]
    fn ages_are_compact() {
        assert_eq!(ago(100, 100), "0s");
        assert_eq!(ago(100, 40), "1m");
        assert_eq!(ago(10_000, 10_000 - 7500), "2h5m");
        assert_eq!(ago(1_000_000, 1_000_000 - 200_000), "2d");
    }

    #[test]
    fn glob_matches_branches() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main2"));
        assert!(glob_match("release/*", "release/1.0"));
        assert!(glob_match("release/*", "release/1.0/hotfix"));
        assert!(!glob_match("release/*", "releases/1.0"));
        assert!(glob_match("*", "anything/here"));
        assert!(glob_match("v?.*", "v2.1"));
        assert!(!glob_match("v?.*", "v12.1"));
        assert!(glob_match("*hotfix", "release/1.0/hotfix"));
        assert!(glob_match("*fix*", "hotfix-branch"));
        assert!(!glob_match("*fix*", "release/1.0"));
    }

    #[test]
    fn atomic_write_replaces() {
        let dir = std::env::temp_dir().join(format!("dtfs-gc-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("a.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn command_timeout_kills_child() {
        let spec = CmdSpec::new("sh")
            .args(["-c", "sleep 30"])
            .timeout(Duration::from_millis(200));
        let out = spec.run().unwrap();
        assert!(out.timed_out);
        assert!(!out.success);
    }

    #[test]
    fn stdin_bytes_reach_the_child() {
        let spec = CmdSpec::new("cat")
            .stdin(b"refs/heads/main 0123\n".to_vec())
            .timeout(Duration::from_secs(10));
        let out = spec.run().unwrap();
        assert!(out.success, "{}", out.stderr_tail(200));
        assert_eq!(out.stdout_string(), "refs/heads/main 0123\n");
    }

    #[test]
    fn stdin_larger_than_a_pipe_buffer_does_not_deadlock() {
        // 1 MiB of ref lines: far beyond the 64 KiB pipe buffer, so the
        // writer thread and the reader must interleave.
        let payload: String = (0..40_000)
            .map(|i| format!("refs/heads/b{i} 0000000000000000000000000000000000000000\n"))
            .collect();
        let spec = CmdSpec::new("wc")
            .args(["-c"])
            .stdin(payload.clone())
            .timeout(Duration::from_secs(30));
        let out = spec.run().unwrap();
        assert!(out.success, "{}", out.stderr_tail(200));
        assert_eq!(
            out.stdout_string().trim().parse::<usize>().unwrap(),
            payload.len()
        );
    }
}
