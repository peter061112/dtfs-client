// SPDX-License-Identifier: GPL-2.0-only
//! `dtfs du` / `dtfs df`: per-directory usage from the kernel server's cached
//! USAGE(43) op (K-13/K-14, 2026-11-16 user ruling) and a statvfs-based df
//! whose `used` the kernel client fills from the same cache.
//!
//! The USAGE round trip speaks DTF1 directly to the kernel server
//! (`--kernel-server IPv4:port` plus `--token-file`, the same pair a kernel
//! mount uses); without it `du` falls back to a local recursive walk
//! (`source=walk`, the documented old-server path) and `df` reports plain
//! statvfs numbers.
//!
//! B12 hardening (2026-11-19): a peer/LB/NAT cut, an idle pruner or a server
//! handover park can reset the DTF1 connection. Both the USAGE round trip and
//! the mount getattr/statvfs probes in front of it are side-effect free, so
//! they reconnect and resend on the transport errno set (`ECONNRESET`,
//! `EPIPE`, `ETIMEDOUT`, `ENOTCONN`, `EHOSTUNREACH`, `ENETUNREACH`,
//! `ECONNREFUSED`) within a budget derived from `--timeout-seconds`, at most
//! two extra attempts. Server answers (ENOSYS, a refused token, a malformed
//! reply) are never retried, and the walk fallback stays visible in the
//! output with the number of attempts it took.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::json;

use dtfs_client::{Error, Result};

use crate::{bool_option, ioerror, kernel, output, Args};

/// One initial attempt plus the shared idempotent-retry allowance (≤2).
const USAGE_ATTEMPTS: u32 = dtfs_client::MAX_IDEMPOTENT_RETRIES + 1;
/// Total retry budget used when the caller did not thread one in.
pub(crate) const DEFAULT_RETRY_BUDGET_SECS: u64 = 30;

/// The transport errno set both the kernel client and `dtfs_client` retry on
/// (`dtfs_transport_retryable` / `is_transport_retryable`). These say the
/// connection died; they never describe the operation's effect.
fn transport_errno(code: i32) -> bool {
    matches!(
        code,
        libc::ECONNRESET
            | libc::EPIPE
            | libc::ETIMEDOUT
            | libc::ENOTCONN
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::ECONNREFUSED
    )
}

fn retry_delay(attempt: u32) -> Duration {
    // 20 ms then 100 ms: a reset socket reconnects immediately; the delay
    // only keeps a flapping peer from spinning.
    Duration::from_millis(match attempt {
        1 => 20,
        _ => 100,
    })
}

/// Bounded reconnect-and-resend for the CLI's side-effect-free control probes
/// (mount getattr / statvfs). The operation is retried only when the errno is
/// transport-classified and both the attempt allowance and the budget remain;
/// exhaustion surfaces one error naming the operation and attempt count.
fn retry_control_io<T>(
    op: &str,
    path: &Path,
    budget: Duration,
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<T> {
    let started = Instant::now();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match attempt() {
            Ok(value) => return Ok(value),
            Err(error) => {
                let transport = transport_errno(error.code);
                if transport && attempts < USAGE_ATTEMPTS && started.elapsed() < budget {
                    std::thread::sleep(retry_delay(attempts));
                    continue;
                }
                if transport && attempts > 1 {
                    return Err(Error::new(
                        error.code,
                        format!(
                            "{op} {} after {attempts} attempt(s) in {} ms: {}",
                            path.display(),
                            started.elapsed().as_millis(),
                            error.message
                        ),
                    ));
                }
                return Err(error);
            }
        }
    }
}

fn metadata_retry(path: &Path, budget: Duration) -> Result<std::fs::Metadata> {
    retry_control_io("getattr", path, budget, || {
        std::fs::metadata(path).map_err(ioerror)
    })
}

/// DTF1 control-channel constants (copies of kernel/dtf1_proto.h).
const DTF1_MAGIC: u32 = 0x4454_4631;
const DTF1_VERSION: u16 = 1;
const OP_AUTH: u16 = 1;
const OP_USAGE: u16 = 43;
const USAGE_REFRESH: u32 = 1 << 0;
const USAGE_WAIT: u32 = 1 << 1;
const STATE_NAMES: [&str; 6] = [
    "normal",
    "warming",
    "stale",
    "degraded",
    "upload_lag",
    "budget_wait",
];

#[derive(Debug)]
struct UsageReply {
    used_bytes: u64,
    files: u64,
    age_ms: u64,
    state: u32,
}

impl UsageReply {
    fn state_name(&self) -> &'static str {
        STATE_NAMES
            .get(self.state as usize)
            .copied()
            .unwrap_or("unknown")
    }
}

fn frame(op: u16, req: u64, ino: u64, size: u64, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(56 + payload.len());
    buf.extend_from_slice(&DTF1_MAGIC.to_be_bytes());
    buf.extend_from_slice(&DTF1_VERSION.to_be_bytes());
    buf.extend_from_slice(&op.to_be_bytes());
    buf.extend_from_slice(&req.to_be_bytes());
    buf.extend_from_slice(&ino.to_be_bytes());
    buf.extend_from_slice(&0u64.to_be_bytes()); // fh
    buf.extend_from_slice(&0u64.to_be_bytes()); // offset
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn read_reply(
    stream: &mut TcpStream,
    want_op: u16,
    want_req: u64,
) -> std::io::Result<(i32, Vec<u8>)> {
    let mut header = [0u8; 24];
    stream.read_exact(&mut header)?;
    let magic = u32::from_be_bytes(header[0..4].try_into().unwrap());
    let version = u16::from_be_bytes(header[4..6].try_into().unwrap());
    let op = u16::from_be_bytes(header[6..8].try_into().unwrap());
    let req = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let error = i32::from_be_bytes(header[16..20].try_into().unwrap());
    let len = u32::from_be_bytes(header[20..24].try_into().unwrap()) as usize;
    if magic != DTF1_MAGIC || version != DTF1_VERSION || op != want_op || req != want_req {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed DTF1 reply header",
        ));
    }
    if len > 1 << 20 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DTF1 reply exceeds the 1 MiB payload bound",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((error, payload))
}

/// Why one USAGE attempt failed. Only `Transport` may be resent: it means the
/// connection died, not that the server answered.
enum UsageFailure {
    Transport(String),
    Fatal(String),
}

fn io_failure(context: &str, error: std::io::Error) -> UsageFailure {
    let reason = format!("{context}: {error}");
    match error.raw_os_error() {
        Some(code) if transport_errno(code) => UsageFailure::Transport(reason),
        _ => UsageFailure::Fatal(reason),
    }
}

/// One USAGE(43) round trip against the kernel server on a fresh connection.
fn usage_rpc_attempt(
    endpoint: &str,
    token: &str,
    ino: u64,
    flags: u32,
    wait_ms: u64,
) -> std::result::Result<UsageReply, UsageFailure> {
    if token.is_empty() {
        return Err(UsageFailure::Fatal(
            "no token (--token-file or DTFS_TOKEN)".into(),
        ));
    }
    let addr = kernel::endpoint(endpoint).map_err(|e| UsageFailure::Fatal(e.to_string()))?;
    // kernel::endpoint already validates IPv4:port; connect through the
    // resolved address so a hostname form could be accepted later.
    let sock = (addr.ip().to_string(), addr.port())
        .to_socket_addrs()
        .map_err(|e| io_failure("resolve kernel server", e))?
        .next()
        .ok_or_else(|| UsageFailure::Fatal("kernel server address did not resolve".to_owned()))?;
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
        .map_err(|e| io_failure("connect kernel server", e))?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(Duration::from_millis(31_000 + wait_ms)))
        .map_err(|e| io_failure("set read timeout", e))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| io_failure("set write timeout", e))?;

    // AUTH with a per-process mount id; the stat reply is not needed here.
    let mount_id = ((std::process::id() as u64) << 32) | 1;
    stream
        .write_all(&frame(OP_AUTH, 1, mount_id, 0, 0, token.as_bytes()))
        .map_err(|e| io_failure("AUTH send", e))?;
    let (error, _root_stat) =
        read_reply(&mut stream, OP_AUTH, 1).map_err(|e| io_failure("AUTH reply", e))?;
    if error != 0 {
        return Err(UsageFailure::Fatal(format!(
            "kernel server refused the token (errno {error})"
        )));
    }

    stream
        .write_all(&frame(OP_USAGE, 2, ino, wait_ms, flags, &[]))
        .map_err(|e| io_failure("USAGE send", e))?;
    let (error, payload) =
        read_reply(&mut stream, OP_USAGE, 2).map_err(|e| io_failure("USAGE reply", e))?;
    if error != 0 {
        // 38 = ENOSYS on an old server: the caller may fall back to a walk.
        return Err(UsageFailure::Fatal(format!("USAGE failed (errno {error})")));
    }
    if payload.len() != 32 {
        return Err(UsageFailure::Fatal(format!(
            "USAGE reply is {} bytes, want 32",
            payload.len()
        )));
    }
    Ok(UsageReply {
        used_bytes: u64::from_be_bytes(payload[0..8].try_into().unwrap()),
        files: u64::from_be_bytes(payload[8..16].try_into().unwrap()),
        age_ms: u64::from_be_bytes(payload[16..24].try_into().unwrap()),
        state: u32::from_be_bytes(payload[24..28].try_into().unwrap()),
    })
}

/// One USAGE(43) round trip against the kernel server, reconnecting and
/// resending on transport failures (the op is idempotent and side-effect
/// free) within `budget`, at most [`USAGE_ATTEMPTS`] attempts.
fn usage_rpc(
    endpoint: &str,
    token: &str,
    ino: u64,
    flags: u32,
    wait_ms: u64,
    budget: Duration,
) -> std::result::Result<UsageReply, String> {
    let started = Instant::now();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match usage_rpc_attempt(endpoint, token, ino, flags, wait_ms) {
            Ok(reply) => return Ok(reply),
            Err(UsageFailure::Transport(_))
                if attempts < USAGE_ATTEMPTS && started.elapsed() < budget =>
            {
                std::thread::sleep(retry_delay(attempts));
            }
            Err(UsageFailure::Transport(reason)) => {
                return Err(format!(
                    "USAGE after {attempts} attempt(s) in {} ms: {reason}",
                    started.elapsed().as_millis()
                ))
            }
            Err(UsageFailure::Fatal(reason)) => return Err(reason),
        }
    }
}

/// Recursive logical-size walk (`du --apparent-size -b` semantics) used when
/// the server has no USAGE capability.
fn walk(path: &Path) -> Result<(u64, u64)> {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let meta = std::fs::symlink_metadata(&dir).map_err(ioerror)?;
        if meta.file_type().is_dir() {
            files += 1;
            bytes += meta.len();
            for entry in std::fs::read_dir(&dir).map_err(ioerror)? {
                let entry = entry.map_err(ioerror)?;
                let kind = entry.file_type().map_err(ioerror)?;
                if kind.is_dir() {
                    stack.push(entry.path());
                } else {
                    let child = std::fs::symlink_metadata(entry.path()).map_err(ioerror)?;
                    files += 1;
                    bytes += child.len();
                }
            }
        } else {
            files += 1;
            bytes += meta.len();
        }
    }
    Ok((bytes, files))
}

fn statvfs(path: &Path) -> Result<(u64, u64, u64, u64)> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::new(libc::EINVAL, "path contains a NUL byte"))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return Err(ioerror(std::io::Error::last_os_error()));
    }
    let frsize = if st.f_frsize != 0 {
        st.f_frsize
    } else {
        st.f_bsize
    } as u64;
    Ok((
        (st.f_blocks as u64).saturating_mul(frsize),
        (st.f_bfree as u64).saturating_mul(frsize),
        (st.f_bavail as u64).saturating_mul(frsize),
        frsize,
    ))
}

/// Compose the df state string per prd/du-df-usage-cache.md §1.2.1: the
/// server state first, client-side flags appended with '+'
/// (e.g. "degraded+budget_wait").
pub(crate) fn compose_state(server: &str, budget_wait: bool) -> String {
    if budget_wait {
        format!("{server}+budget_wait")
    } else {
        server.to_owned()
    }
}

/// Client-side budget pressure: read the per-mount `reserve_waits` counter
/// twice @sample_ms apart; `Some(true)` means writers entered
/// dtfs_budget_wait during the window.  The counter is cumulative, so a
/// quiet sampling window can miss intermittent pressure — the documented
/// heuristic from the PRD (a true gauge would need a client-module change).
fn budget_wait_active(stats_path: &str, sample_ms: u64) -> Option<bool> {
    let read = || -> Option<u64> {
        std::fs::read_to_string(stats_path)
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("reserve_waits ")?.trim().parse().ok())
    };
    let before = read()?;
    std::thread::sleep(std::time::Duration::from_millis(sample_ms));
    let after = read()?;
    Some(after > before)
}

/// `dtfs df [PATH]`: the mount's capacity view.  The kernel client already
/// fills statvfs' used from its per-mount-root USAGE cache (K-14); with
/// `--kernel-server` the state/age fields come from the same cache, and
/// `--store` appends the whole-store numbers from /proc.
pub fn df(args: &Args, token: &str) -> Result<()> {
    let path = Path::new(args.words.get(1).map(String::as_str).unwrap_or("/"));
    let budget = Duration::from_secs(args.number("timeout-seconds", DEFAULT_RETRY_BUDGET_SECS)?);
    // statvfs and the getattr behind it are side-effect free; a reset from
    // the kernel client's transport is retried inside the same budget.
    let (total, free, avail, frsize) = retry_control_io("statvfs", path, budget, || statvfs(path))?;
    let mut out = json!({
        "path": path,
        "total_bytes": total,
        "used_bytes": total.saturating_sub(free),
        "free_bytes": free,
        "available_bytes": avail,
        "block_bytes": frsize,
    });
    let mut state_from_cache = false;
    if let Some(endpoint) = args.options.get("kernel-server") {
        let meta = metadata_retry(path, budget)?;
        match usage_rpc(endpoint, token, meta.ino(), 0, 0, budget) {
            Ok(reply) => {
                out["state"] = json!(reply.state_name());
                out["age_ms"] = json!(reply.age_ms);
                state_from_cache = true;
            }
            Err(reason) => out["state_error"] = json!(reason),
        }
    }
    if !state_from_cache {
        out["state"] = json!("unknown");
    }
    // §1.2.1 composition: with --stats-file the state string joins the
    // server state with the client budget_wait flag when the cumulative
    // reserve_waits counter moves during a short sampling window.
    if let Some(stats_path) = args.options.get("stats-file") {
        match budget_wait_active(stats_path, 200) {
            Some(budget_wait) => {
                out["client_budget_wait"] = json!(budget_wait);
                let server = out["state"].as_str().unwrap_or("unknown").to_owned();
                out["state"] = json!(compose_state(&server, budget_wait));
            }
            None => out["stats_error"] = json!(format!("cannot read {stats_path}")),
        }
    }
    if bool_option(args, "store")? {
        if let Ok(stats) = std::fs::read_to_string("/proc/dtfs-srv/stats") {
            let field = |name: &str| -> Option<u64> {
                stats
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
            };
            out["store"] = json!({
                "mem_used": field("mem_used"),
                "mem_cap": field("mem_cap"),
                "chunk_bytes": field("chunk_bytes"),
                "chunk_count": field("chunk_count"),
                "budget_waits": field("budget_waits"),
                "budget_timeouts": field("budget_timeouts"),
            });
        }
    }
    output(out)
}

/// `dtfs du PATH`: cached per-directory usage (K-13).  Cache hits answer from
/// the server's 60 s-TTL counters; `--refresh` queues a recompute, `--wait-ms`
/// waits for a fresh value, and `--walk` forces the local slow path.
pub fn du(args: &Args, token: &str, client: Option<&dtfs_client::Client>) -> Result<()> {
    let path = Path::new(args.word(1)?);
    let budget = Duration::from_secs(args.number("timeout-seconds", DEFAULT_RETRY_BUDGET_SECS)?);
    if !bool_option(args, "walk")? {
        if let Some(endpoint) = args.options.get("kernel-server") {
            // getattr through the mount can itself surface a transport reset
            // (the exact B12 `du` failure); retry it before the USAGE op.
            let meta = metadata_retry(path, budget)?;
            let mut flags = 0u32;
            if bool_option(args, "refresh")? {
                flags |= USAGE_REFRESH;
            }
            let wait_ms = args.number("wait-ms", 0)?;
            if wait_ms > 0 {
                flags |= USAGE_WAIT;
            }
            match usage_rpc(endpoint, token, meta.ino(), flags, wait_ms, budget) {
                Ok(reply) => {
                    return output(json!({
                        "path": path,
                        "used_bytes": reply.used_bytes,
                        "files": reply.files,
                        "age_ms": reply.age_ms,
                        "state": reply.state_name(),
                        "source": "cache",
                    }));
                }
                Err(reason) => {
                    // Old server (ENOSYS) or unreachable: documented walk
                    // fallback, keeping the reason visible in the output.
                    let (used_bytes, files) = walk(path)?;
                    return output(json!({
                        "path": path,
                        "used_bytes": used_bytes,
                        "files": files,
                        "source": "walk",
                        "fallback_reason": reason,
                    }));
                }
            }
        }
        // HTTP/FUSE stack: the server answers from its own usage cache.
        if let Some(client) = client {
            let refresh = bool_option(args, "refresh")?;
            match client.rpc_idempotent("usage", json!({"path": path, "refresh": refresh})) {
                Ok(reply) => return output(reply),
                Err(err) => {
                    let (used_bytes, files) = walk(path)?;
                    return output(json!({
                        "path": path,
                        "used_bytes": used_bytes,
                        "files": files,
                        "source": "walk",
                        "fallback_reason": err.to_string(),
                    }));
                }
            }
        }
    }
    let (used_bytes, files) = walk(path)?;
    output(json!({
        "path": path,
        "used_bytes": used_bytes,
        "files": files,
        "source": "walk",
    }))
}

#[cfg(test)]
mod tests {
    use super::{budget_wait_active, compose_state, retry_control_io, usage_rpc, USAGE_ATTEMPTS};
    use crate::Error;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    fn df_state_composition_joins_client_flags_after_server_state() {
        assert_eq!(compose_state("normal", false), "normal");
        assert_eq!(compose_state("degraded", true), "degraded+budget_wait");
        assert_eq!(compose_state("normal", true), "normal+budget_wait");
        assert_eq!(compose_state("warming", true), "warming+budget_wait");
        assert_eq!(compose_state("unknown", true), "unknown+budget_wait");
    }

    #[test]
    fn budget_wait_sampling_reads_the_reserve_waits_counter() {
        let dir = std::env::temp_dir().join(format!("dtfs-usage-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stats = dir.join("stats");
        std::fs::write(&stats, "reserve_waits 7\nreserve_busy 0\n").unwrap();
        let path = stats.to_str().unwrap();
        // A quiet window reports false; a missing file reports None.
        assert_eq!(budget_wait_active(path, 0), Some(false));
        assert_eq!(budget_wait_active("/nonexistent/dtfs-stats", 0), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- DTF1 USAGE retry (B12 2026-11-19) ------------------------------

    #[derive(Clone, Copy)]
    enum Behavior {
        /// Read the AUTH frame, then RST (idle pruner / handover park).
        ResetOnAuth,
        /// Complete AUTH then answer USAGE with a fixed 32-byte payload.
        Serve,
        /// Answer AUTH with a refusal errno.
        RefuseAuth,
    }

    fn read_frame(stream: &mut TcpStream) -> Option<(u16, u64)> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut header = [0u8; 56];
        stream.read_exact(&mut header).ok()?;
        let op = u16::from_be_bytes(header[6..8].try_into().ok()?);
        let req = u64::from_be_bytes(header[8..16].try_into().ok()?);
        let len = u32::from_be_bytes(header[52..56].try_into().ok()?) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).ok()?;
        Some((op, req))
    }

    fn write_frame(stream: &mut TcpStream, op: u16, req: u64, error: i32, payload: &[u8]) {
        let mut buf = Vec::with_capacity(24 + payload.len());
        buf.extend_from_slice(&super::DTF1_MAGIC.to_be_bytes());
        buf.extend_from_slice(&super::DTF1_VERSION.to_be_bytes());
        buf.extend_from_slice(&op.to_be_bytes());
        buf.extend_from_slice(&req.to_be_bytes());
        buf.extend_from_slice(&error.to_be_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
        let _ = stream.write_all(&buf);
        let _ = stream.flush();
    }

    /// Stub kernel server: connection i runs `behaviors[i]` (last repeats),
    /// accepting for `window` unless `stop_after` ends it earlier.
    fn stub(
        behaviors: Vec<Behavior>,
        window: Duration,
        stop_after: Option<usize>,
    ) -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = connections.clone();
        let handle = std::thread::spawn(move || {
            let deadline = Instant::now() + window;
            let mut index = 0usize;
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        seen.fetch_add(1, Ordering::AcqRel);
                        let behavior = behaviors
                            .get(index)
                            .copied()
                            .or_else(|| behaviors.last().copied())
                            .unwrap_or(Behavior::ResetOnAuth);
                        index += 1;
                        match behavior {
                            Behavior::ResetOnAuth => {
                                let _ = read_frame(&mut stream);
                                // SO_LINGER(0) makes close() send an RST
                                // instead of a FIN (TcpStream::set_linger is
                                // still unstable; the raw sockopt is not).
                                use std::os::fd::AsRawFd;
                                let linger = libc::linger {
                                    l_onoff: 1,
                                    l_linger: 0,
                                };
                                // SAFETY: live socket owned by `stream`; the
                                // option struct matches SO_LINGER's ABI.
                                unsafe {
                                    libc::setsockopt(
                                        stream.as_raw_fd(),
                                        libc::SOL_SOCKET,
                                        libc::SO_LINGER,
                                        (&linger as *const libc::linger).cast(),
                                        std::mem::size_of::<libc::linger>() as libc::socklen_t,
                                    );
                                }
                                drop(stream);
                            }
                            Behavior::Serve => {
                                if read_frame(&mut stream) == Some((super::OP_AUTH, 1)) {
                                    write_frame(&mut stream, super::OP_AUTH, 1, 0, &[]);
                                    if read_frame(&mut stream) == Some((super::OP_USAGE, 2)) {
                                        let mut payload = Vec::new();
                                        payload.extend_from_slice(&1234u64.to_be_bytes());
                                        payload.extend_from_slice(&7u64.to_be_bytes());
                                        payload.extend_from_slice(&45u64.to_be_bytes());
                                        payload.extend_from_slice(&0u32.to_be_bytes());
                                        payload.extend_from_slice(&0u32.to_be_bytes());
                                        debug_assert_eq!(payload.len(), 32);
                                        write_frame(&mut stream, super::OP_USAGE, 2, 0, &payload);
                                    }
                                }
                            }
                            Behavior::RefuseAuth => {
                                if read_frame(&mut stream) == Some((super::OP_AUTH, 1)) {
                                    write_frame(&mut stream, super::OP_AUTH, 1, libc::EACCES, &[]);
                                }
                            }
                        }
                        if stop_after.is_some_and(|limit| index >= limit) {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (address.to_string(), connections, handle)
    }

    #[test]
    fn usage_rpc_reconnects_and_resends_after_a_reset() {
        let (endpoint, connections, server) = stub(
            vec![Behavior::ResetOnAuth, Behavior::Serve],
            Duration::from_millis(800),
            Some(2),
        );
        let reply = usage_rpc(&endpoint, "token", 1, 0, 0, Duration::from_secs(2)).unwrap();
        assert_eq!(reply.used_bytes, 1234);
        assert_eq!(reply.files, 7);
        assert_eq!(reply.age_ms, 45);
        assert_eq!(reply.state_name(), "normal");
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            2,
            "one reset connection + one successful resend"
        );
    }

    #[test]
    fn usage_rpc_retry_allowance_is_bounded_and_reported() {
        let (endpoint, connections, server) = stub(
            vec![Behavior::ResetOnAuth],
            Duration::from_millis(500),
            None,
        );
        let error = usage_rpc(&endpoint, "token", 1, 0, 0, Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            USAGE_ATTEMPTS as usize,
            "first attempt plus exactly two retries"
        );
        assert!(
            error.contains("USAGE after 3 attempt(s)"),
            "exhaustion must name the operation and attempts: {error}"
        );
    }

    #[test]
    fn usage_rpc_never_retries_a_server_answer() {
        let (endpoint, connections, server) =
            stub(vec![Behavior::RefuseAuth], Duration::from_millis(300), None);
        let error = usage_rpc(&endpoint, "token", 1, 0, 0, Duration::from_secs(2)).unwrap_err();
        server.join().unwrap();
        assert!(error.contains("refused the token"), "{error}");
        assert_eq!(
            connections.load(Ordering::Acquire),
            1,
            "an authentication answer is never a transport failure"
        );
    }

    #[test]
    fn du_survives_a_reset_on_the_exact_b12_command_shape() {
        // `dtfs du PATH --kernel-server H:P --token-file F` was the command
        // that failed the 24.15 B12 gate with a raw ECONNRESET.
        let (endpoint, connections, server) = stub(
            vec![Behavior::ResetOnAuth, Behavior::Serve],
            Duration::from_millis(800),
            Some(2),
        );
        let dir = std::env::temp_dir().join(format!("dtfs-du-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let args = crate::Args::parse(
            [
                "du",
                dir.to_str().unwrap(),
                "--kernel-server",
                &endpoint,
                "--token-file",
                "/nonexistent/token",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        super::du(&args, "token", None).unwrap();
        server.join().unwrap();
        assert_eq!(
            connections.load(Ordering::Acquire),
            2,
            "the du query reconnected after the reset and answered from the cache"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_io_retries_transport_errnos_but_not_server_answers() {
        // Two resets then success: the mount getattr path retries and wins.
        let mut calls = 0;
        let value = retry_control_io(
            "getattr",
            Path::new("/mnt/x"),
            Duration::from_secs(1),
            || {
                calls += 1;
                if calls < 3 {
                    Err(Error::new(
                        libc::ECONNRESET,
                        "Connection reset by peer (os error 104)",
                    ))
                } else {
                    Ok(7)
                }
            },
        )
        .unwrap();
        assert_eq!(value, 7);
        assert_eq!(calls, 3);

        // A server answer (ENOENT) is one-shot.
        let mut calls = 0;
        let error = retry_control_io::<u64>(
            "getattr",
            Path::new("/mnt/x"),
            Duration::from_secs(1),
            || {
                calls += 1;
                Err(Error::new(libc::ENOENT, "no such file"))
            },
        )
        .unwrap_err();
        assert_eq!(error.code, libc::ENOENT);
        assert_eq!(calls, 1);

        // Exhaustion names the operation and attempt count.
        let mut calls = 0;
        let error = retry_control_io::<u64>(
            "getattr",
            Path::new("/mnt/x"),
            Duration::from_secs(1),
            || {
                calls += 1;
                Err(Error::new(libc::ECONNRESET, "reset"))
            },
        )
        .unwrap_err();
        assert_eq!(calls, USAGE_ATTEMPTS);
        assert!(
            error.message.contains("getattr /mnt/x after 3 attempt(s)"),
            "{}",
            error.message
        );
    }
}
