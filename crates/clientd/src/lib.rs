//! `dtfs_clientd`: Shared Direct-BOS Data Plane Library for DTFS v0.2/v0.3.
//!
//! Powers both the standalone `dtfs-clientd` DTF1 daemon (for `dtfs.ko` and
//! shared node-local cache deployments) and in-process embedded `DataEngine`
//! instances inside `dtfs-fuse` (Linux 6.0+ high-performance direct-BOS FUSE client).

pub mod bos_pool;
pub mod buf_pool;
pub mod cache;
pub mod config;
pub mod dtf1;
pub mod meta_client;
pub mod metrics;
pub mod qos;
pub mod rss_governor;
pub mod write_buf;

pub use buf_pool::{PackBufPool, PooledPackBuf};
pub use qos::{AtomicGcraLimiter, ClientQosController, LocalQosLimits};
pub use rss_governor::{
    RssGovernor, RssGovernorHooks, RssPressureLevel, DEFAULT_CLIENTD_MAX_RSS_BYTES,
    DEFAULT_FUSE_MAX_RSS_BYTES,
};
pub use write_buf::{DataEngine, ReadRequest, UploadedDirectChunks, PENDING_FLAG_RECENT_COMMIT};

use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const M_TRIM_THRESHOLD: libc::c_int = -1;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const M_MMAP_THRESHOLD: libc::c_int = -3;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const M_ARENA_MAX: libc::c_int = -8;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
extern "C" {
    fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
    fn malloc_trim(pad: libc::size_t) -> libc::c_int;
}

/// Apply v0.2/v0.3 production glibc malloc arena governance:
/// - `M_ARENA_MAX = 4` (caps per-thread arena explosion under Tokio worker pools)
/// - `M_MMAP_THRESHOLD = 2 MiB` (keeps <= 1 MiB chunk Vecs recycling inside the 4 glibc
///   arenas instead of triggering mmap/munmap + minor page-fault + TLB shootdown storms,
///   while >= 4–16 MiB pack buffers recycle through `PackBufPool`)
/// - `M_TRIM_THRESHOLD = 32 MiB` (keeps active 1 MiB write buffers warm in glibc arenas
///   without mid-stream `madvise(MADV_DONTNEED)` minor page-fault storms; idle transitions
///   and `/debug/drop-cache` call `maybe_malloc_trim()` explicitly)
///
/// Call as early as possible at process startup (before spawning Tokio worker threads).
/// No-op on non-Linux or non-glibc targets.
pub fn install_glibc_arena_tuning() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = mallopt(M_ARENA_MAX, 4);
        let _ = mallopt(M_MMAP_THRESHOLD, 2 * 1024 * 1024);
        let _ = mallopt(M_TRIM_THRESHOLD, 32 * 1024 * 1024);
    }
}

/// Return freed glibc malloc arena pages back to the OS (`malloc_trim(0)`).
/// No-op on non-Linux or non-glibc targets.
pub fn maybe_malloc_trim() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = malloc_trim(0);
    }
}

/// Spawn the asynchronous background flush loop for `engine` (used by both
/// `dtfs-clientd` and embedded `dtfs-fuse`). Runs up to `MAX_BG_FLUSH_CONCURRENCY`
/// disjoint background flush waves concurrently (strictly preserving per-inode
/// ordering and never starving behind single-inode `BARRIER_FLUSH` batches),
/// holds back young partial tail chunks until `PARTIAL_CHUNK_COALESCE_AGE` to avoid
/// write amplification without busy-spinning, retries `pending_enoent` commits every
/// `flush_interval_ms`, and trims glibc arenas only when idle.
pub fn spawn_background_flusher(
    engine: Arc<write_buf::DataEngine>,
    _metrics: Arc<metrics::Metrics>,
    flush_interval_ms: u64,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = Duration::from_millis(flush_interval_ms.max(10));
    let trigger = engine.flush_trigger();
    let flush_threshold = engine.flush_dirty_bytes();
    tokio::spawn(async move {
        let mut last_active_at = Instant::now();
        let mut last_maintenance_at = Instant::now();
        let mut last_malloc_trim_at = Instant::now();
        let mut pool_trimmed_since_active = true;
        let mut tasks: tokio::task::JoinSet<dtfs_proto_types::Result<bool>> = tokio::task::JoinSet::new();
        const BG_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(15);
        const BG_MALLOC_TRIM_INTERVAL: Duration = Duration::from_secs(30);

        let spawn_one = |tasks: &mut tokio::task::JoinSet<dtfs_proto_types::Result<bool>>,
                         eng: &Arc<write_buf::DataEngine>| {
            let e = Arc::clone(eng);
            tasks.spawn(async move { e.flush_bg_wave().await });
        };

        loop {
            if *shutdown.borrow() {
                break;
            }
            // Periodic memory-governance maintenance & throttled glibc heap trim even under
            // continuous non-idle write traffic (prevents 8h+ arena fragmentation & stale queues).
            let now_loop = Instant::now();
            if now_loop.saturating_duration_since(last_maintenance_at) >= BG_MAINTENANCE_INTERVAL {
                engine.run_maintenance();
                last_maintenance_at = now_loop;
                if now_loop.saturating_duration_since(last_malloc_trim_at)
                    >= BG_MALLOC_TRIM_INTERVAL
                {
                    maybe_malloc_trim();
                    last_malloc_trim_at = now_loop;
                }
            }
            let sleep_dur = engine.bg_flush_sleep_hint(interval);
            if tasks.is_empty() {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {
                        if engine.has_eligible_bg_dirty() {
                            last_active_at = Instant::now();
                            pool_trimmed_since_active = false;
                            spawn_one(&mut tasks, &engine);
                        } else if engine.dirty_bytes() > 0 {
                            // Only held-back young partial chunks or backed-off pending_enoent
                            // remain: keep pools warm and sleep cleanly without busy-spinning.
                            last_active_at = Instant::now();
                            pool_trimmed_since_active = false;
                        } else if !pool_trimmed_since_active
                            && last_active_at.elapsed() >= Duration::from_secs(3)
                        {
                            // Release idle pre-faulted PackBufPool pages and arena slack
                            // once burst traffic drains cleanly.
                            engine.trim_buf_pool();
                            maybe_malloc_trim();
                            last_malloc_trim_at = Instant::now();
                            pool_trimmed_since_active = true;
                        }
                    }
                    _ = trigger.notified() => {
                        if engine.has_eligible_bg_dirty() {
                            last_active_at = Instant::now();
                            pool_trimmed_since_active = false;
                            spawn_one(&mut tasks, &engine);
                        }
                    }
                }
            } else {
                last_active_at = Instant::now();
                pool_trimmed_since_active = false;
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    Some(joined) = tasks.join_next() => {
                        let flushed_wave = match joined {
                            Ok(Ok(did_flush)) => did_flush,
                            Ok(Err(e)) => {
                                eprintln!("dtfs-clientd background flush error: {e}");
                                false
                            }
                            Err(e) => {
                                eprintln!("dtfs-clientd background flush task join error: {e}");
                                false
                            }
                        };
                        if flushed_wave
                            && tasks.len() < write_buf::MAX_BG_FLUSH_CONCURRENCY
                            && engine.has_eligible_bg_dirty()
                        {
                            spawn_one(&mut tasks, &engine);
                        }
                    }
                    _ = trigger.notified() => {
                        if tasks.len() < write_buf::MAX_BG_FLUSH_CONCURRENCY
                            && engine.queued_dirty_bytes() >= flush_threshold
                            && engine.has_eligible_bg_dirty()
                        {
                            spawn_one(&mut tasks, &engine);
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {
                        if tasks.len() < write_buf::MAX_BG_FLUSH_CONCURRENCY
                            && engine.has_eligible_bg_dirty()
                        {
                            spawn_one(&mut tasks, &engine);
                        }
                    }
                }
            }

            // Fill remaining concurrent wave slots immediately when queued dirty bytes
            // exceed the flush threshold and disjoint eligible inodes are available.
            while !*shutdown.borrow()
                && tasks.len() < write_buf::MAX_BG_FLUSH_CONCURRENCY
                && engine.queued_dirty_bytes() >= flush_threshold
                && engine.has_eligible_bg_dirty()
            {
                last_active_at = Instant::now();
                pool_trimmed_since_active = false;
                spawn_one(&mut tasks, &engine);
            }
        }

        // Wait cleanly for any in-flight background waves before shutdown's final barrier flush.
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Err(e)) = joined {
                eprintln!("dtfs-clientd background flush error on shutdown: {e}");
            }
        }
    })
}

/// Serve lightweight HTTP observability endpoints (`/healthz`, `/metrics`,
/// `POST /debug/flush`, `POST /debug/drop-cache`).
pub async fn serve_http(
    listener: TcpListener,
    engine: Arc<write_buf::DataEngine>,
    mut shutdown: watch::Receiver<bool>,
) -> dtfs_proto_types::Result<()> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let eng = Arc::clone(&engine);
                tokio::spawn(async move {
                    handle_http_conn(stream, eng).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_http_conn(mut stream: TcpStream, engine: Arc<write_buf::DataEngine>) {
    let mut buf = [0u8; 8192];
    let Ok(n) = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await else {
        return;
    };
    let Ok(n) = n else {
        return;
    };
    if n == 0 {
        return;
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");

    let (status, content_type, body) = match (method, path) {
        ("GET", "/healthz") => ("200 OK", "application/json", "{\"ok\":true}\n".to_owned()),
        ("GET", "/metrics") => (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            engine.metrics().render_prometheus(),
        ),
        ("POST", "/debug/flush") => match engine.flush(0, true).await {
            Ok(()) => ("200 OK", "application/json", "{\"flushed\":true}\n".to_owned()),
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                format!("{{\"flushed\":false,\"error\":\"{}\"}}\n", e.message),
            ),
        },
        ("POST", "/debug/drop-cache") => match engine.drop_read_caches().await {
            Ok(()) => {
                maybe_malloc_trim();
                ("200 OK", "application/json", "{\"dropped\":true}\n".to_owned())
            }
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                format!("{{\"dropped\":false,\"error\":\"{}\"}}\n", e.message),
            ),
        },
        _ => (
            "404 Not Found",
            "application/json",
            "{\"error\":\"not found\"}\n".to_owned(),
        ),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
