//! Embedded HTTP/1.1 observability & debug server (`--metrics-listen`).
//!
//! Pure `tokio::net::TcpListener` implementation (zero extra crate dependencies),
//! matching `dtfs-clientd`'s `serve_http` style and exposing:
//! - `GET /healthz` → `200 OK` (`ok\n`)
//! - `GET /metrics` → merged Prometheus exposition (`dtfs_fuse_*` + `dtfs_clientd_*`)
//! - `POST /debug/flush` → `data_plane.flush(0, true)`
//! - `POST /debug/drop-cache` → `data_plane.drop_read_caches()` + clean `MetaCache` drop
//! - `GET /debug/caps` → JSON summary of negotiated Linux 6.x FUSE capabilities

use super::data_plane::DirectDataPlane;
use super::metrics::FuseV2Metrics;
use serde::Serialize;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_HEADER_BYTES: usize = 8192;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// JSON payload returned by `GET /debug/caps`.
#[derive(Debug, Clone, Serialize)]
pub struct CapsSnapshot {
    pub abi_major: u32,
    pub abi_minor: u32,
    pub kernel_minor: u32,
    pub flags: u32,
    pub flags2: u32,
    pub negotiated_flags_hex: String,
    pub init_ext: bool,
    pub max_pages: u16,
    pub max_write: u32,
    pub max_readahead: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub transport: String,
    pub splice: bool,
    pub passthrough: bool,
    pub io_uring: bool,
    pub writeback: bool,
    pub readdirplus: bool,
    pub parallel_dirops: bool,
    pub cache_symlinks: bool,
    pub explicit_inval: bool,
    pub handle_killpriv_v2: bool,
    pub expire_only: bool,
    pub direct_io_allow_mmap: bool,
    pub atomic_o_trunc: bool,
    pub statx: bool,
    pub tmpfile: bool,
    pub syncfs: bool,
    pub request_timeout: u16,
    pub coherence_mode: String,
    pub coherence_lease_epoch: u64,
    pub coherence_stream_connected: bool,
    pub coherence_endpoint: Option<String>,
    pub data_plane_mode: String,
    pub cloned_queues: u64,
    pub dev_fuse_uring_workers: u64,
    pub dev_fuse_blocking_workers: u64,
}

/// Shared state for the embedded HTTP observability server.
pub struct HttpObsState {
    pub fuse_metrics: Arc<FuseV2Metrics>,
    pub data_plane: Arc<DirectDataPlane>,
    pub on_drop_meta_cache: Arc<dyn Fn() + Send + Sync>,
    pub caps_provider: Arc<dyn Fn() -> CapsSnapshot + Send + Sync>,
}

/// Run the HTTP/1.1 observability server until `shutdown` becomes `true` or its sender drops.
pub async fn serve_http_obs(
    listener: TcpListener,
    state: Arc<HttpObsState>,
    mut shutdown: watch::Receiver<bool>,
) -> dtfs_proto_types::Result<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    loop {
        if *shutdown.borrow() {
            break;
        }
        while conn_tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => continue,
            res = Arc::clone(&conn_sem).acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let accepted = tokio::select! {
            biased;
            res = shutdown.changed() => {
                drop(permit);
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                drop(permit);
                continue;
            }
            acc = listener.accept() => acc,
        };

        let (stream, _) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                drop(permit);
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        conn_tasks.spawn(async move {
            let _permit = permit;
            handle_conn(stream, st).await;
        });
    }

    conn_tasks.abort_all();
    while conn_tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle_conn(mut stream: TcpStream, state: Arc<HttpObsState>) {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let read_res = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(buf.len());
            if remaining == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP headers exceeded 8 KiB",
                ));
            }
            let cap = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..cap]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before end of HTTP headers",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(());
            }
        }
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) if e.kind() == io::ErrorKind::InvalidData => {
            let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"headers too large\"}\n";
            let _ = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
                stream.write_all(resp.as_bytes()).await?;
                stream.shutdown().await
            })
            .await;
            return;
        }
        _ => return,
    }

    let req_str = String::from_utf8_lossy(&buf);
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
        ("GET", "/healthz") => ("200 OK", "text/plain; charset=utf-8", "ok\n".to_owned()),
        ("GET", "/metrics") => {
            let mut merged = state.fuse_metrics.render_prometheus();
            let dp = state.data_plane.render_metrics_prometheus();
            if !dp.is_empty() {
                if !merged.ends_with('\n') {
                    merged.push('\n');
                }
                merged.push_str(&dp);
            }
            ("200 OK", "text/plain; version=0.0.4; charset=utf-8", merged)
        }
        ("POST", "/debug/flush") => match state.data_plane.flush(0, true).await {
            Ok(()) => (
                "200 OK",
                "application/json",
                "{\"flushed\":true}\n".to_owned(),
            ),
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                format!(
                    "{{\"flushed\":false,\"error\":{}}}\n",
                    serde_json::to_string(&e.message).unwrap_or_else(|_| "\"error\"".to_owned())
                ),
            ),
        },
        ("POST", "/debug/drop-cache") => {
            (state.on_drop_meta_cache)();
            match state.data_plane.drop_read_caches().await {
                Ok(()) => (
                    "200 OK",
                    "application/json",
                    "{\"dropped\":true}\n".to_owned(),
                ),
                Err(e) => (
                    "500 Internal Server Error",
                    "application/json",
                    format!(
                        "{{\"dropped\":false,\"error\":{}}}\n",
                        serde_json::to_string(&e.message)
                            .unwrap_or_else(|_| "\"error\"".to_owned())
                    ),
                ),
            }
        }
        ("GET", "/debug/caps") => {
            let caps = (state.caps_provider)();
            let json = serde_json::to_string_pretty(&caps)
                .map(|mut s| {
                    s.push('\n');
                    s
                })
                .unwrap_or_else(|_| "{}\n".to_owned());
            ("200 OK", "application/json", json)
        }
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
    let _ = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::abi::FUSE_GETATTR;
    use crate::v2::dtf1_client::Dtf1DataClient;
    use std::sync::atomic::{AtomicU64, Ordering};

    async fn http_req(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(req.as_bytes()).await.expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        out
    }

    #[tokio::test]
    async fn http_obs_serves_healthz_metrics_caps_and_404() {
        let fuse_metrics = Arc::new(FuseV2Metrics::new());
        fuse_metrics.record_op(FUSE_GETATTR, 1000, false);

        // Dummy external client (unused for GET /healthz, /metrics, /debug/caps)
        let dummy_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let data_plane = Arc::new(DirectDataPlane::external(Arc::new(Dtf1DataClient::new(
            dummy_addr,
            "tok".to_owned(),
            1,
        ))));
        let drop_count = Arc::new(AtomicU64::new(0));
        let drop_count_cb = Arc::clone(&drop_count);

        let state = Arc::new(HttpObsState {
            fuse_metrics,
            data_plane,
            on_drop_meta_cache: Arc::new(move || {
                drop_count_cb.fetch_add(1, Ordering::Relaxed);
            }),
            caps_provider: Arc::new(|| CapsSnapshot {
                abi_major: 7,
                abi_minor: 39,
                kernel_minor: 39,
                flags: 0x4235_0001,
                flags2: 0x0000_0018,
                negotiated_flags_hex: "0x0000001842350001".to_owned(),
                init_ext: true,
                max_pages: 256,
                max_write: 1024 * 1024,
                max_readahead: 4 * 1024 * 1024,
                max_background: 128,
                congestion_threshold: 96,
                transport: "cloned_dev_fuse".to_owned(),
                splice: true,
                passthrough: false,
                io_uring: false,
                writeback: true,
                readdirplus: true,
                parallel_dirops: true,
                cache_symlinks: true,
                explicit_inval: true,
                handle_killpriv_v2: true,
                expire_only: true,
                direct_io_allow_mmap: true,
                atomic_o_trunc: true,
                statx: true,
                tmpfile: true,
                syncfs: true,
                request_timeout: 0,
                coherence_mode: "single_writer".to_owned(),
                coherence_lease_epoch: 7,
                coherence_stream_connected: true,
                coherence_endpoint: Some("http://127.0.0.1:17930".to_owned()),
                data_plane_mode: "clientd".to_owned(),
                cloned_queues: 4,
                dev_fuse_uring_workers: 3,
                dev_fuse_blocking_workers: 1,
            }),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            let _ = serve_http_obs(listener, state, rx).await;
        });

        let health = http_req(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with("\r\n\r\nok\n"));

        let metrics = http_req(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(metrics.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(metrics.contains("dtfs_fuse_v2_op_total{op=\"getattr\"} 1"));
        assert!(metrics.contains("dtfs_fuse_dtf1_reads_total 0"));

        let caps = http_req(addr, "GET /debug/caps HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(caps.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(caps.contains("\"abi_minor\": 39"));
        assert!(caps.contains("\"transport\": \"cloned_dev_fuse\""));
        assert!(caps.contains("\"dev_fuse_uring_workers\": 3"));
        assert!(caps.contains("\"dev_fuse_blocking_workers\": 1"));
        assert!(caps.contains("\"coherence_mode\": \"single_writer\""));

        let not_found = http_req(addr, "GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(not_found.starts_with("HTTP/1.1 404 Not Found\r\n"));

        let _ = tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn http_obs_handles_fragmented_requests_and_exits_cleanly_on_sender_drop() {
        let fuse_metrics = Arc::new(FuseV2Metrics::new());
        let dummy_addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let data_plane = Arc::new(DirectDataPlane::external(Arc::new(Dtf1DataClient::new(
            dummy_addr,
            "tok".to_owned(),
            1,
        ))));
        let state = Arc::new(HttpObsState {
            fuse_metrics,
            data_plane,
            on_drop_meta_cache: Arc::new(|| {}),
            caps_provider: Arc::new(|| CapsSnapshot {
                abi_major: 7,
                abi_minor: 39,
                kernel_minor: 39,
                flags: 0,
                flags2: 0,
                negotiated_flags_hex: "0x0".to_owned(),
                init_ext: false,
                max_pages: 256,
                max_write: 1024 * 1024,
                max_readahead: 4 * 1024 * 1024,
                max_background: 128,
                congestion_threshold: 96,
                transport: "cloned_dev_fuse".to_owned(),
                splice: false,
                passthrough: false,
                io_uring: false,
                writeback: false,
                readdirplus: false,
                parallel_dirops: false,
                cache_symlinks: false,
                explicit_inval: false,
                handle_killpriv_v2: false,
                expire_only: false,
                direct_io_allow_mmap: false,
                atomic_o_trunc: false,
                statx: false,
                tmpfile: false,
                syncfs: false,
                request_timeout: 0,
                coherence_mode: "shared_coherent".to_owned(),
                coherence_lease_epoch: 0,
                coherence_stream_connected: false,
                coherence_endpoint: None,
                data_plane_mode: "clientd".to_owned(),
                cloned_queues: 1,
                dev_fuse_uring_workers: 0,
                dev_fuse_blocking_workers: 1,
            }),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            let _ = serve_http_obs(listener, state, rx).await;
        });

        // 1. Send a fragmented HTTP request split across 3 writes.
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"GET /hea").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(b"lthz HTTP/1.1\r\nHost: localhost\r").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(b"\n\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "got: {out:?}");
        assert!(out.ends_with("\r\n\r\nok\n"), "got: {out:?}");

        // 2. Open a slow/stalled connection, then drop `tx` without sending `true`:
        //    serve_http_obs MUST exit cleanly without busy-spinning and abort the stalled conn!
        let _stalled = TcpStream::connect(addr).await.expect("connect stalled");
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(tx);

        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("serve_http_obs must exit cleanly when shutdown sender drops")
            .expect("join ok");
    }
}
