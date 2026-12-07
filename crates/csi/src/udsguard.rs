//! Unix-socket h2 authority normalization guard.
//!
//! kubelet's grpc-go client (1.72.x) sends the URL-encoded socket path as the
//! HTTP/2 `:authority` pseudo-header (for example
//! `:authority: %2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Fcsi.sock`).
//! hyper/tonic validate the authority as a URI component and answer
//! RST_STREAM(PROTOCOL_ERROR), so neither the kubelet registration socket nor
//! the CSI main socket can be reached by kubelet.
//!
//! The guard listens on the public UDS and forwards each HTTP/2 stream to a
//! private internal UDS (`<socket>.internal`, 0600) where the real tonic
//! server listens. Requests are forwarded with `:authority` rewritten to
//! `localhost`; every other header, DATA chunk and trailer is relayed
//! unchanged in both directions. Each external connection multiplexes its
//! streams over one internal h2 connection.

use std::future::Future;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::{Request, Response, Version};
use tokio::net::{UnixListener, UnixStream};

/// kubelet treats *every* socket under these directories as a registration
/// endpoint, so private internal sockets must never live there.
pub const KUBELET_PLUGINS_REGISTRY: &str = "/var/lib/kubelet/plugins_registry";
pub const KUBELET_PLUGINS_DIR: &str = "/var/lib/kubelet/plugins";

pub fn ensure_not_watched(path: &Path) -> Result<(), String> {
    for watched in [KUBELET_PLUGINS_REGISTRY, KUBELET_PLUGINS_DIR] {
        let watched = Path::new(watched);
        if path == watched || path.starts_with(watched) {
            return Err(format!(
                "internal socket {} must not live under kubelet's watched directory {}",
                path.display(),
                watched.display()
            ));
        }
    }
    Ok(())
}

/// Private socket path served by the real tonic server, derived from the
/// public socket basename and placed under `internal_dir` (e.g.
/// `<state_dir>/internal`). The result is guaranteed to be outside the
/// kubelet plugin watch directories.
pub fn internal_socket(internal_dir: &Path, public: &Path) -> Result<PathBuf, String> {
    if !internal_dir.is_absolute() {
        return Err(format!(
            "internal socket directory must be absolute: {}",
            internal_dir.display()
        ));
    }
    let basename = public
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("public socket has no file name: {}", public.display()))?;
    let stem = basename.strip_suffix(".sock").unwrap_or(basename);
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        return Err("public socket basename is empty".into());
    }
    let internal = internal_dir.join(format!("{sanitized}.sock"));
    ensure_not_watched(&internal)?;
    Ok(internal)
}

/// Create/own the private internal directory with 0700 permissions.
pub fn prepare_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.is_absolute() {
        return Err(format!(
            "internal socket directory must be absolute: {}",
            dir.display()
        ));
    }
    ensure_not_watched(dir)?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

/// Remove the private socket and its now-empty directory on shutdown.
pub fn cleanup_internal(path: &Path) {
    let _ = std::fs::remove_file(path);
    if let Some(parent) = path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
}

/// Bind a private internal socket: absolute, outside kubelet watch
/// directories, directory 0700, socket 0600.
pub async fn bind_private_socket(path: &Path) -> Result<UnixListener, String> {
    ensure_not_watched(path)?;
    prepare_private_dir(path.parent().ok_or("internal socket parent missing")?)?;
    bind_socket(path, 0o600).await
}

/// Bind a Unix socket, replacing a stale socket but never a regular file.
pub async fn bind_socket(path: &Path, mode: u32) -> Result<UnixListener, String> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if !path.is_absolute() {
        return Err(format!("socket path must be absolute: {}", path.display()));
    }
    if path.exists() {
        if !std::fs::symlink_metadata(path)
            .map_err(|e| e.to_string())?
            .file_type()
            .is_socket()
        {
            return Err(format!(
                "refusing to replace non-socket path {}",
                path.display()
            ));
        }
        if tokio::net::UnixStream::connect(path).await.is_ok() {
            return Err(format!("socket is already serving: {}", path.display()));
        }
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir_all(path.parent().ok_or("socket parent missing")?)
        .map_err(|e| e.to_string())?;
    let listener = UnixListener::bind(path).map_err(|e| e.to_string())?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    Ok(listener)
}

/// Serve the public socket until `shutdown`, proxying to `internal`.
pub async fn serve_proxy(
    public: PathBuf,
    internal: PathBuf,
    public_mode: u32,
    shutdown: impl Future<Output = ()>,
) -> Result<(), String> {
    ensure_not_watched(&internal)?;
    prepare_private_dir(internal.parent().ok_or("internal socket parent missing")?)?;
    let listener = bind_socket(&public, public_mode).await?;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let internal = internal.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_connection(stream, internal).await {
                            eprintln!("dtfs-csi: udsguard connection ended: {error}");
                        }
                    });
                }
                Err(error) => eprintln!("dtfs-csi: udsguard accept: {error}"),
            },
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(&public);
    Ok(())
}

async fn handle_connection(stream: UnixStream, internal: PathBuf) -> Result<(), String> {
    let mut server = h2::server::handshake(stream)
        .await
        .map_err(|e| format!("h2 server handshake: {e}"))?;
    let upstream = UnixStream::connect(&internal)
        .await
        .map_err(|e| format!("connect internal UDS {}: {e}", internal.display()))?;
    let (client, connection) = h2::client::handshake(upstream)
        .await
        .map_err(|e| format!("h2 client handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    while let Some(request) = server.accept().await {
        let (request, respond) = request.map_err(|e| format!("h2 accept: {e}"))?;
        let client = client.clone();
        tokio::spawn(async move {
            if let Err(error) = forward(client, request, respond).await {
                eprintln!("dtfs-csi: udsguard stream ended: {error}");
            }
        });
    }
    Ok(())
}

async fn forward(
    mut client: h2::client::SendRequest<Bytes>,
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) -> Result<(), String> {
    let (parts, mut body) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    // The whole point of the guard: hyper rejects the percent-encoded socket
    // path as an authority, so the upstream request always uses localhost.
    let uri = http::Uri::builder()
        .scheme("http")
        .authority("localhost")
        .path_and_query(path)
        .build()
        .map_err(|e| format!("build upstream uri: {e}"))?;
    let mut builder = Request::builder()
        .method(parts.method)
        .uri(uri)
        .version(Version::HTTP_2);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name, value);
    }
    let outbound = builder
        .body(())
        .map_err(|e| format!("build upstream request: {e}"))?;
    let (response_future, mut upstream_body) = client
        .send_request(outbound, false)
        .map_err(|e| format!("send upstream request: {e}"))?;

    pump_request(&mut body, &mut upstream_body).await?;

    let response = response_future
        .await
        .map_err(|e| format!("upstream response: {e}"))?;
    let (parts, mut body) = response.into_parts();
    let mut builder = Response::builder()
        .status(parts.status)
        .version(Version::HTTP_2);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name, value);
    }
    let response = builder
        .body(())
        .map_err(|e| format!("build downstream response: {e}"))?;
    // gRPC error responses are trailers-only: the upstream sends one HEADERS
    // frame with END_STREAM and the grpc-status is part of those headers.
    // Re-sending headers with end_of_stream=false and then an empty DATA frame
    // drops the status entirely (tonic clients report "server closed the
    // stream without sending trailers" — every csi-sanity validation spec,
    // 2026-11-20). Preserve the trailers-only shape end to end.
    let trailers_only = body.is_end_stream();
    let mut downstream_body = respond
        .send_response(response, trailers_only)
        .map_err(|e| format!("send downstream response: {e}"))?;
    if trailers_only {
        return Ok(());
    }
    pump_response(&mut body, &mut downstream_body).await
}

async fn pump_request(
    body: &mut h2::RecvStream,
    upstream: &mut h2::SendStream<Bytes>,
) -> Result<(), String> {
    let mut pending: Option<Bytes> = None;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("read request body: {e}"))?;
        if let Some(previous) = pending.replace(chunk) {
            upstream
                .send_data(previous, false)
                .map_err(|e| format!("forward request data: {e}"))?;
        }
    }
    match body
        .trailers()
        .await
        .map_err(|e| format!("read request trailers: {e}"))?
    {
        Some(trailers) => {
            if let Some(previous) = pending.take() {
                upstream
                    .send_data(previous, false)
                    .map_err(|e| format!("forward request data: {e}"))?;
            }
            upstream
                .send_trailers(trailers)
                .map_err(|e| format!("forward request trailers: {e}"))?;
        }
        None => {
            upstream
                .send_data(pending.unwrap_or_default(), true)
                .map_err(|e| format!("finish request stream: {e}"))?;
        }
    }
    Ok(())
}

async fn pump_response(
    body: &mut h2::RecvStream,
    downstream: &mut h2::SendStream<Bytes>,
) -> Result<(), String> {
    let mut pending: Option<Bytes> = None;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("read response body: {e}"))?;
        if let Some(previous) = pending.replace(chunk) {
            downstream
                .send_data(previous, false)
                .map_err(|e| format!("forward response data: {e}"))?;
        }
    }
    match body
        .trailers()
        .await
        .map_err(|e| format!("read response trailers: {e}"))?
    {
        Some(trailers) => {
            if let Some(previous) = pending.take() {
                downstream
                    .send_data(previous, false)
                    .map_err(|e| format!("forward response data: {e}"))?;
            }
            downstream
                .send_trailers(trailers)
                .map_err(|e| format!("forward response trailers: {e}"))?;
        }
        None => {
            downstream
                .send_data(pending.unwrap_or_default(), true)
                .map_err(|e| format!("finish response stream: {e}"))?;
        }
    }
    Ok(())
}

/// Wait until the shared shutdown watch flips to true (or the sender drops).
pub async fn wait_for_shutdown(mut receiver: tokio::sync::watch::Receiver<bool>) {
    while !*receiver.borrow() {
        if receiver.changed().await.is_err() {
            break;
        }
    }
}

/// Minimal raw HTTP/2 unary client used by tests.
///
/// The `http` crate (and therefore the h2 client) refuses to encode a
/// percent-encoded socket path as `:authority`, which is exactly the wire
/// form grpc-go/kubelet sends. This helper writes the HTTP/2 preface,
/// SETTINGS, a HPACK literal HEADERS block with an arbitrary `:authority`,
/// and one DATA frame, then collects the response DATA for stream 1.
#[cfg(test)]
pub(crate) mod raw_h2 {
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    fn encode_string(value: &str, out: &mut Vec<u8>) {
        assert!(value.len() < 127);
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }

    fn literal(name: &str, value: &str, block: &mut Vec<u8>) {
        // Literal header field without indexing, new name (0000 prefix).
        block.push(0x00);
        encode_string(name, block);
        encode_string(value, block);
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8], out: &mut Vec<u8>) {
        let len = payload.len();
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
    }

    async fn read_frame(stream: &mut UnixStream) -> Result<(u8, u8, u32, Vec<u8>), String> {
        let mut header = [0u8; 9];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| format!("read frame header: {e}"))?;
        let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| format!("read frame payload: {e}"))?;
        let stream_id = u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
        Ok((header[3], header[4], stream_id, payload))
    }

    /// Send one unary gRPC request with an explicit `:authority` and return
    /// the response DATA bytes (gRPC frame prefix included).
    pub(crate) async fn unary(
        socket: &Path,
        authority: &str,
        path: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|e| format!("connect guard socket: {e}"))?;
        let mut preamble = Vec::new();
        preamble.extend_from_slice(PREFACE);
        frame(0x4, 0x0, 0, &[], &mut preamble); // empty SETTINGS
        let mut block = Vec::new();
        literal(":method", "POST", &mut block);
        literal(":scheme", "http", &mut block);
        literal(":path", path, &mut block);
        literal(":authority", authority, &mut block);
        literal("content-type", "application/grpc", &mut block);
        literal("te", "trailers", &mut block);
        frame(0x1, 0x4, 1, &block, &mut preamble); // HEADERS, END_HEADERS
        let mut grpc_frame = vec![0u8, 0, 0, 0, message.len() as u8];
        grpc_frame.extend_from_slice(message);
        frame(0x0, 0x1, 1, &grpc_frame, &mut preamble); // DATA, END_STREAM
        stream
            .write_all(&preamble)
            .await
            .map_err(|e| format!("write request: {e}"))?;

        let mut data = Vec::new();
        for _ in 0..1000 {
            let (kind, flags, stream_id, payload) = read_frame(&mut stream).await?;
            match kind {
                0x4 => {
                    // SETTINGS: acknowledge the server's non-ACK settings.
                    if flags & 0x1 == 0 {
                        let mut ack = Vec::new();
                        frame(0x4, 0x1, 0, &[], &mut ack);
                        stream
                            .write_all(&ack)
                            .await
                            .map_err(|e| format!("write settings ack: {e}"))?;
                    }
                }
                0x3 => {
                    return Err(format!("server reset stream {stream_id}"));
                }
                0x7 => {
                    if payload.len() >= 8 && payload[4..8] != [0, 0, 0, 0] {
                        return Err("server sent GOAWAY with an error".into());
                    }
                }
                0x0 if stream_id == 1 => {
                    data.extend_from_slice(&payload);
                    if flags & 0x1 != 0 {
                        return Ok(data);
                    }
                }
                0x1 if stream_id == 1 && flags & 0x1 != 0 => {
                    return Ok(data);
                }
                _ => {}
            }
        }
        Err("response did not finish".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_socket_derives_private_paths_and_rejects_watched_dirs() {
        let path = internal_socket(
            Path::new("/var/lib/dtfs/csi/internal"),
            Path::new("/registration/csi.dtfs.io-reg.sock"),
        )
        .unwrap();
        assert_eq!(
            path,
            Path::new("/var/lib/dtfs/csi/internal/csi.dtfs.io-reg.sock")
        );
        let csi = internal_socket(
            Path::new("/run/dtfs-csi"),
            Path::new("/var/lib/kubelet/plugins/csi.dtfs.io/csi.sock"),
        )
        .unwrap();
        assert_eq!(csi, Path::new("/run/dtfs-csi/csi.sock"));
        for watched in [
            "/var/lib/kubelet/plugins_registry/internal/csi.sock",
            "/var/lib/kubelet/plugins/dtfs/internal/csi.sock",
            "/var/lib/kubelet/plugins_registry",
        ] {
            assert!(
                ensure_not_watched(Path::new(watched)).is_err(),
                "{watched} must be rejected"
            );
        }
        assert!(internal_socket(
            Path::new("/var/lib/kubelet/plugins_registry/internal"),
            Path::new("/registration/csi-reg.sock"),
        )
        .is_err());
        assert!(
            ensure_not_watched(Path::new(
                "/var/lib/kubelet/plugins_registry_extra/csi.sock"
            ))
            .is_ok(),
            "component-wise prefix, not string prefix"
        );
        assert!(
            internal_socket(Path::new("relative"), Path::new("/registration/csi.sock")).is_err()
        );
        let sanitized = internal_socket(
            Path::new("/run/dtfs"),
            Path::new("/registration/weird name.sock"),
        )
        .unwrap();
        assert_eq!(sanitized, Path::new("/run/dtfs/weird_name.sock"));
    }

    #[tokio::test]
    async fn private_socket_dir_is_0700_and_removed_on_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("dtfs-udsguard-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let internal = root.join("internal").join("csi.sock");
        let listener = bind_private_socket(&internal).await.unwrap();
        drop(listener);
        let mode = std::fs::metadata(internal.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        cleanup_internal(&internal);
        assert!(!internal.exists());
        assert!(!internal.parent().unwrap().exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Regression lock for the 2026-11-20 B11 finding: gRPC error replies are
    /// trailers-only (one HEADERS frame with END_STREAM carrying grpc-status).
    /// The proxy used to re-send headers with end_of_stream=false plus an empty
    /// DATA frame, which erased the status and made every csi-sanity validation
    /// spec fail with "server closed the stream without sending trailers".
    #[tokio::test]
    async fn proxy_preserves_trailers_only_grpc_error_responses() {
        let root = std::env::temp_dir()
            .join(format!("dtfs-udsguard-trailersonly-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let internal = root.join("internal.sock");
        let public = root.join("public.sock");

        // Upstream: answer every request with a trailers-only INVALID_ARGUMENT.
        let upstream = tokio::net::UnixListener::bind(&internal).unwrap();
        let upstream_task = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            let mut conn = h2::server::handshake(stream).await.unwrap();
            while let Some(request) = conn.accept().await {
                let (_request, mut respond) = request.unwrap();
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "3")
                    .header("grpc-message", "missing snapshot_id")
                    .body(())
                    .unwrap();
                // trailers-only == respond with END_STREAM on the headers frame
                let _ = respond.send_response(response, true);
            }
        });

        // Proxy in front of it; shut down after the assertions via abort.
        let proxy_task = tokio::spawn(serve_proxy(public.clone(), internal.clone(), 0o600, async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }));
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&public).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let stream = tokio::net::UnixStream::connect(&public).await.unwrap();
        let (mut client, connection) = h2::client::handshake(stream).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri("http://localhost/csi.v1.Controller/CreateSnapshot")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("grpc-status")
                .and_then(|value| value.to_str().ok()),
            Some("3"),
            "grpc-status must survive the proxy"
        );
        let (_parts, mut body) = response.into_parts();
        assert!(
            body.is_end_stream(),
            "a trailers-only response must end on the headers frame (the pre-fix              proxy appended an empty DATA frame and dropped the status)"
        );
        assert!(body.data().await.is_none(), "no body frame expected");

        proxy_task.abort();
        upstream_task.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
