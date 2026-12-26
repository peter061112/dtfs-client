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
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use http::{Request, Response, Version};
use tokio::net::{UnixListener, UnixStream};

/// kubelet treats *every* socket under these directories as a registration
/// endpoint, so private internal sockets must never live there.
pub const KUBELET_PLUGINS_REGISTRY: &str = "/var/lib/kubelet/plugins_registry";
pub const KUBELET_PLUGINS_DIR: &str = "/var/lib/kubelet/plugins";
pub const ALT_KUBELET_PLUGINS_REGISTRY: &str = "/data/kubelet/plugins_registry";
pub const ALT_KUBELET_PLUGINS_DIR: &str = "/data/kubelet/plugins";

pub fn ensure_not_watched(path: &Path) -> Result<(), String> {
    for watched in [
        KUBELET_PLUGINS_REGISTRY,
        KUBELET_PLUGINS_DIR,
        ALT_KUBELET_PLUGINS_REGISTRY,
        ALT_KUBELET_PLUGINS_DIR,
    ] {
        let watched = Path::new(watched);
        if path == watched || path.starts_with(watched) {
            return Err(format!(
                "internal socket {} must not live under kubelet's watched directory {}",
                path.display(),
                watched.display()
            ));
        }
    }
    // Also reject parent-directory traversal (`..`) and custom kubelet root layouts
    // (e.g. `<custom-root>/kubelet/plugins_registry` or `<custom-root>/kubelet/plugins`)
    // using exact path-component matching so sibling directories like
    // `plugins_registry_extra` remain allowed while traversal cannot bypass the guard.
    let mut prev_normal: Option<&std::ffi::OsStr> = None;
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!(
                    "internal socket {} must not contain parent-directory traversal ('..')",
                    path.display()
                ));
            }
            Component::Normal(name) => {
                if name == "plugins_registry"
                    || (name == "plugins" && prev_normal == Some(std::ffi::OsStr::new("kubelet")))
                {
                    return Err(format!(
                        "internal socket {} must not live under kubelet's watched directory",
                        path.display()
                    ));
                }
                prev_normal = Some(name);
            }
            _ => {
                prev_normal = None;
            }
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

fn is_benign_disconnect(err: &h2::Error) -> bool {
    if err.reason() == Some(h2::Reason::NO_ERROR) {
        return true;
    }
    err.get_io().is_some_and(|io_err| {
        matches!(
            io_err.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
        )
    })
}

async fn handle_connection(stream: UnixStream, internal: PathBuf) -> Result<(), String> {
    let mut server = match h2::server::handshake(stream).await {
        Ok(server) => server,
        Err(e) if is_benign_disconnect(&e) => return Ok(()),
        Err(e) => return Err(format!("h2 server handshake: {e}")),
    };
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
        let (request, respond) = match request {
            Ok(pair) => pair,
            Err(e) if is_benign_disconnect(&e) => return Ok(()),
            Err(e) => return Err(format!("h2 accept: {e}")),
        };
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
    client: h2::client::SendRequest<Bytes>,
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
    let mut client = client
        .ready()
        .await
        .map_err(|e| format!("upstream client ready: {e}"))?;
    let req_eos = body.is_end_stream();
    let (response_future, mut upstream_body) = client
        .send_request(outbound, req_eos)
        .map_err(|e| format!("send upstream request: {e}"))?;

    if !req_eos {
        pump_request(&mut body, &mut upstream_body).await?;
    }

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

async fn send_chunk_flow_controlled(
    sink: &mut h2::SendStream<Bytes>,
    mut buf: Bytes,
    end_of_stream: bool,
    err_ctx: &str,
) -> Result<(), String> {
    if buf.is_empty() {
        if end_of_stream {
            sink.send_data(buf, true)
                .map_err(|e| format!("{err_ctx}: {e}"))?;
        }
        return Ok(());
    }
    while !buf.is_empty() {
        sink.reserve_capacity(buf.len());
        let cap = match std::future::poll_fn(|cx| sink.poll_capacity(cx)).await {
            Some(Ok(n)) if n > 0 => n,
            Some(Ok(_)) => continue,
            Some(Err(e)) => return Err(format!("{err_ctx}: {e}")),
            None => return Err(format!("{err_ctx}: stream closed before sending data")),
        };
        let to_send = buf.len().min(cap);
        let piece = buf.split_to(to_send);
        let is_last = end_of_stream && buf.is_empty();
        sink.send_data(piece, is_last)
            .map_err(|e| format!("{err_ctx}: {e}"))?;
    }
    Ok(())
}

async fn pump_request(
    body: &mut h2::RecvStream,
    upstream: &mut h2::SendStream<Bytes>,
) -> Result<(), String> {
    let mut pending: Option<Bytes> = None;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("read request body: {e}"))?;
        let chunk_len = chunk.len();
        if let Some(previous) = pending.replace(chunk) {
            send_chunk_flow_controlled(upstream, previous, false, "forward request data").await?;
        }
        if chunk_len > 0 {
            let _ = body.flow_control().release_capacity(chunk_len);
        }
    }
    match body
        .trailers()
        .await
        .map_err(|e| format!("read request trailers: {e}"))?
    {
        Some(trailers) => {
            if let Some(previous) = pending.take() {
                send_chunk_flow_controlled(upstream, previous, false, "forward request data")
                    .await?;
            }
            upstream
                .send_trailers(trailers)
                .map_err(|e| format!("forward request trailers: {e}"))?;
        }
        None => {
            send_chunk_flow_controlled(
                upstream,
                pending.unwrap_or_default(),
                true,
                "finish request stream",
            )
            .await?;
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
        let chunk_len = chunk.len();
        if let Some(previous) = pending.replace(chunk) {
            send_chunk_flow_controlled(downstream, previous, false, "forward response data")
                .await?;
        }
        if chunk_len > 0 {
            let _ = body.flow_control().release_capacity(chunk_len);
        }
    }
    match body
        .trailers()
        .await
        .map_err(|e| format!("read response trailers: {e}"))?
    {
        Some(trailers) => {
            if let Some(previous) = pending.take() {
                send_chunk_flow_controlled(downstream, previous, false, "forward response data")
                    .await?;
            }
            downstream
                .send_trailers(trailers)
                .map_err(|e| format!("forward response trailers: {e}"))?;
        }
        None => {
            send_chunk_flow_controlled(
                downstream,
                pending.unwrap_or_default(),
                true,
                "finish response stream",
            )
            .await?;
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
            "/data/kubelet/plugins_registry/internal/csi.sock",
            "/data/kubelet/plugins/dtfs/internal/csi.sock",
            "/mnt/custom/kubelet/plugins_registry/csi.sock",
            "/mnt/custom/kubelet/plugins/csi.dtfs.io/csi.sock",
            "/var/lib/kubelet/tmp/../plugins/csi.sock",
            "/run/dtfs/../var/lib/kubelet/plugins_registry/csi.sock",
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

    #[tokio::test]
    async fn f_p0_11_persistent_h2_proxy_streams_over_256kib_without_stall_and_handles_clean_eof() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-udsguard-flowctrl-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let internal = root.join("internal.sock");
        let public = root.join("public.sock");

        // Upstream echo server with proper flow control and gRPC trailers.
        let upstream = tokio::net::UnixListener::bind(&internal).unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = upstream.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let (_parts, mut req_body) = request.into_parts();
                            let mut collected = Vec::new();
                            while let Some(Ok(chunk)) = req_body.data().await {
                                let n = chunk.len();
                                collected.extend_from_slice(&chunk);
                                if n > 0 {
                                    let _ = req_body.flow_control().release_capacity(n);
                                }
                            }
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(resp, false) else {
                                return;
                            };
                            let _ = send_chunk_flow_controlled(
                                &mut send,
                                Bytes::from(collected),
                                false,
                                "test echo",
                            )
                            .await;
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let _ = send.send_trailers(trailers);
                        });
                    }
                });
            }
        });

        let proxy_task = tokio::spawn(serve_proxy(public.clone(), internal.clone(), 0o600, async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }));
        for _ in 0..200 {
            if tokio::net::UnixStream::connect(&public).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // Single persistent HTTP/2 connection carrying > 256 KiB cumulative multi-stream traffic
        // (12 x 24 KiB concurrent/pipelined streams + 1 x 96 KiB single stream = 384 KiB each way).
        let stream = tokio::net::UnixStream::connect(&public).await.unwrap();
        let (client, connection) = h2::client::handshake(stream).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = connection.await;
        });

        let send_one = |client: h2::client::SendRequest<Bytes>, payload: Vec<u8>| async move {
            let mut client = client.ready().await.expect("client ready");
            let req = http::Request::builder()
                .method("POST")
                .uri("http://localhost/csi.v1.Node/NodeStageVolume")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let (resp_fut, mut send_stream) = client.send_request(req, false).unwrap();
            send_chunk_flow_controlled(
                &mut send_stream,
                Bytes::from(payload.clone()),
                true,
                "client send",
            )
            .await
            .unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), http::StatusCode::OK);
            let (_parts, mut recv) = resp.into_parts();
            let mut out = Vec::with_capacity(payload.len());
            while let Some(chunk) = recv.data().await {
                let chunk = chunk.unwrap();
                let n = chunk.len();
                out.extend_from_slice(&chunk);
                if n > 0 {
                    let _ = recv.flow_control().release_capacity(n);
                }
            }
            let trailers = recv.trailers().await.unwrap().expect("grpc trailers");
            assert_eq!(
                trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
                Some("0")
            );
            assert_eq!(out, payload);
        };

        let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut futs = Vec::new();
            for i in 0u8..12 {
                let payload = vec![i.wrapping_add(1); 24 * 1024];
                futs.push(send_one(client.clone(), payload));
            }
            for fut in futs {
                fut.await;
            }
            // Single stream > 64 KiB (96 KiB) after 288 KiB already transferred on the same conn.
            send_one(client.clone(), vec![0x5Au8; 96 * 1024]).await;
        })
        .await;
        assert!(
            result.is_ok(),
            "F-P0-11: > 256 KiB cumulative multi-stream traffic over one H2 UDS conn must not stall"
        );

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn_task).await;

        // Verify benign peer disconnects (probe drop before h2 preface + abrupt drop after idle)
        // return Ok(()) from `handle_connection` instead of spamming broken-pipe errors.
        let (peer_a, peer_b) = tokio::net::UnixStream::pair().unwrap();
        drop(peer_b);
        assert!(
            handle_connection(peer_a, internal.clone()).await.is_ok(),
            "F-P0-11: immediate peer EOF before h2 preface must return Ok(()) quietly"
        );

        let (peer_a, peer_b) = tokio::net::UnixStream::pair().unwrap();
        let h_task = tokio::spawn(handle_connection(peer_a, internal.clone()));
        let (c2, conn2) = h2::client::handshake(peer_b).await.unwrap();
        let conn2_task = tokio::spawn(async move {
            let _ = conn2.await;
        });
        send_one(c2, vec![0x33u8; 4096]).await;
        conn2_task.abort();
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), h_task)
            .await
            .expect("handle_connection exits on peer disconnect")
            .unwrap();
        assert!(
            res.is_ok(),
            "F-P0-11: idle peer disconnect must return Ok(()), got {res:?}"
        );

        proxy_task.abort();
        upstream_task.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
