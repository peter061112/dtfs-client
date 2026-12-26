//! Adaptive cross-client coherence client for Linux 6.x FUSE v2 (`DtfsFuseV2`).
//!
//! Speaks DTFS v0.3's `/api/v1/coherence/*` control plane and real-time NDJSON
//! push stream (`/api/v1/coherence/stream`) served by `dtfs-server`'s dedicated
//! async `coherence_listen` listener (with automatic fallback to non-blocking
//! polling on `/api/v1/coherence/events` and graceful no-op fallback on legacy
//! v0.2 servers returning 404/405/501).
//!
//! Lifecycle invariants:
//! - Startup registers a `CoherenceClientKind::Fuse` lease (`wants_single_writer`).
//! - `RecallToShared`: drains dirty kernel/DataEngine pages BEFORE sending
//!   `POST /api/v1/coherence/ack` (`<< 2s`) and advances `lease_epoch` ONLY after
//!   the recall flush completes so in-flight commits are never falsely fenced.
//! - `PromoteSingleWriter`: advances `lease_epoch` and re-enables `SingleWriter`
//!   fast path (`MetaCache` full TTL, `FOPEN_KEEP_CACHE`, `FUSE_PASSTHROUGH`).
//! - `EntryChanged` / `InodeDataChanged` / `InodeAttrChanged` / `FullResync`:
//!   invalidates local `MetaCache` (including negative dentries & parent dir
//!   snapshots), `ReadPlanCache`, and pushes `FUSE_NOTIFY_INVAL_{INODE,ENTRY}`
//!   to the Linux kernel.
//! - Unmount calls `release: true` with a strict 2-second timeout so a dead
//!   server can never stall `umount` (preserving S10 guarantees).

use super::fs::CoherenceMode;
use super::metrics::FuseV2Metrics;
use dtfs_proto_types::direct::{
    CoherenceAckReply, CoherenceAckRequest, CoherenceClientKind, CoherenceEvent,
    CoherenceEventKind, CoherenceEventsReply, CoherenceLeaseReply, CoherenceLeaseRequest,
    CoherenceMode as WireCoherenceMode, EffectiveMountPolicy, QuotaHeadroom, COHERENCE_ACK_PATH,
    COHERENCE_EVENTS_PATH, COHERENCE_HEARTBEAT_PATH, COHERENCE_LEASE_PATH, COHERENCE_STREAM_PATH,
};
use serde::Serialize;
use dtfs_proto_types::{Error, Result};
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};

const MAX_NDJSON_LINE_BYTES: usize = 256 * 1024;
const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const RECALL_ACK_TIMEOUT: Duration = Duration::from_millis(1_200);
const RELEASE_LEASE_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const STREAM_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const POLL_FALLBACK_INTERVAL: Duration = Duration::from_millis(50);
const QUIET_POLL_FALLBACK_INTERVAL: Duration = Duration::from_millis(100);
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_millis(2_000);
const MAX_POLL_BATCH_INVALS_BEFORE_RESYNC: usize = 1024;

/// Abstract FUSE v2 target controlled by the coherence subscriber & heartbeat tasks.
pub trait CoherenceTarget: Send + Sync + 'static {
    fn coherence_mode(&self) -> CoherenceMode;
    fn metrics(&self) -> &Arc<FuseV2Metrics>;
    fn set_coherence_epoch(&self, epoch: u64);
    fn recall_to_shared(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;
    fn promote_single_writer(&self);
    fn apply_remote_invalidation(&self, ino: u64, parent_ino: Option<u64>, name: Option<&str>);
    fn apply_full_resync(&self);

    /// Drain up to `max` deduplicated lazy-relatime touched inodes to piggyback on heartbeat.
    fn drain_touched_inos(&self, _max: usize) -> Vec<u64> {
        Vec::new()
    }

    /// Hot-reload server-pushed effective QoS/mount policy (`EffectiveMountPolicy`).
    fn apply_effective_policy(&self, _policy: &EffectiveMountPolicy) {}

    /// Update local quota headroom snapshot pushed by `dtfs-server` (`QuotaHeadroom`).
    fn update_quota_headroom(&self, _headroom: &QuotaHeadroom) {}

    /// Fence mount with `EACCES` and initiate unmount when PAT/token is revoked (`AuthRevoked`).
    fn on_auth_revoked(&self) {}

    // Poll fallback remains a valid ordinary lease but cannot prove
    // continuous delivery for cached positives beyond their normal TTL.
    fn fence_positive_lease(&self) {}
    fn note_stream_activity(&self, _timeout: Duration) {}
    fn note_heartbeat(&self, _sent: u64, _reply: &CoherenceLeaseReply) {}
}

/// Configuration for the FUSE v2 coherence client.
#[derive(Debug, Clone)]
pub struct CoherenceClientConfig {
    /// Base URL for `/api/v1/coherence/{lease,heartbeat,ack,events,status}`.
    pub control_base_url: String,
    /// Base URL for `GET /api/v1/coherence/stream` (NDJSON async push stream).
    pub stream_base_url: String,
    /// Bearer token for authenticating against `dtfs-server`.
    pub token: String,
    /// Unique non-zero mount identity matching `x-dtfs-mount` and `DirectCommitBatchRequest.mount_id`.
    pub mount_id: u64,
    /// Mounted DTFS subtree root inode.
    pub root_ino: u64,
    /// Whether this mount wants opportunistic `SingleWriter` fast path when sole active client.
    pub wants_single_writer: bool,
    /// Requested coherence lease TTL in seconds (`15..=300`, default `60`).
    pub lease_ttl_secs: u64,
    /// Optional heartbeat interval override (used in unit tests).
    pub heartbeat_interval_override: Option<Duration>,
}

impl CoherenceClientConfig {
    pub fn heartbeat_interval(&self) -> Duration {
        if let Some(ov) = self.heartbeat_interval_override {
            return ov.max(Duration::from_millis(10));
        }
        let ttl = self.lease_ttl_secs.clamp(15, 300);
        Duration::from_secs((ttl / 3).clamp(5, 30))
    }
}

/// Outcome of initial startup lease registration.
#[derive(Debug, Clone)]
pub enum RegisterLeaseOutcome {
    /// Server supports v0.3 coherence and granted/initialized this session.
    Active(CoherenceLeaseReply),
    /// Server returned HTTP 404/405/501 (legacy v0.2 server without `/api/v1/coherence/*`).
    Unsupported,
    /// Server was temporarily unreachable during startup; background subscriber can keep trying.
    Unavailable(String),
}

/// Resolved `(control_base_url, stream_base_url)` pair, or `None` when explicitly disabled.
pub fn resolve_coherence_endpoints(
    explicit: Option<&str>,
    meta_http_endpoint: &str,
    status_coherence_listen: Option<&str>,
) -> Option<(String, String)> {
    let (meta_scheme, meta_host) = parse_scheme_and_host(meta_http_endpoint);
    let meta_clean = normalize_http_url(meta_http_endpoint, &meta_scheme);

    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("false")
        {
            return None;
        }
        let url = normalize_http_url(trimmed, &meta_scheme);
        return Some((url.clone(), url));
    }

    if let Some(listen_raw) = status_coherence_listen {
        let listen = listen_raw.trim();
        if !listen.is_empty() {
            let url = resolve_discovered_listen_url(listen, &meta_scheme, &meta_host);
            return Some((url.clone(), url));
        }
    }

    if meta_clean.is_empty() {
        None
    } else {
        Some((meta_clean.clone(), meta_clean))
    }
}

/// Parse `"coherence_listen"` from `dtfs.fuse.v1.StatusReply.extras_json`.
pub fn extract_coherence_listen_from_status(extras_json: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(extras_json).ok()?;
    val.get("coherence_listen")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_scheme_and_host(url: &str) -> (String, String) {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        ("http", trimmed)
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .filter(|h| !h.is_empty())
            .unwrap_or("127.0.0.1")
    } else {
        authority
            .split(':')
            .next()
            .filter(|h| !h.is_empty())
            .unwrap_or("127.0.0.1")
    };
    (scheme.to_owned(), host.to_owned())
}

fn normalize_http_url(raw: &str, default_scheme: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("{default_scheme}://{trimmed}")
    }
}

fn resolve_discovered_listen_url(listen: &str, scheme: &str, fallback_host: &str) -> String {
    let trimmed = listen.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_owned();
    }
    // Parse standard `ip:port` (`0.0.0.0:17930`, `[::]:17930`, `127.0.0.1:17930`)
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        if sock.ip().is_unspecified() {
            let host = format_host_for_url(fallback_host);
            return format!("{scheme}://{host}:{}", sock.port());
        }
        return format!("{scheme}://{sock}");
    }
    // Fallback `host:port` where host might be `*` or `0.0.0.0` or `[::]`
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        let bare = host_part.trim_matches(|c| c == '[' || c == ']');
        if bare.is_empty() || bare == "*" || bare == "0.0.0.0" || bare == "::" {
            let host = format_host_for_url(fallback_host);
            return format!("{scheme}://{host}:{port_part}");
        }
    }
    format!("{scheme}://{trimmed}")
}

fn format_host_for_url(host: &str) -> String {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    }
}

#[inline]
pub fn wire_to_local_mode(mode: WireCoherenceMode) -> CoherenceMode {
    match mode {
        WireCoherenceMode::SingleWriter => CoherenceMode::SingleWriter,
        WireCoherenceMode::SharedCoherent => CoherenceMode::SharedCoherent,
    }
}

/// Pooled HTTP client for `/api/v1/coherence/*` control calls & NDJSON streaming.
pub struct CoherenceClient {
    cfg: CoherenceClientConfig,
    auth_header: String,
    control_http: reqwest::Client,
    stream_http: reqwest::Client,
}

impl CoherenceClient {
    pub fn new(cfg: CoherenceClientConfig) -> Result<Self> {
        let control_http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(8)
            .pool_idle_timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(3))
            .timeout(DEFAULT_CONTROL_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("coherence control http init: {e}")))?;

        // Long-lived NDJSON stream client: NO total request timeout so idle streams stay open!
        let stream_http = reqwest::Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .connect_timeout(STREAM_CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::new(libc::EIO, format!("coherence stream http init: {e}")))?;

        let auth_header = if cfg.token.trim().is_empty() {
            String::new()
        } else {
            format!("Bearer {}", cfg.token)
        };
        Ok(Self {
            cfg,
            auth_header,
            control_http,
            stream_http,
        })
    }

    fn with_auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.auth_header.is_empty() {
            rb
        } else {
            rb.header("authorization", &self.auth_header)
        }
    }

    pub fn config(&self) -> &CoherenceClientConfig {
        &self.cfg
    }

    /// Register the initial coherence lease on mount startup (with bounded retries).
    pub async fn register_initial_lease(&self) -> RegisterLeaseOutcome {
        let req = CoherenceLeaseRequest {
            mount_id: self.cfg.mount_id,
            root_ino: self.cfg.root_ino,
            client_kind: CoherenceClientKind::Fuse,
            wants_single_writer: self.cfg.wants_single_writer,
            lease_ttl_secs: self.cfg.lease_ttl_secs.clamp(15, 300),
            release: false,
        };
        let url = format!("{}{COHERENCE_LEASE_PATH}", self.cfg.control_base_url);
        let mut last_err = String::new();
        for attempt in 0..3usize {
            match self
                .with_auth(self.control_http.post(&url))
                .json(&req)
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if matches!(status, 404 | 405 | 501) {
                        return RegisterLeaseOutcome::Unsupported;
                    }
                    if resp.status().is_success() {
                        match resp.json::<CoherenceLeaseReply>().await {
                            Ok(reply) => return RegisterLeaseOutcome::Active(reply),
                            Err(e) => {
                                last_err = format!("coherence lease JSON decode: {e}");
                            }
                        }
                    } else {
                        let body = resp.text().await.unwrap_or_default();
                        last_err = format!("HTTP {status}: {body}");
                    }
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(50 * (attempt + 1) as u64)).await;
            }
        }
        RegisterLeaseOutcome::Unavailable(last_err)
    }

    /// Send a lease heartbeat (`POST /api/v1/coherence/heartbeat`).
    pub async fn heartbeat(&self) -> std::result::Result<CoherenceLeaseReply, HttpCallError> {
        self.heartbeat_with_touched(Vec::new()).await
    }

    /// Send a lease heartbeat (`POST /api/v1/coherence/heartbeat`) piggybacking up to 512
    /// deduplicated lazy-relatime `touched_inos`.
    pub async fn heartbeat_with_touched(
        &self,
        mut touched_inos: Vec<u64>,
    ) -> std::result::Result<CoherenceLeaseReply, HttpCallError> {
        #[derive(Serialize)]
        struct HeartbeatBody {
            #[serde(flatten)]
            base: CoherenceLeaseRequest,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            touched_inos: Vec<u64>,
        }
        if touched_inos.len() > 512 {
            touched_inos.truncate(512);
        }
        let body = HeartbeatBody {
            base: CoherenceLeaseRequest {
                mount_id: self.cfg.mount_id,
                root_ino: self.cfg.root_ino,
                client_kind: CoherenceClientKind::Fuse,
                wants_single_writer: self.cfg.wants_single_writer,
                lease_ttl_secs: self.cfg.lease_ttl_secs.clamp(15, 300),
                release: false,
            },
            touched_inos,
        };
        let url = format!("{}{COHERENCE_HEARTBEAT_PATH}", self.cfg.control_base_url);
        let resp = self
            .with_auth(self.control_http.post(&url))
            .json(&body)
            .send()
            .await
            .map_err(|e| HttpCallError::Transport(e.to_string()))?;
        parse_status_json(resp).await
    }

    /// Acknowledge a `RecallToShared` (`POST /api/v1/coherence/ack`) within `RECALL_ACK_TIMEOUT`.
    pub async fn ack_recall(
        &self,
        lease_epoch: u64,
        flushed: bool,
    ) -> std::result::Result<CoherenceAckReply, HttpCallError> {
        let req = CoherenceAckRequest {
            mount_id: self.cfg.mount_id,
            lease_epoch,
            flushed,
        };
        let url = format!("{}{COHERENCE_ACK_PATH}", self.cfg.control_base_url);
        let mut last_err = HttpCallError::Transport("ack failed".to_owned());
        for attempt in 0..2usize {
            let fut = self
                .with_auth(self.control_http.post(&url))
                .timeout(RECALL_ACK_TIMEOUT)
                .json(&req)
                .send();
            match fut.await {
                Ok(resp) => return parse_status_json(resp).await,
                Err(e) => {
                    last_err = HttpCallError::Transport(e.to_string());
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Fallback non-blocking poll (`GET /api/v1/coherence/events?mount_id=...&since_seq=...`).
    pub async fn poll_events(
        &self,
        since_seq: u64,
    ) -> std::result::Result<CoherenceEventsReply, HttpCallError> {
        let url = format!(
            "{}{COHERENCE_EVENTS_PATH}?mount_id={}&since_seq={since_seq}",
            self.cfg.control_base_url, self.cfg.mount_id
        );
        let resp = self
            .with_auth(self.control_http.get(&url))
            .send()
            .await
            .map_err(|e| HttpCallError::Transport(e.to_string()))?;
        parse_status_json(resp).await
    }

    /// Best-effort bounded lease release on unmount (`release: true`, <= 2s hard cap).
    pub async fn release_lease_bounded(&self) {
        let req = CoherenceLeaseRequest {
            mount_id: self.cfg.mount_id,
            root_ino: self.cfg.root_ino,
            client_kind: CoherenceClientKind::Fuse,
            wants_single_writer: false,
            lease_ttl_secs: 15,
            release: true,
        };
        let url = format!("{}{COHERENCE_LEASE_PATH}", self.cfg.control_base_url);
        let _ = tokio::time::timeout(
            RELEASE_LEASE_TIMEOUT,
            self.with_auth(self.control_http.post(&url))
                .timeout(RELEASE_LEASE_TIMEOUT)
                .json(&req)
                .send(),
        )
        .await;
    }
}

#[derive(Debug)]
pub enum HttpCallError {
    Unsupported(u16),
    HttpStatus(u16, String),
    Transport(String),
}

async fn parse_status_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> std::result::Result<T, HttpCallError> {
    let status = resp.status().as_u16();
    // Only 405/501 are unimplemented method/endpoint errors after startup;
    // HTTP 404 after initial lease registration indicates an unknown/evicted mount
    // (e.g., server restart) and is surfaced as `HttpStatus(404, body)` so active
    // background tasks re-register instead of silently exiting.
    if matches!(status, 405 | 501) {
        return Err(HttpCallError::Unsupported(status));
    }
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(HttpCallError::HttpStatus(status, body));
    }
    resp.json::<T>()
        .await
        .map_err(|e| HttpCallError::Transport(format!("JSON decode: {e}")))
}

fn is_lost_lease_error(err: &HttpCallError) -> bool {
    match err {
        HttpCallError::HttpStatus(404, _) => true,
        HttpCallError::HttpStatus(_, body) => {
            let lower = body.to_ascii_lowercase();
            lower.contains("enoent") || lower.contains("unknown mount") || lower.contains("not found")
        }
        _ => false,
    }
}

fn is_keepalive_json(trimmed: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
        return false;
    };
    val.get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|t| t.eq_ignore_ascii_case("keepalive") || t.eq_ignore_ascii_case("ping"))
        || val.get("keepalive").is_some()
}

/// The server emits a single LF every 15s when idle. The compatibility
/// decoder also tolerates legacy JSON markers, but arbitrary JSON containing
/// a "keepalive" key must not extend the exclusive proof.
fn verified_keepalive(line: &[u8]) -> bool {
    if line.is_empty() {
        return true; // Exactly LF, not a whitespace-only line.
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Marker {
        Kind {
            #[serde(rename = "type")]
            kind: String,
        },
        Alive {
            keepalive: bool,
        },
    }
    match serde_json::from_slice::<Marker>(line) {
        Ok(Marker::Kind { kind }) => {
            kind.eq_ignore_ascii_case("keepalive") || kind.eq_ignore_ascii_case("ping")
        }
        Ok(Marker::Alive { keepalive }) => keepalive,
        Err(_) => false,
    }
}

/// Run `fut` until completion or until `shutdown` becomes `true` OR its sender drops.
/// Never busy-spins on sender drop (`res.is_err()`) and cancels `fut` immediately on unmount.
async fn run_until_shutdown<F: Future>(
    shutdown: &mut watch::Receiver<bool>,
    fut: F,
) -> Option<F::Output> {
    if *shutdown.borrow() {
        return None;
    }
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return None;
                }
            }
            out = &mut fut => return Some(out),
        }
    }
}

struct SharedCoherenceState {
    client: Arc<CoherenceClient>,
    recall_lock: Mutex<()>,
    current_epoch: AtomicU64,
    last_acked_epoch: AtomicU64,
    /// Monotonic `coherence_seq` tracked EXCLUSIVELY by Task 1 (heartbeat) so heartbeat vs
    /// `/stream` / `/events` interleavings NEVER trigger false server-restart detections (`R2-P1-5`).
    last_hb_seq: AtomicU64,
    /// `(generation, reset_since_seq)` broadcast from Task 1 to Task 2 on real server restart
    /// or lost-lease re-registration so Task 2 resets its own `since_seq` cursor cleanly.
    stream_reconnect_tx: watch::Sender<(u64, u64)>,
}

impl SharedCoherenceState {
    fn new(client: Arc<CoherenceClient>, initial_seq: u64, initial_epoch: u64) -> Self {
        let (stream_reconnect_tx, _) = watch::channel((0u64, initial_seq));
        Self {
            client,
            recall_lock: Mutex::new(()),
            current_epoch: AtomicU64::new(initial_epoch),
            last_acked_epoch: AtomicU64::new(0),
            last_hb_seq: AtomicU64::new(initial_seq),
            stream_reconnect_tx,
        }
    }

    fn trigger_stream_reconnect(&self, reset_seq: u64) {
        self.stream_reconnect_tx.send_modify(|(gen, seq)| {
            *gen = gen.wrapping_add(1);
            *seq = reset_seq;
        });
    }

    fn observe_hb_seq(&self, seq: u64) {
        self.last_hb_seq.fetch_max(seq, Ordering::AcqRel);
    }

    /// Heartbeat-only restart check (compares Task 1's own `last_hb_seq` and shared epoch).
    fn detect_heartbeat_restart(&self, server_seq: u64, server_epoch: u64) -> bool {
        let prev_seq = self.last_hb_seq.load(Ordering::Acquire);
        let prev_epoch = self.current_epoch.load(Ordering::Acquire);
        let seq_regressed = prev_seq > 0 && server_seq < prev_seq;
        let epoch_regressed = server_epoch > 0 && prev_epoch > 0 && server_epoch < prev_epoch;
        seq_regressed || epoch_regressed
    }

    /// Stream / poll restart check (`R2-P1-5`): compares ONLY against Task 2's own `cursor_seq`
    /// (decoupled from Task 1 heartbeat `coherence_seq`), and allows skipping `seq_regressed` on
    /// truncated `/events` pages (`reply.events.len() >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC`).
    fn detect_stream_restart(
        &self,
        observed_seq: u64,
        cursor_seq: u64,
        server_epoch: u64,
        allow_seq_check: bool,
    ) -> bool {
        let prev_epoch = self.current_epoch.load(Ordering::Acquire);
        let seq_regressed = allow_seq_check && cursor_seq > 0 && observed_seq < cursor_seq;
        let epoch_regressed = server_epoch > 0 && prev_epoch > 0 && server_epoch < prev_epoch;
        seq_regressed || epoch_regressed
    }

    /// Reset local coherence epoch/seq tracking after detecting a server restart
    /// (monotonic seq or epoch regressed) and force a full cache resync + stream reconnect.
    async fn handle_server_restart<T: CoherenceTarget>(
        &self,
        target: &T,
        server_seq: u64,
        server_epoch: u64,
        reconnect_stream: bool,
    ) {
        let _guard = self.recall_lock.lock().await;
        if target.coherence_mode() != CoherenceMode::SharedCoherent {
            let _ = target.recall_to_shared().await;
        }
        self.last_hb_seq.store(server_seq, Ordering::Release);
        self.current_epoch.store(server_epoch, Ordering::Release);
        // Reset last_acked_epoch so recalls from the restarted server are never suppressed!
        self.last_acked_epoch.store(0, Ordering::Release);
        target.set_coherence_epoch(server_epoch);
        target.apply_full_resync();
        target
            .metrics()
            .coherence_resyncs_total
            .fetch_add(1, Ordering::Relaxed);
        if reconnect_stream {
            self.trigger_stream_reconnect(server_seq);
        }
    }

    /// Handle HTTP 404 / ENOENT after initial registration (server restarted and lost our lease):
    /// demote to `SharedCoherent`, re-register our lease, reset seq/epoch, resync caches,
    /// and force stream reconnect — without killing background coherence tasks.
    async fn handle_lost_lease_reregister<T: CoherenceTarget>(
        &self,
        target: &T,
        reconnect_stream: bool,
    ) -> Option<CoherenceLeaseReply> {
        self.demote_to_shared_local(target).await;
        match self.client.register_initial_lease().await {
            RegisterLeaseOutcome::Active(reply) => {
                {
                    let _guard = self.recall_lock.lock().await;
                    self.last_hb_seq
                        .store(reply.coherence_seq, Ordering::Release);
                    self.current_epoch
                        .store(reply.lease_epoch, Ordering::Release);
                    self.last_acked_epoch.store(0, Ordering::Release);
                    target.set_coherence_epoch(reply.lease_epoch);
                    target.apply_full_resync();
                    target
                        .metrics()
                        .coherence_resyncs_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                if reconnect_stream {
                    self.trigger_stream_reconnect(reply.coherence_seq);
                }
                self.reconcile_lease_mode(target, &reply).await;
                Some(reply)
            }
            RegisterLeaseOutcome::Unsupported | RegisterLeaseOutcome::Unavailable(_) => {
                target.apply_full_resync();
                target
                    .metrics()
                    .coherence_resyncs_total
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    async fn demote_to_shared_local<T: CoherenceTarget>(&self, target: &T) {
        if target.coherence_mode() != CoherenceMode::SharedCoherent {
            let _guard = self.recall_lock.lock().await;
            if target.coherence_mode() != CoherenceMode::SharedCoherent {
                let _ = target.recall_to_shared().await;
            }
        }
    }

    async fn reconcile_lease_mode<T: CoherenceTarget>(
        &self,
        target: &T,
        reply: &CoherenceLeaseReply,
    ) {
        if let Some(ref policy) = reply.policy {
            target.apply_effective_policy(policy);
        }
        if let Some(ref headroom) = reply.quota_headroom {
            target.update_quota_headroom(headroom);
        }
        if reply.recall_pending {
            self.handle_recall(target, reply.lease_epoch).await;
        } else {
            match wire_to_local_mode(reply.mode) {
                CoherenceMode::SingleWriter
                    if target.coherence_mode() != CoherenceMode::SingleWriter =>
                {
                    self.handle_promote(target, reply.lease_epoch).await;
                }
                CoherenceMode::SharedCoherent
                    if target.coherence_mode() != CoherenceMode::SharedCoherent =>
                {
                    let _guard = self.recall_lock.lock().await;
                    let _ = target.recall_to_shared().await;
                    self.advance_epoch(target, reply.lease_epoch);
                }
                _ => {
                    self.advance_epoch(target, reply.lease_epoch);
                }
            }
        }
    }

    fn advance_epoch<T: CoherenceTarget>(&self, target: &T, epoch: u64) {
        if epoch == 0 {
            return;
        }
        let prev = self.current_epoch.fetch_max(epoch, Ordering::AcqRel);
        let effective = prev.max(epoch);
        target.set_coherence_epoch(effective);
    }

    async fn handle_recall<T: CoherenceTarget>(&self, target: &T, target_epoch: u64) {
        let _guard = self.recall_lock.lock().await;
        if target_epoch != 0
            && self.last_acked_epoch.load(Ordering::Acquire) >= target_epoch
            && target.coherence_mode() == CoherenceMode::SharedCoherent
        {
            return;
        }

        // 1. Demote mode, disable passthrough, flush kernel writeback + DataEngine
        //    using the CURRENT (pre-recall, non-fenced) lease_epoch.
        let flushed = target.recall_to_shared().await.is_ok();

        // 2. ACK recall promptly (<< 2s) so waiting peer (S3 / Kernel / FUSE #2) unblocks.
        let ack_epoch = if target_epoch != 0 {
            target_epoch
        } else {
            self.current_epoch.load(Ordering::Acquire)
        };
        match self.client.ack_recall(ack_epoch, flushed).await {
            Ok(reply) if reply.accepted => {
                // 3. Advance last_acked_epoch & lease_epoch ONLY when the server
                //    accepted the ACK!
                let final_epoch = if reply.lease_epoch != 0 {
                    reply.lease_epoch
                } else {
                    ack_epoch
                };
                if final_epoch != 0 {
                    self.last_acked_epoch
                        .fetch_max(final_epoch, Ordering::AcqRel);
                    self.advance_epoch(target, final_epoch);
                }
            }
            Ok(rejected_reply) => {
                // Even when `accepted == false` (e.g. server already fenced the old epoch
                // after a recall timeout and bumped `session.lease_epoch` in `SharedCoherent`),
                // advance our local epoch whenever the server reports a strictly higher epoch
                // so in-flight/subsequent commits do not stay stuck on a fenced epoch.
                let cur = self.current_epoch.load(Ordering::Acquire);
                if rejected_reply.lease_epoch > cur {
                    self.advance_epoch(target, rejected_reply.lease_epoch);
                }
                if rejected_reply.mode == WireCoherenceMode::SharedCoherent
                    && rejected_reply.lease_epoch >= ack_epoch
                    && rejected_reply.lease_epoch > 0
                {
                    self.last_acked_epoch
                        .fetch_max(rejected_reply.lease_epoch, Ordering::AcqRel);
                }
            }
            Err(_) => {
                // Transport/HTTP error: do NOT advance `last_acked_epoch` so the next
                // heartbeat/poll retries the recall ACK!
            }
        }
        target
            .metrics()
            .coherence_recalls_total
            .fetch_add(1, Ordering::Relaxed);
    }

    async fn handle_promote<T: CoherenceTarget>(&self, target: &T, new_epoch: u64) {
        let _guard = self.recall_lock.lock().await;
        let cur = self.current_epoch.load(Ordering::Acquire);
        if new_epoch != 0 && new_epoch < cur {
            return;
        }
        if new_epoch != 0 {
            self.advance_epoch(target, new_epoch);
        }
        if target.coherence_mode() != CoherenceMode::SingleWriter {
            target.promote_single_writer();
            target
                .metrics()
                .coherence_promotions_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn apply_event<T: CoherenceTarget>(&self, target: &T, ev: &CoherenceEvent) {
        let mount_id = self.client.cfg.mount_id;
        match ev.kind {
            CoherenceEventKind::RecallToShared => {
                if ev.target_mount_id == 0 || ev.target_mount_id == mount_id {
                    target
                        .metrics()
                        .coherence_events_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.handle_recall(target, ev.lease_epoch).await;
                }
            }
            CoherenceEventKind::PromoteSingleWriter => {
                if ev.target_mount_id == 0 || ev.target_mount_id == mount_id {
                    target
                        .metrics()
                        .coherence_events_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.handle_promote(target, ev.lease_epoch).await;
                }
            }
            CoherenceEventKind::EntryChanged => {
                if mount_id != 0 && ev.origin_mount_id == mount_id {
                    return;
                }
                target
                    .metrics()
                    .coherence_events_total
                    .fetch_add(1, Ordering::Relaxed);
                let parent = (ev.parent_ino != 0).then_some(ev.parent_ino);
                target.apply_remote_invalidation(ev.ino, parent, ev.name.as_deref());
                if let Some(rep) = ev.replaced_ino {
                    if rep != 0 && rep != ev.ino {
                        target.apply_remote_invalidation(rep, None, None);
                    }
                }
            }
            CoherenceEventKind::InodeDataChanged | CoherenceEventKind::InodeAttrChanged => {
                if mount_id != 0 && ev.origin_mount_id == mount_id {
                    return;
                }
                target
                    .metrics()
                    .coherence_events_total
                    .fetch_add(1, Ordering::Relaxed);
                if ev.ino != 0 {
                    target.apply_remote_invalidation(ev.ino, None, None);
                }
            }
            CoherenceEventKind::FullResync => {
                if ev.target_mount_id == 0 || ev.target_mount_id == mount_id {
                    target
                        .metrics()
                        .coherence_events_total
                        .fetch_add(1, Ordering::Relaxed);
                    target.apply_full_resync();
                    target
                        .metrics()
                        .coherence_resyncs_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            CoherenceEventKind::PolicyChanged => {
                if ev.target_mount_id == 0 || ev.target_mount_id == mount_id {
                    target
                        .metrics()
                        .coherence_events_total
                        .fetch_add(1, Ordering::Relaxed);
                    target.fence_positive_lease();
                    // Trigger immediate heartbeat refresh to pull the updated EffectiveMountPolicy
                    // and QuotaHeadroom pushed by the server.
                    if let Ok(reply) = self.client.heartbeat().await {
                        if let Some(ref policy) = reply.policy {
                            target.apply_effective_policy(policy);
                        }
                        if let Some(ref headroom) = reply.quota_headroom {
                            target.update_quota_headroom(headroom);
                        }
                    }
                }
            }
            CoherenceEventKind::AuthRevoked => {
                if ev.target_mount_id == 0 || ev.target_mount_id == mount_id {
                    target
                        .metrics()
                        .coherence_events_total
                        .fetch_add(1, Ordering::Relaxed);
                    target.on_auth_revoked();
                }
            }
        }
    }

    async fn apply_poll_reply<T: CoherenceTarget>(
        &self,
        target: &T,
        reply: &CoherenceEventsReply,
        since_seq: &mut u64,
        shutdown: &mut watch::Receiver<bool>,
    ) -> bool {
        // R2-P1-5: Detect server restart on poll reply using ONLY Task 2's own `since_seq`
        // cursor (decoupled from Task 1 heartbeat `coherence_seq`), and skip `seq_regressed`
        // when this `/events` page was truncated at `MAX_POLL_BATCH_INVALS_BEFORE_RESYNC`.
        let page_truncated = reply.events.len() >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC;
        if self.detect_stream_restart(
            reply.current_seq,
            *since_seq,
            reply.lease_epoch,
            !page_truncated,
        ) {
            if run_until_shutdown(
                shutdown,
                self.handle_server_restart(target, reply.current_seq, reply.lease_epoch, false),
            )
            .await
            .is_none()
            {
                return false;
            }
            *since_seq = reply.current_seq;
        } else if reply.overflowed {
            target.apply_full_resync();
            target
                .metrics()
                .coherence_resyncs_total
                .fetch_add(1, Ordering::Relaxed);
        }

        // Bound invalidation burst concurrency: if a single poll batch carries an
        // excessive invalidation storm, collapse pure invalidations into one bounded
        // `apply_full_resync()` while still applying control events (recall/promote).
        let inval_count = reply
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    CoherenceEventKind::EntryChanged
                        | CoherenceEventKind::InodeDataChanged
                        | CoherenceEventKind::InodeAttrChanged
                )
            })
            .count();
        let collapse_invals = inval_count >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC;
        if collapse_invals {
            target.apply_full_resync();
            target
                .metrics()
                .coherence_resyncs_total
                .fetch_add(1, Ordering::Relaxed);
        }

        let mut seen_invals: HashSet<(u64, u64, Option<&str>, Option<u64>)> = HashSet::new();
        for (idx, ev) in reply.events.iter().enumerate() {
            if *shutdown.borrow() {
                return false;
            }
            *since_seq = (*since_seq).max(ev.seq);

            let is_inval = matches!(
                ev.kind,
                CoherenceEventKind::EntryChanged
                    | CoherenceEventKind::InodeDataChanged
                    | CoherenceEventKind::InodeAttrChanged
            );
            if collapse_invals && is_inval {
                continue;
            }
            if is_inval
                && !seen_invals.insert((ev.ino, ev.parent_ino, ev.name.as_deref(), ev.replaced_ino))
            {
                continue;
            }
            if run_until_shutdown(shutdown, self.apply_event(target, ev))
                .await
                .is_none()
            {
                return false;
            }
            if idx % 64 == 63 {
                tokio::task::yield_now().await;
            }
        }
        // P0-12 (#3): When the server capped this poll page at `>= 1024` events, advance
        // `*since_seq` ONLY to the last actually delivered event so trailing events beyond
        // the page cap are never silently skipped on the next poll!
        if reply.events.len() >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC {
            if let Some(last_seq) = reply.events.last().map(|e| e.seq) {
                *since_seq = (*since_seq).max(last_seq);
            }
        } else {
            *since_seq = (*since_seq).max(reply.current_seq);
        }

        if reply.recall_pending {
            if run_until_shutdown(shutdown, self.handle_recall(target, reply.lease_epoch))
                .await
                .is_none()
            {
                return false;
            }
        } else {
            match wire_to_local_mode(reply.mode) {
                CoherenceMode::SingleWriter
                    if target.coherence_mode() != CoherenceMode::SingleWriter =>
                {
                    if run_until_shutdown(shutdown, self.handle_promote(target, reply.lease_epoch))
                        .await
                        .is_none()
                    {
                        return false;
                    }
                }
                CoherenceMode::SharedCoherent
                    if target.coherence_mode() != CoherenceMode::SharedCoherent =>
                {
                    if run_until_shutdown(shutdown, async {
                        let _guard = self.recall_lock.lock().await;
                        let _ = target.recall_to_shared().await;
                        self.advance_epoch(target, reply.lease_epoch);
                    })
                    .await
                    .is_none()
                    {
                        return false;
                    }
                }
                _ => {
                    self.advance_epoch(target, reply.lease_epoch);
                }
            }
        }
        true
    }
}

/// Spawn the background coherence heartbeat task and NDJSON push-stream subscriber
/// (with automatic `/api/v1/coherence/events` fallback polling & exponential reconnect).
pub fn spawn_coherence_tasks<T: CoherenceTarget>(
    client: Arc<CoherenceClient>,
    target: Arc<T>,
    initial_seq: u64,
    initial_epoch: u64,
    initial_recall_pending: bool,
    shutdown: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let shared = Arc::new(SharedCoherenceState::new(
        Arc::clone(&client),
        initial_seq,
        initial_epoch,
    ));

    // Task 1: Periodic lease heartbeat & mode reconciliation.
    let hb_shared = Arc::clone(&shared);
    let hb_target = Arc::clone(&target);
    let mut hb_shutdown = shutdown.clone();
    let hb_interval = client.cfg.heartbeat_interval();
    let hb_demote_grace = Duration::from_secs((client.cfg.lease_ttl_secs.clamp(15, 300) / 2).max(1));
    let hb_handle = tokio::spawn(async move {
        let mut last_hb_ok = tokio::time::Instant::now();
        if initial_recall_pending {
            if run_until_shutdown(
                &mut hb_shutdown,
                hb_shared.handle_recall(&*hb_target, initial_epoch),
            )
            .await
            .is_none()
            {
                return;
            }
        }
        loop {
            let woke_for_timer = tokio::select! {
                biased;
                res = hb_shutdown.changed() => {
                    if res.is_err() || *hb_shutdown.borrow() {
                        break;
                    }
                    false
                }
                _ = tokio::time::sleep(hb_interval) => true,
            };
            if !woke_for_timer {
                continue;
            }
            if *hb_shutdown.borrow() {
                break;
            }

            let touched = hb_target.drain_touched_inos(512);
            let sent = super::positive_lease::now_ns();
            let Some(hb_res) = run_until_shutdown(
                &mut hb_shutdown,
                hb_shared.client.heartbeat_with_touched(touched),
            )
            .await
            else {
                break;
            };

            if hb_res.is_err() {
                hb_target.fence_positive_lease();
            }
            match hb_res {
                Ok(reply) => {
                    hb_target.note_heartbeat(sent, &reply);
                    last_hb_ok = tokio::time::Instant::now();
                    if hb_shared.detect_heartbeat_restart(reply.coherence_seq, reply.lease_epoch) {
                        if run_until_shutdown(
                            &mut hb_shutdown,
                            hb_shared.handle_server_restart(
                                &*hb_target,
                                reply.coherence_seq,
                                reply.lease_epoch,
                                true,
                            ),
                        )
                        .await
                        .is_none()
                        {
                            break;
                        }
                    } else {
                        hb_shared.observe_hb_seq(reply.coherence_seq);
                    }
                    if run_until_shutdown(
                        &mut hb_shutdown,
                        hb_shared.reconcile_lease_mode(&*hb_target, &reply),
                    )
                    .await
                    .is_none()
                    {
                        break;
                    }
                }
                Err(ref err) if is_lost_lease_error(err) => {
                    // Server restarted / lost our mount lease (404 / ENOENT): demote to
                    // SharedCoherent, re-register lease, reset seq/epoch, full resync, and
                    // force stream reconnect — NEVER kill background coherence tasks!
                    if let Some(Some(_)) = run_until_shutdown(
                        &mut hb_shutdown,
                        hb_shared.handle_lost_lease_reregister(&*hb_target, true),
                    )
                    .await
                    {
                        last_hb_ok = tokio::time::Instant::now();
                    }
                }
                Err(HttpCallError::HttpStatus(401 | 403, _)) => {
                    // PAT/token revoked or unauthorized: fence mount with EACCES immediately.
                    hb_target.on_auth_revoked();
                    break;
                }
                Err(HttpCallError::Unsupported(_)) => {
                    // Endpoint genuinely unsupported (405/501): demote safely and retry later
                    // rather than exiting permanently on a transient proxy/upgrade blip.
                    if run_until_shutdown(
                        &mut hb_shutdown,
                        hb_shared.demote_to_shared_local(&*hb_target),
                    )
                    .await
                    .is_none()
                    {
                        break;
                    }
                }
                Err(_) => {
                    // Transient transport/server error: if heartbeats have been failing
                    // beyond `lease_ttl / 2`, demote `SingleWriter -> SharedCoherent` so we
                    // never operate with an expired single-writer lease!
                    if last_hb_ok.elapsed() >= hb_demote_grace {
                        if run_until_shutdown(
                            &mut hb_shutdown,
                            hb_shared.demote_to_shared_local(&*hb_target),
                        )
                        .await
                        .is_none()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Task 2: Real-time NDJSON stream subscriber + quiet non-streaming fallback poll loop.
    let st_shared = Arc::clone(&shared);
    let st_target = Arc::clone(&target);
    let mut st_shutdown = shutdown;
    let mut reconnect_rx = shared.stream_reconnect_tx.subscribe();
    let stream_handle = tokio::spawn(async move {
        struct StreamConnectedResetGuard<T: CoherenceTarget>(Arc<T>);
        impl<T: CoherenceTarget> Drop for StreamConnectedResetGuard<T> {
            fn drop(&mut self) {
                self.0.fence_positive_lease();
                self.0
                    .metrics()
                    .coherence_stream_connected
                    .store(0, Ordering::Release);
            }
        }
        let _connected_guard = StreamConnectedResetGuard(Arc::clone(&st_target));

        let mut had_disconnect = false;
        let mut backoff = RECONNECT_BACKOFF_MIN;
        let mut stream_unsupported = st_shared.client.cfg.stream_base_url.trim().is_empty();
        // R2-P1-5: Task 2 owns its own monotonic `since_seq` cursor, reset ONLY on real server
        // restart / lost-lease re-registration (never overwritten by Task 1 heartbeat seq).
        let mut since_seq = initial_seq;

        loop {
            if *st_shutdown.borrow() {
                break;
            }
            // Pick up any reset `since_seq` from heartbeat server-restart / re-registration.
            if reconnect_rx.has_changed().unwrap_or(false) {
                let (_, reset_seq) = *reconnect_rx.borrow_and_update();
                since_seq = reset_seq;
                stream_unsupported = st_shared.client.cfg.stream_base_url.trim().is_empty();
                backoff = RECONNECT_BACKOFF_MIN;
            }

            if !stream_unsupported {
                let stream_url = format!(
                    "{}{COHERENCE_STREAM_PATH}?mount_id={}&since_seq={since_seq}",
                    st_shared.client.cfg.stream_base_url, st_shared.client.cfg.mount_id
                );

                let connect_res = tokio::select! {
                    biased;
                    res = st_shutdown.changed() => {
                        if res.is_err() || *st_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = tokio::time::timeout(
                        STREAM_SEND_TIMEOUT,
                        st_shared
                            .client
                            .with_auth(st_shared.client.stream_http.get(&stream_url))
                            .send(),
                    ) => res,
                };

                match connect_res {
                    Ok(Ok(mut resp)) if resp.status().is_success() => {
                        // A successful HTTP handshake is not a verified event.
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(1, Ordering::Release);
                        backoff = RECONNECT_BACKOFF_MIN;

                        if std::mem::take(&mut had_disconnect) {
                            st_target.apply_full_resync();
                            st_target
                                .metrics()
                                .coherence_resyncs_total
                                .fetch_add(1, Ordering::Relaxed);
                        }

                        let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
                        let mut oversized_line = false;
                        let mut force_reconnect = false;
                        loop {
                            let next_chunk = tokio::select! {
                                biased;
                                res = st_shutdown.changed() => {
                                    if res.is_err() || *st_shutdown.borrow() {
                                        st_target.fence_positive_lease();
                                        st_target
                                            .metrics()
                                            .coherence_stream_connected
                                            .store(0, Ordering::Release);
                                        return;
                                    }
                                    continue;
                                }
                                rec = reconnect_rx.changed() => {
                                    if rec.is_ok() {
                                        // Heartbeat detected a server restart or re-registered lease:
                                        // drop stale stream, update Task 2's `since_seq` from the
                                        // reset notification, and reconnect immediately.
                                        let (_, reset_seq) = *reconnect_rx.borrow_and_update();
                                        since_seq = reset_seq;
                                        stream_unsupported =
                                            st_shared.client.cfg.stream_base_url.trim().is_empty();
                                        backoff = RECONNECT_BACKOFF_MIN;
                                        st_target.fence_positive_lease();
                                        st_target
                                            .metrics()
                                            .coherence_stream_connected
                                            .store(0, Ordering::Release);
                                        break;
                                    }
                                    continue;
                                }
                                chunk = tokio::time::timeout(STREAM_CHUNK_IDLE_TIMEOUT, resp.chunk()) => chunk,
                            };
                            match next_chunk {
                                Ok(Ok(Some(bytes))) => {
                                    for &b in bytes.as_ref() {
                                        if b == b'\n' {
                                            if oversized_line {
                                                st_target.fence_positive_lease();
                                                st_target.apply_full_resync();
                                                st_target
                                                    .metrics()
                                                    .coherence_resyncs_total
                                                    .fetch_add(1, Ordering::Relaxed);
                                            } else {
                                                let trimmed = trim_ascii_bytes(&line_buf);
                                                if trimmed.is_empty() {
                                                    if verified_keepalive(&line_buf) {
                                                        st_target.note_stream_activity(STREAM_CHUNK_IDLE_TIMEOUT);
                                                    } else {
                                                        st_target.fence_positive_lease();
                                                    }
                                                } else {
                                                    if let Ok(ev) = serde_json::from_slice::<
                                                        CoherenceEvent,
                                                    >(
                                                        trimmed
                                                    ) {
                                                        let advanced = ev.seq > since_seq;
                                                        if !advanced {
                                                            st_target.fence_positive_lease();
                                                        }
                                                        if ev.seq > 0
                                                            && st_shared.detect_stream_restart(
                                                                ev.seq,
                                                                since_seq,
                                                                ev.lease_epoch,
                                                                true,
                                                            )
                                                        {
                                                            if run_until_shutdown(
                                                                &mut st_shutdown,
                                                                st_shared.handle_server_restart(
                                                                    &*st_target,
                                                                    ev.seq,
                                                                    ev.lease_epoch,
                                                                    false,
                                                                ),
                                                            )
                                                            .await
                                                            .is_none()
                                                            {
                                                                st_target.fence_positive_lease();
                                                                st_target
                                                                    .metrics()
                                                                    .coherence_stream_connected
                                                                    .store(0, Ordering::Release);
                                                                return;
                                                            }
                                                            since_seq = ev.seq;
                                                            force_reconnect = true;
                                                        } else {
                                                            since_seq = since_seq.max(ev.seq);
                                                        }
                                                        if run_until_shutdown(
                                                            &mut st_shutdown,
                                                            st_shared.apply_event(&*st_target, &ev),
                                                        )
                                                        .await
                                                        .is_none()
                                                        {
                                                            st_target.fence_positive_lease();
                                                            st_target
                                                                .metrics()
                                                                .coherence_stream_connected
                                                                .store(0, Ordering::Release);
                                                            return;
                                                        }
                                                        if advanced && !force_reconnect {
                                                            st_target.note_stream_activity(STREAM_CHUNK_IDLE_TIMEOUT);
                                                        }
                                                    } else if verified_keepalive(&line_buf) {
                                                        st_target.note_stream_activity(STREAM_CHUNK_IDLE_TIMEOUT);
                                                    } else {
                                                        st_target.fence_positive_lease();
                                                        if !is_keepalive_json(trimmed) {
                                                            st_target.apply_full_resync();
                                                            st_target
                                                                .metrics()
                                                                .coherence_resyncs_total
                                                                .fetch_add(1, Ordering::Relaxed);
                                                        }
                                                    }
                                                }
                                            }
                                            line_buf.clear();
                                            oversized_line = false;
                                        } else {
                                            if line_buf.len() < MAX_NDJSON_LINE_BYTES {
                                                line_buf.push(b);
                                            } else if !oversized_line {
                                                st_target.fence_positive_lease();
                                                oversized_line = true;
                                            }
                                        }
                                    }
                                    if force_reconnect {
                                        st_target.fence_positive_lease();
                                        st_target
                                            .metrics()
                                            .coherence_stream_connected
                                            .store(0, Ordering::Release);
                                        break;
                                    }
                                }
                                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
                                    // R2-P2-2: On established `/stream` EOF, transport reset, or
                                    // idle timeout, drop `coherence_stream_connected = 0` and probe
                                    // `/events` BEFORE deciding whether to demote `SingleWriter` so
                                    // transient proxy/TCP resets never flap SingleWriter while our
                                    // server lease is still active!
                                    st_target.fence_positive_lease();
                                    st_target
                                        .metrics()
                                        .coherence_stream_connected
                                        .store(0, Ordering::Release);
                                    let Some(poll_res) = run_until_shutdown(
                                        &mut st_shutdown,
                                        st_shared.client.poll_events(since_seq),
                                    )
                                    .await
                                    else {
                                        return;
                                    };
                                    match poll_res {
                                        Ok(reply) => {
                                            if !st_shared
                                                .apply_poll_reply(
                                                    &*st_target,
                                                    &reply,
                                                    &mut since_seq,
                                                    &mut st_shutdown,
                                                )
                                                .await
                                            {
                                                return;
                                            }
                                        }
                                        Err(ref err) if is_lost_lease_error(err) => {
                                            let Some(rereg) = run_until_shutdown(
                                                &mut st_shutdown,
                                                st_shared.handle_lost_lease_reregister(
                                                    &*st_target,
                                                    false,
                                                ),
                                            )
                                            .await
                                            else {
                                                return;
                                            };
                                            if let Some(reply) = rereg {
                                                since_seq = reply.coherence_seq;
                                            }
                                        }
                                        Err(HttpCallError::HttpStatus(401 | 403, _)) => {
                                            st_target.on_auth_revoked();
                                            return;
                                        }
                                        Err(_) => {
                                            had_disconnect = true;
                                            if run_until_shutdown(
                                                &mut st_shutdown,
                                                st_shared.demote_to_shared_local(&*st_target),
                                            )
                                            .await
                                            .is_none()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        continue;
                    }
                    Ok(Ok(resp)) if matches!(resp.status().as_u16(), 400 | 404 | 405 | 501) => {
                        // Push stream unavailable on this listener (e.g. sync HTTP port without
                        // `coherence_listen`) OR server restarted and lost our mount_id: fall
                        // through to quiet `/events` polling below without demoting SingleWriter
                        // or triggering spurious resyncs.
                        st_target.fence_positive_lease();
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(0, Ordering::Release);
                    }
                    _ => {
                        st_target.fence_positive_lease();
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(0, Ordering::Release);
                        // P2-03: Query `/events` BEFORE deciding whether to demote `SingleWriter`
                        // so transient `/stream` transport resets never flap `SingleWriter <->
                        // SharedCoherent` while the server confirms our lease is still active.
                        let Some(poll_res) = run_until_shutdown(
                            &mut st_shutdown,
                            st_shared.client.poll_events(since_seq),
                        )
                        .await
                        else {
                            break;
                        };
                        match poll_res {
                            Ok(reply) => {
                                if !st_shared
                                    .apply_poll_reply(
                                        &*st_target,
                                        &reply,
                                        &mut since_seq,
                                        &mut st_shutdown,
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                            Err(ref err) if is_lost_lease_error(err) => {
                                let Some(rereg) = run_until_shutdown(
                                    &mut st_shutdown,
                                    st_shared.handle_lost_lease_reregister(&*st_target, false),
                                )
                                .await
                                else {
                                    break;
                                };
                                if let Some(reply) = rereg {
                                    since_seq = reply.coherence_seq;
                                }
                            }
                            Err(HttpCallError::HttpStatus(401 | 403, _)) => {
                                st_target.on_auth_revoked();
                                return;
                            }
                            Err(_) => {
                                had_disconnect = true;
                                if run_until_shutdown(
                                    &mut st_shutdown,
                                    st_shared.demote_to_shared_local(&*st_target),
                                )
                                .await
                                .is_none()
                                {
                                    break;
                                }
                            }
                        }
                        tokio::select! {
                            biased;
                            res = st_shutdown.changed() => {
                                if res.is_err() || *st_shutdown.borrow() {
                                    break;
                                }
                            }
                            rec = reconnect_rx.changed() => {
                                if rec.is_ok() {
                                    let (_, reset_seq) = *reconnect_rx.borrow_and_update();
                                    since_seq = reset_seq;
                                    stream_unsupported =
                                        st_shared.client.cfg.stream_base_url.trim().is_empty();
                                    backoff = RECONNECT_BACKOFF_MIN;
                                    continue;
                                }
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
                        continue;
                    }
                }
            }

            // Quiet non-streaming `/api/v1/coherence/events` polling loop:
            // - Entered when `stream_base_url` is unset or `/stream` returned 400/404/405/501.
            // - Once `/events` succeeds, latches `stream_unsupported = true` so we never hammer
            //   `/stream`, never spam resyncs, and never demote `SingleWriter`.
            // - Still delivers all real `CoherenceEvent`s, handles recalls/promotions, and
            //   re-probes `/stream` if the server restarts (`is_lost_lease_error` or `reconnect_rx`).
            st_target.fence_positive_lease();
            st_target
                .metrics()
                .coherence_stream_connected
                .store(0, Ordering::Release);
            loop {
                if *st_shutdown.borrow() {
                    return;
                }
                let Some(poll_res) = run_until_shutdown(
                    &mut st_shutdown,
                    st_shared.client.poll_events(since_seq),
                )
                .await
                else {
                    return;
                };
                let next_sleep = match poll_res {
                    Ok(reply) => {
                        // R2-P1-5: Keep `coherence_stream_connected = 0` on `/events` polling
                        // fallback (ONLY an active live `/stream` connection sets it to 1) so
                        // `SharedCoherent` never relies on push-stream fast negative xattr caches
                        // while polling!
                        backoff = RECONNECT_BACKOFF_MIN;
                        if had_disconnect {
                            st_target.apply_full_resync();
                            st_target
                                .metrics()
                                .coherence_resyncs_total
                                .fetch_add(1, Ordering::Relaxed);
                            had_disconnect = false;
                        }
                        let page_saturated =
                            reply.events.len() >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC;
                        let had_events = !reply.events.is_empty();
                        if !st_shared
                            .apply_poll_reply(
                                &*st_target,
                                &reply,
                                &mut since_seq,
                                &mut st_shutdown,
                            )
                            .await
                        {
                            return;
                        }
                        if page_saturated {
                            Duration::ZERO
                        } else if had_events {
                            POLL_FALLBACK_INTERVAL
                        } else {
                            QUIET_POLL_FALLBACK_INTERVAL
                        }
                    }
                    Err(ref err) if is_lost_lease_error(err) => {
                        st_target.fence_positive_lease();
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(0, Ordering::Release);
                        had_disconnect = false;
                        let Some(rereg) = run_until_shutdown(
                            &mut st_shutdown,
                            st_shared.handle_lost_lease_reregister(&*st_target, false),
                        )
                        .await
                        else {
                            return;
                        };
                        if let Some(reply) = rereg {
                            since_seq = reply.coherence_seq;
                            stream_unsupported =
                                st_shared.client.cfg.stream_base_url.trim().is_empty();
                            backoff = RECONNECT_BACKOFF_MIN;
                            break;
                        }
                        let wait = backoff;
                        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
                        wait
                    }
                    Err(HttpCallError::HttpStatus(401 | 403, _)) => {
                        // PAT/token revoked or unauthorized: fence mount with EACCES immediately
                        // and terminate the stream/poll task cleanly (F-P2-23: never busy-loop).
                        st_target.on_auth_revoked();
                        return;
                    }
                    Err(HttpCallError::Unsupported(_)) => {
                        st_target.fence_positive_lease();
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(0, Ordering::Release);
                        if run_until_shutdown(
                            &mut st_shutdown,
                            st_shared.demote_to_shared_local(&*st_target),
                        )
                        .await
                        .is_none()
                        {
                            return;
                        }
                        let wait = backoff;
                        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
                        wait
                    }
                    Err(_) => {
                        st_target.fence_positive_lease();
                        st_target
                            .metrics()
                            .coherence_stream_connected
                            .store(0, Ordering::Release);
                        had_disconnect = true;
                        if run_until_shutdown(
                            &mut st_shutdown,
                            st_shared.demote_to_shared_local(&*st_target),
                        )
                        .await
                        .is_none()
                        {
                            return;
                        }
                        let wait = backoff;
                        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
                        wait
                    }
                };
                tokio::select! {
                    biased;
                    res = st_shutdown.changed() => {
                        if res.is_err() || *st_shutdown.borrow() {
                            return;
                        }
                    }
                    rec = reconnect_rx.changed() => {
                        if rec.is_ok() {
                            let (_, reset_seq) = *reconnect_rx.borrow_and_update();
                            since_seq = reset_seq;
                            stream_unsupported =
                                st_shared.client.cfg.stream_base_url.trim().is_empty();
                            backoff = RECONNECT_BACKOFF_MIN;
                            break;
                        }
                    }
                    _ = tokio::time::sleep(next_sleep) => {}
                }
            }
        }
        st_target.fence_positive_lease();
        st_target
            .metrics()
            .coherence_stream_connected
            .store(0, Ordering::Release);
    });

    vec![hb_handle, stream_handle]
}

fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU8};
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    struct MockTarget {
        mode: AtomicU8,
        epoch: AtomicU64,
        verified_frames: AtomicU64,
        positive_fences: AtomicU64,
        auth_revoked_calls: AtomicU64,
        metrics: Arc<FuseV2Metrics>,
        log: StdMutex<Vec<String>>,
    }

    impl MockTarget {
        fn new(initial: CoherenceMode) -> Self {
            Self {
                mode: AtomicU8::new(initial as u8),
                epoch: AtomicU64::new(0),
                verified_frames: AtomicU64::new(0),
                positive_fences: AtomicU64::new(0),
                auth_revoked_calls: AtomicU64::new(0),
                metrics: Arc::new(FuseV2Metrics::new()),
                log: StdMutex::new(Vec::new()),
            }
        }

        fn events(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl CoherenceTarget for MockTarget {
        fn note_stream_activity(&self, timeout: Duration) {
            assert_eq!(timeout, STREAM_CHUNK_IDLE_TIMEOUT);
            self.verified_frames.fetch_add(1, Ordering::Release);
        }

        fn fence_positive_lease(&self) {
            self.positive_fences.fetch_add(1, Ordering::Release);
        }

        fn on_auth_revoked(&self) {
            self.auth_revoked_calls.fetch_add(1, Ordering::Release);
            self.log.lock().unwrap().push("auth_revoked".to_owned());
        }

        fn coherence_mode(&self) -> CoherenceMode {
            CoherenceMode::from_u8(self.mode.load(Ordering::Acquire))
        }

        fn metrics(&self) -> &Arc<FuseV2Metrics> {
            &self.metrics
        }

        fn set_coherence_epoch(&self, epoch: u64) {
            self.epoch.store(epoch, Ordering::Release);
            self.metrics
                .coherence_lease_epoch
                .store(epoch, Ordering::Release);
            self.log.lock().unwrap().push(format!("epoch:{epoch}"));
        }

        fn recall_to_shared(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            Box::pin(async move {
                let cur_epoch = self.epoch.load(Ordering::Acquire);
                self.mode
                    .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
                self.metrics
                    .coherence_mode_shared
                    .store(1, Ordering::Release);
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("recall_flush_at_epoch:{cur_epoch}"));
                Ok(())
            })
        }

        fn promote_single_writer(&self) {
            self.mode
                .store(CoherenceMode::SingleWriter as u8, Ordering::Release);
            self.metrics
                .coherence_mode_shared
                .store(0, Ordering::Release);
            self.log.lock().unwrap().push("promote".to_owned());
        }

        fn apply_remote_invalidation(&self, ino: u64, parent_ino: Option<u64>, name: Option<&str>) {
            self.log
                .lock()
                .unwrap()
                .push(format!("inval:{ino}:{parent_ino:?}:{name:?}"));
        }

        fn apply_full_resync(&self) {
            self.log.lock().unwrap().push("full_resync".to_owned());
        }
    }

    #[test]
    fn exclusive_proof_requires_a_timely_verified_stream_frame() {
        use crate::v2::positive_lease::PositiveLease;
        use dtfs_client::ClaimGrant;
        assert!(verified_keepalive(b""));
        assert!(verified_keepalive(br#"{"type":"keepalive"}"#));
        assert!(verified_keepalive(br#"{"type": "ping"}"#));
        assert!(verified_keepalive(br#"{"keepalive":true}"#));
        for line in [
            " ", "\r", "{", r#"{"keepalive":false}"#, r#"{"keepalive":null}"#,
            r#"{"type":"ping","seq":3}"#, r#"{"keepalive":true,"keepalive":true}"#,
        ] {
            assert!(!verified_keepalive(line.as_bytes()));
        }
        let second = 1_000_000_000;
        let start = second;
        let grant = ClaimGrant {
            epoch: 7, lease_seconds: 120, granted: true, granted_flags: 1,
        };
        let reply = CoherenceLeaseReply {
            mount_id: 17, root_ino: 1, lease_epoch: 3, lease_ttl_secs: 60,
            mode: WireCoherenceMode::SingleWriter, ..Default::default()
        };
        let window = || PositiveLease::new(17, 1, 1, start, &grant, start, &reply).unwrap();
        let idle = STREAM_CHUNK_IDLE_TIMEOUT.as_secs();
        let early = window();
        early.heartbeat(start, start + second, &reply);
        assert!(!early.active(start + second, 3));
        early.stream_activity(start + 15 * second, idle);
        assert!(early.active(start + 20 * second, 3));
        early.stream_activity(start + 30 * second, idle);
        assert!(early.active(start + 46 * second, 3));
        let late = window();
        late.heartbeat(start + 20 * second, start + 21 * second, &reply);
        late.stream_activity(start + idle * second, idle);
        assert!(!late.active(start + idle * second, 3));
    }

    #[test]
    fn resolve_endpoints_handles_explicit_off_wildcard_and_ipv6() {
        assert_eq!(
            resolve_coherence_endpoints(Some("off"), "http://127.0.0.1:7940", Some("127.0.0.1:7930")),
            None
        );
        assert_eq!(
            resolve_coherence_endpoints(Some("192.0.2.5:17930/"), "http://127.0.0.1:7940", None),
            Some((
                "http://192.0.2.5:17930".to_owned(),
                "http://192.0.2.5:17930".to_owned()
            ))
        );
        assert_eq!(
            resolve_coherence_endpoints(None, "http://192.0.2.6:7940", Some("0.0.0.0:17930")),
            Some((
                "http://192.0.2.6:17930".to_owned(),
                "http://192.0.2.6:17930".to_owned()
            ))
        );
        assert_eq!(
            resolve_coherence_endpoints(None, "https://[2001:db8::1]:7940", Some("[::]:17930")),
            Some((
                "https://[2001:db8::1]:17930".to_owned(),
                "https://[2001:db8::1]:17930".to_owned()
            ))
        );
        assert_eq!(
            resolve_coherence_endpoints(None, "http://127.0.0.1:7940/", None),
            Some((
                "http://127.0.0.1:7940".to_owned(),
                "http://127.0.0.1:7940".to_owned()
            ))
        );
        assert_eq!(
            extract_coherence_listen_from_status(br#"{"coherence_listen":"127.0.0.1:17930"}"#),
            Some("127.0.0.1:17930".to_owned())
        );
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = header_str.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some((method, path, body))
    }

    async fn write_json_resp(stream: &mut tokio::net::TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
    }

    #[tokio::test]
    async fn coherence_stream_handles_recall_ack_order_inval_promote_and_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let acks: Arc<StdMutex<Vec<CoherenceAckRequest>>> = Arc::new(StdMutex::new(Vec::new()));
        let releases: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
        let (stream_tx_holder, mut stream_tx_rx) =
            mpsc::unbounded_channel::<mpsc::UnboundedSender<Option<String>>>();

        let acks_srv = Arc::clone(&acks);
        let releases_srv = Arc::clone(&releases);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let acks_c = Arc::clone(&acks_srv);
                let rel_c = Arc::clone(&releases_srv);
                let st_tx = stream_tx_holder.clone();
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    match (method.as_str(), route) {
                        ("POST", COHERENCE_LEASE_PATH | COHERENCE_HEARTBEAT_PATH) => {
                            let req: CoherenceLeaseRequest = serde_json::from_slice(&body).unwrap();
                            if req.release {
                                rel_c.lock().unwrap().push(req.mount_id);
                                let reply = CoherenceLeaseReply {
                                    mount_id: req.mount_id,
                                    root_ino: req.root_ino,
                                    mode: WireCoherenceMode::SharedCoherent,
                                    lease_epoch: 0,
                                    coherence_seq: 10,
                                    lease_ttl_secs: 0,
                                    recall_pending: false,
                                    policy: None,
                                    quota_headroom: None,
                                };
                                write_json_resp(
                                    &mut sock,
                                    "200 OK",
                                    &serde_json::to_string(&reply).unwrap(),
                                )
                                .await;
                            } else {
                                let reply = CoherenceLeaseReply {
                                    mount_id: req.mount_id,
                                    root_ino: req.root_ino,
                                    mode: WireCoherenceMode::SingleWriter,
                                    lease_epoch: 1,
                                    coherence_seq: 5,
                                    lease_ttl_secs: 60,
                                    recall_pending: false,
                                    policy: None,
                                    quota_headroom: None,
                                };
                                write_json_resp(
                                    &mut sock,
                                    "200 OK",
                                    &serde_json::to_string(&reply).unwrap(),
                                )
                                .await;
                            }
                        }
                        ("POST", COHERENCE_ACK_PATH) => {
                            let req: CoherenceAckRequest = serde_json::from_slice(&body).unwrap();
                            let ep = req.lease_epoch;
                            acks_c.lock().unwrap().push(req);
                            let reply = CoherenceAckReply {
                                accepted: true,
                                mode: WireCoherenceMode::SharedCoherent,
                                lease_epoch: ep,
                                coherence_seq: 11,
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        ("GET", COHERENCE_STREAM_PATH) => {
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
                            if sock.write_all(hdr.as_bytes()).await.is_err() {
                                return;
                            }
                            let (tx, mut rx) = mpsc::unbounded_channel::<Option<String>>();
                            let _ = st_tx.send(tx);
                            while let Some(item) = rx.recv().await {
                                match item {
                                    Some(line) => {
                                        let chunk = format!("{:x}\r\n{}\r\n", line.len(), line);
                                        if sock.write_all(chunk.as_bytes()).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => {
                                        // Simulate abrupt stream disconnect
                                        break;
                                    }
                                }
                            }
                        }
                        ("GET", COHERENCE_EVENTS_PATH) => {
                            let reply = CoherenceEventsReply {
                                current_seq: 20,
                                mode: WireCoherenceMode::SharedCoherent,
                                lease_epoch: 2,
                                recall_pending: false,
                                overflowed: false,
                                events: Vec::new(),
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        _ => {
                            write_json_resp(&mut sock, "404 Not Found", "{}").await;
                        }
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = CoherenceClientConfig {
            control_base_url: base.clone(),
            stream_base_url: base,
            token: "tok".to_owned(),
            mount_id: 777,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let reg = client.register_initial_lease().await;
        let reply = match reg {
            RegisterLeaseOutcome::Active(r) => r,
            other => panic!("expected Active lease, got {other:?}"),
        };
        assert_eq!(reply.mode, WireCoherenceMode::SingleWriter);
        assert_eq!(reply.lease_epoch, 1);

        let target = Arc::new(MockTarget::new(wire_to_local_mode(reply.mode)));
        target.set_coherence_epoch(reply.lease_epoch);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(
            Arc::clone(&client),
            Arc::clone(&target),
            reply.coherence_seq,
            reply.lease_epoch,
            reply.recall_pending,
            shutdown_rx,
        );

        let stream_tx = tokio::time::timeout(Duration::from_secs(3), stream_tx_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // 1. Push RecallToShared (epoch 2), EntryChanged (with replaced_ino), self-origin skip, Promote (epoch 3)
        let send_ev = |tx: &mpsc::UnboundedSender<Option<String>>, ev: CoherenceEvent| {
            let mut line = serde_json::to_string(&ev).unwrap();
            line.push('\n');
            tx.send(Some(line)).unwrap();
        };

        send_ev(
            &stream_tx,
            CoherenceEvent {
                seq: 6,
                origin_mount_id: 0,
                kind: CoherenceEventKind::RecallToShared,
                parent_ino: 0,
                ino: 1,
                replaced_ino: None,
                name: None,
                new_gen: 0,
                dir_gen: 0,
                target_mount_id: 777,
                lease_epoch: 2,
            },
        );
        send_ev(
            &stream_tx,
            CoherenceEvent {
                seq: 7,
                origin_mount_id: 0,
                kind: CoherenceEventKind::EntryChanged,
                parent_ino: 1,
                ino: 42,
                replaced_ino: Some(41),
                name: Some("foo.bin".to_owned()),
                new_gen: 2,
                dir_gen: 3,
                target_mount_id: 0,
                lease_epoch: 0,
            },
        );
        // Self-origin event MUST be skipped
        send_ev(
            &stream_tx,
            CoherenceEvent {
                seq: 8,
                origin_mount_id: 777,
                kind: CoherenceEventKind::InodeDataChanged,
                parent_ino: 0,
                ino: 999,
                replaced_ino: None,
                name: None,
                new_gen: 2,
                dir_gen: 0,
                target_mount_id: 0,
                lease_epoch: 0,
            },
        );
        send_ev(
            &stream_tx,
            CoherenceEvent {
                seq: 9,
                origin_mount_id: 0,
                kind: CoherenceEventKind::PromoteSingleWriter,
                parent_ino: 0,
                ino: 1,
                replaced_ino: None,
                name: None,
                new_gen: 0,
                dir_gen: 0,
                target_mount_id: 777,
                lease_epoch: 3,
            },
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if target.coherence_mode() == CoherenceMode::SingleWriter
                && target.epoch.load(Ordering::Acquire) == 3
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let evs = target.events();
        // Verify flush ran at pre-recall epoch 1 BEFORE advancing to epoch 2!
        assert!(evs.contains(&"recall_flush_at_epoch:1".to_owned()), "{evs:?}");
        let flush_idx = evs
            .iter()
            .position(|s| s == "recall_flush_at_epoch:1")
            .unwrap();
        let ep2_idx = evs.iter().position(|s| s == "epoch:2").unwrap();
        assert!(flush_idx < ep2_idx, "flush must precede epoch 2 advance: {evs:?}");
        assert!(
            evs.contains(&"inval:42:Some(1):Some(\"foo.bin\")".to_owned()),
            "{evs:?}"
        );
        assert!(evs.contains(&"inval:41:None:None".to_owned()), "{evs:?}");
        assert!(
            !evs.iter().any(|s| s.contains("inval:999:")),
            "self-origin must be skipped: {evs:?}"
        );
        assert!(evs.contains(&"promote".to_owned()), "{evs:?}");
        assert_eq!(target.coherence_mode(), CoherenceMode::SingleWriter);
        assert_eq!(
            target.metrics.coherence_recalls_total.load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            target
                .metrics
                .coherence_promotions_total
                .load(Ordering::Relaxed),
            1
        );
        {
            let ack_list = acks.lock().unwrap();
            assert_eq!(ack_list.len(), 1);
            assert_eq!(ack_list[0].mount_id, 777);
            assert_eq!(ack_list[0].lease_epoch, 2);
            assert!(ack_list[0].flushed);
        }

        // 2. Drop stream connection -> verify automatic reconnect + FullResync!
        stream_tx.send(None).unwrap();
        let _stream_tx2 = tokio::time::timeout(Duration::from_secs(3), stream_tx_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) >= 1
                && target
                    .metrics
                    .coherence_stream_connected
                    .load(Ordering::Acquire)
                    == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(target.events().contains(&"full_resync".to_owned()));
        assert_eq!(
            target
                .metrics
                .coherence_stream_connected
                .load(Ordering::Relaxed),
            1
        );

        // 3. Clean shutdown + bounded unmount release.
        let _ = shutdown_tx.send(true);
        for t in tasks {
            let _ = t.await;
        }
        client.release_lease_bounded().await;
        assert_eq!(*releases.lock().unwrap(), vec![777]);
        srv.abort();
    }

    #[tokio::test]
    async fn coherence_legacy_404_disables_gracefully_and_poll_fallback_works() {
        // (a) Legacy v0.2 server returns 404 on /lease
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let _ = read_http_request(&mut sock).await;
                write_json_resp(&mut sock, "404 Not Found", "{\"error\":\"not found\"}").await;
            }
        });
        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 888,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: None,
        };
        let client = CoherenceClient::new(cfg).unwrap();
        assert!(matches!(
            client.register_initial_lease().await,
            RegisterLeaseOutcome::Unsupported
        ));
        srv.abort();

        // (b) Server where /stream returns 404 -> falls back to /events polling
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let polled = Arc::new(AtomicU64::new(0));
        let polled_srv = Arc::clone(&polled);
        let srv2 = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener2.accept().await {
                let polled_c = Arc::clone(&polled_srv);
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    match (method.as_str(), route) {
                        ("GET", COHERENCE_STREAM_PATH) => {
                            write_json_resp(&mut sock, "404 Not Found", "{}").await;
                        }
                        ("GET", COHERENCE_EVENTS_PATH) => {
                            let n = polled_c.fetch_add(1, Ordering::Relaxed);
                            let events = if n == 0 {
                                vec![CoherenceEvent {
                                    seq: 2,
                                    origin_mount_id: 0,
                                    kind: CoherenceEventKind::InodeDataChanged,
                                    parent_ino: 0,
                                    ino: 55,
                                    replaced_ino: None,
                                    name: None,
                                    new_gen: 9,
                                    dir_gen: 0,
                                    target_mount_id: 0,
                                    lease_epoch: 0,
                                }]
                            } else {
                                Vec::new()
                            };
                            let reply = CoherenceEventsReply {
                                current_seq: 2,
                                mode: WireCoherenceMode::SharedCoherent,
                                lease_epoch: 1,
                                recall_pending: false,
                                overflowed: false,
                                events,
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        _ => {
                            write_json_resp(&mut sock, "404 Not Found", "{}").await;
                        }
                    }
                });
            }
        });

        let cfg2 = CoherenceClientConfig {
            control_base_url: format!("http://{addr2}"),
            stream_base_url: format!("http://{addr2}"),
            token: "tok".to_owned(),
            mount_id: 889,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client2 = Arc::new(CoherenceClient::new(cfg2).unwrap());
        let target2 = Arc::new(MockTarget::new(CoherenceMode::SharedCoherent));
        let (tx2, rx2) = watch::channel(false);
        let tasks2 = spawn_coherence_tasks(client2, Arc::clone(&target2), 1, 1, false, rx2);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if target2.events().contains(&"inval:55:None:None".to_owned()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(target2.events().contains(&"inval:55:None:None".to_owned()));
        let _ = tx2.send(true);
        for t in tasks2 {
            let _ = t.await;
        }
        srv2.abort();
    }

    #[tokio::test]
    async fn coherence_tasks_exit_cleanly_without_spin_when_shutdown_sender_drops() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some((_method, _path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 901,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 1, 1, false, rx);

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Drop sender WITHOUT sending `true`: every select! arm must observe Err and exit!
        drop(tx);

        for t in tasks {
            tokio::time::timeout(Duration::from_secs(2), t)
                .await
                .expect("coherence task must exit promptly on sender drop")
                .expect("task join ok");
        }
        srv.abort();
    }

    #[tokio::test]
    async fn coherence_server_restart_and_404_after_startup_reregister_and_reset_seq_epoch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let phase = Arc::new(AtomicU64::new(0)); // 0=404 on hb, 1=reregistered seq=1 epoch=1, 2=lower seq/epoch restart
        let lease_calls = Arc::new(AtomicU64::new(0));
        let stream_seqs: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));

        let phase_s = Arc::clone(&phase);
        let lease_s = Arc::clone(&lease_calls);
        let stream_seqs_s = Arc::clone(&stream_seqs);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let p = Arc::clone(&phase_s);
                let l = Arc::clone(&lease_s);
                let ss = Arc::clone(&stream_seqs_s);
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    match (method.as_str(), route) {
                        ("POST", COHERENCE_HEARTBEAT_PATH) => {
                            let cur_phase = p.load(Ordering::Acquire);
                            if cur_phase == 0 {
                                // Simulate restarted server returning 404 for unknown mount_id!
                                write_json_resp(&mut sock, "404 Not Found", "{\"error\":\"unknown mount\"}").await;
                            } else if cur_phase == 1 {
                                let req: CoherenceLeaseRequest = serde_json::from_slice(&body).unwrap();
                                let reply = CoherenceLeaseReply {
                                    mount_id: req.mount_id,
                                    root_ino: req.root_ino,
                                    mode: WireCoherenceMode::SingleWriter,
                                    lease_epoch: 10,
                                    coherence_seq: 50,
                                    lease_ttl_secs: 60,
                                    recall_pending: false,
                                    policy: None,
                                    quota_headroom: None,
                                };
                                write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap()).await;
                            } else {
                                // Simulate second server restart with lower seq & epoch!
                                let req: CoherenceLeaseRequest = serde_json::from_slice(&body).unwrap();
                                let reply = CoherenceLeaseReply {
                                    mount_id: req.mount_id,
                                    root_ino: req.root_ino,
                                    mode: WireCoherenceMode::SharedCoherent,
                                    lease_epoch: 2,
                                    coherence_seq: 3,
                                    lease_ttl_secs: 60,
                                    recall_pending: false,
                                    policy: None,
                                    quota_headroom: None,
                                };
                                write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap()).await;
                            }
                        }
                        ("POST", COHERENCE_LEASE_PATH) => {
                            l.fetch_add(1, Ordering::AcqRel);
                            p.store(1, Ordering::Release);
                            let req: CoherenceLeaseRequest = serde_json::from_slice(&body).unwrap();
                            let reply = CoherenceLeaseReply {
                                mount_id: req.mount_id,
                                root_ino: req.root_ino,
                                mode: WireCoherenceMode::SharedCoherent,
                                lease_epoch: 1,
                                coherence_seq: 1,
                                lease_ttl_secs: 60,
                                recall_pending: false,
                                policy: None,
                                quota_headroom: None,
                            };
                            write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap()).await;
                        }
                        ("GET", COHERENCE_STREAM_PATH) => {
                            ss.lock().unwrap().push(path.clone());
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        _ => {
                            write_json_resp(&mut sock, "404 Not Found", "{}").await;
                        }
                    }
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 902,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_millis(30)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(8);

        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 100, 8, false, rx);

        // Wait for heartbeat 404 -> re-register (/lease) -> reset epoch=1, seq=1 -> promote to epoch=10!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if lease_calls.load(Ordering::Acquire) >= 1
                && target.epoch.load(Ordering::Acquire) == 10
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(lease_calls.load(Ordering::Acquire) >= 1, "404 must trigger lease re-registration");
        assert_eq!(target.epoch.load(Ordering::Acquire), 10);
        assert!(target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) >= 1);

        // Now trigger phase 2: server restarts with lower seq=3, epoch=2 (< 50, < 10)!
        let resyncs_before = target.metrics.coherence_resyncs_total.load(Ordering::Relaxed);
        phase.store(2, Ordering::Release);
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline2 {
            if target.epoch.load(Ordering::Acquire) == 2
                && target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) > resyncs_before
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.epoch.load(Ordering::Acquire), 2, "epoch must reset downward on restart");
        assert_eq!(target.coherence_mode(), CoherenceMode::SharedCoherent);
        assert!(target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) > resyncs_before);
        // Verify stream reconnected with the reset `since_seq=3`!
        let deadline3 = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline3 {
            if stream_seqs
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("since_seq=3"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            stream_seqs
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.contains("since_seq=3")),
            "stream must reconnect with reset since_seq=3, got {:?}",
            stream_seqs.lock().unwrap()
        );

        let _ = tx.send(true);
        for t in tasks {
            let _ = t.await;
        }
        srv.abort();
    }

    #[tokio::test]
    async fn coherence_unaccepted_or_failed_ack_does_not_advance_last_acked_epoch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ack_attempts = Arc::new(AtomicU64::new(0));
        let ack_attempts_s = Arc::clone(&ack_attempts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let attempts = Arc::clone(&ack_attempts_s);
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    if method == "POST" && route == COHERENCE_ACK_PATH {
                        let req: CoherenceAckRequest = serde_json::from_slice(&body).unwrap();
                        let n = attempts.fetch_add(1, Ordering::AcqRel);
                        let accepted = n >= 1; // 1st ACK rejected (still SingleWriter at epoch 1), 2nd accepted!
                        let reply = CoherenceAckReply {
                            accepted,
                            mode: if accepted {
                                WireCoherenceMode::SharedCoherent
                            } else {
                                WireCoherenceMode::SingleWriter
                            },
                            lease_epoch: if accepted { req.lease_epoch } else { 1 },
                            coherence_seq: 10,
                        };
                        write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap())
                            .await;
                    } else {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    }
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 903,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: None,
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(1);
        let shared = SharedCoherenceState::new(client, 1, 1);

        // First recall: server responds accepted=false -> last_acked_epoch MUST stay 0!
        shared.handle_recall(&*target, 2).await;
        assert_eq!(ack_attempts.load(Ordering::Acquire), 1);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 0);
        assert_eq!(target.epoch.load(Ordering::Acquire), 1);

        // Second recall for same epoch 2: MUST retry because last_acked_epoch was not advanced!
        shared.handle_recall(&*target, 2).await;
        assert_eq!(ack_attempts.load(Ordering::Acquire), 2);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 2);
        assert_eq!(target.epoch.load(Ordering::Acquire), 2);

        // Third recall for same epoch 2: already accepted -> deduplicated (no 3rd HTTP ACK)!
        shared.handle_recall(&*target, 2).await;
        assert_eq!(ack_attempts.load(Ordering::Acquire), 2);

        srv.abort();
    }

    #[tokio::test]
    async fn coherence_oversized_and_malformed_lines_resync_while_keepalive_is_ignored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stream_tx_holder, mut stream_tx_rx) =
            mpsc::unbounded_channel::<mpsc::UnboundedSender<String>>();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let holder = stream_tx_holder.clone();
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    if method == "GET" && route == COHERENCE_STREAM_PATH {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
                        if sock.write_all(hdr.as_bytes()).await.is_err() {
                            return;
                        }
                        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                        let _ = holder.send(tx);
                        while let Some(data) = rx.recv().await {
                            let chunk = format!("{:x}\r\n{}\r\n", data.len(), data);
                            if sock.write_all(chunk.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                    } else {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    }
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 904,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SharedCoherent));
        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 1, 1, false, rx);

        let stream_tx = tokio::time::timeout(Duration::from_secs(3), stream_tx_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Handshake alone cannot certify a frame. A bare LF matches the
        // actual server keepalive. Whitespace and a false JSON marker cannot
        // renew the positive proof but remain ignored by ordinary clients.
        tokio::time::timeout(Duration::from_secs(3), async {
            while target.metrics.coherence_stream_connected.load(Ordering::Acquire) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        assert_eq!(target.verified_frames.load(Ordering::Acquire), 0);
        stream_tx.send("\n   \n{\"type\":\"keepalive\"}\n{\"keepalive\":false}\n".to_owned()).unwrap();
        stream_tx.send("{\"seq\":2,\"kind\":\"inode_attr_changed\",\"ino\":7}\n".to_owned()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while target.verified_frames.load(Ordering::Acquire) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await.unwrap();
        assert_eq!(target.verified_frames.load(Ordering::Acquire), 3);
        assert_eq!(target.positive_fences.load(Ordering::Acquire), 2);
        assert_eq!(target.metrics.coherence_resyncs_total.load(Ordering::Relaxed), 0);

        // 2. Oversized line (> 256 KiB) MUST trigger `apply_full_resync()`.
        let mut huge = "x".repeat(MAX_NDJSON_LINE_BYTES + 128);
        huge.push('\n');
        stream_tx.send(huge).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) >= 1
                && target
                    .metrics
                    .coherence_stream_connected
                    .load(Ordering::Acquire)
                    == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.metrics.coherence_resyncs_total.load(Ordering::Relaxed), 1);

        // 3. Malformed JSON line MUST ALSO trigger `apply_full_resync()`.
        stream_tx.send("{not valid json\n".to_owned()).unwrap();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline2 {
            if target.metrics.coherence_resyncs_total.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.metrics.coherence_resyncs_total.load(Ordering::Relaxed), 2);
        assert_eq!(target.verified_frames.load(Ordering::Acquire), 3);
        assert!(target.positive_fences.load(Ordering::Acquire) >= 4);

        let _ = tx.send(true);
        for t in tasks {
            let _ = t.await;
        }
        srv.abort();
    }

    #[tokio::test]
    async fn coherence_quiet_fallback_on_404_405_501_avoids_stream_retries_resyncs_and_single_writer_demotion() {
        for (stream_status, empty_stream_url) in [
            ("404 Not Found", false),
            ("405 Method Not Allowed", false),
            ("501 Not Implemented", false),
            ("404 Not Found", true),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let stream_hits = Arc::new(AtomicU64::new(0));
            let events_hits = Arc::new(AtomicU64::new(0));
            let stream_hits_s = Arc::clone(&stream_hits);
            let events_hits_s = Arc::clone(&events_hits);
            let status_owned = stream_status.to_owned();

            let srv = tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let sh = Arc::clone(&stream_hits_s);
                    let eh = Arc::clone(&events_hits_s);
                    let st = status_owned.clone();
                    tokio::spawn(async move {
                        let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                            return;
                        };
                        let route = path.split('?').next().unwrap_or(&path);
                        match (method.as_str(), route) {
                            ("GET", COHERENCE_STREAM_PATH) => {
                                sh.fetch_add(1, Ordering::AcqRel);
                                write_json_resp(&mut sock, &st, "{\"error\":\"no stream\"}").await;
                            }
                            ("GET", COHERENCE_EVENTS_PATH) => {
                                let n = eh.fetch_add(1, Ordering::AcqRel);
                                let events = if n == 0 {
                                    vec![CoherenceEvent {
                                        seq: 2,
                                        origin_mount_id: 0,
                                        kind: CoherenceEventKind::InodeDataChanged,
                                        parent_ino: 0,
                                        ino: 77,
                                        replaced_ino: None,
                                        name: None,
                                        new_gen: 3,
                                        dir_gen: 0,
                                        target_mount_id: 0,
                                        lease_epoch: 1,
                                    }]
                                } else {
                                    Vec::new()
                                };
                                let reply = CoherenceEventsReply {
                                    current_seq: 2,
                                    mode: WireCoherenceMode::SingleWriter,
                                    lease_epoch: 1,
                                    recall_pending: false,
                                    overflowed: false,
                                    events,
                                };
                                write_json_resp(
                                    &mut sock,
                                    "200 OK",
                                    &serde_json::to_string(&reply).unwrap(),
                                )
                                .await;
                            }
                            _ => {
                                write_json_resp(&mut sock, "404 Not Found", "{}").await;
                            }
                        }
                    });
                }
            });

            let base = format!("http://{addr}");
            let cfg = CoherenceClientConfig {
                control_base_url: base.clone(),
                stream_base_url: if empty_stream_url {
                    String::new()
                } else {
                    base
                },
                token: "tok".to_owned(),
                mount_id: 905,
                root_ino: 1,
                wants_single_writer: true,
                lease_ttl_secs: 60,
                heartbeat_interval_override: Some(Duration::from_secs(60)),
            };
            let client = Arc::new(CoherenceClient::new(cfg).unwrap());
            let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
            target.set_coherence_epoch(1);

            let (tx, rx) = watch::channel(false);
            let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 1, 1, false, rx);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                if target.events().contains(&"inval:77:None:None".to_owned()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                target.events().contains(&"inval:77:None:None".to_owned()),
                "case ({stream_status}, empty={empty_stream_url}) must still deliver events"
            );

            // Let quiet polling run across a few cycles; must NEVER re-hit `/stream`,
            // trigger spurious resyncs, or demote SingleWriter!
            tokio::time::sleep(Duration::from_millis(350)).await;
            let expected_stream_hits = if empty_stream_url { 0 } else { 1 };
            assert_eq!(
                stream_hits.load(Ordering::Acquire),
                expected_stream_hits,
                "case ({stream_status}, empty={empty_stream_url}) must not retry /stream"
            );
            assert_eq!(
                target.metrics.coherence_resyncs_total.load(Ordering::Relaxed),
                0,
                "case ({stream_status}, empty={empty_stream_url}) must not trigger spurious resyncs"
            );
            assert_eq!(
                target.coherence_mode(),
                CoherenceMode::SingleWriter,
                "case ({stream_status}, empty={empty_stream_url}) must not demote SingleWriter"
            );
            assert_eq!(
                target
                    .metrics
                    .coherence_stream_connected
                    .load(Ordering::Relaxed),
                0,
                "case ({stream_status}, empty={empty_stream_url}) must keep coherence_stream_connected=0 during /events polling fallback (R2-P1-5)"
            );
            assert!(events_hits.load(Ordering::Acquire) >= 1);

            let _ = tx.send(true);
            for t in tasks {
                tokio::time::timeout(Duration::from_secs(2), t)
                    .await
                    .expect("coherence task must exit cleanly")
                    .expect("task join ok");
            }
            assert_eq!(
                target
                    .metrics
                    .coherence_stream_connected
                    .load(Ordering::Relaxed),
                0,
                "case ({stream_status}, empty={empty_stream_url}) must reset connected=0 on clean shutdown"
            );
            srv.abort();
        }
    }

    #[tokio::test]
    async fn coherence_rejected_ack_with_higher_shared_epoch_advances_epoch_and_last_acked() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ack_calls = Arc::new(AtomicU64::new(0));
        let mode_and_epoch = Arc::new(StdMutex::new((WireCoherenceMode::SharedCoherent, 3u64)));

        let ack_calls_s = Arc::clone(&ack_calls);
        let reply_spec_s = Arc::clone(&mode_and_epoch);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&ack_calls_s);
                let spec = Arc::clone(&reply_spec_s);
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    if method == "POST" && route == COHERENCE_ACK_PATH {
                        calls.fetch_add(1, Ordering::AcqRel);
                        let (mode, lease_epoch) = *spec.lock().unwrap();
                        let reply = CoherenceAckReply {
                            accepted: false,
                            mode,
                            lease_epoch,
                            coherence_seq: 25,
                        };
                        write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap())
                            .await;
                    } else {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    }
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 906,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: None,
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(1);
        let shared = SharedCoherenceState::new(client, 1, 1);

        // 1. Server already fenced epoch 1 and bumped session to SharedCoherent epoch=3,
        //    so late ACK for epoch=2 returns accepted=false with mode=SharedCoherent, lease_epoch=3.
        //    Client MUST advance both current_epoch and last_acked_epoch to 3!
        shared.handle_recall(&*target, 2).await;
        assert_eq!(ack_calls.load(Ordering::Acquire), 1);
        assert_eq!(shared.current_epoch.load(Ordering::Acquire), 3);
        assert_eq!(target.epoch.load(Ordering::Acquire), 3);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 3);

        // Repeating recall for epoch 2 or 3 is now deduplicated (no loop re-acking).
        shared.handle_recall(&*target, 2).await;
        shared.handle_recall(&*target, 3).await;
        assert_eq!(ack_calls.load(Ordering::Acquire), 1);

        // 2. Rejected reply with lease_epoch < ack_epoch (e.g. lease_epoch=0) must NOT advance
        //    last_acked_epoch past 3 or regress current_epoch.
        *mode_and_epoch.lock().unwrap() = (WireCoherenceMode::SharedCoherent, 0);
        shared.handle_recall(&*target, 4).await;
        assert_eq!(ack_calls.load(Ordering::Acquire), 2);
        assert_eq!(shared.current_epoch.load(Ordering::Acquire), 3);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 3);

        // 3. Rejected reply carrying a higher SingleWriter epoch (5) advances current_epoch to 5
        //    (preventing commits on fenced old epochs) without advancing last_acked_epoch.
        *mode_and_epoch.lock().unwrap() = (WireCoherenceMode::SingleWriter, 5);
        shared.handle_recall(&*target, 4).await;
        assert_eq!(ack_calls.load(Ordering::Acquire), 3);
        assert_eq!(shared.current_epoch.load(Ordering::Acquire), 5);
        assert_eq!(target.epoch.load(Ordering::Acquire), 5);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 3);

        srv.abort();
    }

    #[tokio::test]
    async fn coherence_slow_recall_timeout_sends_prompt_ack_with_flushed_false() {
        struct SlowTimeoutTarget {
            mode: AtomicU8,
            epoch: AtomicU64,
            metrics: Arc<FuseV2Metrics>,
        }

        impl CoherenceTarget for SlowTimeoutTarget {
            fn coherence_mode(&self) -> CoherenceMode {
                CoherenceMode::from_u8(self.mode.load(Ordering::Acquire))
            }

            fn metrics(&self) -> &Arc<FuseV2Metrics> {
                &self.metrics
            }

            fn set_coherence_epoch(&self, epoch: u64) {
                self.epoch.store(epoch, Ordering::Release);
            }

            fn recall_to_shared(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
                Box::pin(async move {
                    self.mode
                        .store(CoherenceMode::SharedCoherent as u8, Ordering::Release);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Err(Error::new(libc::ETIMEDOUT, "recall flush exceeded budget"))
                })
            }

            fn promote_single_writer(&self) {}
            fn apply_remote_invalidation(&self, _: u64, _: Option<u64>, _: Option<&str>) {}
            fn apply_full_resync(&self) {}
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acks: Arc<StdMutex<Vec<CoherenceAckRequest>>> = Arc::new(StdMutex::new(Vec::new()));
        let acks_s = Arc::clone(&acks);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let acks_c = Arc::clone(&acks_s);
                tokio::spawn(async move {
                    let Some((method, path, body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    if method == "POST" && route == COHERENCE_ACK_PATH {
                        let req: CoherenceAckRequest = serde_json::from_slice(&body).unwrap();
                        let ep = req.lease_epoch;
                        acks_c.lock().unwrap().push(req);
                        let reply = CoherenceAckReply {
                            accepted: true,
                            mode: WireCoherenceMode::SharedCoherent,
                            lease_epoch: ep,
                            coherence_seq: 30,
                        };
                        write_json_resp(&mut sock, "200 OK", &serde_json::to_string(&reply).unwrap())
                            .await;
                    } else {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    }
                });
            }
        });

        let cfg = CoherenceClientConfig {
            control_base_url: format!("http://{addr}"),
            stream_base_url: format!("http://{addr}"),
            token: "tok".to_owned(),
            mount_id: 907,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: None,
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(SlowTimeoutTarget {
            mode: AtomicU8::new(CoherenceMode::SingleWriter as u8),
            epoch: AtomicU64::new(1),
            metrics: Arc::new(FuseV2Metrics::new()),
        });
        let shared = SharedCoherenceState::new(client, 1, 1);

        let started = tokio::time::Instant::now();
        shared.handle_recall(&*target, 2).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(800),
            "handle_recall must send ACK promptly on recall timeout, took {elapsed:?}"
        );
        assert_eq!(target.coherence_mode(), CoherenceMode::SharedCoherent);
        assert_eq!(target.epoch.load(Ordering::Acquire), 2);
        assert_eq!(shared.last_acked_epoch.load(Ordering::Acquire), 2);
        let got = acks.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].mount_id, 907);
        assert_eq!(got[0].lease_epoch, 2);
        assert!(!got[0].flushed, "timed-out recall MUST ACK with flushed=false");

        srv.abort();
    }

    #[tokio::test]
    async fn coherence_quiet_poll_toggles_connected_gauge_across_disconnect_and_recovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_polls = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_polls_s = Arc::clone(&fail_polls);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let fp = Arc::clone(&fail_polls_s);
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    if method == "GET" && route == COHERENCE_STREAM_PATH {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    } else if method == "GET" && route == COHERENCE_EVENTS_PATH {
                        if fp.load(Ordering::Acquire) {
                            write_json_resp(
                                &mut sock,
                                "503 Service Unavailable",
                                "{\"error\":\"unavailable\"}",
                            )
                            .await;
                        } else {
                            let reply = CoherenceEventsReply {
                                current_seq: 5,
                                mode: WireCoherenceMode::SingleWriter,
                                lease_epoch: 1,
                                recall_pending: false,
                                overflowed: false,
                                events: Vec::new(),
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                    } else {
                        write_json_resp(&mut sock, "404 Not Found", "{}").await;
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = CoherenceClientConfig {
            control_base_url: base.clone(),
            stream_base_url: base,
            token: "tok".to_owned(),
            mount_id: 908,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(1);

        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 5, 1, false, rx);

        // 1. Healthy `/events` poll fallback MUST keep `coherence_stream_connected == 0`
        //    (only live `/stream` sets it to 1, R2-P1-5) while keeping `SingleWriter` active!
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            target
                .metrics
                .coherence_stream_connected
                .load(Ordering::Acquire),
            0
        );
        assert_eq!(target.coherence_mode(), CoherenceMode::SingleWriter);

        // 2. Server outage demotes `SingleWriter -> SharedCoherent` and keeps gauge at 0.
        fail_polls.store(true, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if target.coherence_mode() == CoherenceMode::SharedCoherent {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.coherence_mode(), CoherenceMode::SharedCoherent);
        assert_eq!(
            target
                .metrics
                .coherence_stream_connected
                .load(Ordering::Acquire),
            0
        );

        // 3. Recovery runs FullResync + promotes back to SingleWriter while gauge stays 0 (poll mode).
        fail_polls.store(false, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if target.coherence_mode() == CoherenceMode::SingleWriter
                && target
                    .metrics
                    .coherence_resyncs_total
                    .load(Ordering::Acquire)
                    >= 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.coherence_mode(), CoherenceMode::SingleWriter);
        assert!(
            target
                .metrics
                .coherence_resyncs_total
                .load(Ordering::Acquire)
                >= 1
        );
        assert_eq!(
            target
                .metrics
                .coherence_stream_connected
                .load(Ordering::Acquire),
            0
        );

        // 4. Clean shutdown resets gauge to 0 via RAII guard.
        let _ = tx.send(true);
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        assert_eq!(
            target
                .metrics
                .coherence_stream_connected
                .load(Ordering::Acquire),
            0
        );
        srv.abort();
    }

    #[tokio::test]
    async fn coherence_poll_full_batch_caps_since_seq_collapses_invals_and_preserves_replaced_ino() {
        let cfg = CoherenceClientConfig {
            control_base_url: "http://127.0.0.1:1".to_owned(),
            stream_base_url: "http://127.0.0.1:1".to_owned(),
            token: "tok".to_owned(),
            mount_id: 909,
            root_ino: 1,
            wants_single_writer: false,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let shared = SharedCoherenceState::new(client, 0, 1);
        let target = MockTarget::new(CoherenceMode::SharedCoherent);
        let mut since_seq = 0u64;
        let (_tx, mut shutdown_rx) = watch::channel(false);

        // Call 1 (P0-12 #3): exactly 1024 EntryChanged events (seq 1..=1024) while
        // current_seq is 5000 -> MUST trigger collapse_invals AND advance `since_seq`
        // ONLY to 1024 (NEVER jump past dropped events to 5000!).
        let batch_1024 = CoherenceEventsReply {
            mode: WireCoherenceMode::SharedCoherent,
            lease_epoch: 1,
            current_seq: 5000,
            recall_pending: false,
            overflowed: false,
            events: (1..=1024u64)
                .map(|seq| CoherenceEvent {
                    seq,
                    origin_mount_id: 9999,
                    kind: CoherenceEventKind::EntryChanged,
                    parent_ino: 1,
                    ino: 1000 + seq,
                    replaced_ino: None,
                    name: Some(format!("f_{seq}")),
                    new_gen: 0,
                    dir_gen: 0,
                    target_mount_id: 0,
                    lease_epoch: 1,
                })
                .collect(),
        };
        assert!(
            shared
                .apply_poll_reply(&target, &batch_1024, &mut since_seq, &mut shutdown_rx)
                .await
        );
        assert_eq!(
            since_seq, 1024,
            "P0-12(#3): full 1024-event batch MUST advance since_seq only to last event (1024), not current_seq (5000)"
        );
        assert!(
            target.events().iter().any(|e| e == "full_resync"),
            "P0-12(#3): >= 1024 invals in one batch MUST trigger collapse_invals -> apply_full_resync"
        );
        assert!(
            !target.events().iter().any(|e| e.starts_with("inval:")),
            "collapsed batch must skip per-inode invalidations"
        );

        // Call 2 (P2-02): two EntryChanged events with identical (ino, parent_ino, name)
        // but DISTINCT `replaced_ino` (101 vs 202) MUST BOTH be invalidated!
        target.log.lock().unwrap().clear();
        let batch_replaced = CoherenceEventsReply {
            mode: WireCoherenceMode::SharedCoherent,
            lease_epoch: 1,
            current_seq: 1026,
            recall_pending: false,
            overflowed: false,
            events: vec![
                CoherenceEvent {
                    seq: 1025,
                    origin_mount_id: 9999,
                    kind: CoherenceEventKind::EntryChanged,
                    parent_ino: 10,
                    ino: 55,
                    replaced_ino: Some(101),
                    name: Some("target".to_owned()),
                    new_gen: 0,
                    dir_gen: 0,
                    target_mount_id: 0,
                    lease_epoch: 1,
                },
                CoherenceEvent {
                    seq: 1026,
                    origin_mount_id: 9999,
                    kind: CoherenceEventKind::EntryChanged,
                    parent_ino: 10,
                    ino: 55,
                    replaced_ino: Some(202),
                    name: Some("target".to_owned()),
                    new_gen: 0,
                    dir_gen: 0,
                    target_mount_id: 0,
                    lease_epoch: 1,
                },
            ],
        };
        assert!(
            shared
                .apply_poll_reply(&target, &batch_replaced, &mut since_seq, &mut shutdown_rx)
                .await
        );
        assert_eq!(since_seq, 1026);
        let evs = target.events();
        assert!(
            evs.iter().any(|e| e == "inval:101:None:None"),
            "P2-02: first replaced_ino=101 must be invalidated, got {evs:?}"
        );
        assert!(
            evs.iter().any(|e| e == "inval:202:None:None"),
            "P2-02: second replaced_ino=202 with same (ino,parent,name) must NOT be deduped away, got {evs:?}"
        );
    }

    #[tokio::test]
    async fn coherence_stream_error_does_not_demote_single_writer_when_events_confirms_active_lease()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let events_calls = Arc::new(AtomicU64::new(0));
        let fail_events = Arc::new(AtomicBool::new(false));
        let events_c = Arc::clone(&events_calls);
        let fail_c = Arc::clone(&fail_events);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let ec = Arc::clone(&events_c);
                let fc = Arc::clone(&fail_c);
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    match (method.as_str(), route) {
                        ("GET", COHERENCE_STREAM_PATH) => {
                            // Transient `/stream` transport error (503).
                            write_json_resp(&mut sock, "503 Service Unavailable", r#"{"err":"busy"}"#)
                                .await;
                        }
                        ("GET", COHERENCE_EVENTS_PATH) => {
                            ec.fetch_add(1, Ordering::AcqRel);
                            if fc.load(Ordering::Acquire) {
                                write_json_resp(
                                    &mut sock,
                                    "503 Service Unavailable",
                                    r#"{"err":"down"}"#,
                                )
                                .await;
                                return;
                            }
                            let reply = CoherenceEventsReply {
                                mode: WireCoherenceMode::SingleWriter,
                                lease_epoch: 10,
                                current_seq: 12,
                                recall_pending: false,
                                overflowed: false,
                                events: Vec::new(),
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        ("POST", COHERENCE_LEASE_PATH | COHERENCE_HEARTBEAT_PATH) => {
                            let reply = CoherenceLeaseReply {
                                mount_id: 910,
                                root_ino: 1,
                                mode: WireCoherenceMode::SingleWriter,
                                lease_epoch: 10,
                                coherence_seq: 12,
                                lease_ttl_secs: 60,
                                recall_pending: false,
                                policy: None,
                                quota_headroom: None,
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        _ => write_json_resp(&mut sock, "404 Not Found", "{}").await,
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = CoherenceClientConfig {
            control_base_url: base.clone(),
            stream_base_url: base,
            token: "tok".to_owned(),
            mount_id: 910,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(60)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(10);

        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 12, 10, false, rx);

        // Wait until `/stream` fails and `/events` confirms the SingleWriter lease is still active.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while events_calls.load(Ordering::Acquire) < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            events_calls.load(Ordering::Acquire) >= 1,
            "stream transport failure must probe /events"
        );
        assert_eq!(
            target.coherence_mode(),
            CoherenceMode::SingleWriter,
            "P2-03: /stream transport reconnect must NOT spuriously downgrade SingleWriter when /events confirms active lease"
        );
        assert!(
            !target
                .events()
                .iter()
                .any(|e| e.starts_with("recall_flush_at_epoch")),
            "P2-03: no spurious local demotion recall when /events confirms SingleWriter, got {:?}",
            target.events()
        );

        // Now fail `/events` too -> MUST degrade fail-closed to SharedCoherent!
        fail_events.store(true, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while target.coherence_mode() != CoherenceMode::SharedCoherent
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            target.coherence_mode(),
            CoherenceMode::SharedCoherent,
            "when both /stream and /events fail, mount must degrade fail-closed to SharedCoherent"
        );

        let _ = tx.send(true);
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        srv.abort();
    }

    #[tokio::test]
    async fn r2_p1_5_and_r2_p2_2_decoupled_hb_stream_seq_truncated_poll_and_established_stream_eof_probe()
    {
        // 1. R2-P1-5: Heartbeat advancing `last_hb_seq = 500` MUST NOT cause Task 2 `/stream`
        //    receiving `ev.seq = 499` or truncated `/events` pages (`>= 1024` events) to trigger
        //    false `detect_restart()`!
        let cfg_unit = CoherenceClientConfig {
            control_base_url: "http://127.0.0.1:1".to_owned(),
            stream_base_url: "http://127.0.0.1:1".to_owned(),
            token: "tok".to_owned(),
            mount_id: 911,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: None,
        };
        let cli_unit = Arc::new(CoherenceClient::new(cfg_unit).unwrap());
        let shared = SharedCoherenceState::new(cli_unit, 10, 5);
        let target_unit = MockTarget::new(CoherenceMode::SingleWriter);
        target_unit.set_coherence_epoch(5);

        // Task 1 heartbeat observes seq 500 -> advances ONLY `last_hb_seq`.
        shared.observe_hb_seq(500);
        // Task 2 stream cursor is 10 -> receiving event seq 499 MUST NOT look like a restart!
        assert!(
            !shared.detect_stream_restart(499, 10, 5, true),
            "R2-P1-5: Task 2 seq must be decoupled from Task 1 heartbeat seq"
        );
        // Real regression against Task 2's own cursor (9 < 10) DOES trigger restart.
        assert!(shared.detect_stream_restart(9, 10, 5, true));
        // Truncated `/events` page (`events.len() >= MAX_POLL_BATCH_INVALS_BEFORE_RESYNC`)
        // skips `seq_regressed` check in `apply_poll_reply`!
        let mut since_seq = 50u64;
        let (_tx_u, mut rx_u) = watch::channel(false);
        let truncated_events: Vec<CoherenceEvent> = (0..MAX_POLL_BATCH_INVALS_BEFORE_RESYNC)
            .map(|i| CoherenceEvent {
                seq: 51 + i as u64,
                kind: CoherenceEventKind::InodeAttrChanged,
                origin_mount_id: 777,
                target_mount_id: 0,
                ino: 1000 + i as u64,
                parent_ino: 0,
                name: None,
                replaced_ino: None,
                lease_epoch: 5,
                new_gen: 0,
                dir_gen: 0,
            })
            .collect();
        let trunc_reply = CoherenceEventsReply {
            mode: WireCoherenceMode::SingleWriter,
            lease_epoch: 5,
            current_seq: 40, // lower than `since_seq`, but page is truncated!
            recall_pending: false,
            overflowed: false,
            events: truncated_events,
        };
        assert!(
            shared
                .apply_poll_reply(&target_unit, &trunc_reply, &mut since_seq, &mut rx_u)
                .await
        );
        assert_eq!(
            target_unit.coherence_mode(),
            CoherenceMode::SingleWriter,
            "R2-P1-5: truncated /events page must not trigger false server-restart demotion"
        );
        assert_eq!(since_seq, 50 + MAX_POLL_BATCH_INVALS_BEFORE_RESYNC as u64);

        // 2. R2-P1-5 + R2-P2-2: Established `/stream` sets `coherence_stream_connected == 1`,
        //    delivers an event with seq < heartbeat seq without spurious resync, then hits TCP EOF;
        //    Task 2 probes `/events` before demoting and keeps `SingleWriter` intact!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream_hits = Arc::new(AtomicU64::new(0));
        let events_hits = Arc::new(AtomicU64::new(0));
        let hb_hits = Arc::new(AtomicU64::new(0));
        let close_stream_notify = Arc::new(tokio::sync::Notify::new());
        let sh_s = Arc::clone(&stream_hits);
        let eh_s = Arc::clone(&events_hits);
        let hh_s = Arc::clone(&hb_hits);
        let close_s = Arc::clone(&close_stream_notify);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let sh = Arc::clone(&sh_s);
                let eh = Arc::clone(&eh_s);
                let hh = Arc::clone(&hh_s);
                let close = Arc::clone(&close_s);
                tokio::spawn(async move {
                    let Some((method, path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let route = path.split('?').next().unwrap_or(&path);
                    match (method.as_str(), route) {
                        ("POST", COHERENCE_HEARTBEAT_PATH) => {
                            hh.fetch_add(1, Ordering::AcqRel);
                            let reply = CoherenceLeaseReply {
                                mount_id: 912,
                                root_ino: 1,
                                mode: WireCoherenceMode::SingleWriter,
                                lease_epoch: 7,
                                coherence_seq: 500, // jumps ahead of stream!
                                lease_ttl_secs: 60,
                                recall_pending: false,
                                policy: None,
                                quota_headroom: None,
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        ("GET", COHERENCE_STREAM_PATH) => {
                            let n = sh.fetch_add(1, Ordering::AcqRel) + 1;
                            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let ev = CoherenceEvent {
                                seq: 15, // strictly < heartbeat 500, >= stream cursor 10!
                                kind: CoherenceEventKind::InodeAttrChanged,
                                origin_mount_id: 888,
                                target_mount_id: 0,
                                ino: 4242,
                                parent_ino: 0,
                                name: None,
                                replaced_ino: None,
                                lease_epoch: 7,
                                new_gen: 0,
                                dir_gen: 0,
                            };
                            let line = format!("{}\n", serde_json::to_string(&ev).unwrap());
                            let _ = sock.write_all(line.as_bytes()).await;
                            let _ = sock.flush().await;
                            if n == 1 {
                                close.notified().await;
                                // Abruptly close established stream (EOF)!
                            } else {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                        }
                        ("GET", COHERENCE_EVENTS_PATH) => {
                            eh.fetch_add(1, Ordering::AcqRel);
                            let reply = CoherenceEventsReply {
                                mode: WireCoherenceMode::SingleWriter,
                                lease_epoch: 7,
                                current_seq: 15,
                                recall_pending: false,
                                overflowed: false,
                                events: Vec::new(),
                            };
                            write_json_resp(
                                &mut sock,
                                "200 OK",
                                &serde_json::to_string(&reply).unwrap(),
                            )
                            .await;
                        }
                        _ => write_json_resp(&mut sock, "404 Not Found", "{}").await,
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = CoherenceClientConfig {
            control_base_url: base.clone(),
            stream_base_url: base,
            token: "tok".to_owned(),
            mount_id: 912,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_millis(30)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));
        target.set_coherence_epoch(7);

        let (tx, rx) = watch::channel(false);
        let tasks = spawn_coherence_tasks(client, Arc::clone(&target), 10, 7, false, rx);

        // Wait until live `/stream` connects (`coherence_stream_connected == 1`) AND heartbeat runs!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if target.metrics.coherence_stream_connected.load(Ordering::Acquire) == 1
                && hb_hits.load(Ordering::Acquire) >= 1
                && target.events().iter().any(|e| e == "inval:4242:None:None")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(target.metrics.coherence_stream_connected.load(Ordering::Acquire), 1);
        assert_eq!(
            target.metrics.coherence_resyncs_total.load(Ordering::Acquire),
            0,
            "R2-P1-5: heartbeat seq 500 + stream event seq 15 must NOT trigger false restart resync"
        );

        // Trigger EOF on established `/stream` -> Task 2 MUST probe `/events` and keep SingleWriter!
        close_stream_notify.notify_waiters();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while events_hits.load(Ordering::Acquire) < 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            events_hits.load(Ordering::Acquire) >= 1,
            "R2-P2-2: established /stream EOF must probe /events before demoting"
        );
        assert_eq!(
            target.coherence_mode(),
            CoherenceMode::SingleWriter,
            "R2-P2-2: established /stream EOF must NOT demote SingleWriter when /events confirms active lease"
        );
        assert_eq!(
            target.metrics.coherence_resyncs_total.load(Ordering::Acquire),
            0
        );

        let _ = tx.send(true);
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        assert_eq!(target.metrics.coherence_stream_connected.load(Ordering::Acquire), 0);
        srv.abort();
    }

    #[tokio::test]
    async fn f_p2_23_events_poll_fallback_401_403_exits_without_busy_loop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let events_hits = Arc::new(AtomicU64::new(0));
        let eh_srv = Arc::clone(&events_hits);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let eh = Arc::clone(&eh_srv);
                tokio::spawn(async move {
                    let Some((method, raw_path, _body)) = read_http_request(&mut sock).await else {
                        return;
                    };
                    let path = raw_path.split('?').next().unwrap_or("");
                    if method == "GET" && path == COHERENCE_EVENTS_PATH {
                        eh.fetch_add(1, Ordering::AcqRel);
                        write_json_resp(&mut sock, "401 Unauthorized", r#"{"error":"revoked"}"#)
                            .await;
                    } else {
                        write_json_resp(&mut sock, "401 Unauthorized", r#"{"error":"revoked"}"#)
                            .await;
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = CoherenceClientConfig {
            control_base_url: base,
            // Empty stream_base_url enters the `/events` poll fallback directly.
            stream_base_url: String::new(),
            token: "revoked-tok".to_owned(),
            mount_id: 923,
            root_ino: 1,
            wants_single_writer: true,
            lease_ttl_secs: 60,
            heartbeat_interval_override: Some(Duration::from_secs(30)),
        };
        let client = Arc::new(CoherenceClient::new(cfg).unwrap());
        let target = Arc::new(MockTarget::new(CoherenceMode::SingleWriter));

        let (_tx, rx) = watch::channel(false);
        let mut tasks = spawn_coherence_tasks(client, Arc::clone(&target), 1, 1, false, rx);
        // Task index 1 is the stream/events poll task; it MUST terminate cleanly after 1 401!
        let poll_task = tasks.remove(1);
        tokio::time::timeout(Duration::from_secs(2), poll_task)
            .await
            .expect("F-P2-23: /events poll fallback task must exit cleanly on 401 instead of busy-looping")
            .unwrap();
        assert_eq!(
            events_hits.load(Ordering::Acquire),
            1,
            "F-P2-23: /events poll must stop after the first 401 instead of spinning"
        );
        assert!(target.auth_revoked_calls.load(Ordering::Acquire) >= 1);

        for t in tasks {
            t.abort();
        }
        srv.abort();
    }
}
