//! gRPC metadata/control transport for the FUSE daemon (`proto/fuse/v1`).
//!
//! The contract is FROZEN 2026-11-11: the FUSE daemon must not use the JSON
//! RPC transport for metadata or control. A pool of independent HTTP/2
//! connections (default 4) carries concurrent RPCs, each dispatched to the
//! least-loaded connection; every call carries
//! `authorization: Bearer <token>`. Business errors travel in each reply's
//! `errno`/`message`; gRPC status codes are reserved for transport/auth
//! failures.
//!
//! Retry discipline (matches the JSON path): reply errno EAGAIN/EBUSY is
//! admission-level backpressure and is retried with the shared exponential
//! backoff for every operation; transport failures are retried only for
//! read-only RPCs, because replaying a mutation after an ambiguous transport
//! failure could duplicate it. Retries never turn into EIO.
use crate::retry::Backoff;
use crate::{ClaimGrant, Entry, Error, FileStat, Result};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};

pub mod pb {
    tonic::include_proto!("dtfs.fuse.v1");
}

type Grpc = pb::fuse_client::FuseClient<InterceptedService<Channel, Bearer>>;

/// Default gRPC endpoint for the FUSE metadata service.
pub const DEFAULT_RPC_ENDPOINT: &str = "127.0.0.1:7921";
/// Default cap of in-flight metadata RPCs.
pub const DEFAULT_RPC_CONCURRENCY: usize = 32;
/// Default number of pooled gRPC connections (UC-036: default 1 HTTP/2
/// connection per client so 100+ clients mount cleanly on one server; explicit
/// `--rpc-connections N` scales up when multi-connection pipelining is needed).
pub const DEFAULT_RPC_CONNECTIONS: usize = 1;
/// Active in-flight RPCs per open HTTP/2 connection before on-demand scaling
/// opens an additional pooled channel (up to `max_connections`).
///
/// Tuned to `2` so concurrent `AsyncMetaBatcher` waves, `Lookup`, `ListCookie`,
/// and `CloseBatcher` traffic spread across 2–4 TCP/HTTP2 connections instead of
/// head-of-line blocking on one TCP stream, while idle/low-concurrency mounts
/// stay on 1 connection.
const ON_DEMAND_INFLIGHT_PER_CONN: usize = 2;
/// Page size requested per `List` call. The server caps one reply at
/// `MAX_LIST_BYTES` = 1 MiB (`crates/server/src/fuse_grpc.rs`), so asking for
/// more only shrinks the effective page.
const LIST_PAGE_BYTES: u32 = 1024 * 1024;
/// Hard bound on directory entries materialized by one full listing
/// (`list_all`).
///
/// The release gate requires enumerating a single parent with 1,000,000
/// entries through the FUSE venue (B10); the guard is twice that so a
/// million-entry directory has headroom and the total stays bounded at
/// ~340 MiB of `Entry` values. The guard is enforced loudly: a listing that
/// reaches it returns `EOVERFLOW` instead of silently truncating, and a
/// repeated page (a server ignoring the offset cursor) returns `EPROTO`.
pub const LIST_MAX_ENTRIES: usize = 2 * 1024 * 1024;

/// One directory entry returned by `ListCookie` with its stable `u64` cookie,
/// full `FileStat`, and monotonic server inode generation (zero-extra-RTT `READDIRPLUS`).
#[derive(Debug, Clone)]
pub struct CookieEntry {
    pub cookie: u64,
    pub name: String,
    pub stat: FileStat,
    /// Server-authoritative monotonic inode generation from `pb::Stat.generation`
    /// (`0` if unset by a legacy server).
    pub generation: u64,
}

/// One page returned by `ListCookie`.
#[derive(Debug, Clone)]
pub struct ListCookiePage {
    pub entries: Vec<CookieEntry>,
    pub next_cookie: u64,
    pub eof: bool,
}

#[derive(Clone)]
struct Bearer {
    authorization: Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>,
    claim_mount: Arc<AtomicU64>,
    /// Pre-parsed `x-dtfs-mount` metadata value updated by `set_claim_mount` so
    /// `Bearer::call` never formats or parses a string on the RPC hot path.
    claim_mount_header:
        Arc<std::sync::RwLock<Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>>>,
}

impl tonic::service::Interceptor for Bearer {
    fn call(&mut self, mut request: Request<()>) -> std::result::Result<Request<()>, Status> {
        if let Some(value) = &self.authorization {
            request
                .metadata_mut()
                .insert("authorization", value.clone());
        }
        if self.claim_mount.load(Ordering::Acquire) != 0 {
            let cached = self
                .claim_mount_header
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(value) = cached.as_ref() {
                request
                    .metadata_mut()
                    .insert("x-dtfs-mount", value.clone());
            }
        }
        Ok(request)
    }
}

fn attach_caller_ids<T>(request: &mut Request<T>, uid: u32, gid: u32) {
    if let Ok(value) = uid.to_string().parse() {
        request.metadata_mut().insert("x-dtfs-uid", value);
    }
    if let Ok(value) = gid.to_string().parse() {
        request.metadata_mut().insert("x-dtfs-gid", value);
    }
}

/// Business reply with an errno/message pair (every frozen reply has both).
pub trait ReplyErrno {
    fn errno(&self) -> i32;
    fn message(&self) -> &str;
}

macro_rules! reply_errno {
    ($($name:ident),* $(,)?) => {
        $(
            impl ReplyErrno for pb::$name {
                fn errno(&self) -> i32 {
                    self.errno
                }
                fn message(&self) -> &str {
                    &self.message
                }
            }
        )*
    };
}
reply_errno!(
    StatReply,
    LookupReply,
    ListReply,
    CreateOpenReply,
    MkdirReply,
    MknodReply,
    SymlinkReply,
    ReadlinkReply,
    OpenReply,
    CloseReply,
    TruncateReply,
    SetAttrReply,
    UnlinkReply,
    RenameReply,
    LinkReply,
    FlushReply,
    FsyncReply,
    FallocateReply,
    LseekReply,
    AccessReply,
    StatFsReply,
    XattrReply,
    XattrListReply,
    XattrOpReply,
    AclReply,
    SnapshotOpReply,
    SnapshotListReply,
    CloneReply,
    StatusReply,
    WhoAmIReply,
    ClaimReply,
    ClaimReleaseReply,
    MetadataBatchReply,
    AdminRpcReply,
    ListCookieReply,
);

/// Per-call retry policy. Admission pressure (reply errno EAGAIN/EBUSY) is a
/// "not executed" signal and is retried for ordinary calls; claims are a
/// conflict check, so EBUSY there is final while idempotent transport failures
/// are retried within the call timeout. Transport failures are retried only
/// for idempotent calls because replaying a mutation is unsafe.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetryPolicy {
    /// Retry reply-errno EAGAIN/EBUSY; no transport replay.
    Admission,
    /// Retry reply-errno EAGAIN only (deterministic EBUSY fails fast); no
    /// transport replay. Used by `admin_rpc`.
    AdmissionEagain,
    /// Admission retry plus transport retry (idempotent reads).
    ReadOnly,
    /// Idempotent claim / claim_release: retry reply-errno EAGAIN and
    /// transient transport failures within `self.inner.timeout`, never
    /// reply-errno EBUSY (a deterministic claim conflict).
    Claim,
    /// Never retry: return the first error immediately.
    Never,
}

impl RetryPolicy {
    fn retries_reply_errno(self, errno: i32) -> bool {
        match self {
            Self::Admission | Self::ReadOnly => matches!(errno, libc::EAGAIN | libc::EBUSY),
            Self::AdmissionEagain | Self::Claim => errno == libc::EAGAIN,
            Self::Never => false,
        }
    }

    fn retries_transport(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Claim)
    }

    fn retry_window(self, rpc_timeout: Duration) -> Duration {
        match self {
            Self::Claim => rpc_timeout,
            _ => crate::pressure_timeout(),
        }
    }
}

#[derive(Debug)]
enum Failure {
    Retry {
        error: Error,
        /// True when the failure is at the connection/transport level (the
        /// slot is cooled down and possibly re-dialed); per-RPC timeouts,
        /// business statuses and reply errnos never carry it.
        transport: bool,
        /// True when the HTTP/2 channel / `tower::Buffer` worker is known dead
        /// or severed (GOAWAY, RST, EOF, closed buffer) and should be replaced
        /// immediately instead of waiting for repeated failures.
        force_replace: bool,
    },
    Fatal {
        error: Error,
        transport: bool,
        force_replace: bool,
    },
}

/// Transport backing a [`FuseClient`]: either a pooled HTTP/2 gRPC channel set
/// (`Grpc`) or a zero-copy in-process `libdtfs_local_server.so` C-ABI instance (`LocalFfi`).
#[derive(Clone)]
pub enum FuseTransport {
    Grpc(Arc<Inner>),
    LocalFfi(Arc<crate::local_ffi::LocalServerFfi>),
}

/// Synchronous & async facade over a gRPC connection pool or an in-process
/// `libdtfs_local_server.so` FFI instance. Clones share the underlying
/// transport, connection pool, and in-flight permit budget.
#[derive(Clone)]
pub struct FuseClient {
    transport: FuseTransport,
    claim_mount: Arc<AtomicU64>,
    timeout: Duration,
}

impl std::fmt::Debug for FuseClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.transport {
            FuseTransport::Grpc(inner) => f
                .debug_struct("FuseClient")
                .field("transport", &"grpc")
                .field("timeout", &self.timeout)
                .field("permits", &inner.permits.available_permits())
                .finish_non_exhaustive(),
            FuseTransport::LocalFfi(_) => f
                .debug_struct("FuseClient")
                .field("transport", &"local_ffi")
                .field("timeout", &self.timeout)
                .finish_non_exhaustive(),
        }
    }
}

struct ChannelSlot {
    channel: Channel,
    generation: u64,
}

/// One pooled HTTP/2 connection with independent load, generation, and failure state.
struct Connection {
    channel: std::sync::RwLock<Option<ChannelSlot>>,
    generation: AtomicU64,
    inflight: AtomicUsize,
    failures: AtomicU32,
    cooldown_until_ns: AtomicU64,
}

struct SlotGuard<'a> {
    client: &'a FuseClient,
    slot: usize,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.client.release(self.slot);
    }
}

pub struct Inner {
    /// Owned runtime created by `FuseClient::connect`; `None` when sharing an
    /// external Tokio runtime via `FuseClient::connect_with_handle`.
    owned_runtime: Option<tokio::runtime::Runtime>,
    handle: tokio::runtime::Handle,
    /// Reusable endpoint configuration for lazy scale-up and re-dialing.
    endpoint: Endpoint,
    bearer: Bearer,
    /// A3-26 / v0.3: the claim mount id this client's handles and mutations
    /// belong to (0 until registered); attached to Open/CreateOpen/Tmpfile
    /// fields and every RPC's `x-dtfs-mount` metadata header.
    claim_mount_header:
        Arc<std::sync::RwLock<Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>>>,
    permits: Arc<Semaphore>,
    concurrency: usize,
    connections: Vec<Connection>,
    active_connections: AtomicUsize,
    scale_lock: std::sync::Mutex<()>,
    timeout: Duration,
    base: Instant,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(runtime) = self.owned_runtime.take() {
            // Dropping a Tokio Runtime on a Tokio worker thread panics.
            // `shutdown_background()` signals shutdown without blocking.
            if tokio::runtime::Handle::try_current().is_ok() {
                runtime.shutdown_background();
            } else {
                drop(runtime);
            }
        }
    }
}

impl FuseClient {
    fn build_inner(
        endpoint: &str,
        token: String,
        timeout: Duration,
        max_connections: usize,
        initial_connections: usize,
        concurrency: usize,
        owned_runtime: Option<tokio::runtime::Runtime>,
        handle: tokio::runtime::Handle,
    ) -> Result<Self> {
        if endpoint.is_empty()
            || endpoint.len() > 512
            || token.len() > 8192
            || max_connections == 0
            || max_connections > 64
            || initial_connections == 0
            || initial_connections > max_connections
            || concurrency == 0
            || concurrency > 1024
            || timeout.is_zero()
            || timeout > Duration::from_secs(3600)
        {
            return Err(Error::new(libc::EINVAL, "invalid proto rpc settings"));
        }
        let authorization = if token.is_empty() {
            None
        } else {
            let header: tonic::metadata::MetadataValue<tonic::metadata::Ascii> =
                format!("Bearer {token}")
                    .parse()
                    .map_err(|_| Error::new(libc::EINVAL, "invalid bearer token"))?;
            Some(header)
        };
        let endpoint = if endpoint.contains("://") {
            endpoint.to_owned()
        } else {
            format!("http://{endpoint}")
        };
        let endpoint = Endpoint::from_shared(endpoint)
            .map_err(|_| Error::new(libc::EINVAL, "invalid rpc endpoint"))?
            .tcp_nodelay(true)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout)
            // Keep idle pooled connections alive so a quiet mount does not pay
            // reconnect latency on the next metadata op (NAT/proxy idle cuts).
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            // Explicit HTTP/2 receive windows (16 MiB connection / 4 MiB stream)
            // prevent flow-control stalls on concurrent MetadataBatch, ListCookie,
            // and MountPrefetch traffic from frame 0. Note: do NOT combine with
            // `http2_adaptive_window(true)` on tonic 0.11 / hyper 0.14, because
            // hyper applies `http2_adaptive_window` after `initial_*_window_size`
            // and resets both windows back down to RFC 9113's 65,535-byte default.
            .initial_connection_window_size(Some(16 * 1024 * 1024))
            .initial_stream_window_size(Some(4 * 1024 * 1024));
        let pool = {
            // A lazy channel starts its connector task immediately; that
            // requires an entered tokio runtime context.
            let _guard = handle.enter();
            (0..max_connections)
                .map(|index| {
                    let initial_gen = if index < initial_connections { 1 } else { 0 };
                    Connection {
                        channel: std::sync::RwLock::new(if index < initial_connections {
                            Some(ChannelSlot {
                                channel: endpoint.clone().connect_lazy(),
                                generation: initial_gen,
                            })
                        } else {
                            None
                        }),
                        generation: AtomicU64::new(initial_gen),
                        inflight: AtomicUsize::new(0),
                        failures: AtomicU32::new(0),
                        cooldown_until_ns: AtomicU64::new(0),
                    }
                })
                .collect::<Vec<_>>()
        };
        let claim_mount = Arc::new(AtomicU64::new(0));
        let claim_mount_header = Arc::new(std::sync::RwLock::new(None));
        let bearer = Bearer {
            authorization,
            claim_mount: Arc::clone(&claim_mount),
            claim_mount_header: Arc::clone(&claim_mount_header),
        };
        let inner = Arc::new(Inner {
            owned_runtime,
            handle,
            endpoint,
            bearer,
            claim_mount_header,
            permits: Arc::new(Semaphore::new(concurrency)),
            concurrency,
            connections: pool,
            active_connections: AtomicUsize::new(initial_connections),
            scale_lock: std::sync::Mutex::new(()),
            timeout,
            base: Instant::now(),
        });
        Ok(Self {
            transport: FuseTransport::Grpc(inner),
            claim_mount,
            timeout,
        })
    }

    /// Construct a zero-copy in-process `FuseClient` backed directly by
    /// `libdtfs_local_server.so` (`FuseTransport::LocalFfi`) with zero TCP,
    /// HTTP/2, or protobuf serialization overhead.
    pub fn from_local_ffi(ffi: Arc<crate::local_ffi::LocalServerFfi>) -> Self {
        Self {
            transport: FuseTransport::LocalFfi(ffi),
            claim_mount: Arc::new(AtomicU64::new(0)),
            timeout: Duration::from_secs(30),
        }
    }

    /// Returns the active [`FuseTransport`].
    pub fn transport(&self) -> &FuseTransport {
        &self.transport
    }

    /// Returns `true` when backed by an in-process `libdtfs_local_server.so` handle.
    pub fn is_local_ffi(&self) -> bool {
        matches!(self.transport, FuseTransport::LocalFfi(_))
    }

    /// Returns the underlying `LocalServerFfi` handle when in `LocalFfi` mode.
    pub fn local_ffi(&self) -> Option<&Arc<crate::local_ffi::LocalServerFfi>> {
        match &self.transport {
            FuseTransport::LocalFfi(ffi) => Some(ffi),
            FuseTransport::Grpc(_) => None,
        }
    }

    #[inline]
    fn grpc_inner(&self) -> Result<&Arc<Inner>> {
        match &self.transport {
            FuseTransport::Grpc(inner) => Ok(inner),
            FuseTransport::LocalFfi(_) => Err(Error::new(
                libc::ENOSYS,
                "gRPC-only operation unsupported in local-ffi mode",
            )),
        }
    }

    #[cfg(test)]
    fn test_grpc_inner(&self) -> &Arc<Inner> {
        match &self.transport {
            FuseTransport::Grpc(inner) => inner,
            FuseTransport::LocalFfi(_) => panic!("expected Grpc transport in test"),
        }
    }

    /// Connect a pool of `connections` independent HTTP/2 channels. RPCs are
    /// dispatched to the least-loaded connection; keepalive keeps idle
    /// connections warm; a failed connection cools down with exponential
    /// backoff and is re-dialed after repeated failures.
    pub fn connect(
        endpoint: &str,
        token: String,
        connections: usize,
        concurrency: usize,
        timeout: Duration,
    ) -> Result<Self> {
        if endpoint.is_empty()
            || endpoint.len() > 512
            || token.len() > 8192
            || connections == 0
            || connections > 64
            || concurrency == 0
            || concurrency > 1024
            || timeout.is_zero()
            || timeout > Duration::from_secs(3600)
        {
            return Err(Error::new(libc::EINVAL, "invalid proto rpc settings"));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("dtfs-grpc")
            .enable_all()
            .build()
            .map_err(|error| Error::new(libc::EIO, error.to_string()))?;
        let handle = runtime.handle().clone();
        Self::build_inner(
            endpoint,
            token,
            timeout,
            connections,
            connections,
            concurrency,
            Some(runtime),
            handle,
        )
    }

    /// Connect using an existing Tokio runtime handle (no extra runtime
    /// threads spawned). Starts with 1 active HTTP/2 connection and scales on
    /// demand up to `max_connections` when active in-flight RPCs reach
    /// `ON_DEMAND_INFLIGHT_PER_CONN` (`2`) per existing connection.
    pub fn connect_with_handle(
        endpoint: &str,
        token: String,
        timeout: Duration,
        max_connections: usize,
        concurrency: usize,
        handle: tokio::runtime::Handle,
    ) -> Result<Self> {
        Self::build_inner(
            endpoint,
            token,
            timeout,
            max_connections,
            1,
            concurrency,
            None,
            handle,
        )
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Register the claim mount id (set by `ClaimLease::acquire`); from then
    /// on Open/CreateOpen/Tmpfile carry it and every gRPC request attaches the
    /// pre-parsed `x-dtfs-mount` metadata header so the server enforces strict
    /// claims and leases opened handles to this mount (A3-26 / v0.3).
    pub fn set_claim_mount(&self, mount: u64) {
        if let FuseTransport::Grpc(inner) = &self.transport {
            let header = if mount == 0 {
                None
            } else {
                Some(
                    mount
                        .to_string()
                        .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
                        .expect("u64 decimal string is valid ASCII metadata"),
                )
            };
            let mut guard = inner
                .claim_mount_header
                .write()
                .unwrap_or_else(|poison| poison.into_inner());
            *guard = header;
        }
        self.claim_mount.store(mount, Ordering::Release);
    }

    /// Currently registered claim mount id (`0` if unclaimed).
    pub fn claim_mount(&self) -> u64 {
        self.claim_mount.load(Ordering::Acquire)
    }

    /// Configured cap of in-flight metadata RPCs.
    pub fn concurrency(&self) -> usize {
        match &self.transport {
            FuseTransport::Grpc(inner) => inner.concurrency,
            FuseTransport::LocalFfi(_) => DEFAULT_RPC_CONCURRENCY,
        }
    }

    /// Configured maximum number of pooled gRPC connections.
    pub fn connections(&self) -> usize {
        match &self.transport {
            FuseTransport::Grpc(inner) => inner.connections.len(),
            FuseTransport::LocalFfi(_) => 0,
        }
    }

    /// Number of HTTP/2 connections currently opened in the pool.
    pub fn active_connections(&self) -> usize {
        match &self.transport {
            FuseTransport::Grpc(inner) => inner.active_connections.load(Ordering::Acquire),
            FuseTransport::LocalFfi(_) => 0,
        }
    }

    fn grpc_on(&self, channel: Channel) -> Grpc {
        let inner = self.grpc_inner().expect("grpc_on called in grpc mode");
        pb::fuse_client::FuseClient::with_interceptor(channel, inner.bearer.clone())
    }

    fn channel_for(&self, slot: usize) -> (Channel, u64) {
        let inner = self.grpc_inner().expect("channel_for called in grpc mode");
        let guard = inner.connections[slot]
            .channel
            .read()
            .unwrap_or_else(|poison| poison.into_inner());
        let entry = guard.as_ref().expect("active connection slot has channel");
        (entry.channel.clone(), entry.generation)
    }

    fn maybe_scale_up(&self, observed_active: usize) {
        let inner = self.grpc_inner().expect("maybe_scale_up called in grpc mode");
        let _guard = inner
            .scale_lock
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let current = inner.active_connections.load(Ordering::Acquire);
        if current != observed_active || current >= inner.connections.len() {
            return;
        }
        let _enter = inner.handle.enter();
        let channel = inner.endpoint.clone().connect_lazy();
        *inner.connections[current]
            .channel
            .write()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(ChannelSlot {
            channel,
            generation: 1,
        });
        inner.connections[current]
            .generation
            .store(1, Ordering::Release);
        inner
            .active_connections
            .store(current + 1, Ordering::Release);
    }

    /// Least-loaded reservation with a CAS so concurrent callers spread over
    /// the active pool instead of piling onto one slot. When on-demand scaling
    /// has unopened capacity, opens one more slot only on genuine concurrency
    /// pressure (active in-flight RPCs >= `ON_DEMAND_INFLIGHT_PER_CONN` per
    /// existing connection), never merely because existing slots are cooling
    /// during a brief outage (P1-3).
    fn pick_and_reserve(&self) -> usize {
        let inner = self
            .grpc_inner()
            .expect("pick_and_reserve called in grpc mode");
        loop {
            let now = inner.base.elapsed().as_nanos() as u64;
            let active = inner.active_connections.load(Ordering::Acquire);
            let mut best: Option<(usize, usize)> = None;
            let mut total_inflight = 0usize;
            for (index, connection) in inner.connections[..active].iter().enumerate() {
                let load = connection.inflight.load(Ordering::Acquire);
                total_inflight = total_inflight.saturating_add(load);
                if now < connection.cooldown_until_ns.load(Ordering::Acquire) {
                    continue;
                }
                if best.is_none_or(|(_, current)| load < current) {
                    best = Some((index, load));
                }
            }
            if active < inner.connections.len()
                && total_inflight >= active.saturating_mul(ON_DEMAND_INFLIGHT_PER_CONN)
            {
                self.maybe_scale_up(active);
                continue;
            }
            match best {
                Some((index, load)) => {
                    if inner.connections[index]
                        .inflight
                        .compare_exchange(load, load + 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return index;
                    }
                }
                None => {
                    // All active connections are cooling: use the one that
                    // recovers first; the caller's retry loop provides the delay.
                    let mut fallback: Option<(u64, usize)> = None;
                    for (index, connection) in inner.connections[..active].iter().enumerate() {
                        let until = connection.cooldown_until_ns.load(Ordering::Acquire);
                        if fallback.is_none_or(|(current, _)| until < current) {
                            fallback = Some((until, index));
                        }
                    }
                    let index = fallback.expect("nonempty connection pool").1;
                    inner.connections[index]
                        .inflight
                        .fetch_add(1, Ordering::AcqRel);
                    return index;
                }
            }
        }
    }

    fn release(&self, slot: usize) {
        if let FuseTransport::Grpc(inner) = &self.transport {
            inner.connections[slot]
                .inflight
                .fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn record_success(&self, slot: usize, observed_gen: u64) {
        let Ok(inner) = self.grpc_inner() else {
            return;
        };
        let connection = &inner.connections[slot];
        if connection.generation.load(Ordering::Acquire) != observed_gen {
            return;
        }
        if connection.failures.load(Ordering::Acquire) != 0
            || connection.cooldown_until_ns.load(Ordering::Acquire) != 0
        {
            let guard = connection
                .channel
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            if guard
                .as_ref()
                .is_some_and(|entry| entry.generation == observed_gen)
            {
                connection.failures.store(0, Ordering::Release);
                connection.cooldown_until_ns.store(0, Ordering::Release);
            }
        }
    }

    /// Generation-guarded transport failure handling (P1-1): stale reports
    /// from an older channel generation are ignored so concurrent in-flight
    /// failures never cause replacement storms or stomp freshly dialed
    /// channels. When `force_replace` is set (HTTP/2 GOAWAY, TCP RST, EOF,
    /// or dead `tower::Buffer` worker), the channel is replaced immediately
    /// without waiting for 3 failures; if this was the first failure of a
    /// healthy channel, cooldown stays clear so retries reconnect at once.
    fn record_transport_failure(&self, slot: usize, observed_gen: u64, force_replace: bool) {
        let Ok(inner) = self.grpc_inner() else {
            return;
        };
        let connection = &inner.connections[slot];
        // Fast check before taking the write lock.
        if connection.generation.load(Ordering::Acquire) != observed_gen {
            return;
        }
        let mut guard = connection
            .channel
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(current) = guard.as_mut() else {
            return;
        };
        if current.generation != observed_gen {
            return;
        }
        let prev_failures = connection.failures.load(Ordering::Acquire);
        let next_failures = prev_failures.saturating_add(1);
        let should_replace = force_replace || next_failures >= 3;
        if force_replace && prev_failures == 0 {
            let _enter = inner.handle.enter();
            let replacement = inner.endpoint.clone().connect_lazy();
            let next_gen = current.generation.saturating_add(1);
            current.channel = replacement;
            current.generation = next_gen;
            connection.generation.store(next_gen, Ordering::Release);
            connection.failures.store(1, Ordering::Release);
            connection.cooldown_until_ns.store(0, Ordering::Release);
            return;
        }
        let backoff_step = if force_replace {
            next_failures.saturating_sub(2)
        } else {
            next_failures.saturating_sub(1)
        };
        let shift = backoff_step.min(6);
        let delay = Duration::from_millis(100u64.saturating_mul(1u64 << shift))
            .min(Duration::from_secs(10));
        let until = inner.base.elapsed().as_nanos() as u64 + delay.as_nanos() as u64;
        connection.cooldown_until_ns.store(until, Ordering::Release);
        if should_replace {
            let _enter = inner.handle.enter();
            let replacement = inner.endpoint.clone().connect_lazy();
            let next_gen = current.generation.saturating_add(1);
            current.channel = replacement;
            current.generation = next_gen;
            connection.generation.store(next_gen, Ordering::Release);
            connection.failures.store(
                if force_replace { next_failures } else { 1 },
                Ordering::Release,
            );
        } else {
            connection.failures.store(next_failures, Ordering::Release);
        }
    }

    fn block_on_rpc<F: std::future::Future>(&self, future: F) -> F::Output {
        let inner = self
            .grpc_inner()
            .expect("block_on_rpc called in grpc mode");
        match tokio::runtime::Handle::try_current() {
            Ok(current)
                if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
            {
                tokio::task::block_in_place(|| inner.handle.block_on(future))
            }
            _ => inner.handle.block_on(future),
        }
    }

    async fn async_unary_with<Req, Rep, B, F, Fut>(
        &self,
        policy: RetryPolicy,
        mut build_request: B,
        call: F,
    ) -> Result<Rep>
    where
        Rep: ReplyErrno,
        B: FnMut() -> Req,
        F: Fn(Grpc, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<tonic::Response<Rep>, Status>>,
    {
        let inner = self.grpc_inner()?;
        let started = Instant::now();
        let admission_deadline = started + policy.retry_window(inner.timeout);
        let mut backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1));
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let permit_started = Instant::now();
            let permit = tokio::time::timeout_at(
                tokio::time::Instant::from_std(admission_deadline),
                inner.permits.clone().acquire_owned(),
            )
            .await;
            if permit_started.elapsed() >= crate::PRESSURE_LOG_WAIT {
                crate::pressure_log("rpc-permit", || {
                    format!(
                        "waited_ms={} concurrency={}",
                        permit_started.elapsed().as_millis(),
                        inner.concurrency
                    )
                });
            }
            let permit = match permit {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return Err(Error::new(libc::EIO, "rpc concurrency gate closed")),
                Err(_) => {
                    crate::pressure_log("rpc-permit", || {
                        format!(
                            "waited_ms={} concurrency={}",
                            started.elapsed().as_millis(),
                            inner.concurrency
                        )
                    });
                    return Err(Error::new(libc::ETIMEDOUT, "rpc concurrency deadline"));
                }
            };
            let (slot, generation, outcome) = {
                let slot_guard = SlotGuard {
                    client: self,
                    slot: self.pick_and_reserve(),
                };
                let slot = slot_guard.slot;
                let (channel, generation) = self.channel_for(slot);
                let deadline = tokio::time::Instant::now() + inner.timeout;
                let response = tokio::time::timeout_at(
                    deadline,
                    call(self.grpc_on(channel), Request::new(build_request())),
                )
                .await;
                drop(permit);
                let outcome = match response {
                    Ok(Ok(response)) => Ok(response.into_inner()),
                    Ok(Err(status)) => Err(failure_from_status(status, policy)),
                    Err(_) => {
                        // P1-2: a per-RPC timeout must not tear down a healthy
                        // shared HTTP/2 connection (`transport: false`).
                        let error = Error::new(libc::ETIMEDOUT, "rpc transport deadline");
                        if policy.retries_transport() {
                            Err(Failure::Retry {
                                error,
                                transport: false,
                                force_replace: false,
                            })
                        } else {
                            Err(Failure::Fatal {
                                error,
                                transport: false,
                                force_replace: false,
                            })
                        }
                    }
                };
                (slot, generation, outcome)
            };
            match outcome {
                Ok(reply) => {
                    self.record_success(slot, generation);
                    let errno = reply.errno();
                    if errno == 0 {
                        return Ok(reply);
                    }
                    if !(0..=4095).contains(&errno) {
                        return Err(Error::new(libc::EPROTO, "invalid errno in rpc reply"));
                    }
                    let error = Error::new(errno, reply.message().to_owned());
                    if policy.retries_reply_errno(errno) {
                        // Admission-level backpressure: the operation was not
                        // executed, so retrying is safe for mutations too.
                        // Waits under the pressure window, not the call timeout.
                        if async_sleep_backoff(
                            &mut backoff,
                            admission_deadline,
                            &error,
                            attempts,
                            started,
                        )
                        .await
                        {
                            continue;
                        }
                        crate::pressure_log("rpc-admission", || {
                            format!(
                                "errno={} attempts={} waited_ms={}",
                                error.code,
                                attempts,
                                started.elapsed().as_millis()
                            )
                        });
                    }
                    return Err(error);
                }
                Err(Failure::Retry {
                    error,
                    transport,
                    force_replace,
                }) => {
                    if transport {
                        self.record_transport_failure(slot, generation, force_replace);
                    }
                    if policy.retries_transport()
                        && async_sleep_backoff(
                            &mut backoff,
                            admission_deadline,
                            &error,
                            attempts,
                            started,
                        )
                        .await
                    {
                        continue;
                    }
                    return Err(error);
                }
                Err(Failure::Fatal {
                    error,
                    transport,
                    force_replace,
                }) => {
                    if transport {
                        self.record_transport_failure(slot, generation, force_replace);
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Native async unary RPC on the least-loaded pooled connection, with
    /// admission/transport retry classification and cancellation-safe slot
    /// accounting. Moves `request` without cloning when `policy == RetryPolicy::Never`.
    async fn async_unary<Req, Rep, F, Fut>(
        &self,
        policy: RetryPolicy,
        request: Req,
        call: F,
    ) -> Result<Rep>
    where
        Req: Clone,
        Rep: ReplyErrno,
        F: Fn(Grpc, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<tonic::Response<Rep>, Status>>,
    {
        let mut request = Some(request);
        self.async_unary_with(
            policy,
            move || {
                if policy == RetryPolicy::Never {
                    request
                        .take()
                        .expect("RetryPolicy::Never executes at most once")
                } else {
                    request.as_ref().expect("request retained for retry").clone()
                }
            },
            call,
        )
        .await
    }

    /// Run one synchronous unary RPC on the least-loaded pooled connection,
    /// delegating directly to `async_unary` on the client's Tokio runtime.
    fn unary<Req, Rep, F, Fut>(&self, policy: RetryPolicy, request: Req, call: F) -> Result<Rep>
    where
        Req: Clone,
        Rep: ReplyErrno,
        F: Fn(Grpc, Request<Req>) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<tonic::Response<Rep>, Status>>,
    {
        self.block_on_rpc(self.async_unary(policy, request, call))
    }

    pub fn status(&self) -> Result<pb::StatusReply> {
        if self.is_local_ffi() {
            return Ok(local_status_reply());
        }
        self.unary(
            RetryPolicy::ReadOnly,
            pb::StatusRequest {},
            |mut client, request| async move { client.status(request).await },
        )
    }

    /// Local-first snapshot control (prd/snapshot-local-clone.md §4.4): the
    /// same ops the HTTP RPC surface exposes, restricted server-side to the
    /// snapshot registry set. Riding the metadata channel keeps capture and
    /// clone control available while the data network is cut.
    pub fn admin_rpc(&self, op: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
        let request = pb::AdminRpcRequest {
            op: op.to_owned(),
            args_json: serde_json::to_vec(args)
                .map_err(|e| Error::new(libc::EINVAL, e.to_string()))?,
        };
        let reply = self.unary(
            RetryPolicy::AdmissionEagain,
            request,
            |mut client, request| async move { client.admin_rpc(request).await },
        )?;
        if reply.errno != 0 {
            return Err(Error::new(reply.errno, reply.message));
        }
        serde_json::from_slice(&reply.result_json)
            .map_err(|e| Error::new(libc::EPROTO, e.to_string()))
    }

    pub fn whoami(&self) -> Result<pb::WhoAmIReply> {
        if self.is_local_ffi() {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            return Ok(pb::WhoAmIReply {
                errno: 0,
                message: String::new(),
                uid,
                gid,
                username: format!("uid:{uid}"),
            });
        }
        self.unary(
            RetryPolicy::ReadOnly,
            pb::WhoAmIRequest {},
            |mut client, request| async move { client.who_am_i(request).await },
        )
    }

    /// Mount-time prefetch (`MountPrefetch`, additive v1 2026-11-16): consume
    /// the server-streaming snapshot, invoking `on_item` for every item in
    /// order, and return the final stats. `deadline` bounds the whole stream;
    /// `stop` is checked between items so an unmount abandons the stream
    /// without waiting for the next frame. One attempt, no retry: pushing the
    /// same blobs twice would only waste bandwidth, and the mount falls back
    /// to ordinary reads on any failure.
    pub fn mount_prefetch(
        &self,
        request: pb::MountPrefetchRequest,
        deadline: Instant,
        stop: &std::sync::atomic::AtomicBool,
        on_item: impl FnMut(&pb::MountPrefetchItem),
    ) -> Result<pb::MountPrefetchStats> {
        self.block_on_rpc(self.async_mount_prefetch(request, deadline, stop, on_item))
    }

    /// Async counterpart to [`FuseClient::mount_prefetch`] for callers running
    /// on a shared Tokio runtime (`connect_with_handle`).
    pub async fn async_mount_prefetch(
        &self,
        request: pb::MountPrefetchRequest,
        deadline: Instant,
        stop: &std::sync::atomic::AtomicBool,
        mut on_item: impl FnMut(&pb::MountPrefetchItem),
    ) -> Result<pb::MountPrefetchStats> {
        if self.is_local_ffi() {
            return Ok(pb::MountPrefetchStats::default());
        }
        let inner = self.grpc_inner()?;
        let permit = match tokio::time::timeout(
            inner.timeout,
            inner.permits.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err(Error::new(libc::EIO, "rpc concurrency gate closed")),
            Err(_) => return Err(Error::new(libc::ETIMEDOUT, "rpc concurrency deadline")),
        };
        let slot_guard = SlotGuard {
            client: self,
            slot: self.pick_and_reserve(),
        };
        let slot = slot_guard.slot;
        let (channel, generation) = self.channel_for(slot);
        let mut client = self.grpc_on(channel);
        let at = tokio::time::Instant::from_std(deadline);
        let response = match tokio::time::timeout_at(
            at,
            client.mount_prefetch(Request::new(request)),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(status)) => {
                let (error, transport, force_replace) =
                    match failure_from_status(status, RetryPolicy::Never) {
                        Failure::Retry {
                            error,
                            transport,
                            force_replace,
                        }
                        | Failure::Fatal {
                            error,
                            transport,
                            force_replace,
                        } => (error, transport, force_replace),
                    };
                if transport {
                    self.record_transport_failure(slot, generation, force_replace);
                }
                return Err(error);
            }
            Err(_) => {
                // P1-2: advisory prefetch deadline expiry must not penalize or
                // tear down the shared HTTP/2 connection.
                return Err(Error::new(libc::ETIMEDOUT, "prefetch open deadline"));
            }
        };
        drop(permit);
        let mut stream = response.into_inner();
        let mut stats = None;
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            match tokio::time::timeout_at(at, stream.message()).await {
                Ok(Ok(Some(item))) => {
                    if let Some(pb::mount_prefetch_item::Item::Stats(value)) = &item.item {
                        stats = Some(value.clone());
                    }
                    on_item(&item);
                }
                Ok(Ok(None)) => break,
                Ok(Err(status)) => {
                    let (error, transport, force_replace) =
                        match failure_from_status(status, RetryPolicy::Never) {
                            Failure::Retry {
                                error,
                                transport,
                                force_replace,
                            }
                            | Failure::Fatal {
                                error,
                                transport,
                                force_replace,
                            } => (error, transport, force_replace),
                        };
                    if transport {
                        self.record_transport_failure(slot, generation, force_replace);
                    }
                    return Err(error);
                }
                Err(_) => {
                    // P1-2: advisory prefetch budget expiry keeps the healthy
                    // shared HTTP/2 connection intact.
                    return Err(Error::new(libc::ETIMEDOUT, "prefetch stream deadline"));
                }
            }
        }
        match stats {
            Some(stats) => {
                self.record_success(slot, generation);
                Ok(stats)
            }
            // A stop request (unmount) is a clean cancellation, not a
            // protocol failure.
            None if stop.load(Ordering::Acquire) => {
                self.record_success(slot, generation);
                Ok(pb::MountPrefetchStats::default())
            }
            None => Err(Error::new(
                libc::EPROTO,
                "prefetch stream ended without stats",
            )),
        }
    }

    pub fn stat(&self, ino: u64, follow: bool) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.stat(ino).map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::StatRequest { ino, follow },
            |mut client, request| async move { client.stat(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "stat reply missing stat"))?,
        )
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.lookup(parent, name).map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::LookupRequest {
                parent,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.lookup(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "lookup reply missing stat"))?,
        )
    }

    pub fn list(&self, ino: u64, offset: u64, max_bytes: u32) -> Result<Vec<Entry>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let page = ffi.list_cookie(ino, offset, 1024)?;
            return Ok(page
                .entries
                .into_iter()
                .map(|e| Entry {
                    name: e.name,
                    stat: e.stat,
                })
                .collect());
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::ListRequest {
                ino,
                offset,
                max_bytes,
            },
            |mut client, request| async move { client.list(request).await },
        )?;
        reply
            .entries
            .into_iter()
            .map(convert_entry)
            .collect::<Result<Vec<_>>>()
    }

    /// Full listing with offset pagination. Convention (the frozen reply has
    /// no cursor): the server returns entries starting at `offset`; an empty
    /// page ends the listing; the client advances by the page length.
    ///
    /// Pagination is followed until exhaustion. A listing larger than
    /// `max_entries` is a loud `EOVERFLOW`, never a silent truncation; a
    /// server that repeats a page instead of advancing the offset cursor is a
    /// loud `EPROTO`.
    pub fn list_all(&self, ino: u64, max_entries: usize) -> Result<Vec<Entry>> {
        collect_listing(max_entries, |offset| {
            self.list(ino, offset, LIST_PAGE_BYTES)
        })
    }

    /// Resolve a host path from the namespace root (ino 1) with per-component
    /// `Lookup` RPCs; the contract has no path-stat RPC.
    pub fn resolve_path(&self, path: &str) -> Result<FileStat> {
        let mut stat = self.stat(1, false)?;
        for component in path.split('/').filter(|part| !part.is_empty()) {
            stat = self.lookup(stat.ino, component.as_bytes())?;
        }
        Ok(stat)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_open(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, bool)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (st, _, fh, created) = ffi.create_open(parent, name, mode, flags, uid, gid)?;
            return Ok((st, fh, created));
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::CreateOpenRequest {
                parent,
                name: name.to_vec(),
                mode,
                flags,
                uid: uid as u64,
                gid: gid as u64,
                mount: self.claim_mount(),
            },
            |mut client, request| async move { client.create_open(request).await },
        )?;
        let stat = convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "create reply missing stat"))?,
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "create reply missing handle"));
        }
        Ok((stat, reply.fh, reply.created))
    }

    pub fn mkdir(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.mkdir(parent, name, mode, uid, gid).map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::MkdirRequest {
                parent,
                name: name.to_vec(),
                mode,
                uid: uid as u64,
                gid: gid as u64,
            },
            |mut client, request| async move { client.mkdir(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mkdir reply missing stat"))?,
        )
    }

    pub fn mknod(&self, parent: u64, name: &[u8], mode: u32, rdev: u64) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            return ffi
                .mknod(parent, name, mode, rdev as u32, uid, gid)
                .map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::MknodRequest {
                parent,
                name: name.to_vec(),
                mode,
                rdev,
                uid: 0,
                gid: 0,
                set_owner: false,
            },
            |mut client, request| async move { client.mknod(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mknod reply missing stat"))?,
        )
    }

    /// Synchronous `Mknod` carrying explicit caller ownership (`set_owner: true`
    /// plus legacy `x-dtfs-uid`/`x-dtfs-gid` metadata headers).
    pub fn mknod_with_owner(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        rdev: u64,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi
                .mknod(parent, name, mode, rdev as u32, uid, gid)
                .map(|(st, _)| st);
        }
        self.block_on_rpc(self.async_mknod_as(parent, name, mode, rdev, uid, gid))
    }

    pub fn symlink(&self, parent: u64, name: &[u8], target: &[u8]) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            return ffi
                .symlink(parent, name, target, uid, gid)
                .map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::SymlinkRequest {
                parent,
                name: name.to_vec(),
                target: target.to_vec(),
                uid: 0,
                gid: 0,
                set_owner: false,
            },
            |mut client, request| async move { client.symlink(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "symlink reply missing stat"))?,
        )
    }

    /// Synchronous `Symlink` carrying explicit caller ownership (`set_owner: true`
    /// plus legacy `x-dtfs-uid`/`x-dtfs-gid` metadata headers).
    pub fn symlink_with_owner(
        &self,
        parent: u64,
        name: &[u8],
        target: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi
                .symlink(parent, name, target, uid, gid)
                .map(|(st, _)| st);
        }
        self.block_on_rpc(self.async_symlink_as(parent, name, target, uid, gid))
    }

    pub fn readlink(&self, ino: u64) -> Result<Vec<u8>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.readlink(ino);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::ReadlinkRequest { ino },
            |mut client, request| async move { client.readlink(request).await },
        )?;
        Ok(reply.target)
    }

    pub fn open(&self, ino: u64, flags: u32, writeback: bool) -> Result<u64> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.open(ino, flags);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::OpenRequest {
                ino,
                flags,
                writeback,
                mount: self.claim_mount(),
            },
            |mut client, request| async move { client.open(request).await },
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "open reply missing handle"));
        }
        Ok(reply.fh)
    }

    pub fn close(&self, fh: u64) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.close_batch(&[fh]);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::CloseRequest { fh },
            |mut client, request| async move { client.close(request).await },
        )?;
        Ok(())
    }

    /// One frozen `MetadataBatch` round trip. Item errnos are business
    /// results (one failure never poisons the rest); an `Err` is an envelope
    /// or transport failure — for a mutation batch the caller must not replay
    /// it blindly.
    pub fn metadata_batch(&self, ops: Vec<crate::MetaOp>) -> Result<Vec<crate::MetaOutcome>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return Ok(exec_local_metadata_batch(ffi, &ops)
                .into_iter()
                .map(|(o, _)| o)
                .collect());
        }
        self.block_on_rpc(self.async_metadata_batch_slice(&ops))
    }

    pub fn truncate(&self, ino: u64, size: u64, fh: u64) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.truncate(ino, fh, size).map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::TruncateRequest { ino, size, fh },
            |mut client, request| async move { client.truncate(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "truncate reply missing stat"))?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setattr(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi
                .setattr(ino, fh, valid, mode, uid, gid, size, atime_ns, mtime_ns)
                .map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::SetAttrRequest {
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
            },
            |mut client, request| async move { client.set_attr(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "setattr reply missing stat"))?,
        )
    }

    pub fn unlink(&self, parent: u64, name: &[u8], directory: bool) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.unlink(parent, name, directory);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::UnlinkRequest {
                parent,
                name: name.to_vec(),
                directory,
            },
            |mut client, request| async move { client.unlink(request).await },
        )?;
        Ok(())
    }

    pub fn rename(
        &self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.rename(old_parent, old_name, new_parent, new_name, flags);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::RenameRequest {
                old_parent,
                old_name: old_name.to_vec(),
                new_parent,
                new_name: new_name.to_vec(),
                flags,
            },
            |mut client, request| async move { client.rename(request).await },
        )?;
        Ok(())
    }

    pub fn link(&self, ino: u64, new_parent: u64, new_name: &[u8]) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.link(ino, new_parent, new_name).map(|(st, _)| st);
        }
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::LinkRequest {
                ino,
                new_parent,
                new_name: new_name.to_vec(),
            },
            |mut client, request| async move { client.link(request).await },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "link reply missing stat"))?,
        )
    }

    pub fn flush(&self, ino: u64, fh: u64) -> Result<()> {
        if self.is_local_ffi() {
            return Ok(());
        }
        self.unary(
            RetryPolicy::Admission,
            pb::FlushRequest { ino, fh },
            |mut client, request| async move { client.flush(request).await },
        )?;
        Ok(())
    }

    pub fn fsync(&self, ino: u64, fh: u64, data_only: bool) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.fsync(ino, fh, data_only);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::FsyncRequest { ino, fh, data_only },
            |mut client, request| async move { client.fsync(request).await },
        )?;
        Ok(())
    }

    pub fn fallocate(&self, ino: u64, fh: u64, offset: u64, length: u64, mode: i32) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.fallocate(ino, fh, offset, length, mode as u32);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::FallocateRequest {
                ino,
                fh,
                offset,
                length,
                mode: mode as u32,
            },
            |mut client, request| async move { client.fallocate(request).await },
        )?;
        Ok(())
    }

    pub fn lseek(&self, ino: u64, fh: u64, offset: u64, whence: i32) -> Result<u64> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.lseek(ino, fh, offset, whence as u32);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::LseekRequest {
                ino,
                fh,
                offset,
                whence: whence as u32,
            },
            |mut client, request| async move { client.lseek(request).await },
        )?;
        Ok(reply.offset)
    }

    pub fn access(&self, ino: u64, mask: i32) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.access(ino, mask as u32);
        }
        self.unary(
            RetryPolicy::ReadOnly,
            pb::AccessRequest {
                ino,
                mask: mask as u32,
            },
            |mut client, request| async move { client.access(request).await },
        )?;
        Ok(())
    }

    pub fn statfs(&self) -> Result<pb::StatFsReply> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return local_statfs_reply(ffi, 1);
        }
        self.unary(
            RetryPolicy::ReadOnly,
            pb::StatFsRequest {},
            |mut client, request| async move { client.stat_fs(request).await },
        )
    }

    pub fn get_xattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.getxattr(ino, name);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::XattrRequest {
                ino,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.get_xattr(request).await },
        )?;
        Ok(reply.value)
    }

    pub fn set_xattr(&self, ino: u64, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.setxattr(ino, name, value, flags);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::XattrSetRequest {
                ino,
                name: name.to_vec(),
                value: value.to_vec(),
                flags,
            },
            |mut client, request| async move { client.set_xattr(request).await },
        )?;
        Ok(())
    }

    pub fn list_xattr(&self, ino: u64) -> Result<Vec<Vec<u8>>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.listxattr(ino);
        }
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::XattrRequest {
                ino,
                name: Vec::new(),
            },
            |mut client, request| async move { client.list_xattr(request).await },
        )?;
        Ok(reply.names)
    }

    pub fn remove_xattr(&self, ino: u64, name: &[u8]) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.removexattr(ino, name);
        }
        self.unary(
            RetryPolicy::Admission,
            pb::XattrRequest {
                ino,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.remove_xattr(request).await },
        )?;
        Ok(())
    }

    pub fn get_acl(&self, ino: u64) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::AclRequest { ino },
            |mut client, request| async move { client.get_acl(request).await },
        )?;
        Ok(reply.policy_json)
    }

    pub fn set_acl(&self, ino: u64, policy_json: &[u8]) -> Result<Vec<u8>> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::AclSetRequest {
                ino,
                policy_json: policy_json.to_vec(),
            },
            |mut client, request| async move { client.set_acl(request).await },
        )?;
        Ok(reply.policy_json)
    }

    pub fn snapshot_create(&self, root: u64, name: &str) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::SnapshotCreateRequest {
                root,
                name: name.to_owned(),
            },
            |mut client, request| async move { client.snapshot_create(request).await },
        )?;
        Ok(())
    }

    pub fn snapshot_list(&self) -> Result<Vec<String>> {
        let reply = self.unary(
            RetryPolicy::ReadOnly,
            pb::SnapshotListRequest {},
            |mut client, request| async move { client.snapshot_list(request).await },
        )?;
        Ok(reply.names)
    }

    pub fn snapshot_delete(&self, name: &str) -> Result<()> {
        self.unary(
            RetryPolicy::Admission,
            pb::SnapshotDeleteRequest {
                name: name.to_owned(),
            },
            |mut client, request| async move { client.snapshot_delete(request).await },
        )?;
        Ok(())
    }

    pub fn clone_entry(
        &self,
        source: u64,
        target_parent: u64,
        target_name: &[u8],
    ) -> Result<FileStat> {
        let reply = self.unary(
            RetryPolicy::Admission,
            pb::CloneRequest {
                source,
                target_parent,
                target_name: target_name.to_vec(),
            },
            |mut client, request| async move {
                // The generated RPC is named `clone`, colliding with the
                // derived Clone; the associated-function path selects it.
                pb::fuse_client::FuseClient::clone(&mut client, request).await
            },
        )?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "clone reply missing stat"))?,
        )
    }

    pub fn claim(&self, ino: u64, exclusive: bool, mount: u64) -> Result<ClaimGrant> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        if self.is_local_ffi() {
            return Ok(ClaimGrant {
                epoch: 1,
                lease_seconds: 3600,
                granted: true,
                granted_flags: 1,
            });
        }
        let reply = self.unary(
            RetryPolicy::Claim,
            pb::ClaimRequest {
                ino,
                exclusive,
                mount,
            },
            |mut client, request| async move { client.claim(request).await },
        )?;
        let grant = ClaimGrant {
            epoch: reply.epoch,
            lease_seconds: reply.lease_seconds,
            granted: reply.granted_flags & 1 != 0,
            granted_flags: reply.granted_flags,
        };
        if !grant.is_granted() {
            return Err(Error::new(
                libc::EBUSY,
                "claim denied: an intersecting root is already claimed",
            ));
        }
        if grant.lease_seconds == 0 {
            return Err(Error::new(libc::EPROTO, "claim reply has no lease"));
        }
        Ok(grant)
    }

    pub fn claim_release(&self, ino: u64, mount: u64) -> Result<()> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        if self.is_local_ffi() {
            return Ok(());
        }
        self.unary(
            RetryPolicy::Claim,
            pb::ClaimReleaseRequest { ino, mount },
            |mut client, request| async move { client.claim_release(request).await },
        )?;
        Ok(())
    }

    pub fn tmpfile(&self, parent: u64, mode: u32, umask: u32) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (st, _, fh) = ffi.tmpfile(parent, mode, umask)?;
            return Ok((st, fh));
        }
        self.block_on_rpc(self.async_tmpfile(parent, mode, umask))
    }

    pub fn clone_file(
        &self,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi
                .clone_file(src_ino, src_fh, dst_ino, dst_fh)
                .map(|(st, _)| st);
        }
        self.block_on_rpc(self.async_clone_file(src_ino, src_fh, dst_ino, dst_fh))
    }

    pub fn list_cookie(&self, ino: u64, cookie: u64, limit: u32) -> Result<ListCookiePage> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.list_cookie(ino, cookie, limit);
        }
        self.block_on_rpc(self.async_list_cookie(ino, cookie, limit))
    }

    // ---- native async API (awaits directly on caller's Tokio runtime) ----

    pub async fn async_stat(&self, ino: u64, follow: bool) -> Result<FileStat> {
        self.async_stat_with_gen(ino, follow).await.map(|(st, _)| st)
    }

    pub async fn async_stat_with_gen(&self, ino: u64, follow: bool) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.stat(ino);
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::StatRequest { ino, follow },
                |mut client, request| async move { client.stat(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "stat reply missing stat"))?,
        )
    }

    pub async fn async_lookup(&self, parent: u64, name: &[u8]) -> Result<FileStat> {
        self.async_lookup_with_gen(parent, name)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_lookup_with_gen(
        &self,
        parent: u64,
        name: &[u8],
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.lookup(parent, name);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::ReadOnly,
                || pb::LookupRequest {
                    parent,
                    name: name.to_vec(),
                },
                |mut client, request| async move { client.lookup(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "lookup reply missing stat"))?,
        )
    }

    pub async fn async_list(&self, ino: u64, offset: u64, max_bytes: u32) -> Result<Vec<Entry>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let page = ffi.list_cookie(ino, offset, 1024)?;
            return Ok(page
                .entries
                .into_iter()
                .map(|e| Entry {
                    name: e.name,
                    stat: e.stat,
                })
                .collect());
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::ListRequest {
                    ino,
                    offset,
                    max_bytes,
                },
                |mut client, request| async move { client.list(request).await },
            )
            .await?;
        reply
            .entries
            .into_iter()
            .map(convert_entry)
            .collect::<Result<Vec<_>>>()
    }

    pub async fn async_list_cookie(
        &self,
        ino: u64,
        cookie: u64,
        limit: u32,
    ) -> Result<ListCookiePage> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.list_cookie(ino, cookie, limit);
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::ListCookieRequest { ino, cookie, limit },
                |mut client, request| async move { client.list_cookie(request).await },
            )
            .await?;
        let entries = reply
            .entries
            .into_iter()
            .map(convert_cookie_entry)
            .collect::<Result<Vec<_>>>()?;
        Ok(ListCookiePage {
            entries,
            next_cookie: reply.next_cookie,
            eof: reply.eof,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn async_create_open(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, bool)> {
        self.async_create_open_with_gen(parent, name, mode, flags, uid, gid)
            .await
            .map(|(st, _, fh, created)| (st, fh, created))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn async_create_open_with_gen(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, u64, bool)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.create_open(parent, name, mode, flags, uid, gid);
        }
        let mount = self.claim_mount();
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::CreateOpenRequest {
                    parent,
                    name: name.to_vec(),
                    mode,
                    flags,
                    uid: uid as u64,
                    gid: gid as u64,
                    mount,
                },
                |mut client, request| async move { client.create_open(request).await },
            )
            .await?;
        let (stat, server_gen) = convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "create reply missing stat"))?,
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "create reply missing handle"));
        }
        Ok((stat, server_gen, reply.fh, reply.created))
    }

    pub async fn async_tmpfile(
        &self,
        parent: u64,
        mode: u32,
        umask: u32,
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (st, _, fh) = ffi.tmpfile(parent, mode, umask)?;
            return Ok((st, fh));
        }
        let reply = self
            .async_unary(
                RetryPolicy::Admission,
                pb::TmpfileRequest {
                    parent,
                    mode,
                    umask,
                    mount: self.claim_mount(),
                },
                |mut client, request| async move { client.tmpfile(request).await },
            )
            .await?;
        let stat = convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "tmpfile reply missing stat"))?,
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "tmpfile reply missing handle"));
        }
        Ok((stat, reply.fh))
    }

    /// Additive multi-UID `Tmpfile` carrying caller `x-dtfs-uid` / `x-dtfs-gid`
    /// metadata headers without changing the frozen protobuf schema.
    pub async fn async_tmpfile_as(
        &self,
        parent: u64,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        self.async_tmpfile_as_with_gen(parent, mode, umask, uid, gid)
            .await
            .map(|(st, _, fh)| (st, fh))
    }

    pub async fn async_tmpfile_as_with_gen(
        &self,
        parent: u64,
        mode: u32,
        umask: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.tmpfile_as(parent, mode, umask, uid, gid);
        }
        let reply = self
            .async_unary(
                RetryPolicy::Admission,
                pb::TmpfileRequest {
                    parent,
                    mode,
                    umask,
                    mount: self.claim_mount(),
                },
                move |mut client, mut request| async move {
                    attach_caller_ids(&mut request, uid, gid);
                    client.tmpfile(request).await
                },
            )
            .await?;
        let (stat, server_gen) = convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "tmpfile reply missing stat"))?,
        )?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "tmpfile reply missing handle"));
        }
        Ok((stat, server_gen, reply.fh))
    }

    pub async fn async_open(&self, ino: u64, flags: u32, writeback: bool) -> Result<u64> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.open(ino, flags);
        }
        let reply = self
            .async_unary(
                RetryPolicy::Admission,
                pb::OpenRequest {
                    ino,
                    flags,
                    writeback,
                    mount: self.claim_mount(),
                },
                |mut client, request| async move { client.open(request).await },
            )
            .await?;
        if reply.fh == 0 {
            return Err(Error::new(libc::EPROTO, "open reply missing handle"));
        }
        Ok(reply.fh)
    }

    pub async fn async_close(&self, fh: u64) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.close_batch(&[fh]);
        }
        self.async_unary(
            RetryPolicy::Admission,
            pb::CloseRequest { fh },
            |mut client, request| async move { client.close(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_truncate(&self, ino: u64, size: u64, fh: u64) -> Result<FileStat> {
        self.async_truncate_with_gen(ino, size, fh)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_truncate_with_gen(
        &self,
        ino: u64,
        size: u64,
        fh: u64,
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.truncate(ino, fh, size);
        }
        let reply = self
            .async_unary(
                RetryPolicy::Admission,
                pb::TruncateRequest { ino, size, fh },
                |mut client, request| async move { client.truncate(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "truncate reply missing stat"))?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn async_setattr(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    ) -> Result<FileStat> {
        self.async_setattr_with_gen(ino, fh, valid, mode, uid, gid, size, atime_ns, mtime_ns)
            .await
            .map(|(st, _)| st)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn async_setattr_with_gen(
        &self,
        ino: u64,
        fh: u64,
        valid: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        size: u64,
        atime_ns: u64,
        mtime_ns: u64,
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.setattr(ino, fh, valid, mode, uid, gid, size, atime_ns, mtime_ns);
        }
        let reply = self
            .async_unary(
                RetryPolicy::Admission,
                pb::SetAttrRequest {
                    ino,
                    fh,
                    valid,
                    mode,
                    uid,
                    gid,
                    size,
                    atime_ns,
                    mtime_ns,
                },
                |mut client, request| async move { client.set_attr(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "setattr reply missing stat"))?,
        )
    }

    pub async fn async_mkdir(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        self.async_mkdir_with_gen(parent, name, mode, uid, gid)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_mkdir_with_gen(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.mkdir(parent, name, mode, uid, gid);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::MkdirRequest {
                    parent,
                    name: name.to_vec(),
                    mode,
                    uid: uid as u64,
                    gid: gid as u64,
                },
                |mut client, request| async move { client.mkdir(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mkdir reply missing stat"))?,
        )
    }

    pub async fn async_unlink(&self, parent: u64, name: &[u8], directory: bool) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.unlink(parent, name, directory);
        }
        self.async_unary_with(
            RetryPolicy::Admission,
            || pb::UnlinkRequest {
                parent,
                name: name.to_vec(),
                directory,
            },
            |mut client, request| async move { client.unlink(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_rmdir(&self, parent: u64, name: &[u8]) -> Result<()> {
        self.async_unlink(parent, name, true).await
    }

    pub async fn async_rename(
        &self,
        old_parent: u64,
        old_name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.rename(old_parent, old_name, new_parent, new_name, flags);
        }
        self.async_unary_with(
            RetryPolicy::Admission,
            || pb::RenameRequest {
                old_parent,
                old_name: old_name.to_vec(),
                new_parent,
                new_name: new_name.to_vec(),
                flags,
            },
            |mut client, request| async move { client.rename(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_link(
        &self,
        ino: u64,
        new_parent: u64,
        new_name: &[u8],
    ) -> Result<FileStat> {
        self.async_link_with_gen(ino, new_parent, new_name)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_link_with_gen(
        &self,
        ino: u64,
        new_parent: u64,
        new_name: &[u8],
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.link(ino, new_parent, new_name);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::LinkRequest {
                    ino,
                    new_parent,
                    new_name: new_name.to_vec(),
                },
                |mut client, request| async move { client.link(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "link reply missing stat"))?,
        )
    }

    pub async fn async_symlink(
        &self,
        parent: u64,
        name: &[u8],
        target: &[u8],
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            return ffi
                .symlink(parent, name, target, uid, gid)
                .map(|(st, _)| st);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::SymlinkRequest {
                    parent,
                    name: name.to_vec(),
                    target: target.to_vec(),
                    uid: 0,
                    gid: 0,
                    set_owner: false,
                },
                |mut client, request| async move { client.symlink(request).await },
            )
            .await?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "symlink reply missing stat"))?,
        )
    }

    /// Additive multi-UID `Symlink` carrying explicit caller ownership in both
    /// the protobuf body (`uid`/`gid`/`set_owner`) and `x-dtfs-uid`/`x-dtfs-gid`
    /// metadata headers for backward compatibility with older servers.
    pub async fn async_symlink_as(
        &self,
        parent: u64,
        name: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        self.async_symlink_as_with_gen(parent, name, target, uid, gid)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_symlink_as_with_gen(
        &self,
        parent: u64,
        name: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let name = name.as_ref();
        let target = target.as_ref();
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.symlink(parent, name, target, uid, gid);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::SymlinkRequest {
                    parent,
                    name: name.to_vec(),
                    target: target.to_vec(),
                    uid: uid as u64,
                    gid: gid as u64,
                    set_owner: true,
                },
                move |mut client, mut request| async move {
                    attach_caller_ids(&mut request, uid, gid);
                    client.symlink(request).await
                },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "symlink reply missing stat"))?,
        )
    }

    pub async fn async_readlink(&self, ino: u64) -> Result<Vec<u8>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.readlink(ino);
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::ReadlinkRequest { ino },
                |mut client, request| async move { client.readlink(request).await },
            )
            .await?;
        Ok(reply.target)
    }

    pub async fn async_mknod(
        &self,
        parent: u64,
        name: &[u8],
        mode: u32,
        rdev: u64,
    ) -> Result<FileStat> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            return ffi
                .mknod(parent, name, mode, rdev as u32, uid, gid)
                .map(|(st, _)| st);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::MknodRequest {
                    parent,
                    name: name.to_vec(),
                    mode,
                    rdev,
                    uid: 0,
                    gid: 0,
                    set_owner: false,
                },
                |mut client, request| async move { client.mknod(request).await },
            )
            .await?;
        convert_stat(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mknod reply missing stat"))?,
        )
    }

    /// Additive multi-UID `Mknod` carrying explicit caller ownership in both
    /// the protobuf body (`uid`/`gid`/`set_owner`) and `x-dtfs-uid`/`x-dtfs-gid`
    /// metadata headers for backward compatibility with older servers.
    pub async fn async_mknod_as(
        &self,
        parent: u64,
        name: impl AsRef<[u8]>,
        mode: u32,
        rdev: u64,
        uid: u32,
        gid: u32,
    ) -> Result<FileStat> {
        self.async_mknod_as_with_gen(parent, name, mode, rdev, uid, gid)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_mknod_as_with_gen(
        &self,
        parent: u64,
        name: impl AsRef<[u8]>,
        mode: u32,
        rdev: u64,
        uid: u32,
        gid: u32,
    ) -> Result<(FileStat, u64)> {
        let name = name.as_ref();
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.mknod(parent, name, mode, rdev as u32, uid, gid);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::MknodRequest {
                    parent,
                    name: name.to_vec(),
                    mode,
                    rdev,
                    uid: uid as u64,
                    gid: gid as u64,
                    set_owner: true,
                },
                move |mut client, mut request| async move {
                    attach_caller_ids(&mut request, uid, gid);
                    client.mknod(request).await
                },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "mknod reply missing stat"))?,
        )
    }

    pub async fn async_fsync(&self, ino: u64, fh: u64, data_only: bool) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.fsync(ino, fh, data_only);
        }
        self.async_unary(
            RetryPolicy::Admission,
            pb::FsyncRequest { ino, fh, data_only },
            |mut client, request| async move { client.fsync(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_flush(&self, ino: u64, fh: u64) -> Result<()> {
        if self.is_local_ffi() {
            return Ok(());
        }
        self.async_unary(
            RetryPolicy::Admission,
            pb::FlushRequest { ino, fh },
            |mut client, request| async move { client.flush(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_statfs(&self) -> Result<pb::StatFsReply> {
        self.async_statfs_for_ino(1).await
    }

    pub async fn async_statfs_for_ino(&self, ino: u64) -> Result<pb::StatFsReply> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return local_statfs_reply(ffi, ino);
        }
        self.async_unary(
            RetryPolicy::ReadOnly,
            pb::StatFsRequest {},
            |mut client, request| async move { client.stat_fs(request).await },
        )
        .await
    }

    pub async fn async_fallocate(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        length: u64,
        mode: i32,
    ) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.fallocate(ino, fh, offset, length, mode as u32);
        }
        self.async_unary(
            RetryPolicy::Admission,
            pb::FallocateRequest {
                ino,
                fh,
                offset,
                length,
                mode: mode as u32,
            },
            |mut client, request| async move { client.fallocate(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_lseek(
        &self,
        ino: u64,
        fh: u64,
        offset: u64,
        whence: i32,
    ) -> Result<u64> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.lseek(ino, fh, offset, whence as u32);
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::LseekRequest {
                    ino,
                    fh,
                    offset,
                    whence: whence as u32,
                },
                |mut client, request| async move { client.lseek(request).await },
            )
            .await?;
        Ok(reply.offset)
    }

    pub async fn async_clone_file(
        &self,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
    ) -> Result<FileStat> {
        self.async_clone_file_with_gen(src_ino, src_fh, dst_ino, dst_fh)
            .await
            .map(|(st, _)| st)
    }

    pub async fn async_clone_file_with_gen(
        &self,
        src_ino: u64,
        src_fh: u64,
        dst_ino: u64,
        dst_fh: u64,
    ) -> Result<(FileStat, u64)> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.clone_file(src_ino, src_fh, dst_ino, dst_fh);
        }
        let reply = self
            .async_unary(
                RetryPolicy::Never,
                pb::CloneFileRequest {
                    src_ino,
                    src_fh,
                    dst_ino,
                    dst_fh,
                },
                |mut client, request| async move { client.clone_file(request).await },
            )
            .await?;
        convert_stat_with_gen(
            reply
                .stat
                .ok_or_else(|| Error::new(libc::EPROTO, "clone_file reply missing stat"))?,
        )
    }

    pub async fn async_access(&self, ino: u64, mask: i32) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.access(ino, mask as u32);
        }
        self.async_unary(
            RetryPolicy::ReadOnly,
            pb::AccessRequest {
                ino,
                mask: mask as u32,
            },
            |mut client, request| async move { client.access(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_getxattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.getxattr(ino, name);
        }
        let reply = self
            .async_unary_with(
                RetryPolicy::ReadOnly,
                || pb::XattrRequest {
                    ino,
                    name: name.to_vec(),
                },
                |mut client, request| async move { client.get_xattr(request).await },
            )
            .await?;
        Ok(reply.value)
    }

    pub async fn async_setxattr(
        &self,
        ino: u64,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.setxattr(ino, name, value, flags);
        }
        self.async_unary_with(
            RetryPolicy::Admission,
            || pb::XattrSetRequest {
                ino,
                name: name.to_vec(),
                value: value.to_vec(),
                flags,
            },
            |mut client, request| async move { client.set_xattr(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_listxattr(&self, ino: u64) -> Result<Vec<Vec<u8>>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.listxattr(ino);
        }
        let reply = self
            .async_unary(
                RetryPolicy::ReadOnly,
                pb::XattrRequest {
                    ino,
                    name: Vec::new(),
                },
                |mut client, request| async move { client.list_xattr(request).await },
            )
            .await?;
        Ok(reply.names)
    }

    pub async fn async_removexattr(&self, ino: u64, name: &[u8]) -> Result<()> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return ffi.removexattr(ino, name);
        }
        self.async_unary_with(
            RetryPolicy::Admission,
            || pb::XattrRequest {
                ino,
                name: name.to_vec(),
            },
            |mut client, request| async move { client.remove_xattr(request).await },
        )
        .await?;
        Ok(())
    }

    pub async fn async_status(&self) -> Result<pb::StatusReply> {
        if self.is_local_ffi() {
            return Ok(local_status_reply());
        }
        self.async_unary(
            RetryPolicy::ReadOnly,
            pb::StatusRequest {},
            |mut client, request| async move { client.status(request).await },
        )
        .await
    }

    /// Borrowed-slice `MetadataBatch` dispatch used by [`crate::AsyncMetaBatcher`]
    /// to avoid cloning `Vec<MetaOp>` or `pb::MetadataBatchRequest` on the happy
    /// path while keeping `&[MetaOp]` intact for `EAGAIN`/`EBUSY` retries and
    /// caller-side `E2BIG` binary splitting.
    pub(crate) async fn async_metadata_batch_slice(
        &self,
        ops: &[crate::MetaOp],
    ) -> Result<Vec<crate::MetaOutcome>> {
        self.async_metadata_batch_slice_with_gen(ops)
            .await
            .map(|items| items.into_iter().map(|(o, _)| o).collect())
    }

    pub(crate) async fn async_metadata_batch_slice_with_gen(
        &self,
        ops: &[crate::MetaOp],
    ) -> Result<Vec<(crate::MetaOutcome, u64)>> {
        if let FuseTransport::LocalFfi(ffi) = &self.transport {
            return Ok(exec_local_metadata_batch(ffi, ops));
        }
        let expected = ops.len();
        let mount = self.claim_mount();
        let reply = self
            .async_unary_with(
                RetryPolicy::Admission,
                || pb::MetadataBatchRequest {
                    ops: ops.iter().map(|op| op.to_pb(mount)).collect(),
                },
                |mut client, request| async move { client.metadata_batch(request).await },
            )
            .await?;
        decode_metadata_batch_reply_with_gen(expected, reply)
    }

    pub async fn async_metadata_batch(
        &self,
        ops: Vec<crate::MetaOp>,
    ) -> Result<Vec<crate::MetaOutcome>> {
        self.async_metadata_batch_slice(&ops).await
    }

    pub async fn async_claim(&self, ino: u64, exclusive: bool, mount: u64) -> Result<ClaimGrant> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        if self.is_local_ffi() {
            return Ok(ClaimGrant {
                epoch: 1,
                lease_seconds: 3600,
                granted: true,
                granted_flags: 1,
            });
        }
        let reply = self
            .async_unary(
                RetryPolicy::Claim,
                pb::ClaimRequest {
                    ino,
                    exclusive,
                    mount,
                },
                |mut client, request| async move { client.claim(request).await },
            )
            .await?;
        let grant = ClaimGrant {
            epoch: reply.epoch,
            lease_seconds: reply.lease_seconds,
            granted: reply.granted_flags & 1 != 0,
            granted_flags: reply.granted_flags,
        };
        if !grant.is_granted() {
            return Err(Error::new(
                libc::EBUSY,
                "claim denied: an intersecting root is already claimed",
            ));
        }
        if grant.lease_seconds == 0 {
            return Err(Error::new(libc::EPROTO, "claim reply has no lease"));
        }
        Ok(grant)
    }

    pub async fn async_claim_renew(
        &self,
        ino: u64,
        exclusive: bool,
        mount: u64,
        expected_epoch: u64,
    ) -> Result<ClaimGrant> {
        let grant = self.async_claim(ino, exclusive, mount).await?;
        if expected_epoch != 0 && grant.epoch != expected_epoch {
            return Err(Error::new(
                libc::ESTALE,
                "claim epoch changed; this mount is fenced",
            ));
        }
        Ok(grant)
    }

    pub async fn async_claim_release(&self, ino: u64, mount: u64) -> Result<()> {
        if ino == 0 || mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a positive inode and mount identity",
            ));
        }
        if self.is_local_ffi() {
            return Ok(());
        }
        self.async_unary(
            RetryPolicy::Claim,
            pb::ClaimReleaseRequest { ino, mount },
            |mut client, request| async move { client.claim_release(request).await },
        )
        .await?;
        Ok(())
    }
}

fn local_status_reply() -> pb::StatusReply {
    pb::StatusReply {
        errno: 0,
        message: String::new(),
        raw_http_io: false,
        raw_read_batch: false,
        raw_write_batch: false,
        generation: 1,
        extras_json: br#"{"local_server":true,"direct_bos":true,"metadata_only":true}"#.to_vec(),
    }
}

fn local_statfs_reply(
    ffi: &crate::local_ffi::LocalServerFfi,
    ino: u64,
) -> Result<pb::StatFsReply> {
    let st = ffi.statfs(ino)?;
    Ok(pb::StatFsReply {
        errno: 0,
        message: String::new(),
        blocks: st.blocks,
        bfree: st.bfree,
        bavail: st.bavail,
        files: st.files,
        ffree: st.ffree,
        bsize: st.bsize,
        namelen: st.namelen,
    })
}

fn err_outcome(e: Error) -> (crate::MetaOutcome, u64) {
    (
        crate::MetaOutcome {
            errno: e.code,
            message: e.message,
            stat: None,
            fh: 0,
            created: false,
        },
        0,
    )
}

fn exec_local_metadata_batch(
    ffi: &crate::local_ffi::LocalServerFfi,
    ops: &[crate::MetaOp],
) -> Vec<(crate::MetaOutcome, u64)> {
    let (def_uid, def_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut out = Vec::with_capacity(ops.len());
    let mut i = 0;
    while i < ops.len() {
        // Coalesce consecutive Close ops into a single `dtfs_local_close_batch` call.
        if matches!(ops[i], crate::MetaOp::Close { .. }) {
            let start = i;
            let mut fhs = Vec::new();
            while i < ops.len() {
                if let crate::MetaOp::Close { fh } = ops[i] {
                    fhs.push(fh);
                    i += 1;
                } else {
                    break;
                }
            }
            let res = ffi.close_batch(&fhs);
            for _ in start..i {
                match &res {
                    Ok(()) => out.push((crate::MetaOutcome::default(), 0)),
                    Err(e) => out.push(err_outcome(e.clone())),
                }
            }
            continue;
        }
        let item = match &ops[i] {
            crate::MetaOp::CreateOpen {
                parent,
                name,
                mode,
                flags,
                uid,
                gid,
            } => match ffi.create_open(*parent, name, *mode, *flags, *uid, *gid) {
                Ok((stat, gen, fh, created)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh,
                        created,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Mkdir {
                parent,
                name,
                mode,
                uid,
                gid,
            } => match ffi.mkdir(*parent, name, *mode, *uid, *gid) {
                Ok((stat, gen)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh: 0,
                        created: false,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Mknod {
                parent,
                name,
                mode,
                rdev,
                uid,
                gid,
            } => match ffi.mknod(
                *parent,
                name,
                *mode,
                *rdev as u32,
                uid.unwrap_or(def_uid),
                gid.unwrap_or(def_gid),
            ) {
                Ok((stat, gen)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh: 0,
                        created: false,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Symlink {
                parent,
                name,
                target,
                uid,
                gid,
            } => match ffi.symlink(
                *parent,
                name,
                target,
                uid.unwrap_or(def_uid),
                gid.unwrap_or(def_gid),
            ) {
                Ok((stat, gen)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh: 0,
                        created: false,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Unlink {
                parent,
                name,
                directory,
            } => match ffi.unlink(*parent, name, *directory) {
                Ok(()) => (crate::MetaOutcome::default(), 0),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Rename {
                old_parent,
                old_name,
                new_parent,
                new_name,
                flags,
            } => match ffi.rename(*old_parent, old_name, *new_parent, new_name, *flags) {
                Ok(()) => (crate::MetaOutcome::default(), 0),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Link {
                ino,
                new_parent,
                new_name,
            } => match ffi.link(*ino, *new_parent, new_name) {
                Ok((stat, gen)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh: 0,
                        created: false,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::SetAttr {
                ino,
                fh,
                valid,
                mode,
                uid,
                gid,
                size,
                atime_ns,
                mtime_ns,
            } => match ffi.setattr(
                *ino, *fh, *valid, *mode, *uid, *gid, *size, *atime_ns, *mtime_ns,
            ) {
                Ok((stat, gen)) => (
                    crate::MetaOutcome {
                        errno: 0,
                        message: String::new(),
                        stat: Some(stat),
                        fh: 0,
                        created: false,
                    },
                    gen,
                ),
                Err(e) => err_outcome(e),
            },
            crate::MetaOp::Close { .. } => unreachable!("handled above"),
        };
        out.push(item);
        i += 1;
    }
    out
}

async fn async_sleep_backoff(
    backoff: &mut Backoff,
    deadline: Instant,
    error: &Error,
    attempts: u32,
    started: Instant,
) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let delay = backoff.next_delay();
    crate::pressure_log("rpc-retry", || {
        format!(
            "errno={} attempt={} waited_ms={} next_delay_ms={}",
            error.code,
            attempts,
            started.elapsed().as_millis(),
            delay.as_millis()
        )
    });
    tokio::time::sleep(delay.min(deadline.saturating_duration_since(now))).await;
    Instant::now() < deadline
}

fn error_chain_matches(status: &Status, patterns: &[&str]) -> bool {
    let lower = status.message().to_ascii_lowercase();
    if patterns.iter().any(|p| lower.contains(p)) {
        return true;
    }
    let mut source = std::error::Error::source(status);
    while let Some(err) = source {
        let text = err.to_string().to_ascii_lowercase();
        if patterns.iter().any(|p| text.contains(p)) {
            return true;
        }
        source = err.source();
    }
    false
}

/// Detect client-side transport / HTTP/2 / `hyper` / `tower::Buffer` failures
/// that tonic 0.11 maps to `Code::Internal` (GOAWAY(NO_ERROR), protocol error,
/// missing response message) or `Code::Unknown` (TCP RST, broken pipe, EOF,
/// dead buffer worker). Server-returned `Code::Internal`/`Code::Unknown`
/// statuses carry `source() == None` and do not match these transport causes,
/// so they stay fatal `EIO` without replacing the channel.
fn is_client_transport_error(status: &Status) -> bool {
    if std::error::Error::source(status).is_some() {
        return true;
    }
    let msg = status.message();
    if status.code() == Code::Internal && msg == "Missing response message." {
        return true;
    }
    error_chain_matches(
        status,
        &[
            "h2 protocol error",
            "http2 error",
            "transport error",
            "buffer's worker closed",
            "connection reset",
            "broken pipe",
            "connection closed before message completed",
            "connection closed",
            "incomplete message",
            "channel closed",
            "unexpected eof",
            "goaway",
            "error reading a body from connection",
            "error writing a body to connection",
        ],
    )
}

fn is_connect_error(status: &Status) -> bool {
    error_chain_matches(
        status,
        &[
            "connection refused",
            "connect error",
            "error trying to connect",
            "dns error",
            "network is unreachable",
            "host is unreachable",
        ],
    )
}

fn is_dead_channel_unavailable(status: &Status) -> bool {
    std::error::Error::source(status).is_some()
        && error_chain_matches(
            status,
            &[
                "buffer's worker closed",
                "connection reset",
                "broken pipe",
                "connection closed",
                "keep-alive",
                "keepalive",
                "timed out",
                "ping",
                "goaway",
            ],
        )
}

fn failure_from_status(status: Status, policy: RetryPolicy) -> Failure {
    let code = status.code();
    let message = status.message().to_owned();
    let (error, transport, transient, force_replace) = match code {
        Code::Unauthenticated | Code::PermissionDenied => {
            (Error::new(libc::EACCES, message), false, false, false)
        }
        Code::NotFound => (Error::new(libc::ENOENT, message), false, false, false),
        Code::AlreadyExists => (Error::new(libc::EEXIST, message), false, false, false),
        Code::InvalidArgument => (Error::new(libc::EINVAL, message), false, false, false),
        Code::OutOfRange => (Error::new(libc::ERANGE, message), false, false, false),
        Code::Unimplemented => (Error::new(libc::ENOSYS, message), false, false, false),
        Code::FailedPrecondition | Code::Aborted => {
            (Error::new(libc::ESTALE, message), false, false, false)
        }
        Code::ResourceExhausted => {
            // Only HTTP/2 transport calm (e.g. ENHANCE_YOUR_CALM with a client
            // error source) is transient; permanent server/codec size limits
            // must not spin for 120s (P2-7).
            let calm = std::error::Error::source(&status).is_some()
                || error_chain_matches(&status, &["h2 protocol error", "enhance_your_calm"]);
            (Error::new(libc::EBUSY, message), false, calm, false)
        }
        Code::DeadlineExceeded | Code::Cancelled => {
            // P1-2: per-RPC deadline / cancellation is retryable for
            // idempotent callers, but must not cool down or tear down a
            // healthy shared HTTP/2 connection.
            (Error::new(libc::ETIMEDOUT, message), false, true, false)
        }
        Code::Unavailable => {
            let force = is_dead_channel_unavailable(&status);
            (Error::new(libc::EHOSTUNREACH, message), true, true, force)
        }
        Code::Internal | Code::Unknown => {
            if is_client_transport_error(&status) {
                let errno = if is_connect_error(&status) {
                    libc::EHOSTUNREACH
                } else {
                    libc::ECONNRESET
                };
                (Error::new(errno, message), true, true, true)
            } else {
                (Error::new(libc::EIO, message), false, false, false)
            }
        }
        _ => (Error::new(libc::EIO, message), false, false, false),
    };
    if transient && policy.retries_transport() {
        Failure::Retry {
            error,
            transport,
            force_replace,
        }
    } else {
        Failure::Fatal {
            error,
            transport,
            force_replace,
        }
    }
}

fn decode_metadata_batch_reply_with_gen(
    expected: usize,
    reply: pb::MetadataBatchReply,
) -> Result<Vec<(crate::MetaOutcome, u64)>> {
    if reply.results.len() != expected {
        return Err(Error::new(
            libc::EPROTO,
            format!(
                "metadata batch reply count mismatch: expected {expected}, got {}",
                reply.results.len()
            ),
        ));
    }
    let mut outcomes = Vec::with_capacity(reply.results.len());
    for item in reply.results {
        if !(0..=4095).contains(&item.errno) {
            return Err(Error::new(libc::EPROTO, "invalid errno in batch item"));
        }
        let (stat, server_gen) = match item.stat {
            Some(pb_stat) => {
                let (st, gen) = convert_stat_with_gen(pb_stat)?;
                (Some(st), gen)
            }
            None => (None, 0),
        };
        outcomes.push((
            crate::MetaOutcome {
                errno: item.errno,
                message: item.message,
                stat,
                fh: item.fh,
                created: item.created,
            },
            server_gen,
        ));
    }
    Ok(outcomes)
}

fn convert_stat_with_gen(stat: pb::Stat) -> Result<(FileStat, u64)> {
    let server_gen = stat.generation;
    Ok((convert_stat(stat)?, server_gen))
}

fn convert_stat(stat: pb::Stat) -> Result<FileStat> {
    let kind = match stat.kind {
        1 => "file",
        2 => "dir",
        3 => "symlink",
        4 => "fifo",
        5 => "socket",
        6 => "char",
        7 => "block",
        _ => return Err(Error::new(libc::EPROTO, "invalid stat kind")),
    };
    if stat.ino == 0 {
        return Err(Error::new(libc::EPROTO, "stat reply has no inode"));
    }
    Ok(FileStat {
        ino: stat.ino,
        kind: kind.to_owned(),
        size: stat.size,
        mode: stat.mode,
        uid: stat.uid,
        gid: stat.gid,
        nlink: stat.nlink,
        atime_ns: stat.atime_ns,
        mtime_ns: stat.mtime_ns,
        ctime_ns: stat.ctime_ns,
        blocks: None,
        rdev: stat.rdev as u32,
        xattr_hint: u8::try_from(stat.xattr_hint).unwrap_or(0),
    })
}

fn convert_entry(entry: pb::DirEntry) -> Result<Entry> {
    let name = dtfs_proto_types::dentry::encode(&entry.name)
        .map_err(|_| Error::new(libc::EPROTO, "invalid directory entry"))?
        .into_owned();
    let stat = entry
        .stat
        .ok_or_else(|| Error::new(libc::EPROTO, "directory entry missing stat"))?;
    Ok(Entry {
        name,
        stat: convert_stat(stat)?,
    })
}

fn convert_cookie_entry(entry: pb::ListCookieEntry) -> Result<CookieEntry> {
    let stat = entry
        .stat
        .ok_or_else(|| Error::new(libc::EPROTO, "list_cookie entry missing stat"))?;
    let (file_stat, generation) = convert_stat_with_gen(stat)?;
    Ok(CookieEntry {
        cookie: entry.cookie,
        name: entry.name,
        stat: file_stat,
        generation,
    })
}

/// Follow the frozen offset-cursor `List` protocol until the server answers
/// an empty page, keeping at most two pages of entries alive.
///
/// The server's cursor is the directory entry index (`ListRequest.offset`);
/// the client advances it by the length of every non-empty page. Failures are
/// explicit:
/// - a listing that would exceed `max_entries` returns `EOVERFLOW` (the old
///   behaviour was a silent truncation, which made large directories look
///   shorter than they are);
/// - two consecutive non-empty pages with identical names return `EPROTO`:
///   directory names are unique, so an identical page pair means the server
///   ignored the cursor (or the listing shifted backwards), and continuing
///   would emit duplicates until the entry bound tripped;
/// - a cursor that cannot advance any further returns `EOVERFLOW`.
///
/// `page_at` is one `List` RPC at the given entry offset; it is a closure so
/// the cursor discipline is unit-testable without a transport.
fn collect_listing<F>(max_entries: usize, mut page_at: F) -> Result<Vec<Entry>>
where
    F: FnMut(u64) -> Result<Vec<Entry>>,
{
    let mut entries: Vec<Entry> = Vec::new();
    // One-page lookahead: the previous non-empty page is only appended once
    // the next page proves the cursor advanced. Transient page memory stays
    // at one page beyond the accumulated result the caller asked for.
    let mut pending: Option<Vec<Entry>> = None;
    let mut offset = 0u64;
    let mut pages = 0usize;
    loop {
        let page = page_at(offset)?;
        if page.is_empty() {
            if let Some(previous) = pending.take() {
                entries.extend(previous);
            }
            return Ok(entries);
        }
        if let Some(previous) = &pending {
            if previous.len() == page.len()
                && previous
                    .iter()
                    .zip(&page)
                    .all(|(before, after)| before.name == after.name)
            {
                return Err(Error::new(
                    libc::EPROTO,
                    format!(
                        "directory listing cursor loop detected at offset {offset}: \
                         the server repeated the previous page"
                    ),
                ));
            }
        }
        let held = entries.len() + pending.as_ref().map_or(0, Vec::len);
        if page.len() > max_entries.saturating_sub(held) {
            return Err(Error::new(
                libc::EOVERFLOW,
                format!(
                    "directory listing exceeds the {max_entries}-entry client bound; \
                     refusing to truncate silently"
                ),
            ));
        }
        offset = offset
            .checked_add(page.len() as u64)
            .ok_or_else(|| Error::new(libc::EOVERFLOW, "directory listing offset overflow"))?;
        if let Some(previous) = pending.replace(page) {
            entries.extend(previous);
        }
        pages += 1;
        if pages > max_entries {
            // Every non-empty page contributes at least one entry, so this is
            // unreachable once the entry guard above is correct; it only
            // bounds the loop against arithmetic pathologies.
            return Err(Error::new(
                libc::EPROTO,
                "directory listing did not terminate",
            ));
        }
    }
}

#[cfg(test)]
mod pagination_tests {
    use super::*;

    fn entry(name: String) -> Entry {
        Entry {
            name,
            stat: FileStat {
                ino: 2,
                kind: "file".into(),
                size: 0,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                atime_ns: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                blocks: None,
                rdev: 0,
                xattr_hint: 0,
            },
        }
    }

    /// The offset-cursor walk is O(entries): every page is requested exactly
    /// once at its entry offset, nothing is re-scanned client-side, and the
    /// result is the concatenation of the pages. This is the only whole-
    /// directory path left in the client (readdir/prefetch); resolving one
    /// name never calls it (`Lookup` is a single RPC).
    #[test]
    fn pagination_is_linear_and_offsets_advance_exactly() {
        const TOTAL: usize = 100_000;
        const PAGE: usize = 1_000;
        let mut offsets = Vec::new();
        let entries = collect_listing(TOTAL, |offset| {
            offsets.push(offset);
            let start = offset as usize;
            let end = (start + PAGE).min(TOTAL);
            Ok((start..end)
                .map(|index| entry(format!("f{index:09}")))
                .collect())
        })
        .unwrap();
        assert_eq!(entries.len(), TOTAL);
        assert_eq!(
            offsets.len(),
            TOTAL / PAGE + 1,
            "one request per page plus the empty terminator"
        );
        assert!(
            offsets.windows(2).all(|pair| pair[1] - pair[0] == PAGE as u64),
            "each request must advance by exactly one page: {offsets:?}"
        );
        assert_eq!(*offsets.last().unwrap(), TOTAL as u64);
        assert_eq!(entries[0].name, "f000000000");
        assert_eq!(entries[TOTAL - 1].name, format!("f{:09}", TOTAL - 1));
    }

    /// A server that ignores the cursor is a loud EPROTO, never endless
    /// duplicate output.
    #[test]
    fn pagination_rejects_a_stuck_cursor() {
        let error = collect_listing(1_000, |_| Ok(vec![entry("same".into())])).unwrap_err();
        assert_eq!(error.code, libc::EPROTO, "{}", error.message);
    }

    /// The entry bound is enforced from page lengths before appending, so a
    /// listing the client refuses never materializes past its bound.
    #[test]
    fn pagination_enforces_the_entry_bound() {
        let error = collect_listing(10, |offset| {
            Ok((0..6)
                .map(|index| entry(format!("p{offset}-{index}")))
                .collect())
        })
        .unwrap_err();
        assert_eq!(error.code, libc::EOVERFLOW, "{}", error.message);
        // An empty listing is a clean zero-entry answer.
        assert!(collect_listing(10, |_| Ok(Vec::new())).unwrap().is_empty());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;

    #[derive(Debug)]
    struct SyntheticError(&'static str);

    impl std::fmt::Display for SyntheticError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for SyntheticError {}

    // P0-1: client-side transport / GOAWAY / RST / dead-Buffer statuses map to
    // retryable ECONNRESET/EHOSTUNREACH with transport=true and force_replace=true,
    // while server-returned Code::Internal / Code::Unknown without a transport
    // source stay fatal EIO without touching the channel.
    #[test]
    fn failure_from_status_distinguishes_transport_errors_from_server_errors() {
        // 1. HTTP/2 GOAWAY(NO_ERROR) mapped by tonic 0.11 to Code::Internal with source.
        let mut goaway = Status::internal(
            "h2 protocol error: http2 error: connection error received: not a result of an error",
        );
        goaway.set_source(Arc::new(SyntheticError("GOAWAY NO_ERROR")));
        match failure_from_status(goaway, RetryPolicy::ReadOnly) {
            Failure::Retry {
                error,
                transport,
                force_replace,
            } => {
                assert_eq!(error.code, libc::ECONNRESET);
                assert!(transport);
                assert!(force_replace);
            }
            other => panic!("GOAWAY on ReadOnly must retry with force_replace: {other:?}"),
        }

        // 2. TCP RST / broken pipe mapped by tonic 0.11 to Code::Unknown with source.
        let rst = Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection reset by peer",
        )));
        assert_eq!(rst.code(), Code::Unknown);
        match failure_from_status(rst, RetryPolicy::ReadOnly) {
            Failure::Retry {
                error,
                transport,
                force_replace,
            } => {
                assert_eq!(error.code, libc::ECONNRESET);
                assert!(transport);
                assert!(force_replace);
            }
            other => panic!("TCP RST on ReadOnly must retry: {other:?}"),
        }

        // 3. Dead tower::Buffer worker mapped to Code::Unknown with source.
        let dead_buf = Status::from_error(Box::new(SyntheticError(
            "buffer's worker closed unexpectedly",
        )));
        assert_eq!(dead_buf.code(), Code::Unknown);
        match failure_from_status(dead_buf, RetryPolicy::Admission) {
            Failure::Fatal {
                error,
                transport,
                force_replace,
            } => {
                // Non-idempotent mutation must NOT replay, MUST map to
                // ECONNRESET (not EIO), and MUST force-replace the dead slot.
                assert_eq!(error.code, libc::ECONNRESET);
                assert!(transport);
                assert!(force_replace);
            }
            other => panic!("dead Buffer on Admission must be Fatal+force_replace: {other:?}"),
        }

        // 4. Connect refused wrapped as Code::Unknown with source -> EHOSTUNREACH.
        let refused = Status::from_error(Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        match failure_from_status(refused, RetryPolicy::Claim) {
            Failure::Retry {
                error,
                transport,
                force_replace,
            } => {
                assert_eq!(error.code, libc::EHOSTUNREACH);
                assert!(transport);
                assert!(force_replace);
            }
            other => panic!("ConnectionRefused on Claim must retry: {other:?}"),
        }

        // 5. Tonic mid-response drop after headers (source == None, exact message).
        let missing = Status::new(Code::Internal, "Missing response message.");
        match failure_from_status(missing, RetryPolicy::ReadOnly) {
            Failure::Retry {
                error,
                transport,
                force_replace,
            } => {
                assert_eq!(error.code, libc::ECONNRESET);
                assert!(transport);
                assert!(force_replace);
            }
            other => panic!("Missing response message must retry: {other:?}"),
        }

        // 6. Server-returned Code::Internal / Code::Unknown without transport cause -> fatal EIO.
        for status in [
            Status::internal("database checksum mismatch"),
            Status::unknown("unexpected handler panic"),
        ] {
            match failure_from_status(status, RetryPolicy::ReadOnly) {
                Failure::Fatal {
                    error,
                    transport,
                    force_replace,
                } => {
                    assert_eq!(error.code, libc::EIO);
                    assert!(!transport);
                    assert!(!force_replace);
                }
                other => panic!("server Internal/Unknown must stay fatal EIO: {other:?}"),
            }
        }

        // 7. P1-2: DeadlineExceeded / Cancelled must NOT mark transport=true.
        for status in [
            Status::deadline_exceeded("rpc timed out"),
            Status::cancelled("Timeout expired"),
        ] {
            match failure_from_status(status, RetryPolicy::ReadOnly) {
                Failure::Retry {
                    error,
                    transport,
                    force_replace,
                } => {
                    assert_eq!(error.code, libc::ETIMEDOUT);
                    assert!(!transport, "per-RPC timeout must not tear down channel");
                    assert!(!force_replace);
                }
                other => panic!("DeadlineExceeded/Cancelled on ReadOnly must retry cleanly: {other:?}"),
            }
        }

        // 8. P2-7: Server/codec ResourceExhausted without client transport source must NOT retry.
        match failure_from_status(
            Status::resource_exhausted("decoded message length too large"),
            RetryPolicy::ReadOnly,
        ) {
            Failure::Fatal {
                error,
                transport,
                force_replace,
            } => {
                assert_eq!(error.code, libc::EBUSY);
                assert!(!transport);
                assert!(!force_replace);
            }
            other => panic!("permanent ResourceExhausted must not retry: {other:?}"),
        }
    }

    // P1-1: Generation-guarded slot replacement prevents concurrent replacement
    // storms, ignores stale reports, and replaces immediately on force_replace
    // even on a 1-connection pool.
    #[test]
    fn generation_guarded_replacement_prevents_storms_and_replaces_dead_slot_immediately() {
        let client = FuseClient::connect(
            "127.0.0.1:1",
            String::new(),
            1,
            16,
            Duration::from_secs(1),
        )
        .unwrap();
        let (_, gen0) = client.channel_for(0);
        assert_eq!(gen0, 1);

        // 16 concurrent threads report force_replace failure for gen 1:
        // slot 0 must be replaced ONCE (gen 1 -> 2), never 16 times, with
        // cooldown cleared so the retry dials immediately.
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let c = client.clone();
                let b = barrier.clone();
                std::thread::spawn(move || {
                    b.wait();
                    c.record_transport_failure(0, gen0, true);
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        let (_, gen1) = client.channel_for(0);
        assert_eq!(gen1, 2, "16 concurrent failures on gen 1 must replace exactly once");
        assert_eq!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire),
            0,
            "first force_replace of a healthy channel must allow immediate retry"
        );

        // Late stale reports from gen 1 must not stomp gen 2's state.
        client.record_transport_failure(0, gen0, false);
        client.record_transport_failure(0, gen0, true);
        assert_eq!(client.channel_for(0).1, 2);
        assert_eq!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire),
            0
        );

        // A second immediate failure on gen 2 (before any success) DOES apply
        // exponential cooldown and advances to gen 3.
        client.record_transport_failure(0, gen1, true);
        let (_, gen2) = client.channel_for(0);
        assert_eq!(gen2, 3);
        assert!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire)
                > 0,
            "repeated failure before success must cool down"
        );

        // Stale record_success(gen 1) must not clear gen 3's cooldown.
        client.record_success(0, gen0);
        assert!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire)
                > 0
        );

        // Current-generation success resets failures and cooldown cleanly.
        client.record_success(0, gen2);
        assert_eq!(
            client.test_grpc_inner().connections[0].failures.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire),
            0
        );
    }

    // P1-3: Cooling slots during a brief outage must NOT trigger permanent
    // scale-up to max_connections without genuine concurrency pressure.
    #[test]
    fn pick_and_reserve_does_not_scale_up_merely_because_slot_is_cooling() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let client = FuseClient::connect_with_handle(
            "127.0.0.1:1",
            String::new(),
            Duration::from_secs(1),
            4,
            32,
            rt.handle().clone(),
        )
        .unwrap();
        assert_eq!(client.active_connections(), 1);

        // Put slot 0 into cooldown.
        let (_, gen) = client.channel_for(0);
        client.record_transport_failure(0, gen, false);
        assert!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire)
                > 0
        );

        // Low-concurrency picks must stay on 1 active connection.
        for _ in 0..8 {
            let slot = client.pick_and_reserve();
            assert_eq!(slot, 0);
            client.release(slot);
        }
        assert_eq!(
            client.active_connections(),
            1,
            "brief cooldown must not permanently scale up idle client"
        );
    }

    // P2-6: Invalid bearer tokens must be rejected upfront at connect().
    #[test]
    fn connect_rejects_invalid_bearer_tokens_upfront() {
        for bad in ["bad\ntoken", "bad\rtoken", "bad\x00token"] {
            let err = FuseClient::connect(
                "127.0.0.1:1",
                bad.into(),
                1,
                4,
                Duration::from_secs(1),
            )
            .unwrap_err();
            assert_eq!(err.code, libc::EINVAL, "{bad:?}");
        }
    }

    // P2-4: Dropping a `FuseClient::connect` (owned Runtime) from inside a
    // Tokio worker thread must not panic.
    #[test]
    fn dropping_owned_runtime_client_inside_tokio_does_not_panic() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let client = FuseClient::connect(
            "127.0.0.1:1",
            String::new(),
            1,
            4,
            Duration::from_secs(1),
        )
        .unwrap();
        rt.block_on(async move {
            tokio::spawn(async move {
                drop(client);
            })
            .await
            .expect("dropping FuseClient on a Tokio worker must not panic");
        });
    }

    // Minimal real tonic server for wire-level hardening tests (GOAWAY /
    // restart recovery, P1-2 timeouts, P1-4 claim retries, P2-1 batch len,
    // P2-2 prefetch SlotGuard, P2-7 admin_rpc EBUSY, multi-UID _as headers).
    #[derive(Clone, Default)]
    struct WireMock {
        stat_calls: Arc<AtomicU32>,
        stat_sleep_ms: Arc<AtomicU64>,
        claim_unavailable: Arc<AtomicU32>,
        claim_calls: Arc<AtomicU32>,
        claim_release_unavailable: Arc<AtomicU32>,
        claim_release_calls: Arc<AtomicU32>,
        admin_calls: Arc<AtomicU32>,
        batch_eagain: Arc<AtomicU32>,
        batch_calls: Arc<AtomicU32>,
        short_batch_reply: Arc<AtomicBool>,
        prefetch_hang: Arc<AtomicBool>,
        observed_headers: Arc<Mutex<Vec<(Option<String>, Option<String>, Option<String>)>>>,
        observed_owners: Arc<Mutex<Vec<(u64, u64, bool)>>>,
    }

    fn dummy_stat(ino: u64) -> pb::Stat {
        pb::Stat {
            ino,
            kind: 1,
            size: 0,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            atime_ns: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            rdev: 0,
            generation: 0,
            xattr_hint: 0,
        }
    }

    #[tonic::async_trait]
    impl pb::fuse_server::Fuse for WireMock {
        async fn stat(
            &self,
            req: Request<pb::StatRequest>,
        ) -> std::result::Result<tonic::Response<pb::StatReply>, Status> {
            self.stat_calls.fetch_add(1, Ordering::AcqRel);
            let sleep_ms = self.stat_sleep_ms.load(Ordering::Acquire);
            if sleep_ms > 0 {
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
            }
            Ok(tonic::Response::new(pb::StatReply {
                errno: 0,
                message: String::new(),
                stat: Some(dummy_stat(req.into_inner().ino)),
            }))
        }

        async fn lookup(&self, _: Request<pb::LookupRequest>) -> std::result::Result<tonic::Response<pb::LookupReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn list(&self, _: Request<pb::ListRequest>) -> std::result::Result<tonic::Response<pb::ListReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn create_open(&self, _: Request<pb::CreateOpenRequest>) -> std::result::Result<tonic::Response<pb::CreateOpenReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn mkdir(&self, _: Request<pb::MkdirRequest>) -> std::result::Result<tonic::Response<pb::MkdirReply>, Status> { Err(Status::unimplemented("unused")) }

        async fn mknod(
            &self,
            req: Request<pb::MknodRequest>,
        ) -> std::result::Result<tonic::Response<pb::MknodReply>, Status> {
            let uid = req.metadata().get("x-dtfs-uid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let gid = req.metadata().get("x-dtfs-gid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let mount = req.metadata().get("x-dtfs-mount").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = req.into_inner();
            self.observed_headers.lock().unwrap().push((uid, gid, mount));
            self.observed_owners
                .lock()
                .unwrap()
                .push((body.uid, body.gid, body.set_owner));
            let mut st = dummy_stat(101);
            st.xattr_hint = 1;
            Ok(tonic::Response::new(pb::MknodReply {
                errno: 0,
                message: String::new(),
                stat: Some(st),
            }))
        }

        async fn symlink(
            &self,
            req: Request<pb::SymlinkRequest>,
        ) -> std::result::Result<tonic::Response<pb::SymlinkReply>, Status> {
            let uid = req.metadata().get("x-dtfs-uid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let gid = req.metadata().get("x-dtfs-gid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let mount = req.metadata().get("x-dtfs-mount").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body = req.into_inner();
            self.observed_headers.lock().unwrap().push((uid, gid, mount));
            self.observed_owners
                .lock()
                .unwrap()
                .push((body.uid, body.gid, body.set_owner));
            let mut st = dummy_stat(102);
            st.xattr_hint = 2;
            Ok(tonic::Response::new(pb::SymlinkReply {
                errno: 0,
                message: String::new(),
                stat: Some(st),
            }))
        }

        async fn readlink(&self, _: Request<pb::ReadlinkRequest>) -> std::result::Result<tonic::Response<pb::ReadlinkReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn open(&self, _: Request<pb::OpenRequest>) -> std::result::Result<tonic::Response<pb::OpenReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn close(&self, _: Request<pb::CloseRequest>) -> std::result::Result<tonic::Response<pb::CloseReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn truncate(&self, _: Request<pb::TruncateRequest>) -> std::result::Result<tonic::Response<pb::TruncateReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn set_attr(&self, _: Request<pb::SetAttrRequest>) -> std::result::Result<tonic::Response<pb::SetAttrReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn unlink(&self, _: Request<pb::UnlinkRequest>) -> std::result::Result<tonic::Response<pb::UnlinkReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn rename(&self, _: Request<pb::RenameRequest>) -> std::result::Result<tonic::Response<pb::RenameReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn link(&self, _: Request<pb::LinkRequest>) -> std::result::Result<tonic::Response<pb::LinkReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn flush(&self, _: Request<pb::FlushRequest>) -> std::result::Result<tonic::Response<pb::FlushReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn fsync(&self, _: Request<pb::FsyncRequest>) -> std::result::Result<tonic::Response<pb::FsyncReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn fallocate(&self, _: Request<pb::FallocateRequest>) -> std::result::Result<tonic::Response<pb::FallocateReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn lseek(&self, _: Request<pb::LseekRequest>) -> std::result::Result<tonic::Response<pb::LseekReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn access(&self, _: Request<pb::AccessRequest>) -> std::result::Result<tonic::Response<pb::AccessReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn stat_fs(&self, _: Request<pb::StatFsRequest>) -> std::result::Result<tonic::Response<pb::StatFsReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn get_xattr(&self, _: Request<pb::XattrRequest>) -> std::result::Result<tonic::Response<pb::XattrReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn set_xattr(&self, _: Request<pb::XattrSetRequest>) -> std::result::Result<tonic::Response<pb::XattrOpReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn list_xattr(&self, _: Request<pb::XattrRequest>) -> std::result::Result<tonic::Response<pb::XattrListReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn remove_xattr(&self, _: Request<pb::XattrRequest>) -> std::result::Result<tonic::Response<pb::XattrOpReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn get_acl(&self, _: Request<pb::AclRequest>) -> std::result::Result<tonic::Response<pb::AclReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn set_acl(&self, _: Request<pb::AclSetRequest>) -> std::result::Result<tonic::Response<pb::AclReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn snapshot_create(&self, _: Request<pb::SnapshotCreateRequest>) -> std::result::Result<tonic::Response<pb::SnapshotOpReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn snapshot_list(&self, _: Request<pb::SnapshotListRequest>) -> std::result::Result<tonic::Response<pb::SnapshotListReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn snapshot_delete(&self, _: Request<pb::SnapshotDeleteRequest>) -> std::result::Result<tonic::Response<pb::SnapshotOpReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn clone(&self, _: Request<pb::CloneRequest>) -> std::result::Result<tonic::Response<pb::CloneReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn status(&self, _: Request<pb::StatusRequest>) -> std::result::Result<tonic::Response<pb::StatusReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn who_am_i(&self, _: Request<pb::WhoAmIRequest>) -> std::result::Result<tonic::Response<pb::WhoAmIReply>, Status> { Err(Status::unimplemented("unused")) }

        async fn claim(
            &self,
            _: Request<pb::ClaimRequest>,
        ) -> std::result::Result<tonic::Response<pb::ClaimReply>, Status> {
            self.claim_calls.fetch_add(1, Ordering::AcqRel);
            if self
                .claim_unavailable
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(Status::unavailable("transient drop"));
            }
            Ok(tonic::Response::new(pb::ClaimReply {
                errno: 0,
                message: String::new(),
                epoch: 7,
                lease_seconds: 120,
                granted_flags: 1,
            }))
        }

        async fn claim_release(
            &self,
            _: Request<pb::ClaimReleaseRequest>,
        ) -> std::result::Result<tonic::Response<pb::ClaimReleaseReply>, Status> {
            self.claim_release_calls.fetch_add(1, Ordering::AcqRel);
            if self
                .claim_release_unavailable
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(Status::unavailable("transient drop"));
            }
            Ok(tonic::Response::new(pb::ClaimReleaseReply::default()))
        }

        async fn metadata_batch(
            &self,
            req: Request<pb::MetadataBatchRequest>,
        ) -> std::result::Result<tonic::Response<pb::MetadataBatchReply>, Status> {
            self.batch_calls.fetch_add(1, Ordering::AcqRel);
            if self
                .batch_eagain
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                return Ok(tonic::Response::new(pb::MetadataBatchReply {
                    errno: libc::EAGAIN,
                    message: "admission backpressure".into(),
                    results: Vec::new(),
                }));
            }
            let ops = req.into_inner().ops;
            let count = if self.short_batch_reply.load(Ordering::Acquire) {
                ops.len().saturating_sub(1)
            } else {
                ops.len()
            };
            let results = ops
                .into_iter()
                .take(count)
                .map(|op| match op.op {
                    Some(pb::metadata_op::Op::CreateOpen(req)) => {
                        let mut st = dummy_stat(501);
                        st.xattr_hint = 1;
                        pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(st),
                            fh: 88,
                            created: req.name == b"new_file",
                        }
                    }
                    Some(pb::metadata_op::Op::Symlink(req)) => {
                        self.observed_owners
                            .lock()
                            .unwrap()
                            .push((req.uid, req.gid, req.set_owner));
                        let mut st = dummy_stat(502);
                        st.xattr_hint = 1;
                        pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(st),
                            fh: 0,
                            created: false,
                        }
                    }
                    Some(pb::metadata_op::Op::Mknod(req)) => {
                        self.observed_owners
                            .lock()
                            .unwrap()
                            .push((req.uid, req.gid, req.set_owner));
                        let mut st = dummy_stat(503);
                        st.xattr_hint = 2;
                        pb::MetadataOpResult {
                            errno: 0,
                            message: String::new(),
                            stat: Some(st),
                            fh: 0,
                            created: false,
                        }
                    }
                    _ => pb::MetadataOpResult::default(),
                })
                .collect();
            Ok(tonic::Response::new(pb::MetadataBatchReply {
                errno: 0,
                message: String::new(),
                results,
            }))
        }

        async fn admin_rpc(
            &self,
            _: Request<pb::AdminRpcRequest>,
        ) -> std::result::Result<tonic::Response<pb::AdminRpcReply>, Status> {
            self.admin_calls.fetch_add(1, Ordering::AcqRel);
            Ok(tonic::Response::new(pb::AdminRpcReply {
                errno: libc::EBUSY,
                message: "checkpoint already in progress".into(),
                result_json: Vec::new(),
            }))
        }

        type MountPrefetchStream = std::pin::Pin<
            Box<
                dyn tokio_stream::Stream<Item = std::result::Result<pb::MountPrefetchItem, Status>>
                    + Send
                    + 'static,
            >,
        >;

        async fn mount_prefetch(
            &self,
            _: Request<pb::MountPrefetchRequest>,
        ) -> std::result::Result<tonic::Response<Self::MountPrefetchStream>, Status> {
            let hang = self.prefetch_hang.load(Ordering::Acquire);
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(pb::MountPrefetchItem {
                        item: Some(pb::mount_prefetch_item::Item::Dir(pb::PrefetchDir {
                            ino: 1,
                            generation: 0,
                            entries: Vec::new(),
                            truncated: false,
                        })),
                    }))
                    .await;
                if hang {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                } else {
                    let _ = tx
                        .send(Ok(pb::MountPrefetchItem {
                            item: Some(pb::mount_prefetch_item::Item::Stats(
                                pb::MountPrefetchStats::default(),
                            )),
                        }))
                        .await;
                }
            });
            Ok(tonic::Response::new(Box::pin(
                tokio_stream::wrappers::ReceiverStream::new(rx),
            )))
        }

        async fn tmpfile(
            &self,
            req: Request<pb::TmpfileRequest>,
        ) -> std::result::Result<tonic::Response<pb::CreateOpenReply>, Status> {
            let uid = req.metadata().get("x-dtfs-uid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let gid = req.metadata().get("x-dtfs-gid").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let mount = req.metadata().get("x-dtfs-mount").and_then(|v| v.to_str().ok()).map(str::to_owned);
            self.observed_headers.lock().unwrap().push((uid, gid, mount));
            Ok(tonic::Response::new(pb::CreateOpenReply {
                errno: 0,
                message: String::new(),
                stat: Some(dummy_stat(103)),
                fh: 9001,
                created: true,
            }))
        }

        async fn clone_file(&self, _: Request<pb::CloneFileRequest>) -> std::result::Result<tonic::Response<pb::StatReply>, Status> { Err(Status::unimplemented("unused")) }
        async fn list_cookie(&self, _: Request<pb::ListCookieRequest>) -> std::result::Result<tonic::Response<pb::ListCookieReply>, Status> { Err(Status::unimplemented("unused")) }
    }

    async fn spawn_wire_mock(
        mock: WireMock,
    ) -> (String, tokio::sync::oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(pb::fuse_server::FuseServer::new(mock))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                    let _ = rx.await;
                })
                .await;
        });
        (format!("127.0.0.1:{}", addr.port()), tx, handle)
    }

    // P0-1 + P1-1 end-to-end wire test: mid-flight server crash/restart drops
    // the active HTTP/2 stream (tonic 0.11 maps mid-flight drop / GOAWAY to
    // Code::Unknown or Code::Internal); client must classify it as retryable
    // ECONNRESET, force-replace the channel generation, and recover cleanly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_midflight_restart_recovers_and_replaces_channel() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let endpoint = format!("127.0.0.1:{}", addr.port());

        // Run server 1 on its own Tokio runtime so shutting it down actually
        // tears down all spawned hyper/h2 connection tasks and TCP sockets,
        // matching a real server process restart/crash.
        let rt1 = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mock1 = WireMock::default();
        let mock1_ref = mock1.clone();
        rt1.spawn(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let _ = tonic::transport::Server::builder()
                .add_service(pb::fuse_server::FuseServer::new(mock1))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        let client = FuseClient::connect_with_handle(
            &endpoint,
            "secret".into(),
            Duration::from_secs(3),
            1,
            16,
            tokio::runtime::Handle::current(),
        )
        .unwrap();

        // Warm the single HTTP/2 connection.
        assert_eq!(client.async_stat(7, false).await.unwrap().ino, 7);
        let (_, gen_before) = client.channel_for(0);

        // Hold the next stat inside server 1 so tearing down rt1 kills an
        // in-flight HTTP/2 stream (producing real tonic Code::Unknown/Internal).
        mock1_ref.stat_sleep_ms.store(5_000, Ordering::Release);
        let inflight_stat = {
            let c = client.clone();
            tokio::spawn(async move { c.async_stat(8, false).await })
        };

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while mock1_ref.stat_calls.load(Ordering::Acquire) < 2 {
            assert!(Instant::now() < wait_deadline, "stat(8) never reached server 1");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Kill server 1 runtime mid-flight (closes listener + active HTTP/2 stream).
        tokio::task::spawn_blocking(move || {
            rt1.shutdown_timeout(Duration::from_millis(20));
        })
        .await
        .unwrap();

        // Bind server 2 on the exact same port.
        let listener2 = loop {
            match TcpListener::bind(addr).await {
                Ok(l) => break l,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        };
        let mock2 = WireMock::default();
        let (shutdown_tx2, shutdown_rx2) = tokio::sync::oneshot::channel::<()>();
        let server2 = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(pb::fuse_server::FuseServer::new(mock2))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener2), async move {
                    let _ = shutdown_rx2.await;
                })
                .await;
        });

        // The in-flight ReadOnly stat MUST retry on the replaced channel and
        // succeed on server 2 (never returning fatal EIO!).
        assert_eq!(inflight_stat.await.unwrap().unwrap().ino, 8);
        assert_eq!(client.async_claim(3, true, 99).await.unwrap().epoch, 7);
        assert!(
            client.channel_for(0).1 > gen_before,
            "broken mid-flight HTTP/2 channel must be replaced"
        );

        let _ = shutdown_tx2.send(());
        server2.await.unwrap();
    }

    // P1-2, P1-4, P2-1, P2-2, P2-7, and multi-UID `_as` headers end-to-end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_hardening_invariants_and_multi_uid_headers() {
        let mock = WireMock::default();
        let (endpoint, shutdown, server) = spawn_wire_mock(mock.clone()).await;
        let client = FuseClient::connect_with_handle(
            &endpoint,
            "secret".into(),
            Duration::from_millis(200),
            1,
            8,
            tokio::runtime::Handle::current(),
        )
        .unwrap();

        // Warm up.
        assert_eq!(client.async_stat(1, false).await.unwrap().ino, 1);
        let (_, gen_initial) = client.channel_for(0);

        // P1-2: per-RPC timeout on a slow RPC (Admission policy, no retry)
        // must NOT cool down or tear down the shared HTTP/2 channel, even
        // after 3 consecutive slow RPCs.
        mock.stat_sleep_ms.store(500, Ordering::Release);
        for _ in 0..3 {
            let err = client
                .async_unary(
                    RetryPolicy::Admission,
                    pb::StatRequest {
                        ino: 1,
                        follow: false,
                    },
                    |mut c, r| async move { c.stat(r).await },
                )
                .await
                .unwrap_err();
            assert_eq!(err.code, libc::ETIMEDOUT);
        }
        mock.stat_sleep_ms.store(0, Ordering::Release);
        assert_eq!(
            client.channel_for(0).1,
            gen_initial,
            "per-RPC timeouts must not replace healthy shared channel"
        );
        assert_eq!(
            client.test_grpc_inner().connections[0].failures.load(Ordering::Acquire),
            0
        );
        assert_eq!(
            client.test_grpc_inner().connections[0]
                .cooldown_until_ns
                .load(Ordering::Acquire),
            0
        );
        assert_eq!(client.async_stat(2, false).await.unwrap().ino, 2);

        // P1-2: advisory mount_prefetch deadline expiry must NOT penalize or
        // replace the shared HTTP/2 channel.
        mock.prefetch_hang.store(true, Ordering::Release);
        let stop = AtomicBool::new(false);
        let err = client
            .async_mount_prefetch(
                pb::MountPrefetchRequest {
                    root: 1,
                    ..Default::default()
                },
                Instant::now() + Duration::from_millis(80),
                &stop,
                |_| {},
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, libc::ETIMEDOUT);
        assert_eq!(client.channel_for(0).1, gen_initial);
        assert_eq!(client.test_grpc_inner().connections[0].failures.load(Ordering::Acquire), 0);
        assert_eq!(client.test_grpc_inner().connections[0].inflight.load(Ordering::Acquire), 0);

        // P2-2: panic inside on_item must still release slot inflight via SlotGuard.
        mock.prefetch_hang.store(false, Ordering::Release);
        let panicked = tokio::spawn({
            let c = client.clone();
            async move {
                let stop = AtomicBool::new(false);
                let _ = c
                    .async_mount_prefetch(
                        pb::MountPrefetchRequest {
                            root: 1,
                            ..Default::default()
                        },
                        Instant::now() + Duration::from_secs(2),
                        &stop,
                        |_| panic!("on_item panic"),
                    )
                    .await;
            }
        })
        .await;
        assert!(panicked.is_err());
        assert_eq!(
            client.test_grpc_inner().connections[0].inflight.load(Ordering::Acquire),
            0,
            "mount_prefetch leaked slot inflight on panic"
        );

        // P2-1: metadata_batch and async_metadata_batch must fail with EPROTO
        // when reply.results.len() != ops.len().
        mock.short_batch_reply.store(true, Ordering::Release);
        let err = client
            .async_metadata_batch(vec![
                crate::MetaOp::Close { fh: 1 },
                crate::MetaOp::Close { fh: 2 },
            ])
            .await
            .unwrap_err();
        assert_eq!(err.code, libc::EPROTO, "{}", err.message);
        let err_sync = client
            .metadata_batch(vec![
                crate::MetaOp::Close { fh: 1 },
                crate::MetaOp::Close { fh: 2 },
            ])
            .unwrap_err();
        assert_eq!(err_sync.code, libc::EPROTO, "{}", err_sync.message);

        // P2-7: admin_rpc deterministic EBUSY returns on attempt 1 without retry spin.
        let started = Instant::now();
        let err = client
            .admin_rpc("snapshot_delete", &serde_json::json!({"name": "s1"}))
            .unwrap_err();
        assert_eq!(err.code, libc::EBUSY);
        assert_eq!(mock.admin_calls.load(Ordering::Acquire), 1);
        assert!(started.elapsed() < Duration::from_millis(500));

        // P1-4: claim and claim_release retry transient Unavailable errors and succeed.
        mock.claim_unavailable.store(1, Ordering::Release);
        let grant = client.async_claim(3, true, 77).await.unwrap();
        assert_eq!(grant.epoch, 7);
        assert_eq!(mock.claim_calls.load(Ordering::Acquire), 2);

        mock.claim_release_unavailable.store(1, Ordering::Release);
        client.async_claim_release(3, 77).await.unwrap();
        assert_eq!(mock.claim_release_calls.load(Ordering::Acquire), 2);

        // Multi-UID additive `_as` helpers attach x-dtfs-uid, x-dtfs-gid, and x-dtfs-mount
        // AND populate the Wave 3 proto body ownership fields (`uid`/`gid`/`set_owner`),
        // while `convert_stat` preserves `xattr_hint`.
        client.set_claim_mount(555);
        let mknod_stat = client
            .async_mknod_as(1, "fifo_name", libc::S_IFIFO | 0o644, 0, 1001, 2002)
            .await
            .unwrap();
        assert_eq!(mknod_stat.ino, 101);
        assert_eq!(mknod_stat.xattr_hint, 1);

        let sym_stat = client
            .async_symlink_as(1, b"link_name", "/target/path", 1003, 2004)
            .await
            .unwrap();
        assert_eq!(sym_stat.ino, 102);
        assert_eq!(sym_stat.xattr_hint, 2);

        let (tmp_stat, tmp_fh) = client
            .async_tmpfile_as(1, 0o600, 0o022, 1005, 2006)
            .await
            .unwrap();
        assert_eq!((tmp_stat.ino, tmp_fh), (103, 9001));
        assert_eq!(tmp_stat.xattr_hint, 0);
        assert_eq!(
            *mock.observed_headers.lock().unwrap(),
            vec![
                (Some("1001".into()), Some("2002".into()), Some("555".into())),
                (Some("1003".into()), Some("2004".into()), Some("555".into())),
                (Some("1005".into()), Some("2006".into()), Some("555".into())),
            ]
        );
        assert_eq!(
            *mock.observed_owners.lock().unwrap(),
            vec![(1001, 2002, true), (1003, 2004, true)]
        );

        // Wave 3 batched metadata wire roundtrip: `MetaOutcome.created`,
        // `FileStat.xattr_hint`, and `Symlink`/`Mknod` owner wire fields.
        mock.short_batch_reply.store(false, Ordering::Release);
        mock.observed_owners.lock().unwrap().clear();
        let outcomes = client
            .async_metadata_batch(vec![
                crate::MetaOp::CreateOpen {
                    parent: 1,
                    name: b"new_file".to_vec(),
                    mode: 0o644,
                    flags: 0,
                    uid: 10,
                    gid: 20,
                },
                crate::MetaOp::CreateOpen {
                    parent: 1,
                    name: b"existing_file".to_vec(),
                    mode: 0o644,
                    flags: 0,
                    uid: 10,
                    gid: 20,
                },
                crate::MetaOp::Symlink {
                    parent: 1,
                    name: b"sym_owned".to_vec(),
                    target: b"/dst".to_vec(),
                    uid: Some(2001),
                    gid: Some(2002),
                },
                crate::MetaOp::Mknod {
                    parent: 1,
                    name: b"nod_default".to_vec(),
                    mode: libc::S_IFIFO | 0o644,
                    rdev: 0,
                    uid: None,
                    gid: None,
                },
            ])
            .await
            .unwrap();
        assert_eq!(outcomes.len(), 4);
        assert!(outcomes[0].created);
        assert_eq!(outcomes[0].stat.as_ref().unwrap().xattr_hint, 1);
        assert!(!outcomes[1].created);
        assert_eq!(outcomes[2].stat.as_ref().unwrap().xattr_hint, 1);
        assert_eq!(outcomes[3].stat.as_ref().unwrap().xattr_hint, 2);
        assert_eq!(
            *mock.observed_owners.lock().unwrap(),
            vec![(2001, 2002, true), (0, 0, false)]
        );

        // End-to-end `AsyncMetaBatcher::new(Arc<FuseClient>, 4)` over the real tonic server.
        mock.observed_owners.lock().unwrap().clear();
        let async_batcher = crate::AsyncMetaBatcher::new(Arc::new(client.clone()), 4);
        assert_eq!(async_batcher.max_inflight(), 4);
        assert_eq!(async_batcher.max_items(), crate::MAX_BATCH_ITEMS);
        assert_eq!(async_batcher.max_bytes(), crate::MAX_BATCH_BYTES);
        let wire_outcomes = async_batcher
            .submit_many(vec![
                crate::MetaOp::CreateOpen {
                    parent: 1,
                    name: b"new_file".to_vec(),
                    mode: 0o644,
                    flags: 0,
                    uid: 10,
                    gid: 20,
                },
                crate::MetaOp::Symlink {
                    parent: 1,
                    name: b"sym_async".to_vec(),
                    target: b"/dst".to_vec(),
                    uid: Some(3001),
                    gid: Some(3002),
                },
            ])
            .await;
        assert_eq!(wire_outcomes.len(), 2);
        let co = wire_outcomes[0].as_ref().unwrap();
        assert_eq!(co.errno, 0);
        assert!(co.created);
        assert_eq!(co.stat.as_ref().unwrap().xattr_hint, 1);
        let sy = wire_outcomes[1].as_ref().unwrap();
        assert_eq!(sy.errno, 0);
        assert!(!sy.created);
        assert_eq!(sy.stat.as_ref().unwrap().xattr_hint, 1);
        assert_eq!(*mock.observed_owners.lock().unwrap(), vec![(3001, 3002, true)]);
        assert_eq!(async_batcher.batches_sent(), 1);
        assert_eq!(async_batcher.items_submitted(), 2);
        assert_eq!(async_batcher.items_coalesced(), 1);

        let _ = shutdown.send(());
        server.await.unwrap();
    }

    // Wave 4A: `Bearer` pre-parses and caches `x-dtfs-mount` inside `set_claim_mount`
    // so `Bearer::call` attaches it with zero string formatting/parsing per RPC.
    #[test]
    fn bearer_caches_claim_mount_header_across_updates_and_clears() {
        use tonic::service::Interceptor;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let client = FuseClient::connect_with_handle(
            "127.0.0.1:1",
            "tok-123".into(),
            Duration::from_secs(1),
            2,
            8,
            rt.handle().clone(),
        )
        .unwrap();

        let mut bearer = client.test_grpc_inner().bearer.clone();

        // Unclaimed (0): authorization is attached, x-dtfs-mount is absent, cache is None.
        assert!(client
            .test_grpc_inner()
            .claim_mount_header
            .read()
            .unwrap()
            .is_none());
        let req = bearer.call(Request::new(())).unwrap();
        assert_eq!(
            req.metadata().get("authorization").and_then(|v| v.to_str().ok()),
            Some("Bearer tok-123")
        );
        assert!(req.metadata().get("x-dtfs-mount").is_none());

        // Set mount id -> cached MetadataValue is pre-populated and reused across calls.
        client.set_claim_mount(4242);
        assert_eq!(client.claim_mount(), 4242);
        assert_eq!(
            client
                .test_grpc_inner()
                .claim_mount_header
                .read()
                .unwrap()
                .as_ref()
                .and_then(|v| v.to_str().ok()),
            Some("4242")
        );
        for _ in 0..4 {
            let req = bearer.call(Request::new(())).unwrap();
            assert_eq!(
                req.metadata().get("x-dtfs-mount").and_then(|v| v.to_str().ok()),
                Some("4242")
            );
        }

        // Updating mount id refreshes the cached header cleanly.
        client.set_claim_mount(999_999);
        assert_eq!(client.claim_mount(), 999_999);
        let req = bearer.call(Request::new(())).unwrap();
        assert_eq!(
            req.metadata().get("x-dtfs-mount").and_then(|v| v.to_str().ok()),
            Some("999999")
        );

        // Clearing back to 0 drops the cached header and omits x-dtfs-mount.
        client.set_claim_mount(0);
        assert_eq!(client.claim_mount(), 0);
        assert!(client
            .test_grpc_inner()
            .claim_mount_header
            .read()
            .unwrap()
            .is_none());
        let req = bearer.call(Request::new(())).unwrap();
        assert!(req.metadata().get("x-dtfs-mount").is_none());
    }

    // Wave 4A: `ON_DEMAND_INFLIGHT_PER_CONN = 2` keeps idle/low-concurrency
    // mounts at 1 HTTP/2 connection while scaling up immediately to 2..=4
    // connections under concurrent RPC load.
    #[test]
    fn on_demand_pool_expands_at_inflight_threshold_of_two() {
        assert_eq!(ON_DEMAND_INFLIGHT_PER_CONN, 2);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let client = FuseClient::connect_with_handle(
            "127.0.0.1:1",
            String::new(),
            Duration::from_secs(1),
            4,
            32,
            rt.handle().clone(),
        )
        .unwrap();
        assert_eq!(client.active_connections(), 1);

        // 1st and 2nd concurrent slots stay on connection 0.
        let s1 = client.pick_and_reserve();
        let s2 = client.pick_and_reserve();
        assert_eq!((s1, s2), (0, 0));
        assert_eq!(client.active_connections(), 1);

        // 3rd concurrent slot hits total_inflight (2) >= active (1) * 2 -> opens conn 1.
        let s3 = client.pick_and_reserve();
        assert_eq!(client.active_connections(), 2);
        assert_eq!(s3, 1);

        // 4th stays at 2 connections (conn 1 is least-loaded with load 1 vs conn 0's 2).
        let s4 = client.pick_and_reserve();
        assert_eq!(client.active_connections(), 2);
        assert_eq!(s4, 1);

        // 5th opens conn 2, 6th stays at 3, 7th opens conn 3 (max_connections = 4).
        let s5 = client.pick_and_reserve();
        assert_eq!(client.active_connections(), 3);
        assert_eq!(s5, 2);
        let s6 = client.pick_and_reserve();
        assert_eq!(client.active_connections(), 3);
        assert_eq!(s6, 2);
        let s7 = client.pick_and_reserve();
        assert_eq!(client.active_connections(), 4);
        assert_eq!(s7, 3);

        for slot in [s1, s2, s3, s4, s5, s6, s7] {
            client.release(slot);
        }
        for conn in &client.test_grpc_inner().connections {
            assert_eq!(conn.inflight.load(Ordering::Acquire), 0);
        }
    }

    // Wave 4A: `async_unary(RetryPolicy::Never, ..)` moves the request with 0
    // clones, `async_unary_with` requires no `Clone` bound, and
    // `async_metadata_batch_slice` encodes directly from `&[MetaOp]` while
    // preserving `EAGAIN` admission retries end-to-end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_unary_moves_without_cloning_and_batch_slice_retries_eagain() {
        struct CloneCountingStat {
            inner: pb::StatRequest,
            clones: Arc<AtomicUsize>,
        }
        impl Clone for CloneCountingStat {
            fn clone(&self) -> Self {
                self.clones.fetch_add(1, Ordering::AcqRel);
                Self {
                    inner: self.inner.clone(),
                    clones: Arc::clone(&self.clones),
                }
            }
        }
        struct NonCloneStat(pb::StatRequest);

        let mock = WireMock::default();
        let (endpoint, shutdown, server) = spawn_wire_mock(mock.clone()).await;
        let client = FuseClient::connect_with_handle(
            &endpoint,
            "secret".into(),
            Duration::from_secs(2),
            4,
            16,
            tokio::runtime::Handle::current(),
        )
        .unwrap();

        // RetryPolicy::Never moves `request` directly without calling `Clone::clone`.
        let clones = Arc::new(AtomicUsize::new(0));
        let reply = client
            .async_unary(
                RetryPolicy::Never,
                CloneCountingStat {
                    inner: pb::StatRequest {
                        ino: 42,
                        follow: false,
                    },
                    clones: Arc::clone(&clones),
                },
                |mut c, req| async move { c.stat(Request::new(req.into_inner().inner)).await },
            )
            .await
            .unwrap();
        assert_eq!(reply.stat.unwrap().ino, 42);
        assert_eq!(
            clones.load(Ordering::Acquire),
            0,
            "RetryPolicy::Never must move request without cloning"
        );

        // `async_unary_with` accepts a non-`Clone` request built per attempt.
        let reply = client
            .async_unary_with(
                RetryPolicy::ReadOnly,
                || {
                    NonCloneStat(pb::StatRequest {
                        ino: 43,
                        follow: false,
                    })
                },
                |mut c, req| async move { c.stat(Request::new(req.into_inner().0)).await },
            )
            .await
            .unwrap();
        assert_eq!(reply.stat.unwrap().ino, 43);

        // `async_metadata_batch_slice` encodes `&[MetaOp]` directly and retries EAGAIN.
        mock.batch_eagain.store(1, Ordering::Release);
        mock.batch_calls.store(0, Ordering::Release);
        let ops = vec![
            crate::MetaOp::CreateOpen {
                parent: 1,
                name: b"new_file".to_vec(),
                mode: 0o644,
                flags: 0,
                uid: 10,
                gid: 20,
            },
            crate::MetaOp::Symlink {
                parent: 1,
                name: b"sym_retry".to_vec(),
                target: b"/dst".to_vec(),
                uid: Some(1111),
                gid: Some(2222),
            },
        ];
        let outcomes = client.async_metadata_batch_slice(&ops).await.unwrap();
        assert_eq!(mock.batch_calls.load(Ordering::Acquire), 2);
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes[0].created);
        assert_eq!(outcomes[1].stat.as_ref().unwrap().ino, 502);

        // `with_default_inflight` uses cap = 4 over the real tonic server.
        let default_batcher = crate::AsyncMetaBatcher::with_default_inflight(Arc::new(client));
        assert_eq!(default_batcher.max_inflight(), crate::DEFAULT_ASYNC_MAX_INFLIGHT);
        assert_eq!(default_batcher.max_inflight(), 4);
        let res = default_batcher.submit(ops[0].clone()).await.unwrap();
        assert_eq!(res.errno, 0);
        assert!(res.created);

        let _ = shutdown.send(());
        server.await.unwrap();
    }
}
