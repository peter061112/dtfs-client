//! Mount-time exclusive claim client (A8 / DTFS_CLAIM opcode 33).
//!
//! The FUSE daemon claims its mount root before the mount becomes visible. A
//! second client claiming an intersecting root receives `EBUSY` from the
//! authority and the mount fails with that errno. Claim state lives in the
//! authority's memory only: no quorum, no persistence, server restart means
//! first-come-first-served (client-cache-exclusive.md §2).
use crate::retry::{is_transient, is_transport_retryable, Backoff};
use crate::{Client, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Condvar, Mutex,
};
use std::time::{Duration, Instant};

/// Metadata TTL granted by an exclusive claim (client design §2.3: entry/attr
/// TTL becomes the claim window, capped at 30 s).
pub const CLAIM_METADATA_TTL_CAP: Duration = Duration::from_secs(30);
/// Heartbeat interval from the same design (30 s), bounded by the lease.
pub const CLAIM_RENEW_INTERVAL: Duration = Duration::from_secs(30);

/// Wire reply of `claim` (client-cache-exclusive.md §2.2).
///
/// Frozen HTTP reply: `{epoch, lease_seconds, granted_flags}`. The aliases
/// keep the native DTF1 `{epoch, lease_secs, granted_flags}` and the earlier
/// documented `granted` boolean on the same client state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimGrant {
    pub epoch: u64,
    #[serde(default, alias = "lease_secs")]
    pub lease_seconds: u32,
    #[serde(default)]
    pub granted: bool,
    #[serde(default)]
    pub granted_flags: u32,
}

impl ClaimGrant {
    pub fn is_granted(&self) -> bool {
        self.granted || self.granted_flags & 1 != 0
    }
}

impl Client {
    /// Claim `ino` (the mount root) before mounting. `mount` is the
    /// client-generated per-mount nonzero identity the authority uses for
    /// idempotent renewal and release. A denied claim is an `EBUSY` mount
    /// failure, never a retryable state: another client owns an intersecting
    /// root until its lease expires (<=120 s).
    pub fn claim(&self, ino: u64, exclusive: bool, mount: u64) -> Result<ClaimGrant> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "claim requires a positive inode"));
        }
        if mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a nonzero mount identity",
            ));
        }
        let grant: ClaimGrant = self.decode(
            "claim",
            json!({"ino":ino,"exclusive":exclusive,"mount":mount}),
        )?;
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

    /// Release a claim during a clean unmount. The request carries the same
    /// per-mount identity as `claim`, so a repeated release is idempotent on
    /// the authority. Best effort: the authority also reclaims the claim when
    /// the lease expires.
    pub fn claim_release(&self, ino: u64, mount: u64) -> Result<()> {
        if ino == 0 {
            return Err(Error::new(libc::EINVAL, "claim requires a positive inode"));
        }
        if mount == 0 {
            return Err(Error::new(
                libc::EINVAL,
                "claim requires a nonzero mount identity",
            ));
        }
        self.rpc("claim_release", json!({"ino":ino,"mount":mount}))?;
        Ok(())
    }
}

/// Live claim status shared with the FUSE daemon. `degraded` means the lease
/// was fenced or expired unrenewed; the mount must fail subsequent operations
/// with ESTALE instead of serving stale cached state (client design §2.5).
#[derive(Clone)]
pub struct ClaimState(Arc<ClaimInner>);

struct ClaimInner {
    epoch: AtomicU64,
    ttl: Duration,
    degraded: AtomicBool,
}

impl ClaimState {
    pub fn new(epoch: u64, ttl: Duration) -> Self {
        Self(Arc::new(ClaimInner {
            epoch: AtomicU64::new(epoch),
            ttl: ttl.max(Duration::from_millis(1)),
            degraded: AtomicBool::new(false),
        }))
    }

    pub fn epoch(&self) -> u64 {
        self.0.epoch.load(Ordering::Acquire)
    }

    pub fn set_epoch(&self, epoch: u64) {
        self.0.epoch.store(epoch, Ordering::Release);
    }

    pub fn ttl(&self) -> Duration {
        self.0.ttl
    }

    pub fn degraded(&self) -> bool {
        self.0.degraded.load(Ordering::Acquire)
    }

    pub fn mark_degraded(&self) {
        self.0.degraded.store(true, Ordering::Release);
    }
}

/// Claim transport. The FUSE daemon uses the protobuf transport (the JSON RPC
/// transport is forbidden for FUSE metadata); the HTTP variant remains for
/// admin/CLI tools and legacy tests. Both share the same authority registry.
#[derive(Clone)]
pub enum ClaimEndpoint {
    Http(Client),
    Proto(Arc<crate::FuseClient>),
}

impl ClaimEndpoint {
    fn claim(&self, ino: u64, exclusive: bool, mount: u64) -> Result<ClaimGrant> {
        match self {
            Self::Http(client) => client.claim(ino, exclusive, mount),
            Self::Proto(client) => client.claim(ino, exclusive, mount),
        }
    }

    fn claim_release(&self, ino: u64, mount: u64) -> Result<()> {
        match self {
            Self::Http(client) => client.claim_release(ino, mount),
            Self::Proto(client) => client.claim_release(ino, mount),
        }
    }
}

impl From<&Client> for ClaimEndpoint {
    fn from(client: &Client) -> Self {
        Self::Http(client.clone())
    }
}

impl From<&Arc<crate::FuseClient>> for ClaimEndpoint {
    fn from(client: &Arc<crate::FuseClient>) -> Self {
        Self::Proto(client.clone())
    }
}

impl From<&crate::FuseClient> for ClaimEndpoint {
    fn from(client: &crate::FuseClient) -> Self {
        Self::Proto(Arc::new(client.clone()))
    }
}

/// One claimed lease and its renewal bookkeeping. Renewal re-sends `claim`;
/// the authority treats a repeat claim from the same mount identity as
/// idempotent and returns the original epoch (client design §2.2).
pub struct ClaimLease {
    client: ClaimEndpoint,
    ino: u64,
    mount: u64,
    exclusive: bool,
    epoch: u64,
    lease: Duration,
    last_ok: Instant,
}

impl std::fmt::Debug for ClaimLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimLease")
            .field("ino", &self.ino)
            .field("mount", &self.mount)
            .field("exclusive", &self.exclusive)
            .field("epoch", &self.epoch)
            .field("lease", &self.lease)
            .finish_non_exhaustive()
    }
}

impl ClaimLease {
    pub fn acquire(
        endpoint: impl Into<ClaimEndpoint>,
        ino: u64,
        exclusive: bool,
        mount: u64,
    ) -> Result<Self> {
        let client = endpoint.into();
        let started = Instant::now();
        let grant = client.claim(ino, exclusive, mount)?;
        // A3-26: subsequent Open/CreateOpen RPCs carry this mount so the
        // server leases the opened handles to it and reclaims them when the
        // claim lapses.
        if let ClaimEndpoint::Proto(proto) = &client {
            proto.set_claim_mount(mount);
        }
        Ok(Self {
            client,
            ino,
            mount,
            exclusive,
            epoch: grant.epoch,
            lease: Duration::from_secs(grant.lease_seconds as u64),
            last_ok: started,
        })
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// Per-mount identity sent with every claim/release request.
    pub fn mount_id(&self) -> u64 {
        self.mount
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// Non-zero metadata TTL derived from the lease (design §2.3: 30 s).
    pub fn metadata_ttl(&self) -> Duration {
        self.lease
            .min(CLAIM_METADATA_TTL_CAP)
            .max(Duration::from_millis(1))
    }

    /// Renew the claim lease.
    ///
    /// - Same epoch (`grant.epoch == self.epoch`): normal idempotent renewal.
    /// - Strictly newer epoch (`grant.epoch > self.epoch`): the authority
    ///   restarted and cleanly re-granted our exclusive claim (not an `EBUSY`
    ///   conflict); advance `self.epoch` so the mount self-heals instead of
    ///   bricking with `ESTALE`.
    /// - Regressed epoch (`grant.epoch < self.epoch`): fail closed with
    ///   `ESTALE` because a lower epoch cannot be a valid server-restart move.
    pub fn renew(&mut self) -> Result<()> {
        self.renew_at(Instant::now())
    }

    pub(crate) fn renew_at(&mut self, now: Instant) -> Result<()> {
        let grant = self.client.claim(self.ino, self.exclusive, self.mount)?;
        if grant.epoch < self.epoch {
            return Err(Error::new(
                libc::ESTALE,
                "claim epoch regressed; this mount is fenced",
            ));
        }
        if grant.epoch > self.epoch {
            self.epoch = grant.epoch;
        }
        if grant.lease_seconds > 0 {
            self.lease = Duration::from_secs(grant.lease_seconds as u64);
        }
        self.last_ok = now;
        Ok(())
    }

    /// True once the lease has gone unrenewed past its expiry.
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_ok) > self.lease
    }

    /// Remaining headroom until this lease expires.
    pub(crate) fn remaining(&self, now: Instant) -> Duration {
        self.lease
            .saturating_sub(now.saturating_duration_since(self.last_ok))
    }

    pub fn release(&self) -> Result<()> {
        self.client.claim_release(self.ino, self.mount)
    }
}

/// One claim-renewal outcome, classified once so the thread loop and tests
/// share the same rules.
#[derive(Debug)]
enum RenewalAction {
    Healthy,
    Retry(Error),
    Degrade(Error),
}

/// Classify one renewal result (A3-15). A denied claim (EBUSY) is a
/// deterministic fencing result, not pressure: [`Client::claim`] documents it
/// as never retryable and the authority only returns it for a real claim
/// conflict, so the mount degrades at once instead of accepting operations
/// for the rest of the lease. Transport pressure stays retryable until the
/// local lease expires; every other error fences the mount.
fn classify_renewal(result: &Result<()>, expired: bool) -> RenewalAction {
    match result {
        Ok(()) => RenewalAction::Healthy,
        Err(error) if error.code == libc::EBUSY => RenewalAction::Degrade(error.clone()),
        Err(error) if is_transient(error) || is_transport_retryable(error) => {
            if expired {
                RenewalAction::Degrade(error.clone())
            } else {
                RenewalAction::Retry(error.clone())
            }
        }
        Err(error) => RenewalAction::Degrade(error.clone()),
    }
}

/// Renewal thread for a mounted claim. Dropping the guard only stops the
/// thread; a clean unmount calls [`ClaimGuard::finish`] to also release the
/// claim before the authority's lease expiry.
pub struct ClaimGuard {
    lease: Arc<Mutex<ClaimLease>>,
    state: ClaimState,
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ClaimGuard {
    pub fn start(lease: ClaimLease) -> Result<Self> {
        let state = ClaimState::new(lease.epoch(), lease.metadata_ttl());
        let mut interval = CLAIM_RENEW_INTERVAL
            .min(lease.lease() / 4)
            .max(Duration::from_secs(1));
        let lease = Arc::new(Mutex::new(lease));
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_lease = lease.clone();
        let thread_state = state.clone();
        let thread_stop = stop.clone();
        let thread_wake = wake.clone();
        let thread = std::thread::Builder::new()
            .name("dtfs-claim".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut logged_retry = false;
                let mut next_sleep = interval;
                let mut retry_backoff =
                    Backoff::new(Duration::from_millis(250), Duration::from_secs(1));
                loop {
                    if wait_stop(&thread_wake, &thread_stop, next_sleep) {
                        break;
                    }
                    let pre_rpc = Instant::now();
                    let mut lease = match thread_lease.lock() {
                        Ok(lease) => lease,
                        Err(_) => {
                            thread_state.mark_degraded();
                            break;
                        }
                    };
                    let renewal = lease.renew_at(pre_rpc);
                    let post_rpc = Instant::now();
                    let expired = lease.expired(post_rpc);
                    let remaining = lease.remaining(post_rpc);
                    let renewed_epoch = lease.epoch();
                    let renewed_interval = CLAIM_RENEW_INTERVAL
                        .min(lease.lease() / 4)
                        .max(Duration::from_secs(1));
                    let action = classify_renewal(&renewal, expired);
                    drop(lease);
                    match action {
                        RenewalAction::Healthy => {
                            let prev_epoch = thread_state.epoch();
                            if renewed_epoch != prev_epoch {
                                thread_state.set_epoch(renewed_epoch);
                                eprintln!(
                                    "dtfs-client: claim epoch moved {prev_epoch} -> {renewed_epoch} \
                                     (server restart / clean re-claim); keeping mount healthy"
                                );
                            }
                            logged_retry = false;
                            retry_backoff.reset();
                            interval = renewed_interval;
                            next_sleep = interval;
                        }
                        RenewalAction::Retry(error) => {
                            // Transport pressure: keep retrying with short
                            // backoff (no double sleep) until the lease itself
                            // expires (bounded by the lease and logged once per
                            // failure streak).
                            if !logged_retry {
                                eprintln!(
                                    "dtfs-client: claim renewal failed (errno {}): {}; retrying within the lease",
                                    error.code, error.message
                                );
                                logged_retry = true;
                            }
                            let delay = retry_backoff.next_delay().min(interval);
                            next_sleep = if remaining.is_zero() {
                                Duration::from_millis(50)
                            } else {
                                delay.min(remaining).max(Duration::from_millis(50))
                            };
                        }
                        RenewalAction::Degrade(error) => {
                            // A3-15: a denied claim (EBUSY) lands here even
                            // while the local lease is still valid — the
                            // authority has fenced this mount and every
                            // further operation must fail ESTALE.
                            eprintln!(
                                "dtfs-client: claim lost (errno {}): {}; mount is degraded",
                                error.code, error.message
                            );
                            thread_state.mark_degraded();
                            break;
                        }
                    }
                }
            })
            .map_err(|e| Error::new(libc::EAGAIN, e.to_string()))?;
        Ok(Self {
            lease,
            state,
            stop,
            wake,
            thread: Some(thread),
        })
    }

    pub fn state(&self) -> ClaimState {
        self.state.clone()
    }

    /// Stop renewing and release the claim (clean unmount). The authority also
    /// reclaims the claim when the lease expires if this fails.
    pub fn finish(mut self) -> Result<()> {
        self.halt();
        match self.lease.lock() {
            Ok(lease) => lease.release(),
            Err(_) => Err(Error::new(libc::EIO, "claim lock poisoned")),
        }
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(mut flag) = self.wake.0.lock() {
            *flag = true;
            self.wake.1.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ClaimGuard {
    fn drop(&mut self) {
        self.halt();
    }
}

fn wait_stop(wake: &Arc<(Mutex<bool>, Condvar)>, stop: &AtomicBool, timeout: Duration) -> bool {
    if stop.load(Ordering::Acquire) || timeout.is_zero() {
        return stop.load(Ordering::Acquire);
    }
    let Ok(flag) = wake.0.lock() else { return true };
    let _ = wake.1.wait_timeout_while(flag, timeout, |stop| !*stop);
    stop.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn lease(epoch: u64, lease: Duration, last_ok: Instant) -> ClaimLease {
        ClaimLease {
            client: ClaimEndpoint::Http(Client::new(Config::default()).unwrap()),
            ino: 7,
            mount: 0x0BAD_CAFE_1234_5678,
            exclusive: true,
            epoch,
            lease,
            last_ok,
        }
    }

    #[test]
    fn metadata_ttl_is_nonzero_and_capped_by_the_lease() {
        let now = Instant::now();
        assert_eq!(
            lease(1, Duration::from_secs(120), now).metadata_ttl(),
            Duration::from_secs(30)
        );
        assert_eq!(
            lease(1, Duration::from_secs(8), now).metadata_ttl(),
            Duration::from_secs(8)
        );
        assert_eq!(
            lease(1, Duration::from_secs(1), now).metadata_ttl(),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn lease_expires_only_after_its_window() {
        let now = Instant::now();
        let lease = lease(3, Duration::from_secs(10), now);
        assert!(!lease.expired(now + Duration::from_secs(9)));
        assert!(!lease.expired(now + Duration::from_secs(10)));
        assert!(lease.expired(now + Duration::from_secs(11)));
    }

    #[test]
    fn claim_state_starts_healthy_and_degrades_once() {
        let state = ClaimState::new(9, Duration::from_secs(30));
        assert_eq!(state.epoch(), 9);
        assert!(!state.degraded());
        state.mark_degraded();
        assert!(state.degraded());
        assert_eq!(
            ClaimState::new(1, Duration::ZERO).ttl(),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn grant_accepts_both_documented_and_native_shapes() {
        let documented: ClaimGrant =
            serde_json::from_str(r#"{"epoch":3,"lease_seconds":120,"granted":true}"#).unwrap();
        assert!(documented.is_granted());
        assert_eq!(documented.lease_seconds, 120);
        let native: ClaimGrant =
            serde_json::from_str(r#"{"epoch":4,"lease_secs":120,"granted_flags":1}"#).unwrap();
        assert!(native.is_granted());
        assert_eq!(native.lease_seconds, 120);
        let denied: ClaimGrant =
            serde_json::from_str(r#"{"epoch":0,"lease_secs":0,"granted_flags":0}"#).unwrap();
        assert!(!denied.is_granted());
    }

    #[test]
    fn claim_identities_must_be_nonzero() {
        let client = Client::new(Config::default()).unwrap();
        assert_eq!(client.claim(0, true, 7).unwrap_err().code, libc::EINVAL);
        assert_eq!(client.claim(7, true, 0).unwrap_err().code, libc::EINVAL);
        assert_eq!(client.claim_release(0, 7).unwrap_err().code, libc::EINVAL);
        assert_eq!(client.claim_release(7, 0).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn lease_carries_the_mount_identity() {
        let lease = lease(3, Duration::from_secs(120), Instant::now());
        assert_eq!(lease.mount_id(), 0x0BAD_CAFE_1234_5678);
    }

    // A3-15: a denied claim (EBUSY) is a final fencing result even while the
    // local lease is still valid; transport pressure is retried only until
    // the lease expires.
    #[test]
    fn denied_claim_degrades_a_renewal_immediately() {
        assert!(matches!(
            classify_renewal(&Ok(()), false),
            RenewalAction::Healthy
        ));
        assert!(matches!(
            classify_renewal(&Err(Error::new(libc::EBUSY, "intersecting claim")), false),
            RenewalAction::Degrade(error) if error.code == libc::EBUSY
        ));
        assert!(matches!(
            classify_renewal(&Err(Error::new(libc::EBUSY, "intersecting claim")), true),
            RenewalAction::Degrade(_)
        ));
        for code in [
            libc::ETIMEDOUT,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EAGAIN,
            libc::EWOULDBLOCK,
            libc::EINTR,
            libc::ECONNRESET,
            libc::ECONNREFUSED,
            libc::EPIPE,
            libc::ENOTCONN,
        ] {
            assert!(
                matches!(
                    classify_renewal(&Err(Error::new(code, "pressure")), false),
                    RenewalAction::Retry(_)
                ),
                "errno {code} must retry inside the lease"
            );
            assert!(
                matches!(
                    classify_renewal(&Err(Error::new(code, "pressure")), true),
                    RenewalAction::Degrade(_)
                ),
                "errno {code} must degrade at lease expiry"
            );
        }
        for code in [libc::ESTALE, libc::EACCES, libc::EIO] {
            assert!(
                matches!(
                    classify_renewal(&Err(Error::new(code, "fatal")), false),
                    RenewalAction::Degrade(_)
                ),
                "errno {code}"
            );
        }
    }

    // P1-4: transient renewal failure must retry quickly without double-sleeping
    // (1s + interval) and keep the mount healthy once the server responds.
    #[test]
    fn claim_guard_recovers_from_transient_failure_without_double_sleep() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_server = seen.clone();
        let retry_gap = Arc::new(Mutex::new(None::<Duration>));
        let retry_gap_server = retry_gap.clone();
        let server = std::thread::spawn(move || {
            let mut failed_at: Option<Instant> = None;
            for step in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    if stream.read_exact(&mut b).is_err() {
                        break;
                    }
                    head.push(b[0]);
                }
                let head_str = String::from_utf8_lossy(&head);
                let len: usize = head_str
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = stream.read_exact(&mut body);
                seen_server.fetch_add(1, Ordering::AcqRel);
                match step {
                    0 => {
                        // Lease = 12s => normal renewal interval = 3s.
                        let resp = r#"{"ok":true,"result":{"epoch":5,"lease_seconds":12,"granted_flags":1}}"#;
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        )
                        .unwrap();
                    }
                    1 => {
                        // First renewal fails transiently with EOF/reset.
                        failed_at = Some(Instant::now());
                        drop(stream);
                    }
                    _ => {
                        if let Some(at) = failed_at {
                            *retry_gap_server.lock().unwrap() = Some(at.elapsed());
                        }
                        let resp = r#"{"ok":true,"result":{"epoch":5,"lease_seconds":12,"granted_flags":1}}"#;
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        )
                        .unwrap();
                    }
                }
            }
        });

        let client = Client::new(Config {
            endpoints: vec![format!("http://{addr}")],
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap();
        let lease = ClaimLease::acquire(&client, 7, true, 0xCAFE).unwrap();
        let guard = ClaimGuard::start(lease).unwrap();
        let state = guard.state();
        let deadline = Instant::now() + Duration::from_secs(6);
        while seen.load(Ordering::Acquire) < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(seen.load(Ordering::Acquire), 3, "retry did not run");
        assert!(
            !state.degraded(),
            "transient renewal failure must recover without degrading the mount"
        );
        let gap = retry_gap
            .lock()
            .unwrap()
            .expect("retry timestamp recorded");
        // Interval is 3s; old double-sleep waited 1s + 3s = 4s. Short backoff
        // retries in ~250ms, strictly under 1.5s.
        assert!(
            gap < Duration::from_millis(1500),
            "claim renewal double-slept after failure: gap={gap:?}"
        );
        drop(guard);
        server.join().unwrap();
    }

    // P1-4: lease expiry check must use post-RPC timestamp, not pre-RPC `now`.
    #[test]
    fn claim_guard_degrades_when_slow_failed_rpc_crosses_lease_expiry() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for step in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    if stream.read_exact(&mut b).is_err() {
                        break;
                    }
                    head.push(b[0]);
                }
                let head_str = String::from_utf8_lossy(&head);
                let len: usize = head_str
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = stream.read_exact(&mut body);
                if step == 0 {
                    // Lease = 2s => first renewal starts at ~1s (pre-RPC unexpired).
                    let resp = r#"{"ok":true,"result":{"epoch":8,"lease_seconds":2,"granted_flags":1}}"#;
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                        resp.len()
                    )
                    .unwrap();
                } else {
                    // Stall past lease expiry (1.3s > remaining 1s), then drop.
                    std::thread::sleep(Duration::from_millis(1300));
                    drop(stream);
                }
            }
        });

        let client = Client::new(Config {
            endpoints: vec![format!("http://{addr}")],
            timeout: Duration::from_secs(3),
            ..Config::default()
        })
        .unwrap();
        let lease = ClaimLease::acquire(&client, 7, true, 0xBEEF).unwrap();
        let guard = ClaimGuard::start(lease).unwrap();
        let state = guard.state();
        let deadline = Instant::now() + Duration::from_secs(4);
        while !state.degraded() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            state.degraded(),
            "post-RPC expiry must immediately degrade the mount"
        );
        drop(guard);
        server.join().unwrap();
    }

    #[test]
    fn claim_guard_advances_epoch_on_server_restart_and_degrades_only_on_ebusy_conflict() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;

        // Part 1: Server restarts and cleanly re-grants a strictly higher epoch (5 -> 12).
        // ClaimGuard MUST advance `state.epoch()` to 12 and stay healthy (`!state.degraded()`).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_srv = seen.clone();
        let server = std::thread::spawn(move || {
            for step in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut b = [0u8; 1];
                    if stream.read_exact(&mut b).is_err() {
                        break;
                    }
                    head.push(b[0]);
                }
                let head_str = String::from_utf8_lossy(&head);
                let len: usize = head_str
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.trim().parse().ok())
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; len];
                let _ = stream.read_exact(&mut body);
                seen_srv.fetch_add(1, Ordering::AcqRel);
                let resp = match step {
                    0 => r#"{"ok":true,"result":{"epoch":5,"lease_seconds":4,"granted_flags":1}}"#,
                    // Server restarted cleanly: strictly higher epoch 12 granted to same mount.
                    1 => r#"{"ok":true,"result":{"epoch":12,"lease_seconds":4,"granted_flags":1}}"#,
                    // Subsequent renewal at epoch 12 fails with genuine EBUSY conflict.
                    _ => r#"{"ok":false,"error":{"code":16,"message":"intersecting claim"}}"#,
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                    resp.len()
                )
                .unwrap();
            }
        });

        let client = Client::new(Config {
            endpoints: vec![format!("http://{addr}")],
            timeout: Duration::from_secs(2),
            ..Config::default()
        })
        .unwrap();
        let lease = ClaimLease::acquire(&client, 7, true, 0xABCD).unwrap();
        assert_eq!(lease.epoch(), 5);
        let guard = ClaimGuard::start(lease).unwrap();
        let state = guard.state();

        // Wait for step 1 (server-restart epoch move 5 -> 12) and assert mount stays healthy.
        let deadline = Instant::now() + Duration::from_secs(4);
        while state.epoch() != 12 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            state.epoch(),
            12,
            "ClaimGuard must advance epoch cleanly on server restart"
        );
        assert!(
            !state.degraded(),
            "clean server-restart epoch advance must NOT degrade the mount"
        );

        // Wait for step 2 (genuine EBUSY conflict) and assert mount degrades immediately.
        let deadline = Instant::now() + Duration::from_secs(4);
        while !state.degraded() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            state.degraded(),
            "genuine EBUSY conflict must immediately degrade the mount"
        );
        assert_eq!(state.epoch(), 12);
        assert_eq!(seen.load(Ordering::Acquire), 3);
        drop(guard);
        server.join().unwrap();
    }
}
