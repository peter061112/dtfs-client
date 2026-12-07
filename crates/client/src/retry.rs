//! Backpressure classification shared by the transport and the FUSE writeback
//! queue (implementation-roadmap C11).
//!
//! `EAGAIN`/`EBUSY` are retryable capacity signals: a client must never turn
//! them into EIO. `ENOSPC` and `EIO`/`ESTALE` stay explicit failures. Transport
//! deadlines and unreachable-server errors are retried inside writeback, which
//! already accepted the write locally; the retry is content-idempotent because
//! it rewrites the same offset with the same bytes.
use crate::Error;
use std::time::Duration;

/// Errors that represent transient pressure rather than a data or identity
/// failure. Callers retry with [`Backoff`] and must not translate these into
/// EIO.
pub fn is_transient(error: &Error) -> bool {
    error.code == libc::EWOULDBLOCK
        || matches!(
            error.code,
            libc::EAGAIN
                | libc::EBUSY
                | libc::EINTR
                | libc::ETIMEDOUT
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ECONNRESET
                | libc::ECONNREFUSED
                | libc::EPIPE
                | libc::ENOTCONN
        )
}

/// Errors that permanently invalidate a claim or mount session.
pub fn is_fencing(error: &Error) -> bool {
    matches!(error.code, libc::ESTALE | libc::EACCES)
}

/// Transport-level failures: the socket died or never formed (peer RST, idle
/// connection pruner, LB/NAT cut, refused connect). These say nothing about
/// the operation's effect: whether a resend is safe is the caller's decision.
///
/// Mirrors the kernel client's `dtfs_transport_retryable()` (2026-11-19 B12)
/// so both transports classify the same errno set. Only side-effect-free
/// operations may reconnect and resend on these; the kernel's
/// `dtfs_rpc_transport_retry_safe()` and this crate's [`crate::is_idempotent_rpc`]
/// carry the safe-op lists. The server does not dedupe request ids, so a
/// mutation resent after an ambiguous failure can double-apply.
pub fn is_transport_retryable(error: &Error) -> bool {
    matches!(
        error.code,
        libc::ECONNRESET
            | libc::EPIPE
            | libc::ETIMEDOUT
            | libc::ENOTCONN
            | libc::EHOSTUNREACH
            | libc::ENETUNREACH
            | libc::ECONNREFUSED
    )
}

/// Exponential backoff with bounded delay and optional +/-20% jitter.
///
/// Starts at `base` (default 1 ms: metadata admission retries and read
/// pressure must not cost a 10 ms tail), doubles per consecutive failure up to
/// `max` (default 1 s). A successful send resets the sequence.
#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    current: Duration,
    jitter_percent: u32,
    seed: u64,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(Duration::from_millis(1), Duration::from_secs(1))
    }
}

impl Backoff {
    /// Jittered backoff; the default is 1 ms -> 1 s, +/-20%.
    pub fn new(base: Duration, max: Duration) -> Self {
        Self::with_jitter(base, max, 20)
    }

    /// Deterministic backoff for tests and deadline-sensitive callers.
    pub fn deterministic(base: Duration, max: Duration) -> Self {
        Self::with_jitter(base, max, 0)
    }

    fn with_jitter(base: Duration, max: Duration, jitter_percent: u32) -> Self {
        let base = base.max(Duration::from_millis(1));
        let max = max.max(base);
        let local = 0u8;
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            ^ (std::process::id() as u64) << 32
            ^ (&local as *const u8 as u64);
        Self {
            base,
            max,
            current: Duration::ZERO,
            jitter_percent: jitter_percent.min(100),
            seed: seed | 1,
        }
    }

    /// Next delay: `base * 2^failures`, capped at `max`, then jittered.
    pub fn next_delay(&mut self) -> Duration {
        if self.current.is_zero() {
            self.current = self.base;
        } else {
            self.current = self.current.saturating_mul(2).min(self.max);
        }
        if self.jitter_percent == 0 {
            return self.current;
        }
        let nanos = self.current.as_nanos() as u64;
        let span = nanos / 100 * self.jitter_percent as u64;
        let random = self.next_random();
        let delta = if span == 0 {
            0
        } else {
            (random % (2 * span + 1)) as i128 - span as i128
        };
        let jittered = (nanos as i128 + delta).clamp(1, u64::MAX as i128) as u64;
        Duration::from_nanos(jittered)
    }

    /// Reset after a successful transfer.
    pub fn reset(&mut self) {
        self.current = Duration::ZERO;
    }

    /// Sleep for the next backoff interval.
    pub fn sleep(&mut self) {
        std::thread::sleep(self.next_delay());
    }

    fn next_random(&mut self) -> u64 {
        // xorshift64*; deterministic per instance, no extra dependency.
        let mut x = self.seed;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.seed = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_pressure_is_never_a_data_error() {
        for code in [
            libc::EAGAIN,
            libc::EWOULDBLOCK,
            libc::EBUSY,
            libc::EINTR,
            libc::ETIMEDOUT,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ECONNRESET,
            libc::ECONNREFUSED,
            libc::EPIPE,
            libc::ENOTCONN,
        ] {
            assert!(is_transient(&Error::new(code, "pressure")), "errno {code}");
        }
        for code in [
            libc::ENOSPC,
            libc::EIO,
            libc::ESTALE,
            libc::EPROTO,
            libc::EINVAL,
            libc::ENOENT,
            libc::EACCES,
            libc::EPERM,
            libc::EROFS,
        ] {
            assert!(!is_transient(&Error::new(code, "fatal")), "errno {code}");
        }
    }

    #[test]
    fn transport_classification_matches_the_kernel_retry_set() {
        // The exact seven errnos the kernel client reconnects and resends on.
        for code in [
            libc::ECONNRESET,
            libc::EPIPE,
            libc::ETIMEDOUT,
            libc::ENOTCONN,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ECONNREFUSED,
        ] {
            assert!(
                is_transport_retryable(&Error::new(code, "transport")),
                "errno {code}"
            );
        }
        // Server answers and deterministic failures are never transport
        // failures: resending them cannot help and mutations must not replay.
        for code in [
            libc::ENOENT,
            libc::EACCES,
            libc::ESTALE,
            libc::EIO,
            libc::EPROTO,
            libc::EINVAL,
            libc::ENOSPC,
            libc::EBUSY,
            libc::EAGAIN,
        ] {
            assert!(
                !is_transport_retryable(&Error::new(code, "fatal")),
                "errno {code}"
            );
        }
        // Transport pressure is also a subset of the older transient set (the
        // writeback queue keeps its own wider classification).
        for code in [libc::ECONNRESET, libc::ETIMEDOUT, libc::EHOSTUNREACH] {
            assert!(is_transient(&Error::new(code, "pressure")), "errno {code}");
        }
    }

    #[test]
    fn backoff_doubles_to_the_cap_and_resets() {
        let mut backoff =
            Backoff::deterministic(Duration::from_millis(10), Duration::from_millis(80));
        let delays: Vec<u64> = (0..6)
            .map(|_| backoff.next_delay().as_millis() as u64)
            .collect();
        assert_eq!(delays, vec![10, 20, 40, 80, 80, 80]);
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }

    #[test]
    fn jitter_stays_within_twenty_percent() {
        let mut backoff = Backoff::new(Duration::from_millis(100), Duration::from_secs(1));
        for nominal in [100u64, 200, 400, 800, 1000, 1000] {
            let delay = backoff.next_delay().as_millis() as u64;
            let low = nominal * 80 / 100;
            let high = nominal * 120 / 100;
            assert!((low..=high).contains(&delay), "delay {delay} for {nominal}");
        }
    }

    #[test]
    fn degenerate_bounds_are_clamped() {
        let mut backoff = Backoff::deterministic(Duration::ZERO, Duration::ZERO);
        assert_eq!(backoff.next_delay(), Duration::from_millis(1));
    }
}
