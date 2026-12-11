//! Lock-free 5-dimensional GCRA QoS controller (`ClientQosController`) and
//! `AtomicGcraLimiter` for `dtfs-clientd`, `BosPool`, and `dtfs-fuse`.
//!
//! Zero `Mutex`es on the data or metadata hot path: every dimension maintains a
//! monotonic nanosecond Theoretical Arrival Time (`tat_ns: AtomicU64`) updated
//! via lock-free CAS, dynamically hot-reloaded from server `EffectiveMountPolicy`
//! and combined with local CLI overrides (strictest non-zero limit wins).

use dtfs_proto_types::direct::EffectiveMountPolicy;
use dtfs_proto_types::{Error, Result};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Default burst tolerance window for IOPS / bandwidth GCRA dimensions (50 ms).
const DEFAULT_BURST_WINDOW_NS: u64 = 50_000_000;

/// Single-dimension lock-free GCRA limiter backed exclusively by `AtomicU64`.
///
/// Semantics:
/// - `paused == true`: rejects immediately with `EAGAIN` ("transfer direction paused").
/// - `rate_per_sec == 0`: unlimited (zero-overhead fast path).
/// - `rate_per_sec > 0`: paces cumulative units (ops, bytes, or bits) at `rate_per_sec`,
///   allowing up to `burst_ns` of short-term burst without stalling the first operation.
pub struct AtomicGcraLimiter {
    epoch: Instant,
    /// Monotonic nanoseconds since `epoch` representing the next arrival time.
    tat_ns: AtomicU64,
    /// Units per second (`0` = unlimited).
    rate_per_sec: AtomicU64,
    /// Explicit pause flag (legacy `Some(0)` semantics).
    paused: AtomicBool,
    /// Allowed burst tolerance in nanoseconds (`0` = strict pacing from op 1).
    burst_ns: AtomicU64,
    /// Cumulative nanoseconds of throttle sleep scheduled by this limiter.
    throttled_ns_total: AtomicU64,
}

impl AtomicGcraLimiter {
    /// Create a new limiter with optional initial rate (`None` = unlimited,
    /// `Some(0)` = paused, `Some(r)` = `r` units/sec) and burst tolerance `burst_ns`.
    pub fn new(rate: Option<u64>, burst_ns: u64) -> Self {
        let (paused, r) = match rate {
            None => (false, 0),
            Some(0) => (true, 0),
            Some(v) => (false, v),
        };
        Self {
            epoch: Instant::now(),
            tat_ns: AtomicU64::new(0),
            rate_per_sec: AtomicU64::new(r),
            paused: AtomicBool::new(paused),
            burst_ns: AtomicU64::new(burst_ns),
            throttled_ns_total: AtomicU64::new(0),
        }
    }

    /// Create an unlimited limiter with default 50 ms burst window.
    pub fn unlimited() -> Self {
        Self::new(None, DEFAULT_BURST_WINDOW_NS)
    }

    #[inline]
    fn now_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    /// Atomically update rate (`None` = unlimited, `Some(0)` = paused, `Some(r)` = `r`/sec).
    pub fn set_rate(&self, rate: Option<u64>) {
        match rate {
            None => {
                self.paused.store(false, Ordering::Release);
                self.rate_per_sec.store(0, Ordering::Release);
            }
            Some(0) => {
                self.rate_per_sec.store(0, Ordering::Release);
                self.paused.store(true, Ordering::Release);
            }
            Some(v) => {
                self.paused.store(false, Ordering::Release);
                self.rate_per_sec.store(v, Ordering::Release);
            }
        }
    }

    #[inline]
    pub fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    #[inline]
    pub fn throttled_ns_total(&self) -> u64 {
        self.throttled_ns_total.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn check_paused(&self) -> Result<()> {
        if self.paused.load(Ordering::Acquire) {
            return Err(Error::new(libc::EAGAIN, "transfer direction paused"));
        }
        Ok(())
    }

    /// Reserve `units` from the GCRA clock without sleeping, returning the required wait
    /// duration in nanoseconds (`Ok(0)` when unlimited or within burst).
    pub fn reserve_ns(&self, units: u64, max_wait: Duration) -> Result<u64> {
        self.check_paused()?;
        if units == 0 {
            return Ok(0);
        }
        let rate = self.rate_per_sec.load(Ordering::Acquire);
        if rate == 0 {
            return Ok(0);
        }
        let inc_ns = ((units as u128)
            .saturating_mul(1_000_000_000))
            .div_ceil(rate as u128)
            .min(u64::MAX as u128) as u64;
        let max_wait_ns = max_wait.as_nanos().min(u64::MAX as u128) as u64;
        let burst = self.burst_ns.load(Ordering::Relaxed);
        if inc_ns.saturating_sub(burst) > max_wait_ns {
            return Err(Error::new(libc::EAGAIN, "transfer exceeds rate deadline"));
        }

        let now = self.now_ns();
        loop {
            let prev = self.tat_ns.load(Ordering::Acquire);
            let start = prev.max(now);
            let next_tat = start.saturating_add(inc_ns);
            let allow_at = next_tat.saturating_sub(burst);
            let wait_ns = allow_at.saturating_sub(now);
            if wait_ns > max_wait_ns {
                return Err(Error::new(libc::EAGAIN, "rate queue budget exhausted"));
            }
            if self
                .tat_ns
                .compare_exchange_weak(prev, next_tat, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if wait_ns > 0 {
                    self.throttled_ns_total
                        .fetch_add(wait_ns, Ordering::Relaxed);
                }
                return Ok(wait_ns);
            }
        }
    }

    /// Async charge: reserves `units` via lock-free CAS and awaits any required sleep.
    /// Returns the number of nanoseconds slept.
    pub async fn charge_async(&self, units: u64, max_wait: Duration) -> Result<u64> {
        let wait_ns = self.reserve_ns(units, max_wait)?;
        if wait_ns > 0 {
            tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
        }
        Ok(wait_ns)
    }
}

/// Static local CLI QoS limits (`0` = unlimited).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalQosLimits {
    pub read_iops: u64,
    pub write_iops: u64,
    pub meta_iops: u64,
    /// Bytes per second (`0` = unlimited).
    pub read_bps: u64,
    /// Bytes per second (`0` = unlimited).
    pub write_bps: u64,
}

#[inline]
fn stricter_limit(local: u64, server: u64) -> Option<u64> {
    match (local, server) {
        (0, 0) => None,
        (a, 0) => Some(a),
        (0, b) => Some(b),
        (a, b) => Some(a.min(b)),
    }
}

/// 5-dimensional lock-free client QoS controller hot-reloaded from server
/// `EffectiveMountPolicy` and combined with local CLI overrides.
pub struct ClientQosController {
    local: LocalQosLimits,
    policy_epoch: AtomicU64,
    read_only_policy: AtomicBool,
    read_iops: AtomicGcraLimiter,
    write_iops: AtomicGcraLimiter,
    meta_iops: AtomicGcraLimiter,
    read_bps: AtomicGcraLimiter,
    write_bps: AtomicGcraLimiter,
    max_wait: Duration,
}

impl ClientQosController {
    pub fn new(local: LocalQosLimits) -> Self {
        let ctrl = Self {
            local,
            policy_epoch: AtomicU64::new(0),
            read_only_policy: AtomicBool::new(false),
            read_iops: AtomicGcraLimiter::unlimited(),
            write_iops: AtomicGcraLimiter::unlimited(),
            meta_iops: AtomicGcraLimiter::unlimited(),
            read_bps: AtomicGcraLimiter::unlimited(),
            write_bps: AtomicGcraLimiter::unlimited(),
            max_wait: Duration::from_secs(30),
        };
        ctrl.apply_effective_rates(&EffectiveMountPolicy::default());
        ctrl
    }

    pub fn with_max_wait(mut self, max_wait: Duration) -> Self {
        self.max_wait = max_wait;
        self
    }

    /// Dynamically hot-reload limits from a server-pushed `EffectiveMountPolicy`.
    /// Ignores stale policies with a strictly lower non-zero `policy_epoch`.
    pub fn apply_policy(&self, policy: &EffectiveMountPolicy) {
        let cur = self.policy_epoch.load(Ordering::Acquire);
        if policy.policy_epoch != 0 && policy.policy_epoch < cur {
            return;
        }
        if policy.policy_epoch > cur {
            self.policy_epoch
                .fetch_max(policy.policy_epoch, Ordering::AcqRel);
        }
        self.read_only_policy
            .store(policy.read_only, Ordering::Release);
        self.apply_effective_rates(policy);
    }

    fn apply_effective_rates(&self, policy: &EffectiveMountPolicy) {
        self.read_iops
            .set_rate(stricter_limit(self.local.read_iops, policy.read_iops));
        self.write_iops
            .set_rate(stricter_limit(self.local.write_iops, policy.write_iops));
        self.meta_iops
            .set_rate(stricter_limit(self.local.meta_iops, policy.meta_iops));
        self.read_bps
            .set_rate(stricter_limit(self.local.read_bps, policy.read_bps));
        self.write_bps
            .set_rate(stricter_limit(self.local.write_bps, policy.write_bps));
    }

    #[inline]
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_policy_read_only(&self) -> bool {
        self.read_only_policy.load(Ordering::Acquire)
    }

    #[inline]
    pub fn effective_read_iops(&self) -> u64 {
        self.read_iops.rate_per_sec()
    }

    #[inline]
    pub fn effective_write_iops(&self) -> u64 {
        self.write_iops.rate_per_sec()
    }

    #[inline]
    pub fn effective_meta_iops(&self) -> u64 {
        self.meta_iops.rate_per_sec()
    }

    #[inline]
    pub fn effective_read_bps(&self) -> u64 {
        self.read_bps.rate_per_sec()
    }

    #[inline]
    pub fn effective_write_bps(&self) -> u64 {
        self.write_bps.rate_per_sec()
    }

    /// Total nanoseconds throttled across all 5 QoS dimensions.
    #[inline]
    pub fn throttled_ns_total(&self) -> u64 {
        self.read_iops
            .throttled_ns_total()
            .saturating_add(self.write_iops.throttled_ns_total())
            .saturating_add(self.meta_iops.throttled_ns_total())
            .saturating_add(self.read_bps.throttled_ns_total())
            .saturating_add(self.write_bps.throttled_ns_total())
    }

    /// Fast-path check whether any read QoS limit is active.
    #[inline]
    pub fn has_read_limits(&self) -> bool {
        self.read_iops.rate_per_sec() > 0 || self.read_bps.rate_per_sec() > 0
    }

    /// Fast-path check whether any write QoS limit is active.
    #[inline]
    pub fn has_write_limits(&self) -> bool {
        self.write_iops.rate_per_sec() > 0 || self.write_bps.rate_per_sec() > 0
    }

    /// Fast-path check whether metadata IOPS limiting is active.
    #[inline]
    pub fn has_meta_limits(&self) -> bool {
        self.meta_iops.rate_per_sec() > 0
    }

    /// Pace one read operation of `bytes` bytes (both `read_iops` and `read_bps`).
    pub async fn charge_read(&self, bytes: u64) -> Result<u64> {
        let w1 = self.read_iops.reserve_ns(1, self.max_wait)?;
        let w2 = self.read_bps.reserve_ns(bytes, self.max_wait)?;
        let wait_ns = w1.max(w2);
        if wait_ns > 0 {
            tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
        }
        Ok(wait_ns)
    }

    /// Pace one write operation of `bytes` bytes (both `write_iops` and `write_bps`).
    pub async fn charge_write(&self, bytes: u64) -> Result<u64> {
        let w1 = self.write_iops.reserve_ns(1, self.max_wait)?;
        let w2 = self.write_bps.reserve_ns(bytes, self.max_wait)?;
        let wait_ns = w1.max(w2);
        if wait_ns > 0 {
            tokio::time::sleep(Duration::from_nanos(wait_ns)).await;
        }
        Ok(wait_ns)
    }

    /// Pace one metadata operation (`meta_iops`).
    pub async fn charge_meta(&self) -> Result<u64> {
        self.meta_iops.charge_async(1, self.max_wait).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn atomic_gcra_paces_sustained_rate_and_handles_pause() {
        let limiter = AtomicGcraLimiter::new(Some(0), 0);
        assert_eq!(
            limiter
                .charge_async(100, Duration::from_secs(1))
                .await
                .unwrap_err()
                .code,
            libc::EAGAIN
        );

        // 200 ops/sec with 0 burst -> 20 ops should take ~100ms.
        let limiter = AtomicGcraLimiter::new(Some(200), 0);
        let t0 = Instant::now();
        for _ in 0..20 {
            limiter
                .charge_async(1, Duration::from_secs(2))
                .await
                .unwrap();
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(80),
            "20 ops at 200/s should take ~100ms, got {elapsed:?}"
        );
        assert!(limiter.throttled_ns_total() > 0);
    }

    #[tokio::test]
    async fn client_qos_controller_hot_reloads_policy_and_picks_strictest_limit() {
        let ctrl = ClientQosController::new(LocalQosLimits {
            read_iops: 5_000,
            write_iops: 0,
            meta_iops: 1_000,
            read_bps: 100_000_000,
            write_bps: 0,
        });
        assert_eq!(ctrl.effective_read_iops(), 5_000);
        assert_eq!(ctrl.effective_write_iops(), 0);
        assert_eq!(ctrl.effective_read_bps(), 100_000_000);

        // Apply server policy epoch 2: server read_iops (2000) is stricter than local (5000);
        // local read_bps (100MB/s) is stricter than server (200MB/s); server sets write_bps (50MB/s).
        ctrl.apply_policy(&EffectiveMountPolicy {
            policy_epoch: 2,
            read_only: false,
            allow_anonymous: false,
            read_iops: 2_000,
            write_iops: 1_500,
            meta_iops: 3_000,
            read_bps: 200_000_000,
            write_bps: 50_000_000,
            quota_bytes: 0,
            quota_inodes: 0,
        });
        assert_eq!(ctrl.policy_epoch(), 2);
        assert_eq!(ctrl.effective_read_iops(), 2_000);
        assert_eq!(ctrl.effective_write_iops(), 1_500);
        assert_eq!(ctrl.effective_meta_iops(), 1_000);
        assert_eq!(ctrl.effective_read_bps(), 100_000_000);
        assert_eq!(ctrl.effective_write_bps(), 50_000_000);

        // Stale policy epoch 1 must be ignored.
        ctrl.apply_policy(&EffectiveMountPolicy {
            policy_epoch: 1,
            read_only: true,
            read_iops: 10,
            ..Default::default()
        });
        assert_eq!(ctrl.policy_epoch(), 2);
        assert!(!ctrl.is_policy_read_only());
        assert_eq!(ctrl.effective_read_iops(), 2_000);

        // Newer policy epoch 3 updates read_only and removes server write_iops limit.
        ctrl.apply_policy(&EffectiveMountPolicy {
            policy_epoch: 3,
            read_only: true,
            write_iops: 0,
            ..Default::default()
        });
        assert_eq!(ctrl.policy_epoch(), 3);
        assert!(ctrl.is_policy_read_only());
        assert_eq!(ctrl.effective_write_iops(), 0);
        assert_eq!(ctrl.effective_read_iops(), 5_000);
    }
}
