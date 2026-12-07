//! Host-wide aggregate bandwidth limiter (`<= 80%` of host link/disk baseline).
//!
//! Enforces a process/node-shared GCRA token bucket across foreground IO,
//! background writeback/readfill, and local disk cache/staging while exempting
//! control-plane health/lease/statfs probes.

use std::{
    fs,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

const DEFAULT_MAX_BW_PERCENT: u64 = 80;
const DEFAULT_DISK_MBPS: u64 = 24_000;
const LOOPBACK_RAM_BUS_MBPS: u64 = 50_000;
const DETECT_CACHE_NS: u64 = 30_000_000_000;

#[derive(Clone, Copy, Debug, Default)]
pub struct HostBwSnapshot {
    pub max_bw_percent: u64,
    pub link_mbps: u64,
    pub disk_mbps: u64,
    pub effective_link_bps: u64,
    pub effective_disk_bps: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub disk_bytes: u64,
    pub throttle_waits: u64,
    pub throttle_ns: u64,
}

pub struct HostBwLimiter {
    epoch: Instant,
    max_bw_percent: AtomicU64,
    link_mbps_override: AtomicU64,
    disk_mbps: AtomicU64,
    detected_link_mbps: AtomicU64,
    detected_at_ns: AtomicU64,
    rx_tat_ns: AtomicU64,
    tx_tat_ns: AtomicU64,
    lo_rx_tat_ns: AtomicU64,
    lo_tx_tat_ns: AtomicU64,
    disk_tat_ns: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    disk_bytes: AtomicU64,
    throttle_waits: AtomicU64,
    throttle_ns: AtomicU64,
}

impl HostBwLimiter {
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<HostBwLimiter> = OnceLock::new();
        GLOBAL.get_or_init(Self::from_env)
    }

    pub fn from_env() -> Self {
        let pct = env_u64("DTFS_HOST_MAX_BW_PERCENT")
            .unwrap_or(DEFAULT_MAX_BW_PERCENT)
            .clamp(1, 100);
        let link_override = env_u64("DTFS_HOST_LINK_MBPS").unwrap_or(0);
        let disk_mbps = env_u64("DTFS_HOST_DISK_MBPS").unwrap_or(DEFAULT_DISK_MBPS);
        Self::with_config(pct, link_override, disk_mbps)
    }

    pub fn with_config(max_bw_percent: u64, link_mbps_override: u64, disk_mbps: u64) -> Self {
        let limiter = Self {
            epoch: Instant::now(),
            max_bw_percent: AtomicU64::new(max_bw_percent.clamp(1, 100)),
            link_mbps_override: AtomicU64::new(link_mbps_override),
            disk_mbps: AtomicU64::new(if disk_mbps == 0 {
                DEFAULT_DISK_MBPS
            } else {
                disk_mbps
            }),
            detected_link_mbps: AtomicU64::new(0),
            detected_at_ns: AtomicU64::new(0),
            rx_tat_ns: AtomicU64::new(0),
            tx_tat_ns: AtomicU64::new(0),
            lo_rx_tat_ns: AtomicU64::new(0),
            lo_tx_tat_ns: AtomicU64::new(0),
            disk_tat_ns: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            disk_bytes: AtomicU64::new(0),
            throttle_waits: AtomicU64::new(0),
            throttle_ns: AtomicU64::new(0),
        };
        let _ = limiter.detect_link_mbps();
        limiter
    }

    #[inline]
    pub fn is_exempt_dtf1_op(op: u16) -> bool {
        matches!(op, 1 | 19 | 27 | 28 | 33 | 34)
    }

    #[inline]
    pub fn is_exempt_http_path(path: &str) -> bool {
        matches!(path, "/healthz" | "/readyz" | "/metrics")
    }

    #[inline]
    pub fn is_exempt_rpc_op(op: &str) -> bool {
        matches!(
            op,
            "ping" | "status" | "statfs" | "claim" | "claim_renew" | "claim_release"
        )
    }

    pub fn set_limits(&self, max_bw_percent: u64, link_mbps_override: u64) {
        self.max_bw_percent
            .store(max_bw_percent.clamp(1, 100), Ordering::Relaxed);
        self.link_mbps_override
            .store(link_mbps_override, Ordering::Relaxed);
    }

    fn now_rel_ns(&self) -> u64 {
        self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    fn detect_link_mbps(&self) -> u64 {
        let now = self.now_rel_ns();
        let cached = self.detected_link_mbps.load(Ordering::Relaxed);
        let at = self.detected_at_ns.load(Ordering::Relaxed);
        if cached > 0 && at > 0 && now.saturating_sub(at) < DETECT_CACHE_NS {
            return cached;
        }
        let mut best = 0u64;
        if let Ok(entries) = fs::read_dir(Path::new("/sys/class/net")) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str() == Some("lo") {
                    continue;
                }
                let path = entry.path();
                let oper = fs::read_to_string(path.join("operstate")).unwrap_or_default();
                let oper = oper.trim();
                if oper != "up" && oper != "unknown" {
                    continue;
                }
                if let Ok(raw) = fs::read_to_string(path.join("speed")) {
                    if let Ok(speed) = raw.trim().parse::<i64>() {
                        if speed > 0 && speed < 1_000_000 {
                            best = best.max(speed as u64);
                        }
                    }
                }
            }
        }
        if best == 0 {
            best = if cached > 0 {
                cached
            } else {
                vcpu_fallback_mbps()
            };
        }
        self.detected_link_mbps.store(best, Ordering::Relaxed);
        self.detected_at_ns.store(now.max(1), Ordering::Relaxed);
        best
    }

    pub fn effective_bps(&self, is_disk: bool, is_loopback: bool) -> u64 {
        let pct = self.max_bw_percent.load(Ordering::Relaxed).clamp(1, 100);
        let mbps = if is_disk {
            let d = self.disk_mbps.load(Ordering::Relaxed);
            if d == 0 {
                DEFAULT_DISK_MBPS
            } else {
                d
            }
        } else {
            let ov = self.link_mbps_override.load(Ordering::Relaxed);
            if ov > 0 {
                ov
            } else if is_loopback {
                LOOPBACK_RAM_BUS_MBPS
            } else {
                self.detect_link_mbps()
            }
        };
        mbps.saturating_mul(1_000_000)
            .saturating_mul(pct)
            .checked_div(100)
            .unwrap_or(0)
    }

    fn pace_slot(
        &self,
        tat_slot: &AtomicU64,
        byte_counter: &AtomicU64,
        bytes: usize,
        is_disk: bool,
        is_loopback: bool,
    ) {
        if bytes == 0 {
            return;
        }
        byte_counter.fetch_add(bytes as u64, Ordering::Relaxed);
        let rate_bps = self.effective_bps(is_disk, is_loopback);
        if rate_bps == 0 {
            return;
        }
        let dur_ns = (((bytes as u128) * 8 * 1_000_000_000u128) / (rate_bps as u128))
            .max(1)
            .min(u64::MAX as u128) as u64;
        let burst_ns = dur_ns.max(4_000_000).min(25_000_000);
        let mut slept_ns = 0u64;
        loop {
            let now = self.now_rel_ns();
            let raw = tat_slot.load(Ordering::Relaxed);
            let tat = raw.max(now);
            if tat.saturating_sub(now) <= burst_ns {
                if tat_slot
                    .compare_exchange_weak(
                        raw,
                        tat.saturating_add(dur_ns),
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    break;
                }
                continue;
            }
            let wait_ns = (tat - burst_ns - now).min(10_000_000);
            if slept_ns == 0 {
                self.throttle_waits.fetch_add(1, Ordering::Relaxed);
            }
            thread::sleep(Duration::from_nanos(wait_ns.max(50_000)));
            slept_ns = slept_ns.saturating_add(wait_ns);
        }
        if slept_ns > 0 {
            self.throttle_ns.fetch_add(slept_ns, Ordering::Relaxed);
        }
    }

    pub fn pace_rx(&self, bytes: usize, is_loopback: bool) {
        let slot = if is_loopback && self.link_mbps_override.load(Ordering::Relaxed) == 0 {
            &self.lo_rx_tat_ns
        } else {
            &self.rx_tat_ns
        };
        self.pace_slot(slot, &self.rx_bytes, bytes, false, is_loopback);
    }

    pub fn pace_tx(&self, bytes: usize, is_loopback: bool) {
        let slot = if is_loopback && self.link_mbps_override.load(Ordering::Relaxed) == 0 {
            &self.lo_tx_tat_ns
        } else {
            &self.tx_tat_ns
        };
        self.pace_slot(slot, &self.tx_bytes, bytes, false, is_loopback);
    }

    pub fn pace_disk(&self, bytes: usize) {
        self.pace_slot(&self.disk_tat_ns, &self.disk_bytes, bytes, true, false);
    }

    pub fn snapshot(&self) -> HostBwSnapshot {
        let ov = self.link_mbps_override.load(Ordering::Relaxed);
        let link_mbps = if ov > 0 { ov } else { self.detect_link_mbps() };
        let disk_mbps = self.disk_mbps.load(Ordering::Relaxed);
        HostBwSnapshot {
            max_bw_percent: self.max_bw_percent.load(Ordering::Relaxed),
            link_mbps,
            disk_mbps,
            effective_link_bps: self.effective_bps(false, false),
            effective_disk_bps: self.effective_bps(true, false),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            disk_bytes: self.disk_bytes.load(Ordering::Relaxed),
            throttle_waits: self.throttle_waits.load(Ordering::Relaxed),
            throttle_ns: self.throttle_ns.load(Ordering::Relaxed),
        }
    }
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok()?.trim().parse::<u64>().ok()
}

fn vcpu_fallback_mbps() -> u64 {
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    if cpus >= 32 {
        25_000
    } else if cpus >= 16 {
        15_000
    } else {
        10_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn aggregate_multi_thread_throughput_respects_80_percent_cap() {
        let limiter = Arc::new(HostBwLimiter::with_config(80, 100, 1_000));
        let start = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let lim = Arc::clone(&limiter);
            handles.push(thread::spawn(move || {
                for _ in 0..40 {
                    lim.pace_tx(64 * 1024, true);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let elapsed = start.elapsed().as_secs_f64();
        let snap = limiter.snapshot();
        let total_bytes = 4 * 40 * 64 * 1024usize;
        assert_eq!(snap.tx_bytes, total_bytes as u64);
        let achieved_mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
        assert!(
            achieved_mbps <= 84.0,
            "aggregate rate {achieved_mbps:.2} Mbps exceeded 80% + 5% burst tolerance"
        );
        assert!(snap.throttle_waits > 0);
        assert!(snap.throttle_ns > 0);
    }

    #[test]
    fn control_plane_opcodes_and_paths_are_exempt() {
        for op in [1u16, 19, 27, 28, 33, 34] {
            assert!(HostBwLimiter::is_exempt_dtf1_op(op));
        }
        assert!(!HostBwLimiter::is_exempt_dtf1_op(9));
        assert!(!HostBwLimiter::is_exempt_dtf1_op(10));
        assert!(HostBwLimiter::is_exempt_http_path("/healthz"));
        assert!(HostBwLimiter::is_exempt_http_path("/metrics"));
        assert!(!HostBwLimiter::is_exempt_http_path("/api/v1/raw"));
    }
}
