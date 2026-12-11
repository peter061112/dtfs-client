//! Unified process RSS governor shared by `dtfs-fuse` and standalone `dtfs-clientd`.
//!
//! Samples resident memory every 500 ms via `/proc/self/statm` and enforces two
//! pressure tiers relative to `--max-rss-bytes` / `DTFS_MAX_RSS_BYTES`:
//! - **>= 80% (`RssPressureLevel::Soft`)**: halves read/pack RAM caches, triggers
//!   proactive dentry reclaim + dirty flush + `malloc_trim(0)`.
//! - **>= 92% (`RssPressureLevel::Hard`)**: drops all clean read/plan/unpinned
//!   caches and asserts hard write backpressure (cleared with hysteresis once RSS
//!   drops below 88%).

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Environment variable overriding `--max-rss-bytes`.
pub const MAX_RSS_BYTES_ENV: &str = "DTFS_MAX_RSS_BYTES";
/// Default RSS ceiling for `dtfs-fuse` (2 GiB, further capped to 75% of cgroup limit).
pub const DEFAULT_FUSE_MAX_RSS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default RSS ceiling for standalone `dtfs-clientd` (4 GiB, further capped to 75% of cgroup limit).
pub const DEFAULT_CLIENTD_MAX_RSS_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Minimum sanity floor for `--max-rss-bytes` (64 MiB).
pub const MIN_MAX_RSS_BYTES: u64 = 64 * 1024 * 1024;
/// Default sampling cadence (500 ms).
pub const RSS_SAMPLE_INTERVAL: Duration = Duration::from_millis(500);
/// Soft pressure watermark (80% of `max_rss_bytes`).
pub const RSS_SOFT_PERCENT: u64 = 80;
/// Hard pressure watermark (92% of `max_rss_bytes`).
pub const RSS_HARD_PERCENT: u64 = 92;
/// Hysteresis recovery watermark to exit Hard pressure (88% of `max_rss_bytes`).
pub const RSS_HARD_RELEASE_PERCENT: u64 = 88;
/// Hysteresis recovery watermark to exit Soft pressure (72% of `max_rss_bytes`).
pub const RSS_SOFT_RELEASE_PERCENT: u64 = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RssPressureLevel {
    Normal = 0,
    Soft = 1,
    Hard = 2,
}

impl RssPressureLevel {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Soft,
            2 => Self::Hard,
            _ => Self::Normal,
        }
    }
}

/// Detect cgroup v2 (`memory.max`) or cgroup v1 (`memory.limit_in_bytes`) limit in bytes.
/// Returns `None` when unlimited or outside a memory-limited cgroup.
pub fn detect_cgroup_memory_limit() -> Option<u64> {
    // Prefer cgroup v2 unified hierarchy.
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let s = raw.trim();
        if s != "max" {
            if let Ok(val) = s.parse::<u64>() {
                if val > 0 && val < (1u64 << 60) {
                    return Some(val);
                }
            }
        }
    }
    // Fallback to cgroup v1.
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        if let Ok(val) = raw.trim().parse::<u64>() {
            // Linux cgroup v1 reports ~9223372036854771712 when unlimited.
            if val > 0 && val < (1u64 << 55) {
                return Some(val);
            }
        }
    }
    None
}

/// Compute default `max_rss_bytes` = `min(cgroup_limit * 75%, cap_bytes)`, respecting
/// `DTFS_MAX_RSS_BYTES` when set.
pub fn resolve_max_rss_bytes(explicit: Option<u64>, cap_bytes: u64) -> u64 {
    if let Some(v) = explicit.filter(|&n| n > 0) {
        return v.max(MIN_MAX_RSS_BYTES);
    }
    if let Ok(raw) = std::env::var(MAX_RSS_BYTES_ENV) {
        if let Ok(v) = raw.trim().parse::<u64>() {
            if v > 0 {
                return v.max(MIN_MAX_RSS_BYTES);
            }
        }
    }
    compute_default_rss_limit(detect_cgroup_memory_limit(), cap_bytes)
}

/// Pure helper computing `min(cgroup_limit * 75%, cap_bytes)`.
pub fn compute_default_rss_limit(cgroup_limit: Option<u64>, cap_bytes: u64) -> u64 {
    match cgroup_limit {
        Some(cg) => {
            let scaled = (cg as u128).saturating_mul(75) / 100;
            let scaled_u64 = scaled.min(u64::MAX as u128) as u64;
            scaled_u64.min(cap_bytes).max(MIN_MAX_RSS_BYTES)
        }
        None => cap_bytes.max(MIN_MAX_RSS_BYTES),
    }
}

/// Read current process resident set size (RSS) in bytes from `/proc/self/statm`.
pub fn read_self_rss_bytes() -> u64 {
    let Ok(raw) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    parse_statm_rss_bytes(&raw, system_page_size())
}

pub fn parse_statm_rss_bytes(statm: &str, page_size: u64) -> u64 {
    // Format: `<size> <resident> <shared> <text> <lib> <data> <dt>` (all in pages).
    let Some(resident_pages) = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 0;
    };
    resident_pages.saturating_mul(page_size)
}

#[inline]
fn system_page_size() -> u64 {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as u64
    } else {
        4096
    }
}

/// Callback interface invoked by [`RssGovernor`] on every sample / pressure transition.
pub trait RssGovernorHooks: Send + Sync + 'static {
    /// Update exported RSS gauge.
    fn on_sample(&self, rss_bytes: u64, limit_bytes: u64, level: RssPressureLevel);
    /// Triggered when entering or remaining in `Soft` pressure (>= 80%): halve read/pack
    /// RAM caches, trigger proactive dentry reclaim + dirty flush + `malloc_trim(0)`.
    fn on_soft_pressure(&self, first_entry: bool);
    /// Triggered when entering or remaining in `Hard` pressure (>= 92%): drop all clean
    /// read/plan/unpinned caches and engage hard write backpressure.
    fn on_hard_pressure(&self, first_entry: bool);
    /// Triggered when RSS recovers back to `Normal` (< 72%): restore normal cache budgets
    /// and release hard write backpressure.
    fn on_recover_normal(&self);
    /// Triggered when transitioning from `Hard` -> `Soft` (< 88%): release hard write
    /// backpressure while keeping halved cache budgets.
    fn on_release_hard_backpressure(&self);
}

/// Shared state & decision engine for the unified RSS governor.
pub struct RssGovernor {
    max_rss_bytes: u64,
    last_rss_bytes: AtomicU64,
    level: AtomicU8,
    hard_backpressure: AtomicBool,
    soft_events_total: AtomicU64,
    hard_events_total: AtomicU64,
}

impl RssGovernor {
    pub fn new(max_rss_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            max_rss_bytes: max_rss_bytes.max(1),
            last_rss_bytes: AtomicU64::new(0),
            level: AtomicU8::new(RssPressureLevel::Normal as u8),
            hard_backpressure: AtomicBool::new(false),
            soft_events_total: AtomicU64::new(0),
            hard_events_total: AtomicU64::new(0),
        })
    }

    #[inline]
    pub fn max_rss_bytes(&self) -> u64 {
        self.max_rss_bytes
    }

    #[inline]
    pub fn last_rss_bytes(&self) -> u64 {
        self.last_rss_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn level(&self) -> RssPressureLevel {
        RssPressureLevel::from_u8(self.level.load(Ordering::Acquire))
    }

    #[inline]
    pub fn is_hard_backpressure(&self) -> bool {
        self.hard_backpressure.load(Ordering::Acquire)
    }

    #[inline]
    pub fn soft_events_total(&self) -> u64 {
        self.soft_events_total.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn hard_events_total(&self) -> u64 {
        self.hard_events_total.load(Ordering::Relaxed)
    }

    /// Evaluate one RSS sample (in bytes), update state, and invoke the matching hook.
    pub fn evaluate_sample(&self, rss_bytes: u64, hooks: &dyn RssGovernorHooks) -> RssPressureLevel {
        self.last_rss_bytes.store(rss_bytes, Ordering::Relaxed);
        let prev = self.level();
        let soft_threshold = self.max_rss_bytes.saturating_mul(RSS_SOFT_PERCENT) / 100;
        let hard_threshold = self.max_rss_bytes.saturating_mul(RSS_HARD_PERCENT) / 100;
        let hard_release = self
            .max_rss_bytes
            .saturating_mul(RSS_HARD_RELEASE_PERCENT)
            / 100;
        let soft_release = self
            .max_rss_bytes
            .saturating_mul(RSS_SOFT_RELEASE_PERCENT)
            / 100;

        let next = if rss_bytes >= hard_threshold {
            RssPressureLevel::Hard
        } else if prev == RssPressureLevel::Hard && rss_bytes >= hard_release {
            RssPressureLevel::Hard
        } else if rss_bytes >= soft_threshold {
            RssPressureLevel::Soft
        } else if prev != RssPressureLevel::Normal && rss_bytes >= soft_release {
            RssPressureLevel::Soft
        } else {
            RssPressureLevel::Normal
        };

        self.level.store(next as u8, Ordering::Release);
        match next {
            RssPressureLevel::Hard => {
                let first = prev != RssPressureLevel::Hard;
                self.hard_backpressure.store(true, Ordering::Release);
                if first {
                    self.hard_events_total.fetch_add(1, Ordering::Relaxed);
                }
                hooks.on_hard_pressure(first);
                crate::maybe_malloc_trim();
            }
            RssPressureLevel::Soft => {
                let was_hard = prev == RssPressureLevel::Hard;
                let first = prev == RssPressureLevel::Normal;
                if was_hard {
                    self.hard_backpressure.store(false, Ordering::Release);
                    hooks.on_release_hard_backpressure();
                }
                if first {
                    self.soft_events_total.fetch_add(1, Ordering::Relaxed);
                }
                hooks.on_soft_pressure(first);
                crate::maybe_malloc_trim();
            }
            RssPressureLevel::Normal => {
                if prev != RssPressureLevel::Normal {
                    self.hard_backpressure.store(false, Ordering::Release);
                    hooks.on_recover_normal();
                }
            }
        }
        hooks.on_sample(rss_bytes, self.max_rss_bytes, next);
        next
    }

    /// Spawn the 500 ms background RSS sampler loop until `shutdown` becomes `true`.
    pub fn spawn(
        self: &Arc<Self>,
        hooks: Arc<dyn RssGovernorHooks>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let gov = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if *shutdown.borrow() {
                    break;
                }
                let rss = read_self_rss_bytes();
                gov.evaluate_sample(rss, hooks.as_ref());
                tokio::select! {
                    biased;
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(RSS_SAMPLE_INTERVAL) => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct RecordingHooks {
        soft_first: AtomicUsize,
        soft_total: AtomicUsize,
        hard_first: AtomicUsize,
        hard_total: AtomicUsize,
        recover: AtomicUsize,
        release_hard: AtomicUsize,
    }

    impl Default for RecordingHooks {
        fn default() -> Self {
            Self {
                soft_first: AtomicUsize::new(0),
                soft_total: AtomicUsize::new(0),
                hard_first: AtomicUsize::new(0),
                hard_total: AtomicUsize::new(0),
                recover: AtomicUsize::new(0),
                release_hard: AtomicUsize::new(0),
            }
        }
    }

    impl RssGovernorHooks for RecordingHooks {
        fn on_sample(&self, _rss: u64, _lim: u64, _level: RssPressureLevel) {}
        fn on_soft_pressure(&self, first_entry: bool) {
            self.soft_total.fetch_add(1, Ordering::Relaxed);
            if first_entry {
                self.soft_first.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn on_hard_pressure(&self, first_entry: bool) {
            self.hard_total.fetch_add(1, Ordering::Relaxed);
            if first_entry {
                self.hard_first.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn on_recover_normal(&self) {
            self.recover.fetch_add(1, Ordering::Relaxed);
        }
        fn on_release_hard_backpressure(&self) {
            self.release_hard.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn rss_governor_soft_hard_and_hysteresis_transitions() {
        let limit = 1_000_000_000u64; // 1 GB
        let gov = RssGovernor::new(limit);
        let hooks = RecordingHooks::default();

        // 50% -> Normal
        assert_eq!(gov.evaluate_sample(500_000_000, &hooks), RssPressureLevel::Normal);
        assert!(!gov.is_hard_backpressure());

        // 80% -> Soft
        assert_eq!(gov.evaluate_sample(800_000_000, &hooks), RssPressureLevel::Soft);
        assert!(!gov.is_hard_backpressure());
        assert_eq!(hooks.soft_first.load(Ordering::Relaxed), 1);
        assert_eq!(gov.soft_events_total(), 1);

        // 92% -> Hard (engages hard write backpressure)
        assert_eq!(gov.evaluate_sample(920_000_000, &hooks), RssPressureLevel::Hard);
        assert!(gov.is_hard_backpressure());
        assert_eq!(hooks.hard_first.load(Ordering::Relaxed), 1);
        assert_eq!(gov.hard_events_total(), 1);

        // 89% -> stays Hard (hysteresis threshold is 88%)
        assert_eq!(gov.evaluate_sample(890_000_000, &hooks), RssPressureLevel::Hard);
        assert!(gov.is_hard_backpressure());

        // 85% -> drops to Soft and releases hard backpressure
        assert_eq!(gov.evaluate_sample(850_000_000, &hooks), RssPressureLevel::Soft);
        assert!(!gov.is_hard_backpressure());
        assert_eq!(hooks.release_hard.load(Ordering::Relaxed), 1);

        // 65% -> recovers to Normal
        assert_eq!(gov.evaluate_sample(650_000_000, &hooks), RssPressureLevel::Normal);
        assert_eq!(hooks.recover.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn default_rss_limit_respects_cgroup_75_percent_cap() {
        assert_eq!(
            compute_default_rss_limit(Some(1024 * 1024 * 1024), DEFAULT_FUSE_MAX_RSS_BYTES),
            768 * 1024 * 1024
        );
        assert_eq!(
            compute_default_rss_limit(Some(16 * 1024 * 1024 * 1024), DEFAULT_FUSE_MAX_RSS_BYTES),
            DEFAULT_FUSE_MAX_RSS_BYTES
        );
        assert_eq!(
            compute_default_rss_limit(None, DEFAULT_CLIENTD_MAX_RSS_BYTES),
            DEFAULT_CLIENTD_MAX_RSS_BYTES
        );
        assert_eq!(parse_statm_rss_bytes("1000 250 50 10 0 200 0\n", 4096), 1_024_000);
    }
}
