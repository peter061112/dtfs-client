//! Prometheus metrics registry for `dtfs-clientd`.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Metrics {
    // Required counters (consumed by scripts/bench_v02_compare.py)
    pub write_bytes_total: AtomicU64,
    pub read_bytes_total: AtomicU64,
    pub bos_put_bytes_total: AtomicU64,
    pub bos_put_requests_total: AtomicU64,
    pub bos_get_bytes_total: AtomicU64,
    pub bos_get_requests_total: AtomicU64,
    pub dedup_hit_bytes_total: AtomicU64,
    pub dedup_hit_chunks_total: AtomicU64,
    pub pack_blobs_written_total: AtomicU64,
    pub pack_members_written_total: AtomicU64,
    pub commit_batches_total: AtomicU64,
    pub commit_writes_total: AtomicU64,
    pub disk_cache_hits_total: AtomicU64,
    pub ram_cache_hits_total: AtomicU64,
    pub bos_fetches_total: AtomicU64,

    // Additional diagnostic counters
    pub bos_retries_total: AtomicU64,
    pub bos_errors_total: AtomicU64,
    pub flush_cycles_total: AtomicU64,
    pub flush_materialization_waits_total: AtomicU64,
    pub coalesced_range_gets_total: AtomicU64,
    pub stage_spill_bytes_total: AtomicU64,
    pub discarded_dirty_bytes_total: AtomicU64,
    pub read_plan_cache_hits_total: AtomicU64,
    pub read_plan_rpc_total: AtomicU64,
    pub read_prefetch_chunks_total: AtomicU64,
    pub stale_digest_reuploads_total: AtomicU64,
    pub enoent_commit_retries_total: AtomicU64,
    pub enoent_commit_drops_total: AtomicU64,
    pub writeback_permanent_errors_total: AtomicU64,
    pub bos_read_throttle_ms_total: AtomicU64,
    pub bos_write_throttle_ms_total: AtomicU64,
    pub qos_throttled_ns_total: AtomicU64,
    pub cas_skipped_low_free_total: AtomicU64,
    /// Best-effort clean disk inserts skipped because all write permits were in use.
    pub cas_skipped_saturated_total: AtomicU64,
    /// Per-wave unique disk CAS candidates skipped by the write policy.
    pub cas_skipped_write_policy_total: AtomicU64,
    /// New clean disk cache entries below the configured minimum size.
    pub cas_skipped_small_total: AtomicU64,
    pub dirty_backpressure_timeouts_total: AtomicU64,
    pub rss_soft_events_total: AtomicU64,
    pub rss_hard_events_total: AtomicU64,
    pub dtf1_conn_rejected_total: AtomicU64,

    // Gauges
    pub dirty_bytes: AtomicU64,
    pub ram_cache_bytes: AtomicU64,
    pub disk_cache_bytes: AtomicU64,
    pub known_durable_digests: AtomicU64,
    pub staged_bytes: AtomicU64,
    pub spill_used_bytes: AtomicU64,
    pub inflight_data_bytes: AtomicU64,
    /// Frozen dirty and stage bytes from claim through release or recovery.
    pub flush_claimed_bytes: AtomicU64,
    pub flush_claimed_batches: AtomicU64,
    /// Admitted flush payload bounds, distinct from dirty spans and idle caches.
    pub flush_materialization_bytes: AtomicU64,
    pub flush_materialization_peak_bytes: AtomicU64,
    pub flush_materialization_limit_bytes: AtomicU64,
    pub rss_bytes: AtomicU64,
    pub rss_limit_bytes: AtomicU64,
    pub active_connections: AtomicU64,
    pub pending_enoent_chunks: AtomicU64,
    // Effective per-mountpoint configuration gauges
    pub ram_read_limit_bytes: AtomicU64,
    pub ram_write_limit_bytes: AtomicU64,
    pub disk_cache_limit_bytes: AtomicU64,
    pub disk_cache_on_write: AtomicU64,
    pub disk_cache_min_entry_bytes: AtomicU64,
    pub max_spill_limit_bytes: AtomicU64,
    pub max_dirty_limit_bytes: AtomicU64,
    pub bos_pool_idle_limit: AtomicU64,
    pub bos_max_concurrency_limit: AtomicU64,
    pub read_bps_limit: AtomicU64,
    pub write_bps_limit: AtomicU64,
}

impl Metrics {
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);
        let counters: &[(&str, &AtomicU64)] = &[
            ("dtfs_clientd_write_bytes_total", &self.write_bytes_total),
            ("dtfs_clientd_read_bytes_total", &self.read_bytes_total),
            ("dtfs_clientd_bos_put_bytes_total", &self.bos_put_bytes_total),
            ("dtfs_clientd_bos_put_requests_total", &self.bos_put_requests_total),
            ("dtfs_clientd_bos_get_bytes_total", &self.bos_get_bytes_total),
            ("dtfs_clientd_bos_get_requests_total", &self.bos_get_requests_total),
            ("dtfs_clientd_dedup_hit_bytes_total", &self.dedup_hit_bytes_total),
            ("dtfs_clientd_dedup_hit_chunks_total", &self.dedup_hit_chunks_total),
            ("dtfs_clientd_pack_blobs_written_total", &self.pack_blobs_written_total),
            ("dtfs_clientd_pack_members_written_total", &self.pack_members_written_total),
            ("dtfs_clientd_commit_batches_total", &self.commit_batches_total),
            ("dtfs_clientd_commit_writes_total", &self.commit_writes_total),
            ("dtfs_clientd_disk_cache_hits_total", &self.disk_cache_hits_total),
            ("dtfs_clientd_ram_cache_hits_total", &self.ram_cache_hits_total),
            ("dtfs_clientd_bos_fetches_total", &self.bos_fetches_total),
            ("dtfs_clientd_bos_retries_total", &self.bos_retries_total),
            ("dtfs_clientd_bos_errors_total", &self.bos_errors_total),
            ("dtfs_clientd_flush_cycles_total", &self.flush_cycles_total),
            ("dtfs_clientd_flush_materialization_waits_total", &self.flush_materialization_waits_total),
            ("dtfs_clientd_coalesced_range_gets_total", &self.coalesced_range_gets_total),
            ("dtfs_clientd_stage_spill_bytes_total", &self.stage_spill_bytes_total),
            ("dtfs_clientd_discarded_dirty_bytes_total", &self.discarded_dirty_bytes_total),
            ("dtfs_clientd_read_plan_cache_hits_total", &self.read_plan_cache_hits_total),
            ("dtfs_clientd_read_plan_rpc_total", &self.read_plan_rpc_total),
            ("dtfs_clientd_read_prefetch_chunks_total", &self.read_prefetch_chunks_total),
            ("dtfs_clientd_stale_digest_reuploads_total", &self.stale_digest_reuploads_total),
            ("dtfs_clientd_enoent_commit_retries_total", &self.enoent_commit_retries_total),
            ("dtfs_clientd_enoent_commit_drops_total", &self.enoent_commit_drops_total),
            (
                "dtfs_clientd_writeback_permanent_errors_total",
                &self.writeback_permanent_errors_total,
            ),
            ("dtfs_clientd_bos_read_throttle_ms_total", &self.bos_read_throttle_ms_total),
            ("dtfs_clientd_bos_write_throttle_ms_total", &self.bos_write_throttle_ms_total),
            ("dtfs_clientd_qos_throttled_ns_total", &self.qos_throttled_ns_total),
            ("dtfs_clientd_cas_skipped_low_free_total", &self.cas_skipped_low_free_total),
            ("dtfs_clientd_cas_skipped_saturated_total", &self.cas_skipped_saturated_total),
            ("dtfs_clientd_cas_skipped_write_policy_total", &self.cas_skipped_write_policy_total),
            ("dtfs_clientd_cas_skipped_small_total", &self.cas_skipped_small_total),
            (
                "dtfs_clientd_dirty_backpressure_timeouts_total",
                &self.dirty_backpressure_timeouts_total,
            ),
            ("dtfs_clientd_rss_soft_events_total", &self.rss_soft_events_total),
            ("dtfs_clientd_rss_hard_events_total", &self.rss_hard_events_total),
            ("dtfs_clientd_dtf1_conn_rejected_total", &self.dtf1_conn_rejected_total),
        ];
        for (name, metric) in counters {
            let val = metric.load(Ordering::Relaxed);
            let _ = writeln!(out, "# TYPE {name} counter\n{name} {val}");
        }
        let gauges: &[(&str, &AtomicU64)] = &[
            ("dtfs_clientd_dirty_bytes", &self.dirty_bytes),
            ("dtfs_clientd_ram_cache_bytes", &self.ram_cache_bytes),
            ("dtfs_clientd_disk_cache_bytes", &self.disk_cache_bytes),
            ("dtfs_clientd_known_durable_digests", &self.known_durable_digests),
            ("dtfs_clientd_staged_bytes", &self.staged_bytes),
            ("dtfs_clientd_spill_used_bytes", &self.spill_used_bytes),
            ("dtfs_clientd_inflight_data_bytes", &self.inflight_data_bytes),
            ("dtfs_clientd_flush_claimed_bytes", &self.flush_claimed_bytes),
            ("dtfs_clientd_flush_claimed_batches", &self.flush_claimed_batches),
            ("dtfs_clientd_flush_materialization_bytes", &self.flush_materialization_bytes),
            ("dtfs_clientd_flush_materialization_peak_bytes", &self.flush_materialization_peak_bytes),
            ("dtfs_clientd_flush_materialization_limit_bytes", &self.flush_materialization_limit_bytes),
            ("dtfs_clientd_rss_bytes", &self.rss_bytes),
            ("dtfs_clientd_rss_limit_bytes", &self.rss_limit_bytes),
            ("dtfs_clientd_active_connections", &self.active_connections),
            ("dtfs_clientd_pending_enoent_chunks", &self.pending_enoent_chunks),
            ("dtfs_clientd_ram_read_limit_bytes", &self.ram_read_limit_bytes),
            ("dtfs_clientd_ram_write_limit_bytes", &self.ram_write_limit_bytes),
            ("dtfs_clientd_disk_cache_limit_bytes", &self.disk_cache_limit_bytes),
            ("dtfs_clientd_disk_cache_on_write", &self.disk_cache_on_write),
            ("dtfs_clientd_disk_cache_min_entry_bytes", &self.disk_cache_min_entry_bytes),
            ("dtfs_clientd_max_spill_limit_bytes", &self.max_spill_limit_bytes),
            ("dtfs_clientd_max_dirty_limit_bytes", &self.max_dirty_limit_bytes),
            ("dtfs_clientd_bos_pool_idle_limit", &self.bos_pool_idle_limit),
            ("dtfs_clientd_bos_max_concurrency_limit", &self.bos_max_concurrency_limit),
            ("dtfs_clientd_read_bps_limit", &self.read_bps_limit),
            ("dtfs_clientd_write_bps_limit", &self.write_bps_limit),
        ];
        for (name, metric) in gauges {
            let val = metric.load(Ordering::Relaxed);
            let _ = writeln!(out, "# TYPE {name} gauge\n{name} {val}");
        }
        out
    }
}
