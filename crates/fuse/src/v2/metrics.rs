//! Prometheus metrics for the native Linux 6.0+ FUSE v2 engine.

use super::abi::{opcode_name, NegotiatedCaps, FUSE_OPCODE_MAX};
use super::meta_cache::MetaCache;
use std::sync::{Arc, RwLock, Weak};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic hot-path counters with fixed-cost metadata shard snapshots on scrape.
pub struct FuseV2Metrics {
    cache: RwLock<Weak<MetaCache>>,
    pub(super) positive_lease: std::sync::OnceLock<Weak<super::positive_lease::PositiveLease>>,
    op_count: [AtomicU64; FUSE_OPCODE_MAX],
    op_errors: [AtomicU64; FUSE_OPCODE_MAX],
    op_latency_ns: [AtomicU64; FUSE_OPCODE_MAX],

    // Negotiated kernel capabilities (populated once on FUSE_INIT)
    pub fuse_kernel_minor: AtomicU64,
    pub fuse_negotiated_minor: AtomicU64,
    pub fuse_cap_writeback: AtomicU64,
    pub fuse_cap_splice: AtomicU64,
    pub fuse_cap_passthrough: AtomicU64,
    pub fuse_cap_io_uring: AtomicU64,
    pub fuse_cap_readdirplus: AtomicU64,
    pub fuse_cap_parallel_dirops: AtomicU64,
    pub fuse_max_pages: AtomicU64,
    pub fuse_max_background: AtomicU64,
    pub fuse_cloned_queues: AtomicU64,
    pub dev_fuse_uring_workers: AtomicU64,
    pub dev_fuse_blocking_workers: AtomicU64,
    pub reader_poll_active: AtomicU64,
    /// One attempt per admitted burst of zero-timeout polls, not per syscall.
    pub reader_poll_attempts_total: AtomicU64,
    pub reader_poll_ready_total: AtomicU64,
    pub reader_poll_budget_skips_total: AtomicU64,
    pub reader_poll_elapsed_ns_total: AtomicU64,
    pub request_inflight_limit: AtomicU64,
    pub request_full_frame_limit: AtomicU64,
    pub request_foreground_bytes_limit: AtomicU64,
    pub request_foreground_peak: AtomicU64,
    pub request_foreground_bytes_peak: AtomicU64,
    pub request_readdirplus_max_size: AtomicU64,
    pub request_writeback_reserve: AtomicU64,
    pub request_cleanup_limit: AtomicU64,
    pub request_admission_rejects_total: AtomicU64,
    pub request_task_rejects_total: AtomicU64,
    pub request_byte_rejects_total: AtomicU64,
    pub request_readdirplus_rejects_total: AtomicU64,
    pub request_readdirplus_discounted_total: AtomicU64,
    pub request_cleanup_inline_total: AtomicU64,

    // Passthrough (Linux 6.9+)
    pub passthrough_opens: AtomicU64,
    pub passthrough_closes: AtomicU64,
    pub passthrough_open_errors: AtomicU64,
    pub passthrough_active: AtomicU64,

    // Zero-copy splice(2)
    pub splice_read_bytes: AtomicU64,
    pub splice_write_bytes: AtomicU64,
    pub splice_fallbacks: AtomicU64,

    // Metadata cache & zero-BOS xattr digest
    pub meta_cache_hits: AtomicU64,
    pub meta_cache_misses: AtomicU64,
    pub dir_cache_hits: AtomicU64,
    pub dir_cache_misses: AtomicU64,
    pub neg_cache_hits: AtomicU64,
    pub xattr_sha256_zero_bos_hits: AtomicU64,

    // Kernel notifications
    pub notify_inval_total: AtomicU64,
    pub notify_inval_errors: AtomicU64,
    pub notify_inval_dropped: AtomicU64,
    pub notify_queue_full_total: AtomicU64,
    pub notify_queue_peak: AtomicU64,
    pub proactive_reclaim_deferred_total: AtomicU64,
    pub proactive_reclaim_scans_total: AtomicU64,
    pub proactive_dentry_expires: AtomicU64,
    pub proactive_confirmed: AtomicU64,
    pub proactive_unconfirmed: AtomicU64,

    // Adaptive cross-client coherence (/api/v1/coherence/*)
    pub coherence_stream_connected: AtomicU64,
    pub coherence_lease_epoch: AtomicU64,
    pub coherence_mode_shared: AtomicU64,
    pub coherence_events_total: AtomicU64,
    pub coherence_recalls_total: AtomicU64,
    pub coherence_promotions_total: AtomicU64,
    pub coherence_resyncs_total: AtomicU64,

    // Exclusive mount claim renewal / server-restart recovery
    pub claim_degraded: AtomicU64,
    pub claim_epoch_moves: AtomicU64,

    // Close batcher / handle release retries & errors
    pub close_retries_total: AtomicU64,
    pub close_errors_total: AtomicU64,

    // MetaCache & auxiliary tracking table sizes (refreshed by maintenance loop)
    pub meta_cache_inodes: AtomicU64,
    pub meta_cache_pinned_inodes: AtomicU64,
    pub meta_cache_cold_inodes: AtomicU64,
    pub meta_cache_barriers: AtomicU64,
    pub meta_cache_complete_dirs: AtomicU64,
    pub meta_cache_dir_entries: AtomicU64,
    pub parent_map_entries: AtomicU64,
    pub known_dirs_entries: AtomicU64,

    // Hard resource limits, RSS governor, QoS & quota parity (v0.3.0)
    pub rss_bytes: AtomicU64,
    pub rss_limit_bytes: AtomicU64,
    pub open_handles: AtomicU64,
    pub open_dir_handles: AtomicU64,
    pub unlinked_tmpfiles: AtomicU64,
    pub auth_revoked: AtomicU64,
    pub hard_reclaims_total: AtomicU64,
    pub emfile_rejects_total: AtomicU64,
    pub qos_throttled_ns_total: AtomicU64,
    pub edquot_sync_barriers_total: AtomicU64,
    pub rss_soft_events_total: AtomicU64,
    pub rss_hard_events_total: AtomicU64,
    pub rss_lookup_rejects_total: AtomicU64,
}

impl Default for FuseV2Metrics {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct LiveReader<'a>(&'a AtomicU64);

impl<'a> LiveReader<'a> {
    pub(super) fn enter(count: &'a AtomicU64) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for LiveReader<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl FuseV2Metrics {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(Weak::new()),
            positive_lease: std::sync::OnceLock::new(),
            op_count: std::array::from_fn(|_| AtomicU64::new(0)),
            op_errors: std::array::from_fn(|_| AtomicU64::new(0)),
            op_latency_ns: std::array::from_fn(|_| AtomicU64::new(0)),
            fuse_kernel_minor: AtomicU64::new(0),
            fuse_negotiated_minor: AtomicU64::new(0),
            fuse_cap_writeback: AtomicU64::new(0),
            fuse_cap_splice: AtomicU64::new(0),
            fuse_cap_passthrough: AtomicU64::new(0),
            fuse_cap_io_uring: AtomicU64::new(0),
            fuse_cap_readdirplus: AtomicU64::new(0),
            fuse_cap_parallel_dirops: AtomicU64::new(0),
            fuse_max_pages: AtomicU64::new(0),
            fuse_max_background: AtomicU64::new(0),
            fuse_cloned_queues: AtomicU64::new(0),
            dev_fuse_uring_workers: AtomicU64::new(0),
            dev_fuse_blocking_workers: AtomicU64::new(0),
            reader_poll_active: AtomicU64::new(0),
            reader_poll_attempts_total: AtomicU64::new(0),
            reader_poll_ready_total: AtomicU64::new(0),
            reader_poll_budget_skips_total: AtomicU64::new(0),
            reader_poll_elapsed_ns_total: AtomicU64::new(0),
            request_inflight_limit: AtomicU64::new(0),
            request_full_frame_limit: AtomicU64::new(0),
            request_foreground_bytes_limit: AtomicU64::new(0),
            request_foreground_peak: AtomicU64::new(0),
            request_foreground_bytes_peak: AtomicU64::new(0),
            request_readdirplus_max_size: AtomicU64::new(0),
            request_writeback_reserve: AtomicU64::new(0),
            request_cleanup_limit: AtomicU64::new(0),
            request_admission_rejects_total: AtomicU64::new(0),
            request_task_rejects_total: AtomicU64::new(0),
            request_byte_rejects_total: AtomicU64::new(0),
            request_readdirplus_rejects_total: AtomicU64::new(0),
            request_readdirplus_discounted_total: AtomicU64::new(0),
            request_cleanup_inline_total: AtomicU64::new(0),
            passthrough_opens: AtomicU64::new(0),
            passthrough_closes: AtomicU64::new(0),
            passthrough_open_errors: AtomicU64::new(0),
            passthrough_active: AtomicU64::new(0),
            splice_read_bytes: AtomicU64::new(0),
            splice_write_bytes: AtomicU64::new(0),
            splice_fallbacks: AtomicU64::new(0),
            meta_cache_hits: AtomicU64::new(0),
            meta_cache_misses: AtomicU64::new(0),
            dir_cache_hits: AtomicU64::new(0),
            dir_cache_misses: AtomicU64::new(0),
            neg_cache_hits: AtomicU64::new(0),
            xattr_sha256_zero_bos_hits: AtomicU64::new(0),
            notify_inval_total: AtomicU64::new(0),
            notify_inval_errors: AtomicU64::new(0),
            notify_inval_dropped: AtomicU64::new(0),
            notify_queue_full_total: AtomicU64::new(0),
            notify_queue_peak: AtomicU64::new(0),
            proactive_reclaim_deferred_total: AtomicU64::new(0),
            proactive_reclaim_scans_total: AtomicU64::new(0),
            proactive_dentry_expires: AtomicU64::new(0),
            proactive_confirmed: AtomicU64::new(0),
            proactive_unconfirmed: AtomicU64::new(0),
            coherence_stream_connected: AtomicU64::new(0),
            coherence_lease_epoch: AtomicU64::new(0),
            coherence_mode_shared: AtomicU64::new(0),
            coherence_events_total: AtomicU64::new(0),
            coherence_recalls_total: AtomicU64::new(0),
            coherence_promotions_total: AtomicU64::new(0),
            coherence_resyncs_total: AtomicU64::new(0),
            claim_degraded: AtomicU64::new(0),
            claim_epoch_moves: AtomicU64::new(0),
            close_retries_total: AtomicU64::new(0),
            close_errors_total: AtomicU64::new(0),
            meta_cache_inodes: AtomicU64::new(0),
            meta_cache_pinned_inodes: AtomicU64::new(0),
            meta_cache_cold_inodes: AtomicU64::new(0),
            meta_cache_barriers: AtomicU64::new(0),
            meta_cache_complete_dirs: AtomicU64::new(0),
            meta_cache_dir_entries: AtomicU64::new(0),
            parent_map_entries: AtomicU64::new(0),
            known_dirs_entries: AtomicU64::new(0),
            rss_bytes: AtomicU64::new(0),
            rss_limit_bytes: AtomicU64::new(0),
            open_handles: AtomicU64::new(0),
            open_dir_handles: AtomicU64::new(0),
            unlinked_tmpfiles: AtomicU64::new(0),
            auth_revoked: AtomicU64::new(0),
            hard_reclaims_total: AtomicU64::new(0),
            emfile_rejects_total: AtomicU64::new(0),
            qos_throttled_ns_total: AtomicU64::new(0),
            edquot_sync_barriers_total: AtomicU64::new(0),
            rss_soft_events_total: AtomicU64::new(0),
            rss_hard_events_total: AtomicU64::new(0),
            rss_lookup_rejects_total: AtomicU64::new(0),
        }
    }

    /// Record completion of a FUSE request.
    #[inline]
    pub fn record_op(&self, opcode: u32, latency_ns: u64, is_error: bool) {
        let idx = opcode as usize;
        if idx < FUSE_OPCODE_MAX {
            self.op_count[idx].fetch_add(1, Ordering::Relaxed);
            self.op_latency_ns[idx].fetch_add(latency_ns, Ordering::Relaxed);
            if is_error {
                self.op_errors[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Return the total request count recorded for `opcode`.
    #[inline]
    pub fn op_count(&self, opcode: u32) -> u64 {
        let idx = opcode as usize;
        if idx < FUSE_OPCODE_MAX {
            self.op_count[idx].load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Return the total latency (ns) recorded for `opcode`.
    #[inline]
    pub fn op_latency_ns(&self, opcode: u32) -> u64 {
        let idx = opcode as usize;
        if idx < FUSE_OPCODE_MAX {
            self.op_latency_ns[idx].load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Record negotiated capabilities and queue count after `FUSE_INIT`.
    pub fn record_negotiated_caps(&self, caps: &NegotiatedCaps, cloned_queues: usize) {
        self.fuse_kernel_minor
            .store(caps.kernel_minor as u64, Ordering::Relaxed);
        self.fuse_negotiated_minor
            .store(caps.negotiated_minor as u64, Ordering::Relaxed);
        self.fuse_cap_writeback
            .store(u64::from(caps.writeback_cache), Ordering::Relaxed);
        self.fuse_cap_splice.store(
            u64::from(caps.splice_read || caps.splice_write),
            Ordering::Relaxed,
        );
        self.fuse_cap_passthrough
            .store(u64::from(caps.passthrough), Ordering::Relaxed);
        self.fuse_cap_io_uring
            .store(u64::from(caps.over_io_uring), Ordering::Relaxed);
        self.fuse_cap_readdirplus
            .store(u64::from(caps.do_readdirplus), Ordering::Relaxed);
        self.fuse_cap_parallel_dirops
            .store(u64::from(caps.parallel_dirops), Ordering::Relaxed);
        self.fuse_max_pages
            .store(caps.max_pages as u64, Ordering::Relaxed);
        self.fuse_max_background
            .store(caps.max_background as u64, Ordering::Relaxed);
        self.fuse_cloned_queues
            .store(cloned_queues as u64, Ordering::Relaxed);
    }

    pub(super) fn attach_cache(&self, cache: &Arc<MetaCache>) {
        *self.cache.write().unwrap_or_else(|p| p.into_inner()) = Arc::downgrade(cache);
    }

    /// Render all FUSE v2 metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let cache = self.cache.read().unwrap_or_else(|p| p.into_inner()).upgrade();
        let snapshot = cache.map(|cache| cache.snapshot());
        let mut out = String::with_capacity(4096);
        if let Some(lease) = self.positive_lease.get().and_then(Weak::upgrade) {
            lease.write_metrics(&mut out);
        }

        let _ = writeln!(
            out,
            "# HELP dtfs_fuse_v2_op_total Total FUSE v2 requests handled by opcode."
        );
        let _ = writeln!(out, "# TYPE dtfs_fuse_v2_op_total counter");
        for op in 1..FUSE_OPCODE_MAX {
            let count = self.op_count[op].load(Ordering::Relaxed);
            if count > 0 {
                let _ = writeln!(
                    out,
                    "dtfs_fuse_v2_op_total{{op=\"{}\"}} {}",
                    opcode_name(op as u32),
                    count
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP dtfs_fuse_v2_op_errors_total Total FUSE v2 error replies by opcode."
        );
        let _ = writeln!(out, "# TYPE dtfs_fuse_v2_op_errors_total counter");
        for op in 1..FUSE_OPCODE_MAX {
            let errs = self.op_errors[op].load(Ordering::Relaxed);
            if errs > 0 {
                let _ = writeln!(
                    out,
                    "dtfs_fuse_v2_op_errors_total{{op=\"{}\"}} {}",
                    opcode_name(op as u32),
                    errs
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP dtfs_fuse_v2_op_latency_ns_sum Cumulative FUSE v2 opcode latency in nanoseconds."
        );
        let _ = writeln!(out, "# TYPE dtfs_fuse_v2_op_latency_ns_sum counter");
        for op in 1..FUSE_OPCODE_MAX {
            let ns = self.op_latency_ns[op].load(Ordering::Relaxed);
            if ns > 0 {
                let _ = writeln!(
                    out,
                    "dtfs_fuse_v2_op_latency_ns_sum{{op=\"{}\"}} {}",
                    opcode_name(op as u32),
                    ns
                );
            }
        }

        let gauges = [
            ("dtfs_fuse_request_inflight_limit", &self.request_inflight_limit),
            ("dtfs_fuse_request_full_frame_limit", &self.request_full_frame_limit),
            ("dtfs_fuse_request_foreground_bytes_limit", &self.request_foreground_bytes_limit),
            ("dtfs_fuse_request_foreground_peak", &self.request_foreground_peak),
            ("dtfs_fuse_request_foreground_bytes_peak", &self.request_foreground_bytes_peak),
            ("dtfs_fuse_request_readdirplus_max_size", &self.request_readdirplus_max_size),
            ("dtfs_fuse_request_writeback_reserve", &self.request_writeback_reserve),
            ("dtfs_fuse_request_cleanup_limit", &self.request_cleanup_limit),
            ("dtfs_fuse_kernel_minor", &self.fuse_kernel_minor),
            ("dtfs_fuse_negotiated_minor", &self.fuse_negotiated_minor),
            ("dtfs_fuse_cap_writeback", &self.fuse_cap_writeback),
            ("dtfs_fuse_cap_splice", &self.fuse_cap_splice),
            ("dtfs_fuse_cap_passthrough", &self.fuse_cap_passthrough),
            ("dtfs_fuse_cap_io_uring", &self.fuse_cap_io_uring),
            ("dtfs_fuse_cap_readdirplus", &self.fuse_cap_readdirplus),
            ("dtfs_fuse_cap_parallel_dirops", &self.fuse_cap_parallel_dirops),
            ("dtfs_fuse_max_pages", &self.fuse_max_pages),
            ("dtfs_fuse_max_background", &self.fuse_max_background),
            ("dtfs_fuse_cloned_queues", &self.fuse_cloned_queues),
            ("dtfs_fuse_dev_uring_workers", &self.dev_fuse_uring_workers),
            ("dtfs_fuse_dev_blocking_workers", &self.dev_fuse_blocking_workers),
            ("dtfs_fuse_reader_poll_active", &self.reader_poll_active),
            ("dtfs_fuse_notify_queue_peak", &self.notify_queue_peak),
            ("dtfs_fuse_passthrough_active", &self.passthrough_active),
            (
                "dtfs_fuse_coherence_stream_connected",
                &self.coherence_stream_connected,
            ),
            ("dtfs_fuse_coherence_lease_epoch", &self.coherence_lease_epoch),
            ("dtfs_fuse_coherence_mode_shared", &self.coherence_mode_shared),
            ("dtfs_fuse_claim_degraded", &self.claim_degraded),
            ("dtfs_fuse_meta_cache_inodes", &self.meta_cache_inodes),
            (
                "dtfs_fuse_meta_cache_pinned_inodes",
                &self.meta_cache_pinned_inodes,
            ),
            (
                "dtfs_fuse_meta_cache_cold_inodes",
                &self.meta_cache_cold_inodes,
            ),
            ("dtfs_fuse_meta_cache_barriers", &self.meta_cache_barriers),
            (
                "dtfs_fuse_meta_cache_complete_dirs",
                &self.meta_cache_complete_dirs,
            ),
            (
                "dtfs_fuse_meta_cache_dir_entries",
                &self.meta_cache_dir_entries,
            ),
            ("dtfs_fuse_parent_map_entries", &self.parent_map_entries),
            ("dtfs_fuse_known_dirs_entries", &self.known_dirs_entries),
            ("dtfs_fuse_rss_bytes", &self.rss_bytes),
            ("dtfs_fuse_rss_limit_bytes", &self.rss_limit_bytes),
            ("dtfs_fuse_open_handles", &self.open_handles),
            ("dtfs_fuse_open_dir_handles", &self.open_dir_handles),
            ("dtfs_fuse_unlinked_tmpfiles", &self.unlinked_tmpfiles),
            ("dtfs_fuse_auth_revoked", &self.auth_revoked),
        ];
        for (name, atom) in gauges {
            let value = match (name, &snapshot) {
                ("dtfs_fuse_meta_cache_inodes", Some(s)) => s.inodes,
                ("dtfs_fuse_meta_cache_pinned_inodes", Some(s)) => s.pinned,
                ("dtfs_fuse_meta_cache_cold_inodes", Some(s)) => s.cold,
                ("dtfs_fuse_meta_cache_complete_dirs", Some(s)) => s.complete_dirs,
                ("dtfs_fuse_meta_cache_dir_entries", Some(s)) => s.positive_names,
                _ => atom.load(Ordering::Relaxed),
            };
            let _ = writeln!(out, "# TYPE {name} gauge");
            let _ = writeln!(out, "{name} {value}");
        }
        if let Some(s) = snapshot {
            for (name, value) in [
                ("positive_names", s.positive_names),
                ("retained_inodes", s.forgotten_resident),
                ("retained_dirs", s.forgotten_dirs),
                ("negative_names", s.negative_names),
                ("unpinned_inodes", s.inodes.saturating_sub(s.pinned)),
            ] {
                let _ = writeln!(out, "# TYPE dtfs_fuse_meta_cache_{name} gauge");
                let _ = writeln!(out, "dtfs_fuse_meta_cache_{name} {value}");
            }
            for (name, value) in [
                ("inode_evictions", s.evicted_inodes),
                ("final_forgets", s.final_forgets),
                ("forget_retained", s.retained_total),
                ("forget_repinned", s.repinned_total),
                ("forget_evictions", s.forgotten_evictions),
                ("list_pressure_admitted", s.list_pressure_admitted),
                ("list_pressure_evictions", s.list_pressure_evictions),
                ("list_pressure_skipped", s.list_pressure_skipped),
                ("list_pressure_readbacks", s.list_pressure_readbacks),
                ("name_evictions", s.evicted_names),
                ("transferred_name_slots", s.transferred_name_slots),
                ("inode_invalidations", s.invalidated_inodes),
                ("name_invalidations", s.invalidated_names),
                ("maintenance_inspected", s.maintenance_inspected),
                ("reclaim_inspected", s.reclaim_inspected),
                ("fresh_attr_hits", s.attr_hits),
                ("fresh_attr_misses", s.attr_misses),
                ("fresh_name_hits", s.name_hits),
                ("fresh_negative_hits", s.negative_hits),
                ("fresh_name_misses", s.name_misses),
            ] {
                let _ = writeln!(out, "# TYPE dtfs_fuse_meta_cache_{name}_total counter");
                let _ = writeln!(out, "dtfs_fuse_meta_cache_{name}_total {value}");
            }
        }

        let counters = [
            ("dtfs_fuse_reader_poll_attempts_total", &self.reader_poll_attempts_total),
            ("dtfs_fuse_reader_poll_ready_total", &self.reader_poll_ready_total),
            ("dtfs_fuse_reader_poll_budget_skips_total", &self.reader_poll_budget_skips_total),
            ("dtfs_fuse_reader_poll_elapsed_ns_total", &self.reader_poll_elapsed_ns_total),
            ("dtfs_fuse_request_admission_rejects_total", &self.request_admission_rejects_total),
            ("dtfs_fuse_request_task_rejects_total", &self.request_task_rejects_total),
            ("dtfs_fuse_request_byte_rejects_total", &self.request_byte_rejects_total),
            ("dtfs_fuse_request_readdirplus_rejects_total", &self.request_readdirplus_rejects_total),
            ("dtfs_fuse_request_readdirplus_discounted_total", &self.request_readdirplus_discounted_total),
            ("dtfs_fuse_request_cleanup_inline_total", &self.request_cleanup_inline_total),
            ("dtfs_fuse_passthrough_opens_total", &self.passthrough_opens),
            ("dtfs_fuse_passthrough_closes_total", &self.passthrough_closes),
            (
                "dtfs_fuse_passthrough_open_errors_total",
                &self.passthrough_open_errors,
            ),
            ("dtfs_fuse_splice_read_bytes_total", &self.splice_read_bytes),
            ("dtfs_fuse_splice_write_bytes_total", &self.splice_write_bytes),
            ("dtfs_fuse_splice_fallbacks_total", &self.splice_fallbacks),
            ("dtfs_fuse_meta_cache_hits_total", &self.meta_cache_hits),
            ("dtfs_fuse_meta_cache_misses_total", &self.meta_cache_misses),
            ("dtfs_fuse_dir_cache_hits_total", &self.dir_cache_hits),
            ("dtfs_fuse_dir_cache_misses_total", &self.dir_cache_misses),
            ("dtfs_fuse_neg_cache_hits_total", &self.neg_cache_hits),
            (
                "dtfs_fuse_xattr_sha256_zero_bos_hits_total",
                &self.xattr_sha256_zero_bos_hits,
            ),
            ("dtfs_fuse_notify_inval_total", &self.notify_inval_total),
            ("dtfs_fuse_notify_inval_errors_total", &self.notify_inval_errors),
            ("dtfs_fuse_notify_inval_dropped_total", &self.notify_inval_dropped),
            ("dtfs_fuse_notify_queue_full_total", &self.notify_queue_full_total),
            ("dtfs_fuse_proactive_reclaim_deferred_total", &self.proactive_reclaim_deferred_total),
            ("dtfs_fuse_proactive_reclaim_scans_total", &self.proactive_reclaim_scans_total),
            ("dtfs_fuse_proactive_confirmed_total", &self.proactive_confirmed),
            ("dtfs_fuse_proactive_unconfirmed_total", &self.proactive_unconfirmed),
            (
                "dtfs_fuse_proactive_dentry_expires_total",
                &self.proactive_dentry_expires,
            ),
            (
                "dtfs_fuse_coherence_events_total",
                &self.coherence_events_total,
            ),
            (
                "dtfs_fuse_coherence_recalls_total",
                &self.coherence_recalls_total,
            ),
            (
                "dtfs_fuse_coherence_promotions_total",
                &self.coherence_promotions_total,
            ),
            (
                "dtfs_fuse_coherence_resyncs_total",
                &self.coherence_resyncs_total,
            ),
            ("dtfs_fuse_claim_epoch_moves_total", &self.claim_epoch_moves),
            ("dtfs_fuse_close_retries_total", &self.close_retries_total),
            ("dtfs_fuse_close_errors_total", &self.close_errors_total),
            ("dtfs_fuse_hard_reclaims_total", &self.hard_reclaims_total),
            ("dtfs_fuse_emfile_rejects_total", &self.emfile_rejects_total),
            ("dtfs_fuse_qos_throttled_ns_total", &self.qos_throttled_ns_total),
            (
                "dtfs_fuse_edquot_sync_barriers_total",
                &self.edquot_sync_barriers_total,
            ),
            ("dtfs_fuse_rss_soft_events_total", &self.rss_soft_events_total),
            ("dtfs_fuse_rss_hard_events_total", &self.rss_hard_events_total),
            ("dtfs_fuse_rss_lookup_rejects_total", &self.rss_lookup_rejects_total),
        ];
        for (name, atom) in counters {
            let _ = writeln!(out, "# TYPE {} counter", name);
            let _ = writeln!(out, "{} {}", name, atom.load(Ordering::Relaxed));
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::abi::{FUSE_GETATTR, FUSE_READ};

    #[test]
    fn metrics_record_and_render_prometheus() {
        let m = FuseV2Metrics::new();
        m.record_op(FUSE_GETATTR, 1500, false);
        m.record_op(FUSE_READ, 9000, true);
        m.splice_write_bytes.fetch_add(65536, Ordering::Relaxed);
        m.xattr_sha256_zero_bos_hits.fetch_add(3, Ordering::Relaxed);

        assert_eq!(m.op_count(FUSE_GETATTR), 1);
        assert_eq!(m.op_latency_ns(FUSE_READ), 9000);

        let text = m.render_prometheus();
        assert!(text.contains("dtfs_fuse_v2_op_total{op=\"getattr\"} 1"));
        assert!(text.contains("dtfs_fuse_v2_op_errors_total{op=\"read\"} 1"));
        assert!(text.contains("dtfs_fuse_splice_write_bytes_total 65536"));
        assert!(text.contains("dtfs_fuse_xattr_sha256_zero_bos_hits_total 3"));
        let blocking = LiveReader::enter(&m.dev_fuse_blocking_workers);
        let uring = LiveReader::enter(&m.dev_fuse_uring_workers);
        let other_uring = LiveReader::enter(&m.dev_fuse_uring_workers);
        let mixed = m.render_prometheus();
        assert!(mixed.contains("dtfs_fuse_dev_blocking_workers 1\n"));
        assert!(mixed.contains("dtfs_fuse_dev_uring_workers 2\n"));
        drop((blocking, uring));
        let remaining = m.render_prometheus();
        assert!(remaining.contains("dtfs_fuse_dev_blocking_workers 0\n"));
        assert!(remaining.contains("dtfs_fuse_dev_uring_workers 1\n"));
        drop(other_uring);
        assert!(m.render_prometheus().contains("dtfs_fuse_dev_uring_workers 0\n"));
    }
}
