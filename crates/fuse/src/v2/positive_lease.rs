//! A mount-local, one-way proof of continuous exclusive metadata authority.
//! It never changes kernel TTLs, refreshes cache contents, or grants a lease.
use dtfs_client::ClaimGrant;
use dtfs_proto_types::direct::{CoherenceLeaseReply, CoherenceMode, EffectiveMountPolicy};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// Unlike Instant on Linux, BOOTTIME includes host suspend. Clock failure or
// overflow is never permission to serve an expired positive.
pub(super) fn now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is writable for the complete call.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return 0;
    }
    u64::try_from(ts.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|s| s.checked_add(ts.tv_nsec as u64))
        .unwrap_or(0)
}

fn deadline(sent: u64, seconds: u64) -> u64 {
    // Never start the validity interval at response time. Reserve a second
    // of guard time and reject invalid or impractical server TTLs.
    if sent == 0 || !(2..=3600).contains(&seconds) {
        return 0;
    }
    sent.checked_add((seconds - 1) * 1_000_000_000).unwrap_or(0)
}

pub(super) struct PositiveLease {
    mount: u64,
    root: u64,
    claim_epoch: u64,
    coherence_epoch: u64,
    pub(super) cache_epoch: u64,
    policy: Option<EffectiveMountPolicy>,
    claim_until: AtomicU64,
    coherence_until: AtomicU64,
    first_frame_until: u64,
    stream_until: AtomicU64,
    last_seq: AtomicU64,
    fenced: AtomicBool,
    heartbeat_count: AtomicU64,
    pub(super) getattr_hits: AtomicU64,
    pub(super) statx_hits: AtomicU64,
    pub(super) lookup_hits: AtomicU64,
    pub(super) fallbacks: AtomicU64,
}

impl PositiveLease {
    pub(super) fn new(
        mount: u64,
        root: u64,
        cache_epoch: u64,
        claim_sent: u64,
        claim: &ClaimGrant,
        lease_sent: u64,
        lease: &CoherenceLeaseReply,
    ) -> Option<Self> {
        if mount == 0
            || root == 0
            || cache_epoch == 0
            || !claim.is_granted()
            || claim.epoch == 0
            || lease.mount_id != mount
            || lease.root_ino != root
            || lease.lease_epoch == 0
            || lease.recall_pending
            || lease.mode != CoherenceMode::SingleWriter
            || lease
                .policy
                .as_ref()
                .is_some_and(|p| p.allow_anonymous || p.meta_iops != 0)
        {
            return None;
        }
        Some(Self {
            mount,
            root,
            claim_epoch: claim.epoch,
            coherence_epoch: lease.lease_epoch,
            cache_epoch,
            policy: lease.policy.clone(),
            claim_until: AtomicU64::new(deadline(claim_sent, claim.lease_seconds.into())),
            coherence_until: AtomicU64::new(deadline(lease_sent, lease.lease_ttl_secs)),
            // Independent heartbeats cannot keep an unverified stream
            // pending forever. Measure from the original lease request.
            first_frame_until: deadline(
                lease_sent,
                super::coherence::STREAM_CHUNK_IDLE_TIMEOUT.as_secs(),
            ),
            stream_until: AtomicU64::new(0),
            last_seq: AtomicU64::new(lease.coherence_seq),
            fenced: AtomicBool::new(false),
            heartbeat_count: AtomicU64::new(0),
            getattr_hits: AtomicU64::new(0),
            statx_hits: AtomicU64::new(0),
            lookup_hits: AtomicU64::new(0),
            fallbacks: AtomicU64::new(0),
        })
    }

    pub(super) fn fence(&self) {
        self.fenced.store(true, Ordering::Release);
    }

    pub(super) fn observe_epoch(&self, epoch: u64) {
        if epoch != self.coherence_epoch {
            self.fence();
        }
    }

    fn continuous(&self, now: u64) -> bool {
        let stream_until = match self.stream_until.load(Ordering::Acquire) {
            0 => self.first_frame_until,
            latest => latest,
        };
        if now == 0
            || now >= self.claim_until.load(Ordering::Acquire)
            || now >= self.coherence_until.load(Ordering::Acquire)
            || now >= stream_until
        {
            self.fence();
        }
        !self.fenced.load(Ordering::Acquire)
    }

    pub(super) fn active(&self, now: u64, epoch: u64) -> bool {
        self.observe_epoch(epoch);
        self.continuous(now)
            && self.stream_until.load(Ordering::Acquire) > now
            && self.heartbeat_count.load(Ordering::Acquire) != 0
            && !self.fenced.load(Ordering::Acquire)
    }

    pub(super) fn stream_activity(&self, now: u64, idle_secs: u64) {
        let until = deadline(now, idle_secs);
        if self.continuous(now) && until > now {
            self.stream_until.store(until, Ordering::Release);
        } else {
            self.fence();
        }
    }

    pub(super) fn heartbeat(&self, sent: u64, now: u64, reply: &CoherenceLeaseReply) {
        let until = deadline(sent, reply.lease_ttl_secs);
        if !self.continuous(now)
            || sent > now
            || now >= until
            || reply.mount_id != self.mount
            || reply.root_ino != self.root
            || reply.lease_epoch != self.coherence_epoch
            || reply.recall_pending
            || reply.mode != CoherenceMode::SingleWriter
            || reply.policy != self.policy
            || reply.coherence_seq < self.last_seq.load(Ordering::Acquire)
        {
            self.fence();
            return;
        }
        self.last_seq.store(reply.coherence_seq, Ordering::Release);
        self.coherence_until.store(until, Ordering::Release);
        self.heartbeat_count.fetch_add(1, Ordering::Release);
    }

    pub(super) fn claim(&self, sent: u64, now: u64, grant: &ClaimGrant) {
        let until = deadline(sent, grant.lease_seconds.into());
        if !self.continuous(now)
            || sent > now
            || now >= until
            || !grant.is_granted()
            || grant.epoch != self.claim_epoch
        {
            self.fence();
            return;
        }
        self.claim_until.store(until, Ordering::Release);
    }

    pub(super) fn write_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let active = self.active(now_ns(), self.coherence_epoch);
        let _ = writeln!(
            out,
            "dtfs_fuse_exclusive_positive_active {}",
            u8::from(active)
        );
        let _ = writeln!(
            out,
            "dtfs_fuse_exclusive_positive_fenced {}",
            u8::from(self.fenced.load(Ordering::Acquire))
        );
        for (name, counter) in [
            ("heartbeats", &self.heartbeat_count),
            ("getattr_hits", &self.getattr_hits),
            ("statx_hits", &self.statx_hits),
            ("lookup_hits", &self.lookup_hits),
            ("fallbacks", &self.fallbacks),
        ] {
            let _ = writeln!(
                out,
                "dtfs_fuse_exclusive_positive_{name}_total {}",
                counter.load(Ordering::Relaxed)
            );
        }
    }
}
