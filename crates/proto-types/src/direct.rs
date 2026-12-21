//! Shared Client-Direct Object Storage Bypass & Cross-Client Coherence wire contracts.
//!
//! Frozen wire/JSON types shared by DTFS clients (`dtfs-client`, `dtfs-clientd`,
//! `dtfs-fuse`) and DTFS servers (`dtfs-core`, `dtfs-server`).
//! Object-storage credentials (AK/SK) are NEVER carried in any struct here.

use crate::constants::CHUNK;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum physical size of a single immutable `group-packs/<sha256>` blob (16 MiB).
pub const DIRECT_MAX_PACK_BYTES: usize = 16 * CHUNK;
/// Maximum number of digests accepted in a single `CheckDigests` request.
pub const DIRECT_MAX_CHECK_DIGESTS: usize = 4096;
/// Maximum number of packs accepted in a single `CommitDataBatch` request.
pub const DIRECT_MAX_COMMIT_PACKS: usize = 512;
/// Maximum number of chunk writes accepted in a single `CommitDataBatch` request.
pub const DIRECT_MAX_COMMIT_WRITES: usize = 8192;
/// Maximum number of read plans accepted in a single `GetReadPlanBatch` request.
pub const DIRECT_MAX_READ_PLAN_ITEMS: usize = 512;
/// Maximum number of keys pinned in a single `UploadLease` request.
pub const DIRECT_MAX_LEASE_KEYS: usize = 2048;
/// Minimum GC grace seconds enforced when `direct_bos` mode is active.
pub const DIRECT_MIN_GC_GRACE_SECS: u64 = 900;

pub const DIRECT_LAYOUT_PATH: &str = "/api/v1/direct/layout";
pub const DIRECT_CHECK_DIGESTS_PATH: &str = "/api/v1/direct/check-digests";
pub const DIRECT_COMMIT_BATCH_PATH: &str = "/api/v1/direct/commit-batch";
pub const DIRECT_READ_PLAN_BATCH_PATH: &str = "/api/v1/direct/read-plan-batch";
pub const DIRECT_UPLOAD_LEASE_PATH: &str = "/api/v1/direct/upload-lease";

// ---- Cross-Client Coherence Control Plane ----
pub const COHERENCE_LEASE_PATH: &str = "/api/v1/coherence/lease";
pub const COHERENCE_HEARTBEAT_PATH: &str = "/api/v1/coherence/heartbeat";
pub const COHERENCE_ACK_PATH: &str = "/api/v1/coherence/ack";
pub const COHERENCE_EVENTS_PATH: &str = "/api/v1/coherence/events";
pub const COHERENCE_STREAM_PATH: &str = "/api/v1/coherence/stream";
pub const COHERENCE_STATUS_PATH: &str = "/api/v1/coherence/status";

/// Validate a 64-char lowercase hex SHA-256 digest string.
pub fn is_valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Non-secret storage target descriptor returned by `GET /api/v1/direct/layout`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectBucketTarget {
    /// `"metadata"`, `"metadata-data"`, or `"data"`.
    pub role: String,
    pub bucket: String,
    pub prefix: String,
    pub endpoint: String,
    pub region: String,
}

/// Effective mount-level access, quota, and QoS policy pushed to clients (v0.3.0+).
///
/// All fields default to `0` / `false` (unlimited / unrestricted) for backward
/// wire compatibility with v0.2 servers and clients.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveMountPolicy {
    /// Monotonic policy revision epoch bumped whenever governance/QoS rules change.
    #[serde(default)]
    pub policy_epoch: u64,
    /// Effective read-only flag for this mount/principal.
    #[serde(default)]
    pub read_only: bool,
    /// Whether anonymous access is permitted on the mount root prefix.
    #[serde(default)]
    pub allow_anonymous: bool,
    /// Sustained read IOPS limit (`0` = unlimited).
    #[serde(default)]
    pub read_iops: u64,
    /// Sustained write IOPS limit (`0` = unlimited).
    #[serde(default)]
    pub write_iops: u64,
    /// Sustained metadata IOPS limit (`0` = unlimited).
    #[serde(default)]
    pub meta_iops: u64,
    /// Sustained read bandwidth limit in bytes/sec (`0` = unlimited).
    #[serde(default)]
    pub read_bps: u64,
    /// Sustained write bandwidth limit in bytes/sec (`0` = unlimited).
    #[serde(default)]
    pub write_bps: u64,
    /// Effective capacity quota ceiling in bytes (`0` = unlimited).
    #[serde(default)]
    pub quota_bytes: u64,
    /// Effective file/inode count quota ceiling (`0` = unlimited).
    #[serde(default)]
    pub quota_inodes: u64,
}

/// Remaining quota headroom reported by the server to trigger synchronous
/// client-side `EDQUOT` barriers before writeback overshoots hard quotas (v0.3.0+).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuotaHeadroom {
    #[serde(default)]
    pub bytes_used: u64,
    #[serde(default)]
    pub bytes_limit: u64,
    #[serde(default)]
    pub bytes_remaining: u64,
    #[serde(default)]
    pub inodes_used: u64,
    #[serde(default)]
    pub inodes_limit: u64,
    #[serde(default)]
    pub inodes_remaining: u64,
    /// When true, clients must switch from async buffered writeback to a
    /// synchronous commit barrier so quota exhaustion returns `EDQUOT` promptly.
    #[serde(default)]
    pub low_headroom: bool,
}

/// Authoritative storage geometry discovered by `dtfs-clientd` on startup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectStorageLayout {
    pub layout_epoch: u64,
    pub chunk_bytes: usize,
    pub max_pack_bytes: usize,
    pub gc_grace_seconds: u64,
    pub metadata_only: bool,
    /// Ordered shard targets matching FNV-1a32 sharding (`fnv1a32(digest) % N`).
    pub targets: Vec<DirectBucketTarget>,
    /// Optional local backend root when running unit/integration tests without remote object storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_backend: Option<String>,
    /// Optional v0.3.0 effective mount QoS/ACL/quota policy snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<EffectiveMountPolicy>,
    /// Optional v0.3.0 remaining quota headroom snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_headroom: Option<QuotaHeadroom>,
}

/// Client-side deduplication batch query against server's `durable_chunks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCheckDigestsRequest {
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCheckDigestsReply {
    /// Subset of requested digests already durably persisted in object storage.
    pub durable: Vec<String>,
}

/// Lease pinning in-flight client-uploaded object keys against `data-gc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectUploadLeaseRequest {
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub mount_id: u64,
    /// Object keys relative to bucket prefix, e.g. `"group-packs/<sha256>"` or `"chunks/<sha256>"`.
    pub keys: Vec<String>,
    /// Requested lease TTL in seconds (clamped server-side to `[30, 600]`).
    #[serde(default = "default_lease_ttl")]
    pub ttl_secs: u64,
    /// When true, releases `lease_id` immediately.
    #[serde(default)]
    pub release: bool,
}

fn default_lease_ttl() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectUploadLeaseReply {
    pub lease_id: String,
    pub expires_at_ns: u64,
    pub pinned_keys: usize,
}

/// One chunk member packed inside an immutable `group-packs/<pack>` blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPackMember {
    /// 64-hex SHA-256 digest of this member's raw chunk bytes.
    pub id: String,
    /// Byte offset inside `group-packs/<pack>`.
    pub offset: u32,
    /// Raw byte length (`1..=CHUNK`).
    pub len: u32,
}

/// Pack descriptor uploaded directly to object storage by the client before metadata commit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPackCommit {
    /// 64-hex SHA-256 digest of the physical `group-packs/<pack>` object.
    pub pack: String,
    pub members: Vec<DirectPackMember>,
}

/// Mtime policy for a committed write item (mirrors `DTFS_WRITE_FLAG_*`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DirectMtimeMode {
    #[default]
    Now,
    Preserve,
    Set,
    /// Clientd converts these zeroing writes to Set and carries the allocation
    /// change in the same object commit. Tail covers a short final page.
    #[serde(skip)]
    Punch,
    #[serde(skip)]
    PunchTail,
}

/// One committed file chunk write pointing to an already-uploaded chunk/pack member.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectWriteCommit {
    pub ino: u64,
    /// 1 MiB chunk index (`offset / CHUNK`).
    pub chunk_index: u64,
    /// Valid byte length of this chunk (`1..=CHUNK`).
    pub chunk_len: u32,
    /// Pages touched by this write, excluding RMW base bytes and zero padding.
    /// One bit per 4 KiB page, low bit first. Older clients and fully written
    /// chunks omit the bitmap and allocate the entire valid extent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_pages: Option<[u64; 4]>,
    /// Whole pages removed in the same commit. A preserved prefix may
    /// replace the object without adding any newly allocated pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub punched_pages: Option<[u64; 4]>,
    /// Minimum resulting file size (`stat.size = stat.size.max(file_size)`, or exact if `exact_size`).
    pub file_size: u64,
    /// When true, sets `stat.size = file_size` (used after local truncate + tail flush).
    #[serde(default)]
    pub exact_size: bool,
    /// 64-hex SHA-256 digest of the chunk bytes (either in `chunks/<digest>` or registered via `packs`).
    pub digest: String,
    #[serde(default)]
    pub mtime_mode: DirectMtimeMode,
    #[serde(default)]
    pub mtime_ns: u64,
}

/// Batched metadata commit sent after `dtfs-clientd` finishes uploading packs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCommitBatchRequest {
    #[serde(default)]
    pub mount_id: u64,
    #[serde(default)]
    pub claim_epoch: u64,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub packs: Vec<DirectPackCommit>,
    /// Standalone `chunks/<digest>` digests uploaded directly (not packed) to mark durable.
    #[serde(default)]
    pub standalone_digests: Vec<String>,
    #[serde(default)]
    pub writes: Vec<DirectWriteCommit>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectWriteCommitResult {
    pub ino: u64,
    pub chunk_index: u64,
    pub errno: i32,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub file_size: u64,
    /// True when `errno == ENOENT` because `ino` was already unlinked and reaped on
    /// the server (so `dtfs-clientd` can drop late writeback immediately without
    /// retrying as a pending `J_CREATE` race).
    #[serde(default, skip_serializing_if = "is_false")]
    pub unlinked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectCommitBatchReply {
    pub packs_registered: usize,
    pub durable_marked: usize,
    pub committed: usize,
    pub failed: usize,
    pub results: Vec<DirectWriteCommitResult>,
}

/// Request item for `POST /api/v1/direct/read-plan-batch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanItem {
    pub ino: u64,
    pub offset: u64,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanBatchRequest {
    pub reads: Vec<DirectReadPlanItem>,
}

/// Physical object location of a single immutable chunk or overlay payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectObjectLoc {
    /// Whole chunk object at `chunks/<digest>`.
    Chunk { digest: String },
    /// Slice inside a multi-MiB pack at `group-packs/<pack>` `[pack_offset .. pack_offset + pack_len)`.
    Packed {
        digest: String,
        pack: String,
        pack_offset: u32,
        pack_len: u32,
    },
}

/// Legacy 4 KiB page overlay within a 1 MiB chunk (for seamless v0.1.5 backward compatibility).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPageOverlay {
    /// Page index within the 1 MiB chunk (`0..256`, byte offset = `page_in_chunk * 4096`).
    pub page_in_chunk: u16,
    pub loc: DirectObjectLoc,
}

/// Read slice for one 1 MiB chunk intersection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectReadExtent {
    /// 1 MiB chunk index.
    pub chunk_index: u64,
    /// Offset within the 1 MiB chunk where the requested read starts.
    pub inside_offset: usize,
    /// Number of bytes to return from this chunk.
    pub len: usize,
    /// Valid byte size of this chunk in the file (`<= CHUNK`).
    pub extent_size: usize,
    /// Base chunk location (`None` = sparse zero hole).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<DirectObjectLoc>,
    /// Legacy full-chunk overlay (`None` for all v0.2+ writes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<DirectObjectLoc>,
    /// Legacy 4 KiB page overlays intersecting this read (empty for all v0.2+ writes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlay_pages: Vec<DirectPageOverlay>,
}

/// Complete read plan for one `(ino, offset, size)` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlan {
    pub ino: u64,
    pub errno: i32,
    pub file_size: u64,
    pub generation: u64,
    pub read_size: usize,
    pub extents: Vec<DirectReadExtent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectReadPlanBatchReply {
    pub plans: Vec<DirectReadPlan>,
}

impl DirectPackCommit {
    pub fn validate(&self) -> Result<()> {
        if !is_valid_digest(&self.pack) {
            return Err(Error::new(libc::EINVAL, "invalid direct pack digest"));
        }
        if self.members.is_empty() {
            return Err(Error::new(libc::EINVAL, "empty direct pack commit"));
        }
        for m in &self.members {
            if !is_valid_digest(&m.id) {
                return Err(Error::new(libc::EINVAL, "invalid pack member digest"));
            }
            if m.len == 0 || m.len as usize > CHUNK {
                return Err(Error::new(libc::EINVAL, "invalid pack member length"));
            }
            let end = (m.offset as u64)
                .checked_add(m.len as u64)
                .ok_or_else(|| Error::new(libc::EINVAL, "pack member offset overflow"))?;
            if end > DIRECT_MAX_PACK_BYTES as u64 {
                return Err(Error::new(
                    libc::EINVAL,
                    "pack member exceeds 16 MiB pack limit",
                ));
            }
        }
        Ok(())
    }
}

impl DirectWriteCommit {
    pub fn validate(&self) -> Result<()> {
        if self.ino == 0 {
            return Err(Error::new(libc::EINVAL, "invalid inode 0"));
        }
        if !is_valid_digest(&self.digest) {
            return Err(Error::new(libc::EINVAL, "invalid write digest"));
        }
        if self.chunk_len == 0 || self.chunk_len as usize > CHUNK {
            return Err(Error::new(libc::EINVAL, "invalid chunk_len"));
        }
        let end = self.chunk_index.checked_mul(CHUNK as u64)
            .and_then(|start| start.checked_add(u64::from(self.chunk_len)))
            .ok_or_else(|| Error::new(libc::EFBIG, "chunk offset overflow"))?;
        if end > self.file_size {
            return Err(Error::new(libc::EINVAL, "chunk beyond committed size"));
        }
        if let Some(words) = self.written_pages {
            let pages = self.chunk_len.div_ceil(4096) as usize;
            let removed = self.punched_pages.unwrap_or_default();
            if words.iter().enumerate().any(|(i, &bits)| {
                bits & removed[i] != 0 ||
                    (bits | removed[i]).checked_shr(pages.saturating_sub(i * 64) as u32).unwrap_or(0) != 0
            }) {
                return Err(Error::new(libc::EINVAL, "overlapping or out-of-range pages"));
            }
        } else if self.punched_pages.is_some() {
            return Err(Error::new(libc::EINVAL, "punch without write mask"));
        }
        Ok(())
    }
}

// ============================================================================
// Cross-Client Coherence Wire Contracts (Kernel + FUSE + S3)
// ============================================================================

/// Adaptive subtree coherence lease mode granted to a mounted client.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceMode {
    /// Sole active writer on the subtree: full fast path (writeback, local
    /// metadata/dcache, passthrough, zero sync flush on close/release).
    SingleWriter,
    /// Multi-client coherent mode: close-to-open flush, immediate remote
    /// invalidation, and concurrent multi-writer access.
    #[default]
    SharedCoherent,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceClientKind {
    Kernel,
    Fuse,
    S3,
    Http,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceEventKind {
    /// Directory entry created, unlinked, renamed, or atomically replaced.
    EntryChanged,
    /// Inode data chunks committed / truncated / fallocated / cloned.
    InodeDataChanged,
    /// Inode metadata/xattr/ACL modified.
    InodeAttrChanged,
    /// Directed recall instructing a `SingleWriter` holder to flush & demote.
    RecallToShared,
    /// Directed hint informing a sole remaining client it may re-promote to `SingleWriter`.
    PromoteSingleWriter,
    /// Subscriber lagged past ring capacity and must drop clean local caches.
    FullResync,
    /// Effective mount QoS/ACL/quota policy changed (v0.3.0+).
    PolicyChanged,
    /// Principal token or session was revoked; active client must fence/disconnect (v0.3.0+).
    AuthRevoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoherenceEvent {
    pub seq: u64,
    #[serde(default)]
    pub origin_mount_id: u64,
    pub kind: CoherenceEventKind,
    #[serde(default)]
    pub parent_ino: u64,
    #[serde(default)]
    pub ino: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub new_gen: u64,
    #[serde(default)]
    pub dir_gen: u64,
    #[serde(default)]
    pub target_mount_id: u64,
    #[serde(default)]
    pub lease_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceLeaseRequest {
    pub mount_id: u64,
    pub root_ino: u64,
    pub client_kind: CoherenceClientKind,
    #[serde(default = "default_true_bool")]
    pub wants_single_writer: bool,
    #[serde(default = "default_coherence_lease_ttl")]
    pub lease_ttl_secs: u64,
    /// When true, releases the coherence session cleanly on unmount.
    #[serde(default)]
    pub release: bool,
}

fn default_true_bool() -> bool {
    true
}

fn default_coherence_lease_ttl() -> u64 {
    60
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoherenceLeaseReply {
    pub mount_id: u64,
    pub root_ino: u64,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub coherence_seq: u64,
    pub lease_ttl_secs: u64,
    #[serde(default)]
    pub recall_pending: bool,
    /// Optional v0.3.0 effective mount policy refreshed alongside lease/heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<EffectiveMountPolicy>,
    /// Optional v0.3.0 remaining quota headroom refreshed alongside lease/heartbeat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_headroom: Option<QuotaHeadroom>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceAckRequest {
    pub mount_id: u64,
    pub lease_epoch: u64,
    #[serde(default = "default_true_bool")]
    pub flushed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceAckReply {
    pub accepted: bool,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub coherence_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceEventsReply {
    pub current_seq: u64,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub recall_pending: bool,
    pub overflowed: bool,
    pub events: Vec<CoherenceEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceSessionStatus {
    pub mount_id: u64,
    pub uid: u32,
    pub root_ino: u64,
    pub client_kind: CoherenceClientKind,
    pub mode: CoherenceMode,
    pub lease_epoch: u64,
    pub recall_pending: bool,
    pub age_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoherenceStatusReply {
    pub current_seq: u64,
    pub active_single_writers: u64,
    pub total_sessions: usize,
    pub recalls_total: u64,
    pub recall_timeouts_total: u64,
    pub repromotions_total: u64,
    pub sessions: Vec<CoherenceSessionStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_write_pages_are_optional_and_bounded_by_payload() {
        let old = serde_json::json!({
            "ino": 42, "chunk_index": 1, "chunk_len": 4097, "file_size": CHUNK + 4097,
            "digest": "a".repeat(64)
        });
        let mut write: DirectWriteCommit = serde_json::from_value(old).unwrap();
        assert!(write.validate().is_ok());
        assert!(serde_json::to_value(&write).unwrap().get("written_pages").is_none());
        for bad in [[4, 0, 0, 0], [1, 0, 0, 1]] {
            write.written_pages = Some(bad);
            assert_eq!(write.validate().unwrap_err().code, libc::EINVAL);
        }
        write.written_pages = Some([2, 0, 0, 0]);
        assert!(write.validate().is_ok());
        write.punched_pages = Some([2, 0, 0, 0]);
        assert_eq!(write.validate().unwrap_err().code, libc::EINVAL);
        write.written_pages = Some([0; 4]);
        assert!(write.validate().is_ok());
        write.punched_pages = Some([4, 0, 0, 0]);
        assert_eq!(write.validate().unwrap_err().code, libc::EINVAL);
        write.punched_pages = None;
        write.chunk_len = CHUNK as u32;
        write.exact_size = true;
        assert_eq!(write.validate().unwrap_err().code, libc::EINVAL);
        write.file_size = 2 * CHUNK as u64;
        write.written_pages = Some([0, 0, 0, 1 << 63]);
        assert!(write.validate().is_ok());
        let wire = serde_json::to_vec(&write).unwrap();
        assert_eq!(serde_json::from_slice::<DirectWriteCommit>(&wire).unwrap(), write);
        write.chunk_index = u64::MAX;
        assert_eq!(write.validate().unwrap_err().code, libc::EFBIG);
    }

    #[test]
    fn direct_layout_wire_compat_without_v03_fields() {
        let legacy_json = r#"{
            "layout_epoch": 7,
            "chunk_bytes": 1048576,
            "max_pack_bytes": 16777216,
            "gc_grace_seconds": 900,
            "metadata_only": true,
            "targets": []
        }"#;
        let parsed: DirectStorageLayout = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.layout_epoch, 7);
        assert!(parsed.policy.is_none());
        assert!(parsed.quota_headroom.is_none());

        // Serializing with None omits the new optional fields for backward wire compat.
        let encoded = serde_json::to_string(&parsed).unwrap();
        assert!(!encoded.contains("policy"));
        assert!(!encoded.contains("quota_headroom"));
    }

    #[test]
    fn coherence_lease_reply_wire_compat_with_v03_fields() {
        let legacy_json = r#"{
            "mount_id": 11,
            "root_ino": 1,
            "mode": "single_writer",
            "lease_epoch": 3,
            "coherence_seq": 99,
            "lease_ttl_secs": 60
        }"#;
        let parsed: CoherenceLeaseReply = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.mode, CoherenceMode::SingleWriter);
        assert!(parsed.policy.is_none());
        assert!(parsed.quota_headroom.is_none());

        let with_policy = CoherenceLeaseReply {
            policy: Some(EffectiveMountPolicy {
                policy_epoch: 5,
                read_iops: 10_000,
                write_bps: 500_000_000,
                ..Default::default()
            }),
            quota_headroom: Some(QuotaHeadroom {
                bytes_limit: 1 << 40,
                bytes_remaining: 1 << 30,
                low_headroom: true,
                ..Default::default()
            }),
            ..parsed
        };
        let encoded = serde_json::to_string(&with_policy).unwrap();
        let roundtrip: CoherenceLeaseReply = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip.policy.unwrap().policy_epoch, 5);
        assert!(roundtrip.quota_headroom.unwrap().low_headroom);
    }

    #[test]
    fn pack_and_write_commit_validation() {
        let good_digest = "a".repeat(64);
        assert!(is_valid_digest(&good_digest));
        assert!(!is_valid_digest(&"A".repeat(64)));
        assert!(!is_valid_digest("short"));

        let pack = DirectPackCommit {
            pack: good_digest.clone(),
            members: vec![DirectPackMember {
                id: good_digest.clone(),
                offset: 0,
                len: CHUNK as u32,
            }],
        };
        assert!(pack.validate().is_ok());

        let write = DirectWriteCommit {
            written_pages: None,
            punched_pages: None,
            ino: 42,
            chunk_index: 0,
            chunk_len: 128,
            file_size: 128,
            exact_size: true,
            digest: good_digest,
            mtime_mode: DirectMtimeMode::Now,
            mtime_ns: 0,
        };
        assert!(write.validate().is_ok());
    }
}
