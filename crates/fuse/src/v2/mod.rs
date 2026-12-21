//! Native Linux 6.0–6.18+ multi-queue FUSE kernel protocol engine (`v2`).
//!
//! Zero dependency on `fuser 0.14.0`: speaks `/dev/fuse` ABI 7.36–7.45
//! directly with dynamic 64-bit `FUSE_INIT_EXT` capability negotiation,
//! multi-queue `FUSE_DEV_IOC_CLONE`, zero-copy `splice(2)`, Linux 6.9+
//! `FUSE_PASSTHROUGH`, Linux 6.14+ `FUSE_OVER_IO_URING`, 64-shard metadata
//! caching, and Prometheus telemetry.

pub mod abi;
pub mod coherence;
pub mod data_plane;
pub mod dev_fuse;
pub mod dtf1_client;
pub mod fs;
pub mod http_obs;
pub mod meta_cache;
pub mod metrics;
pub mod mount;
pub mod passthrough;
mod positive_lease;
pub mod uring;
