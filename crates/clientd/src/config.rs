//! Configuration loading and defaults for `dtfs-clientd`.

use dtfs_proto_types::{
    direct::DIRECT_MAX_PACK_BYTES,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_LISTEN_DTF1: &str = "127.0.0.1:7945";
pub const DEFAULT_LISTEN_HTTP: &str = "127.0.0.1:7946";
pub const DEFAULT_SERVER_HTTP: &str = "http://127.0.0.1:7940";
pub const DEFAULT_TOKEN_FILE: &str = "/etc/dtfs-bos/token";
pub const DEFAULT_BOS_ACCESS_KEY_ENV: &str = "DTFS_BOS_ACCESS_KEY";
pub const DEFAULT_BOS_SECRET_KEY_ENV: &str = "DTFS_BOS_SECRET_KEY";
pub const DEFAULT_CACHE_DIR: &str = "/data/dtfs-client-cache";
pub const DEFAULT_RAM_WRITE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_RAM_READ_BYTES: u64 = 512 * 1024 * 1024;
/// Compact RAM budgets recommended for memory-governed embedded `dtfs-fuse` mounts
/// (128 MiB write coalescing + 256 MiB lazy RAM read LRU + 128 MiB PackBufPool +
/// 32 MiB PackBlobCache + 128k known-durable dedup LRU).
pub const DEFAULT_EMBEDDED_RAM_WRITE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_EMBEDDED_RAM_READ_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_PACK_BUF_POOL_MAX_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_EMBEDDED_PACK_BUF_POOL_MAX_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_PACK_BLOB_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_EMBEDDED_PACK_BLOB_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_DURABLE_LRU_MAX_DIGESTS: usize = 500_000;
pub const DEFAULT_EMBEDDED_DURABLE_LRU_MAX_DIGESTS: usize = 128_000;
pub const DEFAULT_DISK_CACHE_BYTES: u64 = 32u64 * 1024 * 1024 * 1024;
pub const DEFAULT_DISK_CACHE_MAX_FILES: usize = 131_072;
pub const DEFAULT_DISK_CACHE_MAX_FILES_ENV: &str = "DTFS_DISK_CACHE_MAX_FILES";
pub const DEFAULT_DISK_CACHE_ON_WRITE: bool = true;
pub const DEFAULT_DISK_CACHE_ON_WRITE_ENV: &str = "DTFS_DISK_CACHE_ON_WRITE";
pub const DEFAULT_PACK_TARGET_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 200;
pub const DEFAULT_FLUSH_DIRTY_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_BOS_MAX_CONCURRENCY: usize = 32;
pub const DEFAULT_EMBEDDED_BOS_MAX_CONCURRENCY: usize = 32;
pub const DEFAULT_BOS_POOL_IDLE_PER_HOST: usize = 64;
pub const DEFAULT_BOS_HTTP1_ONLY: bool = true;
pub const DEFAULT_BOS_HTTP1_ONLY_ENV: &str = "DTFS_BOS_HTTP1_ONLY";
pub const DEFAULT_BOS_HTTP_CLIENT_SHARDS: usize = 4;
pub const DEFAULT_BOS_HTTP_CLIENT_SHARDS_ENV: &str = "DTFS_BOS_HTTP_CLIENT_SHARDS";
pub const DEFAULT_BOS_VIRTUAL_HOSTED: bool = false;
pub const DEFAULT_BOS_VIRTUAL_HOSTED_ENV: &str = "DTFS_BOS_VIRTUAL_HOSTED";
pub const DEFAULT_BOS_ENDPOINT_ALIASES_ENV: &str = "DTFS_BOS_ENDPOINT_ALIASES";
pub const DEFAULT_READ_PLAN_TTL_MS: u64 = 5000;
pub const DEFAULT_BOS_TIMEOUT_SECS: u64 = 60;
/// Hard cap on NVMe Tier-2 `stage/` spill files (default 2 GiB).
pub const DEFAULT_MAX_SPILL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Hard cap on combined uncommitted dirty bytes (RAM + NVMe spill + inflight; default 4 GiB).
pub const DEFAULT_MAX_DIRTY_BYTES_TOTAL: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum time a foreground writer waits for flush relief under spill/dirty/RSS backpressure (30 s).
pub const DEFAULT_DIRTY_BACKPRESSURE_TIMEOUT_MS: u64 = 30_000;
/// Minimum free bytes kept on the cache filesystem before CAS/spill admission (default 2 GiB).
pub const DEFAULT_DISK_CACHE_MIN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum percentage of the backing cache filesystem consumed by CAS (default 50%).
pub const DEFAULT_DISK_CACHE_MAX_PERCENT: u32 = 50;
/// Hard cap on concurrent in-flight data payload bytes (256 MiB standalone `dtfs-clientd`).
pub const DEFAULT_MAX_INFLIGHT_DATA_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cap on concurrent in-flight data payload bytes (128 MiB embedded `dtfs-fuse`).
pub const DEFAULT_EMBEDDED_MAX_INFLIGHT_DATA_BYTES: u64 = 128 * 1024 * 1024;
/// Hard cap on concurrent DTF1 loopback TCP connections (default 256).
pub const DEFAULT_MAX_DTF1_CONNECTIONS: usize = 256;
/// Hard cap on concurrently executing DTF1 requests across all connections (default 512).
pub const DEFAULT_MAX_DTF1_INFLIGHT: usize = 512;

fn parse_env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(val) => match val.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        Err(_) => default,
    }
}

pub(crate) fn default_bos_http1_only() -> bool {
    parse_env_bool(DEFAULT_BOS_HTTP1_ONLY_ENV, DEFAULT_BOS_HTTP1_ONLY)
}

pub(crate) fn default_bos_http_client_shards() -> usize {
    std::env::var(DEFAULT_BOS_HTTP_CLIENT_SHARDS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 16))
        .unwrap_or(DEFAULT_BOS_HTTP_CLIENT_SHARDS)
}

pub(crate) fn default_bos_virtual_hosted() -> bool {
    parse_env_bool(DEFAULT_BOS_VIRTUAL_HOSTED_ENV, DEFAULT_BOS_VIRTUAL_HOSTED)
}

pub(crate) fn default_bos_endpoint_aliases() -> Vec<String> {
    std::env::var(DEFAULT_BOS_ENDPOINT_ALIASES_ENV)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('/').to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn default_bos_timeout_secs() -> u64 {
    DEFAULT_BOS_TIMEOUT_SECS
}

fn default_pack_buf_pool_max_bytes() -> usize {
    DEFAULT_PACK_BUF_POOL_MAX_BYTES
}

fn default_pack_blob_cache_max_bytes() -> usize {
    DEFAULT_PACK_BLOB_CACHE_MAX_BYTES
}

fn default_durable_lru_max_digests() -> usize {
    DEFAULT_DURABLE_LRU_MAX_DIGESTS
}

fn default_max_spill_bytes() -> u64 {
    DEFAULT_MAX_SPILL_BYTES
}

fn default_max_dirty_bytes_total() -> u64 {
    DEFAULT_MAX_DIRTY_BYTES_TOTAL
}

fn default_dirty_backpressure_timeout_ms() -> u64 {
    DEFAULT_DIRTY_BACKPRESSURE_TIMEOUT_MS
}

fn default_disk_cache_min_free_bytes() -> u64 {
    DEFAULT_DISK_CACHE_MIN_FREE_BYTES
}

fn default_disk_cache_max_percent() -> u32 {
    DEFAULT_DISK_CACHE_MAX_PERCENT
}

fn default_max_inflight_data_bytes() -> u64 {
    DEFAULT_MAX_INFLIGHT_DATA_BYTES
}

fn default_max_dtf1_connections() -> usize {
    DEFAULT_MAX_DTF1_CONNECTIONS
}

fn default_max_dtf1_inflight() -> usize {
    DEFAULT_MAX_DTF1_INFLIGHT
}

pub(crate) fn default_disk_cache_max_files() -> usize {
    std::env::var(DEFAULT_DISK_CACHE_MAX_FILES_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_DISK_CACHE_MAX_FILES)
}

fn default_disk_cache_on_write() -> bool {
    parse_env_bool(DEFAULT_DISK_CACHE_ON_WRITE_ENV, DEFAULT_DISK_CACHE_ON_WRITE)
}

/// Alias for embedded in-process `dtfs-fuse` usage of `Config`.
pub type DataEngineConfig = Config;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listen_dtf1: String,
    pub listen_http: String,
    pub server_http: String,
    pub token_file: String,
    pub bos_access_key_env: String,
    pub bos_secret_key_env: String,
    pub cache_dir: String,
    pub ram_write_bytes: u64,
    pub ram_read_bytes: u64,
    pub disk_cache_bytes: u64,
    /// Maximum number of individual CAS files retained in Tier-3 NVMe disk cache.
    #[serde(default = "default_disk_cache_max_files")]
    pub disk_cache_max_files: usize,
    /// Warm clean disk CAS entries from writes. Set `DTFS_DISK_CACHE_ON_WRITE=0`
    /// to populate them only on reads and prefetch. RAM and dirty spill are independent.
    pub disk_cache_on_write: bool,
    pub pack_target_bytes: usize,
    pub flush_interval_ms: u64,
    pub flush_dirty_bytes: u64,
    pub bos_max_concurrency: usize,
    pub bos_pool_idle_per_host: usize,
    /// Force HTTP/1.1 on BOS clients to avoid HTTP/2 single-TCP connection collapse
    /// across concurrent multi-MiB pack uploads (`DTFS_BOS_HTTP1_ONLY`, default `true`).
    #[serde(default = "default_bos_http1_only")]
    pub bos_http1_only: bool,
    /// Number of independent `reqwest::Client` connection-pool shards for BOS
    /// (`DTFS_BOS_HTTP_CLIENT_SHARDS`, default `4`, clamped `1..=16`).
    #[serde(default = "default_bos_http_client_shards")]
    pub bos_http_client_shards: usize,
    /// Use virtual-hosted S3/BOS addressing (`https://{bucket}.{endpoint_host}/...`)
    /// with matching SigV4 `host` header (`DTFS_BOS_VIRTUAL_HOSTED`, default `false`).
    #[serde(default = "default_bos_virtual_hosted")]
    pub bos_virtual_hosted: bool,
    /// Extra BOS endpoint URLs round-robined alongside each target's primary endpoint
    /// (`DTFS_BOS_ENDPOINT_ALIASES`, comma-separated).
    #[serde(default = "default_bos_endpoint_aliases")]
    pub bos_endpoint_aliases: Vec<String>,
    pub read_plan_ttl_ms: u64,
    /// Per-request HTTP timeout for direct BOS PUT/GET operations (seconds).
    #[serde(default = "default_bos_timeout_secs")]
    pub bos_timeout_secs: u64,
    /// Maximum idle capacity bytes retained by `PackBufPool` for pack assembly.
    #[serde(default = "default_pack_buf_pool_max_bytes")]
    pub pack_buf_pool_max_bytes: usize,
    /// Maximum bytes cached by `BosPool`'s whole-pack `PackBlobCache` LRU.
    #[serde(default = "default_pack_blob_cache_max_bytes")]
    pub pack_blob_cache_max_bytes: usize,
    /// Maximum content digests tracked by `CacheManager`'s known-durable dedup LRU.
    #[serde(default = "default_durable_lru_max_digests")]
    pub durable_lru_max_digests: usize,
    /// Optional inline Bearer token override (primarily for tests and embedded mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional local directory BOS backend override (for offline unit/integration tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_backend: Option<String>,
    /// Optional network read rate limit in bits/second (`None` = unlimited, `Some(0)` = paused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_bps: Option<u64>,
    /// Optional network write rate limit in bits/second (`None` = unlimited, `Some(0)` = paused).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_bps: Option<u64>,
    /// Hard NVMe Tier-2 `stage/` spill cap in bytes (default 2 GiB).
    #[serde(default = "default_max_spill_bytes")]
    pub max_spill_bytes: u64,
    /// Hard cap on total uncommitted dirty bytes across RAM + spill + inflight (default 4 GiB).
    #[serde(default = "default_max_dirty_bytes_total")]
    pub max_dirty_bytes_total: u64,
    /// Backpressure wait timeout (ms) before failing writes with `EBUSY`/`ENOSPC` (default 30_000).
    #[serde(default = "default_dirty_backpressure_timeout_ms")]
    pub dirty_backpressure_timeout_ms: u64,
    /// Minimum free bytes preserved on the cache filesystem before CAS/spill writes (default 2 GiB).
    #[serde(default = "default_disk_cache_min_free_bytes")]
    pub disk_cache_min_free_bytes: u64,
    /// Maximum percentage (`1..=90`) of backing filesystem usable by CAS (default 50).
    #[serde(default = "default_disk_cache_max_percent")]
    pub disk_cache_max_percent: u32,
    /// Hard cap on concurrent in-flight data payload bytes (`128 MiB` fuse / `256 MiB` clientd).
    #[serde(default = "default_max_inflight_data_bytes")]
    pub max_inflight_data_bytes: u64,
    /// Hard cap on concurrent DTF1 loopback connections (default 256).
    #[serde(default = "default_max_dtf1_connections")]
    pub max_dtf1_connections: usize,
    /// Hard cap on concurrent in-flight DTF1 requests across all connections (default 512).
    #[serde(default = "default_max_dtf1_inflight")]
    pub max_dtf1_inflight: usize,
    /// Optional explicit process RSS ceiling in bytes (`0` = auto `min(cgroup*75%, 4 GiB/2 GiB)`).
    #[serde(default)]
    pub max_rss_bytes: u64,
    /// Local QoS read IOPS ceiling (`0` = unlimited).
    #[serde(default)]
    pub max_read_iops: u64,
    /// Local QoS write IOPS ceiling (`0` = unlimited).
    #[serde(default)]
    pub max_write_iops: u64,
    /// Local QoS metadata IOPS ceiling (`0` = unlimited).
    #[serde(default)]
    pub max_meta_iops: u64,
    /// Local QoS read bandwidth ceiling in bytes/sec (`0` = unlimited).
    #[serde(default)]
    pub max_read_bytes_per_sec: u64,
    /// Local QoS write bandwidth ceiling in bytes/sec (`0` = unlimited).
    #[serde(default)]
    pub max_write_bytes_per_sec: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_dtf1: DEFAULT_LISTEN_DTF1.to_owned(),
            listen_http: DEFAULT_LISTEN_HTTP.to_owned(),
            server_http: DEFAULT_SERVER_HTTP.to_owned(),
            token_file: DEFAULT_TOKEN_FILE.to_owned(),
            bos_access_key_env: DEFAULT_BOS_ACCESS_KEY_ENV.to_owned(),
            bos_secret_key_env: DEFAULT_BOS_SECRET_KEY_ENV.to_owned(),
            cache_dir: DEFAULT_CACHE_DIR.to_owned(),
            ram_write_bytes: DEFAULT_RAM_WRITE_BYTES,
            ram_read_bytes: DEFAULT_RAM_READ_BYTES,
            disk_cache_bytes: DEFAULT_DISK_CACHE_BYTES,
            disk_cache_max_files: default_disk_cache_max_files(),
            disk_cache_on_write: default_disk_cache_on_write(),
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES,
            flush_interval_ms: DEFAULT_FLUSH_INTERVAL_MS,
            flush_dirty_bytes: DEFAULT_FLUSH_DIRTY_BYTES,
            bos_max_concurrency: DEFAULT_BOS_MAX_CONCURRENCY,
            bos_pool_idle_per_host: DEFAULT_BOS_POOL_IDLE_PER_HOST,
            bos_http1_only: default_bos_http1_only(),
            bos_http_client_shards: default_bos_http_client_shards(),
            bos_virtual_hosted: default_bos_virtual_hosted(),
            bos_endpoint_aliases: default_bos_endpoint_aliases(),
            read_plan_ttl_ms: DEFAULT_READ_PLAN_TTL_MS,
            bos_timeout_secs: DEFAULT_BOS_TIMEOUT_SECS,
            pack_buf_pool_max_bytes: DEFAULT_PACK_BUF_POOL_MAX_BYTES,
            pack_blob_cache_max_bytes: DEFAULT_PACK_BLOB_CACHE_MAX_BYTES,
            durable_lru_max_digests: DEFAULT_DURABLE_LRU_MAX_DIGESTS,
            token: None,
            local_backend: None,
            read_bps: None,
            write_bps: None,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            max_dirty_bytes_total: DEFAULT_MAX_DIRTY_BYTES_TOTAL,
            dirty_backpressure_timeout_ms: DEFAULT_DIRTY_BACKPRESSURE_TIMEOUT_MS,
            disk_cache_min_free_bytes: DEFAULT_DISK_CACHE_MIN_FREE_BYTES,
            disk_cache_max_percent: DEFAULT_DISK_CACHE_MAX_PERCENT,
            max_inflight_data_bytes: DEFAULT_MAX_INFLIGHT_DATA_BYTES,
            max_dtf1_connections: DEFAULT_MAX_DTF1_CONNECTIONS,
            max_dtf1_inflight: DEFAULT_MAX_DTF1_INFLIGHT,
            max_rss_bytes: 0,
            max_read_iops: 0,
            max_write_iops: 0,
            max_meta_iops: 0,
            max_read_bytes_per_sec: 0,
            max_write_bytes_per_sec: 0,
        }
    }
}

impl Config {
    /// Construct a configuration tailored for in-process embedding inside `dtfs-fuse`
    /// (no loopback DTF1/HTTP sockets required).
    pub fn for_embedded(
        meta_endpoint: impl Into<String>,
        token: impl Into<String>,
        cache_dir: impl Into<String>,
    ) -> Self {
        let token_str = token.into();
        let inline_token = if token_str.trim().is_empty() {
            None
        } else {
            Some(token_str)
        };
        Self {
            listen_dtf1: String::new(),
            listen_http: String::new(),
            server_http: meta_endpoint.into().trim_end_matches('/').to_owned(),
            token_file: String::new(),
            bos_access_key_env: DEFAULT_BOS_ACCESS_KEY_ENV.to_owned(),
            bos_secret_key_env: DEFAULT_BOS_SECRET_KEY_ENV.to_owned(),
            cache_dir: cache_dir.into(),
            ram_write_bytes: DEFAULT_RAM_WRITE_BYTES,
            ram_read_bytes: DEFAULT_RAM_READ_BYTES,
            disk_cache_bytes: DEFAULT_DISK_CACHE_BYTES,
            disk_cache_max_files: default_disk_cache_max_files(),
            disk_cache_on_write: default_disk_cache_on_write(),
            pack_target_bytes: DEFAULT_PACK_TARGET_BYTES,
            flush_interval_ms: DEFAULT_FLUSH_INTERVAL_MS,
            flush_dirty_bytes: DEFAULT_FLUSH_DIRTY_BYTES,
            bos_max_concurrency: DEFAULT_EMBEDDED_BOS_MAX_CONCURRENCY,
            bos_pool_idle_per_host: DEFAULT_BOS_POOL_IDLE_PER_HOST,
            bos_http1_only: default_bos_http1_only(),
            bos_http_client_shards: default_bos_http_client_shards(),
            bos_virtual_hosted: default_bos_virtual_hosted(),
            bos_endpoint_aliases: default_bos_endpoint_aliases(),
            read_plan_ttl_ms: DEFAULT_READ_PLAN_TTL_MS,
            bos_timeout_secs: DEFAULT_BOS_TIMEOUT_SECS,
            pack_buf_pool_max_bytes: DEFAULT_PACK_BUF_POOL_MAX_BYTES,
            pack_blob_cache_max_bytes: DEFAULT_PACK_BLOB_CACHE_MAX_BYTES,
            durable_lru_max_digests: DEFAULT_DURABLE_LRU_MAX_DIGESTS,
            token: inline_token,
            local_backend: None,
            read_bps: None,
            write_bps: None,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            max_dirty_bytes_total: DEFAULT_MAX_DIRTY_BYTES_TOTAL,
            dirty_backpressure_timeout_ms: DEFAULT_DIRTY_BACKPRESSURE_TIMEOUT_MS,
            disk_cache_min_free_bytes: DEFAULT_DISK_CACHE_MIN_FREE_BYTES,
            disk_cache_max_percent: DEFAULT_DISK_CACHE_MAX_PERCENT,
            max_inflight_data_bytes: DEFAULT_EMBEDDED_MAX_INFLIGHT_DATA_BYTES,
            max_dtf1_connections: DEFAULT_MAX_DTF1_CONNECTIONS,
            max_dtf1_inflight: DEFAULT_MAX_DTF1_INFLIGHT,
            max_rss_bytes: 0,
            max_read_iops: 0,
            max_write_iops: 0,
            max_meta_iops: 0,
            max_read_bytes_per_sec: 0,
            max_write_bytes_per_sec: 0,
        }
    }

    /// Construct an embedded `dtfs-fuse` configuration with compact RAM budgets
    /// (`128 MiB` write, `256 MiB` read, `32 MiB` `PackBufPool`, `32 MiB` `PackBlobCache`,
    /// `128_000` `DurableLru`). Callers can still override any field via explicit CLI/env flags.
    pub fn for_embedded_compact(
        meta_endpoint: impl Into<String>,
        token: impl Into<String>,
        cache_dir: impl Into<String>,
    ) -> Self {
        Self::for_embedded(meta_endpoint, token, cache_dir).with_compact_embedded_ram_defaults()
    }

    /// Apply compact embedded RAM budgets (`128 MiB` write / `256 MiB` read / `32 MiB`
    /// `PackBufPool` / `32 MiB` `PackBlobCache` / `128_000` `DurableLru`) to an existing config.
    pub fn with_compact_embedded_ram_defaults(mut self) -> Self {
        self.ram_write_bytes = DEFAULT_EMBEDDED_RAM_WRITE_BYTES;
        self.ram_read_bytes = DEFAULT_EMBEDDED_RAM_READ_BYTES;
        self.pack_buf_pool_max_bytes = DEFAULT_EMBEDDED_PACK_BUF_POOL_MAX_BYTES;
        self.pack_blob_cache_max_bytes = DEFAULT_EMBEDDED_PACK_BLOB_CACHE_MAX_BYTES;
        self.durable_lru_max_digests = DEFAULT_EMBEDDED_DURABLE_LRU_MAX_DIGESTS;
        self.max_inflight_data_bytes = DEFAULT_EMBEDDED_MAX_INFLIGHT_DATA_BYTES;
        self
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            Error::new(
                e.raw_os_error().unwrap_or(libc::ENOENT),
                format!("failed to read config {}: {e}", path.display()),
            )
        })?;
        let mut cfg: Self = serde_json::from_str(&raw)?;
        cfg.normalize()?;
        Ok(cfg)
    }

    /// Validate and normalize configuration for standalone `dtfs-clientd` daemon mode
    /// (requires a non-empty `listen_dtf1` bind address).
    pub fn normalize(&mut self) -> Result<()> {
        if self.listen_dtf1.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "listen_dtf1 cannot be empty"));
        }
        self.normalize_embedded()
    }

    /// Validate and normalize configuration for embedded in-process `dtfs-fuse` mode
    /// (`listen_dtf1` and `listen_http` may be empty).
    pub fn normalize_embedded(&mut self) -> Result<()> {
        if self.server_http.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "server_http cannot be empty"));
        }
        self.server_http = self.server_http.trim_end_matches('/').to_owned();
        if self.cache_dir.trim().is_empty() {
            return Err(Error::new(libc::EINVAL, "cache_dir cannot be empty"));
        }
        if self.pack_target_bytes == 0 {
            self.pack_target_bytes = DEFAULT_PACK_TARGET_BYTES;
        }
        self.pack_target_bytes = self.pack_target_bytes.clamp(4096, DIRECT_MAX_PACK_BYTES);
        if self.flush_interval_ms < 10 {
            self.flush_interval_ms = 10;
        }
        if self.flush_dirty_bytes == 0 {
            self.flush_dirty_bytes = DEFAULT_FLUSH_DIRTY_BYTES;
        }
        if self.bos_max_concurrency == 0 {
            self.bos_max_concurrency = 1;
        }
        if self.bos_pool_idle_per_host == 0 {
            self.bos_pool_idle_per_host = 1;
        }
        self.bos_http_client_shards = self.bos_http_client_shards.clamp(1, 16);
        self.bos_endpoint_aliases = self
            .bos_endpoint_aliases
            .iter()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if self.bos_timeout_secs == 0 {
            self.bos_timeout_secs = DEFAULT_BOS_TIMEOUT_SECS;
        }
        self.bos_timeout_secs = self.bos_timeout_secs.clamp(5, 600);
        if self.ram_write_bytes < 4 * 1024 * 1024 {
            // Allow smaller values in tests, just prevent 0.
            self.ram_write_bytes = self.ram_write_bytes.max(64 * 1024);
        }
        if self.durable_lru_max_digests == 0 {
            self.durable_lru_max_digests = DEFAULT_DURABLE_LRU_MAX_DIGESTS;
        }
        if self.disk_cache_max_files == 0 {
            self.disk_cache_max_files = default_disk_cache_max_files();
        }
        if self.dirty_backpressure_timeout_ms == 0 {
            self.dirty_backpressure_timeout_ms = DEFAULT_DIRTY_BACKPRESSURE_TIMEOUT_MS;
        }
        if self.disk_cache_max_percent == 0 {
            self.disk_cache_max_percent = DEFAULT_DISK_CACHE_MAX_PERCENT;
        }
        self.disk_cache_max_percent = self.disk_cache_max_percent.clamp(1, 95);
        if self.max_inflight_data_bytes == 0 {
            self.max_inflight_data_bytes = DEFAULT_MAX_INFLIGHT_DATA_BYTES;
        }
        if self.max_dtf1_connections == 0 {
            self.max_dtf1_connections = DEFAULT_MAX_DTF1_CONNECTIONS;
        }
        if self.max_dtf1_inflight == 0 {
            self.max_dtf1_inflight = DEFAULT_MAX_DTF1_INFLIGHT;
        }
        Ok(())
    }

    /// Resolve Bearer token from inline config override or `token_file`.
    /// When neither inline `token` nor `token_file` is configured (embedded
    /// anonymous mount via `--auth anonymous`), returns an empty string so
    /// requests omit the `Authorization` header and authenticate anonymously.
    pub fn resolve_token(&self) -> Result<String> {
        if let Some(tok) = &self.token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() && trimmed.len() <= 4096 {
                return Ok(trimmed.to_owned());
            }
        }
        if self.token_file.trim().is_empty() {
            return Ok(String::new());
        }
        let raw = std::fs::read_to_string(&self.token_file).map_err(|e| {
            Error::new(
                libc::EACCES,
                format!("failed to read token_file {}: {e}", self.token_file),
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 4096 {
            return Err(Error::new(
                libc::EINVAL,
                "token_file must contain 1..=4096 non-whitespace bytes",
            ));
        }
        Ok(trimmed.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_embedded_ram_defaults_and_explicit_override_preservation() {
        let mut cfg = Config::for_embedded_compact(
            "http://127.0.0.1:7940/",
            "tok-compact",
            "/tmp/dtfs-compact-cache",
        );
        assert_eq!(cfg.ram_write_bytes, DEFAULT_EMBEDDED_RAM_WRITE_BYTES);
        assert_eq!(cfg.ram_read_bytes, DEFAULT_EMBEDDED_RAM_READ_BYTES);
        assert_eq!(cfg.ram_write_bytes, 128 * 1024 * 1024);
        assert_eq!(cfg.ram_read_bytes, 256 * 1024 * 1024);
        assert_eq!(
            cfg.pack_buf_pool_max_bytes,
            DEFAULT_EMBEDDED_PACK_BUF_POOL_MAX_BYTES
        );
        assert_eq!(cfg.pack_buf_pool_max_bytes, 128 * 1024 * 1024);
        assert_eq!(
            cfg.pack_blob_cache_max_bytes,
            DEFAULT_EMBEDDED_PACK_BLOB_CACHE_MAX_BYTES
        );
        assert_eq!(cfg.pack_blob_cache_max_bytes, 32 * 1024 * 1024);
        assert_eq!(
            cfg.durable_lru_max_digests,
            DEFAULT_EMBEDDED_DURABLE_LRU_MAX_DIGESTS
        );
        assert_eq!(cfg.durable_lru_max_digests, 128_000);
        assert_eq!(cfg.bos_max_concurrency, DEFAULT_EMBEDDED_BOS_MAX_CONCURRENCY);
        assert_eq!(cfg.bos_max_concurrency, 32);
        assert!(cfg.bos_http1_only);
        assert_eq!(cfg.bos_http_client_shards, DEFAULT_BOS_HTTP_CLIENT_SHARDS);
        assert!(!cfg.bos_virtual_hosted);

        // Standalone / legacy defaults remain backward-compatible.
        let def = Config::default();
        assert_eq!(def.ram_write_bytes, 512 * 1024 * 1024);
        assert_eq!(def.ram_read_bytes, 512 * 1024 * 1024);
        assert_eq!(def.pack_buf_pool_max_bytes, 128 * 1024 * 1024);
        assert_eq!(def.pack_blob_cache_max_bytes, 128 * 1024 * 1024);
        assert_eq!(def.durable_lru_max_digests, 500_000);

        // Explicit CLI/env overrides remain intact through `normalize_embedded()`.
        cfg.ram_write_bytes = 64 * 1024 * 1024;
        cfg.ram_read_bytes = 512 * 1024 * 1024;
        cfg.pack_buf_pool_max_bytes = 48 * 1024 * 1024;
        cfg.pack_blob_cache_max_bytes = 64 * 1024 * 1024;
        cfg.durable_lru_max_digests = 200_000;
        cfg.normalize_embedded().unwrap();
        assert_eq!(cfg.ram_write_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.ram_read_bytes, 512 * 1024 * 1024);
        assert_eq!(cfg.pack_buf_pool_max_bytes, 48 * 1024 * 1024);
        assert_eq!(cfg.pack_blob_cache_max_bytes, 64 * 1024 * 1024);
        assert_eq!(cfg.durable_lru_max_digests, 200_000);
    }
}
