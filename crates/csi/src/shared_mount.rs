//! Node-wide shared host mountpoint specification, parameter parsing, and lifecycle helpers.
//!
//! All PVCs belonging to the same StorageClass (same driver + mountpoint configuration)
//! reuse a single host-level DTFS mount under `<DTFS_CSI_SHARED_MOUNT_ROOT>/<mount_id>`
//! mounting `--root /volumes`, and bind-mount `<host_mountpoint>/<vol_id>` into each
//! PVC's staging path. That ensures a single kernel superblock + `dtfs-clientd` or a
//! single FUSE v2 daemon per StorageClass on each node, enabling host-wide IO
//! deduplication while letting each mountpoint configure its own:
//!
//! 1. Local host cache path (`cache_path` / `cache_dir`)
//! 2. Local disk cache size (`cache_disk_bytes` / `disk_cache_bytes`)
//! 3. Local memory cache size (`cache_memory_bytes` / `cache_bytes`, lazy — zero upfront pre-allocation)
//! 4. Network rate limit (`read_bps`, `write_bps`, `bandwidth_bps`, or percentage of `link_capacity_bps`)
//! 5. CPU limit (`cpu_limit`, enforced via cgroup v2 `cpu.max` + worker caps)
//! 6. Local reusable connection pool upper limit (`max_conn_pool`)

use crate::cgroup::parse_cpu_limit_milli;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    time::Duration,
};
use tonic::Status;

pub const DEFAULT_CACHE_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const DEFAULT_CACHE_MEMORY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB (lazy cap)
pub const DEFAULT_MAX_CONN_POOL: u64 = 32;
pub const MAX_CONN_POOL_LIMIT: u64 = 512;
pub const MIN_KERNEL_CACHE_BYTES: u64 = 4 * 1024 * 1024;

/// Parse a byte size given either as a plain integer (`"536870912"`) or with a
/// Kubernetes/IEC/SI unit suffix (`Ki`, `Mi`, `Gi`, `Ti`, `K`, `M`, `G`, `T`,
/// `KiB`, `MiB`, `GiB`, `TiB`, `KB`, `MB`, `GB`, `TB`, `B`).
pub fn parse_byte_quantity(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("byte quantity cannot be empty".into());
    }
    let split_idx = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if split_idx == 0 {
        return Err(format!("invalid byte quantity {raw:?}"));
    }
    let num: u64 = s[..split_idx]
        .parse()
        .map_err(|_| format!("invalid byte quantity {raw:?}"))?;
    let unit = s[split_idx..].trim();
    let mult: u64 = match unit {
        "" | "B" | "b" => 1,
        "Ki" | "KiB" => 1024,
        "Mi" | "MiB" => 1024 * 1024,
        "Gi" | "GiB" => 1024 * 1024 * 1024,
        "Ti" | "TiB" => 1024 * 1024 * 1024 * 1024,
        "K" | "k" | "KB" => 1_000,
        "M" | "MB" => 1_000_000,
        "G" | "GB" => 1_000_000_000,
        "T" | "TB" => 1_000_000_000_000,
        _ => return Err(format!("unsupported byte unit {unit:?} in {raw:?}")),
    };
    num.checked_mul(mult)
        .ok_or_else(|| format!("byte quantity overflow {raw:?}"))
}

/// Parse a bytes-per-second limit (`"500000000"`, `"500MB/s"`, `"128MiB/s"`, `"2Gi"`).
pub fn parse_bytes_per_sec(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    let stripped = s
        .strip_suffix("/s")
        .or_else(|| s.strip_suffix("/sec"))
        .unwrap_or(s);
    parse_byte_quantity(stripped)
}

/// Parse a network bandwidth limit into bits per second (`u64`).
/// Accepts plain bits/sec integers (`"80000000"`) or suffixed values:
/// `bps`, `Kbps`, `Mbps`, `Gbps`, `B/s`, `KB/s`, `MB/s`, `GB/s`, `KiB/s`, `MiB/s`, `GiB/s`.
pub fn parse_rate_bps(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("rate limit cannot be empty".into());
    }
    let split_idx = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if split_idx == 0 {
        return Err(format!("invalid rate limit {raw:?}"));
    }
    let num: u64 = s[..split_idx]
        .parse()
        .map_err(|_| format!("invalid rate limit {raw:?}"))?;
    let unit = s[split_idx..].trim();
    let mult: u64 = match unit {
        "" | "bps" | "b/s" => 1,
        "Kbps" | "kbps" | "Kb/s" | "kb/s" => 1_000,
        "Mbps" | "mbps" | "Mb/s" | "mb/s" => 1_000_000,
        "Gbps" | "gbps" | "Gb/s" | "gb/s" => 1_000_000_000,
        "B/s" => 8,
        "KB/s" => 8 * 1_000,
        "MB/s" => 8 * 1_000_000,
        "GB/s" => 8 * 1_000_000_000,
        "KiB/s" => 8 * 1024,
        "MiB/s" => 8 * 1024 * 1024,
        "GiB/s" => 8 * 1024 * 1024 * 1024,
        _ => return Err(format!("unsupported rate unit {unit:?} in {raw:?}")),
    };
    num.checked_mul(mult)
        .ok_or_else(|| format!("rate limit overflow {raw:?}"))
}

pub fn is_valid_mount_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !key.starts_with('.')
}

fn sanitize_slug(raw: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn pick_alias<'a>(
    params: &'a BTreeMap<String, String>,
    primary: &str,
    alias: &str,
) -> Result<Option<&'a str>, Status> {
    match (params.get(primary), params.get(alias)) {
        (Some(a), Some(b)) if a != b => Err(Status::invalid_argument(format!(
            "{primary} and {alias} conflict ({a:?} vs {b:?}); specify only one"
        ))),
        (Some(a), _) => Ok(Some(a.as_str())),
        (None, Some(b)) => Ok(Some(b.as_str())),
        (None, None) => Ok(None),
    }
}

/// Canonical per-mountpoint specification derived from StorageClass parameters.
/// Two PVCs with the same `SharedMountSpec` resolve to the exact same `mount_id`
/// and reuse the same host mountpoint, daemon, cache directory, and connection pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMountSpec {
    pub driver: String,
    pub mount_key: String,
    pub cache_path: Option<String>,
    pub cache_disk_bytes: u64,
    pub cache_memory_bytes: u64,
    pub ram_read_bytes: u64,
    pub ram_write_bytes: u64,
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    pub cpu_limit_milli: Option<u64>,
    pub max_conn_pool: u64,
    pub rpc_connections: Option<u64>,
    pub fuse_workers: Option<u64>,
    pub rpc_endpoint: Option<String>,
    pub coherence_endpoint: Option<String>,
    pub fuse_passthrough: Option<String>,
    pub fuse_io_uring: Option<String>,
    pub fuse_splice: Option<String>,
    pub allow_other: bool,
    pub allow_weakened_fsync: bool,
    pub fsync: Option<String>,
    pub local_meta: Option<bool>,
    #[serde(default)]
    pub exclusive: bool,
    /// DTFS v0.3 hard-limit, QoS & quota StorageClass parameters (omitted when unset so
    /// existing `mount_id` hashes stay byte-identical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_dirty_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cached_inodes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_open_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_iops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_iops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_inodes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rss_bytes: Option<u64>,
}

/// Resolve the authoritative DTFS server parent directory for shared-mount volumes.
///
/// When a `kernel` StorageClass requests `exclusive=true`, each SC's `mount_key` gets a
/// dedicated disjoint subtree `/volumes/sc-<slug>` so multiple exclusive kernel SCs on
/// the same node can each hold a full single-writer `DTFS_CLAIM_EXCLUSIVE` lease
/// (unlocking kernel `dcache`, `getattr_local`, `nocaps`, `ovl_absent` overlayfs negative
/// xattr cache, and `local_meta=on` journal) without claiming the same root inode.
/// Non-exclusive SCs keep `/volumes` for 100% backward compatibility.
pub fn shared_server_root_for_params(driver: &str, params: &BTreeMap<String, String>) -> String {
    let exclusive = params
        .get("exclusive")
        .or_else(|| params.get("dtfs.io/exclusive"))
        .map(|v| v == "true")
        .unwrap_or(false);
    if driver == "kernel" && exclusive {
        let mount_key = params
            .get("mount_key")
            .map(String::as_str)
            .unwrap_or("default");
        format!("/volumes/sc-{}", sanitize_slug(mount_key))
    } else {
        "/volumes".to_owned()
    }
}

impl SharedMountSpec {
    pub fn from_parameters(
        driver: &str,
        params: &BTreeMap<String, String>,
        effective_read_bps: Option<u64>,
        effective_write_bps: Option<u64>,
    ) -> Result<Self, Status> {
        let mount_key = params
            .get("mount_key")
            .cloned()
            .unwrap_or_else(|| "default".to_owned());
        let cache_path = pick_alias(params, "cache_path", "cache_dir")?.map(str::to_owned);

        let cache_disk_bytes = match pick_alias(params, "cache_disk_bytes", "disk_cache_bytes")? {
            Some(v) => parse_byte_quantity(v).map_err(Status::invalid_argument)?,
            None => DEFAULT_CACHE_DISK_BYTES,
        };

        let cache_memory_bytes = match pick_alias(params, "cache_memory_bytes", "cache_bytes")? {
            Some(v) => parse_byte_quantity(v).map_err(Status::invalid_argument)?,
            None => DEFAULT_CACHE_MEMORY_BYTES,
        };

        let explicit_ram_read = params
            .get("ram_read_bytes")
            .map(|v| parse_byte_quantity(v).map_err(Status::invalid_argument))
            .transpose()?;
        let explicit_ram_write = params
            .get("ram_write_bytes")
            .map(|v| parse_byte_quantity(v).map_err(Status::invalid_argument))
            .transpose()?;

        let (ram_read_bytes, ram_write_bytes) =
            split_memory_budget(cache_memory_bytes, explicit_ram_read, explicit_ram_write);

        let bandwidth_fallback = params
            .get("bandwidth_bps")
            .map(|v| parse_rate_bps(v).map_err(Status::invalid_argument))
            .transpose()?;
        let read_bps = effective_read_bps.or(bandwidth_fallback);
        let write_bps = effective_write_bps.or(bandwidth_fallback);

        let cpu_limit_milli = params
            .get("cpu_limit")
            .map(|v| parse_cpu_limit_milli(v).map_err(Status::invalid_argument))
            .transpose()?;

        let max_conn_pool = if let Some(v) = params.get("max_conn_pool") {
            let n = v
                .parse::<u64>()
                .map_err(|_| Status::invalid_argument("invalid max_conn_pool"))?;
            if !(1..=MAX_CONN_POOL_LIMIT).contains(&n) {
                return Err(Status::invalid_argument(format!(
                    "max_conn_pool must be 1..={MAX_CONN_POOL_LIMIT}"
                )));
            }
            n
        } else if let Some(v) = params.get("rpc_slots") {
            v.parse::<u64>()
                .map_err(|_| Status::invalid_argument("invalid rpc_slots"))?
        } else if let Some(v) = params.get("bos_pool_idle_per_host") {
            v.parse::<u64>()
                .map_err(|_| Status::invalid_argument("invalid bos_pool_idle_per_host"))?
        } else {
            DEFAULT_MAX_CONN_POOL
        };

        let rpc_connections = params
            .get("rpc_connections")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid rpc_connections"))
            })
            .transpose()?;

        let fuse_workers = params
            .get("fuse_workers")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid fuse_workers"))
            })
            .transpose()?;

        let allow_other = params
            .get("allow_other")
            .map(|v| v == "true")
            .unwrap_or(true);
        let allow_weakened_fsync = params
            .get("allow_weakened_fsync")
            .map(|v| v == "true")
            .unwrap_or(true);
        let fsync = params
            .get("fsync")
            .or_else(|| params.get("dtfs.io/fsync"))
            .cloned();
        let local_meta = params.get("local_meta").map(|v| v == "true");
        let exclusive = params
            .get("exclusive")
            .or_else(|| params.get("dtfs.io/exclusive"))
            .map(|v| v == "true")
            .unwrap_or(false);

        let max_dirty_bytes = params
            .get("max_dirty_bytes")
            .map(|v| parse_byte_quantity(v).map_err(Status::invalid_argument))
            .transpose()?;
        let max_cached_inodes = params
            .get("max_cached_inodes")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid max_cached_inodes"))
            })
            .transpose()?;
        let max_open_files = params
            .get("max_open_files")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid max_open_files"))
            })
            .transpose()?;
        let read_iops = params
            .get("read_iops")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid read_iops"))
            })
            .transpose()?;
        let write_iops = params
            .get("write_iops")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid write_iops"))
            })
            .transpose()?;
        let read_bytes_per_sec = params
            .get("read_bytes_per_sec")
            .map(|v| parse_bytes_per_sec(v).map_err(Status::invalid_argument))
            .transpose()?;
        let write_bytes_per_sec = params
            .get("write_bytes_per_sec")
            .map(|v| parse_bytes_per_sec(v).map_err(Status::invalid_argument))
            .transpose()?;
        let quota_bytes = params
            .get("quota_bytes")
            .map(|v| parse_byte_quantity(v).map_err(Status::invalid_argument))
            .transpose()?;
        let quota_inodes = params
            .get("quota_inodes")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|_| Status::invalid_argument("invalid quota_inodes"))
            })
            .transpose()?;
        let max_rss_bytes = params
            .get("max_rss_bytes")
            .map(|v| parse_byte_quantity(v).map_err(Status::invalid_argument))
            .transpose()?;

        Ok(Self {
            driver: driver.to_owned(),
            mount_key,
            cache_path,
            cache_disk_bytes,
            cache_memory_bytes,
            ram_read_bytes,
            ram_write_bytes,
            read_bps,
            write_bps,
            cpu_limit_milli,
            max_conn_pool,
            rpc_connections,
            fuse_workers,
            rpc_endpoint: params.get("rpc_endpoint").cloned(),
            coherence_endpoint: params.get("coherence_endpoint").cloned(),
            fuse_passthrough: params.get("fuse_passthrough").cloned(),
            fuse_io_uring: params.get("fuse_io_uring").cloned(),
            fuse_splice: params.get("fuse_splice").cloned(),
            allow_other,
            allow_weakened_fsync,
            fsync,
            local_meta,
            exclusive,
            max_dirty_bytes,
            max_cached_inodes,
            max_open_files,
            read_iops,
            write_iops,
            read_bytes_per_sec,
            write_bytes_per_sec,
            quota_bytes,
            quota_inodes,
            max_rss_bytes,
        })
    }

    /// Authoritative DTFS server root directory mounted by this shared mountpoint.
    pub fn shared_server_root(&self) -> String {
        if self.driver == "kernel" && self.exclusive {
            format!("/volumes/sc-{}", sanitize_slug(&self.mount_key))
        } else {
            "/volumes".to_owned()
        }
    }

    /// Deterministic mountpoint identifier: identical specs map to the exact same
    /// `<driver>-<slug>-<hash12>`, while any parameter difference maps to a distinct ID.
    pub fn mount_id(&self) -> String {
        let canonical = serde_json::to_vec(self).unwrap_or_default();
        let digest = format!("{:x}", Sha256::digest(&canonical));
        let slug = sanitize_slug(&self.mount_key);
        format!("{}-{}-{}", self.driver, slug, &digest[..12])
    }

    /// Effective kernel `--rpc-slots` capped to `[1, 64]`.
    pub fn kernel_rpc_slots(&self) -> u64 {
        self.max_conn_pool.clamp(1, 64)
    }

    /// Effective kernel `--cache-bytes` (never below kernel floor 4 MiB).
    pub fn kernel_cache_bytes(&self) -> u64 {
        self.cache_memory_bytes.max(MIN_KERNEL_CACHE_BYTES)
    }

    /// Effective FUSE `--rpc-connections` capped to `[1, 64]`.
    pub fn fuse_rpc_connections(&self) -> u64 {
        self.rpc_connections
            .unwrap_or_else(|| self.max_conn_pool.clamp(1, 64))
            .clamp(1, 64)
    }

    /// Resolve effective local host cache path, always scoped by `mount_id` so distinct
    /// StorageClasses sharing a base `cache_path` never collide on `stage/` spill files.
    pub fn resolved_cache_path(&self, default_cache_root: &Path, mount_id: &str) -> PathBuf {
        match &self.cache_path {
            Some(p) => PathBuf::from(p).join(mount_id),
            None => default_cache_root.join(mount_id),
        }
    }
}

/// Split a single `cache_memory_bytes` budget into lazy `(ram_read_bytes, ram_write_bytes)`
/// without exceeding the total budget (unless the caller explicitly specifies overrides).
pub fn split_memory_budget(
    total_bytes: u64,
    explicit_read: Option<u64>,
    explicit_write: Option<u64>,
) -> (u64, u64) {
    match (explicit_read, explicit_write) {
        (Some(r), Some(w)) => (r, w.max(64 * 1024)),
        (Some(r), None) => {
            let w = total_bytes.saturating_sub(r).max(64 * 1024);
            (r, w)
        }
        (None, Some(w)) => {
            let w = w.max(64 * 1024);
            let r = total_bytes.saturating_sub(w);
            (r, w)
        }
        (None, None) => {
            if total_bytes == 0 {
                return (0, 64 * 1024);
            }
            // Reserve 25% for write coalescing (at least 4 MiB when budget >= 8 MiB,
            // capped at 512 MiB) and give the remainder to the lazy RAM read LRU.
            let write = if total_bytes >= 8 * 1024 * 1024 {
                (total_bytes / 4).clamp(4 * 1024 * 1024, 512 * 1024 * 1024)
            } else {
                (total_bytes / 2).max(64 * 1024)
            };
            let read = total_bytes.saturating_sub(write);
            (read, write)
        }
    }
}

/// Persisted state for one active node-wide shared host mount point.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SharedMountRecord {
    pub mount_id: String,
    pub driver: String,
    pub mount_key: String,
    pub host_mountpoint: String,
    pub dev_id: String,
    pub daemon_pid: Option<u32>,
    pub metrics_addr: Option<String>,
    pub dtf1_addr: Option<String>,
    pub cache_path: String,
    pub cache_disk_bytes: u64,
    pub cache_memory_bytes: u64,
    pub ram_read_bytes: u64,
    pub ram_write_bytes: u64,
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
    pub cpu_limit_milli: Option<u64>,
    pub cgroup_path: Option<String>,
    pub max_conn_pool: u64,
    #[serde(default)]
    pub exclusive: bool,
    #[serde(default)]
    pub server_root: String,
    /// Active PVC staging paths (`staging_target_path -> volume_id`) bind-mounted from this shared mount.
    #[serde(default)]
    pub staged_paths: BTreeMap<String, String>,
}

/// Trigger targeted kernel coherence invalidation on the DTFS superblock matching
/// `dev_id` (`major:minor` matching `sb_dev` in `/proc/dtfs-<id>/stats`).
///
/// When `fallback_inval_all` is `false`, writes `inval_ino <dir_ino>\n` to
/// `/proc/dtfs-<id>/coherence`, which clears ONLY `dir_snapped` on the shared root
/// directory so newly Controller-created/cloned volume subdirectories become visible
/// immediately without disturbing any child volume's hot dcache/page-cache/overlayfs
/// negative xattr caches.
pub fn invalidate_kernel_mount_dir_ino(
    dev_id: &str,
    dir_ino: u64,
    fallback_inval_all: bool,
) -> Result<bool, String> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Ok(false);
    };
    let expected = format!("sb_dev {dev_id}");
    for ent in entries.flatten() {
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("dtfs-") || name_str.starts_with("dtfs-srv") {
            continue;
        }
        let proc_dir = ent.path();
        let Ok(stats) = fs::read_to_string(proc_dir.join("stats")) else {
            continue;
        };
        let first_line = stats.lines().next().unwrap_or("").trim();
        if first_line != expected {
            continue;
        }
        let cmd = if fallback_inval_all {
            "inval_all\n".to_owned()
        } else {
            format!("inval_ino {dir_ino}\n")
        };
        fs::write(proc_dir.join("coherence"), cmd.as_bytes()).map_err(|e| {
            format!(
                "failed writing coherence command to {}: {e}",
                proc_dir.join("coherence").display()
            )
        })?;
        return Ok(true);
    }
    Ok(false)
}

/// Bind an ephemeral TCP port on `bind_ip` and return the free port number.
pub fn allocate_free_tcp_port(bind_ip: &str) -> Result<u16, String> {
    let listener = TcpListener::bind((bind_ip, 0))
        .map_err(|e| format!("failed to allocate ephemeral TCP port on {bind_ip}: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect allocated TCP port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

/// Check if a tracked daemon PID is still alive and its `/proc/<pid>/cmdline` matches
/// one of the expected DTFS binary names (prevents PID-reuse mis-targeting).
pub fn is_tracked_daemon_alive(pid: u32, expected_tokens: &[&str]) -> bool {
    let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    if cmdline.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(&cmdline);
    expected_tokens.iter().any(|tok| text.contains(tok))
}

/// Gracefully terminate a verified DTFS daemon PID (`SIGTERM`, then bounded `SIGKILL`).
pub fn stop_tracked_daemon_pid(pid: u32, expected_tokens: &[&str]) {
    if !is_tracked_daemon_alive(pid, expected_tokens) {
        return;
    }
    // SAFETY: verified `/proc/<pid>/cmdline` belongs to our spawned DTFS daemon.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    for _ in 0..50 {
        if !is_tracked_daemon_alive(pid, expected_tokens) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if is_tracked_daemon_alive(pid, expected_tokens) {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        for _ in 0..20 {
            if !is_tracked_daemon_alive(pid, expected_tokens) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub fn mount_descriptors_dir(state_file: &Path) -> PathBuf {
    state_file
        .parent()
        .unwrap_or_else(|| Path::new("/var/lib/dtfs/csi"))
        .join("mounts")
}

/// Atomically publish `<state_dir>/mounts/<mount_id>.json` for runtime observability.
pub fn write_mount_descriptor(state_file: &Path, rec: &SharedMountRecord) {
    let dir = mount_descriptors_dir(state_file);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let final_path = dir.join(format!("{}.json", rec.mount_id));
    let tmp_path = dir.join(format!(".{}.json.tmp", rec.mount_id));
    if let Ok(body) = serde_json::to_vec_pretty(rec) {
        if fs::write(&tmp_path, body).is_ok() {
            let _ = fs::rename(&tmp_path, &final_path);
        }
    }
}

pub fn remove_mount_descriptor(state_file: &Path, mount_id: &str) {
    let dir = mount_descriptors_dir(state_file);
    let _ = fs::remove_file(dir.join(format!("{mount_id}.json")));
    let _ = fs::remove_file(dir.join(format!("{mount_id}.clientd.json")));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_byte_quantities() {
        assert_eq!(parse_byte_quantity("0").unwrap(), 0);
        assert_eq!(parse_byte_quantity("4096").unwrap(), 4096);
        assert_eq!(parse_byte_quantity("16Mi").unwrap(), 16 * 1024 * 1024);
        assert_eq!(parse_byte_quantity("2Gi").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_byte_quantity("10G").unwrap(), 10_000_000_000);
        assert_eq!(parse_byte_quantity("512MiB").unwrap(), 512 * 1024 * 1024);
        assert!(parse_byte_quantity("").is_err());
        assert!(parse_byte_quantity("10Xi").is_err());
        assert!(parse_byte_quantity("-5").is_err());
    }

    #[test]
    fn parses_rate_quantities() {
        assert_eq!(parse_rate_bps("80000000").unwrap(), 80_000_000);
        assert_eq!(parse_rate_bps("80Mbps").unwrap(), 80_000_000);
        assert_eq!(parse_rate_bps("1Gbps").unwrap(), 1_000_000_000);
        assert_eq!(parse_rate_bps("10MB/s").unwrap(), 80_000_000);
        assert_eq!(parse_rate_bps("10MiB/s").unwrap(), 8 * 10 * 1024 * 1024);
        assert_eq!(parse_rate_bps("0").unwrap(), 0);
        assert!(parse_rate_bps("").is_err());
        assert!(parse_rate_bps("100Foo").is_err());
    }

    #[test]
    fn identical_sc_params_produce_identical_mount_id_and_different_params_diverge() {
        let mut p1 = BTreeMap::new();
        p1.insert("driver".into(), "kernel".into());
        p1.insert("mount_key".into(), "sc-kernel-main".into());
        p1.insert("cache_path".into(), "/data/dtfs-csi-cache/kernel-main".into());
        p1.insert("cache_disk_bytes".into(), "1Gi".into());
        p1.insert("cache_memory_bytes".into(), "2Gi".into());
        p1.insert("read_bps".into(), "200Mbps".into());
        p1.insert("cpu_limit".into(), "1".into());
        p1.insert("max_conn_pool".into(), "16".into());

        let s1 = SharedMountSpec::from_parameters("kernel", &p1, Some(200_000_000), None).unwrap();
        let s1_dup =
            SharedMountSpec::from_parameters("kernel", &p1, Some(200_000_000), None).unwrap();
        assert_eq!(s1.mount_id(), s1_dup.mount_id());
        assert!(s1.mount_id().starts_with("kernel-sc-kernel-main-"));
        assert_eq!(s1.ram_read_bytes + s1.ram_write_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(s1.kernel_rpc_slots(), 16);

        let mut p2 = p1.clone();
        p2.insert("max_conn_pool".into(), "4".into());
        let s2 = SharedMountSpec::from_parameters("kernel", &p2, Some(200_000_000), None).unwrap();
        assert_ne!(s1.mount_id(), s2.mount_id());
        assert_eq!(s2.kernel_rpc_slots(), 4);
    }

    #[test]
    fn memory_budget_split_respects_small_and_large_caps() {
        let (r_big, w_big) = split_memory_budget(4 * 1024 * 1024 * 1024, None, None);
        assert_eq!(w_big, 512 * 1024 * 1024);
        assert_eq!(r_big, 4 * 1024 * 1024 * 1024 - 512 * 1024 * 1024);

        let (r_small, w_small) = split_memory_budget(32 * 1024 * 1024, None, None);
        assert_eq!(w_small, 8 * 1024 * 1024);
        assert_eq!(r_small, 24 * 1024 * 1024);
        assert_eq!(r_small + w_small, 32 * 1024 * 1024);
    }

    #[test]
    fn exclusive_kernel_sc_gets_disjoint_server_root_and_distinct_mount_id() {
        let mut p_shared = BTreeMap::new();
        p_shared.insert("driver".into(), "kernel".into());
        p_shared.insert("mount_key".into(), "stab-kernel".into());
        assert_eq!(shared_server_root_for_params("kernel", &p_shared), "/volumes");

        let mut p_excl_a = p_shared.clone();
        p_excl_a.insert("exclusive".into(), "true".into());
        assert_eq!(
            shared_server_root_for_params("kernel", &p_excl_a),
            "/volumes/sc-stab-kernel"
        );

        let mut p_excl_b = p_excl_a.clone();
        p_excl_b.insert("mount_key".into(), "kernel-tuned".into());
        assert_eq!(
            shared_server_root_for_params("kernel", &p_excl_b),
            "/volumes/sc-kernel-tuned"
        );

        let s_shared = SharedMountSpec::from_parameters("kernel", &p_shared, None, None).unwrap();
        let s_excl = SharedMountSpec::from_parameters("kernel", &p_excl_a, None, None).unwrap();
        assert!(!s_shared.exclusive);
        assert!(s_excl.exclusive);
        assert_eq!(s_shared.shared_server_root(), "/volumes");
        assert_eq!(s_excl.shared_server_root(), "/volumes/sc-stab-kernel");
        assert_ne!(s_shared.mount_id(), s_excl.mount_id());

        // Non-kernel driver keeps `/volumes` even if exclusive is set.
        let mut p_fuse = p_excl_a.clone();
        p_fuse.insert("driver".into(), "fuse".into());
        assert_eq!(shared_server_root_for_params("fuse", &p_fuse), "/volumes");
    }

    #[test]
    fn v030_hard_limit_qos_and_quota_params_parse_and_affect_mount_id() {
        let mut p = BTreeMap::new();
        p.insert("driver".into(), "fuse".into());
        p.insert("mount_key".into(), "limits-test".into());
        let base = SharedMountSpec::from_parameters("fuse", &p, None, None).unwrap();

        p.insert("max_dirty_bytes".into(), "512Mi".into());
        p.insert("max_cached_inodes".into(), "65536".into());
        p.insert("max_open_files".into(), "8192".into());
        p.insert("read_iops".into(), "20000".into());
        p.insert("write_iops".into(), "10000".into());
        p.insert("read_bytes_per_sec".into(), "500MB/s".into());
        p.insert("write_bytes_per_sec".into(), "250MiB/s".into());
        p.insert("quota_bytes".into(), "10Gi".into());
        p.insert("quota_inodes".into(), "100000".into());
        p.insert("max_rss_bytes".into(), "2Gi".into());

        let limited = SharedMountSpec::from_parameters("fuse", &p, None, None).unwrap();
        assert_eq!(limited.max_dirty_bytes, Some(512 * 1024 * 1024));
        assert_eq!(limited.max_cached_inodes, Some(65_536));
        assert_eq!(limited.max_open_files, Some(8_192));
        assert_eq!(limited.read_iops, Some(20_000));
        assert_eq!(limited.write_iops, Some(10_000));
        assert_eq!(limited.read_bytes_per_sec, Some(500_000_000));
        assert_eq!(limited.write_bytes_per_sec, Some(250 * 1024 * 1024));
        assert_eq!(limited.quota_bytes, Some(10 * 1024 * 1024 * 1024));
        assert_eq!(limited.quota_inodes, Some(100_000));
        assert_eq!(limited.max_rss_bytes, Some(2 * 1024 * 1024 * 1024));
        assert_ne!(base.mount_id(), limited.mount_id());
    }

    #[test]
    fn f_p0_13_resolved_cache_path_always_scopes_by_mount_id() {
        let default_root = Path::new("/var/lib/dtfs/csi-cache");

        let mut sc_a = BTreeMap::new();
        sc_a.insert("driver".into(), "fuse".into());
        sc_a.insert("mount_key".into(), "sc-alpha".into());
        sc_a.insert("cache_path".into(), "/data/dtfs-shared-cache".into());

        let mut sc_b = BTreeMap::new();
        sc_b.insert("driver".into(), "fuse".into());
        sc_b.insert("mount_key".into(), "sc-beta".into());
        sc_b.insert("cache_path".into(), "/data/dtfs-shared-cache".into());

        let spec_a = SharedMountSpec::from_parameters("fuse", &sc_a, None, None).unwrap();
        let spec_b = SharedMountSpec::from_parameters("fuse", &sc_b, None, None).unwrap();
        let id_a = spec_a.mount_id();
        let id_b = spec_b.mount_id();
        assert_ne!(id_a, id_b);

        let path_a = spec_a.resolved_cache_path(default_root, &id_a);
        let path_b = spec_b.resolved_cache_path(default_root, &id_b);
        assert_eq!(path_a, PathBuf::from("/data/dtfs-shared-cache").join(&id_a));
        assert_eq!(path_b, PathBuf::from("/data/dtfs-shared-cache").join(&id_b));
        assert_ne!(
            path_a, path_b,
            "F-P0-13: distinct StorageClasses sharing cache_path must get disjoint mount_id subdirs"
        );

        let mut sc_default = BTreeMap::new();
        sc_default.insert("driver".into(), "fuse".into());
        sc_default.insert("mount_key".into(), "sc-default".into());
        let spec_def = SharedMountSpec::from_parameters("fuse", &sc_default, None, None).unwrap();
        let id_def = spec_def.mount_id();
        assert_eq!(
            spec_def.resolved_cache_path(default_root, &id_def),
            default_root.join(&id_def)
        );
    }
}
