//! Per-mountpoint Linux cgroup v2 CPU limit enforcement for DTFS CSI shared mounts.
//!
//! Each shared host mount point (`dtfs-clientd` for kernel Direct-BOS mounts or
//! `dtfs mount --driver fuse` for FUSE v2 mounts) can declare an independent
//! `cpu_limit` (e.g. `"500m"`, `"1"`, `"2"`). This module creates a dedicated
//! cgroup v2 leaf under `<cgroup_root>/dtfs-csi-mounts/<mount_id>`, writes
//! `<quota_us> 100000` into `cpu.max`, moves the mount daemon PID into
//! `cgroup.procs`, and removes the cgroup cleanly on unmount.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

pub const CGROUP_SLICE_DIR: &str = "dtfs-csi-mounts";
pub const CPU_PERIOD_US: u64 = 100_000;
pub const MIN_CPU_MILLI: u64 = 50;
pub const MAX_CPU_MILLI: u64 = 64_000;

/// Parse a Kubernetes-style CPU quantity (`"500m"`, `"1"`, `"1.5"`, `"0.25"`)
/// into millicores (`50..=64000`).
pub fn parse_cpu_limit_milli(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("cpu_limit cannot be empty".into());
    }
    let milli: u64 = if let Some(prefix) = s.strip_suffix('m') {
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid cpu_limit {raw:?}"));
        }
        prefix
            .parse::<u64>()
            .map_err(|_| format!("invalid cpu_limit {raw:?}"))?
    } else {
        if let Some((whole, frac)) = s.split_once('.') {
            if whole.is_empty()
                || frac.is_empty()
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || !frac.bytes().all(|b| b.is_ascii_digit())
                || frac.len() > 3
            {
                return Err(format!("invalid cpu_limit {raw:?}"));
            }
            let whole_v = whole
                .parse::<u64>()
                .map_err(|_| format!("invalid cpu_limit {raw:?}"))?;
            let scale = 10u64.pow((3 - frac.len()) as u32);
            let frac_v = frac
                .parse::<u64>()
                .map_err(|_| format!("invalid cpu_limit {raw:?}"))?
                .checked_mul(scale)
                .ok_or_else(|| format!("cpu_limit overflow {raw:?}"))?;
            whole_v
                .checked_mul(1000)
                .and_then(|v| v.checked_add(frac_v))
                .ok_or_else(|| format!("cpu_limit overflow {raw:?}"))?
        } else {
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid cpu_limit {raw:?}"));
            }
            s.parse::<u64>()
                .map_err(|_| format!("invalid cpu_limit {raw:?}"))?
                .checked_mul(1000)
                .ok_or_else(|| format!("cpu_limit overflow {raw:?}"))?
        }
    };
    if !(MIN_CPU_MILLI..=MAX_CPU_MILLI).contains(&milli) {
        return Err(format!(
            "cpu_limit must be between {MIN_CPU_MILLI}m and {MAX_CPU_MILLI}m (got {raw:?})"
        ));
    }
    Ok(milli)
}

/// Format the cgroup v2 `cpu.max` content (`"<quota_us> 100000"`).
pub fn format_cpu_max(cpu_limit_milli: u64) -> String {
    let quota_us = (cpu_limit_milli.saturating_mul(CPU_PERIOD_US) / 1000).max(1000);
    format!("{quota_us} {CPU_PERIOD_US}")
}

/// Cap Tokio/FUSE worker count proportionally to `cpu_limit_milli`.
pub fn recommended_worker_threads(cpu_limit_milli: u64) -> usize {
    cpu_limit_milli.div_ceil(1000).clamp(1, 32) as usize
}

/// Locate a writable cgroup v2 root hierarchy (`cgroup.controllers` present).
pub fn resolve_cgroup_root(configured: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(p) = configured {
        candidates.push(p.to_path_buf());
    }
    candidates.push(PathBuf::from("/host/sys/fs/cgroup"));
    candidates.push(PathBuf::from("/sys/fs/cgroup"));
    candidates
        .into_iter()
        .find(|root| root.join("cgroup.controllers").exists())
}

fn ensure_cpu_subtree_enabled(dir: &Path) {
    let subtree = dir.join("cgroup.subtree_control");
    if let Ok(existing) = fs::read_to_string(&subtree) {
        if existing.split_whitespace().any(|c| c == "cpu") {
            return;
        }
    }
    let _ = fs::write(&subtree, "+cpu\n");
}

fn is_safe_mount_id(mount_id: &str) -> bool {
    !mount_id.is_empty()
        && mount_id.len() <= 128
        && mount_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !mount_id.starts_with('.')
}

/// Create `<cgroup_root>/dtfs-csi-mounts/<mount_id>`, write `cpu.max`, and move `pid`
/// into `cgroup.procs`.
pub fn apply_cpu_limit(
    cgroup_root: &Path,
    mount_id: &str,
    cpu_limit_milli: u64,
    pid: u32,
) -> Result<PathBuf, String> {
    if !is_safe_mount_id(mount_id) {
        return Err(format!("unsafe mount_id for cgroup: {mount_id:?}"));
    }
    ensure_cpu_subtree_enabled(cgroup_root);
    let slice_dir = cgroup_root.join(CGROUP_SLICE_DIR);
    fs::create_dir_all(&slice_dir).map_err(|e| {
        format!(
            "failed to create cgroup slice {}: {e}",
            slice_dir.display()
        )
    })?;
    ensure_cpu_subtree_enabled(&slice_dir);

    let leaf = slice_dir.join(mount_id);
    fs::create_dir_all(&leaf)
        .map_err(|e| format!("failed to create cgroup leaf {}: {e}", leaf.display()))?;

    let cpu_max_val = format!("{}\n", format_cpu_max(cpu_limit_milli));
    let cpu_max_path = leaf.join("cpu.max");
    fs::write(&cpu_max_path, cpu_max_val.as_bytes()).map_err(|e| {
        format!(
            "failed to write cpu.max at {}: {e}",
            cpu_max_path.display()
        )
    })?;

    let procs_path = leaf.join("cgroup.procs");
    fs::write(&procs_path, format!("{pid}\n").as_bytes()).map_err(|e| {
        format!(
            "failed to attach pid {pid} to {}: {e}",
            procs_path.display()
        )
    })?;

    Ok(leaf)
}

/// Remove a per-mount cgroup leaf directory after its daemon has exited.
pub fn cleanup_mount_cgroup(cgroup_path: &Path) {
    let parent_ok = cgroup_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        == Some(CGROUP_SLICE_DIR);
    if !parent_ok {
        return;
    }
    for _ in 0..10 {
        match fs::remove_dir(cgroup_path) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_cpu_quantities() {
        assert_eq!(parse_cpu_limit_milli("500m").unwrap(), 500);
        assert_eq!(parse_cpu_limit_milli("1").unwrap(), 1000);
        assert_eq!(parse_cpu_limit_milli("2").unwrap(), 2000);
        assert_eq!(parse_cpu_limit_milli("0.5").unwrap(), 500);
        assert_eq!(parse_cpu_limit_milli("1.25").unwrap(), 1250);
        assert_eq!(parse_cpu_limit_milli("250m").unwrap(), 250);
        assert!(parse_cpu_limit_milli("0").is_err());
        assert!(parse_cpu_limit_milli("10m").is_err());
        assert!(parse_cpu_limit_milli("100").is_err());
        assert!(parse_cpu_limit_milli("abc").is_err());
        assert!(parse_cpu_limit_milli("1.2345").is_err());
    }

    #[test]
    fn formats_cpu_max_and_workers() {
        assert_eq!(format_cpu_max(500), "50000 100000");
        assert_eq!(format_cpu_max(1000), "100000 100000");
        assert_eq!(format_cpu_max(250), "25000 100000");
        assert_eq!(recommended_worker_threads(250), 1);
        assert_eq!(recommended_worker_threads(500), 1);
        assert_eq!(recommended_worker_threads(1000), 1);
        assert_eq!(recommended_worker_threads(1500), 2);
        assert_eq!(recommended_worker_threads(4000), 4);
    }

    #[test]
    fn mock_cgroup_dir_writes_cpu_max_and_procs_and_cleans_up() {
        let base = std::env::temp_dir().join(format!(
            "dtfs-csi-cgroup-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let leaf = apply_cpu_limit(&base, "kernel-main-0123456789ab", 500, 4242).unwrap();
        assert_eq!(
            fs::read_to_string(leaf.join("cpu.max")).unwrap(),
            "50000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(leaf.join("cgroup.procs")).unwrap(),
            "4242\n"
        );
        // Remove synthetic regular files before rmdir (real cgroupfs has virtual files).
        fs::remove_file(leaf.join("cpu.max")).unwrap();
        fs::remove_file(leaf.join("cgroup.procs")).unwrap();
        cleanup_mount_cgroup(&leaf);
        assert!(!leaf.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
