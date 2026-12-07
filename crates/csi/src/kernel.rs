//! Node-administrator-owned native mount configuration and live Spot attestation.
//! No volume parameter can replace the guard binary or redirect the service token.
use serde::Deserialize;
use std::{
    net::SocketAddrV4,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt, process::Command};
use tonic::Status;

pub const DEFAULT_ALLOWED_KERNEL_PREFIXES: &str = "5.15.,6.8.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KernelNodePolicy {
    #[default]
    SpotOnly,
    DedicatedOrSpot,
}

impl KernelNodePolicy {
    pub fn parse(raw: &str) -> Result<Self, Status> {
        match raw.trim() {
            "spot-only" => Ok(Self::SpotOnly),
            "dedicated-or-spot" => Ok(Self::DedicatedOrSpot),
            other => Err(Status::invalid_argument(format!(
                "DTFS_KERNEL_NODE_POLICY must be spot-only or dedicated-or-spot, not {other:?}"
            ))),
        }
    }
}

pub fn default_allowed_prefixes() -> Vec<String> {
    parse_allowed_prefixes(DEFAULT_ALLOWED_KERNEL_PREFIXES)
        .expect("default allowed kernel prefixes are valid")
}

pub fn parse_allowed_prefixes(raw: &str) -> Result<Vec<String>, Status> {
    let mut prefixes = Vec::new();
    for part in raw.split(',') {
        let prefix = part.trim();
        if prefix.is_empty()
            || prefix.len() > 64
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(Status::invalid_argument(format!(
                "DTFS_KERNEL_ALLOWED_PREFIXES contains invalid prefix {part:?}"
            )));
        }
        prefixes.push(prefix.to_owned());
    }
    if prefixes.is_empty() {
        return Err(Status::invalid_argument(
            "DTFS_KERNEL_ALLOWED_PREFIXES must list at least one kernel release prefix",
        ));
    }
    Ok(prefixes)
}

#[derive(Clone)]
pub struct KernelMount {
    pub(crate) server: SocketAddrV4,
    pub(crate) data_server: Option<SocketAddrV4>,
    guard_binary: PathBuf,
    allowed_prefixes: Vec<String>,
    node_policy: KernelNodePolicy,
}
#[derive(Deserialize)]
struct Evidence {
    node_id: String,
    provider_id: String,
    spot: bool,
    exclusive: bool,
    kernel: String,
    verified_at: u64,
}
impl KernelMount {
    pub fn new(server: &str, guard_binary: PathBuf) -> Result<Self, Status> {
        let server = server.parse::<SocketAddrV4>().map_err(|_| {
            Status::invalid_argument("DTFS_KERNEL_SERVER must be an explicit IPv4:port")
        })?;
        if server.port() == 0
            || server.ip().is_unspecified()
            || server.ip().is_multicast()
            || server.ip().is_broadcast()
        {
            return Err(Status::invalid_argument(
                "kernel server must be unicast with a nonzero port",
            ));
        }
        if !guard_binary.is_absolute()
            || guard_binary
                .components()
                .any(|p| matches!(p, std::path::Component::ParentDir))
        {
            return Err(Status::invalid_argument(
                "kernel guard must be an administrator-configured absolute path",
            ));
        }
        Ok(Self {
            server,
            data_server: None,
            guard_binary,
            allowed_prefixes: default_allowed_prefixes(),
            node_policy: KernelNodePolicy::default(),
        })
    }
    pub fn with_data_server(mut self, data_server: &str) -> Result<Self, Status> {
        let addr = data_server.parse::<SocketAddrV4>().map_err(|_| {
            Status::invalid_argument("DTFS_KERNEL_DATA_SERVER must be an explicit IPv4:port")
        })?;
        if addr.port() == 0
            || addr.ip().is_unspecified()
            || addr.ip().is_multicast()
            || addr.ip().is_broadcast()
        {
            return Err(Status::invalid_argument(
                "kernel data server must be unicast with a nonzero port",
            ));
        }
        self.data_server = Some(addr);
        Ok(self)
    }
    pub fn with_policy(
        mut self,
        allowed_prefixes: Vec<String>,
        node_policy: KernelNodePolicy,
    ) -> Result<Self, Status> {
        if allowed_prefixes.is_empty()
            || allowed_prefixes.iter().any(|prefix| {
                prefix.is_empty()
                    || prefix.len() > 64
                    || !prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            })
        {
            return Err(Status::invalid_argument(
                "DTFS_KERNEL_ALLOWED_PREFIXES must contain valid non-empty prefixes",
            ));
        }
        self.allowed_prefixes = allowed_prefixes;
        self.node_policy = node_policy;
        Ok(self)
    }
    pub(crate) async fn verify(
        &self,
        node_id: &str,
        degraded: Arc<AtomicBool>,
    ) -> Result<(), Status> {
        verify_guard_file(&self.guard_binary)?;
        let mut command = Command::new(&self.guard_binary);
        command
            .args(["--node-name", node_id, "--operation", "mount"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = command
            .spawn()
            .map_err(|_| Status::failed_precondition("live Spot guard could not start"))?;
        let reader = child
            .stdout
            .take()
            .ok_or_else(|| Status::internal("guard stdout missing"))?;
        let operation = async {
            let mut output = Vec::with_capacity(16385);
            let mut limited = reader.take(16385);
            limited
                .read_to_end(&mut output)
                .await
                .map_err(|_| Status::failed_precondition("Spot guard output unreadable"))?;
            if output.len() > 16384 {
                return Err(Status::failed_precondition(
                    "Spot guard output exceeds limit",
                ));
            }
            let status = child
                .wait()
                .await
                .map_err(|_| Status::failed_precondition("Spot guard process failed"))?;
            if !status.success() {
                return Err(Status::failed_precondition(
                    "live Spot attestation rejected this node",
                ));
            }
            let local_kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_err(|_| Status::failed_precondition("local kernel identity unavailable"))?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Status::failed_precondition("node clock invalid"))?
                .as_secs();
            verify_evidence_with_policy(
                &output,
                node_id,
                local_kernel.trim(),
                now,
                &self.allowed_prefixes,
                self.node_policy,
            )
        };
        let result = tokio::time::timeout(Duration::from_secs(30), operation).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                crate::reap_child_bounded(child, degraded, "live Spot guard process".into()).await;
                Err(error)
            }
            Err(_) => {
                crate::reap_child_bounded(child, degraded, "live Spot guard process".into()).await;
                Err(Status::deadline_exceeded("live Spot attestation timed out"))
            }
        }
    }
}
fn verify_guard_file(path: &Path) -> Result<(), Status> {
    // SAFETY: geteuid takes no arguments and has no memory effects.
    let owner = unsafe { libc::geteuid() };
    for component in path.ancestors() {
        let info = std::fs::symlink_metadata(component)
            .map_err(|_| Status::failed_precondition("administrator Spot guard path missing"))?;
        if info.file_type().is_symlink()
            || (info.uid() != 0 && info.uid() != owner)
            || info.permissions().mode() & 0o022 != 0
        {
            return Err(Status::failed_precondition(
                "Spot guard path is not administrator-owned and protected",
            ));
        }
        if component == path && (!info.is_file() || info.permissions().mode() & 0o111 == 0) {
            return Err(Status::failed_precondition(
                "Spot guard is not an executable regular file",
            ));
        }
        if component != path && !info.is_dir() {
            return Err(Status::failed_precondition(
                "Spot guard parent is not a directory",
            ));
        }
    }
    Ok(())
}
#[cfg(test)]
fn verify_evidence(bytes: &[u8], node_id: &str, kernel: &str, now: u64) -> Result<(), Status> {
    verify_evidence_with_policy(
        bytes,
        node_id,
        kernel,
        now,
        &default_allowed_prefixes(),
        KernelNodePolicy::default(),
    )
}
fn verify_evidence_with_policy(
    bytes: &[u8],
    node_id: &str,
    kernel: &str,
    now: u64,
    allowed_prefixes: &[String],
    node_policy: KernelNodePolicy,
) -> Result<(), Status> {
    let evidence: Evidence = serde_json::from_slice(bytes)
        .map_err(|_| Status::failed_precondition("Spot guard returned invalid evidence"))?;
    let spot_ok = match node_policy {
        KernelNodePolicy::SpotOnly => evidence.spot,
        KernelNodePolicy::DedicatedOrSpot => true,
    };
    let kernel_ok = allowed_prefixes
        .iter()
        .any(|prefix| !prefix.is_empty() && kernel.starts_with(prefix));
    if evidence.node_id != node_id
        || evidence.provider_id.is_empty()
        || evidence.provider_id.len() > 512
        || !spot_ok
        || !evidence.exclusive
        || evidence.kernel != kernel
        || !kernel_ok
        || evidence.verified_at > now.saturating_add(5)
        || now.saturating_sub(evidence.verified_at) > 30
    {
        return Err(Status::failed_precondition(
            "live Spot identity, isolation, kernel or freshness check failed",
        ));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> serde_json::Value {
        serde_json::json!({"node_id":"dtfs-spot-0","provider_id":"bcc://test-id","spot":true,"exclusive":true,"kernel":"5.15.0-test","verified_at":1000})
    }
    #[test]
    fn live_evidence_is_bound_to_node_kernel_and_time() {
        assert!(verify_evidence(
            &serde_json::to_vec(&fixture()).unwrap(),
            "dtfs-spot-0",
            "5.15.0-test",
            1005
        )
        .is_ok());
        for (key, value) in [
            ("node_id", serde_json::json!("shared-node")),
            ("provider_id", serde_json::json!("")),
            ("spot", serde_json::json!(false)),
            ("exclusive", serde_json::json!(false)),
            ("kernel", serde_json::json!("6.1.0")),
            ("verified_at", serde_json::json!(900)),
            ("verified_at", serde_json::json!(1011)),
        ] {
            let mut data = fixture();
            data[key] = value;
            assert!(
                verify_evidence(
                    &serde_json::to_vec(&data).unwrap(),
                    "dtfs-spot-0",
                    "5.15.0-test",
                    1005
                )
                .is_err(),
                "accepted invalid {key}"
            );
        }
        assert!(verify_evidence(b"{}", "dtfs-spot-0", "5.15.0-test", 1005).is_err());
    }
    #[test]
    fn dedicated_or_spot_policy_allows_6_8_exclusive_and_fails_closed() {
        let prefixes = default_allowed_prefixes();
        let dedicated_68 = serde_json::json!({
            "node_id": "dtfs-bos-0",
            "provider_id": "cce://i-dedicated",
            "spot": false,
            "exclusive": true,
            "kernel": "6.8.0-124-generic",
            "verified_at": 2000
        });
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&dedicated_68).unwrap(),
            "dtfs-bos-0",
            "6.8.0-124-generic",
            2005,
            &prefixes,
            KernelNodePolicy::DedicatedOrSpot,
        )
        .is_ok());
        // Spot-only policy still rejects spot=false on 6.8.
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&dedicated_68).unwrap(),
            "dtfs-bos-0",
            "6.8.0-124-generic",
            2005,
            &prefixes,
            KernelNodePolicy::SpotOnly,
        )
        .is_err());
        // Dedicated policy still requires exclusive=true.
        let mut non_exclusive = dedicated_68.clone();
        non_exclusive["exclusive"] = serde_json::json!(false);
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&non_exclusive).unwrap(),
            "dtfs-bos-0",
            "6.8.0-124-generic",
            2005,
            &prefixes,
            KernelNodePolicy::DedicatedOrSpot,
        )
        .is_err());
        // Disallowed kernel release (6.1.0) is rejected even when evidence and local kernel match.
        let mut bad_kernel = dedicated_68.clone();
        bad_kernel["kernel"] = serde_json::json!("6.1.0");
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&bad_kernel).unwrap(),
            "dtfs-bos-0",
            "6.1.0",
            2005,
            &prefixes,
            KernelNodePolicy::DedicatedOrSpot,
        )
        .is_err());
        // Stale evidence and mismatched node_id remain rejected under dedicated-or-spot.
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&dedicated_68).unwrap(),
            "other-node",
            "6.8.0-124-generic",
            2005,
            &prefixes,
            KernelNodePolicy::DedicatedOrSpot,
        )
        .is_err());
        assert!(verify_evidence_with_policy(
            &serde_json::to_vec(&dedicated_68).unwrap(),
            "dtfs-bos-0",
            "6.8.0-124-generic",
            2050,
            &prefixes,
            KernelNodePolicy::DedicatedOrSpot,
        )
        .is_err());
    }
    #[test]
    fn kernel_policy_and_prefix_parsers_fail_closed() {
        assert_eq!(
            KernelNodePolicy::parse("spot-only").unwrap(),
            KernelNodePolicy::SpotOnly
        );
        assert_eq!(
            KernelNodePolicy::parse("dedicated-or-spot").unwrap(),
            KernelNodePolicy::DedicatedOrSpot
        );
        for bad in ["", "any", "dedicated", "spot"] {
            assert!(KernelNodePolicy::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_allowed_prefixes("5.15., 6.8.").unwrap(),
            vec!["5.15.".to_string(), "6.8.".to_string()]
        );
        for bad in ["", ",", "5.15.,", ",6.8.", "5.15.,6.8/bad", "5.15. extra"] {
            assert!(parse_allowed_prefixes(bad).is_err(), "{bad:?}");
        }
        assert!(
            KernelMount::new("192.0.2.8:9841", "/opt/dtfs/kernel/preflight.py".into())
                .unwrap()
                .with_policy(vec!["6.8.".into()], KernelNodePolicy::DedicatedOrSpot)
                .is_ok()
        );
        assert!(
            KernelMount::new("192.0.2.8:9841", "/opt/dtfs/kernel/preflight.py".into())
                .unwrap()
                .with_policy(vec![], KernelNodePolicy::DedicatedOrSpot)
                .is_err()
        );
    }
    #[test]
    fn native_transport_is_explicit_and_guard_is_not_volume_controlled() {
        assert!(KernelMount::new("192.0.2.8:9841", "/opt/dtfs/kernel/preflight.py".into()).is_ok());
        for addr in [
            "server:9841",
            "http://192.0.2.8:9841",
            "192.0.2.8",
            "0.0.0.0:9841",
            "192.0.2.8:0",
        ] {
            assert!(KernelMount::new(addr, "/opt/dtfs/kernel/preflight.py".into()).is_err());
        }
        assert!(KernelMount::new("192.0.2.8:9841", "./preflight.py".into()).is_err());
        let with_data = KernelMount::new("192.0.2.23:7942", "/opt/dtfs/kernel/guard.sh".into())
            .unwrap()
            .with_data_server("127.0.0.1:7945")
            .unwrap();
        assert_eq!(
            with_data.data_server.map(|a| a.to_string()).as_deref(),
            Some("127.0.0.1:7945")
        );
        for bad in ["0.0.0.0:7945", "127.0.0.1:0", "localhost:7945", "127.0.0.1"] {
            assert!(
                KernelMount::new("192.0.2.23:7942", "/opt/dtfs/kernel/guard.sh".into())
                    .unwrap()
                    .with_data_server(bad)
                    .is_err(),
                "accepted invalid data server {bad:?}"
            );
        }
    }
}
